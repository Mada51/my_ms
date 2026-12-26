//! Bearer 토큰 인증: 서버 전체에 하나씩인 고정 토큰과, 방·스트림별 권한을 담은 JWT.
//!
//! JWT는 외부 서비스가 발급하고 여기서는 공개키로 검증만 한다. 알고리즘은 토큰 헤더가 아니라
//! 키의 종류로 정하므로, `none`이나 HMAC으로 바꿔치기한 토큰은 통과할 수 없다 (RFC 8725).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, header};
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::sha::sha256;
use openssl::sign::Verifier;
use openssl::{base64, memcmp};
use parking_lot::RwLock;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::config::Config;
use crate::sfu::Role;

/// 발급 서버와의 시계 차이 허용치(초).
const LEEWAY: f64 = 30.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    #[error("missing or invalid bearer token")]
    Invalid,
    #[error("token has expired")]
    Expired,
    #[error("token is not valid yet")]
    NotYetValid,
    #[error("token is meant for another audience")]
    Audience,
    #[error("token does not allow this room, stream, or action")]
    Forbidden,
    #[error("user was removed from this room")]
    Removed,
    #[error("admin API is disabled; set MS_ADMIN_TOKEN to enable it")]
    AdminDisabled,
}

/// 요청이 하려는 일. `stream`이 없으면 방 안의 스트림 하나 이상에 권한이 있으면 된다.
#[derive(Clone, Copy)]
pub struct Action<'a> {
    pub role: Role,
    pub room: &'a str,
    pub stream: Option<&'a str>,
}

/// 통과한 요청의 권한.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub scope: Scope,
    /// JWT의 `sub`.
    pub user: Option<String>,
}

impl Grant {
    const UNLIMITED: Grant = Grant {
        scope: Scope::All,
        user: None,
    };
}

/// 볼 수 있는 스트림.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    All,
    Streams(Vec<String>),
}

impl Scope {
    pub fn allows(&self, stream: &str) -> bool {
        match self {
            Scope::All => true,
            Scope::Streams(names) => names.iter().any(|n| n == stream),
        }
    }
}

pub struct Auth {
    publish_token: Option<String>,
    subscribe_token: Option<String>,
    admin_token: Option<String>,
    allow_anonymous: bool,
    keys: Vec<Key>,
    audience: Option<String>,
    /// (방, 사용자) → 막는 시간이 끝나는 Unix 시각.
    removed: RwLock<HashMap<(String, String), f64>>,
}

impl Auth {
    pub fn new(config: &Config) -> Result<Auth, String> {
        let keys = match &config.jwt_public_key_file {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| e.to_string())
                .and_then(|pem| parse_keys(&pem))
                .map_err(|e| format!("cannot use JWT key file {}: {e}", path.display()))?,
            None => Vec::new(),
        };
        Ok(Auth {
            publish_token: config.publish_token.clone(),
            subscribe_token: config.subscribe_token.clone(),
            admin_token: config.admin_token.clone(),
            allow_anonymous: config.allow_anonymous,
            keys,
            audience: config.jwt_audience.clone(),
            removed: RwLock::default(),
        })
    }

    pub fn authorize(&self, headers: &HeaderMap, action: Action) -> Result<Grant, Denied> {
        self.check(headers, action, unix_now())
    }

    /// 관리용 API는 토큰을 설정해야만 켜지고, 익명 허용의 영향을 받지 않는다.
    pub fn authorize_admin(&self, headers: &HeaderMap) -> Result<(), Denied> {
        let expected = self.admin_token.as_ref().ok_or(Denied::AdminDisabled)?;
        match bearer(headers) {
            Some(given) if same(given, expected) => Ok(()),
            _ => Err(Denied::Invalid),
        }
    }

    /// 사용자가 이 방에 새로 들어오지 못하게 한다. 마지막 호출이 유효하며 0초면 해제한다.
    pub fn remove_user(&self, room: &str, user: &str, seconds: u32) {
        let now = unix_now();
        let mut removed = self.removed.write();
        removed.retain(|_, until| *until > now);
        let key = (room.to_owned(), user.to_owned());
        if seconds == 0 {
            removed.remove(&key);
        } else {
            removed.insert(key, now + f64::from(seconds));
        }
    }

    pub fn is_removed(&self, room: &str, user: &str) -> bool {
        self.removed_at(room, user, unix_now())
    }

    fn removed_at(&self, room: &str, user: &str, now: f64) -> bool {
        let removed = self.removed.read();
        // 대부분의 요청에서는 비어 있으므로 키를 만들지 않는다.
        !removed.is_empty()
            && removed
                .get(&(room.to_owned(), user.to_owned()))
                .is_some_and(|until| now < *until)
    }

    /// 이미 맺은 세션을 끝내거나 갱신하는 요청. 세션 URL 자체가 추측할 수 없는 비밀이고, 방송이
    /// 토큰 수명보다 길어도 깨끗이 끝낼 수 있어야 하므로 만료는 보지 않는다.
    pub fn authorize_session(&self, headers: &HeaderMap, action: Action) -> Result<(), Denied> {
        self.check(headers, action, f64::NEG_INFINITY).map(|_| ())
    }

    fn check(&self, headers: &HeaderMap, action: Action, now: f64) -> Result<Grant, Denied> {
        let fixed = match action.role {
            Role::Publisher => &self.publish_token,
            Role::Subscriber => &self.subscribe_token,
        };
        // JWT를 쓰는 서버는 따로 허용하지 않는 한 고정 토큰이 없다고 열리지 않는다.
        if fixed.is_none() && (self.keys.is_empty() || self.allow_anonymous) {
            return Ok(Grant::UNLIMITED);
        }
        let given = bearer(headers).ok_or(Denied::Invalid)?;
        if fixed.as_ref().is_some_and(|fixed| same(given, fixed)) {
            return Ok(Grant::UNLIMITED);
        }
        let mut claims = self.verify(given, now)?;
        let user = claims.sub.take();
        let scope = claims.scope(action)?;
        // 내보낸 사용자도 자기 세션을 끝낼 수는 있어야 한다.
        if now.is_finite()
            && user
                .as_deref()
                .is_some_and(|user| self.removed_at(action.room, user, now))
        {
            return Err(Denied::Removed);
        }
        Ok(Grant { scope, user })
    }

    fn verify(&self, token: &str, now: f64) -> Result<Claims, Denied> {
        let (signed, signature) = token.rsplit_once('.').ok_or(Denied::Invalid)?;
        let (header, claims) = signed.split_once('.').ok_or(Denied::Invalid)?;
        let header: Header = decode_json(header).ok_or(Denied::Invalid)?;
        // 이해하지 못하는 필수 확장이 있으면 거절해야 한다 (RFC 7515 4.1.11).
        if header.crit.is_some() {
            return Err(Denied::Invalid);
        }
        let signature = decode(signature).ok_or(Denied::Invalid)?;
        let valid = self.keys.iter().any(|key| {
            key.algorithm.name() == header.alg
                && key.verify(signed.as_bytes(), &signature).unwrap_or(false)
        });
        if !valid {
            // 검증 실패가 남긴 OpenSSL 오류가 같은 스레드의 DTLS 처리에 섞이지 않게 비운다.
            ErrorStack::get();
            return Err(Denied::Invalid);
        }

        let claims: Claims = decode_json(claims).ok_or(Denied::Invalid)?;
        // 대상을 밝힌 토큰은 그 대상만 받아들여야 한다 (RFC 7519 4.1.3).
        let audience_ok = match (&self.audience, &claims.aud) {
            (None, None) => true,
            (Some(ours), Some(aud)) => aud.0.contains(ours),
            _ => false,
        };
        if !audience_ok {
            return Err(Denied::Audience);
        }
        if now > claims.exp + LEEWAY {
            return Err(Denied::Expired);
        }
        if now.is_finite() && claims.nbf.is_some_and(|nbf| now + LEEWAY < nbf) {
            return Err(Denied::NotYetValid);
        }
        Ok(claims)
    }
}

fn same(given: &str, expected: &str) -> bool {
    given.len() == expected.len() && memcmp::eq(given.as_bytes(), expected.as_bytes())
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    crit: Option<serde_json::Value>,
}

/// 문자열 하나 또는 목록.
#[derive(Deserialize, Default)]
#[serde(from = "OneOrMany")]
struct Names(Vec<String>);

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl From<OneOrMany> for Names {
    fn from(value: OneOrMany) -> Self {
        Names(match value {
            OneOrMany::One(name) => vec![name],
            OneOrMany::Many(names) => names,
        })
    }
}

#[derive(Deserialize)]
struct Claims {
    exp: f64,
    nbf: Option<f64>,
    aud: Option<Names>,
    sub: Option<String>,
    room: String,
    #[serde(default)]
    publish: Names,
    #[serde(default)]
    subscribe: Names,
}

impl Claims {
    fn scope(self, action: Action) -> Result<Scope, Denied> {
        let Names(names) = match action.role {
            Role::Publisher => self.publish,
            Role::Subscriber => self.subscribe,
        };
        // 스트림 이름에는 `*`를 쓸 수 없으므로 실제 이름과 겹치지 않는다.
        let scope = if names.iter().any(|n| n == "*") {
            Scope::All
        } else {
            Scope::Streams(names)
        };
        let allowed = match (action.stream, &scope) {
            (Some(stream), scope) => scope.allows(stream),
            (None, Scope::All) => true,
            (None, Scope::Streams(names)) => !names.is_empty(),
        };
        if self.room == action.room && allowed {
            Ok(scope)
        } else {
            Err(Denied::Forbidden)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Es256,
    EdDsa,
    Rs256,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Algorithm::Es256 => "ES256",
            Algorithm::EdDsa => "EdDSA",
            Algorithm::Rs256 => "RS256",
        }
    }
}

#[derive(Debug)]
struct Key {
    algorithm: Algorithm,
    key: PKey<Public>,
}

impl Key {
    fn new(key: PKey<Public>) -> Result<Key, String> {
        let algorithm = match key.id() {
            Id::ED25519 => Algorithm::EdDsa,
            Id::RSA if key.bits() >= 2048 => Algorithm::Rs256,
            Id::EC
                if key
                    .ec_key()
                    .is_ok_and(|k| k.group().curve_name() == Some(Nid::X9_62_PRIME256V1)) =>
            {
                Algorithm::Es256
            }
            _ => return Err("only P-256, Ed25519, and RSA (2048+ bits) keys are supported".into()),
        };
        Ok(Key { algorithm, key })
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<bool, ErrorStack> {
        match self.algorithm {
            // JWT는 DER이 아니라 R과 S를 32바이트씩 이어 붙인 형식을 쓴다 (RFC 7518 3.4).
            Algorithm::Es256 if signature.len() != 64 => Ok(false),
            Algorithm::Es256 => {
                let (r, s) = signature.split_at(32);
                EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?
                    .verify(&sha256(data), &*self.key.ec_key()?)
            }
            Algorithm::EdDsa => {
                Verifier::new_without_digest(&self.key)?.verify_oneshot(signature, data)
            }
            Algorithm::Rs256 => {
                Verifier::new(MessageDigest::sha256(), &self.key)?.verify_oneshot(signature, data)
            }
        }
    }
}

/// 키를 교체하는 동안 두 개를 함께 쓸 수 있도록 PEM 블록을 여러 개 받는다.
fn parse_keys(pem: &str) -> Result<Vec<Key>, String> {
    const BEGIN: &str = "-----BEGIN ";
    let mut keys = Vec::new();
    for block in pem.split(BEGIN).skip(1) {
        if !block.starts_with("PUBLIC KEY-----") {
            return Err("expected only PUBLIC KEY blocks; keep the private key elsewhere".into());
        }
        let key = PKey::public_key_from_pem(format!("{BEGIN}{block}").as_bytes())
            .map_err(|e| e.to_string())?;
        keys.push(Key::new(key)?);
    }
    if keys.is_empty() {
        return Err("no PUBLIC KEY block found".into());
    }
    Ok(keys)
}

fn decode_json<T: DeserializeOwned>(part: &str) -> Option<T> {
    serde_json::from_slice(&decode(part)?).ok()
}

/// 패딩 없는 base64url (RFC 7515 2절).
fn decode(part: &str) -> Option<Vec<u8>> {
    if part.is_empty() || part.len() % 4 == 1 {
        return None;
    }
    let mut standard = String::with_capacity(part.len() + 3);
    for c in part.chars() {
        standard.push(match c {
            '-' => '+',
            '_' => '/',
            'A'..='Z' | 'a'..='z' | '0'..='9' => c,
            _ => return None,
        });
    }
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    base64::decode_block(&standard).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::pkey::Private;
    use openssl::rsa::Rsa;
    use openssl::sign::Signer;
    use serde_json::json;

    const NOW: f64 = 1_000_000.0;

    fn encode(data: &[u8]) -> String {
        base64::encode_block(data)
            .replace('+', "-")
            .replace('/', "_")
            .replace(['=', '\n'], "")
    }

    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn public_pem(key: &PKey<Private>) -> String {
        String::from_utf8(key.public_key_to_pem().unwrap()).unwrap()
    }

    fn sign(key: &PKey<Private>, header: serde_json::Value, claims: serde_json::Value) -> String {
        let signed = format!(
            "{}.{}",
            encode(header.to_string().as_bytes()),
            encode(claims.to_string().as_bytes())
        );
        let signature = match key.id() {
            Id::EC => {
                let digest = sha256(signed.as_bytes());
                let sig = EcdsaSig::sign(&digest, &key.ec_key().unwrap()).unwrap();
                let mut raw = sig.r().to_vec_padded(32).unwrap();
                raw.extend(sig.s().to_vec_padded(32).unwrap());
                raw
            }
            Id::ED25519 => Signer::new_without_digest(key)
                .unwrap()
                .sign_oneshot_to_vec(signed.as_bytes())
                .unwrap(),
            _ => Signer::new(MessageDigest::sha256(), key)
                .unwrap()
                .sign_oneshot_to_vec(signed.as_bytes())
                .unwrap(),
        };
        format!("{signed}.{}", encode(&signature))
    }

    fn auth(pem: &str) -> Auth {
        Auth {
            publish_token: None,
            subscribe_token: None,
            admin_token: None,
            allow_anonymous: false,
            keys: parse_keys(pem).unwrap(),
            audience: None,
            removed: RwLock::default(),
        }
    }

    fn claims() -> serde_json::Value {
        json!({ "exp": NOW + 60.0, "room": "r", "publish": "alice", "subscribe": ["*"] })
    }

    fn with(changes: serde_json::Value) -> serde_json::Value {
        let mut claims = claims();
        for (name, value) in changes.as_object().unwrap() {
            claims[name] = value.clone();
        }
        claims
    }

    fn try_token(
        auth: &Auth,
        token: &str,
        role: Role,
        room: &str,
        stream: Option<&str>,
        now: f64,
    ) -> Result<Scope, Denied> {
        let mut headers = HeaderMap::new();
        let value = format!("Bearer {token}").parse().unwrap();
        headers.insert(header::AUTHORIZATION, value);
        auth.check(&headers, Action { role, room, stream }, now)
            .map(|grant| grant.scope)
    }

    fn publish(auth: &Auth, token: &str) -> Result<Scope, Denied> {
        try_token(auth, token, Role::Publisher, "r", Some("alice"), NOW)
    }

    #[test]
    fn grants_are_limited_to_the_room_stream_and_role() {
        let key = p256();
        let auth = auth(&public_pem(&key));
        let token = sign(&key, json!({"alg": "ES256"}), claims());
        let check = |role, room, stream| try_token(&auth, &token, role, room, stream, NOW);
        use Role::{Publisher, Subscriber};

        let alice = Scope::Streams(vec!["alice".into()]);
        assert_eq!(check(Publisher, "r", Some("alice")), Ok(alice.clone()));
        assert_eq!(check(Publisher, "r", Some("bob")), Err(Denied::Forbidden));
        assert_eq!(check(Publisher, "x", Some("alice")), Err(Denied::Forbidden));
        assert_eq!(check(Subscriber, "r", Some("bob")), Ok(Scope::All));
        assert_eq!(check(Subscriber, "r", None), Ok(Scope::All));
        assert_eq!(check(Subscriber, "x", None), Err(Denied::Forbidden));

        let watch_one = json!({"exp": NOW, "room": "r", "subscribe": "alice"});
        let token = sign(&key, json!({"alg": "ES256"}), watch_one);
        let check = |role, stream| try_token(&auth, &token, role, "r", stream, NOW);
        assert_eq!(check(Subscriber, None), Ok(alice));
        assert_eq!(check(Subscriber, Some("bob")), Err(Denied::Forbidden));
        assert_eq!(check(Publisher, Some("alice")), Err(Denied::Forbidden));
    }

    #[test]
    fn supports_each_key_type_and_rotation() {
        let keys = [
            (p256(), "ES256"),
            (PKey::generate_ed25519().unwrap(), "EdDSA"),
            (
                PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
                "RS256",
            ),
        ];
        let pem: String = keys.iter().map(|(key, _)| public_pem(key)).collect();
        let auth = auth(&pem);
        for (key, alg) in &keys {
            assert!(publish(&auth, &sign(key, json!({"alg": alg}), claims())).is_ok());
        }
        let stranger = sign(&p256(), json!({"alg": "ES256"}), claims());
        assert_eq!(publish(&auth, &stranger), Err(Denied::Invalid));
    }

    #[test]
    fn rejects_forged_algorithms_and_malformed_tokens() {
        let key = p256();
        let auth = auth(&public_pem(&key));
        let good = sign(&key, json!({"alg": "ES256"}), claims());
        assert!(publish(&auth, &good).is_ok());

        // 공개키를 HMAC 비밀로 쓰는 고전적인 공격.
        let parts: Vec<&str> = good.split('.').collect();
        let header = encode(br#"{"alg":"HS256"}"#);
        let signed = format!("{header}.{}", parts[1]);
        let secret = PKey::hmac(public_pem(&key).as_bytes()).unwrap();
        let mac = Signer::new(MessageDigest::sha256(), &secret)
            .unwrap()
            .sign_oneshot_to_vec(signed.as_bytes())
            .unwrap();
        let none = encode(br#"{"alg":"none"}"#);
        let other = encode(with(json!({"publish": "*"})).to_string().as_bytes());
        for token in [
            format!("{signed}.{}", encode(&mac)),
            format!("{none}.{}.", parts[1]),
            format!("{}.{other}.{}", parts[0], parts[2]),
            format!("{}.{}", parts[0], parts[1]),
            format!("{good}.x"),
            format!("{good}="),
            sign(&key, json!({"alg": "ES256", "crit": ["x"]}), claims()),
            sign(&key, json!({"alg": "RS256"}), claims()),
            String::new(),
            "..".into(),
        ] {
            assert_eq!(publish(&auth, &token), Err(Denied::Invalid), "{token}");
        }
    }

    #[test]
    fn enforces_time_and_audience() {
        let key = p256();
        let mut auth = auth(&public_pem(&key));
        let es256 = || json!({"alg": "ES256"});
        let try_claims = |auth: &Auth, c| publish(auth, &sign(&key, es256(), c));

        let expired = with(json!({"exp": NOW - 31.0}));
        assert_eq!(try_claims(&auth, expired.clone()), Err(Denied::Expired));
        assert!(try_claims(&auth, with(json!({"exp": NOW - 29.0}))).is_ok());
        let early = with(json!({"nbf": NOW + 31.0}));
        assert_eq!(try_claims(&auth, early), Err(Denied::NotYetValid));
        let no_expiry = json!({"room": "r", "publish": "*"});
        assert_eq!(try_claims(&auth, no_expiry), Err(Denied::Invalid));

        // 만료된 토큰으로도 자기 세션은 끝낼 수 있지만 범위와 서명은 그대로 본다.
        let token = sign(&key, es256(), expired);
        let mut headers = HeaderMap::new();
        let value = format!("Bearer {token}").parse().unwrap();
        headers.insert(header::AUTHORIZATION, value);
        let session = |stream| Action {
            role: Role::Publisher,
            room: "r",
            stream: Some(stream),
        };
        assert_eq!(auth.authorize_session(&headers, session("alice")), Ok(()));
        let other = auth.authorize_session(&headers, session("bob"));
        assert_eq!(other, Err(Denied::Forbidden));

        let for_us = with(json!({"aud": ["other", "sfu"]}));
        assert_eq!(try_claims(&auth, for_us.clone()), Err(Denied::Audience));
        auth.audience = Some("sfu".into());
        assert!(try_claims(&auth, for_us).is_ok());
        assert_eq!(try_claims(&auth, claims()), Err(Denied::Audience));
    }

    #[test]
    fn fixed_tokens_and_anonymous_access_combine_with_jwt() {
        let key = p256();
        let mut auth = auth(&public_pem(&key));
        let token = sign(&key, json!({"alg": "ES256"}), claims());
        auth.publish_token = Some("obs".into());
        assert_eq!(publish(&auth, "obs"), Ok(Scope::All));
        assert!(publish(&auth, &token).is_ok());
        assert_eq!(publish(&auth, "nope"), Err(Denied::Invalid));

        let watch = |auth: &Auth| {
            let action = Action {
                role: Role::Subscriber,
                room: "r",
                stream: None,
            };
            auth.check(&HeaderMap::new(), action, NOW)
                .map(|grant| grant.scope)
        };
        assert_eq!(watch(&auth), Err(Denied::Invalid));
        auth.allow_anonymous = true;
        assert_eq!(watch(&auth), Ok(Scope::All));
        assert_eq!(publish(&auth, "nope"), Err(Denied::Invalid));
    }

    #[test]
    fn admin_needs_its_own_token() {
        let mut auth = auth(&public_pem(&p256()));
        auth.publish_token = Some("obs".into());
        auth.allow_anonymous = true;
        let with = |token: &str| {
            let mut headers = HeaderMap::new();
            let value = format!("Bearer {token}").parse().unwrap();
            headers.insert(header::AUTHORIZATION, value);
            headers
        };
        let disabled = Err(Denied::AdminDisabled);
        assert_eq!(auth.authorize_admin(&with("obs")), disabled);
        auth.admin_token = Some("root".into());
        assert_eq!(auth.authorize_admin(&with("root")), Ok(()));
        assert_eq!(auth.authorize_admin(&with("obs")), Err(Denied::Invalid));
        let missing = auth.authorize_admin(&HeaderMap::new());
        assert_eq!(missing, Err(Denied::Invalid));
    }

    #[test]
    fn removal_is_per_room_and_expires() {
        let auth = auth(&public_pem(&p256()));
        auth.remove_user("r", "u", 60);
        let now = unix_now();
        assert!(auth.is_removed("r", "u"));
        assert!(!auth.is_removed("r", "v") && !auth.is_removed("x", "u"));
        assert!(auth.removed_at("r", "u", now + 59.0));
        assert!(!auth.removed_at("r", "u", now + 61.0));
        auth.remove_user("r", "u", 0);
        assert!(!auth.is_removed("r", "u"));
    }

    #[test]
    fn rejects_unusable_key_files() {
        let private = String::from_utf8(p256().private_key_to_pem_pkcs8().unwrap()).unwrap();
        let weak = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
        for (pem, reason) in [
            (private, "private key"),
            (public_pem(&weak), "2048"),
            ("junk".into(), "no PUBLIC KEY"),
        ] {
            let error = parse_keys(&pem).unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
    }

    /// RFC 7515 A.3 표준 테스트 벡터.
    #[test]
    fn rfc7515_es256() {
        let coordinate = |s| BigNum::from_slice(&decode(s).unwrap()).unwrap();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = EcKey::from_public_key_affine_coordinates(
            &group,
            &coordinate("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
            &coordinate("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
        )
        .unwrap();
        let signed = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let signature = decode(
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
        )
        .unwrap();
        let key = Key::new(PKey::from_ec_key(key).unwrap()).unwrap();
        assert!(key.verify(signed.as_bytes(), &signature).unwrap());
        assert!(!key.verify(b"other", &signature).unwrap());
    }

    /// RFC 8037 A.4 표준 테스트 벡터.
    #[test]
    fn rfc8037_ed25519() {
        let raw = decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap();
        let key = Key::new(PKey::public_key_from_raw_bytes(&raw, Id::ED25519).unwrap()).unwrap();
        let signed = b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
        let signature = decode(
            "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
        )
        .unwrap();
        assert!(key.verify(signed, &signature).unwrap());
    }
}
