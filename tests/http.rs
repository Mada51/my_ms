//! WHIP/WHEP 상태 코드와 인증.

mod support;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use my_ms::auth::Auth;
use my_ms::http::router;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use serde_json::json;
use support::{Identity, server};
use tower::ServiceExt;

fn app(args: &[&str]) -> axum::Router {
    let sfu = server(args);
    let auth = Auth::new(sfu.config()).unwrap();
    router(sfu, auth)
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: String,
) -> Response<Body> {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

const SDP: (&str, &str) = ("content-type", "application/sdp");
const FRAGMENT: (&str, &str) = ("content-type", "application/trickle-ice-sdpfrag");

#[tokio::test]
async fn whip_session_lifecycle() {
    let app = app(&["--publish-token", "pub", "--subscribe-token", "sub"]);
    let offer = || Identity::new().offer("sendonly");
    let publish = ("authorization", "Bearer pub");
    let watch = ("authorization", "Bearer sub");

    for headers in [&[SDP][..], &[SDP, watch], &[SDP, ("authorization", "pub")]] {
        let r = send(&app, "POST", "/whip/r/s", headers, offer()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = send(&app, "POST", "/whip/r/s", &[publish], offer()).await;
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = send(&app, "POST", "/whip/r/s", &[publish, SDP], "junk".into()).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    let r = send(&app, "POST", "/whip/r/s", &[publish, SDP], offer()).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers()["content-type"], "application/sdp");
    let location = r.headers()["location"].to_str().unwrap().to_owned();
    let etag = r.headers()["etag"].to_str().unwrap().to_owned();

    let r = send(&app, "POST", "/whip/r/s", &[publish, SDP], offer()).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let path = "/api/rooms/r/streams";
    assert_eq!(
        send(&app, "GET", path, &[], String::new()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let r = send(&app, "GET", path, &[watch], String::new()).await;
    let body = to_bytes(r.into_body(), 4096).await.unwrap();
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list[0]["stream"], "s");
    assert_eq!(list[0]["tracks"][0]["codec"], "VP8");

    for (tag, expected) in [
        (etag.as_str(), StatusCode::NO_CONTENT),
        ("\"other\"", StatusCode::PRECONDITION_FAILED),
        ("*", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let headers = [publish, FRAGMENT, ("if-match", tag)];
        let r = send(&app, "PATCH", &location, &headers, String::new()).await;
        assert_eq!(r.status(), expected);
    }

    let r = send(&app, "DELETE", &location, &[watch], String::new()).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = send(&app, "DELETE", &location, &[publish], String::new()).await;
    assert_eq!(r.status(), StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let r = send(&app, "DELETE", &location, &[publish], String::new()).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn whep_errors_and_cors() {
    let app = app(&[]);
    let offer = Identity::new().offer("recvonly");
    let r = send(&app, "POST", "/whep/r/none", &[SDP], offer).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let headers = [
        ("origin", "https://example.com"),
        ("access-control-request-method", "POST"),
        (
            "access-control-request-headers",
            "authorization,content-type",
        ),
    ];
    let r = send(&app, "OPTIONS", "/whip/r/s", &headers, String::new()).await;
    assert!(r.status().is_success());
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
}

/// 테스트용 Ed25519 키로 서명한 JWT를 만드는 함수와, 공개키 파일 경로.
fn issuer(name: &str) -> (std::path::PathBuf, impl Fn(serde_json::Value) -> String) {
    let key = PKey::generate_ed25519().unwrap();
    let path = std::env::temp_dir().join(format!("my_ms-{}-{name}.pem", std::process::id()));
    std::fs::write(&path, key.public_key_to_pem().unwrap()).unwrap();
    let encode = |data: &[u8]| {
        let text = openssl::base64::encode_block(data);
        text.replace('+', "-").replace('/', "_").replace('=', "")
    };
    let issue = move |claims: serde_json::Value| {
        let header = encode(br#"{"alg":"EdDSA"}"#);
        let signed = format!("{header}.{}", encode(claims.to_string().as_bytes()));
        let signature = Signer::new_without_digest(&key)
            .unwrap()
            .sign_oneshot_to_vec(signed.as_bytes())
            .unwrap();
        format!("Bearer {signed}.{}", encode(&signature))
    };
    (path, issue)
}

#[tokio::test]
async fn jwt_limits_rooms_streams_and_sessions() {
    let (path, issue) = issuer("limits");
    let app = app(&["--jwt-public-key-file", path.to_str().unwrap()]);
    std::fs::remove_file(path).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let exp = now.as_secs() + 60;
    let both = issue(json!({"exp": exp, "room": "r", "publish": ["a", "b"]}));
    let both = ("authorization", both.as_str());
    let watch = issue(json!({"exp": exp, "room": "r", "subscribe": "a"}));
    let watch = ("authorization", watch.as_str());
    let old = issue(json!({"exp": exp - 3600, "room": "r", "publish": "a"}));
    let old = ("authorization", old.as_str());
    let old_b = issue(json!({"exp": exp - 3600, "room": "r", "publish": "b"}));
    let old_b = ("authorization", old_b.as_str());

    let mut location = String::new();
    for (path, auth, expected) in [
        ("/whip/r/a", None, StatusCode::UNAUTHORIZED),
        ("/whip/r/a", Some(old), StatusCode::UNAUTHORIZED),
        ("/whip/r/a", Some(watch), StatusCode::FORBIDDEN),
        ("/whip/other/a", Some(both), StatusCode::FORBIDDEN),
        ("/whip/r/c", Some(both), StatusCode::FORBIDDEN),
        ("/whip/r/b", Some(both), StatusCode::CREATED),
        ("/whip/r/a", Some(both), StatusCode::CREATED),
    ] {
        let headers: Vec<_> = auth.into_iter().chain([SDP]).collect();
        let offer = Identity::new().offer("sendonly");
        let r = send(&app, "POST", path, &headers, offer).await;
        assert_eq!(r.status(), expected, "{path}");
        if let Some(value) = r.headers().get("location") {
            location = value.to_str().unwrap().to_owned();
        }
    }

    // 목록에는 볼 수 있는 스트림만 나온다.
    let list = "/api/rooms/r/streams";
    let r = send(&app, "GET", list, &[watch], String::new()).await;
    let body = to_bytes(r.into_body(), 4096).await.unwrap();
    let streams: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(streams.as_array().unwrap().len(), 1);
    assert_eq!(streams[0]["stream"], "a");
    let r = send(&app, "GET", list, &[both], String::new()).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 세션은 같은 스트림의 토큰으로만, 만료됐더라도 끝낼 수 있다.
    for (auth, expected) in [
        (watch, StatusCode::FORBIDDEN),
        (old_b, StatusCode::FORBIDDEN),
        (old, StatusCode::OK),
    ] {
        let r = send(&app, "DELETE", &location, &[auth], String::new()).await;
        assert_eq!(r.status(), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_lists_and_removes_users() {
    let (path, issue) = issuer("admin");
    let key_file = path.to_str().unwrap();
    let app = app(&["--jwt-public-key-file", key_file, "--admin-token", "root"]);
    std::fs::remove_file(&path).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let token = |user: &str| {
        let exp = now.as_secs() + 60;
        issue(json!({"exp": exp, "sub": user, "room": "r", "publish": "*", "subscribe": "*"}))
    };
    let (alice, bob) = (token("alice"), token("auth0|bob/1"));
    let (alice, bob) = (
        ("authorization", alice.as_str()),
        ("authorization", bob.as_str()),
    );
    let admin = ("authorization", "Bearer root");
    let bob_url = "/admin/rooms/r/users/auth0%7Cbob%2F1";
    let whip = async |path: &str, auth| {
        let offer = Identity::new().offer("sendonly");
        send(&app, "POST", path, &[auth, SDP], offer).await.status()
    };
    let sessions = async |query: &str| -> serde_json::Value {
        let path = format!("/admin/sessions{query}");
        let r = send(&app, "GET", &path, &[admin], String::new()).await;
        assert_eq!(r.status(), StatusCode::OK);
        serde_json::from_slice(&to_bytes(r.into_body(), 65536).await.unwrap()).unwrap()
    };
    // 세션 태스크가 끝나야 목록에서 빠진다.
    let settle = async |expected: usize| {
        for _ in 0..100 {
            if sessions("").await.as_array().unwrap().len() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {expected} sessions, got {}", sessions("").await);
    };

    assert_eq!(whip("/whip/r/a", alice).await, StatusCode::CREATED);
    assert_eq!(whip("/whip/r/b", bob).await, StatusCode::CREATED);
    for (method, path) in [("GET", "/admin/sessions"), ("DELETE", bob_url)] {
        let r = send(&app, method, path, &[bob], String::new()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let list = sessions("?room=r").await;
    let entry = |user: &str| {
        let all = list.as_array().unwrap();
        all.iter().find(|s| s["user"] == user).unwrap().clone()
    };
    assert_eq!(entry("alice")["stream"], "a");
    assert_eq!(entry("auth0|bob/1")["role"], "publisher");
    assert_eq!(sessions("?room=other").await, json!([]));

    let r = send(&app, "DELETE", bob_url, &[admin], String::new()).await;
    let body = to_bytes(r.into_body(), 4096).await.unwrap();
    assert_eq!(&body[..], br#"{"closed":1}"#);
    settle(1).await;
    assert_eq!(whip("/whip/r/b", bob).await, StatusCode::FORBIDDEN);
    let r = send(&app, "GET", "/api/rooms/r/streams", &[bob], String::new()).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let id = entry("alice")["id"].as_str().unwrap().to_owned();
    let path = format!("/admin/sessions/{id}");
    let r = send(&app, "DELETE", &path, &[admin], String::new()).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    settle(0).await;
    let r = send(&app, "DELETE", &path, &[admin], String::new()).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // 접속과 내보내기가 겹쳐도 세션이 남지 않는다.
    for _ in 0..100 {
        let unblock = format!("{bob_url}?block_secs=0");
        send(&app, "DELETE", &unblock, &[admin], String::new()).await;
        let mut joins = tokio::task::JoinSet::new();
        for i in 0..4 {
            let (app, auth) = (app.clone(), bob.1.to_owned());
            joins.spawn(async move {
                let headers = [("authorization", auth.as_str()), SDP];
                let offer = Identity::new().offer("sendonly");
                send(&app, "POST", &format!("/whip/r/{i}"), &headers, offer).await;
            });
        }
        tokio::task::yield_now().await;
        send(&app, "DELETE", bob_url, &[admin], String::new()).await;
        joins.join_all().await;
        settle(0).await;
    }
}
