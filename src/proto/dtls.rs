//! DTLS-SRTP 서버(RFC 5763/5764). 암호 연산은 OpenSSL과 libsrtp에 맡긴다.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{
    ErrorCode, Ssl, SslContext, SslMethod, SslOptions, SslSessionCacheMode, SslStream,
    SslVerifyMode, SslVersion,
};
use openssl::x509::{X509, X509NameBuilder};
use srtp::openssl::{Config, InboundSession, OutboundSession};

/// 재전송 요청이 늦게 와도 처리할 수 있도록 넉넉히 잡은 SRTP 창 크기.
const SRTP_WINDOW: u64 = 1024;
/// VPN·터널을 고려한 보수적인 핸드셰이크 MTU.
const HANDSHAKE_MTU: u32 = 1200;

/// 세션이 UDP로 내보내는 유일한 통로. 테스트에서 네트워크를 대체할 수 있다.
pub trait DatagramSink: Send + Sync {
    fn send(&self, data: &[u8], to: SocketAddr);
}

#[derive(Debug, thiserror::Error)]
pub enum DtlsError {
    #[error("DTLS handshake failed: {0}")]
    Handshake(String),
    #[error("peer certificate does not match the SDP fingerprint")]
    Fingerprint,
    #[error("SRTP setup failed: {0}")]
    Srtp(#[from] srtp::openssl::Error),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fingerprint {
    pub algorithm: String,
    pub digest: Vec<u8>,
}

impl Fingerprint {
    /// `sha-256 AB:CD:...` 형식.
    pub fn parse(value: &str) -> Option<Fingerprint> {
        let (algorithm, hex) = value.trim().split_once(' ')?;
        let digest = hex
            .trim()
            .split(':')
            .map(|b| u8::from_str_radix(b, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        let algorithm = algorithm.to_ascii_lowercase();
        (digest.len() == message_digest(&algorithm)?.size())
            .then_some(Fingerprint { algorithm, digest })
    }

    fn matches(&self, cert: &X509) -> bool {
        message_digest(&self.algorithm)
            .and_then(|md| cert.digest(md).ok())
            .is_some_and(|d| *d == self.digest[..])
    }
}

/// SHA-1 이하는 충돌 위험 때문에 받지 않는다.
fn message_digest(name: &str) -> Option<MessageDigest> {
    match name {
        "sha-256" => Some(MessageDigest::sha256()),
        "sha-384" => Some(MessageDigest::sha384()),
        "sha-512" => Some(MessageDigest::sha512()),
        _ => None,
    }
}

/// 프로세스가 시작할 때 한 번 만드는 자체 서명 인증서와 OpenSSL 설정.
pub struct Identity {
    context: SslContext,
    pub fingerprint: String,
}

impl Identity {
    pub fn generate() -> Result<Identity, ErrorStack> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_nid(Nid::COMMONNAME, "my-ms")?;
        let name = name.build();
        let mut serial = BigNum::new()?;
        serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
        let serial = serial.to_asn1_integer()?;

        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        // 신뢰는 SDP 지문으로 검증하므로 만료일은 형식적인 값이다. 시계 오차만 흡수한다.
        let yesterday = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64 - 86_400);
        let not_before = Asn1Time::from_unix(yesterday)?;
        let not_after = Asn1Time::days_from_now(3650)?;
        cert.set_not_before(&not_before)?;
        cert.set_not_after(&not_after)?;
        cert.sign(&key, MessageDigest::sha256())?;
        let cert = cert.build();

        let hex: Vec<String> = cert
            .digest(MessageDigest::sha256())?
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();

        let mut ctx = SslContext::builder(SslMethod::dtls())?;
        ctx.set_min_proto_version(Some(SslVersion::DTLS1_2))?;
        ctx.set_cipher_list("ECDHE+AESGCM:ECDHE+CHACHA20:ECDHE+AES+SHA")?;
        ctx.set_options(SslOptions::NO_QUERY_MTU | SslOptions::NO_TICKET);
        ctx.set_session_cache_mode(SslSessionCacheMode::OFF);
        ctx.set_certificate(&cert)?;
        ctx.set_private_key(&key)?;
        // AES-NI가 있으면 GCM이 HMAC-SHA1보다 훨씬 싸다. SFU 비용은 대부분 구독자별 암호화다.
        ctx.set_tlsext_use_srtp("SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80")?;
        // WebRTC 인증서는 자체 서명이므로 체인은 통과시키고, 완료 후 지문을 비교한다.
        ctx.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            |_, _| true,
        );
        Ok(Identity {
            context: ctx.build(),
            fingerprint: format!("sha-256 {}", hex.join(":")),
        })
    }
}

/// OpenSSL에 데이터그램 경계를 지켜 전달하는 어댑터.
struct DatagramIo {
    incoming: VecDeque<Vec<u8>>,
    sink: Arc<dyn DatagramSink>,
    peer: Option<SocketAddr>,
}

impl Read for DatagramIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let datagram = self.incoming.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        let len = datagram.len().min(buf.len());
        buf[..len].copy_from_slice(&datagram[..len]);
        Ok(len)
    }
}

impl Write for DatagramIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(peer) = self.peer {
            self.sink.send(buf, peer);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct SrtpPair {
    pub inbound: InboundSession,
    pub outbound: OutboundSession,
}

pub enum DtlsEvent {
    Pending,
    Connected(SrtpPair),
    Closed,
}

pub struct DtlsServer {
    stream: SslStream<DatagramIo>,
    remote: Fingerprint,
    connected: bool,
}

impl DtlsServer {
    pub fn new(
        identity: &Identity,
        remote: Fingerprint,
        sink: Arc<dyn DatagramSink>,
    ) -> Result<Self, ErrorStack> {
        let mut ssl = Ssl::new(&identity.context)?;
        ssl.set_mtu(HANDSHAKE_MTU)?;
        let io = DatagramIo {
            incoming: VecDeque::new(),
            sink,
            peer: None,
        };
        Ok(DtlsServer {
            stream: SslStream::new(ssl, io)?,
            remote,
            connected: false,
        })
    }

    pub fn set_peer(&mut self, peer: SocketAddr) {
        self.stream.get_mut().peer = Some(peer);
    }

    pub fn handle(&mut self, datagram: Vec<u8>) -> Result<DtlsEvent, DtlsError> {
        self.stream.get_mut().incoming.push_back(datagram);
        self.drive()
    }

    /// 주기적으로 불러 주면 OpenSSL이 만료된 핸드셰이크 플라이트를 재전송한다.
    pub fn drive(&mut self) -> Result<DtlsEvent, DtlsError> {
        if self.connected {
            return Ok(self.drain());
        }
        match self.stream.accept() {
            Ok(()) => {
                let ssl = self.stream.ssl();
                let cert = ssl.peer_certificate().ok_or(DtlsError::Fingerprint)?;
                if !self.remote.matches(&cert) {
                    return Err(DtlsError::Fingerprint);
                }
                let (inbound, outbound) = srtp::openssl::session_pair(
                    ssl,
                    Config {
                        window_size: SRTP_WINDOW,
                        // RTX를 협상하지 못한 상대에게는 같은 패킷을 그대로 다시 보낸다.
                        allow_repeat_tx: true,
                        encrypt_extension_headers: &[],
                    },
                )?;
                self.connected = true;
                Ok(DtlsEvent::Connected(SrtpPair { inbound, outbound }))
            }
            Err(e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                Ok(DtlsEvent::Pending)
            }
            Err(e) => Err(DtlsError::Handshake(e.to_string())),
        }
    }

    /// 데이터 채널은 지원하지 않으므로 응용 데이터는 버리고 종료 알림만 확인한다.
    fn drain(&mut self) -> DtlsEvent {
        let mut buf = [0u8; 2048];
        loop {
            match self.stream.ssl_read(&mut buf) {
                Ok(_) => {}
                Err(e) if e.code() == ErrorCode::WANT_READ => return DtlsEvent::Pending,
                Err(_) => return DtlsEvent::Closed,
            }
        }
    }

    pub fn close(&mut self) {
        if self.connected {
            let _ = self.stream.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_parsing() {
        let ok = format!("SHA-256 {}", vec!["0a"; 32].join(":"));
        assert_eq!(Fingerprint::parse(&ok).unwrap().digest, vec![10; 32]);
        assert!(Fingerprint::parse("sha-256 0A:0B").is_none());
        assert!(Fingerprint::parse(&format!("sha-1 {}", vec!["0a"; 20].join(":"))).is_none());
        let id = Identity::generate().unwrap();
        assert!(Fingerprint::parse(&id.fingerprint).is_some());
    }
}
