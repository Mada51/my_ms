//! ICE-lite에 필요한 만큼의 STUN (RFC 8489, RFC 8445).

use std::net::{IpAddr, SocketAddr};

use openssl::{hash::MessageDigest, memcmp, pkey::PKey, sign::Signer};

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;

pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_PRIORITY: u16 = 0x0024;
pub const ATTR_USE_CANDIDATE: u16 = 0x0025;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_ICE_CONTROLLED: u16 = 0x8029;

const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const HEADER_LEN: usize = 20;

/// RFC 7983: 첫 바이트 0..=3은 STUN.
pub fn is_stun(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN && buf[0] < 4 && buf[4..8] == MAGIC
}

#[derive(Debug)]
pub struct Message<'a> {
    raw: &'a [u8],
    pub kind: u16,
    pub transaction: [u8; 12],
    pub username: Option<&'a str>,
    pub priority: Option<u32>,
    pub use_candidate: bool,
    integrity_at: Option<usize>,
}

impl<'a> Message<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if !is_stun(raw) {
            return None;
        }
        let len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if !len.is_multiple_of(4) || raw.len() != HEADER_LEN + len {
            return None;
        }
        let mut msg = Message {
            raw,
            kind: u16::from_be_bytes([raw[0], raw[1]]),
            transaction: raw[8..20].try_into().ok()?,
            username: None,
            priority: None,
            use_candidate: false,
            integrity_at: None,
        };
        let mut at = HEADER_LEN;
        while at + 4 <= raw.len() {
            let kind = u16::from_be_bytes([raw[at], raw[at + 1]]);
            let len = u16::from_be_bytes([raw[at + 2], raw[at + 3]]) as usize;
            let value = raw.get(at + 4..at + 4 + len)?;
            match kind {
                ATTR_USERNAME => msg.username = Some(std::str::from_utf8(value).ok()?),
                ATTR_PRIORITY => msg.priority = Some(u32::from_be_bytes(value.try_into().ok()?)),
                ATTR_USE_CANDIDATE => msg.use_candidate = true,
                ATTR_MESSAGE_INTEGRITY if len == 20 => {
                    msg.integrity_at = Some(at);
                    // 무결성 속성 뒤에 오는 값은 인증되지 않으므로 읽지 않는다.
                    break;
                }
                _ => {}
            }
            at += 4 + len.next_multiple_of(4);
        }
        Some(msg)
    }

    /// 요청 USERNAME은 `수신측:송신측` 순서이므로 앞부분이 우리 ufrag이다.
    pub fn local_ufrag(&self) -> Option<&'a str> {
        self.username?.split_once(':').map(|(local, _)| local)
    }

    pub fn verify(&self, password: &str) -> bool {
        let Some(at) = self.integrity_at else {
            return false;
        };
        let mut covered = self.raw[..at].to_vec();
        set_length(&mut covered, at + 24 - HEADER_LEN);
        memcmp::eq(&hmac_sha1(password, &covered), &self.raw[at + 4..at + 24])
    }
}

pub struct Builder(Vec<u8>);

impl Builder {
    pub fn new(kind: u16, transaction: &[u8; 12]) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&kind.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(transaction);
        Builder(buf)
    }

    pub fn attr(mut self, kind: u16, value: &[u8]) -> Self {
        self.0.extend_from_slice(&kind.to_be_bytes());
        self.0
            .extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    pub fn finish(mut self, password: &str) -> Vec<u8> {
        let len = self.0.len() + 24 - HEADER_LEN;
        set_length(&mut self.0, len);
        let mac = hmac_sha1(password, &self.0);
        self = self.attr(ATTR_MESSAGE_INTEGRITY, &mac);

        let len = self.0.len() + 8 - HEADER_LEN;
        set_length(&mut self.0, len);
        let crc = crc32fast::hash(&self.0) ^ 0x5354_554e;
        self.attr(ATTR_FINGERPRINT, &crc.to_be_bytes()).0
    }
}

pub fn binding_success(transaction: &[u8; 12], mapped: SocketAddr, password: &str) -> Vec<u8> {
    Builder::new(BINDING_SUCCESS, transaction)
        .attr(ATTR_XOR_MAPPED_ADDRESS, &xor_address(mapped, transaction))
        .finish(password)
}

/// 상대가 그 주소에서 실제로 받고 있는지 묻는다. 응답에는 같은 트랜잭션 ID가 돌아온다.
pub fn binding_check(transaction: &[u8; 12], username: &str, password: &str) -> Vec<u8> {
    // peer reflexive 후보의 표준 우선순위 (RFC 8445 5.1.2).
    const PRIORITY: u32 = (110 << 24) | (65535 << 8) | 255;
    Builder::new(BINDING_REQUEST, transaction)
        .attr(ATTR_USERNAME, username.as_bytes())
        .attr(ATTR_PRIORITY, &PRIORITY.to_be_bytes())
        // ICE-lite는 항상 controlled이다. 역할 충돌은 상대가 판단할 일이라 tie-breaker는 쓰이지 않는다.
        .attr(ATTR_ICE_CONTROLLED, &[0; 8])
        .finish(password)
}

fn xor_address(addr: SocketAddr, transaction: &[u8; 12]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend_from_slice(&(addr.port() ^ 0x2112).to_be_bytes());
    // 듀얼스택 소켓이 돌려주는 ::ffff:a.b.c.d 는 상대에게 IPv4로 알려야 한다.
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out[1] = 1;
            out.extend(ip.octets().iter().zip(MAGIC).map(|(a, b)| a ^ b));
        }
        IpAddr::V6(ip) => {
            out[1] = 2;
            let key = MAGIC.iter().chain(transaction);
            out.extend(ip.octets().iter().zip(key).map(|(a, b)| a ^ b));
        }
    }
    out
}

fn set_length(buf: &mut [u8], len: usize) {
    buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
}

fn hmac_sha1(key: &str, data: &[u8]) -> [u8; 20] {
    let mut mac = [0u8; 20];
    let key = PKey::hmac(key.as_bytes()).expect("HMAC key");
    let mut signer = Signer::new(MessageDigest::sha1(), &key).expect("HMAC-SHA1");
    signer.sign_oneshot(&mut mac, data).expect("HMAC-SHA1");
    mac
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5769 2.1 표준 테스트 벡터.
    const RFC5769_REQUEST: &[u8] = &[
        0x00, 0x01, 0x00, 0x58, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6,
        0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x10, 0x53, 0x54, 0x55, 0x4e, 0x20, 0x74,
        0x65, 0x73, 0x74, 0x20, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x00, 0x24, 0x00, 0x04, 0x6e,
        0x00, 0x01, 0xff, 0x80, 0x29, 0x00, 0x08, 0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36,
        0x00, 0x06, 0x00, 0x09, 0x65, 0x76, 0x74, 0x6a, 0x3a, 0x68, 0x36, 0x76, 0x59, 0x20, 0x20,
        0x20, 0x00, 0x08, 0x00, 0x14, 0x9a, 0xea, 0xa7, 0x0c, 0xbf, 0xd8, 0xcb, 0x56, 0x78, 0x1e,
        0xf2, 0xb5, 0xb2, 0xd3, 0xf2, 0x49, 0xc1, 0xb5, 0x71, 0xa2, 0x80, 0x28, 0x00, 0x04, 0xe5,
        0x7a, 0x3b, 0xcf,
    ];
    const RFC5769_PASSWORD: &str = "VOkJxbRl1RmTxUk/WvJxBt";

    #[test]
    fn rfc5769_request() {
        let msg = Message::parse(RFC5769_REQUEST).unwrap();
        assert_eq!(msg.kind, BINDING_REQUEST);
        assert_eq!(msg.local_ufrag(), Some("evtj"));
        assert_eq!(msg.priority, Some(0x6e0001ff));
        assert!(msg.verify(RFC5769_PASSWORD));
        assert!(!msg.verify("wrong"));
    }

    #[test]
    fn rfc5769_ipv4_mapped_address() {
        let tx: [u8; 12] = RFC5769_REQUEST[8..20].try_into().unwrap();
        let expected = [0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43];
        for addr in ["192.0.2.1:32853", "[::ffff:192.0.2.1]:32853"] {
            assert_eq!(xor_address(addr.parse().unwrap(), &tx), expected);
        }
    }

    #[test]
    fn built_message_verifies_and_tampering_fails() {
        let raw = Builder::new(BINDING_REQUEST, &[7; 12])
            .attr(ATTR_USERNAME, b"local:remote")
            .attr(ATTR_USE_CANDIDATE, &[])
            .finish("secret");
        let msg = Message::parse(&raw).unwrap();
        assert!(msg.use_candidate && msg.verify("secret"));
        let crc_at = raw.len() - 4;
        assert_eq!(
            u32::from_be_bytes(raw[crc_at..].try_into().unwrap()),
            crc32fast::hash(&raw[..crc_at - 4]) ^ 0x5354_554e
        );

        let mut bad = raw.clone();
        bad[25] ^= 1;
        assert!(!Message::parse(&bad).is_some_and(|m| m.verify("secret")));
    }

    #[test]
    fn attributes_after_integrity_are_ignored() {
        let mut raw = Builder::new(BINDING_REQUEST, &[7; 12])
            .attr(ATTR_USERNAME, b"a:b")
            .finish("secret");
        raw.extend_from_slice(&[0, 0x25, 0, 0]);
        let len = raw.len() - 20;
        set_length(&mut raw, len);
        assert!(!Message::parse(&raw).unwrap().use_candidate);
    }

    #[test]
    fn truncated_input_never_panics() {
        for n in 0..RFC5769_REQUEST.len() {
            assert!(Message::parse(&RFC5769_REQUEST[..n]).is_none());
        }
    }
}
