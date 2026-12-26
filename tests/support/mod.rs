//! 실제 소켓으로 서버에 붙는 최소 WebRTC 클라이언트.
#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use my_ms::config::Config;
use my_ms::proto::rtcp::{self, Packet};
use my_ms::proto::rtp::{self, Header};
use my_ms::proto::stun;
use my_ms::sfu::{Sfu, StreamKey};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream, SslVerifyMode};
use openssl::x509::X509;
use srtp::openssl::{InboundSession, OutboundSession, session_pair};

pub const VIDEO_PT: u8 = 96;
pub const RTX_PT: u8 = 97;
const CLIENT_PWD: &str = "clientclientclientclient";

pub fn server(args: &[&str]) -> Arc<Sfu> {
    let base = ["my_ms", "--udp-bind", "127.0.0.1:0", "--udp-sockets", "2"];
    Sfu::start(Config::parse_from(base.iter().chain(args))).unwrap()
}

pub fn key(stream: &str) -> StreamKey {
    StreamKey {
        room: "test".into(),
        stream: stream.into(),
    }
}

pub struct Identity {
    key: PKey<Private>,
    cert: X509,
}

impl Identity {
    pub fn new() -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut cert = X509::builder().unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        Identity {
            key,
            cert: cert.build(),
        }
    }

    pub fn offer(&self, direction: &str) -> String {
        let digest = self.cert.digest(MessageDigest::sha256()).unwrap();
        let hex: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
        [
            "v=0",
            "o=- 1 1 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0",
            "a=ice-ufrag:cli",
            &format!("a=ice-pwd:{CLIENT_PWD}"),
            &format!("a=fingerprint:sha-256 {}", hex.join(":")),
            "a=setup:actpass",
            &format!("m=video 9 UDP/TLS/RTP/SAVPF {VIDEO_PT} {RTX_PT}"),
            "c=IN IP4 0.0.0.0",
            "a=mid:0",
            &format!("a={direction}"),
            "a=rtcp-mux",
            &format!("a=rtpmap:{VIDEO_PT} VP8/90000"),
            &format!("a=rtcp-fb:{VIDEO_PT} nack"),
            &format!("a=rtcp-fb:{VIDEO_PT} nack pli"),
            &format!("a=rtpmap:{RTX_PT} rtx/90000"),
            &format!("a=fmtp:{RTX_PT} apt={VIDEO_PT}"),
            "",
        ]
        .join("\r\n")
    }
}

struct Io(UdpSocket);

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub enum Received {
    Rtp(Header, Vec<u8>),
    Rtcp(Vec<Packet>),
}

pub struct Client {
    dtls: SslStream<Io>,
    pub socket: UdpSocket,
    inbound: InboundSession,
    outbound: OutboundSession,
    ufrag: String,
    pwd: String,
    /// answer가 알려 준 (미디어, RTX) SSRC.
    pub ssrcs: Vec<u32>,
}

fn attribute<'a>(sdp: &'a str, name: &str) -> &'a str {
    let prefix = format!("a={name}:");
    sdp.lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no {name} in\n{sdp}"))
}

fn stun_request(ufrag: &str, pwd: &str, priority: u32, nominate: bool) -> Vec<u8> {
    let request = stun::Builder::new(stun::BINDING_REQUEST, &[9; 12])
        .attr(stun::ATTR_USERNAME, format!("{ufrag}:cli").as_bytes())
        .attr(stun::ATTR_PRIORITY, &priority.to_be_bytes());
    if nominate {
        request.attr(stun::ATTR_USE_CANDIDATE, &[]).finish(pwd)
    } else {
        request.finish(pwd)
    }
}

/// answer를 받은 세션의 자격 증명으로 원하는 소켓에서 요청을 보낸다.
pub fn ping_as(answer: &str, socket: &UdpSocket, priority: u32, nominate: bool) {
    let (ufrag, pwd) = (attribute(answer, "ice-ufrag"), attribute(answer, "ice-pwd"));
    let request = stun_request(ufrag, pwd, priority, nominate);
    socket.send(&request).unwrap();
}

/// 서버의 경로 확인 요청을 기다려 트랜잭션 ID를 돌려준다.
pub fn wait_probe(socket: &UdpSocket) -> Option<[u8; 12]> {
    let mut buf = [0u8; 2048];
    while let Ok(len) = socket.recv(&mut buf) {
        if let Some(msg) = stun::Message::parse(&buf[..len])
            && msg.kind == stun::BINDING_REQUEST
        {
            assert!(msg.verify(CLIENT_PWD), "probe uses the client's password");
            assert_eq!(msg.local_ufrag(), Some("cli"));
            return Some(msg.transaction);
        }
    }
    None
}

pub fn answer_probe(socket: &UdpSocket, transaction: &[u8; 12], pwd: &str) {
    let mapped = socket.peer_addr().unwrap();
    let reply = stun::binding_success(transaction, mapped, pwd);
    socket.send(&reply).unwrap();
}

/// 지금까지 도착한 SRTP/SRTCP 패킷 수.
pub fn drain_media(socket: &UdpSocket) -> usize {
    let mut buf = [0u8; 2048];
    let mut count = 0;
    while let Ok(len) = socket.recv(&mut buf) {
        count += (len > 0 && (128..192).contains(&buf[0])) as usize;
    }
    count
}

impl Client {
    /// STUN 확인과 DTLS 핸드셰이크를 마칠 때까지 막는다.
    pub fn connect(identity: &Identity, answer: &str) -> io::Result<Client> {
        Self::connect_from(UdpSocket::bind("127.0.0.1:0")?, false, identity, answer)
    }

    /// `in_use`이면 다른 세션이 쓰는 주소이므로 서버의 확인 요청에 먼저 답한다.
    pub fn connect_from(
        socket: UdpSocket,
        in_use: bool,
        identity: &Identity,
        answer: &str,
    ) -> io::Result<Client> {
        let candidate: Vec<&str> = attribute(answer, "candidate").split(' ').collect();
        let server: SocketAddr = format!("{}:{}", candidate[4], candidate[5])
            .parse()
            .unwrap();
        let (ufrag, pwd) = (
            attribute(answer, "ice-ufrag").to_owned(),
            attribute(answer, "ice-pwd").to_owned(),
        );
        socket.connect(server)?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.send(&stun_request(&ufrag, &pwd, 1000, true))?;
        let mut buf = [0u8; 2048];
        let len = socket.recv(&mut buf)?;
        let reply = stun::Message::parse(&buf[..len]).expect("STUN reply");
        assert_eq!(reply.kind, stun::BINDING_SUCCESS);
        assert!(reply.verify(&pwd));
        if in_use {
            let probe = wait_probe(&socket).expect("probe for an address in use");
            answer_probe(&socket, &probe, CLIENT_PWD);
            // 이 클라이언트는 ClientHello를 재전송하지 않으므로 서버가 응답을 처리할 틈을 준다.
            std::thread::sleep(Duration::from_millis(50));
        }

        let mut ctx = SslContext::builder(SslMethod::dtls()).unwrap();
        ctx.set_certificate(&identity.cert).unwrap();
        ctx.set_private_key(&identity.key).unwrap();
        ctx.set_verify(SslVerifyMode::NONE);
        ctx.set_tlsext_use_srtp("SRTP_AES128_CM_SHA1_80:SRTP_AEAD_AES_128_GCM")
            .unwrap();
        let ssl = Ssl::new(&ctx.build()).unwrap();
        let mut dtls = SslStream::new(ssl, Io(socket.try_clone()?)).unwrap();
        dtls.connect().map_err(io::Error::other)?;
        let (inbound, outbound) =
            session_pair(dtls.ssl(), Default::default()).map_err(io::Error::other)?;
        let ssrcs = answer
            .lines()
            .filter_map(|l| l.strip_prefix("a=ssrc:")?.split(' ').next()?.parse().ok())
            .collect();
        Ok(Client {
            dtls,
            socket,
            inbound,
            outbound,
            ufrag,
            pwd,
            ssrcs,
        })
    }

    pub fn password(&self) -> &'static str {
        CLIENT_PWD
    }

    /// 새 주소에서 같은 ICE 자격 증명으로 요청을 보낸다.
    pub fn knock(&self, priority: u32, nominate: bool) -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(self.socket.peer_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        self.ping(&socket, priority, nominate);
        socket
    }

    pub fn ping(&self, socket: &UdpSocket, priority: u32, nominate: bool) {
        let request = stun_request(&self.ufrag, &self.pwd, priority, nominate);
        socket.send(&request).unwrap();
    }

    /// 1바이트 디스크립터를 가진 VP8 패킷을 보낸다.
    pub fn send_video(&mut self, seq: u16, timestamp: u32, keyframe: bool, body: &[u8]) {
        let mut packet = Vec::new();
        rtp::write_header(&mut packet, true, VIDEO_PT, seq, timestamp, 1234, &[]);
        packet.extend_from_slice(&[0x10, !keyframe as u8]);
        packet.extend_from_slice(body);
        self.outbound.protect(&mut packet).unwrap();
        self.socket.send(&packet).unwrap();
    }

    pub fn send_rtcp(&mut self, mut packet: Vec<u8>) {
        self.outbound.protect_rtcp(&mut packet).unwrap();
        self.socket.send(&packet).unwrap();
    }

    pub fn send_nack(&mut self, media: u32, lost: &[u16]) {
        let mut out = Vec::new();
        rtcp::write_nack(&mut out, 1, media, lost);
        self.send_rtcp(out);
    }

    /// 조건에 맞는 패킷이 올 때까지 기다린다. 3초 안에 없으면 None.
    pub fn wait_for<T>(&mut self, mut pick: impl FnMut(Received) -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + Duration::from_secs(3);
        self.socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        while Instant::now() < deadline {
            let mut buf = vec![0u8; 2048];
            let Ok(len) = self.socket.recv(&mut buf) else {
                continue;
            };
            buf.truncate(len);
            if !(128..192).contains(&buf[0]) {
                continue;
            }
            let received = if rtp::is_rtcp(&buf) {
                self.inbound.unprotect_rtcp(&mut buf).unwrap();
                Received::Rtcp(rtcp::parse(&buf))
            } else {
                self.inbound.unprotect(&mut buf).unwrap();
                let header = Header::parse(&buf).unwrap();
                let payload = buf[header.payload.clone()].to_vec();
                Received::Rtp(header, payload)
            };
            if let Some(found) = pick(received) {
                return Some(found);
            }
        }
        None
    }

    /// 서버가 DTLS close_notify를 보냈는지 확인한다.
    pub fn wait_closed(&mut self) -> bool {
        self.socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 2048];
        matches!(self.dtls.ssl_read(&mut buf), Err(e) if e.code() == openssl::ssl::ErrorCode::ZERO_RETURN)
    }
}

pub fn publish(sfu: &Arc<Sfu>, stream: &str) -> (String, Client) {
    let id = Identity::new();
    let answer = sfu
        .publish(key(stream), &id.offer("sendonly"), None)
        .unwrap();
    let client = Client::connect(&id, &answer.sdp).unwrap();
    (answer.session_id, client)
}

pub fn subscribe(sfu: &Arc<Sfu>, stream: &str) -> (String, Client) {
    let id = Identity::new();
    let answer = sfu
        .subscribe(key(stream), &id.offer("recvonly"), None)
        .unwrap();
    let client = Client::connect(&id, &answer.sdp).unwrap();
    (answer.session_id, client)
}
