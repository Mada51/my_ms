//! 세션 하나의 ICE-lite + DTLS + SRTP 전송 계층.
//!
//! 미디어는 상대가 받고 있다고 확인된 주소로만 보낸다. 첫 경로는 DTLS 핸드셰이크가 그
//! 확인을 겸하고(서버의 응답을 받지 못하면 끝낼 수 없다), 이후 바뀌는 경로와 다른 세션이
//! 쓰고 있는 주소는 STUN으로 확인한다.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info};

use super::udp::{Check, Datagram, Registration};
use crate::proto::dtls::{DatagramSink, DtlsError, DtlsEvent, DtlsServer, SrtpPair};
use crate::proto::{rtp, stun};

/// 선택된 경로가 이 시간 동안 조용하면 우선순위가 낮은 경로로도 옮긴다.
const PATH_SILENCE: Duration = Duration::from_secs(3);

/// 경로 확인 요청의 첫 재전송 간격. 보낼 때마다 두 배로 늘린다.
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const PROBE_ATTEMPTS: u32 = 5;
const MAX_PROBES: usize = 4;

pub enum Incoming {
    Nothing,
    Connected,
    Rtp(Vec<u8>),
    Rtcp(Vec<u8>),
}

#[derive(Debug, thiserror::Error)]
pub enum Closed {
    #[error("peer closed the DTLS connection")]
    ByPeer,
    #[error("timed out waiting for the peer")]
    Timeout,
    #[error(transparent)]
    Dtls(#[from] DtlsError),
}

struct Path {
    addr: SocketAddr,
    priority: u32,
    last_seen: Instant,
}

/// 옮겨 갈 주소가 응답하는지 확인하는 중인 요청.
struct Probe {
    addr: SocketAddr,
    priority: u32,
    check: Check,
    sent: u32,
    next: Instant,
}

/// STUN 요청에 쓰는 상대의 ICE 자격 증명. `username`은 `상대:우리` 순서다.
pub struct PeerIce {
    pub username: String,
    pub password: String,
}

pub struct Transport {
    password: String,
    peer: PeerIce,
    registration: Registration,
    sink: Arc<dyn DatagramSink>,
    dtls: DtlsServer,
    srtp: Option<SrtpPair>,
    path: Option<Path>,
    probes: Vec<Probe>,
    started: Instant,
    last_consent: Instant,
    timeout: Duration,
}

impl Transport {
    pub fn new(
        password: String,
        peer: PeerIce,
        registration: Registration,
        sink: Arc<dyn DatagramSink>,
        dtls: DtlsServer,
        timeout: Duration,
        now: Instant,
    ) -> Self {
        Transport {
            password,
            peer,
            registration,
            sink,
            dtls,
            srtp: None,
            path: None,
            probes: Vec::new(),
            started: now,
            last_consent: now,
            timeout,
        }
    }

    pub fn handle(&mut self, datagram: Datagram, now: Instant) -> Result<Incoming, Closed> {
        let Datagram { mut data, from } = datagram;
        match data.first() {
            Some(0..=3) => {
                self.handle_stun(&data, from, now);
                Ok(Incoming::Nothing)
            }
            Some(20..=63) => {
                let event = self.dtls.handle(data)?;
                self.on_dtls(event)
            }
            Some(128..=191) => {
                let Some(srtp) = &mut self.srtp else {
                    return Ok(Incoming::Nothing);
                };
                // 인증 실패와 재전송 중복은 조용히 버린다.
                Ok(if rtp::is_rtcp(&data) {
                    match srtp.inbound.unprotect_rtcp(&mut data) {
                        Ok(()) => Incoming::Rtcp(data),
                        Err(_) => Incoming::Nothing,
                    }
                } else {
                    match srtp.inbound.unprotect(&mut data) {
                        Ok(()) => Incoming::Rtp(data),
                        Err(_) => Incoming::Nothing,
                    }
                })
            }
            _ => Ok(Incoming::Nothing),
        }
    }

    fn on_dtls(&mut self, event: DtlsEvent) -> Result<Incoming, Closed> {
        match event {
            DtlsEvent::Pending => Ok(Incoming::Nothing),
            DtlsEvent::Connected(pair) => {
                self.srtp = Some(pair);
                Ok(Incoming::Connected)
            }
            DtlsEvent::Closed => Err(Closed::ByPeer),
        }
    }

    fn handle_stun(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        let Some(msg) = stun::Message::parse(data) else {
            return;
        };
        match msg.kind {
            stun::BINDING_REQUEST if msg.verify(&self.password) => self.on_request(&msg, from, now),
            stun::BINDING_SUCCESS if msg.verify(&self.peer.password) => {
                self.on_probe_reply(&msg, from, now)
            }
            _ => debug!(%from, "ignoring unauthenticated STUN message"),
        }
    }

    fn on_request(&mut self, msg: &stun::Message, from: SocketAddr, now: Instant) {
        let ours = self.registration.claim(from);
        let reply = stun::binding_success(&msg.transaction, from, &self.password);
        self.sink.send(&reply, from);

        let priority = msg.priority.unwrap_or(0);
        match &mut self.path {
            None if ours => self.select(from, priority, now),
            None => self.probe(from, priority, now),
            Some(path) if path.addr == from => {
                path.last_seen = now;
                path.priority = priority;
                // 다른 주소의 요청은 이 경로로 계속 받겠다는 동의가 아니다 (RFC 7675).
                self.last_consent = now;
            }
            Some(_) => {
                if msg.use_candidate && self.prefers(priority, now) {
                    self.probe(from, priority, now);
                }
            }
        }
    }

    /// 브라우저는 여러 경로에 동시에 USE-CANDIDATE를 붙일 수 있어 우선순위로 고른다.
    fn prefers(&self, priority: u32, now: Instant) -> bool {
        self.path
            .as_ref()
            .is_none_or(|p| priority > p.priority || now - p.last_seen > PATH_SILENCE)
    }

    fn select(&mut self, addr: SocketAddr, priority: u32, now: Instant) {
        info!(from = %addr, "selected media path");
        self.path = Some(Path {
            addr,
            priority,
            last_seen: now,
        });
        self.last_consent = now;
        self.dtls.set_peer(addr);
    }

    /// 출발지 주소는 위조할 수 있으므로, 옮기기 전에 그 주소가 응답하는지 확인한다.
    fn probe(&mut self, addr: SocketAddr, priority: u32, now: Instant) {
        if let Some(probe) = self.probes.iter_mut().find(|p| p.addr == addr) {
            probe.priority = priority;
            return;
        }
        if self.probes.len() == MAX_PROBES {
            self.probes.remove(0);
        }
        let check = match self.registration.check() {
            Ok(check) => check,
            Err(e) => return debug!(error = %e, "cannot create a path probe"),
        };
        debug!(%addr, "probing a new media path");
        self.probes.push(Probe {
            addr,
            priority,
            check,
            sent: 0,
            next: now,
        });
        self.send_probes(now);
    }

    fn send_probes(&mut self, now: Instant) {
        self.probes.retain_mut(|probe| {
            if now < probe.next {
                return true;
            }
            if probe.sent == PROBE_ATTEMPTS {
                debug!(addr = %probe.addr, "media path did not answer");
                return false;
            }
            let request = stun::binding_check(
                &probe.check.transaction,
                &self.peer.username,
                &self.peer.password,
            );
            self.sink.send(&request, probe.addr);
            probe.next = now + PROBE_INTERVAL * (1 << probe.sent);
            probe.sent += 1;
            true
        });
    }

    fn on_probe_reply(&mut self, msg: &stun::Message, from: SocketAddr, now: Instant) {
        let found = self
            .probes
            .iter()
            .position(|p| p.addr == from && p.check.transaction == msg.transaction);
        let Some(probe) = found.map(|i| self.probes.remove(i)) else {
            return;
        };
        self.registration.take_over(from);
        // 확인하는 사이에 기존 경로가 살아났거나 더 좋은 경로로 옮겼을 수 있다.
        if self.prefers(probe.priority, now) {
            self.select(from, probe.priority, now);
        }
    }

    /// 타이머 처리: 핸드셰이크 재전송과 만료 확인.
    pub fn tick(&mut self, now: Instant) -> Result<Incoming, Closed> {
        let since = if self.srtp.is_some() {
            self.last_consent
        } else {
            self.started
        };
        if now - since > self.timeout {
            return Err(Closed::Timeout);
        }
        self.send_probes(now);
        if self.srtp.is_none() && self.path.is_some() {
            let event = self.dtls.drive()?;
            return self.on_dtls(event);
        }
        Ok(Incoming::Nothing)
    }

    /// `packet`을 제자리에서 암호화해 보낸다. 호출 뒤 내용은 쓸 수 없다.
    pub fn send_rtp(&mut self, packet: &mut Vec<u8>) {
        if let (Some(srtp), Some(path)) = (&mut self.srtp, &self.path) {
            match srtp.outbound.protect(packet) {
                Ok(()) => self.sink.send(packet, path.addr),
                Err(e) => debug!(error = %e, "SRTP protect failed"),
            }
        }
    }

    pub fn send_rtcp(&mut self, packet: &mut Vec<u8>) {
        if packet.is_empty() {
            return;
        }
        if let (Some(srtp), Some(path)) = (&mut self.srtp, &self.path) {
            match srtp.outbound.protect_rtcp(packet) {
                Ok(()) => self.sink.send(packet, path.addr),
                Err(e) => debug!(error = %e, "SRTCP protect failed"),
            }
        }
    }

    pub fn close(&mut self) {
        self.dtls.close();
    }
}
