//! 단일 UDP 포트 다중화.
//!
//! STUN 요청은 USERNAME의 ufrag로, STUN 응답은 우리가 보낸 트랜잭션 ID로, 나머지는 상대
//! 주소로 세션을 찾는다. 주소는 세션이 STUN 무결성을 확인한 뒤에 등록하고, 다른 세션이 쓰는
//! 주소는 그 주소가 확인 요청에 답한 뒤에만 넘겨받는다.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use openssl::error::ErrorStack;
use parking_lot::RwLock;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::metrics::{Metrics, add};
use crate::proto::dtls::DatagramSink;
use crate::proto::stun;

const SOCKET_BUFFER: usize = 8 * 1024 * 1024;
const MAX_DATAGRAM: usize = 2048;

pub struct Datagram {
    pub data: Vec<u8>,
    pub from: SocketAddr,
}

type Inbox = mpsc::Sender<Datagram>;
type TransactionId = [u8; 12];

pub struct UdpMux {
    sockets: Vec<Arc<UdpSocket>>,
    next: AtomicUsize,
    by_ufrag: RwLock<HashMap<String, Inbox>>,
    by_addr: RwLock<HashMap<SocketAddr, Inbox>>,
    by_check: RwLock<HashMap<TransactionId, Inbox>>,
    metrics: Arc<Metrics>,
}

struct SocketSink {
    socket: Arc<UdpSocket>,
    metrics: Arc<Metrics>,
}

impl DatagramSink for SocketSink {
    fn send(&self, data: &[u8], to: SocketAddr) {
        // 실시간 미디어는 기다리느니 버리는 편이 낫다. 손실은 NACK이 메운다.
        match self.socket.try_send_to(data, to) {
            Ok(_) => {
                add(&self.metrics.udp_sent_packets, 1);
                add(&self.metrics.udp_sent_bytes, data.len() as u64);
            }
            Err(e) => {
                add(&self.metrics.udp_send_dropped, 1);
                if e.kind() != io::ErrorKind::WouldBlock {
                    debug!(%to, error = %e, "UDP send failed");
                }
            }
        }
    }
}

impl UdpMux {
    pub fn bind(addr: SocketAddr, count: usize, metrics: Arc<Metrics>) -> io::Result<Arc<UdpMux>> {
        let count = match count {
            // 커널이 4-튜플 해시로 분산해 주는 것은 Linux뿐이다.
            _ if !cfg!(target_os = "linux") => 1,
            0 => std::thread::available_parallelism().map_or(1, |n| n.get().min(8)),
            n => n,
        };
        let mut addr = addr;
        let mut sockets = Vec::with_capacity(count);
        for _ in 0..count {
            let socket = open_socket(addr, count > 1)?;
            // 포트 0으로 열었으면 나머지 소켓도 같은 포트를 써야 한다.
            addr = socket.local_addr()?;
            sockets.push(Arc::new(socket));
        }
        Ok(Arc::new(UdpMux {
            sockets,
            next: AtomicUsize::new(0),
            by_ufrag: RwLock::default(),
            by_addr: RwLock::default(),
            by_check: RwLock::default(),
            metrics,
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.sockets[0].local_addr().expect("bound socket")
    }

    pub fn spawn_receivers(self: &Arc<Self>) {
        for socket in &self.sockets {
            tokio::spawn(self.clone().receive(socket.clone()));
        }
    }

    /// 세션 송신을 소켓에 고르게 나눈다. 소스 포트는 모두 같으므로 상대에게는 차이가 없다.
    pub fn sink(&self) -> Arc<dyn DatagramSink> {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.sockets.len();
        Arc::new(SocketSink {
            socket: self.sockets[i].clone(),
            metrics: self.metrics.clone(),
        })
    }

    pub fn register(self: &Arc<Self>, ufrag: &str, inbox: Inbox) -> Registration {
        self.by_ufrag
            .write()
            .insert(ufrag.to_owned(), inbox.clone());
        Registration {
            mux: self.clone(),
            ufrag: ufrag.to_owned(),
            inbox,
            addrs: Vec::new(),
        }
    }

    async fn receive(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let mut buf = [0u8; MAX_DATAGRAM];
        loop {
            let (len, from) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    // ICMP unreachable이 여기로 보고될 수 있다. 소켓은 계속 쓸 수 있다.
                    debug!(error = %e, "UDP receive failed");
                    tokio::task::yield_now().await;
                    continue;
                }
            };
            add(&self.metrics.udp_received_packets, 1);
            add(&self.metrics.udp_received_bytes, len as u64);
            let data = &buf[..len];
            let inbox = match stun::Message::parse(data) {
                Some(m) if m.kind == stun::BINDING_REQUEST => m
                    .local_ufrag()
                    .and_then(|ufrag| self.by_ufrag.read().get(ufrag).cloned()),
                // 응답에는 USERNAME이 없다.
                Some(m) => self.by_check.read().get(&m.transaction).cloned(),
                None => self.by_addr.read().get(&from).cloned(),
            };
            if let Some(inbox) = inbox {
                let datagram = Datagram {
                    data: data.to_vec(),
                    from,
                };
                if let Err(mpsc::error::TrySendError::Full(_)) = inbox.try_send(datagram) {
                    add(&self.metrics.ingress_queue_dropped, 1);
                }
            }
        }
    }
}

fn open_socket(addr: SocketAddr, reuse: bool) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    if reuse {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_recv_buffer_size(SOCKET_BUFFER)?;
    socket.set_send_buffer_size(SOCKET_BUFFER)?;
    let actual = socket.recv_buffer_size()?;
    if actual < SOCKET_BUFFER / 4 {
        warn!(
            actual,
            wanted = SOCKET_BUFFER,
            "UDP buffer is small; raise net.core.rmem_max and net.core.wmem_max"
        );
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

/// ICE 후보로 알릴 주소. 지정하지 않으면 기본 경로의 로컬 IP를 쓴다.
pub fn advertised(bound: SocketAddr, public: &[IpAddr], port: Option<u16>) -> Vec<SocketAddr> {
    let port = port.unwrap_or(bound.port());
    if !public.is_empty() {
        return public.iter().map(|ip| (*ip, port).into()).collect();
    }
    if !bound.ip().is_unspecified() {
        return vec![(bound.ip(), port).into()];
    }
    // connect()는 UDP에서 패킷을 보내지 않고 경로만 고른다. 문서용 주소를 써도 된다.
    let route = |bind: IpAddr, probe: IpAddr| {
        let socket = std::net::UdpSocket::bind((bind, 0)).ok()?;
        socket.connect((probe, 9)).ok()?;
        Some(socket.local_addr().ok()?.ip())
    };
    let v4 = route(
        Ipv4Addr::UNSPECIFIED.into(),
        Ipv4Addr::new(192, 0, 2, 1).into(),
    );
    let v6 = bound.is_ipv6().then(|| {
        route(
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
        )
    });
    let mut out: Vec<SocketAddr> = [v4, v6.flatten()]
        .into_iter()
        .flatten()
        .map(|ip| (ip, port).into())
        .collect();
    if out.is_empty() {
        out.push((Ipv4Addr::LOCALHOST, port).into());
    }
    out
}

/// 답을 기다리는 STUN 확인 요청.
pub struct Check {
    mux: Arc<UdpMux>,
    pub transaction: TransactionId,
}

impl Drop for Check {
    fn drop(&mut self) {
        self.mux.by_check.write().remove(&self.transaction);
    }
}

/// 세션이 끝나면(drop) 라우팅 항목을 모두 지운다.
pub struct Registration {
    mux: Arc<UdpMux>,
    ufrag: String,
    inbox: Inbox,
    addrs: Vec<SocketAddr>,
}

impl Registration {
    /// STUN 무결성을 통과한 주소를 등록한다. 살아 있는 다른 세션이 쓰는 주소면 false를 돌려준다.
    pub fn claim(&mut self, addr: SocketAddr) -> bool {
        self.insert(addr, false)
    }

    /// 확인 요청에 답한 주소를 등록한다. 다른 세션이 쓰고 있었어도 넘겨받는다.
    pub fn take_over(&mut self, addr: SocketAddr) {
        self.insert(addr, true);
    }

    fn insert(&mut self, addr: SocketAddr, verified: bool) -> bool {
        // 한 세션이 표를 채우지 못하게 개수를 제한한다.
        const MAX_ADDRS: usize = 16;
        match self.mux.by_addr.write().entry(addr) {
            Entry::Occupied(e) if e.get().same_channel(&self.inbox) => return true,
            Entry::Occupied(e) if !verified && !e.get().is_closed() => return false,
            Entry::Occupied(mut e) => {
                e.insert(self.inbox.clone());
            }
            Entry::Vacant(e) => {
                e.insert(self.inbox.clone());
            }
        }
        self.addrs.retain(|a| *a != addr);
        if self.addrs.len() == MAX_ADDRS {
            let oldest = self.addrs.remove(0);
            self.release(oldest);
        }
        self.addrs.push(addr);
        true
    }

    /// 확인 요청 하나를 시작한다. 돌려준 값을 버리면 응답도 더는 받지 않는다.
    pub fn check(&self) -> Result<Check, ErrorStack> {
        // 추측할 수 있으면 응답까지 위조할 수 있으므로 암호학적 난수를 쓴다.
        let mut transaction = [0; 12];
        openssl::rand::rand_bytes(&mut transaction)?;
        self.mux
            .by_check
            .write()
            .insert(transaction, self.inbox.clone());
        Ok(Check {
            mux: self.mux.clone(),
            transaction,
        })
    }

    /// 같은 주소를 이미 다른 세션이 이어받았으면 건드리지 않는다.
    fn release(&self, addr: SocketAddr) {
        let mut map = self.mux.by_addr.write();
        if map.get(&addr).is_some_and(|i| i.same_channel(&self.inbox)) {
            map.remove(&addr);
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.mux.by_ufrag.write().remove(&self.ufrag);
        for addr in &self.addrs {
            self.release(*addr);
        }
    }
}
