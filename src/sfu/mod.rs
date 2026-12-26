//! 방·스트림 레지스트리와 세션 수명 관리.

mod publisher;
mod source;
mod subscriber;
mod transport;
mod udp;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

use openssl::error::ErrorStack;
use parking_lot::RwLock;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{Instrument, info, info_span};

use crate::config::Config;
use crate::metrics::Metrics;
use crate::proto::dtls::{DtlsServer, Identity};
use crate::proto::sdp::{self, AnswerParams, Media, Offer, SdpError, SendIds};
use crate::proto::{random_token, random_u32};

use publisher::Publisher;
use source::{Source, Subscription, Track};
use subscriber::Subscriber;
use transport::{Closed, Incoming, PeerIce, Transport};
use udp::{Datagram, UdpMux};

pub use source::StreamKey;

const PUBLISHER_TICK: Duration = Duration::from_millis(10);
const SUBSCRIBER_TICK: Duration = Duration::from_millis(50);
/// 고비트레이트 키프레임 버스트를 흡수할 만큼의 큐.
const PUBLISHER_INBOX: usize = 2048;
const SUBSCRIBER_INBOX: usize = 256;
const MEDIA_QUEUE: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum SfuError {
    #[error(transparent)]
    Sdp(#[from] SdpError),
    #[error("room and stream names must be 1-64 characters of [A-Za-z0-9_-]")]
    BadName,
    #[error("stream is already being published")]
    AlreadyPublished,
    #[error("stream is not live")]
    NotLive,
    #[error("no compatible audio or video codec in the offer")]
    NoCompatibleMedia,
    #[error("session limit reached")]
    Busy,
    #[error("internal TLS error: {0}")]
    Tls(#[from] ErrorStack),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Publisher,
    Subscriber,
}

pub struct Answer {
    pub session_id: String,
    pub etag: String,
    pub sdp: String,
}

#[derive(Clone)]
pub struct SessionInfo {
    pub role: Role,
    pub key: StreamKey,
    /// JWT의 `sub`. 고정 토큰이나 익명 접속이면 없다.
    pub user: Option<String>,
    pub etag: String,
    started: Instant,
    token: CancellationToken,
}

#[derive(Serialize)]
pub struct SessionSummary {
    pub id: String,
    pub role: Role,
    pub room: String,
    pub stream: String,
    pub user: Option<String>,
    pub age_secs: u64,
}

#[derive(Serialize)]
pub struct StreamInfo {
    pub room: String,
    pub stream: String,
    pub subscribers: usize,
    pub tracks: Vec<TrackInfo>,
}

#[derive(Serialize)]
pub struct TrackInfo {
    pub codec: &'static str,
    pub layers: Vec<LayerInfo>,
}

#[derive(Serialize)]
pub struct LayerInfo {
    pub rid: Option<String>,
    pub bitrate_bps: u32,
}

pub struct Sfu {
    config: Config,
    identity: Identity,
    mux: Arc<UdpMux>,
    candidates: Vec<SocketAddr>,
    pub metrics: Arc<Metrics>,
    sources: RwLock<HashMap<StreamKey, Arc<Source>>>,
    sessions: RwLock<HashMap<String, SessionInfo>>,
    shutdown: CancellationToken,
    tasks: TaskTracker,
}

impl Sfu {
    pub fn start(config: Config) -> io::Result<Arc<Sfu>> {
        let metrics = Arc::new(Metrics::default());
        let mux = UdpMux::bind(config.udp_bind, config.udp_sockets, metrics.clone())?;
        mux.spawn_receivers();
        let candidates = udp::advertised(mux.local_addr(), &config.public_ip, config.public_port);
        info!(udp = %mux.local_addr(), ?candidates, "media transport ready");
        Ok(Arc::new(Sfu {
            identity: Identity::generate().map_err(io::Error::other)?,
            config,
            mux,
            candidates,
            metrics,
            sources: RwLock::default(),
            sessions: RwLock::default(),
            shutdown: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }))
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn publish(
        self: &Arc<Self>,
        key: StreamKey,
        offer: &str,
        user: Option<String>,
    ) -> Result<Answer, SfuError> {
        validate(&key)?;
        let offer = Offer::parse(offer)?;
        let media = offer.accept_publisher();
        if media.is_empty() {
            return Err(SfuError::NoCompatibleMedia);
        }
        let tracks = media
            .iter()
            .map(|m| Track::new(m.params.clone(), m.layers.clone()))
            .collect();
        let token = self.shutdown.child_token();
        let (keyframe_tx, mut keyframe_rx) = mpsc::channel(32);
        let source = Arc::new(Source::new(key.clone(), tracks, token.clone(), keyframe_tx));
        let mut session = self.prepare(&offer, PUBLISHER_INBOX)?;
        {
            // 확인과 등록이 한 잠금 안에 있어야 동시 송출이 둘 다 성공하지 않는다.
            let mut sources = self.sources.write();
            if sources.contains_key(&key) {
                return Err(SfuError::AlreadyPublished);
            }
            sources.insert(key.clone(), source.clone());
        }
        let guard = SourceGuard {
            sfu: self.clone(),
            source: source.clone(),
        };
        let info = session.info(Role::Publisher, &key, user, &token);
        let answer = self.answer(&offer, &media, None, &session, info);
        let guard = (guard, self.track_session(&answer, Role::Publisher));

        let span = info_span!("publisher", room = key.room, stream = key.stream);
        let metrics = self.metrics.clone();
        let task = async move {
            let _guard = guard;
            let mut p = Publisher::new(session.transport, source, media, metrics, Instant::now());
            let mut tick = tokio::time::interval(PUBLISHER_TICK);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let reason = loop {
                let incoming = tokio::select! {
                    _ = token.cancelled() => break None,
                    Some(datagram) = session.inbox.recv() => {
                        p.transport().handle(datagram, Instant::now())
                    }
                    Some(layer) = keyframe_rx.recv() => {
                        p.on_keyframe_request(layer);
                        continue;
                    }
                    _ = tick.tick() => {
                        let now = Instant::now();
                        p.tick(now);
                        p.transport().tick(now)
                    }
                };
                match incoming {
                    Ok(Incoming::Nothing) => {}
                    Ok(Incoming::Connected) => info!("connected"),
                    Ok(Incoming::Rtp(data)) => p.on_rtp(data, Instant::now()),
                    Ok(Incoming::Rtcp(data)) => p.on_rtcp(&data, Instant::now()),
                    Err(e) => break Some(e),
                }
            };
            log_closed(reason);
            p.close();
        };
        self.tasks.spawn(task.instrument(span));
        Ok(answer)
    }

    pub fn subscribe(
        self: &Arc<Self>,
        key: StreamKey,
        offer: &str,
        user: Option<String>,
    ) -> Result<Answer, SfuError> {
        validate(&key)?;
        let source = self
            .sources
            .read()
            .get(&key)
            .cloned()
            .ok_or(SfuError::NotLive)?;
        let offer = Offer::parse(offer)?;
        let params: Vec<_> = source.tracks.iter().map(|t| t.params.clone()).collect();
        let media = offer.accept_subscriber(&params);
        if media.is_empty() {
            return Err(SfuError::NoCompatibleMedia);
        }
        let ids: Vec<SendIds> = media
            .iter()
            .map(|_| SendIds {
                ssrc: random_u32(),
                rtx_ssrc: random_u32(),
            })
            .collect();
        let token = source.token.child_token();
        let mut session = self.prepare(&offer, SUBSCRIBER_INBOX)?;
        let info = session.info(Role::Subscriber, &key, user, &token);
        let answer = self.answer(&offer, &media, Some(&ids), &session, info);
        let guard = self.track_session(&answer, Role::Subscriber);

        let span = info_span!(
            "subscriber",
            room = key.room,
            stream = key.stream,
            id = &answer.session_id[..6]
        );
        let metrics = self.metrics.clone();
        let task = async move {
            let _guard = guard;
            let wanted = Arc::new(AtomicU8::new(1));
            let (media_tx, mut media_rx) = mpsc::channel(MEDIA_QUEUE);
            let mut media_tx = Some(media_tx);
            let mut s = Subscriber::new(
                session.transport,
                source.clone(),
                media,
                ids,
                wanted.clone(),
                metrics,
                Instant::now(),
            );
            let mut tick = tokio::time::interval(SUBSCRIBER_TICK);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let reason = loop {
                let incoming = tokio::select! {
                    _ = token.cancelled() => break None,
                    Some(datagram) = session.inbox.recv() => {
                        s.transport().handle(datagram, Instant::now())
                    }
                    Some(packet) = media_rx.recv() => {
                        s.on_media(packet, Instant::now());
                        continue;
                    }
                    _ = tick.tick() => {
                        let now = Instant::now();
                        if media_tx.is_none() {
                            s.tick(now);
                        }
                        s.transport().tick(now)
                    }
                };
                match incoming {
                    Ok(Incoming::Nothing | Incoming::Rtp(_)) => {}
                    Ok(Incoming::Connected) => {
                        info!("connected");
                        // 연결 전에는 보낼 수 없으므로 이때부터 미디어를 받는다.
                        if let Some(media) = media_tx.take() {
                            s.on_connected(Instant::now());
                            source.subscribe(Subscription {
                                media,
                                wanted: wanted.clone(),
                            });
                        }
                    }
                    Ok(Incoming::Rtcp(data)) => s.on_rtcp(&data, Instant::now()),
                    Err(e) => break Some(e),
                }
            };
            log_closed(reason);
            s.close();
        };
        self.tasks.spawn(task.instrument(span));
        Ok(answer)
    }

    pub fn session(&self, id: &str) -> Option<SessionInfo> {
        self.sessions.read().get(id).cloned()
    }

    pub fn close_session(&self, id: &str) -> bool {
        self.session(id).map(|s| s.token.cancel()).is_some()
    }

    /// 세션 목록. 방을 지정하면 그 방만 돌려준다.
    pub fn sessions(&self, room: Option<&str>) -> Vec<SessionSummary> {
        let mut out: Vec<_> = self
            .sessions
            .read()
            .iter()
            .filter(|(_, s)| room.is_none_or(|room| s.key.room == room))
            .map(|(id, s)| SessionSummary {
                id: id.clone(),
                role: s.role,
                room: s.key.room.clone(),
                stream: s.key.stream.clone(),
                user: s.user.clone(),
                age_secs: s.started.elapsed().as_secs(),
            })
            .collect();
        out.sort_by(|a, b| (&a.room, b.age_secs, &a.id).cmp(&(&b.room, a.age_secs, &b.id)));
        out
    }

    /// 방 안에서 이 사용자의 세션을 모두 끊고 개수를 돌려준다.
    pub fn close_user(&self, room: &str, user: &str) -> usize {
        let sessions = self.sessions.read();
        let matching = sessions
            .values()
            .filter(|s| s.key.room == room && s.user.as_deref() == Some(user));
        matching.map(|s| s.token.cancel()).count()
    }

    pub fn streams(&self, room: &str) -> Vec<StreamInfo> {
        let mut out: Vec<StreamInfo> = self
            .sources
            .read()
            .values()
            .filter(|s| s.key.room == room)
            .map(|s| StreamInfo {
                room: s.key.room.clone(),
                stream: s.key.stream.clone(),
                subscribers: s.subscriber_count(),
                tracks: s
                    .tracks
                    .iter()
                    .map(|t| TrackInfo {
                        codec: t.params.codec.name(),
                        layers: (0..t.rids.len().max(1))
                            .map(|i| LayerInfo {
                                rid: t.rids.get(i).cloned(),
                                bitrate_bps: t.bitrate(i as u8),
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();
        out.sort_by(|a, b| a.stream.cmp(&b.stream));
        out
    }

    /// 모든 세션에 종료를 알리고, 상대가 재접속할 수 있게 깨끗이 끊는다.
    pub async fn shutdown(&self) {
        self.shutdown.cancel();
        self.tasks.close();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.tasks.wait()).await;
    }

    fn prepare(&self, offer: &Offer, inbox: usize) -> Result<Pending, SfuError> {
        if self.shutdown.is_cancelled() || self.sessions.read().len() >= self.config.max_sessions {
            return Err(SfuError::Busy);
        }
        let (tx, rx) = mpsc::channel(inbox);
        let ice_ufrag = random_token(8);
        let ice_pwd = random_token(24);
        let sink = self.mux.sink();
        let dtls = DtlsServer::new(&self.identity, offer.fingerprint.clone(), sink.clone())?;
        let transport = Transport::new(
            ice_pwd.clone(),
            PeerIce {
                username: format!("{}:{ice_ufrag}", offer.ice_ufrag),
                password: offer.ice_pwd.clone(),
            },
            self.mux.register(&ice_ufrag, tx),
            sink,
            dtls,
            Duration::from_secs(self.config.ice_timeout),
            Instant::now(),
        );
        Ok(Pending {
            transport,
            inbox: rx,
            ice_ufrag,
            ice_pwd,
        })
    }

    fn answer(
        &self,
        offer: &Offer,
        media: &[Media],
        send: Option<&[SendIds]>,
        session: &Pending,
        info: SessionInfo,
    ) -> Answer {
        let sdp = sdp::answer(
            offer,
            media,
            send,
            &AnswerParams {
                ice_ufrag: &session.ice_ufrag,
                ice_pwd: &session.ice_pwd,
                fingerprint: &self.identity.fingerprint,
                candidates: &self.candidates,
                max_video_kbps: self.config.max_video_kbps,
            },
        );
        // ID는 세션을 지울 수 있는 권한이므로 추측할 수 없어야 한다.
        let session_id = random_token(32);
        let etag = info.etag.clone();
        self.sessions.write().insert(session_id.clone(), info);
        Answer {
            session_id,
            etag,
            sdp,
        }
    }

    fn track_session(self: &Arc<Self>, answer: &Answer, role: Role) -> SessionGuard {
        let guard = SessionGuard {
            sfu: self.clone(),
            id: answer.session_id.clone(),
            role,
        };
        guard.gauge().fetch_add(1, Relaxed);
        guard
    }
}

struct Pending {
    transport: Transport,
    inbox: mpsc::Receiver<Datagram>,
    ice_ufrag: String,
    ice_pwd: String,
}

impl Pending {
    fn info(
        &self,
        role: Role,
        key: &StreamKey,
        user: Option<String>,
        token: &CancellationToken,
    ) -> SessionInfo {
        SessionInfo {
            role,
            key: key.clone(),
            user,
            started: Instant::now(),
            etag: format!("\"{}\"", self.ice_ufrag),
            token: token.clone(),
        }
    }
}

/// 태스크가 어떤 식으로 끝나든(패닉 포함) 레지스트리에서 빠지게 한다.
struct SessionGuard {
    sfu: Arc<Sfu>,
    id: String,
    role: Role,
}

impl SessionGuard {
    fn gauge(&self) -> &AtomicI64 {
        match self.role {
            Role::Publisher => &self.sfu.metrics.publishers,
            Role::Subscriber => &self.sfu.metrics.subscribers,
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.gauge().fetch_sub(1, Relaxed);
        self.sfu.sessions.write().remove(&self.id);
    }
}

struct SourceGuard {
    sfu: Arc<Sfu>,
    source: Arc<Source>,
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        self.sfu.sources.write().remove(&self.source.key);
        self.source.token.cancel();
    }
}

fn validate(key: &StreamKey) -> Result<(), SfuError> {
    let ok = |s: &str| {
        (1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if ok(&key.room) && ok(&key.stream) {
        Ok(())
    } else {
        Err(SfuError::BadName)
    }
}

fn log_closed(reason: Option<Closed>) {
    match reason {
        Some(reason) => info!(%reason, "session closed"),
        None => info!("session closed by server"),
    }
}
