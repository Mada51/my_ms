//! 게시 중인 스트림 하나. 퍼블리셔 액터가 쓰고 구독자 액터가 읽는 공유 상태다.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::media::bwe::LayerRate;
use crate::media::forward::{ClockMapping, MediaPacket};
use crate::metrics::{Metrics, add};
use crate::proto::codec::MediaKind;
use crate::proto::sdp::{CodecParams, MAX_LAYERS};

/// 이 시간 동안 패킷이 없으면 퍼블리셔가 그 레이어를 멈춘 것으로 본다.
const LAYER_IDLE: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamKey {
    pub room: String,
    pub stream: String,
}

#[derive(Default)]
pub struct Layer {
    bps: AtomicU32,
    /// `Source::created` 기준 밀리초 + 1. 0은 아직 받은 적 없음.
    last_packet: AtomicU64,
    clock: Mutex<Option<ClockMapping>>,
}

pub struct Track {
    pub params: CodecParams,
    pub rids: Vec<String>,
    layers: [Layer; MAX_LAYERS],
}

impl Track {
    pub fn new(params: CodecParams, rids: Vec<String>) -> Self {
        Track {
            params,
            rids,
            layers: Default::default(),
        }
    }

    pub fn kind(&self) -> MediaKind {
        self.params.codec.kind()
    }

    pub fn clock(&self, layer: u8) -> Option<ClockMapping> {
        *self.layers[layer as usize].clock.lock()
    }

    pub fn set_clock(&self, layer: u8, clock: ClockMapping) {
        *self.layers[layer as usize].clock.lock() = Some(clock);
    }

    pub fn set_bitrate(&self, layer: u8, bps: u32) {
        self.layers[layer as usize].bps.store(bps, Relaxed);
    }

    pub fn bitrate(&self, layer: u8) -> u32 {
        self.layers[layer as usize].bps.load(Relaxed)
    }
}

/// 퍼블리셔가 보는 구독자.
pub struct Subscription {
    pub media: mpsc::Sender<Arc<MediaPacket>>,
    /// 지금 필요한 비디오 레이어 비트마스크.
    pub wanted: Arc<AtomicU8>,
}

pub struct Source {
    pub key: StreamKey,
    pub tracks: Vec<Track>,
    /// 퍼블리셔가 끝나면 취소되고, 구독자 세션도 함께 끝난다.
    pub token: CancellationToken,
    keyframe_requests: mpsc::Sender<u8>,
    created: Instant,
    subscribers: RwLock<Vec<Subscription>>,
}

impl Source {
    pub fn new(
        key: StreamKey,
        tracks: Vec<Track>,
        token: CancellationToken,
        keyframe_requests: mpsc::Sender<u8>,
    ) -> Self {
        Source {
            key,
            tracks,
            token,
            keyframe_requests,
            created: Instant::now(),
            subscribers: RwLock::default(),
        }
    }

    pub fn track(&self, kind: MediaKind) -> Option<&Track> {
        self.tracks.iter().find(|t| t.kind() == kind)
    }

    pub fn subscribe(&self, subscription: Subscription) {
        self.subscribers.write().push(subscription);
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers
            .read()
            .iter()
            .filter(|s| !s.media.is_closed())
            .count()
    }

    /// 끝난 구독자를 정리한다. 퍼블리셔가 주기적으로 부른다.
    pub fn prune(&self) {
        if self.subscribers.read().iter().any(|s| s.media.is_closed()) {
            self.subscribers.write().retain(|s| !s.media.is_closed());
        }
    }

    pub fn publish(&self, packet: MediaPacket, metrics: &Metrics) {
        let kind = packet.codec.kind();
        if let Some(track) = self.track(kind) {
            let now = packet.received.duration_since(self.created).as_millis() as u64 + 1;
            track.layers[packet.layer as usize]
                .last_packet
                .store(now, Relaxed);
        }
        let bit = 1u8 << packet.layer;
        let packet = Arc::new(packet);
        for s in self.subscribers.read().iter() {
            if kind == MediaKind::Video && s.wanted.load(Relaxed) & bit == 0 {
                continue;
            }
            if let Err(mpsc::error::TrySendError::Full(_)) = s.media.try_send(packet.clone()) {
                add(&metrics.egress_queue_dropped, 1);
            }
        }
    }

    /// 큐가 찼다면 이미 요청이 대기 중이라는 뜻이므로 버려도 된다.
    pub fn request_keyframe(&self, layer: u8) {
        let _ = self.keyframe_requests.try_send(layer);
    }

    /// 살아 있고 비트레이트가 측정된 비디오 레이어를 비트레이트 오름차순으로 돌려준다.
    pub fn active_layers(&self, now: Instant) -> Vec<LayerRate> {
        let Some(track) = self.track(MediaKind::Video) else {
            return Vec::new();
        };
        let now = now.duration_since(self.created).as_millis() as u64 + 1;
        let mut out: Vec<LayerRate> = track
            .layers
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                let last = l.last_packet.load(Relaxed);
                last != 0 && now.saturating_sub(last) < LAYER_IDLE.as_millis() as u64
            })
            .map(|(i, l)| LayerRate {
                layer: i as u8,
                bps: l.bps.load(Relaxed),
            })
            .collect();
        out.retain(|l| l.bps > 0);
        out.sort_by_key(|l| l.bps);
        out
    }
}
