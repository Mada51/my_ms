//! 소스 패킷을 구독자별 연속 스트림으로 이어 붙인다.
//!
//! 구독자는 항상 SSRC 하나만 본다. 레이어가 바뀌면 키프레임 경계에서 갈아타고,
//! 시퀀스·타임스탬프·VP8 picture ID가 끊기지 않도록 오프셋을 다시 잡는다.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::proto::codec::{Codec, Vp8Descriptor, Vp8Ids};

/// 퍼블리셔가 복호화한 패킷. 모든 구독자가 페이로드를 공유한다.
#[derive(Debug, Clone)]
pub struct MediaPacket {
    pub codec: Codec,
    pub layer: u8,
    pub seq: u64,
    pub timestamp: u32,
    pub marker: bool,
    pub keyframe: bool,
    pub payload: Bytes,
    pub audio_level: Option<u8>,
    pub orientation: Option<u8>,
    pub received: Instant,
}

/// 퍼블리셔 SR이 알려 준 NTP ↔ RTP 대응.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClockMapping {
    pub ntp: u64,
    pub rtp: u32,
    pub received: Instant,
}

impl ClockMapping {
    /// 같은 순간을 가리키는 `other` 시계의 RTP 타임스탬프.
    fn translate(&self, timestamp: u32, other: &ClockMapping, rate: u32) -> u32 {
        let ntp_delta = self.ntp.wrapping_sub(other.ntp) as i64;
        let ticks = (ntp_delta as f64 / 2f64.powi(32) * rate as f64).round() as i64;
        let since_sr = timestamp.wrapping_sub(self.rtp);
        other.rtp.wrapping_add(ticks as u32).wrapping_add(since_sr)
    }

    /// `now`에 해당하는 (NTP, RTP).
    pub fn at(&self, now: Instant, rate: u32) -> (u64, u32) {
        let elapsed = now.saturating_duration_since(self.received).as_secs_f64();
        (
            self.ntp.wrapping_add((elapsed * 2f64.powi(32)) as u64),
            self.rtp.wrapping_add((elapsed * rate as f64) as u32),
        )
    }
}

/// 원본을 어떻게 고쳐 보낼지. 원본과 함께 보관하면 재전송 때 같은 패킷을 다시 만들 수 있다.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rewrite {
    pub sequence: u16,
    pub timestamp: u32,
    pub vp8: Option<Vp8Ids>,
}

#[derive(Default)]
struct Offsets {
    /// 이 레이어에서 처음 보낸 입력 시퀀스. 그보다 앞선 패킷은 버린다.
    first_in: u64,
    first_out: u64,
    timestamp: u32,
    vp8: Vp8Ids,
}

struct Last {
    seq: u64,
    timestamp: u32,
    received: Instant,
    vp8: Option<Vp8Ids>,
}

pub struct Forwarder {
    clock_rate: u32,
    current: Option<u8>,
    target: u8,
    offsets: Offsets,
    last: Option<Last>,
}

impl Forwarder {
    pub fn new(clock_rate: u32) -> Self {
        Forwarder {
            clock_rate,
            current: None,
            target: 0,
            offsets: Offsets::default(),
            last: None,
        }
    }

    pub fn current(&self) -> Option<u8> {
        self.current
    }

    pub fn target(&self) -> u8 {
        self.target
    }

    pub fn set_target(&mut self, layer: u8) {
        self.target = layer;
    }

    /// 목표 레이어의 키프레임을 기다리는 중인가.
    pub fn waiting(&self) -> bool {
        self.current != Some(self.target)
    }

    /// 퍼블리셔가 불필요한 레이어를 큐에 넣지 않도록 알려 주는 비트마스크.
    pub fn wanted_layers(&self) -> u8 {
        1 << self.target | self.current.map_or(0, |c| 1 << c)
    }

    /// 소스 타임스탬프를 이 구독자의 타임스탬프로 바꾸는 오프셋.
    pub fn timestamp_offset(&self) -> u32 {
        self.offsets.timestamp
    }

    /// 보내야 하면 재작성 정보를, 버려야 하면 None을 돌려준다.
    pub fn forward(
        &mut self,
        pkt: &MediaPacket,
        clock: impl Fn(u8) -> Option<ClockMapping>,
    ) -> Option<Rewrite> {
        let vp8 = (pkt.codec == Codec::Vp8)
            .then(|| Vp8Descriptor::parse(&pkt.payload))
            .flatten()
            .map(|d| d.ids);
        if pkt.layer == self.target && self.waiting() && pkt.keyframe {
            self.switch_to(pkt, vp8, clock);
        }
        if self.current != Some(pkt.layer) || pkt.seq < self.offsets.first_in {
            return None;
        }

        let seq = self.offsets.first_out + (pkt.seq - self.offsets.first_in);
        let timestamp = pkt.timestamp.wrapping_add(self.offsets.timestamp);
        let vp8 = vp8.map(|ids| Vp8Ids {
            picture_id: ids.picture_id.wrapping_add(self.offsets.vp8.picture_id) & 0x7fff,
            tl0_pic_idx: ids.tl0_pic_idx.wrapping_add(self.offsets.vp8.tl0_pic_idx),
            key_idx: ids.key_idx.wrapping_add(self.offsets.vp8.key_idx) & 0x1f,
        });
        if self.last.as_ref().is_none_or(|l| seq > l.seq) {
            self.last = Some(Last {
                seq,
                timestamp,
                received: pkt.received,
                vp8,
            });
        }
        Some(Rewrite {
            sequence: seq as u16,
            timestamp,
            vp8,
        })
    }

    fn switch_to(
        &mut self,
        pkt: &MediaPacket,
        vp8: Option<Vp8Ids>,
        clock: impl Fn(u8) -> Option<ClockMapping>,
    ) {
        let previous = self.current.replace(pkt.layer);
        let (Some(last), Some(previous)) = (&self.last, previous) else {
            self.offsets = Offsets {
                first_in: pkt.seq,
                first_out: pkt.seq,
                ..Default::default()
            };
            return;
        };

        // 두 레이어의 SR이 있으면 같은 캡처 시각에 맞추고, 없으면 도착 간격으로 추정한다.
        let elapsed = pkt.received.saturating_duration_since(last.received);
        let by_arrival = last
            .timestamp
            .wrapping_add((elapsed.as_secs_f64() * self.clock_rate as f64) as u32);
        let by_clock = clock(pkt.layer).zip(clock(previous)).map(|(to, from)| {
            to.translate(pkt.timestamp, &from, self.clock_rate)
                .wrapping_add(self.offsets.timestamp)
        });
        let plausible = |ts: &u32| {
            let error = ts.wrapping_sub(by_arrival) as i32;
            error.unsigned_abs() < 2 * self.clock_rate
        };
        let mut timestamp = by_clock.filter(plausible).unwrap_or(by_arrival);
        // 새 프레임은 반드시 직전 프레임보다 뒤여야 디코더가 버리지 않는다.
        if (timestamp.wrapping_sub(last.timestamp) as i32) <= 0 {
            let ms = Duration::from_millis(10);
            timestamp = last
                .timestamp
                .wrapping_add((ms.as_secs_f64() * self.clock_rate as f64) as u32);
        }

        let vp8 = match (vp8, last.vp8) {
            (Some(new), Some(old)) => Vp8Ids {
                picture_id: old.picture_id.wrapping_add(1).wrapping_sub(new.picture_id) & 0x7fff,
                tl0_pic_idx: old
                    .tl0_pic_idx
                    .wrapping_add(1)
                    .wrapping_sub(new.tl0_pic_idx),
                key_idx: old.key_idx.wrapping_add(1).wrapping_sub(new.key_idx) & 0x1f,
            },
            _ => Vp8Ids::default(),
        };
        self.offsets = Offsets {
            first_in: pkt.seq,
            first_out: last.seq + 1,
            timestamp: timestamp.wrapping_sub(pkt.timestamp),
            vp8,
        };
    }
}

pub struct Cached {
    pub packet: Arc<MediaPacket>,
    pub rewrite: Rewrite,
    pub twcc: u16,
    pub last_sent: Instant,
}

/// 재전송용 링 버퍼. 페이로드는 공유하므로 구독자당 비용은 메타데이터뿐이다.
pub struct RetransmitCache {
    slots: Vec<Option<Cached>>,
}

impl RetransmitCache {
    /// `capacity`는 시퀀스 순환과 어긋나지 않도록 2의 거듭제곱이어야 한다.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity.is_power_of_two());
        RetransmitCache {
            slots: std::iter::repeat_with(|| None).take(capacity).collect(),
        }
    }

    pub fn insert(&mut self, cached: Cached) {
        let at = cached.rewrite.sequence as usize & (self.slots.len() - 1);
        self.slots[at] = Some(cached);
    }

    /// 레이어가 바뀌면 이전 레이어의 프레임은 새 키프레임으로 대체된다. 그것을 재전송하면
    /// 가뜩이나 막힌 링크에서 키프레임을 밀어내므로 비운다.
    pub fn clear(&mut self) {
        self.slots.fill_with(|| None);
    }

    pub fn get(&mut self, sequence: u16) -> Option<&mut Cached> {
        let at = sequence as usize & (self.slots.len() - 1);
        self.slots[at]
            .as_mut()
            .filter(|c| c.rewrite.sequence == sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vp8(layer: u8, seq: u64, timestamp: u32, key: bool, pid: u16, at: Instant) -> MediaPacket {
        let pid = (pid | 0x8000).to_be_bytes();
        MediaPacket {
            codec: Codec::Vp8,
            layer,
            seq,
            timestamp,
            marker: true,
            keyframe: key,
            payload: Bytes::copy_from_slice(&[0x90, 0x80, pid[0], pid[1], !key as u8]),
            audio_level: None,
            orientation: None,
            received: at,
        }
    }

    #[test]
    fn starts_at_keyframe_and_preserves_gaps() {
        let mut f = Forwarder::new(90_000);
        let now = Instant::now();
        let none = |_| None;
        assert!(f.forward(&vp8(0, 10, 0, false, 1, now), none).is_none());
        let first = f.forward(&vp8(0, 11, 3000, true, 2, now), none).unwrap();
        // 12는 손실: 구독자도 구멍을 봐야 NACK을 보낼 수 있다.
        let next = f.forward(&vp8(0, 13, 6000, false, 4, now), none).unwrap();
        assert_eq!(next.sequence, first.sequence + 2);
        let late = f.forward(&vp8(0, 12, 6000, false, 3, now), none).unwrap();
        assert_eq!(late.sequence, first.sequence + 1);
        assert!(f.forward(&vp8(0, 10, 0, false, 1, now), none).is_none());
    }

    #[test]
    fn layer_switch_is_seamless() {
        let mut f = Forwarder::new(90_000);
        let now = Instant::now();
        // 레이어 1의 RTP 시계는 레이어 0보다 1_000_000 앞서 있다.
        let clock = |layer: u8| {
            Some(ClockMapping {
                ntp: 100 << 32,
                rtp: 50_000 + 1_000_000 * layer as u32,
                received: now,
            })
        };
        let a = f
            .forward(&vp8(0, 100, 90_000, true, 0x7fff, now), clock)
            .unwrap();
        f.set_target(1);
        assert_eq!(f.wanted_layers(), 0b11);
        // 키프레임이 올 때까지는 이전 레이어를 계속 보낸다.
        assert!(
            f.forward(&vp8(1, 7000, 1_093_000, false, 5, now), clock)
                .is_none()
        );
        let b = f
            .forward(&vp8(0, 101, 93_000, false, 0, now), clock)
            .unwrap();
        let c = f
            .forward(&vp8(1, 7001, 1_096_000, true, 6, now), clock)
            .unwrap();
        assert_eq!([b.sequence, c.sequence], [a.sequence + 1, a.sequence + 2]);
        assert_eq!(
            [a.timestamp, b.timestamp, c.timestamp],
            [90_000, 93_000, 96_000]
        );
        assert_eq!([a, b, c].map(|r| r.vp8.unwrap().picture_id), [0x7fff, 0, 1]);
        assert_eq!(f.wanted_layers(), 0b10);
        // 이전 레이어의 지각 패킷과 전환점 이전 패킷은 섞이지 않는다.
        for stale in [
            vp8(0, 102, 96_000, false, 1, now),
            vp8(1, 7000, 0, false, 5, now),
        ] {
            assert!(f.forward(&stale, clock).is_none());
        }
    }

    #[test]
    fn timestamp_always_advances_without_clock() {
        let mut f = Forwarder::new(90_000);
        let now = Instant::now();
        let a = f.forward(&vp8(0, 1, 500, true, 1, now), |_| None).unwrap();
        f.set_target(1);
        let b = f
            .forward(&vp8(1, 1, 4_000_000_000, true, 1, now), |_| None)
            .unwrap();
        assert!((b.timestamp.wrapping_sub(a.timestamp) as i32) > 0);
    }

    #[test]
    fn cache_ignores_overwritten_sequences() {
        let mut cache = RetransmitCache::new(4);
        let now = Instant::now();
        let packet = Arc::new(vp8(0, 1, 1, true, 1, now));
        for sequence in [65534u16, 65535, 0, 1, 2] {
            cache.insert(Cached {
                packet: packet.clone(),
                rewrite: Rewrite {
                    sequence,
                    timestamp: 0,
                    vp8: None,
                },
                twcc: 0,
                last_sent: now,
            });
        }
        assert!(cache.get(65534).is_none());
        assert!(cache.get(65535).is_some() && cache.get(2).is_some());
        cache.clear();
        assert!(cache.get(2).is_none());
    }
}
