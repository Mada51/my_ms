//! WHIP 세션: 미디어를 받아 복구하고 `Source`로 내보낸다.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tracing::info;

use super::source::Source;
use super::transport::Transport;
use crate::media::forward::{ClockMapping, MediaPacket};
use crate::media::nack::{Arrival, NackTracker};
use crate::metrics::{Metrics, add};
use crate::proto::codec::MediaKind;
use crate::proto::rtcp::{self, Packet, ReportBlock};
use crate::proto::rtp::{Extensions, Header, SeqUnwrapper};
use crate::proto::sdp::Media;
use crate::proto::twcc::Recorder;

/// 스트림 시작이나 여러 구독자의 동시 요청이 PLI 폭주로 이어지지 않게 한다.
const PLI_INTERVAL: Duration = Duration::from_millis(500);
const TWCC_INTERVAL: Duration = Duration::from_millis(50);
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// 미디어 2종 × 레이어 3개 × RTX. 그 밖의 SSRC는 받지 않는다.
const MAX_STREAMS: usize = 16;

struct Stream {
    ssrc: u32,
    media: usize,
    layer: u8,
    clock_rate: u32,
    unwrapper: SeqUnwrapper,
    nack: NackTracker,
    base_seq: Option<u64>,
    highest: u64,
    received: u64,
    prior: (u64, u64),
    jitter: f64,
    transit: Option<f64>,
    last_sr: Option<(u32, Instant)>,
    bytes: usize,
    bps: f64,
    keyframe_wanted: bool,
    last_pli: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Route {
    Media(usize),
    Rtx { media: usize, layer: u8 },
}

pub struct Publisher {
    transport: Transport,
    source: Arc<Source>,
    media: Vec<Media>,
    metrics: Arc<Metrics>,
    ssrc: u32,
    streams: Vec<Stream>,
    routes: HashMap<u32, Route>,
    twcc: Recorder,
    twcc_ssrc: u32,
    last_twcc: Instant,
    last_report: Instant,
    epoch: Instant,
}

impl Publisher {
    pub fn new(
        transport: Transport,
        source: Arc<Source>,
        media: Vec<Media>,
        metrics: Arc<Metrics>,
        now: Instant,
    ) -> Self {
        Publisher {
            transport,
            source,
            media,
            metrics,
            ssrc: crate::proto::random_u32(),
            streams: Vec::new(),
            routes: HashMap::new(),
            twcc: Recorder::new(now),
            twcc_ssrc: 0,
            last_twcc: now,
            last_report: now,
            epoch: now,
        }
    }

    pub fn transport(&mut self) -> &mut Transport {
        &mut self.transport
    }

    pub fn on_rtp(&mut self, data: Vec<u8>, now: Instant) {
        let Some(header) = Header::parse(&data) else {
            return;
        };
        // 확장 ID는 BUNDLE 전체에서 같은 의미여야 하므로(RFC 8843) 합쳐서 해석한다.
        let media = self.media.iter().position(|m| {
            m.payload_type == header.payload_type || m.rtx_payload_type == Some(header.payload_type)
        });
        let Some(media) = media else {
            return;
        };
        let ext = header.extensions(&data, &self.media[media].ext);
        if self.media[media].twcc
            && let Some(seq) = ext.twcc
        {
            self.twcc.record(seq, now);
            self.twcc_ssrc = header.ssrc;
        }
        let route = match self.routes.get(&header.ssrc) {
            Some(route) => *route,
            None => match self.learn_route(media, &header, &ext) {
                Some(route) => route,
                None => return,
            },
        };
        let (audio_level, orientation) = (ext.audio_level, ext.orientation);
        let size = data.len();
        let payload = Bytes::from(data).slice(header.payload.clone());

        let (index, sequence, payload) = match route {
            Route::Media(index) => (index, header.sequence, payload),
            Route::Rtx { media, layer } => {
                // 앞의 2바이트는 원본 시퀀스. 그보다 짧으면 대역폭 탐색용 패딩이다.
                let index = self
                    .streams
                    .iter()
                    .position(|s| s.media == media && s.layer == layer);
                let (Some(index), true) = (index, payload.len() > 2) else {
                    return;
                };
                let original = u16::from_be_bytes([payload[0], payload[1]]);
                (index, original, payload.slice(2..))
            }
        };

        let stream = &mut self.streams[index];
        let seq = stream.unwrapper.unwrap(sequence);
        stream.bytes += size;
        if stream.nack.on_packet(seq, now) == Arrival::Duplicate {
            return;
        }
        stream.on_received(seq, header.timestamp, now, self.epoch);

        let codec = self.media[stream.media].params.codec;
        let keyframe = codec.starts_keyframe(&payload);
        if keyframe {
            stream.keyframe_wanted = false;
        }
        self.source.publish(
            MediaPacket {
                codec,
                layer: stream.layer,
                seq,
                timestamp: header.timestamp,
                marker: header.marker,
                keyframe,
                payload,
                audio_level,
                orientation,
                received: now,
            },
            &self.metrics,
        );
    }

    /// 처음 보는 SSRC가 어느 트랙·레이어인지 알아낸다.
    fn learn_route(&mut self, media: usize, header: &Header, ext: &Extensions) -> Option<Route> {
        if self.routes.len() >= MAX_STREAMS {
            return None;
        }
        let m = &self.media[media];
        if ext.mid.is_some_and(|mid| mid != m.mid) {
            return None;
        }
        let is_rtx = m.rtx_payload_type == Some(header.payload_type);
        let layer_of = |rid: &str| m.layers.iter().position(|l| l == rid);
        let layer = if m.layers.is_empty() {
            0
        } else if is_rtx {
            layer_of(ext.repaired_rid?)?
        } else {
            layer_of(ext.rid?)?
        };
        let layer = layer as u8;
        let route = if is_rtx {
            Route::Rtx { media, layer }
        } else {
            // 같은 레이어가 새 SSRC로 다시 시작하면 시퀀스 공간이 이어지지 않아 받을 수 없다.
            if self
                .streams
                .iter()
                .any(|s| s.media == media && s.layer == layer)
            {
                return None;
            }
            self.streams.push(Stream::new(
                header.ssrc,
                media,
                layer,
                m.params.codec.clock_rate(),
            ));
            info!(
                codec = m.params.codec.name(),
                rid = m.layers.get(layer as usize).map_or("-", |r| r),
                ssrc = header.ssrc,
                "receiving"
            );
            Route::Media(self.streams.len() - 1)
        };
        self.routes.insert(header.ssrc, route);
        Some(route)
    }

    pub fn on_rtcp(&mut self, data: &[u8], now: Instant) {
        for packet in rtcp::parse(data) {
            if let Packet::SenderReport { ssrc, ntp, rtp } = packet
                && let Some(stream) = self.streams.iter_mut().find(|s| s.ssrc == ssrc)
            {
                stream.last_sr = Some(((ntp >> 16) as u32, now));
                let kind = self.media[stream.media].kind();
                if let Some(track) = self.source.track(kind) {
                    track.set_clock(
                        stream.layer,
                        ClockMapping {
                            ntp,
                            rtp,
                            received: now,
                        },
                    );
                }
            }
        }
    }

    pub fn on_keyframe_request(&mut self, layer: u8) {
        for s in &mut self.streams {
            if self.media[s.media].kind() == MediaKind::Video && s.layer == layer {
                s.keyframe_wanted = true;
            }
        }
    }

    pub fn tick(&mut self, now: Instant) {
        let mut out = Vec::new();
        if now - self.last_twcc >= TWCC_INTERVAL {
            self.last_twcc = now;
            for fci in self.twcc.build() {
                out.clear();
                rtcp::write_transport_feedback(&mut out, self.ssrc, self.twcc_ssrc, &fci);
                self.transport.send_rtcp(&mut out);
            }
        }

        out.clear();
        for s in &mut self.streams {
            let media = &self.media[s.media];
            let lost = s.nack.poll(now);
            if media.nack && !lost.is_empty() {
                add(&self.metrics.nack_requested, lost.len() as u64);
                rtcp::write_nack(&mut out, self.ssrc, s.ssrc, &lost);
            }
            if media.kind() == MediaKind::Video {
                s.keyframe_wanted |= s.nack.take_needs_keyframe();
                if s.keyframe_wanted && s.last_pli.is_none_or(|t| now - t >= PLI_INTERVAL) {
                    s.last_pli = Some(now);
                    add(&self.metrics.keyframe_requests, 1);
                    rtcp::write_pli(&mut out, self.ssrc, s.ssrc);
                }
            }
        }
        self.transport.send_rtcp(&mut out);

        let elapsed = now - self.last_report;
        if elapsed >= REPORT_INTERVAL {
            self.last_report = now;
            self.source.prune();
            let reports: Vec<ReportBlock> =
                self.streams.iter_mut().map(|s| s.report(now)).collect();
            for s in &mut self.streams {
                s.update_bitrate(elapsed);
                if let Some(track) = self.source.track(self.media[s.media].kind()) {
                    track.set_bitrate(s.layer, s.bps as u32);
                }
            }
            out.clear();
            rtcp::write_receiver_report(&mut out, self.ssrc, &reports);
            rtcp::write_cname(&mut out, self.ssrc, crate::proto::sdp::CNAME);
            self.transport.send_rtcp(&mut out);
        }
    }

    pub fn close(&mut self) {
        let mut out = Vec::new();
        rtcp::write_receiver_report(&mut out, self.ssrc, &[]);
        rtcp::write_bye(&mut out, self.ssrc);
        self.transport.send_rtcp(&mut out);
        self.transport.close();
    }
}

impl Stream {
    fn new(ssrc: u32, media: usize, layer: u8, clock_rate: u32) -> Self {
        Stream {
            ssrc,
            media,
            layer,
            clock_rate,
            unwrapper: SeqUnwrapper::default(),
            nack: NackTracker::default(),
            base_seq: None,
            highest: 0,
            received: 0,
            prior: (0, 0),
            jitter: 0.0,
            transit: None,
            last_sr: None,
            bytes: 0,
            bps: 0.0,
            keyframe_wanted: false,
            last_pli: None,
        }
    }

    fn on_received(&mut self, seq: u64, timestamp: u32, now: Instant, epoch: Instant) {
        self.base_seq.get_or_insert(seq);
        self.received += 1;
        if seq <= self.highest {
            return;
        }
        self.highest = seq;
        // RFC 3550 6.4.1 의 도착 간격 지터.
        let arrival = (now - epoch).as_secs_f64() * self.clock_rate as f64;
        let transit = arrival - timestamp as f64;
        if let Some(previous) = self.transit.replace(transit) {
            let d = (transit - previous).abs();
            // 타임스탬프 순환이나 시계 재설정으로 생긴 값은 무시한다.
            if d < 10.0 * self.clock_rate as f64 {
                self.jitter += (d - self.jitter) / 16.0;
            }
        }
    }

    fn report(&mut self, now: Instant) -> ReportBlock {
        let base = self.base_seq.unwrap_or(self.highest);
        let expected = self.highest - base.min(self.highest) + 1;
        let (expected_delta, received_delta) =
            (expected - self.prior.0, self.received - self.prior.1);
        self.prior = (expected, self.received);
        let lost = expected_delta.saturating_sub(received_delta);
        let (last_sr, delay) = self.last_sr.map_or((0, 0), |(lsr, at)| {
            (lsr, ((now - at).as_secs_f64() * 65536.0) as u32)
        });
        ReportBlock {
            ssrc: self.ssrc,
            fraction_lost: (lost * 256)
                .checked_div(expected_delta)
                .unwrap_or(0)
                .min(255) as u8,
            cumulative_lost: expected.saturating_sub(self.received) as u32,
            // SeqUnwrapper는 1<<16에서 시작하므로 순환 횟수를 되돌린다.
            highest_seq: (self.highest - (1 << 16).min(self.highest)) as u32,
            jitter: self.jitter as u32,
            last_sr,
            delay_since_last_sr: delay,
        }
    }

    fn update_bitrate(&mut self, elapsed: Duration) {
        let sample = self.bytes as f64 * 8.0 / elapsed.as_secs_f64();
        self.bytes = 0;
        self.bps = if self.bps == 0.0 {
            sample
        } else {
            0.6 * self.bps + 0.4 * sample
        };
    }
}
