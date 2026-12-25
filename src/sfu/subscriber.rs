//! WHEP 세션: `Source`의 패킷을 구독자에 맞게 고쳐 보낸다.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

use tracing::{debug, info};

use super::source::Source;
use super::transport::Transport;
use crate::media::bwe::{BandwidthEstimator, LayerSelector};
use crate::media::forward::{Cached, Forwarder, MediaPacket, RetransmitCache, Rewrite};
use crate::metrics::{Metrics, add};
use crate::proto::codec::{Codec, MediaKind, Vp8Descriptor};
use crate::proto::rtcp::{self, Packet};
use crate::proto::rtp;
use crate::proto::sdp::{CNAME, Media, SendIds};

const INITIAL_BPS: u32 = 1_000_000;
const SELECT_INTERVAL: Duration = Duration::from_millis(200);
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
const KEYFRAME_RETRY: Duration = Duration::from_secs(1);
/// 요청 하나가 끌어낼 수 있는 재전송 양을 묶어 증폭을 막는다.
const MAX_RESEND_PER_NACK: usize = 128;

struct SendTrack {
    media: Media,
    ids: SendIds,
    forwarder: Forwarder,
    cache: RetransmitCache,
    rtx_seq: u16,
    packets: u32,
    octets: u32,
}

pub struct Subscriber {
    transport: Transport,
    source: Arc<Source>,
    tracks: Vec<SendTrack>,
    wanted: Arc<AtomicU8>,
    metrics: Arc<Metrics>,
    bwe: BandwidthEstimator,
    selector: LayerSelector,
    twcc_seq: u16,
    /// 보낸 SR의 (LSR 값, 시각). 수신 보고와 맞춰 RTT를 구한다.
    sent_reports: VecDeque<(u32, Instant)>,
    rtt: Duration,
    last_select: Instant,
    last_report: Instant,
    last_keyframe_request: Option<Instant>,
    scratch: Vec<u8>,
}

impl Subscriber {
    pub fn new(
        transport: Transport,
        source: Arc<Source>,
        media: Vec<Media>,
        ids: Vec<SendIds>,
        wanted: Arc<AtomicU8>,
        metrics: Arc<Metrics>,
        now: Instant,
    ) -> Self {
        let tracks = media
            .into_iter()
            .zip(ids)
            .map(|(media, ids)| SendTrack {
                forwarder: Forwarder::new(media.params.codec.clock_rate()),
                cache: RetransmitCache::new(match media.kind() {
                    MediaKind::Audio => 128,
                    MediaKind::Video => 1024,
                }),
                media,
                ids,
                rtx_seq: crate::proto::random_u32() as u16,
                packets: 0,
                octets: 0,
            })
            .collect();
        let mut subscriber = Subscriber {
            transport,
            source,
            tracks,
            wanted,
            metrics,
            bwe: BandwidthEstimator::new(INITIAL_BPS, now),
            selector: LayerSelector::new(now),
            twcc_seq: 0,
            sent_reports: VecDeque::new(),
            rtt: Duration::from_millis(50),
            last_select: now,
            last_report: now,
            last_keyframe_request: None,
            scratch: Vec::with_capacity(1600),
        };
        subscriber.select_layer(now);
        subscriber
    }

    pub fn transport(&mut self) -> &mut Transport {
        &mut self.transport
    }

    pub fn on_connected(&mut self, now: Instant) {
        self.select_layer(now);
        self.request_keyframe_if_waiting(now);
    }

    pub fn on_media(&mut self, packet: Arc<MediaPacket>, now: Instant) {
        let kind = packet.codec.kind();
        let Some(index) = self.tracks.iter().position(|t| t.media.kind() == kind) else {
            return;
        };
        let source = &self.source;
        let track = &mut self.tracks[index];
        let before = track.forwarder.current();
        let rewrite = track.forwarder.forward(&packet, |layer| {
            source.track(kind).and_then(|t| t.clock(layer))
        });
        let Some(rewrite) = rewrite else {
            return;
        };
        let after = track.forwarder.current();
        if kind == MediaKind::Video && before != after {
            self.wanted.store(track.forwarder.wanted_layers(), Relaxed);
            if before.is_some() {
                track.cache.clear();
                add(&self.metrics.layer_switches, 1);
            }
            info!(from = ?before, to = ?after, estimate = self.bwe.estimate_bps(), "layer");
        }
        track.packets = track.packets.wrapping_add(1);
        track.octets = track.octets.wrapping_add(packet.payload.len() as u32);
        let twcc = self.next_twcc(index);
        self.send(index, &packet, &rewrite, twcc, None);
        self.record_sent(index, twcc, now);
        if self.tracks[index].media.nack {
            self.tracks[index].cache.insert(Cached {
                packet,
                rewrite,
                twcc,
                last_sent: now,
            });
        }
    }

    /// transport-cc를 쓰는 트랙에서만 번호를 소비한다. 빈 번호는 상대에게 손실로 보인다.
    fn next_twcc(&mut self, index: usize) -> u16 {
        if self.tracks[index].media.twcc {
            self.twcc_seq = self.twcc_seq.wrapping_add(1);
        }
        self.twcc_seq
    }

    fn record_sent(&mut self, index: usize, twcc: u16, now: Instant) {
        if self.tracks[index].media.twcc {
            // `send` 뒤의 버퍼는 암호화 태그까지 포함한 실제 전송 크기다.
            self.bwe.on_sent(twcc, self.scratch.len(), now);
        }
    }

    /// `rtx`가 있으면 그 시퀀스로 RTX 포맷(RFC 4588)을 만든다.
    fn send(
        &mut self,
        index: usize,
        packet: &MediaPacket,
        rewrite: &Rewrite,
        twcc: u16,
        rtx: Option<(u8, u16)>,
    ) {
        let track = &self.tracks[index];
        let ext = &track.media.ext;
        let twcc_id = if track.media.twcc { ext.twcc } else { 0 };
        let level = packet.audio_level.map(|v| [v]);
        let orientation = packet.orientation.map(|v| [v]);
        let extensions: [(u8, &[u8]); 4] = [
            (ext.mid, track.media.mid.as_bytes()),
            (twcc_id, &twcc.to_be_bytes()),
            (ext.audio_level, level.as_ref().map_or(&[], |v| &v[..])),
            (
                ext.orientation,
                orientation.as_ref().map_or(&[], |v| &v[..]),
            ),
        ];
        let (pt, sequence, ssrc) = match rtx {
            Some((pt, seq)) => (pt, seq, track.ids.rtx_ssrc),
            None => (track.media.payload_type, rewrite.sequence, track.ids.ssrc),
        };
        let out = &mut self.scratch;
        rtp::write_header(
            out,
            packet.marker,
            pt,
            sequence,
            rewrite.timestamp,
            ssrc,
            &extensions,
        );
        if rtx.is_some() {
            out.extend_from_slice(&rewrite.sequence.to_be_bytes());
        }
        let start = out.len();
        out.extend_from_slice(&packet.payload);
        if packet.codec == Codec::Vp8
            && let (Some(ids), Some(desc)) = (rewrite.vp8, Vp8Descriptor::parse(&packet.payload))
        {
            desc.patch(&mut out[start..], ids);
        }
        self.transport.send_rtp(out);
    }

    pub fn on_rtcp(&mut self, data: &[u8], now: Instant) {
        for packet in rtcp::parse(data) {
            match packet {
                Packet::Nack { ssrc, lost } => self.resend(ssrc, &lost, now),
                Packet::KeyframeRequest { ssrc } => {
                    if let Some(t) = self.tracks.iter().find(|t| t.ids.ssrc == ssrc)
                        && let Some(layer) = t.forwarder.current()
                    {
                        self.source.request_keyframe(layer);
                    }
                }
                Packet::TransportFeedback(feedback) => self.bwe.on_feedback(&feedback, now),
                Packet::ReportBlock(report) if report.last_sr != 0 => {
                    if let Some((_, at)) = self
                        .sent_reports
                        .iter()
                        .find(|(lsr, _)| *lsr == report.last_sr)
                    {
                        let held =
                            Duration::from_secs_f64(report.delay_since_last_sr as f64 / 65536.0);
                        self.rtt = (now - *at).saturating_sub(held);
                    }
                }
                _ => {}
            }
        }
    }

    fn resend(&mut self, ssrc: u32, lost: &[u16], now: Instant) {
        let Some(index) = self.tracks.iter().position(|t| t.ids.ssrc == ssrc) else {
            return;
        };
        add(&self.metrics.nack_received, lost.len() as u64);
        // 앞선 재전송이 아직 도착할 시간이 안 됐으면 다시 보내지 않는다.
        let holdoff = self
            .rtt
            .clamp(Duration::from_millis(10), Duration::from_millis(500));
        for &sequence in lost.iter().take(MAX_RESEND_PER_NACK) {
            let track = &mut self.tracks[index];
            let Some(cached) = track.cache.get(sequence) else {
                continue;
            };
            if now - cached.last_sent < holdoff {
                continue;
            }
            cached.last_sent = now;
            let (packet, rewrite, original_twcc) =
                (cached.packet.clone(), cached.rewrite, cached.twcc);
            add(&self.metrics.retransmitted_packets, 1);
            if let Some(pt) = track.media.rtx_payload_type {
                track.rtx_seq = track.rtx_seq.wrapping_add(1);
                let rtx = Some((pt, track.rtx_seq));
                let twcc = self.next_twcc(index);
                self.send(index, &packet, &rewrite, twcc, rtx);
                self.record_sent(index, twcc, now);
            } else {
                // 같은 SRTP 시퀀스를 다시 쓰려면 평문이 한 비트도 달라서는 안 된다.
                self.send(index, &packet, &rewrite, original_twcc, None);
            }
        }
    }

    pub fn tick(&mut self, now: Instant) {
        if now - self.last_select >= SELECT_INTERVAL {
            self.last_select = now;
            self.select_layer(now);
        }
        self.request_keyframe_if_waiting(now);
        if now - self.last_report >= REPORT_INTERVAL {
            self.last_report = now;
            self.send_reports(now);
        }
    }

    fn select_layer(&mut self, now: Instant) {
        let Some(track) = self
            .tracks
            .iter_mut()
            .find(|t| t.media.kind() == MediaKind::Video)
        else {
            return;
        };
        let layers = self.source.active_layers(now);
        let forwarder = &mut track.forwarder;
        // 전환 중이면 목표를 기준으로 판단해야 같은 결정을 반복하지 않는다.
        let current = forwarder.current().map(|_| forwarder.target());
        if let Some(layer) = self.selector.select(&layers, current, &mut self.bwe, now)
            && layer != forwarder.target()
        {
            debug!(layer, estimate = self.bwe.estimate_bps(), "target layer");
            forwarder.set_target(layer);
            self.last_keyframe_request = None;
        }
        self.wanted.store(forwarder.wanted_layers(), Relaxed);
    }

    fn request_keyframe_if_waiting(&mut self, now: Instant) {
        let waiting = self
            .tracks
            .iter()
            .find(|t| t.media.kind() == MediaKind::Video && t.forwarder.waiting());
        if let Some(track) = waiting
            && self
                .last_keyframe_request
                .is_none_or(|t| now - t >= KEYFRAME_RETRY)
        {
            self.last_keyframe_request = Some(now);
            self.source.request_keyframe(track.forwarder.target());
        }
    }

    /// 퍼블리셔의 NTP 시계를 그대로 전달해야 오디오·비디오 싱크가 유지된다.
    fn send_reports(&mut self, now: Instant) {
        for i in 0..self.tracks.len() {
            let track = &self.tracks[i];
            let kind = track.media.kind();
            let rate = track.media.params.codec.clock_rate();
            let clock = track
                .forwarder
                .current()
                .and_then(|layer| self.source.track(kind)?.clock(layer));
            let Some(clock) = clock else { continue };
            let (ntp, rtp) = clock.at(now, rate);
            let mut out = Vec::with_capacity(64);
            rtcp::write_sender_report(
                &mut out,
                track.ids.ssrc,
                ntp,
                rtp.wrapping_add(track.forwarder.timestamp_offset()),
                track.packets,
                track.octets,
            );
            rtcp::write_cname(&mut out, track.ids.ssrc, CNAME);
            self.transport.send_rtcp(&mut out);
            if self.sent_reports.len() == 16 {
                self.sent_reports.pop_front();
            }
            self.sent_reports.push_back(((ntp >> 16) as u32, now));
        }
    }

    pub fn close(&mut self) {
        let mut out = Vec::new();
        rtcp::write_receiver_report(&mut out, 0, &[]);
        for t in &self.tracks {
            rtcp::write_bye(&mut out, t.ids.ssrc);
        }
        self.transport.send_rtcp(&mut out);
        self.transport.close();
    }
}
