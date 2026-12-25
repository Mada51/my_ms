//! 구독자 방향 송신측 대역폭 추정.
//!
//! Google Congestion Control(draft-ietf-rmcat-gcc)의 축약형이다. TWCC 피드백에서 큐 지연의
//! 기울기를 구해 과사용을 감지하고, AIMD로 추정치를 조절한다. SFU는 인코더처럼 비트레이트를
//! 연속으로 바꿀 수 없으므로, 여유 탐색은 상위 레이어를 실제로 보내 보는 방식
//! (`LayerSelector`)으로 한다.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::proto::rtp::SeqUnwrapper;
use crate::proto::twcc::Feedback;

const HISTORY: usize = 4096;
/// 이 간격 안에 보낸 패킷은 한 묶음으로 본다. 키프레임 버스트가 지연으로 오해되지 않게 한다.
const BURST_US: i64 = 5_000;
const TREND_WINDOW: usize = 20;
const SMOOTHING: f64 = 0.9;
const TREND_GAIN: f64 = 4.0;
const THRESHOLD_INITIAL: f64 = 12.5;
const DECREASE: f64 = 0.85;
const INCREASE_PER_SEC: f64 = 1.08;
const RATE_WINDOW_US: i64 = 1_000_000;
const MIN_BPS: f64 = 30_000.0;
const MAX_BPS: f64 = 100_000_000.0;
/// 한 번 줄인 뒤 새 전송률의 결과가 보일 때까지 추가 감소를 막는 시간.
const DECREASE_INTERVAL: Duration = Duration::from_millis(300);
/// 24비트 × 64ms 로 표현되는 피드백 시계의 순환 주기.
const FEEDBACK_WRAP_US: i64 = 64_000 << 24;

struct Sent {
    seq: u64,
    at_us: i64,
    size: usize,
}

#[derive(Clone, Copy)]
struct Group {
    first_sent: i64,
    last_sent: i64,
    last_arrival: i64,
}

/// 패킷 묶음 간 지연 변화의 추세로 병목 큐가 차오르는지 판단한다.
struct DelayDetector {
    current: Option<Group>,
    previous: Option<Group>,
    accumulated_ms: f64,
    smoothed_ms: f64,
    points: VecDeque<(f64, f64)>,
    deltas: u32,
    threshold: f64,
    last_update_ms: Option<f64>,
    over_since_ms: Option<f64>,
    last_trend: f64,
}

impl DelayDetector {
    fn new() -> Self {
        DelayDetector {
            current: None,
            previous: None,
            accumulated_ms: 0.0,
            smoothed_ms: 0.0,
            points: VecDeque::with_capacity(TREND_WINDOW + 1),
            deltas: 0,
            threshold: THRESHOLD_INITIAL,
            last_update_ms: None,
            over_since_ms: None,
            last_trend: 0.0,
        }
    }

    /// 큐가 계속 차오르는 중이면 true.
    fn on_packet(&mut self, sent: i64, arrival: i64) -> bool {
        let Some(group) = &mut self.current else {
            self.current = Some(Group {
                first_sent: sent,
                last_sent: sent,
                last_arrival: arrival,
            });
            return false;
        };
        if sent < group.first_sent {
            return false;
        }
        if sent - group.first_sent <= BURST_US {
            group.last_sent = group.last_sent.max(sent);
            group.last_arrival = group.last_arrival.max(arrival);
            return false;
        }
        let done = *group;
        self.current = Some(Group {
            first_sent: sent,
            last_sent: sent,
            last_arrival: arrival,
        });
        let Some(before) = self.previous.replace(done) else {
            return false;
        };
        let delta = (done.last_arrival - before.last_arrival) - (done.last_sent - before.last_sent);
        self.update(delta as f64 / 1000.0, done.last_arrival as f64 / 1000.0)
    }

    fn update(&mut self, delta_ms: f64, now_ms: f64) -> bool {
        self.deltas += 1;
        self.accumulated_ms += delta_ms;
        self.smoothed_ms = SMOOTHING * self.smoothed_ms + (1.0 - SMOOTHING) * self.accumulated_ms;
        self.points.push_back((now_ms, self.smoothed_ms));
        if self.points.len() < TREND_WINDOW {
            return false;
        }
        if self.points.len() > TREND_WINDOW {
            self.points.pop_front();
        }
        let trend = slope(&self.points) * self.deltas.min(60) as f64 * TREND_GAIN;

        let over = trend > self.threshold;
        let mut overuse = false;
        if over {
            let since = *self.over_since_ms.get_or_insert(now_ms);
            // 순간적인 튐이 아니라 지속되고 악화될 때만 과사용으로 본다.
            overuse = now_ms - since > 10.0 && trend >= self.last_trend;
        } else {
            self.over_since_ms = None;
        }
        self.last_trend = trend;

        // 다른 TCP 흐름에 굶지 않도록 임계값을 추세에 맞춰 천천히 움직인다.
        let elapsed = self
            .last_update_ms
            .map_or(0.0, |l| (now_ms - l).clamp(0.0, 100.0));
        self.last_update_ms = Some(now_ms);
        let distance = trend.abs() - self.threshold;
        if distance <= 15.0 {
            let k = if distance < 0.0 { 0.039 } else { 0.0087 };
            self.threshold = (self.threshold + k * distance * elapsed).clamp(6.0, 600.0);
        }
        overuse
    }
}

fn slope(points: &VecDeque<(f64, f64)>) -> f64 {
    let n = points.len() as f64;
    let (sx, sy) = points
        .iter()
        .fold((0.0, 0.0), |(sx, sy), (x, y)| (sx + x, sy + y));
    let (mx, my) = (sx / n, sy / n);
    let (num, den) = points.iter().fold((0.0, 0.0), |(num, den), (x, y)| {
        (num + (x - mx) * (y - my), den + (x - mx) * (x - mx))
    });
    if den == 0.0 { 0.0 } else { num / den }
}

pub struct BandwidthEstimator {
    epoch: Instant,
    history: VecDeque<Sent>,
    unwrapper: SeqUnwrapper,
    /// 이미 처리한 가장 큰 시퀀스. 재보고된 손실을 두 번 세지 않는다.
    acked_until: u64,
    detector: DelayDetector,
    delivered: VecDeque<(i64, usize)>,
    arrival_offset: i64,
    last_arrival_raw: Option<i64>,
    received: u32,
    lost: u32,
    loss_since: Instant,
    estimate: f64,
    last_increase: Instant,
    last_congestion: Option<Instant>,
}

impl BandwidthEstimator {
    pub fn new(initial_bps: u32, now: Instant) -> Self {
        BandwidthEstimator {
            epoch: now,
            history: VecDeque::new(),
            unwrapper: SeqUnwrapper::default(),
            acked_until: 0,
            detector: DelayDetector::new(),
            delivered: VecDeque::new(),
            arrival_offset: 0,
            last_arrival_raw: None,
            received: 0,
            lost: 0,
            loss_since: now,
            estimate: initial_bps as f64,
            last_increase: now,
            last_congestion: None,
        }
    }

    pub fn estimate_bps(&self) -> u32 {
        self.estimate as u32
    }

    pub fn last_congestion(&self) -> Option<Instant> {
        self.last_congestion
    }

    /// 추정치를 적어도 `bps`까지 낙관적으로 올린다. 과사용이면 다음 피드백에서 내려간다.
    pub fn probe_to(&mut self, bps: u32) {
        self.estimate = self.estimate.max(bps as f64).min(MAX_BPS);
    }

    pub fn on_sent(&mut self, seq: u16, size: usize, now: Instant) {
        let seq = self.unwrapper.unwrap(seq);
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(Sent {
            seq,
            at_us: now.duration_since(self.epoch).as_micros() as i64,
            size,
        });
    }

    pub fn on_feedback(&mut self, feedback: &Feedback, now: Instant) {
        let (Some(first), Some(last)) = (self.history.front(), self.history.back()) else {
            return;
        };
        let (first_seq, last_seq) = (first.seq, last.seq);
        let behind = (last_seq as u16).wrapping_sub(feedback.base_seq) as u64;
        let Some(base) = last_seq.checked_sub(behind) else {
            return;
        };

        let mut overuse = false;
        for (i, arrival) in feedback.arrivals.iter().enumerate() {
            let seq = base + i as u64;
            if seq < first_seq || seq > last_seq {
                continue;
            }
            let fresh = seq > self.acked_until;
            let Some(raw) = arrival else {
                self.lost += fresh as u32;
                continue;
            };
            let arrival = self.unwrap_arrival(*raw);
            // 전송마다 1씩 증가하는 번호이므로 인덱스로 바로 찾을 수 있다.
            let sent = &self.history[(seq - first_seq) as usize];
            debug_assert_eq!(sent.seq, seq);
            if fresh {
                self.received += 1;
                self.delivered.push_back((arrival, sent.size));
                overuse |= self.detector.on_packet(sent.at_us, arrival);
            }
        }
        let end = base + feedback.arrivals.len() as u64;
        self.acked_until = self.acked_until.max(end.saturating_sub(1).min(last_seq));
        if let Some(&(newest, _)) = self.delivered.back() {
            while self
                .delivered
                .front()
                .is_some_and(|(at, _)| newest - at > RATE_WINDOW_US)
            {
                self.delivered.pop_front();
            }
        }
        self.adjust(overuse, now);
    }

    /// 최근 1초 동안 상대가 실제로 받은 비트레이트.
    fn delivered_bps(&self) -> Option<f64> {
        let (first, last) = (self.delivered.front()?.0, self.delivered.back()?.0);
        // 표본이 너무 짧으면 버스트를 전송률로 착각한다.
        if last - first < 200_000 {
            return None;
        }
        let bytes: usize = self.delivered.iter().map(|(_, s)| s).sum();
        Some(bytes as f64 * 8.0 * 1e6 / (last - first) as f64)
    }

    fn adjust(&mut self, overuse: bool, now: Instant) {
        let delivered = self.delivered_bps();
        let total = self.received + self.lost;
        let mut heavy_loss = None;
        if total >= 20 && now - self.loss_since >= DECREASE_INTERVAL {
            let ratio = self.lost as f64 / total as f64;
            heavy_loss = (ratio > 0.1).then_some(ratio);
            (self.received, self.lost, self.loss_since) = (0, 0, now);
        }

        if overuse || heavy_loss.is_some() {
            let recently = self
                .last_congestion
                .is_some_and(|t| now - t < DECREASE_INTERVAL);
            if !recently {
                let mut target = self.estimate;
                if let (true, Some(rate)) = (overuse, delivered) {
                    target = target.min(DECREASE * rate);
                }
                if let Some(ratio) = heavy_loss {
                    // 손실 중에도 전달된 양은 링크가 감당한 것이므로 그 아래로는 내려가지 않는다.
                    let floor = delivered.map_or(0.0, |rate| DECREASE * rate);
                    target = target.min((self.estimate * (1.0 - 0.5 * ratio)).max(floor));
                }
                self.estimate = target.max(MIN_BPS);
                self.last_congestion = Some(now);
            }
            self.last_increase = now;
            return;
        }

        let elapsed = (now - self.last_increase).as_secs_f64().min(1.0);
        self.last_increase = now;
        if let Some(rate) = delivered {
            // 과사용 없이 전달된 양은 이미 증명된 용량이다. 그 1.5배까지만 외삽한다.
            let ceiling = 1.5 * rate + 10_000.0;
            let grown = self.estimate * INCREASE_PER_SEC.powf(elapsed);
            if self.estimate < ceiling {
                self.estimate = grown.min(ceiling);
            }
            let calm = self
                .last_congestion
                .is_none_or(|t| now - t > Duration::from_secs(1));
            if calm {
                self.estimate = self.estimate.max(rate);
            }
        }
        self.estimate = self.estimate.clamp(MIN_BPS, MAX_BPS);
    }

    fn unwrap_arrival(&mut self, raw: i64) -> i64 {
        if let Some(last) = self.last_arrival_raw {
            let delta = raw - last;
            if delta < -FEEDBACK_WRAP_US / 2 {
                self.arrival_offset += FEEDBACK_WRAP_US;
            } else if delta > FEEDBACK_WRAP_US / 2 {
                self.arrival_offset -= FEEDBACK_WRAP_US;
            }
        }
        self.last_arrival_raw = Some(raw);
        raw + self.arrival_offset
    }
}

/// 지금 보낼 수 있는 레이어와 측정된 비트레이트.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LayerRate {
    pub layer: u8,
    pub bps: u32,
}

const TRIAL_INITIAL: Duration = Duration::from_secs(4);
const TRIAL_MAX: Duration = Duration::from_secs(60);
/// 이 시간 안에 다시 내려오면 시험 실패로 본다.
const TRIAL_JUDGE: Duration = Duration::from_secs(8);

/// 추정치에 맞는 시뮬캐스트 레이어를 고른다.
pub struct LayerSelector {
    /// 이 시각 이전에는 상위 레이어를 시험하지 않는다.
    trial_at: Instant,
    backoff: Duration,
    trial: Option<Trial>,
}

/// 진행 중인 상위 레이어 시험. 실패하면 시작 전 상태로 되돌린다.
struct Trial {
    started: Instant,
    from: u8,
    estimate: u32,
}

impl LayerSelector {
    pub fn new(now: Instant) -> Self {
        LayerSelector {
            trial_at: now + TRIAL_INITIAL,
            backoff: TRIAL_INITIAL,
            trial: None,
        }
    }

    /// `layers`는 비트레이트 오름차순. 비어 있으면 현재 레이어를 유지한다.
    pub fn select(
        &mut self,
        layers: &[LayerRate],
        current: Option<u8>,
        bwe: &mut BandwidthEstimator,
        now: Instant,
    ) -> Option<u8> {
        let budget = bwe.estimate_bps();
        let affordable = |margin: f64| {
            layers
                .iter()
                .rposition(|l| l.bps as f64 * margin <= budget as f64)
                .unwrap_or(0)
        };
        let Some(at) = layers.iter().position(|l| Some(l.layer) == current) else {
            // 처음이거나 보던 레이어가 멈췄다.
            return layers.get(affordable(1.0)).map(|l| l.layer).or(current);
        };

        let keep = affordable(1.0);
        if keep < at {
            let trial = self.trial.take();
            if let Some(trial) = trial.filter(|t| now - t.started < TRIAL_JUDGE) {
                self.backoff = (self.backoff * 2).min(TRIAL_MAX);
                self.trial_at = now + self.backoff;
                // 시험 직후의 추정치는 과도 상태라 너무 낮다. 직전까지 감당하던 곳으로 돌아간다.
                bwe.probe_to(trial.estimate);
                if layers.iter().any(|l| l.layer == trial.from) {
                    return Some(trial.from);
                }
            }
            self.trial_at = now + self.backoff;
            return Some(layers[keep].layer);
        }
        if self
            .trial
            .as_ref()
            .is_some_and(|t| now - t.started >= TRIAL_JUDGE)
        {
            self.trial = None;
            self.backoff = TRIAL_INITIAL;
        }
        // 경계에서 오르내리지 않도록 올라갈 때만 여유를 요구한다.
        let up = affordable(1.15);
        if up > at {
            return Some(layers[up].layer);
        }
        let calm = bwe
            .last_congestion()
            .is_none_or(|t| now - t >= TRIAL_INITIAL);
        if let Some(next) = layers.get(at + 1)
            && now >= self.trial_at
            && calm
        {
            self.trial = Some(Trial {
                started: now,
                from: layers[at].layer,
                estimate: budget,
            });
            bwe.probe_to((next.bps as f64 * 1.15) as u32 + 1);
            self.trial_at = now + self.backoff;
            return Some(next.layer);
        }
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 병목 링크(용량 + 큐 상한)를 통과시키며 TWCC 피드백을 되먹인다.
    struct Link {
        now: Instant,
        start: Instant,
        capacity_bps: f64,
        busy_until: f64,
        seq: u16,
        pending: Vec<Option<i64>>,
        base: u16,
    }

    impl Link {
        fn new(capacity_bps: f64) -> Self {
            let now = Instant::now();
            Link {
                now,
                start: now,
                capacity_bps,
                busy_until: 0.0,
                seq: 0,
                pending: vec![],
                base: 0,
            }
        }

        fn run(&mut self, bwe: &mut BandwidthEstimator, bps: f64, secs: f64) {
            const SIZE: usize = 1200;
            let step = Duration::from_secs_f64(SIZE as f64 * 8.0 / bps);
            let end = self.now + Duration::from_secs_f64(secs);
            let mut feedback_at = self.now + Duration::from_millis(50);
            while self.now < end {
                let t = (self.now - self.start).as_secs_f64();
                bwe.on_sent(self.seq, SIZE, self.now);
                self.seq = self.seq.wrapping_add(1);
                let begin = self.busy_until.max(t);
                if begin - t > 0.3 {
                    self.pending.push(None);
                } else {
                    self.busy_until = begin + SIZE as f64 * 8.0 / self.capacity_bps;
                    self.pending.push(Some((self.busy_until * 1e6) as i64));
                }
                self.now += step;
                if self.now >= feedback_at {
                    let arrivals = std::mem::take(&mut self.pending);
                    let count = arrivals.len() as u16;
                    let base_seq = self.base;
                    self.base = self.base.wrapping_add(count);
                    bwe.on_feedback(&Feedback { base_seq, arrivals }, self.now);
                    feedback_at = self.now + Duration::from_millis(50);
                }
            }
        }
    }

    #[test]
    fn detects_bottleneck() {
        let mut link = Link::new(800_000.0);
        let mut bwe = BandwidthEstimator::new(2_000_000, link.now);
        link.run(&mut bwe, 1_500_000.0, 3.0);
        let est = bwe.estimate_bps();
        assert!((400_000..850_000).contains(&est), "estimate {est}");
        assert!(bwe.last_congestion().is_some());
    }

    #[test]
    fn proves_capacity_without_congestion() {
        let mut link = Link::new(10_000_000.0);
        let mut bwe = BandwidthEstimator::new(300_000, link.now);
        link.run(&mut bwe, 2_000_000.0, 5.0);
        assert!(bwe.last_congestion().is_none());
        let est = bwe.estimate_bps();
        assert!((1_950_000..3_100_000).contains(&est), "estimate {est}");
    }

    const LAYERS: [LayerRate; 3] = [
        LayerRate {
            layer: 0,
            bps: 150_000,
        },
        LayerRate {
            layer: 1,
            bps: 500_000,
        },
        LayerRate {
            layer: 2,
            bps: 1_500_000,
        },
    ];

    /// 링크 용량에 따라 레이어 선택이 수렴하는 모습을 1분간 돌려 본다.
    fn settle(link: &mut Link, bwe: &mut BandwidthEstimator, secs: usize) -> [usize; 3] {
        let mut selector = LayerSelector::new(link.now);
        let mut current = None;
        let mut ticks = [0; 3];
        for _ in 0..secs * 5 {
            current = selector.select(&LAYERS, current, bwe, link.now);
            let layer = current.unwrap() as usize;
            ticks[layer] += 1;
            link.run(bwe, LAYERS[layer].bps as f64, 0.2);
        }
        ticks
    }

    #[test]
    fn selector_climbs_on_a_fast_link() {
        let mut link = Link::new(20_000_000.0);
        let mut bwe = BandwidthEstimator::new(200_000, link.now);
        let ticks = settle(&mut link, &mut bwe, 60);
        assert!(ticks[2] > 200, "{ticks:?}");
    }

    #[test]
    fn selector_settles_below_a_bottleneck() {
        let mut link = Link::new(800_000.0);
        let mut bwe = BandwidthEstimator::new(1_000_000, link.now);
        let ticks = settle(&mut link, &mut bwe, 60);
        assert!(ticks[1] > 200, "{ticks:?}");
        assert!(ticks[2] < 50, "{ticks:?}");
    }

    #[test]
    fn selector_leaves_a_stopped_layer() {
        let now = Instant::now();
        let mut bwe = BandwidthEstimator::new(5_000_000, now);
        let mut s = LayerSelector::new(now);
        assert_eq!(s.select(&LAYERS, None, &mut bwe, now), Some(2));
        assert_eq!(s.select(&LAYERS[..2], Some(2), &mut bwe, now), Some(1));
        assert_eq!(s.select(&[], Some(1), &mut bwe, now), Some(1));
    }
}
