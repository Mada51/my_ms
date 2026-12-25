//! Transport-wide congestion control 피드백
//! (draft-holmer-rmcat-transport-wide-cc-extensions-01).
//!
//! 퍼블리셔에게는 도착 시각을 만들어 보내고(`Recorder`),
//! 구독자가 보낸 피드백은 해석해(`Feedback`) 대역폭 추정에 쓴다.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::rtp::SeqUnwrapper;

const TICK_US: i64 = 250;
const REFERENCE_US: i64 = 64_000;
/// 피드백 하나에 담는 최대 패킷 수. 전부 2바이트 델타여도 MTU를 넘지 않는다.
const MAX_STATUSES: usize = 400;

#[derive(Debug, Clone, PartialEq)]
pub struct Feedback {
    pub base_seq: u16,
    /// 수신측 시계 기준 도착 시각(µs). 원점은 임의이며 24비트 기준 시각만큼 순환한다.
    pub arrivals: Vec<Option<i64>>,
}

impl Feedback {
    pub fn parse(fci: &[u8]) -> Option<Feedback> {
        let head = fci.get(..8)?;
        let base_seq = u16::from_be_bytes([head[0], head[1]]);
        let count = u16::from_be_bytes([head[2], head[3]]) as usize;
        let reference = i32::from_be_bytes([head[4], head[5], head[6], 0]) >> 8;
        let mut at = 8;
        let mut symbols: Vec<u8> = Vec::with_capacity(count);
        while symbols.len() < count {
            let chunk = u16::from_be_bytes(fci.get(at..at + 2)?.try_into().ok()?);
            at += 2;
            if chunk & 0x8000 == 0 {
                let run = (chunk & 0x1fff) as usize;
                if run == 0 {
                    return None;
                }
                let symbol = (chunk >> 13 & 3) as u8;
                symbols.resize(symbols.len() + run.min(count - symbols.len()), symbol);
            } else if chunk & 0x4000 == 0 {
                symbols.extend((0..14).rev().map(|i| (chunk >> i & 1) as u8));
            } else {
                symbols.extend((0..7).rev().map(|i| (chunk >> (2 * i) & 3) as u8));
            }
        }
        symbols.truncate(count);

        let mut time = reference as i64 * REFERENCE_US;
        let mut arrivals = Vec::with_capacity(count);
        for symbol in symbols {
            let delta = match symbol {
                0 => {
                    arrivals.push(None);
                    continue;
                }
                1 => {
                    at += 1;
                    *fci.get(at - 1)? as i64
                }
                2 => {
                    at += 2;
                    i16::from_be_bytes([*fci.get(at - 2)?, *fci.get(at - 1)?]) as i64
                }
                _ => return None,
            };
            time += delta * TICK_US;
            arrivals.push(Some(time));
        }
        Some(Feedback { base_seq, arrivals })
    }
}

/// 수신한 transport 시퀀스의 도착 시각을 모아 주기적으로 피드백을 만든다.
pub struct Recorder {
    epoch: Instant,
    unwrapper: SeqUnwrapper,
    arrivals: BTreeMap<u64, i64>,
    /// 아직 보고하지 않은 가장 작은 시퀀스.
    pending_from: Option<u64>,
    /// 다음에 보고할 차례인 시퀀스. 이보다 작은 값이 늦게 오면 되돌아가 다시 보고한다.
    next: Option<u64>,
    count: u8,
}

impl Recorder {
    pub fn new(now: Instant) -> Self {
        Recorder {
            // 기준 시각이 0이 되지 않게 조금 앞당긴다.
            epoch: now.checked_sub(Duration::from_secs(1)).unwrap_or(now),
            unwrapper: SeqUnwrapper::default(),
            arrivals: BTreeMap::new(),
            pending_from: None,
            next: None,
            count: 0,
        }
    }

    pub fn record(&mut self, seq: u16, now: Instant) {
        let seq = self.unwrapper.unwrap(seq);
        if self.arrivals.contains_key(&seq) {
            return;
        }
        let time = now.duration_since(self.epoch).as_micros() as i64;
        self.arrivals.insert(seq, time);
        let from = self.next.map_or(seq, |next| next.min(seq));
        self.pending_from = Some(self.pending_from.map_or(from, |p| p.min(from)));
    }

    /// 보고할 내용이 있으면 FCI 목록을 만든다.
    pub fn build(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Some(mut from) = self.pending_from.take() else {
            return out;
        };
        let Some((&last, &newest)) = self.arrivals.last_key_value() else {
            return out;
        };
        // 시퀀스가 크게 건너뛰면 구간 전체를 보고하는 대신 받은 곳부터 시작한다.
        if last - from > 4 * MAX_STATUSES as u64 {
            from = last - MAX_STATUSES as u64;
        }
        while from <= last {
            let Some((&first, _)) = self.arrivals.range(from..).next() else {
                break;
            };
            // 앞쪽 손실도 알려야 하므로 가능하면 from부터 시작한다.
            let start = if first - from < MAX_STATUSES as u64 {
                from
            } else {
                first
            };
            let (fci, next) = self.encode(start, last);
            out.push(fci);
            from = next;
        }
        self.next = Some(last + 1);
        self.arrivals.retain(|_, t| newest - *t < 500_000);
        out
    }

    fn encode(&mut self, start: u64, last: u64) -> (Vec<u8>, u64) {
        let first_time = self
            .arrivals
            .range(start..)
            .next()
            .map(|(_, t)| *t)
            .expect("caller checked an arrival exists");
        let reference = first_time.div_euclid(REFERENCE_US);
        let mut time = reference * REFERENCE_US;
        let mut symbols = Vec::new();
        let mut deltas = Vec::new();
        let mut seq = start;
        while seq <= last && symbols.len() < MAX_STATUSES {
            match self.arrivals.get(&seq) {
                None => symbols.push(0u8),
                Some(&at) => {
                    let delta = (at - time).div_euclid(TICK_US);
                    // 반올림 오차가 쌓이지 않도록 실제로 전달한 값만 더한다.
                    time += delta * TICK_US;
                    if let Ok(small) = u8::try_from(delta) {
                        symbols.push(1);
                        deltas.push(small);
                    } else if let Ok(large) = i16::try_from(delta) {
                        symbols.push(2);
                        deltas.extend_from_slice(&large.to_be_bytes());
                    } else {
                        break;
                    }
                }
            }
            seq += 1;
        }

        let mut fci = Vec::with_capacity(64);
        fci.extend_from_slice(&(start as u16).to_be_bytes());
        fci.extend_from_slice(&(symbols.len() as u16).to_be_bytes());
        fci.extend_from_slice(&(reference as u32).to_be_bytes()[1..]);
        fci.push(self.count);
        self.count = self.count.wrapping_add(1);

        let mut rest = &symbols[..];
        while let Some(&symbol) = rest.first() {
            let run = rest.iter().take_while(|s| **s == symbol).count();
            let (chunk, used) = if run >= 7 {
                ((symbol as u16) << 13 | run as u16, run)
            } else {
                let used = rest.len().min(7);
                let bits = rest[..used]
                    .iter()
                    .enumerate()
                    .fold(0u16, |acc, (i, s)| acc | (*s as u16) << (12 - 2 * i));
                (0xc000 | bits, used)
            };
            fci.extend_from_slice(&chunk.to_be_bytes());
            rest = &rest[used..];
        }
        fci.extend_from_slice(&deltas);
        (fci, seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(start: Instant, us: u64) -> Instant {
        start + Duration::from_micros(us)
    }

    /// 만든 피드백을 다시 해석해 (시퀀스 → 첫 도착 대비 µs)로 펼친다.
    fn decode(fcis: &[Vec<u8>]) -> BTreeMap<u16, Option<i64>> {
        fcis.iter()
            .flat_map(|fci| {
                let fb = Feedback::parse(fci).unwrap();
                fb.arrivals
                    .into_iter()
                    .enumerate()
                    .map(move |(i, a)| (fb.base_seq.wrapping_add(i as u16), a))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[test]
    fn roundtrip_with_loss_reorder_and_wraparound() {
        let start = Instant::now();
        let mut rec = Recorder::new(start);
        // 65533부터 10개. 두 개는 손실, 하나는 뒤늦게 도착, 하나는 100ms 지연(큰 델타).
        let sent = [
            (65533u16, 0u64),
            (65534, 1_000),
            (1, 2_000),
            (0, 3_500),
            (2, 103_500),
            (6, 104_000),
        ];
        for (seq, us) in sent {
            rec.record(seq, at(start, us));
        }
        let got = decode(&rec.build());
        let base = got[&65533].unwrap();
        for (seq, us) in sent {
            let error = got[&seq].unwrap() - base - us as i64;
            assert!(error.abs() <= 2 * TICK_US, "seq {seq}: {error}");
        }
        for lost in [65535, 3, 4, 5] {
            assert_eq!(got[&lost], None);
        }
        assert!(rec.build().is_empty());
    }

    #[test]
    fn reports_gap_between_feedbacks_and_late_arrivals() {
        let start = Instant::now();
        let mut rec = Recorder::new(start);
        rec.record(10, start);
        rec.build();
        rec.record(13, at(start, 1_000));
        let got = decode(&rec.build());
        assert_eq!(got.keys().copied().collect::<Vec<_>>(), [11, 12, 13]);
        assert!(got[&11].is_none() && got[&12].is_none());

        rec.record(12, at(start, 2_000));
        let got = decode(&rec.build());
        assert!(got[&12].is_some() && got[&13].is_some());
    }

    #[test]
    fn long_runs_split_into_mtu_sized_packets() {
        let start = Instant::now();
        let mut rec = Recorder::new(start);
        for i in 0..1000u16 {
            rec.record(i, at(start, i as u64 * 70_000));
        }
        let fcis = rec.build();
        assert!(fcis.iter().all(|f| f.len() < 1100));
        let got = decode(&fcis);
        assert_eq!(got.len(), 1000);
        assert!(got.values().all(Option::is_some));
    }

    #[test]
    fn huge_sequence_jump_stays_bounded() {
        let start = Instant::now();
        let mut rec = Recorder::new(start);
        rec.record(0, start);
        rec.record(30_000, start);
        assert!(rec.build().len() <= 2);
    }

    #[test]
    fn malformed_input_never_panics() {
        let start = Instant::now();
        let mut rec = Recorder::new(start);
        for i in [0u16, 1, 2, 5, 9, 30] {
            rec.record(i, at(start, i as u64 * 40_000));
        }
        let fci = rec.build().remove(0);
        for i in 0..fci.len() {
            Feedback::parse(&fci[..i]);
            for value in 0..=255 {
                let mut bad = fci.clone();
                bad[i] = value;
                Feedback::parse(&bad);
            }
        }
    }
}
