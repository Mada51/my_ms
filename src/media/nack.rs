//! 수신측 손실 감지와 재전송 요청 스케줄.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// 약간의 순서 뒤바뀜은 손실로 보지 않는다.
const REORDER_DELAY: Duration = Duration::from_millis(5);
const RETRY_INTERVAL: Duration = Duration::from_millis(60);
const MAX_RETRIES: u32 = 8;
/// 이보다 많이 빠지면 재전송보다 키프레임이 빠르다.
const MAX_MISSING: usize = 256;

#[derive(Debug, PartialEq)]
pub enum Arrival {
    New,
    Recovered,
    Duplicate,
}

struct Missing {
    next_request: Instant,
    retries: u32,
}

#[derive(Default)]
pub struct NackTracker {
    highest: Option<u64>,
    missing: BTreeMap<u64, Missing>,
    needs_keyframe: bool,
}

impl NackTracker {
    pub fn on_packet(&mut self, seq: u64, now: Instant) -> Arrival {
        let Some(highest) = self.highest else {
            self.highest = Some(seq);
            return Arrival::New;
        };
        if seq <= highest {
            return match self.missing.remove(&seq) {
                Some(_) => Arrival::Recovered,
                None => Arrival::Duplicate,
            };
        }
        self.highest = Some(seq);
        let gap = (seq - highest - 1) as usize;
        if gap + self.missing.len() > MAX_MISSING {
            self.missing.clear();
            self.needs_keyframe = true;
        } else {
            self.missing.extend((highest + 1..seq).map(|s| {
                let missing = Missing {
                    next_request: now + REORDER_DELAY,
                    retries: 0,
                };
                (s, missing)
            }));
        }
        Arrival::New
    }

    /// 지금 요청할 시퀀스를 오름차순으로 돌려준다.
    pub fn poll(&mut self, now: Instant) -> Vec<u16> {
        let mut out = Vec::new();
        let mut gave_up = false;
        self.missing.retain(|seq, m| {
            if now < m.next_request {
                return true;
            }
            if m.retries == MAX_RETRIES {
                gave_up = true;
                return false;
            }
            m.retries += 1;
            m.next_request = now + RETRY_INTERVAL;
            out.push(*seq as u16);
            true
        });
        self.needs_keyframe |= gave_up;
        out
    }

    /// 복구를 포기한 적이 있으면 한 번만 true.
    pub fn take_needs_keyframe(&mut self) -> bool {
        std::mem::take(&mut self.needs_keyframe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn requests_recovers_and_gives_up() {
        let mut t = NackTracker::default();
        let now = Instant::now();
        assert_eq!(t.on_packet(100, now), Arrival::New);
        assert_eq!(t.on_packet(103, now), Arrival::New);
        assert!(t.poll(now).is_empty(), "waits for reordering");
        assert_eq!(t.poll(now + 5 * MS), [101, 102]);
        assert!(t.poll(now + 10 * MS).is_empty());
        assert_eq!(t.on_packet(101, now), Arrival::Recovered);
        assert_eq!(t.on_packet(101, now), Arrival::Duplicate);
        assert_eq!(t.on_packet(103, now), Arrival::Duplicate);
        for i in 1..=8 {
            t.poll(now + 100 * i * MS);
        }
        assert!(t.take_needs_keyframe());
        assert!(!t.take_needs_keyframe());
        assert!(t.poll(now + 5000 * MS).is_empty());
    }

    #[test]
    fn large_gap_asks_for_keyframe() {
        let mut t = NackTracker::default();
        let now = Instant::now();
        t.on_packet(1, now);
        t.on_packet(5000, now);
        assert!(t.poll(now + 50 * MS).is_empty());
        assert!(t.take_needs_keyframe());
    }
}
