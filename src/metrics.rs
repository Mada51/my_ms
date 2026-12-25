use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

/// 프로세스 전역 카운터. 라벨이 없어 핫패스에서 원자적 덧셈 한 번이면 된다.
#[derive(Default)]
pub struct Metrics {
    pub publishers: AtomicI64,
    pub subscribers: AtomicI64,
    pub udp_received_packets: AtomicU64,
    pub udp_received_bytes: AtomicU64,
    pub udp_sent_packets: AtomicU64,
    pub udp_sent_bytes: AtomicU64,
    /// 송신 소켓 버퍼가 가득 차 버린 데이터그램.
    pub udp_send_dropped: AtomicU64,
    /// 세션 큐가 가득 차 버린 수신 데이터그램.
    pub ingress_queue_dropped: AtomicU64,
    /// 구독자가 느려 큐에 넣지 못한 미디어 패킷.
    pub egress_queue_dropped: AtomicU64,
    pub nack_requested: AtomicU64,
    pub nack_received: AtomicU64,
    pub retransmitted_packets: AtomicU64,
    pub keyframe_requests: AtomicU64,
    pub layer_switches: AtomicU64,
}

impl Metrics {
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut line = |kind: &str, name: &str, value: String| {
            let _ = write!(out, "# TYPE my_ms_{name} {kind}\nmy_ms_{name} {value}\n");
        };
        for (name, v) in [
            ("publishers", &self.publishers),
            ("subscribers", &self.subscribers),
        ] {
            line("gauge", name, v.load(Relaxed).to_string());
        }
        for (name, v) in [
            ("udp_received_packets_total", &self.udp_received_packets),
            ("udp_received_bytes_total", &self.udp_received_bytes),
            ("udp_sent_packets_total", &self.udp_sent_packets),
            ("udp_sent_bytes_total", &self.udp_sent_bytes),
            ("udp_send_dropped_total", &self.udp_send_dropped),
            ("ingress_queue_dropped_total", &self.ingress_queue_dropped),
            ("egress_queue_dropped_total", &self.egress_queue_dropped),
            ("nack_requested_total", &self.nack_requested),
            ("nack_received_total", &self.nack_received),
            ("retransmitted_packets_total", &self.retransmitted_packets),
            ("keyframe_requests_total", &self.keyframe_requests),
            ("layer_switches_total", &self.layer_switches),
        ] {
            line("counter", name, v.load(Relaxed).to_string());
        }
        out
    }
}

pub fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Relaxed);
}
