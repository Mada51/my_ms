//! 한 퍼블리셔 → N 구독자 부하 측정. 서버 스레드의 CPU 시간만 따로 집계한다(Linux).
//!
//!   cargo run --release --example load -- [구독자 수] [kbps] [초]

#[path = "../tests/support/mod.rs"]
mod support;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

const BODY: usize = 1100;

fn main() {
    let arg = |i: usize, default: u64| {
        std::env::args()
            .nth(i)
            .map_or(default, |v| v.parse().expect("number"))
    };
    let (subscribers, kbps, secs) = (arg(1, 200), arg(2, 1500), arg(3, 10));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name("sfu")
        .enable_all()
        .build()
        .unwrap();
    let _enter = runtime.enter();
    let limit = (subscribers + 1).to_string();
    let sfu = support::server(&["--max-sessions", &limit, "--ice-timeout", "60"]);
    let (_, mut publisher) = support::publish(&sfu, "load");
    publisher.send_video(0, 0, true, b"");
    let clients: Vec<_> = (0..subscribers)
        .map(|_| support::subscribe(&sfu, "load").1)
        .collect();

    let received = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        // 클라이언트는 복호화하지 않고 RTP만 센다. 측정 대상은 서버다.
        for chunk in clients.chunks(clients.len().div_ceil(2).max(1)) {
            let (received, stop) = (&received, &stop);
            scope.spawn(move || {
                let mut buf = [0u8; 2048];
                for c in chunk {
                    c.socket.set_nonblocking(true).unwrap();
                }
                while !stop.load(Relaxed) {
                    for c in chunk {
                        while let Ok(len) = c.socket.recv(&mut buf) {
                            received.fetch_add((len > BODY) as u64, Relaxed);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            });
        }

        let gap = Duration::from_secs_f64(BODY as f64 * 8.0 / (kbps * 1000) as f64);
        let body = vec![7u8; BODY];
        let start = Instant::now();
        let (mut seq, mut measured_from, mut cpu_from) = (1u16, None, 0.0);
        let warmup = Duration::from_secs(1);
        let mut sent = 0u64;
        while start.elapsed() < warmup + Duration::from_secs(secs) {
            if measured_from.is_none() && start.elapsed() >= warmup {
                std::thread::sleep(Duration::from_millis(100));
                received.store(0, Relaxed);
                sent = 0;
                cpu_from = server_cpu_seconds();
                measured_from = Some(Instant::now());
            }
            let ts = start.elapsed().as_millis() as u32 * 90;
            publisher.send_video(seq, ts, seq.is_multiple_of(30), &body);
            seq = seq.wrapping_add(1);
            sent += 1;
            std::thread::sleep(gap);
        }
        std::thread::sleep(Duration::from_millis(200));
        let elapsed = measured_from.unwrap().elapsed().as_secs_f64();
        let cpu = server_cpu_seconds() - cpu_from;
        stop.store(true, Relaxed);
        let got = received.load(Relaxed);
        let expected = sent * subscribers;
        println!(
            "구독자 {subscribers}, 송신 {:.0} pps ({:.2} Gbps), 전달률 {:.3}%, 서버 CPU {:.2} 코어, 코어당 {:.0} pps",
            got as f64 / elapsed,
            got as f64 * (BODY + 50) as f64 * 8.0 / elapsed / 1e9,
            100.0 * got as f64 / expected as f64,
            cpu / elapsed,
            got as f64 / cpu,
        );
    });
    runtime.block_on(sfu.shutdown());
}

/// 이름이 `sfu`인 스레드의 누적 CPU 시간.
fn server_cpu_seconds() -> f64 {
    let ticks: u64 = std::fs::read_dir("/proc/self/task")
        .expect("Linux /proc")
        .filter_map(|t| std::fs::read_to_string(t.ok()?.path().join("stat")).ok())
        .filter(|s| s.contains("(sfu)"))
        .map(|s| {
            let fields: Vec<&str> = s.rsplit(')').next().unwrap().split_whitespace().collect();
            fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
        })
        .sum();
    ticks as f64 / 100.0
}
