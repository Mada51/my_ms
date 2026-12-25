//! RTCP 파싱과 생성 (RFC 3550, RFC 4585, RFC 5104).

use super::twcc::Feedback;

const SR: u8 = 200;
const RR: u8 = 201;
const SDES: u8 = 202;
const BYE: u8 = 203;
const RTPFB: u8 = 205;
const PSFB: u8 = 206;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ReportBlock {
    pub ssrc: u32,
    pub fraction_lost: u8,
    pub cumulative_lost: u32,
    pub highest_seq: u32,
    pub jitter: u32,
    pub last_sr: u32,
    pub delay_since_last_sr: u32,
}

#[derive(Debug, PartialEq)]
pub enum Packet {
    SenderReport { ssrc: u32, ntp: u64, rtp: u32 },
    ReportBlock(ReportBlock),
    Nack { ssrc: u32, lost: Vec<u16> },
    KeyframeRequest { ssrc: u32 },
    TransportFeedback(Feedback),
}

/// 복합 패킷을 풀어 SFU가 쓰는 항목만 돌려준다. 깨진 지점부터는 버린다.
pub fn parse(mut buf: &[u8]) -> Vec<Packet> {
    let mut out = Vec::new();
    while buf.len() >= 4 && buf[0] >> 6 == 2 {
        let len = 4 + 4 * u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let Some(packet) = buf.get(..len) else { break };
        let count = (packet[0] & 0x1f) as usize;
        if parse_one(packet[1], count, &packet[4..], &mut out).is_none() {
            break;
        }
        buf = &buf[len..];
    }
    out
}

fn parse_one(kind: u8, count: usize, body: &[u8], out: &mut Vec<Packet>) -> Option<()> {
    match (kind, count) {
        (SR, _) => {
            out.push(Packet::SenderReport {
                ssrc: be32(body, 0)?,
                ntp: (be32(body, 4)? as u64) << 32 | be32(body, 8)? as u64,
                rtp: be32(body, 12)?,
            });
            parse_reports(body.get(24..)?, count, out)?;
        }
        (RR, _) => parse_reports(body.get(4..)?, count, out)?,
        (RTPFB, 1) => {
            let mut lost = Vec::new();
            for item in body.get(8..)?.as_chunks::<4>().0 {
                let first = u16::from_be_bytes([item[0], item[1]]);
                let mask = u16::from_be_bytes([item[2], item[3]]);
                lost.push(first);
                lost.extend(
                    (0..16)
                        .filter(|i| mask >> i & 1 == 1)
                        .map(|i| first.wrapping_add(i + 1)),
                );
            }
            out.push(Packet::Nack {
                ssrc: be32(body, 4)?,
                lost,
            });
        }
        (RTPFB, 15) => out.push(Packet::TransportFeedback(Feedback::parse(body.get(8..)?)?)),
        (PSFB, 1) => out.push(Packet::KeyframeRequest {
            ssrc: be32(body, 4)?,
        }),
        (PSFB, 4) => out.extend(body.get(8..)?.as_chunks::<8>().0.iter().map(|fci| {
            Packet::KeyframeRequest {
                ssrc: u32::from_be_bytes([fci[0], fci[1], fci[2], fci[3]]),
            }
        })),
        _ => {}
    }
    Some(())
}

fn parse_reports(body: &[u8], count: usize, out: &mut Vec<Packet>) -> Option<()> {
    for b in body.get(..24 * count)?.as_chunks::<24>().0 {
        let loss = be32(b, 4)?;
        out.push(Packet::ReportBlock(ReportBlock {
            ssrc: be32(b, 0)?,
            fraction_lost: (loss >> 24) as u8,
            cumulative_lost: loss & 0xff_ffff,
            highest_seq: be32(b, 8)?,
            jitter: be32(b, 12)?,
            last_sr: be32(b, 16)?,
            delay_since_last_sr: be32(b, 20)?,
        }));
    }
    Some(())
}

fn be32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// 공통 헤더를 쓰고, 본문을 채운 뒤 길이를 기록한다.
fn write(out: &mut Vec<u8>, count: u8, kind: u8, words: &[u32], tail: &[u8]) {
    let start = out.len();
    out.extend_from_slice(&[0x80 | count, kind, 0, 0]);
    for w in words {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out.extend_from_slice(tail);
    out.resize(start + (out.len() - start).next_multiple_of(4), 0);
    let len = ((out.len() - start) / 4 - 1) as u16;
    out[start + 2..start + 4].copy_from_slice(&len.to_be_bytes());
}

pub fn write_sender_report(
    out: &mut Vec<u8>,
    ssrc: u32,
    ntp: u64,
    rtp: u32,
    packets: u32,
    octets: u32,
) {
    let words = [ssrc, (ntp >> 32) as u32, ntp as u32, rtp, packets, octets];
    write(out, 0, SR, &words, &[]);
}

pub fn write_receiver_report(out: &mut Vec<u8>, sender: u32, reports: &[ReportBlock]) {
    let mut words = vec![sender];
    let reports = &reports[..reports.len().min(31)];
    for r in reports {
        words.extend([
            r.ssrc,
            (r.fraction_lost as u32) << 24 | r.cumulative_lost.min(0x7f_ffff),
            r.highest_seq,
            r.jitter,
            r.last_sr,
            r.delay_since_last_sr,
        ]);
    }
    write(out, reports.len() as u8, RR, &words, &[]);
}

pub fn write_cname(out: &mut Vec<u8>, ssrc: u32, cname: &str) {
    let mut item = vec![1, cname.len() as u8];
    item.extend_from_slice(cname.as_bytes());
    item.push(0);
    write(out, 1, SDES, &[ssrc], &item);
}

pub fn write_bye(out: &mut Vec<u8>, ssrc: u32) {
    write(out, 1, BYE, &[ssrc], &[]);
}

pub fn write_pli(out: &mut Vec<u8>, sender: u32, media: u32) {
    write(out, 1, PSFB, &[sender, media], &[]);
}

/// `lost`는 (순환을 고려해) 오름차순이어야 비트마스크로 잘 묶인다.
pub fn write_nack(out: &mut Vec<u8>, sender: u32, media: u32, lost: &[u16]) {
    let mut items: Vec<(u16, u16)> = Vec::new();
    for &seq in lost {
        if let Some((first, mask)) = items.last_mut() {
            let gap = seq.wrapping_sub(*first);
            if (1..=16).contains(&gap) {
                *mask |= 1 << (gap - 1);
                continue;
            }
        }
        items.push((seq, 0));
    }
    let mut words = vec![sender, media];
    words.extend(items.iter().map(|(f, m)| (*f as u32) << 16 | *m as u32));
    write(out, 1, RTPFB, &words, &[]);
}

pub fn write_transport_feedback(out: &mut Vec<u8>, sender: u32, media: u32, fci: &[u8]) {
    write(out, 15, RTPFB, &[sender, media], fci);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compound_roundtrip() {
        let report = ReportBlock {
            ssrc: 7,
            fraction_lost: 25,
            cumulative_lost: 300,
            highest_seq: 0x1_0005,
            jitter: 9,
            last_sr: 11,
            delay_since_last_sr: 12,
        };
        let lost = [65530, 65535, 2, 100];
        let mut buf = Vec::new();
        write_sender_report(&mut buf, 5, 0x1122_3344_5566_7788, 42, 1, 2);
        write_cname(&mut buf, 5, "my-ms");
        write_receiver_report(&mut buf, 1, &[report]);
        write_nack(&mut buf, 1, 7, &lost);
        write_pli(&mut buf, 1, 7);
        write_bye(&mut buf, 5);
        assert_eq!(
            parse(&buf),
            vec![
                Packet::SenderReport {
                    ssrc: 5,
                    ntp: 0x1122_3344_5566_7788,
                    rtp: 42
                },
                Packet::ReportBlock(report),
                Packet::Nack {
                    ssrc: 7,
                    lost: lost.to_vec()
                },
                Packet::KeyframeRequest { ssrc: 7 },
            ]
        );
    }

    #[test]
    fn malformed_input_never_panics() {
        let mut buf = Vec::new();
        write_sender_report(&mut buf, 5, 1, 2, 3, 4);
        write_receiver_report(&mut buf, 1, &[ReportBlock::default()]);
        write_nack(&mut buf, 1, 7, &[1, 2, 3]);
        for at in 0..buf.len() {
            parse(&buf[..at]);
            for value in 0..=255 {
                let mut bad = buf.clone();
                bad[at] = value;
                parse(&bad);
            }
        }
    }
}
