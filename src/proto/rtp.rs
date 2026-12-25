//! RTP 헤더와 헤더 확장 (RFC 3550, RFC 8285).

use std::ops::Range;

pub const HEADER_LEN: usize = 12;

/// RFC 5761: RTCP는 두 번째 바이트가 192..=223.
pub fn is_rtcp(buf: &[u8]) -> bool {
    buf.len() >= 8 && (192..=223).contains(&buf[1])
}

/// SDP에서 협상한 헤더 확장 ID. 0은 미사용.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct ExtIds {
    pub mid: u8,
    pub rid: u8,
    pub repaired_rid: u8,
    pub twcc: u8,
    pub audio_level: u8,
    pub orientation: u8,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Extensions<'a> {
    pub mid: Option<&'a str>,
    pub rid: Option<&'a str>,
    pub repaired_rid: Option<&'a str>,
    pub twcc: Option<u16>,
    pub audio_level: Option<u8>,
    pub orientation: Option<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    ext_profile: u16,
    ext: Range<usize>,
    pub payload: Range<usize>,
}

impl Header {
    pub fn parse(buf: &[u8]) -> Option<Header> {
        if buf.len() < HEADER_LEN || buf[0] >> 6 != 2 {
            return None;
        }
        let mut at = HEADER_LEN + 4 * (buf[0] & 0x0f) as usize;
        let mut ext_profile = 0;
        let mut ext = 0..0;
        if buf[0] & 0x10 != 0 {
            let head = buf.get(at..at + 4)?;
            ext_profile = u16::from_be_bytes([head[0], head[1]]);
            let len = 4 * u16::from_be_bytes([head[2], head[3]]) as usize;
            ext = at + 4..at + 4 + len;
            at = ext.end;
        }
        let mut end = buf.len();
        if buf[0] & 0x20 != 0 {
            let pad = *buf.last()? as usize;
            if pad == 0 {
                return None;
            }
            end = end.checked_sub(pad)?;
        }
        if at > end {
            return None;
        }
        Some(Header {
            marker: buf[1] & 0x80 != 0,
            payload_type: buf[1] & 0x7f,
            sequence: u16::from_be_bytes([buf[2], buf[3]]),
            timestamp: u32::from_be_bytes(buf[4..8].try_into().ok()?),
            ssrc: u32::from_be_bytes(buf[8..12].try_into().ok()?),
            ext_profile,
            ext,
            payload: at..end,
        })
    }

    pub fn extensions<'a>(&self, buf: &'a [u8], ids: &ExtIds) -> Extensions<'a> {
        let mut out = Extensions::default();
        let mut ext = &buf[self.ext.clone()];
        let two_byte = match self.ext_profile {
            0xBEDE => false,
            p if p & 0xfff0 == 0x1000 => true,
            _ => return out,
        };
        while let Some(&first) = ext.first() {
            if first == 0 {
                ext = &ext[1..];
                continue;
            }
            let (id, len, head) = if two_byte {
                let Some(&len) = ext.get(1) else { break };
                (first, len as usize, 2)
            } else {
                (first >> 4, (first & 0x0f) as usize + 1, 1)
            };
            if !two_byte && id == 15 {
                break;
            }
            let Some(value) = ext.get(head..head + len) else {
                break;
            };
            ext = &ext[head + len..];
            let text = || std::str::from_utf8(value).ok();
            if id == ids.mid {
                out.mid = text();
            } else if id == ids.rid {
                out.rid = text();
            } else if id == ids.repaired_rid {
                out.repaired_rid = text();
            } else if id == ids.twcc {
                out.twcc = value.try_into().ok().map(u16::from_be_bytes);
            } else if id == ids.audio_level {
                out.audio_level = value.first().copied();
            } else if id == ids.orientation {
                out.orientation = value.first().copied();
            }
        }
        out
    }
}

/// 헤더와 확장을 `out`에 새로 쓴다. 페이로드는 호출자가 뒤에 덧붙인다.
pub fn write_header(
    out: &mut Vec<u8>,
    marker: bool,
    payload_type: u8,
    sequence: u16,
    timestamp: u32,
    ssrc: u32,
    extensions: &[(u8, &[u8])],
) {
    out.clear();
    let used = || {
        extensions
            .iter()
            .filter(|(id, v)| *id != 0 && !v.is_empty())
    };
    let has_ext = used().next().is_some();
    out.push(if has_ext { 0x90 } else { 0x80 });
    out.push(payload_type | if marker { 0x80 } else { 0 });
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());
    if !has_ext {
        return;
    }
    let two_byte = used().any(|(id, v)| *id > 14 || v.len() > 16);
    let profile: u16 = if two_byte { 0x1000 } else { 0xBEDE };
    out.extend_from_slice(&profile.to_be_bytes());
    let len_at = out.len();
    out.extend_from_slice(&[0, 0]);
    for (id, value) in used() {
        if two_byte {
            out.extend_from_slice(&[*id, value.len() as u8]);
        } else {
            out.push(id << 4 | (value.len() - 1) as u8);
        }
        out.extend_from_slice(value);
    }
    let start = len_at + 2;
    out.resize(start + (out.len() - start).next_multiple_of(4), 0);
    let words = ((out.len() - start) / 4) as u16;
    out[len_at..start].copy_from_slice(&words.to_be_bytes());
}

/// 16비트 시퀀스를 단조 증가하는 64비트로 확장한다.
#[derive(Debug, Default, Clone)]
pub struct SeqUnwrapper {
    highest: Option<u64>,
}

impl SeqUnwrapper {
    pub fn unwrap(&mut self, seq: u16) -> u64 {
        let value = match self.highest {
            // 시작 직후 순서가 뒤바뀌어도 음수가 되지 않게 여유를 둔다.
            None => (1 << 16) + seq as u64,
            Some(high) => {
                let delta = seq.wrapping_sub(high as u16) as i16;
                high.saturating_add_signed(delta as i64)
            }
        };
        self.highest = Some(self.highest.map_or(value, |h| h.max(value)));
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: ExtIds = ExtIds {
        mid: 4,
        rid: 10,
        repaired_rid: 11,
        twcc: 3,
        audio_level: 1,
        orientation: 13,
    };

    #[test]
    fn write_then_parse() {
        for ids in [IDS, ExtIds { rid: 20, ..IDS }] {
            let mut buf = Vec::new();
            let exts: [(u8, &[u8]); 4] = [
                (ids.mid, b"0"),
                (ids.rid, b"hi"),
                (0, b"skipped"),
                (ids.twcc, &[1, 2]),
            ];
            write_header(&mut buf, true, 96, 65535, 1234, 99, &exts);
            buf.extend_from_slice(b"payload");
            let h = Header::parse(&buf).unwrap();
            assert_eq!(
                (h.marker, h.payload_type, h.sequence, h.timestamp, h.ssrc),
                (true, 96, 65535, 1234, 99)
            );
            assert_eq!(&buf[h.payload.clone()], b"payload");
            let ext = h.extensions(&buf, &ids);
            assert_eq!(
                (ext.mid, ext.rid, ext.twcc),
                (Some("0"), Some("hi"), Some(0x0102))
            );
            assert_eq!(ext.audio_level, None);
        }
    }

    #[test]
    fn strips_padding() {
        let mut buf = Vec::new();
        write_header(&mut buf, false, 96, 1, 2, 3, &[]);
        buf[0] |= 0x20;
        buf.extend_from_slice(&[9, 9, 0, 0, 3]);
        assert_eq!(Header::parse(&buf).unwrap().payload, 12..14);
        *buf.last_mut().unwrap() = 200;
        assert!(Header::parse(&buf).is_none());
    }

    #[test]
    fn malformed_input_never_panics() {
        let mut buf = Vec::new();
        write_header(&mut buf, true, 96, 1, 2, 3, &[(4, b"0"), (10, b"hi")]);
        buf.extend_from_slice(&[1; 20]);
        for at in 0..buf.len() {
            for value in 0..=255 {
                let mut bad = buf.clone();
                bad[at] = value;
                for end in [at, bad.len()] {
                    if let Some(h) = Header::parse(&bad[..end]) {
                        h.extensions(&bad[..end], &IDS);
                    }
                }
            }
        }
    }

    #[test]
    fn unwraps_across_wraparound() {
        let mut u = SeqUnwrapper::default();
        let a = u.unwrap(65534);
        assert_eq!(u.unwrap(1), a + 3);
        assert_eq!(u.unwrap(65535), a + 1);
        assert_eq!(u.unwrap(2), a + 4);
    }
}
