//! SFU가 페이로드에서 알아야 하는 최소한: 키프레임 시작 여부와 VP8 디스크립터.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Audio,
    Video,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Opus,
    Vp8,
    Vp9,
    H264,
    Av1,
}

impl Codec {
    pub fn from_name(name: &str) -> Option<Codec> {
        [Codec::Opus, Codec::Vp8, Codec::Vp9, Codec::H264, Codec::Av1]
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(name))
    }

    pub fn name(self) -> &'static str {
        match self {
            Codec::Opus => "opus",
            Codec::Vp8 => "VP8",
            Codec::Vp9 => "VP9",
            Codec::H264 => "H264",
            Codec::Av1 => "AV1",
        }
    }

    pub fn kind(self) -> MediaKind {
        match self {
            Codec::Opus => MediaKind::Audio,
            _ => MediaKind::Video,
        }
    }

    pub fn clock_rate(self) -> u32 {
        match self {
            Codec::Opus => 48_000,
            _ => 90_000,
        }
    }

    /// VP9는 레이어를 바꾸면 picture ID와 참조 구조까지 다시 써야 하므로 단일 레이어만 받는다.
    pub fn supports_simulcast(self) -> bool {
        matches!(self, Codec::Vp8 | Codec::H264 | Codec::Av1)
    }

    /// 이 패킷부터 디코딩을 시작할 수 있는가. 오디오는 항상 가능하다.
    pub fn starts_keyframe(self, payload: &[u8]) -> bool {
        match self {
            Codec::Opus => true,
            Codec::Vp8 => vp8_keyframe(payload),
            Codec::Vp9 => vp9_keyframe(payload).unwrap_or(false),
            Codec::H264 => h264_keyframe(payload),
            // AV1 aggregation header의 N 비트: 새 coded video sequence의 첫 패킷.
            Codec::Av1 => payload.first().is_some_and(|b| b & 0x08 != 0),
        }
    }
}

fn vp8_keyframe(payload: &[u8]) -> bool {
    let Some(desc) = Vp8Descriptor::parse(payload) else {
        return false;
    };
    // S=1, PID=0 이면 프레임의 첫 바이트이고, 그 최하위 비트가 0이면 키프레임이다.
    payload[0] & 0x17 == 0x10 && payload.get(desc.len).is_some_and(|b| b & 1 == 0)
}

fn vp9_keyframe(payload: &[u8]) -> Option<bool> {
    let first = *payload.first()?;
    let (has_pid, inter, has_layers, begin) = (
        first & 0x80 != 0,
        first & 0x40 != 0,
        first & 0x20 != 0,
        first & 0x08 != 0,
    );
    let mut at = 1;
    if has_pid {
        at += if payload.get(at)? & 0x80 != 0 { 2 } else { 1 };
    }
    let spatial = if has_layers {
        (payload.get(at)? >> 1) & 7
    } else {
        0
    };
    Some(!inter && begin && spatial == 0)
}

fn h264_keyframe(payload: &[u8]) -> bool {
    let starts = |nal: u8| matches!(nal & 0x1f, 5 | 7);
    match payload.first().map(|b| b & 0x1f) {
        Some(24) => {
            let mut rest = &payload[1..];
            while let [hi, lo, body @ ..] = rest {
                let len = u16::from_be_bytes([*hi, *lo]) as usize;
                let Some(nal) = body.get(..len) else {
                    return false;
                };
                if nal.first().is_some_and(|b| starts(*b)) {
                    return true;
                }
                rest = &body[len..];
            }
            false
        }
        Some(28) => payload.get(1).is_some_and(|b| b & 0x80 != 0 && starts(*b)),
        Some(nal) => starts(nal),
        None => false,
    }
}

/// VP8 RTP 페이로드 디스크립터 (RFC 7741). 레이어 전환 시 번호를 이어 붙이려고 위치를 기억한다.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Vp8Descriptor {
    pub len: usize,
    pid_at: Option<(usize, bool)>,
    tl0_at: Option<usize>,
    key_at: Option<usize>,
    pub ids: Vp8Ids,
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Vp8Ids {
    pub picture_id: u16,
    pub tl0_pic_idx: u8,
    pub key_idx: u8,
}

impl Vp8Descriptor {
    pub fn parse(p: &[u8]) -> Option<Vp8Descriptor> {
        let mut d = Vp8Descriptor {
            len: 1,
            ..Default::default()
        };
        if p.first()? & 0x80 == 0 {
            return Some(d);
        }
        let flags = *p.get(1)?;
        let mut at = 2;
        if flags & 0x80 != 0 {
            let hi = *p.get(at)?;
            let long = hi & 0x80 != 0;
            d.pid_at = Some((at, long));
            d.ids.picture_id = (hi & 0x7f) as u16;
            at += 1;
            if long {
                d.ids.picture_id = d.ids.picture_id << 8 | *p.get(at)? as u16;
                at += 1;
            }
        }
        if flags & 0x40 != 0 {
            d.tl0_at = Some(at);
            d.ids.tl0_pic_idx = *p.get(at)?;
            at += 1;
        }
        if flags & 0x30 != 0 {
            d.key_at = Some(at);
            d.ids.key_idx = p.get(at)? & 0x1f;
            at += 1;
        }
        d.len = at;
        Some(d)
    }

    /// `payload`는 `parse`에 넣은 것과 같은 내용의 사본이어야 한다.
    pub fn patch(&self, payload: &mut [u8], ids: Vp8Ids) {
        match self.pid_at {
            Some((at, true)) => {
                payload[at..at + 2].copy_from_slice(&(ids.picture_id | 0x8000).to_be_bytes())
            }
            Some((at, false)) => payload[at] = (ids.picture_id & 0x7f) as u8,
            None => {}
        }
        if let Some(at) = self.tl0_at {
            payload[at] = ids.tl0_pic_idx;
        }
        if let Some(at) = self.key_at {
            payload[at] = payload[at] & 0xe0 | ids.key_idx & 0x1f;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vp8_descriptor_roundtrip() {
        // X=1 S=1, I/L/T/K 모두 있음, 15비트 PID.
        let mut p = vec![0x90, 0xf0, 0x81, 0x02, 0x33, 0x65, 0x10, 0xaa];
        let d = Vp8Descriptor::parse(&p).unwrap();
        assert_eq!(d.len, 6);
        assert_eq!(
            d.ids,
            Vp8Ids {
                picture_id: 0x102,
                tl0_pic_idx: 0x33,
                key_idx: 5
            }
        );
        let ids = Vp8Ids {
            picture_id: 0x7fff,
            tl0_pic_idx: 1,
            key_idx: 31,
        };
        d.patch(&mut p, ids);
        assert_eq!(Vp8Descriptor::parse(&p).unwrap().ids, ids);
        assert_eq!(p[5] & 0xe0, 0x60, "temporal layer bits are preserved");
        assert_eq!(&p[6..], [0x10, 0xaa]);
    }

    #[test]
    fn keyframe_detection() {
        let cases: &[(Codec, &[u8], bool)] = &[
            (Codec::Vp8, &[0x10, 0x00], true),
            (Codec::Vp8, &[0x10, 0x01], false),
            (Codec::Vp8, &[0x00, 0x00], false),
            (Codec::Vp8, &[0x11, 0x00], false),
            (Codec::H264, &[0x67, 0x42], true),
            (Codec::H264, &[0x41, 0x9a], false),
            (Codec::H264, &[0x78, 0, 2, 0x67, 0x42, 0, 1, 0x68], true),
            (Codec::H264, &[0x78, 0, 9, 0x67], false),
            (Codec::H264, &[0x7c, 0x85], true),
            (Codec::H264, &[0x7c, 0x05], false),
            (Codec::Vp9, &[0x88, 0x01], true),
            (Codec::Vp9, &[0xc8, 0x01], false),
            (Codec::Vp9, &[0xa8, 0x01, 0x02], false),
            (Codec::Av1, &[0x18], true),
            (Codec::Av1, &[0x10], false),
        ];
        for (codec, payload, expected) in cases {
            assert_eq!(
                codec.starts_keyframe(payload),
                *expected,
                "{codec:?} {payload:x?}"
            );
        }
    }

    #[test]
    fn short_payloads_never_panic() {
        for codec in [Codec::Vp8, Codec::Vp9, Codec::H264, Codec::Av1] {
            for a in 0..=255u8 {
                for b in [0u8, 0x7f, 0x80, 0xff] {
                    for n in 0..=4 {
                        codec.starts_keyframe(&[a, b, b, b][..n]);
                    }
                }
            }
        }
    }
}
