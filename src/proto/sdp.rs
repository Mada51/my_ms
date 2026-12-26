//! WHIP/WHEP에 필요한 SDP offer 해석과 answer 생성 (RFC 8866, RFC 9429).
//!
//! 서버는 항상 answerer이고, m-line마다 코덱을 하나만 골라 협상을 단순하게 유지한다.

use std::fmt::Write;
use std::net::SocketAddr;

use super::codec::{Codec, MediaKind};
use super::dtls::Fingerprint;
use super::rtp::ExtIds;

const EXT_MID: &str = "urn:ietf:params:rtp-hdrext:sdes:mid";
const EXT_RID: &str = "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id";
const EXT_REPAIRED_RID: &str = "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id";
const EXT_TWCC: &str = "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";
const EXT_AUDIO_LEVEL: &str = "urn:ietf:params:rtp-hdrext:ssrc-audio-level";
const EXT_ORIENTATION: &str = "urn:3gpp:video-orientation";

/// 시뮬캐스트 레이어 상한. 브라우저와 OBS 모두 3개 이하를 쓴다.
pub const MAX_LAYERS: usize = 3;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum SdpError {
    #[error("malformed SDP: {0}")]
    Malformed(&'static str),
    #[error("unsupported SDP: {0}")]
    Unsupported(&'static str),
}

#[derive(Debug, Clone, Default)]
struct PayloadType {
    pt: u8,
    encoding: String,
    clock_rate: u32,
    fmtp: String,
    feedback: Vec<String>,
}

impl PayloadType {
    fn param(&self, name: &str) -> Option<&str> {
        fmtp_param(&self.fmtp, name)
    }

    fn codec(&self) -> Option<Codec> {
        Codec::from_name(&self.encoding).filter(|c| c.clock_rate() == self.clock_rate)
    }

    fn has_feedback(&self, name: &str) -> bool {
        self.feedback.iter().any(|f| f == name)
    }

    /// `other`로 만든 비트스트림을 이 payload type으로 보내도 되는가.
    fn compatible(&self, other: &CodecParams) -> bool {
        if self.codec() != Some(other.codec) {
            return false;
        }
        let same = |name: &str, default: &str| {
            self.param(name)
                .unwrap_or(default)
                .eq_ignore_ascii_case(fmtp_param(&other.fmtp, name).unwrap_or(default))
        };
        match other.codec {
            Codec::H264 => {
                same("packetization-mode", "0")
                    && h264_profile(self.param("profile-level-id"))
                        == h264_profile(fmtp_param(&other.fmtp, "profile-level-id"))
            }
            Codec::Vp9 => same("profile-id", "0"),
            Codec::Av1 => same("profile", "0"),
            Codec::Opus | Codec::Vp8 => true,
        }
    }
}

fn fmtp_param<'a>(fmtp: &'a str, name: &str) -> Option<&'a str> {
    fmtp.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

/// 디코더 호환성은 profile_idc로 갈린다. Baseline의 constraint 비트와 레벨은 무시한다.
fn h264_profile(profile_level_id: Option<&str>) -> String {
    profile_level_id
        .unwrap_or("42000a")
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Default)]
struct Section {
    /// `m=` 다음의 미디어 종류 (audio, video, application ...).
    media: String,
    protocol: String,
    formats: Vec<String>,
    mid: String,
    direction: Direction,
    payloads: Vec<PayloadType>,
    ext: ExtIds,
    ext_lines: Vec<(u8, String)>,
    layers: Vec<String>,
    ufrag: Option<String>,
    pwd: Option<String>,
    fingerprint: Option<Fingerprint>,
    setup: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum Direction {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CodecParams {
    pub codec: Codec,
    pub fmtp: String,
}

#[derive(Debug)]
pub struct Offer {
    pub ice_ufrag: String,
    pub ice_pwd: String,
    pub fingerprint: Fingerprint,
    sections: Vec<Section>,
}

/// 협상이 끝난 m-line 하나.
#[derive(Debug, Clone)]
pub struct Media {
    section: usize,
    pub mid: String,
    pub params: CodecParams,
    pub payload_type: u8,
    pub rtx_payload_type: Option<u8>,
    pub ext: ExtIds,
    pub nack: bool,
    pub twcc: bool,
    /// 시뮬캐스트 rid. 시뮬캐스트가 아니면 비어 있다.
    pub layers: Vec<String>,
}

impl Offer {
    pub fn parse(sdp: &str) -> Result<Offer, SdpError> {
        let mut session = Section::default();
        let mut sections: Vec<Section> = Vec::new();
        let mut version = false;
        for line in sdp.lines().map(str::trim_end) {
            let Some((kind, value)) = line.split_once('=') else {
                continue;
            };
            match kind {
                "v" => version = true,
                "m" => sections.push(parse_media(value)?),
                "a" => {
                    let section = sections.last_mut().unwrap_or(&mut session);
                    let (name, value) = value.split_once(':').unwrap_or((value, ""));
                    parse_attribute(section, name, value)?;
                }
                _ => {}
            }
        }
        if !version {
            return Err(SdpError::Malformed("missing v= line"));
        }
        // BUNDLE만 지원하므로 전송 속성은 처음 나온 것을 쓰면 된다.
        let all = || std::iter::once(&session).chain(&sections);
        let find = |f: fn(&Section) -> Option<String>| all().find_map(f);
        let offer = Offer {
            ice_ufrag: credential(find(|s| s.ufrag.clone()), "bad ice-ufrag")?,
            ice_pwd: credential(find(|s| s.pwd.clone()), "bad ice-pwd")?,
            fingerprint: all()
                .find_map(|s| s.fingerprint.clone())
                .ok_or(SdpError::Unsupported("no SHA-2 fingerprint"))?,
            sections: sections.clone(),
        };
        if find(|s| s.setup.clone()).is_some_and(|s| s == "passive") {
            return Err(SdpError::Unsupported("server must be the DTLS server"));
        }
        if sections.is_empty() {
            return Err(SdpError::Malformed("no media sections"));
        }
        Ok(offer)
    }

    /// 퍼블리셔 offer에서 오디오·비디오를 하나씩 고른다. 코덱은 offer의 우선순위를 따른다.
    pub fn accept_publisher(&self) -> Vec<Media> {
        self.accept(
            |s| matches!(s.direction, Direction::SendOnly | Direction::SendRecv),
            |s| s.payloads.iter().find(|p| p.codec().is_some()),
        )
    }

    /// 구독자 offer에서 소스와 같은 코덱을 받을 수 있는 m-line을 고른다.
    pub fn accept_subscriber(&self, sources: &[CodecParams]) -> Vec<Media> {
        self.accept(
            |s| matches!(s.direction, Direction::RecvOnly | Direction::SendRecv),
            |s| {
                s.payloads
                    .iter()
                    .find(|p| sources.iter().any(|src| p.compatible(src)))
            },
        )
    }

    fn accept<'a>(
        &'a self,
        direction: impl Fn(&Section) -> bool,
        choose: impl Fn(&'a Section) -> Option<&'a PayloadType>,
    ) -> Vec<Media> {
        let mut out: Vec<Media> = Vec::new();
        for (index, s) in self.sections.iter().enumerate() {
            if !direction(s) || !s.protocol.ends_with("RTP/SAVPF") {
                continue;
            }
            let Some((pt, codec)) = choose(s).and_then(|p| Some((p, p.codec()?))) else {
                continue;
            };
            let expected = match codec.kind() {
                MediaKind::Audio => "audio",
                MediaKind::Video => "video",
            };
            if s.media != expected || out.iter().any(|m| m.kind() == codec.kind()) {
                continue;
            }
            let rtx = s.payloads.iter().find(|p| {
                p.encoding.eq_ignore_ascii_case("rtx")
                    && p.param("apt").and_then(|a| a.parse().ok()) == Some(pt.pt)
            });
            let layers = if codec.supports_simulcast() && s.ext.rid != 0 {
                s.layers.iter().take(MAX_LAYERS).cloned().collect()
            } else {
                Vec::new()
            };
            let nack = pt.has_feedback("nack");
            out.push(Media {
                section: index,
                mid: s.mid.clone(),
                params: CodecParams {
                    codec,
                    fmtp: pt.fmtp.clone(),
                },
                payload_type: pt.pt,
                rtx_payload_type: rtx.filter(|_| nack).map(|p| p.pt),
                ext: s.ext,
                nack,
                twcc: s.ext.twcc != 0 && pt.has_feedback("transport-cc"),
                layers,
            });
        }
        out
    }
}

fn parse_media(value: &str) -> Result<Section, SdpError> {
    let mut parts = value.split_ascii_whitespace();
    let (Some(media), Some(_port), Some(protocol)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(SdpError::Malformed("bad m= line"));
    };
    let formats: Vec<String> = parts.map(str::to_owned).collect();
    let payloads = formats
        .iter()
        .filter_map(|f| f.parse().ok())
        .filter(|pt| *pt < 128)
        .map(|pt| PayloadType {
            pt,
            ..Default::default()
        })
        .collect();
    Ok(Section {
        media: media.to_owned(),
        protocol: protocol.to_owned(),
        formats,
        payloads,
        ..Default::default()
    })
}

fn parse_attribute(s: &mut Section, name: &str, value: &str) -> Result<(), SdpError> {
    let payload = |s: &mut Section, pt: &str| -> Option<usize> {
        let pt: u8 = pt.parse().ok()?;
        s.payloads.iter().position(|p| p.pt == pt)
    };
    let (head, rest) = value.split_once(' ').unwrap_or((value, ""));
    match name {
        "ice-ufrag" => s.ufrag = Some(value.to_owned()),
        "ice-pwd" => s.pwd = Some(value.to_owned()),
        "fingerprint" if s.fingerprint.is_none() => s.fingerprint = Fingerprint::parse(value),
        "setup" => s.setup = Some(value.to_owned()),
        "mid" => {
            // 그대로 answer에 되돌려 쓰므로 길이와 문자를 제한한다.
            if value.is_empty() || value.len() > 16 || !value.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(SdpError::Malformed("bad mid"));
            }
            s.mid = value.to_owned();
        }
        "sendrecv" => s.direction = Direction::SendRecv,
        "sendonly" => s.direction = Direction::SendOnly,
        "recvonly" => s.direction = Direction::RecvOnly,
        "inactive" => s.direction = Direction::Inactive,
        "rtpmap" => {
            if let Some(i) = payload(s, head) {
                let mut parts = rest.split('/');
                s.payloads[i].encoding = parts.next().unwrap_or("").to_owned();
                s.payloads[i].clock_rate = parts
                    .next()
                    .and_then(|c| c.trim().parse().ok())
                    .unwrap_or(0);
            }
        }
        "fmtp" => {
            if let Some(i) = payload(s, head) {
                s.payloads[i].fmtp = rest.to_owned();
            }
        }
        "rtcp-fb" => {
            if head == "*" {
                for p in &mut s.payloads {
                    p.feedback.push(rest.to_owned());
                }
            } else if let Some(i) = payload(s, head) {
                s.payloads[i].feedback.push(rest.to_owned());
            }
        }
        "extmap" => {
            let id = head.split('/').next().and_then(|id| id.parse::<u8>().ok());
            let uri = rest.split(' ').next().unwrap_or("");
            let Some(id) = id.filter(|id| *id != 0 && *id != 15) else {
                return Ok(());
            };
            let slot = match uri {
                EXT_MID => &mut s.ext.mid,
                EXT_RID => &mut s.ext.rid,
                EXT_REPAIRED_RID => &mut s.ext.repaired_rid,
                EXT_TWCC => &mut s.ext.twcc,
                EXT_AUDIO_LEVEL => &mut s.ext.audio_level,
                EXT_ORIENTATION => &mut s.ext.orientation,
                _ => return Ok(()),
            };
            *slot = id;
            s.ext_lines.push((id, uri.to_owned()));
        }
        "simulcast" => {
            // `send a;b,c;~d recv ...` 에서 대안(,)은 첫 번째만, 일시정지(~)는 표시만 떼고 쓴다.
            let mut parts = value.split_ascii_whitespace();
            while let (Some(direction), Some(list)) = (parts.next(), parts.next()) {
                if direction == "send" {
                    s.layers = list
                        .split(';')
                        .filter_map(|alt| alt.split(',').next())
                        .map(|rid| rid.trim_start_matches('~').to_owned())
                        .filter(|rid| {
                            (1..=16).contains(&rid.len())
                                && rid
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                        })
                        .collect();
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// 구독자에게 보낼 트랙의 식별자.
#[derive(Debug, Clone, Copy)]
pub struct SendIds {
    pub ssrc: u32,
    pub rtx_ssrc: u32,
}

pub struct AnswerParams<'a> {
    pub ice_ufrag: &'a str,
    pub ice_pwd: &'a str,
    pub fingerprint: &'a str,
    pub candidates: &'a [SocketAddr],
    /// 퍼블리셔에게 요구하는 비디오 상한(kbps).
    pub max_video_kbps: Option<u32>,
}

/// `media`에 없는 m-line은 거절(port 0)한다. `send`가 있으면 sendonly, 없으면 recvonly이다.
pub fn answer(
    offer: &Offer,
    media: &[Media],
    send: Option<&[SendIds]>,
    params: &AnswerParams,
) -> String {
    let mut out = String::with_capacity(4096);
    let mids: Vec<&str> = media.iter().map(|m| m.mid.as_str()).collect();
    let session = super::random_u32();
    let _ = write!(
        out,
        "v=0\r\no=- {session} 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE {}\r\n\
         a=extmap-allow-mixed\r\na=msid-semantic: WMS *\r\na=ice-lite\r\n",
        mids.join(" ")
    );
    for (index, section) in offer.sections.iter().enumerate() {
        match media.iter().position(|m| m.section == index) {
            Some(i) => {
                let ids = send.map(|ids| ids[i]);
                write_accepted(&mut out, section, &media[i], ids, params);
            }
            None => {
                let _ = write!(
                    out,
                    "m={} 0 {} {}\r\nc=IN IP4 0.0.0.0\r\na=inactive\r\na=mid:{}\r\n",
                    section.media,
                    section.protocol,
                    section.formats.join(" "),
                    section.mid
                );
            }
        }
    }
    out
}

fn write_accepted(
    out: &mut String,
    section: &Section,
    m: &Media,
    send: Option<SendIds>,
    params: &AnswerParams,
) {
    let mut line = |text: std::fmt::Arguments| {
        let _ = out.write_fmt(text);
        out.push_str("\r\n");
    };
    let pt = m.payload_type;
    let port = params.candidates.first().map_or(9, |c| c.port());
    match m.rtx_payload_type {
        Some(rtx) => line(format_args!(
            "m={} {port} {} {pt} {rtx}",
            section.media, section.protocol
        )),
        None => line(format_args!(
            "m={} {port} {} {pt}",
            section.media, section.protocol
        )),
    }
    line(format_args!("c=IN IP4 0.0.0.0"));
    if let (Some(kbps), MediaKind::Video, None) = (params.max_video_kbps, m.kind(), send) {
        line(format_args!("b=AS:{kbps}"));
        line(format_args!("b=TIAS:{}", kbps as u64 * 1000));
    }
    line(format_args!("a=mid:{}", m.mid));
    line(format_args!("a=ice-ufrag:{}", params.ice_ufrag));
    line(format_args!("a=ice-pwd:{}", params.ice_pwd));
    line(format_args!("a=fingerprint:{}", params.fingerprint));
    line(format_args!("a=setup:passive"));
    line(format_args!("a=rtcp-mux"));
    line(format_args!("a=rtcp-rsize"));
    line(format_args!(
        "a={}",
        if send.is_some() {
            "sendonly"
        } else {
            "recvonly"
        }
    ));

    let codec = m.params.codec;
    let channels = if codec == Codec::Opus { "/2" } else { "" };
    line(format_args!(
        "a=rtpmap:{pt} {}/{}{channels}",
        codec.name(),
        codec.clock_rate()
    ));
    if !m.params.fmtp.is_empty() {
        line(format_args!("a=fmtp:{pt} {}", m.params.fmtp));
    }
    if m.twcc {
        line(format_args!("a=rtcp-fb:{pt} transport-cc"));
    }
    if m.nack {
        line(format_args!("a=rtcp-fb:{pt} nack"));
    }
    if m.kind() == MediaKind::Video {
        line(format_args!("a=rtcp-fb:{pt} nack pli"));
        line(format_args!("a=rtcp-fb:{pt} ccm fir"));
    }
    if let Some(rtx) = m.rtx_payload_type {
        line(format_args!("a=rtpmap:{rtx} rtx/{}", codec.clock_rate()));
        line(format_args!("a=fmtp:{rtx} apt={pt}"));
    }
    for (id, uri) in &section.ext_lines {
        let rid_ext = uri == EXT_RID || uri == EXT_REPAIRED_RID;
        if (rid_ext && m.layers.is_empty()) || (uri == EXT_TWCC && !m.twcc) {
            continue;
        }
        line(format_args!("a=extmap:{id} {uri}"));
    }
    if !m.layers.is_empty() && send.is_none() {
        for rid in &m.layers {
            line(format_args!("a=rid:{rid} recv"));
        }
        line(format_args!("a=simulcast:recv {}", m.layers.join(";")));
    }
    if let Some(SendIds { ssrc, rtx_ssrc }) = send {
        line(format_args!("a=msid:my-ms {}", section.media));
        // libwebrtc는 처음 나온 SSRC를 주 스트림으로 보므로 RTX는 반드시 뒤에 와야 한다.
        line(format_args!("a=ssrc:{ssrc} cname:{CNAME}"));
        if m.rtx_payload_type.is_some() {
            line(format_args!("a=ssrc:{rtx_ssrc} cname:{CNAME}"));
            line(format_args!("a=ssrc-group:FID {ssrc} {rtx_ssrc}"));
        }
    }
    // 호스트 후보만 있으면 된다. 클라이언트가 먼저 연결하므로 서버는 prflx로 상대를 알아낸다.
    for (i, addr) in params.candidates.iter().enumerate() {
        let priority = (126u32 << 24) | ((65535 - i as u32) << 8) | 255;
        line(format_args!(
            "a=candidate:{} 1 udp {priority} {} {} typ host",
            i + 1,
            addr.ip(),
            addr.port()
        ));
    }
    line(format_args!("a=end-of-candidates"));
}

pub const CNAME: &str = "my-ms";

impl Media {
    pub fn kind(&self) -> MediaKind {
        self.params.codec.kind()
    }
}

/// ufrag는 우리가 보내는 STUN 요청에 실리므로 표준 상한(RFC 8839 5.4)을 넘으면 거절한다.
fn credential(value: Option<String>, error: &'static str) -> Result<String, SdpError> {
    value
        .filter(|v| (1..=256).contains(&v.len()))
        .ok_or(SdpError::Malformed(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 실제 Chromium이 만든 시뮬캐스트 offer.
    const CHROME: &str = include_str!("../../tests/data/chrome_simulcast_offer.sdp");

    fn params(candidates: &[SocketAddr]) -> AnswerParams<'_> {
        AnswerParams {
            ice_ufrag: "uf",
            ice_pwd: "pw",
            fingerprint: "sha-256 00",
            candidates,
            max_video_kbps: Some(2500),
        }
    }

    #[test]
    fn chrome_publisher() {
        let offer = Offer::parse(CHROME).unwrap();
        let media = offer.accept_publisher();
        assert_eq!(media.len(), 2);
        assert_eq!(media[0].params.codec, Codec::Opus);
        assert!(media[0].twcc && !media[0].nack);
        let video = &media[1];
        assert_eq!(video.params.codec, Codec::Vp8);
        assert_eq!(video.rtx_payload_type, Some(97));
        assert_eq!(video.layers, ["q", "h", "f"]);
        assert!(video.ext.rid != 0 && video.ext.repaired_rid != 0);

        let addr = ["203.0.113.5:5000".parse().unwrap()];
        let sdp = answer(&offer, &media, None, &params(&addr));
        for expected in [
            "a=group:BUNDLE 0 1\r\n",
            "a=ice-lite\r\n",
            "a=simulcast:recv q;h;f\r\n",
            "a=rid:q recv\r\n",
            "b=TIAS:2500000\r\n",
            "a=candidate:1 1 udp 2130706431 203.0.113.5 5000 typ host\r\n",
        ] {
            assert!(sdp.contains(expected), "missing {expected:?} in\n{sdp}");
        }
        assert!(!sdp.contains("a=ssrc:"));
    }

    #[test]
    fn subscriber_matches_source_codec() {
        let offer = CHROME.replace("a=sendonly", "a=recvonly");
        let offer = Offer::parse(&offer).unwrap();
        let h264 = |profile: &str| CodecParams {
            codec: Codec::H264,
            fmtp: format!("packetization-mode=1;profile-level-id={profile}"),
        };
        let media = offer.accept_subscriber(&[h264("42c01f")]);
        assert_eq!(media.len(), 1, "audio is rejected when the source has none");
        assert_eq!(media[0].payload_type, 102);
        assert!(offer.accept_subscriber(&[h264("7a001f")]).is_empty());

        let ids = [SendIds {
            ssrc: 111,
            rtx_ssrc: 222,
        }];
        let sdp = answer(&offer, &media, Some(&ids), &params(&[]));
        assert!(sdp.contains("a=group:BUNDLE 1\r\n"));
        assert!(sdp.contains("m=audio 0 UDP/TLS/RTP/SAVPF 111 63"));
        assert!(sdp.contains(
            "a=ssrc:111 cname:my-ms\r\na=ssrc:222 cname:my-ms\r\na=ssrc-group:FID 111 222\r\n"
        ));
        assert!(!sdp.contains("b=AS") && !sdp.contains("a=simulcast"));
    }

    #[test]
    fn rejects_unusable_offers() {
        assert!(Offer::parse("").is_err());
        assert!(Offer::parse("v=0\r\nm=audio\r\n").is_err());
        let no_fp: String = CHROME
            .lines()
            .filter(|l| !l.starts_with("a=fingerprint"))
            .map(|l| format!("{l}\r\n"))
            .collect();
        assert!(matches!(
            Offer::parse(&no_fp),
            Err(SdpError::Unsupported(_))
        ));
        assert!(Offer::parse(&CHROME.replace("actpass", "passive")).is_err());
        // 방향이 맞지 않으면 아무것도 수락하지 않는다.
        let offer = Offer::parse(CHROME).unwrap();
        let vp8 = CodecParams {
            codec: Codec::Vp8,
            fmtp: String::new(),
        };
        assert!(offer.accept_subscriber(&[vp8]).is_empty());
    }

    #[test]
    fn wildcard_feedback_and_rtx() {
        let sdp = "v=0\r\na=ice-ufrag:a\r\na=ice-pwd:b\r\n".to_owned()
            + &format!("a=fingerprint:sha-256 {}\r\n", vec!["00"; 32].join(":"))
            + "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\na=mid:v\r\na=sendonly\r\n\
               a=rtpmap:96 H264/90000\r\na=rtcp-fb:* nack\r\na=rtpmap:97 rtx/90000\r\n\
               a=fmtp:97 apt=96\r\n";
        let media = Offer::parse(&sdp).unwrap().accept_publisher();
        assert_eq!(media[0].rtx_payload_type, Some(97));
        assert!(media[0].nack && !media[0].twcc && media[0].layers.is_empty());
    }

    #[test]
    fn rejects_missing_or_oversized_ice_credentials() {
        let offer = include_str!("../../tests/data/chrome_simulcast_offer.sdp");
        let with = |ufrag: &str| {
            let lines = offer.lines().map(|l| match l.starts_with("a=ice-ufrag:") {
                true => format!("a=ice-ufrag:{ufrag}\r\n"),
                false => format!("{l}\r\n"),
            });
            Offer::parse(&lines.collect::<String>())
        };
        assert!(with(&"a".repeat(256)).is_ok());
        assert!(with(&"a".repeat(257)).is_err());
        assert!(with("").is_err());
    }
}
