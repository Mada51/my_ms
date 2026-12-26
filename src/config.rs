use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::Parser;
use clap::builder::BoolishValueParser;

#[derive(Parser, Debug, Clone)]
#[command(version, about = "WebRTC SFU media server (WHIP/WHEP)")]
pub struct Config {
    /// 시그널링(HTTP) 주소
    #[arg(long, env = "MS_HTTP_BIND", default_value = "0.0.0.0:8080")]
    pub http_bind: SocketAddr,

    /// 미디어(UDP) 주소. 모든 세션이 이 포트 하나를 공유한다
    #[arg(long, env = "MS_UDP_BIND", default_value = "0.0.0.0:5000")]
    pub udp_bind: SocketAddr,

    /// ICE 후보로 알릴 IP. NAT/클라우드 뒤에서는 공인 IP를 지정한다 (쉼표로 여러 개)
    #[arg(long, env = "MS_PUBLIC_IP", value_delimiter = ',')]
    pub public_ip: Vec<IpAddr>,

    /// ICE 후보로 알릴 포트. 포트 포워딩으로 외부 포트가 다를 때만 지정한다
    #[arg(long, env = "MS_PUBLIC_PORT")]
    pub public_port: Option<u16>,

    /// SO_REUSEPORT로 나눌 UDP 수신 소켓 수. 0이면 CPU 수(최대 8)
    #[arg(long, env = "MS_UDP_SOCKETS", default_value_t = 0)]
    pub udp_sockets: usize,

    /// 지정하면 WHIP 송출에 이 Bearer 토큰을 요구한다
    #[arg(long, env = "MS_PUBLISH_TOKEN", hide_env_values = true)]
    pub publish_token: Option<String>,

    /// 지정하면 WHEP 시청과 목록 조회에 이 Bearer 토큰을 요구한다
    #[arg(long, env = "MS_SUBSCRIBE_TOKEN", hide_env_values = true)]
    pub subscribe_token: Option<String>,

    /// 방·스트림별 JWT를 검증할 공개키 PEM 파일 (P-256, Ed25519, RSA). 여러 개를 이어 붙일 수 있다
    #[arg(long, env = "MS_JWT_PUBLIC_KEY_FILE")]
    pub jwt_public_key_file: Option<PathBuf>,

    /// JWT의 `aud`에 있어야 하는 값. 지정하지 않으면 `aud`가 있는 토큰을 거절한다
    #[arg(long, env = "MS_JWT_AUDIENCE", requires = "jwt_public_key_file")]
    pub jwt_audience: Option<String>,

    /// 관리용 API(/admin)의 Bearer 토큰. 지정하지 않으면 관리용 API가 꺼진다
    #[arg(long, env = "MS_ADMIN_TOKEN", hide_env_values = true)]
    pub admin_token: Option<String>,

    /// 토큰이 없는 송출이나 시청을 누구에게나 허용한다. 지정하지 않으면 JWT 공개키나 두 토큰이 필요하다
    #[arg(long, env = "MS_ALLOW_ANONYMOUS", value_parser = BoolishValueParser::new())]
    pub allow_anonymous: bool,

    /// 동시 세션(퍼블리셔 + 구독자) 상한
    #[arg(long, env = "MS_MAX_SESSIONS", default_value_t = 2000)]
    pub max_sessions: usize,

    /// 퍼블리셔 비디오 비트레이트 상한(kbps)
    #[arg(long, env = "MS_MAX_VIDEO_KBPS")]
    pub max_video_kbps: Option<u32>,

    /// 연결 시도와 ICE consent 만료 시간(초)
    #[arg(long, env = "MS_ICE_TIMEOUT", default_value_t = 15, value_parser = clap::value_parser!(u64).range(5..))]
    pub ice_timeout: u64,
}

impl Config {
    /// 설정 파일의 빈 값(`MS_PUBLISH_TOKEN=`)이 빈 토큰으로 인증을 통과시키지 않게 한다.
    /// 인증 없이 열리는 기능을 돌려주며, 허용하지 않았다면 오류다.
    pub fn check_access(&mut self) -> Result<Vec<&'static str>, String> {
        self.admin_token.take_if(|t| t.trim().is_empty());
        let mut open = Vec::new();
        for (token, name) in [
            (&mut self.publish_token, "MS_PUBLISH_TOKEN"),
            (&mut self.subscribe_token, "MS_SUBSCRIBE_TOKEN"),
        ] {
            token.take_if(|t| t.trim().is_empty());
            if token.is_none() {
                open.push(name);
            }
        }
        if self.allow_anonymous {
            Ok(open)
        } else if open.is_empty() || self.jwt_public_key_file.is_some() {
            Ok(Vec::new())
        } else {
            Err(format!(
                "{} not set, so anyone could use this server.\n\
                 Set the missing token or MS_JWT_PUBLIC_KEY_FILE, or pass --allow-anonymous to allow it.",
                open.join(" and ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(args: &[&str]) -> (Config, Result<Vec<&'static str>, String>) {
        let mut config = Config::parse_from(["my_ms"].iter().chain(args));
        let result = config.check_access();
        (config, result)
    }

    #[test]
    fn requires_both_tokens_unless_anonymous_is_allowed() {
        let publish = ["--publish-token", "a"];
        let both = ["--publish-token", "a", "--subscribe-token", "b"];
        assert_eq!(check(&both).1, Ok(vec![]));

        let error = check(&publish).1.unwrap_err();
        assert!(error.starts_with("MS_SUBSCRIBE_TOKEN not set"), "{error}");
        let error = check(&[]).1.unwrap_err();
        assert!(error.starts_with("MS_PUBLISH_TOKEN and MS_SUBSCRIBE_TOKEN"));

        let allowed = [&publish[..], &["--allow-anonymous"]].concat();
        assert_eq!(check(&allowed).1, Ok(vec!["MS_SUBSCRIBE_TOKEN"]));
        assert_eq!(check(&["--jwt-public-key-file", "k"]).1, Ok(vec![]));
    }

    #[test]
    fn blank_tokens_count_as_unset() {
        let blank = [
            "--publish-token",
            "",
            "--subscribe-token",
            "  ",
            "--admin-token",
            "",
        ];
        let (config, result) = check(&blank);
        assert!(result.is_err());
        assert!(config.publish_token.is_none() && config.subscribe_token.is_none());
        assert!(config.admin_token.is_none());
    }
}
