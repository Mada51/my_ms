use std::net::{IpAddr, SocketAddr};

use clap::Parser;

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
