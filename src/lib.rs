//! WebRTC SFU: WHIP으로 수신한 미디어를 WHEP 구독자에게 재인코딩 없이 중계한다.
//!
//! - `proto`: 네트워크 포맷(STUN, SDP, RTP, RTCP, DTLS). 상태가 거의 없다.
//! - `media`: 손실 복구, 혼잡 제어, 시퀀스/타임스탬프 재작성. I/O가 없어 단위 테스트가 쉽다.
//! - `sfu`: 세션 액터, UDP 다중화, 방/스트림 레지스트리.
//! - `auth`: 고정 토큰과 JWT 검증.
//! - `http`: WHIP/WHEP 시그널링과 운영용 엔드포인트.

pub mod auth;
pub mod config;
pub mod http;
pub mod media;
pub mod metrics;
pub mod proto;
pub mod sfu;
