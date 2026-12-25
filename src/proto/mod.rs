pub mod codec;
pub mod dtls;
pub mod rtcp;
pub mod rtp;
pub mod sdp;
pub mod stun;
pub mod twcc;

/// 암호학적으로 안전한 난수로 `len` 글자의 ICE-char(영숫자) 문자열을 만든다.
pub fn random_token(len: usize) -> String {
    // 64글자이므로 하위 6비트만 쓴다. 끝의 `ab`는 개수를 맞추기 위한 중복이다.
    const CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ab";
    let mut raw = vec![0u8; len];
    openssl::rand::rand_bytes(&mut raw).expect("OS random number generator");
    raw.iter()
        .map(|b| CHARS[(b & 63) as usize] as char)
        .collect()
}

pub fn random_u32() -> u32 {
    let mut raw = [0u8; 4];
    openssl::rand::rand_bytes(&mut raw).expect("OS random number generator");
    u32::from_be_bytes(raw)
}
