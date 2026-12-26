//! 실제 UDP 소켓 위에서 ICE → DTLS → SRTP → 중계 전 구간을 검증한다.

mod support;

use std::time::Duration;

use my_ms::proto::rtcp::Packet;
use my_ms::sfu::SfuError;
use support::*;

fn pli(received: Received) -> Option<()> {
    match received {
        Received::Rtcp(p) => p
            .contains(&Packet::KeyframeRequest { ssrc: 1234 })
            .then_some(()),
        _ => None,
    }
}

fn video(received: Received) -> Option<(u16, u8, Vec<u8>)> {
    match received {
        Received::Rtp(h, payload) => Some((h.sequence, h.payload_type, payload)),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_from_keyframe_and_retransmits() {
    let sfu = server(&[]);
    let (_, mut publisher) = publish(&sfu, "a");
    // 서버가 SSRC를 알아야 PLI를 보낼 수 있다.
    publisher.send_video(1, 0, false, b"early");

    let (_, mut subscriber) = subscribe(&sfu, "a");
    publisher.wait_for(pli).expect("PLI for the new subscriber");
    publisher.send_video(2, 3000, false, b"delta");
    publisher.send_video(3, 6000, true, b"key");
    publisher.send_video(4, 9000, false, b"next");

    let (first, pt, payload) = subscriber.wait_for(video).unwrap();
    assert_eq!((pt, &payload[2..]), (VIDEO_PT, &b"key"[..]));
    let (second, _, payload) = subscriber.wait_for(video).unwrap();
    assert_eq!(
        (second, &payload[2..]),
        (first.wrapping_add(1), &b"next"[..])
    );

    std::thread::sleep(Duration::from_millis(60));
    let media_ssrc = subscriber.ssrcs[0];
    subscriber.send_nack(media_ssrc, &[first]);
    let rtx = subscriber
        .wait_for(|r| video(r).filter(|(_, pt, _)| *pt == RTX_PT))
        .expect("retransmission");
    assert_eq!(rtx.2[..2], first.to_be_bytes());
    assert_eq!(rtx.2[4..], *b"key");
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_lost_packets_from_the_publisher() {
    let sfu = server(&[]);
    let (_, mut publisher) = publish(&sfu, "a");
    publisher.send_video(10, 0, true, b"");
    publisher.send_video(13, 0, false, b"");
    let lost = publisher.wait_for(|r| match r {
        Received::Rtcp(p) => p.into_iter().find_map(|p| match p {
            Packet::Nack { ssrc: 1234, lost } => Some(lost),
            _ => None,
        }),
        _ => None,
    });
    assert_eq!(lost.unwrap(), [11, 12]);
}

#[tokio::test(flavor = "multi_thread")]
async fn publisher_close_ends_subscribers_and_frees_the_name() {
    let sfu = server(&[]);
    let (id, _publisher) = publish(&sfu, "a");
    let (_, mut subscriber) = subscribe(&sfu, "a");
    let taken = sfu.publish(key("a"), &Identity::new().offer("sendonly"), None);
    assert!(matches!(taken, Err(SfuError::AlreadyPublished)));

    assert!(sfu.close_session(&id));
    assert!(subscriber.wait_closed(), "subscriber gets close_notify");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(sfu.streams("test").is_empty());
    assert!(sfu.session(&id).is_none());
    let metrics = sfu.metrics.render();
    assert!(metrics.contains("my_ms_publishers 0") && metrics.contains("my_ms_subscribers 0"));
    publish(&sfu, "a");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_certificate_that_is_not_in_the_offer() {
    let sfu = server(&[]);
    let offer = Identity::new().offer("sendonly");
    let answer = sfu.publish(key("a"), &offer, None).unwrap();
    // 핸드셰이크 자체는 끝날 수 있지만 서버는 지문을 비교한 뒤 세션을 버려야 한다.
    let _ = Client::connect(&Identity::new(), &answer.sdp);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(sfu.session(&answer.session_id).is_none());
    assert!(sfu.streams("test").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn abandoned_sessions_expire_and_limit_applies() {
    let sfu = server(&["--ice-timeout", "5", "--max-sessions", "1"]);
    let offer = Identity::new().offer("sendonly");
    sfu.publish(key("a"), &offer, None).unwrap();
    assert!(matches!(
        sfu.publish(key("b"), &offer, None),
        Err(SfuError::Busy)
    ));
    tokio::time::sleep(Duration::from_millis(5300)).await;
    sfu.publish(key("b"), &offer, None).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_missing_streams_and_bad_names() {
    let sfu = server(&[]);
    let id = Identity::new();
    let missing = sfu.subscribe(key("none"), &id.offer("recvonly"), None);
    assert!(matches!(missing, Err(SfuError::NotLive)));
    let bad = sfu.publish(key("../x"), &id.offer("sendonly"), None);
    assert!(matches!(bad, Err(SfuError::BadName)));
    let direction = sfu.publish(key("a"), &id.offer("recvonly"), None);
    assert!(matches!(direction, Err(SfuError::NoCompatibleMedia)));
}

/// 첫 키프레임까지 받은 송출자와 시청자.
fn playing(sfu: &std::sync::Arc<my_ms::sfu::Sfu>) -> (Client, Client) {
    let (_, mut publisher) = publish(sfu, "a");
    publisher.send_video(1, 0, false, b"early");
    let (_, mut subscriber) = subscribe(sfu, "a");
    publisher.wait_for(pli).expect("PLI for the new subscriber");
    publisher.send_video(2, 3000, true, b"key");
    subscriber.wait_for(video).expect("first frame");
    (publisher, subscriber)
}

#[tokio::test(flavor = "multi_thread")]
async fn media_moves_to_a_new_address_that_answers() {
    let sfu = server(&[]);
    let (mut publisher, mut subscriber) = playing(&sfu);

    let new = subscriber.knock(2000, true);
    let probe = wait_probe(&new).expect("probe to the new address");
    answer_probe(&new, &probe, subscriber.password());
    std::thread::sleep(Duration::from_millis(50));

    let old = std::mem::replace(&mut subscriber.socket, new);
    old.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    drain_media(&old);
    publisher.send_video(3, 6000, false, b"moved");
    let (_, _, payload) = subscriber.wait_for(video).expect("media on the new path");
    assert_eq!(payload[2..], *b"moved");
    assert_eq!(drain_media(&old), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn media_never_goes_to_an_address_that_does_not_answer() {
    let sfu = server(&[]);
    let (mut publisher, mut subscriber) = playing(&sfu);

    let silent = subscriber.knock(2000, true);
    let probe = wait_probe(&silent).expect("probe to the new address");
    // 트랜잭션이나 비밀번호가 틀린 응답, 다른 주소에서 온 응답은 확인으로 치지 않는다.
    answer_probe(&silent, &[7; 12], subscriber.password());
    answer_probe(&silent, &probe, "wrong password");
    answer_probe(&subscriber.socket, &probe, subscriber.password());
    std::thread::sleep(Duration::from_millis(50));

    for seq in 3..13 {
        publisher.send_video(seq, 3000 * u32::from(seq), false, b"stay");
        let (_, _, payload) = subscriber.wait_for(video).expect("media on the old path");
        assert_eq!(payload[2..], *b"stay");
    }
    assert_eq!(drain_media(&silent), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_from_another_address_do_not_keep_the_old_path_alive() {
    let sfu = server(&["--ice-timeout", "5"]);
    let (id, publisher) = publish(&sfu, "a");
    let other = publisher.knock(1, false);
    for _ in 0..11 {
        publisher.ping(&other, 1, false);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(sfu.session(&id).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn another_session_cannot_claim_an_address_in_use() {
    let sfu = server(&[]);
    let (mut publisher, mut subscriber) = playing(&sfu);
    let (_, connected) = subscribe(&sfu, "a");
    let pending = sfu
        .subscribe(key("a"), &Identity::new().offer("recvonly"), None)
        .unwrap();

    // 송출자의 주소에서 다른 두 세션의 요청이 온 것처럼 보낸다. 확인 요청에는 답하지 않는다.
    connected.ping(&publisher.socket, 2000, true);
    ping_as(&pending.sdp, &publisher.socket, 2000, true);
    std::thread::sleep(Duration::from_millis(100));

    publisher.send_video(3, 6000, false, b"still here");
    let (_, _, payload) = subscriber.wait_for(video).expect("publisher keeps flowing");
    assert_eq!(payload[2..], *b"still here");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reused_address_moves_to_the_session_that_answers() {
    let sfu = server(&[]);
    let (old, publisher) = publish(&sfu, "a");
    let socket = publisher.socket.try_clone().unwrap();
    drop(publisher);

    // 이전 세션이 만료되기 전에 같은 주소로 새 세션을 맺는다.
    let id = Identity::new();
    let answer = sfu.publish(key("b"), &id.offer("sendonly"), None).unwrap();
    let mut publisher = Client::connect_from(socket, true, &id, &answer.sdp).unwrap();
    assert!(sfu.session(&old).is_some());
    publisher.send_video(1, 0, false, b"early");
    subscribe(&sfu, "b");
    publisher
        .wait_for(pli)
        .expect("media reaches the new session");
}
