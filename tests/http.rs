//! WHIP/WHEP 상태 코드와 인증.

mod support;

use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use my_ms::http::router;
use support::{Identity, server};
use tower::ServiceExt;

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: String,
) -> Response<Body> {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

const SDP: (&str, &str) = ("content-type", "application/sdp");
const FRAGMENT: (&str, &str) = ("content-type", "application/trickle-ice-sdpfrag");

#[tokio::test]
async fn whip_session_lifecycle() {
    let app = router(server(&[
        "--publish-token",
        "pub",
        "--subscribe-token",
        "sub",
    ]));
    let offer = || Identity::new().offer("sendonly");
    let publish = ("authorization", "Bearer pub");
    let watch = ("authorization", "Bearer sub");

    for headers in [&[SDP][..], &[SDP, watch], &[SDP, ("authorization", "pub")]] {
        let r = send(&app, "POST", "/whip/r/s", headers, offer()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = send(&app, "POST", "/whip/r/s", &[publish], offer()).await;
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = send(&app, "POST", "/whip/r/s", &[publish, SDP], "junk".into()).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    let r = send(&app, "POST", "/whip/r/s", &[publish, SDP], offer()).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers()["content-type"], "application/sdp");
    let location = r.headers()["location"].to_str().unwrap().to_owned();
    let etag = r.headers()["etag"].to_str().unwrap().to_owned();

    let r = send(&app, "POST", "/whip/r/s", &[publish, SDP], offer()).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let path = "/api/rooms/r/streams";
    assert_eq!(
        send(&app, "GET", path, &[], String::new()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let r = send(&app, "GET", path, &[watch], String::new()).await;
    let body = to_bytes(r.into_body(), 4096).await.unwrap();
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list[0]["stream"], "s");
    assert_eq!(list[0]["tracks"][0]["codec"], "VP8");

    for (tag, expected) in [
        (etag.as_str(), StatusCode::NO_CONTENT),
        ("\"other\"", StatusCode::PRECONDITION_FAILED),
        ("*", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let headers = [publish, FRAGMENT, ("if-match", tag)];
        let r = send(&app, "PATCH", &location, &headers, String::new()).await;
        assert_eq!(r.status(), expected);
    }

    let r = send(&app, "DELETE", &location, &[watch], String::new()).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = send(&app, "DELETE", &location, &[publish], String::new()).await;
    assert_eq!(r.status(), StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let r = send(&app, "DELETE", &location, &[publish], String::new()).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn whep_errors_and_cors() {
    let app = router(server(&[]));
    let offer = Identity::new().offer("recvonly");
    let r = send(&app, "POST", "/whep/r/none", &[SDP], offer).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let headers = [
        ("origin", "https://example.com"),
        ("access-control-request-method", "POST"),
        (
            "access-control-request-headers",
            "authorization,content-type",
        ),
    ];
    let r = send(&app, "OPTIONS", "/whip/r/s", &headers, String::new()).await;
    assert!(r.status().is_success());
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
}
