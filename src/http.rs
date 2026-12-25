//! WHIP(RFC 9725)과 WHEP 시그널링, 운영용 엔드포인트.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use openssl::memcmp;
use tower_http::cors::{Any, CorsLayer};

use crate::sfu::{Answer, Role, Sfu, SfuError, StreamKey};

const SDP: &str = "application/sdp";
const TRICKLE: &str = "application/trickle-ice-sdpfrag";

type App = State<Arc<Sfu>>;

pub fn router(sfu: Arc<Sfu>) -> Router {
    // 토큰은 쿠키가 아니라 Authorization 헤더로만 받으므로 모든 출처를 허용해도 안전하다.
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::IF_MATCH,
        ])
        .expose_headers([header::LOCATION, header::ETAG, header::LINK]);

    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route("/whip/{room}/{stream}", post(whip))
        .route("/whep/{room}/{stream}", post(whep))
        .route("/session/{id}", patch(trickle).delete(terminate))
        .route("/api/rooms/{room}/streams", get(streams))
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(cors)
        .layer(middleware::from_fn(security_headers))
        .with_state(sfu)
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Debug)]
enum ApiError {
    Unauthorized,
    NotFound,
    MediaType,
    PreconditionFailed,
    RestartUnsupported,
    Sfu(SfuError),
}

impl From<SfuError> for ApiError {
    fn from(e: SfuError) -> Self {
        ApiError::Sfu(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::Unauthorized => {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, "Bearer")],
                    "missing or invalid bearer token",
                )
                    .into_response();
            }
            ApiError::NotFound => (StatusCode::NOT_FOUND, "no such session".into()),
            ApiError::MediaType => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unexpected Content-Type".into(),
            ),
            ApiError::PreconditionFailed => (
                StatusCode::PRECONDITION_FAILED,
                "If-Match does not match the ICE session".into(),
            ),
            ApiError::RestartUnsupported => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "ICE restart is not supported; create a new session".into(),
            ),
            ApiError::Sfu(e) => {
                let status = match e {
                    SfuError::Sdp(_) | SfuError::BadName => StatusCode::BAD_REQUEST,
                    SfuError::AlreadyPublished => StatusCode::CONFLICT,
                    SfuError::NotLive => StatusCode::NOT_FOUND,
                    SfuError::NoCompatibleMedia => StatusCode::NOT_ACCEPTABLE,
                    SfuError::Busy => StatusCode::SERVICE_UNAVAILABLE,
                    SfuError::Tls(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (status, e.to_string())
            }
        };
        (status, message).into_response()
    }
}

fn authorize(sfu: &Sfu, headers: &HeaderMap, role: Role) -> Result<(), ApiError> {
    let expected = match role {
        Role::Publisher => &sfu.config().publish_token,
        Role::Subscriber => &sfu.config().subscribe_token,
    };
    let Some(expected) = expected else {
        return Ok(());
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim());
    match given {
        Some(t) if t.len() == expected.len() && memcmp::eq(t.as_bytes(), expected.as_bytes()) => {
            Ok(())
        }
        _ => Err(ApiError::Unauthorized),
    }
}

fn require_content_type(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .filter(|v| v.trim().eq_ignore_ascii_case(expected))
        .map(|_| ())
        .ok_or(ApiError::MediaType)
}

async fn whip(
    State(sfu): App,
    Path((room, stream)): Path<(String, String)>,
    headers: HeaderMap,
    offer: String,
) -> Result<Response, ApiError> {
    authorize(&sfu, &headers, Role::Publisher)?;
    require_content_type(&headers, SDP)?;
    Ok(created(sfu.publish(StreamKey { room, stream }, &offer)?))
}

async fn whep(
    State(sfu): App,
    Path((room, stream)): Path<(String, String)>,
    headers: HeaderMap,
    offer: String,
) -> Result<Response, ApiError> {
    authorize(&sfu, &headers, Role::Subscriber)?;
    require_content_type(&headers, SDP)?;
    Ok(created(sfu.subscribe(StreamKey { room, stream }, &offer)?))
}

fn created(answer: Answer) -> Response {
    let headers: [(HeaderName, String); 4] = [
        (header::CONTENT_TYPE, SDP.into()),
        (header::LOCATION, format!("/session/{}", answer.session_id)),
        (header::ETAG, answer.etag),
        (HeaderName::from_static("accept-patch"), TRICKLE.into()),
    ];
    (StatusCode::CREATED, headers, answer.sdp).into_response()
}

/// ICE-lite 서버는 상대 후보가 필요 없다. 연결 확인 요청에서 주소를 직접 알아낸다.
async fn trickle(
    State(sfu): App,
    Path(id): Path<String>,
    headers: HeaderMap,
    fragment: String,
) -> Result<StatusCode, ApiError> {
    let session = sfu.session(&id).ok_or(ApiError::NotFound)?;
    authorize(&sfu, &headers, session.role)?;
    require_content_type(&headers, TRICKLE)?;
    match headers.get(header::IF_MATCH).map(|v| v.as_bytes()) {
        // RFC 9725: `*`는 ICE 재시작 요청이다.
        Some(b"*") => return Err(ApiError::RestartUnsupported),
        Some(tag) if tag != session.etag.as_bytes() => return Err(ApiError::PreconditionFailed),
        _ => {}
    }
    drop(fragment);
    Ok(StatusCode::NO_CONTENT)
}

async fn terminate(
    State(sfu): App,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let session = sfu.session(&id).ok_or(ApiError::NotFound)?;
    authorize(&sfu, &headers, session.role)?;
    sfu.close_session(&id);
    Ok(StatusCode::OK)
}

async fn streams(
    State(sfu): App,
    Path(room): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&sfu, &headers, Role::Subscriber)?;
    Ok(Json(sfu.streams(&room)).into_response())
}

async fn metrics(State(sfu): App) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        sfu.metrics.render(),
    )
}
