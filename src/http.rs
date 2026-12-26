//! WHIP(RFC 9725)과 WHEP 시그널링, 운영용 엔드포인트.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tower_http::cors::{Any, CorsLayer};
use tracing::info;

use crate::auth::{Action, Auth, Denied};
use crate::sfu::{Answer, Role, SessionInfo, Sfu, SfuError, StreamKey};

const SDP: &str = "application/sdp";
const TRICKLE: &str = "application/trickle-ice-sdpfrag";

#[derive(Clone)]
struct AppState {
    sfu: Arc<Sfu>,
    auth: Arc<Auth>,
}

type App = State<AppState>;

impl AppState {
    /// 인증과 세션 등록 사이에 내보내졌으면 등록된 세션을 도로 닫는다. 내보내기는 먼저 막고
    /// 나서 세션을 끊으므로, 어느 순서로 겹쳐도 둘 중 하나가 세션을 잡는다.
    fn admit(&self, answer: Answer, room: &str, user: Option<&str>) -> Result<Response, ApiError> {
        if user.is_some_and(|user| self.auth.is_removed(room, user)) {
            self.sfu.close_session(&answer.session_id);
            return Err(Denied::Removed.into());
        }
        Ok(created(answer))
    }
}

pub fn router(sfu: Arc<Sfu>, auth: Auth) -> Router {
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
        .route("/admin/sessions", get(admin_sessions))
        .route("/admin/sessions/{id}", delete(admin_close))
        .route("/admin/rooms/{room}/users/{user}", delete(admin_remove))
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(cors)
        .layer(middleware::from_fn(security_headers))
        .with_state(AppState {
            sfu,
            auth: Arc::new(auth),
        })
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
    Denied(Denied),
    NotFound,
    MediaType,
    PreconditionFailed,
    RestartUnsupported,
    Sfu(SfuError),
}

impl From<Denied> for ApiError {
    fn from(e: Denied) -> Self {
        ApiError::Denied(e)
    }
}

impl From<SfuError> for ApiError {
    fn from(e: SfuError) -> Self {
        ApiError::Sfu(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::Denied(e @ (Denied::Forbidden | Denied::Removed | Denied::AdminDisabled)) => {
                (StatusCode::FORBIDDEN, e.to_string())
            }
            ApiError::Denied(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, "Bearer")],
                    e.to_string(),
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

fn session_action(session: &SessionInfo) -> Action<'_> {
    Action {
        role: session.role,
        room: &session.key.room,
        stream: Some(&session.key.stream),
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
    State(app): App,
    Path((room, stream)): Path<(String, String)>,
    headers: HeaderMap,
    offer: String,
) -> Result<Response, ApiError> {
    let action = Action {
        role: Role::Publisher,
        room: &room,
        stream: Some(&stream),
    };
    let user = app.auth.authorize(&headers, action)?.user;
    require_content_type(&headers, SDP)?;
    let key = StreamKey {
        room: room.clone(),
        stream,
    };
    let answer = app.sfu.publish(key, &offer, user.clone())?;
    app.admit(answer, &room, user.as_deref())
}

async fn whep(
    State(app): App,
    Path((room, stream)): Path<(String, String)>,
    headers: HeaderMap,
    offer: String,
) -> Result<Response, ApiError> {
    let action = Action {
        role: Role::Subscriber,
        room: &room,
        stream: Some(&stream),
    };
    let user = app.auth.authorize(&headers, action)?.user;
    require_content_type(&headers, SDP)?;
    let key = StreamKey {
        room: room.clone(),
        stream,
    };
    let answer = app.sfu.subscribe(key, &offer, user.clone())?;
    app.admit(answer, &room, user.as_deref())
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
    State(app): App,
    Path(id): Path<String>,
    headers: HeaderMap,
    fragment: String,
) -> Result<StatusCode, ApiError> {
    let session = app.sfu.session(&id).ok_or(ApiError::NotFound)?;
    app.auth
        .authorize_session(&headers, session_action(&session))?;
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
    State(app): App,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let session = app.sfu.session(&id).ok_or(ApiError::NotFound)?;
    app.auth
        .authorize_session(&headers, session_action(&session))?;
    app.sfu.close_session(&id);
    Ok(StatusCode::OK)
}

async fn streams(
    State(app): App,
    Path(room): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let action = Action {
        role: Role::Subscriber,
        room: &room,
        stream: None,
    };
    let scope = app.auth.authorize(&headers, action)?.scope;
    let mut streams = app.sfu.streams(&room);
    streams.retain(|s| scope.allows(&s.stream));
    Ok(Json(streams).into_response())
}

#[derive(Deserialize)]
struct SessionFilter {
    room: Option<String>,
}

async fn admin_sessions(
    State(app): App,
    Query(filter): Query<SessionFilter>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    app.auth.authorize_admin(&headers)?;
    Ok(Json(app.sfu.sessions(filter.room.as_deref())).into_response())
}

async fn admin_close(
    State(app): App,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    app.auth.authorize_admin(&headers)?;
    let session = app.sfu.session(&id).ok_or(ApiError::NotFound)?;
    app.sfu.close_session(&id);
    let StreamKey { room, stream } = &session.key;
    info!(room, stream, role = ?session.role, user = ?session.user, "session closed by admin");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Removal {
    /// 다시 들어오지 못하게 막을 시간. 발급한 토큰의 수명보다 길어야 한다.
    #[serde(default = "Removal::default_secs")]
    block_secs: u32,
}

impl Removal {
    fn default_secs() -> u32 {
        3600
    }
}

async fn admin_remove(
    State(app): App,
    Path((room, user)): Path<(String, String)>,
    Query(removal): Query<Removal>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    app.auth.authorize_admin(&headers)?;
    // 순서가 중요하다. `AppState::admit` 참고.
    app.auth.remove_user(&room, &user, removal.block_secs);
    let closed = app.sfu.close_user(&room, &user);
    info!(
        room,
        user,
        closed,
        block_secs = removal.block_secs,
        "user removed by admin"
    );
    Ok(Json(json!({ "closed": closed })).into_response())
}

async fn metrics(State(app): App) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        app.sfu.metrics.render(),
    )
}
