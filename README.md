# my_ms

Rust로 만든 WebRTC SFU 미디어 서버입니다. WHIP(RFC 9725)으로 송출받아 WHEP 시청자에게 재인코딩 없이 중계합니다.

- **코덱**: Opus / VP8, H.264, VP9, AV1
- **시뮬캐스트**: 시청자마다 대역폭을 추정해 레이어를 자동 전환 (VP8, H.264, AV1)
- **손실 복구**: 양방향 NACK, RTX, PLI
- **네트워크**: UDP 포트 하나로 전체 세션 처리, ICE-lite, DTLS-SRTP (AES-128-GCM 우선)
- **운영**: 고정 토큰과 방·스트림별 JWT 인증, Prometheus 지표, 정상 종료

STUN/ICE, SDP, RTP/RTCP, TWCC, 혼잡 제어는 직접 구현했습니다. 암호 연산은 OpenSSL과 libsrtp에 맡깁니다.

## 실행

Rust 1.95 이상, C 컴파일러와 make, OpenSSL 개발 헤더, libclang이 필요합니다. Ubuntu에서는 다음과 같이 설치합니다.

```bash
sudo apt-get install -y build-essential pkg-config libssl-dev libclang-dev
```

```bash
cargo run --release -- --allow-anonymous
```

`--allow-anonymous`는 토큰 없이 써 보기 위한 옵션입니다. 이 옵션이 없으면 [인증](#인증)을 설정해야 서버가 시작합니다.

`http://localhost:8080` 을 탭 두 개로 열고, 서로 다른 이름으로 같은 방에 입장한 뒤 카메라를 송출하면 됩니다.

## API

| 메서드 | 경로 | 설명 |
|---|---|---|
| POST | `/whip/{room}/{stream}` | 송출 시작 (`application/sdp`) |
| POST | `/whep/{room}/{stream}` | 시청 시작 (`application/sdp`) |
| PATCH / DELETE | `/session/{id}` | Trickle ICE / 종료. 주소는 응답의 `Location` 헤더 |
| GET | `/api/rooms/{room}/streams` | 송출 중인 스트림, 코덱, 레이어별 비트레이트 |
| GET, DELETE | `/admin/...` | 세션 조회와 강제 퇴장. [관리용 API](#관리용-api) 참고 |
| GET | `/metrics`, `/healthz` | Prometheus 지표, 상태 확인 |

같은 이름으로 이미 송출 중이면 409, 송출 중이 아닌 스트림을 시청하면 404, 맞는 코덱이 없으면 406을 돌려줍니다. 토큰이 없거나 유효하지 않으면 401, 유효하지만 권한이 없으면 403입니다.
퍼블리셔가 끝나면 시청 세션도 함께 닫히므로 클라이언트가 다시 연결해야 합니다.

## 설정

모든 옵션은 `--help`로 볼 수 있고 환경 변수로도 지정할 수 있습니다.

| 환경 변수 | 기본값 | 설명 |
|---|---|---|
| `MS_HTTP_BIND` | `0.0.0.0:8080` | 시그널링 주소 |
| `MS_UDP_BIND` | `0.0.0.0:5000` | 미디어 주소 |
| `MS_PUBLIC_IP` | 자동 감지 | ICE 후보로 알릴 IP. **클라우드와 NAT 뒤에서는 필수** |
| `MS_PUBLIC_PORT` | UDP 포트 | 외부에서 보이는 포트가 다를 때 |
| `MS_PUBLISH_TOKEN` / `MS_SUBSCRIBE_TOKEN` | 없음 | 송출 / 시청 Bearer 토큰. 빈 값은 설정하지 않은 것으로 봅니다 |
| `MS_JWT_PUBLIC_KEY_FILE` | 없음 | JWT를 검증할 공개키 PEM 파일. [인증](#인증) 참고 |
| `MS_JWT_AUDIENCE` | 없음 | JWT의 `aud`에 있어야 하는 값 |
| `MS_ADMIN_TOKEN` | 없음 | 관리용 API 토큰. 없으면 관리용 API가 꺼집니다 |
| `MS_ALLOW_ANONYMOUS` | `false` | 토큰이 없는 송출이나 시청을 누구에게나 허용 |
| `MS_MAX_SESSIONS` | `2000` | 동시 세션 상한 |
| `MS_MAX_VIDEO_KBPS` | 없음 | 퍼블리셔 비트레이트 상한 |
| `MS_UDP_SOCKETS` | CPU 수(최대 8) | `SO_REUSEPORT` 수신 소켓 수 (Linux) |
| `MS_ICE_TIMEOUT` | `15` | 연결 및 consent 만료(초) |

## 인증

두 방식을 함께 쓸 수 있습니다. 토큰은 모두 `Authorization: Bearer` 헤더로 보냅니다.

- **고정 토큰** (`MS_PUBLISH_TOKEN`, `MS_SUBSCRIBE_TOKEN`): 모든 방에 통하는 서버 전체 토큰입니다. OBS처럼 토큰을 설정에 고정해 두는 도구에 편합니다.
- **JWT** (`MS_JWT_PUBLIC_KEY_FILE`): 방과 스트림별로 권한을 나눕니다. 서비스 백엔드가 개인키로 서명해 발급하고, 이 서버는 공개키로 검증만 합니다.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out jwt-private.pem
```

```bash
openssl pkey -in jwt-private.pem -pubout -out jwt-public.pem
```

`demo` 방에서 `alice`로만 송출하고 방 전체를 시청할 수 있는 토큰의 내용입니다.

```json
{ "exp": 1893456000, "room": "demo", "publish": "alice", "subscribe": "*" }
```

| 클레임 | 필수 | 설명 |
|---|---|---|
| `exp` | O | 만료 시각(Unix 초). 시계 차이는 30초까지 허용합니다 |
| `room` | O | 방 이름 하나 |
| `publish`, `subscribe` | | 허용할 스트림 이름. 문자열이나 배열이고 `"*"`는 방 전체. 없으면 권한도 없습니다 |
| `sub` | | 사용자 ID. 관리용 API로 내보내려면 필요합니다 |
| `nbf` | | 이 시각 전에는 거절 |
| `aud` | | `MS_JWT_AUDIENCE`와 일치해야 합니다. 설정하지 않은 서버는 `aud`가 있는 토큰을 거절합니다 |

- 서명은 ES256, EdDSA(Ed25519), RS256을 지원하고, 키 종류에 맞는 알고리즘만 받습니다.
- 키를 교체할 때는 새 공개키를 파일에 덧붙이고 재시작한 뒤, 이전 토큰이 모두 만료되면 옛 키를 지웁니다.
- **만료는 새로 연결할 때만 확인합니다.** 이미 연결된 세션은 끊지 않으므로, 토큰은 몇 분 정도로 짧게 발급하세요. 바로 끊으려면 관리용 API를 씁니다.

### 관리용 API

서비스 백엔드가 `MS_ADMIN_TOKEN`을 Bearer 토큰으로 보내 호출합니다. 브라우저에는 이 토큰을 주지 말고, 가능하면 `/admin`을 내부망에서만 열어 두세요.

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/admin/sessions?room={room}` | 세션 목록. `room`을 빼면 전체 |
| DELETE | `/admin/sessions/{id}` | 세션 하나를 끊습니다. 다시 접속하는 것은 막지 않습니다 |
| DELETE | `/admin/rooms/{room}/users/{user}?block_secs=3600` | JWT의 `sub`가 `user`인 세션을 방에서 모두 끊고, `block_secs`초(기본 3600) 동안 다시 들어오지 못하게 합니다 |

`user`에 `/` 같은 문자가 있으면 URL 인코딩해야 합니다. `block_secs`는 발급한 토큰의 수명보다 길게 잡고, 잘못 막았으면 `block_secs=0`으로 다시 호출해 풉니다. 차단 목록은 메모리에만 있어 서버를 재시작하면 사라집니다.

## 배포할 때

- **[인증](#인증)을 설정하세요.** 시청만 공개하려면 송출 토큰을 설정하고 `MS_ALLOW_ANONYMOUS=true`를 함께 지정합니다. `/metrics`에는 인증이 없으니 외부에 노출하지 마세요.
- **HTTPS가 필요합니다.** 브라우저는 localhost가 아니면 HTTPS에서만 카메라를 허용합니다. TLS는 nginx나 Caddy 같은 리버스 프록시에서 처리하세요. 미디어(UDP)는 프록시를 거치지 않습니다.
- **방화벽**에서 UDP 5000을 엽니다.
- **커널 버퍼**를 키우면 키프레임 버스트 때 손실이 줄어듭니다.

```bash
sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608
```

### Docker로 배포하기

도메인과 공인 IP가 있는 Linux 서버에 미디어 서버와 [Caddy](https://caddyserver.com)를 함께 띄웁니다. HTTPS 인증서는 Caddy가 자동으로 발급받고 갱신합니다.

1. 도메인의 DNS를 서버로 연결하고, 방화벽에서 TCP 80·443과 UDP 443·5000을 엽니다.
2. 설정 파일을 만들어 도메인, 공인 IP, 토큰을 채웁니다.

   ```bash
   cp deploy/.env.example deploy/.env
   ```

3. 실행합니다. 처음에는 이미지를 빌드하느라 몇 분 걸립니다.

   ```bash
   docker compose -f deploy/compose.yaml up -d --build --wait
   ```

업데이트할 때는 새 코드를 받은 뒤 3번을 다시 실행합니다. 이때 연결된 세션은 끊깁니다. 시작하지 않으면 로그를 확인하세요.

```bash
docker compose -f deploy/compose.yaml logs server
```

- `/admin`과 `/metrics`는 외부에서 404로 막혀 있고, 서버 안에서 `http://127.0.0.1:8080`으로만 쓸 수 있습니다. 백엔드나 Prometheus가 다른 서버에 있다면 VPN이나 SSH 터널로 연결하세요.
- 두 컨테이너 모두 호스트 네트워크를 쓰므로 80, 443, 8080, 5000 포트가 비어 있어야 합니다. macOS와 Windows의 Docker Desktop에서는 의도대로 동작하지 않습니다.
- 위의 커널 버퍼 설정은 컨테이너가 아니라 호스트에 적용합니다.

## 구조

```
              HTTP (axum)                         UDP 단일 포트 (SO_REUSEPORT × N)
 WHIP/WHEP ───────┐                    ┌────────────── STUN → ufrag, 그 외 → 주소
                  ▼                    ▼
              ┌────────── Sfu: 방/스트림 레지스트리 ──────────┐
              │                                               │
        Publisher 액터 ───────── Source ─────────► Subscriber 액터 × N
        복호화, NACK, TWCC      Arc 패킷 공유      레이어 선택, 재작성, 암호화
              ▲                                               │
              └────────────── 키프레임 요청 (PLI) ◄───────────┘
```

- **세션마다 액터(tokio 태스크) 하나**가 상태를 독점해 핫패스에 잠금이 거의 없습니다. 느린 시청자는 자기 큐에서만 패킷을 잃고 다른 시청자에게 영향을 주지 않습니다.
- **페이로드는 `Arc`로 공유**합니다. 재전송 캐시도 참조만 보관하므로 시청자당 메모리가 작습니다. 시청자마다 드는 비용은 헤더 재작성과 SRTP 암호화입니다.
- **지터 버퍼가 없습니다.** 도착 즉시 전달하고 순서 복원은 시청자가 합니다.
- **미디어는 확인된 주소로만 보냅니다.** 클라이언트의 주소가 바뀌면 서버가 STUN 요청을 보내고, 올바른 응답을 받은 뒤에 경로를 옮깁니다.
- **레이어 전환**은 키프레임 경계에서 일어나며, 시퀀스, 타임스탬프, VP8 picture ID를 이어 붙여 디코더에는 스트림 하나로 보입니다.

| 경로 | 역할 |
|---|---|
| `src/proto` | 네트워크 포맷: STUN, SDP, RTP, RTCP, TWCC, DTLS |
| `src/media` | I/O 없는 로직: 손실 감지, 대역폭 추정, 레이어 선택, 패킷 재작성 |
| `src/sfu` | 세션 액터, UDP 다중화, 레지스트리 |
| `src/http.rs`, `src/auth.rs` | WHIP/WHEP 시그널링, 토큰 검증 |

## 테스트

```bash
cargo test
```

```bash
npm install --prefix e2e && npx --prefix e2e playwright install chromium
```

```bash
cargo build --release && node e2e/run.mjs
```

`cargo test`는 실제 UDP 소켓으로 ICE → DTLS → SRTP 전 구간을 검증합니다. `e2e`는 Playwright의 Chromium으로 코덱 네 가지, 5% 손실, 700kbps 병목, 주소 변경, JWT 인증을 시험합니다. PR과 `main` 푸시마다 GitHub Actions가 둘 다 실행하고, 배포용 이미지도 빌드해 확인합니다.

부하 측정 도구의 인자는 구독자 수, kbps, 초입니다.

```bash
cargo run --release --example load -- 1000 1500 10
```

Xeon 2.1GHz 4코어 루프백에서 잰 값입니다. 합성 1.5Mbps 스트림 하나를 중계했고, 실제 네트워크와 TWCC 처리 비용은 포함되지 않습니다.

| 구독자 | 송신 | 전달률 | 서버 CPU |
|---|---|---|---|
| 300 | 0.44 Gbps | 100% | 0.40 코어 |
| 1000 | 1.48 Gbps | 100% | 1.04 코어 |

## 현재 한계

- **UDP만 지원합니다.** UDP가 막힌 망에서는 별도 TURN 서버가 필요합니다.
- **단일 노드입니다.** 노드 간 중계(cascading)가 없으므로 방 단위로 노드를 나눠야 합니다.
- **대역폭 여유 탐색**은 패딩 대신 상위 레이어를 잠깐 보내 보는 방식입니다. 병목이 이어지는 시청자는 시험할 때(4초에서 시작해 60초까지 벌어지는 간격) 짧게 끊길 수 있습니다.
- 데이터 채널, ICE 재시작, 녹화, 트랜스코딩, VP9 시뮬캐스트/SVC는 지원하지 않습니다.
- `srtp` 크레이트는 다소 오래된 libsrtp(2.3.0-pre)를 함께 빌드합니다. 운영 전에 시스템 libsrtp로 바꿀지 검토하세요.
- JWT 공개키는 파일로만 받습니다(JWKS URL 미지원). 토큰 하나만 골라 무효로 만들 수는 없고, 관리용 API로 사용자를 방에서 막아야 합니다.
