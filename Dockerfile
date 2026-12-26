FROM rust:1.100.1-slim-trixie AS build
# libsrtp 바인딩 생성에 libclang, DTLS에 OpenSSL 헤더가 필요하다.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libclang-dev libssl-dev make pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/my_ms /usr/local/bin/

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/my_ms /usr/local/bin/
USER 65532:65532
# 문서용 표시일 뿐이다. 미디어 성능을 위해 --network host로 실행하는 것을 권한다.
EXPOSE 8080/tcp 5000/udp
ENTRYPOINT ["my_ms"]
