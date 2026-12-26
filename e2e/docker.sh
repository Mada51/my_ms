#!/bin/sh
# run.mjs가 실행 파일 대신 컨테이너를 쓰게 한다: MS_BIN=e2e/docker.sh node e2e/run.mjs vp8
exec docker run --rm --network host --read-only --cap-drop ALL my_ms "$@"
