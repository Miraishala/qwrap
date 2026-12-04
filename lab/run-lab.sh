#!/usr/bin/env sh
set -eu
qwrap generate --policy lab/qbom-policy.yaml --output lab/generated
docker compose -f lab/docker-compose.yml up --build --abort-on-container-exit --exit-code-from client
docker compose -f lab/docker-compose.yml down -v
