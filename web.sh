#!/usr/bin/env bash
set -euo pipefail

PORT=${PORT:-3000}
node src/server.js "$PORT" &
SERVER_PID=$!

sleep 1

echo "http://127.0.0.1:$PORT"

wait $SERVER_PID
