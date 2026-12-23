#!/bin/sh
set -eu
python /app/app.py &
APP_PID=$!
python /app/bot.py &
BOT_PID=$!

term() {
  kill "$APP_PID" "$BOT_PID" 2>/dev/null || true
}
trap term INT TERM

# exit if either dies
while kill -0 "$APP_PID" 2>/dev/null && kill -0 "$BOT_PID" 2>/dev/null; do
  sleep 1
done
term
wait || true
exit 1
