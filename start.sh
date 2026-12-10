#!/bin/sh
# Starts the web app as the unprivileged user "gate".
# Railway mounts volumes owned by root, so on Railway the container is started as root (RAILWAY_RUN_UID=0): this
# script then hands /state to "gate" and drops root before the app starts. Started as "gate" (the image default,
# e.g. locally), it just runs the app.
set -eu
if [ "$(id -u)" = "0" ]; then
  mkdir -p /state /data
  chown gate:gate /state
  chown -R gate:gate /data
  exec setpriv --reuid=gate --regid=gate --init-groups \
    uvicorn scanner.web.app:app --host 0.0.0.0 --port "${PORT}" --no-server-header
fi
exec uvicorn scanner.web.app:app --host 0.0.0.0 --port "${PORT}" --no-server-header
