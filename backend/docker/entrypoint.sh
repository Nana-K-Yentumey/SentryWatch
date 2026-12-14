#!/bin/sh
# Start-up for the SentryWatch backend image.
#
# - Without SECRET_KEY, generates one on first start and keeps it on the
#   data volume, so the API never runs with the published default.
# - With DEMO_CAPTURES (space-separated pcap paths), loads them into a new
#   database once, so the dashboard has alerts to show.
set -eu

DATA_DIR=/app/data

if [ -z "${SECRET_KEY:-}" ]; then
    KEY_FILE="$DATA_DIR/secret_key"
    if [ ! -s "$KEY_FILE" ]; then
        (umask 077 && python -c 'import secrets; print(secrets.token_urlsafe(32))' > "$KEY_FILE")
        echo "Generated a SECRET_KEY and stored it on the data volume." >&2
    fi
    SECRET_KEY=$(cat "$KEY_FILE")
    export SECRET_KEY
fi

if [ -n "${DEMO_CAPTURES:-}" ] && [ ! -e "$DATA_DIR/.demo-loaded" ]; then
    for capture in $DEMO_CAPTURES; do
        python -m app.cli load-capture "$capture"
    done
    touch "$DATA_DIR/.demo-loaded"
fi

exec "$@"
