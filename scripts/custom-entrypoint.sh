#!/bin/bash
set -e

if [ -n "${PASSWORD_FILE:-}" ] && [ -f "$PASSWORD_FILE" ]; then
    PASSWORD="$(< "$PASSWORD_FILE")"
fi

export HOST="${HOST:-${DB_PORT_5432_TCP_ADDR:-db}}"
export PORT="${PORT:-${DB_PORT_5432_TCP_PORT:-5432}}"
export USER="${USER:-${DB_ENV_POSTGRES_USER:-${POSTGRES_USER:-odoo}}}"
export PASSWORD="${PASSWORD:-${DB_ENV_POSTGRES_PASSWORD:-${POSTGRES_PASSWORD:-odoo}}}"
export ODOO_DB="${ODOO_DB:-odoo}"
export AUTO_SYNC_ADDONS="${AUTO_SYNC_ADDONS:-true}"

should_sync=false
case "${1:-}" in
    "" | -- | odoo)
        if [ "${2:-}" != "scaffold" ]; then
            should_sync=true
        fi
        ;;
    -*)
        should_sync=true
        ;;
esac

if [ "$should_sync" = "true" ] && [ "$AUTO_SYNC_ADDONS" = "true" ]; then
    wait-for-psql.py --db_host="$HOST" --db_port="$PORT" --db_user="$USER" --db_password="$PASSWORD" --timeout=30
    python3 /usr/local/bin/sync_addons.py
fi

exec /entrypoint.sh "$@"
