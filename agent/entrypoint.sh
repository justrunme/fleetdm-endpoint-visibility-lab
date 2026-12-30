#!/bin/sh
set -eu

SECRET_PATH="${ENROLL_SECRET_PATH:-/secrets/enroll_secret}"
CERT_PATH="${FLEET_TLS_CERT_PATH:-/secrets/fleet.crt}"
TLS_HOSTNAME="${FLEET_TLS_HOSTNAME:-fleet:8080}"
WAIT_SECONDS="${ENROLL_SECRET_WAIT_SECONDS:-180}"
elapsed=0

echo "waiting for enroll secret at ${SECRET_PATH} and TLS cert at ${CERT_PATH}"
while [ ! -s "${SECRET_PATH}" ] || [ ! -s "${CERT_PATH}" ]; do
  if [ "${elapsed}" -ge "${WAIT_SECONDS}" ]; then
    echo "enroll secret or TLS cert was not ready within ${WAIT_SECONDS}s" >&2
    exit 1
  fi
  sleep 2
  elapsed=$((elapsed + 2))
done

echo "starting osqueryd against ${TLS_HOSTNAME}"
exec osqueryd \
  --verbose \
  --force \
  --ephemeral \
  --disable_events=false \
  --host_identifier=hostname \
  --enroll_secret_path="${SECRET_PATH}" \
  --tls_hostname="${TLS_HOSTNAME}" \
  --tls_server_certs="${CERT_PATH}" \
  --enroll_tls_endpoint=/api/osquery/enroll \
  --config_plugin=tls \
  --config_tls_endpoint=/api/osquery/config \
  --config_tls_refresh=10 \
  --logger_plugin=tls \
  --logger_tls_endpoint=/api/osquery/log \
  --logger_tls_period=10 \
  --distributed_plugin=tls \
  --distributed_tls_read_endpoint=/api/osquery/distributed/read \
  --distributed_tls_write_endpoint=/api/osquery/distributed/write \
  --distributed_interval=10 \
  --pidfile=/var/osquery/osqueryd.pidfile \
  --database_path=/var/osquery/osquery.db \
  --logger_path=/var/log/osquery \
  --allow_unsafe
