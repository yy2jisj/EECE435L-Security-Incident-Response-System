#!/bin/sh
# Entrypoint of the Service 1 container.
# 1. Refuse to start without the runtime secrets (they are not in the image).
# 2. Create or upgrade the database on the /data volume (safe to repeat).
# 3. Start the command (gunicorn by default).
set -eu

: "${SECRET_KEY:?SECRET_KEY must be provided at runtime}"
: "${MFA_SEED_KEY:?MFA_SEED_KEY must be provided at runtime}"
: "${ADMIN_PASSWORD:?ADMIN_PASSWORD must be provided at runtime}"

python -m database.init_db
exec "$@"
