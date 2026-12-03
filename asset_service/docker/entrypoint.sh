#!/bin/sh
# Entrypoint of the Service 2 container.
# 1. Refuse to start without the runtime secrets (they are not in the image).
# 2. Create or upgrade the database on the /data volume and its indexes (safe to repeat).
# 3. Start the command (gunicorn by default).
set -eu

: "${SECRET_KEY:?SECRET_KEY must be provided at runtime}"
: "${ADMIN_PASSWORD:?ADMIN_PASSWORD must be provided at runtime}"

python -m database.init_db
python -m asset_service.indexing
exec "$@"
