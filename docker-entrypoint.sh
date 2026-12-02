#!/bin/sh
set -e
mkdir -p /app/data /app/logs /app/uploads
chown sentinel:sentinel /app/data /app/logs /app/uploads
exec setpriv --reuid=sentinel --regid=sentinel --init-groups -- "$@"
