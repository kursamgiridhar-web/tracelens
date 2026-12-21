#!/bin/sh
set -eu
umask 077
printf '"%s" "%s"\n' "$LAB_DB_USER" "$LAB_DB_PASSWORD" > /tmp/pgbouncer-userlist.txt
exec /usr/bin/pgbouncer /etc/pgbouncer/pgbouncer.ini
