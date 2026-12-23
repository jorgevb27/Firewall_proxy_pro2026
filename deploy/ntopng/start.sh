#!/bin/sh
# Starts ntopng with the panel's certificate and its own admin password. The image ships a certificate
# whose key is public and admin/admin: neither must ever be reachable.
set -eu
SOCK=/run/redis/redis.sock
r() { redis-cli -s "$SOCK" "$@"; }

i=0
until [ "$(r ping 2>/dev/null)" = PONG ]; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "redis is not available" >&2; exit 1; }
  sleep 1
done

# First start only: afterwards the password is changed from ntopng itself.
if [ "$(r get ntopng.prefs.admin_password_changed)" != 1 ]; then
  [ -s /run/secrets/ntopng_password ] || { echo "missing ntopng password" >&2; exit 1; }
  r set ntopng.user.admin.password "$(tr -d '\n' < /run/secrets/ntopng_password | md5sum | cut -d' ' -f1)" >/dev/null
  r set ntopng.user.admin.group administrator >/dev/null
  r set ntopng.user.admin.full_name "ntopng Administrator" >/dev/null
  r set ntopng.user.admin.allowed_nets "0.0.0.0/0,::/0" >/dev/null
  r set ntopng.prefs.admin_password_changed 1 >/dev/null
fi

umask 077  # tmpfs: the key is never written to disk again
cat /tls/privkey.pem /tls/fullchain.pem > /usr/share/ntopng/httpdocs/ssl/ntopng-cert.pem
chown ntopng /usr/share/ntopng/httpdocs/ssl/ntopng-cert.pem

exec ntopng -r "$SOCK" -i "$NTOPNG_INTERFACE" -m "$NTOPNG_LOCAL_NETS" -w 0 -W 3001 --no-promisc --offline
