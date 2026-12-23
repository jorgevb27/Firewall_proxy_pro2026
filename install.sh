#!/usr/bin/env bash
# Sistema PRO - installer for the gateway host (Debian 12 / Ubuntu 22.04+, run as root).
#
# Installs the data plane agent as a systemd service and prepares the control plane
# (docker compose). It does NOT apply any firewall rule: the agent starts empty and waits for the
# first configuration pushed from the API, so running this over SSH cannot lock you out.
set -euo pipefail

PREFIX=/opt/fwpro
ETC=/etc/fwpro
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log()  { printf '\033[1;34m[fwpro]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[fwpro] WARNING:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[fwpro] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"

# Secret rotation (spec §56): new agent and Prometheus tokens; the API and Prometheus read them from
# /etc/fwpro at start, so the stack is restarted. JWT: set FWPRO_JWT_SECRET_PREVIOUS to the old value
# in .env while active sessions expire. Credentials key: see `fwpro-admin rotate-secrets`.
if [[ ${1:-} == --rotate-tokens ]]; then
  umask 027
  for t in agent metrics; do
    openssl rand -base64 48 | tr -d '\n' > "$ETC/$t.token.new"
    chown root:fwpro "$ETC/$t.token.new"; chmod 0640 "$ETC/$t.token.new"; mv "$ETC/$t.token.new" "$ETC/$t.token"
  done
  systemctl restart fwpro-agent.service
  (cd "$SRC" && docker compose restart api prometheus) || warn "restart the control plane: docker compose restart api prometheus"
  log "agent and metrics tokens rotated"
  exit 0
fi
[[ -r /etc/os-release ]] && . /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) die "unsupported distribution '${ID:-unknown}' (Debian/Ubuntu only)";; esac

kernel_major=$(uname -r | cut -d. -f1); kernel_minor=$(uname -r | cut -d. -f2)
if (( kernel_major < 5 || (kernel_major == 5 && kernel_minor < 10) )); then
  die "kernel >= 5.10 required (found $(uname -r))"
fi

log "installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q nftables iproute2 iputils-ping conntrack python3 python3-venv python3-pip ca-certificates openssl \
  squid-openssl unbound dnsmasq-base

for svc in ufw firewalld; do
  if systemctl is-active --quiet "$svc" 2>/dev/null; then
    warn "$svc is active and will conflict with fwpro; disable it: systemctl disable --now $svc"
  fi
done

log "creating group and directories"
getent group fwpro >/dev/null || groupadd --system fwpro
install -d -m 0755 "$PREFIX"
install -d -m 0750 -g fwpro "$ETC"

log "installing the fwpro package into $PREFIX/venv"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip
"$PREFIX/venv/bin/pip" install -q "$SRC/backend"
cp -r "$SRC/docs" "$PREFIX/" 2>/dev/null || true

if [[ ! -s $ETC/agent.token ]]; then
  log "generating agent token"
  umask 027
  openssl rand -base64 48 | tr -d '\n' > "$ETC/agent.token"
  chown root:fwpro "$ETC/agent.token"; chmod 0640 "$ETC/agent.token"
fi
if [[ ! -s $ETC/metrics.token ]]; then
  log "generating Prometheus scrape token"
  openssl rand -base64 48 | tr -d '\n' > "$ETC/metrics.token"
  chown root:fwpro "$ETC/metrics.token"; chmod 0640 "$ETC/metrics.token"
fi
if [[ ! -s $ETC/secrets.key ]]; then
  # Fernet key encrypting notification credentials (bot tokens, SMTP password) in PostgreSQL.
  # Back it up with the database: without it those credentials must be entered again.
  log "generating credentials encryption key"
  openssl rand 32 | base64 | tr '+/' '-_' | tr -d '\n' > "$ETC/secrets.key"
  chown root:fwpro "$ETC/secrets.key"; chmod 0640 "$ETC/secrets.key"
fi
for app in grafana ntopng; do
  if [[ ! -s $ETC/$app.password ]]; then
    log "generating the $app admin password ($ETC/$app.password)"
    openssl rand -hex 12 | tr -d '\n' > "$ETC/$app.password"
    chown root:fwpro "$ETC/$app.password"; chmod 0640 "$ETC/$app.password"
  fi
done
if [[ ! -s $ETC/tls/fullchain.pem ]]; then
  log "generating a temporary self-signed TLS certificate (replace it with your own in $ETC/tls/)"
  install -d -m 0750 "$ETC/tls"
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$(hostname -f)" \
    -addext "subjectAltName=DNS:$(hostname -f),DNS:$(hostname -s)" \
    -keyout "$ETC/tls/privkey.pem" -out "$ETC/tls/fullchain.pem" 2>/dev/null
  chmod 0600 "$ETC/tls/privkey.pem"
fi
if [[ ! -e $ETC/sandbox.token ]]; then
  # Optional CAPE sandbox API token (spec §27): kept out of the versioned configuration.
  install -m 0600 /dev/null "$ETC/sandbox.token"
fi
cat > "$ETC/agent.env" <<EOF
FWPRO_AGENT_TOKEN_FILE=$ETC/agent.token
FWPRO_SANDBOX_TOKEN_FILE=$ETC/sandbox.token
FWPRO_AGENT_STATE_DIR=/var/lib/fwpro
FWPRO_AGENT_SOCKET=/run/fwpro/agent.sock
FWPRO_LOG_LEVEL=INFO
EOF

# High availability (spec §57), optional: FWPRO_HA_NODE=primary|secondary FWPRO_HA_SYNC_IP=<this node's
# sync address> ./install.sh   (run on both nodes; see docs/ARCHITECTURE.md §20 for the wiring)
if [[ -n ${FWPRO_HA_NODE:-} ]]; then
  [[ $FWPRO_HA_NODE == primary || $FWPRO_HA_NODE == secondary ]] || die "FWPRO_HA_NODE must be primary or secondary"
  [[ -n ${FWPRO_HA_SYNC_IP:-} ]] || die "FWPRO_HA_SYNC_IP (this node's address on the sync link) is required"
  log "high availability: this is the $FWPRO_HA_NODE node"
  apt-get install -y -q keepalived conntrackd
  systemctl disable --now keepalived.service conntrackd.service 2>/dev/null || true  # started by the agent
  install -d -m 0755 /usr/lib/fwpro /etc/keepalived /etc/conntrackd
  install -m 0755 "$SRC/deploy/ha/ha-notify" /usr/lib/fwpro/ha-notify
  install -d -m 0750 -g fwpro "$ETC/ha"
  if [[ ! -s $ETC/ha/agent.key ]]; then
    # TLS identity of this agent on the sync link; the OTHER node pins agent.crt (FWPRO_PEER_AGENT_CA_FILE)
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=fwpro-$FWPRO_HA_NODE" \
      -addext "subjectAltName=IP:$FWPRO_HA_SYNC_IP" -keyout "$ETC/ha/agent.key" -out "$ETC/ha/agent.crt" 2>/dev/null
    chmod 0600 "$ETC/ha/agent.key"
    openssl rand -base64 48 | tr -d '\n' > "$ETC/ha/peer.token"; chmod 0640 "$ETC/ha/peer.token"; chown root:fwpro "$ETC/ha/peer.token"
  fi
  cat >> "$ETC/agent.env" <<EOF
FWPRO_HA_NODE=$FWPRO_HA_NODE
FWPRO_AGENT_PEER_LISTEN=$FWPRO_HA_SYNC_IP:8711
FWPRO_AGENT_PEER_TOKEN_FILE=$ETC/ha/peer.token
FWPRO_AGENT_TLS_CERT=$ETC/ha/agent.crt
FWPRO_AGENT_TLS_KEY=$ETC/ha/agent.key
EOF
  cat > /etc/sysctl.d/91-fwpro-ha.conf <<'EOF'
# HA: Squid/Unbound bind to the LAN gateway address, which on the passive node is not present yet.
net.ipv4.ip_nonlocal_bind = 1
# conntrackd commits replicated sessions; loose pickup stays on for sessions it did not replicate.
net.netfilter.nf_conntrack_tcp_loose = 1
EOF
  log "copy $ETC/ha/agent.crt and $ETC/ha/peer.token of the SECONDARY to the primary (see docs §20)"
fi
chmod 0640 "$ETC/agent.env"

log "kernel parameters"
cat > /etc/sysctl.d/90-fwpro.conf <<'EOF'
# Gateway: forward IPv4 between interfaces.
net.ipv4.ip_forward = 1
# Multi-WAN with policy routing needs loose reverse-path filtering: with strict mode (1) replies
# arriving on a non-default WAN are dropped.
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
# Enough conntrack entries for ~1000 devices.
net.netfilter.nf_conntrack_max = 524288
EOF
modprobe nf_conntrack 2>/dev/null || true
# Bandwidth limits (tc HTB + IFB). The agent cannot load modules (systemd hardening), so they are
# loaded at boot; numifbs=0 stops the ifb module from creating unused ifb0/ifb1.
echo "options ifb numifbs=0" > /etc/modprobe.d/fwpro-ifb.conf
printf '%s\n' ifb sch_htb sch_fq_codel cls_u32 act_mirred > /etc/modules-load.d/fwpro.conf
for m in ifb sch_htb sch_fq_codel cls_u32 act_mirred; do modprobe "$m" 2>/dev/null || warn "kernel module $m not available: bandwidth limits will fail"; done
sysctl -q --system

if grep -q '^flush ruleset' /etc/nftables.conf 2>/dev/null; then
  warn "/etc/nftables.conf starts with 'flush ruleset': restarting nftables.service wipes fwpro's table."
  warn "fwpro-agent detects this and repairs it within 30 s, but prefer not to restart nftables.service."
fi

log "installing Suricata (IDS/IPS)"
if [[ ${ID} == debian ]] && ! apt-cache policy suricata | grep -q Candidate:.*[0-9]; then
  # Debian 12 stable does not ship Suricata: use bookworm-backports (Suricata 7).
  echo "deb http://deb.debian.org/debian ${VERSION_CODENAME}-backports main" > /etc/apt/sources.list.d/fwpro-backports.list
  apt-get update -q
  apt-get install -y -q -t "${VERSION_CODENAME}-backports" suricata suricata-update || warn "Suricata not installed: IDS/IPS unavailable"
else
  apt-get install -y -q suricata suricata-update || warn "Suricata not installed: IDS/IPS unavailable"
fi
install -d -m 0755 /etc/suricata/fwpro /etc/systemd/system/suricata.service.d
systemctl disable --now suricata.service 2>/dev/null || true  # started by the agent when IDS/IPS is enabled
for m in nfnetlink_queue; do modprobe "$m" 2>/dev/null || true; done
echo nfnetlink_queue >> /etc/modules-load.d/fwpro.conf

log "installing ClamAV (antivirus engine for the Secure File Gateway)"
apt-get install -y -q clamav-daemon clamav-freshclam || warn "ClamAV not installed: antivirus unavailable"
# freshclam downloads the signatures (~200 MB the first time); clamd starts once they exist.
systemctl enable clamav-freshclam.service 2>/dev/null || true
# ClamAV >= 1.5 hides its version, and with it the age of the signatures shown in the dashboard.
[ -f /etc/clamav/clamd.conf ] && sed -i 's/^EnableVersionCommand .*/EnableVersionCommand yes/' /etc/clamav/clamd.conf
install -d -m 0750 -o proxy -g proxy /var/lib/squid 2>/dev/null || true

log "preparing Squid and Unbound (fwpro manages their configuration; disabled until enabled in the dashboard)"
[[ -f /etc/squid/squid.conf && ! -f /etc/squid/squid.conf.dist ]] && cp -a /etc/squid/squid.conf /etc/squid/squid.conf.dist
install -d -m 0755 /etc/squid/fwpro
install -d -m 0755 -o unbound -g unbound /var/log/unbound
if [[ -d /etc/apparmor.d/local ]]; then
  # Ubuntu confines unbound with AppArmor: allow its query log.
  echo '/var/log/unbound/** rw,' > /etc/apparmor.d/local/usr.sbin.unbound
  apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound 2>/dev/null || true
fi
cat > /etc/logrotate.d/fwpro-unbound <<'EOF'
/var/log/unbound/fwpro-queries.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
# The agent starts/stops these according to the configuration; do not run them with distro defaults.
systemctl disable --now squid.service unbound.service 2>/dev/null || true

log "installing systemd unit"
install -d -m 0755 /etc/fwpro-dhcp
install -m 0644 "$SRC/deploy/systemd/fwpro-dhcp.service" /etc/systemd/system/fwpro-dhcp.service  # started by the agent
install -m 0644 "$SRC/deploy/systemd/fwpro-agent.service" /etc/systemd/system/fwpro-agent.service
install -m 0755 "$SRC/deploy/backup/pg_backup.sh" /usr/local/sbin/fwpro-backup
sed "s|@SRC@|$SRC|" "$SRC/deploy/systemd/fwpro-backup.service" > /etc/systemd/system/fwpro-backup.service
install -m 0644 "$SRC/deploy/systemd/fwpro-backup.timer" /etc/systemd/system/fwpro-backup.timer
systemctl daemon-reload
systemctl enable --now fwpro-agent.service fwpro-backup.timer

if [[ ! -f $SRC/.env ]]; then
  log "creating $SRC/.env with fresh secrets"
  umask 077
  sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" \
      -e "s|^FWPRO_JWT_SECRET=.*|FWPRO_JWT_SECRET=$(openssl rand -base64 48 | tr -d '\n/+=')|" \
      -e "s|^FWPRO_GID=.*|FWPRO_GID=$(getent group fwpro | cut -d: -f3)|" \
      "$SRC/.env.example" > "$SRC/.env"
fi

cat <<EOF

$(log "done")
Next steps:
  1. Control plane:     cd $SRC && docker compose up -d --build
  2. First admin user:  docker compose exec api fwpro-admin create-user admin
  3. Management access: docker compose exec api fwpro-admin init-firewall --mgmt-cidr <your-admin-network/cidr>
  4. Application catalog:  docker compose exec api fwpro-admin seed-applications
  5. Open https://<this-gateway>/ (replace the self-signed certificate in /etc/fwpro/tls/), configure
     interfaces, WANs and LANs, and apply: the dashboard applies with a 120 s auto-revert.
  Metrics/log history (Prometheus 127.0.0.1:9090, Loki 127.0.0.1:3100) starts with the stack.
  Grafana: https://<this-gateway>:3000/ user admin, password in $ETC/grafana.password
  ntopng (optional, see .env): https://<this-gateway>:3001/ user admin, password in $ETC/ntopng.password

The agent is running with no configuration: no rule has been changed yet.
EOF
