#!/usr/bin/env bash
# =============================================================================
# install.sh — deja un Ubuntu Server 24.04 como el servidor de Marcato (hito 5.0):
# Asterisk (desde el código fuente), PostgreSQL, Go, Caddy en el 443 y ufw con
# solo 22/tcp, 443/tcp y 10000:20000/udp.
#
#   sudo bash install.sh
#
# Se puede repetir: conserva las claves, la base y los agentes dinámicos, pero
# SOBRESCRIBE la configuración de Marcato en /etc/asterisk y reinicia Asterisk.
# Antes hay que detener el servicio: pkill -x marcato-server
#
# Variables: MARCATO_PRODUCTION=1 quita las extensiones de prueba (600-604) del
# contexto de salida. CERT_DIR, FORCE_BUILD=1, ASTERISK_SERIES.
# =============================================================================
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

ASTERISK_SERIES="${ASTERISK_SERIES:-22}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF_SRC="$HERE/../asterisk"
CERT_DIR="${CERT_DIR:-$HERE/../certs}"
AST_ETC="${AST_ETC:-/etc/asterisk}"
SECRETS="${SECRETS:-/root/marcato-secrets.txt}"

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "ejecuta con sudo"

# Todo lo que puede impedir terminar se comprueba antes de compilar (20-40 minutos).
for f in "$CERT_DIR/marcato.lab.pem" "$CERT_DIR/marcato.lab-key.pem"; do
  [ -r "$f" ] || die "falta $f. Genera el certificado con mkcert (deploy/README.md) y repite."
done
if pgrep -x marcato-server >/dev/null 2>&1; then
  die "el servicio Marcato está en marcha y se va a reiniciar Asterisk: pkill -x marcato-server"
fi

echo "== Dependencias =="
apt-get update
apt-get install -y build-essential curl ca-certificates openssl ufw \
  libssl-dev libsrtp2-dev libedit-dev libxml2-dev libsqlite3-dev uuid-dev

id asterisk >/dev/null 2>&1 ||
  useradd --system --home-dir /var/lib/asterisk --shell /usr/sbin/nologin asterisk

if [ -x /usr/sbin/asterisk ] && [ -f "$AST_ETC/asterisk.conf" ] && [ "${FORCE_BUILD:-0}" != "1" ]; then
  echo "== Asterisk ya está instalado: se omite la compilación (FORCE_BUILD=1 para repetirla) =="
else
  echo "== Descarga de Asterisk ${ASTERISK_SERIES} =="
  cd /usr/src
  TARBALL="asterisk-${ASTERISK_SERIES}-current.tar.gz"
  [ -f "$TARBALL" ] || curl -fLO "https://downloads.asterisk.org/pub/telephony/asterisk/${TARBALL}"
  rm -rf asterisk-src && mkdir asterisk-src
  tar -xzf "$TARBALL" -C asterisk-src --strip-components=1
  cd asterisk-src

  echo "== Compilación =="
  contrib/scripts/install_prereq install
  ./configure --with-jansson-bundled
  make menuselect.makeopts
  make -j2 # -j2 para no agotar la memoria de una VM de 2 GB
  make install
  make samples # configuración base; luego se sobrescriben los archivos de Marcato
  ldconfig
fi

echo "== Clave de ARI =="
# Solo se AÑADE al archivo: puede contener ya la clave de la base.
(umask 077 && touch "$SECRETS")
chmod 600 "$SECRETS"
ARI_PASSWORD="$(grep '^ARI_PASSWORD=' "$SECRETS" | tail -n1 | cut -d= -f2- || true)"
if [ -z "$ARI_PASSWORD" ]; then
  ARI_PASSWORD="$(openssl rand -hex 12)"
  printf 'ARI_USER=marcato\nARI_PASSWORD=%s\n' "$ARI_PASSWORD" >>"$SECRETS"
fi

echo "== Configuración de Marcato =="
for f in modules pjsip sorcery http ari rtp extensions; do
  install -m 640 "$CONF_SRC/etc/$f.conf" "$AST_ETC/$f.conf"
done
# La clave entra a sed por la entrada estándar: no aparece en la lista de procesos.
printf 's/__ARI_PASSWORD__/%s/\n' "$ARI_PASSWORD" | sed -i -f - "$AST_ETC/ari.conf"
if [ "${MARCATO_PRODUCTION:-0}" = "1" ]; then
  sed -i '/^include => marcato-test$/d' "$AST_ETC/extensions.conf"
  echo "Producción: sin las extensiones de prueba en marcato-outbound."
fi
# Asterisk ya no usa certificado (lo tiene Caddy): se quitan las copias antiguas.
rm -f "$AST_ETC/keys/marcato.lab.pem" "$AST_ETC/keys/marcato.lab-key.pem"

mkdir -p /var/lib/asterisk /var/log/asterisk /var/spool/asterisk
chown -R asterisk:asterisk "$AST_ETC" /var/lib/asterisk /var/log/asterisk /var/spool/asterisk

echo "== Cortafuegos =="
ufw allow 22/tcp
ufw allow 10000:20000/udp
# Rango anterior (en una VM nueva no hace nada).
ufw delete allow 10000:10100/udp >/dev/null 2>&1 || true
# Reglas de instalaciones anteriores (en una VM nueva no hacen nada).
ufw delete allow 8089/tcp >/dev/null 2>&1 || true
ufw delete allow from 192.168.56.0/24 to any port 8080 proto tcp >/dev/null 2>&1 || true
ufw --force enable

echo "== Asterisk =="
install -m 644 "$CONF_SRC/asterisk.service" /etc/systemd/system/asterisk.service
systemctl daemon-reload
systemctl enable asterisk
systemctl restart asterisk
for _ in $(seq 1 60); do
  [ -n "$(ss -tlnH 'sport = :8088')" ] && break
  sleep 1
done

bash "$HERE/install-postgres.sh"
bash "$HERE/install-go.sh"
# Caddy, certificado y 443. Falla (y detiene la instalación) si alguna comprobación falla.
CERT_SRC="$CERT_DIR" bash "$HERE/setup-proxy.sh" apply

echo "== Comprobación final =="
bash "$HERE/lockdown.sh" status
bash "$HERE/migrate-agents.sh" status

cat <<MSG

Listo. El servicio Marcato todavía no está arrancado: crea los usuarios y arráncalo
como indica plataforma/server/README.md. Las claves están en ${SECRETS}.
MSG
