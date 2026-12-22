#!/usr/bin/env bash
# Instala Asterisk (serie LTS) desde el código fuente oficial y aplica la configuración de Marcato.
# Probado solo en teoría: Ubuntu Server 24.04. Tarda de 20 a 40 minutos en compilar.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

ASTERISK_SERIES="${ASTERISK_SERIES:-22}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF_SRC="$HERE/../asterisk"
SECRETS=/root/marcato-secrets.txt

[ "$(id -u)" -eq 0 ] || { echo "Ejecuta con sudo."; exit 1; }

echo "== Dependencias =="
apt-get update
apt-get install -y build-essential curl ca-certificates openssl ufw \
  libssl-dev libsrtp2-dev libedit-dev libxml2-dev libsqlite3-dev uuid-dev

id asterisk >/dev/null 2>&1 || \
  useradd --system --home-dir /var/lib/asterisk --shell /usr/sbin/nologin asterisk

if [ -x /usr/sbin/asterisk ] && [ -f /etc/asterisk/asterisk.conf ] && [ "${FORCE_BUILD:-0}" != "1" ]; then
  echo "== Asterisk ya está instalado: se omite la compilación (usa FORCE_BUILD=1 para repetirla) =="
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
  make -j2          # -j2 para no agotar la memoria de una VM de 2 GB
  make install
  make samples      # configuración base; luego se sobrescriben los archivos de Marcato
  ldconfig
fi

echo "== Contraseñas =="
if [ -f "$SECRETS" ] && grep -q '^ARI_PASSWORD=' "$SECRETS"; then
  # Reintento: se conservan las contraseñas ya generadas.
  # shellcheck disable=SC1090
  . "$SECRETS"
else
  ARI_PASSWORD="$(openssl rand -hex 12)"
  AGENT_PASSWORD="$(openssl rand -hex 12)"
  umask 077
  cat > "$SECRETS" <<TXT
ARI_USER=marcato
ARI_PASSWORD=${ARI_PASSWORD}
AGENT_USER=1001
AGENT_PASSWORD=${AGENT_PASSWORD}
TXT
  umask 022
fi

echo "== Configuración de Marcato =="
mkdir -p /etc/asterisk/keys
for f in modules pjsip sorcery http ari rtp extensions; do
  install -m 640 "$CONF_SRC/etc/$f.conf" "/etc/asterisk/$f.conf"
done
sed -i "s/__ARI_PASSWORD__/${ARI_PASSWORD}/"     /etc/asterisk/ari.conf
sed -i "s/__AGENT_PASSWORD__/${AGENT_PASSWORD}/" /etc/asterisk/pjsip.conf

mkdir -p /var/lib/asterisk /var/log/asterisk /var/spool/asterisk
chown -R asterisk:asterisk /etc/asterisk /var/lib/asterisk /var/log/asterisk /var/spool/asterisk

echo "== Certificados =="
CERT_DIR="${CERT_DIR:-$HERE/../certs}"
CERTS_OK=0
if [ -f "$CERT_DIR/marcato.lab.pem" ] && [ -f "$CERT_DIR/marcato.lab-key.pem" ]; then
  install -m 640 -o asterisk -g asterisk \
    "$CERT_DIR/marcato.lab.pem" "$CERT_DIR/marcato.lab-key.pem" /etc/asterisk/keys/
  CERTS_OK=1
  echo "Certificados instalados desde $CERT_DIR"
else
  echo "No hay certificados en $CERT_DIR; WSS no funcionará hasta copiarlos (ver deploy/README.md)."
fi

echo "== Servicio =="
install -m 644 "$CONF_SRC/asterisk.service" /etc/systemd/system/asterisk.service
systemctl daemon-reload
systemctl enable asterisk

echo "== Cortafuegos =="
ufw allow 22/tcp
ufw allow 8089/tcp
ufw allow 10000:10100/udp
ufw --force enable

if [ "$CERTS_OK" -eq 1 ]; then
  systemctl restart asterisk
fi

cat <<MSG

Listo. Pasos siguientes:
  - Si no había certificados: cópialos a /etc/asterisk/keys/ y ejecuta sudo systemctl start asterisk
    (ver deploy/README.md).
  - Las contraseñas generadas están en ${SECRETS}
MSG
