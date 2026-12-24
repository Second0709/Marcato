#!/usr/bin/env bash
# =============================================================================
# setup-proxy.sh — Hito 5.0, punto 3, paso 3.1
# Caddy como único punto de entrada HTTPS (443) delante de Asterisk y del
# servicio Marcato.
#
#   sudo bash setup-proxy.sh preflight   # solo lectura: comprueba requisitos
#   sudo bash setup-proxy.sh apply       # instala Caddy, copia el certificado,
#                                        # abre el 443 en ufw y verifica
#   sudo bash setup-proxy.sh status      # solo lectura: repite la verificación
#   sudo bash setup-proxy.sh rollback    # deja la VM como estaba antes de apply
#
# Rutas del proxy:  /sip   -> Asterisk (127.0.0.1:8088, se reescribe a /ws)
#                   el resto -> servicio Marcato (127.0.0.1:8080)
#
# Qué NO hace: no toca Asterisk ni el servicio Go; el 8089 y el 8080 siguen
# abiertos y funcionando (se cierran en el paso 3.3, cuando todo esto esté
# probado). No imprime claves privadas.
# =============================================================================
set -uo pipefail

CADDY_ETC=${CADDY_ETC:-/etc/caddy}
CADDY_GROUP=${CADDY_GROUP:-caddy}
CERT_SRC=${CERT_SRC:-/vagrant/certs}
CERT_NAME=${CERT_NAME:-marcato.lab}
HOSTS=${HOSTS:-"marcato.lab 192.168.56.10"}
SIP_UPSTREAM=${SIP_UPSTREAM:-127.0.0.1:8088}
API_UPSTREAM=${API_UPSTREAM:-127.0.0.1:8080}

PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || die "ejecute con sudo"; }

rep() { # rep ESTADO "texto" [detalle]
  case "$1" in
    PASS) PASS=$((PASS + 1)) ;;
    FAIL) FAIL=$((FAIL + 1)) ;;
  esac
  printf '  [%-4s] %s%s\n' "$1" "$2" "${3:+ — $3}"
}

summary() {
  say
  say "RESULTADO: $PASS PASS, $FAIL FAIL"
  [ "$FAIL" = 0 ]
}

listen_line() { ss -tlnpH "sport = :$1" 2>/dev/null; }

site_list() {
  local out="" h
  for h in $HOSTS; do out="${out:+$out, }https://$h"; done
  printf '%s' "$out"
}

write_caddyfile() {
  cat <<EOF
# Generado por setup-proxy.sh (Marcato, hito 5.0, paso 3.1).
# No editar a mano: volver a ejecutar 'apply'.
{
	# Sin ACME ni redirección desde el 80: el certificado es el de mkcert
	# y el único puerto de entrada es el 443.
	auto_https off

	# Sin HTTP/3: usa UDP 443, que el cortafuegos no abre.
	servers {
		protocols h1 h2
	}
}

$(site_list) {
	tls $CADDY_ETC/certs/$CERT_NAME.pem $CADDY_ETC/certs/$CERT_NAME-key.pem

	# Señalización SIP sobre WebSocket: es lo único que llega a Asterisk.
	handle /sip {
		rewrite * /ws
		reverse_proxy $SIP_UPSTREAM
	}

	# Todo lo demás es el servicio Marcato (API, eventos y /test).
	handle {
		reverse_proxy $API_UPSTREAM
	}
}
EOF
}

# --------------------------------------------------------------------------
preflight() {
  say "== Comprobaciones previas =="
  local crt="$CERT_SRC/$CERT_NAME.pem" key="$CERT_SRC/$CERT_NAME-key.pem"
  local san h l p1 p2 cand
  if [ -r "$crt" ] && [ -r "$key" ]; then
    rep PASS "Certificado y clave legibles en $CERT_SRC"
    san=$(openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null)
    for h in $HOSTS; do
      case "$san" in
        *"$h"*) rep PASS "El certificado cubre $h" ;;
        *) rep FAIL "El certificado cubre $h" ;;
      esac
    done
    if openssl x509 -in "$crt" -noout -checkend 0 >/dev/null 2>&1; then
      rep PASS "Certificado vigente" "caduca: $(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2)"
    else
      rep FAIL "Certificado vigente" "caducado o ilegible"
    fi
    p1=$(openssl x509 -in "$crt" -noout -pubkey 2>/dev/null | openssl sha256 2>/dev/null)
    p2=$(openssl pkey -in "$key" -pubout 2>/dev/null | openssl sha256 2>/dev/null)
    if [ -n "$p1" ] && [ "$p1" = "$p2" ]; then
      rep PASS "La clave corresponde al certificado"
    else
      rep FAIL "La clave corresponde al certificado"
    fi
  else
    rep FAIL "Certificado y clave legibles en $CERT_SRC"
  fi

  l=$(listen_line 443)
  case "$l" in
    "") rep PASS "Puerto 443 libre" ;;
    *caddy*) rep PASS "Puerto 443 ocupado por caddy" "reejecución" ;;
    *) rep FAIL "Puerto 443 libre" "lo usa otro proceso" ;;
  esac

  l=$(listen_line 8088)
  case "$l" in
    *127.0.0.1:8088*) rep PASS "Asterisk escucha en 127.0.0.1:8088" ;;
    *) rep FAIL "Asterisk escucha en 127.0.0.1:8088" ;;
  esac

  if dpkg -s caddy >/dev/null 2>&1; then
    rep INFO "Paquete caddy ya instalado"
  else
    cand=$(apt-cache policy caddy 2>/dev/null | awk '/Candidate:/{print $2}')
    if [ -n "$cand" ] && [ "$cand" != "(none)" ]; then
      rep PASS "Paquete caddy disponible en apt" "$cand"
    else
      rep FAIL "Paquete caddy disponible en apt"
    fi
  fi
}

# --------------------------------------------------------------------------
verify() {
  say "== Verificación =="
  local l served file out first code
  if systemctl is-active --quiet caddy; then
    rep PASS "Servicio caddy activo"
  else
    rep FAIL "Servicio caddy activo"
  fi

  l=$(listen_line 443)
  case "$l" in
    *caddy*) rep PASS "El 443 lo atiende caddy" ;;
    *) rep FAIL "El 443 lo atiende caddy" ;;
  esac

  served=$(echo | openssl s_client -connect 127.0.0.1:443 -servername "$CERT_NAME" 2>/dev/null |
    openssl x509 -noout -fingerprint -sha256 2>/dev/null)
  file=$(openssl x509 -in "$CERT_SRC/$CERT_NAME.pem" -noout -fingerprint -sha256 2>/dev/null)
  if [ -n "$served" ] && [ "$served" = "$file" ]; then
    rep PASS "El certificado servido es el de $CERT_SRC"
  else
    rep FAIL "El certificado servido es el de $CERT_SRC"
  fi

  # Apretón de manos WebSocket hasta Asterisk (no registra nada). Se fuerza
  # HTTP/1.1: el 'Upgrade' clásico solo existe en HTTP/1.1 (los navegadores
  # abren el WebSocket así), y curl negocia HTTP/2 con Caddy por defecto.
  out=$(curl -sk -i --http1.1 --max-time 4 --resolve "$CERT_NAME:443:127.0.0.1" \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' \
    -H "Sec-WebSocket-Key: $(openssl rand -base64 16)" \
    -H 'Sec-WebSocket-Protocol: sip' \
    "https://$CERT_NAME/sip" 2>/dev/null || true)
  first=$(printf '%s' "$out" | head -n 1 | tr -d '\r')
  case "$first" in
    *" 101 "* | *" 101") rep PASS "WebSocket /sip llega a Asterisk (101)" ;;
    *) rep FAIL "WebSocket /sip llega a Asterisk" "respuesta: ${first:-ninguna}" ;;
  esac

  # ARI no debe salir por el proxy: 404 (responde Go) o 502 (Go parado).
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 \
    --resolve "$CERT_NAME:443:127.0.0.1" \
    "https://$CERT_NAME/ari/asterisk/info" 2>/dev/null || true)
  case "$code" in
    404 | 502) rep PASS "ARI no sale por el proxy" "código $code" ;;
    *) rep FAIL "ARI no sale por el proxy" "código $code (401 o 200 = ARI expuesto)" ;;
  esac

  l=$(listen_line 8080)
  case "$l" in
    *127.0.0.1:8080*)
      code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 \
        --resolve "$CERT_NAME:443:127.0.0.1" "https://$CERT_NAME/healthz" 2>/dev/null || true)
      if [ "$code" = 200 ]; then
        rep PASS "/healthz del servicio Marcato por el proxy" "200"
      else
        rep FAIL "/healthz del servicio Marcato por el proxy" "código $code"
      fi
      ;;
    *)
      rep INFO "Servicio Marcato no escucha en 127.0.0.1:8080" \
        "para probar /healthz por el proxy, arránquelo sin MARCATO_API_ADDR"
      ;;
  esac
}

# --------------------------------------------------------------------------
apply() {
  need_root
  preflight
  [ "$FAIL" = 0 ] || {
    summary
    die "las comprobaciones previas fallaron; no se cambió nada"
  }

  say "== Aplicando =="
  if ! dpkg -s caddy >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y caddy >/dev/null 2>&1 ||
      die "no se pudo instalar caddy (apt-get install caddy)"
    say "  caddy instalado"
  fi
  getent group "$CADDY_GROUP" >/dev/null || die "no existe el grupo $CADDY_GROUP"

  # Copia de seguridad de la configuración original (solo la primera vez).
  if [ ! -e "$CADDY_ETC/Caddyfile.pre-marcato" ] && [ -e "$CADDY_ETC/Caddyfile" ]; then
    cp -p "$CADDY_ETC/Caddyfile" "$CADDY_ETC/Caddyfile.pre-marcato"
  fi

  install -d -m 750 -o root -g "$CADDY_GROUP" "$CADDY_ETC/certs"
  install -m 640 -o root -g "$CADDY_GROUP" "$CERT_SRC/$CERT_NAME.pem" "$CADDY_ETC/certs/$CERT_NAME.pem"
  install -m 640 -o root -g "$CADDY_GROUP" "$CERT_SRC/$CERT_NAME-key.pem" "$CADDY_ETC/certs/$CERT_NAME-key.pem"
  say "  certificado y clave copiados a $CADDY_ETC/certs (clave 640 root:$CADDY_GROUP)"

  write_caddyfile >"$CADDY_ETC/Caddyfile"
  chown root:root "$CADDY_ETC/Caddyfile"
  chmod 644 "$CADDY_ETC/Caddyfile"

  local v
  v=$(caddy validate --config "$CADDY_ETC/Caddyfile" --adapter caddyfile 2>&1) || {
    printf '%s\n' "$v" | tail -n 5
    die "Caddyfile no válido; ejecute: sudo bash $0 rollback"
  }
  say "  Caddyfile válido"

  ufw allow 443/tcp >/dev/null 2>&1 || die "no se pudo abrir 443/tcp en ufw"
  say "  ufw: 443/tcp permitido"

  systemctl enable caddy >/dev/null 2>&1
  systemctl restart caddy || die "caddy no arrancó; vea: journalctl -u caddy -n 30 --no-pager"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -n "$(listen_line 443)" ] && break
    sleep 1
  done

  verify
  say
  say "Prueba manual pendiente (única que no puede hacer el script):"
  say "  softphone: campo «Servidor» = wss://$CERT_NAME/sip -> Registrar el 1001."
  say "  Luego, con el servicio Marcato en marcha: /test -> Login -> llamar a 700 desde el softphone -> Marcar (el 601 lo origina el servidor; desde el softphone no es alcanzable)."
}

# --------------------------------------------------------------------------
rollback() {
  need_root
  say "== Revirtiendo =="
  systemctl stop caddy 2>/dev/null
  systemctl disable caddy >/dev/null 2>&1
  if [ -e "$CADDY_ETC/Caddyfile.pre-marcato" ]; then
    mv -f "$CADDY_ETC/Caddyfile.pre-marcato" "$CADDY_ETC/Caddyfile"
    say "  Caddyfile original restaurado"
  fi
  rm -rf "${CADDY_ETC:?}/certs"
  say "  certificado y clave de $CADDY_ETC/certs eliminados"
  if ufw delete allow 443/tcp >/dev/null 2>&1; then
    say "  ufw: regla 443/tcp eliminada"
  fi
  if [ -z "$(listen_line 443)" ]; then
    rep PASS "Puerto 443 libre"
  else
    rep FAIL "Puerto 443 libre" "sigue ocupado"
  fi
  say "  El paquete caddy sigue instalado y detenido. Para quitarlo: sudo apt-get remove --purge -y caddy"
}

# --------------------------------------------------------------------------
case "${1:-}" in
  preflight)
    need_root
    preflight
    summary
    ;;
  apply)
    apply
    summary
    ;;
  status)
    need_root
    verify
    summary
    ;;
  rollback)
    rollback
    summary
    ;;
  *)
    say "Uso: sudo bash $0 {preflight|apply|status|rollback}"
    exit 2
    ;;
esac
