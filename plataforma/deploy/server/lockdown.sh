#!/usr/bin/env bash
# =============================================================================
# lockdown.sh — Hito 5.0, punto 3, paso 3.3
# Cierra el acceso directo a Asterisk y al servicio Marcato: lo único que queda
# abierto hacia fuera es SSH (22), el proxy HTTPS (443) y el audio RTP.
#
#   sudo bash lockdown.sh preflight   # solo lectura: comprueba que es seguro cerrar
#   sudo bash lockdown.sh apply       # apaga el TLS directo de Asterisk (8089),
#                                     # reinicia Asterisk y cierra 8089 y 8080 en ufw
#   sudo bash lockdown.sh status      # solo lectura: comprobaciones de seguridad de red
#   sudo bash lockdown.sh rollback    # vuelve al estado del paso 3.2 (8089 y 8080 abiertos)
#
# Seguridad: 'apply' se niega si el proxy no responde (no deja la VM sin acceso)
# ni si el servicio Marcato está en marcha (se reinicia Asterisk: deténgalo antes
# con 'pkill -x marcato-server' y arránquelo después). No imprime claves.
# =============================================================================
set -uo pipefail

AST_ETC=${AST_ETC:-/etc/asterisk}
CERT_NAME=${CERT_NAME:-marcato.lab}
HOST_NET=${HOST_NET:-192.168.56.0/24}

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

loopback_only() { # loopback_only PUERTO -> 0 solo loopback, 1 expuesto, 2 no escucha
  local l addrs bad
  l=$(listen_line "$1")
  [ -n "$l" ] || return 2
  addrs=$(printf '%s\n' "$l" | awk '{print $4}')
  bad=$(printf '%s\n' "$addrs" | grep -vE "^(127\.0\.0\.1|\[::1\]):$1\$" || true)
  [ -z "$bad" ]
}

ws_first_line() { # ws_first_line RUTA [ORIGIN] -> primera línea de la respuesta
  local path=$1 origin=${2:-} out
  local args=(-sk -i --http1.1 --max-time 4 --resolve "$CERT_NAME:443:127.0.0.1"
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13'
    -H "Sec-WebSocket-Key: $(openssl rand -base64 16)")
  [ "$path" = /sip ] && args+=(-H 'Sec-WebSocket-Protocol: sip')
  [ -n "$origin" ] && args+=(-H "Origin: $origin")
  out=$(curl "${args[@]}" "https://$CERT_NAME$path" 2>/dev/null || true)
  printf '%s' "$out" | head -n 1 | tr -d '\r'
}

wait_listen() { # wait_listen PUERTO -> espera hasta 30 s
  local _
  for _ in $(seq 1 30); do
    [ -n "$(listen_line "$1")" ] && return 0
    sleep 1
  done
  return 1
}

# --------------------------------------------------------------------------
preflight() {
  say "== Comprobaciones previas =="
  local l first
  if systemctl is-active --quiet caddy; then rep PASS "Servicio caddy activo"; else rep FAIL "Servicio caddy activo" "ejecute antes setup-proxy.sh apply"; fi
  l=$(listen_line 443)
  case "$l" in
    *caddy*) rep PASS "El 443 lo atiende caddy" ;;
    *) rep FAIL "El 443 lo atiende caddy" ;;
  esac
  first=$(ws_first_line /sip)
  case "$first" in
    *" 101 "* | *" 101") rep PASS "El camino por el proxy funciona (WebSocket /sip → 101)" ;;
    *) rep FAIL "El camino por el proxy funciona" "respuesta: ${first:-ninguna}; cerrar ahora dejaría sin acceso" ;;
  esac
  if grep -Eq '^[[:space:]]*bindaddr[[:space:]]*=[[:space:]]*127\.0\.0\.1' "$AST_ETC/http.conf" 2>/dev/null; then
    rep PASS "http.conf: el HTTP de Asterisk está ligado a 127.0.0.1"
  else
    rep FAIL "http.conf: el HTTP de Asterisk está ligado a 127.0.0.1" "sin TLS no debe escuchar fuera"
  fi
  if grep -Eq '^[[:space:]]*tlsenable[[:space:]]*=' "$AST_ETC/http.conf" 2>/dev/null; then
    rep PASS "http.conf contiene tlsenable"
  else
    rep FAIL "http.conf contiene tlsenable"
  fi
  if systemctl cat asterisk >/dev/null 2>&1; then rep PASS "Existe el servicio asterisk (systemd)"; else rep FAIL "Existe el servicio asterisk (systemd)"; fi
  if pgrep -x marcato-server >/dev/null 2>&1; then
    rep FAIL "Servicio Marcato detenido" "se reinicia Asterisk: ejecute pkill -x marcato-server y arránquelo después"
  else
    rep PASS "Servicio Marcato detenido"
  fi
  case "$(ufw status 2>/dev/null | head -n 1)" in
    "Status: active") rep PASS "ufw activo" ;;
    *) rep FAIL "ufw activo" ;;
  esac
  l=$(grep -l 'keys/marcato.lab' "$AST_ETC"/*.conf 2>/dev/null | tr '\n' ' ')
  rep INFO "Archivos que referencian el certificado en $AST_ETC/keys" "${l:-ninguno}"
}

# --------------------------------------------------------------------------
checks() {
  say "== Comprobaciones de seguridad de red =="
  local rc ports bad code first ext out tls
  if [ -z "$(listen_line 8089)" ]; then
    rep PASS "El 8089 (TLS directo de Asterisk) no escucha"
  else
    rep FAIL "El 8089 (TLS directo de Asterisk) no escucha" "sigue abierto"
  fi

  loopback_only 8088
  rc=$?
  case $rc in
    0) rep PASS "Asterisk HTTP/ARI (8088) solo en loopback" ;;
    1) rep FAIL "Asterisk HTTP/ARI (8088) solo en loopback" "escucha fuera de 127.0.0.1" ;;
    *) rep FAIL "Asterisk HTTP/ARI (8088) escucha" "no escucha (¿Asterisk parado?)" ;;
  esac

  loopback_only 8080
  rc=$?
  case $rc in
    0) rep PASS "Servicio Marcato (8080) solo en loopback" ;;
    1) rep FAIL "Servicio Marcato (8080) solo en loopback" "escucha fuera de 127.0.0.1 (¿arrancó con MARCATO_API_ADDR?)" ;;
    *) rep INFO "Servicio Marcato (8080) no está en marcha" ;;
  esac

  case "$(ufw status 2>/dev/null | head -n 1)" in
    "Status: active")
      ports=$(ufw status 2>/dev/null | awk '/ALLOW/ {print $1}' | sed 's#/.*##' | sort -u)
      bad=$(printf '%s\n' "$ports" | grep -vxE '22|443|10000:20000|' || true)
      if [ -z "$bad" ]; then
        rep PASS "ufw: solo 22, 443 y 10000:20000 abiertos"
      else
        rep FAIL "ufw: solo 22, 443 y 10000:20000 abiertos" "además: $(printf '%s' "$bad" | tr '\n' ' ')"
      fi
      case "$(printf '%s\n' "$ports" | tr '\n' ' ')" in
        *443*) rep PASS "ufw permite el 443" ;;
        *) rep FAIL "ufw permite el 443" ;;
      esac
      ;;
    *) rep FAIL "ufw activo" ;;
  esac

  tls=$(grep -E '^[[:space:]]*tlsenable[[:space:]]*=' "$AST_ETC/http.conf" 2>/dev/null | tail -n 1 | sed -E 's/.*=[[:space:]]*//; s/[[:space:]]+$//')
  if [ "$tls" = "no" ]; then
    rep PASS "http.conf: tlsenable=no"
  else
    rep FAIL "http.conf: tlsenable=no" "valor actual: ${tls:-sin definir}"
  fi

  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 --resolve "$CERT_NAME:443:127.0.0.1" \
    "https://$CERT_NAME/ari/asterisk/info" 2>/dev/null || true)
  case "$code" in
    404 | 502) rep PASS "ARI no sale por el proxy" "código $code" ;;
    *) rep FAIL "ARI no sale por el proxy" "código $code (401 o 200 = ARI expuesto)" ;;
  esac

  # WebSocket del servicio: un origen ajeno debe rechazarse; el propio, aceptarse.
  if loopback_only 8080; then
    first=$(ws_first_line /ws "https://evil.example")
    case "$first" in
      *" 403"*) rep PASS "WebSocket /ws: origen ajeno rechazado" "403" ;;
      *) rep FAIL "WebSocket /ws: origen ajeno rechazado" "respuesta: ${first:-ninguna}" ;;
    esac
    first=$(ws_first_line /ws "https://$CERT_NAME")
    case "$first" in
      *" 101 "* | *" 101") rep PASS "WebSocket /ws: el origen propio se acepta (control)" ;;
      *) rep INFO "WebSocket /ws: control con origen propio no concluyente" "respuesta: ${first:-ninguna}" ;;
    esac
  else
    rep INFO "Prueba de origen del WebSocket omitida" "el servicio no está en marcha en 127.0.0.1:8080"
  fi

  # Capacidad para 500 agentes. El rango RTP se lee de Asterisk; sessionlimit, del archivo
  # (la consola de Asterisk 20 no lo muestra).
  out=$(asterisk -rx "http show status" 2>/dev/null; asterisk -rx "rtp show settings" 2>/dev/null)
  if grep -Eq '^sessionlimit[[:space:]]*=[[:space:]]*2000' "$AST_ETC/http.conf" 2>/dev/null; then
    rep PASS "http.conf: sessionlimit=2000"
  else
    rep FAIL "http.conf: sessionlimit=2000"
  fi
  if printf '%s\n' "$out" | grep -Eq 'Port end:[[:space:]]*20000'; then
    rep PASS "Asterisk usa el rango RTP hasta 20000"
  else
    rep FAIL "Asterisk usa el rango RTP hasta 20000" "¿falta reiniciar Asterisk?"
  fi

  # Los endpoints SIP de los agentes solo deben alcanzar la 700 (punto 1).
  out=$(asterisk -rx "dialplan show marcato-agents" 2>/dev/null)
  ext=$(printf '%s\n' "$out" | sed -nE "s/^[[:space:]]*'([^']+)' =>.*/\1/p" | sort | tr '\n' ' ')
  if [ "$ext" = "700 i " ]; then
    rep PASS "Contexto marcato-agents: solo la 700 y 'i'"
  else
    rep FAIL "Contexto marcato-agents: solo la 700 y 'i'" "extensiones: ${ext:-ninguna}"
  fi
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
  if [ ! -e "$AST_ETC/http.conf.pre-lockdown" ]; then
    cp -p "$AST_ETC/http.conf" "$AST_ETC/http.conf.pre-lockdown"
  fi
  sed -i -E 's/^[[:space:]]*tlsenable[[:space:]]*=.*/tlsenable=no/' "$AST_ETC/http.conf"
  say "  http.conf: tlsenable=no (copia en http.conf.pre-lockdown)"

  systemctl restart asterisk || die "Asterisk no reinició; ejecute: sudo bash $0 rollback"
  wait_listen 8088 || die "Asterisk no volvió a escuchar en 8088; ejecute: sudo bash $0 rollback"
  say "  Asterisk reiniciado"

  ufw delete allow 8089/tcp >/dev/null 2>&1
  ufw delete allow from "$HOST_NET" to any port 8080 proto tcp >/dev/null 2>&1
  say "  ufw: reglas del 8089 y del 8080 eliminadas"

  say
  checks
  say
  say "Falta (manual): arrancar el servicio Marcato SIN MARCATO_API_ADDR y ejecutar:"
  say "  sudo bash $0 status"
}

# --------------------------------------------------------------------------
rollback() {
  need_root
  say "== Revirtiendo al estado del paso 3.2 =="
  if [ -e "$AST_ETC/http.conf.pre-lockdown" ]; then
    mv -f "$AST_ETC/http.conf.pre-lockdown" "$AST_ETC/http.conf"
    say "  http.conf original restaurado"
  else
    say "  no hay copia de http.conf (¿ya se revirtió?)"
  fi
  systemctl restart asterisk || die "Asterisk no reinició"
  ufw allow 8089/tcp >/dev/null 2>&1
  ufw allow from "$HOST_NET" to any port 8080 proto tcp >/dev/null 2>&1
  say "  ufw: reglas del 8089 y del 8080 restauradas"
  if wait_listen 8089; then
    rep PASS "El 8089 vuelve a escuchar"
  else
    rep FAIL "El 8089 vuelve a escuchar"
  fi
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
    checks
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
