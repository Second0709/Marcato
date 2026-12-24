#!/usr/bin/env bash
# =============================================================================
# security-check.sh — cierre del hito 5.0 «Seguridad base»
#
#   sudo bash security-check.sh        # con el servicio Marcato en marcha
#
# No cambia la configuración ni reinicia nada. Hace 6 inicios de sesión fallidos
# desde 127.0.0.1 con un usuario inventado (dejan contadores que se olvidan en
# unos 16 minutos y no afectan a quien entra por el proxy). No imprime claves.
# =============================================================================
set -uo pipefail

HERE=${SC_HERE:-$(cd "$(dirname "$0")" && pwd)}
SRC=${SC_SRC:-/marcato/server}
API=${SC_API:-http://127.0.0.1:8080}
SECRETS=${SC_SECRETS:-/root/marcato-secrets.txt}
RUN_AS=${SUDO_USER:-vagrant}
LOG=${SC_LOG:-/home/$RUN_AS/marcato.log}
BACKUPS=${SC_BACKUPS:-/root/marcato-migrate-}

PASS=0
FAIL=0
WARN=0

say() { printf '%s\n' "$*"; }
rep() { # rep ESTADO "texto" [detalle]
  case "$1" in
    PASS) PASS=$((PASS + 1)) ;;
    FAIL) FAIL=$((FAIL + 1)) ;;
    AVISO) WARN=$((WARN + 1)) ;;
  esac
  printf '  [%-5s] %s%s\n' "$1" "$2" "${3:+ — $3}"
}

[ "${SC_ALLOW_NONROOT:-0}" = 1 ] || [ "$(id -u)" = 0 ] || {
  say "ERROR: ejecute con sudo" >&2
  exit 1
}

sub_status() { # sub_status SCRIPT -> resume su 'status' y muestra solo lo que falla
  local out rc
  out=$(bash "$HERE/$1" status 2>&1)
  rc=$?
  if [ "$rc" = 0 ] && [[ $out == *"RESULTADO: "*" 0 FAIL"* ]]; then
    rep PASS "$1 status" "$(grep 'RESULTADO:' <<<"$out")"
  else
    rep FAIL "$1 status" "código $rc"
    grep -E 'FAIL|ERROR' <<<"$out" | sed 's/^/        /'
  fi
}

say "== Red y configuración =="
sub_status lockdown.sh
sub_status migrate-agents.sh

say "== Pruebas automáticas (Go) =="
if [ "$(id -u)" = 0 ]; then
  out=$(cd "$SRC" 2>/dev/null && sudo -u "$RUN_AS" -H go test -count=1 -v ./... 2>&1)
else
  out=$(cd "$SRC" 2>/dev/null && go test -count=1 -v ./... 2>&1)
fi
rc=$?
if [ "$rc" = 0 ]; then
  rep PASS "go test ./..." "$(grep -cE '^ *--- PASS' <<<"$out") PASS"
else
  rep FAIL "go test ./..." "código $rc"
  grep -E '^ *--- FAIL|^FAIL|_test\.go|^#' <<<"$out" | head -n 20 | sed 's/^/        /'
fi
# Que no falte ninguna de las pruebas de seguridad (una suite vacía también «pasa»).
for t in ComandoDenegadoEsForbiddenYDesconocidoEsUnknownType CambiarElRolRevocaLaSesion \
  EsperaProgresivaYRetryAfter ReiniciarElServicioNoBorraLaEspera ConcurrenciaNoSuperaLosFallosLibres \
  NoHaySecretosEnLosLogs LaClaveDeARINoSaleEnElErrorDeConexion \
  LogoutCierraSesionEInvalidaClaveSIP CaducidadInvalidaClaveSIP \
  AlArrancarSeInvalidanLasClavesSinSesion; do
  grep -qE -- "^--- PASS: Test$t " <<<"$out" || rep FAIL "Prueba Test$t" "no pasó o no existe"
done
n=$(grep -cE '^ *--- SKIP' <<<"$out")
[ "$n" = 0 ] || rep INFO "Pruebas omitidas (las de PostgreSQL, sin base de pruebas)" "$n"

say "== Servicio en marcha =="
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$API/healthz" 2>/dev/null)
if [ "$code" != 200 ]; then
  rep FAIL "Servicio Marcato responde" "healthz: ${code:-nada}; arránquelo y repita"
else
  rep PASS "Servicio Marcato responde"
  user="seccheck-$$-$RANDOM"
  got=""
  retry=""
  for _ in 1 2 3 4 5 6; do
    r=$(curl -s -D- -o /dev/null --max-time 15 -d "{\"agent\":\"$user\",\"password\":\"clave-falsa\"}" "$API/sessions" 2>/dev/null | tr -d '\r')
    got+="$(awk '/^HTTP/ {c = $2} END {print c}' <<<"$r") "
    retry=$(awk 'tolower($1) == "retry-after:" {print $2}' <<<"$r")
  done
  if [ "$got" = "401 401 401 401 401 429 " ] && [[ $retry =~ ^[0-9]+$ ]] && [ "$retry" -ge 1 ] && [ "$retry" -le 60 ]; then
    rep PASS "Sexto intento fallido: 429" "Retry-After: $retry"
  else
    rep FAIL "Sexto intento fallido: 429" "códigos: $got Retry-After: ${retry:-ninguno}"
    [[ $got == 429* || $got == "401 429"* ]] && say "        Hay una espera activa por ejecuciones anteriores: repita en 20 minutos."
  fi
fi

say "== Claves en disco y en el log =="
if [ ! -r "$LOG" ]; then
  rep FAIL "Log del servicio legible" "$LOG"
else
  urls=$(grep -E 'api_key=' "$LOG")
  if [ -n "$urls" ] && grep -qvE 'api_key=[^&" ]*(%3A|:)\*\*\*' <<<"$urls"; then
    rep FAIL "El log no contiene la clave de ARI en una URL"
  else
    rep PASS "El log no contiene la clave de ARI en una URL"
  fi
  for k in ARI_PASSWORD DB_PASSWORD; do
    v=$(grep "^$k=" "$SECRETS" 2>/dev/null | cut -d= -f2-)
    if [ -z "$v" ]; then
      rep FAIL "Leer $k para buscarla en el log"
    elif grep -qF -f <(printf '%s\n' "$v") "$LOG"; then
      rep FAIL "El log no contiene $k"
    else
      rep PASS "El log no contiene $k"
    fi
  done
fi
if compgen -G "${BACKUPS}[0-9]*" >/dev/null; then
  rep AVISO "Quedan copias con la clave SIP antigua" "${BACKUPS}*: bórrelas cuando no necesite ese rollback"
fi

say "== Comprobación manual =="
say "  [MANUAL] Una clave SIP revocada no registra: tras Logout, Registrar de nuevo en el softphone debe fallar."

say
say "RESULTADO: $PASS PASS, $FAIL FAIL, $WARN AVISO"
[ "$FAIL" = 0 ]
