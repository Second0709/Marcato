#!/usr/bin/env bash
# =============================================================================
# migrate-agents.sh — Hito 5.0, punto 2 (paso b)
# Migra los agentes de pjsip.conf (estáticos, con clave fija) a credenciales SIP
# dinámicas por ARI: pjsip.conf conserva solo el transporte y la plantilla, y
# sorcery.conf lee los objetos de agente desde AstDB (los crea el servicio Marcato
# con MARCATO_SIP_DYNAMIC=1, rotando su clave en cada inicio de sesión).
#
#   sudo bash migrate-agents.sh preflight   # solo lectura
#   sudo bash migrate-agents.sh apply       # copia de seguridad, edita pjsip.conf y sorcery.conf,
#                                           # REINICIA Asterisk y hace una prueba de humo
#   sudo bash migrate-agents.sh status      # solo lectura
#   sudo bash migrate-agents.sh rollback    # restaura la copia, borra los objetos dinámicos y reinicia
#
# Por qué es necesario quitar los agentes estáticos: con sorcery [config, astdb], un objeto definido
# en pjsip.conf TAPA al dinámico del mismo id, y rotar la clave por ARI no tendría ningún efecto.
# Nunca imprime claves. La copia de seguridad contiene la clave estática antigua: bórrela al terminar.
# =============================================================================
set -uo pipefail
umask 077

AST_ETC=${MIG_AST_ETC:-/etc/asterisk}
SECRETS=${MIG_SECRETS:-/root/marcato-secrets.txt}
ARI_URL=${MIG_ARI_URL:-http://127.0.0.1:8088}
ARI_USER=${MIG_ARI_USER:-marcato}
BACKUP_ROOT=${MIG_BACKUP_ROOT:-/root}
SMOKE_ID=migsmoke
MARK_BEGIN="; BEGIN marcato-agents-dynamic (lo gestiona migrate-agents.sh; no editar)"
MARK_END="; END marcato-agents-dynamic"
POC_MARK="; BEGIN marcato-poc-sip"
CFG="asterisk/config/dynamic/res_pjsip"

PASS=0
FAIL=0
ARI_PASS=""
WORK=""
ALREADY=0
STATIC_IDS=""

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_root() { [ "${MIG_ALLOW_NONROOT:-0}" = 1 ] || [ "$(id -u)" = 0 ] || die "ejecute con sudo"; }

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

cleanup() { [ -n "$WORK" ] && [ -d "$WORK" ] && rm -rf "$WORK"; }
trap cleanup EXIT

make_work() { [ -n "$WORK" ] || WORK=$(mktemp -d) || die "no se pudo crear un directorio temporal"; }

ast() { asterisk -rx "$1" 2>/dev/null; }
listen_ok() { [ "$(ari_code GET asterisk/info)" = "200" ]; }

load_ari_password() {
  [ -r "$SECRETS" ] || die "no se puede leer $SECRETS"
  ARI_PASS=$(grep '^ARI_PASSWORD=' "$SECRETS" | sed -n '1p' | cut -d= -f2-)
  [ -n "$ARI_PASS" ] || die "ARI_PASSWORD no está en $SECRETS"
}

# Petición a ARI: imprime SOLO el código HTTP (la respuesta puede traer claves y se descarta).
ari_code() { # ari_code METODO RUTA [archivo_cuerpo]
  local m=$1 path=$2 body=${3:-} code
  local args=(-sS -o /dev/null -w '%{http_code}' -X "$m" --max-time 15 -K -)
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' --data "@$body")
  code=$(printf 'user = "%s:%s"\n' "$ARI_USER" "$ARI_PASS" | curl "${args[@]}" "${ARI_URL}/ari/$path" 2>/dev/null) || code=000
  printf '%s' "$code"
}

write_body() { # write_body ARCHIVO atributo=valor ...   (valores sin comillas ni barras)
  local f=$1 first=1 kv
  shift
  {
    printf '{"fields":['
    for kv in "$@"; do
      [ "$first" = 1 ] || printf ','
      first=0
      printf '{"attribute":"%s","value":"%s"}' "${kv%%=*}" "${kv#*=}"
    done
    printf ']}\n'
  } >"$f"
}

gen_key() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-32; }

# --------------------------------------------------------------------------
# Edición de pjsip.conf: quita los agentes estáticos ([ID](agent-webrtc), [authID] y el aor [ID]) y
# deja todo lo demás intacto (transporte, plantilla, comentarios). Los comentarios que preceden a una
# sección se van con ella. Escribe la salida en SALIDA y, en LISTA, una línea "tipo id" por sección quitada.
strip_static_agents() { # strip_static_agents ENTRADA SALIDA LISTA
  awk -v list="$3" '
    /^[ \t]*(;.*)?$/ { pend = pend $0 "\n"; next }
    /^\[/ { cur++; pre[cur] = pend; pend = ""; hdr[cur] = $0; body[cur] = ""; next }
    {
      if (cur == 0) { preamble = preamble pend $0 "\n" } else { body[cur] = body[cur] pend $0 "\n" }
      pend = ""
    }
    END {
      for (i = 1; i <= cur; i++)
        if (hdr[i] ~ /^\[[0-9]+\]\(agent-webrtc\)/) { id = hdr[i]; sub(/^\[/, "", id); sub(/\].*/, "", id); ids[id] = 1 }
      printf "%s", preamble
      for (i = 1; i <= cur; i++) {
        h = hdr[i]; id = h; sub(/^\[/, "", id); sub(/\].*/, "", id); drop = ""
        if (h ~ /^\[[0-9]+\]\(agent-webrtc\)/) drop = "endpoint"
        else if (h ~ /^\[auth[0-9]+\][ \t]*$/) { n = id; sub(/^auth/, "", n); if ((n in ids) && body[i] ~ /(^|\n)type=auth(\n|$)/) { drop = "auth"; id = n } }
        else if (h ~ /^\[[0-9]+\][ \t]*$/) { if ((id in ids) && body[i] ~ /(^|\n)type=aor(\n|$)/) drop = "aor" }
        if (drop != "") { print drop " " id >> list; continue }
        printf "%s%s\n%s", pre[i], h, body[i]
      }
      printf "%s", pend
    }' "$1" >"$2"
  [ -e "$3" ] || : >"$3"
}

sorcery_block() {
  cat <<EOF
$MARK_BEGIN
[res_pjsip]
endpoint=config,pjsip.conf,criteria=type=endpoint
endpoint=astdb,ps_endpoints
auth=config,pjsip.conf,criteria=type=auth
auth=astdb,ps_auths
aor=config,pjsip.conf,criteria=type=aor
aor=astdb,ps_aors
$MARK_END
EOF
}
sorcery_marker() { grep -qF "$MARK_BEGIN" "$AST_ETC/sorcery.conf" 2>/dev/null; }
sorcery_has_astdb() { grep -Eq '^[[:space:]]*endpoint[[:space:]]*=[[:space:]]*astdb' "$AST_ETC/sorcery.conf" 2>/dev/null; }

endpoint_listed() { ast "pjsip show endpoints" | grep -Eq "^ *Endpoint: +$1(/| )"; }

wait_ari() {
  local _
  for _ in $(seq 1 40); do
    listen_ok && return 0
    sleep 1
  done
  return 1
}

# --------------------------------------------------------------------------
do_preflight() {
  say "== Comprobaciones previas (no se cambia nada) =="
  local out n kinds id has_pjsip=0
  make_work
  if ast "core show version" | grep -q "Asterisk"; then rep PASS "Asterisk responde"; else rep FAIL "Asterisk responde"; fi
  if ast "module show like res_sorcery_astdb" | grep -q "res_sorcery_astdb"; then rep PASS "Módulo res_sorcery_astdb"; else rep FAIL "Módulo res_sorcery_astdb"; fi
  if listen_ok; then rep PASS "ARI accesible"; else rep FAIL "ARI accesible" "¿clave de ARI o servicio?"; fi
  if pgrep -x marcato-server >/dev/null 2>&1; then
    rep FAIL "Servicio Marcato detenido" "se reinicia Asterisk: ejecute pkill -x marcato-server"
  else
    rep PASS "Servicio Marcato detenido"
  fi
  out=$(ast "core show channels count")
  case "$out" in
    *"0 active channels"* | *"0 active channel"*) rep PASS "Sin llamadas activas" ;;
    *) rep FAIL "Sin llamadas activas" "cuelgue antes" ;;
  esac
  if [ -w "$AST_ETC/pjsip.conf" ]; then has_pjsip=1; rep PASS "pjsip.conf existe y es modificable"; else rep FAIL "pjsip.conf existe y es modificable"; fi
  if [ "$has_pjsip" = 1 ] && grep -Eq '^\[transport-wss\]' "$AST_ETC/pjsip.conf"; then rep PASS "pjsip.conf define transport-wss"; else rep FAIL "pjsip.conf define transport-wss"; fi

  if [ "$has_pjsip" = 1 ]; then
    strip_static_agents "$AST_ETC/pjsip.conf" "$WORK/pre.out" "$WORK/pre.list"
    STATIC_IDS=$(awk '$1 == "endpoint" {print $2}' "$WORK/pre.list" | sort -u | tr '\n' ' ')
    STATIC_IDS=${STATIC_IDS% }
    for id in $STATIC_IDS; do
      kinds=$(awk -v i="$id" '$2 == i {print $1}' "$WORK/pre.list" | sort | tr '\n' ' ')
      if [ "$kinds" = "aor auth endpoint " ]; then
        rep PASS "Agente estático $id: endpoint, auth y aor localizados"
      else
        rep FAIL "Agente estático $id: estructura inesperada" "secciones: ${kinds:-ninguna}"
      fi
    done
    [ -n "$STATIC_IDS" ] || rep INFO "No hay agentes estáticos en pjsip.conf"
  fi

  if grep -qF "$POC_MARK" "$AST_ETC/sorcery.conf" 2>/dev/null; then
    rep FAIL "sorcery.conf sin bloque de la PoC" "ejecute antes: poc-sip-dinamico.sh rollback"
  else
    rep PASS "sorcery.conf sin bloque de la PoC"
  fi
  if sorcery_marker || sorcery_has_astdb; then
    rep INFO "sorcery.conf ya lee los agentes desde AstDB"
    [ -z "$STATIC_IDS" ] && ALREADY=1
  elif [ -e "$AST_ETC/sorcery.conf" ] && grep -Eq '^[[:space:]]*\[res_pjsip\]' "$AST_ETC/sorcery.conf"; then
    rep FAIL "sorcery.conf define [res_pjsip] por su cuenta" "hay que fusionarlo a mano; no se modifica nada"
  else
    rep PASS "sorcery.conf sin [res_pjsip] propio"
  fi
  n=$(ast "dialplan show marcato-agents" | grep -c "'700'")
  if [ "${n:-0}" -ge 1 ] 2>/dev/null; then rep PASS "Dialplan marcato-agents (700)"; else rep FAIL "Dialplan marcato-agents (700)"; fi
  [ "$ALREADY" = 1 ] && rep INFO "Ya migrado: no hay nada que aplicar"
  return 0
}

# --------------------------------------------------------------------------
make_backup() {
  local d f
  d="$BACKUP_ROOT/marcato-migrate-$(date +%Y%m%d-%H%M%S)"
  mkdir -m 700 "$d" || die "no se pudo crear $d"
  for f in pjsip.conf sorcery.conf; do
    if [ -e "$AST_ETC/$f" ]; then
      cp -p "$AST_ETC/$f" "$d/$f" || die "falló la copia de $f"
      cmp -s "$AST_ETC/$f" "$d/$f" || die "la copia de $f no coincide con el original"
    fi
  done
  if [ -e "$AST_ETC/sorcery.conf" ]; then echo "SORCERY_EXISTED=yes" >"$d/state.env"; else echo "SORCERY_EXISTED=no" >"$d/state.env"; fi
  printf '%s\n' "$STATIC_IDS" >"$d/agents.txt"
  printf '%s\n' "$d" >"$BACKUP_ROOT/.marcato-migrate.last"
  say "Copia de seguridad (contiene la clave estática antigua): $d"
}

write_sorcery() {
  local f="$AST_ETC/sorcery.conf"
  if [ -e "$f" ]; then
    { echo; sorcery_block; } >>"$f"
  else
    sorcery_block >"$f"
    chown asterisk:asterisk "$f" 2>/dev/null || true
    chmod 640 "$f"
  fi
}

restart_asterisk() {
  say "Reiniciando Asterisk (se cortan llamadas y registros)…"
  systemctl restart asterisk || die "Asterisk no reinició; ejecute: sudo bash $0 rollback"
  if wait_ari; then rep PASS "Asterisk reiniciado y ARI responde"; else rep FAIL "Asterisk reiniciado y ARI responde"; fi
}

# Prueba de humo: crea un agente dinámico temporal con las MISMAS opciones que sipcreds.go, comprueba
# lo que el servicio da por supuesto (404 si no existe, bundle aceptado, visible en PJSIP) y lo borra.
smoke_test() {
  local k code f out
  make_work
  f="$WORK/smoke.json"
  code=$(ari_code GET "$CFG/endpoint/$SMOKE_ID")
  if [ "$code" = "404" ]; then rep PASS "ARI: GET de un endpoint inexistente da 404"; else rep FAIL "ARI: GET de un endpoint inexistente da 404" "HTTP $code"; return 1; fi

  k=$(gen_key)
  write_body "$f" "auth_type=userpass" "username=$SMOKE_ID" "password=$k"
  code=$(ari_code PUT "$CFG/auth/$SMOKE_ID" "$f"); rm -f "$f"; k=""
  if [ "$code" = "200" ]; then rep PASS "ARI: PUT auth"; else rep FAIL "ARI: PUT auth" "HTTP $code"; smoke_cleanup; return 1; fi
  write_body "$f" "max_contacts=1" "remove_existing=yes"
  code=$(ari_code PUT "$CFG/aor/$SMOKE_ID" "$f"); rm -f "$f"
  if [ "$code" = "200" ]; then rep PASS "ARI: PUT aor"; else rep FAIL "ARI: PUT aor" "HTTP $code"; smoke_cleanup; return 1; fi
  # Mantener igual que sipEndpointFields en sipcreds.go
  write_body "$f" "auth=$SMOKE_ID" "aors=$SMOKE_ID" "context=marcato-agents" "allow=!all,ulaw,alaw" "direct_media=no" \
    "use_avpf=yes" "media_encryption=dtls" "dtls_verify=fingerprint" "dtls_setup=actpass" "dtls_auto_generate_cert=yes" \
    "ice_support=yes" "media_use_received_transport=yes" "rtcp_mux=yes" "bundle=yes"
  code=$(ari_code PUT "$CFG/endpoint/$SMOKE_ID" "$f"); rm -f "$f"
  if [ "$code" = "200" ]; then rep PASS "ARI: PUT endpoint (con bundle=yes)"; else rep FAIL "ARI: PUT endpoint (con bundle=yes)" "HTTP $code"; smoke_cleanup; return 1; fi

  code=$(ari_code GET "$CFG/endpoint/$SMOKE_ID")
  if [ "$code" = "200" ]; then rep PASS "ARI: GET del endpoint creado da 200"; else rep FAIL "ARI: GET del endpoint creado da 200" "HTTP $code"; fi
  if endpoint_listed "$SMOKE_ID"; then rep PASS "El endpoint dinámico es visible en PJSIP"; else rep FAIL "El endpoint dinámico es visible en PJSIP"; fi
  out=$(ast "pjsip show endpoint $SMOKE_ID")
  if printf '%s\n' "$out" | grep -Eq '^[[:space:]]*bundle[[:space:]]*:[[:space:]]*true'; then
    rep PASS "Asterisk aplicó bundle=yes"
  else
    rep FAIL "Asterisk aplicó bundle=yes" "no aparece 'bundle : true' en pjsip show endpoint"
  fi
  if printf '%s\n' "$out" | grep -Eq '^[[:space:]]*context[[:space:]]*:[[:space:]]*marcato-agents'; then
    rep PASS "El endpoint dinámico usa el contexto marcato-agents"
  else
    rep FAIL "El endpoint dinámico usa el contexto marcato-agents"
  fi
  smoke_cleanup
}

smoke_cleanup() {
  local c1 c2 c3 code n
  c1=$(ari_code DELETE "$CFG/endpoint/$SMOKE_ID")
  c2=$(ari_code DELETE "$CFG/aor/$SMOKE_ID")
  c3=$(ari_code DELETE "$CFG/auth/$SMOKE_ID")
  code=$(ari_code GET "$CFG/endpoint/$SMOKE_ID")
  n=$(ast "database show" | grep -c "/$SMOKE_ID ")
  if [ "$code" = "404" ] && [ "${n:-1}" = "0" ]; then
    rep PASS "Agente temporal eliminado" "DELETE $c1/$c2/$c3; sin restos en AstDB"
  else
    rep FAIL "Agente temporal eliminado" "GET $code; restos en AstDB: ${n:-?}; bórrelos con: asterisk -rx 'database deltree ps_auths/auth/$SMOKE_ID'"
  fi
}

verify_after() {
  local id n ext
  say ""; say "== Verificación =="
  for id in $STATIC_IDS; do
    if endpoint_listed "$id"; then rep FAIL "El agente estático $id ya no está en pjsip.conf" "sigue listado en PJSIP"; else rep PASS "El agente estático $id ya no está en PJSIP"; fi
  done
  if ast "pjsip show transports" | grep -q "transport-wss"; then rep PASS "transport-wss sigue cargado"; else rep FAIL "transport-wss sigue cargado"; fi
  ext=$(ast "dialplan show marcato-agents" | sed -nE "s/^[[:space:]]*'([^']+)' =>.*/\1/p" | sort | tr '\n' ' ')
  if [ "$ext" = "700 i " ]; then rep PASS "Contexto marcato-agents: solo la 700 y 'i'"; else rep FAIL "Contexto marcato-agents: solo la 700 y 'i'" "extensiones: ${ext:-ninguna}"; fi
  n=$(ast "database show" | grep -cE "^/ps_(endpoints|auths|aors)/")
  rep INFO "Objetos dinámicos en AstDB" "${n:-0} (los crea el servicio al iniciar sesión cada agente)"
  smoke_test
}

# --------------------------------------------------------------------------
cmd_preflight() {
  need_root; load_ari_password
  do_preflight
  summary
}

cmd_apply() {
  local tmp ans
  need_root; load_ari_password
  do_preflight
  if [ "$FAIL" != 0 ]; then summary; die "las comprobaciones previas fallaron; no se cambió nada"; fi
  if [ "$ALREADY" = 1 ]; then say; say "Ya está migrado: nada que aplicar. Use 'status'."; summary; return; fi

  say ""
  say "Esta migración va a:"
  say "  - copiar pjsip.conf y sorcery.conf a $BACKUP_ROOT (con la clave estática antigua),"
  say "  - QUITAR de pjsip.conf los agentes estáticos: ${STATIC_IDS:-(ninguno)},"
  say "  - añadir a sorcery.conf la lectura de agentes desde AstDB,"
  say "  - REINICIAR Asterisk (se cortan llamadas y registros SIP)."
  say "Después cada agente se crea al iniciar sesión, con MARCATO_SIP_DYNAMIC=1 en el servicio."
  read -rp "Escriba SI para continuar: " ans
  [ "$ans" = "SI" ] || die "cancelado; no se cambió nada"

  make_work
  make_backup
  tmp="$WORK/pjsip.new"
  strip_static_agents "$AST_ETC/pjsip.conf" "$tmp" "$WORK/removed.list"
  grep -Eq '^\[transport-wss\]' "$tmp" || die "el pjsip.conf resultante no tiene transport-wss; no se modificó nada"
  if grep -Eq '^\[[0-9]+\]\(agent-webrtc\)' "$tmp"; then die "quedan agentes estáticos en el resultado; no se modificó nada"; fi
  cat "$tmp" >"$AST_ETC/pjsip.conf" # conserva propietario y permisos
  rep PASS "pjsip.conf sin agentes estáticos" "quitados: ${STATIC_IDS:-ninguno}"
  write_sorcery
  rep PASS "sorcery.conf lee los agentes desde AstDB"
  restart_asterisk
  verify_after
  say ""
  say "== Siguientes pasos =="
  say " 1. Arranque el servicio Marcato con MARCATO_SIP_DYNAMIC=1 (y MARCATO_ENABLE_TEST_PAGE=1 para ver la clave)."
  say " 2. /test -> Login: la página muestra la clave SIP de la sesión; péguela en softphone.html (usuario = agente)."
  say " 3. 'AGENT_PASSWORD' de $SECRETS ya no se usa para nada."
  say " 4. Cuando todo funcione, borre la copia de seguridad: $(cat "$BACKUP_ROOT/.marcato-migrate.last" 2>/dev/null)"
  summary
}

cmd_status() {
  local n id
  need_root; load_ari_password
  say "== Estado de la migración (solo lectura) =="
  make_work
  strip_static_agents "$AST_ETC/pjsip.conf" "$WORK/s.out" "$WORK/s.list"
  STATIC_IDS=$(awk '$1 == "endpoint" {print $2}' "$WORK/s.list" | sort -u | tr '\n' ' ')
  STATIC_IDS=${STATIC_IDS% }
  if [ -z "$STATIC_IDS" ]; then rep PASS "pjsip.conf sin agentes estáticos"; else rep FAIL "pjsip.conf sin agentes estáticos" "quedan: $STATIC_IDS"; fi
  if sorcery_marker || sorcery_has_astdb; then rep PASS "sorcery.conf lee los agentes desde AstDB"; else rep FAIL "sorcery.conf lee los agentes desde AstDB"; fi
  if grep -Eq '^\[transport-wss\]' "$AST_ETC/pjsip.conf" 2>/dev/null; then rep PASS "pjsip.conf define transport-wss"; else rep FAIL "pjsip.conf define transport-wss"; fi
  if listen_ok; then rep PASS "ARI accesible"; else rep FAIL "ARI accesible"; fi
  for id in $STATIC_IDS; do
    if endpoint_listed "$id"; then rep INFO "Agente estático $id cargado en PJSIP"; fi
  done
  n=$(ast "database show" | grep -cE "^/ps_endpoints/")
  rep INFO "Endpoints dinámicos en AstDB" "${n:-0}"
  ast "pjsip show endpoints" | grep -E "^ *Endpoint: +[^< ]" | sed 's/^ */    /' | cut -c1-90
  summary
}

cmd_rollback() {
  local d id
  need_root; load_ari_password
  d=$(cat "$BACKUP_ROOT/.marcato-migrate.last" 2>/dev/null)
  [ -n "$d" ] && [ -d "$d" ] || die "no hay copia de seguridad que restaurar (¿ya se revirtió?)"
  say "== Revirtiendo a la configuración anterior =="
  say "Copia: $d"
  say "Detenga el servicio Marcato y cuelgue las llamadas: se reinicia Asterisk."
  local ans
  read -rp "Escriba SI para continuar: " ans
  [ "$ans" = "SI" ] || die "cancelado"
  # shellcheck disable=SC1091
  . "$d/state.env"
  cp -p "$d/pjsip.conf" "$AST_ETC/pjsip.conf" || die "no se pudo restaurar pjsip.conf"
  rep PASS "pjsip.conf restaurado"
  if [ "${SORCERY_EXISTED:-no}" = "yes" ]; then
    cp -p "$d/sorcery.conf" "$AST_ETC/sorcery.conf" || die "no se pudo restaurar sorcery.conf"
  else
    rm -f "$AST_ETC/sorcery.conf"
  fi
  rep PASS "sorcery.conf restaurado"
  restart_asterisk
  ast "database deltree ps_endpoints" >/dev/null
  ast "database deltree ps_auths" >/dev/null
  ast "database deltree ps_aors" >/dev/null
  if [ "$(ast "database show" | grep -cE "^/ps_(endpoints|auths|aors)/")" = "0" ]; then
    rep PASS "Objetos dinámicos eliminados de AstDB (con sus claves)"
  else
    rep FAIL "Objetos dinámicos eliminados de AstDB"
  fi
  for id in $(tr -s ' ' '\n' <"$d/agents.txt"); do
    if endpoint_listed "$id"; then rep PASS "Agente estático $id de vuelta en PJSIP"; else rep FAIL "Agente estático $id de vuelta en PJSIP"; fi
  done
  rm -f "$BACKUP_ROOT/.marcato-migrate.last"
  say ""
  say "Arranque el servicio SIN MARCATO_SIP_DYNAMIC. La copia sigue en $d (borre si ya no la necesita)."
  summary
}

case "${1:-}" in
  preflight) cmd_preflight ;;
  apply) cmd_apply ;;
  status) cmd_status ;;
  rollback) cmd_rollback ;;
  *)
    say "Uso: sudo bash $0 {preflight|apply|status|rollback}"
    exit 2
    ;;
esac
