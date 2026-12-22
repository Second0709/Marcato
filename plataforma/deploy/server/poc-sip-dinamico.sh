#!/usr/bin/env bash
# Marcato – Hito 5.0, punto 2: prueba de concepto de credenciales SIP dinámicas.
#
# Crea el agente 1002 mediante ARI (Asterisk "push configuration" + AstDB) SIN tocar
# el agente 1001 (estático, en pjsip.conf). Es reversible y no integra nada en el
# código Go de Marcato.
#
# Uso (como root, en la VM):
#   sudo bash poc-sip-dinamico.sh preflight   # solo comprueba; no cambia nada
#   sudo bash poc-sip-dinamico.sh apply       # copia de seguridad, sorcery.conf, reinicio, alta de 1002
#   sudo bash poc-sip-dinamico.sh status      # estado actual (sin secretos)
#   sudo bash poc-sip-dinamico.sh persist     # (opcional) reinicia Asterisk y comprueba que 1002 persiste
#   sudo bash poc-sip-dinamico.sh rotate      # cambia la clave SIP de 1002 por ARI (PUT sobre el auth existente)
#   sudo bash poc-sip-dinamico.sh watch [min] # solo lectura: observa contactos y canales de 1002 (def. 12 min)
#   sudo bash poc-sip-dinamico.sh pretests    # (punto 2) pruebas previas automáticas: PUT parcial, rotaciones seguidas y
#                                             # concurrentes, rutas de fallo y vuelta a la clave anterior (claves aleatorias)
#   sudo bash poc-sip-dinamico.sh pretest-invite  # (punto 2) prueba guiada: tras rotar, un registro vivo NO debe poder llamar
#   sudo bash poc-sip-dinamico.sh remove      # elimina 1002 (endpoint -> aor -> auth) y verifica
#   sudo bash poc-sip-dinamico.sh rollback    # restaura la configuración anterior y verifica 1001
#
# Recuperar la clave anterior tras una rotación (la prueba nunca guarda claves):
#   - Si 'rotate' devuelve un código distinto de 200, el objeto auth NO cambió: la clave anterior sigue vigente.
#   - Si 'rotate' devolvió 200 y quiere volver atrás: ejecute 'rotate' otra vez e introduzca la clave anterior
#     (por eso debe anotarla antes de rotar).
#   - Si perdió la clave anterior: 'remove' y luego 'apply' (recrea 1002 con una clave nueva), o 'rollback'.
#
# Seguridad de secretos:
#   - La clave de 1002 se pide por teclado (sin eco), no se imprime ni se escribe en el log.
#   - Solo existe en memoria, en un archivo temporal 600 durante la petición a ARI
#     (se borra al terminar) y en AstDB, donde Asterisk la guarda por diseño.
#   - Las respuestas de ARI a /auth se descartan (ARI devuelve la clave en el cuerpo).
#   - Nunca ejecutar este script con "bash -x".
set -u -o pipefail
umask 077

# ---------------------------------------------------------------------------
# Configuración (todo sobrescribible por variable de entorno; útil para pruebas)
# ---------------------------------------------------------------------------
AST_ETC=${POC_AST_ETC:-/etc/asterisk}
SECRETS=${POC_SECRETS:-/root/marcato-secrets.txt}
ARI_URL=${POC_ARI_URL:-http://127.0.0.1:8088}
ARI_USER=${POC_ARI_USER:-marcato}
BACKUP_ROOT=${POC_BACKUP_ROOT:-/root}
LOG=${POC_LOG:-/var/log/marcato-poc-sip.log}
AST_LOG=${POC_AST_LOG:-/var/log/asterisk/messages}   # donde Asterisk anota 'Failed to authenticate'
INVITE_WINDOW=${POC_INVITE_WINDOW:-45}               # segundos que observa pretest-invite
RESTART_TIMEOUT=${POC_RESTART_TIMEOUT:-90}
AGENT_ID=1002          # agente dinámico de la prueba
STATIC_ID=1001         # agente estático que NO se toca
MARK_BEGIN="; BEGIN marcato-poc-sip (lo gestiona poc-sip-dinamico.sh; no editar)"
MARK_END="; END marcato-poc-sip"
FILES_TO_BACKUP=(sorcery.conf pjsip.conf extensions.conf ari.conf http.conf modules.conf)

ARI_PASS=""
AGENT_PASS=""
WORK=""
CHANGES=0
REPORT=""

# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
ts()   { date '+%Y-%m-%d %H:%M:%S'; }
log()  { printf '%s %s\n' "$(ts)" "$*" >>"$LOG" 2>/dev/null || true; }
say()  { printf '%s\n' "$*"; log "$*"; }
die()  { say "ERROR: $*"; exit 1; }
ast()  { asterisk -rx "$1" 2>&1; }
# Con "pipefail", "cmd | grep -q" falla (SIGPIPE) si grep cierra la tubería antes de que cmd termine.
# Por eso la salida se captura primero y se busca después.
ast_has() { local o; o=$(ast "$1"); grep -Eq -- "$2" <<<"$o"; }   # ast_has "comando" "regex"
ast_first() { local o; o=$(ast "$1"); printf '%s\n' "${o%%$'\n'*}"; }  # primera línea

rep() { # rep CLAVE RESULTADO [detalle]  -> informe sin secretos
  local line
  line=$(printf '%-34s %-10s %s' "$1" "$2" "${3:-}")
  say "  $line"
  if [ -n "$REPORT" ]; then printf '%s\n' "$line" >>"$REPORT"; fi
}

cleanup() {
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true
    rm -rf "$WORK"
  fi
  AGENT_PASS=""
}
trap cleanup EXIT

need_root() {
  if [ "${POC_ALLOW_NONROOT:-0}" != "1" ] && [ "$(id -u)" -ne 0 ]; then
    die "ejecute con sudo (necesita leer secretos y escribir en $AST_ETC)"
  fi
}

load_ari_password() {
  [ -r "$SECRETS" ] || die "no se puede leer $SECRETS"
  ARI_PASS=$(grep '^ARI_PASSWORD=' "$SECRETS" | sed -n '1p' | cut -d= -f2-)
  [ -n "$ARI_PASS" ] || die "ARI_PASSWORD no está en $SECRETS"
  make_work   # en el shell principal: ari_req se ejecuta dentro de $(...) y no puede crearlo
}

make_work() {
  if [ -z "$WORK" ]; then
    WORK=$(mktemp -d -p "$BACKUP_ROOT" .marcato-poc-work.XXXXXX) || die "no se pudo crear el directorio temporal"
  fi
}

last_backup_dir() {
  local f="$BACKUP_ROOT/.marcato-poc-sip.last"
  if [ -r "$f" ]; then cat "$f"; fi
}

set_report() {
  local d
  d=$(last_backup_dir)
  if [ -n "$d" ] && [ -d "$d" ]; then REPORT="$d/informe.txt"; fi
}

# ARI: devuelve SOLO el código HTTP. Las credenciales van por stdin (no aparecen en "ps").
# El cuerpo de la respuesta se descarta; solo para endpoint/aor se muestra si hay error.
ari_req() { # ari_req MÉTODO RUTA [archivo_cuerpo] [mostrar_cuerpo_si_error]
  local method=$1 path=$2 body=${3:-} show=${4:-no} out code
  out="$WORK/resp.$$.txt"
  local args=(-sS -o "$out" -w '%{http_code}' -X "$method" --max-time 20 -K -)
  if [ -n "$body" ]; then
    args+=(-H 'Content-Type: application/json' --data "@$body")
  fi
  code=$(printf 'user = "%s:%s"\n' "$ARI_USER" "$ARI_PASS" \
    | curl "${args[@]}" "${ARI_URL}/ari/${path}" 2>/dev/null) || code="000"
  if [ "$show" = "yes" ] && [ "$code" != "200" ] && [ "$code" != "204" ] && [ -s "$out" ]; then
    # Va a stderr: la salida estándar de ari_req se captura con $(...) y debe contener solo el código HTTP.
    log "cuerpo de error ($path): $(head -c 400 "$out")"
    printf '  (respuesta de ARI: %s)\n' "$(head -c 400 "$out")" >&2
  fi
  rm -f "$out"
  printf '%s' "$code"
}

# --- consultas a Asterisk (sin imprimir nada sensible) ----------------------
endpoint_exists() { ast_has "pjsip show endpoints" "^ *Endpoint: +$1(/| )"; }
contacts_of()     { ast "pjsip show contacts" | grep -Ec "^ *Contact: +$1/" || true; }
astdb_count()     { ast "database show" | grep -Ec "^/ps_(aors/aor|auths/auth|endpoints/endpoint)/$1 +:" || true; }
active_channels() { local o; o=$(ast "core show channels count"); awk '/active channel/ && !d {print $1; d=1}' <<<"$o"; }
agent_channels()  { ast "core show channels concise" | grep -c "^PJSIP/$1-" || true; }

wait_asterisk() {
  local i=0
  while [ "$i" -lt "$RESTART_TIMEOUT" ]; do
    if asterisk -rx "core waitfullybooted" >/dev/null 2>&1; then return 0; fi
    sleep 2; i=$((i + 2))
  done
  return 1
}

restart_asterisk() {
  say "Reiniciando Asterisk (se cortan llamadas y registros)…"
  systemctl restart asterisk || return 1
  sleep 3
  wait_asterisk
}

# sha256 del valor de una clave de AstDB, solo en memoria; "NA" si no se puede leer. Nunca imprime el valor
# (el valor del objeto auth contiene la contraseña).
astdb_hash() { # astdb_hash familia clave
  local o
  o=$(ast "database get $1 $2")
  if grep -q '^Value:' <<<"$o"; then printf '%s' "$o" | sha256sum | cut -d' ' -f1; else printf 'NA'; fi
}

endpoint_options() { # opciones de un endpoint, normalizadas y sin las que dependen de la identidad
  ast "pjsip show endpoint $1" \
    | grep -E '^ +[a-z0-9_]+ +: ' \
    | sed -E 's/^ +//; s/ +: +/ : /; s/ +$//' \
    | grep -Ev '^(auth|aors|outbound_auth|mwi_from_user|from_user|callerid|set_var) :' \
    | sort
}

# --- JSON y alta/baja de objetos --------------------------------------------
write_body() { # write_body archivo atributo=valor ...   (valores sin comillas ni barras)
  local f=$1 first=1 kv; shift
  {
    printf '{"fields":['
    for kv in "$@"; do
      [ "$first" -eq 1 ] || printf ','
      first=0
      printf '{"attribute":"%s","value":"%s"}' "${kv%%=*}" "${kv#*=}"
    done
    printf ']}'
  } >"$f"
}

create_agent() { # orden obligatorio: auth -> aor -> endpoint
  local base="asterisk/config/dynamic/res_pjsip" code
  make_work

  write_body "$WORK/auth.json" "auth_type=userpass" "username=$AGENT_ID" "password=$AGENT_PASS"
  code=$(ari_req PUT "$base/auth/$AGENT_ID" "$WORK/auth.json" no)
  rm -f "$WORK/auth.json"
  rep "ARI PUT auth/$AGENT_ID" "$code"
  [ "$code" = "200" ] || return 1

  write_body "$WORK/aor.json" "max_contacts=1" "remove_existing=yes"
  code=$(ari_req PUT "$base/aor/$AGENT_ID" "$WORK/aor.json" yes)
  rep "ARI PUT aor/$AGENT_ID" "$code"
  [ "$code" = "200" ] || return 1

  # Equivale a [agent-webrtc](!) + [1001] de pjsip.conf, con "webrtc=yes" expandido
  # en sus opciones reales (los objetos dinámicos no heredan plantillas del archivo).
  write_body "$WORK/endpoint.json" \
    "context=marcato-agents" "allow=!all,ulaw,alaw" "direct_media=no" \
    "use_avpf=yes" "media_encryption=dtls" "dtls_verify=fingerprint" "dtls_setup=actpass" \
    "dtls_auto_generate_cert=yes" "ice_support=yes" "media_use_received_transport=yes" \
    "rtcp_mux=yes" "auth=$AGENT_ID" "aors=$AGENT_ID"
  code=$(ari_req PUT "$base/endpoint/$AGENT_ID" "$WORK/endpoint.json" yes)
  rep "ARI PUT endpoint/$AGENT_ID" "$code"
  [ "$code" = "200" ] || return 1
  return 0
}

delete_agent() { # orden inverso: endpoint -> aor -> auth (cada borrado se informa)
  local base="asterisk/config/dynamic/res_pjsip" t code rc=0
  for t in endpoint aor auth; do
    code=$(ari_req DELETE "$base/$t/$AGENT_ID" "" no)
    rep "ARI DELETE $t/$AGENT_ID" "$code"
    case "$code" in 200|204|404) ;; *) rc=1 ;; esac
  done
  return $rc
}

# --- sorcery.conf -----------------------------------------------------------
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

sorcery_marker_present() { grep -qF "$MARK_BEGIN" "$AST_ETC/sorcery.conf" 2>/dev/null; }

make_backup() {
  local d f
  d="$BACKUP_ROOT/marcato-poc-sip-$(date +%Y%m%d-%H%M%S)"
  mkdir -m 700 "$d" || die "no se pudo crear $d"
  for f in "${FILES_TO_BACKUP[@]}"; do
    if [ -e "$AST_ETC/$f" ]; then
      cp -p "$AST_ETC/$f" "$d/$f" || die "falló la copia de $f"
      cmp -s "$AST_ETC/$f" "$d/$f" || die "la copia de $f no coincide con el original"
    fi
  done
  if [ -e "$AST_ETC/sorcery.conf" ]; then echo "SORCERY_EXISTED=yes" >"$d/state.env"; else echo "SORCERY_EXISTED=no" >"$d/state.env"; fi
  printf '%s\n' "$d" >"$BACKUP_ROOT/.marcato-poc-sip.last"
  REPORT="$d/informe.txt"
  : >"$REPORT"
  say "Copia de seguridad: $d"
}

write_sorcery() {
  local f="$AST_ETC/sorcery.conf"
  if [ -e "$f" ]; then
    if sorcery_marker_present; then die "sorcery.conf ya contiene el bloque de la prueba; ejecute 'rollback' primero"; fi
    if grep -Eq '^[[:space:]]*\[res_pjsip\]' "$f"; then
      die "sorcery.conf ya define [res_pjsip]; hay que fusionarlo a mano (no se modifica nada)"
    fi
    { echo; sorcery_block; } >>"$f"
  else
    sorcery_block >"$f"
    chown asterisk:asterisk "$f" 2>/dev/null || true
    chmod 640 "$f"
  fi
}

restore_sorcery() {
  local d state f="$AST_ETC/sorcery.conf"
  d=$(last_backup_dir)
  if [ -n "$d" ] && [ -f "$d/state.env" ]; then
    state=$(cut -d= -f2 "$d/state.env")
    if [ "$state" = "yes" ] && [ -e "$d/sorcery.conf" ]; then
      cp -p "$d/sorcery.conf" "$f"
    else
      rm -f "$f"
    fi
  elif sorcery_marker_present; then
    sed -i "/^$(printf '%s' "$MARK_BEGIN" | sed 's/[][\.*^$/]/\\&/g')\$/,/^$(printf '%s' "$MARK_END" | sed 's/[][\.*^$/]/\\&/g')\$/d" "$f"
  fi
  if sorcery_marker_present; then return 1; fi
  return 0
}

# ---------------------------------------------------------------------------
# Comprobaciones previas
# ---------------------------------------------------------------------------
do_preflight() {
  local fails=0 v code n
  say "== Comprobaciones previas (no se cambia nada) =="

  v=$(ast_first "core show version")
  if [ -n "$v" ]; then rep "Asterisk responde" PASS "$v"; else rep "Asterisk responde" FAIL; return 1; fi
  case "$v" in *"Asterisk 22"*) ;; *) rep "Versión 22.x" AVISO "la prueba está pensada para Asterisk 22" ;; esac

  if ast_has "module show like res_sorcery_astdb" "res_sorcery_astdb"; then rep "Módulo res_sorcery_astdb" PASS; else rep "Módulo res_sorcery_astdb" FAIL; fails=$((fails+1)); fi
  if ast_has "module show like res_ari_asterisk" "res_ari_asterisk"; then rep "Módulo res_ari_asterisk" PASS; else rep "Módulo res_ari_asterisk" FAIL; fails=$((fails+1)); fi

  code=$(ari_req GET "asterisk/info" "" no)
  if [ "$code" = "200" ]; then rep "ARI accesible (127.0.0.1)" PASS; else rep "ARI accesible (127.0.0.1)" FAIL "HTTP $code"; fails=$((fails+1)); fi

  if endpoint_exists "$STATIC_ID"; then rep "Agente $STATIC_ID (estático) existe" PASS; else rep "Agente $STATIC_ID (estático) existe" FAIL; fails=$((fails+1)); fi
  if endpoint_exists "$AGENT_ID"; then rep "Agente $AGENT_ID aún no existe" FAIL "ya existe; ejecute 'remove' o 'rollback'"; fails=$((fails+1)); else rep "Agente $AGENT_ID aún no existe" PASS; fi

  n=$(active_channels); n=${n:-?}
  if [ "$n" = "0" ]; then rep "Sin llamadas activas" PASS; else rep "Sin llamadas activas" FAIL "$n canales activos"; fails=$((fails+1)); fi

  if sorcery_marker_present; then rep "sorcery.conf sin bloque previo" FAIL "ya contiene el bloque de la prueba"; fails=$((fails+1)); else rep "sorcery.conf sin bloque previo" PASS; fi
  if [ -e "$AST_ETC/sorcery.conf" ] && grep -Eq '^[[:space:]]*\[res_pjsip\]' "$AST_ETC/sorcery.conf" && ! sorcery_marker_present; then
    rep "sorcery.conf sin [res_pjsip] propio" FAIL "requiere fusión manual"; fails=$((fails+1))
  fi

  if ast_has "dialplan show marcato-agents" "'700'"; then rep "Dialplan marcato-agents (700)" PASS; else rep "Dialplan marcato-agents (700)" FAIL; fails=$((fails+1)); fi

  [ "$fails" -eq 0 ]
}

# ---------------------------------------------------------------------------
# Reversión
# ---------------------------------------------------------------------------
rollback_core() {
  local ok=1 t fam
  say "== Restaurando la configuración anterior =="
  set_report

  # 1) Borrar el agente dinámico mientras el mapeo a AstDB sigue activo.
  if [ "$(ari_req GET "asterisk/info" "" no)" = "200" ]; then
    delete_agent >/dev/null 2>&1 || true
  fi
  # Respaldo por CLI si algo quedó en AstDB (solo claves de $AGENT_ID).
  for fam in ps_endpoints/endpoint ps_aors/aor ps_auths/auth; do
    ast "database del $fam $AGENT_ID" >/dev/null 2>&1 || true
  done

  # 2) Restaurar sorcery.conf.
  if restore_sorcery; then rep "sorcery.conf restaurado" PASS; else rep "sorcery.conf restaurado" FAIL; ok=0; fi

  # 3) Reiniciar para que Asterisk lea la configuración restaurada.
  if restart_asterisk; then rep "Asterisk reiniciado" PASS; else rep "Asterisk reiniciado" FAIL; ok=0; fi

  # 4) Verificar.
  if endpoint_exists "$STATIC_ID"; then rep "Agente $STATIC_ID presente" PASS; else rep "Agente $STATIC_ID presente" FAIL; ok=0; fi
  if endpoint_exists "$AGENT_ID"; then rep "Agente $AGENT_ID eliminado" FAIL; ok=0; else rep "Agente $AGENT_ID eliminado" PASS; fi
  t=$(astdb_count "$AGENT_ID"); t=${t:-?}
  if [ "$t" = "0" ]; then rep "AstDB sin claves de $AGENT_ID" PASS; else rep "AstDB sin claves de $AGENT_ID" FAIL "$t"; ok=0; fi
  if ast_has "dialplan show marcato-agents" "'700'"; then rep "Dialplan marcato-agents (700)" PASS; else rep "Dialplan marcato-agents (700)" FAIL; ok=0; fi

  CHANGES=0
  if [ "$ok" -eq 1 ]; then
    say "Restauración completa. Falta la prueba manual: registre $STATIC_ID en softphone.html y confirme que funciona."
    return 0
  fi
  say "La restauración NO quedó completa. Revise el informe y los archivos en $(last_backup_dir)."
  return 1
}

abort_apply() {
  say "FALLO: $*"
  rep "Resultado de apply" FAIL "$*"
  rollback_core || true
  exit 1
}

on_signal() {
  say "Interrumpido."
  if [ "$CHANGES" -eq 1 ]; then rollback_core || true; fi
  exit 130
}

# ---------------------------------------------------------------------------
# Subcomandos
# ---------------------------------------------------------------------------
read_agent_password() {
  local what=${1:-la clave SIP} p1 p2
  say "Elija $what del agente $AGENT_ID (12 a 64 caracteres: letras, números, punto, guion y guion bajo)."
  say "No se muestra ni se guarda en el log; solo se envía a ARI y queda en AstDB."
  read -rsp "Clave SIP de $AGENT_ID: " p1; echo
  read -rsp "Repita la clave: " p2; echo
  [ "$p1" = "$p2" ] || { p1=""; p2=""; die "las claves no coinciden"; }
  if ! [[ $p1 =~ ^[A-Za-z0-9._-]{12,64}$ ]]; then p1=""; p2=""; die "la clave no cumple el formato"; fi
  AGENT_PASS=$p1
  p1=""; p2=""
}

cmd_preflight() { need_root; load_ari_password; do_preflight; }

cmd_apply() {
  local code n
  need_root; load_ari_password

  do_preflight || die "las comprobaciones previas fallaron; no se cambió nada"

  say ""
  say "Esta prueba va a:"
  say "  - copiar a $BACKUP_ROOT los archivos de $AST_ETC que se pueden modificar,"
  say "  - añadir un bloque a $AST_ETC/sorcery.conf,"
  say "  - REINICIAR Asterisk (se cortan llamadas, registros SIP y la conexión ARI del servicio Marcato),"
  say "  - crear el agente $AGENT_ID por ARI. El agente $STATIC_ID no se modifica."
  say "Antes de seguir: detenga el servicio Marcato (Ctrl+C) y cierre llamadas abiertas. Reinícielo al terminar."
  read -rp "Escriba SI para continuar: " n
  [ "$n" = "SI" ] || die "cancelado por el usuario; no se cambió nada"

  read_agent_password

  trap on_signal INT TERM
  make_backup
  rep "Versión de Asterisk" INFO "$(ast_first 'core show version')"

  write_sorcery || abort_apply "no se pudo escribir sorcery.conf"
  CHANGES=1
  rep "sorcery.conf escrito" PASS "bloque marcato-poc-sip"

  restart_asterisk || abort_apply "Asterisk no volvió a arrancar tras el reinicio"
  rep "Asterisk reiniciado" PASS

  # H1: convivencia. El agente estático debe seguir visible con astdb añadido.
  if endpoint_exists "$STATIC_ID"; then
    rep "Convivencia estático+AstDB" PASS "el agente $STATIC_ID sigue cargado desde pjsip.conf"
  else
    rep "Convivencia estático+AstDB" FAIL "el agente $STATIC_ID desapareció tras aplicar sorcery.conf"
    abort_apply "los objetos estáticos no conviven con AstDB con esta configuración"
  fi

  # El recurso dinámico de ARI debe responder (404 = no existe aún, que es lo esperado).
  code=$(ari_req GET "asterisk/config/dynamic/res_pjsip/endpoint/$AGENT_ID" "" no)
  if [ "$code" = "404" ]; then rep "ARI config/dynamic responde" PASS "404 esperado (1002 aún no existe)"
  else rep "ARI config/dynamic responde" FAIL "HTTP $code"; abort_apply "el recurso config/dynamic de ARI no respondió como se esperaba"; fi

  # Información: ¿ARI ve el objeto estático a través de sorcery?
  code=$(ari_req GET "asterisk/config/dynamic/res_pjsip/endpoint/$STATIC_ID" "" no)
  rep "ARI GET endpoint/$STATIC_ID (info)" INFO "HTTP $code"

  create_agent || abort_apply "falló el alta del agente $AGENT_ID por ARI"
  AGENT_PASS=""

  if endpoint_exists "$AGENT_ID"; then rep "Agente $AGENT_ID visible en PJSIP" PASS; else abort_apply "el agente $AGENT_ID no aparece en PJSIP"; fi
  n=$(astdb_count "$AGENT_ID"); n=${n:-?}
  if [ "$n" = "3" ]; then rep "AstDB: objetos de $AGENT_ID" PASS "3 (aor, auth, endpoint)"; else rep "AstDB: objetos de $AGENT_ID" FAIL "$n"; abort_apply "AstDB no contiene los 3 objetos esperados"; fi
  if endpoint_exists "$STATIC_ID"; then rep "Agente $STATIC_ID sigue presente" PASS; else abort_apply "el agente $STATIC_ID desapareció tras crear $AGENT_ID"; fi

  # Equivalencia de opciones entre el endpoint estático y el dinámico.
  endpoint_options "$STATIC_ID" >"$WORK/opt-static.txt"
  endpoint_options "$AGENT_ID"  >"$WORK/opt-dyn.txt"
  if diff -q "$WORK/opt-static.txt" "$WORK/opt-dyn.txt" >/dev/null; then
    rep "Opciones $STATIC_ID vs $AGENT_ID" PASS "idénticas"
  else
    rep "Opciones $STATIC_ID vs $AGENT_ID" DIFERENCIA "ver líneas siguientes (< $STATIC_ID, > $AGENT_ID)"
    diff "$WORK/opt-static.txt" "$WORK/opt-dyn.txt" | grep -E '^[<>]' | while IFS= read -r l; do rep "  diferencia" INFO "$l"; done
  fi

  CHANGES=0
  trap - INT TERM
  rep "Resultado de apply" PASS
  say ""
  say "== Pasos manuales (resultados a anotar) =="
  say " 1. Reinicie el servicio Marcato (cayó la conexión ARI al reiniciar Asterisk)."
  say " 2. softphone.html: usuario $AGENT_ID, su clave -> 'Conectar y registrar'. Debe registrar."
  say "    Luego: sudo bash $0 status   (debe mostrar el contacto de $AGENT_ID)"
  say " 3. Con $AGENT_ID pulse 'Llamar 700': entra a Stasis y se cuelga (en el log del servicio, WARN"
  say "    'entrada a la extensión sin agent.login previo' con agente=$AGENT_ID)."
  say " 4. Con $AGENT_ID pulse 'Llamar 601': debe fallar (la regla de contextos también aplica)."
  say " 5. Agente $STATIC_ID: registrar, Login en test.html, 700, marcar 601 -> tono."
  say " 6. Opcional: sudo bash $0 persist   (comprueba que $AGENT_ID sobrevive a un reinicio)."
  say " 7. sudo bash $0 remove   y después intente registrar $AGENT_ID: debe fallar."
  say " Informe: $REPORT"
}

cmd_status() {
  local n
  need_root; load_ari_password; set_report
  say "== Estado (sin secretos) =="
  rep "Versión" INFO "$(ast_first 'core show version')"
  if sorcery_marker_present; then rep "sorcery.conf (bloque de prueba)" INFO "presente"; else rep "sorcery.conf (bloque de prueba)" INFO "ausente"; fi
  if endpoint_exists "$STATIC_ID"; then rep "Endpoint $STATIC_ID" INFO "existe, contactos: $(contacts_of "$STATIC_ID")"; else rep "Endpoint $STATIC_ID" INFO "NO existe"; fi
  if endpoint_exists "$AGENT_ID";  then rep "Endpoint $AGENT_ID"  INFO "existe, contactos: $(contacts_of "$AGENT_ID")";  else rep "Endpoint $AGENT_ID"  INFO "no existe"; fi
  rep "AstDB: objetos de $AGENT_ID" INFO "$(astdb_count "$AGENT_ID")"
  n=$(active_channels); rep "Canales activos" INFO "${n:-?}"
  say "-- Contactos registrados:"
  ast "pjsip show contacts" | grep -E "^ *Contact: +($STATIC_ID|$AGENT_ID)/" | sed -E 's/^ +//' | cut -c1-110 | while IFS= read -r l; do say "  $l"; done
  say "-- Dialplan marcato-agents:"
  ast "dialplan show marcato-agents" | grep -E "^ +'" | sed -E 's/^ +//' | cut -c1-70 | while IFS= read -r l; do say "  $l"; done
}

cmd_persist() {
  local n
  need_root; load_ari_password; set_report
  endpoint_exists "$AGENT_ID" || die "el agente $AGENT_ID no existe; ejecute 'apply' primero"
  say "Esta comprobación reinicia Asterisk (corta llamadas y registros)."
  read -rp "Escriba SI para continuar: " n
  [ "$n" = "SI" ] || die "cancelado"
  restart_asterisk || die "Asterisk no volvió a arrancar"
  if endpoint_exists "$AGENT_ID"; then rep "Persistencia de $AGENT_ID tras reinicio" PASS; else rep "Persistencia de $AGENT_ID tras reinicio" FAIL; fi
  n=$(astdb_count "$AGENT_ID"); rep "AstDB: objetos de $AGENT_ID" INFO "${n:-?}"
  if endpoint_exists "$STATIC_ID"; then rep "Agente $STATIC_ID tras reinicio" PASS; else rep "Agente $STATIC_ID tras reinicio" FAIL; fi
}

cmd_rotate() {
  local code n c0 c1 ch0 ch1 hb_ep hb_aor hb_au ha_ep ha_aor ha_au
  need_root; load_ari_password; set_report
  endpoint_exists "$AGENT_ID" || die "el agente $AGENT_ID no existe; ejecute 'apply' primero"
  sorcery_marker_present || die "no hay bloque de la prueba en sorcery.conf; ejecute 'apply' primero"
  n=$(astdb_count "$AGENT_ID")
  [ "${n:-?}" = "3" ] || die "AstDB no tiene los 3 objetos de $AGENT_ID (tiene ${n:-?})"

  say "== Rotación de la clave SIP de $AGENT_ID =="
  say "Solo se envía UNA petición a ARI: PUT sobre el objeto auth existente."
  say "El endpoint y el aor no se tocan; el agente $STATIC_ID tampoco."
  say "La clave ACTUAL no se guarda en ningún sitio: anótela ahora (es la forma de recuperarla)."
  read -rp "¿Tiene anotada la clave actual y la nueva será DISTINTA? Escriba SI: " n
  [ "$n" = "SI" ] || die "cancelado; no se cambió nada"
  read_agent_password "la NUEVA clave SIP"

  c0=$(contacts_of "$AGENT_ID"); ch0=$(agent_channels "$AGENT_ID")
  hb_ep=$(astdb_hash ps_endpoints/endpoint "$AGENT_ID")
  hb_aor=$(astdb_hash ps_aors/aor "$AGENT_ID")
  hb_au=$(astdb_hash ps_auths/auth "$AGENT_ID")
  rep "Hora UTC de la rotación" INFO "$(date -u +%H:%M:%S)"
  rep "Antes: contactos / canales" INFO "$c0 / $ch0"

  write_body "$WORK/auth.json" "auth_type=userpass" "username=$AGENT_ID" "password=$AGENT_PASS"
  code=$(ari_req PUT "asterisk/config/dynamic/res_pjsip/auth/$AGENT_ID" "$WORK/auth.json" no)
  rm -f "$WORK/auth.json"
  AGENT_PASS=""
  rep "ARI PUT auth/$AGENT_ID (única petición)" "$code"
  ha_au=$(astdb_hash ps_auths/auth "$AGENT_ID")

  if [ "$code" != "200" ]; then
    if [ "$hb_au" != "NA" ] && [ "$hb_au" = "$ha_au" ]; then
      rep "Clave anterior sigue vigente" PASS "el objeto auth no cambió"
    else
      rep "Clave anterior sigue vigente" NOVERIF "no se pudo comparar el objeto auth; compruebe registrando con la clave anterior"
    fi
    say "La rotación NO se aplicó (HTTP $code)."
    return 1
  fi

  ha_ep=$(astdb_hash ps_endpoints/endpoint "$AGENT_ID")
  ha_aor=$(astdb_hash ps_aors/aor "$AGENT_ID")
  c1=$(contacts_of "$AGENT_ID"); ch1=$(agent_channels "$AGENT_ID")

  if endpoint_exists "$AGENT_ID"; then rep "Endpoint $AGENT_ID sigue existiendo" PASS; else rep "Endpoint $AGENT_ID sigue existiendo" FAIL; fi
  n=$(astdb_count "$AGENT_ID"); if [ "${n:-?}" = "3" ]; then rep "AstDB: objetos de $AGENT_ID" PASS "3"; else rep "AstDB: objetos de $AGENT_ID" FAIL "${n:-?}"; fi
  if [ "$hb_ep" = "NA" ]; then rep "Endpoint/aor sin modificar" NOVERIF "no se pudo leer AstDB con 'database get'"
  elif [ "$hb_ep" = "$ha_ep" ] && [ "$hb_aor" = "$ha_aor" ]; then rep "Endpoint/aor sin modificar" PASS "no se eliminaron ni recrearon"
  else rep "Endpoint/aor sin modificar" FAIL "cambiaron"; fi
  if [ "$hb_au" = "NA" ]; then rep "Objeto auth modificado" NOVERIF
  elif [ "$hb_au" != "$ha_au" ]; then rep "Objeto auth modificado" PASS "el valor cambió"
  else rep "Objeto auth modificado" FAIL "el valor no cambió (¿misma clave?)"; fi
  rep "Después: contactos / canales" INFO "$c1 / $ch1"
  if [ "$c0" = "$c1" ]; then rep "Registro activo tras rotar" INFO "el contacto sigue registrado"; else rep "Registro activo tras rotar" INFO "el número de contactos cambió ($c0 -> $c1)"; fi
  if [ "$ch0" = "$ch1" ]; then rep "Canales activos tras rotar" INFO "sin cambios"; else rep "Canales activos tras rotar" INFO "cambiaron ($ch0 -> $ch1)"; fi

  say ""
  say "== Pasos manuales (anote cada resultado) =="
  say " 1. Sin tocar nada más, ejecute: sudo bash $0 watch 12   y observe 12 min (contacto y canales)."
  say "    Mientras tanto, en softphone.html: ¿sigue 'Registrado'? ¿aparece 'Registro cancelado'? ¿a qué hora?"
  say "    Con la sesión activa: ¿sigue funcionando la llamada/tono? (la rotación no debería cortarla)."
  say " 2. Pulse 'Desconectar' en el softphone y ejecute 'status': ¿queda el contacto? (el cierre usa la clave vieja)."
  say " 3. Con la clave ANTERIOR: 'Conectar y registrar'. Debe FALLAR."
  say " 4. Con la clave NUEVA: 'Conectar y registrar'. Debe REGISTRAR."
  say " 5. Con la nueva: Login en test.html, 'Llamar 700', READY y marcar 601 -> tono."
  say " 6. Agente $STATIC_ID: registrar, Login, 700, 601 -> tono."
  say " 7. Para volver a la clave anterior: sudo bash $0 rotate   (e introduzca la anterior)."
  say " Informe: $REPORT"
}

cmd_watch() {
  local mins=${1:-12} interval=${POC_WATCH_INTERVAL:-10} end c ch lastc="" lastch="" tick=0
  need_root; set_report
  [[ $mins =~ ^[0-9]{1,3}$ ]] || die "uso: watch [minutos]"
  end=$(( $(date +%s) + mins * 60 ))
  say "Observando $AGENT_ID durante $mins min (solo lectura; Ctrl+C para parar)…"
  while [ "$(date +%s)" -lt "$end" ]; do
    c=$(contacts_of "$AGENT_ID"); ch=$(agent_channels "$AGENT_ID")
    if [ "$c" != "$lastc" ] || [ "$ch" != "$lastch" ]; then
      rep "watch $(date +%H:%M:%S)" INFO "contactos=$c canales=$ch"
      lastc=$c; lastch=$ch
    elif [ $((tick % 6)) -eq 0 ]; then
      say "  $(date +%H:%M:%S) contactos=$c canales=$ch (sin cambios)"
    fi
    tick=$((tick + 1))
    sleep "$interval"
  done
  say "Fin de la observación."
}

cmd_remove() {
  local n
  need_root; load_ari_password; set_report
  endpoint_exists "$AGENT_ID" || say "Aviso: el agente $AGENT_ID no aparece en PJSIP (se intentan borrar sus objetos igualmente)."
  n=$(agent_channels "$AGENT_ID")
  if [ "${n:-0}" != "0" ]; then say "Aviso: el agente $AGENT_ID tiene $n canal(es) activo(s); cuelgue antes. El borrado no corta llamadas en curso."; fi

  say "== Eliminando $AGENT_ID (endpoint -> aor -> auth) =="
  delete_agent || say "Alguno de los borrados no devolvió 200/204/404; revise el informe."

  if endpoint_exists "$AGENT_ID"; then rep "Endpoint $AGENT_ID eliminado" FAIL; else rep "Endpoint $AGENT_ID eliminado" PASS; fi
  n=$(contacts_of "$AGENT_ID"); if [ "${n:-0}" = "0" ]; then rep "Sin contactos de $AGENT_ID" PASS; else rep "Sin contactos de $AGENT_ID" FAIL "$n"; fi
  n=$(astdb_count "$AGENT_ID"); if [ "${n:-?}" = "0" ]; then rep "AstDB sin objetos de $AGENT_ID" PASS; else rep "AstDB sin objetos de $AGENT_ID" FAIL "${n:-?}"; fi
  if endpoint_exists "$STATIC_ID"; then rep "Agente $STATIC_ID sigue presente" PASS; else rep "Agente $STATIC_ID sigue presente" FAIL; fi
  say ""
  say "Paso manual: intente registrar $AGENT_ID en softphone.html con la clave que usó: debe FALLAR."
  say "Para dejar todo como estaba (sorcery.conf incluido): sudo bash $0 rollback"
}

cmd_rollback() {
  need_root; load_ari_password
  rollback_core
}

# ---------------------------------------------------------------------------
# Pruebas previas del punto 2 (hito 5.0). Las claves de estas pruebas son aleatorias:
# no se imprimen ni se guardan; la comparación con AstDB se hace sin mostrar el valor.
# ---------------------------------------------------------------------------
gen_key() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-32; }

# PUT sobre el objeto auth del agente. Imprime SOLO el código HTTP; la respuesta (que trae la clave) se descarta.
put_auth_fields() { # put_auth_fields ETIQUETA atributo=valor ...
  local tag=$1 body code; shift
  make_work
  body="$WORK/pt.$tag.json"
  write_body "$body" "$@"
  code=$(printf 'user = "%s:%s"\n' "$ARI_USER" "$ARI_PASS" \
    | curl -sS -o /dev/null -w '%{http_code}' -X PUT --max-time 20 -K - \
        -H 'Content-Type: application/json' --data "@$body" \
        "${ARI_URL}/ari/asterisk/config/dynamic/res_pjsip/auth/$AGENT_ID" 2>/dev/null) || code=000
  rm -f "$body"
  printf '%s' "$code"
}
put_auth_full() { put_auth_fields "$1" "auth_type=userpass" "username=$AGENT_ID" "password=$2"; }

# PUT con un cuerpo ya escrito (para probar entradas inválidas) y, si se quiere, otras credenciales de ARI.
put_auth_raw() { # put_auth_raw ARCHIVO [usuario:clave]
  local file=$1 cred=${2:-"$ARI_USER:$ARI_PASS"} code
  code=$(printf 'user = "%s"\n' "$cred" \
    | curl -sS -o /dev/null -w '%{http_code}' -X PUT --max-time 20 -K - \
        -H 'Content-Type: application/json' --data "@$file" \
        "${ARI_URL}/ari/asterisk/config/dynamic/res_pjsip/auth/$AGENT_ID" 2>/dev/null) || code=000
  printf '%s' "$code"
}

# El valor del objeto auth en AstDB contiene la clave: NUNCA imprimirlo.
auth_value()      { ast "database get ps_auths/auth $AGENT_ID"; }
auth_has_key()    { local o; o=$(auth_value); [[ $o == *'"password"'*"\"$1\""* ]]; }
auth_has_fields() { local o; o=$(auth_value); [[ $o == *'"auth_type"'*userpass* && $o == *'"username"'*"\"$AGENT_ID\""* ]]; }

auth_failures_count() {
  local n=0
  if [ -r "$AST_LOG" ]; then
    n=$(grep -c "Failed to authenticate" "$AST_LOG" 2>/dev/null || true)
  else
    n=$(journalctl -u asterisk --no-pager 2>/dev/null | grep -c "Failed to authenticate" || true)
  fi
  printf '%s' "${n:-0}"
}

pretest_guard() {
  local n
  endpoint_exists "$AGENT_ID" || die "el agente $AGENT_ID no existe; ejecute 'apply' primero"
  sorcery_marker_present || die "no hay bloque de la prueba en sorcery.conf; ejecute 'apply' primero"
  n=$(astdb_count "$AGENT_ID")
  [ "${n:-?}" = "3" ] || die "AstDB no tiene los 3 objetos de $AGENT_ID (tiene ${n:-?})"
  n=$(agent_channels "$AGENT_ID")
  [ "${n:-0}" = "0" ] || die "el agente $AGENT_ID tiene llamadas activas; cuelgue antes"
}

cmd_pretests() {
  local n code i ok last k0 k1 k2 h_ep h_aor f h0 h1 okc winners kx
  local -a keys
  need_root; load_ari_password; set_report
  pretest_guard
  say "== Pruebas previas del punto 2 (claves aleatorias; no se imprimen) =="
  say "AVISO: cambian varias veces la clave SIP de $AGENT_ID. Al terminar queda una clave aleatoria que nadie conoce;"
  say "       para volver a usar $AGENT_ID en el softphone: 'rotate' e introduzca la clave que elija."
  read -rp "Escriba SI para continuar: " n
  [ "$n" = "SI" ] || die "cancelado; no se cambió nada"

  h_ep=$(astdb_hash ps_endpoints/endpoint "$AGENT_ID"); h_aor=$(astdb_hash ps_aors/aor "$AGENT_ID")
  same_ep_aor() { # same_ep_aor ETIQUETA
    if [ "$h_ep" = "NA" ]; then rep "$1 endpoint/aor sin modificar" NOVERIF "no se pudo leer AstDB"
    elif [ "$h_ep" = "$(astdb_hash ps_endpoints/endpoint "$AGENT_ID")" ] && [ "$h_aor" = "$(astdb_hash ps_aors/aor "$AGENT_ID")" ]; then
      rep "$1 endpoint/aor sin modificar" PASS
    else rep "$1 endpoint/aor sin modificar" FAIL "cambiaron"; fi
  }

  say ""; say "-- T1: PUT con solo 'password' (limitación R4)"
  k0=$(gen_key); k1=$(gen_key)
  code=$(put_auth_full t1a "$k0")
  if [ "$code" != "200" ] || ! auth_has_key "$k0"; then
    rep "T1 línea base (PUT completo)" FAIL "HTTP $code"; die "sin línea base no se puede seguir"
  fi
  rep "T1 línea base (PUT completo)" PASS "200"
  code=$(put_auth_fields t1b "password=$k1")
  if [ "$code" = "200" ]; then
    if auth_has_key "$k1" && auth_has_fields; then
      rep "T1 PUT solo con password" PASS "200; clave cambiada y auth_type/username conservados"
    elif auth_has_key "$k1"; then
      rep "T1 PUT solo con password" FAIL "200, pero el objeto perdió auth_type o username: enviar SIEMPRE el objeto completo"
      put_auth_full t1c "$k0" >/dev/null
    else
      rep "T1 PUT solo con password" FAIL "200, pero la clave no cambió"
    fi
  else
    rep "T1 PUT solo con password" INFO "HTTP $code: no aceptado; el servicio debe enviar siempre el objeto completo"
  fi
  same_ep_aor "T1"

  say ""; say "-- T2: rotaciones seguidas y concurrentes (R7)"
  ok=0; last=""
  for i in 1 2 3 4 5; do
    kx=$(gen_key); code=$(put_auth_full "s$i" "$kx")
    [ "$code" = "200" ] && ok=$((ok + 1)); last=$kx
  done
  if [ "$ok" = "5" ]; then rep "T2 5 rotaciones seguidas" PASS "5 de 5 con 200"; else rep "T2 5 rotaciones seguidas" FAIL "$ok de 5 con 200"; fi
  if auth_has_key "$last"; then rep "T2 vigente la última clave enviada" PASS; else rep "T2 vigente la última clave enviada" FAIL; fi
  keys=()
  for i in 1 2 3 4 5; do keys[i]=$(gen_key); done
  make_work
  for i in 1 2 3 4 5; do
    ( put_auth_full "c$i" "${keys[$i]}" >"$WORK/pt.code.$i" ) &
  done
  wait
  okc=0; winners=0
  for i in 1 2 3 4 5; do
    [ "$(cat "$WORK/pt.code.$i" 2>/dev/null)" = "200" ] && okc=$((okc + 1))
    auth_has_key "${keys[$i]}" && winners=$((winners + 1))
  done
  if [ "$okc" = "5" ]; then rep "T2 5 rotaciones concurrentes" PASS "5 de 5 con 200"; else rep "T2 5 rotaciones concurrentes" FAIL "$okc de 5 con 200"; fi
  if [ "$winners" = "1" ]; then rep "T2 estado final coherente" PASS "vigente exactamente una de las claves enviadas"
  else rep "T2 estado final coherente" FAIL "coinciden $winners claves (esperaba 1)"; fi
  if auth_has_fields; then rep "T2 auth_type/username intactos" PASS; else rep "T2 auth_type/username intactos" FAIL; fi
  same_ep_aor "T2"
  if endpoint_exists "$AGENT_ID"; then rep "T2 el endpoint sigue en PJSIP" PASS; else rep "T2 el endpoint sigue en PJSIP" FAIL; fi

  say ""; say "-- T3: rutas de fallo y vuelta a la clave anterior"
  k1=$(gen_key); code=$(put_auth_full t3a "$k1")
  if [ "$code" != "200" ] || ! auth_has_key "$k1"; then die "T3: no se pudo fijar la clave de partida (HTTP $code)"; fi
  h0=$(astdb_hash ps_auths/auth "$AGENT_ID")
  make_work
  f="$WORK/pt.bad.json"
  printf '{"fields":[' >"$f"
  code=$(put_auth_raw "$f"); h1=$(astdb_hash ps_auths/auth "$AGENT_ID")
  if [ "$code" -ge 400 ] 2>/dev/null && [ "$h0" = "$h1" ]; then rep "T3a JSON mal formado" PASS "HTTP $code; la clave no cambió"
  else rep "T3a JSON mal formado" FAIL "HTTP $code; clave $([ "$h0" = "$h1" ] && echo igual || echo CAMBIADA)"; fi

  write_body "$f" "auth_type=userpass" "username=$AGENT_ID" "password=$(gen_key)"
  code=$(put_auth_raw "$f" "$ARI_USER:clave-incorrecta"); h1=$(astdb_hash ps_auths/auth "$AGENT_ID")
  if [ "$code" = "401" ] && [ "$h0" = "$h1" ]; then rep "T3b credenciales de ARI incorrectas" PASS "401; la clave no cambió"
  else rep "T3b credenciales de ARI incorrectas" FAIL "HTTP $code; clave $([ "$h0" = "$h1" ] && echo igual || echo CAMBIADA)"; fi

  write_body "$f" "atributo_que_no_existe=x"
  code=$(put_auth_raw "$f"); h1=$(astdb_hash ps_auths/auth "$AGENT_ID")
  if [ "$code" -ge 400 ] 2>/dev/null && [ "$h0" = "$h1" ]; then rep "T3c atributo inexistente" PASS "HTTP $code; la clave no cambió"
  else rep "T3c atributo inexistente" INFO "HTTP $code; clave $([ "$h0" = "$h1" ] && echo igual || echo CAMBIADA)"; fi

  write_body "$f" "auth_type=userpass" "username=$AGENT_ID" "password="
  code=$(put_auth_raw "$f"); h1=$(astdb_hash ps_auths/auth "$AGENT_ID")
  if [ "$code" -ge 400 ] 2>/dev/null && [ "$h0" = "$h1" ]; then rep "T3d clave vacía" PASS "HTTP $code; rechazada"
  else rep "T3d clave vacía" INFO "HTTP $code; ARI la acepta: el servicio debe exigir longitud mínima ANTES del PUT"; fi
  rm -f "$f"
  code=$(put_auth_full t3z "$k1")   # restablece la clave de partida
  if [ "$code" != "200" ] || ! auth_has_key "$k1"; then rep "T3 restablecer clave de partida" FAIL "HTTP $code"; fi

  k2=$(gen_key)
  code=$(put_auth_full t3e "$k2")
  if [ "$code" = "200" ] && auth_has_key "$k2"; then
    code=$(put_auth_full t3f "$k1")
    if [ "$code" = "200" ] && auth_has_key "$k1"; then rep "T3e vuelta a la clave anterior" PASS "rotar a K2 y volver a K1"
    else rep "T3e vuelta a la clave anterior" FAIL "HTTP $code"; fi
  else rep "T3e vuelta a la clave anterior" FAIL "no se pudo rotar a K2 (HTTP $code)"; fi

  code=$(put_auth_full t3end "$(gen_key)")
  rep "Fin: clave aleatoria desconocida" INFO "HTTP $code; use 'rotate' para fijar una clave que usted elija"
  say ""
  say "Siguiente: sudo bash $0 pretest-invite   (prueba guiada con el softphone)"
  [ -z "$REPORT" ] || say " Informe: $REPORT"
}

cmd_pretest_invite() {
  local code n k f0 f1 ch t=0 hit=0
  need_root; load_ari_password; set_report
  pretest_guard
  say "== Prueba guiada: tras rotar la clave, un registro vivo NO debe poder llamar =="
  say "1) Elegirá una clave para $AGENT_ID y la usará para registrarlo en softphone.html."
  say "2) El script rotará la clave a un valor aleatorio desconocido (sin tocar el registro)."
  say "3) Usted pulsará 'Llamar 700' SIN volver a registrar. La llamada debe FALLAR."
  read_agent_password "la clave SIP con la que se registrará ahora"
  code=$(put_auth_full inv0 "$AGENT_PASS"); AGENT_PASS=""
  [ "$code" = "200" ] || die "no se pudo fijar la clave (HTTP $code)"
  say ""
  say "Ahora, en softphone.html: usuario $AGENT_ID, esa clave -> 'Conectar y registrar'. Debe decir 'Registrado'."
  read -rp "Cuando aparezca registrado pulse Enter: " n
  n=$(contacts_of "$AGENT_ID")
  [ "${n:-0}" -ge 1 ] 2>/dev/null || die "Asterisk no ve ningún contacto de $AGENT_ID; no se puede hacer la prueba"
  rep "Registro vivo antes de rotar" PASS "contactos: $n"

  k=$(gen_key); code=$(put_auth_full inv1 "$k"); k=""
  [ "$code" = "200" ] || die "no se pudo rotar (HTTP $code)"
  rep "Rotación a clave aleatoria desconocida" PASS "200"
  f0=$(auth_failures_count)
  say ""
  say ">>> AHORA: en el softphone, SIN volver a registrar, pulse 'Llamar 700'. Observando $INVITE_WINDOW s..."
  while [ "$t" -lt "$INVITE_WINDOW" ]; do
    ch=$(agent_channels "$AGENT_ID")
    if [ "${ch:-0}" -gt 0 ] 2>/dev/null; then hit=1; break; fi
    sleep 1; t=$((t + 1))
  done
  f1=$(auth_failures_count)
  n=$(contacts_of "$AGENT_ID")
  rep "Contactos de $AGENT_ID al final" INFO "$n"
  if [ "$hit" = "1" ]; then
    rep "Llamada con la clave vieja" FAIL "SE ESTABLECIÓ un canal de $AGENT_ID: rotar la clave no bloquea llamadas nuevas"
  elif [ "${f1:-0}" -gt "${f0:-0}" ] 2>/dev/null; then
    rep "Llamada con la clave vieja" PASS "no se estableció canal y Asterisk registró $((f1 - f0)) rechazo(s) de autenticación"
  else
    rep "Llamada con la clave vieja" NOVERIF "no se estableció canal, pero tampoco se vio ningún rechazo: ¿pulsó 'Llamar 700'? repita la prueba"
  fi
  say ""
  say "Para dejarlo todo como estaba: sudo bash $0 remove   y luego   sudo bash $0 rollback"
  [ -z "$REPORT" ] || say " Informe: $REPORT"
}


case "${1:-}" in
  preflight) cmd_preflight ;;
  apply)     cmd_apply ;;
  status)    cmd_status ;;
  persist)   cmd_persist ;;
  rotate)    cmd_rotate ;;
  watch)     cmd_watch "${2:-}" ;;
  remove)    cmd_remove ;;
  pretests)  cmd_pretests ;;
  pretest-invite) cmd_pretest_invite ;;
  rollback)  cmd_rollback ;;
  *) echo "Uso: sudo bash $0 {preflight|apply|status|persist|rotate|watch|remove|pretests|pretest-invite|rollback}"; exit 2 ;;
esac
