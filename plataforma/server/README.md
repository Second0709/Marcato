# Servicio de Marcato (Go)

Aplicación de control ARI: estados del agente, canal de eventos para el cliente y, desde el hito 4,
usuarios con clave en hash e historial en PostgreSQL.

## Requisitos

- Go 1.24 o superior (`deploy/server/install-go.sh` lo instala en la VM).
- PostgreSQL (`deploy/server/install-postgres.sh` lo instala y crea la base `marcato`).
- Asterisk con la aplicación ARI `marcato`, como en los hitos anteriores.

## Primera vez en la VM

```
vagrant ssh -c "sudo bash /vagrant/server/install-postgres.sh"
vagrant ssh
cd /marcato/server
go build -o ~/marcato-server ./cmd/marcato
```

Variables de entorno (las claves se leen del archivo de secretos sin mostrarse en pantalla):

```
export MARCATO_DATABASE_URL='postgres://marcato@127.0.0.1:5432/marcato?sslmode=disable'
export PGPASSWORD="$(sudo grep '^DB_PASSWORD=' /root/marcato-secrets.txt | cut -d= -f2-)"
export MARCATO_ARI_PASSWORD="$(sudo grep '^ARI_PASSWORD=' /root/marcato-secrets.txt | cut -d= -f2-)"
```

Crear un usuario. El id debe coincidir con el usuario SIP del agente (p. ej. `1001`) y la clave del
inicio de sesión de Marcato es distinta de la clave SIP:

```
read -rs -p "Clave del agente (mínimo 8 caracteres): " PW; echo
printf %s "$PW" | ~/marcato-server user add 1001 --password-stdin --name "Agente 1001"; unset PW
```

Arrancar el servicio:

```
~/marcato-server
```

Las migraciones se aplican solas al arrancar.

## Variables de entorno

| Variable | Para qué | Por defecto |
|---|---|---|
| `MARCATO_DATABASE_URL` | Conexión a PostgreSQL, sin la clave | obligatoria |
| `PGPASSWORD` | Clave de PostgreSQL | |
| `MARCATO_ARI_PASSWORD` | Clave de ARI | obligatoria |
| `MARCATO_ARI_URL`, `MARCATO_ARI_USER`, `MARCATO_ARI_APP` | ARI | `http://127.0.0.1:8088`, `marcato`, `marcato` |
| `MARCATO_API_ADDR` | Dirección de la API HTTP y WebSocket. Detrás del proxy déjela en el valor por defecto | `127.0.0.1:8080` |
| `MARCATO_ENABLE_TEST_PAGE` | `1` sirve la página `/test` (solo pruebas) | apagada |
| `MARCATO_SIP_DYNAMIC` | `1` activa las credenciales SIP dinámicas por ARI (ver más abajo) | desactivadas |
| `MARCATO_CRED_CHECK_SECONDS` | Cada cuántos segundos se comprueba si cambió la clave o se desactivó a un agente con sesión (1–300) | 5 |
| `MARCATO_GRACE_SECONDS` | Periodo de gracia en DISCONNECTED | 30 |
| `MARCATO_LOG_LEVEL` | `debug` para más detalle | |

**Cambio incompatible:** `MARCATO_AGENTS` ya no se usa (las claves en texto plano desaparecen). Si sigue
definida, el servicio lo avisa en el log y la ignora.

## Detrás del proxy HTTPS

El servicio escucha solo en `127.0.0.1:8080` y el acceso desde fuera pasa por Caddy en el 443
(`deploy/server/setup-proxy.sh`). Como todas las conexiones llegan entonces desde `127.0.0.1`, la dirección del
cliente (límite de intentos y origen de la sesión) se toma de `X-Forwarded-For`, **solo** si la conexión directa
es de loopback y usando la **última** entrada, la que añade el proxy: así un cliente no puede falsearla.
El WebSocket sigue exigiendo mismo origen (el proxy conserva la cabecera `Host`).

## Revocación de credenciales

Cuando cambian las credenciales de un agente se corta de inmediato todo lo suyo: la sesión y el canal de
eventos (`agent.state_changed` a LOGGED_OUT y `session.expired`, con el motivo), la llamada en curso o en
marcación, su canal de audio y su puente. Después se comprueba en Asterisk que no quede ningún canal suyo vivo
(los de su extensión `PJSIP/<agente>-…` ni nadie en su puente `agent-<agente>`), aunque el servicio hubiera
perdido su estado. Todo pasa por `revokeAgent` (`revoke.go`), para que cualquier motivo deje al agente igual de cortado.

- **Clave de Marcato** (`marcato user passwd`) o **desactivar** al usuario (`marcato user disable`): el servicio
  guarda una huella de las credenciales con las que se autenticó cada sesión y la compara cada
  `MARCATO_CRED_CHECK_SECONDS` con la de la base. Motivos: `credentials_changed` y `user_disabled`. El corte
  llega en ese plazo como máximo (5 s por defecto). Si no puede leer la base **no corta nada** (el audio no
  depende de PostgreSQL). Quien vuelve a entrar con la clave nueva no es cortado.
- **Clave SIP:** con `MARCATO_SIP_DYNAMIC=1`, cada revocación (cambio de clave, usuario desactivado) deja además la
  clave SIP del agente en un valor aleatorio que nadie conoce, y cada nuevo inicio de sesión rota la clave y corta lo
  que el agente tuviera abierto (motivo `sip_rotated`; el audio vivía en la página anterior).

## Credenciales SIP dinámicas (`sipcreds.go`)

Con `MARCATO_SIP_DYNAMIC=1`, `POST /sessions` crea (la primera vez) el endpoint, el aor y el auth del agente en
Asterisk por ARI y **rota su clave SIP en cada inicio de sesión**. La clave (32 caracteres, `crypto/rand`) se
devuelve **una sola vez** en la respuesta (`"sip": {"username", "password"}`), que viaja por TLS y no se
cachea; no se escribe en ningún log ni en la base de datos, y los errores de ARI nunca incluyen su cuerpo.
Si no se puede preparar la credencial el inicio de sesión falla con 503 y no se crea sesión.

- La rotación, la creación de la sesión y la revocación se serializan **por agente** (dos inicios de sesión
  simultáneos no pueden dejar vigente la clave de uno y la sesión del otro).
- **Requisitos en Asterisk:** `sorcery.conf` con el proveedor `astdb` detrás de `config`, y el agente **no**
  definido en `pjsip.conf` (un objeto estático taparía al dinámico y rotar no tendría efecto).
- La página `/test` (solo con `MARCATO_ENABLE_TEST_PAGE=1`) muestra la clave de la sesión para pegarla en el softphone.
- Pendiente: invalidar la clave al caducar la sesión de 12 h y reconciliar usuarios al arrancar.

## Permisos y límite de intentos

- Los comandos `agent.*` son solo del rol `agent` (tabla en `authz.go`). Comando conocido sin permiso: `forbidden`;
  comando inexistente: `unknown_type`. Cambiar el rol revoca las sesiones en unos 5 s (`MARCATO_CRED_CHECK_SECONDS`).
- Fallos libres: 5 por usuario+IP y 20 por IP. Después, 429 con `Retry-After`: 1, 2, 4 y máximo 5 minutos. Insistir
  durante la espera no la alarga. El contador se olvida tras 15 minutos sin fallos ni espera.
- Un login correcto limpia el contador de usuario+IP, no el de la IP.
- Los contadores se guardan en `login_limits` (migración `0002`). Para desbloquear a todos:
  `DELETE FROM login_limits;` y reiniciar el servicio.

## Usuarios

```
marcato user add <id> [--name "Nombre"] [--role agent|supervisor|admin] --password-stdin
marcato user passwd <id> --password-stdin
marcato user disable <id>
marcato user enable <id>
marcato user role <id> agent|supervisor|admin
```

La clave se lee de la entrada estándar y no se acepta como argumento (quedaría en el historial y en la
lista de procesos). Si la entrada es un terminal, el comando se niega, porque la clave se vería al teclearla.
Las claves se guardan con PBKDF2-HMAC-SHA256 (600 000 iteraciones, sal propia por clave).

## Qué se guarda (migración `0001_init.sql`)

- `users`: usuarios, rol, activo y hash de la clave.
- `agent_sessions`: una fila por sesión de audio (del login a LOGGED_OUT), con motivo de cierre y dirección de origen.
- `agent_state_log`: cada estado terminado con su duración, enlazado a su sesión.
- `dispositions`: la disposición enviada al cerrar un WRAPUP, con el resumen de la llamada y la que sugirió el sistema.
  Es provisional: se integrará con `calls` y `notes` cuando existan contactos y campañas.

Las escrituras van por una cola en memoria (4096 registros) que las guarda en orden y reintenta tres veces,
de modo que una base lenta o caída no frena las llamadas. `GET /healthz` devuelve 503 si no hay base.

## Pruebas

```
go test ./...
```

Las pruebas de PostgreSQL se omiten si no hay base disponible. Para ejecutarlas, apunta a una base en la que
puedas crear esquemas (cada prueba usa uno propio y lo borra):

```
MARCATO_TEST_DATABASE_URL='postgres://usuario:clave@127.0.0.1:5432/base?sslmode=disable' go test ./...
```

## Límites conocidos

- Si el servicio se detiene de golpe, el estado en curso de cada agente no llega al historial (solo los estados terminados).
  Al arrancar, las sesiones que quedaron abiertas se cierran con el motivo `service_restart`.
- Si la base está caída más tiempo del que aguanta la cola, los registros nuevos se descartan y se avisa en el log.
- Si la base cae justo al abrir la sesión de un agente, la apertura se recuerda y se reintenta con el siguiente registro de esa sesión; si la base vuelve, el historial posterior sí se guarda. Los estados que terminaron mientras la base estaba caída se pierden.
- Límite de intentos: no frena ataques repartidos entre muchas IP (solo avisa) ni la rotación de direcciones IPv6.
- Pendiente de los hitos siguientes: TLS en la API, Redis (bloqueos de contactos), reconstrucción del estado desde
  Asterisk al reconectar a ARI y revocación de sesiones.
- `go.sum` se generó sin acceso a la base de sumas de Go: la primera descarga en tu equipo la verifica.
