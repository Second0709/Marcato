#!/usr/bin/env bash
# Marcato - instala PostgreSQL y prepara la base del servicio (hito 4).
# Uso (desde plataforma\deploy):  vagrant ssh -c "sudo bash /vagrant/server/install-postgres.sh"
# Se puede repetir sin riesgo: conserva la clave ya generada y no borra datos.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

SECRETS=/root/marcato-secrets.txt
DB_NAME=marcato
DB_USER=marcato

[ "$(id -u)" -eq 0 ] || { echo "Ejecuta con sudo."; exit 1; }

echo "== PostgreSQL =="
apt-get update
apt-get install -y postgresql openssl
systemctl enable --now postgresql
for _ in $(seq 1 30); do
  runuser -u postgres -- pg_isready -q && break
  sleep 1
done
runuser -u postgres -- pg_isready -q || { echo "PostgreSQL no responde."; exit 1; }

echo "== Clave de la base =="
touch "$SECRETS"
chmod 600 "$SECRETS"
DB_PASSWORD="$(grep '^DB_PASSWORD=' "$SECRETS" | tail -n1 | cut -d= -f2- || true)"
if [ -z "$DB_PASSWORD" ]; then
  DB_PASSWORD="$(openssl rand -hex 16)"
  {
    echo "DB_NAME=${DB_NAME}"
    echo "DB_USER=${DB_USER}"
    echo "DB_PASSWORD=${DB_PASSWORD}"
  } >> "$SECRETS"
  echo "Clave generada y guardada en ${SECRETS}"
else
  echo "Se conserva la clave existente de ${SECRETS}"
fi

echo "== Usuario y base =="
psql_admin() { runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "$@"; }
psql_admin <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${DB_USER}') THEN
    CREATE ROLE ${DB_USER} LOGIN;
  END IF;
END
\$\$;
SQL
# La clave entra por la entrada estándar (printf es interno del shell): no aparece en la lista de procesos.
printf "ALTER ROLE %s PASSWORD '%s';\n" "$DB_USER" "$DB_PASSWORD" | psql_admin
if [ -z "$(psql_admin -tAc "SELECT 1 FROM pg_database WHERE datname = '${DB_NAME}'")" ]; then
  psql_admin -c "CREATE DATABASE ${DB_NAME} OWNER ${DB_USER}"
fi

echo "== Comprobación =="
PGPASSWORD="$DB_PASSWORD" psql -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME" -tAc "SELECT 'conexión con clave: ok'"

cat <<MSG

Listo. La base «${DB_NAME}» escucha solo en 127.0.0.1:5432 (el cortafuegos no la abre).
La clave está en ${SECRETS}. Los pasos para crear usuarios y arrancar el servicio están
en plataforma/server/README.md.
MSG
