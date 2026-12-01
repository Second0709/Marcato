#!/usr/bin/env bash
# Marcato - instala la última versión estable de Go en la VM (Ubuntu 24.04, amd64).
# Uso (desde plataforma\deploy):  vagrant ssh -c "bash /vagrant/server/install-go.sh"
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then exec sudo bash "$0" "$@"; fi

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  *) echo "Arquitectura no soportada: $(uname -m)"; exit 1 ;;
esac

# go.dev publica la versión estable actual en texto plano (primera línea, p. ej. go1.xx.y)
VER="$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -n1 | tr -d '\r')"
if ! [[ "$VER" =~ ^go[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  echo "Versión inesperada recibida de go.dev: '$VER'"; exit 1
fi
echo "Versión estable detectada: $VER"

if [ -x /usr/local/go/bin/go ] && /usr/local/go/bin/go version | grep -q " $VER "; then
  echo "Ya está instalada ($VER). Nada que hacer."; exit 0
fi

FILE="$VER.linux-$ARCH.tar.gz"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/$FILE" "https://dl.google.com/go/$FILE"
EXPECTED="$(curl -fsSL "https://dl.google.com/go/$FILE.sha256" | tr -d '[:space:]')"
ACTUAL="$(sha256sum "$TMP/$FILE" | cut -d' ' -f1)"
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "La suma SHA-256 no coincide. Se cancela."; echo " esperada: $EXPECTED"; echo " obtenida: $ACTUAL"; exit 1
fi
echo "SHA-256 verificada."

rm -rf /usr/local/go
tar -C /usr/local -xzf "$TMP/$FILE"
ln -sf /usr/local/go/bin/go /usr/local/bin/go
ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
echo "Instalado:"; /usr/local/go/bin/go version
