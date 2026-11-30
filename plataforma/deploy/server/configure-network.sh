#!/usr/bin/env bash
# Configura el segundo adaptador (solo anfitrión de VirtualBox) con IP fija.
# El primero (NAT) sigue por DHCP y da acceso a internet.
set -euo pipefail

HOSTONLY_IP="${HOSTONLY_IP:-192.168.56.10}"

[ "$(id -u)" -eq 0 ] || { echo "Ejecuta con sudo."; exit 1; }

mapfile -t IFACES < <(ls /sys/class/net | grep -v '^lo$' | sort)
if [ "${#IFACES[@]}" -lt 2 ]; then
  echo "Solo hay un adaptador de red. Añade el adaptador 2 (solo anfitrión) en VirtualBox y reinicia la VM." >&2
  exit 1
fi

IFACE="${IFACES[1]}"
echo "Adaptador solo anfitrión: $IFACE -> $HOSTONLY_IP/24"

cat > /etc/netplan/60-marcato-hostonly.yaml <<YAML
network:
  version: 2
  ethernets:
    ${IFACE}:
      dhcp4: false
      addresses: [${HOSTONLY_IP}/24]
YAML
chmod 600 /etc/netplan/60-marcato-hostonly.yaml
netplan apply
ip -4 addr show "$IFACE"
