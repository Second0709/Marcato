# Servidor de pruebas de Marcato (Fase 0, paso 2)

VM local con Ubuntu Server + Asterisk 22 LTS preparada para WebRTC y ARI (secciones 6.2, 6.3 y 6.6 del documento técnico).

**Red:** la VM lleva dos adaptadores. El 1.º (NAT) da internet; el 2.º (solo anfitrión) tiene IP fija y es por donde hablan tu Windows y la VM. No depende del Wi-Fi ni del router. La IP por defecto es `192.168.56.10`; puedes usar otra de la misma red, siempre que coincida en el `Vagrantfile`, el certificado y el archivo `hosts`.

## Ruta con Vagrant (sin descargar el ISO)

### 1. Instalar Vagrant

Ya tienes VirtualBox. En PowerShell:

```
winget install Hashicorp.Vagrant
```

Cierra y abre PowerShell. Si Vagrant se queja de la versión de VirtualBox, actualiza Vagrant.

### 2. Certificados TLS (antes de crear la VM)

WSS exige un certificado en el que confíe Windows. Desde la carpeta `plataforma\deploy`:

```
winget install FiloSottile.mkcert
mkcert -install
mkcert -cert-file certs\marcato.lab.pem -key-file certs\marcato.lab-key.pem marcato.lab 192.168.56.10
```

La carpeta `certs` está excluida de Git: **nunca subas estos archivos al repositorio**. Si cambias la IP, usa la misma en el comando.

### 3. Nombre en Windows

PowerShell **como administrador**:

```
Add-Content C:\Windows\System32\drivers\etc\hosts "192.168.56.10 marcato.lab"
```

### 4. Crear la VM

```
cd plataforma\deploy
vagrant up
```

La primera vez descarga la imagen de Ubuntu (~600 MB) y compila Asterisk: de 20 a 40 minutos. Al terminar quedan instalados Asterisk, PostgreSQL, Go y Caddy, y abiertos solo 22/tcp, 443/tcp y 10000:10100/udp. El servicio Marcato se arranca aparte (`server/README.md`). Las contraseñas generadas están en la VM: `vagrant ssh -c "sudo cat /root/marcato-secrets.txt"`.

Para cambiar la IP: `$env:MARCATO_IP="192.168.56.20"; vagrant up`.

Comandos útiles: `vagrant ssh`, `vagrant halt` (apagar), `vagrant destroy` (borrar la VM y empezar de cero).

### 5. Verificación

```
vagrant ssh -c "sudo bash /vagrant/server/lockdown.sh status"
vagrant ssh -c "sudo bash /vagrant/server/migrate-agents.sh status"
```

Con el servicio Marcato en marcha, `sudo bash /vagrant/server/security-check.sh` hace la comprobación completa.

Para probar el instalador sin borrar la VM actual: apágala (`vagrant halt`) y, en otra copia limpia del repositorio (sin la carpeta `.vagrant`) con los certificados, ejecuta `$env:MARCATO_VM_NAME="marcato-prueba"; vagrant up`.

## Ruta manual (con el ISO de Ubuntu)

Si prefieres no usar Vagrant:

1. Crea en VirtualBox una VM Ubuntu Server 24.04 LTS (2 CPU, 2 GB de RAM, 20 GB), con **adaptador 1 NAT** y **adaptador 2 «solo anfitrión»**. Instala con OpenSSH activado.
2. Dentro de la VM:
   ```
   sudo apt-get update && sudo apt-get install -y git
   git clone https://github.com/Second0709/Marcato.git
   cd Marcato/plataforma/deploy/server
   sudo bash configure-network.sh
   ```
3. En Windows, genera los certificados (paso 2 de arriba) y cópialos a `plataforma/deploy/certs` de la VM con `scp`, antes de ejecutar el instalador.
4. `sudo CERT_DIR=$PWD/../certs bash install.sh` (los certificados son obligatorios antes de instalar).

## Datos de conexión de prueba

- Servidor SIP: `wss://marcato.lab/sip`
- Los agentes se crean con `marcato user add` (`server/README.md`); la clave SIP se genera en cada inicio de sesión.
- Extensiones: `700` desde el agente; `600` a `604` solo las origina el servidor (no existen con `MARCATO_PRODUCTION=1`).

## Qué se verificó y qué no

Verificado con Asterisk 20 (el de Ubuntu): las plantillas cargan sin errores, el endpoint `webrtc=yes` existe, ARI responde, el WebSocket acepta el protocolo `sip` y un REGISTER recibe el desafío `401`.

**No verificado:** el `Vagrantfile` y la imagen `alvistack/ubuntu-24.04` (la imagen `bento/ubuntu-24.04` devolvió 404 al descargarla), la compilación de Asterisk 22 con `install.sh`, la red de VirtualBox, el audio real y la negociación DTLS-SRTP. Eso se prueba en tu equipo con un softphone de referencia (sección 6.6). Si algo falla, pega el error o la salida de `vagrant ssh -c "sudo journalctl -u asterisk -n 100"`.

## Notas

- Los scripts y configuraciones deben tener saltos de línea LF (hay un `.gitattributes`). Si Git en Windows los convirtió a CRLF, ejecuta `git add --renormalize .` y haz commit antes de `vagrant up`.
