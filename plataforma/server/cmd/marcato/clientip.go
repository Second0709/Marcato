package main

import (
	"net"
	"net/http"
	"strings"
)

// clientIP devuelve la dirección del cliente que se usa para el límite de intentos y para
// registrar el origen de una sesión.
//
// Detrás del proxy inverso (Caddy, en la misma máquina) todas las conexiones llegan desde
// 127.0.0.1 y la dirección real viaja en X-Forwarded-For. Esa cabecera solo se acepta cuando la
// conexión directa viene de loopback: si no, cualquiera podría falsear su dirección y saltarse el
// límite de intentos. De la cabecera se toma la ÚLTIMA entrada, la que añade el proxy más cercano;
// si el cliente envía su propio X-Forwarded-For, sus valores quedan antes y se ignoran.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil || !peer.IsLoopback() {
		return host
	}
	fwd := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if fwd == "" {
		return host
	}
	parts := strings.Split(fwd, ",")
	if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
		return ip.String()
	}
	return host
}
