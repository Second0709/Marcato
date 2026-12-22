package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientIP(t *testing.T) {
	casos := []struct {
		nombre string
		remote string
		xff    []string
		want   string
	}{
		{"conexión directa sin proxy", "192.168.56.1:5000", nil, "192.168.56.1"},
		{"directa: un X-Forwarded-For falseado se ignora", "192.168.56.1:5000", []string{"6.6.6.6"}, "192.168.56.1"},
		{"proxy local sin cabecera", "127.0.0.1:40000", nil, "127.0.0.1"},
		{"proxy local con la IP real", "127.0.0.1:40000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"el cliente falsea la cabecera: manda la última entrada", "127.0.0.1:40000", []string{"6.6.6.6, 203.0.113.7"}, "203.0.113.7"},
		{"varias líneas de cabecera: manda la última", "127.0.0.1:40000", []string{"6.6.6.6", "203.0.113.7"}, "203.0.113.7"},
		{"cabecera no válida: se usa la conexión", "127.0.0.1:40000", []string{"no-es-una-ip"}, "127.0.0.1"},
		{"entrada final vacía: se usa la conexión", "127.0.0.1:40000", []string{"203.0.113.7,"}, "127.0.0.1"},
		{"proxy local por IPv6", "[::1]:40000", []string{"2001:db8::1"}, "2001:db8::1"},
		{"IPv4 mapeada en IPv6", "127.0.0.1:40000", []string{"::ffff:203.0.113.7"}, "203.0.113.7"},
		{"RemoteAddr sin puerto", "192.168.56.1", nil, "192.168.56.1"},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/sessions", nil)
			r.RemoteAddr = c.remote
			for _, v := range c.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := clientIP(r); got != c.want {
				t.Fatalf("clientIP = %q, se esperaba %q", got, c.want)
			}
		})
	}
}

func postSessionDesde(t *testing.T, url, xff, agent, pw string) int {
	t.Helper()
	body := `{"agent":"` + agent + `","password":"` + pw + `"}`
	req, err := http.NewRequest(http.MethodPost, url+"/sessions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Con el proxy delante todas las conexiones llegan desde 127.0.0.1: el límite de intentos debe
// seguir siendo por cliente (no un bloqueo global) y no debe poder evitarse falseando la cabecera.
func TestLimiteDeIntentosEsPorClienteDetrasDelProxy(t *testing.T) {
	s, _ := newTestService(t)
	srv := httptest.NewServer(newAPI(s)) // escucha en 127.0.0.1: hace de proxy local
	defer srv.Close()

	for i := 0; i < freePairFails; i++ {
		if c := postSessionDesde(t, srv.URL, "203.0.113.1", "1001", "mala"); c != http.StatusUnauthorized {
			t.Fatalf("clave mala %d: %d", i, c)
		}
	}
	if c := postSessionDesde(t, srv.URL, "203.0.113.1", "1001", "clave-de-1001"); c != http.StatusTooManyRequests {
		t.Fatalf("el cliente que agotó los intentos debía quedar bloqueado: %d", c)
	}
	if c := postSessionDesde(t, srv.URL, "203.0.113.2", "1001", "clave-de-1001"); c != http.StatusCreated {
		t.Fatalf("otro cliente no debe quedar bloqueado por los fallos ajenos: %d", c)
	}
	if c := postSessionDesde(t, srv.URL, "198.51.100.99, 203.0.113.1", "1001", "clave-de-1001"); c != http.StatusTooManyRequests {
		t.Fatalf("anteponer direcciones falsas no debe liberar al bloqueado: %d", c)
	}
}

func TestPaginaDePruebasApagadaPorDefecto(t *testing.T) {
	get := func(url string) int {
		t.Helper()
		resp, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	s, _ := newTestService(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()
	if c := get(srv.URL + "/test"); c != http.StatusNotFound {
		t.Fatalf("/test debe estar apagada por defecto: %d", c)
	}
	if c := get(srv.URL + "/healthz"); c != http.StatusOK {
		t.Fatalf("/healthz debe seguir disponible: %d", c)
	}

	s2, _ := newTestService(t)
	s2.cfg.testPage = true
	srv2 := httptest.NewServer(newAPI(s2))
	defer srv2.Close()
	if c := get(srv2.URL + "/test"); c != http.StatusOK {
		t.Fatalf("/test debe servirse con testPage activado: %d", c)
	}
}
