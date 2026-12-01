package main

import (
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"time"
)

//go:embed test.html
var testPage []byte

// newAPI devuelve la API HTTP: creación de sesiones y canal de eventos.
// Mientras no haya TLS (hito posterior) debe escuchar solo en la red local de pruebas.
func newAPI(s *service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sessions", s.createSession)
	mux.HandleFunc("GET /ws", s.handleWS)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
		_, _ = w.Write(testPage)
	})
	return mux
}

func (s *service) createSession(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if !s.loginAllowed(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "demasiados intentos; espere un minuto"})
		return
	}
	var body struct {
		Agent    string `json:"agent"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": `cuerpo no válido; use {"agent":"1001","password":"..."}`})
		return
	}
	if !s.checkPassword(body.Agent, body.Password) {
		s.loginFailed(ip)
		s.log.Warn("inicio de sesión rechazado", "agente", body.Agent, "origen", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "usuario o contraseña incorrectos"})
		return
	}
	tok, exp, err := s.newSession(body.Agent)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error interno"})
		return
	}
	s.log.Info("sesión creada", "agente", body.Agent, "expira", exp.Format(time.RFC3339))
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "agent": body.Agent, "expires_at": exp})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
