package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"time"
)

//go:embed test.html
var testPage []byte

// newAPI devuelve la API HTTP: creación de sesiones y canal de eventos.
// Debe escuchar solo en 127.0.0.1: el acceso desde fuera pasa por el proxy HTTPS (Caddy), que reenvía aquí.
// La página /test solo se sirve si MARCATO_ENABLE_TEST_PAGE=1.
func newAPI(s *service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sessions", s.createSession)
	mux.HandleFunc("GET /ws", s.handleWS)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.store.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "db": "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "db": "ok"})
	})
	if s.cfg.testPage {
		mux.HandleFunc("GET /test", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
			_, _ = w.Write(testPage)
		})
	}
	return mux
}

func (s *service) createSession(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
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
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ok, stamp, err := s.checkPasswordStamp(ctx, body.Agent, body.Password)
	if err != nil {
		s.log.Error("no se pudo consultar los usuarios", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "servicio de datos no disponible; intente de nuevo"})
		return
	}
	if !ok {
		s.loginFailed(ip)
		s.log.Warn("inicio de sesión rechazado", "agente", body.Agent, "origen", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "usuario o contraseña incorrectos"})
		return
	}
	// Rotar la clave SIP y abrir la sesión es una sola operación por agente.
	unlock := s.lockAgent(body.Agent)
	defer unlock()
	sipKey := ""
	if s.sip != nil {
		k, err := s.sip.Provision(ctx, body.Agent)
		if err != nil {
			s.log.Error("no se pudo preparar la credencial SIP del agente", "agente", body.Agent, "error", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no se pudo preparar la credencial SIP; intente de nuevo"})
			return
		}
		sipKey = k
		// La clave anterior ya no vale y la página que la usaba ya no existe (el audio vivía en ella):
		// se corta lo que quedara abierto del agente antes de abrir la sesión nueva.
		s.revokeLocked(body.Agent, "", revokeSIPRotated)
	}
	tok, exp, err := s.newSessionFrom(body.Agent, ip)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error interno"})
		return
	}
	s.setSessionStamp(tok, stamp)
	s.log.Info("sesión creada", "agente", body.Agent, "expira", exp.Format(time.RFC3339))
	resp := map[string]any{"token": tok, "agent": body.Agent, "expires_at": exp}
	if sipKey != "" {
		resp["sip"] = map[string]string{"username": body.Agent, "password": sipKey} // solo aquí: ni log ni base de datos
	}
	writeJSON(w, http.StatusCreated, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
