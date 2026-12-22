package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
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
	user := body.Agent
	if !agentIDRe.MatchString(user) {
		user = ""
	}
	attempt, retry, err := s.limits.begin(ctx, ip, user)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "servidor ocupado; intente de nuevo"})
		return
	}
	if retry > 0 {
		secs := int((retry + time.Second - 1) / time.Second) // hacia arriba: nunca antes de tiempo
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "demasiados intentos; espere " + strconv.Itoa(secs) + " segundos"})
		return
	}
	defer attempt.cancel()
	auth, err := s.authenticate(ctx, body.Agent, body.Password)
	if err != nil {
		s.log.Error("no se pudo consultar los usuarios", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "servicio de datos no disponible; intente de nuevo"})
		return
	}
	if !auth.ok {
		attempt.fail(auth.exists)
		// El nombre solo se registra si existe: en ese campo se puede teclear una clave por error.
		name := "(desconocido)"
		if auth.exists {
			name = body.Agent
		}
		s.log.Warn("inicio de sesión rechazado", "agente", name, "origen", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "usuario o contraseña incorrectos"})
		return
	}
	attempt.success()
	// Rotar la clave SIP y abrir la sesión es una sola operación por agente.
	unlock := s.lockAgent(body.Agent)
	defer unlock()
	sipKey := ""
	if s.sip != nil && auth.role == roleAgent { // solo los agentes tienen audio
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
	tok, exp, err := s.openSession(body.Agent, ip, auth.role, auth.stamp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "error interno"})
		return
	}
	s.log.Info("sesión creada", "agente", body.Agent, "expira", exp.Format(time.RFC3339))
	resp := map[string]any{"token": tok, "agent": body.Agent, "role": auth.role, "expires_at": exp}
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
