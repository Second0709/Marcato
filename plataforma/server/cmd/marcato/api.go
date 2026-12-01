package main

import (
	"encoding/json"
	"errors"
	"net/http"
)

// newAPI devuelve la API REST local de pruebas (hito 2).
// Escucha solo en 127.0.0.1 y no tiene autenticación: es provisional.
func newAPI(s *service) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /agents", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.reg.snapshot())
	})

	mux.HandleFunc("POST /agents/{id}/dial", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Number string `json:"number"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cuerpo no válido; use {\"number\":\"601\"}"})
			return
		}
		callID, err := s.dial(r.Context(), r.PathValue("id"), body.Number)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"call_id": callID})
	})

	mux.HandleFunc("POST /agents/{id}/hangup", func(w http.ResponseWriter, r *http.Request) {
		if err := s.hangupCall(r.Context(), r.PathValue("id")); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "colgando"})
	})

	return mux
}

func writeError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, errBadNumber):
		status = http.StatusBadRequest
	case errors.Is(err, errNoAgent):
		status = http.StatusNotFound
	case errors.Is(err, errNotReady), errors.Is(err, errNoCall):
		status = http.StatusConflict
	case isStatus(err, 400), isStatus(err, 404), isStatus(err, 409):
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
