package main

import (
	"encoding/json"
	"testing"
)

var todosLosComandos = []string{"agent.login", "agent.logout", "agent.pause", "agent.resume", "agent.dial_requested", "agent.hangup", "agent.disposition"}

func codigo(a ackMsg) string {
	if a.Error == nil {
		return ""
	}
	return a.Error.Code
}

func TestTablaDePermisosYComandosCoinciden(t *testing.T) {
	if len(commands) != len(todosLosComandos) || len(permissions) != len(commands) {
		t.Fatalf("comandos=%d permisos=%d", len(commands), len(permissions))
	}
	for _, c := range todosLosComandos {
		if commands[c] == nil || !authorize(roleAgent, c) {
			t.Fatalf("falta %s", c)
		}
		for _, r := range []string{roleSupervisor, roleAdmin, "", "AGENT", "root"} {
			if authorize(r, c) {
				t.Fatalf("%q no debía poder %s", r, c)
			}
		}
	}
}

func TestComandoDenegadoEsForbiddenYDesconocidoEsUnknownType(t *testing.T) {
	s, ari, _ := newTestServiceWithStore(t)
	for _, role := range []string{roleSupervisor, roleAdmin, ""} {
		tok, _, err := s.openSession("1001", "", role, "")
		if err != nil {
			t.Fatal(err)
		}
		sess := s.sessions[tok]
		for i, c := range todosLosComandos {
			// El cliente intenta atribuirse el rol: debe ignorarse.
			a := s.dispatch(sess, envelope{ID: c, Type: c, Payload: json.RawMessage(`{"role":"agent","number":"601","reason":"x","code":"NA"}`)})
			if a.OK || codigo(a) != "forbidden" {
				t.Fatalf("rol %q, %d %s: %q", role, i, c, codigo(a))
			}
		}
		for _, c := range []string{"agent.volar", "supervisor.listen", "admin.reset", ""} {
			if a := s.dispatch(sess, envelope{ID: "u" + c, Type: c}); codigo(a) != "unknown_type" {
				t.Fatalf("rol %q, %q: %q", role, c, codigo(a))
			}
		}
	}
	ari.mu.Lock()
	defer ari.mu.Unlock()
	if len(ari.reqs) != 0 {
		t.Fatalf("un comando denegado no debe llegar a Asterisk: %v", ari.reqs)
	}
}

func TestSesionRevocadaNoEjecutaComandos(t *testing.T) {
	s, _, _ := newTestServiceWithStore(t)
	tok, _, _ := s.openSession("1001", "", roleAgent, "")
	old := s.sessions[tok]
	s.dispatch(old, envelope{ID: "antes", Type: "agent.logout"})
	if _, _, err := s.openSession("1001", "", roleAgent, ""); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"antes", "despues"} { // ni nuevo ni desde la caché
		if a := s.dispatch(old, envelope{ID: id, Type: "agent.logout"}); codigo(a) != "unauthorized" {
			t.Fatalf("%s: %+v", id, a)
		}
	}
}
