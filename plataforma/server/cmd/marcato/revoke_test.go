package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func fastSweep(t *testing.T) {
	t.Helper()
	old := sweepPause
	sweepPause = time.Millisecond
	t.Cleanup(func() { sweepPause = old })
}

// loginStamped deja al agente en PAUSED con audio, autenticado como lo hace POST /sessions
// (con la huella de sus credenciales), y registra sus canales en el Asterisk falso.
func loginStamped(t *testing.T, s *service, f *fakeARI, id, password string) *wsConn {
	t.Helper()
	ok, stamp, err := s.checkPasswordStamp(context.Background(), id, password)
	if err != nil || !ok || stamp == "" {
		t.Fatalf("autenticación de %s: ok=%v stamp=%q err=%v", id, ok, stamp, err)
	}
	tok, _, err := s.newSessionFrom(id, "")
	if err != nil {
		t.Fatal(err)
	}
	s.setSessionStamp(tok, stamp)
	c := newWSConn(func(websocket.StatusCode, string) {})
	if _, err := s.attach(tok, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.cmdLogin(id); err != nil {
		t.Fatal(err)
	}
	f.addBridge("agent-" + id)
	f.addChannel("ch-"+id, "PJSIP/"+id+"-00000000", "agent-"+id)
	s.handleEvent(context.Background(), mkEvent("StasisStart", "ch-"+id, "PJSIP/"+id+"-00000000"))
	f.take()
	drain(t, c)
	return c
}

// enLlamada pone al agente IN_CALL con un cliente y devuelve el id del canal del cliente.
func enLlamada(t *testing.T, s *service, f *fakeARI, id string) string {
	t.Helper()
	ctx := context.Background()
	_, _ = s.cmdResume(id)
	res, err := s.cmdDial(ctx, id, "601")
	if err != nil {
		t.Fatal(err)
	}
	callID := res.(map[string]string)["call_id"]
	f.addChannel(callID, "Local/601@x;1", "agent-"+id)
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@x;1", "call", id))
	f.take()
	wantState(t, s, id, stateInCall)
	return callID
}

func sessionOf(s *service, id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byAgent[id]
}

func TestCredStampCambiaConCadaClave(t *testing.T) {
	h1, _ := hashPassword("misma")
	h2, _ := hashPassword("misma") // la misma clave con otra sal
	if credStamp(h1, roleAgent) == credStamp(h2, roleAgent) {
		t.Fatal("volver a poner la misma clave también debe cambiar la huella")
	}
	if credStamp(h1, roleAgent) != credStamp(h1, roleAgent) {
		t.Fatal("la huella debe ser estable")
	}
}

func TestRevocarCortaLlamadaCanalPuenteYSesion(t *testing.T) {
	fastSweep(t)
	s, f := newTestService(t)
	c := loginStamped(t, s, f, "1001", "clave-de-1001")
	callID := enLlamada(t, s, f, "1001")
	f.addChannel("otro", "PJSIP/1002-00000000", "") // un agente ajeno no debe tocarse
	drain(t, c)

	if !s.revoke("1001", "", revokeCredentialsChanged) {
		t.Fatal("revoke debía actuar")
	}

	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("el agente debía quedar fuera")
	}
	if sessionOf(s, "1001") != nil {
		t.Fatal("la sesión debía caer")
	}
	if got := f.alive(); len(got) != 1 || got[0] != "otro" {
		t.Fatalf("canales vivos tras revocar: %v (la llamada %s y el canal del agente debían cortarse)", got, callID)
	}
	if f.hasBridge("agent-1001") {
		t.Fatal("el puente debía destruirse")
	}
	ev := drain(t, c)
	sameTypes(t, ev, "agent.state_changed", "session.expired")
	if v := ev[0].agent(t); v.State != stateLoggedOut || v.Reason != revokeCredentialsChanged {
		t.Fatalf("estado final: %+v", v)
	}
}

func TestRevocarCortaUnaMarcacionEnCurso(t *testing.T) {
	fastSweep(t)
	s, f := newTestService(t)
	loginStamped(t, s, f, "1001", "clave-de-1001")
	_, _ = s.cmdResume("1001")
	res, err := s.cmdDial(context.Background(), "1001", "601")
	if err != nil {
		t.Fatal(err)
	}
	callID := res.(map[string]string)["call_id"]
	f.addChannel(callID, "Local/601@x;1", "") // sonando, aún sin entrar al puente
	wantState(t, s, "1001", stateDialing)

	s.revokeAgent("1001", revokeUserDisabled)

	if got := f.alive(); len(got) != 0 {
		t.Fatalf("la llamada que estaba sonando debía cortarse: %v", got)
	}
}

// Si el servicio perdió el estado (reinicio, reconexión a ARI), lo que quede en Asterisk se corta igual.
func TestRevocarCuelgaLoQueQuedeEnAsteriskSinEstado(t *testing.T) {
	fastSweep(t)
	s, f := newTestService(t)
	f.addChannel("a1", "PJSIP/1001-0000000a", "agent-1001")
	f.addChannel("c1", "Local/601@x;1", "agent-1001") // cliente en su puente, nombre sin pista del agente
	f.addChannel("a2", "PJSIP/1001-0000000b", "")     // canal SIP suyo que no está en ningún puente
	f.addChannel("v1", "PJSIP/1002-00000001", "")     // otro agente
	f.addChannel("v2", "PJSIP/10010-00000002", "")    // otro agente cuyo id empieza igual

	s.revokeAgent("1001", revokeCredentialsChanged)

	got := f.alive()
	sort.Strings(got)
	if strings.Join(got, ",") != "v1,v2" {
		t.Fatalf("canales vivos: %v, esperaba solo v1,v2", got)
	}
	if f.hasBridge("agent-1001") {
		t.Fatal("el puente debía destruirse")
	}
	// Idempotente.
	s.revokeAgent("1001", revokeCredentialsChanged)
	if got := f.alive(); len(got) != 2 {
		t.Fatalf("segunda revocación: %v", got)
	}
}

func TestRevocarSinPoderConsultarAsteriskLoDeclaraSinPanico(t *testing.T) {
	fastSweep(t)
	s, f := newTestService(t)
	loginStamped(t, s, f, "1001", "clave-de-1001")
	f.mu.Lock()
	f.status = http.StatusBadGateway
	f.mu.Unlock()
	if !s.revoke("1001", "", revokeCredentialsChanged) {
		t.Fatal("aun así debe cortar lo que sabe (sesión y estado)")
	}
	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("el agente debía quedar fuera aunque ARI falle")
	}
}

func TestVigilanteCortaAlCambiarLaClave(t *testing.T) {
	fastSweep(t)
	s, f, st := newTestServiceWithStore(t)
	ctx := context.Background()
	c := loginStamped(t, s, f, "1001", "clave-de-1001")
	enLlamada(t, s, f, "1001")
	drain(t, c)

	// Sin cambios: no se toca nada.
	s.checkCredentials(ctx)
	wantState(t, s, "1001", stateInCall)
	if len(f.take()) != 0 {
		t.Fatal("sin cambios no debe tocar ARI")
	}

	// Cambia la clave (como hace `marcato user passwd`, desde otro proceso).
	h, _ := hashPassword("clave-nueva")
	if err := st.SetPassword(ctx, "1001", h); err != nil {
		t.Fatal(err)
	}
	s.checkCredentials(ctx)

	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("al cambiar la clave el agente debía quedar fuera")
	}
	if got := f.alive(); len(got) != 0 {
		t.Fatalf("la llamada debía cortarse: %v", got)
	}
	ev := drain(t, c)
	sameTypes(t, ev, "agent.state_changed", "session.expired")
	if v := ev[0].agent(t); v.Reason != revokeCredentialsChanged {
		t.Fatalf("motivo: %q", v.Reason)
	}
}

func TestVigilanteCortaAlDesactivarAlUsuario(t *testing.T) {
	fastSweep(t)
	s, f, st := newTestServiceWithStore(t)
	ctx := context.Background()
	c := loginStamped(t, s, f, "1002", "clave-de-1002")
	drain(t, c)
	if err := st.SetActive(ctx, "1002", false); err != nil {
		t.Fatal(err)
	}
	s.checkCredentials(ctx)
	if _, ok := stateNow(s, "1002"); ok {
		t.Fatal("al desactivar al usuario el agente debía quedar fuera")
	}
	ev := drain(t, c)
	if v := ev[0].agent(t); v.Reason != revokeUserDisabled {
		t.Fatalf("motivo: %q", v.Reason)
	}
}

func TestVigilanteSinBaseNoCortaNada(t *testing.T) {
	fastSweep(t)
	s, f, st := newTestServiceWithStore(t)
	loginStamped(t, s, f, "1001", "clave-de-1001")
	enLlamada(t, s, f, "1001")
	st.mu.Lock()
	st.credErr = errors.New("base caída")
	st.mu.Unlock()
	s.checkCredentials(context.Background())
	wantState(t, s, "1001", stateInCall)
	if len(f.take()) != 0 {
		t.Fatal("sin poder leer la base no debe tocar ARI")
	}
}

// Quien cambia su clave y vuelve a entrar con la nueva no debe ser cortado por la comprobación anterior.
func TestVigilanteNoCortaALaSesionNuevaConLaClaveNueva(t *testing.T) {
	fastSweep(t)
	s, f, st := newTestServiceWithStore(t)
	ctx := context.Background()
	loginStamped(t, s, f, "1001", "clave-de-1001")
	oldStamp := sessionOf(s, "1001").stamp

	h, _ := hashPassword("clave-nueva")
	_ = st.SetPassword(ctx, "1001", h)

	// El agente entra de nuevo con la clave nueva antes de que corra la comprobación.
	ok, stamp, err := s.checkPasswordStamp(ctx, "1001", "clave-nueva")
	if err != nil || !ok {
		t.Fatalf("login con la clave nueva: %v %v", ok, err)
	}
	tok, _, _ := s.newSessionFrom("1001", "")
	s.setSessionStamp(tok, stamp)

	// La revocación basada en la huella vieja ya no debe actuar...
	if s.revoke("1001", oldStamp, revokeCredentialsChanged) {
		t.Fatal("no debe revocar una sesión con huella distinta a la medida")
	}
	// ...y la comprobación periódica tampoco: la sesión actual coincide con la base.
	s.checkCredentials(ctx)
	if sessionOf(s, "1001") == nil {
		t.Fatal("la sesión nueva debía seguir viva")
	}
}

func TestPostSessionsAnotaLaHuella(t *testing.T) {
	s, _ := newTestService(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()
	if c := postSessionDesde(t, srv.URL, "", "1001", "clave-de-1001"); c != http.StatusCreated {
		t.Fatalf("login: %d", c)
	}
	if sess := sessionOf(s, "1001"); sess == nil || sess.stamp == "" {
		t.Fatal("la sesión creada por la API debe llevar la huella de sus credenciales")
	}
}
