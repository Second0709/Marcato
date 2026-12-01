package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeARI registra las peticiones REST que recibiría Asterisk.
type fakeARI struct {
	mu   sync.Mutex
	reqs []string
	srv  *httptest.Server
}

func newFakeARI(t *testing.T) *fakeARI {
	f := &fakeARI{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.reqs = append(f.reqs, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeARI) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.reqs
	f.reqs = nil
	return out
}

func newTestService(t *testing.T) (*service, *fakeARI) {
	f := newFakeARI(t)
	cfg := config{baseURL: f.srv.URL, user: "marcato", password: "x", app: "marcato"}
	return &service{
		log: slog.New(slog.NewTextHandler(testWriter{t}, nil)),
		ari: newARIClient(cfg),
		reg: newRegistry(),
	}, f
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func mkEvent(typ, id, name string, args ...string) event {
	var ev event
	ev.Type, ev.Args = typ, args
	ev.Channel.ID, ev.Channel.Name = id, name
	return ev
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("peticiones: obtuve %d, esperaba %d\n got: %q\nwant: %q", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("petición %d:\n got: %s\nwant: %s", i, got[i], want[i])
		}
	}
}

func TestFlujoCompleto(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()

	// 1. El agente entra por la extensión 700.
	s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	expect(t, f.take(),
		"POST /ari/channels/ch1/answer?",
		"POST /ari/bridges?bridgeId=agent-1001&name=agent-1001&type=mixing",
		"POST /ari/bridges/agent-1001/addChannel?channel=ch1",
	)
	a, ok := s.reg.get("1001")
	if !ok || a.State != stateReady || a.BridgeID != "agent-1001" {
		t.Fatalf("estado tras login: %+v ok=%v", a, ok)
	}

	// 2. Marcación de prueba.
	if _, err := s.dial(ctx, "1001", "abc"); !errors.Is(err, errBadNumber) {
		t.Fatalf("número inválido debía rechazarse, error: %v", err)
	}
	callID, err := s.dial(ctx, "1001", "601")
	if err != nil {
		t.Fatal(err)
	}
	reqs := f.take()
	if len(reqs) != 1 || !strings.HasPrefix(reqs[0], "POST /ari/channels?") ||
		!strings.Contains(reqs[0], "endpoint=Local%2F601%40marcato-agents%2Fn") ||
		!strings.Contains(reqs[0], "appArgs=call%2C1001") ||
		!strings.Contains(reqs[0], "channelId="+callID) {
		t.Fatalf("originate inesperado: %q", reqs)
	}
	if a, _ := s.reg.get("1001"); a.State != stateDialing || a.CallID != callID {
		t.Fatalf("estado tras marcar: %+v", a)
	}
	// Una segunda marcación simultánea debe rechazarse.
	if _, err := s.dial(ctx, "1001", "601"); !errors.Is(err, errNotReady) {
		t.Fatalf("doble marcación debía rechazarse, error: %v", err)
	}
	if len(f.take()) != 0 {
		t.Fatal("la marcación rechazada no debe tocar ARI")
	}

	// 3. La llamada contesta y entra al puente.
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@marcato-agents-00000001;1", "call", "1001"))
	expect(t, f.take(), "POST /ari/bridges/agent-1001/addChannel?channel="+callID)
	if a, _ := s.reg.get("1001"); a.State != stateInCall {
		t.Fatalf("estado en llamada: %+v", a)
	}

	// 4. Cuelga la llamada: el puente del agente debe seguir vivo.
	s.handleEvent(ctx, mkEvent("StasisEnd", callID, "Local/601@marcato-agents-00000001;1"))
	s.handleEvent(ctx, mkEvent("ChannelDestroyed", callID, "Local/601@marcato-agents-00000001;1")) // duplicado
	if got := f.take(); len(got) != 0 {
		t.Fatalf("al terminar la llamada no debe destruirse el puente: %q", got)
	}
	if a, _ := s.reg.get("1001"); a.State != stateReady || a.CallID != "" {
		t.Fatalf("estado tras colgar: %+v", a)
	}

	// 5. Se puede marcar otra vez sin volver a iniciar sesión.
	if _, err := s.dial(ctx, "1001", "601"); err != nil {
		t.Fatalf("segunda llamada: %v", err)
	}
	f.take()

	// 6. El agente cuelga con una llamada en curso: se cuelga la llamada y se destruye el puente.
	a, _ = s.reg.get("1001")
	s.handleEvent(ctx, mkEvent("StasisEnd", "ch1", "PJSIP/1001-00000000"))
	expect(t, f.take(),
		"DELETE /ari/channels/"+a.CallID+"?",
		"DELETE /ari/bridges/agent-1001?",
	)
	if _, ok := s.reg.get("1001"); ok {
		t.Fatal("el agente debía quedar fuera del registro")
	}
}

func TestSinSesion(t *testing.T) {
	s, f := newTestService(t)
	if _, err := s.dial(context.Background(), "9999", "601"); !errors.Is(err, errNoAgent) {
		t.Fatalf("esperaba errNoAgent, obtuve %v", err)
	}
	if err := s.hangupCall(context.Background(), "9999"); !errors.Is(err, errNoAgent) {
		t.Fatalf("esperaba errNoAgent, obtuve %v", err)
	}
	if len(f.take()) != 0 {
		t.Fatal("no debía llamar a ARI")
	}
}

func TestLlamadaNoReservadaSeCuelga(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	f.take()
	s.handleEvent(ctx, mkEvent("StasisStart", "intruso", "Local/x;1", "call", "1001"))
	expect(t, f.take(), "DELETE /ari/channels/intruso?")
}

func TestOriginateSinRespuestaVuelveAReady(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	f.take()
	callID, err := s.dial(ctx, "1001", "601")
	if err != nil {
		t.Fatal(err)
	}
	f.take()
	// La llamada nunca contestó: Asterisk avisa con ChannelDestroyed.
	s.handleEvent(ctx, mkEvent("ChannelDestroyed", callID, "Local/601@marcato-agents-00000001;1"))
	if a, _ := s.reg.get("1001"); a.State != stateReady || a.CallID != "" {
		t.Fatalf("debía volver a READY: %+v", a)
	}
}

func TestNombreDeCanal(t *testing.T) {
	cases := map[string]string{"PJSIP/1001-00000000": "1001", "PJSIP/ab-cd-00000002": "ab-cd"}
	for in, want := range cases {
		if got, ok := agentFromChannelName(in); !ok || got != want {
			t.Errorf("%q: obtuve %q ok=%v, esperaba %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"Local/601@x;1", "PJSIP/-0001", "PJSIP/singuion"} {
		if _, ok := agentFromChannelName(in); ok {
			t.Errorf("%q no debía reconocerse", in)
		}
	}
}

func TestAPI(t *testing.T) {
	s, f := newTestService(t)
	api := httptest.NewServer(newAPI(s))
	t.Cleanup(api.Close)

	post := func(path, body string) int {
		resp, err := http.Post(api.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if c := post("/agents/1001/dial", `{"number":"601"}`); c != http.StatusNotFound {
		t.Fatalf("sin sesión: esperaba 404, obtuve %d", c)
	}
	s.handleEvent(context.Background(), mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	f.take()
	if c := post("/agents/1001/dial", `{"number":"; rm -rf"}`); c != http.StatusBadRequest {
		t.Fatalf("número inválido: esperaba 400, obtuve %d", c)
	}
	if c := post("/agents/1001/dial", `basura`); c != http.StatusBadRequest {
		t.Fatalf("cuerpo inválido: esperaba 400, obtuve %d", c)
	}
	if c := post("/agents/1001/hangup", ``); c != http.StatusConflict {
		t.Fatalf("colgar sin llamada: esperaba 409, obtuve %d", c)
	}
	if c := post("/agents/1001/dial", `{"number":"601"}`); c != http.StatusAccepted {
		t.Fatalf("marcar: esperaba 202, obtuve %d", c)
	}
	if c := post("/agents/1001/dial", `{"number":"601"}`); c != http.StatusConflict {
		t.Fatalf("doble marcación: esperaba 409, obtuve %d", c)
	}
}
