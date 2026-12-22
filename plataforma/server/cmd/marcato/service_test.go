package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// fakeARI registra las peticiones REST que recibiría Asterisk.
type fakeARI struct {
	mu     sync.Mutex
	reqs   []string
	status int // si no es 0, todas las respuestas llevan este código de error
	srv    *httptest.Server

	// Estado opcional del Asterisk falso (lo usan las pruebas de revocación): canales vivos y puentes.
	chans   map[string]string   // id -> nombre
	bridges map[string][]string // puente -> canales

	// Configuración dinámica de res_pjsip (credenciales SIP): clase/id -> atributos.
	cfg         map[string]map[string]string
	cfgPuts     []string // clase/id de cada PUT recibido, en orden
	failPut     string   // si no es "", los PUT cuya ruta lo contenga fallan con 500
	lastPutPass string   // clave del último PUT recibido (para comprobar que no se filtra)
	jitter      bool     // retrasa al azar los PUT de auth, para provocar carreras
}

func newFakeARI(t *testing.T) *fakeARI {
	f := &fakeARI{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.reqs = append(f.reqs, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		st := f.status
		f.mu.Unlock()
		if st != 0 {
			http.Error(w, "error simulado", st)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if f.jitter && r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/res_pjsip/auth/") {
			time.Sleep(time.Duration(rand.Intn(15)) * time.Millisecond)
		}
		if f.serve(w, r) {
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// serve responde a las consultas que dependen del estado (listar canales, ver un puente) y aplica
// el efecto de colgar un canal o destruir un puente. Devuelve true si ya respondió.
func (f *fakeARI) serve(w http.ResponseWriter, r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/ari/asterisk/config/dynamic/res_pjsip/"):
		key := strings.TrimPrefix(r.URL.Path, "/ari/asterisk/config/dynamic/res_pjsip/") // clase/id
		switch r.Method {
		case http.MethodPut:
			var body struct {
				Fields []struct{ Attribute, Value string } `json:"fields"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "cuerpo no válido", http.StatusBadRequest)
				return true
			}
			for _, fl := range body.Fields {
				if fl.Attribute == "password" {
					f.lastPutPass = fl.Value
				}
			}
			if f.failPut != "" && strings.Contains(key, f.failPut) {
				http.Error(w, "fallo simulado", http.StatusInternalServerError)
				return true
			}
			if f.cfg == nil {
				f.cfg = map[string]map[string]string{}
			}
			obj := f.cfg[key]
			if obj == nil {
				obj = map[string]string{}
				f.cfg[key] = obj
			}
			for _, fl := range body.Fields {
				obj[fl.Attribute] = fl.Value
			}
			f.cfgPuts = append(f.cfgPuts, key)
			_ = json.NewEncoder(w).Encode(obj) // como el ARI real, la respuesta trae los campos (incluida la clave)
			return true
		case http.MethodGet:
			obj, ok := f.cfg[key]
			if !ok {
				http.Error(w, "no existe", http.StatusNotFound)
				return true
			}
			_ = json.NewEncoder(w).Encode(obj)
			return true
		}
	case r.Method == http.MethodGet && r.URL.Path == "/ari/channels":
		list := []map[string]string{}
		for id, name := range f.chans {
			list = append(list, map[string]string{"id": id, "name": name})
		}
		_ = json.NewEncoder(w).Encode(list)
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/ari/bridges/"):
		id := strings.TrimPrefix(r.URL.Path, "/ari/bridges/")
		chs, ok := f.bridges[id]
		if !ok {
			http.Error(w, "el puente no existe", http.StatusNotFound)
			return true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "channels": chs})
		return true
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/ari/channels/"):
		id := strings.TrimPrefix(r.URL.Path, "/ari/channels/")
		delete(f.chans, id)
		for b, chs := range f.bridges {
			var keep []string
			for _, c := range chs {
				if c != id {
					keep = append(keep, c)
				}
			}
			f.bridges[b] = keep
		}
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/ari/bridges/"):
		delete(f.bridges, strings.TrimPrefix(r.URL.Path, "/ari/bridges/"))
	}
	return false
}

// addChannel y addBridge preparan el Asterisk falso para las pruebas de revocación.
func (f *fakeARI) addChannel(id, name string, bridge string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.chans == nil {
		f.chans, f.bridges = map[string]string{}, map[string][]string{}
	}
	f.chans[id] = name
	if bridge != "" {
		f.bridges[bridge] = append(f.bridges[bridge], id)
	}
}

func (f *fakeARI) addBridge(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.chans == nil {
		f.chans, f.bridges = map[string]string{}, map[string][]string{}
	}
	if f.bridges[id] == nil {
		f.bridges[id] = []string{}
	}
}

// alive devuelve los ids de los canales vivos, y hasBridge si el puente existe.
func (f *fakeARI) alive() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id := range f.chans {
		out = append(out, id)
	}
	return out
}

// cfgValue devuelve un atributo de un objeto de configuración ("auth/1001", "password"), o "".
func (f *fakeARI) cfgValue(key, attr string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg[key][attr]
}

// puts devuelve (y vacía) la lista de PUT de configuración recibidos.
func (f *fakeARI) puts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.cfgPuts
	f.cfgPuts = nil
	return out
}

func (f *fakeARI) hasBridge(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.bridges[id]
	return ok
}

func (f *fakeARI) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.reqs
	f.reqs = nil
	return out
}

func testCfg() svcConfig {
	return svcConfig{agentExt: "700", grace: 80 * time.Millisecond, loginWindow: 2 * time.Second,
		sessionTTL: time.Hour, pingEvery: 50 * time.Millisecond, pingTimeout: 100 * time.Millisecond}
}

func newTestService(t *testing.T) (*service, *fakeARI) {
	s, f, _ := newTestServiceWithStore(t)
	return s, f
}

func newTestServiceWithStore(t *testing.T) (*service, *fakeARI, *memStore) {
	f := newFakeARI(t)
	cfg := config{baseURL: f.srv.URL, user: "marcato", password: "x", app: "marcato"}
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001", "1002": "clave-de-1002"})
	tw := &testWriter{t: t}
	t.Cleanup(tw.stop)
	s := newService(slog.New(slog.NewTextHandler(tw, nil)), newARIClient(cfg), testCfg(), st)
	s.rec.retryWait = time.Millisecond
	return s, f, st
}

// testWriter lleva el log del servicio a t.Log, pero deja de hacerlo al terminar la prueba:
// los temporizadores y conexiones del servicio pueden escribir un instante después.
type testWriter struct {
	mu   sync.Mutex
	t    *testing.T
	done bool
}

func (w *testWriter) stop() { w.mu.Lock(); w.done = true; w.mu.Unlock() }

func (w *testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.done {
		w.t.Log(strings.TrimSpace(string(p)))
	}
	return len(p), nil
}

func mkEvent(typ, id, name string, args ...string) event {
	var ev event
	ev.Type, ev.Args = typ, args
	ev.Channel.ID, ev.Channel.Name = id, name
	return ev
}

func withCause(ev event, cause int) event { ev.Cause = cause; return ev }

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

// --- ayudas para el canal de eventos sin red ---

type msg struct {
	Type    string          `json:"type"`
	Seq     uint64          `json:"seq"`
	Payload json.RawMessage `json:"payload"`
}

func (m msg) agent(t *testing.T) agentView {
	t.Helper()
	var p struct {
		Agent agentView `json:"agent"`
	}
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p.Agent
}

func drain(t *testing.T, c *wsConn) []msg {
	t.Helper()
	var out []msg
	for {
		select {
		case b := <-c.out:
			var m msg
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			out = append(out, m)
		default:
			return out
		}
	}
}

func types(ms []msg) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Type)
	}
	return out
}

func sameTypes(t *testing.T, ms []msg, want ...string) {
	t.Helper()
	got := types(ms)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("eventos:\n got: %v\nwant: %v", got, want)
	}
}

// attachFake crea una sesión y le conecta una conexión de mentira.
func attachFake(t *testing.T, s *service, agentID string) (*session, *wsConn) {
	t.Helper()
	tok, _, err := s.newSession(agentID)
	if err != nil {
		t.Fatal(err)
	}
	c := newWSConn(func(websocket.StatusCode, string) {})
	sess, err := s.attach(tok, c)
	if err != nil {
		t.Fatal(err)
	}
	return sess, c
}

// loginAgent deja al agente en PAUSED con audio conectado.
func loginAgent(t *testing.T, s *service, f *fakeARI, id string) (*session, *wsConn) {
	t.Helper()
	sess, c := attachFake(t, s, id)
	if _, err := s.cmdLogin(id); err != nil {
		t.Fatal(err)
	}
	s.handleEvent(context.Background(), mkEvent("StasisStart", "ch-"+id, "PJSIP/"+id+"-00000000"))
	expect(t, f.take(),
		"POST /ari/channels/ch-"+id+"/answer?",
		"POST /ari/bridges?bridgeId=agent-"+id+"&name=agent-"+id+"&type=mixing",
		"POST /ari/bridges/agent-"+id+"/addChannel?channel=ch-"+id,
	)
	drain(t, c)
	return sess, c
}

func stateNow(s *service, id string) (agentView, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		return agentView{}, false
	}
	return a.view(), true
}

func wantState(t *testing.T, s *service, id, want string) agentView {
	t.Helper()
	v, ok := stateNow(s, id)
	if !ok {
		t.Fatalf("el agente %s no tiene sesión; esperaba %s", id, want)
	}
	if v.State != want {
		t.Fatalf("estado de %s: obtuve %s, esperaba %s", id, v.State, want)
	}
	return v
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ce *cmdError
	if !errors.As(err, &ce) || ce.code != code {
		t.Fatalf("esperaba error %q, obtuve %v", code, err)
	}
}

// --- pruebas de la máquina de estados ---

func TestFlujoCompleto(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()

	// Login: LOGGED_OUT -> PAUSED, con puente por agente.
	_, c := attachFake(t, s, "1001")
	snap := drain(t, c)
	sameTypes(t, snap, "session.snapshot")
	if v := snap[0].agent(t); v.State != stateLoggedOut {
		t.Fatalf("snapshot inicial: %+v", v)
	}
	if _, err := s.cmdLogin("1001"); err != nil {
		t.Fatal(err)
	}
	s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	f.take()
	ev := drain(t, c)
	sameTypes(t, ev, "agent.state_changed")
	if v := ev[0].agent(t); v.State != statePaused || v.Reason != "login" {
		t.Fatalf("tras login: %+v", v)
	}

	// En PAUSED no se puede marcar.
	_, err := s.cmdDial(ctx, "1001", "601")
	wantCode(t, err, "invalid_state")

	// resume -> READY; número inválido; marcar -> DIALING; doble marcación.
	if _, err := s.cmdResume("1001"); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, "1001", stateReady)
	_, err = s.cmdDial(ctx, "1001", "; rm -rf")
	wantCode(t, err, "bad_number")
	res, err := s.cmdDial(ctx, "1001", "601")
	if err != nil {
		t.Fatal(err)
	}
	callID := res.(map[string]string)["call_id"]
	reqs := f.take()
	if len(reqs) != 1 || !strings.Contains(reqs[0], "endpoint=Local%2F601%40marcato-outbound%2Fn") ||
		!strings.Contains(reqs[0], "appArgs=call%2C1001") || !strings.Contains(reqs[0], "channelId="+callID) {
		t.Fatalf("originate inesperado: %q", reqs)
	}
	wantState(t, s, "1001", stateDialing)
	_, err = s.cmdDial(ctx, "1001", "601")
	wantCode(t, err, "invalid_state")
	if len(f.take()) != 0 {
		t.Fatal("la marcación rechazada no debe tocar ARI")
	}
	drain(t, c)

	// La llamada contesta: call.answered y luego IN_CALL.
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@marcato-outbound-00000001;1", "call", "1001"))
	expect(t, f.take(), "POST /ari/bridges/agent-1001/addChannel?channel="+callID)
	ev = drain(t, c)
	sameTypes(t, ev, "call.answered", "agent.state_changed")
	wantState(t, s, "1001", stateInCall)

	// El agente cuelga: ARI recibe la orden; el fin real llega como evento.
	if _, err := s.cmdHangup(ctx, "1001"); err != nil {
		t.Fatal(err)
	}
	expect(t, f.take(), "DELETE /ari/channels/"+callID+"?")
	s.handleEvent(ctx, withCause(mkEvent("StasisEnd", callID, "Local/601@x;1"), 16))
	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 16)) // duplicado
	if got := f.take(); len(got) != 0 {
		t.Fatalf("al terminar la llamada no debe destruirse el puente: %q", got)
	}
	ev = drain(t, c)
	sameTypes(t, ev, "call.ended", "agent.state_changed")
	var ended struct {
		EndedBy  string `json:"ended_by"`
		Answered bool   `json:"answered"`
	}
	_ = json.Unmarshal(ev[0].Payload, &ended)
	if ended.EndedBy != "agent" || !ended.Answered {
		t.Fatalf("call.ended: %+v", ended)
	}
	wantState(t, s, "1001", stateWrapup)

	// En WRAPUP no se marca: hay que enviar la disposición.
	_, err = s.cmdDial(ctx, "1001", "601")
	wantCode(t, err, "invalid_state")
	_, err = s.cmdDisposition("1001", dispositionArgs{Code: "mal código"})
	wantCode(t, err, "bad_request")
	if _, err := s.cmdDisposition("1001", dispositionArgs{Code: "SALE"}); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, "1001", stateReady)

	// Se puede volver a marcar sin iniciar sesión otra vez.
	if _, err := s.cmdDial(ctx, "1001", "601"); err != nil {
		t.Fatalf("segunda llamada: %v", err)
	}
}

func TestLlamadaNoContestadaVaAWrapup(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	_, c := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	callID := res.(map[string]string)["call_id"]
	f.take()
	drain(t, c)

	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 17))
	v := wantState(t, s, "1001", stateWrapup)
	if v.SuggestedDisposition != "B" || v.LastCall == nil || v.LastCall.Answered {
		t.Fatalf("vista en WRAPUP: %+v", v)
	}
	sameTypes(t, drain(t, c), "call.ended", "agent.state_changed")
}

func TestCuelgaElCliente(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	_, c := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@x;1", "call", "1001"))
	f.take()
	drain(t, c)

	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 16))
	ev := drain(t, c)
	var ended struct {
		EndedBy string `json:"ended_by"`
	}
	_ = json.Unmarshal(ev[0].Payload, &ended)
	if ended.EndedBy != "remote" {
		t.Fatalf("debía colgar el cliente: %+v", ended)
	}
}

func TestLoginSinPermisoSeCuelga(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()

	// Sin sesión de eventos.
	s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	expect(t, f.take(), "DELETE /ari/channels/ch1?")

	// Con sesión pero sin agent.login.
	attachFake(t, s, "1001")
	s.handleEvent(ctx, mkEvent("StasisStart", "ch2", "PJSIP/1001-00000001"))
	expect(t, f.take(), "DELETE /ari/channels/ch2?")

	// Con permiso caducado.
	s.cfg.loginWindow = time.Millisecond
	_, _ = s.cmdLogin("1001")
	time.Sleep(10 * time.Millisecond)
	s.handleEvent(ctx, mkEvent("StasisStart", "ch3", "PJSIP/1001-00000002"))
	expect(t, f.take(), "DELETE /ari/channels/ch3?")

	// El permiso es del agente de la sesión, no de otro.
	s.cfg.loginWindow = time.Minute
	_, _ = s.cmdLogin("1001")
	s.handleEvent(ctx, mkEvent("StasisStart", "ch4", "PJSIP/1002-00000003"))
	expect(t, f.take(), "DELETE /ari/channels/ch4?")

	// Un canal que no es de agente.
	s.handleEvent(ctx, mkEvent("StasisStart", "x", "Local/601@x;1"))
	expect(t, f.take(), "DELETE /ari/channels/x?")
	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("ningún intento debía crear sesión de audio")
	}
}

func TestLoginDosVecesYSinConexion(t *testing.T) {
	s, f := newTestService(t)
	if _, err := s.cmdLogin("1001"); err == nil {
		t.Fatal("sin conexión de eventos no se puede pedir login")
	}
	loginAgent(t, s, f, "1001")
	_, err := s.cmdLogin("1001")
	wantCode(t, err, "already_logged_in")
}

func TestPausaYReanudar(t *testing.T) {
	s, f := newTestService(t)
	_, c := loginAgent(t, s, f, "1001")

	_, err := s.cmdPause("1001", "descanso")
	wantCode(t, err, "invalid_state") // ya está en PAUSED
	_, _ = s.cmdResume("1001")
	_, err = s.cmdPause("1001", "   ")
	wantCode(t, err, "bad_request")
	_, err = s.cmdPause("1001", strings.Repeat("x", 41))
	wantCode(t, err, "bad_request")
	drain(t, c)
	if _, err := s.cmdPause("1001", " descanso "); err != nil {
		t.Fatal(err)
	}
	v := wantState(t, s, "1001", statePaused)
	if v.Reason != "descanso" {
		t.Fatalf("motivo: %q", v.Reason)
	}
	ev := drain(t, c)
	sameTypes(t, ev, "agent.state_changed")
	_, err = s.cmdResume("9999")
	wantCode(t, err, "not_logged_in")
}

func TestDisposicionYPausa(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 19))
	v := wantState(t, s, "1001", stateWrapup)
	if v.SuggestedDisposition != "NA" {
		t.Fatalf("sugerida: %q", v.SuggestedDisposition)
	}
	_, err := s.cmdDisposition("1001", dispositionArgs{Code: "NA", Next: "después"})
	wantCode(t, err, "bad_request")
	if _, err := s.cmdDisposition("1001", dispositionArgs{Code: "NA", Next: "pause", PauseReason: "baño"}); err != nil {
		t.Fatal(err)
	}
	v = wantState(t, s, "1001", statePaused)
	if v.Reason != "baño" || v.SuggestedDisposition != "" || v.LastCall != nil {
		t.Fatalf("tras la disposición: %+v", v)
	}
}

func TestLogoutPideConfirmacionEnLlamada(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	_, c := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	drain(t, c)

	// READY: sin confirmación.
	if _, err := s.cmdLogout("1001", false); err != nil {
		t.Fatal(err)
	}
	expect(t, f.take(), "DELETE /ari/channels/ch-1001?", "DELETE /ari/bridges/agent-1001?")
	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("debía quedar fuera")
	}
	ev := drain(t, c)
	sameTypes(t, ev, "agent.state_changed")
	if v := ev[0].agent(t); v.State != stateLoggedOut || v.Reason != "logout" {
		t.Fatalf("tras logout: %+v", v)
	}
	// El StasisEnd que llega después no hace nada.
	s.handleEvent(ctx, mkEvent("StasisEnd", "ch-1001", "PJSIP/1001-00000000"))
	if got := f.take(); len(got) != 0 {
		t.Fatalf("StasisEnd tardío no debe tocar ARI: %q", got)
	}

	// IN_CALL: exige confirmación.
	loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@x;1", "call", "1001"))
	f.take()
	_, err := s.cmdLogout("1001", false)
	wantCode(t, err, "confirm_required")
	wantState(t, s, "1001", stateInCall)
	if len(f.take()) != 0 {
		t.Fatal("sin confirmar no debe tocar ARI")
	}
	if _, err := s.cmdLogout("1001", true); err != nil {
		t.Fatal(err)
	}
	expect(t, f.take(), "DELETE /ari/channels/"+callID+"?", "DELETE /ari/channels/ch-1001?", "DELETE /ari/bridges/agent-1001?")
}

func TestLogoutSinSesionEsIdempotente(t *testing.T) {
	s, f := newTestService(t)
	attachFake(t, s, "1001")
	if _, err := s.cmdLogout("1001", false); err != nil {
		t.Fatal(err)
	}
	if len(f.take()) != 0 {
		t.Fatal("no debía llamar a ARI")
	}
}

func TestAudioPerdidoCierraSesion(t *testing.T) {
	s, f := newTestService(t)
	_, c := loginAgent(t, s, f, "1001")
	s.handleEvent(context.Background(), mkEvent("StasisEnd", "ch-1001", "PJSIP/1001-00000000"))
	expect(t, f.take(), "DELETE /ari/bridges/agent-1001?")
	ev := drain(t, c)
	if v := ev[len(ev)-1].agent(t); v.State != stateLoggedOut || v.Reason != "audio_lost" {
		t.Fatalf("tras perder el audio: %+v", v)
	}
}

func TestLlamadaIntrusaSeCuelga(t *testing.T) {
	s, f := newTestService(t)
	loginAgent(t, s, f, "1001")
	s.handleEvent(context.Background(), mkEvent("StasisStart", "intruso", "Local/x;1", "call", "1001"))
	expect(t, f.take(), "DELETE /ari/channels/intruso?")
}

func TestOriginateFallidoVuelveAReady(t *testing.T) {
	s, f := newTestService(t)
	loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	f.mu.Lock()
	f.status = http.StatusBadRequest
	f.mu.Unlock()
	_, err := s.cmdDial(context.Background(), "1001", "601")
	if err == nil {
		t.Fatal("esperaba error")
	}
	if c, _ := errorCode(err); c != "ari_error" {
		t.Fatalf("código: %s", c)
	}
	wantState(t, s, "1001", stateReady)
}

// --- desconexión, gracia y registro de estados ---

func TestDesconexionReconexionDentroDeLaGracia(t *testing.T) {
	s, f := newTestService(t)
	sess, c := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	drain(t, c)

	s.detach(sess, c)
	v := wantState(t, s, "1001", stateDisconnected)
	if v.PrevState != stateReady {
		t.Fatalf("prev_state: %q", v.PrevState)
	}

	// Mientras está desconectado la llamada puede terminar: el estado lógico avanza.
	// (aquí no hay llamada; se comprueba la reconexión)
	c2 := newWSConn(func(websocket.StatusCode, string) {})
	if _, err := s.attach(sess.token, c2); err != nil {
		t.Fatal(err)
	}
	ev := drain(t, c2)
	sameTypes(t, ev, "session.snapshot")
	if v := ev[0].agent(t); v.State != stateReady {
		t.Fatalf("snapshot tras reconectar: %+v", v)
	}
	time.Sleep(200 * time.Millisecond) // el temporizador de gracia no debe cerrar nada
	wantState(t, s, "1001", stateReady)
	if got := f.take(); len(got) != 0 {
		t.Fatalf("no debía tocar ARI: %q", got)
	}
}

func TestGraciaAgotadaCuelgaLaLlamada(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	sess, c := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@x;1", "call", "1001"))
	f.take()

	s.detach(sess, c)
	wantState(t, s, "1001", stateDisconnected)
	time.Sleep(250 * time.Millisecond)
	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("tras la gracia el agente debía salir")
	}
	got := f.take()
	expect(t, got, "DELETE /ari/channels/"+callID+"?", "DELETE /ari/channels/ch-1001?", "DELETE /ari/bridges/agent-1001?")
}

func TestLlamadaTerminaMientrasDesconectado(t *testing.T) {
	s, f := newTestService(t)
	ctx := context.Background()
	sess, c := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@x;1", "call", "1001"))
	f.take()
	s.detach(sess, c)

	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 16))
	v := wantState(t, s, "1001", stateDisconnected)
	if v.PrevState != stateWrapup {
		t.Fatalf("el estado lógico debía avanzar a WRAPUP: %+v", v)
	}
	c2 := newWSConn(func(websocket.StatusCode, string) {})
	if _, err := s.attach(sess.token, c2); err != nil {
		t.Fatal(err)
	}
	snap := drain(t, c2)[0].agent(t)
	if snap.State != stateWrapup || snap.LastCall == nil || snap.LastCall.EndedBy != "remote" {
		t.Fatalf("el snapshot debe llevar el resumen de la llamada: %+v", snap)
	}
}

func TestRegistroDeEstadosConDuraciones(t *testing.T) {
	s, f := newTestService(t)
	var mu sync.Mutex
	var log []stateLogEntry
	s.onStateLog = func(e stateLogEntry) { mu.Lock(); log = append(log, e); mu.Unlock() }

	sess, c := loginAgent(t, s, f, "1001") // PAUSED
	time.Sleep(15 * time.Millisecond)
	_, _ = s.cmdResume("1001") // READY
	time.Sleep(15 * time.Millisecond)
	s.detach(sess, c) // DISCONNECTED
	time.Sleep(15 * time.Millisecond)
	if _, err := s.attach(sess.token, newWSConn(func(websocket.StatusCode, string) {})); err != nil { // READY
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	_, _ = s.cmdLogout("1001", false) // cierra READY

	mu.Lock()
	defer mu.Unlock()
	var got []string
	for _, e := range log {
		got = append(got, e.State)
		if e.Duration < 10*time.Millisecond {
			t.Errorf("duración de %s demasiado corta: %v", e.State, e.Duration)
		}
		if e.Agent != "1001" || !e.End.After(e.Start) {
			t.Errorf("entrada incorrecta: %+v", e)
		}
	}
	if want := "PAUSED,READY,DISCONNECTED,READY"; strings.Join(got, ",") != want {
		t.Fatalf("secuencia: %v, esperaba %s", got, want)
	}
	if log[0].Reason != "login" || log[2].Reason != "connection_lost" {
		t.Fatalf("motivos: %+v", log)
	}
}

// --- idempotencia, credenciales y utilidades ---

func TestComandoRepetidoNoSeEjecutaDosVeces(t *testing.T) {
	s, f := newTestService(t)
	sess, _ := loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")

	env := envelope{ID: "c-1", Type: "agent.pause", Payload: json.RawMessage(`{"reason":"descanso"}`)}
	a1 := s.dispatch(sess, env)
	if !a1.OK {
		t.Fatalf("primera: %+v", a1)
	}
	// Sin idempotencia la repetición daría invalid_state (ya está en PAUSED).
	a2 := s.dispatch(sess, env)
	if !a2.OK || a2.Ref != "c-1" {
		t.Fatalf("la repetición debía devolver la misma confirmación: %+v", a2)
	}
	// Un id nuevo sí se ejecuta (y falla porque ya está en PAUSED).
	env.ID = "c-2"
	if a3 := s.dispatch(sess, env); a3.OK || a3.Error.Code != "invalid_state" {
		t.Fatalf("tercera: %+v", a3)
	}
	// Sin id no se ejecuta nada.
	if a4 := s.dispatch(sess, envelope{Type: "agent.resume"}); a4.OK || a4.Error.Code != "bad_request" {
		t.Fatalf("sin id: %+v", a4)
	}
	if a5 := s.dispatch(sess, envelope{ID: "c-5", Type: "agent.volar"}); a5.OK || a5.Error.Code != "unknown_type" {
		t.Fatalf("tipo desconocido: %+v", a5)
	}
	wantState(t, s, "1001", statePaused)
}

func TestCacheDeConfirmacionesAcotada(t *testing.T) {
	s, _ := newTestService(t)
	sess, _ := attachFake(t, s, "1001")
	for i := 0; i < maxAckCache+20; i++ {
		s.dispatch(sess, envelope{ID: "c-" + string(rune('A'+i%26)) + strings.Repeat("x", i), Type: "agent.resume"})
	}
	s.mu.Lock()
	n := len(sess.acks)
	s.mu.Unlock()
	if n > maxAckCache {
		t.Fatalf("caché sin límite: %d", n)
	}
}

func TestSesionNuevaReemplazaALaAnterior(t *testing.T) {
	s, f := newTestService(t)
	sess, c := loginAgent(t, s, f, "1001")
	closed := make(chan struct{}, 1)
	s.mu.Lock()
	sess.conn.closeFn = func(websocket.StatusCode, string) { closed <- struct{}{} }
	s.mu.Unlock()
	_ = c

	tok2, _, err := s.newSession("1001")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("la conexión anterior debía cortarse")
	}
	if _, err := s.attach(sess.token, newWSConn(func(websocket.StatusCode, string) {})); err == nil {
		t.Fatal("el token anterior debía quedar revocado")
	}
	// El agente sigue con audio, pero DISCONNECTED hasta que conecte la sesión nueva.
	wantState(t, s, "1001", stateDisconnected)
	if _, err := s.attach(tok2, newWSConn(func(websocket.StatusCode, string) {})); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, "1001", statePaused)
}

func TestSesionCaducadaSeRetira(t *testing.T) {
	s, _ := newTestService(t)
	s.cfg.sessionTTL = time.Millisecond
	tok, _, _ := s.newSession("1001")
	time.Sleep(10 * time.Millisecond)
	if _, err := s.attach(tok, newWSConn(func(websocket.StatusCode, string) {})); err == nil {
		t.Fatal("token caducado debía rechazarse")
	}
	s.sweep()
	s.mu.Lock()
	n := len(s.sessions) + len(s.byAgent)
	s.mu.Unlock()
	if n != 0 {
		t.Fatalf("sesiones sin retirar: %d", n)
	}
}

func TestColaLentaCortaLaConexion(t *testing.T) {
	killed := make(chan struct{}, 1)
	c := newWSConn(func(websocket.StatusCode, string) { killed <- struct{}{} })
	for i := 0; i < cap(c.out)+1; i++ {
		c.enqueue([]byte("{}"))
	}
	select {
	case <-killed:
	case <-time.After(time.Second):
		t.Fatal("una cola llena debía cortar la conexión")
	}
}

func TestResetAgentesAvisaAlCliente(t *testing.T) {
	s, f := newTestService(t)
	_, c := loginAgent(t, s, f, "1001")
	s.resetAgents("ari_reconnected")
	if _, ok := stateNow(s, "1001"); ok {
		t.Fatal("debía quedar vacío")
	}
	ev := drain(t, c)
	if v := ev[0].agent(t); v.State != stateLoggedOut || v.Reason != "ari_reconnected" {
		t.Fatalf("aviso: %+v", v)
	}
}

func TestCredenciales(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	ok, err := s.checkPassword(ctx, "1001", "clave-de-1001")
	if err != nil || !ok {
		t.Fatalf("clave correcta rechazada: ok=%v err=%v", ok, err)
	}
	for _, c := range [][2]string{{"1001", "otra"}, {"1001", ""}, {"9999", "clave-de-1001"}, {"", ""}, {"1001", strings.Repeat("x", maxPasswordLen+1)}, {"1001'; --", "x"}} {
		if ok, err := s.checkPassword(ctx, c[0], c[1]); ok || err != nil {
			t.Fatalf("%q: ok=%v err=%v (debía rechazarse sin error)", c, ok, err)
		}
	}
}

func TestCredencialesUsuarioInactivoYErrorDeBase(t *testing.T) {
	s, _, st := newTestServiceWithStore(t)
	ctx := context.Background()
	if err := st.SetActive(ctx, "1001", false); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.checkPassword(ctx, "1001", "clave-de-1001"); ok || err != nil {
		t.Fatalf("usuario inactivo: ok=%v err=%v", ok, err)
	}
	st.credErr = errors.New("base caída")
	if ok, err := s.checkPassword(ctx, "1002", "clave-de-1002"); ok || err == nil {
		t.Fatalf("con la base caída debía devolver error, no un rechazo de clave: ok=%v err=%v", ok, err)
	}
}

func TestLimiteDeIntentos(t *testing.T) {
	s, _ := newTestService(t)
	for i := 0; i < maxFails; i++ {
		if !s.loginAllowed("10.0.0.1") {
			t.Fatal("aún debía permitirse")
		}
		s.loginFailed("10.0.0.1")
	}
	if s.loginAllowed("10.0.0.1") {
		t.Fatal("debía bloquearse tras los fallos")
	}
	if !s.loginAllowed("10.0.0.2") {
		t.Fatal("otro origen no debe verse afectado")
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

func TestMascaraDeNumero(t *testing.T) {
	if maskNumber("+573001234567") != "***567" || maskNumber("12") != "***" {
		t.Fatal("máscara incorrecta")
	}
}
