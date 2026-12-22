package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type wsEnv struct {
	s    *service
	f    *fakeARI
	http *httptest.Server
}

func newWSEnv(t *testing.T) *wsEnv {
	s, f := newTestService(t)
	s.cfg.testPage = true // este entorno también cubre la página /test
	srv := httptest.NewServer(newAPI(s))
	t.Cleanup(srv.Close)
	return &wsEnv{s: s, f: f, http: srv}
}

func (e *wsEnv) token(t *testing.T, agent, pw string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"agent": agent, "password": pw})
	r, err := http.Post(e.http.URL+"/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("POST /sessions: %d", r.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&out)
	return out.Token
}

func (e *wsEnv) dial(t *testing.T) (*websocket.Conn, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.http.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c, ctx
}

func hello(t *testing.T, c *websocket.Conn, ctx context.Context, token string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"type": "session.hello", "payload": map[string]string{"token": token}})
	if err := c.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

type wsMsg struct {
	Type    string          `json:"type"`
	Seq     uint64          `json:"seq"`
	Ref     string          `json:"ref"`
	OK      bool            `json:"ok"`
	Payload json.RawMessage `json:"payload"`
	Error   *errBody        `json:"error"`
}

func (m wsMsg) state(t *testing.T) string {
	t.Helper()
	var p struct {
		Agent agentView `json:"agent"`
	}
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p.Agent.State
}

func read(t *testing.T, c *websocket.Conn, ctx context.Context) wsMsg {
	t.Helper()
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, data, err := c.Read(rctx)
	if err != nil {
		t.Fatalf("lectura: %v", err)
	}
	var m wsMsg
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func cmd(t *testing.T, c *websocket.Conn, ctx context.Context, id, typ string, payload any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"id": id, "type": typ, "payload": payload})
	if err := c.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

func TestWSFlujoDeSesionYEstados(t *testing.T) {
	e := newWSEnv(t)
	tok := e.token(t, "1001", "clave-de-1001")
	c, ctx := e.dial(t)
	hello(t, c, ctx, tok)

	snap := read(t, c, ctx)
	if snap.Type != "session.snapshot" || snap.state(t) != stateLoggedOut {
		t.Fatalf("snapshot: %+v", snap)
	}

	cmd(t, c, ctx, "c-1", "agent.login", nil)
	ack := read(t, c, ctx)
	if ack.Type != "ack" || ack.Ref != "c-1" || !ack.OK || !strings.Contains(string(ack.Payload), `"700"`) {
		t.Fatalf("ack del login: %+v %s", ack, ack.Payload)
	}

	// El agente llama a la 700 (aquí lo simulamos con el evento de Asterisk).
	e.s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	ev := read(t, c, ctx)
	if ev.Type != "agent.state_changed" || ev.state(t) != statePaused || ev.Seq <= snap.Seq {
		t.Fatalf("evento tras login: %+v", ev)
	}

	cmd(t, c, ctx, "c-2", "agent.resume", nil)
	got := []wsMsg{read(t, c, ctx), read(t, c, ctx)}
	var sawAck, sawState bool
	for _, m := range got {
		if m.Type == "ack" && m.Ref == "c-2" && m.OK {
			sawAck = true
		}
		if m.Type == "agent.state_changed" && m.state(t) == stateReady {
			sawState = true
		}
	}
	if !sawAck || !sawState {
		t.Fatalf("resume: %+v", got)
	}

	// Reenvío con el mismo id: misma confirmación, sin ejecutar otra vez.
	cmd(t, c, ctx, "c-2", "agent.resume", nil)
	if r := read(t, c, ctx); r.Type != "ack" || !r.OK || r.Ref != "c-2" {
		t.Fatalf("reenvío: %+v", r)
	}

	// Un error de verdad llega como ack con código.
	cmd(t, c, ctx, "c-3", "agent.disposition", map[string]string{"code": "SALE"})
	if r := read(t, c, ctx); r.OK || r.Error == nil || r.Error.Code != "invalid_state" {
		t.Fatalf("disposición fuera de WRAPUP: %+v", r)
	}
}

func TestWSHelloInvalido(t *testing.T) {
	e := newWSEnv(t)
	c, ctx := e.dial(t)
	hello(t, c, ctx, "token-falso")
	m := read(t, c, ctx)
	if m.Type != "error" {
		t.Fatalf("esperaba error: %+v", m)
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, _, err := c.Read(rctx)
	if websocket.CloseStatus(err) != closeExpired {
		t.Fatalf("debía cerrar con %d: %v", closeExpired, err)
	}
}

func TestWSSinHelloSeCierra(t *testing.T) {
	e := newWSEnv(t)
	c, ctx := e.dial(t)
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"id":"x","type":"agent.login"}`)); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, _, err := c.Read(rctx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("debía cerrar por política: %v", err)
	}
}

func TestWSReconexionRecibeEstadoCompleto(t *testing.T) {
	e := newWSEnv(t)
	tok := e.token(t, "1001", "clave-de-1001")
	c, ctx := e.dial(t)
	hello(t, c, ctx, tok)
	read(t, c, ctx) // snapshot
	cmd(t, c, ctx, "c-1", "agent.login", nil)
	read(t, c, ctx)
	e.s.handleEvent(ctx, mkEvent("StasisStart", "ch1", "PJSIP/1001-00000000"))
	read(t, c, ctx) // PAUSED
	e.f.take()

	// Se cae la conexión: el agente pasa a DISCONNECTED pero conserva su audio.
	c.CloseNow()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if v, ok := stateNow(e.s, "1001"); ok && v.State == stateDisconnected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("el agente debía quedar DISCONNECTED")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Vuelve con el mismo token antes de que acabe la gracia (80 ms en las pruebas).
	c2, ctx2 := e.dial(t)
	hello(t, c2, ctx2, tok)
	snap := read(t, c2, ctx2)
	if snap.Type != "session.snapshot" || snap.state(t) != statePaused {
		t.Fatalf("snapshot tras reconectar: %+v", snap)
	}
	// El cliente sigue leyendo (así contesta a los latidos) mientras vence el plazo de gracia.
	go func() {
		for {
			if _, _, err := c2.Read(ctx2); err != nil {
				return
			}
		}
	}()
	time.Sleep(250 * time.Millisecond)
	if _, ok := stateNow(e.s, "1001"); !ok {
		t.Fatal("la reconexión debía cancelar el cierre por gracia")
	}
}

func TestWSLatidoDetectaCliente(t *testing.T) {
	e := newWSEnv(t)
	tok := e.token(t, "1001", "clave-de-1001")
	c, ctx := e.dial(t)
	hello(t, c, ctx, tok)
	_ = ctx
	// El cliente no vuelve a leer: no contesta a los pings (los pongs los genera la lectura).
	deadline := time.Now().Add(3 * time.Second)
	for {
		e.s.mu.Lock()
		down := e.s.byAgent["1001"] != nil && e.s.byAgent["1001"].conn == nil
		e.s.mu.Unlock()
		if down {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("el servidor debía detectar al cliente mudo")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWSSegundaConexionReemplazaALaPrimera(t *testing.T) {
	e := newWSEnv(t)
	tok := e.token(t, "1001", "clave-de-1001")
	c1, ctx1 := e.dial(t)
	hello(t, c1, ctx1, tok)
	read(t, c1, ctx1)
	c2, ctx2 := e.dial(t)
	hello(t, c2, ctx2, tok)
	if m := read(t, c2, ctx2); m.Type != "session.snapshot" {
		t.Fatalf("la segunda conexión debía recibir snapshot: %+v", m)
	}
	rctx, cancel := context.WithTimeout(ctx1, 2*time.Second)
	defer cancel()
	_, _, err := c1.Read(rctx)
	if websocket.CloseStatus(err) != closeReplaced {
		t.Fatalf("la primera debía cerrarse con %d: %v", closeReplaced, err)
	}
}

func TestHTTPSesionesYPaginas(t *testing.T) {
	e := newWSEnv(t)
	post := func(body string) int {
		r, err := http.Post(e.http.URL+"/sessions", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if c := post(`no es json`); c != http.StatusBadRequest {
		t.Fatalf("cuerpo roto: %d", c)
	}
	for i := 0; i < freePairFails; i++ {
		if c := post(`{"agent":"1001","password":"mala"}`); c != http.StatusUnauthorized {
			t.Fatalf("clave mala %d: %d", i, c)
		}
	}
	// Superado el límite se bloquea, incluso con la clave correcta.
	if c := post(`{"agent":"1001","password":"clave-de-1001"}`); c != http.StatusTooManyRequests {
		t.Fatalf("debía bloquear: %d", c)
	}

	for path, want := range map[string]string{"/healthz": `"ok"`, "/test": "Marcato"} {
		r, err := http.Get(e.http.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		r.Body.Close()
		if r.StatusCode != 200 || !strings.Contains(buf.String(), want) {
			t.Fatalf("%s: %d %.60s", path, r.StatusCode, buf.String())
		}
	}
	// La API antigua sin autenticación ya no existe.
	if r, err := http.Get(e.http.URL + "/agents"); err == nil {
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("/agents debía haber desaparecido: %d", r.StatusCode)
		}
	}
}
