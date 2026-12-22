package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestHashDeContrasena(t *testing.T) {
	h, err := hashPassword("clave-larga-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$") || strings.Contains(h, "clave-larga-1") {
		t.Fatalf("formato inesperado: %q", h)
	}
	if !verifyPassword(h, "clave-larga-1") {
		t.Fatal("la clave correcta no valida")
	}
	for _, bad := range []string{"", "clave-larga-2", "Clave-larga-1", "clave-larga-1 "} {
		if verifyPassword(h, bad) {
			t.Fatalf("%q no debía validar", bad)
		}
	}
	h2, _ := hashPassword("clave-larga-1")
	if h == h2 {
		t.Fatal("la sal debe ser distinta en cada hash")
	}
}

func TestHashConIteracionesDistintasSigueValidando(t *testing.T) {
	old := pbkdf2Iterations
	defer func() { pbkdf2Iterations = old }()
	pbkdf2Iterations = 500
	h, _ := hashPassword("clave-larga-1")
	pbkdf2Iterations = 2000 // se subió el costo después: el hash viejo sigue siendo válido
	if !verifyPassword(h, "clave-larga-1") {
		t.Fatal("un hash con otras iteraciones debe seguir validando")
	}
}

func TestHashDañadoNuncaValida(t *testing.T) {
	good, _ := hashPassword("clave-larga-1")
	parts := strings.Split(good, "$")
	for name, bad := range map[string]string{
		"vacío":          "",
		"texto plano":    "clave-larga-1",
		"esquema":        "md5$1$" + parts[2] + "$" + parts[3],
		"iteraciones 0":  "pbkdf2-sha256$0$" + parts[2] + "$" + parts[3],
		"iter enormes":   "pbkdf2-sha256$999999999$" + parts[2] + "$" + parts[3],
		"iter no número": "pbkdf2-sha256$x$" + parts[2] + "$" + parts[3],
		"sal ilegible":   "pbkdf2-sha256$1000$***$" + parts[3],
		"clave corta":    "pbkdf2-sha256$1000$" + parts[2] + "$AAAA",
		"faltan campos":  "pbkdf2-sha256$1000$" + parts[2],
	} {
		if verifyPassword(bad, "clave-larga-1") {
			t.Errorf("%s: no debía validar", name)
		}
	}
}

func TestValidarContrasena(t *testing.T) {
	if validatePassword("corta") == nil || validatePassword(strings.Repeat("x", maxPasswordLen+1)) == nil {
		t.Fatal("longitudes fuera de rango deben fallar")
	}
	if validatePassword("clave-larga-1") != nil || validatePassword(strings.Repeat("x", maxPasswordLen)) != nil {
		t.Fatal("longitudes válidas rechazadas")
	}
}

func TestUUID(t *testing.T) {
	a, b := newUUID(), newUUID()
	if a == b || len(a) != 36 || a[14] != '4' {
		t.Fatalf("uuid inesperado: %q %q", a, b)
	}
}

// --- recorder ---

func testRecorder(t *testing.T, st Store) *recorder {
	t.Helper()
	r := newRecorder(slog.New(slog.NewTextHandler(io.Discard, nil)), st)
	r.retryWait = time.Millisecond
	t.Cleanup(func() { _ = r.close(context.Background()) })
	return r
}

func TestRecorderGuardaEnOrden(t *testing.T) {
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001"})
	r := testRecorder(t, st)
	now := time.Now().UTC()
	r.openSession(sessionRec{ID: "s1", Username: "1001", Start: now})
	for i := 0; i < 50; i++ {
		r.stateLog(stateLogEntry{SessionID: "s1", Agent: "1001", State: stateReady, Start: now, End: now, Duration: time.Duration(i) * time.Millisecond})
	}
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	states, _, _ := st.snapshot()
	if len(states) != 50 {
		t.Fatalf("se guardaron %d de 50", len(states))
	}
	for i, e := range states {
		if e.Duration != time.Duration(i)*time.Millisecond {
			t.Fatalf("fuera de orden en %d: %v", i, e.Duration)
		}
	}
}

func TestRecorderReintentaYTerminaGuardando(t *testing.T) {
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001"})
	st.failNext = 2
	r := testRecorder(t, st)
	r.openSession(sessionRec{ID: "s1", Username: "1001", Start: time.Now()})
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions["s1"] == nil || st.calls != 3 {
		t.Fatalf("sesión guardada=%v, intentos=%d (esperaba 3)", st.sessions["s1"] != nil, st.calls)
	}
}

func TestRecorderNoReintentaErroresPermanentes(t *testing.T) {
	st := newMemStore(t, nil)
	r := testRecorder(t, st)
	r.openSession(sessionRec{ID: "s1", Username: "nadie", Start: time.Now()})
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.calls != 1 {
		t.Fatalf("un error permanente se intentó %d veces", st.calls)
	}
}

func TestRecorderUnFalloNoBloqueaLosSiguientes(t *testing.T) {
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001"})
	st.failNext = recMaxAttempts // agota los reintentos del primer registro
	r := testRecorder(t, st)
	r.openSession(sessionRec{ID: "perdida", Username: "1001", Start: time.Now()})
	r.openSession(sessionRec{ID: "buena", Username: "1001", Start: time.Now()})
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions["perdida"] != nil || st.sessions["buena"] == nil {
		t.Fatalf("perdida=%v buena=%v", st.sessions["perdida"] != nil, st.sessions["buena"] != nil)
	}
}

func TestRecorderReabreLaSesionCuyaAperturaFallo(t *testing.T) {
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001"})
	st.failNext = recMaxAttempts // la apertura agota sus reintentos: la base "estaba caída"
	r := testRecorder(t, st)
	now := time.Now().UTC()
	r.openSession(sessionRec{ID: "s1", Username: "1001", Origin: "10.0.0.5", Start: now})
	// La base ya volvió cuando llegan los registros siguientes de esa sesión.
	r.stateLog(stateLogEntry{SessionID: "s1", Agent: "1001", State: statePaused, Reason: "login", Start: now, End: now, Duration: time.Second})
	r.disposition(dispositionRec{SessionID: "s1", Username: "1001", Code: "SALE", Next: "ready", At: now})
	r.closeSession("s1", now, "logout")
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	sess := st.sessions["s1"]
	st.mu.Unlock()
	if sess == nil || sess.Origin != "10.0.0.5" {
		t.Fatalf("la sesión no se reabrió con sus datos originales: %+v", sess)
	}
	states, disps, closed := st.snapshot()
	if len(states) != 1 || len(disps) != 1 || closed["s1"] != "logout" {
		t.Fatalf("estados=%d disposiciones=%d cierre=%q", len(states), len(disps), closed["s1"])
	}
}

func TestRecorderSigueReintentandoMientrasLaBaseNoVuelve(t *testing.T) {
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001"})
	st.failNext = 2*recMaxAttempts + 1 // la apertura y el primer estado fallan del todo
	r := testRecorder(t, st)
	now := time.Now().UTC()
	r.openSession(sessionRec{ID: "s1", Username: "1001", Start: now})
	for i := 0; i < 3; i++ {
		r.stateLog(stateLogEntry{SessionID: "s1", Agent: "1001", State: stateReady, Start: now, End: now, Duration: time.Duration(i) * time.Millisecond})
	}
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	states, _, _ := st.snapshot()
	if len(states) != 2 { // el primero se perdió con la base caída; los dos siguientes sí se guardan
		t.Fatalf("estados guardados: %d (esperaba 2)", len(states))
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions["s1"] == nil {
		t.Fatal("la sesión debía haberse reabierto")
	}
}

func TestRecorderNoReabreSesionesRechazadasParaSiempre(t *testing.T) {
	st := newMemStore(t, nil) // el usuario no existe: la base rechaza la sesión de forma permanente
	r := testRecorder(t, st)
	now := time.Now().UTC()
	r.openSession(sessionRec{ID: "s1", Username: "nadie", Start: now})
	r.stateLog(stateLogEntry{SessionID: "s1", Agent: "nadie", State: stateReady, Start: now, End: now})
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(r.pending) != 0 {
		t.Fatalf("no debía quedar nada pendiente: %v", r.pending)
	}
	if st.calls != 2 { // un intento de abrir y un intento del estado; sin reintentos ni reaperturas
		t.Fatalf("intentos: %d (esperaba 2)", st.calls)
	}
}

func TestRecorderColaLlenaDescartaYAvisa(t *testing.T) {
	st := newMemStore(t, nil)
	r := &recorder{st: st, log: slog.New(slog.NewTextHandler(io.Discard, nil)), q: make(chan recOp, 2), done: make(chan struct{}), pending: map[string]sessionRec{}}
	// Sin goroutine lectora: la cola se llena y el tercer registro se descarta sin bloquear.
	for i := 0; i < 3; i++ {
		r.enqueue(recOp{what: "x", run: func(context.Context, Store) error { return nil }})
	}
	if r.dropped.Load() != 1 {
		t.Fatalf("descartados: %d, esperaba 1", r.dropped.Load())
	}
}

func TestRecorderCierraVaciandoLaCola(t *testing.T) {
	st := newMemStore(t, map[string]string{"1001": "clave-de-1001"})
	r := newRecorder(slog.New(slog.NewTextHandler(io.Discard, nil)), st)
	now := time.Now()
	r.openSession(sessionRec{ID: "s1", Username: "1001", Start: now})
	r.closeSession("s1", now, "service_stop")
	if err := r.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.openSession(sessionRec{ID: "tarde", Username: "1001", Start: now}) // tras cerrar: se ignora, sin pánico
	_, _, closed := st.snapshot()
	if closed["s1"] != "service_stop" {
		t.Fatalf("no se vació la cola: %v", closed)
	}
}

// --- el servicio guarda su historial ---

func flushRec(t *testing.T, s *service) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.rec.flush(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestServicioGuardaSesionEstadosYDisposicion(t *testing.T) {
	s, f, st := newTestServiceWithStore(t)
	ctx := context.Background()

	// Sesión autenticada desde una dirección concreta, luego login de audio.
	tok, _, err := s.newSessionFrom("1001", "10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	c := newWSConn(func(websocket.StatusCode, string) {})
	if _, err := s.attach(tok, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.cmdLogin("1001"); err != nil {
		t.Fatal(err)
	}
	s.handleEvent(ctx, mkEvent("StasisStart", "ch-1001", "PJSIP/1001-00000000"))
	f.take()
	_, _ = s.cmdResume("1001")
	res, err := s.cmdDial(ctx, "1001", "601")
	if err != nil {
		t.Fatal(err)
	}
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 17))
	v := wantState(t, s, "1001", stateWrapup)
	if _, err := s.cmdDisposition("1001", dispositionArgs{Code: "B", Note: "ocupado", Next: "pause", PauseReason: "baño"}); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, "1001", statePaused)
	if _, err := s.cmdLogout("1001", false); err != nil {
		t.Fatal(err)
	}
	flushRec(t, s)

	st.mu.Lock()
	if len(st.sessions) != 1 {
		st.mu.Unlock()
		t.Fatalf("sesiones guardadas: %d", len(st.sessions))
	}
	var sid string
	for id, r := range st.sessions {
		sid = id
		if r.Username != "1001" || r.Origin != "10.0.0.5" {
			t.Errorf("sesión: %+v", r)
		}
	}
	st.mu.Unlock()

	states, disps, closed := st.snapshot()
	var seq []string
	for _, e := range states {
		if e.SessionID != sid || e.Agent != "1001" {
			t.Errorf("fila de estado con sesión o agente equivocado: %+v", e)
		}
		seq = append(seq, e.State)
	}
	if got := strings.Join(seq, ","); got != "PAUSED,READY,DIALING,WRAPUP,PAUSED" {
		t.Fatalf("estados guardados: %s", got)
	}
	if states[0].Reason != "login" || states[4].Reason != "baño" {
		t.Errorf("motivos: %q y %q", states[0].Reason, states[4].Reason)
	}
	if closed[sid] != "logout" {
		t.Errorf("cierre de sesión: %q", closed[sid])
	}
	if len(disps) != 1 {
		t.Fatalf("disposiciones: %d", len(disps))
	}
	d := disps[0]
	if d.SessionID != sid || d.Username != "1001" || d.Code != "B" || d.Note != "ocupado" || d.Next != "pause" ||
		d.PauseReason != "baño" || d.Suggested != v.SuggestedDisposition || !d.HasCall || d.Cause != 17 || d.Answered {
		t.Fatalf("disposición: %+v (sugerida %q)", d, v.SuggestedDisposition)
	}
}

func TestDisposicionConNextReadyNoGuardaMotivoDePausa(t *testing.T) {
	s, f, st := newTestServiceWithStore(t)
	ctx := context.Background()
	loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	res, _ := s.cmdDial(ctx, "1001", "601")
	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", res.(map[string]string)["call_id"], "Local/601@x;1"), 19))
	if _, err := s.cmdDisposition("1001", dispositionArgs{Code: "NA"}); err != nil {
		t.Fatal(err)
	}
	flushRec(t, s)
	_, disps, _ := st.snapshot()
	if len(disps) != 1 || disps[0].Next != "ready" || disps[0].PauseReason != "" {
		t.Fatalf("disposición: %+v", disps)
	}
}

func TestResetYGraciaAgotadaCierranLaSesionEnElHistorial(t *testing.T) {
	s, f, st := newTestServiceWithStore(t)
	loginAgent(t, s, f, "1001")
	s.resetAgents("service_stop")
	flushRec(t, s)
	_, _, closed := st.snapshot()
	if len(closed) != 1 {
		t.Fatalf("sesiones cerradas: %v", closed)
	}
	for _, why := range closed {
		if why != "service_stop" {
			t.Fatalf("motivo: %q", why)
		}
	}
}

func TestLaBaseCaidaNoDetieneLasLlamadas(t *testing.T) {
	s, f, st := newTestServiceWithStore(t)
	ctx := context.Background()
	st.mu.Lock()
	st.failNext = 1000 // todas las escrituras fallan
	st.mu.Unlock()
	loginAgent(t, s, f, "1001")
	_, _ = s.cmdResume("1001")
	if _, err := s.cmdDial(ctx, "1001", "601"); err != nil {
		t.Fatalf("marcar con la base caída: %v", err)
	}
	wantState(t, s, "1001", stateDialing)
}

// --- API HTTP ---

func postSession(t *testing.T, url, agent, pw string) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"agent": agent, "password": pw})
	resp, err := http.Post(url+"/sessions", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestSesionesHTTPConHashYBaseCaida(t *testing.T) {
	s, _, st := newTestServiceWithStore(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()

	if code, out := postSession(t, srv.URL, "1001", "clave-de-1001"); code != http.StatusCreated || out["token"] == "" {
		t.Fatalf("clave correcta: %d %v", code, out)
	}
	if code, _ := postSession(t, srv.URL, "1001", "incorrecta"); code != http.StatusUnauthorized {
		t.Fatalf("clave incorrecta: %d", code)
	}
	if code, _ := postSession(t, srv.URL, "9999", "clave-de-1001"); code != http.StatusUnauthorized {
		t.Fatalf("usuario inexistente: %d", code)
	}

	// Con la base caída no es un 401: el agente no debe pensar que su clave está mal ni quedar
	// contado como intento fallido.
	st.credErr = errors.New("base caída")
	if code, _ := postSession(t, srv.URL, "1001", "clave-de-1001"); code != http.StatusServiceUnavailable {
		t.Fatalf("con la base caída: %d", code)
	}
	st.credErr = nil
	s.limits.mu.Lock()
	defer s.limits.mu.Unlock()
	// Siguen los dos fallos anteriores (clave mala y usuario inexistente): la IP cuenta 2, no 3.
	if e := s.limits.entries[limitKey("ip", "127.0.0.1")]; e == nil || e.Fails != 2 || e.inflight != 0 {
		t.Fatalf("la base caída no debe contar como intento fallido: %+v", e)
	}
}

func TestHealthzReflejaLaBase(t *testing.T) {
	s, _, st := newTestServiceWithStore(t)
	srv := httptest.NewServer(newAPI(s))
	defer srv.Close()
	get := func() int {
		resp, err := http.Get(srv.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if get() != http.StatusOK {
		t.Fatal("con la base disponible debía responder 200")
	}
	st.pingErr = errors.New("sin conexión")
	if get() != http.StatusServiceUnavailable {
		t.Fatal("sin base debía responder 503")
	}
}

// --- comando marcato user (validaciones que no necesitan base) ---

func pipeWith(t *testing.T, content string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString(content)
	w.Close()
	t.Cleanup(func() { r.Close() })
	return r
}

func TestUserCommandValidaAntesDeTocarLaBase(t *testing.T) {
	t.Setenv("MARCATO_DATABASE_URL", "")
	cases := map[string]struct {
		args  []string
		stdin string
	}{
		"sin argumentos":      {[]string{"add"}, ""},
		"id inválido":         {[]string{"add", "no válido!", "--password-stdin"}, "clave-larga-1\n"},
		"sin password-stdin":  {[]string{"add", "1001"}, ""},
		"clave corta":         {[]string{"add", "1001", "--password-stdin"}, "corta\n"},
		"rol inválido":        {[]string{"add", "1001", "--password-stdin", "--role", "dueño"}, "clave-larga-1\n"},
		"sin variable de URL": {[]string{"add", "1001", "--password-stdin"}, "clave-larga-1\n"},
		"acción desconocida":  {[]string{"borrar", "1001"}, ""},
	}
	for name, c := range cases {
		var out, errOut strings.Builder
		if code := runUserCommand(c.args, pipeWith(t, c.stdin), &out, &errOut); code == 0 {
			t.Errorf("%s: debía fallar", name)
		}
	}
}
