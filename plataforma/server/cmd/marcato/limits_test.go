package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type reloj struct {
	mu sync.Mutex
	t  time.Time
}

func (r *reloj) now() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.t }
func (r *reloj) pasa(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.t = r.t.Add(d)
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type entorno struct {
	s     *service
	ari   *fakeARI
	st    *memStore
	h     http.Handler
	clock *reloj
	logs  *logBuf
}

func nuevoEntorno(t *testing.T) *entorno {
	s, ari, st := newTestServiceWithStore(t)
	e := &entorno{s: s, ari: ari, st: st, clock: &reloj{t: time.Now()}, logs: &logBuf{}}
	s.log = slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s.limits.log, s.limits.now = s.log, e.clock.now
	e.h = newAPI(s)
	return e
}

func (e *entorno) login(ip, user, pw string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"agent": user, "password": pw})
	r := httptest.NewRequest("POST", "/sessions", bytes.NewReader(body))
	r.RemoteAddr = ip + ":5000"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *entorno) espera(t *testing.T, w *httptest.ResponseRecorder, code int, retry string) {
	t.Helper()
	if w.Code != code || w.Header().Get("Retry-After") != retry {
		t.Fatalf("obtuve %d Retry-After=%q, esperaba %d %q (%s)", w.Code, w.Header().Get("Retry-After"), code, retry, w.Body)
	}
}

func (e *entorno) agota(t *testing.T, ip, user string) {
	t.Helper()
	for i := 0; i < freePairFails; i++ {
		e.espera(t, e.login(ip, user, "mala"), 401, "")
	}
}

const (
	ip1 = "203.0.113.1"
	ip2 = "203.0.113.2"
	ip3 = "203.0.113.3"
	pw1 = "clave-de-1001"
)

func TestEsperaProgresivaYRetryAfter(t *testing.T) {
	e := nuevoEntorno(t)
	e.agota(t, ip1, "1001")
	for i, secs := range []int{60, 120, 240, 300, 300} {
		e.espera(t, e.login(ip1, "1001", pw1), 429, strconv.Itoa(secs))
		// Insistir durante la espera, con clave buena o mala, no la alarga.
		e.clock.pasa(10 * time.Second)
		for j := 0; j < 20; j++ {
			e.espera(t, e.login(ip1, "1001", "mala"), 429, strconv.Itoa(secs-10))
		}
		e.clock.pasa(time.Duration(secs-10)*time.Second - 500*time.Millisecond)
		e.espera(t, e.login(ip1, "1001", pw1), 429, "1") // se redondea hacia arriba
		e.clock.pasa(500 * time.Millisecond)
		if i < 4 {
			e.espera(t, e.login(ip1, "1001", "mala"), 401, "") // cumplida la espera: un intento
		}
	}
	e.espera(t, e.login(ip1, "1001", pw1), 201, "")
}

func TestLoginCorrectoLimpiaElParYConservaLaIP(t *testing.T) {
	e := nuevoEntorno(t)
	for ronda := 0; ronda < 4; ronda++ { // 4 x 4 = 16 fallos desde la IP
		for i := 0; i < freePairFails-1; i++ {
			e.espera(t, e.login(ip1, "1001", "mala"), 401, "")
		}
		e.espera(t, e.login(ip1, "1001", pw1), 201, "")
		if _, ok := e.st.limits[limitKey("pair", "1001", ip1)]; ok {
			t.Fatal("el contador del par debía borrarse también de la base")
		}
	}
	for i := 0; i < freeIPFails-16; i++ {
		e.espera(t, e.login(ip1, fmt.Sprint("u", i), "mala"), 401, "")
	}
	e.espera(t, e.login(ip1, "1002", "clave-de-1002"), 429, "60") // la IP agotó sus 20
	e.espera(t, e.login(ip2, "1002", "clave-de-1002"), 201, "")
}

func TestSinBloqueoGlobalPorUsuarioYAvisoDeVariasIP(t *testing.T) {
	e := nuevoEntorno(t)
	e.agota(t, ip1, "1001")
	e.agota(t, ip2, "1001")
	if strings.Contains(e.logs.String(), "varias IP") {
		t.Fatal("con dos IP aún no se avisa")
	}
	e.agota(t, ip3, "1001")
	if n := strings.Count(e.logs.String(), "varias IP"); n != 1 {
		t.Fatalf("avisos: %d", n)
	}
	e.espera(t, e.login("203.0.113.9", "1001", pw1), 201, "")
}

func TestElContadorSeOlvida(t *testing.T) {
	e := nuevoEntorno(t)
	e.agota(t, ip1, "1001")
	e.clock.pasa(time.Minute + forgetAfter)
	e.s.limits.sweep()
	if len(e.s.limits.entries) != 0 || len(e.s.limits.seen) != 0 {
		t.Fatalf("debía limpiarse: %d %d", len(e.s.limits.entries), len(e.s.limits.seen))
	}
	e.agota(t, ip1, "1001") // vuelve a haber 5 libres
}

func TestReiniciarElServicioNoBorraLaEspera(t *testing.T) {
	e := nuevoEntorno(t)
	e.agota(t, ip1, "1001")
	reinicia := func() {
		s := newService(e.s.log, e.s.ari, e.s.cfg, e.st)
		s.limits.now = e.clock.now
		if err := s.limits.load(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.s, e.h = s, newAPI(s)
	}
	reinicia()
	e.espera(t, e.login(ip1, "1001", pw1), 429, "60")
	e.clock.pasa(time.Minute)
	reinicia()
	e.espera(t, e.login(ip1, "1001", "mala"), 401, "")
	e.espera(t, e.login(ip1, "1001", pw1), 429, "120") // la progresión también continúa
}

func concurrentes(n int, f func() int) map[int]int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	out := map[int]int{}
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c := f()
			mu.Lock()
			out[c]++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	return out
}

func TestConcurrenciaNoSuperaLosFallosLibres(t *testing.T) {
	e := nuevoEntorno(t)
	e.st.credDelay = 30 * time.Millisecond
	got := concurrentes(200, func() int { return e.login(ip1, "1001", "mala").Code })
	if got[401] != freePairFails || got[429] != 200-freePairFails {
		t.Fatalf("mismo usuario: %v", got)
	}
	var n sync.Map
	var i int
	var mu sync.Mutex
	got = concurrentes(200, func() int {
		mu.Lock()
		i++
		u := fmt.Sprint("u", i)
		mu.Unlock()
		n.Store(u, true)
		return e.login(ip2, u, "mala").Code
	})
	if got[401] != freeIPFails || got[429] != 200-freeIPFails {
		t.Fatalf("usuarios distintos, misma IP: %v", got)
	}
}

func TestMuchosLoginsCorrectosSimultaneosTrasLaMismaIP(t *testing.T) {
	e := nuevoEntorno(t)
	e.st.credDelay = 5 * time.Millisecond
	for i := 0; i < 3; i++ {
		e.login(ip1, "1002", "mala")
	}
	got := concurrentes(80, func() int { return e.login(ip1, "1001", pw1).Code })
	if got[201] != 80 {
		t.Fatalf("ningún login correcto debía rechazarse: %v", got)
	}
}

func TestBaseCaidaNoCuentaNiRetieneIntentos(t *testing.T) {
	e := nuevoEntorno(t)
	e.st.credErr = errors.New("caída")
	for i := 0; i < 50; i++ {
		e.espera(t, e.login(ip1, "1001", "mala"), 503, "")
	}
	e.st.credErr = nil
	if len(e.s.limits.entries) != 0 {
		t.Fatalf("quedaron entradas: %d", len(e.s.limits.entries))
	}
}

func TestRolEnLaRespuestaYSinSIPParaNoAgentes(t *testing.T) {
	e := nuevoEntorno(t)
	e.s.sip = newARISIPCreds(e.s.ari)
	e.st.users["1002"].role = roleSupervisor
	var sup, ag map[string]any
	json.Unmarshal(e.login(ip1, "1002", "clave-de-1002").Body.Bytes(), &sup)
	json.Unmarshal(e.login(ip1, "1001", pw1).Body.Bytes(), &ag)
	if sup["role"] != roleSupervisor || sup["sip"] != nil || ag["role"] != roleAgent || ag["sip"] == nil {
		t.Fatalf("supervisor=%v agente tiene sip=%v", sup, ag["sip"] != nil)
	}
}

func TestCambiarElRolRevocaLaSesion(t *testing.T) {
	e := nuevoEntorno(t)
	e.s.sip = newARISIPCreds(e.s.ari)
	ctx := context.Background()
	var r map[string]any
	json.Unmarshal(e.login(ip1, "1001", pw1).Body.Bytes(), &r)
	tok := r["token"].(string)
	sess := e.s.sessions[tok]
	sipAntes := e.ari.lastPutPass
	e.s.checkCredentials(ctx)
	if !e.s.alive(sess) {
		t.Fatal("sin cambios no debe revocar")
	}
	if err := e.st.SetRole(ctx, "1001", roleSupervisor); err != nil {
		t.Fatal(err)
	}
	e.s.checkCredentials(ctx)
	if e.s.alive(sess) || codigo(e.s.dispatch(sess, envelope{ID: "x", Type: "agent.login"})) != "unauthorized" {
		t.Fatal("la sesión debía quedar revocada")
	}
	if _, err := e.s.attach(tok, newWSConn(nil)); err == nil {
		t.Fatal("el token no debe poder reconectar")
	}
	if e.ari.lastPutPass == sipAntes {
		t.Fatal("la clave SIP debía invalidarse")
	}
}

// Ni claves de Marcato, ni claves SIP, ni la de ARI aparecen en los logs.
func TestNoHaySecretosEnLosLogs(t *testing.T) {
	e := nuevoEntorno(t)
	e.s.sip = newARISIPCreds(e.s.ari)
	secretos := []string{pw1, "Mala-Secreta-99", "ClaveTecleadaComoUsuario", "clave con espacios $%"}
	var r struct {
		Token string
		SIP   struct{ Password string }
	}
	json.Unmarshal(e.login(ip1, "1001", pw1).Body.Bytes(), &r)
	if r.SIP.Password == "" {
		t.Fatal("sin clave SIP")
	}
	secretos = append(secretos, r.SIP.Password, r.Token)
	for i := 0; i < 8; i++ {
		e.login(ip1, "1001", secretos[1])
		e.login(ip2, secretos[2], secretos[1])
		e.login(ip3, secretos[3], secretos[1])
	}
	e.ari.failPut = "auth" // fallo de Asterisk al rotar
	e.login("203.0.113.7", "1001", pw1)
	secretos = append(secretos, e.ari.lastPutPass)
	e.s.revokeAgent("1001", revokeCredentialsChanged)
	e.st.credErr = errors.New("caída")
	e.login("203.0.113.8", "1001", pw1)
	for _, s := range secretos {
		if s == "" || strings.Contains(e.logs.String(), s) {
			t.Fatalf("secreto en el log (o vacío): %q\n%s", s, e.logs.String())
		}
	}
	for k := range e.st.limits {
		if len(k) != 64 {
			t.Fatalf("la clave guardada debe ser un resumen: %q", k)
		}
	}
}

func TestLaClaveDeARINoSaleEnElErrorDeConexion(t *testing.T) {
	s, _, _ := newTestServiceWithStore(t)
	for _, pw := range []string{"SecretoARI123", "se&cre=to /?#"} {
		err := run(context.Background(), s, config{baseURL: "http://127.0.0.1:1", user: "marcato", password: pw, app: "marcato"})
		if err == nil || strings.Contains(err.Error(), "ecreto") || strings.Contains(err.Error(), "cre%3Dto") || !strings.Contains(err.Error(), "***") {
			t.Fatalf("error sin redactar: %v", err)
		}
	}
}
