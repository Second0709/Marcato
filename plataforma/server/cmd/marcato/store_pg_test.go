package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Estas pruebas necesitan un PostgreSQL de verdad. Se activan con:
//
//	MARCATO_TEST_DATABASE_URL=postgres://usuario:clave@127.0.0.1:5432/base?sslmode=disable go test ./...
//
// Cada prueba trabaja en un esquema propio que se borra al terminar.

func pgTest(t *testing.T) (*pgStore, string) {
	t.Helper()
	base := os.Getenv("MARCATO_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("MARCATO_TEST_DATABASE_URL no está definida; se omiten las pruebas de PostgreSQL")
	}
	admin, err := sql.Open("postgres", base)
	if err != nil {
		t.Fatal(err)
	}
	schema := "t_" + strings.ReplaceAll(newUUID(), "-", "")[:16]
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	dsn := u.String()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := openPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		st.Close()
		_, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		admin.Close()
	})
	return st, dsn
}

func count(t *testing.T, st *pgStore, q string, args ...any) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPGMigracionesSonIdempotentes(t *testing.T) {
	st, dsn := pgTest(t)
	ctx := context.Background()
	if err := migrate(ctx, st.db); err != nil { // segunda vez sobre la misma base
		t.Fatal(err)
	}
	st2, err := openPG(ctx, dsn) // y una tercera, como un reinicio del servicio
	if err != nil {
		t.Fatal(err)
	}
	st2.Close()
	if n := count(t, st, `SELECT count(*) FROM schema_migrations`); n != 2 {
		t.Fatalf("migraciones registradas: %d", n)
	}
	for _, tbl := range []string{"users", "agent_sessions", "agent_state_log", "dispositions"} {
		if n := count(t, st, `SELECT count(*) FROM `+tbl); n != 0 {
			t.Fatalf("%s debía estar vacía", tbl)
		}
	}
}

func TestPGUsuarios(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	h, _ := hashPassword("clave-larga-1")
	if err := st.CreateUser(ctx, newUser{Username: "1001", Name: "Ana", Role: "agent", Hash: h}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, newUser{Username: "1001", Role: "agent", Hash: h}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicado: %v", err)
	}
	if err := st.CreateUser(ctx, newUser{Username: "no válido!", Role: "agent", Hash: h}); err == nil {
		t.Fatal("un id inválido debe rechazarlo la base")
	}
	if err := st.CreateUser(ctx, newUser{Username: "1002", Role: "dueño", Hash: h}); err == nil {
		t.Fatal("un rol inválido debe rechazarlo la base")
	}

	got, _, ok, err := st.UserCredentials(ctx, "1001")
	if err != nil || !ok || got != h || !verifyPassword(got, "clave-larga-1") {
		t.Fatalf("credenciales: ok=%v err=%v", ok, err)
	}
	if _, _, ok, _ := st.UserCredentials(ctx, "9999"); ok {
		t.Fatal("un usuario inexistente no debe devolver credenciales")
	}

	if err := st.SetActive(ctx, "1001", false); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.UserCredentials(ctx, "1001"); ok {
		t.Fatal("un usuario inactivo no debe devolver credenciales")
	}
	_ = st.SetActive(ctx, "1001", true)

	h2, _ := hashPassword("otra-clave-2")
	if err := st.SetPassword(ctx, "1001", h2); err != nil {
		t.Fatal(err)
	}
	if got, _, _, _ := st.UserCredentials(ctx, "1001"); !verifyPassword(got, "otra-clave-2") || verifyPassword(got, "clave-larga-1") {
		t.Fatal("la clave no cambió")
	}
	if err := st.SetPassword(ctx, "9999", h2); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("usuario inexistente: %v", err)
	}
	if err := st.SetActive(ctx, "9999", true); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("usuario inexistente: %v", err)
	}
}

func pgUser(t *testing.T, st *pgStore, id string) {
	t.Helper()
	h, _ := hashPassword("clave-larga-1")
	if err := st.CreateUser(context.Background(), newUser{Username: id, Role: "agent", Hash: h}); err != nil {
		t.Fatal(err)
	}
}

func TestPGHistorial(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	pgUser(t, st, "1001")
	sid := newUUID()
	t0 := time.Now().UTC().Truncate(time.Millisecond)

	if err := st.OpenSession(ctx, sessionRec{ID: sid, Username: "1001", Origin: "10.0.0.5", Start: t0}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendState(ctx, stateLogEntry{SessionID: sid, Agent: "1001", State: statePaused, Reason: "login", Start: t0, End: t0.Add(1500 * time.Millisecond), Duration: 1500 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendState(ctx, stateLogEntry{SessionID: sid, Agent: "1001", State: stateReady, Start: t0.Add(1500 * time.Millisecond), End: t0.Add(3 * time.Second), Duration: 1500 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDisposition(ctx, dispositionRec{SessionID: sid, Username: "1001", Code: "SALE", Note: "ok", Next: "pause", PauseReason: "baño",
		Suggested: "B", HasCall: true, EndedBy: "customer", Cause: 16, Answered: true, DurationS: 42, At: t0}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDisposition(ctx, dispositionRec{Username: "1001", Code: "NA", Next: "ready", At: t0}); err != nil { // sin sesión ni llamada
		t.Fatal(err)
	}
	if err := st.CloseSession(ctx, sid, t0.Add(time.Minute), "logout"); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseSession(ctx, sid, t0.Add(2*time.Minute), "otro"); err != nil { // no pisa el primer cierre
		t.Fatal(err)
	}

	var origin, endReason sql.NullString
	var ended sql.NullTime
	if err := st.db.QueryRow(`SELECT origin_addr, end_reason, ended_at FROM agent_sessions WHERE id = $1`, sid).Scan(&origin, &endReason, &ended); err != nil {
		t.Fatal(err)
	}
	if origin.String != "10.0.0.5" || endReason.String != "logout" || !ended.Valid || !ended.Time.Equal(t0.Add(time.Minute)) {
		t.Fatalf("sesión: origen=%q motivo=%q fin=%v", origin.String, endReason.String, ended.Time)
	}
	var totalMS int64
	if err := st.db.QueryRow(`SELECT sum(duration_ms) FROM agent_state_log WHERE session_id = $1`, sid).Scan(&totalMS); err != nil || totalMS != 3000 {
		t.Fatalf("duración total: %d err=%v", totalMS, err)
	}
	var noReason sql.NullString
	if err := st.db.QueryRow(`SELECT reason FROM agent_state_log WHERE state = 'READY'`).Scan(&noReason); err != nil || noReason.Valid {
		t.Fatalf("un motivo vacío debe guardarse como NULL: %v %v", noReason, err)
	}

	var code, next, suggested, endedBy string
	var cause, dur int
	var answered bool
	var pause sql.NullString
	if err := st.db.QueryRow(`SELECT code, next_state, pause_reason, suggested, ended_by, cause, answered, duration_s FROM dispositions WHERE code = 'SALE'`).
		Scan(&code, &next, &pause, &suggested, &endedBy, &cause, &answered, &dur); err != nil {
		t.Fatal(err)
	}
	if next != "pause" || pause.String != "baño" || suggested != "B" || endedBy != "customer" || cause != 16 || !answered || dur != 42 {
		t.Fatalf("disposición con llamada: %s %s %v %s %s %d %v %d", code, next, pause, suggested, endedBy, cause, answered, dur)
	}
	var s2 sql.NullString
	var c2 sql.NullInt32
	var a2 sql.NullBool
	if err := st.db.QueryRow(`SELECT session_id::text, cause, answered FROM dispositions WHERE code = 'NA'`).Scan(&s2, &c2, &a2); err != nil {
		t.Fatal(err)
	}
	if s2.Valid || c2.Valid || a2.Valid {
		t.Fatalf("sin sesión ni llamada deben ser NULL: %v %v %v", s2, c2, a2)
	}
}

func TestPGErroresPermanentesYUsuarioInexistente(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	pgUser(t, st, "1001")
	now := time.Now().UTC()

	if err := st.OpenSession(ctx, sessionRec{ID: newUUID(), Username: "9999", Start: now}); !errors.Is(err, errPermanent) || !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("sesión de usuario inexistente: %v", err)
	}
	if err := st.AppendState(ctx, stateLogEntry{SessionID: newUUID(), State: stateReady, Start: now, End: now}); !errors.Is(err, errPermanent) {
		t.Fatalf("estado de una sesión inexistente debe ser permanente: %v", err)
	}
	sid := newUUID()
	_ = st.OpenSession(ctx, sessionRec{ID: sid, Username: "1001", Start: now})
	if err := st.AppendState(ctx, stateLogEntry{SessionID: sid, State: "INVENTADO", Start: now, End: now}); !errors.Is(err, errPermanent) {
		t.Fatalf("un estado inválido debe ser permanente: %v", err)
	}
	if err := st.AppendState(ctx, stateLogEntry{SessionID: sid, State: stateReady, Start: now, End: now, Duration: -time.Second}); !errors.Is(err, errPermanent) {
		t.Fatalf("una duración negativa debe ser permanente: %v", err)
	}
	if err := st.SaveDisposition(ctx, dispositionRec{Username: "9999", Code: "X", Next: "ready", At: now}); !errors.Is(err, errPermanent) {
		t.Fatalf("disposición de usuario inexistente: %v", err)
	}
	if err := st.SaveDisposition(ctx, dispositionRec{Username: "1001", Code: "X", Next: "luego", At: now}); !errors.Is(err, errPermanent) {
		t.Fatalf("next inválido: %v", err)
	}
}

func TestPGSesionesHuerfanas(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	pgUser(t, st, "1001")
	t0 := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)

	withLog, noLog, closedAlready := newUUID(), newUUID(), newUUID()
	for _, id := range []string{withLog, noLog, closedAlready} {
		if err := st.OpenSession(ctx, sessionRec{ID: id, Username: "1001", Start: t0}); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.AppendState(ctx, stateLogEntry{SessionID: withLog, State: statePaused, Start: t0, End: t0.Add(10 * time.Minute), Duration: 10 * time.Minute})
	_ = st.CloseSession(ctx, closedAlready, t0.Add(time.Minute), "logout")

	n, err := st.CloseOrphanSessions(ctx)
	if err != nil || n != 2 {
		t.Fatalf("cerradas: %d err=%v (esperaba 2)", n, err)
	}
	end := func(id string) (time.Time, string) {
		var e time.Time
		var r string
		if err := st.db.QueryRow(`SELECT ended_at, end_reason FROM agent_sessions WHERE id = $1`, id).Scan(&e, &r); err != nil {
			t.Fatal(err)
		}
		return e, r
	}
	if e, r := end(withLog); !e.Equal(t0.Add(10*time.Minute)) || r != "service_restart" {
		t.Errorf("con historial: %v %q", e, r)
	}
	if e, r := end(noLog); !e.Equal(t0) || r != "service_restart" {
		t.Errorf("sin historial: %v %q", e, r)
	}
	if _, r := end(closedAlready); r != "logout" {
		t.Errorf("una sesión ya cerrada no debe tocarse: %q", r)
	}
	if n, _ := st.CloseOrphanSessions(ctx); n != 0 {
		t.Errorf("la segunda pasada no debía cerrar nada: %d", n)
	}
}

// flakyPG hace fallar las primeras aperturas de sesión, como si la base hubiera estado caída.
type flakyPG struct {
	*pgStore
	failOpens int
}

func (f *flakyPG) OpenSession(ctx context.Context, s sessionRec) error {
	if f.failOpens > 0 {
		f.failOpens--
		return errors.New("conexión rechazada (simulada)")
	}
	return f.pgStore.OpenSession(ctx, s)
}

// Si la base cae justo al abrir la sesión, el historial de esa sesión se recupera cuando vuelve.
func TestPGSesionCuyaAperturaFalloSeReabre(t *testing.T) {
	st, _ := pgTest(t)
	pgUser(t, st, "1001")
	r := testRecorder(t, &flakyPG{pgStore: st, failOpens: recMaxAttempts})
	now := time.Now().UTC().Truncate(time.Millisecond)
	sid := newUUID()
	r.openSession(sessionRec{ID: sid, Username: "1001", Origin: "10.0.0.9", Start: now})
	r.stateLog(stateLogEntry{SessionID: sid, Agent: "1001", State: statePaused, Reason: "login", Start: now, End: now.Add(time.Second), Duration: time.Second})
	r.closeSession(sid, now.Add(time.Minute), "logout")
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	var origin, reason string
	if err := st.db.QueryRow(`SELECT origin_addr, end_reason FROM agent_sessions WHERE id = $1`, sid).Scan(&origin, &reason); err != nil {
		t.Fatalf("la sesión no quedó en la base: %v", err)
	}
	if origin != "10.0.0.9" || reason != "logout" {
		t.Fatalf("sesión: %q %q", origin, reason)
	}
	if n := count(t, st, `SELECT count(*) FROM agent_state_log WHERE session_id = $1`, sid); n != 1 {
		t.Fatalf("estados: %d", n)
	}
}

// Abrir dos veces la misma sesión (p. ej. una apertura que sí se confirmó pero cuya respuesta se perdió)
// es un error permanente, no un fallo que haya que reintentar.
func TestPGAperturaDuplicadaEsPermanente(t *testing.T) {
	st, _ := pgTest(t)
	pgUser(t, st, "1001")
	sid := newUUID()
	rec := sessionRec{ID: sid, Username: "1001", Start: time.Now().UTC()}
	if err := st.OpenSession(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if err := st.OpenSession(context.Background(), rec); !errors.Is(err, errPermanent) {
		t.Fatalf("segunda apertura: %v", err)
	}
}

// El servicio completo contra PostgreSQL real: inicio de sesión con hash, estados, disposición y cierre.
func TestPGServicioDeExtremoAExtremo(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	h, _ := hashPassword("clave-de-1001")
	if err := st.CreateUser(ctx, newUser{Username: "1001", Role: "agent", Hash: h}); err != nil {
		t.Fatal(err)
	}

	f := newFakeARI(t)
	tw := &testWriter{t: t}
	t.Cleanup(tw.stop)
	s := newService(slogTo(tw), newARIClient(config{baseURL: f.srv.URL, user: "marcato", password: "x", app: "marcato"}), testCfg(), st)

	if ok, err := s.checkPassword(ctx, "1001", "clave-de-1001"); !ok || err != nil {
		t.Fatalf("clave correcta: ok=%v err=%v", ok, err)
	}
	if ok, _ := s.checkPassword(ctx, "1001", "mala"); ok {
		t.Fatal("clave incorrecta aceptada")
	}

	tok, _, _ := s.newSessionFrom("1001", "10.1.1.1")
	if _, err := s.attach(tok, newWSConn(func(websocket.StatusCode, string) {})); err != nil {
		t.Fatal(err)
	}
	_, _ = s.cmdLogin("1001")
	s.handleEvent(ctx, mkEvent("StasisStart", "ch-1001", "PJSIP/1001-00000000"))
	_, _ = s.cmdResume("1001")
	res, err := s.cmdDial(ctx, "1001", "601")
	if err != nil {
		t.Fatal(err)
	}
	callID := res.(map[string]string)["call_id"]
	s.handleEvent(ctx, mkEvent("StasisStart", callID, "Local/601@marcato-outbound-00000001;1", "call", "1001"))
	s.handleEvent(ctx, withCause(mkEvent("ChannelDestroyed", callID, "Local/601@x;1"), 16))
	if _, err := s.cmdDisposition("1001", dispositionArgs{Code: "SALE", Note: "interesado"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.cmdLogout("1001", false); err != nil {
		t.Fatal(err)
	}
	flushRec(t, s)

	var states string
	if err := st.db.QueryRow(`SELECT string_agg(state, ',' ORDER BY id) FROM agent_state_log`).Scan(&states); err != nil {
		t.Fatal(err)
	}
	if states != "PAUSED,READY,DIALING,IN_CALL,WRAPUP,READY" {
		t.Fatalf("estados en la base: %s", states)
	}
	var origin, reason string
	if err := st.db.QueryRow(`SELECT origin_addr, end_reason FROM agent_sessions`).Scan(&origin, &reason); err != nil || origin != "10.1.1.1" || reason != "logout" {
		t.Fatalf("sesión: %q %q %v", origin, reason, err)
	}
	var code, note string
	var answered bool
	if err := st.db.QueryRow(`SELECT code, note, answered FROM dispositions`).Scan(&code, &note, &answered); err != nil || code != "SALE" || note != "interesado" || !answered {
		t.Fatalf("disposición: %q %q %v %v", code, note, answered, err)
	}
	if n := count(t, st, `SELECT count(*) FROM agent_state_log l JOIN agent_sessions s ON s.id = l.session_id`); n != 6 {
		t.Fatalf("filas de estado enlazadas a su sesión: %d", n)
	}
}

// marcato user add / passwd / disable / enable contra la base real.
func TestPGComandoUser(t *testing.T) {
	st, dsn := pgTest(t)
	t.Setenv("MARCATO_DATABASE_URL", dsn)
	run := func(stdin string, args ...string) (int, string) {
		var out, errOut strings.Builder
		code := runUserCommand(args, pipeWith(t, stdin), &out, &errOut)
		return code, errOut.String()
	}
	ctx := context.Background()
	login := func(id, pw string) bool {
		f := newFakeARI(t)
		tw := &testWriter{t: t}
		t.Cleanup(tw.stop)
		s := newService(slogTo(tw), newARIClient(config{baseURL: f.srv.URL, user: "m", password: "x", app: "m"}), testCfg(), st)
		ok, err := s.checkPassword(ctx, id, pw)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	if code, e := run("clave-larga-1\n", "add", "1001", "--password-stdin", "--name", "Ana"); code != 0 {
		t.Fatalf("add: %d %s", code, e)
	}
	if !login("1001", "clave-larga-1") {
		t.Fatal("el usuario creado no puede iniciar sesión")
	}
	if code, e := run("clave-larga-1\n", "add", "1001", "--password-stdin"); code == 0 || !strings.Contains(e, "ya existe") {
		t.Fatalf("duplicado: %d %q", code, e)
	}
	if code, e := run("nueva-clave-2\r\n", "passwd", "1001", "--password-stdin"); code != 0 { // también acepta fin de línea de Windows
		t.Fatalf("passwd: %d %s", code, e)
	}
	if login("1001", "clave-larga-1") || !login("1001", "nueva-clave-2") {
		t.Fatal("la clave no cambió")
	}
	if code, _ := run("", "disable", "1001"); code != 0 || login("1001", "nueva-clave-2") {
		t.Fatal("disable no bloqueó al usuario")
	}
	if code, _ := run("", "enable", "1001"); code != 0 || !login("1001", "nueva-clave-2") {
		t.Fatal("enable no lo restauró")
	}
	if code, _ := run("", "disable", "9999"); code == 0 {
		t.Fatal("un usuario inexistente debía fallar")
	}
	var h string
	if err := st.db.QueryRow(`SELECT password_hash FROM users WHERE username = '1001'`).Scan(&h); err != nil || strings.Contains(h, "nueva-clave-2") || !strings.HasPrefix(h, "pbkdf2-sha256$") {
		t.Fatalf("hash guardado: %q %v", h, err)
	}
}

func slogTo(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

var _ = fmt.Sprintf
