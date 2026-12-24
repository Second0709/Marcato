package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Store es el almacén persistente (PostgreSQL, sección 3 del documento técnico).
// El servicio solo depende de esta interfaz: las pruebas usan una versión en memoria.
type Store interface {
	// Usuarios. UserCredentials devuelve ok=false si no existe o está inactivo.
	UserCredentials(ctx context.Context, username string) (hash, role string, ok bool, err error)
	CreateUser(ctx context.Context, u newUser) error
	SetPassword(ctx context.Context, username, hash string) error
	SetActive(ctx context.Context, username string, active bool) error
	SetRole(ctx context.Context, username, role string) error
	Usernames(ctx context.Context) ([]string, error) // todos, activos o no

	// Contadores de intentos de inicio de sesión (limits.go). LoadLimits borra los anteriores a
	// since y devuelve el resto.
	LoadLimits(ctx context.Context, since time.Time) ([]limitRow, error)
	SaveLimit(ctx context.Context, r limitRow) error
	DeleteLimit(ctx context.Context, key string) error

	// Historial. Se escribe siempre por el recorder (cola asíncrona, en orden).
	OpenSession(ctx context.Context, s sessionRec) error
	CloseSession(ctx context.Context, id string, end time.Time, reason string) error
	AppendState(ctx context.Context, e stateLogEntry) error
	SaveDisposition(ctx context.Context, d dispositionRec) error

	// CloseOrphanSessions cierra las sesiones que quedaron abiertas si el servicio se detuvo
	// de golpe. Se llama al arrancar, cuando ya no puede haber ninguna viva.
	CloseOrphanSessions(ctx context.Context) (int64, error)

	Ping(ctx context.Context) error
	Close() error
}

var (
	ErrUserExists   = errors.New("el usuario ya existe")
	ErrUserNotFound = errors.New("el usuario no existe")
	// errPermanent marca los errores que no tiene sentido reintentar (datos que la base rechaza).
	errPermanent = errors.New("error permanente")
)

type newUser struct{ Username, Name, Role, Hash string }

// sessionRec es una fila de agent_sessions: del inicio de sesión de audio hasta LOGGED_OUT.
type sessionRec struct {
	ID       string
	Username string
	Origin   string // dirección de origen de la sesión autenticada
	Start    time.Time
}

// dispositionRec es la disposición enviada al cerrar un WRAPUP, con el resumen de la llamada.
type dispositionRec struct {
	SessionID   string
	Username    string
	Code        string
	Note        string
	Next        string // "ready" o "pause"
	PauseReason string
	Suggested   string // la que propuso el sistema, para poder medir cuánto se corrige
	HasCall     bool
	EndedBy     string
	Cause       int
	Answered    bool
	DurationS   int
	At          time.Time
}

// --- recorder: escritura asíncrona, ordenada y con reintentos ---

const (
	recQueueSize   = 4096
	recMaxAttempts = 3
)

type recOp struct {
	what    string
	session string      // sesión a la que pertenece el registro (para reabrirla si su apertura falló)
	open    *sessionRec // si es la apertura de una sesión, para recordarla si falla
	run     func(ctx context.Context, st Store) error
	barrier chan struct{}
}

// recorder aparta las escrituras de la base de datos del camino de las llamadas: el servicio
// las encola con el cerrojo tomado (sin bloquear) y una sola goroutine las guarda en el
// mismo orden. Límite conocido: si la base cae más tiempo del que aguanta la cola, los
// registros nuevos se descartan y se avisa en el log.
type recorder struct {
	st        Store
	log       *slog.Logger
	retryWait time.Duration

	mu      sync.RWMutex
	closed  bool
	q       chan recOp
	done    chan struct{}
	dropped atomic.Uint64

	// pending guarda las sesiones cuya apertura falló (base caída). Solo la toca la goroutine
	// del bucle, así que no necesita cerrojo.
	pending map[string]sessionRec
}

func newRecorder(log *slog.Logger, st Store) *recorder {
	r := &recorder{st: st, log: log, retryWait: 500 * time.Millisecond,
		q: make(chan recOp, recQueueSize), done: make(chan struct{}), pending: map[string]sessionRec{}}
	go r.loop()
	return r
}

func (r *recorder) enqueue(op recOp) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return
	}
	select {
	case r.q <- op:
	default:
		n := r.dropped.Add(1)
		r.log.Error("cola del historial llena; se descarta un registro", "registro", op.what, "descartados", n)
	}
}

func (r *recorder) loop() {
	defer close(r.done)
	for op := range r.q {
		if op.barrier != nil {
			close(op.barrier)
			continue
		}
		r.exec(op)
	}
}

// run ejecuta un registro. Si su sesión no pudo abrirse antes, la reabre primero: así una caída
// de la base justo al iniciar sesión no deja sin historial a toda la sesión.
func (r *recorder) run(ctx context.Context, op recOp) error {
	if rec, ok := r.pending[op.session]; ok && op.session != "" {
		err := r.st.OpenSession(ctx, rec)
		if err != nil && !errors.Is(err, errPermanent) {
			return err // la base sigue sin responder: se reintentará
		}
		// Abierta, o la base la rechaza de forma definitiva (p. ej. ya existía porque la apertura
		// anterior sí llegó a confirmarse): en ambos casos ya no hay nada pendiente.
		delete(r.pending, op.session)
	}
	return op.run(ctx, r.st)
}

func (r *recorder) exec(op recOp) {
	var err error
	for attempt := 1; attempt <= recMaxAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = r.run(ctx, op)
		cancel()
		if err == nil || errors.Is(err, errPermanent) {
			break
		}
		if attempt < recMaxAttempts {
			time.Sleep(time.Duration(attempt) * r.retryWait)
		}
	}
	if err != nil {
		if op.open != nil && !errors.Is(err, errPermanent) {
			r.pending[op.open.ID] = *op.open // se reabrirá con el siguiente registro de esa sesión
		}
		r.log.Error("no se pudo guardar en la base de datos", "registro", op.what, "error", err)
	}
}

// flush espera a que se guarde todo lo encolado hasta ahora.
func (r *recorder) flush(ctx context.Context) error {
	b := make(chan struct{})
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil
	}
	select {
	case r.q <- recOp{barrier: b}:
		r.mu.RUnlock()
	case <-ctx.Done():
		r.mu.RUnlock()
		return ctx.Err()
	}
	select {
	case <-b:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// close deja de aceptar registros y espera a vaciar la cola hasta que venza ctx.
func (r *recorder) close(ctx context.Context) error {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.q)
	}
	r.mu.Unlock()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *recorder) openSession(s sessionRec) {
	r.enqueue(recOp{what: "sesión de agente", open: &s,
		run: func(ctx context.Context, st Store) error { return st.OpenSession(ctx, s) }})
}

func (r *recorder) closeSession(id string, end time.Time, reason string) {
	if id == "" {
		return
	}
	r.enqueue(recOp{what: "cierre de sesión", session: id,
		run: func(ctx context.Context, st Store) error { return st.CloseSession(ctx, id, end, reason) }})
}

func (r *recorder) stateLog(e stateLogEntry) {
	if e.SessionID == "" {
		return
	}
	r.enqueue(recOp{what: "estado del agente", session: e.SessionID,
		run: func(ctx context.Context, st Store) error { return st.AppendState(ctx, e) }})
}

func (r *recorder) disposition(d dispositionRec) {
	r.enqueue(recOp{what: "disposición", session: d.SessionID,
		run: func(ctx context.Context, st Store) error { return st.SaveDisposition(ctx, d) }})
}
