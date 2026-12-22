package main

// Límite de intentos de inicio de sesión con espera progresiva (hito 5.0, punto 5).
//
// Hay dos contadores de fallos: por IP y por usuario+IP. Al agotar los fallos libres se
// espera 1, 2, 4 y como máximo 5 minutos. No hay bloqueo global por usuario: quien ataque
// desde otra IP no puede dejar fuera al agente; si un usuario acumula fallos desde varias IP
// solo se avisa en el log.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"
)

const (
	freePairFails  = 5  // fallos libres por usuario+IP
	freeIPFails    = 20 // fallos libres por IP (en un call center muchos agentes comparten IP)
	baseWait       = time.Minute
	maxWait        = 5 * time.Minute
	forgetAfter    = 15 * time.Minute // sin fallos ni espera durante este tiempo, el contador se olvida
	distinctIPWarn = 3                // IP distintas con fallos de un mismo usuario para avisar
)

// limitRow es lo que se guarda de un contador.
type limitRow struct {
	Key          string
	Fails        int
	BlockedUntil time.Time
	LastFail     time.Time
}

type limitEntry struct {
	limitRow
	inflight int // intentos admitidos cuya clave todavía se está comprobando
}

func (e *limitEntry) stale(now time.Time) bool {
	ref := e.LastFail
	if e.BlockedUntil.After(ref) {
		ref = e.BlockedUntil
	}
	return now.Sub(ref) >= forgetAfter
}

type limiter struct {
	log   *slog.Logger
	store Store
	now   func() time.Time // reemplazable en las pruebas

	persistMu sync.Mutex // ordena las escrituras; se toma siempre antes que mu

	mu      sync.Mutex
	entries map[string]*limitEntry
	changed chan struct{}                   // se cierra cuando termina un intento
	seen    map[string]map[string]time.Time // usuario -> IP -> último fallo (solo usuarios que existen)
	warned  map[string]time.Time
}

func newLimiter(log *slog.Logger, store Store) *limiter {
	return &limiter{
		log: log, store: store, now: time.Now,
		entries: map[string]*limitEntry{},
		changed: make(chan struct{}),
		seen:    map[string]map[string]time.Time{},
		warned:  map[string]time.Time{},
	}
}

func limitKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// load recupera los contadores guardados. Se llama al arrancar; si falla, no se debe atender.
func (l *limiter) load(ctx context.Context) error {
	now := l.now()
	rows, err := l.store.LoadLimits(ctx, now.Add(-forgetAfter))
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range rows {
		l.entries[r.Key] = &limitEntry{limitRow: r}
	}
	return nil
}

func (l *limiter) entryLocked(key string, now time.Time) *limitEntry {
	e := l.entries[key]
	if e == nil {
		e = &limitEntry{limitRow: limitRow{Key: key}}
		l.entries[key] = e
	} else if e.inflight == 0 && e.Fails > 0 && e.stale(now) {
		e.limitRow = limitRow{Key: key}
	}
	return e
}

// loginAttempt es un intento admitido. Debe terminar con success, fail o cancel.
type loginAttempt struct {
	l              *limiter
	ip, user       string
	ipKey, pairKey string
	done           bool
}

// begin admite o rechaza un intento ANTES de comprobar la clave. retry > 0 = rechazado: no se
// cuenta ni alarga la espera. Los intentos simultáneos no pueden superar los fallos libres: los
// sobrantes esperan a que terminen los anteriores (así un cambio de turno con muchos agentes
// tras la misma IP no recibe rechazos falsos). user "" = nombre no válido.
func (l *limiter) begin(ctx context.Context, ip, user string) (*loginAttempt, time.Duration, error) {
	a := &loginAttempt{l: l, ip: ip, user: user, ipKey: limitKey("ip", ip), pairKey: limitKey("pair", user, ip)}
	for {
		l.mu.Lock()
		now := l.now()
		var retry time.Duration
		full := false
		pair, byIP := l.entryLocked(a.pairKey, now), l.entryLocked(a.ipKey, now)
		for _, c := range []struct {
			e    *limitEntry
			free int
		}{{pair, freePairFails}, {byIP, freeIPFails}} {
			if w := c.e.BlockedUntil.Sub(now); w > retry {
				retry = w
			}
			// Cumplida una espera se admite un solo intento a la vez.
			if c.e.inflight >= max(c.free-c.e.Fails, 1) {
				full = true
			}
		}
		if retry == 0 && !full {
			pair.inflight++
			byIP.inflight++
			l.mu.Unlock()
			return a, 0, nil
		}
		l.dropEmptyLocked(a.pairKey, a.ipKey)
		changed := l.changed
		l.mu.Unlock()
		if retry > 0 {
			return nil, retry, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
}

func (l *limiter) dropEmptyLocked(keys ...string) {
	for _, k := range keys {
		if e := l.entries[k]; e != nil && e.Fails == 0 && e.inflight == 0 {
			delete(l.entries, k)
		}
	}
}

func (l *limiter) releaseLocked(a *loginAttempt) {
	for _, k := range []string{a.pairKey, a.ipKey} {
		if e := l.entries[k]; e != nil {
			e.inflight--
		}
	}
	close(l.changed)
	l.changed = make(chan struct{})
}

// cancel libera el intento sin contarlo (p. ej. la base no respondió). Es seguro repetirlo.
func (a *loginAttempt) cancel() {
	if a.done {
		return
	}
	a.done = true
	a.l.mu.Lock()
	defer a.l.mu.Unlock()
	a.l.releaseLocked(a)
	a.l.dropEmptyLocked(a.pairKey, a.ipKey)
}

// success limpia el contador de usuario+IP. El de la IP se conserva: si no, quien tenga una
// cuenta válida podría reiniciarlo y seguir probando claves de otras.
func (a *loginAttempt) success() {
	if a.done {
		return
	}
	a.done = true
	l := a.l
	l.persistMu.Lock()
	defer l.persistMu.Unlock()
	l.mu.Lock()
	l.releaseLocked(a)
	had := false
	if e := l.entries[a.pairKey]; e != nil {
		had = e.Fails > 0
		e.limitRow = limitRow{Key: a.pairKey}
	}
	l.dropEmptyLocked(a.pairKey, a.ipKey)
	l.mu.Unlock()
	if had {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := l.store.DeleteLimit(ctx, a.pairKey); err != nil {
			l.log.Error("no se pudo borrar el contador de intentos", "error", err)
		}
	}
}

// fail cuenta el fallo y lo guarda antes de responder. known dice si el usuario existe.
func (a *loginAttempt) fail(known bool) {
	if a.done {
		return
	}
	a.done = true
	l := a.l
	l.persistMu.Lock()
	defer l.persistMu.Unlock()
	l.mu.Lock()
	now := l.now()
	l.releaseLocked(a)
	var rows []limitRow
	var wait time.Duration
	for _, c := range []struct {
		key  string
		free int
	}{{a.pairKey, freePairFails}, {a.ipKey, freeIPFails}} {
		e := l.entryLocked(c.key, now)
		e.Fails++
		e.LastFail = now
		if over := e.Fails - c.free; over >= 0 {
			w := min(baseWait<<min(over, 10), maxWait)
			e.BlockedUntil = now.Add(w)
			wait = max(wait, w)
		}
		rows = append(rows, e.limitRow)
	}
	ips := 0
	if known {
		m := l.seen[a.user]
		if m == nil {
			m = map[string]time.Time{}
			l.seen[a.user] = m
		}
		for ip, t := range m {
			if now.Sub(t) >= forgetAfter {
				delete(m, ip)
			}
		}
		if len(m) < 100 {
			m[a.ip] = now
		}
		if len(m) >= distinctIPWarn && now.Sub(l.warned[a.user]) >= forgetAfter {
			l.warned[a.user] = now
			ips = len(m)
		}
	}
	l.mu.Unlock()

	if wait > 0 {
		l.log.Warn("demasiados inicios de sesión fallidos; espera aplicada", "origen", a.ip, "espera", wait)
	}
	if ips > 0 {
		l.log.Warn("fallos de inicio de sesión de un mismo usuario desde varias IP", "agente", a.user, "ips", ips)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, r := range rows {
		if err := l.store.SaveLimit(ctx, r); err != nil {
			l.log.Error("no se pudo guardar el contador de intentos; un reinicio lo perdería", "error", err)
		}
	}
}

// sweep descarta de memoria lo ya olvidado. Las filas viejas se borran al arrancar (load).
func (l *limiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, e := range l.entries {
		if e.inflight == 0 && e.stale(now) {
			delete(l.entries, k)
		}
	}
	for user, m := range l.seen {
		for ip, t := range m {
			if now.Sub(t) >= forgetAfter {
				delete(m, ip)
			}
		}
		if len(m) == 0 {
			delete(l.seen, user)
			delete(l.warned, user)
		}
	}
}
