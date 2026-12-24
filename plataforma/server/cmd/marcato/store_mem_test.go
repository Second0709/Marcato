package main

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// Hashes baratos en las pruebas: el costo real (600 000 iteraciones) las haría muy lentas.
func TestMain(m *testing.M) {
	pbkdf2Iterations = 1000
	os.Exit(m.Run())
}

// memStore es un Store en memoria para las pruebas del servicio.
type memStore struct {
	mu        sync.Mutex
	users     map[string]*memUser
	sessions  map[string]*sessionRec
	closed    map[string]string // id de sesión -> motivo
	states    []stateLogEntry
	disps     []dispositionRec
	failNext  int // número de llamadas de historial que fallarán (para probar reintentos)
	pingErr   error
	credErr   error
	calls     int // intentos de escritura de historial, con o sin éxito
	limits    map[string]limitRow
	credDelay time.Duration // simula una base lenta, para que los intentos se solapen
}

type memUser struct {
	hash   string
	active bool
	role   string
}

func newMemStore(t *testing.T, users map[string]string) *memStore {
	t.Helper()
	m := &memStore{users: map[string]*memUser{}, sessions: map[string]*sessionRec{}, closed: map[string]string{}}
	for id, pw := range users {
		h, err := hashPassword(pw)
		if err != nil {
			t.Fatal(err)
		}
		m.users[id] = &memUser{hash: h, active: true, role: "agent"}
	}
	return m
}

func (m *memStore) UserCredentials(ctx context.Context, u string) (string, string, bool, error) {
	time.Sleep(m.credDelay)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.credErr != nil {
		return "", "", false, m.credErr
	}
	r := m.users[u]
	if r == nil || !r.active {
		return "", "", false, nil
	}
	return r.hash, r.role, true, nil
}

func (m *memStore) CreateUser(ctx context.Context, u newUser) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[u.Username] != nil {
		return ErrUserExists
	}
	m.users[u.Username] = &memUser{hash: u.Hash, active: true, role: u.Role}
	return nil
}

func (m *memStore) SetPassword(ctx context.Context, u, h string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[u] == nil {
		return ErrUserNotFound
	}
	m.users[u].hash = h
	return nil
}

func (m *memStore) SetActive(ctx context.Context, u string, a bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[u] == nil {
		return ErrUserNotFound
	}
	m.users[u].active = a
	return nil
}

func (m *memStore) SetRole(ctx context.Context, u, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[u] == nil {
		return ErrUserNotFound
	}
	m.users[u].role = role
	return nil
}

func (m *memStore) Usernames(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for u := range m.users {
		out = append(out, u)
	}
	return out, nil
}

func (m *memStore) LoadLimits(ctx context.Context, since time.Time) ([]limitRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []limitRow
	for _, r := range m.limits {
		if r.LastFail.After(since) || r.BlockedUntil.After(since) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memStore) SaveLimit(ctx context.Context, r limitRow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.limits == nil {
		m.limits = map[string]limitRow{}
	}
	m.limits[r.Key] = r
	return nil
}

func (m *memStore) DeleteLimit(ctx context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.limits, key)
	return nil
}

// hist aplica el fallo programado y cuenta el intento.
func (m *memStore) hist() error {
	m.calls++
	if m.failNext > 0 {
		m.failNext--
		return errors.New("fallo simulado de la base")
	}
	return nil
}

func (m *memStore) OpenSession(ctx context.Context, s sessionRec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.hist(); err != nil {
		return err
	}
	if m.users[s.Username] == nil {
		return errors.Join(errPermanent, ErrUserNotFound)
	}
	c := s
	m.sessions[s.ID] = &c
	return nil
}

func (m *memStore) CloseSession(ctx context.Context, id string, end time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.hist(); err != nil {
		return err
	}
	if _, ok := m.closed[id]; !ok {
		m.closed[id] = reason
	}
	return nil
}

func (m *memStore) AppendState(ctx context.Context, e stateLogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.hist(); err != nil {
		return err
	}
	if m.sessions[e.SessionID] == nil {
		return errors.Join(errPermanent, errors.New("sesión inexistente"))
	}
	m.states = append(m.states, e)
	return nil
}

func (m *memStore) SaveDisposition(ctx context.Context, d dispositionRec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.hist(); err != nil {
		return err
	}
	m.disps = append(m.disps, d)
	return nil
}

func (m *memStore) CloseOrphanSessions(ctx context.Context) (int64, error) { return 0, nil }
func (m *memStore) Ping(ctx context.Context) error                         { return m.pingErr }
func (m *memStore) Close() error                                           { return nil }

// snapshot copia lo guardado para inspeccionarlo sin carreras.
func (m *memStore) snapshot() (states []stateLogEntry, disps []dispositionRec, closed map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	closed = map[string]string{}
	for k, v := range m.closed {
		closed[k] = v
	}
	return append([]stateLogEntry(nil), m.states...), append([]dispositionRec(nil), m.disps...), closed
}
