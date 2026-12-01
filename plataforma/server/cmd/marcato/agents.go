package main

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Estados del agente (sección 8 del documento técnico).
// Hito 2: solo se usan READY, DIALING e IN_CALL. PAUSED y WRAPUP llegan en el hito 3.
const (
	stateReady   = "READY"
	stateDialing = "DIALING"
	stateInCall  = "IN_CALL"
)

var (
	errNoAgent  = errors.New("el agente no tiene sesión iniciada")
	errNoCall   = errors.New("el agente no tiene una llamada en curso")
	errNotReady = errors.New("el agente no está en estado READY")
)

type agent struct {
	ID        string    `json:"id"`
	State     string    `json:"state"`
	ChannelID string    `json:"channel_id"` // canal SIP del agente (el que entró por la extensión 700)
	BridgeID  string    `json:"bridge_id"`
	CallID    string    `json:"call_id,omitempty"` // canal de la llamada al cliente, si hay
	Since     time.Time `json:"since"`
}

func (a *agent) setState(s string) {
	a.State = s
	a.Since = time.Now().UTC()
}

// registry guarda el estado en vivo de los agentes. En fases posteriores pasa a Redis.
type registry struct {
	mu sync.Mutex
	m  map[string]*agent
}

func newRegistry() *registry {
	return &registry{m: map[string]*agent{}}
}

func (r *registry) put(a agent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[a.ID] = &a
}

func (r *registry) get(id string) (agent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.m[id]
	if !ok {
		return agent{}, false
	}
	return *a, true
}

func (r *registry) remove(id string) (agent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.m[id]
	if !ok {
		return agent{}, false
	}
	delete(r.m, id)
	return *a, true
}

// update aplica f al agente si existe y devuelve una copia del resultado.
func (r *registry) update(id string, f func(*agent)) (agent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.m[id]
	if !ok {
		return agent{}, false
	}
	f(a)
	return *a, true
}

// reserve comprueba READY y pasa a DIALING de forma atómica (evita doble marcación).
func (r *registry) reserve(id, callID string) (agent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.m[id]
	if !ok {
		return agent{}, errNoAgent
	}
	if a.State != stateReady {
		return agent{}, fmt.Errorf("%w (estado actual: %s)", errNotReady, a.State)
	}
	a.CallID = callID
	a.setState(stateDialing)
	return *a, nil
}

// owner busca a qué agente pertenece un canal y en qué papel ("agent" o "call").
func (r *registry) owner(channelID string) (agent, string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.m {
		if a.ChannelID == channelID {
			return *a, "agent", true
		}
		if a.CallID != "" && a.CallID == channelID {
			return *a, "call", true
		}
	}
	return agent{}, "", false
}

func (r *registry) snapshot() []agent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]agent, 0, len(r.m))
	for _, a := range r.m {
		out = append(out, *a)
	}
	return out
}

func (r *registry) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m = map[string]*agent{}
}
