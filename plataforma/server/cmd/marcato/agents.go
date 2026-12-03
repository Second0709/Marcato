package main

import (
	"errors"
	"fmt"
	"time"
)

// Estados del agente (sección 8 del documento técnico).
const (
	stateLoggedOut    = "LOGGED_OUT"
	statePaused       = "PAUSED"
	stateReady        = "READY"
	stateDialing      = "DIALING"
	stateInCall       = "IN_CALL"
	stateWrapup       = "WRAPUP"
	stateDisconnected = "DISCONNECTED"
)

// cmdError es un error que se explica al cliente con un código estable.
type cmdError struct{ code, msg string }

func (e *cmdError) Error() string { return e.msg }

func cerr(code, msg string) error { return &cmdError{code: code, msg: msg} }

var (
	errNotLoggedIn = cerr("not_logged_in", "el agente no tiene sesión iniciada")
	errAlreadyIn   = cerr("already_logged_in", "el agente ya tiene sesión iniciada")
	errBadNumber   = cerr("bad_number", "número no válido: use solo dígitos, con + opcional al inicio")
	errConfirm     = cerr("confirm_required", "hay una llamada en curso; confirme para cerrar la sesión")
	errNoConn      = cerr("no_connection", "el agente no tiene una conexión de eventos activa")
)

func invalidState(action, state string) error {
	return cerr("invalid_state", fmt.Sprintf("%s no está permitido en el estado %s", action, state))
}

// errorCode devuelve el código y el mensaje que verá el cliente.
func errorCode(err error) (code, msg string) {
	var ce *cmdError
	if errors.As(err, &ce) {
		return ce.code, ce.msg
	}
	var ae *ariError
	if errors.As(err, &ae) {
		return "ari_error", "Asterisk rechazó la orden"
	}
	return "internal", "error interno"
}

// agent es el estado en vivo de un agente con sesión de audio. Solo se toca con service.mu tomado.
type agent struct {
	id        string
	channelID string // canal SIP del agente (el que entró por la extensión 700)
	bridgeID  string
	callID    string // canal de la llamada al cliente, si hay
	sessionID string // fila de agent_sessions (UUID) de esta sesión de audio

	state  string // estado lógico (nunca DISCONNECTED)
	reason string // motivo de pausa
	since  time.Time

	connected  bool // hay una conexión de eventos activa
	discSince  time.Time
	graceTimer *time.Timer
	graceGen   uint64

	dialedAt   time.Time
	answeredAt time.Time
	ringing    bool
	hangupBy   string // "agent" cuando el agente ordenó colgar
	suggested  string // disposición propuesta en WRAPUP
	last       *lastCall

	// Entrada abierta del registro de estados (estado efectivo).
	logState  string
	logReason string
	logSince  time.Time
}

// lastCall resume la última llamada mientras el agente está en WRAPUP.
type lastCall struct {
	EndedBy   string `json:"ended_by"`
	Cause     int    `json:"cause"`
	Answered  bool   `json:"answered"`
	DurationS int    `json:"duration_s"`
}

// effective es el estado que ve el cliente: DISCONNECTED si no hay conexión de eventos.
func (a *agent) effective() string {
	if !a.connected {
		return stateDisconnected
	}
	return a.state
}

type agentView struct {
	ID                   string    `json:"id"`
	State                string    `json:"state"`
	PrevState            string    `json:"prev_state,omitempty"` // solo en DISCONNECTED: el estado lógico real
	Reason               string    `json:"reason,omitempty"`
	Since                time.Time `json:"since"`
	CallID               string    `json:"call_id,omitempty"`
	SuggestedDisposition string    `json:"suggested_disposition,omitempty"`
	LastCall             *lastCall `json:"last_call,omitempty"`
}

func (a *agent) view() agentView {
	v := agentView{ID: a.id, State: a.state, Reason: a.reason, Since: a.since, CallID: a.callID}
	if a.state == stateWrapup {
		v.SuggestedDisposition = a.suggested
		v.LastCall = a.last
	}
	if !a.connected {
		v.State, v.PrevState, v.Since = stateDisconnected, a.state, a.discSince
	}
	return v
}

// stateLogEntry es una fila futura de agent_state_log (sección 7.3): estado y duración.
type stateLogEntry struct {
	SessionID string
	Agent     string
	State     string
	Reason    string
	Start     time.Time
	End       time.Time
	Duration  time.Duration
}
