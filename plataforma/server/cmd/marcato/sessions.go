package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	closeReplaced = websocket.StatusCode(4000) // otra conexión del mismo agente tomó el relevo
	closeExpired  = websocket.StatusCode(4001) // la sesión caducó o fue reemplazada
	maxAckCache   = 64
)

// wsConn es la conexión de eventos de un agente. Todo lo que se envía pasa por out,
// que vacía una sola goroutine escritora: así los mensajes salen en orden.
type wsConn struct {
	out       chan []byte
	closeFn   func(code websocket.StatusCode, reason string)
	closeOnce sync.Once
}

func newWSConn(closeFn func(websocket.StatusCode, string)) *wsConn {
	return &wsConn{out: make(chan []byte, 64), closeFn: closeFn}
}

// enqueue nunca bloquea. Si el cliente no vacía su cola se le corta: al reconectar
// recibe el estado completo, así que no se pierde nada.
func (c *wsConn) enqueue(b []byte) {
	select {
	case c.out <- b:
	default:
		c.kill(websocket.StatusPolicyViolation, "cliente demasiado lento")
	}
}

func (c *wsConn) kill(code websocket.StatusCode, reason string) {
	c.closeOnce.Do(func() { go c.closeFn(code, reason) })
}

// session es la identidad autenticada de un agente en el canal de eventos.
type session struct {
	token      string
	agentID    string
	expires    time.Time
	conn       *wsConn
	seq        uint64    // número de secuencia de los eventos de este agente
	loginUntil time.Time // permiso para que el agente entre por la extensión de audio
	origin     string    // dirección desde la que se autenticó
	acks       map[string]ackMsg
	ackOrder   []string
	stamp      string // huella de las credenciales con las que se autenticó (ver revoke.go)
}

type outMsg struct {
	Type    string    `json:"type"`
	Seq     uint64    `json:"seq,omitempty"`
	TS      time.Time `json:"ts"`
	Payload any       `json:"payload,omitempty"`
}

type errBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ackMsg struct {
	Type    string    `json:"type"` // siempre "ack"
	Ref     string    `json:"ref"`
	OK      bool      `json:"ok"`
	Payload any       `json:"payload,omitempty"`
	Error   *errBody  `json:"error,omitempty"`
	TS      time.Time `json:"ts"`
}

// sendLocked emite un evento al agente. Con s.mu tomado. Sin conexión solo avanza la secuencia.
func (s *service) sendLocked(sess *session, typ string, payload any) {
	if sess == nil {
		return
	}
	sess.seq++
	if sess.conn == nil {
		return
	}
	b, err := json.Marshal(outMsg{Type: typ, Seq: sess.seq, TS: time.Now().UTC(), Payload: payload})
	if err != nil {
		s.log.Error("no se pudo serializar el evento", "tipo", typ, "error", err)
		return
	}
	sess.conn.enqueue(b)
}

type stateChange struct {
	From  string    `json:"from"`
	Agent agentView `json:"agent"`
}

// --- credenciales y sesiones ---

// checkPassword valida usuario y clave contra la base. Un error significa que no se pudo
// comprobar (no que la clave sea incorrecta). Si el usuario no existe se hace igual el cálculo
// del hash, para no revelar por la demora qué usuarios existen.
func (s *service) checkPassword(ctx context.Context, agentID, password string) (bool, error) {
	ok, _, err := s.checkPasswordStamp(ctx, agentID, password)
	return ok, err
}

// checkPasswordStamp hace lo mismo y devuelve además la huella de las credenciales que se usaron
// para validar (ver revoke.go), leída en la misma consulta: así un cambio de clave posterior se
// detecta aunque ocurra justo después de iniciar sesión.
func (s *service) checkPasswordStamp(ctx context.Context, agentID, password string) (bool, string, error) {
	if len(password) > maxPasswordLen || !agentIDRe.MatchString(agentID) {
		verifyDummy("")
		return false, "", nil
	}
	hash, ok, err := s.store.UserCredentials(ctx, agentID)
	if err != nil {
		return false, "", err
	}
	if !ok {
		verifyDummy(password)
		return false, "", nil
	}
	if !verifyPassword(hash, password) {
		return false, "", nil
	}
	return true, credStamp(hash), nil
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Límite de intentos fallidos de inicio de sesión por dirección de origen.
const (
	maxFails   = 5
	failWindow = time.Minute
)

func (s *service) loginAllowed(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-failWindow)
	kept := s.fails[ip][:0]
	for _, t := range s.fails[ip] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(s.fails, ip)
	} else {
		s.fails[ip] = kept
	}
	return len(kept) < maxFails
}

func (s *service) loginFailed(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails[ip] = append(s.fails[ip], time.Now())
}

// newSession crea una sesión y revoca la anterior del mismo agente.
func (s *service) newSession(agentID string) (string, time.Time, error) {
	return s.newSessionFrom(agentID, "")
}

func (s *service) newSessionFrom(agentID, origin string) (string, time.Time, error) {
	tok, err := newToken()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().Add(s.cfg.sessionTTL).UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.byAgent[agentID]; old != nil {
		s.dropSessionLocked(old, "replaced")
	}
	sess := &session{token: tok, agentID: agentID, expires: exp, origin: origin, acks: map[string]ackMsg{}}
	s.sessions[tok] = sess
	s.byAgent[agentID] = sess
	return tok, exp, nil
}

// dropSessionLocked retira una sesión y corta su conexión. Si el agente tenía audio
// activo queda en DISCONNECTED con su periodo de gracia.
func (s *service) dropSessionLocked(sess *session, reason string) {
	delete(s.sessions, sess.token)
	if s.byAgent[sess.agentID] == sess {
		delete(s.byAgent, sess.agentID)
	}
	if sess.conn != nil {
		s.sendLocked(sess, "session.expired", map[string]string{"reason": reason})
		sess.conn.kill(closeExpired, reason)
		sess.conn = nil
	}
	if a := s.agents[sess.agentID]; a != nil {
		s.markDisconnectedLocked(a)
	}
}

// attach liga una conexión a su sesión y le envía el estado completo.
func (s *service) attach(token string, c *wsConn) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[token]
	if sess == nil || time.Now().After(sess.expires) {
		return nil, cerr("unauthorized", "sesión no válida o caducada")
	}
	if sess.conn != nil {
		sess.conn.kill(closeReplaced, "reemplazada por otra conexión")
	}
	sess.conn = c

	view := agentView{ID: sess.agentID, State: stateLoggedOut, Since: time.Now().UTC()}
	if a := s.agents[sess.agentID]; a != nil {
		if !a.connected {
			a.connected = true
			a.graceGen++
			if a.graceTimer != nil {
				a.graceTimer.Stop()
				a.graceTimer = nil
			}
			s.recordLocked(a, time.Now().UTC())
			s.log.Info("agente reconectado dentro del periodo de gracia", "agente", a.id, "estado", a.state)
		}
		view = a.view()
	}
	s.sendLocked(sess, "session.snapshot", map[string]any{
		"agent":      view,
		"extension":  s.cfg.agentExt,
		"expires_at": sess.expires,
	})
	return sess, nil
}

// detach se llama cuando se cae la conexión de eventos.
func (s *service) detach(sess *session, c *wsConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.conn != c {
		return // ya la reemplazó otra conexión
	}
	sess.conn = nil
	if a := s.agents[sess.agentID]; a != nil {
		s.markDisconnectedLocked(a)
	}
}

// markDisconnectedLocked pasa al agente a DISCONNECTED e inicia el periodo de gracia.
func (s *service) markDisconnectedLocked(a *agent) {
	if !a.connected {
		return
	}
	now := time.Now().UTC()
	a.connected = false
	a.discSince = now
	s.recordLocked(a, now)
	a.graceGen++
	gen, id := a.graceGen, a.id
	a.graceTimer = time.AfterFunc(s.cfg.grace, func() { s.graceExpired(id, gen) })
	s.log.Warn("agente desconectado; periodo de gracia", "agente", id, "estado", a.state, "gracia", s.cfg.grace)
}

// graceExpired: no volvió a conectarse a tiempo. Se cierra su sesión y se cuelga la llamada.
func (s *service) graceExpired(id string, gen uint64) {
	s.mu.Lock()
	a := s.agents[id]
	if a == nil || a.connected || a.graceGen != gen {
		s.mu.Unlock()
		return
	}
	snap := *a
	s.removeAgentLocked(a, "grace_expired")
	s.mu.Unlock()
	// Incidencia: el agente se perdió; si había llamada se cuelga.
	s.log.Warn("INCIDENCIA: periodo de gracia agotado; sesión cerrada", "agente", id, "estado", snap.state, "llamada", snap.callID != "")
	ctx, cancel := ariCtx()
	defer cancel()
	s.teardown(ctx, snap, true)
}

// sweep cierra las sesiones caducadas. Se llama periódicamente.
func (s *service) sweep() {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if now.After(sess.expires) {
			s.log.Info("sesión caducada", "agente", sess.agentID)
			s.dropSessionLocked(sess, "expired")
		}
	}
}

// --- idempotencia de comandos ---

func (s *service) cachedAck(sess *session, id string) (ackMsg, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := sess.acks[id]
	return a, ok
}

func (s *service) storeAck(sess *session, a ackMsg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := sess.acks[a.Ref]; !ok {
		sess.ackOrder = append(sess.ackOrder, a.Ref)
		if len(sess.ackOrder) > maxAckCache {
			delete(sess.acks, sess.ackOrder[0])
			sess.ackOrder = sess.ackOrder[1:]
		}
	}
	sess.acks[a.Ref] = a
}

func maskNumber(n string) string {
	n = strings.TrimPrefix(n, "+")
	if len(n) <= 3 {
		return "***"
	}
	return "***" + n[len(n)-3:]
}
