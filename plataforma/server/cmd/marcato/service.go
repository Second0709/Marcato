package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"
)

// callDialplanContext es el contexto de extensions.conf al que el servidor
// origina las llamadas. Es distinto del contexto de los endpoints SIP de los
// agentes ("marcato-agents"): ningún endpoint SIP puede marcarlo, de modo que
// un agente no puede saltarse las validaciones del servicio. En fases
// posteriores aquí se enrutará al carrier de la campaña.
const callDialplanContext = "marcato-outbound"

var (
	numberRe  = regexp.MustCompile(`^\+?[0-9]{1,20}$`)
	codeRe    = regexp.MustCompile(`^[A-Z0-9_]{1,12}$`)
	agentIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
)

const (
	maxReasonLen = 40
	maxNoteLen   = 500
)

type svcConfig struct {
	agentExt    string        // extensión a la que el agente llama para unirse a su puente
	grace       time.Duration // periodo de gracia en DISCONNECTED
	loginWindow time.Duration // tiempo para llamar a la extensión tras agent.login
	sessionTTL  time.Duration
	pingEvery   time.Duration // latido del canal de eventos
	pingTimeout time.Duration // plazo para que el cliente responda al latido
	testPage    bool          // sirve la página /test (solo pruebas; apagada por defecto)
	credCheck   time.Duration // cada cuánto se comprueba que no cambió la clave de los agentes con sesión (0 = no)
	sipDynamic  bool          // rota la clave SIP de cada agente en cada inicio de sesión (ver sipcreds.go)
}

func defaultSvcConfig() svcConfig {
	return svcConfig{
		agentExt:    "700",
		grace:       30 * time.Second,
		loginWindow: 30 * time.Second,
		sessionTTL:  12 * time.Hour,
		pingEvery:   10 * time.Second,
		pingTimeout: 5 * time.Second,
		credCheck:   5 * time.Second,
	}
}

// service une el estado de los agentes con las órdenes ARI y el canal de eventos.
// s.mu protege agents, sessions y byAgent. Las órdenes ARI (red) se hacen
// siempre con el cerrojo suelto.
type service struct {
	log   *slog.Logger
	ari   *ariClient
	cfg   svcConfig
	store Store     // usuarios (con hash) e historial
	rec   *recorder // cola asíncrona hacia store; nunca bloquea al servicio

	limits *limiter // intentos de inicio de sesión

	sip     sipCreds       // credenciales SIP dinámicas por ARI; nil = desactivadas
	agentMu [64]sync.Mutex // por agente: rotación de su clave SIP + creación de su sesión + revocación

	// onStateLog recibe cada estado terminado con su duración. Por defecto lo anota en el log
	// y lo encola hacia agent_state_log.
	onStateLog func(stateLogEntry)

	mu       sync.Mutex
	agents   map[string]*agent
	sessions map[string]*session
	byAgent  map[string]*session

	credErrLog time.Time // último aviso de fallo al comprobar credenciales (limita el ruido del log)
}

func newService(log *slog.Logger, ari *ariClient, cfg svcConfig, store Store) *service {
	s := &service{
		log: log, ari: ari, cfg: cfg, store: store, rec: newRecorder(log, store),
		agents:   map[string]*agent{},
		sessions: map[string]*session{},
		byAgent:  map[string]*session{},
		limits:   newLimiter(log, store),
	}
	s.onStateLog = func(e stateLogEntry) {
		log.Info("estado terminado", "agente", e.Agent, "estado", e.State, "motivo", e.Reason, "duracion", e.Duration.Round(time.Millisecond))
		s.rec.stateLog(e)
	}
	return s
}

// closeStore vacía la cola del historial (hasta que venza ctx) y cierra la base de datos.
func (s *service) closeStore(ctx context.Context) {
	if err := s.rec.close(ctx); err != nil {
		s.log.Error("no se vació la cola del historial antes de cerrar", "error", err)
	}
	_ = s.store.Close()
}

// ariCtx da un plazo propio a las órdenes ARI, aunque la conexión del cliente se caiga a mitad.
func ariCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 8*time.Second)
}

// --- registro de estados y transiciones (con s.mu tomado) ---

// recordLocked cierra la entrada abierta del registro si el estado efectivo cambió, y abre la siguiente.
func (s *service) recordLocked(a *agent, at time.Time) {
	eff := a.effective()
	if eff == a.logState {
		return
	}
	if a.logState != "" {
		s.onStateLog(stateLogEntry{SessionID: a.sessionID, Agent: a.id, State: a.logState, Reason: a.logReason, Start: a.logSince, End: at, Duration: at.Sub(a.logSince)})
	}
	reason := a.reason
	if eff == stateDisconnected {
		reason = "connection_lost"
	}
	a.logState, a.logReason, a.logSince = eff, reason, at
}

// transitionLocked cambia el estado lógico, lo registra y avisa al cliente.
func (s *service) transitionLocked(a *agent, to, reason string) {
	now := time.Now().UTC()
	prev := a.effective()
	a.state, a.reason, a.since = to, reason, now
	s.recordLocked(a, now)
	if a.effective() != prev {
		s.sendLocked(s.byAgent[a.id], "agent.state_changed", stateChange{From: prev, Agent: a.view()})
	}
}

// removeAgentLocked cierra la sesión de audio del agente: LOGGED_OUT.
func (s *service) removeAgentLocked(a *agent, why string) {
	now := time.Now().UTC()
	prev := a.effective()
	if a.graceTimer != nil {
		a.graceTimer.Stop()
		a.graceTimer = nil
	}
	a.graceGen++
	if a.logState != "" {
		s.onStateLog(stateLogEntry{SessionID: a.sessionID, Agent: a.id, State: a.logState, Reason: a.logReason, Start: a.logSince, End: now, Duration: now.Sub(a.logSince)})
	}
	s.rec.closeSession(a.sessionID, now, why)
	delete(s.agents, a.id)
	s.sendLocked(s.byAgent[a.id], "agent.state_changed", stateChange{
		From:  prev,
		Agent: agentView{ID: a.id, State: stateLoggedOut, Reason: why, Since: now},
	})
}

// ownerLocked busca a qué agente pertenece un canal y en qué papel ("agent" o "call").
func (s *service) ownerLocked(channelID string) (*agent, string) {
	for _, a := range s.agents {
		if a.channelID == channelID {
			return a, "agent"
		}
		if a.callID != "" && a.callID == channelID {
			return a, "call"
		}
	}
	return nil, ""
}

// --- eventos de Asterisk ---

func (s *service) handleEvent(ctx context.Context, ev event) {
	switch ev.Type {
	case "StasisStart":
		s.log.Info("evento", "tipo", ev.Type, "canal", ev.Channel.ID, "nombre", ev.Channel.Name, "args", ev.Args)
		if len(ev.Args) == 2 && ev.Args[0] == "call" {
			s.onCallStart(ctx, ev.Args[1], ev.Channel.ID)
		} else {
			s.onLogin(ctx, ev)
		}
	case "StasisEnd", "ChannelDestroyed":
		s.log.Info("evento", "tipo", ev.Type, "canal", ev.Channel.ID, "nombre", ev.Channel.Name, "causa", ev.Cause)
		s.onChannelGone(ctx, ev)
	case "ChannelStateChange":
		s.log.Debug("evento", "tipo", ev.Type, "canal", ev.Channel.ID, "estado", ev.Channel.State)
		if ev.Channel.State == "Ringing" || ev.Channel.State == "Ring" {
			s.onRinging(ev.Channel.ID)
		}
	default:
		s.log.Debug("evento", "tipo", ev.Type, "canal", ev.Channel.ID)
	}
}

// agentFromChannelName extrae "1001" de "PJSIP/1001-00000000".
func agentFromChannelName(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "PJSIP/")
	if !ok {
		return "", false
	}
	i := strings.LastIndex(rest, "-")
	if i <= 0 {
		return "", false
	}
	return rest[:i], true
}

// onLogin: alguien llamó a la extensión del agente. Solo entra si ese agente pidió
// agent.login por su canal de eventos hace poco: así la identidad SIP y la sesión coinciden.
func (s *service) onLogin(ctx context.Context, ev event) {
	chID := ev.Channel.ID
	id, ok := agentFromChannelName(ev.Channel.Name)
	if !ok {
		s.log.Warn("canal no reconocido como agente; se cuelga", "canal", chID, "nombre", ev.Channel.Name)
		_ = s.ari.hangup(ctx, chID)
		return
	}

	s.mu.Lock()
	sess := s.byAgent[id]
	_, already := s.agents[id]
	permitted := sess != nil && sess.conn != nil && time.Now().Before(sess.loginUntil) && !already
	if permitted {
		sess.loginUntil = time.Time{}
	}
	s.mu.Unlock()
	if !permitted {
		s.log.Warn("entrada a la extensión sin agent.login previo; se cuelga", "agente", id, "canal", chID)
		_ = s.ari.hangup(ctx, chID)
		return
	}

	bridgeID := "agent-" + id
	if err := s.answerAndBridge(ctx, chID, bridgeID); err != nil {
		s.log.Error("no se pudo iniciar la sesión del agente", "agente", id, "error", err)
		_ = s.ari.destroyBridge(ctx, bridgeID)
		_ = s.ari.hangup(ctx, chID)
		s.mu.Lock()
		s.sendLocked(s.byAgent[id], "error", errBody{Code: "login_failed", Message: "no se pudo conectar el audio del agente"})
		s.mu.Unlock()
		return
	}

	now := time.Now().UTC()
	s.mu.Lock()
	sess = s.byAgent[id]
	a := &agent{id: id, channelID: chID, bridgeID: bridgeID, sessionID: newUUID(), state: statePaused, reason: "login", since: now, connected: true}
	s.agents[id] = a
	origin := ""
	if sess != nil {
		origin = sess.origin
	}
	s.rec.openSession(sessionRec{ID: a.sessionID, Username: id, Origin: origin, Start: now}) // antes de recordLocked: la cola conserva el orden
	s.recordLocked(a, now)                                                                   // abre la entrada del registro de estados
	if sess != nil && sess.conn != nil {
		s.sendLocked(sess, "agent.state_changed", stateChange{From: stateLoggedOut, Agent: a.view()})
	} else {
		s.markDisconnectedLocked(a) // la conexión de eventos se cayó mientras se conectaba el audio
	}
	s.mu.Unlock()
	s.log.Info("agente con sesión iniciada", "agente", id, "puente", bridgeID, "estado", statePaused)
}

func (s *service) answerAndBridge(ctx context.Context, chID, bridgeID string) error {
	if err := s.ari.answer(ctx, chID); err != nil {
		return fmt.Errorf("contestar: %w", err)
	}
	err := s.ari.createBridge(ctx, bridgeID, bridgeID)
	if isStatus(err, 409) { // quedó un puente de una ejecución anterior
		_ = s.ari.destroyBridge(ctx, bridgeID)
		err = s.ari.createBridge(ctx, bridgeID, bridgeID)
	}
	if err != nil {
		return fmt.Errorf("crear puente: %w", err)
	}
	if err := s.ari.addToBridge(ctx, bridgeID, chID); err != nil {
		return fmt.Errorf("añadir al puente: %w", err)
	}
	return nil
}

func (s *service) onRinging(chID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, role := s.ownerLocked(chID)
	if a == nil || role != "call" || a.state != stateDialing || a.ringing {
		return
	}
	a.ringing = true
	s.sendLocked(s.byAgent[a.id], "call.ringing", map[string]string{"call_id": chID})
}

// onCallStart: la llamada originada contestó; se añade al puente del agente.
func (s *service) onCallStart(ctx context.Context, agentID, chID string) {
	s.mu.Lock()
	a := s.agents[agentID]
	valid := a != nil && a.callID == chID && a.state == stateDialing
	var bridgeID string
	if valid {
		bridgeID = a.bridgeID
	}
	s.mu.Unlock()
	if !valid {
		s.log.Warn("llamada que no corresponde a ninguna reserva; se cuelga", "agente", agentID, "canal", chID)
		_ = s.ari.hangup(ctx, chID)
		return
	}

	if err := s.ari.addToBridge(ctx, bridgeID, chID); err != nil {
		s.log.Error("no se pudo añadir la llamada al puente", "agente", agentID, "error", err)
		_ = s.ari.hangup(ctx, chID)
		s.mu.Lock()
		if a := s.agents[agentID]; a != nil && a.callID == chID {
			a.callID = ""
			s.transitionLocked(a, stateReady, "")
			s.sendLocked(s.byAgent[agentID], "error", errBody{Code: "bridge_failed", Message: "no se pudo conectar la llamada"})
		}
		s.mu.Unlock()
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.agents[agentID]; a != nil && a.callID == chID && a.state == stateDialing {
		a.answeredAt = time.Now().UTC()
		s.sendLocked(s.byAgent[agentID], "call.answered", map[string]string{"call_id": chID})
		s.transitionLocked(a, stateInCall, "")
		s.log.Info("llamada conectada al puente", "agente", agentID, "puente", bridgeID, "canal", chID)
	}
}

// suggestFromCause propone una disposición para una llamada que no se conectó.
// Los códigos son provisionales hasta tener la tabla statuses.
func suggestFromCause(cause int) string {
	switch cause {
	case 17:
		return "B" // ocupado
	case 21:
		return "DEC" // rechazada
	default:
		return "NA" // sin respuesta
	}
}

// onChannelGone: un canal terminó. Es idempotente (llegan StasisEnd y ChannelDestroyed).
func (s *service) onChannelGone(ctx context.Context, ev event) {
	chID := ev.Channel.ID
	s.mu.Lock()
	a, role := s.ownerLocked(chID)
	if a == nil {
		s.mu.Unlock()
		return
	}
	switch role {
	case "agent":
		snap := *a
		s.removeAgentLocked(a, "audio_lost")
		s.mu.Unlock()
		s.log.Info("el canal de audio del agente terminó; sesión cerrada", "agente", snap.id)
		s.teardown(ctx, snap, false)
	case "call":
		now := time.Now().UTC()
		answered := !a.answeredAt.IsZero()
		by := a.hangupBy
		if by == "" {
			by = "remote"
		}
		dur := 0
		if answered {
			dur = int(now.Sub(a.answeredAt).Seconds())
		}
		a.last = &lastCall{EndedBy: by, Cause: ev.Cause, Answered: answered, DurationS: dur}
		a.suggested = ""
		if !answered {
			a.suggested = suggestFromCause(ev.Cause)
		}
		a.callID, a.ringing, a.hangupBy = "", false, ""
		s.sendLocked(s.byAgent[a.id], "call.ended", map[string]any{
			"call_id": chID, "ended_by": by, "cause": ev.Cause, "cause_text": ev.CauseTxt,
			"answered": answered, "duration_s": dur, "suggested_disposition": a.suggested,
		})
		s.transitionLocked(a, stateWrapup, "")
		id := a.id
		s.mu.Unlock()
		s.log.Info("llamada terminada; el puente del agente sigue activo", "agente", id, "colgó", by, "contestada", answered)
	default:
		s.mu.Unlock()
	}
}

// teardown cuelga la llamada y destruye el puente de un agente que ya salió del registro.
func (s *service) teardown(ctx context.Context, a agent, hangupAgentChannel bool) {
	if a.callID != "" {
		_ = s.ari.hangup(ctx, a.callID)
	}
	if hangupAgentChannel && a.channelID != "" {
		if err := s.ari.hangup(ctx, a.channelID); err != nil && !isStatus(err, 404) {
			s.log.Warn("no se pudo colgar el canal del agente", "agente", a.id, "error", err)
		}
	}
	if err := s.ari.destroyBridge(ctx, a.bridgeID); err != nil && !isStatus(err, 404) {
		s.log.Warn("no se pudo destruir el puente", "puente", a.bridgeID, "error", err)
	}
}

// resetAgents descarta el estado en memoria (p. ej. tras reconectar a ARI) y avisa a los clientes.
// Pendiente: reconstruirlo desde Asterisk (sección 11.2).
func (s *service) resetAgents(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.agents {
		s.removeAgentLocked(a, why)
	}
}

// --- comandos del agente (protocolo de la sección 10.1) ---

func (s *service) cmdLogin(agentID string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byAgent[agentID]
	if sess == nil || sess.conn == nil {
		return nil, errNoConn
	}
	if _, ok := s.agents[agentID]; ok {
		return nil, errAlreadyIn
	}
	sess.loginUntil = time.Now().Add(s.cfg.loginWindow)
	return map[string]any{"extension": s.cfg.agentExt, "expires_in_s": int(s.cfg.loginWindow.Seconds())}, nil
}

// cmdLogout cierra la sesión. En DIALING o IN_CALL pide confirmación (sección 8.2).
// cmdLogout cierra todo lo del agente: audio, llamada, sesión e invalida su clave SIP. Para
// volver a trabajar hay que iniciar sesión con la contraseña. sess es la sesión que lo pide
// (nil = la que tenga el agente); si ya fue reemplazada no se toca la nueva.
func (s *service) cmdLogout(agentID string, confirm bool, sess ...*session) (any, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()
	s.mu.Lock()
	if len(sess) > 0 && s.byAgent[agentID] != sess[0] {
		s.mu.Unlock()
		return nil, cerr("unauthorized", "sesión no válida o caducada")
	}
	if a := s.agents[agentID]; a != nil && (a.state == stateDialing || a.state == stateInCall) && !confirm {
		s.mu.Unlock()
		return nil, errConfirm
	}
	s.mu.Unlock()
	s.log.Info("agente cerró sesión", "agente", agentID)
	s.revokeLocked(agentID, "", revokeLogout)
	return nil, nil
}

func (s *service) cmdPause(agentID, reason string) (any, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len([]rune(reason)) > maxReasonLen {
		return nil, cerr("bad_request", fmt.Sprintf("indique un motivo de pausa de 1 a %d caracteres", maxReasonLen))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[agentID]
	if a == nil {
		return nil, errNotLoggedIn
	}
	if !a.connected || a.state != stateReady {
		return nil, invalidState("pausar", a.view().State)
	}
	s.transitionLocked(a, statePaused, reason)
	return nil, nil
}

func (s *service) cmdResume(agentID string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[agentID]
	if a == nil {
		return nil, errNotLoggedIn
	}
	if !a.connected || a.state != statePaused {
		return nil, invalidState("reanudar", a.view().State)
	}
	s.transitionLocked(a, stateReady, "")
	return nil, nil
}

func (s *service) cmdDial(ctx context.Context, agentID, number string) (any, error) {
	if !numberRe.MatchString(number) {
		return nil, errBadNumber
	}
	callID := fmt.Sprintf("call-%s-%d", agentID, time.Now().UnixNano())
	s.mu.Lock()
	a := s.agents[agentID]
	if a == nil {
		s.mu.Unlock()
		return nil, errNotLoggedIn
	}
	if !a.connected || a.state != stateReady {
		st := a.view().State
		s.mu.Unlock()
		return nil, invalidState("marcar", st)
	}
	a.callID, a.dialedAt, a.answeredAt, a.ringing, a.hangupBy, a.last = callID, time.Now().UTC(), time.Time{}, false, "", nil
	s.transitionLocked(a, stateDialing, "")
	s.mu.Unlock()

	// "/n" evita que Asterisk optimice el canal Local fuera del puente.
	endpoint := "Local/" + number + "@" + callDialplanContext + "/n"
	if err := s.ari.originate(ctx, endpoint, callID, "call,"+agentID); err != nil {
		s.mu.Lock()
		if a := s.agents[agentID]; a != nil && a.callID == callID {
			a.callID = ""
			s.transitionLocked(a, stateReady, "")
		}
		s.mu.Unlock()
		return nil, fmt.Errorf("originar llamada: %w", err)
	}
	s.log.Info("llamada solicitada", "agente", agentID, "numero", maskNumber(number), "canal", callID)
	return map[string]string{"call_id": callID}, nil
}

func (s *service) cmdHangup(ctx context.Context, agentID string) (any, error) {
	s.mu.Lock()
	a := s.agents[agentID]
	if a == nil {
		s.mu.Unlock()
		return nil, errNotLoggedIn
	}
	if (a.state != stateDialing && a.state != stateInCall) || a.callID == "" {
		st := a.view().State
		s.mu.Unlock()
		return nil, invalidState("colgar", st)
	}
	callID := a.callID
	a.hangupBy = "agent"
	s.mu.Unlock()
	if err := s.ari.hangup(ctx, callID); err != nil && !isStatus(err, 404) {
		return nil, err
	}
	return nil, nil
}

type dispositionArgs struct {
	Code        string `json:"code"`
	Note        string `json:"note"`
	Next        string `json:"next"`         // "ready" (por defecto) o "pause"
	PauseReason string `json:"pause_reason"` // solo con next=pause
}

// cmdDisposition cierra el WRAPUP y guarda la disposición con el resumen de la llamada.
func (s *service) cmdDisposition(agentID string, d dispositionArgs) (any, error) {
	if !codeRe.MatchString(d.Code) {
		return nil, cerr("bad_request", "disposición no válida: use de 1 a 12 caracteres A-Z, 0-9 o _")
	}
	if len([]rune(d.Note)) > maxNoteLen {
		return nil, cerr("bad_request", fmt.Sprintf("la nota supera %d caracteres", maxNoteLen))
	}
	if d.Next == "" {
		d.Next = "ready"
	}
	if d.Next != "ready" && d.Next != "pause" {
		return nil, cerr("bad_request", `next debe ser "ready" o "pause"`)
	}
	reason := strings.TrimSpace(d.PauseReason)
	if reason == "" {
		reason = "post_llamada"
	}
	if len([]rune(reason)) > maxReasonLen {
		return nil, cerr("bad_request", "motivo de pausa demasiado largo")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[agentID]
	if a == nil {
		return nil, errNotLoggedIn
	}
	if !a.connected || a.state != stateWrapup {
		return nil, invalidState("enviar disposición", a.view().State)
	}
	rec := dispositionRec{SessionID: a.sessionID, Username: agentID, Code: d.Code, Note: d.Note, Next: d.Next,
		PauseReason: reason, Suggested: a.suggested, At: time.Now().UTC()}
	if d.Next != "pause" {
		rec.PauseReason = ""
	}
	if a.last != nil {
		rec.HasCall, rec.EndedBy, rec.Cause, rec.Answered, rec.DurationS = true, a.last.EndedBy, a.last.Cause, a.last.Answered, a.last.DurationS
	}
	s.rec.disposition(rec)
	a.suggested, a.last = "", nil
	s.log.Info("disposición recibida", "agente", agentID, "codigo", d.Code, "nota_caracteres", len([]rune(d.Note)))
	if d.Next == "pause" {
		s.transitionLocked(a, statePaused, reason)
	} else {
		s.transitionLocked(a, stateReady, "")
	}
	return nil, nil
}

// decodePayload lee la carga de un mensaje; una carga vacía equivale a {}.
func decodePayload(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return cerr("bad_request", "carga del mensaje no válida")
	}
	return nil
}

// commands son los comandos que existen; quién puede usar cada uno lo dice permissions (authz.go).
var commands = map[string]func(s *service, ctx context.Context, sess *session, raw json.RawMessage) (any, error){
	"agent.login": func(s *service, _ context.Context, se *session, _ json.RawMessage) (any, error) {
		return s.cmdLogin(se.agentID)
	},
	"agent.logout": func(s *service, _ context.Context, se *session, raw json.RawMessage) (any, error) {
		var p struct {
			Confirm bool `json:"confirm"`
		}
		if err := decodePayload(raw, &p); err != nil {
			return nil, err
		}
		return s.cmdLogout(se.agentID, p.Confirm, se)
	},
	"agent.pause": func(s *service, _ context.Context, se *session, raw json.RawMessage) (any, error) {
		var p struct {
			Reason string `json:"reason"`
		}
		if err := decodePayload(raw, &p); err != nil {
			return nil, err
		}
		return s.cmdPause(se.agentID, p.Reason)
	},
	"agent.resume": func(s *service, _ context.Context, se *session, _ json.RawMessage) (any, error) {
		return s.cmdResume(se.agentID)
	},
	"agent.dial_requested": func(s *service, ctx context.Context, se *session, raw json.RawMessage) (any, error) {
		var p struct {
			Number string `json:"number"`
		}
		if err := decodePayload(raw, &p); err != nil {
			return nil, err
		}
		return s.cmdDial(ctx, se.agentID, p.Number)
	},
	"agent.hangup": func(s *service, ctx context.Context, se *session, _ json.RawMessage) (any, error) {
		return s.cmdHangup(ctx, se.agentID)
	},
	"agent.disposition": func(s *service, _ context.Context, se *session, raw json.RawMessage) (any, error) {
		var p dispositionArgs
		if err := decodePayload(raw, &p); err != nil {
			return nil, err
		}
		return s.cmdDisposition(se.agentID, p)
	},
}

// exec comprueba que el comando existe y que el rol de la sesión lo permite, y lo ejecuta.
func (s *service) exec(sess *session, env envelope) (any, error) {
	run, ok := commands[env.Type]
	if !ok {
		return nil, cerr("unknown_type", "tipo de mensaje desconocido: "+env.Type)
	}
	if !authorize(sess.role, env.Type) {
		s.log.Warn("comando denegado", "agente", sess.agentID, "rol", sess.role, "accion", env.Type)
		return nil, cerr("forbidden", "su rol no permite esta acción")
	}
	ctx, cancel := ariCtx()
	defer cancel()
	return run(s, ctx, sess, env.Payload)
}
