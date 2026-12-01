package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// service une el estado de los agentes con las órdenes ARI.
type service struct {
	log *slog.Logger
	ari *ariClient
	reg *registry
}

// callDialplanContext es el contexto de extensions.conf al que se envían las
// llamadas de prueba (hito 2). En fases posteriores será el carrier de la campaña.
const callDialplanContext = "marcato-agents"

var numberRe = regexp.MustCompile(`^\+?[0-9]{1,20}$`)

var errBadNumber = errors.New("número no válido: use solo dígitos, con + opcional al inicio")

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
		s.log.Info("evento", "tipo", ev.Type, "canal", ev.Channel.ID, "nombre", ev.Channel.Name)
		s.onChannelGone(ctx, ev.Channel.ID)
	default:
		s.log.Debug("evento", "tipo", ev.Type, "canal", ev.Channel.ID)
	}
}

// onLogin: el agente llamó a la extensión 700. Se crea su puente y se le conecta.
func (s *service) onLogin(ctx context.Context, ev event) {
	chID := ev.Channel.ID
	id, ok := agentFromChannelName(ev.Channel.Name)
	if !ok {
		s.log.Warn("canal no reconocido como agente; se cuelga", "canal", chID, "nombre", ev.Channel.Name)
		_ = s.ari.hangup(ctx, chID)
		return
	}

	// Sesión previa del mismo agente (por ejemplo, volvió a llamar): se limpia.
	if old, ok := s.reg.remove(id); ok {
		s.log.Warn("sesión previa reemplazada", "agente", id)
		s.teardown(ctx, old)
	}

	bridgeID := "agent-" + id
	if err := s.answerAndBridge(ctx, chID, bridgeID); err != nil {
		s.log.Error("no se pudo iniciar la sesión del agente", "agente", id, "error", err)
		_ = s.ari.destroyBridge(ctx, bridgeID)
		_ = s.ari.hangup(ctx, chID)
		return
	}

	a := agent{ID: id, ChannelID: chID, BridgeID: bridgeID}
	a.setState(stateReady) // hito 3: pasará por PAUSED según la sección 8.2
	s.reg.put(a)
	s.log.Info("agente con sesión iniciada", "agente", id, "puente", bridgeID, "estado", a.State)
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

// onCallStart: la llamada originada contestó; se añade al puente del agente.
func (s *service) onCallStart(ctx context.Context, agentID, chID string) {
	a, ok := s.reg.get(agentID)
	if !ok || a.CallID != chID {
		s.log.Warn("llamada que no corresponde a ninguna reserva; se cuelga", "agente", agentID, "canal", chID)
		_ = s.ari.hangup(ctx, chID)
		return
	}
	if err := s.ari.addToBridge(ctx, a.BridgeID, chID); err != nil {
		s.log.Error("no se pudo añadir la llamada al puente", "agente", agentID, "error", err)
		_ = s.ari.hangup(ctx, chID)
		s.reg.update(agentID, func(a *agent) { a.CallID = ""; a.setState(stateReady) })
		return
	}
	s.reg.update(agentID, func(a *agent) { a.setState(stateInCall) })
	s.log.Info("llamada conectada al puente", "agente", agentID, "puente", a.BridgeID, "canal", chID)
}

// onChannelGone: un canal terminó. Es idempotente (llegan StasisEnd y ChannelDestroyed).
func (s *service) onChannelGone(ctx context.Context, chID string) {
	a, role, ok := s.reg.owner(chID)
	if !ok {
		return
	}
	switch role {
	case "agent":
		if old, ok := s.reg.remove(a.ID); ok {
			s.log.Info("agente cerró sesión", "agente", a.ID)
			s.teardown(ctx, old)
		}
	case "call":
		s.reg.update(a.ID, func(x *agent) {
			if x.CallID == chID {
				x.CallID = ""
				x.setState(stateReady) // hito 3: pasará por WRAPUP y disposición
			}
		})
		s.log.Info("llamada terminada; el puente del agente sigue activo", "agente", a.ID)
	}
}

// teardown destruye el puente de un agente y cuelga su llamada, si la hay.
func (s *service) teardown(ctx context.Context, a agent) {
	if a.CallID != "" {
		_ = s.ari.hangup(ctx, a.CallID)
	}
	if err := s.ari.destroyBridge(ctx, a.BridgeID); err != nil && !isStatus(err, 404) {
		s.log.Warn("no se pudo destruir el puente", "puente", a.BridgeID, "error", err)
	}
}

// dial origina una llamada de prueba hacia number y, al contestar, la añade al puente.
func (s *service) dial(ctx context.Context, agentID, number string) (string, error) {
	if !numberRe.MatchString(number) {
		return "", errBadNumber
	}
	callID := fmt.Sprintf("call-%s-%d", agentID, time.Now().UnixNano())
	if _, err := s.reg.reserve(agentID, callID); err != nil {
		return "", err
	}
	// "/n" evita que Asterisk optimice el canal Local fuera del puente.
	endpoint := "Local/" + number + "@" + callDialplanContext + "/n"
	if err := s.ari.originate(ctx, endpoint, callID, "call,"+agentID); err != nil {
		s.reg.update(agentID, func(a *agent) { a.CallID = ""; a.setState(stateReady) })
		return "", fmt.Errorf("originar llamada: %w", err)
	}
	s.log.Info("llamada solicitada", "agente", agentID, "numero", number, "canal", callID)
	return callID, nil
}

func (s *service) hangupCall(ctx context.Context, agentID string) error {
	a, ok := s.reg.get(agentID)
	if !ok {
		return errNoAgent
	}
	if a.CallID == "" {
		return errNoCall
	}
	return s.ari.hangup(ctx, a.CallID)
}
