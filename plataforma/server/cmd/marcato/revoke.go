package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Revocación de credenciales.
//
// Cuando cambian las credenciales de un agente (su clave de Marcato, o su clave SIP cuando se
// rote por ARI) se corta de inmediato todo lo suyo: la sesión y el canal de eventos, la llamada
// en curso o en marcación, su canal de audio y su puente. Después se comprueba en Asterisk que no
// quede ningún canal suyo vivo: ni el de su extensión SIP (PJSIP/<agente>-…) ni nadie en su puente.
//
// Todo pasa por revokeAgent, para que cualquier motivo de revocación (clave de Marcato, clave SIP,
// usuario desactivado, orden de un administrador) deje al agente exactamente igual de cortado.

const (
	revokeCredentialsChanged = "credentials_changed" // se cambió su clave
	revokeUserDisabled       = "user_disabled"       // se desactivó (o borró) el usuario
	revokeLogout             = "logout"              // el agente pulsó Logout
	revokeExpired            = "expired"             // caducó su sesión
)

// sweepPause es la espera entre pasadas de la comprobación final de canales (variable para las pruebas).
var sweepPause = 300 * time.Millisecond

// credStamp resume las credenciales vigentes de un usuario. Cambia si se cambia la clave (el hash
// lleva una sal aleatoria, así que ni siquiera volver a poner la misma pasa inadvertido) o el rol.
func credStamp(hash, role string) string {
	sum := sha256.Sum256([]byte(hash + "\x00" + role))
	return hex.EncodeToString(sum[:8])
}

// revokeAgent corta de inmediato todo lo del agente. Es idempotente.
func (s *service) revokeAgent(agentID, reason string) { s.revoke(agentID, "", reason) }

// revokeSIPRotated es el motivo cuando un nuevo inicio de sesión rota la clave SIP: la página anterior
// ya no existe, así que se cierra lo suyo. A diferencia de los demás motivos, no invalida la clave
// (acaba de generarse una nueva para la sesión que se abre).
const revokeSIPRotated = "sip_rotated"

// revoke hace el corte, serializado por agente con su inicio de sesión. Con expect != "" solo actúa si
// la sesión del agente sigue siendo la que se midió: si entre medias volvió a iniciar sesión con la
// clave nueva, no se le corta. Devuelve false si no actuó por eso.
func (s *service) revoke(agentID, expect, reason string) bool {
	unlock := s.lockAgent(agentID)
	defer unlock()
	return s.revokeLocked(agentID, expect, reason)
}

// revokeLocked es revoke para quien ya tiene el bloqueo del agente (lockAgent).
func (s *service) revokeLocked(agentID, expect, reason string) bool {
	bridgeID := "agent-" + agentID

	s.mu.Lock()
	sess := s.byAgent[agentID]
	if expect != "" && (sess == nil || sess.stamp != expect) {
		s.mu.Unlock()
		return false
	}
	var snap agent
	a := s.agents[agentID]
	hadAgent := a != nil
	if hadAgent {
		snap = *a
		s.removeAgentLocked(a, reason) // LOGGED_OUT con el motivo, y cierra su fila de historial
	}
	if sess != nil {
		if reason == revokeLogout {
			sess.conn = nil // la conexión la cierra handleWS después de entregar la confirmación
		}
		s.dropSessionLocked(sess, reason) // session.expired y corte del canal de eventos
	}
	s.mu.Unlock()

	ctx, cancel := ariCtx()
	defer cancel()
	// Primero se invalida la clave SIP: así el cliente no puede volver a registrarse ni a llamar
	// mientras se cuelga lo que tenía abierto.
	if s.sip != nil && reason != revokeSIPRotated {
		if err := s.sip.Invalidate(ctx, agentID); err != nil {
			s.log.Error("no se pudo invalidar la clave SIP del agente", "agente", agentID, "motivo", reason, "error", err)
		}
	}
	// Quién había en su puente, antes de destruirlo (incluye tramos que el servicio no conociera).
	members, err := s.ari.bridgeChannels(ctx, bridgeID)
	if err != nil && !isStatus(err, 404) {
		s.log.Warn("no se pudo consultar el puente del agente", "agente", agentID, "error", err)
	}
	if hadAgent {
		s.teardown(ctx, snap, true)
	}
	left, hung := s.sweepAgentChannels(ctx, agentID, members)
	if err := s.ari.destroyBridge(ctx, bridgeID); err != nil && !isStatus(err, 404) {
		s.log.Warn("no se pudo destruir el puente del agente", "agente", agentID, "error", err)
	}

	acted := hadAgent || sess != nil || len(members) > 0 || hung > 0
	switch {
	case left > 0:
		s.log.Error("INCIDENCIA: tras revocar al agente siguen vivos canales suyos", "agente", agentID, "motivo", reason, "canales", left)
	case left < 0:
		s.log.Error("INCIDENCIA: no se pudo comprobar que el agente quedara sin canales", "agente", agentID, "motivo", reason)
	case acted && (reason == revokeLogout || reason == revokeSIPRotated || reason == revokeExpired):
		s.log.Info("sesión y audio del agente cerrados", "agente", agentID, "motivo", reason, "con_audio", hadAgent, "llamada", snap.callID != "")
	case acted:
		s.log.Warn("credenciales del agente revocadas: sesión y llamadas cortadas",
			"agente", agentID, "motivo", reason, "con_audio", hadAgent, "llamada", snap.callID != "")
	default:
		s.log.Debug("revocación sin nada que cortar", "agente", agentID, "motivo", reason)
	}
	return true
}

// sweepAgentChannels cuelga cualquier canal que Asterisk todavía tenga del agente: los de su
// extensión SIP, los que siguiera teniendo en su puente (known) y los que aparezcan mientras tanto.
// Repite hasta que no quede ninguno. Devuelve cuántos seguían vivos al terminar (0 = todo cortado;
// -1 si no se pudo consultar a Asterisk) y cuántos canales distintos tuvo que colgar.
func (s *service) sweepAgentChannels(ctx context.Context, agentID string, known []string) (left, hung int) {
	prefix := "PJSIP/" + agentID + "-"
	ids := map[string]bool{}
	for _, id := range known {
		ids[id] = true
	}
	cut := map[string]bool{}
	alive := func() (map[string]bool, error) {
		chans, err := s.ari.listChannels(ctx)
		if err != nil {
			return nil, err
		}
		out := map[string]bool{}
		for _, c := range chans {
			if ids[c.ID] || strings.HasPrefix(c.Name, prefix) {
				ids[c.ID] = true
				out[c.ID] = true
			}
		}
		return out, nil
	}
	for pass := 0; pass < 3; pass++ {
		live, err := alive()
		if err != nil {
			s.log.Error("no se pudo listar los canales de Asterisk", "agente", agentID, "error", err)
			for id := range ids { // al menos lo conocido
				_ = s.ari.hangup(ctx, id)
			}
			return -1, len(cut)
		}
		if len(live) == 0 {
			return 0, len(cut)
		}
		for id := range live {
			cut[id] = true
			if err := s.ari.hangup(ctx, id); err != nil && !isStatus(err, 404) {
				s.log.Warn("no se pudo colgar un canal del agente", "agente", agentID, "canal", id, "error", err)
			}
		}
		time.Sleep(sweepPause)
	}
	live, err := alive()
	if err != nil {
		return -1, len(cut)
	}
	return len(live), len(cut)
}

// checkCredentials comprueba, para cada agente con sesión, que su clave no cambió ni se le
// desactivó desde que inició sesión, y revoca a los que sí. Si no puede leer la base no corta
// nada: el audio no debe depender de PostgreSQL.
func (s *service) checkCredentials(ctx context.Context) {
	type item struct{ id, stamp string }
	s.mu.Lock()
	var items []item
	for id, sess := range s.byAgent {
		if sess.stamp != "" {
			items = append(items, item{id, sess.stamp})
		}
	}
	s.mu.Unlock()

	for _, it := range items {
		hash, role, ok, err := s.store.UserCredentials(ctx, it.id)
		if err != nil {
			s.warnCredentialsCheck(err)
			return
		}
		switch {
		case !ok:
			s.revoke(it.id, it.stamp, revokeUserDisabled)
		case credStamp(hash, role) != it.stamp:
			s.revoke(it.id, it.stamp, revokeCredentialsChanged)
		}
	}
}

func (s *service) warnCredentialsCheck(err error) {
	s.mu.Lock()
	quiet := time.Since(s.credErrLog) < time.Minute
	if !quiet {
		s.credErrLog = time.Now()
	}
	s.mu.Unlock()
	if !quiet {
		s.log.Warn("no se pudo comprobar las credenciales de los agentes; no se corta nada", "error", err)
	}
}

// watchCredentials ejecuta checkCredentials cada "every" hasta que ctx termine.
func (s *service) watchCredentials(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			s.checkCredentials(cctx)
			cancel()
		}
	}
}
