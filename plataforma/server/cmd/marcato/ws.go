package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/coder/websocket"
)

// envelope es el formato de todo mensaje del cliente al servidor (sección 10.1).
// id es único por mensaje: si el cliente lo reenvía tras una reconexión no se ejecuta dos veces.
type envelope struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

const (
	helloTimeout = 5 * time.Second
	maxMsgBytes  = 16 << 10
)

// handleWS atiende una conexión de eventos. El primer mensaje debe ser session.hello con el
// token de sesión, para que el token no viaje en la URL ni quede en registros.
func (s *service) handleWS(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, nil) // por defecto exige mismo origen
	if err != nil {
		s.log.Warn("WebSocket rechazado", "error", err)
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(maxMsgBytes)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	helloCtx, helloCancel := context.WithTimeout(ctx, helloTimeout)
	_, data, err := ws.Read(helloCtx)
	helloCancel()
	var hello struct {
		Type    string `json:"type"`
		Payload struct {
			Token string `json:"token"`
		} `json:"payload"`
	}
	if err != nil || json.Unmarshal(data, &hello) != nil || hello.Type != "session.hello" {
		_ = ws.Close(websocket.StatusPolicyViolation, "se esperaba session.hello")
		return
	}

	conn := newWSConn(func(code websocket.StatusCode, reason string) { _ = ws.Close(code, reason) })
	sess, err := s.attach(hello.Payload.Token, conn)
	if err != nil {
		code, msg := errorCode(err)
		b, _ := json.Marshal(outMsg{Type: "error", TS: time.Now().UTC(), Payload: errBody{Code: code, Message: msg}})
		wctx, wcancel := context.WithTimeout(ctx, 2*time.Second)
		_ = ws.Write(wctx, websocket.MessageText, b)
		wcancel()
		_ = ws.Close(closeExpired, "no autorizado")
		return
	}
	s.log.Info("conexión de eventos abierta", "agente", sess.agentID)
	defer func() {
		s.detach(sess, conn)
		s.log.Info("conexión de eventos cerrada", "agente", sess.agentID)
	}()

	// Escritora única: vacía la cola y manda el latido (ping) para detectar conexiones caídas.
	go func() {
		defer cancel()
		tick := time.NewTicker(s.cfg.pingEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case b := <-conn.out:
				if b == nil { // fin ordenado: todo lo anterior ya se escribió
					_ = ws.Close(closeExpired, revokeLogout)
					return
				}
				wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
				err := ws.Write(wctx, websocket.MessageText, b)
				wcancel()
				if err != nil {
					return
				}
			case <-tick.C:
				pctx, pcancel := context.WithTimeout(ctx, s.cfg.pingTimeout)
				err := ws.Ping(pctx)
				pcancel()
				if err != nil {
					s.log.Warn("sin respuesta al latido; se cierra la conexión", "agente", sess.agentID)
					return
				}
			}
		}
	}()

	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			if !errors.Is(err, context.Canceled) && websocket.CloseStatus(err) == -1 {
				s.log.Debug("lectura terminada", "agente", sess.agentID, "error", err)
			}
			return
		}
		var env envelope
		if err := json.Unmarshal(data, &env); err != nil {
			s.reply(conn, ackMsg{Type: "ack", OK: false, Error: &errBody{Code: "bad_request", Message: "mensaje ilegible"}})
			continue
		}
		ack := s.dispatch(sess, env)
		s.reply(conn, ack)
		if env.Type == "agent.logout" && ack.OK && !s.alive(sess) {
			// La sesión ya no existe: avisar y cerrar cuando la confirmación haya salido.
			b, _ := json.Marshal(outMsg{Type: "session.expired", TS: time.Now().UTC(), Payload: map[string]string{"reason": revokeLogout}})
			conn.enqueue(b)
			conn.enqueue(nil)
		}
	}
}

func (s *service) reply(c *wsConn, a ackMsg) {
	a.Type, a.TS = "ack", time.Now().UTC()
	b, err := json.Marshal(a)
	if err != nil {
		s.log.Error("no se pudo serializar la confirmación", "error", err)
		return
	}
	c.enqueue(b)
}

// dispatch ejecuta un comando una sola vez por id y devuelve su confirmación.
func (s *service) dispatch(sess *session, env envelope) ackMsg {
	if env.ID == "" || len(env.ID) > 64 {
		return ackMsg{OK: false, Error: &errBody{Code: "bad_request", Message: "cada mensaje necesita un id de hasta 64 caracteres"}}
	}
	if !s.alive(sess) {
		return ackMsg{Ref: env.ID, OK: false, Error: &errBody{Code: "unauthorized", Message: "sesión no válida o caducada"}}
	}
	if prev, ok := s.cachedAck(sess, env.ID); ok {
		return prev
	}
	payload, err := s.exec(sess, env)
	ack := ackMsg{Ref: env.ID, OK: err == nil, Payload: payload}
	if err != nil {
		code, msg := errorCode(err)
		if code == "internal" || code == "ari_error" {
			s.log.Error("comando fallido", "agente", sess.agentID, "tipo", env.Type, "error", err)
		}
		ack.Error = &errBody{Code: code, Message: msg}
	}
	s.storeAck(sess, ack)
	return ack
}
