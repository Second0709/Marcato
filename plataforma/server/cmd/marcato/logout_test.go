package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func entraConSIP(t *testing.T) (*entorno, string, *session) {
	e := nuevoEntorno(t)
	e.s.sip = newARISIPCreds(e.s.ari)
	var r struct{ Token string }
	json.Unmarshal(e.login(ip1, "1001", pw1).Body.Bytes(), &r)
	sess := e.s.sessions[r.Token]
	if sess == nil || e.ari.lastPutPass == "" {
		t.Fatal("sin sesión o sin clave SIP")
	}
	return e, r.Token, sess
}

func TestLogoutCierraSesionEInvalidaClaveSIP(t *testing.T) {
	for _, conAudio := range []bool{false, true} {
		e, tok, sess := entraConSIP(t)
		if conAudio {
			e.s.dispatch(sess, envelope{ID: "l", Type: "agent.login"})
		}
		clave := e.ari.lastPutPass
		if a := e.s.dispatch(sess, envelope{ID: "o", Type: "agent.logout"}); !a.OK {
			t.Fatalf("%+v", a)
		}
		if e.ari.lastPutPass == clave {
			t.Fatal("la clave SIP seguía igual tras Logout")
		}
		if _, err := e.s.attach(tok, newWSConn(nil)); err == nil || e.s.alive(sess) {
			t.Fatal("la sesión debía quedar cerrada")
		}
		if a := e.s.dispatch(sess, envelope{ID: "l2", Type: "agent.login"}); codigo(a) != "unauthorized" {
			t.Fatalf("%+v", a)
		}
	}
}

func TestLogoutDeSesionReemplazadaNoCortaLaNueva(t *testing.T) {
	e, _, vieja := entraConSIP(t)
	e.login(ip1, "1001", pw1)
	clave := e.ari.lastPutPass
	if _, err := e.s.cmdLogout("1001", true, vieja); err == nil {
		t.Fatal("debía rechazarse")
	}
	if e.ari.lastPutPass != clave || e.s.byAgent["1001"] == nil {
		t.Fatal("se cortó la sesión nueva")
	}
}

func TestCaducidadInvalidaClaveSIP(t *testing.T) {
	e, _, sess := entraConSIP(t)
	clave := e.ari.lastPutPass
	e.s.sweep()
	if !e.s.alive(sess) || e.ari.lastPutPass != clave {
		t.Fatal("una sesión vigente no se toca")
	}
	e.s.mu.Lock()
	sess.expires = time.Now().Add(-time.Second)
	e.s.mu.Unlock()
	e.s.sweep()
	if e.s.byAgent["1001"] != nil || e.ari.lastPutPass == clave {
		t.Fatal("la caducidad debía cerrar la sesión e invalidar la clave")
	}
}

func TestWSLogoutConfirmaAntesDeCerrar(t *testing.T) {
	for i := 0; i < 20; i++ {
		e := newWSEnv(t)
		tok := e.token(t, "1001", "clave-de-1001")
		c, ctx := e.dial(t)
		hello(t, c, ctx, tok)
		read(t, c, ctx) // snapshot
		cmd(t, c, ctx, "o", "agent.logout", nil)
		if a := read(t, c, ctx); a.Type != "ack" || !a.OK || a.Ref != "o" {
			t.Fatalf("primero la confirmación: %+v", a)
		}
		if m := read(t, c, ctx); m.Type != "session.expired" {
			t.Fatalf("luego el aviso: %+v", m)
		}
		if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != closeExpired {
			t.Fatalf("cierre: %v", err)
		}
	}
}
