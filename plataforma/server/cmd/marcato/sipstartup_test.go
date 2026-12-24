package main

import (
	"context"
	"testing"
)

func TestAlArrancarSeInvalidanLasClavesSinSesion(t *testing.T) {
	e, _, _ := entraConSIP(t) // el 1001 recibe una clave
	ctx := context.Background()
	clave := e.ari.lastPutPass

	e.s.invalidateIdleSIPKeys(ctx)
	if e.ari.lastPutPass != clave {
		t.Fatal("con la sesión abierta no se toca su clave")
	}

	// Reinicio: un servicio nuevo sin sesiones, con el mismo Asterisk y la misma base.
	s := newService(e.s.log, e.s.ari, e.s.cfg, e.st)
	s.sip = newARISIPCreds(s.ari)
	s.invalidateIdleSIPKeys(ctx)
	if e.ari.lastPutPass == clave {
		t.Fatal("la clave anterior al reinicio seguía vigente")
	}
}
