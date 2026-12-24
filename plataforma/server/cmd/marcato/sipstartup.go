package main

import (
	"context"
	"time"
)

// invalidateIdleSIPKeys invalida la clave SIP de todo usuario que no tenga una sesión abierta.
// Se llama cada vez que se conecta con Asterisk: tras un reinicio no queda ninguna sesión, así
// que las claves entregadas antes dejan de valer, y de paso se reintenta lo que no se pudo
// invalidar con Asterisk caído. Las sesiones abiertas no se tocan.
func (s *service) invalidateIdleSIPKeys(ctx context.Context) {
	if s.sip == nil {
		return
	}
	listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	users, err := s.store.Usernames(listCtx)
	cancel()
	if err != nil {
		s.log.Error("no se pudieron invalidar las claves SIP antiguas", "error", err)
		return
	}
	failed := 0
	for _, id := range users {
		if ctx.Err() != nil {
			return
		}
		if err := s.invalidateIfIdle(ctx, id); err != nil {
			failed++
			s.log.Error("no se pudo invalidar una clave SIP antigua", "agente", id, "error", err)
		}
	}
	if failed == 0 {
		s.log.Info("claves SIP sin sesión invalidadas")
	}
}

func (s *service) invalidateIfIdle(ctx context.Context, id string) error {
	// Con el cerrojo del agente no puede cruzarse con un inicio de sesión que esté rotando.
	unlock := s.lockAgent(id)
	defer unlock()
	s.mu.Lock()
	idle := s.byAgent[id] == nil
	s.mu.Unlock()
	if !idle {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.sip.Invalidate(ctx, id)
}
