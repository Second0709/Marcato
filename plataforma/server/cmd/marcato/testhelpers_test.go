package main

import (
	"context"
	"time"
)

func (s *service) checkPassword(ctx context.Context, id, password string) (bool, error) {
	r, err := s.authenticate(ctx, id, password)
	return r.ok, err
}

func (s *service) checkPasswordStamp(ctx context.Context, id, password string) (bool, string, error) {
	r, err := s.authenticate(ctx, id, password)
	return r.ok, r.stamp, err
}

// Atajos de las pruebas: sesión de un agente sin pasar por POST /sessions.
func (s *service) newSession(agentID string) (string, time.Time, error) {
	return s.openSession(agentID, "", roleAgent, "")
}

func (s *service) newSessionFrom(agentID, origin string) (string, time.Time, error) {
	return s.openSession(agentID, origin, roleAgent, "")
}

func (s *service) setSessionStamp(token, stamp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.sessions[token]; sess != nil {
		sess.stamp = stamp
	}
}
