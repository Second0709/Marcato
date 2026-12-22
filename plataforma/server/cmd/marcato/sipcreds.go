package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math/big"
	"net/http"
	"net/url"
)

// Credenciales SIP dinámicas (hito 5.0, punto 2).
//
// Cada agente tiene en Asterisk un endpoint, un aor y un auth creados por ARI («push configuration»,
// guardados en AstDB). La clave del auth se rota en cada inicio de sesión de Marcato y se entrega al
// cliente una sola vez, por TLS; no se registra en ningún log ni se guarda en la base de datos.
//
// Requisitos en Asterisk: sorcery.conf con el proveedor astdb detrás de config, y que el agente NO
// esté definido en pjsip.conf: un objeto estático taparía al dinámico y la rotación no tendría efecto.

// sipCreds gestiona esas credenciales. nil en el servicio = desactivadas.
type sipCreds interface {
	// Provision deja listos el endpoint, el aor y el auth del agente (creándolos si faltan) y rota su
	// clave. Devuelve la clave nueva, que solo debe entregarse al cliente que acaba de iniciar sesión.
	Provision(ctx context.Context, agentID string) (string, error)
	// Invalidate rota la clave a un valor aleatorio que nadie conoce. No crea nada si el agente no existe.
	Invalidate(ctx context.Context, agentID string) error
}

const (
	sipKeyLen      = 32
	sipKeyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	sipConfigBase  = "/asterisk/config/dynamic/res_pjsip"
)

// newSIPKey genera una clave aleatoria de 32 caracteres alfanuméricos con crypto/rand.
func newSIPKey() (string, error) {
	b := make([]byte, sipKeyLen)
	max := big.NewInt(int64(len(sipKeyAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = sipKeyAlphabet[n.Int64()]
	}
	return string(b), nil
}

// Los objetos dinámicos no heredan plantillas de pjsip.conf: se envían las opciones expandidas.
// Equivale a [agent-webrtc](!) + el endpoint del agente, con webrtc=yes expandido.
var (
	sipAORFields      = [][2]string{{"max_contacts", "1"}, {"remove_existing", "yes"}}
	sipEndpointFields = [][2]string{
		{"context", "marcato-agents"}, {"allow", "!all,ulaw,alaw"}, {"direct_media", "no"},
		{"use_avpf", "yes"}, {"media_encryption", "dtls"}, {"dtls_verify", "fingerprint"},
		{"dtls_setup", "actpass"}, {"dtls_auto_generate_cert", "yes"}, {"ice_support", "yes"},
		{"media_use_received_transport", "yes"}, {"rtcp_mux", "yes"}, {"bundle", "yes"},
	}
)

// ariSIPCreds implementa sipCreds sobre la API de configuración dinámica de ARI.
type ariSIPCreds struct{ ari *ariClient }

func newARISIPCreds(c *ariClient) *ariSIPCreds { return &ariSIPCreds{ari: c} }

func (p *ariSIPCreds) putAuth(ctx context.Context, id, key string) error {
	return p.ari.putConfig(ctx, "auth", id, [][2]string{
		{"auth_type", "userpass"}, {"username", id}, {"password", key},
	})
}

func (p *ariSIPCreds) Provision(ctx context.Context, id string) (string, error) {
	key, err := newSIPKey()
	if err != nil {
		return "", err
	}
	exists, err := p.ari.configExists(ctx, "endpoint", id)
	if err != nil {
		return "", fmt.Errorf("consultando el endpoint del agente: %w", err)
	}
	// Orden obligatorio al crear: auth -> aor -> endpoint. La clave queda vigente con el primer PUT.
	if err := p.putAuth(ctx, id, key); err != nil {
		return "", fmt.Errorf("rotando la clave SIP: %w", err)
	}
	if !exists {
		if err := p.ari.putConfig(ctx, "aor", id, sipAORFields); err != nil {
			return "", fmt.Errorf("creando el aor: %w", err)
		}
		fields := append([][2]string{{"auth", id}, {"aors", id}}, sipEndpointFields...)
		if err := p.ari.putConfig(ctx, "endpoint", id, fields); err != nil {
			return "", fmt.Errorf("creando el endpoint: %w", err)
		}
	}
	return key, nil
}

func (p *ariSIPCreds) Invalidate(ctx context.Context, id string) error {
	exists, err := p.ari.configExists(ctx, "endpoint", id)
	if err != nil {
		return fmt.Errorf("consultando el endpoint del agente: %w", err)
	}
	if !exists {
		return nil
	}
	key, err := newSIPKey()
	if err != nil {
		return err
	}
	return p.putAuth(ctx, id, key)
}

// putConfig crea o actualiza un objeto de res_pjsip por ARI. La respuesta de ARI trae los campos
// (incluida la clave): se descarta sin leerla, y el error nunca incluye su cuerpo.
func (c *ariClient) putConfig(ctx context.Context, class, id string, fields [][2]string) error {
	type field struct {
		Attribute string `json:"attribute"`
		Value     string `json:"value"`
	}
	body := struct {
		Fields []field `json:"fields"`
	}{}
	for _, f := range fields {
		body.Fields = append(body.Fields, field{f[0], f[1]})
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	u := c.base + "/ari" + sipConfigBase + "/" + class + "/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.user, c.pass)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return &ariError{Status: resp.StatusCode, Body: "(cuerpo omitido)"}
	}
	return nil
}

// configExists dice si existe un objeto de res_pjsip (estático o dinámico) por ARI.
func (c *ariClient) configExists(ctx context.Context, class, id string) (bool, error) {
	err := c.do(ctx, http.MethodGet, sipConfigBase+"/"+class+"/"+url.PathEscape(id), nil, nil)
	switch {
	case err == nil:
		return true, nil
	case isStatus(err, 404):
		return false, nil
	default:
		return false, err
	}
}

// lockAgent serializa, por agente, la rotación de su clave SIP con la creación de su sesión y con
// su revocación. Sin esto, dos inicios de sesión simultáneos podrían dejar vigente la clave de uno
// y la sesión del otro. Son 64 cerrojos repartidos por hash: no hace falta limpiarlos.
func (s *service) lockAgent(id string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	m := &s.agentMu[h.Sum32()%uint32(len(s.agentMu))]
	m.Lock()
	return m.Unlock
}
