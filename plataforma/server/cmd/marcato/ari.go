package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ariError es una respuesta de error de la API REST de Asterisk.
type ariError struct {
	Status int
	Body   string
}

func (e *ariError) Error() string {
	return fmt.Sprintf("ARI respondió %d: %s", e.Status, e.Body)
}

func isStatus(err error, status int) bool {
	var ae *ariError
	return errors.As(err, &ae) && ae.Status == status
}

// ariClient agrupa las órdenes REST de ARI que usa Marcato.
type ariClient struct {
	base string
	user string
	pass string
	app  string
	http *http.Client
}

func newARIClient(cfg config) *ariClient {
	return &ariClient{
		base: cfg.baseURL,
		user: cfg.user,
		pass: cfg.password,
		app:  cfg.app,
		http: &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *ariClient) do(ctx context.Context, method, path string, q url.Values, out any) error {
	u := c.base + "/ari" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &ariError{Status: resp.StatusCode, Body: string(b)}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *ariClient) answer(ctx context.Context, channelID string) error {
	return c.do(ctx, http.MethodPost, "/channels/"+url.PathEscape(channelID)+"/answer", nil, nil)
}

func (c *ariClient) hangup(ctx context.Context, channelID string) error {
	return c.do(ctx, http.MethodDelete, "/channels/"+url.PathEscape(channelID), nil, nil)
}

func (c *ariClient) createBridge(ctx context.Context, bridgeID, name string) error {
	q := url.Values{"type": {"mixing"}, "bridgeId": {bridgeID}, "name": {name}}
	return c.do(ctx, http.MethodPost, "/bridges", q, nil)
}

func (c *ariClient) destroyBridge(ctx context.Context, bridgeID string) error {
	return c.do(ctx, http.MethodDelete, "/bridges/"+url.PathEscape(bridgeID), nil, nil)
}

func (c *ariClient) addToBridge(ctx context.Context, bridgeID, channelID string) error {
	q := url.Values{"channel": {channelID}}
	return c.do(ctx, http.MethodPost, "/bridges/"+url.PathEscape(bridgeID)+"/addChannel", q, nil)
}

// originate crea una llamada saliente. Cuando contesta, el canal entra en la
// aplicación Stasis con appArgs como argumentos (separados por comas).
func (c *ariClient) originate(ctx context.Context, endpoint, channelID, appArgs string) error {
	q := url.Values{
		"endpoint":  {endpoint},
		"app":       {c.app},
		"appArgs":   {appArgs},
		"channelId": {channelID},
		"timeout":   {"30"},
	}
	return c.do(ctx, http.MethodPost, "/channels", q, nil)
}
