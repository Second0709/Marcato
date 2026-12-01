// Marcato - aplicación de control ARI (hito 1).
// Se conecta a Asterisk por ARI, registra los eventos de la aplicación "marcato"
// y contesta los canales que entran por Stasis (extensión 700).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

type config struct {
	baseURL  string // p. ej. http://127.0.0.1:8088
	user     string
	password string
	app      string
}

func loadConfig() (config, error) {
	c := config{
		baseURL:  getenv("MARCATO_ARI_URL", "http://127.0.0.1:8088"),
		user:     getenv("MARCATO_ARI_USER", "marcato"),
		password: os.Getenv("MARCATO_ARI_PASSWORD"),
		app:      getenv("MARCATO_ARI_APP", "marcato"),
	}
	if c.password == "" {
		return c, fmt.Errorf("falta la variable de entorno MARCATO_ARI_PASSWORD")
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Subconjunto de los eventos ARI que nos interesan por ahora.
type event struct {
	Type    string   `json:"type"`
	Args    []string `json:"args"`
	Channel struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		State  string `json:"state"`
		Caller struct {
			Name   string `json:"name"`
			Number string `json:"number"`
		} `json:"caller"`
	} `json:"channel"`
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	cfg, err := loadConfig()
	if err != nil {
		log.Error("configuración", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	api := &http.Client{Timeout: 5 * time.Second}

	// Reconexión con espera creciente (1 s hasta 30 s).
	wait := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := run(ctx, log, cfg, api)
		if ctx.Err() != nil {
			break
		}
		if time.Since(started) > time.Minute {
			wait = time.Second // la conexión fue estable: reiniciar la espera
		}
		log.Warn("conexión ARI perdida; se reintenta", "error", err, "espera", wait)
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		if wait < 30*time.Second {
			wait *= 2
		}
	}
	log.Info("marcato detenido")
}

func run(ctx context.Context, log *slog.Logger, cfg config, api *http.Client) error {
	u, err := url.Parse(cfg.baseURL)
	if err != nil {
		return err
	}
	u.Scheme = map[string]string{"http": "ws", "https": "wss"}[u.Scheme]
	u.Path = "/ari/events"
	q := url.Values{}
	q.Set("app", cfg.app)
	q.Set("api_key", cfg.user+":"+cfg.password)
	u.RawQuery = q.Encode()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, u.String(), nil)
	if err != nil {
		return fmt.Errorf("conectar a ARI: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	log.Info("conectado a ARI", "app", cfg.app)

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var ev event
		if err := json.Unmarshal(data, &ev); err != nil {
			log.Warn("evento ilegible", "error", err)
			continue
		}
		log.Info("evento", "tipo", ev.Type, "canal", ev.Channel.ID,
			"nombre", ev.Channel.Name, "estado", ev.Channel.State,
			"origen", ev.Channel.Caller.Number)

		if ev.Type == "StasisStart" {
			go func(id string) {
				if err := answer(ctx, api, cfg, id); err != nil {
					log.Error("contestar canal", "canal", id, "error", err)
				} else {
					log.Info("canal contestado", "canal", id)
				}
			}(ev.Channel.ID)
		}
	}
}

func answer(ctx context.Context, api *http.Client, cfg config, channelID string) error {
	endpoint := cfg.baseURL + "/ari/channels/" + url.PathEscape(channelID) + "/answer"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(cfg.user, cfg.password)
	resp, err := api.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ARI respondió %s", resp.Status)
	}
	return nil
}
