// Marcato - aplicación de control ARI (hito 2: un puente de audio por agente).
//
// Flujo de esta versión:
//  1. El agente llama a la extensión 700 -> se crea su puente y se le conecta.
//  2. POST /agents/{id}/dial origina una llamada de prueba y, al contestar,
//     la añade al puente del agente.
//  3. Al colgar la llamada, el puente (y el audio del agente) siguen activos.
package main

import (
	"context"
	"encoding/json"
	"errors"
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
	apiAddr  string // dirección de la API local de pruebas
}

func loadConfig() (config, error) {
	c := config{
		baseURL:  getenv("MARCATO_ARI_URL", "http://127.0.0.1:8088"),
		user:     getenv("MARCATO_ARI_USER", "marcato"),
		password: os.Getenv("MARCATO_ARI_PASSWORD"),
		app:      getenv("MARCATO_ARI_APP", "marcato"),
		apiAddr:  getenv("MARCATO_API_ADDR", "127.0.0.1:8080"),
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
		ID    string `json:"id"`
		Name  string `json:"name"`
		State string `json:"state"`
	} `json:"channel"`
}

func main() {
	var level slog.LevelVar
	if os.Getenv("MARCATO_LOG_LEVEL") == "debug" {
		level.Set(slog.LevelDebug)
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: &level}))

	cfg, err := loadConfig()
	if err != nil {
		log.Error("configuración", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	svc := &service{log: log, ari: newARIClient(cfg), reg: newRegistry()}

	// API local de pruebas.
	srv := &http.Server{Addr: cfg.apiAddr, Handler: newAPI(svc), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Info("API local escuchando", "direccion", cfg.apiAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("API local", "error", err)
			stop()
		}
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	// Conexión a ARI con reconexión y espera creciente (1 s hasta 30 s).
	wait := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := run(ctx, svc, cfg)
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

func run(ctx context.Context, svc *service, cfg config) error {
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

	// Tras una reconexión el estado previo ya no es fiable.
	// Pendiente (hito 3): reconstruirlo desde Asterisk en lugar de descartarlo.
	svc.reg.clear()
	svc.log.Info("conectado a ARI", "app", cfg.app)

	// Los eventos se procesan en orden, uno a uno, para evitar carreras
	// entre, por ejemplo, StasisStart y StasisEnd de un mismo canal.
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var ev event
		if err := json.Unmarshal(data, &ev); err != nil {
			svc.log.Warn("evento ilegible", "error", err)
			continue
		}
		svc.handleEvent(ctx, ev)
	}
}
