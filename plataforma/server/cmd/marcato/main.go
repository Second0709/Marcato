// Marcato - aplicación de control ARI (hito 3: estados del agente y canal de eventos).
//
// Flujo de esta versión:
//  1. El agente se autentica (POST /sessions) y abre el canal de eventos (GET /ws).
//  2. agent.login le abre una ventana para llamar a la extensión de audio (700);
//     al entrar se crea su puente y pasa a PAUSED.
//  3. resume/pause/dial/hangup/disposition mueven la máquina de estados (sección 8).
//  4. Cada cambio se emite como evento y se registra con su duración.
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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

type config struct {
	baseURL  string // p. ej. http://127.0.0.1:8088
	user     string
	password string
	app      string
	apiAddr  string // dirección de la API HTTP/WebSocket
	creds    map[string]string
	svc      svcConfig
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
	creds, err := parseCreds(os.Getenv("MARCATO_AGENTS"))
	if err != nil {
		return c, err
	}
	c.creds = creds
	c.svc = defaultSvcConfig()
	if v := os.Getenv("MARCATO_GRACE_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 600 {
			return c, fmt.Errorf("MARCATO_GRACE_SECONDS debe ser un entero entre 1 y 600")
		}
		c.svc.grace = time.Duration(n) * time.Second
	}
	return c, nil
}

// parseCreds lee MARCATO_AGENTS con el formato "1001=clave1,1002=clave2".
// Es provisional: las claves no pueden contener comas. Luego vendrá PostgreSQL con hash.
func parseCreds(v string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(v) == "" {
		return nil, fmt.Errorf("falta la variable de entorno MARCATO_AGENTS (formato 1001=clave,1002=clave)")
	}
	for _, part := range strings.Split(v, ",") {
		id, pw, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || !agentIDRe.MatchString(id) || len(pw) < 8 {
			return nil, fmt.Errorf("MARCATO_AGENTS: cada entrada debe ser id=clave, con id alfanumérico y clave de 8 caracteres o más")
		}
		out[id] = pw
	}
	return out, nil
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
	Cause    int    `json:"cause"` // en ChannelDestroyed: causa de colgado Q.850
	CauseTxt string `json:"cause_txt"`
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

	svc := newService(log, newARIClient(cfg), cfg.svc, cfg.creds)

	// Limpieza periódica de sesiones caducadas.
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				svc.sweep()
			}
		}
	}()

	// API HTTP y canal de eventos.
	srv := &http.Server{Addr: cfg.apiAddr, Handler: newAPI(svc), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Info("API escuchando", "direccion", cfg.apiAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("API", "error", err)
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

	// Tras una reconexión el estado previo ya no es fiable. Se descarta y se avisa
	// a los clientes. Pendiente: reconstruirlo desde Asterisk (sección 11.2).
	svc.resetAgents("ari_reconnected")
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
