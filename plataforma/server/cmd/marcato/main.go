// Marcato - aplicación de control ARI (hito 4: usuarios con hash e historial en PostgreSQL).
//
// Uso:
//
//	marcato                 arranca el servicio
//	marcato user <acción>   administra usuarios (ver `marcato user`)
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
	dbURL    string // MARCATO_DATABASE_URL (sin clave; la clave va en PGPASSWORD)
	svc      svcConfig
}

func loadConfig() (config, error) {
	c := config{
		baseURL:  getenv("MARCATO_ARI_URL", "http://127.0.0.1:8088"),
		user:     getenv("MARCATO_ARI_USER", "marcato"),
		password: os.Getenv("MARCATO_ARI_PASSWORD"),
		app:      getenv("MARCATO_ARI_APP", "marcato"),
		apiAddr:  getenv("MARCATO_API_ADDR", "127.0.0.1:8080"),
		dbURL:    os.Getenv("MARCATO_DATABASE_URL"),
	}
	if c.password == "" {
		return c, fmt.Errorf("falta la variable de entorno MARCATO_ARI_PASSWORD")
	}
	if c.dbURL == "" {
		return c, fmt.Errorf("falta la variable de entorno MARCATO_DATABASE_URL (p. ej. postgres://marcato@127.0.0.1:5432/marcato?sslmode=disable; la clave va en PGPASSWORD)")
	}
	c.svc = defaultSvcConfig()
	c.svc.testPage = os.Getenv("MARCATO_ENABLE_TEST_PAGE") == "1"
	c.svc.sipDynamic = os.Getenv("MARCATO_SIP_DYNAMIC") == "1"
	if v := os.Getenv("MARCATO_GRACE_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 600 {
			return c, fmt.Errorf("MARCATO_GRACE_SECONDS debe ser un entero entre 1 y 600")
		}
		c.svc.grace = time.Duration(n) * time.Second
	}
	if v := os.Getenv("MARCATO_CRED_CHECK_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 300 {
			return c, fmt.Errorf("MARCATO_CRED_CHECK_SECONDS debe ser un entero entre 1 y 300")
		}
		c.svc.credCheck = time.Duration(n) * time.Second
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
	Cause    int    `json:"cause"` // en ChannelDestroyed: causa de colgado Q.850
	CauseTxt string `json:"cause_txt"`
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "user" {
		os.Exit(runUserCommand(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}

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

	if os.Getenv("MARCATO_AGENTS") != "" {
		log.Warn("MARCATO_AGENTS ya no se usa: los usuarios están en la base de datos (marcato user add)")
	}
	dbCtx, dbCancel := context.WithTimeout(ctx, 30*time.Second)
	store, err := openPG(dbCtx, cfg.dbURL)
	dbCancel()
	if err != nil {
		log.Error("base de datos", "error", err)
		os.Exit(1)
	}
	if n, err := store.CloseOrphanSessions(ctx); err != nil {
		log.Error("no se pudieron cerrar las sesiones huérfanas", "error", err)
	} else if n > 0 {
		log.Warn("sesiones de agente que quedaron abiertas se cerraron", "cantidad", n)
	}

	svc := newService(log, newARIClient(cfg), cfg.svc, store)
	if cfg.svc.sipDynamic {
		svc.sip = newARISIPCreds(svc.ari)
		log.Info("credenciales SIP dinámicas activadas: la clave SIP de cada agente se rota en cada inicio de sesión")
	}

	// Contadores de intentos guardados: sin ellos no se atiende (un reinicio no debe borrar esperas).
	limCtx, limCancel := context.WithTimeout(ctx, 10*time.Second)
	err = svc.limits.load(limCtx)
	limCancel()
	if err != nil {
		log.Error("no se pudieron cargar los contadores de intentos", "error", err)
		os.Exit(1)
	}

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

	// Corte inmediato si cambia la clave de un agente con sesión o se le desactiva (revoke.go).
	if cfg.svc.credCheck > 0 {
		go svc.watchCredentials(ctx, cfg.svc.credCheck)
	}

	// API HTTP y canal de eventos.
	if cfg.svc.testPage {
		log.Warn("página /test habilitada (MARCATO_ENABLE_TEST_PAGE=1): solo para pruebas")
	}
	srv := &http.Server{
		Addr:              cfg.apiAddr,
		Handler:           newAPI(svc),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute, // conexiones inactivas entre peticiones; no afecta al WebSocket
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		log.Info("API escuchando", "direccion", cfg.apiAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("API", "error", err)
			stop()
		}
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
	// Parada ordenada: primero se cierra la API (ya no entran peticiones que usen la base), luego
	// los agentes pasan a LOGGED_OUT (se cierran sus sesiones en el historial) y se vacía la cola
	// antes de cerrar la base.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = srv.Shutdown(shutdownCtx)
	shutdownCancel()
	svc.resetAgents("service_stop")
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	svc.closeStore(flushCtx)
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
		// El error del cliente WebSocket incluye la URL, y la URL lleva la clave de ARI.
		return fmt.Errorf("conectar a ARI: %s", redact(err.Error(), cfg.password))
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)

	// Tras una reconexión el estado previo ya no es fiable. Se descarta y se avisa
	// a los clientes. Pendiente: reconstruirlo desde Asterisk (sección 11.2).
	svc.resetAgents("ari_reconnected")
	svc.log.Info("conectado a ARI", "app", cfg.app)
	go svc.invalidateIdleSIPKeys(ctx) // aparte: no debe frenar la lectura de eventos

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

// redact quita un secreto de un texto, tal cual y codificado como en una URL.
func redact(text, secret string) string {
	if secret == "" {
		return text
	}
	for _, v := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
		text = strings.ReplaceAll(text, v, "***")
	}
	return text
}
