package main

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationLockID es la clave del bloqueo consultivo que evita que dos instancias migren a la vez.
const migrationLockID = 727274

type pgStore struct{ db *sql.DB }

// openPG abre el pool, comprueba la conexión y aplica las migraciones pendientes.
// El DSN no lleva la clave: la toma de PGPASSWORD (como hace la clave de ARI con su variable).
func openPG(ctx context.Context, dsn string) (*pgStore, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("base de datos: %w", err)
	}
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("conectar a la base de datos: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return &pgStore{db: db}, nil
}

func (p *pgStore) Close() error                   { return p.db.Close() }
func (p *pgStore) Ping(ctx context.Context) error { return p.db.PingContext(ctx) }

// migrate aplica en orden los archivos migrations/NNNN_*.sql que falten, cada uno en su transacción.
func migrate(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("migraciones: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockID); err != nil {
		return fmt.Errorf("migraciones: bloqueo: %w", err)
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockID)

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("migraciones: %w", err)
	}
	applied := map[int]bool{}
	rows, err := conn.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("migraciones: %w", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		prefix, _, _ := strings.Cut(name, "_")
		ver, err := strconv.Atoi(prefix)
		if err != nil {
			return fmt.Errorf("migraciones: el nombre %q debe empezar por un número", name)
		}
		if applied[ver] {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migración %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, ver); err != nil {
			tx.Rollback()
			return fmt.Errorf("migración %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migración %s: %w", name, err)
		}
	}
	return nil
}

// pgErr clasifica un error de la base: las violaciones de datos (clases 22 y 23 de SQLSTATE)
// no mejoran al reintentar.
func pgErr(err error) error {
	var pe *pq.Error
	if errors.As(err, &pe) {
		if c := string(pe.Code.Class()); c == "22" || c == "23" {
			return fmt.Errorf("%w: %w", errPermanent, err)
		}
	}
	return err
}

func isUnique(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && pe.Code == "23505"
}

// --- usuarios ---

func (p *pgStore) UserCredentials(ctx context.Context, username string) (string, string, bool, error) {
	var hash, role string
	err := p.db.QueryRowContext(ctx, `SELECT password_hash, role FROM users WHERE username = $1 AND active`, username).Scan(&hash, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return hash, role, true, nil
}

func (p *pgStore) CreateUser(ctx context.Context, u newUser) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO users (username, name, password_hash, role) VALUES ($1, $2, $3, $4)`,
		u.Username, u.Name, u.Hash, u.Role)
	if isUnique(err) {
		return ErrUserExists
	}
	return err
}

func (p *pgStore) exec1(ctx context.Context, q string, args ...any) error {
	res, err := p.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (p *pgStore) SetPassword(ctx context.Context, username, hash string) error {
	return p.exec1(ctx, `UPDATE users SET password_hash = $2 WHERE username = $1`, username, hash)
}

func (p *pgStore) SetActive(ctx context.Context, username string, active bool) error {
	return p.exec1(ctx, `UPDATE users SET active = $2 WHERE username = $1`, username, active)
}

func (p *pgStore) SetRole(ctx context.Context, username, role string) error {
	return p.exec1(ctx, `UPDATE users SET role = $2 WHERE username = $1`, username, role)
}

func (p *pgStore) Usernames(ctx context.Context) ([]string, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT username FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- intentos de inicio de sesión ---

func (p *pgStore) LoadLimits(ctx context.Context, since time.Time) ([]limitRow, error) {
	if _, err := p.db.ExecContext(ctx, `DELETE FROM login_limits WHERE GREATEST(last_fail, blocked_until) <= $1`, since); err != nil {
		return nil, err
	}
	rows, err := p.db.QueryContext(ctx, `SELECT key, fails, blocked_until, last_fail FROM login_limits`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []limitRow
	for rows.Next() {
		var r limitRow
		if err := rows.Scan(&r.Key, &r.Fails, &r.BlockedUntil, &r.LastFail); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *pgStore) SaveLimit(ctx context.Context, r limitRow) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO login_limits (key, fails, blocked_until, last_fail) VALUES ($1, $2, $3, $4)
		ON CONFLICT (key) DO UPDATE SET fails = $2, blocked_until = $3, last_fail = $4`, r.Key, r.Fails, r.BlockedUntil, r.LastFail)
	return err
}

func (p *pgStore) DeleteLimit(ctx context.Context, key string) error {
	_, err := p.db.ExecContext(ctx, `DELETE FROM login_limits WHERE key = $1`, key)
	return err
}

// --- historial ---

func (p *pgStore) OpenSession(ctx context.Context, s sessionRec) error {
	res, err := p.db.ExecContext(ctx, `INSERT INTO agent_sessions (id, user_id, started_at, origin_addr)
		SELECT $1::uuid, id, $3::timestamptz, NULLIF($4::text, '') FROM users WHERE username = $2`, s.ID, s.Username, s.Start, s.Origin)
	if err != nil {
		return pgErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %w (%s)", errPermanent, ErrUserNotFound, s.Username)
	}
	return nil
}

func (p *pgStore) CloseSession(ctx context.Context, id string, end time.Time, reason string) error {
	_, err := p.db.ExecContext(ctx, `UPDATE agent_sessions SET ended_at = $2, end_reason = $3
		WHERE id = $1 AND ended_at IS NULL`, id, end, reason)
	return pgErr(err)
}

func (p *pgStore) AppendState(ctx context.Context, e stateLogEntry) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO agent_state_log (session_id, state, reason, started_at, ended_at, duration_ms)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6)`,
		e.SessionID, e.State, e.Reason, e.Start, e.End, e.Duration.Milliseconds())
	return pgErr(err)
}

func (p *pgStore) SaveDisposition(ctx context.Context, d dispositionRec) error {
	var endedBy sql.NullString
	var cause, dur sql.NullInt32
	var answered sql.NullBool
	if d.HasCall {
		endedBy = sql.NullString{String: d.EndedBy, Valid: true}
		cause = sql.NullInt32{Int32: int32(d.Cause), Valid: true}
		dur = sql.NullInt32{Int32: int32(d.DurationS), Valid: true}
		answered = sql.NullBool{Bool: d.Answered, Valid: true}
	}
	var session any
	if d.SessionID != "" {
		session = d.SessionID
	}
	res, err := p.db.ExecContext(ctx, `INSERT INTO dispositions
		(session_id, user_id, code, note, next_state, pause_reason, suggested, ended_by, cause, answered, duration_s, created_at)
		SELECT $1::uuid, id, $3::text, $4::text, $5::text, NULLIF($6::text, ''), NULLIF($7::text, ''), $8::text, $9::int, $10::boolean, $11::int, $12::timestamptz FROM users WHERE username = $2`,
		session, d.Username, d.Code, d.Note, d.Next, d.PauseReason, d.Suggested, endedBy, cause, answered, dur, d.At)
	if err != nil {
		return pgErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %w (%s)", errPermanent, ErrUserNotFound, d.Username)
	}
	return nil
}

func (p *pgStore) CloseOrphanSessions(ctx context.Context) (int64, error) {
	res, err := p.db.ExecContext(ctx, `UPDATE agent_sessions s
		SET ended_at = COALESCE((SELECT max(l.ended_at) FROM agent_state_log l WHERE l.session_id = s.id), s.started_at),
		    end_reason = 'service_restart'
		WHERE s.ended_at IS NULL`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
