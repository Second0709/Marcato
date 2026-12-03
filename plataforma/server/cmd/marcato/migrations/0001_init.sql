-- Marcato: esquema inicial (hito 4, primera parte).
-- Sección 7.1 (users) y 7.3 (agent_sessions, agent_state_log) del documento técnico, más
-- una tabla provisional de disposiciones que más adelante se integrará con calls y notes.

CREATE TABLE users (
    id            bigserial PRIMARY KEY,
    username      text        NOT NULL UNIQUE CHECK (username ~ '^[A-Za-z0-9_-]{1,32}$'),
    name          text        NOT NULL DEFAULT '',
    password_hash text        NOT NULL,
    role          text        NOT NULL DEFAULT 'agent' CHECK (role IN ('agent', 'supervisor', 'admin')),
    active        boolean     NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Una fila por sesión de audio del agente: desde que entra a su puente hasta LOGGED_OUT.
CREATE TABLE agent_sessions (
    id          uuid        PRIMARY KEY,
    user_id     bigint      NOT NULL REFERENCES users (id),
    started_at  timestamptz NOT NULL,
    ended_at    timestamptz,
    end_reason  text,
    origin_addr text
);
CREATE INDEX agent_sessions_user_started ON agent_sessions (user_id, started_at DESC);

-- Estados terminados con su duración (de aquí salen los reportes de productividad).
CREATE TABLE agent_state_log (
    id          bigserial   PRIMARY KEY,
    session_id  uuid        NOT NULL REFERENCES agent_sessions (id),
    state       text        NOT NULL CHECK (state IN ('PAUSED', 'READY', 'DIALING', 'IN_CALL', 'WRAPUP', 'DISCONNECTED')),
    reason      text,
    started_at  timestamptz NOT NULL,
    ended_at    timestamptz NOT NULL,
    duration_ms bigint      NOT NULL CHECK (duration_ms >= 0)
);
CREATE INDEX agent_state_log_session ON agent_state_log (session_id, started_at);
CREATE INDEX agent_state_log_started ON agent_state_log (started_at);

-- Provisional: la disposición con el resumen de la llamada. Sin calls ni leads todavía.
CREATE TABLE dispositions (
    id           bigserial   PRIMARY KEY,
    session_id   uuid        REFERENCES agent_sessions (id),
    user_id      bigint      NOT NULL REFERENCES users (id),
    code         text        NOT NULL,
    note         text        NOT NULL DEFAULT '',
    next_state   text        NOT NULL CHECK (next_state IN ('ready', 'pause')),
    pause_reason text,
    suggested    text,
    ended_by     text,
    cause        integer,
    answered     boolean,
    duration_s   integer,
    created_at   timestamptz NOT NULL
);
CREATE INDEX dispositions_user_created ON dispositions (user_id, created_at);
