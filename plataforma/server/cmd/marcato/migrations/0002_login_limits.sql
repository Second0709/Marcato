-- Marcato: límite de intentos de inicio de sesión (hito 5.0, punto 5).
-- Se guarda para que reiniciar el servicio no borre los contadores ni las esperas.
-- key es un SHA-256: aquí no queda el texto que se tecleó como usuario.
-- Para desbloquear a mano: DELETE FROM login_limits; y reiniciar el servicio.
CREATE TABLE login_limits (
    key           text        PRIMARY KEY,
    fails         integer     NOT NULL CHECK (fails > 0),
    blocked_until timestamptz NOT NULL,
    last_fail     timestamptz NOT NULL
);
