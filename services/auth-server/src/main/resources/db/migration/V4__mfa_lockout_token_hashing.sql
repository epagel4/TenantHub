-- MFA (S-10): segredo TOTP cifrado com a KEK (AAD = user id); último time-step aceito bloqueia replay.
ALTER TABLE users
    ADD COLUMN mfa_secret_enc  bytea,
    ADD COLUMN mfa_enabled     boolean NOT NULL DEFAULT false,
    ADD COLUMN mfa_last_step   bigint,
    -- Bloqueio progressivo (S-01, D-04): contador de falhas e bloqueio temporário.
    ADD COLUMN failed_attempts int     NOT NULL DEFAULT 0,
    ADD COLUMN locked_until    timestamptz;

-- Códigos de recuperação: só o SHA-256 (80 bits de entropia por código), uso único.
CREATE TABLE recovery_codes (
    user_id   uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash varchar(64) NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

-- Refresh tokens já consumidos, por família (= linha de oauth2_authorization). Ver de novo um
-- destes hashes é reuso: a família inteira é revogada (S-04). A PK é o compare-and-set da rotação.
CREATE TABLE refresh_token_history (
    token_hash       varchar(64)  PRIMARY KEY,
    authorization_id varchar(100) NOT NULL,
    consumed_at      timestamptz  NOT NULL
);
CREATE INDEX refresh_token_history_age ON refresh_token_history (consumed_at);

-- Eventos de segurança do auth-server (R-03). A Fase 8 leva isto para a trilha de auditoria imutável.
CREATE TABLE security_events (
    id          bigserial    PRIMARY KEY,
    occurred_at timestamptz  NOT NULL DEFAULT now(),
    type        varchar(40)  NOT NULL,
    user_id     uuid,
    client_id   varchar(100),
    ip          varchar(45),
    detail      varchar(500)
);

-- A partir daqui os valores de token passam a ser guardados só como hash. Autorizações antigas,
-- com valor em claro, não seriam mais encontradas: são descartadas (os usuários fazem login de novo).
DELETE FROM oauth2_authorization;
