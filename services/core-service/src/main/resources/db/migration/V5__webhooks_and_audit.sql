-- ===================== Webhooks (S-06, I-07, D-06) =====================
CREATE TABLE webhook_endpoints (
    id                   uuid          PRIMARY KEY,
    tenant_id            uuid          NOT NULL,
    url                  varchar(2048) NOT NULL,
    events               varchar(200)  NOT NULL,
    -- segredo HMAC cifrado com a KEK do core (AAD = id); só aparece em claro na criação
    secret_enc           bytea         NOT NULL,
    active               boolean       NOT NULL DEFAULT true,
    consecutive_failures int           NOT NULL DEFAULT 0,
    created_by           varchar(100)  NOT NULL,
    created_at           timestamptz   NOT NULL,
    version              bigint        NOT NULL,
    UNIQUE (id, tenant_id)
);

-- Fila de entregas (outbox): gravada na mesma transação do evento de negócio.
CREATE TABLE webhook_deliveries (
    id              uuid         PRIMARY KEY,
    tenant_id       uuid         NOT NULL,
    endpoint_id     uuid         NOT NULL,
    event_type      varchar(50)  NOT NULL,
    payload         text         NOT NULL,
    status          varchar(10)  NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    attempts        int          NOT NULL DEFAULT 0,
    next_attempt_at timestamptz  NOT NULL,
    last_status     int,
    last_error      varchar(300),
    created_at      timestamptz  NOT NULL,
    delivered_at    timestamptz,
    version         bigint       NOT NULL,
    FOREIGN KEY (endpoint_id, tenant_id) REFERENCES webhook_endpoints (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at) WHERE status = 'PENDING';
CREATE INDEX webhook_deliveries_endpoint ON webhook_deliveries (tenant_id, endpoint_id, created_at DESC);

-- O despachante precisa achar entregas de TODOS os tenants. Em vez de dar BYPASSRLS à aplicação,
-- só esta função (SECURITY DEFINER, dona = papel com BYPASSRLS e sem login) atravessa o RLS, e ela
-- devolve apenas (id, tenant). O processamento de cada entrega roda depois no tenant dela, sob RLS.
-- O lease no next_attempt_at + SKIP LOCKED evita que duas instâncias peguem a mesma entrega.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tenanthub_dispatcher') THEN
        CREATE ROLE tenanthub_dispatcher NOLOGIN BYPASSRLS;
    END IF;
END
$$;
GRANT USAGE ON SCHEMA public TO tenanthub_dispatcher;
GRANT SELECT, UPDATE ON webhook_deliveries TO tenanthub_dispatcher;

CREATE FUNCTION claim_webhook_deliveries(max_rows int, lease interval)
    RETURNS TABLE (delivery_id uuid, tenant_id uuid)
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
    UPDATE webhook_deliveries d
       SET next_attempt_at = now() + lease
     WHERE d.id IN (SELECT id FROM webhook_deliveries
                     WHERE status = 'PENDING' AND next_attempt_at <= now()
                     ORDER BY next_attempt_at
                     LIMIT max_rows
                     FOR UPDATE SKIP LOCKED)
    RETURNING d.id, d.tenant_id
$$;
ALTER FUNCTION claim_webhook_deliveries(int, interval) OWNER TO tenanthub_dispatcher;
REVOKE ALL ON FUNCTION claim_webhook_deliveries(int, interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_webhook_deliveries(int, interval) TO tenanthub_app;

-- ===================== Auditoria (R-01..R-04, T-03) =====================
-- Append-only com cadeia de hash por tenant: hash = SHA-256(prev_hash ‖ campos). Alterar ou apagar
-- uma linha (mesmo com superuser, desligando o trigger) quebra a verificação a partir dali.
-- Só identificadores ficam na cadeia; IP e user agent (dados pessoais) ficam em audit_event_context,
-- que a anonimização LGPD pode apagar sem invalidar a cadeia.
CREATE TABLE audit_events (
    id          bigserial    PRIMARY KEY,
    tenant_id   uuid         NOT NULL,
    occurred_at timestamptz  NOT NULL,
    actor_type  varchar(10)  NOT NULL,
    actor_id    varchar(100) NOT NULL,
    action      varchar(120) NOT NULL,
    resource_id varchar(100),
    outcome     varchar(12)  NOT NULL,
    status      int          NOT NULL,
    request_id  varchar(64),
    detail      varchar(300),
    prev_hash   char(64)     NOT NULL,
    hash        char(64)     NOT NULL
);
CREATE INDEX audit_events_tenant_time ON audit_events (tenant_id, id DESC);
CREATE INDEX audit_events_actor ON audit_events (tenant_id, actor_id);

CREATE TABLE audit_event_context (
    event_id   bigint       PRIMARY KEY REFERENCES audit_events (id),
    tenant_id  uuid         NOT NULL,
    ip         varchar(45),
    user_agent varchar(300)
);

CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END
$$;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

-- O default privilege (V3) deu UPDATE/DELETE; na trilha de auditoria a aplicação só insere e lê.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM tenanthub_app;
GRANT USAGE ON SEQUENCE audit_events_id_seq TO tenanthub_app;

-- ===================== RLS nas tabelas novas =====================
ALTER TABLE webhook_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_endpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_endpoints
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());

ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_deliveries
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_events
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());

ALTER TABLE audit_event_context ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_event_context FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_event_context
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());
