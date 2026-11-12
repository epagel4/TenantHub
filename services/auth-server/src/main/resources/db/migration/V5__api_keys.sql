-- API keys de integração (S-05). O token completo é th_live_<id>_<segredo>: o id é público (busca
-- e exibição); do segredo só fica o hash Argon2id. Revogação e expiração valem no próximo exchange.
CREATE TABLE api_keys (
    id           varchar(12)  PRIMARY KEY,
    tenant_id    uuid         NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name         varchar(100) NOT NULL,
    scopes       varchar(200) NOT NULL,
    secret_hash  varchar(200) NOT NULL,
    created_by   uuid         NOT NULL REFERENCES users (id),
    created_at   timestamptz  NOT NULL,
    expires_at   timestamptz,
    revoked_at   timestamptz,
    last_used_at timestamptz
);
CREATE INDEX api_keys_tenant_idx ON api_keys (tenant_id, created_at DESC);
