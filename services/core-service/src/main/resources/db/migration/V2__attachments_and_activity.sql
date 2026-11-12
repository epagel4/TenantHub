-- Metadados de anexos; o arquivo fica no object storage em <tenant_id>/<id> (chave gerada pelo servidor, T-05).
CREATE TABLE attachments (
    id           uuid PRIMARY KEY,
    tenant_id    uuid         NOT NULL,
    task_id      uuid         NOT NULL,
    filename     varchar(255) NOT NULL,
    content_type varchar(100) NOT NULL,
    size_bytes   bigint       NOT NULL CHECK (size_bytes > 0),
    object_key   varchar(200) NOT NULL UNIQUE,
    uploaded_by  varchar(100) NOT NULL,
    created_at   timestamptz  NOT NULL,
    version      bigint       NOT NULL,
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX attachments_task_idx ON attachments (tenant_id, task_id, created_at);

-- Atualizado de forma assíncrona por um consumidor de eventos (exercita a propagação de tenant, I-02).
ALTER TABLE projects ADD COLUMN last_activity_at timestamptz;
