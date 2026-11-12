-- Toda tabela de negócio carrega tenant_id. As FKs são compostas (id, tenant_id): o banco recusa
-- uma tarefa do tenant A apontando para um projeto do tenant B, mesmo com bug na aplicação (I-01).
-- RLS entra na Fase 4.
CREATE TABLE projects (
    id          uuid PRIMARY KEY,
    tenant_id   uuid         NOT NULL,
    name        varchar(120) NOT NULL,
    description varchar(2000),
    created_by  varchar(100) NOT NULL,
    created_at  timestamptz  NOT NULL,
    version     bigint       NOT NULL,
    UNIQUE (id, tenant_id)
);
CREATE INDEX projects_tenant_idx ON projects (tenant_id, created_at DESC);

CREATE TABLE tasks (
    id          uuid PRIMARY KEY,
    tenant_id   uuid         NOT NULL,
    project_id  uuid         NOT NULL,
    title       varchar(200) NOT NULL,
    description varchar(5000),
    status      varchar(20)  NOT NULL CHECK (status IN ('OPEN', 'IN_PROGRESS', 'DONE')),
    created_by  varchar(100) NOT NULL,
    created_at  timestamptz  NOT NULL,
    version     bigint       NOT NULL,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (project_id, tenant_id) REFERENCES projects (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX tasks_project_idx ON tasks (tenant_id, project_id, created_at DESC);

CREATE TABLE comments (
    id         uuid PRIMARY KEY,
    tenant_id  uuid          NOT NULL,
    task_id    uuid          NOT NULL,
    author_id  varchar(100)  NOT NULL,
    body       varchar(10000) NOT NULL,
    created_at timestamptz   NOT NULL,
    version    bigint        NOT NULL,
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX comments_task_idx ON comments (tenant_id, task_id, created_at);
