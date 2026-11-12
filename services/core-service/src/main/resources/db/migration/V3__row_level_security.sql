-- Row-Level Security: terceira barreira contra vazamento entre tenants (I-01, I-03).
--
-- Dois papéis: o Flyway roda como dono das tabelas; a aplicação conecta como tenanthub_app, que não é
-- dono, não é superuser e não tem BYPASSRLS. FORCE faz a política valer até para o dono.
-- O tenant da conexão vem de app.tenant_id, que a aplicação define a cada checkout do pool
-- (TenantAwareDataSource). Sem tenant definido, current_tenant() é NULL e nenhuma linha passa.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tenanthub_app') THEN
        CREATE ROLE tenanthub_app LOGIN PASSWORD '${appPassword}'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO tenanthub_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON projects, tasks, comments, attachments TO tenanthub_app;
-- Tabelas criadas por migrações futuras já nascem com o grant; o RlsCoverageIT exige política nelas.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tenanthub_app;

CREATE FUNCTION current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
AS $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON projects
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());

ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tasks
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());

ALTER TABLE comments ENABLE ROW LEVEL SECURITY;
ALTER TABLE comments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON comments
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());

ALTER TABLE attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE attachments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON attachments
    USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());
