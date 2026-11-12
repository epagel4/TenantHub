-- Identidade e pertencimento. O auth-server é a fonte de verdade de tenants, usuários e papéis;
-- o core-service recebe tenant e papel pelas claims do token (tid, roles).
CREATE TABLE tenants (
    id         uuid PRIMARY KEY,
    slug       varchar(63)  NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{2,62}$'),
    name       varchar(200) NOT NULL,
    plan       varchar(20)  NOT NULL CHECK (plan IN ('FREE', 'PRO', 'ENTERPRISE')),
    created_at timestamptz  NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id            uuid PRIMARY KEY,
    email         varchar(320) NOT NULL,
    password_hash varchar(200) NOT NULL,
    enabled       boolean      NOT NULL DEFAULT true,
    created_at    timestamptz  NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_uk ON users (lower(email));

CREATE TABLE memberships (
    user_id   uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    tenant_id uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    role      varchar(10) NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'MEMBER', 'VIEWER')),
    PRIMARY KEY (user_id, tenant_id)
);
