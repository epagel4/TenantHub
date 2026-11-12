-- Chaves RSA de assinatura (ameaças S-03/S-09). O JWK inteiro, com a parte privada, fica cifrado
-- com AES-256-GCM usando a KEK de TENANTHUB_KEK; o kid entra como AAD e amarra o cifrado à linha.
-- ACTIVE assina; RETIRED só aparece no JWKS para validar tokens emitidos antes da rotação.
CREATE TABLE signing_keys (
    kid        varchar(64) PRIMARY KEY,
    jwk_enc    bytea       NOT NULL,
    status     varchar(10) NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
    created_at timestamptz NOT NULL,
    retired_at timestamptz
);
-- Garante no banco que só existe uma chave assinando, mesmo com várias instâncias.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (status) WHERE status = 'ACTIVE';
