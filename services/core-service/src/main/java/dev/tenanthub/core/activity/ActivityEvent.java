package dev.tenanthub.core.activity;

import java.time.Instant;
import java.util.UUID;

/**
 * Algo aconteceu num projeto. Carrega o tenant explicitamente: consumidores não herdam contexto.
 */
public record ActivityEvent(UUID tenantId, UUID projectId, Instant at) {}
