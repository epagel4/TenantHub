package dev.tenanthub.core.tenancy;

import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Tenant da unidade de trabalho atual (requisição, tarefa assíncrona, consumidor). Lido pelo
 * Hibernate ({@code @TenantId}) e pelo {@link TenantAwareDataSource} (RLS).
 *
 * <p>Só é definido por {@link #enter} (e pelos atalhos {@link #callAs}/{@link #runAs}), que sempre
 * restaura o valor anterior: uma thread de pool nunca carrega o tenant de quem a usou antes (I-02).
 */
public final class TenantContext {

  private static final ThreadLocal<UUID> CURRENT = new ThreadLocal<>();

  private TenantContext() {}

  public static Optional<UUID> current() {
    return Optional.ofNullable(CURRENT.get());
  }

  /** Escopo com sobrecarga de close() sem exceção checada, para uso em try-with-resources. */
  public interface Scope extends AutoCloseable {
    @Override
    void close();
  }

  /** Abre um escopo com {@code tenant} como contexto; {@code null} = explicitamente sem tenant. */
  public static Scope enter(UUID tenant) {
    UUID previous = CURRENT.get();
    set(tenant);
    return () -> set(previous);
  }

  public static <T> T callAs(UUID tenant, Supplier<T> work) {
    try (Scope ignored = enter(tenant)) {
      return work.get();
    }
  }

  public static void runAs(UUID tenant, Runnable work) {
    callAs(
        tenant,
        () -> {
          work.run();
          return null;
        });
  }

  private static void set(UUID tenant) {
    if (tenant == null) {
      CURRENT.remove();
    } else {
      CURRENT.set(tenant);
    }
  }
}
