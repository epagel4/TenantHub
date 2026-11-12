package dev.tenanthub.core.activity;

import dev.tenanthub.core.project.ProjectRepository;
import dev.tenanthub.core.tenancy.TenantContext;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Consumidor assíncrono: atualiza {@code last_activity_at} do projeto depois do commit.
 *
 * <p>Regra para consumidores (I-02): o tenant vem da própria mensagem, nunca da thread. Aqui o
 * TaskDecorator também propagaria o contexto, mas um consumidor de fila (Fase 8) não terá esse
 * contexto, então o padrão é o mesmo para os dois.
 */
@Component
class ProjectActivityConsumer {

  private final ProjectRepository projects;
  private final TransactionTemplate tx;

  ProjectActivityConsumer(ProjectRepository projects, TransactionTemplate tx) {
    this.projects = projects;
    this.tx = tx;
  }

  @Async
  @TransactionalEventListener
  void on(ActivityEvent event) {
    TenantContext.runAs(
        event.tenantId(),
        () -> tx.executeWithoutResult(s -> projects.touch(event.projectId(), event.at())));
  }
}
