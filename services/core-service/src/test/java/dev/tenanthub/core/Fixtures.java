package dev.tenanthub.core;

import dev.tenanthub.core.attachment.Attachment;
import dev.tenanthub.core.attachment.AttachmentRepository;
import dev.tenanthub.core.comment.Comment;
import dev.tenanthub.core.comment.CommentRepository;
import dev.tenanthub.core.project.Project;
import dev.tenanthub.core.project.ProjectRepository;
import dev.tenanthub.core.task.Task;
import dev.tenanthub.core.task.TaskRepository;
import dev.tenanthub.core.tenancy.TenantContext;
import dev.tenanthub.core.webhook.WebhookEndpoint;
import dev.tenanthub.core.webhook.WebhookEndpointRepository;
import dev.tenanthub.crypto.Aead;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Cria um conjunto completo de dados (projeto → tarefa → comentário → anexo, e um webhook) num
 * tenant.
 */
@Component
public class Fixtures {

  /** Autor dos dados do fixture: é o titular usado em {member}. */
  public static final String AUTHOR = "seed";

  /**
   * {@code marker} aparece em todo texto gravado, para procurar vazamento nos corpos de resposta.
   */
  public record TenantData(
      UUID tenant,
      String marker,
      UUID project,
      UUID task,
      UUID comment,
      UUID attachment,
      UUID webhook) {
    public Map<String, Object> ids() {
      return Map.of(
          "project", project,
          "task", task,
          "comment", comment,
          "attachment", attachment,
          "webhook", webhook,
          "member", AUTHOR);
    }
  }

  private final ProjectRepository projects;
  private final TaskRepository tasks;
  private final CommentRepository comments;
  private final AttachmentRepository attachments;
  private final WebhookEndpointRepository webhooks;
  private final Aead aead;
  private final JdbcTemplate jdbc;

  Fixtures(
      ProjectRepository projects,
      TaskRepository tasks,
      CommentRepository comments,
      AttachmentRepository attachments,
      WebhookEndpointRepository webhooks,
      Aead aead,
      JdbcTemplate jdbc) {
    this.jdbc = jdbc;
    this.projects = projects;
    this.tasks = tasks;
    this.comments = comments;
    this.attachments = attachments;
    this.webhooks = webhooks;
    this.aead = aead;
  }

  public TenantData create(UUID tenant) {
    String marker = "SECRET-" + UUID.randomUUID();
    return TenantContext.callAs(
        tenant,
        () -> {
          Instant now = Instant.now();
          var p = projects.save(new Project(marker, marker, AUTHOR, now));
          var t = tasks.save(new Task(p.getId(), marker, marker, AUTHOR, now));
          var c = comments.save(new Comment(t.getId(), AUTHOR, marker, now));
          var a =
              attachments.save(
                  new Attachment(
                      tenant, t.getId(), marker + ".pdf", "application/pdf", 10, AUTHOR, now));
          UUID hookId = UUID.randomUUID();
          var w =
              webhooks.save(
                  new WebhookEndpoint(
                      hookId,
                      "https://hooks.example.test/" + marker,
                      List.of("project.created"),
                      aead.encrypt("whsec_fixture".getBytes(), hookId.toString().getBytes()),
                      AUTHOR,
                      now));
          // inativo: só precisa existir (suíte de vazamento); ativo, cada projeto criado pelos
          // testes geraria uma entrega para cada fixture já criado
          jdbc.update("UPDATE webhook_endpoints SET active = false WHERE id = ?", w.getId());
          return new TenantData(
              tenant, marker, p.getId(), t.getId(), c.getId(), a.getId(), w.getId());
        });
  }
}
