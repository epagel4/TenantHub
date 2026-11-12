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
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** Cria um conjunto completo de dados (projeto → tarefa → comentário → anexo) num tenant. */
@Component
public class Fixtures {

  /**
   * {@code marker} aparece em todo texto gravado, para procurar vazamento nos corpos de resposta.
   */
  public record TenantData(
      UUID tenant, String marker, UUID project, UUID task, UUID comment, UUID attachment) {
    public Map<String, Object> ids() {
      return Map.of("project", project, "task", task, "comment", comment, "attachment", attachment);
    }
  }

  private final ProjectRepository projects;
  private final TaskRepository tasks;
  private final CommentRepository comments;
  private final AttachmentRepository attachments;

  Fixtures(
      ProjectRepository projects,
      TaskRepository tasks,
      CommentRepository comments,
      AttachmentRepository attachments) {
    this.projects = projects;
    this.tasks = tasks;
    this.comments = comments;
    this.attachments = attachments;
  }

  public TenantData create(UUID tenant) {
    String marker = "SECRET-" + UUID.randomUUID();
    return TenantContext.callAs(
        tenant,
        () -> {
          Instant now = Instant.now();
          var p = projects.save(new Project(marker, marker, "seed", now));
          var t = tasks.save(new Task(p.getId(), marker, marker, "seed", now));
          var c = comments.save(new Comment(t.getId(), "seed", marker, now));
          var a =
              attachments.save(
                  new Attachment(
                      tenant, t.getId(), marker + ".pdf", "application/pdf", 10, "seed", now));
          return new TenantData(tenant, marker, p.getId(), t.getId(), c.getId(), a.getId());
        });
  }
}
