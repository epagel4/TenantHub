package dev.tenanthub.core.comment;

import dev.tenanthub.core.activity.ActivityEvent;
import dev.tenanthub.core.security.AccessPolicies;
import dev.tenanthub.core.security.Action;
import dev.tenanthub.core.security.TenantPrincipal;
import dev.tenanthub.core.task.Task;
import dev.tenanthub.core.task.TaskRepository;
import dev.tenanthub.core.web.NotFoundException;
import dev.tenanthub.core.webhook.WebhookPublisher;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
class CommentController {

  record NewComment(@NotBlank @Size(max = 10000) String body) {}

  record CommentEdit(@NotBlank @Size(max = 10000) String body) {}

  record CommentView(
      UUID id, UUID taskId, String authorId, String body, Instant createdAt, Instant editedAt) {
    static CommentView of(Comment c) {
      return new CommentView(
          c.getId(),
          c.getTaskId(),
          c.getAuthorId(),
          c.getBody(),
          c.getCreatedAt(),
          c.getEditedAt());
    }
  }

  private final CommentRepository comments;
  private final TaskRepository tasks;
  private final Clock clock;
  private final ApplicationEventPublisher events;
  private final AccessPolicies policies;
  private final WebhookPublisher webhooks;

  CommentController(
      CommentRepository comments,
      TaskRepository tasks,
      Clock clock,
      ApplicationEventPublisher events,
      AccessPolicies policies,
      WebhookPublisher webhooks) {
    this.policies = policies;
    this.webhooks = webhooks;
    this.comments = comments;
    this.tasks = tasks;
    this.clock = clock;
    this.events = events;
  }

  @GetMapping("/api/tasks/{taskId}/comments")
  @PreAuthorize("hasAuthority('COMMENT_READ')")
  Page<CommentView> list(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID taskId,
      @PageableDefault(size = 50, sort = "createdAt", direction = Sort.Direction.ASC)
          Pageable page) {
    requireTask(taskId);
    return comments.findByTaskId(taskId, page).map(CommentView::of);
  }

  @PostMapping("/api/tasks/{taskId}/comments")
  @Transactional
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('COMMENT_CREATE')")
  CommentView create(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID taskId,
      @Valid @RequestBody NewComment in) {
    Task task = requireTask(taskId);
    Comment comment = comments.save(new Comment(taskId, p.subject(), in.body(), clock.instant()));
    events.publishEvent(
        new ActivityEvent(p.tenantId(), task.getProjectId(), comment.getCreatedAt()));
    webhooks.publish(
        "comment.created",
        Map.of(
            "commentId",
            comment.getId(),
            "taskId",
            taskId,
            "authorId",
            comment.getAuthorId(),
            "body",
            comment.getBody()));
    return CommentView.of(comment);
  }

  @PutMapping("/api/comments/{id}")
  @Transactional
  @PreAuthorize("hasAuthority('COMMENT_UPDATE')")
  CommentView update(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID id,
      @Valid @RequestBody CommentEdit in) {
    Comment c = load(id);
    policies.require(p, Action.COMMENT_UPDATE, c.getAuthorId(), c.getCreatedAt());
    c.edit(in.body(), clock.instant());
    return CommentView.of(c);
  }

  @DeleteMapping("/api/comments/{id}")
  @Transactional
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("hasAuthority('COMMENT_DELETE')")
  void delete(@AuthenticationPrincipal TenantPrincipal p, @PathVariable UUID id) {
    Comment c = load(id);
    policies.require(p, Action.COMMENT_DELETE, c.getAuthorId(), c.getCreatedAt());
    comments.delete(c);
  }

  private Comment load(UUID id) {
    return comments.findById(id).orElseThrow(NotFoundException::new);
  }

  private Task requireTask(UUID taskId) {
    return tasks.findById(taskId).orElseThrow(NotFoundException::new);
  }
}
