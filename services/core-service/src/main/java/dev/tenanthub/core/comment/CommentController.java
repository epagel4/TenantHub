package dev.tenanthub.core.comment;

import dev.tenanthub.core.security.TenantPrincipal;
import dev.tenanthub.core.task.TaskRepository;
import dev.tenanthub.core.web.NotFoundException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
class CommentController {

  record NewComment(@NotBlank @Size(max = 10000) String body) {}

  record CommentView(UUID id, UUID taskId, String authorId, String body, Instant createdAt) {
    static CommentView of(Comment c) {
      return new CommentView(
          c.getId(), c.getTaskId(), c.getAuthorId(), c.getBody(), c.getCreatedAt());
    }
  }

  private final CommentRepository comments;
  private final TaskRepository tasks;
  private final Clock clock;

  CommentController(CommentRepository comments, TaskRepository tasks, Clock clock) {
    this.comments = comments;
    this.tasks = tasks;
    this.clock = clock;
  }

  @GetMapping("/api/tasks/{taskId}/comments")
  @PreAuthorize("hasAuthority('COMMENT_READ')")
  Page<CommentView> list(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID taskId,
      @PageableDefault(size = 50, sort = "createdAt", direction = Sort.Direction.ASC)
          Pageable page) {
    requireTask(p, taskId);
    return comments.findByTenantIdAndTaskId(p.tenantId(), taskId, page).map(CommentView::of);
  }

  @PostMapping("/api/tasks/{taskId}/comments")
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('COMMENT_CREATE')")
  CommentView create(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID taskId,
      @Valid @RequestBody NewComment in) {
    requireTask(p, taskId);
    return CommentView.of(
        comments.save(new Comment(p.tenantId(), taskId, p.subject(), in.body(), clock.instant())));
  }

  private void requireTask(TenantPrincipal p, UUID taskId) {
    if (!tasks.existsByIdAndTenantId(taskId, p.tenantId())) {
      throw new NotFoundException();
    }
  }
}
