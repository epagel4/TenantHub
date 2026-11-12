package dev.tenanthub.core.task;

import dev.tenanthub.core.activity.ActivityEvent;
import dev.tenanthub.core.project.ProjectRepository;
import dev.tenanthub.core.security.TenantPrincipal;
import dev.tenanthub.core.web.NotFoundException;
import dev.tenanthub.core.webhook.WebhookPublisher;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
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
class TaskController {

  record NewTask(@NotBlank @Size(max = 200) String title, @Size(max = 5000) String description) {}

  record TaskUpdate(
      @NotBlank @Size(max = 200) String title,
      @Size(max = 5000) String description,
      @NotNull Task.Status status) {}

  record TaskView(
      UUID id,
      UUID projectId,
      String title,
      String description,
      Task.Status status,
      String createdBy,
      Instant createdAt) {
    static TaskView of(Task t) {
      return new TaskView(
          t.getId(),
          t.getProjectId(),
          t.getTitle(),
          t.getDescription(),
          t.getStatus(),
          t.getCreatedBy(),
          t.getCreatedAt());
    }
  }

  private final TaskRepository tasks;
  private final ProjectRepository projects;
  private final Clock clock;
  private final ApplicationEventPublisher events;
  private final WebhookPublisher webhooks;

  TaskController(
      TaskRepository tasks,
      ProjectRepository projects,
      Clock clock,
      ApplicationEventPublisher events,
      WebhookPublisher webhooks) {
    this.webhooks = webhooks;
    this.tasks = tasks;
    this.projects = projects;
    this.clock = clock;
    this.events = events;
  }

  @GetMapping("/api/projects/{projectId}/tasks")
  @PreAuthorize("hasAuthority('TASK_READ')")
  Page<TaskView> list(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID projectId,
      @PageableDefault(size = 50, sort = "createdAt", direction = Sort.Direction.DESC)
          Pageable page) {
    requireProject(p, projectId);
    return tasks.findByProjectId(projectId, page).map(TaskView::of);
  }

  @PostMapping("/api/projects/{projectId}/tasks")
  @Transactional
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('TASK_CREATE')")
  TaskView create(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID projectId,
      @Valid @RequestBody NewTask in) {
    requireProject(p, projectId);
    Task task =
        tasks.save(new Task(projectId, in.title(), in.description(), p.subject(), clock.instant()));
    events.publishEvent(new ActivityEvent(p.tenantId(), projectId, task.getCreatedAt()));
    webhooks.publish(
        "task.created",
        Map.of("taskId", task.getId(), "projectId", projectId, "title", task.getTitle()));
    return TaskView.of(task);
  }

  @GetMapping("/api/tasks/{id}")
  @PreAuthorize("hasAuthority('TASK_READ')")
  TaskView get(@AuthenticationPrincipal TenantPrincipal p, @PathVariable UUID id) {
    return TaskView.of(load(p, id));
  }

  @PutMapping("/api/tasks/{id}")
  @Transactional
  @PreAuthorize("hasAuthority('TASK_UPDATE')")
  TaskView update(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID id,
      @Valid @RequestBody TaskUpdate in) {
    Task task = load(p, id);
    task.update(in.title(), in.description(), in.status());
    return TaskView.of(task);
  }

  @DeleteMapping("/api/tasks/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("hasAuthority('TASK_DELETE')")
  void delete(@AuthenticationPrincipal TenantPrincipal p, @PathVariable UUID id) {
    tasks.delete(load(p, id));
  }

  private void requireProject(TenantPrincipal p, UUID projectId) {
    if (!projects.existsById(projectId)) {
      throw new NotFoundException();
    }
  }

  private Task load(TenantPrincipal p, UUID id) {
    return tasks.findById(id).orElseThrow(NotFoundException::new);
  }
}
