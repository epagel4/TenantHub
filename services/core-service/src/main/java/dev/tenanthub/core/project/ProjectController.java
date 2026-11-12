package dev.tenanthub.core.project;

import dev.tenanthub.core.security.TenantPrincipal;
import dev.tenanthub.core.web.NotFoundException;
import dev.tenanthub.core.webhook.WebhookPublisher;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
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
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/projects")
class ProjectController {

  /** Entrada: só o que o cliente pode definir. tenant, autor e datas vêm do servidor (T-01). */
  record ProjectInput(
      @NotBlank @Size(max = 120) String name, @Size(max = 2000) String description) {}

  record ProjectView(
      UUID id,
      String name,
      String description,
      String createdBy,
      Instant createdAt,
      Instant lastActivityAt) {
    static ProjectView of(Project p) {
      return new ProjectView(
          p.getId(),
          p.getName(),
          p.getDescription(),
          p.getCreatedBy(),
          p.getCreatedAt(),
          p.getLastActivityAt());
    }
  }

  private final ProjectRepository projects;
  private final Clock clock;
  private final WebhookPublisher webhooks;

  ProjectController(ProjectRepository projects, Clock clock, WebhookPublisher webhooks) {
    this.projects = projects;
    this.clock = clock;
    this.webhooks = webhooks;
  }

  @GetMapping
  @PreAuthorize("hasAuthority('PROJECT_READ')")
  Page<ProjectView> list(
      @AuthenticationPrincipal TenantPrincipal p,
      @PageableDefault(size = 20, sort = "createdAt", direction = Sort.Direction.DESC)
          Pageable page) {
    return projects.findAll(page).map(ProjectView::of);
  }

  @GetMapping("/{id}")
  @PreAuthorize("hasAuthority('PROJECT_READ')")
  ProjectView get(@AuthenticationPrincipal TenantPrincipal p, @PathVariable UUID id) {
    return ProjectView.of(load(p, id));
  }

  @PostMapping
  @Transactional
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('PROJECT_CREATE')")
  ProjectView create(
      @AuthenticationPrincipal TenantPrincipal p, @Valid @RequestBody ProjectInput in) {
    Project project =
        projects.save(new Project(in.name(), in.description(), p.subject(), clock.instant()));
    webhooks.publish(
        "project.created", Map.of("projectId", project.getId(), "name", project.getName()));
    return ProjectView.of(project);
  }

  @PutMapping("/{id}")
  @Transactional
  @PreAuthorize("hasAuthority('PROJECT_UPDATE')")
  ProjectView update(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID id,
      @Valid @RequestBody ProjectInput in) {
    Project project = load(p, id);
    project.update(in.name(), in.description());
    return ProjectView.of(project);
  }

  @DeleteMapping("/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("hasAuthority('PROJECT_DELETE')")
  void delete(@AuthenticationPrincipal TenantPrincipal p, @PathVariable UUID id) {
    projects.delete(load(p, id)); // tarefas e comentários saem por ON DELETE CASCADE
  }

  private Project load(TenantPrincipal p, UUID id) {
    return projects.findById(id).orElseThrow(NotFoundException::new);
  }
}
