package dev.tenanthub.core.security;

/**
 * Ações autorizáveis. Viram authorities do Spring Security com o mesmo nome e são exigidas por
 * {@code @PreAuthorize("hasAuthority('...')")} em cada endpoint.
 */
public enum Action {
  PROJECT_READ,
  PROJECT_CREATE,
  PROJECT_UPDATE,
  PROJECT_DELETE,
  TASK_READ,
  TASK_CREATE,
  TASK_UPDATE,
  TASK_DELETE,
  COMMENT_READ,
  COMMENT_CREATE,
  ATTACHMENT_READ,
  ATTACHMENT_CREATE,
  ATTACHMENT_DELETE
}
