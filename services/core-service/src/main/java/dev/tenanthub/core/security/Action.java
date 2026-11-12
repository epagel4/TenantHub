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
  /** Restrita por ABAC: autor, nas primeiras 24 h. */
  COMMENT_UPDATE,
  /** Restrita por ABAC: autor nas primeiras 24 h, ou quem tem COMMENT_MODERATE. */
  COMMENT_DELETE,
  /** Não protege endpoint: é atributo usado pela política de exclusão de comentários. */
  COMMENT_MODERATE,
  ATTACHMENT_READ,
  ATTACHMENT_CREATE,
  ATTACHMENT_DELETE,
  WEBHOOK_READ,
  WEBHOOK_MANAGE,
  AUDIT_READ,
  /** O próprio titular exporta seus dados (LGPD art. 18, V). */
  PRIVACY_EXPORT,
  /** Restrita por ABAC: o próprio titular, ou quem tem PRIVACY_ADMIN. */
  PRIVACY_ERASE,
  /** Não protege endpoint: OWNER atende pedidos de titulares do tenant. */
  PRIVACY_ADMIN
}
