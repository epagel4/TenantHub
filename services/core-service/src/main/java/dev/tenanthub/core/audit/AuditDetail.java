package dev.tenanthub.core.audit;

import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

/**
 * Motivo de uma decisão (ex.: regra ABAC negada) para o evento de auditoria da requisição atual.
 */
public final class AuditDetail {

  static final String ATTRIBUTE = AuditDetail.class.getName();

  private AuditDetail() {}

  public static void set(String detail) {
    RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
    if (attributes != null) {
      attributes.setAttribute(ATTRIBUTE, detail, RequestAttributes.SCOPE_REQUEST);
    }
  }
}
