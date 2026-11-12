package dev.tenanthub.policy;

/** Resultado de uma avaliação, sempre com o motivo (para resposta 403 e, na Fase 8, auditoria). */
public record Decision(boolean permitted, String reason) {

  static Decision permit(String reason) {
    return new Decision(true, reason);
  }

  static Decision deny(String reason) {
    return new Decision(false, reason);
  }
}
