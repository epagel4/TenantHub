package dev.tenanthub.core;

import static dev.tenanthub.core.security.Action.*;

import dev.tenanthub.core.security.Action;
import java.util.List;
import java.util.Map;

/**
 * Todos os endpoints da API com a ação exigida. {@code EndpointAuthorizationIT} falha se aparecer
 * um handler em /api que não esteja aqui, então endpoint novo obriga a declarar sua regra (e entra
 * automaticamente nas suítes de autorização e, na Fase 4, de vazamento entre tenants).
 */
public final class ApiCatalog {

  /**
   * {@code action == null}: qualquer token válido. Placeholders: {project}, {task}, {comment},
   * {attachment}.
   */
  public record Endpoint(String method, String path, Action action, String body) {
    public String uri(Map<String, Object> ids) {
      String uri = path;
      for (var e : ids.entrySet()) {
        uri = uri.replace("{" + e.getKey() + "}", e.getValue().toString());
      }
      return uri;
    }

    @Override
    public String toString() {
      return method + " " + path;
    }
  }

  public static final List<Endpoint> ENDPOINTS =
      List.of(
          new Endpoint("GET", "/api/me", null, null),
          new Endpoint("GET", "/api/projects", PROJECT_READ, null),
          new Endpoint("POST", "/api/projects", PROJECT_CREATE, "{\"name\":\"novo\"}"),
          new Endpoint("GET", "/api/projects/{project}", PROJECT_READ, null),
          new Endpoint(
              "PUT", "/api/projects/{project}", PROJECT_UPDATE, "{\"name\":\"renomeado\"}"),
          new Endpoint("DELETE", "/api/projects/{project}", PROJECT_DELETE, null),
          new Endpoint("GET", "/api/projects/{project}/tasks", TASK_READ, null),
          new Endpoint("POST", "/api/projects/{project}/tasks", TASK_CREATE, "{\"title\":\"t\"}"),
          new Endpoint("GET", "/api/tasks/{task}", TASK_READ, null),
          new Endpoint(
              "PUT", "/api/tasks/{task}", TASK_UPDATE, "{\"title\":\"t2\",\"status\":\"DONE\"}"),
          new Endpoint("DELETE", "/api/tasks/{task}", TASK_DELETE, null),
          new Endpoint("GET", "/api/tasks/{task}/comments", COMMENT_READ, null),
          new Endpoint("POST", "/api/tasks/{task}/comments", COMMENT_CREATE, "{\"body\":\"oi\"}"),
          new Endpoint("PUT", "/api/comments/{comment}", COMMENT_UPDATE, "{\"body\":\"editado\"}"),
          new Endpoint("DELETE", "/api/comments/{comment}", COMMENT_DELETE, null),
          new Endpoint("GET", "/api/tasks/{task}/attachments", ATTACHMENT_READ, null),
          new Endpoint(
              "POST",
              "/api/tasks/{task}/attachments",
              ATTACHMENT_CREATE,
              "{\"filename\":\"a.pdf\",\"contentType\":\"application/pdf\",\"size\":10}"),
          new Endpoint("GET", "/api/attachments/{attachment}/download", ATTACHMENT_READ, null),
          new Endpoint("DELETE", "/api/attachments/{attachment}", ATTACHMENT_DELETE, null),
          new Endpoint(
              "POST",
              "/api/webhooks",
              WEBHOOK_MANAGE,
              "{\"url\":\"https://hooks.example.test/hook\",\"events\":[\"task.created\"]}"),
          new Endpoint("GET", "/api/webhooks", WEBHOOK_READ, null),
          new Endpoint("GET", "/api/webhooks/{webhook}/deliveries", WEBHOOK_READ, null),
          new Endpoint("DELETE", "/api/webhooks/{webhook}", WEBHOOK_MANAGE, null),
          new Endpoint("GET", "/api/audit-events", AUDIT_READ, null),
          new Endpoint("GET", "/api/audit-events/verification", AUDIT_READ, null),
          new Endpoint("GET", "/api/privacy/me/export", PRIVACY_EXPORT, null),
          // {member}: o titular (identidade global), não um recurso do tenant
          new Endpoint("DELETE", "/api/privacy/members/{member}", PRIVACY_ERASE, null));

  private ApiCatalog() {}
}
