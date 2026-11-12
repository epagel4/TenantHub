package dev.tenanthub.core;

import static dev.tenanthub.core.TestTokens.ACME;
import static dev.tenanthub.core.security.TenantPrincipal.Kind.CLIENT;
import static dev.tenanthub.core.security.TenantPrincipal.Kind.USER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import dev.tenanthub.core.ApiCatalog.Endpoint;
import dev.tenanthub.core.security.AccessPolicies;
import dev.tenanthub.core.security.Action;
import dev.tenanthub.core.security.ClientScope;
import dev.tenanthub.core.security.Role;
import dev.tenanthub.core.security.TenantPrincipal;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * RBAC aplicado de fato em cada endpoint, para cada papel e cada tipo de integração (E-01, E-03).
 */
class EndpointAuthorizationIT extends IntegrationTest {

  @Autowired Fixtures fixtures;

  @Autowired
  @Qualifier("requestMappingHandlerMapping")
  RequestMappingHandlerMapping mapping;

  record Caller(Supplier<String> token, Set<Action> allowed, TenantPrincipal.Kind kind) {}

  static Stream<Named<Caller>> callers() {
    Stream<Named<Caller>> roles =
        Arrays.stream(Role.values())
            .map(
                r ->
                    Named.of(
                        r.name(),
                        new Caller(() -> TestTokens.user(ACME, r.name()), r.actions(), USER)));
    return Stream.concat(
        roles,
        Stream.of(
            Named.of(
                "client projects:read",
                new Caller(
                    () -> TestTokens.client(ACME, "projects:read"),
                    ClientScope.READ.actions(),
                    CLIENT)),
            Named.of(
                "client projects:write",
                new Caller(
                    () -> TestTokens.client(ACME, "projects:write"),
                    ClientScope.WRITE.actions(),
                    CLIENT)),
            Named.of(
                "client sem escopo", new Caller(() -> TestTokens.client(ACME), Set.of(), CLIENT)),
            Named.of(
                "papel desconhecido",
                new Caller(
                    () -> TestTokens.user(ACME, "SUPERADMIN"),
                    EnumSet.noneOf(Action.class),
                    USER))));
  }

  static Stream<Arguments> matrix() {
    return callers()
        .flatMap(
            c ->
                ApiCatalog.ENDPOINTS.stream().map(e -> Arguments.of(c, Named.of(e.toString(), e))));
  }

  @ParameterizedTest(name = "{0} → {1}")
  @MethodSource("matrix")
  void enforcesTheRoleMatrix(Caller caller, Endpoint endpoint) throws Exception {
    var data = fixtures.create(ACME);

    var req =
        request(HttpMethod.valueOf(endpoint.method()), endpoint.uri(data.ids()))
            .header("Authorization", bearer(caller.token().get()));
    if (endpoint.body() != null) {
      req.contentType(MediaType.APPLICATION_JSON).content(endpoint.body());
    }
    int status = mvc.perform(req).andReturn().getResponse().getStatus();

    // RBAC + ABAC: o comentário do fixture é de outro autor ("seed") e acabou de ser criado
    var principal = new TenantPrincipal(ACME, "caller", caller.kind(), caller.allowed());
    boolean allowed =
        endpoint.action() == null
            || AccessPolicies.ENGINE
                .decide(
                    caller.allowed().contains(endpoint.action()),
                    endpoint.action(),
                    new AccessPolicies.ResourceAccess(
                        principal, "seed", Instant.now(), Instant.now()))
                .permitted();
    if (allowed) {
      assertThat(status).as("permitido").isBetween(200, 299);
    } else {
      assertThat(status).as("negado").isEqualTo(403);
    }
  }

  @Test
  void everyApiHandlerIsProtectedAndListedInTheCatalog() {
    Set<String> mapped =
        mapping.getHandlerMethods().entrySet().stream()
            .flatMap(
                e ->
                    e.getKey().getPathPatternsCondition().getPatternValues().stream()
                        .filter(p -> p.startsWith("/api/"))
                        .peek(
                            p ->
                                assertThat(e.getValue().getMethodAnnotation(PreAuthorize.class))
                                    .as("@PreAuthorize em %s", e.getValue())
                                    .isNotNull())
                        .flatMap(
                            p ->
                                e.getKey().getMethodsCondition().getMethods().stream()
                                    .map(m -> m.name() + " " + normalize(p))))
            .collect(Collectors.toSet());

    Set<String> catalog =
        ApiCatalog.ENDPOINTS.stream()
            .map(e -> e.method() + " " + normalize(e.path()))
            .collect(Collectors.toSet());
    assertThat(mapped).isEqualTo(catalog);
  }

  private static String normalize(String path) {
    return path.replaceAll("\\{[^}]+}", "{}");
  }
}
