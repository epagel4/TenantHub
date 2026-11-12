package dev.tenanthub.core;

import dev.tenanthub.core.tenancy.TenantContext;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.lifecycle.Startables;

/**
 * Postgres e S3 (SeaweedFS) reais. A aplicação conecta como {@code tenanthub_app} (sem BYPASSRLS),
 * igual ao compose; só o Flyway usa o superuser do container.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestDns.class)
// o despachante só roda no WebhookIT, que sobrescreve isto e ganha contexto próprio
@TestPropertySource(properties = "tenanthub.webhooks.dispatch-enabled=false")
public abstract class IntegrationTest {

  static final String APP_DB_PASSWORD = "app-test-password";
  static final String S3_KEY = "tenanthub-test";
  static final String S3_SECRET = "tenanthub-test-secret";

  protected static final PostgreSQLContainer<?> POSTGRES =
      new PostgreSQLContainer<>("postgres:17-alpine");

  @SuppressWarnings("resource")
  static final GenericContainer<?> S3 =
      new GenericContainer<>("chrislusf/seaweedfs:4.50")
          .withCopyToContainer(
              Transferable.of(
                  """
                  {"identities":[{"name":"tenanthub","credentials":[{"accessKey":"%s","secretKey":"%s"}],
                    "actions":["Admin","Read","Write","List","Tagging"]}]}
                  """
                      .formatted(S3_KEY, S3_SECRET)),
              "/etc/seaweedfs/s3.json")
          .withCommand("server", "-dir=/data", "-s3", "-s3.config=/etc/seaweedfs/s3.json")
          .withExposedPorts(8333)
          .waitingFor(Wait.forLogMessage(".*Start Seaweed S3 API Server.*", 1));

  static {
    Startables.deepStart(POSTGRES, S3).join();
  }

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry r) {
    r.add("spring.datasource.url", POSTGRES::getJdbcUrl);
    r.add("spring.datasource.username", () -> "tenanthub_app");
    r.add("spring.datasource.password", () -> APP_DB_PASSWORD);
    // pool pequeno: força reaproveitamento de conexão entre tenants nos testes de vazamento
    r.add("spring.datasource.hikari.maximum-pool-size", () -> "3");
    r.add("spring.flyway.url", POSTGRES::getJdbcUrl);
    r.add("spring.flyway.user", POSTGRES::getUsername);
    r.add("spring.flyway.password", POSTGRES::getPassword);
    r.add("spring.flyway.placeholders.appPassword", () -> APP_DB_PASSWORD);
    String s3 = "http://" + S3.getHost() + ":" + S3.getMappedPort(8333);
    r.add("tenanthub.storage.endpoint", () -> s3);
    r.add("tenanthub.storage.public-endpoint", () -> s3);
    r.add("tenanthub.storage.access-key", () -> S3_KEY);
    r.add("tenanthub.storage.secret-key", () -> S3_SECRET);
    r.add("tenanthub.issuer", () -> TestTokens.ISSUER);
    r.add("tenanthub.jwk-set-uri", () -> TestTokens.JWKS_URI);
    r.add("tenanthub.kek", () -> "Y29yZS10ZXN0LWtlay0zMi1ieXRlcy1leGFjdGx5ISE=");
  }

  @Autowired protected MockMvc mvc;

  protected static String bearer(String token) {
    return "Bearer " + token;
  }

  protected static <T> T as(UUID tenant, Supplier<T> work) {
    return TenantContext.callAs(tenant, work);
  }
}
