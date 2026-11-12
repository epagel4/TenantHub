package dev.tenanthub.core;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;

@SpringBootTest
@AutoConfigureMockMvc
@Import(IntegrationTest.Containers.class)
public abstract class IntegrationTest {

  @TestConfiguration(proxyBeanMethods = false)
  static class Containers {
    @Bean
    @ServiceConnection
    PostgreSQLContainer<?> postgres() {
      return new PostgreSQLContainer<>("postgres:17-alpine");
    }
  }

  @DynamicPropertySource
  static void jwt(DynamicPropertyRegistry r) {
    r.add("tenanthub.issuer", () -> TestTokens.ISSUER);
    r.add("tenanthub.jwk-set-uri", () -> TestTokens.JWKS_URI);
  }

  @Autowired protected MockMvc mvc;

  protected static String bearer(String token) {
    return "Bearer " + token;
  }
}
