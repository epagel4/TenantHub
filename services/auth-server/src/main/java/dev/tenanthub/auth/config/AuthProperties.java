package dev.tenanthub.auth.config;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("tenanthub")
public record AuthProperties(
    String issuer,
    String audience,
    String kek,
    Keys keys,
    List<String> spaRedirectUris,
    DemoSeed demoSeed,
    int loginAttemptsPerMinute) {

  public record Keys(Duration rotationInterval, Duration retention, Duration checkInterval) {}

  public record DemoSeed(
      boolean enabled, String password, String m2mSecret, String gatewaySecret) {}
}
