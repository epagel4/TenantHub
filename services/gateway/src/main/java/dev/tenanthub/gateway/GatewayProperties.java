package dev.tenanthub.gateway;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("tenanthub")
public record GatewayProperties(
    String issuer,
    String jwkSetUri,
    URI tokenUri,
    String audience,
    URI coreUri,
    URI authUri,
    String gatewayClientId,
    String gatewayClientSecret,
    String redisUri,
    List<String> corsOrigins,
    long maxBodyBytes,
    Map<String, Integer> plans,
    int perIpPerMinute,
    Duration apiKeyCacheTtl,
    Duration redisTimeout) {

  public int limitFor(String plan) {
    Integer limit = plan == null ? null : plans.get(plan);
    return limit != null ? limit : plans.get("FREE");
  }
}
