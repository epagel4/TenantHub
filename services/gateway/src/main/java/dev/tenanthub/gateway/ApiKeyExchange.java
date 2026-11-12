package dev.tenanthub.gateway;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * {@code X-API-Key} → {@code Authorization: Bearer} (ADR-0004). A chave vai ao auth-server pelo
 * grant de API key e o token curto devolvido fica em cache. O downstream nunca vê a chave, e o core
 * só conhece JWT de um emissor.
 *
 * <p>Cache indexado pelo SHA-256 da chave, nunca pela chave em claro. Validade: o menor entre o TTL
 * configurado (latência máxima de revogação) e a expiração do token menos 30 s. Chave recusada fica
 * em cache negativo por 30 s, para não martelar o Argon2 do auth-server.
 */
/** Não é bean: registrado só dentro da cadeia de segurança, antes da autenticação. */
class ApiKeyExchange implements WebFilter {

  static final String HEADER = "X-API-Key";
  static final String GRANT = "urn:tenanthub:params:oauth:grant-type:api-key";
  static final Duration NEGATIVE_TTL = Duration.ofSeconds(30);

  private record Cached(String token, Instant until) {}

  private final WebClient http;
  private final GatewayProperties props;
  private final Clock clock;
  private final Map<String, Cached> cache =
      Collections.synchronizedMap(
          new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Cached> eldest) {
              return size() > 10_000;
            }
          });

  ApiKeyExchange(WebClient.Builder http, GatewayProperties props, Clock clock) {
    this.http = http.build();
    this.props = props;
    this.clock = clock;
  }

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
    String key = exchange.getRequest().getHeaders().getFirst(HEADER);
    if (key == null) {
      return chain.filter(exchange);
    }
    if (exchange.getRequest().getHeaders().containsKey(HttpHeaders.AUTHORIZATION)) {
      return reject(exchange, HttpStatus.BAD_REQUEST); // ambíguo: duas credenciais
    }
    return tokenFor(key)
        .flatMap(
            token ->
                token
                    .map(
                        t ->
                            chain.filter(
                                exchange
                                    .mutate()
                                    .request(
                                        r ->
                                            r.headers(
                                                h -> {
                                                  h.remove(HEADER);
                                                  h.setBearerAuth(t);
                                                }))
                                    .build()))
                    .orElseGet(() -> reject(exchange, HttpStatus.UNAUTHORIZED)))
        .onErrorResume(
            IllegalStateException.class, e -> reject(exchange, HttpStatus.SERVICE_UNAVAILABLE));
  }

  Mono<Optional<String>> tokenFor(String key) {
    if (!key.startsWith("th_live_") || key.length() > 100) {
      return Mono.just(Optional.empty());
    }
    String id = sha256(key);
    Instant now = clock.instant();
    Cached hit = cache.get(id);
    if (hit != null && hit.until().isAfter(now)) {
      return Mono.just(Optional.ofNullable(hit.token()));
    }
    return http.post()
        .uri(props.tokenUri())
        .headers(
            h ->
                h.setBasicAuth(
                    props.gatewayClientId(), props.gatewayClientSecret(), StandardCharsets.UTF_8))
        .body(BodyInserters.fromFormData("grant_type", GRANT).with("api_key", key))
        .exchangeToMono(
            response -> {
              if (response.statusCode().is2xxSuccessful()) {
                return response
                    .bodyToMono(Map.class)
                    .map(
                        body -> {
                          String token = (String) body.get("access_token");
                          long expiresIn = ((Number) body.get("expires_in")).longValue();
                          Duration ttl = Duration.ofSeconds(Math.max(0, expiresIn - 30));
                          cache.put(
                              id,
                              new Cached(
                                  token,
                                  now.plus(
                                      ttl.compareTo(props.apiKeyCacheTtl()) < 0
                                          ? ttl
                                          : props.apiKeyCacheTtl())));
                          return Optional.of(token);
                        });
              }
              if (response.statusCode().value() == 400) {
                cache.put(id, new Cached(null, now.plus(NEGATIVE_TTL)));
                return response.releaseBody().thenReturn(Optional.<String>empty());
              }
              return response
                  .releaseBody()
                  .then(
                      Mono.error(
                          new IllegalStateException("token endpoint " + response.statusCode())));
            });
  }

  private static Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
    exchange.getResponse().setStatusCode(status);
    return exchange.getResponse().setComplete();
  }

  private static String sha256(String value) {
    try {
      return Base64.getUrlEncoder()
          .withoutPadding()
          .encodeToString(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
