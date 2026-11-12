package dev.tenanthub.gateway;

import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.distributed.ExpirationAfterWriteStrategy;
import io.github.bucket4j.distributed.proxy.AsyncProxyManager;
import io.github.bucket4j.redis.lettuce.Bucket4jLettuce;
import io.lettuce.core.RedisClient;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.codec.ByteArrayCodec;
import io.lettuce.core.codec.RedisCodec;
import io.lettuce.core.codec.StringCodec;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;

/**
 * Rate limit distribuído (D-01): Bucket4j com estado no Redis via compare-and-swap, então o limite
 * vale para o conjunto de instâncias do gateway, e não para cada uma.
 *
 * <p>Janela fixa de 1 minuto ({@code refillIntervally}), que bate com o {@code w=60} anunciado em
 * {@code RateLimit-Policy}. Se o Redis não responde a tempo, cai para um bucket local por instância
 * (fail-open com limite, decisão Q2), em vez de derrubar a API ou liberar sem limite.
 */
@Component
public class RateLimiter {

  private static final Logger log = LoggerFactory.getLogger(RateLimiter.class);
  private static final Duration WINDOW = Duration.ofMinutes(1);

  public record Result(
      boolean allowed,
      String policy,
      long limit,
      long remaining,
      long resetSeconds,
      boolean degraded) {

    /**
     * Headers do draft IETF httpapi-ratelimit-headers (RateLimit-Policy / RateLimit) + Retry-After.
     */
    public void writeTo(ServerHttpResponse response) {
      var h = response.getHeaders();
      h.set("RateLimit-Policy", "\"%s\";q=%d;w=%d".formatted(policy, limit, WINDOW.toSeconds()));
      h.set("RateLimit", "\"%s\";r=%d;t=%d".formatted(policy, remaining, resetSeconds));
      if (!allowed) {
        h.set("Retry-After", Long.toString(Math.max(1, resetSeconds)));
      }
    }
  }

  private final AsyncProxyManager<String> redis;
  private final Duration timeout;
  private final Map<String, Bucket> local =
      Collections.synchronizedMap(
          new LinkedHashMap<>(1024, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
              return size() > 100_000;
            }
          });

  public RateLimiter(GatewayProperties props) {
    StatefulRedisConnection<String, byte[]> connection =
        RedisClient.create(props.redisUri())
            .connect(RedisCodec.of(StringCodec.UTF8, ByteArrayCodec.INSTANCE));
    this.redis =
        Bucket4jLettuce.casBasedBuilder(connection)
            .expirationAfterWrite(
                ExpirationAfterWriteStrategy.basedOnTimeForRefillingBucketUpToMax(
                    Duration.ofSeconds(10)))
            .build()
            .asAsync();
    this.timeout = props.redisTimeout();
  }

  public CompletableFuture<Result> consume(String key, String policy, int perMinute) {
    var config = config(perMinute);
    return redis
        .builder()
        .build("rl:" + key + ":" + perMinute, () -> CompletableFuture.completedFuture(config))
        .tryConsumeAndReturnRemaining(1)
        .orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
        .thenApply(probe -> result(probe, policy, perMinute, false))
        .exceptionally(
            e -> {
              // só o tipo da exceção: a mensagem vem de fora (rede/Redis) e pode trazer CRLF
              log.warn(
                  "rate limit: Redis indisponível ({}), usando limite local",
                  e.getClass().getSimpleName());
              Bucket bucket =
                  local.computeIfAbsent(
                      key + ":" + perMinute,
                      k -> Bucket.builder().addLimit(config.getBandwidths()[0]).build());
              return result(bucket.tryConsumeAndReturnRemaining(1), policy, perMinute, true);
            });
  }

  private static BucketConfiguration config(int perMinute) {
    return BucketConfiguration.builder()
        .addLimit(l -> l.capacity(perMinute).refillIntervally(perMinute, WINDOW))
        .build();
  }

  private static Result result(ConsumptionProbe p, String policy, int limit, boolean degraded) {
    long resetNanos = p.isConsumed() ? p.getNanosToWaitForReset() : p.getNanosToWaitForRefill();
    return new Result(
        p.isConsumed(),
        policy,
        limit,
        p.getRemainingTokens(),
        (long) Math.ceil(resetNanos / 1e9),
        degraded);
  }
}
