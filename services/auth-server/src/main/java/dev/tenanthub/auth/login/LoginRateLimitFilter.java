package dev.tenanthub.auth.login;

import io.github.bucket4j.Bucket;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Rate limit por IP em POST /login e POST /mfa (S-01, D-03): barra a enxurrada antes de gastar CPU
 * com Argon2. O bloqueio por conta (LoginAttempts) cobre o ataque lento a uma conta; este cobre o
 * credential stuffing, que tenta muitas contas a partir do mesmo IP.
 */
public class LoginRateLimitFilter extends OncePerRequestFilter {

  private static final Set<String> PATHS = Set.of("/login", "/mfa");
  private static final int MAX_TRACKED_IPS = 50_000;

  private final int perMinute;

  // shortcut: buckets em memória, por instância, em LRU limitado. Com várias instâncias do
  // auth-server o limite efetivo é N × instâncias; trocar por Bucket4j + Redis (como o gateway,
  // Fase 7).
  private final Map<String, Bucket> buckets =
      Collections.synchronizedMap(
          new LinkedHashMap<>(1024, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
              return size() > MAX_TRACKED_IPS;
            }
          });

  public LoginRateLimitFilter(int perMinute) {
    this.perMinute = perMinute;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return !"POST".equals(request.getMethod()) || !PATHS.contains(request.getRequestURI());
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws ServletException, IOException {
    Bucket bucket =
        buckets.computeIfAbsent(
            req.getRemoteAddr(),
            ip ->
                Bucket.builder()
                    .addLimit(
                        l -> l.capacity(perMinute).refillGreedy(perMinute, Duration.ofMinutes(1)))
                    .build());
    if (bucket.tryConsume(1)) {
      chain.doFilter(req, res);
      return;
    }
    res.setHeader("Retry-After", "60");
    res.sendError(429);
  }
}
