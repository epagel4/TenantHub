package dev.tenanthub.core;

import dev.tenanthub.core.webhook.HostResolver;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;

/**
 * DNS de teste: nada sai para a internet. Literais de IP resolvem para si mesmos; nomes
 * *.example.test resolvem conforme a tabela; uma sequência simula DNS rebinding (o último valor se
 * repete).
 */
@TestConfiguration(proxyBeanMethods = false)
public class TestDns {

  private static final Map<String, Deque<String>> NAMES = new ConcurrentHashMap<>();

  static {
    sequence("hooks.example.test", "203.0.113.10");
    sequence("stub.example.test", "127.0.0.1");
    sequence("metadata.example.test", "169.254.169.254");
    sequence("internal.example.test", "203.0.113.20", "10.0.0.7"); // round-robin com um IP interno
  }

  public static void sequence(String host, String... addresses) {
    NAMES.put(host, new ArrayDeque<>(java.util.List.of(addresses)));
  }

  @Bean
  HostResolver testResolver() {
    return host -> {
      Deque<String> answers = NAMES.get(host);
      if (answers != null) {
        if (host.startsWith("internal.")) {
          return answers.stream().map(TestDns::literal).toArray(InetAddress[]::new);
        }
        String next = answers.size() > 1 ? answers.poll() : answers.peek();
        return new InetAddress[] {literal(next)};
      }
      if (host.matches("[0-9.]+") || host.contains(":")) {
        return new InetAddress[] {literal(host)};
      }
      throw new UnknownHostException(host);
    };
  }

  private static InetAddress literal(String ip) {
    try {
      return InetAddress.getByName(ip); // literal: sem consulta DNS
    } catch (UnknownHostException e) {
      throw new IllegalStateException(e);
    }
  }
}
