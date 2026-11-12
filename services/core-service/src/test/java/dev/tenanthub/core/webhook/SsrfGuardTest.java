package dev.tenanthub.core.webhook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Tabela de destinos (I-07). Nenhum teste faz DNS real: só literais, ou um resolvedor falso. */
class SsrfGuardTest {

  /** "public.test" resolve para um IP público; "evil.test" para o metadata da nuvem. */
  private final SsrfGuard guard =
      new SsrfGuard(
          host ->
              switch (host) {
                case "public.test" -> new InetAddress[] {InetAddress.getByName("93.184.215.14")};
                case "evil.test" -> new InetAddress[] {InetAddress.getByName("169.254.169.254")};
                case "mixed.test" ->
                    new InetAddress[] {
                      InetAddress.getByName("93.184.215.14"), InetAddress.getByName("10.0.0.1")
                    };
                default -> {
                  if (host.matches("[0-9a-fA-Fx.:]+")) {
                    yield new InetAddress[] {InetAddress.getByName(host)};
                  }
                  throw new java.net.UnknownHostException(host);
                }
              },
          false,
          List.of());

  @ParameterizedTest
  @ValueSource(
      strings = {
        "http://public.test/hook", // só https
        "ftp://public.test/hook",
        "file:///etc/passwd",
        "https://user:pass@public.test/hook", // credenciais embutidas
        "https://evil.test/latest/meta-data/", // nome que resolve para o metadata
        "https://mixed.test/hook", // round-robin com um IP interno
        "https://127.0.0.1/",
        "https://127.1/",
        "https://2130706433/", // 127.0.0.1 em decimal
        "https://0.0.0.0/",
        "https://10.1.2.3/",
        "https://172.16.0.1/",
        "https://172.31.255.255/",
        "https://192.168.0.10/",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/", // CGNAT
        "https://198.18.0.1/",
        "https://224.0.0.1/", // multicast
        "https://255.255.255.255/",
        "https://[::1]/",
        "https://[::]/",
        "https://[fe80::1]/",
        "https://[fd12:3456::1]/", // ULA
        "https://[::ffff:127.0.0.1]/", // IPv4 mapeado
        "https://[::ffff:a9fe:a9fe]/", // 169.254.169.254 mapeado, em hex
        "https://unknown.test/", // não resolve
        "https:///sem-host",
        "not a url"
      })
  void blocks(String url) {
    assertThatThrownBy(() -> guard.check(url)).isInstanceOf(SsrfGuard.BlockedTarget.class);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "https://public.test/hook",
        "https://public.test:8443/path?x=1",
        "https://93.184.215.14/"
      })
  void allowsPublicHttpsTargets(String url) {
    assertThat(guard.check(url).getHost()).isNotBlank();
  }

  @Test
  void explicitlyAllowedPrivateAddressesAndHttpAreOptIn() {
    var dev =
        new SsrfGuard(
            host ->
                new InetAddress[] {
                  InetAddress.getByName(host.equals("sink.test") ? "127.0.0.1" : host)
                },
            true,
            List.of("127.0.0.1"));
    assertThat(dev.check("http://sink.test:8080/hook").getPort()).isEqualTo(8080);
    assertThatThrownBy(() -> dev.check("https://10.0.0.1/"))
        .isInstanceOf(SsrfGuard.BlockedTarget.class);
  }
}
