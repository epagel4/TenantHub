package dev.tenanthub.core.webhook;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Set;
import org.apache.hc.client5.http.DnsResolver;

/**
 * Proteção contra SSRF nos webhooks (I-07). A URL do cliente é validada no cadastro e de novo a
 * cada entrega. O cliente HTTP usa este objeto como DnsResolver: a conexão vai exatamente para o IP
 * que acabou de ser validado, então não há janela de DNS rebinding entre a checagem e o connect.
 *
 * <p>O que conta é o endereço resolvido, não o texto da URL. Por isso "2130706433", "127.1",
 * "[::ffff:127.0.0.1]" e um nome que aponta para 10.x caem todos na mesma regra.
 */
public class SsrfGuard implements DnsResolver {

  public static class BlockedTarget extends IllegalArgumentException {
    BlockedTarget(String message) {
      super(message);
    }
  }

  private final HostResolver resolver;
  private final boolean allowHttp;
  private final Set<String> allowedPrivate;

  public SsrfGuard(HostResolver resolver, boolean allowHttp, Iterable<String> allowedPrivate) {
    this.resolver = resolver;
    this.allowHttp = allowHttp;
    var set = new java.util.HashSet<String>();
    allowedPrivate.forEach(set::add);
    this.allowedPrivate = Set.copyOf(set);
  }

  /** Valida esquema, credenciais embutidas e todos os endereços do host. */
  public URI check(String url) {
    URI uri;
    try {
      uri = URI.create(url);
    } catch (IllegalArgumentException e) {
      throw new BlockedTarget("URL inválida");
    }
    // comparação exata, sem toLowerCase: "HTTPS://" é recusado em vez de normalizado
    String scheme = uri.getScheme();
    if (!"https".equals(scheme) && !(allowHttp && "http".equals(scheme))) {
      throw new BlockedTarget("só https");
    }
    if (uri.getRawUserInfo() != null || uri.getHost() == null || uri.getRawFragment() != null) {
      throw new BlockedTarget("URL com credenciais, sem host ou com fragmento");
    }
    resolve(uri.getHost());
    return uri;
  }

  /**
   * Resolve e recusa se QUALQUER endereço for interno (um round-robin com um IP interno basta para
   * atacar).
   */
  @Override
  public InetAddress[] resolve(String host) throws BlockedTarget {
    InetAddress[] addresses;
    try {
      addresses =
          resolver.resolve(host.startsWith("[") ? host.substring(1, host.length() - 1) : host);
    } catch (UnknownHostException e) {
      throw new BlockedTarget("host não resolve");
    }
    if (addresses.length == 0) {
      throw new BlockedTarget("host não resolve");
    }
    for (InetAddress a : addresses) {
      if (isInternal(a) && !allowedPrivate.contains(a.getHostAddress())) {
        throw new BlockedTarget("destino em rede interna: " + a.getHostAddress());
      }
    }
    return addresses;
  }

  @Override
  public String resolveCanonicalHostname(String host) {
    return host;
  }

  static boolean isInternal(InetAddress a) {
    if (a.isLoopbackAddress()
        || a.isAnyLocalAddress()
        || a.isLinkLocalAddress()
        || a.isSiteLocalAddress()
        || a.isMulticastAddress()) {
      return true;
    }
    byte[] b = a.getAddress();
    if (a instanceof Inet4Address) {
      int first = b[0] & 0xff;
      int second = b[1] & 0xff;
      return first == 0 // "esta rede"
          || (first == 100 && second >= 64 && second <= 127) // CGNAT 100.64/10
          || (first == 192 && second == 0 && (b[2] & 0xff) == 0) // 192.0.0/24 (IETF)
          || (first == 198 && (second == 18 || second == 19)) // benchmark 198.18/15
          || first >= 240; // reservado + broadcast
    }
    if (a instanceof Inet6Address) {
      if ((b[0] & 0xfe) == 0xfc) {
        return true; // ULA fc00::/7
      }
      boolean mappedOrCompat =
          Arrays.stream(new int[] {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}).allMatch(i -> b[i] == 0);
      if (mappedOrCompat
          && ((b[10] == (byte) 0xff && b[11] == (byte) 0xff) || (b[10] == 0 && b[11] == 0))) {
        try {
          return isInternal(
              InetAddress.getByAddress(Arrays.copyOfRange(b, 12, 16))); // ::ffff:a.b.c.d
        } catch (UnknownHostException e) {
          return true;
        }
      }
      return (b[0] == 0x20
          && b[1] == 0x01
          && b[2] == 0x0d
          && (b[3] & 0xff) == 0xb8); // 2001:db8::/32
    }
    return true;
  }
}
