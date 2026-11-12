package dev.tenanthub.core.webhook;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** DNS plugável: em teste, simula rebinding e nomes que resolvem para redes internas. */
@FunctionalInterface
public interface HostResolver {
  InetAddress[] resolve(String host) throws UnknownHostException;

  HostResolver SYSTEM = InetAddress::getAllByName;
}
