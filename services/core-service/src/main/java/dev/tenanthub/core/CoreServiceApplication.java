package dev.tenanthub.core;

import dev.tenanthub.core.security.CoreProperties;
import dev.tenanthub.crypto.Aead;
import java.time.Clock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.context.annotation.Bean;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class CoreServiceApplication {

  public static void main(String[] args) {
    SpringApplication.run(CoreServiceApplication.class, args);
  }

  /**
   * KEK própria do core (segredos de webhook): comprometer um serviço não abre os segredos do
   * outro.
   */
  @Bean
  Aead aead(CoreProperties props) {
    return Aead.fromBase64(props.kek());
  }

  @Bean
  Clock clock() {
    return Clock.systemUTC();
  }
}
