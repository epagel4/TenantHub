package dev.tenanthub.auth.keys;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@Order(0) // antes do seed: o serviço não deve aceitar tráfego sem chave ativa
class KeyRotationJob implements ApplicationRunner {

  private final SigningKeyStore store;

  KeyRotationJob(SigningKeyStore store) {
    this.store = store;
  }

  @Override
  public void run(ApplicationArguments args) {
    store.rotateIfDue();
  }

  @Scheduled(
      fixedDelayString = "${tenanthub.keys.check-interval}",
      initialDelayString = "${tenanthub.keys.check-interval}")
  void check() {
    store.rotateIfDue();
  }
}
