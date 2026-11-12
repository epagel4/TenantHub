package dev.tenanthub.policy;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class PolicyEngineTest {

  enum A {
    READ,
    EDIT
  }

  record Ctx(boolean owner) {}

  private final PolicyEngine<Ctx> engine =
      new PolicyEngine<>(
          List.of(
              new Policy<>("dono", A.EDIT, Ctx::owner),
              new Policy<Ctx>(
                  "quebrada",
                  A.EDIT,
                  c -> {
                    throw new IllegalStateException("bug");
                  })));

  @Test
  void roleMustGrantTheActionEvenIfAPolicyWouldPermit() {
    assertThat(engine.decide(false, A.EDIT, new Ctx(true)).permitted()).isFalse();
    assertThat(engine.decide(false, A.READ, new Ctx(true)).permitted()).isFalse();
  }

  @Test
  void actionWithoutPoliciesFollowsTheRole() {
    assertThat(engine.decide(true, A.READ, new Ctx(false))).isEqualTo(new Decision(true, "papel"));
  }

  @Test
  void actionWithPoliciesNeedsOneToHold() {
    assertThat(engine.decide(true, A.EDIT, new Ctx(true))).isEqualTo(new Decision(true, "dono"));
    var denied = engine.decide(true, A.EDIT, new Ctx(false));
    assertThat(denied.permitted()).isFalse();
    assertThat(denied.reason()).contains("dono", "quebrada");
  }

  @Test
  void aThrowingPolicyFailsClosed() {
    var onlyBroken =
        new PolicyEngine<Ctx>(
            List.of(new Policy<>("quebrada", A.EDIT, c -> Boolean.valueOf(null))));
    assertThat(onlyBroken.decide(true, A.EDIT, new Ctx(true)).permitted()).isFalse();
  }
}
