package dev.tenanthub.auth.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import dev.tenanthub.auth.IntegrationTest;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

/**
 * Critério de aceite: reapresentar um refresh token já rotacionado revoga a família inteira (S-04).
 */
class RefreshTokenReuseIT extends IntegrationTest {

  private int userinfo(String accessToken) throws Exception {
    return mvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken))
        .andReturn()
        .getResponse()
        .getStatus();
  }

  @Test
  void reusingARotatedRefreshTokenRevokesTheWholeFamily() throws Exception {
    var first = userTokens("alice@acme.test", "acme");
    String rt1 = first.get("refresh_token").asText();

    // o cliente legítimo rotaciona: RT1 → RT2
    var second = body(refresh(rt1));
    String rt2 = second.get("refresh_token").asText();
    String access2 = second.get("access_token").asText();
    assertThat(userinfo(access2)).isEqualTo(200);

    // o atacante, que copiou RT1, tenta usar
    var reuse = refresh(rt1);
    assertThat(reuse.getStatus()).isEqualTo(400);
    assertThat(error(reuse)).isEqualTo("invalid_grant");

    // a família caiu: o RT2 do cliente legítimo e o access token registrado deixam de valer
    var afterReuse = refresh(rt2);
    assertThat(afterReuse.getStatus()).isEqualTo(400);
    assertThat(error(afterReuse)).isEqualTo("invalid_grant");
    assertThat(userinfo(access2)).isEqualTo(401);

    assertThat(
            jdbc.sql(
                    "SELECT count(*) FROM security_events WHERE type = 'TOKEN_REUSE_DETECTED' AND detail LIKE '%revogada%'")
                .query(Integer.class)
                .single())
        .isPositive();
  }

  @Test
  void otherFamiliesOfTheSameUserAreNotAffected() throws Exception {
    String victimFamily = userTokens("alice@acme.test", "acme").get("refresh_token").asText();
    String otherDevice = userTokens("alice@acme.test", "acme").get("refresh_token").asText();

    refresh(victimFamily);
    refresh(victimFamily); // reuso → revoga só esta família

    assertThat(refresh(otherDevice).getStatus()).isEqualTo(200);
  }

  @Test
  void concurrentUseOfTheSameRefreshTokenEndsWithTheFamilyRevoked() throws Exception {
    for (int round = 0; round < 5; round++) {
      String rt = userTokens("alice@acme.test", "acme").get("refresh_token").asText();
      List<Callable<String>> race = new ArrayList<>();
      for (int i = 0; i < 2; i++) {
        race.add(() -> refresh(rt).getContentAsString());
      }
      List<String> issued = new ArrayList<>();
      try (var pool = Executors.newFixedThreadPool(2)) {
        for (var f : pool.invokeAll(race)) {
          var parsed = json.readTree(f.get());
          if (parsed.has("refresh_token")) {
            issued.add(parsed.get("refresh_token").asText());
          }
        }
      }
      assertThat(issued.size())
          .as("no máximo um dos dois recebe tokens novos")
          .isLessThanOrEqualTo(1);
      for (String rotated : issued) {
        assertThat(refresh(rotated).getStatus()).as("e mesmo esse foi revogado").isEqualTo(400);
      }
    }
  }
}
