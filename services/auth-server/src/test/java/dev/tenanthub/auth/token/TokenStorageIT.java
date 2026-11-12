package dev.tenanthub.auth.token;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tenanthub.auth.IntegrationTest;
import org.junit.jupiter.api.Test;

/** Ativo A4: nenhum valor de token utilizável fica no banco. */
class TokenStorageIT extends IntegrationTest {

  @Test
  void tokensAreStoredOnlyAsHashes() throws Exception {
    var tokens = userTokens("alice@acme.test", "acme");
    String refresh = tokens.get("refresh_token").asText();
    String access = tokens.get("access_token").asText();

    var row =
        jdbc.sql(
                "SELECT authorization_code_value, access_token_value, refresh_token_value, oidc_id_token_value"
                    + " FROM oauth2_authorization WHERE refresh_token_value = ?")
            .param(HashingAuthorizationService.hash(refresh))
            .query()
            .singleRow();
    assertThat(row.values()).allSatisfy(v -> assertThat((String) v).startsWith("h1:"));
    String dump =
        String.join(
            "|",
            jdbc.sql("SELECT row_to_json(a)::text FROM oauth2_authorization a")
                .query(String.class)
                .list());
    assertThat(dump).doesNotContain(refresh).doesNotContain(access);
  }

  @Test
  void presentingTheStoredHashAsATokenDoesNotWork() throws Exception {
    String refresh = userTokens("alice@acme.test", "acme").get("refresh_token").asText();
    var stolenFromDump = refresh(HashingAuthorizationService.hash(refresh));
    assertThat(stolenFromDump.getStatus()).isEqualTo(400);
    assertThat(refresh(refresh).getStatus())
        .as("o token verdadeiro continua valendo")
        .isEqualTo(200);
  }
}
