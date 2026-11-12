package dev.tenanthub.core;

import static dev.tenanthub.core.TestTokens.ACME;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;

/** Upload e download direto no object storage por URL pré-assinada (T-05, I-09). */
class AttachmentStorageIT extends IntegrationTest {

  @Autowired Fixtures fixtures;
  @Autowired ObjectMapper json;

  private final HttpClient http =
      HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
  private final String member = TestTokens.user(ACME, "MEMBER");
  private final byte[] pdf = "%PDF-1.4 conteudo de teste".getBytes(StandardCharsets.UTF_8);

  private JsonNode requestUpload(String filename, String contentType, long size) throws Exception {
    var task = fixtures.create(ACME).task();
    var response =
        mvc.perform(
                post("/api/tasks/" + task + "/attachments")
                    .header("Authorization", bearer(member))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(
                        json.writeValueAsString(
                            java.util.Map.of(
                                "filename", filename, "contentType", contentType, "size", size))))
            .andReturn()
            .getResponse();
    assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(201);
    return json.readTree(response.getContentAsString());
  }

  private int put(JsonNode upload, String contentType, byte[] body) throws Exception {
    return http.send(
            HttpRequest.newBuilder(URI.create(upload.get("url").asText()))
                .header("Content-Type", contentType)
                .PUT(HttpRequest.BodyPublishers.ofByteArray(body))
                .build(),
            HttpResponse.BodyHandlers.discarding())
        .statusCode();
  }

  @Test
  void uploadsAndDownloadsThroughPresignedUrls() throws Exception {
    var upload = requestUpload("relatório final.pdf", "application/pdf", pdf.length);
    String id = upload.at("/attachment/id").asText();
    assertThat(URI.create(upload.get("url").asText()).getPath()).endsWith("/" + ACME + "/" + id);

    assertThat(put(upload, "application/pdf", pdf)).isEqualTo(200);

    var download =
        json.readTree(
            mvc.perform(
                    get("/api/attachments/" + id + "/download")
                        .header("Authorization", bearer(member)))
                .andReturn()
                .getResponse()
                .getContentAsString());
    var file =
        http.send(
            HttpRequest.newBuilder(URI.create(download.get("url").asText())).build(),
            HttpResponse.BodyHandlers.ofByteArray());
    assertThat(file.statusCode()).isEqualTo(200);
    assertThat(file.body()).isEqualTo(pdf);
    assertThat(file.headers().firstValue("Content-Disposition"))
        .get()
        .asString()
        .startsWith("attachment;");
  }

  @Test
  void storageRejectsAnUploadThatDiffersFromWhatWasSigned() throws Exception {
    var upload = requestUpload("a.pdf", "application/pdf", pdf.length);
    assertThat(put(upload, "text/html", pdf)).as("outro Content-Type").isEqualTo(403);
    byte[] bigger =
        (new String(pdf, StandardCharsets.UTF_8) + "x").getBytes(StandardCharsets.UTF_8);
    assertThat(put(upload, "application/pdf", bigger)).as("outro tamanho").isEqualTo(403);
  }

  @Test
  void storageIsNotPubliclyReadable() throws Exception {
    var upload = requestUpload("a.pdf", "application/pdf", pdf.length);
    put(upload, "application/pdf", pdf);
    URI signed = URI.create(upload.get("url").asText());
    URI unsigned =
        new URI(
            signed.getScheme(),
            null,
            signed.getHost(),
            signed.getPort(),
            signed.getPath(),
            null,
            null);
    assertThat(
            http.send(
                    HttpRequest.newBuilder(unsigned).build(),
                    HttpResponse.BodyHandlers.discarding())
                .statusCode())
        .isEqualTo(403);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "{\"filename\":\"x.html\",\"contentType\":\"text/html\",\"size\":10}",
        "{\"filename\":\"../../etc/passwd\",\"contentType\":\"text/plain\",\"size\":10}",
        "{\"filename\":\"a.pdf\",\"contentType\":\"application/pdf\",\"size\":26214401}",
        "{\"filename\":\"a.pdf\",\"contentType\":\"application/pdf\",\"size\":0}"
      })
  void rejectsDangerousMetadata(String body) throws Exception {
    var task = fixtures.create(ACME).task();
    assertThat(
            mvc.perform(
                    post("/api/tasks/" + task + "/attachments")
                        .header("Authorization", bearer(member))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andReturn()
                .getResponse()
                .getStatus())
        .isEqualTo(400);
  }
}
