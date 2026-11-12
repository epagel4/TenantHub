package dev.tenanthub.core.attachment;

import dev.tenanthub.core.security.TenantPrincipal;
import dev.tenanthub.core.task.TaskRepository;
import dev.tenanthub.core.web.NotFoundException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;

/**
 * Anexos: o arquivo vai direto do browser para o object storage por URL pré-assinada. A API só
 * guarda metadados e só assina depois de autorizar (T-05, I-09).
 */
@RestController
class AttachmentController {

  static final long MAX_BYTES = 25L * 1024 * 1024;

  record NewAttachment(
      // sem separadores de caminho nem caracteres de controle; o nome é só exibição
      @NotBlank @Size(max = 255) @Pattern(regexp = "[^/\\\\\\p{Cntrl}]+") String filename,
      @NotBlank @Pattern(regexp = "image/png|image/jpeg|application/pdf|text/plain")
          String contentType,
      @Positive @Max(MAX_BYTES) long size) {}

  record AttachmentView(
      UUID id,
      UUID taskId,
      String filename,
      String contentType,
      long size,
      String uploadedBy,
      Instant createdAt) {
    static AttachmentView of(Attachment a) {
      return new AttachmentView(
          a.getId(),
          a.getTaskId(),
          a.getFilename(),
          a.getContentType(),
          a.getSizeBytes(),
          a.getUploadedBy(),
          a.getCreatedAt());
    }
  }

  /** O PUT precisa mandar exatamente estes headers: tipo e tamanho fazem parte da assinatura. */
  record Upload(
      AttachmentView attachment, String url, Map<String, String> headers, Instant expiresAt) {}

  record Download(String url, Instant expiresAt) {}

  private final AttachmentRepository attachments;
  private final TaskRepository tasks;
  private final S3Presigner presigner;
  private final S3Client s3;
  private final StorageProperties storage;
  private final Clock clock;

  AttachmentController(
      AttachmentRepository attachments,
      TaskRepository tasks,
      S3Presigner presigner,
      S3Client s3,
      StorageProperties storage,
      Clock clock) {
    this.attachments = attachments;
    this.tasks = tasks;
    this.presigner = presigner;
    this.s3 = s3;
    this.storage = storage;
    this.clock = clock;
  }

  @GetMapping("/api/tasks/{taskId}/attachments")
  @PreAuthorize("hasAuthority('ATTACHMENT_READ')")
  Page<AttachmentView> list(
      @PathVariable UUID taskId,
      @PageableDefault(size = 50, sort = "createdAt", direction = Sort.Direction.ASC)
          Pageable page) {
    requireTask(taskId);
    return attachments.findByTaskId(taskId, page).map(AttachmentView::of);
  }

  // shortcut: o metadado existe antes do upload terminar; uma confirmação (HEAD no objeto) entra se
  // a
  // listagem precisar mostrar só anexos já enviados.
  @PostMapping("/api/tasks/{taskId}/attachments")
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('ATTACHMENT_CREATE')")
  Upload create(
      @AuthenticationPrincipal TenantPrincipal p,
      @PathVariable UUID taskId,
      @Valid @RequestBody NewAttachment in) {
    requireTask(taskId);
    Attachment a =
        attachments.save(
            new Attachment(
                p.tenantId(),
                taskId,
                in.filename(),
                in.contentType(),
                in.size(),
                p.subject(),
                clock.instant()));
    var signed =
        presigner.presignPutObject(
            r ->
                r.signatureDuration(storage.urlTtl())
                    .putObjectRequest(
                        o ->
                            o.bucket(storage.bucket())
                                .key(a.getObjectKey())
                                .contentType(a.getContentType())
                                .contentLength(a.getSizeBytes())));
    return new Upload(
        AttachmentView.of(a),
        signed.url().toString(),
        Map.of(
            "Content-Type", a.getContentType(), "Content-Length", Long.toString(a.getSizeBytes())),
        signed.expiration());
  }

  @GetMapping("/api/attachments/{id}/download")
  @PreAuthorize("hasAuthority('ATTACHMENT_READ')")
  Download download(@PathVariable UUID id) {
    Attachment a = load(id);
    var signed =
        presigner.presignGetObject(
            r ->
                r.signatureDuration(storage.urlTtl())
                    .getObjectRequest(
                        o ->
                            o.bucket(storage.bucket())
                                .key(a.getObjectKey())
                                // baixar como arquivo, nunca renderizar no domínio do storage
                                .responseContentDisposition(
                                    "attachment; filename*=UTF-8''"
                                        + URLEncoder.encode(a.getFilename(), StandardCharsets.UTF_8)
                                            .replace("+", "%20"))
                                .responseContentType(a.getContentType())));
    return new Download(signed.url().toString(), signed.expiration());
  }

  @DeleteMapping("/api/attachments/{id}")
  @Transactional
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("hasAuthority('ATTACHMENT_DELETE')")
  void delete(@PathVariable UUID id) {
    Attachment a = load(id);
    attachments.delete(a);
    s3.deleteObject(o -> o.bucket(storage.bucket()).key(a.getObjectKey()));
  }

  private void requireTask(UUID taskId) {
    if (!tasks.existsById(taskId)) {
      throw new NotFoundException();
    }
  }

  private Attachment load(UUID id) {
    return attachments.findById(id).orElseThrow(NotFoundException::new);
  }
}
