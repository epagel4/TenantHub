package dev.tenanthub.core.attachment;

import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;

@Configuration(proxyBeanMethods = false)
class StorageConfig {

  private static final S3Configuration PATH_STYLE =
      S3Configuration.builder().pathStyleAccessEnabled(true).build();

  @Bean
  S3Client s3Client(StorageProperties p) {
    return S3Client.builder()
        .endpointOverride(p.endpoint())
        .region(Region.of(p.region()))
        .credentialsProvider(credentials(p))
        .serviceConfiguration(PATH_STYLE)
        .build();
  }

  /** Assina para o endereço público: é o browser que usa a URL, não o serviço. */
  @Bean
  S3Presigner s3Presigner(StorageProperties p) {
    return S3Presigner.builder()
        .endpointOverride(p.publicEndpoint())
        .region(Region.of(p.region()))
        .credentialsProvider(credentials(p))
        .serviceConfiguration(PATH_STYLE)
        .build();
  }

  // shortcut: cria o bucket (privado por padrão) se não existir; em produção isso é da
  // infraestrutura.
  @Bean
  ApplicationRunner ensureBucket(S3Client s3, StorageProperties p) {
    return args -> {
      try {
        s3.headBucket(b -> b.bucket(p.bucket()));
      } catch (NoSuchBucketException e) {
        s3.createBucket(b -> b.bucket(p.bucket()));
      }
    };
  }

  private static StaticCredentialsProvider credentials(StorageProperties p) {
    return StaticCredentialsProvider.create(
        AwsBasicCredentials.create(p.accessKey(), p.secretKey()));
  }
}
