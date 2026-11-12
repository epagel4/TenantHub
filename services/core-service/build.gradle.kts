plugins { id("tenanthub.spring-boot-conventions") }

dependencies {
    implementation(project(":libs:crypto"))
    implementation(project(":libs:policy"))
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
    implementation("org.springframework.boot:spring-boot-starter-validation")
    implementation("org.springframework.boot:spring-boot-starter-data-jpa")
    implementation("org.flywaydb:flyway-core")
    implementation("org.flywaydb:flyway-database-postgresql")
    // Armazenamento de anexos via API S3 (SeaweedFS no compose; qualquer S3 em produção)
    implementation(platform(libs.aws.bom))
    implementation(libs.aws.s3) { exclude(group = "software.amazon.awssdk", module = "netty-nio-client") }
    // Entrega de webhooks: DnsResolver plugável, para conectar só no IP já validado (anti-SSRF)
    implementation("org.apache.httpcomponents.client5:httpclient5")
    runtimeOnly("org.postgresql:postgresql")
    testImplementation("org.springframework.security:spring-security-test")
    testImplementation("org.awaitility:awaitility")
}
