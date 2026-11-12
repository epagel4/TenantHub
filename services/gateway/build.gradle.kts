plugins { id("tenanthub.spring-boot-conventions") }

dependencies {
    implementation(platform(libs.spring.cloud.bom))
    implementation("org.springframework.cloud:spring-cloud-starter-gateway-server-webflux")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
    implementation(libs.bucket4j.lettuce)
    implementation("io.lettuce:lettuce-core")
    testImplementation("io.projectreactor:reactor-test")
}
