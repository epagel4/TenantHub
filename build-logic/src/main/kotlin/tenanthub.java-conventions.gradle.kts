import org.springframework.boot.gradle.plugin.SpringBootPlugin

plugins {
    `java-library`
    id("com.diffplug.spotless")
}

group = "dev.tenanthub"

java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }

dependencies {
    implementation(platform(SpringBootPlugin.BOM_COORDINATES))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.assertj:assertj-core")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-parameters", "-Xlint:unchecked,deprecation"))
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    // Testes que validam documentação (matriz de autorização do README) leem arquivos da raiz.
    systemProperty("tenanthub.repoRoot", rootDir.absolutePath)
    // -Dtenanthub.updateDocs=true regenera a matriz do README em vez de só validar
    systemProperty("tenanthub.updateDocs", providers.systemProperty("tenanthub.updateDocs").getOrElse("false"))
}

spotless {
    java {
        target("src/**/*.java")
        googleJavaFormat()
        removeUnusedImports()
    }
}
