import com.github.spotbugs.snom.Confidence
import com.github.spotbugs.snom.Effort
import org.springframework.boot.gradle.plugin.SpringBootPlugin

plugins {
    `java-library`
    id("com.diffplug.spotless")
    id("com.github.spotbugs")
}

group = "dev.tenanthub"

java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }

dependencies {
    implementation(platform(SpringBootPlugin.BOM_COORDINATES))
    // Versões corrigidas acima do BOM do Boot (Gradle escolhe a maior). Só valem se o módulo usa a lib.
    val catalog = versionCatalogs.named("libs")
    implementation(platform(catalog.findLibrary("jackson-bom").get()))
    implementation(platform(catalog.findLibrary("netty-bom").get()))
    constraints {
        listOf("tomcat-embed-core", "tomcat-embed-el", "tomcat-embed-websocket", "postgresql", "bcprov")
            .forEach { implementation(catalog.findLibrary(it).get()) }
    }
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.assertj:assertj-core")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    spotbugsPlugins(catalog.findLibrary("findsecbugs").get())
}

// SAST (Fase 9): SpotBugs + FindSecBugs só na categoria SECURITY, falhando o build em qualquer achado.
// Cada supressão em config/spotbugs/exclude.xml tem justificativa escrita.
spotbugs {
    effort = Effort.MAX
    reportLevel = Confidence.LOW
    ignoreFailures = false
    includeFilter = rootProject.file("config/spotbugs/include.xml")
    excludeFilter = rootProject.file("config/spotbugs/exclude.xml")
}

tasks.named<com.github.spotbugs.snom.SpotBugsTask>("spotbugsMain") {
    reports.create("html") { required = true }
    reports.create("sarif") { required = true }
}
// código de teste não vai para produção: fora do SAST
tasks.named("spotbugsTest") { enabled = false }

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
