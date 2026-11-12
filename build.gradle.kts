// SCA (Fase 9): OWASP Dependency-Check sobre as dependências de runtime de todos os módulos.
// Falha com CVSS >= 7 (alta/crítica). Supressões só com justificativa em config/dependency-check.
plugins { alias(libs.plugins.dependency.check) }

dependencyCheck {
    failBuildOnCVSS = 7.0f
    formats = listOf("HTML", "JSON", "SARIF")
    scanConfigurations = listOf("runtimeClasspath")
    suppressionFile = "config/dependency-check/suppressions.xml"
    // Sem chave, a API do NVD é limitada a poucas requisições por minuto (primeira carga: horas).
    val nvdKey = System.getenv("NVD_API_KEY")?.takeIf { it.isNotBlank() }
    if (nvdKey != null) nvd.apiKey = nvdKey
    nvd.delay = if (nvdKey == null) 16000 else 3500
    analyzers.assemblyEnabled = false
    analyzers.nodeEnabled = false
    analyzers.nodeAudit.enabled = false
    analyzers.retirejs.enabled = false
    analyzers.ossIndex.enabled = false // exige credenciais da Sonatype desde 2025
}

// O Dependency-Check 13 não roda sem chave do NVD (gratuita: nvd.nist.gov/developers/request-an-api-key).
tasks.named("dependencyCheckAggregate") {
    doFirst {
        if (System.getenv("NVD_API_KEY").isNullOrBlank()) {
            throw GradleException("NVD_API_KEY ausente: defina o secret no CI (ou a variável localmente) para o SCA.")
        }
    }
}
