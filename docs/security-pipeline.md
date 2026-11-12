# Pipeline de segurança

Quatro portões, cada um como um job do [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) e um status check obrigatório na `main`. Qualquer achado **alto** em qualquer um deles falha o job e bloqueia o merge. O [`ci.sh`](../ci.sh) roda os mesmos passos localmente, com os mesmos critérios.

| Portão | Ferramenta (versão) | Critério de falha | Relatório (artefato do CI) |
|---|---|---|---|
| **SAST** | SpotBugs 6.5.13 (plugin) + FindSecBugs 1.14.0 | qualquer bug da categoria SECURITY | `sast-e-testes`: `*/build/reports/spotbugs/main.{html,sarif}` + code scanning |
| **SCA** | OWASP Dependency-Check 13.0.0 | CVSS ≥ 7.0 em dependência de runtime | `dependency-check`: `build/reports/dependency-check-report.{html,json,sarif}` |
| **Imagem** | Trivy 0.76.1 | HIGH/CRITICAL com correção disponível, ou segredo embutido | `trivy`: `build/trivy/<serviço>.{txt,sarif}` + code scanning |
| **DAST** | OWASP ZAP 2.16.1 (Automation Framework) | alerta de risco ALTO | `zap`: `build/zap/zap-report.{html,json}` |

Além disso, o mesmo job do SAST roda os ~570 testes, entre eles a suíte de vazamento entre tenants, a validação de JWT, o critério de aceite do rate limit com várias instâncias e o critério de reuso de refresh token. Uma regressão de segurança coberta por teste também bloqueia o merge.

## Como cada portão foi provado

| Mutação aplicada de propósito | Resultado |
|---|---|
| Endpoint com `jdbc.queryForList("... WHERE name = '" + name + "'")` | SpotBugs falha com `SQL_INJECTION_SPRING_JDBC` |
| `runtimeOnly("org.apache.commons:commons-text:1.9")` no core | Trivy falha com `CVE-2022-42889` (CRITICAL, Text4Shell) |
| Primeira execução real do Trivy nas imagens | falhou com 19 CVEs HIGH/CRITICAL corrigíveis (Alpine 3.20 sem suporte, Jackson, Netty, Tomcat, Bouncy Castle, driver Postgres), todas corrigidas por atualização |
| Primeira execução real do ZAP | 3 alertas MÉDIOS (CSP incompleta, `unsafe-inline`, actuator exposto), todos corrigidos; restam só alertas baixos ou informativos |

## O que cada ferramenta vê

- **SpotBugs/FindSecBugs:** bytecode de `main` dos 5 módulos (testes fora). Só a categoria SECURITY: injeções, criptografia fraca, CRLF em log, comparação de segredo fora de tempo constante, path traversal, SSRF, XXE...
- **Dependency-Check:** `runtimeClasspath` de todos os módulos, agregado, contra o NVD. Exige `NVD_API_KEY` (secret do repositório; [chave gratuita](https://nvd.nist.gov/developers/request-an-api-key)). A base fica em cache entre execuções.
- **Trivy:** as três imagens finais. Cobre o SO (Alpine 3.22.7 mais `apk upgrade`) e cada jar dentro do fat jar. Usa uma base diferente da do NVD (GitHub Advisory e outras), o que complementa o Dependency-Check.
- **ZAP:** a stack sobe no runner, e o ZAP entra pela rede interna do compose com um token real de OWNER, obtido pelo fluxo PKCE completo. Faz spider e scan ativo nas páginas de identidade, e scan passivo e ativo (injeção em parâmetros e corpos) nas rotas da API, que vêm do `ApiCatalog` porque uma API JSON não tem links para o spider seguir.

## Política de supressão

Nenhum achado é ignorado em silêncio. Cada supressão fica versionada, com justificativa:

| Arquivo | Conteúdo hoje |
|---|---|
| [`config/spotbugs/exclude.xml`](../config/spotbugs/exclude.xml) | detectores de inventário do FindSecBugs (`SPRING_ENDPOINT`, `SERVLET_PARAMETER`, `SERVLET_HEADER*`), que marcam fontes de entrada e não usos perigosos; `CRLF_INJECTION_LOGS`, neutralizado pelos logs em JSON (ECS), cujo encoder escapa CR/LF |
| [`config/dependency-check/suppressions.xml`](../config/dependency-check/suppressions.xml) | vazio |
| [`.trivyignore`](../.trivyignore) | 3 CVEs do Spring Framework 6.2.19 com **expiração em 2027-02-12** (ver abaixo) |

### Risco aceito: Spring Framework 6.2 / Spring Boot 3.5

As CVEs CVE-2026-47884, -47890 e -47892 só têm correção no Spring Framework 7.0.9, a linha do Spring Boot 4. A stack do projeto exige Spring Boot 3.x, e a linha 3.5 não recebe mais correções OSS. As três dependem de recursos que o TenantHub não usa (`XsltView` com `/**`; SSE com view fragments; endpoints funcionais do WebFlux sob `DispatcherServlet`), o que foi conferido no código.

Por isso estão aceitas com data de expiração: depois dela o Trivy volta a falhar e obriga a reavaliar. **Recomendação:** planejar a migração para Spring Boot 4 / Spring Security 7, que também traz MFA nativo (risco residual R-RES-11).

## Como rodar

```bash
./ci.sh                                    # tudo, local (SCA só com NVD_API_KEY definido)
./gradlew build                            # testes + SAST
NVD_API_KEY=... ./gradlew dependencyCheckAggregate
docker compose build && infra/trivy.sh
docker compose up -d --wait && infra/dast.sh
```

## Ativar o bloqueio de merge

O bloqueio vale quando o repositório está no GitHub com branch protection. Depois do primeiro push:

1. crie o secret `NVD_API_KEY` (Settings → Secrets and variables → Actions);
2. rode `infra/github/protect-main.sh <owner>/<repo>` (precisa do `gh` autenticado como admin). Ele exige os 4 checks verdes e 1 aprovação para merge na `main`, inclusive para administradores.
