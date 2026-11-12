# ADR-0001 — Authorization Server: Spring Authorization Server em vez de Keycloak

- **Status:** Aceito
- **Data:** 2026-11-12
- **Ameaças relacionadas:** S-02, S-03, S-04, S-08, S-09, S-10, R-03 ([threat-model.md](../threat-model.md))

## Contexto

TenantHub precisa de um emissor OAuth2/OIDC com:

1. JWT RS256 com `kid` e rotação de chaves publicada via JWKS, com período de sobreposição.
2. Authorization Code + PKCE obrigatório para a SPA, Client Credentials para integrações.
3. Refresh token rotativo em que **o reuso de um token já consumido revoga a família inteira** (critério de aceite).
4. MFA TOTP com códigos de recuperação e bloqueio progressivo.
5. Claims específicas do domínio: `tid` (tenant ativo), `plan` (Free/Pro/Enterprise, consumido pelo gateway) e o vínculo de clientes M2M a um tenant.
6. Testes automatizados de cada fluxo com Testcontainers, rodando em CI num tempo razoável.

O projeto é um portfólio de backend sênior focado em segurança. Parte do valor está em mostrar **onde** cada controle vive no código, sem reimplementar o protocolo OAuth.

## Opções consideradas

### A. Spring Authorization Server (SAS) 1.x embutido num serviço Spring Boot 3.x

- O protocolo (endpoints, PKCE, validação de `redirect_uri`, JWKS, OIDC discovery) vem pronto e é mantido pelo time do Spring Security.
- Extensão por pontos explícitos: `OAuth2TokenCustomizer` (claims `tid`/`plan`), `JWKSource` (rotação), `OAuth2AuthorizationService` (persistência e família de tokens), `AuthenticationProvider` (MFA, bloqueio).
- Mesmo stack, mesmo build, mesmo pipeline de SAST/SCA dos outros serviços.
- Sobe em ~2–4 s num teste `@SpringBootTest`; footprint de memória de um app Boot comum.

**Lacunas que vamos implementar** (são exatamente os requisitos do projeto):

- **Detecção de reuso com revogação de família.** Com `reuseRefreshTokens(false)` o SAS emite um refresh novo a cada uso e o antigo deixa de ser encontrado. O reuso resulta só em `invalid_grant`: ninguém detecta nada e o token novo, que pode estar com o atacante, continua válido. Vamos guardar o hash de cada refresh consumido ligado a um `family_id`. Se um token consumido aparecer de novo, todas as autorizações da família são removidas e um evento `TOKEN_REUSE_DETECTED` é auditado.
- **MFA.** O Spring Security 6 não tem MFA nativo (só chega no 7, fora da stack obrigatória). Será um passo de autenticação parcial: senha ok gera uma sessão com `MFA_PENDING`, que não consegue concluir `/oauth2/authorize`.
- **Refresh token para cliente público.** O SAS não emite refresh token para clientes `none` (regra do `OAuth2RefreshTokenGenerator`) e não autentica esses clientes no grant `refresh_token`. Por isso há um gerador próprio e um conversor + provider (`PublicClientRefreshTokenAuthentication`). A emissão é segura porque o refresh é rotativo e, na Fase 6, o reuso passa a ser detectado (RFC 9700 §4.14.2).
- **Rotação de chaves.** As chaves ficam em `signing_keys`, cifradas com uma KEK. O `JwtEncoder` usa só a ACTIVE e o JWKS publica a ACTIVE e as RETIRED. Um job agendado faz a rotação, serializado entre instâncias por advisory lock.

### B. Keycloak

- Pronto: MFA OTP, códigos de recuperação, brute-force detection, console de administração, federação (SAML, social login), "Revoke Refresh Token" com contador de reuso.
- Multi-tenant via realm por tenant ou Organizations (KC 25+). O claim `tid`/`plan` exige protocol mappers ou um SPI em Java.
- Comportamento de reuso de refresh: o Keycloak rejeita o reuso, mas a revogação de família depende de configuração de sessão e não fica explícita no nosso código ou nos nossos testes.
- Mais um runtime para operar (~700 MB–1 GB de RAM), imagem própria para o Trivy, e testes de integração mais lentos (container leva 15–30 s para subir).

### C. IdP gerenciado (Auth0, Cognito, Entra ID)

Descartado: exige conta externa, não roda em `docker compose up` e esconde justamente os controles que o portfólio quer mostrar.

## Decisão

**Opção A: Spring Authorization Server**, num serviço `auth-server` próprio, com banco `authdb` separado do `coredb`.

Critérios que decidiram:

| Critério | SAS | Keycloak |
|---|---|---|
| Revogação de família no reuso, visível e testável no nosso código | implementamos com ponto de extensão claro | depende de configuração da plataforma |
| Claims de tenant/plano | `OAuth2TokenCustomizer`, ~20 linhas | mapper ou SPI |
| Testes de fluxo com Testcontainers | rápidos, mesmo processo | container pesado |
| RAM no compose (o host tem limite de Docker) | ~300 MB | ~700 MB–1 GB |
| Stack única para SAST/SCA/Trivy | sim | imagem adicional de terceiros |
| Recursos prontos (console, federação, SAML) | não | sim |
| Código de segurança sob nossa responsabilidade | maior | menor |

## Consequências

**Positivas**

- Cada controle de identidade tem uma classe, um teste e uma linha em `docs/security.md`.
- O protocolo continua sendo o do SAS. Não escrevemos parsing de requisição OAuth, validação de PKCE nem assinatura de JWT.

**Negativas e como vamos tratar**

- **Mais código crítico nosso** (MFA, família de tokens, bloqueio). Tratamento: testes com vetores do RFC 6238, testes negativos de cada fluxo, FindSecBugs e revisão pelo checklist ASVS V2/V3.
- **Sem console de administração.** Clientes OAuth e tenants são gerenciados por migração Flyway (seed) e por endpoints administrativos protegidos.
- **Sem federação/SSO corporativo.** Fora do escopo do portfólio.

## Quando revisitar

Trocar por Keycloak (ou IdP gerenciado) se surgir necessidade de SAML/SSO corporativo por tenant, social login, ou um time não-dev precisar administrar identidades. Como o core-service e o gateway só dependem de `issuer-uri` + JWKS e das claims `tid`/`plan`/`scope`, a troca fica isolada no auth-server, desde que o novo emissor produza as mesmas claims.
