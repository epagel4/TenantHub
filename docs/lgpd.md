# LGPD: direitos do titular

| Direito (art. 18) | Onde | Quem |
|---|---|---|
| Acesso / portabilidade: identidade | `GET /api/account/export` (auth-server) | o próprio titular |
| Acesso / portabilidade: conteúdo no tenant | `GET /api/privacy/me/export` (core-service) | o próprio titular, um tenant por vez (o tenant do token) |
| Eliminação: conteúdo no tenant | `DELETE /api/privacy/members/{sub}` | o titular **ou** o OWNER atendendo o pedido (ABAC: `só o titular` / `OWNER`) |
| Eliminação: identidade | `DELETE /api/account` com `{"password"}` | o próprio titular (exige a senha; um access token roubado não basta) |

## O que a eliminação faz

**auth-server (identidade):** anonimiza em vez de apagar a linha, porque o UUID precisa continuar existindo para as trilhas.

- o e-mail vira `erased-<uuid>@invalid`;
- a senha vira um hash aleatório e a conta fica desabilitada;
- MFA, códigos de recuperação, pertencimentos e todas as sessões e tokens (`oauth2_authorization`) são removidos;
- os IPs dos eventos de segurança são apagados;
- fica registrado o evento `ACCOUNT_ERASED`, sem IP.

Se o titular for o **único OWNER** de algum tenant, a resposta é `409`: um tenant nunca fica sem dono.

**core-service (conteúdo, por tenant):**

- o texto dos comentários do titular é substituído por `[conteúdo removido a pedido do titular]`;
- IP e user agent das suas entradas de auditoria são apagados.

Projetos, tarefas e anexos criados por ele **permanecem**: são registros de trabalho do tenant (base legal: execução de contrato e legítimo interesse do controlador). Eles referenciam só o UUID, que deixa de identificar alguém quando a identidade é anonimizada.

## Por que a auditoria continua íntegra

A cadeia de hash de `audit_events` cobre apenas identificadores (UUID do ator, ação, recurso, resultado, horário). IP e user agent ficam em `audit_event_context`, fora da cadeia. Apagá-los não muda nenhum hash, e `GET /api/audit-events/verification` continua válido. O teste `PrivacyIT.subjectErasesOwnDataAndTheAuditChainStaysValid` prova isso. A própria eliminação fica registrada na trilha.

## Limite conhecido

A eliminação de conteúdo é **por tenant**: para um titular presente em vários tenants, o pedido é repetido em cada um com o token daquele tenant. A orquestração automática (o auth-server publicando "conta eliminada" e um consumidor em cada tenant) fica registrada como risco residual R-RES-09.
