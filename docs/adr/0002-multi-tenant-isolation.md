# ADR-0002: Isolamento multi-tenant com coluna `tenant_id` + Row-Level Security + filtro Hibernate

- **Status:** Aceito
- **Data:** 2026-11-12
- **Ameaças relacionadas:** I-01, I-02, I-03, I-04, E-02 ([threat-model.md](../threat-model.md))

## Contexto

O TenantHub é um SaaS B2B. O risco nº 1 do threat model (I-01) é um tenant ler ou alterar dados de outro. Normalmente esse bug aparece numa query nova escrita meses depois, e não no código original. Queremos que **um erro numa camada não seja suficiente para vazar dados**, e que isso seja provado por teste.

Restrições: tenants de tamanhos muito diferentes (plano Free com poucos dados, Enterprise com muitos), um único deploy do core-service, migrations com Flyway e um portfólio que precisa subir com `docker compose up`.

## Opções

| Critério | Banco por tenant | Schema por tenant | Coluna `tenant_id` + RLS |
|---|---|---|---|
| Isolamento | físico, o mais forte | lógico no catálogo; um `search_path` errado expõe outro schema | lógico por linha; depende de política correta e de role sem `BYPASSRLS` |
| Raio de um bug na aplicação | conexão errada = tenant errado inteiro | `search_path` errado = tenant errado inteiro | filtro esquecido é barrado pelo RLS e vice-versa |
| Custo por tenant | alto: pool, backup, monitoramento por banco | médio: catálogo cresce, migrations N vezes | ~zero: uma linha em `tenants` |
| Migrations | N bancos, rollout parcial e drift | N schemas, mesma dor em menor grau | uma vez |
| Consultas entre tenants (admin, métricas) | federação/ETL | `UNION` entre schemas | `BYPASSRLS` num role separado de operação |
| Pool de conexões | um por tenant ou roteamento dinâmico | compartilhado, com troca de `search_path` | compartilhado |
| Noisy neighbor no banco | isolado | compartilhado | compartilhado (mitigado por rate limit, D-01) |
| Escala até | centenas de tenants | milhares | dezenas de milhares ou mais |
| Exigência de residência/criptografia por cliente | atende | parcial | não atende sem particionamento extra |

## Decisão

**Coluna `tenant_id` em toda tabela de negócio, com três barreiras independentes:**

1. **Origem do tenant.** O tenant vem só do claim `tid` do JWT validado (`TenantContextFilter`). Header, path e corpo nunca são lidos para isso. O valor fica num `TenantContext` (ThreadLocal) com escopo `try-with-resources`, que sempre restaura o valor anterior.
2. **Filtro Hibernate.** As entidades usam `@TenantId`. No Hibernate 6.6 isso registra o filtro `_tenantId` com `applyToLoadByKey=true`: toda consulta JPQL/Criteria, inclusive `findById`, ganha `tenant_id = :tenant`, e o insert recebe o tenant automaticamente. Sem contexto, o resolver devolve um UUID nulo que não casa com nada. Os repositórios **não** recebem tenant como parâmetro: o filtro é a regra, não uma convenção a lembrar.
3. **Row-Level Security no Postgres.** `ENABLE` + `FORCE ROW LEVEL SECURITY` com uma política `USING`/`WITH CHECK` em `tenant_id = current_tenant()`, que lê `app.tenant_id`. Os papéis são separados: o Flyway roda como dono das tabelas, e a aplicação conecta como `tenanthub_app` (sem superuser, sem `BYPASSRLS`, sem ownership e sem acesso ao `flyway_schema_history`).

Defesa extra no esquema: as FKs são compostas `(id, tenant_id)`. Por isso o banco recusa uma tarefa do tenant A pendurada num projeto do tenant B, mesmo vinda de SQL bruto.

### Como `app.tenant_id` chega à conexão

O `TenantAwareDataSource` envolve o pool. Em **todo checkout** ele executa `set_config('app.tenant_id', <tenant ou ''>, false)` e, no `close()`, grava `''`. O valor nunca é herdado de quem usou a conexão antes: mesmo que o reset falhe, o próximo checkout sobrescreve. Isso substitui o `SET LOCAL` previsto no threat model, que exigiria transação aberta em todo acesso (um `findById` fora de `@Transactional` ficaria sem tenant).

Custo: um round-trip extra por checkout. Com o Hikari e transações curtas, fica bem abaixo de 1 ms na rede local.

### Execução assíncrona e consumidores

- `@Async`: um `TaskDecorator` (aplicado pelo Boot ao `applicationTaskExecutor`) captura o tenant de quem submete e roda a tarefa dentro de `TenantContext.runAs`. Se quem submete não tem tenant, a tarefa roda **explicitamente sem tenant**, e não com o tenant que a thread do pool tinha antes.
- Consumidores: o tenant vem **da mensagem** (`ActivityEvent.tenantId`), nunca da thread. É o mesmo padrão que os consumidores de webhook da Fase 8 vão seguir.

## Como isso é provado

| Teste | O que prova |
|---|---|
| `TenantLeakIT` | Para **todo** endpoint do `ApiCatalog`, o OWNER e a integração do tenant B, mandando inclusive `X-Tenant-Id` da vítima, recebem 404 (ou 403 sem permissão), nunca veem ids ou texto da vítima e não alteram nada dela. O catálogo é obrigatório, então endpoint novo entra sozinho. |
| `IsolationLayersIT` | RLS sozinho barra SQL bruto e escrita em outro tenant; o filtro Hibernate sozinho barra leitura com RLS "aberto" para a vítima; o papel da aplicação não tem `BYPASSRLS`; **toda tabela tem RLS forçado e política**; conexão devolvida ao pool não carrega tenant; 60 requisições concorrentes de dois tenants num pool de 3 conexões não se misturam. |
| `AsyncPropagationIT` | `@Async` vê exatamente o tenant de quem submeteu, ou nenhum; o consumidor atualiza só o tenant do evento. |

**Mutações verificadas** (cada camada desligada de propósito):

| Mutação | `TenantLeakIT` | `IsolationLayersIT` |
|---|---|---|
| Filtro Hibernate desligado (`isRoot = true`) | 35/35 passam (o RLS segura) | falha `hibernateFilterAlone…` |
| RLS fora (app como superuser) | 35/35 passam (o filtro segura) | falham os 3 testes de RLS/papel |
| As duas desligadas | **29/35 falham**; os 6 restantes são casos de 403, sem dado envolvido | 5/7 falham |

## Consequências

**Positivas:** custo por tenant próximo de zero, uma migration só, pool compartilhado, e duas barreiras independentes, cada uma provada por teste.

**Negativas e como tratar:**

- Uma tabela nova sem política seria um furo. Tratamento: `everyTableHasForcedRowLevelSecurityAndAPolicy` falha o build, e `ALTER DEFAULT PRIVILEGES` já dá o grant ao role da aplicação, de modo que a tabela nova não "funciona" sem a política e passa despercebida.
- Operações entre tenants (relatórios internos, suporte) precisam de um role separado com `BYPASSRLS`, fora da aplicação. Ainda não existe.
- Noisy neighbor no banco: um tenant Enterprise grande divide I/O com os demais. Mitigação atual: rate limit por plano (Fase 7). Caminho futuro: mover tenants grandes para um banco dedicado. A coluna `tenant_id` permite isso sem mudar o código, trocando só a URL de conexão.
- Exigência contratual de banco ou chave de criptografia por cliente não é atendida por esta estratégia.

## Quando revisitar

Clientes com exigência regulatória de isolamento físico, ou um tenant que sozinho domine a carga do banco. Nesses casos, a evolução natural é um modelo híbrido: banco dedicado para esses tenants e `tenant_id` + RLS para os demais.
