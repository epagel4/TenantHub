# ADR-0003: RBAC por tenant + ABAC com motor de políticas próprio

- **Status:** Aceito
- **Data:** 2026-11-12
- **Ameaças relacionadas:** E-01, E-03, E-05, R-01 ([threat-model.md](../threat-model.md))

## Contexto

A maior parte das decisões de acesso depende só do papel no tenant (OWNER, ADMIN, MEMBER, VIEWER) ou do escopo da integração. Algumas dependem de atributos do recurso, do sujeito e do ambiente:

- só o **autor** edita um comentário, e só nas **primeiras 24 h**; para apagar vale a mesma regra, mas ADMIN e OWNER podem moderar;
- ADMIN gerencia apenas MEMBER/VIEWER e não concede papel acima disso;
- o tenant **nunca** pode ficar sem OWNER, nem sob concorrência.

Queremos as regras declaradas num lugar só, testáveis sem Spring e sem banco, com um motivo legível em cada negação.

## Opções

| Opção | Prós | Contras |
|---|---|---|
| SpEL espalhado em `@PreAuthorize` | zero código novo | regras dispersas; difícil testar em tabela; sem motivo na negação; `@PreAuthorize` não enxerga o recurso sem carregá-lo duas vezes |
| OPA/Rego ou Cedar | linguagem própria, ferramental maduro | mais um runtime ou dependência, outra linguagem para revisar; exagero para meia dúzia de regras |
| Spring Security `AuthorizationManager` customizado por endpoint | integrado | a regra fica acoplada à web; o mesmo cálculo é necessário fora de HTTP (consumidores, Fase 8) |
| **Motor próprio pequeno (`libs/policy`)** | ~60 linhas puras; regras como dados (`Policy(nome, ação, predicado)`); testável em tabela; reusado pelos dois serviços | mantemos o código; sem linguagem de política para não-desenvolvedores |

## Decisão

Motor próprio em `libs/policy`, sem dependências, com avaliação em ordem fixa:

1. **RBAC primeiro.** Se o papel ou escopo não concede a ação, a resposta é negar. Políticas só **restringem**, nunca ampliam.
2. Ação sem políticas: permite.
3. Ação com políticas: permite se ao menos uma permitir. Senão, nega e lista as regras não atendidas.
4. **Fail-closed:** uma política que lança exceção conta como "não permite".

Os dados e o enforcement ficam onde vivem:

- **core-service**: `Role`/`ClientScope` (RBAC) e `AccessPolicies` (ABAC de comentários). O `@PreAuthorize` faz o portão RBAC em todo endpoint, o que mantém o `EndpointAuthorizationIT` simples. `AccessPolicies.require(...)` roda depois de carregar o recurso, então outro tenant recebe 404 antes de qualquer 403.
- **auth-server**: `TenantRole` + `MembershipPolicies`. O papel de quem age é lido do banco na mesma transação, e não do token (o token pode estar até 5 min defasado, R-RES-07). As linhas OWNER do tenant ficam travadas com `FOR UPDATE` antes da decisão.

O tempo vem sempre do `Clock` do servidor, em UTC. A janela é aberta no fim: 23:59:59 ainda edita, 24:00:00 já não (E-05).

## Como é verificado

| Teste | O que cobre |
|---|---|
| `RolePermissionsTest` | matriz papel × ação em `@CsvSource`, com um teste que falha se uma ação nova ficar fora da tabela |
| `AccessPoliciesTest` | papel × ação × autor × idade nas bordas da janela, em tabela |
| `MembershipPoliciesTest` | papel × ação × papel do alvo × novo papel × quantidade de OWNERs, em tabela |
| `EndpointAuthorizationIT` | o motor aplicado de fato em cada endpoint, para cada tipo de chamador |
| `CommentAbacIT`, `MembersApiIT` | as regras ponta a ponta, inclusive a corrida entre dois OWNERs que se rebaixam ao mesmo tempo (sem o `FOR UPDATE`, os dois passam e o tenant fica sem dono: verificado por mutação) |
| `AuthorizationMatrixDocTest`, `MemberMatrixDocTest` | a matriz do README é **gerada** a partir do código e o build falha se ela divergir |

## Consequências

- Uma regra nova é uma linha `new Policy<>(...)` e algumas linhas de tabela. A matriz do README se atualiza com `-Dtenanthub.updateDocs=true`.
- O motivo da negação volta no `detail` do 403 e vai alimentar a auditoria (Fase 8). Os motivos citam regras, nunca dados do recurso.
- Limite conhecido: não há linguagem de política editável em runtime. Se regras por cliente (configuráveis pelo tenant) virarem requisito, revisitar com Cedar ou OPA.
