package dev.tenanthub.policy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Avaliador de políticas. Ordem fixa:
 *
 * <ol>
 *   <li>RBAC: sem a ação concedida ao papel → nega. Políticas nunca ampliam o RBAC;
 *   <li>ação sem políticas → permite (RBAC basta);
 *   <li>ação com políticas → permite se ao menos uma permitir; senão nega.
 * </ol>
 *
 * Fail-closed: política que lança exceção conta como "não permite". Sem estado e sem I/O, então é
 * testável com tabelas de casos.
 */
public final class PolicyEngine<C> {

  private final Map<Enum<?>, List<Policy<C>>> byAction;

  public PolicyEngine(List<Policy<C>> policies) {
    this.byAction =
        policies.stream()
            .collect(
                Collectors.groupingBy(Policy::action, LinkedHashMap::new, Collectors.toList()));
  }

  public Decision decide(boolean grantedByRole, Enum<?> action, C context) {
    if (!grantedByRole) {
      return Decision.deny("papel sem permissão para " + action.name());
    }
    List<Policy<C>> rules = byAction.get(action);
    if (rules == null) {
      return Decision.permit("papel");
    }
    for (Policy<C> rule : rules) {
      if (holds(rule, context)) {
        return Decision.permit(rule.name());
      }
    }
    return Decision.deny(
        "nenhuma regra permite "
            + action.name()
            + ": "
            + rules.stream().map(Policy::name).collect(Collectors.joining(" ou ")));
  }

  public List<Policy<C>> policiesFor(Enum<?> action) {
    return byAction.getOrDefault(action, List.of());
  }

  private static <C> boolean holds(Policy<C> rule, C context) {
    try {
      return rule.condition().test(context);
    } catch (RuntimeException e) {
      return false;
    }
  }
}
