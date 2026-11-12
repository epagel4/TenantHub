package dev.tenanthub.policy;

import java.util.function.Predicate;

/**
 * Regra ABAC: para {@code action}, permite quando {@code condition} é verdadeira sobre o contexto
 * (atributos do sujeito, do recurso e do ambiente).
 *
 * @param name descrição legível, devolvida como motivo da decisão e usada na matriz do README
 */
public record Policy<C>(String name, Enum<?> action, Predicate<C> condition) {}
