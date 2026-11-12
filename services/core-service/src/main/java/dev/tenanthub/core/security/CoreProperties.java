package dev.tenanthub.core.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("tenanthub")
public record CoreProperties(
    String issuer, String jwkSetUri, String audience, long maxBodyBytes, String kek) {}
