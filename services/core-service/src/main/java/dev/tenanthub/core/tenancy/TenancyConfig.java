package dev.tenanthub.core.tenancy;

import java.util.UUID;
import javax.sql.DataSource;
import org.hibernate.cfg.AvailableSettings;
import org.hibernate.context.spi.CurrentTenantIdentifierResolver;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.orm.jpa.HibernatePropertiesCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.task.TaskDecorator;
import org.springframework.scheduling.annotation.EnableAsync;

@Configuration(proxyBeanMethods = false)
@EnableAsync
public class TenancyConfig {

  /**
   * Tenant inexistente: usado quando não há contexto, para o filtro do Hibernate não casar nada.
   */
  static final UUID NO_TENANT = new UUID(0, 0);

  /**
   * Barreira 3 (RLS): envolve o DataSource da aplicação. O Flyway usa conexão própria, como dono.
   */
  @Bean
  static BeanPostProcessor tenantAwareDataSource() {
    return new BeanPostProcessor() {
      @Override
      public Object postProcessAfterInitialization(Object bean, String name) {
        return bean instanceof DataSource ds && !(bean instanceof TenantAwareDataSource)
            ? new TenantAwareDataSource(ds)
            : bean;
      }
    };
  }

  /**
   * Barreira 2: entidades com {@code @TenantId} recebem o filtro {@code _tenantId} do Hibernate.
   */
  @Bean
  HibernatePropertiesCustomizer tenantResolver() {
    CurrentTenantIdentifierResolver<UUID> resolver =
        new CurrentTenantIdentifierResolver<>() {
          @Override
          public UUID resolveCurrentTenantIdentifier() {
            return TenantContext.current().orElse(NO_TENANT);
          }

          @Override
          public boolean validateExistingCurrentSessions() {
            return true;
          }
        };
    return props -> props.put(AvailableSettings.MULTI_TENANT_IDENTIFIER_RESOLVER, resolver);
  }

  /** {@code @Async} herda o tenant de quem submeteu a tarefa, e só ele. */
  @Bean
  TaskDecorator tenantTaskDecorator() {
    return task -> {
      UUID tenant = TenantContext.current().orElse(null);
      return () -> TenantContext.runAs(tenant, task);
    };
  }
}
