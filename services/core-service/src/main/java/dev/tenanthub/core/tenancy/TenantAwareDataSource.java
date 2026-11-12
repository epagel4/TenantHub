package dev.tenanthub.core.tenancy;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import javax.sql.DataSource;
import org.springframework.jdbc.datasource.DelegatingDataSource;

/**
 * Define {@code app.tenant_id} (lido pelas políticas RLS) em toda conexão entregue pelo pool, a
 * partir do {@link TenantContext}, e o zera quando a conexão volta ao pool.
 *
 * <p>O valor é escrito a cada checkout, nunca herdado: mesmo que o reset falhe, o próximo usuário
 * da conexão sobrescreve. Sem tenant, grava vazio e o RLS não devolve linha nenhuma.
 */
public class TenantAwareDataSource extends DelegatingDataSource {

  private static final String SET = "SELECT set_config('app.tenant_id', ?, false)";

  public TenantAwareDataSource(DataSource target) {
    super(target);
  }

  @Override
  public Connection getConnection() throws SQLException {
    return wrap(super.getConnection());
  }

  @Override
  public Connection getConnection(String username, String password) throws SQLException {
    return wrap(super.getConnection(username, password));
  }

  private static Connection wrap(Connection connection) throws SQLException {
    try {
      apply(connection, TenantContext.current().map(Object::toString).orElse(""));
    } catch (SQLException e) {
      connection.close();
      throw e;
    }
    return (Connection)
        Proxy.newProxyInstance(
            Connection.class.getClassLoader(),
            new Class<?>[] {Connection.class},
            (proxy, method, args) -> {
              if ("close".equals(method.getName()) && !connection.isClosed()) {
                try {
                  apply(connection, "");
                } catch (SQLException ignored) {
                  // o próximo checkout sobrescreve de qualquer forma
                }
              }
              try {
                return method.invoke(connection, args);
              } catch (InvocationTargetException e) {
                throw e.getCause();
              }
            });
  }

  private static void apply(Connection connection, String tenant) throws SQLException {
    try (PreparedStatement ps = connection.prepareStatement(SET)) {
      ps.setString(1, tenant);
      ps.execute();
    }
  }
}
