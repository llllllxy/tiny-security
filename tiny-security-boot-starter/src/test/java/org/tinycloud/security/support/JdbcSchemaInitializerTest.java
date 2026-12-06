package org.tinycloud.security.support;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

/**
 * 建表脚本执行器测试（用 H2 内存库，不依赖外部环境）。
 *
 * @author llllllxy
 */
class JdbcSchemaInitializerTest {

    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void setUp() {
        org.h2.jdbcx.JdbcDataSource dataSource = new org.h2.jdbcx.JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:init_" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        jdbcTemplate = new JdbcTemplate(dataSource);
    }

    @Test
    void shouldExecuteCreateTableScript() {
        Resource script = new ByteArrayResource(
                "CREATE TABLE t_auth_storage (id BIGINT PRIMARY KEY, login_id VARCHAR(64));"
                        .getBytes(StandardCharsets.UTF_8));

        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_auth_storage");

        Integer count = jdbcTemplate.queryForObject("select count(*) from t_auth_storage", Integer.class);
        assertThat(count).isZero();
    }

    @Test
    void shouldSkipWhenTableAlreadyExists() {
        Resource script = new ByteArrayResource((
                "CREATE TABLE t_demo (id BIGINT PRIMARY KEY);\n"
                        + "INSERT INTO t_demo VALUES (1);\n")
                .getBytes(StandardCharsets.UTF_8));

        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_demo");
        // 第二次执行应跳过：脚本里没有 DROP / IF NOT EXISTS，若真的重跑会直接报"表已存在"
        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_demo");

        Integer count = jdbcTemplate.queryForObject("select count(*) from t_demo", Integer.class);
        assertThat(count).isEqualTo(1);
    }

    @Test
    void shouldHandleMultiStatementScriptWithComments() {
        Resource script = new ByteArrayResource((
                "-- 建表\n"
                        + "CREATE TABLE t_demo (id BIGINT PRIMARY KEY, name VARCHAR(32));\n"
                        + "INSERT INTO t_demo VALUES (1, 'a;b');\n")
                .getBytes(StandardCharsets.UTF_8));

        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_demo");

        Integer count = jdbcTemplate.queryForObject("select count(*) from t_demo", Integer.class);
        assertThat(count).isEqualTo(1);
        String name = jdbcTemplate.queryForObject("select name from t_demo where id = 1", String.class);
        assertThat(name).isEqualTo("a;b");
    }

    @Test
    void shouldFailWithClearMessageWhenScriptMissing() {
        Resource missing = JdbcSchemaInitializer.resolveScript("classpath:sql/not-exists.sql");

        assertThatThrownBy(() -> JdbcSchemaInitializer.execute(jdbcTemplate, missing, "t_not_exists"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("建表脚本不存在");
    }

    @Test
    void shouldResolveBuiltInScripts() {
        assertThat(JdbcSchemaInitializer.resolveScript(JdbcSchemaInitializer.MYSQL_SCRIPT).exists()).isTrue();
        assertThat(JdbcSchemaInitializer.resolveScript(JdbcSchemaInitializer.POSTGRESQL_SCRIPT).exists()).isTrue();
        assertThat(JdbcSchemaInitializer.resolveScript(JdbcSchemaInitializer.ORACLE_SCRIPT).exists()).isTrue();
    }

    @Test
    void shouldDetectScriptByDatabaseProduct() {
        assertThat(detect("MySQL")).isEqualTo(JdbcSchemaInitializer.MYSQL_SCRIPT);
        assertThat(detect("MariaDB")).isEqualTo(JdbcSchemaInitializer.MYSQL_SCRIPT);
        assertThat(detect("PostgreSQL")).isEqualTo(JdbcSchemaInitializer.POSTGRESQL_SCRIPT);
        assertThat(detect("Oracle")).isEqualTo(JdbcSchemaInitializer.ORACLE_SCRIPT);

        assertThatThrownBy(() -> detect("H2"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("jdbc-init-schema-script");
    }

    private String detect(String productName) {
        JdbcTemplate mockJdbcTemplate = mock(JdbcTemplate.class);
        doReturn(productName).when(mockJdbcTemplate).execute(any(ConnectionCallback.class));
        return JdbcSchemaInitializer.detectScript(mockJdbcTemplate);
    }
}
