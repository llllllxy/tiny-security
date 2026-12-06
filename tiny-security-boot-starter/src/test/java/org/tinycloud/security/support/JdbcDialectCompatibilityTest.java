package org.tinycloud.security.support;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.Resource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.session.JdbcSessionRepository;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 方言兼容性测试：用 H2 的 PostgreSQL / Oracle 兼容模式，跑随包发布的建表脚本 + 仓储读写。
 *
 * <p>不依赖真实数据库，验证两件事：</p>
 * <ul>
 *     <li>三个方言的建表脚本语法能在对应模式下执行（表名、自增列、字符类型等）</li>
 *     <li>{@link JdbcSessionRepository} 的 SQL 在各方言下可读写</li>
 * </ul>
 *
 * <p>说明：H2 的兼容模式不是真实数据库，无法覆盖 Oracle 的 IDENTITY 细节、
 * PostgreSQL 的大小写折叠等真实行为，这些由 README 里的说明与真实环境冒烟负责。</p>
 *
 * @author llllllxy
 */
class JdbcDialectCompatibilityTest {

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"postgresql", "oracle"})
    void shouldWorkWithShippedScript(String dialect) {
        JdbcTemplate jdbcTemplate = h2Template(dialect);
        Resource script = JdbcSchemaInitializer.resolveScript(scriptOf(dialect));

        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_auth_storage");

        JdbcSessionRepository repository = new JdbcSessionRepository(jdbcTemplate, "t_auth_storage");
        try {
            LoginSubject subject = subject("cred-" + dialect, "admin");
            assertThat(repository.save(subject, 1800, 0)).isTrue();

            assertThat(repository.checkByCredentials(subject.getCredentials())).isTrue();

            LoginSubject loaded = repository.getSubject(subject.getCredentials());
            assertThat(loaded).isNotNull();
            assertThat(loaded.getLoginId()).isEqualTo("admin");
            // 中文能原样读回，说明 JSON 往返与字符集都没问题
            assertThat(loaded.getExtraInfo()).containsEntry("nickname", "管理员");

            assertThat(repository.countOnlineUsers()).isEqualTo(1);
            assertThat(repository.getOnlineLoginIds()).containsExactly("admin");
            assertThat(repository.getCredentialsByLoginId("admin")).containsExactly(subject.getCredentials());

            assertThat(repository.deleteByCredentials(subject.getCredentials())).isTrue();
            assertThat(repository.checkByCredentials(subject.getCredentials())).isFalse();
            assertThat(repository.countOnlineUsers()).isZero();
        } finally {
            repository.destroy();
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"postgresql", "oracle"})
    void shouldSkipWhenTableAlreadyExists(String dialect) {
        JdbcTemplate jdbcTemplate = h2Template(dialect);
        Resource script = JdbcSchemaInitializer.resolveScript(scriptOf(dialect));

        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_auth_storage");
        // 第二次执行必须跳过：PostgreSQL 脚本里有 DROP TABLE，真跑会把表删了重建；
        // Oracle 脚本没有 DROP，真跑会直接报"表已存在"
        JdbcSchemaInitializer.execute(jdbcTemplate, script, "t_auth_storage");

        Integer count = jdbcTemplate.queryForObject(
                "select count(*) from information_schema.tables where upper(table_name) = upper(?)",
                Integer.class, "t_auth_storage");
        assertThat(count).isEqualTo(1);
    }

    private JdbcTemplate h2Template(String dialect) {
        org.h2.jdbcx.JdbcDataSource dataSource = new org.h2.jdbcx.JdbcDataSource();
        String url = "jdbc:h2:mem:" + dialect + "_" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1";
        if ("postgresql".equals(dialect)) {
            url = url + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE";
        } else {
            url = url + ";MODE=Oracle";
        }
        dataSource.setURL(url);
        return new JdbcTemplate(dataSource);
    }

    private String scriptOf(String dialect) {
        if ("postgresql".equals(dialect)) {
            return JdbcSchemaInitializer.POSTGRESQL_SCRIPT;
        }
        return JdbcSchemaInitializer.ORACLE_SCRIPT;
    }

    private LoginSubject subject(String credentials, String loginId) {
        Map<String, Object> extraInfo = new HashMap<String, Object>();
        extraInfo.put("nickname", "管理员");
        extraInfo.put("loginIp", "127.0.0.1");

        LoginSubject subject = new LoginSubject();
        subject.setCredentials(credentials);
        subject.setLoginId(loginId);
        subject.setLoginTime(System.currentTimeMillis());
        subject.setLoginExpireTime(System.currentTimeMillis() + 60_000L);
        subject.setExtraInfo(extraInfo);
        return subject;
    }
}
