package org.tinycloud.security.example.smoke;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * MySQL（JDBC）会话存储冒烟测试。
 *
 * <p>默认连接本机 127.0.0.1:3306、root/123654，自动创建 {@code tiny-security-example} 库和
 * {@code t_auth_storage} 表。连接信息可用系统属性覆盖，见 {@link JdbcSchema}。</p>
 *
 * @author llllllxy
 */
class JdbcStoreSmokeTest extends StoreSmokeSupport {

    @BeforeAll
    static void initSchema() throws Exception {
        JdbcSchema.init();
    }

    @Override
    protected String[] storeArgs() {
        return new String[]{
                "--tiny-security.store-type=jdbc",
                // 由框架在启动时自动执行建表脚本（表已被 JdbcSchema 删掉）
                "--tiny-security.jdbc-init-schema=true",
                "--spring.datasource.url=" + JdbcSchema.databaseUrl(),
                "--spring.datasource.username=" + JdbcSchema.user(),
                "--spring.datasource.password=" + JdbcSchema.password(),
                "--spring.datasource.hikari.maximum-pool-size=4"
        };
    }

    @Override
    protected boolean sharedAcrossInstances() {
        return true;
    }

    @Override
    protected String storeName() {
        return "jdbc";
    }

    @Override
    @DisplayName("jdbc：登录、鉴权、权限校验、注销的完整链路")
    void loginAndAuthorize() {
        super.loginAndAuthorize();
    }

    @Test
    @DisplayName("jdbc：开启 jdbc-init-schema 后，启动时自动建表")
    void schemaCreatedOnStartup() {
        JdbcTemplate jdbc = primary.getBean(JdbcTemplate.class);

        Integer tables = jdbc.queryForObject(
                "select count(*) from information_schema.tables where table_schema = database() and table_name = ?",
                Integer.class, "t_auth_storage");

        assertEquals(1, tables, "应用启动后表应已被自动创建");
    }

    @Test
    @DisplayName("jdbc：会话确实写入 MySQL，注销后记录被删除")
    void sessionStoredInMysql() {
        JdbcTemplate jdbc = primary.getBean(JdbcTemplate.class);

        String token = login("admin");

        Integer rows = jdbc.queryForObject(
                "select count(*) from t_auth_storage where login_id = ?", Integer.class, "admin");
        assertNotNull(rows);
        assertTrue(rows >= 1, "MySQL 中应存在 admin 的会话记录");

        String subject = jdbc.queryForObject(
                "select login_subject from t_auth_storage where login_id = ? limit 1", String.class, "admin");
        assertNotNull(subject);
        assertTrue(subject.contains("\"loginId\":\"admin\""), "会话内容应包含 loginId，实际：" + subject);
        assertTrue(subject.contains("\"nickname\":\"管理员\""), "中文扩展信息应原样保存，实际：" + subject);

        assertEquals(200, postForm("/auth/logout", null, token).getStatus());

        Integer afterLogout = jdbc.queryForObject(
                "select count(*) from t_auth_storage where login_id = ?", Integer.class, "admin");
        assertEquals(0, afterLogout, "注销后记录应被删除");
    }
}
