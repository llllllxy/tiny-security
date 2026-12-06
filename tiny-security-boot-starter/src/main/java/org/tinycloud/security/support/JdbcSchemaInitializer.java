package org.tinycloud.security.support;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ScriptUtils;

import java.nio.charset.StandardCharsets;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.util.Locale;

/**
 * JDBC 会话仓储的建表脚本执行器。
 *
 * <p>为什么不用 Spring Boot 的 {@code DataSourceInitializer} / {@code spring.sql.init.*}：</p>
 * <ul>
 *     <li>那套机制是全局作用于 {@code DataSource} 的，和 {@code store-type} 无关——
 *         用户选了 single/redis 也会去跑脚本；</li>
 *     <li>它会和业务自己的 {@code spring.sql.init} 配置互相干扰（同一个开关、同一批脚本位置）；</li>
 *     <li>执行时机与"会话仓储 Bean 创建"之间没有明确顺序，仓储可能在表建好之前就被使用。</li>
 * </ul>
 *
 * <p>因此这里用 {@link JdbcTemplate} 取连接，再用 Spring JDBC 自带的 {@link ScriptUtils}
 * 解析脚本——比自己按 {@code ;} 切分可靠（能正确处理注释、引号内的分号、语句分隔符），
 * 同时执行时机就钉在仓储 Bean 创建之前，顺序是确定的。</p>
 *
 * @author llllllxy
 */
public final class JdbcSchemaInitializer {

    /**
     * MySQL / MariaDB 建表脚本
     */
    public static final String MYSQL_SCRIPT = "classpath:sql/t_auth_storage.sql";

    /**
     * PostgreSQL 建表脚本
     */
    public static final String POSTGRESQL_SCRIPT = "classpath:sql/postgresql/t_auth_storage.sql";

    /**
     * Oracle 建表脚本（要求 12c 及以上）
     */
    public static final String ORACLE_SCRIPT = "classpath:sql/oracle/t_auth_storage.sql";

    /**
     * 内置脚本创建的表名（三个方言一致）
     */
    public static final String DEFAULT_TABLE = "t_auth_storage";

    private static final Logger logger = LoggerFactory.getLogger(JdbcSchemaInitializer.class);

    private JdbcSchemaInitializer() {
    }

    /**
     * 按数据库类型选择内置建表脚本。
     *
     * <p>识别依据是 {@link DatabaseMetaData#getDatabaseProductName()}：MySQL/MariaDB、PostgreSQL、Oracle。
     * 其它数据库（含 H2 等测试库）没有内置脚本，会抛出异常提示显式配置
     * {@code tiny-security.jdbc-init-schema-script}。</p>
     *
     * @param jdbcTemplate JDBC 模板
     * @return 脚本位置
     * @throws IllegalStateException 数据库类型不支持时
     */
    public static String detectScript(JdbcTemplate jdbcTemplate) {
        String product = jdbcTemplate.execute((ConnectionCallback<String>) connection ->
                connection.getMetaData().getDatabaseProductName());
        String name = product == null ? "" : product.toLowerCase(Locale.ROOT);
        if (name.contains("mysql") || name.contains("mariadb")) {
            return MYSQL_SCRIPT;
        }
        if (name.contains("postgresql")) {
            return POSTGRESQL_SCRIPT;
        }
        if (name.contains("oracle")) {
            return ORACLE_SCRIPT;
        }
        throw new IllegalStateException("当前数据库（" + product + "）没有内置建表脚本，"
                + "请通过 tiny-security.jdbc-init-schema-script 指定脚本位置，"
                + "或关闭 tiny-security.jdbc-init-schema 后手工建表。");
    }

    /**
     * 是否是随包发布的内置脚本。
     *
     * @param location 脚本位置
     * @return true 表示内置脚本
     */
    public static boolean isBuiltInScript(String location) {
        return MYSQL_SCRIPT.equals(location) || POSTGRESQL_SCRIPT.equals(location) || ORACLE_SCRIPT.equals(location);
    }

    /**
     * 解析脚本位置，支持 {@code classpath:} / {@code file:} / {@code http:} 等前缀。
     *
     * @param location 脚本位置
     * @return 脚本资源
     */
    public static Resource resolveScript(String location) {
        return new DefaultResourceLoader().getResource(location);
    }

    /**
     * 执行建表脚本。
     *
     * <p><b>表已存在时直接跳过</b>：内置脚本里有 {@code DROP TABLE IF EXISTS}，若无条件执行，
     * 每次重启都会清空会话表——外部存储"重启后会话仍有效"的特性就没了，生产环境更是一次重启掉线一片。
     * 这里先用 JDBC 元数据判断表是否存在，不存在才执行脚本，因此自动建表是幂等的，
     * 也就可以放心地常开。</p>
     *
     * @param jdbcTemplate JDBC 模板，用于获取连接
     * @param script       脚本资源
     * @param tableName    会话表名，用于判断是否已建表
     * @throws IllegalStateException 脚本不存在或执行失败
     */
    public static void execute(JdbcTemplate jdbcTemplate, Resource script, String tableName) {
        if (tableExists(jdbcTemplate, tableName)) {
            logger.info("tiny-security init schema skipped, table {} already exists", tableName);
            return;
        }
        if (script == null || !script.exists()) {
            throw new IllegalStateException("建表脚本不存在：" + script + "。请检查 tiny-security.jdbc-init-schema-script 配置。");
        }
        try {
            jdbcTemplate.execute((ConnectionCallback<Void>) connection -> {
                ScriptUtils.executeSqlScript(connection, new EncodedResource(script, StandardCharsets.UTF_8));
                return null;
            });
            logger.info("tiny-security init schema finished, table = {}, script = {}", tableName, script);
        } catch (RuntimeException ex) {
            throw new IllegalStateException("执行建表脚本失败：" + script + "。请检查数据库连接、账号权限与脚本内容。", ex);
        }
    }

    /**
     * 判断表是否存在。
     *
     * <p>用 JDBC 元数据而不是 {@code select 1 from t limit 1}：后者在表不存在时会抛异常，
     * 还会在部分数据库上污染连接状态；元数据查询是只读的，且不依赖具体方言。</p>
     *
     * <p>表名比较用 {@code equalsIgnoreCase}：MySQL 在 Windows 上大小写不敏感，
     * H2 会把未加引号的表名存成大写，严格比较会误判为"不存在"。</p>
     *
     * @param jdbcTemplate JDBC 模板
     * @param tableName    表名
     * @return true 表示已存在
     */
    private static boolean tableExists(JdbcTemplate jdbcTemplate, String tableName) {
        if (tableName == null || tableName.isEmpty()) {
            return false;
        }
        Boolean exists = jdbcTemplate.execute((ConnectionCallback<Boolean>) connection -> {
            DatabaseMetaData metaData = connection.getMetaData();
            try (ResultSet tables = metaData.getTables(connection.getCatalog(), null, null, new String[]{"TABLE"})) {
                while (tables.next()) {
                    if (tableName.equalsIgnoreCase(tables.getString("TABLE_NAME"))) {
                        return Boolean.TRUE;
                    }
                }
            }
            return Boolean.FALSE;
        });
        return Boolean.TRUE.equals(exists);
    }
}
