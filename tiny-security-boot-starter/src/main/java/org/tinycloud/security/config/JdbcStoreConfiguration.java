package org.tinycloud.security.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.util.StringUtils;
import org.tinycloud.security.session.JdbcSessionRepository;
import org.tinycloud.security.session.SessionRepository;
import org.tinycloud.security.support.JdbcSchemaInitializer;

/**
 * JDBC 会话仓储配置。
 *
 * <p>与 {@link RedisStoreConfiguration} 同理：{@code JdbcTemplate} 是 {@code provided} 可选依赖，
 * 独立成类才能保证未引入 {@code spring-boot-starter-jdbc} 的使用方正常启动。</p>
 *
 * @author llllllxy
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(JdbcTemplate.class)
@ConditionalOnProperty(name = "tiny-security.store-type", havingValue = "jdbc")
@ConditionalOnBean(JdbcTemplate.class)
@ConditionalOnMissingBean(SessionRepository.class)
public class JdbcStoreConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(JdbcStoreConfiguration.class);

    /**
     * 注册 JDBC 会话仓储。
     *
     * <p>建表脚本在仓储创建之前执行，保证仓储第一次被使用时表一定存在。
     * 脚本执行失败会直接抛异常终止启动，而不是等到第一次登录才报错。</p>
     *
     * @param jdbcTemplate JDBC 模板
     * @param properties   框架配置，用于读取表名与建表脚本配置
     * @return 会话仓储
     */
    @Bean
    public SessionRepository jdbcSessionRepository(JdbcTemplate jdbcTemplate, AuthProperties properties) {
        if (Boolean.TRUE.equals(properties.getJdbcInitSchema())) {
            String location = properties.getJdbcInitSchemaScript();
            if (!StringUtils.hasText(location)) {
                // 留空表示按数据库类型自动选择内置脚本（MySQL / PostgreSQL / Oracle）
                location = JdbcSchemaInitializer.detectScript(jdbcTemplate);
            }
            warnIfTableNameMismatch(properties, location);
            JdbcSchemaInitializer.execute(jdbcTemplate,
                    JdbcSchemaInitializer.resolveScript(location), properties.getTableName());
        }
        logger.info("JdbcSessionRepository is running!");
        return new JdbcSessionRepository(jdbcTemplate, properties.getTableName());
    }

    /**
     * 内置脚本只创建 {@code t_auth_storage}，用户改过表名时给出提示。
     *
     * @param properties 框架配置
     * @param location   脚本位置
     */
    private void warnIfTableNameMismatch(AuthProperties properties, String location) {
        boolean usingDefaultScript = JdbcSchemaInitializer.isBuiltInScript(location);
        boolean usingDefaultTable = JdbcSchemaInitializer.DEFAULT_TABLE.equals(properties.getTableName());
        if (usingDefaultScript && !usingDefaultTable) {
            logger.warn("tiny-security.jdbc-init-schema 使用的是内置脚本，它创建的表是 {}，"
                            + "与 tiny-security.table-name={} 不一致。请通过 tiny-security.jdbc-init-schema-script 指定自己的脚本。",
                    JdbcSchemaInitializer.DEFAULT_TABLE, properties.getTableName());
        }
    }
}
