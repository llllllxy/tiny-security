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
import org.tinycloud.security.session.JdbcSessionRepository;
import org.tinycloud.security.session.SessionRepository;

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
     * @param jdbcTemplate JDBC 模板
     * @param properties   框架配置，用于读取表名
     * @return 会话仓储
     */
    @Bean
    public SessionRepository jdbcSessionRepository(JdbcTemplate jdbcTemplate, AuthProperties properties) {
        logger.info("JdbcSessionRepository is running!");
        return new JdbcSessionRepository(jdbcTemplate, properties.getTableName());
    }
}
