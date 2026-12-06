package org.tinycloud.security.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.tinycloud.security.session.RedisSessionRepository;
import org.tinycloud.security.session.SessionRepository;

/**
 * Redis 会话仓储配置。
 *
 * <p><b>为什么必须独立成类</b>：{@code StringRedisTemplate} 在 starter 中是 {@code provided} 可选依赖。
 * 只要某个配置类的方法签名直接引用它，未引入 {@code spring-boot-starter-data-redis} 的使用方
 * 在启动时就会因 {@code NoClassDefFoundError} 无法内省该配置类
 * （{@code Failed to introspect Class [org.tinycloud.security.AuthAutoConfiguration]}），
 * 即使 {@code store-type} 用的是默认的 {@code single} 也起不来。
 *
 * <p>拆成独立类后，条件不满足时 Spring 只读取类的元数据、不会加载该类，
 * 也就不会解析到方法签名里的可选类型。该类通过 {@code @Import} 挂到
 * {@code AuthAutoConfiguration} 上，不单独注册为自动配置。</p>
 *
 * @author llllllxy
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(StringRedisTemplate.class)
@ConditionalOnProperty(name = "tiny-security.store-type", havingValue = "redis")
@ConditionalOnBean(StringRedisTemplate.class)
@ConditionalOnMissingBean(SessionRepository.class)
public class RedisStoreConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(RedisStoreConfiguration.class);

    /**
     * 注册 Redis 会话仓储。
     *
     * @param stringRedisTemplate Redis 模板
     * @return 会话仓储
     */
    @Bean
    public SessionRepository redisSessionRepository(StringRedisTemplate stringRedisTemplate) {
        logger.info("RedisSessionRepository is running!");
        return new RedisSessionRepository(stringRedisTemplate);
    }
}
