package org.tinycloud.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.tinycloud.security.config.AuthProperties;
import org.tinycloud.security.context.SecurityContextRepository;
import org.tinycloud.security.event.SecurityEventPublisher;
import org.tinycloud.security.exception.MissingSessionRepositoryException;
import org.tinycloud.security.provider.AuthProvider;
import org.tinycloud.security.session.*;
import org.tinycloud.security.support.MissingSessionRepositoryFailureAnalyzer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * AuthAutoConfiguration 自动装配测试。
 *
 * <p>使用 Spring Boot 官方 {@link ApplicationContextRunner} 验证条件装配逻辑
 * （不启动完整 Servlet 容器，无需真实 Redis/JDBC 连接）：
 * <ul>
 *     <li>默认（store-type 缺失）→ 装配单机内存仓储</li>
 *     <li>store-type=redis（且存在 StringRedisTemplate）→ 装配 Redis 仓储</li>
 *     <li>store-type=jdbc（且存在 JdbcTemplate）→ 装配 JDBC 仓储</li>
 *     <li>用户自定义 SessionRepository / AuthProvider → 不被默认 Bean 覆盖</li>
 *     <li>exception-translation-enabled=false → 不注册框架异常解析器</li>
 *     <li>配置属性（token-name 等）正确绑定到 AuthProperties</li>
 * </ul>
 */
class AuthAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthAutoConfiguration.class))
            .withPropertyValues("tiny-security.banner=false");

    /**
     * 回归用例：使用方只引入 starter、不引入 spring-boot-starter-data-redis / jdbc 时，
     * 配置类必须仍能正常内省并启动（1.5.1 及之前会抛 NoClassDefFoundError）。
     */
    @Test
    void shouldStartWithoutOptionalStoreClasses() {
        runner.withClassLoader(new FilteredClassLoader(StringRedisTemplate.class, JdbcTemplate.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(SingleSessionRepository.class);
                });
    }

    @Test
    void shouldFailWithClearExceptionWhenStoreTypeHasNoDependency() {
        // 配了 redis 但没有 StringRedisTemplate（等价于没引入 spring-boot-starter-data-redis）
        runner.withPropertyValues("tiny-security.store-type=redis")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(MissingSessionRepositoryException.class);
                });
    }

    @Test
    void shouldAnalyzeMissingSessionRepository() {
        MissingSessionRepositoryException cause = new MissingSessionRepositoryException(
                "未找到会话存储实现（SessionRepository），当前 tiny-security.store-type=redis。");
        FailureAnalysis analysis = new MissingSessionRepositoryFailureAnalyzer()
                .analyze(new BeanCreationException("authProvider", cause));

        assertThat(analysis).isNotNull();
        assertThat(analysis.getDescription()).contains("SessionRepository").contains("store-type=redis");
        assertThat(analysis.getAction()).contains("single");
    }

    @Test
    void shouldExecuteInitSchemaScriptWhenEnabled() {
        runner.withUserConfiguration(JdbcConfig.class)
                .withPropertyValues(
                        "tiny-security.store-type=jdbc",
                        "tiny-security.jdbc-init-schema=true",
                        // 显式指定脚本：不指定时框架会按数据库类型自动选择，而 mock 的 JdbcTemplate
                        // 拿不到真实的产品名
                        "tiny-security.jdbc-init-schema-script=classpath:sql/t_auth_storage.sql")
                .run(context -> {
                    assertThat(context).hasSingleBean(SessionRepository.class);
                    JdbcTemplate jdbcTemplate = context.getBean(JdbcTemplate.class);
                    verify(jdbcTemplate, atLeastOnce()).execute(any(ConnectionCallback.class));
                });
    }

    @Test
    void shouldNotExecuteInitSchemaScriptByDefault() {
        runner.withUserConfiguration(JdbcConfig.class)
                .withPropertyValues("tiny-security.store-type=jdbc")
                .run(context -> {
                    JdbcTemplate jdbcTemplate = context.getBean(JdbcTemplate.class);
                    verify(jdbcTemplate, never()).execute(any(ConnectionCallback.class));
                });
    }

    @Test
    void shouldBindInitSchemaProperties() {
        runner.withPropertyValues(
                        "tiny-security.jdbc-init-schema=true",
                        "tiny-security.jdbc-init-schema-script=classpath:my.sql")
                .run(context -> {
                    AuthProperties properties = context.getBean(AuthProperties.class);
                    assertThat(properties.getJdbcInitSchema()).isTrue();
                    assertThat(properties.getJdbcInitSchemaScript()).isEqualTo("classpath:my.sql");
                });
    }

    @Test
    void shouldAssembleSingleRepositoryByDefault() {        runner.run(context -> {
            assertThat(context).hasSingleBean(SessionRepository.class);
            assertThat(context).hasSingleBean(SingleSessionRepository.class);
            assertThat(context).hasSingleBean(AuthProvider.class);
            // 1.5.0：安全门面降为 AuthProvider 的内部实现，不再是容器里的公开 Bean
            assertThat(context).doesNotHaveBean("tinySecurityFacade");
            assertThat(context).hasSingleBean(SecurityContextRepository.class);
            assertThat(context).hasSingleBean(SecurityEventPublisher.class);
            assertThat(context).hasSingleBean(HandlerExceptionResolver.class);
        });
    }

    @Test
    void shouldAssembleRedisRepositoryWhenStoreTypeIsRedis() {
        runner.withUserConfiguration(RedisConfig.class)
                .withPropertyValues("tiny-security.store-type=redis")
                .run(context -> {
                    assertThat(context).hasSingleBean(SessionRepository.class);
                    assertThat(context).hasSingleBean(RedisSessionRepository.class);
                    assertThat(context).doesNotHaveBean(SingleSessionRepository.class);
                });
    }

    @Test
    void shouldAssembleJdbcRepositoryWhenStoreTypeIsJdbc() {
        runner.withUserConfiguration(JdbcConfig.class)
                .withPropertyValues("tiny-security.store-type=jdbc")
                .run(context -> {
                    assertThat(context).hasSingleBean(SessionRepository.class);
                    assertThat(context).hasSingleBean(JdbcSessionRepository.class);
                    assertThat(context).doesNotHaveBean(SingleSessionRepository.class);
                });
    }

    @Test
    void shouldAssembleCaffeineRepositoryWhenStoreTypeIsCaffeine() {
        runner.withPropertyValues("tiny-security.store-type=caffeine")
                .run(context -> {
                    assertThat(context).hasSingleBean(SessionRepository.class);
                    assertThat(context).hasSingleBean(CaffeineSessionRepository.class);
                    assertThat(context).doesNotHaveBean(SingleSessionRepository.class);
                });
    }

    @Test
    void shouldNotOverrideUserDefinedSessionRepository() {
        runner.withUserConfiguration(CustomSessionRepositoryConfig.class)
                .run(context -> {
                    // 用户自定义仓储存在时，默认仓储不创建，且 bean 不是默认的 Single 类型
                    assertThat(context).hasSingleBean(SessionRepository.class);
                    assertThat(context).doesNotHaveBean(SingleSessionRepository.class);
                    // 关键：容器里那个 Bean 必须是**用户自定义的那个实例**，而不是框架默认实现。
                    // （原写法 isInstanceOf(SessionRepository.class) 恒真 —— 从容器按该类型取出的
                    //  对象当然满足该类型，等于什么都没断言。）
                    SessionRepository bean = context.getBean(SessionRepository.class);
                    SessionRepository userDefined = context.getBean("customSessionRepository", SessionRepository.class);
                    assertThat(bean).isSameAs(userDefined);
                });
    }

    @Test
    void shouldNotOverrideUserDefinedAuthProvider() {
        runner.withUserConfiguration(CustomAuthProviderConfig.class)
                .run(context -> assertThat(context).hasSingleBean(AuthProvider.class));
    }

    @Test
    void shouldNotRegisterExceptionResolverWhenDisabled() {
        runner.withPropertyValues("tiny-security.exception-translation-enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(HandlerExceptionResolver.class));
    }

    @Test
    void shouldBindTokenNameProperty() {
        runner.withPropertyValues("tiny-security.token-name=access-token")
                .run(context -> {
                    AuthProperties properties = context.getBean(AuthProperties.class);
                    assertThat(properties.getTokenName()).isEqualTo("access-token");
                });
    }

    @Test
    void shouldBindNewSecurityProperties() {
        runner.withPropertyValues(
                        "tiny-security.enable-url-token=true",
                        "tiny-security.enable-cookie=true",
                        "tiny-security.cookie-secure=true")
                .run(context -> {
                    AuthProperties properties = context.getBean(AuthProperties.class);
                    assertThat(properties.getEnableUrlToken()).isTrue();
                    assertThat(properties.getEnableCookie()).isTrue();
                    assertThat(properties.getCookieSecure()).isTrue();
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class RedisConfig {
        @Bean
        StringRedisTemplate stringRedisTemplate() {
            return mock(StringRedisTemplate.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class JdbcConfig {
        @Bean
        JdbcTemplate jdbcTemplate() {
            return mock(JdbcTemplate.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomSessionRepositoryConfig {
        @Bean
        SessionRepository customSessionRepository() {
            return mock(SessionRepository.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomAuthProviderConfig {
        @Bean
        AuthProvider customAuthProvider(SessionRepository sessionRepository) {
            AuthProperties properties = new AuthProperties();
            properties.setTokenSecret("test-secret");
            return new AuthProvider(sessionRepository, properties, null);
        }
    }
}
