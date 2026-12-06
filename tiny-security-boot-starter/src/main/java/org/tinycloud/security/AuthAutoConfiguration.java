package org.tinycloud.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.tinycloud.security.authentication.AuthenticationManager;
import org.tinycloud.security.authentication.DefaultAuthenticationManager;
import org.tinycloud.security.authorization.AuthorizationManager;
import org.tinycloud.security.authorization.DefaultAuthorizationManager;
import org.tinycloud.security.config.AuthProperties;
import org.tinycloud.security.config.JdbcStoreConfiguration;
import org.tinycloud.security.config.RedisStoreConfiguration;
import org.tinycloud.security.context.SecurityContextRepository;
import org.tinycloud.security.context.ThreadLocalSecurityContextRepository;
import org.tinycloud.security.event.SecurityEventPublisher;
import org.tinycloud.security.event.SpringSecurityEventPublisher;
import org.tinycloud.security.exception.MissingSessionRepositoryException;
import org.tinycloud.security.interceptor.AuthenticationInterceptor;
import org.tinycloud.security.interceptor.AuthorizationInterceptor;
import org.tinycloud.security.interfaces.AuthorizationInfoGet;
import org.tinycloud.security.provider.AuthProvider;
import org.tinycloud.security.session.*;
import org.tinycloud.security.support.DefaultExceptionTranslator;
import org.tinycloud.security.support.ExceptionTranslator;
import org.tinycloud.security.support.TinySecurityHandlerExceptionResolver;
import org.tinycloud.security.util.VersionUtil;

/**
 * <p>
 * tiny-security 自动配置类
 * </p>
 *
 * @author liuxingyu01
 * @since 2022-12-13 11:45
 **/
@ConditionalOnClass({HandlerInterceptor.class, WebMvcConfigurer.class})
@Configuration
@EnableConfigurationProperties(AuthProperties.class)
// 可选存储的配置必须独立成类：StringRedisTemplate / JdbcTemplate 是 provided 依赖，
// 类引用留在本类里会导致未引入它们的使用方启动时 NoClassDefFoundError。
@Import({RedisStoreConfiguration.class, JdbcStoreConfiguration.class})
public class AuthAutoConfiguration implements WebMvcConfigurer {
    final static Logger logger = LoggerFactory.getLogger(AuthAutoConfiguration.class);

    @Autowired
    private AuthProperties authProperties;

    @Autowired
    private ObjectProvider<AuthenticationManager> authenticationManagerProvider;

    @Autowired
    private ObjectProvider<AuthorizationManager> authorizationManagerProvider;

    @Autowired
    private ObjectProvider<SecurityContextRepository> securityContextRepositoryProvider;

    @Autowired
    private ObjectProvider<SecurityEventPublisher> securityEventPublisherProvider;

    /**
     * 添加拦截器
     */
    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        SecurityContextRepository scr = securityContextRepositoryProvider.getIfAvailable();
        if (scr == null) {
            throw new IllegalStateException("SecurityContextRepository not initialized!");
        }

        // 注册会话拦截器
        AuthenticationManager am = authenticationManagerProvider.getIfAvailable();
        if (am == null) {
            throw new IllegalStateException("AuthenticationManager not initialized!");
        }
        registry.addInterceptor(new AuthenticationInterceptor(am, scr))
                .addPathPatterns(authProperties.getIncludePath())
                .excludePathPatterns(authProperties.getExcludePath())
                .order(-2);

        // 注册权限拦截器（选择性）
        if (authProperties.getAuthorizationEnabled()) {
            AuthorizationManager authzM = authorizationManagerProvider.getIfAvailable();
            if (authzM == null) {
                throw new IllegalStateException("AuthorizationManager not initialized!");
            }
            SecurityEventPublisher sep = securityEventPublisherProvider.getIfAvailable();
            registry.addInterceptor(new AuthorizationInterceptor(authzM, scr, sep, authProperties))
                    .addPathPatterns(authProperties.getIncludePath())
                    .excludePathPatterns(authProperties.getExcludePath())
                    .order(-1);
        }
    }

    /**
     * 注册单机内存会话仓储。
     *
     * @return 会话仓储
     */
    @ConditionalOnMissingBean(SessionRepository.class)
    @ConditionalOnProperty(name = "tiny-security.store-type", havingValue = "single", matchIfMissing = true)
    @Bean
    public SessionRepository singleSessionRepository() {
        logger.info("SingleSessionRepository is running!");
        return new SingleSessionRepository();
    }

    /**
     * 注册 Caffeine 本地缓存会话仓储。
     *
     * <p>caffeine 为可选依赖（provided，需用户自行引入），故用 {@code name} 字符串形式做条件判断，
     * 避免 starter 编译期依赖 caffeine；用户未引入 caffeine 时该 Bean 不装配。
     *
     * @return 会话仓储
     */
    @ConditionalOnMissingBean(SessionRepository.class)
    @ConditionalOnProperty(name = "tiny-security.store-type", havingValue = "caffeine")
    @ConditionalOnClass(name = "com.github.benmanes.caffeine.cache.Caffeine")
    @Bean
    public SessionRepository caffeineSessionRepository() {
        Long maximumSize = authProperties.getCaffeineMaximumSize();
        logger.info("CaffeineSessionRepository is running! maximumSize={}", maximumSize);
        return new CaffeineSessionRepository(maximumSize == null ? 10000L : maximumSize);
    }

    /**
     * 注册默认 AuthProvider 实例门面（1.5.0 起它是框架唯一的实例门面）。
     *
     * <p>这里必须把 {@link AuthorizationInfoGet} 一并注入：接口上没有权限注解时授权管理器不会主动查
     * 角色/权限（性能设计），此时 {@code AuthUtil.hasRole/hasPermission} 依赖门面按需懒加载。
     *
     * <p>启动横幅与版本日志也在这里输出：1.5.0 之前它们挂在已被删除的门面 Bean 上，
     * 而本 Bean 是框架启动时必然创建的那一个。
     *
     * <p>会话仓储用 {@link ObjectProvider} 取，而不是直接声明参数：仓储本身是核心类型，
     * 但"配置了 store-type 却没引入对应依赖"时会一个都装配不出来。直接声明参数的话，
     * Spring 只会抛出 {@code No qualifying bean of type SessionRepository}，
     * 使用方看不出是缺了哪个依赖；这里改成立即给出可操作的提示。
     *
     * @param sessionRepositoryProvider 会话仓储提供器
     * @param securityEventPublisher    安全事件发布器
     * @param securityContextRepository 安全上下文仓储
     * @param authorizationInfoGet      角色权限数据提供者，未提供时为 null
     * @return AuthProvider
     */
    @Bean
    @ConditionalOnMissingBean(AuthProvider.class)
    public AuthProvider authProvider(ObjectProvider<SessionRepository> sessionRepositoryProvider,
                                     SecurityEventPublisher securityEventPublisher,
                                     SecurityContextRepository securityContextRepository,
                                     @Autowired(required = false) AuthorizationInfoGet authorizationInfoGet) {
        SessionRepository sessionRepository = sessionRepositoryProvider.getIfAvailable();
        if (sessionRepository == null) {
            throw new MissingSessionRepositoryException(buildMissingSessionRepositoryMessage());
        }
        AuthProvider authProvider = new AuthProvider(sessionRepository, authProperties, securityEventPublisher,
                securityContextRepository, authorizationInfoGet);
        if (authProperties.getBanner()) {
            printBanner();
        }
        logger.info("Tiny-Security started successfully, version: {}.", VersionUtil.getVersion());
        return authProvider;
    }

    /**
     * 注册默认认证管理器。
     *
     * @param authProvider      AuthProvider 外观
     * @param sessionRepository 会话仓储
     * @return 认证管理器
     */
    @Bean
    @ConditionalOnMissingBean(AuthenticationManager.class)
    public AuthenticationManager authenticationManager(AuthProvider authProvider, SessionRepository sessionRepository) {
        Integer timeout = authProperties.getTimeout();
        return new DefaultAuthenticationManager(authProvider, sessionRepository, timeout == null ? 1800 : timeout);
    }

    /**
     * 注册默认授权管理器。
     *
     * @param authorizationInfoGet 授权信息提供器
     * @return 授权管理器
     */
    @Bean
    @ConditionalOnMissingBean(AuthorizationManager.class)
    public AuthorizationManager authorizationManager(@Autowired(required = false) AuthorizationInfoGet authorizationInfoGet) {
        return new DefaultAuthorizationManager(authProperties.getPermCheckMode(), authorizationInfoGet);
    }

    /**
     * 注册默认异常翻译器。
     *
     * @return 异常翻译器
     */
    @Bean
    @ConditionalOnMissingBean(ExceptionTranslator.class)
    public ExceptionTranslator exceptionTranslator() {
        return new DefaultExceptionTranslator(authProperties.getForceHttpStatus200());
    }

    /**
     * 注册默认安全上下文仓储。
     *
     * @return 安全上下文仓储
     */
    @Bean
    @ConditionalOnMissingBean(SecurityContextRepository.class)
    public SecurityContextRepository securityContextRepository() {
        return new ThreadLocalSecurityContextRepository();
    }

    /**
     * 注册基于 Spring 的安全事件发布器。
     *
     * @param applicationEventPublisher Spring 事件发布器
     * @return 安全事件发布器
     */
    @Bean
    @ConditionalOnMissingBean(SecurityEventPublisher.class)
    public SecurityEventPublisher securityEventPublisher(org.springframework.context.ApplicationEventPublisher applicationEventPublisher) {
        return new SpringSecurityEventPublisher(applicationEventPublisher);
    }

    /**
     * 注册默认 tiny-security 异常解析器。
     *
     * @param exceptionTranslator 异常翻译器
     * @return 异常解析器
     */
    @Bean
    @ConditionalOnProperty(name = "tiny-security.exception-translation-enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnMissingBean(name = "tinySecurityHandlerExceptionResolver")
    public HandlerExceptionResolver tinySecurityHandlerExceptionResolver(ExceptionTranslator exceptionTranslator) {
        // 优先级可配：默认 HIGHEST_PRECEDENCE；业务侧可通过 exception-resolver-order 调低使 @ControllerAdvice 优先
        Integer order = authProperties.getExceptionResolverOrder();
        return new TinySecurityHandlerExceptionResolver(exceptionTranslator, order == null ? org.springframework.core.Ordered.HIGHEST_PRECEDENCE : order);
    }

    /**
     * 一个会话仓储都没有时的错误提示。
     *
     * <p>最常见的原因是配了 {@code store-type=redis/jdbc/caffeine} 但没引入对应依赖，
     * 或 store-type 拼错。提示里直接列出可选值和每个值需要的依赖。</p>
     *
     * @return 错误信息
     */
    private String buildMissingSessionRepositoryMessage() {
        return "未找到会话存储实现（SessionRepository），当前 tiny-security.store-type="
                + authProperties.getStoreType() + "。"
                + "可选值及所需依赖：single（默认，无需额外依赖）、"
                + "caffeine（com.github.ben-manes.caffeine:caffeine）、"
                + "redis（spring-boot-starter-data-redis）、"
                + "jdbc（spring-boot-starter-jdbc）。"
                + "请检查 store-type 是否拼写正确，以及是否引入了对应依赖。";
    }

    /**
     * 输出 banner。
     */
    private void printBanner() {
        String banner = ",--------.,--.                      ,---.                              ,--.  ,--.            \n" +
                "'--.  .--'`--',--,--, ,--. ,--.    '   .-'  ,---.  ,---.,--.,--.,--.--.`--',-'  '-.,--. ,--. \n" +
                "   |  |   ,--.|      \\ \\  '  /     `.  `-. | .-. :| .--'|  ||  ||  .--',--.'-.  .-' \\  '  /  \n" +
                "   |  |   |  ||  ||  |  \\   '      .-'    |\\   --.\\ `--.'  ''  '|  |   |  |  |  |    \\   '   \n" +
                "   `--'   `--'`--''--'.-'  /       `-----'  `----' `---' `----' `--'   `--'  `--'  .-'  /    \n" +
                "                      `---'                                                        `---'     \n" +
                VersionUtil.getVersion();
        logger.info("\n{}", banner);
    }

}
