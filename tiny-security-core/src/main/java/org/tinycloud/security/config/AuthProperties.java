package org.tinycloud.security.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.tinycloud.security.enums.CookieSameSite;
import org.tinycloud.security.enums.PermissionMode;
import org.tinycloud.security.util.CommonUtil;


/**
 * tiny-security映射配置类--映射yml里面的配置
 *
 * @author liuxingyu01
 * @since 2023-01-06-9:33
 **/
@ConfigurationProperties(prefix = "tiny-security")
public class AuthProperties {

    private Boolean banner = true;

    private String storeType = "single";

    /**
     * Caffeine 会话仓储（store-type=caffeine）的最大缓存条目数，默认 10000。
     * 超出后按近似 LRU 驱逐最早写入的会话，保护内存上限。
     */
    private Long caffeineMaximumSize = 10000L;

    private String tokenName = "token";

    private Integer timeout = 1800;

    private String tableName = "t_auth_storage";

    /**
     * 是否在启动时自动执行建表脚本（仅 {@code store-type=jdbc} 时生效），默认 false。
     *
     * <p>幂等：执行前先用 JDBC 元数据判断表是否存在，已存在则跳过，
     * 因此脚本里的 {@code DROP TABLE IF EXISTS} 不会在重启时清空会话。</p>
     */
    private Boolean jdbcInitSchema = false;

    /**
     * 自动建表使用的脚本位置，默认留空表示按数据库类型自动选择内置脚本：
     * MySQL/MariaDB → {@code classpath:sql/t_auth_storage.sql}、
     * PostgreSQL → {@code classpath:sql/postgresql/t_auth_storage.sql}、
     * Oracle → {@code classpath:sql/oracle/t_auth_storage.sql}。
     *
     * <p>显式配置时支持 Spring 的 Resource 前缀（{@code classpath:}、{@code file:}、{@code http:}）。
     * 自定义了 {@link #tableName} 时，需要指向一个包含该表定义的脚本——
     * 内置脚本只创建 {@code t_auth_storage}，表名不一致时启动会打印 WARN。</p>
     */
    private String jdbcInitSchemaScript = "";

    private Boolean authorizationEnabled = false;

    private PermissionMode permCheckMode;

    /**
     * token 签名密钥（HMAC-SHA256）。
     * <p>未配置时启动会生成一个随机密钥并打印 WARN：随机密钥在重启后会变化，且多实例部署下
     * 各实例互不认可对方签发的 token（A 发的 token 到 B 上必然 401），生产环境必须配置固定值。
     */
    private String tokenSecret;

    private Integer maxConcurrentLogins = 0;

    /**
     * 是否启用框架的全局异常翻译（注册 {@code TinySecurityHandlerExceptionResolver}），默认 {@code true}。
     *
     * <p>开启时框架接管安全异常（{@code UnAuthorizedException} / {@code NoPermissionException} /
     * {@code ConcurrentLoginOverLimitException} 等）的响应输出，统一转为 JSON；
     * 关闭后不再注册该解析器，异常交由业务侧的 {@code @ControllerAdvice} 或自定义
     * {@code HandlerExceptionResolver} 处理。
     *
     * <p><b>本开关只控制异常解析器是否注册，不影响 {@code ExceptionTranslator} Bean 的创建。</b>
     * 该 Bean 仍会以默认实现注册（除非用户自定义），业务代码可正常注入并复用其翻译逻辑——
     * 关闭自动接管并不等于把翻译器从容器中移除。
     */
    private Boolean exceptionTranslationEnabled = true;

    private Boolean forceHttpStatus200 = false;

    /**
     * 框架异常解析器（TinySecurityHandlerExceptionResolver）的优先级。
     * <p>默认 null（等价 {@code Ordered.HIGHEST_PRECEDENCE}，尽早处理安全异常）。
     * 若希望业务侧 {@code @ControllerAdvice} 优先处理，可设为 0 或更大的值。
     */
    private Integer exceptionResolverOrder;

    /**
     * 是否启用 Cookie 模式（登录写 Cookie、登出清理 Cookie、从 Cookie 读取 token），
     * 默认 false（纯 token 模式，适配前后端分离项目；前后端不分离项目需开启）
     */
    private Boolean enableCookie = false;

    /**
     * 是否允许从 URL 参数中读取 token。
     * <p>默认 false：URL 参数传 token 会进入访问日志、Referer 等渠道造成凭证泄露，非必要不建议开启。
     * 开启后兼容历史行为（header 无 token 时回退到 {@code ?tokenName=xxx}）。
     */
    private Boolean enableUrlToken = false;

    /**
     * Cookie 是否仅通过 HTTPS 传输，默认 false（本地 http 调试友好，生产环境建议开启）
     */
    private Boolean cookieSecure = false;

    /**
     * Cookie SameSite 属性，默认 LAX
     */
    private CookieSameSite cookieSameSite = CookieSameSite.LAX;

    @Deprecated
    private String[] addPath;

    private String[] includePath;

    private String[] excludePath = new String[]{};

    public Boolean getBanner() {
        return banner;
    }

    public void setBanner(Boolean banner) {
        this.banner = banner;
    }

    public String getStoreType() {
        return storeType;
    }

    public void setStoreType(String storeType) {
        this.storeType = storeType;
    }

    public Long getCaffeineMaximumSize() {
        return caffeineMaximumSize;
    }

    public void setCaffeineMaximumSize(Long caffeineMaximumSize) {
        this.caffeineMaximumSize = caffeineMaximumSize;
    }

    public String getTokenName() {
        return tokenName;
    }

    public void setTokenName(String tokenName) {
        this.tokenName = tokenName;
    }

    public Integer getTimeout() {
        return timeout;
    }

    public void setTimeout(Integer timeout) {
        this.timeout = timeout;
    }

    public String getTableName() {
        return tableName;
    }

    public void setTableName(String tableName) {
        this.tableName = tableName;
    }

    public Boolean getJdbcInitSchema() {
        return jdbcInitSchema;
    }

    public void setJdbcInitSchema(Boolean jdbcInitSchema) {
        this.jdbcInitSchema = jdbcInitSchema;
    }

    public String getJdbcInitSchemaScript() {
        return jdbcInitSchemaScript;
    }

    public void setJdbcInitSchemaScript(String jdbcInitSchemaScript) {
        this.jdbcInitSchemaScript = jdbcInitSchemaScript;
    }

    public Boolean getAuthorizationEnabled() {
        return authorizationEnabled;
    }

    public void setAuthorizationEnabled(Boolean authorizationEnabled) {
        this.authorizationEnabled = authorizationEnabled;
    }

    public PermissionMode getPermCheckMode() {
        return permCheckMode;
    }

    public void setPermCheckMode(PermissionMode permCheckMode) {
        this.permCheckMode = permCheckMode;
    }

    public String getTokenSecret() {
        return tokenSecret;
    }

    public void setTokenSecret(String tokenSecret) {
        this.tokenSecret = tokenSecret;
    }

    public Integer getMaxConcurrentLogins() {
        return maxConcurrentLogins;
    }

    public void setMaxConcurrentLogins(Integer maxConcurrentLogins) {
        this.maxConcurrentLogins = maxConcurrentLogins;
    }

    public Boolean getExceptionTranslationEnabled() {
        return exceptionTranslationEnabled;
    }

    public void setExceptionTranslationEnabled(Boolean exceptionTranslationEnabled) {
        this.exceptionTranslationEnabled = exceptionTranslationEnabled;
    }

    public Integer getExceptionResolverOrder() {
        return exceptionResolverOrder;
    }

    public void setExceptionResolverOrder(Integer exceptionResolverOrder) {
        this.exceptionResolverOrder = exceptionResolverOrder;
    }

    public Boolean getForceHttpStatus200() {
        return forceHttpStatus200;
    }

    public void setForceHttpStatus200(Boolean forceHttpStatus200) {
        this.forceHttpStatus200 = forceHttpStatus200;
    }

    public Boolean getCookieSecure() {
        return cookieSecure;
    }

    public void setCookieSecure(Boolean cookieSecure) {
        this.cookieSecure = cookieSecure;
    }

    public Boolean getEnableCookie() {
        return enableCookie;
    }

    public void setEnableCookie(Boolean enableCookie) {
        this.enableCookie = enableCookie;
    }

    public Boolean getEnableUrlToken() {
        return enableUrlToken;
    }

    public void setEnableUrlToken(Boolean enableUrlToken) {
        this.enableUrlToken = enableUrlToken;
    }

    public CookieSameSite getCookieSameSite() {
        return cookieSameSite;
    }

    public void setCookieSameSite(CookieSameSite cookieSameSite) {
        this.cookieSameSite = cookieSameSite;
    }

    @Deprecated
    public String[] getAddPath() {
        return addPath;
    }

    @Deprecated
    public void setAddPath(String[] addPath) {
        this.addPath = addPath;
    }

    public String[] getIncludePath() {
        String[] mergedPaths = CommonUtil.mergeAndDeduplicate(this.includePath, this.addPath);
        if (mergedPaths == null || mergedPaths.length == 0) {
            return new String[]{"/**"};
        }
        return mergedPaths;
    }

    public void setIncludePath(String[] includePath) {
        this.includePath = includePath;
    }

    public String[] getExcludePath() {
        return excludePath;
    }

    public void setExcludePath(String[] excludePath) {
        this.excludePath = excludePath;
    }
}
