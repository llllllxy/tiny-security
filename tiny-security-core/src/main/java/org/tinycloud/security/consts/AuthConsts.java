package org.tinycloud.security.consts;


/**
 * 系统常量类
 *
 * @author liuxingyu01
 * @version 2023-01-06-9:33
 **/
public class AuthConsts {

    /**
     * 登录用户 令牌 Redis Key 前缀
     */
    public static final String AUTH_CREDENTIALS_KEY = "tiny:security:credentials:";

    /**
     * Redis 列表 Key 前缀：存储账号对应的所有在线凭证（credentials）
     */
    public static final String ONLINE_CREDENTIALS_KEY_PREFIX = "tiny:security:online:";

    /**
     * 无权限访问
     */
    public static final int CODE_NO_PERMISSION = 403;

    /**
     * 未登录或会话已失效
     */
    public static final int CODE_UNAUTHORIZED = 401;

    /**
     * 并发登录超量
     */
    public static final int CODE_CONCURRENT_LOGIN_OVER_LIMIT = 409;

    /**
     * 其他异常
     */
    public static final int CODE_OTHER_ERROR = 500;

    /**
     * 令牌前缀：token 在请求中与登录返回值里都以此前缀开头
     */
    public static final String TOKEN_PREFIX = "Bearer ";

    /**
     * 请求头：标记本次请求不刷新会话过期时间（仍执行完整的认证与过期校验）。
     *
     * <p>适用于前端高频轮询类接口（如未读消息），避免后台定时请求把空闲会话无限续期、
     * 导致会话超时策略失效。值为 {@code true} 时生效，大小写不敏感。</p>
     */
    public static final String HEADER_NO_SESSION_REFRESH = "X-No-Session-Refresh";
}
