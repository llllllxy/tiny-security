package org.tinycloud.security.authentication;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.tinycloud.security.consts.AuthConsts;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.context.SecurityContext;
import org.tinycloud.security.exception.UnAuthorizedException;
import org.tinycloud.security.provider.AuthProvider;
import org.tinycloud.security.session.SessionRepository;

import java.util.Objects;

/**
 * 默认认证管理器
 *
 * @author liuxingyu01
 * @since 2026-04-28
 */
public class DefaultAuthenticationManager implements AuthenticationManager {
    private final AuthProvider authProvider;
    private final SessionRepository sessionRepository;
    private final int timeout;

    /**
     * 构造默认认证管理器。
     *
     * @param authProvider      认证外观
     * @param sessionRepository 会话仓储
     * @param timeout           会话超时时间（秒）
     */
    public DefaultAuthenticationManager(AuthProvider authProvider, SessionRepository sessionRepository, int timeout) {
        Assert.notNull(authProvider, "The authProvider cannot be null!");
        Assert.notNull(sessionRepository, "The sessionRepository cannot be null!");
        this.authProvider = authProvider;
        this.sessionRepository = sessionRepository;
        this.timeout = timeout;
    }

    /**
     * 执行请求认证并在必要时刷新会话过期时间。
     *
     * @param request 当前请求
     * @return 安全上下文
     */
    @Override
    public SecurityContext authenticate(HttpServletRequest request) {
        String credentials = this.authProvider.getCredentials(request);
        if (!StringUtils.hasText(credentials)) {
            throw new UnAuthorizedException();
        }

        LoginSubject subject = this.sessionRepository.getSubject(credentials);
        if (Objects.isNull(subject)) {
            throw new UnAuthorizedException();
        }

        Long expireTime = subject.getLoginExpireTime();
        long currentTime = System.currentTimeMillis();
        // 内核必须自己判定「会话是否已过期」，不能把这件事外包给仓储实现。
        if (expireTime == null || expireTime <= currentTime) {
            throw new UnAuthorizedException();
        }
        // 高频轮询等辅助请求可显式声明不续期，避免空闲会话被后台请求无限延长
        if (Boolean.parseBoolean(request.getHeader(AuthConsts.HEADER_NO_SESSION_REFRESH))) {
            SecurityContext context = new SecurityContext();
            context.setLoginSubject(subject);
            return context;
        }
        // 滑动续期阈值：剩余存活时间不足 TTL 的 20% 时才刷新会话（避免每个请求都触发存储写，造成写放大）
        long millsCritical = (long) (this.timeout * 1000L * 0.2);
        if (expireTime - currentTime <= millsCritical) {
            subject.setLoginExpireTime(currentTime + this.timeout * 1000L);
            this.sessionRepository.refreshByCredentials(credentials, subject, this.timeout);
        }
        SecurityContext context = new SecurityContext();
        context.setLoginSubject(subject);
        return context;
    }
}
