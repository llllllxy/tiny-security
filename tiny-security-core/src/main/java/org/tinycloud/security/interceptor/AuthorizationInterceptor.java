package org.tinycloud.security.interceptor;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.tinycloud.security.annotation.AnnotationUtils;
import org.tinycloud.security.authorization.AuthorizationDecision;
import org.tinycloud.security.authorization.AuthorizationManager;
import org.tinycloud.security.config.AuthProperties;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.context.SecurityContext;
import org.tinycloud.security.context.SecurityContextRepository;
import org.tinycloud.security.enums.PermissionMode;
import org.tinycloud.security.event.AuthorizationFailureEvent;
import org.tinycloud.security.event.NoopSecurityEventPublisher;
import org.tinycloud.security.event.SecurityEventPublisher;
import org.tinycloud.security.exception.NoPermissionException;
import org.tinycloud.security.exception.UnAuthorizedException;

import java.lang.reflect.Method;
import java.util.Objects;

/**
 * 用户权限角色验证拦截器
 *
 * @author liuxingyu01
 * @version 2024-03-22-11:23
 **/
public class AuthorizationInterceptor implements HandlerInterceptor {

    private final AuthorizationManager authorizationManager;
    private final SecurityContextRepository securityContextRepository;
    private final SecurityEventPublisher securityEventPublisher;
    private final AuthProperties properties;

    /**
     * 构造权限验证拦截器。
     *
     * @param authorizationManager       授权管理器
     * @param securityContextRepository  安全上下文仓储
     * @param securityEventPublisher     安全事件发布器
     * @param properties                 配置属性
     */
    public AuthorizationInterceptor(AuthorizationManager authorizationManager,
                                     SecurityContextRepository securityContextRepository,
                                     SecurityEventPublisher securityEventPublisher,
                                     AuthProperties properties) {
        this.authorizationManager = authorizationManager;
        this.securityContextRepository = securityContextRepository;
        this.securityEventPublisher = securityEventPublisher;
        this.properties = properties;
    }

    /*
     * 进入controller层之前拦截请求
     * 返回值：表示是否将当前的请求拦截下来  false：拦截请求，请求别终止。true：请求不被拦截，继续执行
     * Object obj:表示被拦的请求的目标对象（controller中方法）
     */
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        // 与认证拦截器一致：错误分派（400/405/500 转发到 /error）不再走鉴权，
        // 否则原始错误码会被覆盖成 401
        if (request.getDispatcherType() == DispatcherType.ERROR) {
            return true;
        }
        if (!(handler instanceof HandlerMethod)) {
            return true;
        }
        // 判断请求类型，如果是OPTIONS，直接返回
        String options = HttpMethod.OPTIONS.toString();
        if (options.equals(request.getMethod())) {
            response.setStatus(HttpServletResponse.SC_OK);
            return true;
        }
        Method method = ((HandlerMethod) handler).getMethod();
        // 与认证拦截器保持一致：被 @Ignore 标注的接口直接放行
        if (AnnotationUtils.checkIgnore(method)) {
            return true;
        }
        SecurityContext context = this.securityContextRepository.loadContext(request);
        LoginSubject subject = (context == null ? null : context.getLoginSubject());
        if (Objects.isNull(subject)) {
            // 未登录属于认证失败，返回401语义更准确
            throw new UnAuthorizedException();
        }
        // 如果权限模式为注解并且类上或方法上没有注解，则直接返回（提升性能，省的每次都调用获取权限角色列表）
        if (this.properties.getPermCheckMode() == PermissionMode.ANNOTATION
                && !AnnotationUtils.hasAuthorizationAnnotation(method)) {
            return true;
        }
        AuthorizationDecision decision = this.authorizationManager.authorize(request, method, context);
        if (decision.isGranted()) {
            return true;
        } else {
            this.resolveSecurityEventPublisher().publishAuthorizationFailure(new AuthorizationFailureEvent(
                    subject.getLoginId(),
                    request.getRequestURI(),
                    method.getName(),
                    "permission_or_role_not_match",
                    System.currentTimeMillis()
            ));
            // 权限和角色校验不通过
            // 直接抛出异常的话，就不需要return false了
            throw new NoPermissionException();
        }
    }


    /*
     * 处理请求完成后视图渲染之前的处理操作
     * 通过ModelAndView参数改变显示的视图，或发往视图的方法
     */
    @Override
    public void postHandle(HttpServletRequest request, HttpServletResponse response, Object handler, ModelAndView modelAndView) {
    }

    /*
     * 视图渲染之后的操作
     */
    @Override
    public void afterCompletion(HttpServletRequest arg0, HttpServletResponse arg1, Object arg2, Exception arg3) throws Exception {
        // 统一交由 AuthenticationInterceptor 在请求完成后清理安全上下文
    }

    private SecurityEventPublisher resolveSecurityEventPublisher() {
        if (this.securityEventPublisher == null) {
            return new NoopSecurityEventPublisher();
        }
        return this.securityEventPublisher;
    }

}
