package org.tinycloud.security.interceptor;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.tinycloud.security.annotation.AnnotationUtils;
import org.tinycloud.security.authentication.AuthenticationManager;
import org.tinycloud.security.context.SecurityContext;
import org.tinycloud.security.context.SecurityContextRepository;

import java.lang.reflect.Method;

/**
 * 用户会话验证拦截器
 *
 * @author liuxingyu01
 * @version 2020-03-22-11:23
 **/
public class AuthenticationInterceptor implements HandlerInterceptor {

    private final AuthenticationManager authenticationManager;
    private final SecurityContextRepository securityContextRepository;

    /**
     * 构造会话认证拦截器。
     *
     * @param authenticationManager       认证管理器
     * @param securityContextRepository   安全上下文仓储
     */
    public AuthenticationInterceptor(AuthenticationManager authenticationManager,
                                      SecurityContextRepository securityContextRepository) {
        this.authenticationManager = authenticationManager;
        this.securityContextRepository = securityContextRepository;
    }

    /*
     * 进入controller层之前拦截请求
     * 返回值：表示是否将当前的请求拦截下来  false：拦截请求，请求别终止。true：请求不被拦截，继续执行
     * Object obj:表示被拦的请求的目标对象（controller中方法）
     */
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        // 错误分派不再走鉴权：400（缺参数）、405（方法不支持）、500 等情况下容器会把请求
        // 转发到 /error，那里同样带不到 token，会被这里拦成 401，把真正的失败原因盖掉——
        // 客户端只能看到"未登录"，看不出是自己参数传错了。Spring Security 同样跳过 ERROR 分派。
        if (request.getDispatcherType() == DispatcherType.ERROR) {
            return true;
        }
        if (!(handler instanceof HandlerMethod)) {
            return true;
        }

        // 防御性清理：进入拦截器时先清除上一次请求遗留的安全上下文。
        // Servlet 异步（Callable/DeferredResult）或异常场景下 afterCompletion 可能未执行，
        // ThreadLocal 会随线程回池残留，导致后续请求读到上一个用户的身份（串号）。
        // 这里在每次真正处理 Controller 请求前兜底清理一次（exclude-path 不进入拦截器，
        // 本就不会写入上下文，无需处理；不引入全局 Filter，保持框架轻量）。
        this.securityContextRepository.clearContext(request, response);

        // 判断请求类型，如果是OPTIONS，直接返回
        String options = HttpMethod.OPTIONS.toString();
        if (options.equals(request.getMethod())) {
            response.setStatus(HttpServletResponse.SC_OK);
            return true;
        }

        // 检查是否忽略会话验证
        Method method = ((HandlerMethod) handler).getMethod();
        if (AnnotationUtils.checkIgnore(method)) {
            return true;
        }
        SecurityContext context = this.authenticationManager.authenticate(request);
        // 存入安全上下文，以方便后续使用
        this.securityContextRepository.saveContext(context, request, response);
        // 合格不需要拦截，放行
        return true;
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
        this.securityContextRepository.clearContext(arg0, arg1);
    }
}
