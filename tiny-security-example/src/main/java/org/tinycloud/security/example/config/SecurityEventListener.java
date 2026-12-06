package org.tinycloud.security.example.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.tinycloud.security.event.AuthorizationFailureEvent;
import org.tinycloud.security.event.LoginFailureEvent;
import org.tinycloud.security.event.LoginSuccessEvent;

/**
 * 安全事件监听。
 *
 * <p>框架在登录成功、登录失败、鉴权失败时会发布事件。这里用 Spring 的 {@code @EventListener} 接收，
 * 记录后由测试断言。</p>
 *
 * <p>注意：{@link LoginSuccessEvent} 里带 token，示例只打印 loginId，不打印 token——
 * token 等同于身份凭证，不应出现在日志里。</p>
 *
 * @author llllllxy
 */
@Component
public class SecurityEventListener {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventListener.class);

    /**
     * 事件类型常量，测试与实现共用，避免字符串写错
     */
    public static final String LOGIN_SUCCESS = "LOGIN_SUCCESS";
    public static final String LOGIN_FAILURE = "LOGIN_FAILURE";
    public static final String AUTHORIZATION_FAILURE = "AUTHORIZATION_FAILURE";

    private final EventRecorder recorder;

    public SecurityEventListener(EventRecorder recorder) {
        this.recorder = recorder;
    }

    @EventListener
    public void onLoginSuccess(LoginSuccessEvent event) {
        log.info("收到登录成功事件，loginId = {}", event.getLoginId());
        recorder.record(LOGIN_SUCCESS, String.valueOf(event.getLoginId()));
    }

    @EventListener
    public void onLoginFailure(LoginFailureEvent event) {
        log.info("收到登录失败事件，loginId = {}，原因 = {}", event.getLoginId(), event.getErrorMessage());
        recorder.record(LOGIN_FAILURE, String.valueOf(event.getLoginId()));
    }

    @EventListener
    public void onAuthorizationFailure(AuthorizationFailureEvent event) {
        log.info("收到鉴权失败事件，loginId = {}，path = {}，原因 = {}",
                event.getLoginId(), event.getRequestPath(), event.getReason());
        recorder.record(AUTHORIZATION_FAILURE, String.valueOf(event.getLoginId()));
    }
}
