package org.tinycloud.security.example;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.tinycloud.security.example.config.EventRecorder;
import org.tinycloud.security.example.config.SecurityEventListener;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 安全事件监听。
 *
 * @author llllllxy
 */
class SecurityEventTest extends ExampleTestSupport {

    @Autowired
    private EventRecorder recorder;

    @Test
    @DisplayName("登录成功发布 LOGIN_SUCCESS 事件")
    void loginSuccessEvent() throws Exception {
        recorder.clear();

        login("admin", "123456");

        assertEquals(1, recorder.count(SecurityEventListener.LOGIN_SUCCESS));
    }

    @Test
    @DisplayName("鉴权失败发布 AUTHORIZATION_FAILURE 事件")
    void authorizationFailureEvent() throws Exception {
        String token = login("user", "123456");
        recorder.clear();

        mockMvc.perform(delete("/user/admin").header("token", token))
                .andExpect(status().isForbidden());

        assertEquals(1, recorder.count(SecurityEventListener.AUTHORIZATION_FAILURE));
    }

    @Test
    @DisplayName("并发登录超限发布 LOGIN_FAILURE 事件")
    void loginFailureEvent() throws Exception {
        login("admin", "123456");
        login("admin", "123456");
        recorder.clear();

        mockMvc.perform(post("/auth/login")
                        .param("username", "admin")
                        .param("password", "123456"))
                .andExpect(status().isConflict());

        assertEquals(1, recorder.count(SecurityEventListener.LOGIN_FAILURE));
    }
}
