package org.tinycloud.security.example;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.tinycloud.security.interfaces.AuthorizationInfoGet;
import org.tinycloud.security.session.SessionRepository;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上下文启动与自动装配检查。
 *
 * @author llllllxy
 */
class ExampleApplicationTests extends ExampleTestSupport {

    @Autowired
    private SessionRepository sessionRepository;

    @Autowired
    private AuthorizationInfoGet authorizationInfoGet;

    @Test
    @DisplayName("Spring 上下文可以启动，框架核心 bean 都已装配")
    void contextLoads() {
        assertNotNull(authProvider, "AuthProvider 应由 starter 自动装配");
        assertNotNull(sessionRepository, "store-type=single 时应装配单机会话仓储");
        assertNotNull(authorizationInfoGet, "应使用示例提供的 AuthorizationInfoGet 实现");
        assertTrue(authorizationInfoGet.getClass().getName().contains("example"),
                "实际装配的是：" + authorizationInfoGet.getClass().getName());
    }
}
