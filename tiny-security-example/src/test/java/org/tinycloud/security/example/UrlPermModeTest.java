package org.tinycloud.security.example;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.interfaces.AuthorizationInfoGet;
import org.tinycloud.security.provider.AuthProvider;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * URL 权限模式（{@code perm-check-mode=URL}）。
 *
 * <p>该模式与注解模式互斥，因此单独起一个上下文。核心差异：<b>每个请求</b>都会用请求路径去匹配权限码，
 * 没有注解的接口同样受控。</p>
 *
 * @author llllllxy
 */
@SpringBootTest(properties = "tiny-security.perm-check-mode=URL")
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class UrlPermModeTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private AuthProvider authProvider;

    @BeforeEach
    void clearSessions() {
        authProvider.deleteByLoginId("admin");
        authProvider.deleteByLoginId("user");
    }

    @Test
    @DisplayName("URL 模式：拥有 GET /user/list 权限码才能访问")
    void urlPermissionGranted() throws Exception {
        String token = login("user");

        MvcResult result = mockMvc.perform(get("/user/list").header("token", token))
                .andExpect(status().isOk())
                .andReturn();
        assertEquals(200, readBody(result).path("code").asInt());
    }

    @Test
    @DisplayName("URL 模式：没有对应权限码返回 403")
    void urlPermissionDenied() throws Exception {
        String token = login("user");

        mockMvc.perform(delete("/user/1").header("token", token))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("URL 模式：无注解的接口同样按路径校验，未授权返回 403")
    void urlModeCoversEndpointsWithoutAnnotation() throws Exception {
        String token = login("user");

        mockMvc.perform(get("/admin/check").header("token", token))
                .andExpect(status().isForbidden());

        String adminToken = login("admin");
        mockMvc.perform(get("/admin/check").header("token", adminToken))
                .andExpect(status().isOk());
    }

    private String login(String username) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .param("username", username)
                        .param("password", "123456"))
                .andReturn();
        JsonNode body = readBody(result);
        assertEquals(200, body.path("code").asInt(), "登录应当成功，实际响应：" + body);
        return body.path("data").asText();
    }

    private JsonNode readBody(MvcResult result) throws Exception {
        return objectMapper.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
    }

    /**
     * URL 模式下权限码就是请求路径，这里用测试专用的实现替换示例的注解式权限码。
     */
    @TestConfiguration
    static class UrlPermissionConfig {

        @Bean
        @Primary
        AuthorizationInfoGet urlPermissionProvider() {
            return new AuthorizationInfoGet() {
                @Override
                public Set<String> getPermissionSet(LoginSubject subject) {
                    Set<String> permissions = new HashSet<String>();
                    String loginId = subject == null ? null : String.valueOf(subject.getLoginId());
                    if ("user".equals(loginId) || "admin".equals(loginId)) {
                        permissions.add("GET /user/list");
                    }
                    if ("admin".equals(loginId)) {
                        permissions.add("GET /admin/check");
                    }
                    return permissions;
                }

                @Override
                public Set<String> getRoleSet(LoginSubject subject) {
                    return Collections.emptySet();
                }
            };
        }
    }
}
