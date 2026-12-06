package org.tinycloud.security.example;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 登录、会话校验、注销的完整流程。
 *
 * @author llllllxy
 */
class AuthFlowTest extends ExampleTestSupport {

    @Test
    @DisplayName("不带 token 访问受保护接口返回 401")
    void accessWithoutToken() throws Exception {
        MvcResult result = mockMvc.perform(get("/auth/me"))
                .andExpect(status().isUnauthorized())
                .andReturn();

        JsonNode body = readBody(result);
        assertFalse(body.path("success").asBoolean(true), "异常响应 success 应为 false");
        assertEquals(401, body.path("code").asInt());
    }

    @Test
    @DisplayName("密码错误时不签发 token，返回业务失败")
    void loginWithWrongPassword() throws Exception {
        JsonNode body = loginForBody("admin", "wrong-password");

        assertEquals(400, body.path("code").asInt());
        assertTrue(body.path("data").isNull(), "登录失败不应返回 token");
    }

    @Test
    @DisplayName("登录成功返回带 Bearer 前缀的 token，并能读取当前会话")
    void loginAndReadCurrentSubject() throws Exception {
        String token = login("admin", "123456");
        assertTrue(token.startsWith("Bearer "), "token 应带 Bearer 前缀，实际：" + token);

        MvcResult result = mockMvc.perform(get("/auth/me").header("token", token))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode body = readBody(result);
        assertEquals(200, body.path("code").asInt());
        assertEquals("admin", body.path("data").path("loginId").asText());
        assertEquals("管理员", body.path("data").path("extraInfo").path("nickname").asText());
    }

    @Test
    @DisplayName("注销后原 token 立即失效")
    void tokenInvalidAfterLogout() throws Exception {
        String token = login("admin", "123456");

        mockMvc.perform(post("/auth/logout").header("token", token))
                .andExpect(status().isOk());

        mockMvc.perform(get("/auth/me").header("token", token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("被篡改的 token 无法通过校验")
    void tamperedTokenRejected() throws Exception {
        String token = login("admin", "123456");
        String tampered = token.substring(0, token.length() - 2) + "xx";

        mockMvc.perform(get("/auth/me").header("token", tampered))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("同一账号第 3 次登录触发并发上限，返回 409")
    void concurrentLoginLimit() throws Exception {
        login("admin", "123456");
        login("admin", "123456");

        MvcResult result = mockMvc.perform(post("/auth/login")
                        .param("username", "admin")
                        .param("password", "123456"))
                .andExpect(status().isConflict())
                .andReturn();

        assertEquals(409, readBody(result).path("code").asInt());
    }
}
