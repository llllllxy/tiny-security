package org.tinycloud.security.example;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.tinycloud.security.provider.AuthProvider;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * 测试基类：启动完整上下文、准备 MockMvc，并在每个用例前清空会话。
 *
 * <p>会话存储在单机内存里，同一上下文中的用例会互相影响，所以每个用例开始前把两个内置账号的会话清掉。</p>
 *
 * @author llllllxy
 */
@SpringBootTest
@AutoConfigureMockMvc
public abstract class ExampleTestSupport {

    @Autowired
    protected MockMvc mockMvc;

    @Autowired
    protected ObjectMapper objectMapper;

    @Autowired
    protected AuthProvider authProvider;

    @BeforeEach
    void clearSessions() {
        authProvider.deleteByLoginId("admin");
        authProvider.deleteByLoginId("user");
    }

    /**
     * 登录并返回 token（带 Bearer 前缀）。
     *
     * @param username 账号
     * @param password 密码
     * @return token
     * @throws Exception 请求失败
     */
    protected String login(String username, String password) throws Exception {
        JsonNode body = loginForBody(username, password);
        assertEquals(200, body.path("code").asInt(), "登录应当成功，实际响应：" + body);
        return body.path("data").asText();
    }

    /**
     * 登录并返回完整响应体。
     *
     * @param username 账号
     * @param password 密码
     * @return 响应体
     * @throws Exception 请求失败
     */
    protected JsonNode loginForBody(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .param("username", username)
                        .param("password", password))
                .andReturn();
        return readBody(result);
    }

    /**
     * 解析响应体。
     *
     * @param result 请求结果
     * @return JSON
     * @throws Exception 解析失败
     */
    protected JsonNode readBody(MvcResult result) throws Exception {
        String content = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
        return objectMapper.readTree(content);
    }
}
