package org.tinycloud.security.example;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 在线用户查询、定向踢人、按账号踢人。
 *
 * @author llllllxy
 */
class OnlineUserTest extends ExampleTestSupport {

    @Test
    @DisplayName("在线列表返回去重后的账号数和会话明细")
    void onlineList() throws Exception {
        String adminToken = login("admin", "123456");
        login("user", "123456");

        MvcResult result = mockMvc.perform(get("/online/list").header("token", adminToken))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode data = readBody(result).path("data");
        assertEquals(2, data.path("onlineUserCount").asInt(), "两个账号各一个会话");
        assertEquals(2, data.path("sessionCount").asInt());
        assertTrue(data.path("sessions").isArray());
        assertTrue(data.path("sessions").get(0).has("sessionId"), "会话明细应包含 sessionId 摘要");
        assertTrue(data.path("sessions").get(0).path("sessionId").asText().length() > 0);
    }

    @Test
    @DisplayName("普通用户不能查询在线列表")
    void onlineListRequiresAdminRole() throws Exception {
        String token = login("user", "123456");

        mockMvc.perform(get("/online/list").header("token", token))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("按 sessionId 踢人只影响一个会话，同账号其他会话仍然可用")
    void kickSingleSession() throws Exception {
        String firstToken = login("admin", "123456");
        String secondToken = login("admin", "123456");

        String firstSessionId = authProvider.getSessionIdByCredentials(
                authProvider.getCredentialsByToken(firstToken));
        assertTrue(firstSessionId != null && firstSessionId.length() > 0);

        mockMvc.perform(delete("/online/session/admin/" + firstSessionId).header("token", secondToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/auth/me").header("token", firstToken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").header("token", secondToken))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("按 loginId 踢人注销该账号的全部会话")
    void kickAllSessionsOfAccount() throws Exception {
        String adminToken = login("admin", "123456");
        String userToken = login("user", "123456");

        mockMvc.perform(delete("/online/user").header("token", adminToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/auth/me").header("token", userToken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").header("token", adminToken))
                .andExpect(status().isOk());
    }
}
