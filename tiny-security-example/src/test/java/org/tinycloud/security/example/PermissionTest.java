package org.tinycloud.security.example;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 权限注解、角色注解与 @Ignore 的行为。
 *
 * @author llllllxy
 */
class PermissionTest extends ExampleTestSupport {

    @Test
    @DisplayName("@Ignore 标注的接口无需 token")
    void ignoreAnnotationSkipsAuthentication() throws Exception {
        mockMvc.perform(get("/public/hello"))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("未登录访问有权限注解的接口返回 401 而不是 403")
    void unauthenticatedIsUnauthorized() throws Exception {
        mockMvc.perform(get("/user/list"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("普通用户拥有查询权限，可以访问用户列表")
    void userCanQueryUsers() throws Exception {
        String token = login("user", "123456");

        MvcResult result = mockMvc.perform(get("/user/list").header("token", token))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode body = readBody(result);
        assertEquals(200, body.path("code").asInt());
        assertTrue(body.path("data").isArray());
        assertTrue(body.path("data").size() >= 2, "示例内置两个账号");
    }

    @Test
    @DisplayName("普通用户没有删除权限，返回 403")
    void userCannotDelete() throws Exception {
        String token = login("user", "123456");

        MvcResult result = mockMvc.perform(delete("/user/admin").header("token", token))
                .andExpect(status().isForbidden())
                .andReturn();

        assertEquals(403, readBody(result).path("code").asInt());
    }

    @Test
    @DisplayName("普通用户没有 admin 角色，访问角色接口返回 403")
    void userCannotAccessAdminRoleApi() throws Exception {
        String token = login("user", "123456");

        mockMvc.perform(get("/admin/role/list").header("token", token))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("管理员拥有删除权限和 admin 角色")
    void adminCanDeleteAndReadRoles() throws Exception {
        String token = login("admin", "123456");

        mockMvc.perform(delete("/user/user").header("token", token))
                .andExpect(status().isOk());
        mockMvc.perform(get("/admin/role/list").header("token", token))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("无注解接口登录即可访问，代码方式可判断权限")
    void codeStylePermissionCheck() throws Exception {
        String adminToken = login("admin", "123456");
        JsonNode adminBody = readBody(mockMvc.perform(get("/admin/check").header("token", adminToken))
                .andExpect(status().isOk())
                .andReturn());
        assertTrue(adminBody.path("data").path("hasUserDeletePermission").asBoolean());
        assertTrue(adminBody.path("data").path("hasAdminRole").asBoolean());

        authProvider.deleteByLoginId("admin");

        String userToken = login("user", "123456");
        JsonNode userBody = readBody(mockMvc.perform(get("/admin/check").header("token", userToken))
                .andExpect(status().isOk())
                .andReturn());
        assertTrue(userBody.path("data").path("hasUserQueryPermission").asBoolean());
        assertFalse(userBody.path("data").path("hasUserDeletePermission").asBoolean());
        assertFalse(userBody.path("data").path("hasAdminRole").asBoolean());
    }
}
