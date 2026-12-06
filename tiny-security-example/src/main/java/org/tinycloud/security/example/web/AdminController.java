package org.tinycloud.security.example.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.tinycloud.security.annotation.RequiresRoles;
import org.tinycloud.security.example.common.ApiResponse;
import org.tinycloud.security.util.AuthUtil;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 角色注解与代码方式校验示例。
 *
 * @author llllllxy
 */
@RestController
@RequestMapping("/admin")
public class AdminController {

    /**
     * 只有 admin 角色可以访问。
     *
     * @return 角色列表
     */
    @RequiresRoles("admin")
    @GetMapping("/role/list")
    public ApiResponse<Object> roleList() {
        return ApiResponse.ok(Arrays.asList("admin", "user"));
    }

    /**
     * 没有注解的接口，登录后即可访问；内部用代码方式判断当前账号的权限和角色。
     *
     * @return 当前账号的权限判断结果
     */
    @GetMapping("/check")
    public ApiResponse<Object> check() {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("loginId", AuthUtil.getLoginIdAsString());
        data.put("hasUserQueryPermission", AuthUtil.hasPermission("system:user:query"));
        data.put("hasUserDeletePermission", AuthUtil.hasPermission("system:user:delete"));
        data.put("hasAdminRole", AuthUtil.hasRole("admin"));
        return ApiResponse.ok(data);
    }
}
