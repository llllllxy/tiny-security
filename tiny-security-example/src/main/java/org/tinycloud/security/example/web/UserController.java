package org.tinycloud.security.example.web;

import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.tinycloud.security.annotation.RequiresPermissions;
import org.tinycloud.security.example.common.ApiResponse;
import org.tinycloud.security.example.mock.MockUser;
import org.tinycloud.security.example.mock.MockUserRepository;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 权限注解示例。
 *
 * <p>{@code @RequiresPermissions} 校验的是权限码，admin 和 user 都有 {@code system:user:query}，
 * 只有 admin 有 {@code system:user:delete}。</p>
 *
 * @author llllllxy
 */
@RestController
@RequestMapping("/user")
public class UserController {

    private final MockUserRepository userRepository;

    public UserController(MockUserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /**
     * 查询用户列表，需要 system:user:query 权限。
     *
     * @return 用户列表
     */
    @RequiresPermissions("system:user:query")
    @GetMapping("/list")
    public ApiResponse<Object> list() {
        List<Map<String, Object>> data = new ArrayList<Map<String, Object>>();
        for (MockUser user : userRepository.findAll()) {
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("loginId", user.getLoginId());
            item.put("nickname", user.getNickname());
            item.put("roles", user.getRoles());
            item.put("permissions", user.getPermissions());
            data.add(item);
        }
        return ApiResponse.ok(data);
    }

    /**
     * 删除用户，需要 system:user:delete 权限。
     *
     * <p>示例不真的删除内存数据，避免影响后续请求。</p>
     *
     * @param loginId 账号
     * @return 操作结果
     */
    @RequiresPermissions("system:user:delete")
    @DeleteMapping("/{loginId}")
    public ApiResponse<Object> delete(@PathVariable("loginId") String loginId) {
        MockUser user = userRepository.findByLoginId(loginId);
        if (user == null) {
            return ApiResponse.fail(404, "用户不存在");
        }
        return ApiResponse.ok("删除成功（示例不会真的删除内存数据）", loginId);
    }
}
