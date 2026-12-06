package org.tinycloud.security.example.mock;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 内存用户表。
 *
 * <p>内置两个账号：</p>
 * <ul>
 *     <li>{@code admin / 123456}：角色 admin，拥有查询和删除用户的权限；</li>
 *     <li>{@code user / 123456}：角色 user，只有查询用户的权限。</li>
 * </ul>
 *
 * @author llllllxy
 */
@Component
public class MockUserRepository {

    private static final Map<String, MockUser> USERS = new LinkedHashMap<String, MockUser>();

    static {
        Set<String> adminRoles = new HashSet<String>();
        adminRoles.add("admin");
        Set<String> adminPermissions = new HashSet<String>();
        adminPermissions.add("system:user:query");
        adminPermissions.add("system:user:delete");
        adminPermissions.add("system:role:query");
        USERS.put("admin", new MockUser("admin", "123456", "管理员", adminRoles, adminPermissions));

        Set<String> userRoles = new HashSet<String>();
        userRoles.add("user");
        Set<String> userPermissions = new HashSet<String>();
        userPermissions.add("system:user:query");
        USERS.put("user", new MockUser("user", "123456", "普通用户", userRoles, userPermissions));
    }

    /**
     * 按 loginId 查询用户。
     *
     * <p>会话里的 loginId 经过 JSON 往返后类型可能变化，统一按字符串比较。</p>
     *
     * @param loginId 登录账号
     * @return 用户；不存在返回 null
     */
    public MockUser findByLoginId(Object loginId) {
        if (loginId == null) {
            return null;
        }
        return USERS.get(String.valueOf(loginId));
    }

    /**
     * 查询全部用户。
     *
     * @return 用户列表
     */
    public List<MockUser> findAll() {
        return new ArrayList<MockUser>(USERS.values());
    }
}
