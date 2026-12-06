package org.tinycloud.security.example.mock;

import java.util.Collections;
import java.util.Set;

/**
 * 示例用户。
 *
 * <p>真实项目里这些信息来自数据库，这里放在内存中，让示例不依赖任何外部环境。</p>
 *
 * @author llllllxy
 */
public class MockUser {

    /**
     * 登录账号，同时作为框架的 loginId
     */
    private final String loginId;

    /**
     * 明文密码，仅用于示例。真实项目请使用框架自带的 BCrypt 校验哈希值
     */
    private final String password;

    /**
     * 昵称
     */
    private final String nickname;

    /**
     * 角色标识集合
     */
    private final Set<String> roles;

    /**
     * 权限码集合
     */
    private final Set<String> permissions;

    public MockUser(String loginId, String password, String nickname, Set<String> roles, Set<String> permissions) {
        this.loginId = loginId;
        this.password = password;
        this.nickname = nickname;
        this.roles = Collections.unmodifiableSet(roles);
        this.permissions = Collections.unmodifiableSet(permissions);
    }

    public String getLoginId() {
        return loginId;
    }

    public String getPassword() {
        return password;
    }

    public String getNickname() {
        return nickname;
    }

    public Set<String> getRoles() {
        return roles;
    }

    public Set<String> getPermissions() {
        return permissions;
    }
}
