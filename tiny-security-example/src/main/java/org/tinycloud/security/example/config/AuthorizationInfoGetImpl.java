package org.tinycloud.security.example.config;

import org.springframework.stereotype.Component;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.example.mock.MockUser;
import org.tinycloud.security.example.mock.MockUserRepository;
import org.tinycloud.security.interfaces.AuthorizationInfoGet;

import java.util.Collections;
import java.util.Set;

/**
 * 提供账号的权限码和角色集合。
 *
 * <p>只有开启 {@code tiny-security.authorization-enabled=true} 后框架才会调用本实现。
 * 框架本身不缓存权限和角色，每次校验都会调用这里；真实项目如果查询较慢，请在实现内部自行加缓存。</p>
 *
 * @author llllllxy
 */
@Component
public class AuthorizationInfoGetImpl implements AuthorizationInfoGet {

    private final MockUserRepository userRepository;

    public AuthorizationInfoGetImpl(MockUserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public Set<String> getPermissionSet(LoginSubject subject) {
        MockUser user = userRepository.findByLoginId(subject == null ? null : subject.getLoginId());
        return user == null ? Collections.<String>emptySet() : user.getPermissions();
    }

    @Override
    public Set<String> getRoleSet(LoginSubject subject) {
        MockUser user = userRepository.findByLoginId(subject == null ? null : subject.getLoginId());
        return user == null ? Collections.<String>emptySet() : user.getRoles();
    }
}
