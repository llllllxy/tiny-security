package org.tinycloud.security.example.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.example.common.ApiResponse;
import org.tinycloud.security.example.mock.MockUser;
import org.tinycloud.security.example.mock.MockUserRepository;
import org.tinycloud.security.provider.AuthProvider;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 登录、注销、当前会话信息。
 *
 * <p>{@code /auth/login} 在 {@code tiny-security.exclude-path} 中被放行，因为登录时还没有 token；
 * 其余接口都受框架拦截，必须携带 token。</p>
 *
 * @author llllllxy
 */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthProvider authProvider;

    private final MockUserRepository userRepository;

    public AuthController(AuthProvider authProvider, MockUserRepository userRepository) {
        this.authProvider = authProvider;
        this.userRepository = userRepository;
    }

    /**
     * 登录并签发 token。
     *
     * <p>真实项目请用 {@code BCrypt.checkpw(password, hash)} 校验密码，这里为了示例简单用了明文。</p>
     *
     * @param username 账号
     * @param password 密码
     * @return 带 {@code Bearer } 前缀的 token
     */
    @PostMapping("/login")
    public ApiResponse<Object> login(@RequestParam("username") String username,
                                     @RequestParam("password") String password) {
        MockUser user = userRepository.findByLoginId(username);
        if (user == null || !user.getPassword().equals(password)) {
            return ApiResponse.fail(400, "用户名或密码错误");
        }

        // 扩展信息会随会话一起存储，登录后可通过 getLoginSubject().getExtraInfo() 取到
        Map<String, Object> extraInfo = new LinkedHashMap<String, Object>();
        extraInfo.put("username", user.getLoginId());
        extraInfo.put("nickname", user.getNickname());
        extraInfo.put("loginAt", System.currentTimeMillis());

        String token = authProvider.login(user.getLoginId(), extraInfo);
        return ApiResponse.ok("登录成功", token);
    }

    /**
     * 注销当前会话。
     *
     * @return 操作结果
     */
    @PostMapping("/logout")
    public ApiResponse<Object> logout() {
        authProvider.logout();
        return ApiResponse.ok("退出登录成功", null);
    }

    /**
     * 当前登录会话信息。
     *
     * @return 账号、登录时间、过期时间、扩展信息
     */
    @GetMapping("/me")
    public ApiResponse<Object> me() {
        LoginSubject subject = authProvider.getLoginSubject();
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("loginId", subject.getLoginId());
        data.put("loginTime", subject.getLoginTime());
        data.put("loginExpireTime", subject.getLoginExpireTime());
        data.put("extraInfo", subject.getExtraInfo());
        return ApiResponse.ok(data);
    }
}
