package org.tinycloud.security.example.smoke;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.tinycloud.security.provider.AuthProvider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Redis 会话存储冒烟测试。
 *
 * <p>连接信息默认取本机 127.0.0.1:6379、密码 123654，可用系统属性覆盖：
 * {@code -Dsmoke.redis.host}、{@code -Dsmoke.redis.port}、{@code -Dsmoke.redis.password}。</p>
 *
 * @author llllllxy
 */
class RedisStoreSmokeTest extends StoreSmokeSupport {

    @Override
    protected String[] storeArgs() {
        return new String[]{
                "--tiny-security.store-type=redis",
                "--spring.data.redis.host=" + System.getProperty("smoke.redis.host", "127.0.0.1"),
                "--spring.data.redis.port=" + System.getProperty("smoke.redis.port", "6379"),
                "--spring.data.redis.password=" + System.getProperty("smoke.redis.password", "123654"),
                // 用独立的库，避免和本机其它应用的 tiny:security:* 键互相干扰
                "--spring.data.redis.database=" + System.getProperty("smoke.redis.database", "15"),
                "--spring.data.redis.timeout=3s",
                "--spring.data.redis.connect-timeout=3s"
        };
    }

    @Override
    protected boolean sharedAcrossInstances() {
        return true;
    }

    @Override
    protected String storeName() {
        return "redis";
    }

    @Override
    @DisplayName("redis：登录、鉴权、权限校验、注销的完整链路")
    void loginAndAuthorize() {
        super.loginAndAuthorize();
    }

    @Test
    @DisplayName("redis：会话确实写入 Redis，注销后键被删除")
    void sessionStoredInRedis() {
        StringRedisTemplate redis = primary.getBean(StringRedisTemplate.class);
        AuthProvider authProvider = primary.getBean(AuthProvider.class);

        String token = login("admin");
        String credentials = authProvider.getCredentialsByToken(token);
        assertNotNull(credentials);

        String sessionKey = "tiny:security:credentials:" + credentials;
        assertTrue(Boolean.TRUE.equals(redis.hasKey(sessionKey)), "Redis 中应存在会话键：" + sessionKey);
        assertTrue(Boolean.TRUE.equals(redis.hasKey("tiny:security:online:admin")), "Redis 中应存在在线列表键");

        String content = redis.opsForValue().get(sessionKey);
        assertNotNull(content);
        assertTrue(content.contains("\"loginId\":\"admin\""), "会话内容应包含 loginId，实际：" + content);
        assertTrue(content.contains("\"nickname\":\"管理员\""), "中文扩展信息应原样保存，实际：" + content);

        assertEquals(200, postForm("/auth/logout", null, token).getStatus());
        assertFalse(Boolean.TRUE.equals(redis.hasKey(sessionKey)), "注销后会话键应被删除");
    }
}
