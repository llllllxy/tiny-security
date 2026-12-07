package org.tinycloud.security.provider;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.tinycloud.security.config.AuthProperties;
import org.tinycloud.security.exception.TinySecurityException;
import org.tinycloud.security.session.SingleSessionRepository;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 登录时对 {@code extraInfo} 大小的约束。
 *
 * <p><b>问题</b>：{@code extraInfo} 会被序列化进整个 {@code LoginSubject}，而 jdbc 仓储把它存进
 * {@code t_auth_storage.login_subject}。此前没有任何长度校验 —— 用户塞入超大的 extraInfo 后，
 * 只有在<b>切到 jdbc 仓储</b>时才会失败，而且报错是一条不直观的 SQL 错误；
 * 在 single / caffeine / redis 下则会静默成功，等于把问题推迟到换存储时才爆。</p>
 *
 * <p><b>为什么按字符算</b>：三种方言的建表脚本统一为 2000 字符口径
 * （MySQL/PostgreSQL 的 {@code varchar(2000)}、Oracle 的 {@code NVARCHAR2(2000)}）。
 * 用 Java {@code String.length()} 校验，与 Oracle 默认国家字符集 AL16UTF16 下
 * NVARCHAR2 的计数口径一致。早期版本曾因 Oracle 用 {@code VARCHAR2(4000)}（字节）
 * 而把校验改成 4000 字节，导致 MySQL/PG 明明能存 2000 个中文、框架却在约 1333 个时拦下；
 * 现在三库统一为字符列，校验口径也统一回来。</p>
 *
 * @author liuxingyu01
 */
class AuthProviderExtraInfoSizeTest {

    private SingleSessionRepository repository;
    private AuthProvider authProvider;

    @BeforeEach
    void setUp() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(
                new ServletRequestAttributes(request, new MockHttpServletResponse()));
        repository = new SingleSessionRepository();
        authProvider = new AuthProvider(repository, properties(), null);
    }

    @AfterEach
    void tearDown() {
        repository.destroy();
        RequestContextHolder.resetRequestAttributes();
    }

    /**
     * 正常大小的 extraInfo 不受影响。
     */
    @Test
    void shouldAcceptNormalExtraInfo() {
        Map<String, Object> extraInfo = new HashMap<>();
        extraInfo.put("nickname", "张三");
        extraInfo.put("tenantId", 1001L);

        String token = authProvider.login(10001L, extraInfo);

        assertNotNull(token);
        assertEquals(extraInfo.get("nickname"), repository.getSubject(credentialsOf(token)).getExtraInfo().get("nickname"));
    }

    /**
     * 超长的 extraInfo 必须在登录时就失败，且错误信息要能指向 extraInfo 与上限。
     */
    @Test
    void shouldRejectOversizedExtraInfo() {
        Map<String, Object> extraInfo = new HashMap<>();
        // 单个值就远超 2000 字符上限
        extraInfo.put("blob", repeat('x', 6000));

        TinySecurityException ex = assertThrows(TinySecurityException.class,
                () -> authProvider.login(10001L, extraInfo));

        String message = ex.getMessage();
        assertTrue(message.contains("extraInfo"), "报错应指向 extraInfo，实际：" + message);
        assertTrue(message.contains("2000"), "报错应给出上限值，实际：" + message);
        assertTrue(message.contains("characters"), "报错应说明单位是字符，实际：" + message);
    }

    /**
     * 【口径回归】1400 个汉字必须放行 —— 这正是从 4000 字节口径改回 2000 字符口径的意义：
     * 三库列都是 2000 字符，1400 个汉字（UTF-8 下约 4200 字节）在旧口径下会被误杀。
     */
    @Test
    void shouldAcceptChineseByCharacterCountNotBytes() {
        Map<String, Object> extraInfo = new HashMap<>();
        extraInfo.put("nickname", repeat('中', 1400));

        assertDoesNotThrow(() -> authProvider.login(10001L, extraInfo));
    }

    /**
     * 超过 2000 个汉字必须拒绝（按字符数算，不受 UTF-8 字节数影响）。
     */
    @Test
    void shouldRejectChineseBeyondCharacterLimit() {
        Map<String, Object> extraInfo = new HashMap<>();
        extraInfo.put("nickname", repeat('中', 2100));

        TinySecurityException ex = assertThrows(TinySecurityException.class,
                () -> authProvider.login(10001L, extraInfo));

        assertTrue(ex.getMessage().contains("characters"), "报错应说明单位是字符，实际：" + ex.getMessage());
    }

    /**
     * 超长登录不应留下任何会话（失败的登录必须是干净的失败）。
     */
    @Test
    void failedLoginShouldNotCreateSession() {
        Map<String, Object> extraInfo = new HashMap<>();
        extraInfo.put("blob", repeat('x', 6000));

        assertThrows(TinySecurityException.class, () -> authProvider.login(10001L, extraInfo));

        assertEquals(0, repository.countValidOnlineSessions(10001L), "超长登录不应创建会话");
    }

    /**
     * 边界：恰好在上限内的内容仍应可用（避免把校验写成一刀切的误杀）。
     */
    @Test
    void shouldAcceptExtraInfoJustUnderLimit() {
        Map<String, Object> extraInfo = new HashMap<>();
        // 留出序列化开销（字段名、时间戳、凭证等约 150 字符），1800 保证落在 2000 字符以内
        extraInfo.put("blob", repeat('x', 1800));

        assertDoesNotThrow(() -> authProvider.login(10001L, extraInfo));
    }

    private static String repeat(char c, int count) {
        StringBuilder sb = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            sb.append(c);
        }
        return sb.toString();
    }

    private static String credentialsOf(String token) {
        String signed = token.substring("Bearer ".length());
        return signed.substring(0, signed.lastIndexOf('.'));
    }

    private AuthProperties properties() {
        AuthProperties properties = new AuthProperties();
        properties.setBanner(false);
        properties.setTokenName("token");
        properties.setTimeout(1800);
        properties.setTokenSecret("test-token-secret-for-extra-info-size!!");
        return properties;
    }
}
