package org.tinycloud.security.example.smoke;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.core.type.classreading.MetadataReader;
import org.springframework.core.type.classreading.MetadataReaderFactory;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.tinycloud.security.example.TinySecurityExampleApplication;
import org.tinycloud.security.provider.AuthProvider;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实存储冒烟测试基类。
 *
 * <p>每个用例都启动一个真实的内嵌 Tomcat（随机端口），用 HTTP 请求走完整链路，
 * 与生产环境的调用方式一致。会话存储由子类通过 {@link #storeArgs()} 指定。</p>
 *
 * <p>这些用例需要本机的 Redis / MySQL，默认不参与构建（{@code @Tag("smoke")}），
 * 用 {@code mvn -pl tiny-security-example -Psmoke test} 单独执行。</p>
 *
 * @author llllllxy
 */
@Tag("smoke")
public abstract class StoreSmokeSupport {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final TestRestTemplate rest = new TestRestTemplate();

    private final List<ConfigurableApplicationContext> contexts = new ArrayList<ConfigurableApplicationContext>();

    /**
     * 会话存储相关的启动参数。
     *
     * @return 参数数组
     */
    protected abstract String[] storeArgs();

    /**
     * 该存储是否跨实例共享会话。
     *
     * @return true 表示多个实例看到同一份会话
     */
    protected abstract boolean sharedAcrossInstances();

    /**
     * 存储名称，用于断言失败时的提示。
     *
     * @return 名称
     */
    protected abstract String storeName();

    /**
     * 当前用例的主实例。
     */
    protected ConfigurableApplicationContext primary;

    /**
     * 主实例端口。
     */
    protected int port;

    @BeforeEach
    void startPrimaryInstance() {
        primary = startApp();
        port = portOf(primary);
        // 真实存储会跨用例保留会话，每个用例开始前先清空两个内置账号
        cleanSessions(primary);
    }

    @AfterEach
    void stopAllInstances() {
        for (int i = contexts.size() - 1; i >= 0; i--) {
            ConfigurableApplicationContext context = contexts.get(i);
            if (context.isActive()) {
                // 外部存储会保留数据，用例结束后清掉，避免污染下一次运行
                try {
                    cleanSessions(context);
                } catch (Exception ignored) {
                    // 清理失败不影响用例结论
                }
            }
            try {
                context.close();
            } catch (Exception ignored) {
                // 关闭失败不影响用例结论
            }
        }
        contexts.clear();
    }

    // ------------------------------------------------------------------
    // 公共场景
    // ------------------------------------------------------------------

    @Test
    @DisplayName("登录、鉴权、权限校验、注销的完整链路")
    void loginAndAuthorize() {
        String adminToken = login("admin");

        HttpResult me = get("/auth/me", adminToken);
        assertEquals(200, me.getStatus(), storeName() + " 读取当前会话失败：" + me.getRaw());
        assertEquals("admin", me.getData().path("loginId").asText());

        HttpResult list = get("/user/list", adminToken);
        assertEquals(200, list.getStatus(), storeName() + " 用户列表失败：" + list.getRaw());
        assertTrue(list.getData().isArray());

        assertEquals(200, delete("/user/user", adminToken).getStatus());

        String userToken = login("user");
        assertEquals(200, get("/user/list", userToken).getStatus());
        assertEquals(403, delete("/user/admin", userToken).getStatus(), "普通用户不应有删除权限");
        assertEquals(403, get("/admin/role/list", userToken).getStatus(), "普通用户不应有 admin 角色");
        assertEquals(200, get("/public/hello", null).getStatus(), "公开接口不应要求 token");
        assertEquals(401, get("/auth/me", null).getStatus(), "未登录应返回 401");

        assertEquals(200, postForm("/auth/logout", null, adminToken).getStatus());
        assertEquals(401, get("/auth/me", adminToken).getStatus(), "注销后 token 应立即失效");
    }

    @Test
    @DisplayName("并发登录超过上限返回 409")
    void concurrentLoginLimit() {
        login("admin");
        login("admin");

        HttpResult third = postForm("/auth/login", form("username", "admin", "password", "123456"), null);
        assertEquals(409, third.getStatus(), storeName() + " 未触发并发登录上限：" + third.getRaw());
        assertEquals(409, third.getBody().path("code").asInt());
    }

    @Test
    @DisplayName("在线列表可见，按 sessionId 定向踢人只影响一个会话")
    void onlineSessionsAndKick() {
        String adminToken = login("admin");
        String userToken = login("user");

        HttpResult online = get("/online/list", adminToken);
        assertEquals(200, online.getStatus(), online.getRaw());
        assertEquals(2, online.getData().path("onlineUserCount").asInt(), storeName() + " 在线人数不正确");

        JsonNode sessions = online.getData().path("sessions");
        String userSessionId = null;
        for (JsonNode session : sessions) {
            if ("user".equals(session.path("loginId").asText())) {
                userSessionId = session.path("sessionId").asText();
            }
            assertTrue(!session.has("credentials"), "在线列表不能泄露凭证");
        }
        assertNotNull(userSessionId, "在线列表里没有 user 的会话");

        assertEquals(200, delete("/online/session/user/" + userSessionId, adminToken).getStatus());
        assertEquals(401, get("/auth/me", userToken).getStatus(), "被踢的会话应失效");
        assertEquals(200, get("/auth/me", adminToken).getStatus(), "其他会话不应受影响");
    }

    @Test
    @DisplayName("多实例场景：会话是否跨实例共享")
    void crossInstanceVisibility() {
        ConfigurableApplicationContext second = startApp();
        int secondPort = portOf(second);

        String token = login("admin");

        HttpResult fromSecond = get(secondPort, "/auth/me", token);
        if (sharedAcrossInstances()) {
            assertEquals(200, fromSecond.getStatus(), storeName() + " 应支持跨实例共享会话：" + fromSecond.getRaw());

            assertEquals(200, postForm(secondPort, "/auth/logout", null, token).getStatus());
            assertEquals(401, get("/auth/me", token).getStatus(), "在另一个实例注销后，本实例也应失效");
        } else {
            assertEquals(401, fromSecond.getStatus(), storeName() + " 是本地存储，不应跨实例共享会话");
        }
    }

    @Test
    @DisplayName("会话到期后自动失效")
    void sessionExpires() throws Exception {
        // 单独起一个 timeout=2 秒的实例，避免影响其他用例
        ConfigurableApplicationContext shortLived = startApp("--tiny-security.timeout=2");
        int shortPort = portOf(shortLived);

        String token = login(shortPort, "admin");
        assertEquals(200, get(shortPort, "/auth/me", token).getStatus());

        Thread.sleep(3000L);

        assertEquals(401, get(shortPort, "/auth/me", token).getStatus(), storeName() + " 的会话未按时过期");
    }

    @Test
    @DisplayName("同一账号多端登录：两个 token 都可用，在线人数按人去重")
    void multiDeviceSessions() {
        String first = login("admin");
        String second = login("admin");

        HttpResult online = get("/online/list", first);
        assertEquals(200, online.getStatus(), online.getRaw());
        assertEquals(1, online.getData().path("onlineUserCount").asInt(),
                "同一账号多端登录，在线人数应为 1（去重后的人数）");
        assertEquals(2, online.getData().path("sessionCount").asInt(), "应有两个会话");

        assertEquals(200, get("/auth/me", first).getStatus());
        assertEquals(200, get("/auth/me", second).getStatus());

        String sessionId = online.getData().path("sessions").get(0).path("sessionId").asText();
        assertEquals(200, delete("/online/session/admin/" + sessionId, second).getStatus());

        int alive = 0;
        if (get("/auth/me", first).getStatus() == 200) {
            alive++;
        }
        if (get("/auth/me", second).getStatus() == 200) {
            alive++;
        }
        assertEquals(1, alive, "踢掉一个会话后，应恰好剩一个会话可用");
    }

    @Test
    @DisplayName("应用重启后的会话保留行为符合存储特性")
    void sessionAfterRestart() {
        String token = login("admin");

        primary.close();
        ConfigurableApplicationContext restarted = startApp();
        int status = get(portOf(restarted), "/auth/me", token).getStatus();

        if (sharedAcrossInstances()) {
            assertEquals(200, status, storeName() + " 是外部存储，重启后会话应仍然有效");
        } else {
            assertEquals(401, status, storeName() + " 是本地存储，重启后会话应失效");
        }
    }

    @Test
    @DisplayName("并发上限的跨实例语义符合存储特性")
    void concurrentLimitAcrossInstances() {
        ConfigurableApplicationContext second = startApp();
        int secondPort = portOf(second);

        String firstToken = login("admin");
        login("admin");

        HttpResult third = postForm(secondPort, "/auth/login", form("username", "admin", "password", "123456"), null);

        if (sharedAcrossInstances()) {
            assertEquals(409, third.getStatus(), storeName() + " 的并发上限应跨实例生效：" + third.getRaw());
        } else {
            // 本地存储的计数器在每个实例里各有一份，另一个实例看不到前两次登录
            assertEquals(200, third.getStatus(), storeName() + " 的并发上限只在单实例内生效：" + third.getRaw());

            HttpResult secondOnline = get(secondPort, "/online/list", third.getData().asText());
            assertEquals(200, secondOnline.getStatus(), secondOnline.getRaw());
            assertEquals(1, secondOnline.getData().path("onlineUserCount").asInt(),
                    "第二个实例应只看到自己那一个会话");

            HttpResult firstOnline = get("/online/list", firstToken);
            assertEquals(2, firstOnline.getData().path("sessionCount").asInt(),
                    "第一个实例应保留自己的两个会话");
        }
    }

    // ------------------------------------------------------------------
    // 工具方法
    // ------------------------------------------------------------------

    /**
     * 启动一个应用实例。
     *
     * @param extraArgs 额外的命令行参数
     * @return 应用上下文
     */
    protected ConfigurableApplicationContext startApp(String... extraArgs) {
        List<String> args = new ArrayList<String>();
        args.add("--server.port=0");
        args.add("--spring.main.banner-mode=off");
        args.add("--tiny-security.banner=false");
        args.add("--logging.level.root=WARN");
        for (String arg : storeArgs()) {
            args.add(arg);
        }
        for (String arg : extraArgs) {
            args.add(arg);
        }

        ConfigurableApplicationContext context = new SpringApplicationBuilder(TinySecurityExampleApplication.class)
                .initializers(new ApplicationContextInitializer<ConfigurableApplicationContext>() {
                    @Override
                    public void initialize(ConfigurableApplicationContext applicationContext) {
                        // Spring Boot 2.7 没有 3.x 的 ExcludeFilterApplicationContextInitializer，
                        // 手动启动的上下文会把测试类里的 @TestConfiguration 一起扫进来（示例的冒烟测试正是手动启动），
                        // 导致 UrlPermModeTest 的 AuthorizationInfoGet 顶掉示例自己的实现、在线接口 403。
                        // 这里补一个排除过滤器，让组件扫描跳过 @TestConfiguration。
                        ((ConfigurableListableBeanFactory) applicationContext.getBeanFactory())
                                .registerSingleton("smokeTypeExcludeFilter", new TestConfigurationExcludeFilter());
                    }
                })
                .run(args.toArray(new String[0]));
        contexts.add(context);
        return context;
    }

    /**
     * 获取实例端口。
     *
     * @param context 应用上下文
     * @return 端口
     */
    protected int portOf(ConfigurableApplicationContext context) {
        return ((ServletWebServerApplicationContext) context).getWebServer().getPort();
    }

    /**
     * 清空内置账号的会话。
     *
     * @param context 应用上下文
     */
    protected void cleanSessions(ConfigurableApplicationContext context) {
        AuthProvider provider = context.getBean(AuthProvider.class);
        provider.deleteByLoginId("admin");
        provider.deleteByLoginId("user");
    }

    /**
     * 登录并返回 token。
     *
     * @param username 账号
     * @return 带 Bearer 前缀的 token
     */
    protected String login(String username) {
        HttpResult result = postForm("/auth/login", form("username", username, "password", "123456"), null);
        assertEquals(200, result.getStatus(), storeName() + " 登录失败：" + result.getRaw());
        assertEquals(200, result.getBody().path("code").asInt(), storeName() + " 登录失败：" + result.getRaw());
        String token = result.getData().asText();
        assertTrue(token.startsWith("Bearer "), "token 应带 Bearer 前缀：" + token);
        return token;
    }

    /**
     * 登录（指定端口），用于多实例场景。
     *
     * @param targetPort 端口
     * @param username   账号
     * @return token
     */
    protected String login(int targetPort, String username) {
        HttpResult result = postForm(targetPort, "/auth/login",
                form("username", username, "password", "123456"), null);
        assertEquals(200, result.getStatus(), storeName() + " 登录失败：" + result.getRaw());
        assertEquals(200, result.getBody().path("code").asInt(), storeName() + " 登录失败：" + result.getRaw());
        return result.getData().asText();
    }

    protected HttpResult get(String path, String token) {
        return get(port, path, token);
    }

    protected HttpResult get(int targetPort, String path, String token) {
        return exchange(targetPort, HttpMethod.GET, path, null, token);
    }

    protected HttpResult delete(String path, String token) {
        return exchange(port, HttpMethod.DELETE, path, null, token);
    }

    protected HttpResult postForm(String path, MultiValueMap<String, String> form, String token) {
        return postForm(port, path, form, token);
    }

    protected HttpResult postForm(int targetPort, String path, MultiValueMap<String, String> form, String token) {
        return exchange(targetPort, HttpMethod.POST, path, form, token);
    }

    private HttpResult exchange(int targetPort, HttpMethod method, String path,
                                MultiValueMap<String, String> form, String token) {
        HttpHeaders headers = new HttpHeaders();
        if (token != null) {
            headers.add("token", token);
        }
        HttpEntity<?> entity;
        if (form == null) {
            entity = new HttpEntity<Object>(headers);
        } else {
            headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
            entity = new HttpEntity<MultiValueMap<String, String>>(form, headers);
        }

        String url = "http://127.0.0.1:" + targetPort + path;
        ResponseEntity<String> response = rest.exchange(url, method, entity, String.class);
        String raw = response.getBody();
        JsonNode body = null;
        if (raw != null && !raw.isEmpty()) {
            try {
                body = MAPPER.readTree(raw);
            } catch (Exception ignored) {
                body = null;
            }
        }
        return new HttpResult(response.getStatusCode().value(), body, raw);
    }

    /**
     * 构造表单。
     *
     * @param keyValues key/value 交替出现
     * @return 表单
     */
    protected MultiValueMap<String, String> form(String... keyValues) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<String, String>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            form.add(keyValues[i], keyValues[i + 1]);
        }
        return form;
    }

    /**
     * 排除 {@code @TestConfiguration} 的类型过滤器。
     *
     * <p>Spring Boot 2.7 的 {@code TestTypeExcludeFilter} 是包私有的，无法直接复用，
     * 这里实现等价逻辑：凡是标注了 {@code @TestConfiguration} 的类都不参与组件扫描。</p>
     */
    static class TestConfigurationExcludeFilter extends TypeExcludeFilter {

        private static final String TEST_CONFIGURATION =
                "org.springframework.boot.test.context.TestConfiguration";

        @Override
        public boolean match(MetadataReader metadataReader, MetadataReaderFactory metadataReaderFactory) {
            return metadataReader.getAnnotationMetadata().isAnnotated(TEST_CONFIGURATION);
        }
    }

    /**
     * HTTP 结果。
     */
    protected static class HttpResult {

        private final int status;

        private final JsonNode body;

        private final String raw;

        HttpResult(int status, JsonNode body, String raw) {
            this.status = status;
            this.body = body;
            this.raw = raw;
        }

        int getStatus() {
            return status;
        }

        JsonNode getBody() {
            return body;
        }

        JsonNode getData() {
            return body == null ? null : body.path("data");
        }

        String getRaw() {
            return raw;
        }
    }
}
