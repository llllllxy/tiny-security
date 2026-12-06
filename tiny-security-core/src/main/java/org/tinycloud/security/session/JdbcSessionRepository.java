package org.tinycloud.security.session;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.util.Assert;
import org.tinycloud.security.context.LoginSubject;
import org.tinycloud.security.exception.ConcurrentLoginOverLimitException;
import org.tinycloud.security.util.JsonUtil;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

/**
 * JDBC 会话仓储实现
 *
 * @author liuxingyu01
 * @since 2026-04-28
 */
public class JdbcSessionRepository implements SessionRepository, DisposableBean {
    private static final Logger log = LoggerFactory.getLogger(JdbcSessionRepository.class);

    private final JdbcTemplate jdbcTemplate;
    private final String tableName;

    /**
     * 用于定时执行数据清理的线程池
     */
    private volatile ScheduledExecutorService executorService;
    /**
     * 基础初始延迟：10分钟
     */
    private static final long INITIAL_DELAY_BASE = 10 * 60 * 1000;
    /**
     * 最大随机延迟：6000秒
     */
    private static final int RANDOM_DELAY_MAX_SECONDS = 6000;
    /**
     * 定时任务执行周期：24小时（毫秒）
     */
    private static final long PERIOD = 24 * 60 * 60 * 1000;

    /**
     * 构造 JDBC 会话仓储并启动清理线程。
     *
     * @param jdbcTemplate JDBC 模板
     * @param tableName    会话表名
     */
    public JdbcSessionRepository(JdbcTemplate jdbcTemplate, String tableName) {
        Assert.hasText(tableName, "The tableName cannot be empty!");
        // 表名来自配置（无用户输入，注入面极小），但仍做白名单校验，杜绝任何形式的 SQL 拼接注入。
        // 允许：字母/下划线/数字开头，可含点号以支持 schema.table 形式（如 dbo.t_auth_storage）
        if (!tableName.matches("^[a-zA-Z_][a-zA-Z0-9_.]*$")) {
            throw new IllegalArgumentException("Invalid tableName '" + tableName + "', only letters, digits, '_' and '.' are allowed, and must start with a letter or '_'");
        }
        this.jdbcTemplate = jdbcTemplate;
        this.tableName = tableName;
        this.initCleanThread();
    }

    /**
     * 保存会话记录。
     */
    @Override
    public boolean save(LoginSubject subject, int timeoutSeconds, int maxConcurrentLogins) {
        Assert.notNull(subject, "The subject cannot be null!");
        Assert.hasText(subject.getCredentials(), "The credentials cannot be empty!");
        Assert.notNull(subject.getLoginId(), "The loginId cannot be null!");
        try {
            boolean canLogin = checkMaxLoginLimit(subject.getLoginId(), maxConcurrentLogins);
            if (!canLogin) {
                throw new ConcurrentLoginOverLimitException("Maximum concurrent logins (" + maxConcurrentLogins + ") reached for the account; further logins are prohibited!");
            }
            String sql = "INSERT INTO " + tableName + " (credentials,login_id,login_subject,credentials_expire_time) VALUES (?,?,?,?)";
            int num = jdbcTemplate.update(
                    sql,
                    subject.getCredentials(),
                    normalizeLoginId(subject.getLoginId()),
                    JsonUtil.writeValueAsString(subject),
                    subject.getLoginExpireTime()
            );
            return num > 0;
        } catch (ConcurrentLoginOverLimitException ex) {
            throw ex;
        } catch (DuplicateKeyException e) {
            // 表上有 credentials 唯一约束：主键冲突即凭证碰撞，必须明确失败，绝不能覆盖掉另一个用户的会话
            log.error("JdbcSessionRepository save failed: credentials collision detected, the generated token already exists!");
            return false;
        } catch (Exception e) {
            log.error("JdbcSessionRepository save failed, Exception：", e);
            return false;
        }
    }

    /**
     * 检查指定凭证是否有效。
     */
    @Override
    public boolean checkByCredentials(String credentials) {
        Assert.hasText(credentials, "The credentials cannot be empty!");
        try {
            String sql = "SELECT credentials_expire_time FROM " + tableName + " WHERE credentials = ? AND credentials_expire_time > ?";
            List<Map<String, Object>> resultList = this.jdbcTemplate.queryForList(sql, credentials, System.currentTimeMillis());
            return !resultList.isEmpty();
        } catch (Exception e) {
            log.error("JdbcSessionRepository checkByCredentials failed, Exception: ", e);
            return false;
        }
    }

    /**
     * 根据凭证读取登录主体。
     */
    @Override
    public LoginSubject getSubject(String credentials) {
        Assert.hasText(credentials, "The credentials cannot be empty!");
        try {
            String sql = "SELECT login_subject FROM " + tableName + " WHERE credentials = ? AND credentials_expire_time > ?";
            List<Map<String, Object>> resultList = this.jdbcTemplate.queryForList(sql, credentials, System.currentTimeMillis());
            if (!resultList.isEmpty()) {
                Object value = resultList.get(0).get("login_subject");
                return value == null ? null : JsonUtil.readValue(value.toString(), LoginSubject.class);
            }
            return null;
        } catch (Exception e) {
            log.error("JdbcSessionRepository getSubject failed, Exception：", e);
            return null;
        }
    }

    /**
     * 刷新指定凭证会话。
     */
    @Override
    public boolean refreshByCredentials(String credentials, LoginSubject subject, int timeoutSeconds) {
        Assert.hasText(credentials, "The credentials cannot be empty!");
        try {
            String sql = "UPDATE " + tableName + " SET credentials_expire_time = ?, login_subject = ? WHERE credentials = ?";
            int num = jdbcTemplate.update(sql, subject.getLoginExpireTime(), JsonUtil.writeValueAsString(subject), credentials);
            return num > 0;
        } catch (Exception e) {
            log.error("JdbcSessionRepository refreshByCredentials failed, Exception: ", e);
            return false;
        }
    }

    /**
     * 删除指定凭证会话。
     */
    @Override
    public boolean deleteByCredentials(String credentials) {
        Assert.hasText(credentials, "The credentials cannot be empty!");
        try {
            String sql = "DELETE FROM " + tableName + " WHERE credentials = ?";
            int num = jdbcTemplate.update(sql, credentials);
            return num > 0;
        } catch (Exception e) {
            log.error("JdbcSessionRepository deleteByCredentials failed, Exception: ", e);
            return false;
        }
    }

    /**
     * 删除指定账号下全部会话。
     */
    @Override
    public boolean deleteByLoginId(Object loginId) {
        Assert.notNull(loginId, "The loginId cannot be null!");
        try {
            String sql = "DELETE FROM " + tableName + " WHERE login_id = ?";
            // 幂等语义：无论是否有会话被删除，只要操作正常完成即视为成功
            jdbcTemplate.update(sql, normalizeLoginId(loginId));
            return true;
        } catch (Exception e) {
            log.error("JdbcSessionRepository deleteByLoginId failed, Exception: ", e);
            return false;
        }
    }

    /**
     * 统计指定账号有效在线会话数。
     */
    @Override
    public int countValidOnlineSessions(Object loginId) {
        String sql = "SELECT COUNT(1) FROM " + tableName + " WHERE login_id = ? AND credentials_expire_time > ?";
        try {
            Long count = jdbcTemplate.queryForObject(sql, Long.class, normalizeLoginId(loginId), System.currentTimeMillis());
            return count == null ? 0 : count.intValue();
        } catch (Exception e) {
            log.error("JdbcSessionRepository countValidOnlineSessions failed", e);
            return 0;
        }
    }

    /**
     * 获取指定账号下全部有效（未过期）会话凭证。
     * <p>与 {@link #countValidOnlineSessions(Object)} 口径一致：按字符串化的 login_id
     * 精确匹配，且只取 credentials_expire_time 大于当前时间的行。
     */
    @Override
    public List<String> getCredentialsByLoginId(Object loginId) {
        Assert.notNull(loginId, "The loginId cannot be null!");
        String sql = "SELECT credentials FROM " + tableName + " WHERE login_id = ? AND credentials_expire_time > ?";
        try {
            List<String> credentialsList = jdbcTemplate.queryForList(sql, String.class,
                    normalizeLoginId(loginId), System.currentTimeMillis());
            return credentialsList == null ? new ArrayList<>() : credentialsList;
        } catch (Exception e) {
            log.error("JdbcSessionRepository getCredentialsByLoginId failed", e);
            return new ArrayList<>();
        }
    }

    /**
     * 获取全部在线账号ID（去重）。
     *
     * <p><b>为什么 jdbc 是四种仓储里最轻松的一个</b>：会话本身就有 {@code login_id} 列与
     * {@code credentials_expire_time} 列，"谁在线"直接是表上的一次查询，不需要任何额外索引结构
     * —— 而 redis 仓储为此只能 SCAN 整个 key 空间。
     *
     * <p>用 {@code DISTINCT} 去掉多端登录产生的重复行（一个账号 3 个会话只返回 1 个账号）。
     *
     * <p><b>索引建议</b>：在线账号量较大时，建议在 {@code (credentials_expire_time)} 或
     * {@code (login_id, credentials_expire_time)} 上建索引，避免每次查询全表扫描
     * —— 过期的历史会话行由清理线程（见 {@link #clean()}）按 24 小时周期删除，
     * 在此之前它们是留在表里的。
     *
     * @return 存在有效会话的账号ID列表（去重，元素为 String）；无在线账号或查询失败时返回空列表
     */
    @Override
    public List<Object> getOnlineLoginIds() {
        String sql = "SELECT DISTINCT login_id FROM " + tableName + " WHERE credentials_expire_time > ?";
        try {
            List<String> loginIdList = jdbcTemplate.queryForList(sql, String.class, System.currentTimeMillis());
            return loginIdList == null ? new ArrayList<>() : new ArrayList<>(loginIdList);
        } catch (Exception e) {
            log.error("JdbcSessionRepository getOnlineLoginIds failed", e);
            return new ArrayList<>();
        }
    }

    /**
     * 统计在线账号数（去重）。
     *
     * <p>覆写默认实现（{@code getOnlineLoginIds().size()}）：把 {@code COUNT(DISTINCT login_id)}
     * 下推到数据库执行，<b>不必把全量账号列表拉回应用</b>——在线账号多时省掉一次大结果集传输与
     * 一次全量去重，也让"只看人数不看名单"的场景（如首页显示在线人数）成本可控。
     *
     * @return 在线账号数；无人在线或查询失败时返回 0
     */
    @Override
    public int countOnlineUsers() {
        String sql = "SELECT COUNT(DISTINCT login_id) FROM " + tableName + " WHERE credentials_expire_time > ?";
        try {
            Long count = jdbcTemplate.queryForObject(sql, Long.class, System.currentTimeMillis());
            return count == null ? 0 : count.intValue();
        } catch (Exception e) {
            log.error("JdbcSessionRepository countOnlineUsers failed", e);
            return 0;
        }
    }

    /**
     * 统一将登录ID转为字符串再绑定到 login_id（varchar）列。
     * loginId 允许是 Number 或 String，若按 Number 原样绑定会触发数据库隐式转换：
     * MySQL 上导致 login_id 索引失效，严格类型数据库（PostgreSQL 等）直接报错被吞掉后
     * 表现为统计恒为 0、踢人失效，数字转换还可能造成 "0123" 与 123 的跨账号误匹配。
     */
    private String normalizeLoginId(Object loginId) {
        return String.valueOf(loginId);
    }

    /**
     * 判断账号是否达到并发登录上限。
     */
    private boolean checkMaxLoginLimit(Object loginId, int maxConcurrentLogins) {
        if (maxConcurrentLogins <= 0) {
            return true;
        }
        int currentOnlineCount = countValidOnlineSessions(loginId);
        log.debug("账号{}当前有效在线人数：{}，最大限制：{}", loginId, currentOnlineCount, maxConcurrentLogins);
        return currentOnlineCount < maxConcurrentLogins;
    }

    /**
     * 初始化清理线程
     */
    private void initCleanThread() {
        if (this.executorService == null) {
            synchronized (JdbcSessionRepository.class) {
                if (this.executorService == null) {
                    this.executorService = Executors.newScheduledThreadPool(1);
                    long randomDelaySeconds = ThreadLocalRandom.current().nextInt(RANDOM_DELAY_MAX_SECONDS);
                    long initialDelay = INITIAL_DELAY_BASE + randomDelaySeconds * 1000L;
                    this.executorService.scheduleAtFixedRate(() -> {
                        log.debug("JdbcSessionRepository clean execute at: {}", LocalDateTime.now());
                        this.clean();
                    }, initialDelay, PERIOD, TimeUnit.MILLISECONDS);
                }
            }
        }
    }

    /**
     * 执行过期会话清理。
     */
    private void clean() {
        try {
            String sql = "DELETE FROM " + tableName + " WHERE credentials_expire_time < ?";
            int num = jdbcTemplate.update(sql, System.currentTimeMillis());
            log.debug("JdbcSessionRepository clean num: {}", num);
        } catch (Exception e) {
            log.error("JdbcSessionRepository clean failed, Exception: ", e);
        }
    }

    /**
     * 在 Spring 容器关闭时停止过期会话清理线程，防止线程泄露。
     */
    @Override
    public void destroy() {
        ScheduledExecutorService executor = this.executorService;
        if (executor != null) {
            executor.shutdownNow();
        }
    }
}
