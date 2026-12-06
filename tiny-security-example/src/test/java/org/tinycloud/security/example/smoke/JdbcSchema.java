package org.tinycloud.security.example.smoke;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/**
 * JDBC 冒烟测试的库准备。
 *
 * <p>连接信息默认取本机 127.0.0.1:3306、root/123654，可用系统属性覆盖：
 * {@code -Dsmoke.mysql.host}、{@code -Dsmoke.mysql.port}、{@code -Dsmoke.mysql.user}、
 * {@code -Dsmoke.mysql.password}。</p>
 *
 * <p>这里只负责建库、并把会话表删掉——建表交给应用自己完成
 * （{@code tiny-security.jdbc-init-schema=true}），这样冒烟测试验证的就是框架的自动建表能力，
 * 而不是测试自己写的一套 DDL。</p>
 *
 * @author llllllxy
 */
final class JdbcSchema {

    static final String DATABASE = "tiny-security-example";

    private static final String PARAMS =
            "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=Asia/Shanghai&characterEncoding=utf8";

    private JdbcSchema() {
    }

    static String host() {
        return System.getProperty("smoke.mysql.host", "127.0.0.1");
    }

    static String port() {
        return System.getProperty("smoke.mysql.port", "3306");
    }

    static String user() {
        return System.getProperty("smoke.mysql.user", "root");
    }

    static String password() {
        return System.getProperty("smoke.mysql.password", "123654");
    }

    /**
     * 不含库名的连接串，用于建库。
     *
     * @return JDBC URL
     */
    static String serverUrl() {
        return "jdbc:mysql://" + host() + ":" + port() + "/" + PARAMS;
    }

    /**
     * 业务库连接串。
     *
     * @return JDBC URL
     */
    static String databaseUrl() {
        return "jdbc:mysql://" + host() + ":" + port() + "/" + DATABASE + PARAMS;
    }

    /**
     * 建库并删除会话表，可重复执行。
     *
     * @throws Exception 初始化失败
     */
    static void init() throws Exception {
        Class.forName("com.mysql.cj.jdbc.Driver");
        try (Connection connection = DriverManager.getConnection(serverUrl(), user(), password());
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE DATABASE IF NOT EXISTS `" + DATABASE
                    + "` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci");
        }

        // 故意删表：应用启动时会按 tiny-security.jdbc-init-schema=true 自动重建
        try (Connection connection = DriverManager.getConnection(databaseUrl(), user(), password());
             Statement statement = connection.createStatement()) {
            statement.execute("DROP TABLE IF EXISTS `t_auth_storage`");
        }
    }
}
