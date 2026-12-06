package org.tinycloud.security.example;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * tiny-security 示例工程启动类。
 *
 * <p>启动后即可用内置账号体验登录、会话校验、权限与角色校验、在线用户管理。</p>
 *
 * @author llllllxy
 */
@SpringBootApplication
public class TinySecurityExampleApplication {

    public static void main(String[] args) {
        SpringApplication.run(TinySecurityExampleApplication.class, args);
    }
}
