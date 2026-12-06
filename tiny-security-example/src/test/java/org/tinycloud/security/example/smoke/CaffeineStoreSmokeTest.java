package org.tinycloud.security.example.smoke;

import org.junit.jupiter.api.DisplayName;

/**
 * Caffeine 本地缓存存储。
 *
 * <p>同样是进程内存储，额外验证 caffeine 作为可选依赖时的自动装配。</p>
 *
 * @author llllllxy
 */
class CaffeineStoreSmokeTest extends StoreSmokeSupport {

    @Override
    protected String[] storeArgs() {
        return new String[]{
                "--tiny-security.store-type=caffeine",
                "--tiny-security.caffeine-maximum-size=1000"
        };
    }

    @Override
    protected boolean sharedAcrossInstances() {
        return false;
    }

    @Override
    protected String storeName() {
        return "caffeine";
    }

    @Override
    @DisplayName("caffeine：登录、鉴权、权限校验、注销的完整链路")
    void loginAndAuthorize() {
        super.loginAndAuthorize();
    }
}
