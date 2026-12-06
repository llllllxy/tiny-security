package org.tinycloud.security.example.smoke;

import org.junit.jupiter.api.DisplayName;

/**
 * 单机内存存储（默认）。
 *
 * <p>验证框架在最小依赖下的行为：不共享、不持久，但所有功能语义与其他存储一致。</p>
 *
 * @author llllllxy
 */
class SingleStoreSmokeTest extends StoreSmokeSupport {

    @Override
    protected String[] storeArgs() {
        return new String[]{"--tiny-security.store-type=single"};
    }

    @Override
    protected boolean sharedAcrossInstances() {
        return false;
    }

    @Override
    protected String storeName() {
        return "single";
    }

    @Override
    @DisplayName("single：登录、鉴权、权限校验、注销的完整链路")
    void loginAndAuthorize() {
        super.loginAndAuthorize();
    }
}
