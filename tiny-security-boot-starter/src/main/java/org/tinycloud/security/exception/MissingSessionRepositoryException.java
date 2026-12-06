package org.tinycloud.security.exception;

/**
 * 会话存储实现缺失。
 *
 * <p>典型场景：{@code tiny-security.store-type} 配了 {@code redis} / {@code jdbc} / {@code caffeine}，
 * 但没有引入对应依赖，导致一个 {@code SessionRepository} 都装配不出来。</p>
 *
 * <p>单独定义异常类型而不是直接抛 {@link IllegalStateException}，是为了让
 * {@code MissingSessionRepositoryFailureAnalyzer} 能精确匹配，把提示渲染到
 * Spring Boot 的「APPLICATION FAILED TO START / Description」区块里。</p>
 *
 * @author llllllxy
 */
public class MissingSessionRepositoryException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    /**
     * 构造异常。
     *
     * @param message 错误信息
     */
    public MissingSessionRepositoryException(String message) {
        super(message);
    }
}
