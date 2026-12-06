package org.tinycloud.security.support;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.tinycloud.security.exception.MissingSessionRepositoryException;

/**
 * 会话存储缺失的启动失败分析器。
 *
 * <p>把 {@link MissingSessionRepositoryException} 渲染成 Spring Boot 标准的启动失败报告，
 * 而不是让它淹没在 Bean 创建的异常堆栈里：</p>
 *
 * <pre>
 * ***************************
 * APPLICATION FAILED TO START
 * ***************************
 *
 * Description:
 *
 * 未找到会话存储实现（SessionRepository），当前 tiny-security.store-type=redis。...
 *
 * Action:
 *
 * 请引入 store-type 对应的依赖（或把 tiny-security.store-type 改为 single），然后重启应用。
 * </pre>
 *
 * <p>注册在 {@code META-INF/spring.factories} 的 {@code FailureAnalyzer} 下。</p>
 *
 * @author llllllxy
 */
public class MissingSessionRepositoryFailureAnalyzer
        extends AbstractFailureAnalyzer<MissingSessionRepositoryException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, MissingSessionRepositoryException cause) {
        return new FailureAnalysis(cause.getMessage(),
                "请引入 tiny-security.store-type 对应的依赖（或把 store-type 改为 single），然后重启应用。",
                cause);
    }
}
