package org.tinycloud.security.example.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.tinycloud.security.annotation.Ignore;
import org.tinycloud.security.example.common.ApiResponse;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 公开接口。
 *
 * <p>{@code @Ignore} 标在方法上即可跳过框架的会话校验，与在 {@code exclude-path} 里配置路径等效，
 * 区别是它跟着代码走，适合"这个接口本来就不需要登录"的场景。</p>
 *
 * @author llllllxy
 */
@RestController
@RequestMapping("/public")
public class PublicController {

    @Ignore
    @GetMapping("/hello")
    public ApiResponse<Object> hello() {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("message", "这是一个公开接口，不需要 token");
        data.put("hint", "@Ignore 标在方法或类上即可跳过会话校验");
        return ApiResponse.ok(data);
    }
}
