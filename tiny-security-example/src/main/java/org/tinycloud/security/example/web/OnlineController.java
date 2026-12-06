package org.tinycloud.security.example.web;

import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.tinycloud.security.annotation.RequiresRoles;
import org.tinycloud.security.example.common.ApiResponse;
import org.tinycloud.security.provider.AuthProvider;
import org.tinycloud.security.session.OnlineSession;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 在线用户管理示例。
 *
 * <p>在线查询和踢人都只允许 admin 角色。踢人接口必须与列表接口做同等权限校验——
 * 列表里返回的 {@code sessionId} 虽然只是凭证摘要，但拿到它就能定位并踢掉对应会话。</p>
 *
 * @author llllllxy
 */
@RestController
@RequestMapping("/online")
public class OnlineController {

    private final AuthProvider authProvider;

    public OnlineController(AuthProvider authProvider) {
        this.authProvider = authProvider;
    }

    /**
     * 查询在线用户和会话明细。
     *
     * <p>返回的 {@link OnlineSession} 只含 sessionId（凭证摘要），不含凭证本身。</p>
     *
     * @return 在线人数、账号列表、会话列表
     */
    @RequiresRoles("admin")
    @GetMapping("/list")
    public ApiResponse<Object> list() {
        List<OnlineSession> sessions = authProvider.getOnlineSessions();
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("onlineUserCount", authProvider.countOnlineUsers());
        data.put("loginIds", authProvider.getOnlineLoginIds());
        data.put("sessionCount", sessions.size());
        data.put("sessions", sessions);
        return ApiResponse.ok(data);
    }

    /**
     * 踢掉某个账号的全部会话。
     *
     * @param loginId 账号
     * @return 操作结果
     */
    @RequiresRoles("admin")
    @DeleteMapping("/{loginId}")
    public ApiResponse<Object> kickByLoginId(@PathVariable("loginId") String loginId) {
        boolean removed = authProvider.deleteByLoginId(loginId);
        return ApiResponse.ok(removed ? "该账号的全部会话已注销" : "该账号当前没有有效会话", loginId);
    }

    /**
     * 只踢掉某个账号的一个会话，同账号的其他设备不受影响。
     *
     * @param loginId   账号
     * @param sessionId 会话摘要
     * @return 操作结果
     */
    @RequiresRoles("admin")
    @DeleteMapping("/session/{loginId}/{sessionId}")
    public ApiResponse<Object> kickBySessionId(@PathVariable("loginId") String loginId,
                                               @PathVariable("sessionId") String sessionId) {
        boolean removed = authProvider.deleteBySessionId(loginId, sessionId);
        return ApiResponse.ok(removed ? "该会话已注销" : "会话不存在或已失效", sessionId);
    }
}
