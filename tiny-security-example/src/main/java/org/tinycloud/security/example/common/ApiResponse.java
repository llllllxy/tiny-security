package org.tinycloud.security.example.common;

/**
 * 统一响应体。
 *
 * <p>示例自带的简单包装，仅用于演示，与框架本身无关。业务项目通常会有自己的 Result 类。</p>
 *
 * @param <T> 数据类型
 * @author llllllxy
 */
public class ApiResponse<T> {

    /**
     * 业务状态码，与 HTTP 状态码解耦
     */
    private int code;

    /**
     * 提示信息
     */
    private String msg;

    /**
     * 业务数据
     */
    private T data;

    public ApiResponse() {
    }

    public ApiResponse(int code, String msg, T data) {
        this.code = code;
        this.msg = msg;
        this.data = data;
    }

    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<T>(200, "操作成功", data);
    }

    public static <T> ApiResponse<T> ok(String msg, T data) {
        return new ApiResponse<T>(200, msg, data);
    }

    public static <T> ApiResponse<T> fail(int code, String msg) {
        return new ApiResponse<T>(code, msg, null);
    }

    public int getCode() {
        return code;
    }

    public void setCode(int code) {
        this.code = code;
    }

    public String getMsg() {
        return msg;
    }

    public void setMsg(String msg) {
        this.msg = msg;
    }

    public T getData() {
        return data;
    }

    public void setData(T data) {
        this.data = data;
    }
}
