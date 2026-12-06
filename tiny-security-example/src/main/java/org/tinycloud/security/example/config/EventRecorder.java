package org.tinycloud.security.example.config;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * 安全事件记录器。
 *
 * <p>把框架发布的事件记在内存里，测试据此断言事件确实被触发了。
 * 真实项目里这里通常是写审计日志或发消息。</p>
 *
 * @author llllllxy
 */
@Component
public class EventRecorder {

    private final List<Record> records = new CopyOnWriteArrayList<Record>();

    /**
     * 记录一条事件。
     *
     * @param type    事件类型
     * @param loginId 登录账号
     */
    public void record(String type, String loginId) {
        records.add(new Record(type, loginId));
    }

    /**
     * 清空记录。
     */
    public void clear() {
        records.clear();
    }

    /**
     * 统计某类事件的条数。
     *
     * @param type 事件类型
     * @return 条数
     */
    public int count(String type) {
        int total = 0;
        for (Record record : records) {
            if (record.getType().equals(type)) {
                total++;
            }
        }
        return total;
    }

    /**
     * 获取所有已记录的事件类型，按发生顺序。
     *
     * @return 事件类型列表
     */
    public List<String> types() {
        List<String> types = new ArrayList<String>();
        for (Record record : records) {
            types.add(record.getType());
        }
        return types;
    }

    /**
     * 一条事件记录。
     */
    public static class Record {

        private final String type;

        private final String loginId;

        public Record(String type, String loginId) {
            this.type = type;
            this.loginId = loginId;
        }

        public String getType() {
            return type;
        }

        public String getLoginId() {
            return loginId;
        }
    }
}
