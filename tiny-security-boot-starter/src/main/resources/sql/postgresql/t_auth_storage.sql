-- tiny-security 会话表（PostgreSQL）
-- 与 MySQL 版的差异：
--   1. 自增列用 BIGSERIAL（PostgreSQL 9.x 起可用，不依赖 IDENTITY 语法）
--   2. 没有 MySQL 的 ON UPDATE CURRENT_TIMESTAMP，故不提供 updated_at 列
--      （该列框架并不读取，需要审计时请自行加触发器）
--   3. login_subject 用 VARCHAR(2000)，与 MySQL / Oracle 版统一为 2000 字符口径；
--      PostgreSQL 的 varchar 不限制上限，这里写 2000 是为了与框架的长度校验对齐
--
-- 注意：PostgreSQL 会把未加引号的标识符折叠成小写，tiny-security.table-name 请使用小写，
-- 例如 t_auth_storage；写成 T_AUTH_STORAGE 会找不到表。

DROP TABLE IF EXISTS t_auth_storage;

CREATE TABLE t_auth_storage
(
    id                      BIGSERIAL    NOT NULL,
    created_at              TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    credentials             VARCHAR(256) NOT NULL,
    login_id                VARCHAR(64)  NOT NULL,
    login_subject           VARCHAR(2000) NOT NULL,
    credentials_expire_time BIGINT       NOT NULL,
    CONSTRAINT pk_t_auth_storage PRIMARY KEY (id)
);

COMMENT ON TABLE t_auth_storage IS 'tiny-security 会话表';
COMMENT ON COLUMN t_auth_storage.credentials IS '会话凭证，全局唯一';
COMMENT ON COLUMN t_auth_storage.login_id IS '登录账号ID';
COMMENT ON COLUMN t_auth_storage.login_subject IS '登录主体 JSON';
COMMENT ON COLUMN t_auth_storage.credentials_expire_time IS '凭证过期时间（毫秒时间戳）';

-- credentials 唯一：用于凭证碰撞检测，冲突时登录必须失败而不是覆盖别人的会话
CREATE UNIQUE INDEX uk_t_auth_storage_credentials ON t_auth_storage (credentials);
-- 按账号踢人 / 统计在线人数
CREATE INDEX idx_t_auth_storage_login_id ON t_auth_storage (login_id);
-- 在线查询与过期清理
CREATE INDEX idx_t_auth_storage_expire_time ON t_auth_storage (credentials_expire_time);
