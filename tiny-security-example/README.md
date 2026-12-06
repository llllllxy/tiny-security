# tiny-security-example

`tiny-security` 的可运行示例工程：一个真实的 Spring Boot Web 应用，引入 `tiny-security-boot3-starter`，
启动后即可体验登录、会话校验、权限与角色校验、在线用户管理。

配套文档见仓库根目录的 [README.md](../README.md)，本工程覆盖其中的「快速入门」主线用法。

## 1、环境要求

- JDK 17+
- Maven 3.6+
- 不需要 Redis、数据库或任何外部服务（示例使用 `store-type: single` 单机内存存储）

## 2、运行

在仓库根目录执行：

```bash
mvn clean package -DskipTests
java -jar tiny-security-example/target/tiny-security-example-1.5.2.jar
```

> jar 名里的版本号与根 `pom.xml` 的 `revision` 一致，升级版本后请替换。

也可以在 IDE 里直接运行 `TinySecurityExampleApplication`，或用 Maven 启动：

```bash
mvn -pl tiny-security-example spring-boot:run
```

启动后服务监听 `http://localhost:8080`。

## 3、内置账号

| 账号 | 密码 | 角色 | 权限码 |
|---|---|---|---|
| `admin` | `123456` | `admin` | `system:user:query`、`system:user:delete`、`system:role:query` |
| `user` | `123456` | `user` | `system:user:query` |

用户数据在 `MockUserRepository` 里，是写死的内存数据，示例不依赖数据库。
密码为明文比较，真实项目请用 `BCrypt.checkpw(password, hash)`。

## 4、接口

| 方法 | 路径 | 说明 | 需要的权限 |
|---|---|---|---|
| POST | `/auth/login` | 登录，返回 token | 无（配置在 `exclude-path` 中） |
| POST | `/auth/logout` | 注销当前会话 | 登录即可 |
| GET | `/auth/me` | 当前会话信息 | 登录即可 |
| GET | `/public/hello` | 公开接口，演示 `@Ignore` | 无 |
| GET | `/user/list` | 用户列表 | `system:user:query` |
| DELETE | `/user/{loginId}` | 删除用户（示例不真删） | `system:user:delete` |
| GET | `/admin/role/list` | 角色列表 | 角色 `admin` |
| GET | `/admin/check` | 代码方式判断权限和角色 | 登录即可 |
| GET | `/online/list` | 在线用户和会话明细 | 角色 `admin` |
| DELETE | `/online/{loginId}` | 踢掉该账号全部会话 | 角色 `admin` |
| DELETE | `/online/session/{loginId}/{sessionId}` | 踢掉指定会话 | 角色 `admin` |

## 5、用 curl 走一遍

### 5.1 登录

```bash
curl -s -X POST "http://localhost:8080/auth/login" \
     -d "username=admin&password=123456"
```

```json
{"code":200,"msg":"登录成功","data":"Bearer 5f2c...（省略）"}
```

返回的 token **已经带 `Bearer ` 前缀**，后续原样放进请求头即可。

### 5.2 携带 token 访问

```bash
TOKEN="Bearer 5f2c...（上一步的返回值）"

curl -s http://localhost:8080/auth/me -H "token: $TOKEN"
curl -s http://localhost:8080/user/list -H "token: $TOKEN"
```

### 5.3 不登录 / 权限不足

```bash
# 不带 token：401
curl -s -i http://localhost:8080/auth/me

# 先用 user 账号登录（user 只有查询权限）
USER_TOKEN=$(curl -s -X POST "http://localhost:8080/auth/login" \
     -d "username=user&password=123456" | sed -n 's/.*"data":"\([^"]*\)".*/\1/p')

# user 账号没有删除权限：403
curl -s -i -X DELETE http://localhost:8080/user/admin -H "token: $USER_TOKEN"
```

框架返回的异常响应体形如：

```json
{
  "success": false,
  "code": 403,
  "message": "无权限访问！",
  "msg": "无权限访问！",
  "path": "/user/admin",
  "timestamp": 1733400000000
}
```

HTTP 状态码默认与 `code` 一致（401 / 403 / 409 / 500），可通过
`tiny-security.force-http-status-200=true` 改为统一返回 200。

### 5.4 并发登录限制

示例配置了 `max-concurrent-logins: 2`，同一账号第 3 次登录会返回 409。
上限是**累计**的，所以先清掉 user 已有会话，保证从 0 开始：

```bash
# 清掉 user 的会话（会连带让 5.3 里的 USER_TOKEN 失效，admin 的 TOKEN 不受影响）
curl -s -X DELETE http://localhost:8080/online/user -H "token: $TOKEN"

# 第 1、2 次：200
curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:8080/auth/login" -d "username=user&password=123456"
curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:8080/auth/login" -d "username=user&password=123456"

# 第 3 次：409
curl -s -i -X POST "http://localhost:8080/auth/login" -d "username=user&password=123456"
```

> 如果第 1 次就返回 409，说明该账号还有别的会话没清掉（比如上一次调试留下的）。
> 单机内存存储在重启后清空，重新 `java -jar` 即可。

### 5.5 在线用户与踢人

```bash
# 查看在线用户（admin 才能访问）
curl -s http://localhost:8080/online/list -H "token: $TOKEN"

# 只踢某个会话（sessionId 从 /online/list 的响应里取）
curl -s -X DELETE "http://localhost:8080/online/session/user/<sessionId>" -H "token: $TOKEN"

# 踢掉 user 的全部会话（要在上一步之后调用，否则该账号已经没有会话了）
curl -s -X DELETE http://localhost:8080/online/user -H "token: $TOKEN"
```

### 5.6 注销

```bash
curl -s -X POST http://localhost:8080/auth/logout -H "token: $TOKEN"

# 再用原 token 访问：401
curl -s -i http://localhost:8080/auth/me -H "token: $TOKEN"
```

## 6、配置说明

配置在 `src/main/resources/application.yml`，每项都有注释。几个容易踩的点：

- `token-secret`：示例里是固定值，方便重启后会话不失效。**生产环境必须换成自己的高强度随机值**，
  长度建议不少于 32 字节；不配置时框架每次启动生成临时密钥，重启后所有会话失效，多实例之间也互不认可。
- `token` 请求头：名称由 `tiny-security.token-name` 决定（默认 `token`），值要带 `Bearer ` 前缀。
- `perm-check-mode`：`ANNOTATION` 和 `URL` 只能二选一。示例用注解模式；URL 模式的用法见
  `UrlPermModeTest`，该模式下权限码就是请求路径，例如 `GET /user/list`。
- `authorization-enabled: true` 时，所有不在 `exclude-path` 里、也没标 `@Ignore` 的接口都要求登录。
- `enable-cookie`、`enable-url-token` 默认关闭。前后端不分离的项目才需要开 `enable-cookie`；
  URL 传 token 会进访问日志，不建议开启。
- 用 `store-type: jdbc` 时可以开 `jdbc-init-schema: true`，让框架在启动时自动建表。
  它是幂等的：表已存在就跳过，不会执行脚本里的 `DROP TABLE`，已有会话不受影响，可以常开。
  内置 MySQL / PostgreSQL / Oracle 三个方言的脚本，留空 `jdbc-init-schema-script` 会按数据库类型自动选择；
  其它数据库请显式指定脚本，或手工建表。

## 7、测试

```bash
mvn -pl tiny-security-example test
```

测试覆盖：

| 测试类 | 内容 |
|---|---|
| `ExampleApplicationTests` | 上下文启动、框架 bean 装配 |
| `AuthFlowTest` | 登录、会话校验、注销、篡改 token、并发登录上限 |
| `PermissionTest` | `@Ignore`、权限注解、角色注解、代码方式校验 |
| `OnlineUserTest` | 在线列表、按 sessionId 踢人、按账号踢人 |
| `UrlPermModeTest` | `perm-check-mode=URL` 的路径校验 |
| `SecurityEventTest` | 登录成功、登录失败、鉴权失败事件 |

也可以对已经启动的服务跑一遍真实 HTTP 探针（只依赖 Python 标准库）：

```bash
python scripts/e2e_probe.py http://localhost:8080
```

探针共 63 项断言，覆盖：

- **正常链路**：公开接口、登录与 token 前缀、读取会话、用户列表、删除用户、注销失效
- **权限与角色**：未登录 401、无权限 403、无角色 403、无注解接口放行
- **并发与在线**：并发登录 409、在线列表不泄露凭证、按 sessionId 定向踢人、按账号踢人
- **异常与边界**：乱码/缺前缀/小写 bearer/末位篡改的 token、URL 参数传 token 被拒、
  公开接口带非法 token 仍放行、缺参数 400、方法不支持 405、注入形态的账号名、
  删除不存在的用户、踢不存在的账号/会话、超限后已有会话仍有效、重复注销、未开启 cookie 时不下发 Set-Cookie

### 7.1 多种存储介质的冒烟测试

默认构建**不跑**这些用例（标了 `@Tag("smoke")`），需要本机有可用的 Redis 和 MySQL：

```bash
mvn -pl tiny-security-example -am -Psmoke test
```

> `-am` 会一并构建并测试 core 和 starter（smoke 分组只在示例模块里定义，它们仍会跑完自己的用例）。
> 如果本地仓库里已经有当前版本的 starter，也可以去掉 `-am`。

默认连接信息：

| 存储 | 默认连接 |
|---|---|
| Redis | `127.0.0.1:6379`，密码 `123654` |
| MySQL | `127.0.0.1:3306`，`root / 123654` |

MySQL 的库和表由测试自动创建：库 `tiny-security-example`，表 `t_auth_storage`
（直接执行 starter 随包发布的 `resources/sql/t_auth_storage.sql`，因此脚本里的
`DROP TABLE IF EXISTS` 会清空该库的会话表）。Redis 默认使用 **15 号库**，避免和本机其它应用的
`tiny:security:*` 键互相干扰。

连接信息可用系统属性覆盖：

```bash
mvn -pl tiny-security-example -am -Psmoke test \
    -Dsmoke.redis.password=your-password \
    -Dsmoke.mysql.user=root -Dsmoke.mysql.password=your-password
```

覆盖矩阵（每个存储都跑同一组场景，差别只在共享语义）：

| 场景 | single / caffeine | redis / jdbc |
|---|---|---|
| 登录 → 鉴权 → 权限/角色 403 → 注销 401 | ✓ | ✓ |
| 并发登录超限 409 | ✓ | ✓ |
| 在线列表、按 sessionId 定向踢人 | ✓ | ✓ |
| 同一账号多端登录，在线人数按人去重 | ✓ | ✓ |
| 会话到期自动失效（`timeout=2`） | ✓ | ✓ |
| 两个实例共享会话 | 断言**不共享** | 断言共享 |
| 应用重启后会话仍有效 | 跳过 | ✓ |
| 并发上限跨实例生效 | 跳过 | ✓ |
| 数据确实落库/落 Redis（含注销后清理） | — | ✓ |

这些用例会启动真实的内嵌 Tomcat（随机端口），通过 HTTP 走完整链路，与生产调用方式一致。
Redis / JDBC / MySQL 驱动都是 `test` 作用域，打出来的 jar 里不会包含它们。

## 8、复制到自己项目时

1. 把 `pom.xml` 里 `tiny-security-boot3-starter` 的版本从 `${revision}` 改成已发布版本（例如 `1.5.2`）。
2. 保留 `spring-boot-starter-web`：starter 对它是 `provided`，使用方需要自己引入。
3. 把 `MockUserRepository` 换成自己的用户查询，把 `AuthorizationInfoGetImpl` 换成自己的权限查询。
4. 按需选择会话存储：单机 `single`、本地缓存 `caffeine`、Redis `redis`、数据库 `jdbc`。
   后两种需要额外引入对应的 starter 并完成连接配置，建表脚本在 starter 的 `resources/sql/t_auth_storage.sql`。
