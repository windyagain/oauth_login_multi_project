# Oauth2.0 +OIDC 登录demo

本文是Oauth项目实践的说明文档



## 一、是什么（概念总览）

### 1. OAuth 是什么
- OAuth 2.0 是“授权协议”，核心目标是：客户端在用户授权后，拿到访问令牌（`access_token`）去调用资源。
- 在本项目里，采用的是“授权码模式”（`response_type=code`）。

### 2. OIDC 是什么
- OIDC（OpenID Connect）是在 OAuth 2.0 之上的“身份层”扩展。
- 它增加了 `id_token`（JWT），用于客户端确认“这个用户是谁”。
- 你可以把 OIDC 理解为：OAuth 负责“能不能访问资源”，OIDC 负责“登录的是谁”。

### 3. 本项目涉及的核心名词
- `client_id`：客户端标识（比如 `client_a`）。
- `client_secret`：客户端密钥（后端保管，不应暴露给前端）。
- `redirect_uri`：授权完成后的回调地址，必须预注册并严格匹配。
- `state`：客户端生成的随机值，防止 CSRF。
- `code`：授权码，一次性、短时有效，用来换 token。
- `access_token`：资源访问令牌。
- `id_token`：OIDC 身份令牌（JWT）。
- `auth_session`：Auth Server 自己的登录会话 cookie。
- `client_a_session` / `client_b_session`：业务系统自己的会话 cookie。

**流程：**

1. 用户点击登录 → Client 跳转 Auth Server
2. 用户授权 → Auth Server 返回 `code`
3. Client 用 `code` 换 `access_token` + `id_token`
4. Client 用公钥验证 `id_token` 签名
5. 登录成功



## 二、为什么（设计动机）

### 1. 为什么不是业务系统自己登录
- 统一账号体系能降低重复登录和重复接入成本。
- 新应用只需要注册为一个 client，就可以复用登录能力。

### 2. 为什么要 `state`
- 防止授权回调被伪造（CSRF）。
- 客户端保存 `state`，回调时必须一致。

### 3. 为什么要 `code`，不直接返回 token
- 授权码模式更安全：浏览器只拿短期 `code`，真正 token 交换在后端完成。
- 减少 token 暴露面。

### 4. 为什么用 302，不用 301
- OAuth 跳转是临时、一次性的（每次 `state/code` 都不同）。
- `301` 会被浏览器缓存，可能导致流程错乱。
- 因此标准实践用 `302/303` 临时跳转。

### 5. 为什么 OIDC 要加 `id_token`
- 只有 OAuth 时，客户端通常需要再请求用户信息接口判断身份。
- OIDC 通过 `id_token` 标准化“身份断言”，客户端可本地验签。
- 这就是“登录协议层”的价值。

### 6. `jwks_uri` 公开会不会有风险
- 正常不会。公钥本来就应该公开。
- 安全依赖：
  - 私钥不泄露
  - 客户端严格校验 `iss/aud/exp/签名`
  - 全链路 HTTPS

## 三、怎么做（本项目代码讲解）

### 1. 架构与角色
- 浏览器：只负责跳转、携带对应域名 cookie。
- Auth Server：认证用户、签发 `code/token/id_token`、发布 OIDC 配置和 JWKS。
- Client A/B：发起授权、接收回调、换 token、验 `id_token`、建立本地业务会话。
- 授权确认页（Auth UI）：在发 `code` 前由用户点击确认（`Continue`）或取消（`Cancel`）。

### 2. 时序图（含关键字段）

```mermaid
sequenceDiagram
    participant U as "浏览器(User Agent)"
    participant C as "Client A(8001)"
    participant A as "Auth Server(8000)"

    U->>C: 访问 /login
    C-->>U: 302 到 A /oauth/authorize<br/>response_type=code,client_id,redirect_uri,scope,state

    U->>A: GET /oauth/authorize + auth_session(cookie)
    alt A 未登录
        A-->>U: 302 /login?next=...
        U->>A: POST /login (username,password,next)
        A-->>U: 302 回 next(/oauth/authorize...)
        U->>A: 再次 GET /oauth/authorize
    end

    A-->>U: 返回 Authorize Access 页面
    U->>A: POST /oauth/authorize/decision(action=approve|deny)
    alt approve
        A-->>U: 302 到 redirect_uri<br/>?code=...&state=...
    else deny
        A-->>U: 302 到 redirect_uri<br/>?error=access_denied&state=...
    end
    U->>C: GET /auth/callback?code=...&state=...

    C->>C: 校验 state
    C->>A: POST /oauth/token<br/>grant_type,code,redirect_uri,client_id,client_secret
    A-->>C: access_token + id_token(+scope,expires_in)

    C->>A: GET /.well-known/openid-configuration
    A-->>C: 返回 jwks_uri 等配置
    C->>A: GET /.well-known/jwks.json
    A-->>C: 返回公钥(kid,n,e)

    C->>C: 本地验签 id_token(iss/aud/exp/signature)
    C-->>U: 302 /
    U->>C: GET /
    C-->>U: 已登录页面 + claims 展示
```

### 3. 按步骤看代码（接口、字段、返回）

#### Step A：客户端发起授权
- 接口：`GET /login`（Client A）
- 做了什么：
  - 生成 `state`，存入 `session["oauth_state"]`
  - 302 跳到 Auth 的 `/oauth/authorize?...`
- 代码：
  - `client_a/main.py` 的 `login()`

#### Step B：Auth 接收授权请求
- 接口：`GET /oauth/authorize`
- 关键入参：
  - `response_type=code`
  - `client_id`
  - `redirect_uri`
  - `scope`
  - `state`
- 处理逻辑：
  - 校验 `response_type`
  - 校验 `client_id + redirect_uri`（防恶意回调）
  - 若未登录则 302 到 `/login?next=...`（`next` 已 URL 编码）
  - 若已登录则展示 Authorize Access 确认页（显示用户、应用、scope）
- 代码：
  - `auth_server/main.py` 的 `oauth_authorize()`
  - `auth_server/main.py` 的 `ensure_client()`

#### Step C：用户在 Auth 登录（仅未登录时）
- 接口：`POST /login`
- 入参：`username`、`password`、`next`
- 返回：
  - 成功：写 `session["user_id"]`，302 到 `next`
  - 失败：401
- 代码：
  - `auth_server/main.py` 的 `login_action()`

#### Step D：用户在 Auth 点击确认或取消
- 接口：`POST /oauth/authorize/decision`
- 入参：
  - `client_id`
  - `redirect_uri`
  - `scope`
  - `state`
  - `action=approve|deny`
- 返回：
  - `approve`：签发 `code` 后，302 回 `redirect_uri?code=...&state=...`
  - `deny`：302 回 `redirect_uri?error=access_denied&state=...`
- 代码：
  - `auth_server/main.py` 的 `oauth_authorize_decision()`
  - `auth_server/main.py` 的 `issue_auth_code()`

#### Step E：客户端回调处理
- 接口：`GET /auth/callback?code=...&state=...`（Client A）
- 做了什么：
  - 校验 `state` 是否与 session 一致
  - 调用 Auth `/oauth/token` 换 token
- 代码：
  - `client_a/main.py` 的 `auth_callback()`

#### Step F：Auth 发 token + id_token
- 接口：`POST /oauth/token`
- 入参：
  - `grant_type=authorization_code`
  - `code`
  - `redirect_uri`
  - `client_id`
  - `client_secret`
- Auth 校验：
  - client 凭证正确
  - code 存在、未使用、未过期
  - code 绑定的 `client_id/redirect_uri` 必须匹配
- 返回：
  - `access_token`
  - `token_type`
  - `expires_in`
  - `scope`
  - 若 scope 含 `openid`，返回 `id_token`
- 代码：
  - `auth_server/main.py` 的 `oauth_token()`

#### Step G（OIDC）：客户端本地验签 id_token
- 客户端先拉配置：
  - `GET /.well-known/openid-configuration`，读取 `jwks_uri`
- 再拉公钥：
  - `GET /.well-known/jwks.json`
- 验签点：
  - 签名（RS256）
  - `iss`、`aud`、`exp`
- 代码：
  - `client_a/main.py` 的 `verify_id_token()`
  - `auth_server/main.py` 的 `openid_configuration()` 和 `jwks()`

#### Step H：客户端建立本地会话
- 写入：
  - `session["user"]`
  - `session["id_claims"]`
- 效果：
  - 页面显示已登录
  - 可展示 OIDC claims
- 代码：
  - `client_a/main.py` 的 `auth_callback()` 与 `home()`

## 四、OIDC 密钥机制（扩展内容）

### 1. 本项目使用的算法
- `RS256`（RSA + SHA-256，非对称签名）

### 2. 密钥职责
- 私钥：Auth Server 持有，用于签发 `id_token`
- 公钥：通过 JWKS 发布，供客户端验签

### 3. 代码位置
- 密钥初始化与 `kid` 计算：
  - `auth_server/main.py` 的 `init_keys()`
- JWKS 输出：
  - `auth_server/main.py` 的 `jwks()`

### 4. 生产建议
- 开启 HTTPS
- 做密钥轮换（多 `kid`）
- 缩短 token 时效
- 保留关键审计日志
- 引入 PKCE（下一步可扩展）
- sk-hbxoxotmmfsnsbcsvmeryrbjvfdqltpicciktjrjkspdhfxo
