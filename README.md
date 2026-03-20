# 山海藏雾调度看板

这个版本已经改成 `D1 卡密系统`：

- 买家访问首页时输入自己购买的卡密
- 管理员访问 `/admin/` 生成、禁用、删除和重置卡密
- 每个卡密可以单独设置设备上限、过期时间和备注
- 上游 `TARGET_CDKEY` 仍然只保存在服务端，不会暴露给买家

## 目录

- `public/index.html`：买家进入后的主看板
- `public/admin/index.html`：管理员卡密管理台
- `functions/login.js`：买家卡密登录
- `functions/admin/login.js`：管理员登录
- `functions/_middleware.js`：买家/管理员路由鉴权
- `functions/_lib/auth.js`：签名会话、Cookie、登录页渲染
- `functions/_lib/licenses.js`：D1 卡密校验与管理逻辑
- `migrations/0001_license_auth.sql`：D1 初始化表结构

## 环境变量

- `TARGET_ORIGIN`：目标站点地址，例如 `https://2key.kckc1818.com`
- `TARGET_CDKEY`：目标站点使用的上游卡密，只在服务端使用
- `ADMIN_PASSWORD`：管理员密码，用于访问 `/admin/`
- `AUTH_SESSION_SECRET`：登录会话签名密钥，强烈建议使用随机长字符串
- `LICENSE_KEY_PEPPER`：卡密哈希用的额外随机字符串，强烈建议设置
- `LICENSE_SESSION_HOURS`：买家登录会话时长，默认 `12`
- `ADMIN_SESSION_HOURS`：管理员登录会话时长，默认 `12`

## D1 绑定

先创建 D1 数据库，并把 `wrangler.toml` 里的 `[[d1_databases]]` 注释块改成真实值。

示例：

```toml
[[d1_databases]]
binding = "DB"
database_name = "plant-license-db"
database_id = "你的-database-id"
preview_database_id = "你的-database-id"
```

## 初始化数据库

创建数据库后，执行迁移：

```powershell
wrangler d1 execute plant-license-db --file=./migrations/0001_license_auth.sql
```

如果你在 Cloudflare Pages 上部署，也可以在控制台里把同一份 SQL 粘进去执行。

## 本地调试

1. 复制 `.dev.vars.example` 为 `.dev.vars`
2. 填入真实环境变量
3. 配置 D1 绑定到 `wrangler.toml`
4. 初始化 D1 表结构
5. 运行 `wrangler pages dev public`
6. 打开：
   - 买家入口：`/login`
   - 管理入口：`/admin/login`

## 部署到 Cloudflare Pages

1. 将仓库连接到 Cloudflare Pages，或使用 Wrangler 部署
2. 构建输出目录填写 `public`
3. 配置 D1 绑定 `DB`
4. 设置环境变量：`TARGET_ORIGIN`、`TARGET_CDKEY`、`ADMIN_PASSWORD`、`AUTH_SESSION_SECRET`、`LICENSE_KEY_PEPPER`
5. 执行 `migrations/0001_license_auth.sql`
6. 部署完成后：
   - 买家用购买的卡密登录首页
   - 管理员用 `ADMIN_PASSWORD` 登录 `/admin/`
   - 上游 `TARGET_CDKEY` 不会暴露给买家

## 说明

- 卡密明文只会在“生成当次”返回给管理员，数据库只保存哈希和预览值
- 如果你重置某条卡密的设备绑定，买家需要重新登录
- 如果你禁用或删除某条卡密，买家当前会话会被下一次请求拦下
