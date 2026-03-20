# 山海藏雾调度看板

Cloudflare Pages 版本，前端只访问本站路由，目标站点地址和卡密由环境变量注入，实际登录和接口调用都在 Functions 中完成。

## 目录

- `public/index.html`：部署用页面入口
- `functions/api/[action].js`：代理 `api.php`
- `functions/export.js`：代理 `export.php`
- `functions/_lib/upstream.js`：上游登录、Cookie 会话、自动重登

## 环境变量

- `TARGET_ORIGIN`：目标站点地址，例如 `https://2key.kckc1818.com`
- `TARGET_CDKEY`：目标站点使用的卡密

兼容别名：

- `TARGET_HOST`
- `ACCESS_PASSWORD`

## 本地调试

1. 复制 `.dev.vars.example` 为 `.dev.vars`
2. 填入真实环境变量
3. 运行 `wrangler pages dev public`

## 部署到 Cloudflare Pages

1. 将仓库上传到 Cloudflare Pages
2. 构建输出目录填写 `public`
3. 在项目环境变量中设置 `TARGET_ORIGIN` 和 `TARGET_CDKEY`
4. 部署完成后，页面只会请求你自己的同站 `/api/*` 和 `/export`
