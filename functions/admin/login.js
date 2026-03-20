import {
  buildSessionCookie,
  getAuthConfig,
  normalizeNextPath,
  parseSession,
  redirectTo,
  renderAdminLoginPage
} from "../_lib/auth.js";

export async function onRequest(context) {
  const { request, env } = context;
  const config = getAuthConfig(env);
  const url = new URL(request.url);
  const nextPath = normalizeNextPath(url.searchParams.get("next") || "/admin/");
  const session = await parseSession(request, env);

  if (session?.kind === "admin") {
    return redirectTo(nextPath);
  }

  if (request.method === "GET" || request.method === "HEAD") {
    return renderAdminLoginPage({ nextPath });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { "cache-control": "no-store" }
    });
  }

  if (!config.adminPassword) {
    return renderAdminLoginPage({
      status: 500,
      nextPath,
      errorMessage: "缺少 ADMIN_PASSWORD，请先在环境变量中配置管理员密码。"
    });
  }

  const formData = await request.formData();
  const password = String(formData.get("secret") || "");
  const submitNextPath = normalizeNextPath(formData.get("next") || "/admin/");

  if (password !== config.adminPassword) {
    return renderAdminLoginPage({
      status: 401,
      nextPath: submitNextPath,
      errorMessage: "管理员密码不正确，请重试。"
    });
  }

  if (!config.sessionSecret) {
    return renderAdminLoginPage({
      status: 500,
      nextPath: submitNextPath,
      errorMessage: "缺少 AUTH_SESSION_SECRET，请先在环境变量中配置会话签名密钥。"
    });
  }

  const sessionCookie = await buildSessionCookie(env, {
    kind: "admin",
    exp: Date.now() + config.adminSessionHours * 60 * 60 * 1000
  });

  return redirectTo(submitNextPath, {
    cookies: [sessionCookie]
  });
}
