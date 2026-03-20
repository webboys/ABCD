import {
  buildDeviceCookie,
  buildSessionCookie,
  createDeviceId,
  getAuthConfig,
  normalizeNextPath,
  parseSession,
  readClientDeviceId,
  redirectTo,
  renderBuyerLoginPage
} from "./_lib/auth.js";
import { loginWithLicenseKey, verifyLicenseSession } from "./_lib/licenses.js";

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const nextPath = normalizeNextPath(url.searchParams.get("next"));
  const session = await parseSession(request, env);

  if (session?.kind === "admin") {
    return redirectTo(nextPath === "/admin/" ? nextPath : "/");
  }

  if (session?.kind === "license") {
    const check = await verifyLicenseSession(env, session, request);
    if (check.ok) {
      return redirectTo(nextPath);
    }
  }

  let deviceId = readClientDeviceId(request, env);
  let deviceCookie = "";

  if (!deviceId) {
    deviceId = createDeviceId();
    deviceCookie = buildDeviceCookie(env, deviceId);
  }

  if (request.method === "GET" || request.method === "HEAD") {
    return renderBuyerLoginPage({
      nextPath,
      cookies: [deviceCookie]
    });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { "cache-control": "no-store" }
    });
  }

  const formData = await request.formData();
  const licenseKey = String(formData.get("secret") || "");
  const submitNextPath = normalizeNextPath(formData.get("next"));
  const loginResult = await loginWithLicenseKey(env, licenseKey, deviceId, request);

  if (!loginResult.ok) {
    return renderBuyerLoginPage({
      status: 401,
      nextPath: submitNextPath,
      errorMessage: loginResult.message,
      cookies: [deviceCookie]
    });
  }

  const config = getAuthConfig(env);
  if (!config.sessionSecret) {
    return renderBuyerLoginPage({
      status: 500,
      nextPath: submitNextPath,
      errorMessage: "缺少 AUTH_SESSION_SECRET，请先在环境变量中配置会话签名密钥。",
      cookies: [deviceCookie]
    });
  }

  const sessionCookie = await buildSessionCookie(env, {
    kind: "license",
    licenseId: loginResult.license.id,
    deviceId,
    exp: Date.now() + config.licenseSessionHours * 60 * 60 * 1000
  });

  return redirectTo(submitNextPath, {
    cookies: [sessionCookie, deviceCookie]
  });
}
