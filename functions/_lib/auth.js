const DEFAULT_AUTH_COOKIE = "__dashboard_session";
const DEFAULT_DEVICE_COOKIE = "__dashboard_device";
const DEFAULT_LICENSE_SESSION_HOURS = 12;
const DEFAULT_ADMIN_SESSION_HOURS = 12;
const encoder = new TextEncoder();
const signingKeyCache = new Map();

function readEnvValue(env, names) {
  for (const name of names) {
    const value = env?.[name];
    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
  }

  return "";
}

function clampHours(rawValue, fallbackHours) {
  const parsed = Number.parseInt(String(rawValue || ""), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallbackHours;
  }

  return Math.min(parsed, 24 * 30);
}

function toBase64Url(value) {
  return btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  const normalized = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return atob(padded);
}

export function readCookie(cookieHeader, name) {
  const pairs = String(cookieHeader || "")
    .split(";")
    .map((item) => item.trim())
    .filter(Boolean);

  for (const pair of pairs) {
    const eqIndex = pair.indexOf("=");
    if (eqIndex <= 0) continue;

    const key = pair.slice(0, eqIndex).trim();
    if (key !== name) continue;

    return decodeURIComponent(pair.slice(eqIndex + 1).trim());
  }

  return "";
}

function timingSafeEqual(left, right) {
  if (left.length !== right.length) return false;

  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }

  return diff === 0;
}

async function getSigningKey(secret) {
  if (signingKeyCache.has(secret)) {
    return signingKeyCache.get(secret);
  }

  const keyPromise = crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  signingKeyCache.set(secret, keyPromise);
  return keyPromise;
}

async function signPayload(secret, payload) {
  const key = await getSigningKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  const bytes = new Uint8Array(signature);
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return toBase64Url(binary);
}

function escapeHtml(input) {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function serializeCookie(name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`];

  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${Math.max(0, Number(options.maxAge) || 0)}`);
  }

  parts.push(`Path=${options.path || "/"}`);
  parts.push(`SameSite=${options.sameSite || "Lax"}`);

  if (options.httpOnly !== false) {
    parts.push("HttpOnly");
  }

  if (options.secure !== false) {
    parts.push("Secure");
  }

  return parts.join("; ");
}

export function getAuthConfig(env) {
  const adminPassword = readEnvValue(env, ["ADMIN_PASSWORD", "DASHBOARD_ADMIN_PASSWORD"]);
  const sessionSecret = readEnvValue(env, ["AUTH_SESSION_SECRET", "SITE_SESSION_SECRET"]) || adminPassword;

  return {
    authCookieName: readEnvValue(env, ["AUTH_COOKIE_NAME"]) || DEFAULT_AUTH_COOKIE,
    deviceCookieName: readEnvValue(env, ["DEVICE_COOKIE_NAME"]) || DEFAULT_DEVICE_COOKIE,
    adminPassword,
    sessionSecret,
    adminSessionHours: clampHours(readEnvValue(env, ["ADMIN_SESSION_HOURS"]), DEFAULT_ADMIN_SESSION_HOURS),
    licenseSessionHours: clampHours(readEnvValue(env, ["LICENSE_SESSION_HOURS"]), DEFAULT_LICENSE_SESSION_HOURS)
  };
}

export function normalizeNextPath(rawValue) {
  const value = String(rawValue || "").trim();
  if (!value || !value.startsWith("/") || value.startsWith("//")) {
    return "/";
  }

  if (value === "/login" || value.startsWith("/login?")) return "/";
  if (value === "/admin/login" || value.startsWith("/admin/login?")) return "/admin/";
  return value;
}

export function getRouteScope(pathname) {
  if (pathname === "/login" || pathname === "/logout" || pathname === "/admin/login" || pathname === "/admin/logout") {
    return "public";
  }

  if (pathname === "/admin" || pathname.startsWith("/admin/") || pathname.startsWith("/api/admin/")) {
    return "admin";
  }

  return "license";
}

function getLoginPathForScope(scope) {
  return scope === "admin" ? "/admin/login" : "/login";
}

export function buildLoginLocation(request, scope) {
  const url = new URL(request.url);
  const nextPath = normalizeNextPath(`${url.pathname}${url.search}`);
  const loginUrl = new URL(getLoginPathForScope(scope), url.origin);
  loginUrl.searchParams.set("next", nextPath);
  return loginUrl.toString();
}

function isApiPath(pathname) {
  return pathname.startsWith("/api/") || pathname === "/export";
}

export function buildAccessDeniedResponse(request, options = {}) {
  const scope = options.scope || getRouteScope(new URL(request.url).pathname);
  const pathname = new URL(request.url).pathname;

  if (isApiPath(pathname)) {
    const requiresAdminLogin = scope === "admin";
    return new Response(
      JSON.stringify({
        success: false,
        message: requiresAdminLogin ? "请先登录管理员账号" : "请先输入你的卡密",
        requiresLogin: !requiresAdminLogin,
        requiresAdminLogin
      }),
      {
        status: 401,
        headers: {
          "content-type": "application/json; charset=UTF-8",
          "cache-control": "no-store"
        }
      }
    );
  }

  return Response.redirect(buildLoginLocation(request, scope), 302);
}

function ensureSessionSecret(env) {
  const config = getAuthConfig(env);
  if (!config.sessionSecret) {
    throw new Error("缺少 AUTH_SESSION_SECRET，无法签发登录会话");
  }
  return config;
}

export async function parseSession(request, env) {
  const config = getAuthConfig(env);
  if (!config.sessionSecret) {
    return null;
  }
  const rawToken = readCookie(request.headers.get("Cookie"), config.authCookieName);
  if (!rawToken) return null;

  const parts = rawToken.split(".");
  if (parts.length !== 2) return null;

  const [payloadPart, signaturePart] = parts;
  const expectedSignature = await signPayload(config.sessionSecret, payloadPart);
  if (!timingSafeEqual(signaturePart, expectedSignature)) {
    return null;
  }

  try {
    const payload = JSON.parse(fromBase64Url(payloadPart));
    if (Number(payload.exp || 0) <= Date.now()) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export async function buildSessionCookie(env, payload) {
  const config = ensureSessionSecret(env);
  const payloadPart = toBase64Url(JSON.stringify(payload));
  const signaturePart = await signPayload(config.sessionSecret, payloadPart);
  const token = `${payloadPart}.${signaturePart}`;
  const maxAge = Math.max(0, Math.floor((Number(payload.exp || 0) - Date.now()) / 1000));

  return serializeCookie(config.authCookieName, token, {
    maxAge
  });
}

export function buildExpiredSessionCookie(env) {
  const config = getAuthConfig(env);
  return serializeCookie(config.authCookieName, "", { maxAge: 0 });
}

export function readClientDeviceId(request, env) {
  const config = getAuthConfig(env);
  return readCookie(request.headers.get("Cookie"), config.deviceCookieName);
}

export function createDeviceId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function buildDeviceCookie(env, deviceId) {
  const config = getAuthConfig(env);
  return serializeCookie(config.deviceCookieName, deviceId, {
    maxAge: 60 * 60 * 24 * 365,
    httpOnly: false
  });
}

export function extractRequestMeta(request) {
  const forwarded = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
  const ip = forwarded.split(",")[0].trim();
  return {
    ip,
    userAgent: request.headers.get("user-agent") || "",
    colo: request.cf?.colo || ""
  };
}

function buildHtmlResponse(html, options = {}) {
  const headers = new Headers({
    "content-type": "text/html; charset=UTF-8",
    "cache-control": "no-store"
  });

  for (const cookie of options.cookies || []) {
    if (cookie) {
      headers.append("Set-Cookie", cookie);
    }
  }

  return new Response(html, {
    status: options.status || 200,
    headers
  });
}

export function redirectTo(target, options = {}) {
  const headers = new Headers({
    Location: target,
    "cache-control": "no-store"
  });

  for (const cookie of options.cookies || []) {
    if (cookie) {
      headers.append("Set-Cookie", cookie);
    }
  }

  return new Response(null, {
    status: options.status || 303,
    headers
  });
}

function renderAuthPage(options = {}) {
  const errorMessage = options.errorMessage ? `<div class="error">${escapeHtml(options.errorMessage)}</div>` : "";
  const description = escapeHtml(options.description || "");
  const title = escapeHtml(options.title || "登录");
  const heading = escapeHtml(options.heading || options.title || "登录");
  const badge = escapeHtml(options.badge || "受保护");
  const action = escapeHtml(options.action || "/login");
  const nextPath = escapeHtml(normalizeNextPath(options.nextPath));
  const placeholder = escapeHtml(options.placeholder || "请输入");
  const submitText = escapeHtml(options.submitText || "进入");
  const hint = escapeHtml(options.hint || "");

  const html = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title}</title>
  <style>
    :root {
      --bg: #efe9dd;
      --panel: rgba(255, 252, 246, 0.94);
      --line: #e6d8c1;
      --text: #1f2937;
      --muted: #6b7280;
      --primary: #0f766e;
      --accent: #ea580c;
      --danger: #b91c1c;
      --shadow: 0 18px 48px rgba(15, 23, 42, 0.14);
      --radius: 22px;
      --font: "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      color: var(--text);
      font-family: var(--font);
      background:
        radial-gradient(circle at 12% 12%, rgba(15, 118, 110, 0.14), transparent 28%),
        radial-gradient(circle at 88% 18%, rgba(234, 88, 12, 0.12), transparent 30%),
        linear-gradient(180deg, #faf6ef, var(--bg));
    }

    .card {
      width: min(460px, 100%);
      padding: 30px;
      border-radius: var(--radius);
      border: 1px solid var(--line);
      background: var(--panel);
      box-shadow: var(--shadow);
      backdrop-filter: blur(8px);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      padding: 6px 10px;
      border-radius: 999px;
      background: #ecfdf5;
      color: #065f46;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.2px;
    }

    h1 {
      margin: 14px 0 8px;
      font-size: 28px;
      line-height: 1.2;
    }

    p {
      margin: 0;
      color: var(--muted);
      line-height: 1.6;
      font-size: 14px;
    }

    form {
      margin-top: 22px;
    }

    label {
      display: block;
      margin-bottom: 8px;
      font-size: 13px;
      font-weight: 700;
      color: #475569;
    }

    input[type="password"], input[type="text"] {
      width: 100%;
      border: 1px solid #d8c9b2;
      border-radius: 14px;
      padding: 14px 16px;
      font-size: 15px;
      background: #fff;
      color: var(--text);
      outline: none;
    }

    input:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 4px rgba(20, 184, 166, 0.14);
    }

    button {
      width: 100%;
      margin-top: 14px;
      border: 0;
      border-radius: 14px;
      padding: 14px 16px;
      font-size: 15px;
      font-weight: 800;
      color: #fff;
      cursor: pointer;
      background: linear-gradient(135deg, var(--primary), var(--accent));
    }

    .error {
      margin-top: 14px;
      padding: 12px 14px;
      border-radius: 14px;
      background: #fef2f2;
      border: 1px solid #fecaca;
      color: var(--danger);
      font-size: 14px;
      line-height: 1.5;
    }

    .hint {
      margin-top: 16px;
      font-size: 12px;
      color: #64748b;
    }
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">${badge}</span>
    <h1>${heading}</h1>
    <p>${description}</p>
    <form method="post" action="${action}">
      <input type="hidden" name="next" value="${nextPath}">
      <label for="secret">${options.inputLabel ? escapeHtml(options.inputLabel) : "密钥"}</label>
      <input id="secret" name="secret" type="${options.inputType || "password"}" autocomplete="off" placeholder="${placeholder}" required autofocus>
      <button type="submit">${submitText}</button>
    </form>
    ${errorMessage}
    ${hint ? `<div class="hint">${hint}</div>` : ""}
  </main>
</body>
</html>`;

  return buildHtmlResponse(html, options);
}

export function renderBuyerLoginPage(options = {}) {
  return renderAuthPage({
    title: "卡密登录",
    badge: "买家入口",
    heading: "请输入你购买的卡密",
    description: "验证通过后即可进入当前域名。上游 TARGET_CDKEY 仍然只保存在服务端，不会暴露给买家。",
    action: "/login",
    inputLabel: "卡密",
    inputType: "text",
    placeholder: "例如 PLANT-ABCD1-EFGH2-JKLM3",
    submitText: "进入看板",
    hint: "每个卡密都可以单独禁用、过期或限制设备数量。",
    ...options
  });
}

export function renderAdminLoginPage(options = {}) {
  return renderAuthPage({
    title: "管理员登录",
    badge: "管理入口",
    heading: "请输入管理员密码",
    description: "管理员可以生成卡密、查看售出情况，并单独禁用或重置某个买家的授权设备。",
    action: "/admin/login",
    inputLabel: "管理员密码",
    inputType: "password",
    placeholder: "请输入管理员密码",
    submitText: "进入管理台",
    hint: "买家登录和管理员登录彼此独立，建议为管理员密码设置更强的口令。",
    ...options
  });
}
