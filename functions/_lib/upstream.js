const SESSION_TTL_MS = 8 * 60 * 1000;
const JSON_HEADERS = {
  "content-type": "application/json; charset=UTF-8",
  "cache-control": "no-store"
};

const sessionCache = new Map();

export function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: JSON_HEADERS
  });
}

function normalizeOrigin(rawValue) {
  const source = String(rawValue || "").trim();
  if (!source) {
    throw new Error("未配置目标站点地址");
  }

  const withProtocol = /^https?:\/\//i.test(source) ? source : `https://${source}`;
  return new URL(withProtocol).origin;
}

function readConfig(env) {
  const originValue = env.TARGET_ORIGIN || env.TARGET_HOST || env.UPSTREAM_ORIGIN || env.API_HOST;
  const cdkeyValue = env.TARGET_CDKEY || env.ACCESS_PASSWORD || env.UPSTREAM_CDKEY;

  if (!originValue || !cdkeyValue) {
    throw new Error("缺少环境变量：请设置 TARGET_ORIGIN/TARGET_HOST 和 TARGET_CDKEY/ACCESS_PASSWORD");
  }

  return {
    origin: normalizeOrigin(originValue),
    cdkey: String(cdkeyValue).trim()
  };
}

function getCacheKey(config) {
  return `${config.origin}::${config.cdkey}`;
}

function getCachedSession(config) {
  const cached = sessionCache.get(getCacheKey(config));
  if (!cached) return "";
  if (cached.expiresAt <= Date.now()) {
    sessionCache.delete(getCacheKey(config));
    return "";
  }
  return cached.cookieHeader;
}

function setCachedSession(config, cookieHeader) {
  if (!cookieHeader) return;
  sessionCache.set(getCacheKey(config), {
    cookieHeader,
    expiresAt: Date.now() + SESSION_TTL_MS
  });
}

function clearCachedSession(config) {
  sessionCache.delete(getCacheKey(config));
}

function getSetCookieValues(headers) {
  if (!headers) return [];

  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie();
  }

  if (typeof headers.getAll === "function") {
    try {
      return headers.getAll("Set-Cookie");
    } catch (error) {
      // Ignore unsupported getAll implementations.
    }
  }

  const single = headers.get("Set-Cookie");
  return single ? [single] : [];
}

function toCookieHeader(setCookieValues) {
  return (setCookieValues || [])
    .map((value) => String(value || "").split(";")[0].trim())
    .filter(Boolean)
    .join("; ");
}

function mergeCookieHeaders(...headersList) {
  const pairs = new Map();

  for (const header of headersList) {
    if (!header) continue;
    const items = String(header)
      .split(";")
      .map((item) => item.trim())
      .filter(Boolean);

    for (const item of items) {
      const eqIndex = item.indexOf("=");
      if (eqIndex <= 0) continue;
      const key = item.slice(0, eqIndex).trim();
      const value = item.slice(eqIndex + 1).trim();
      if (!key) continue;
      pairs.set(key, value);
    }
  }

  return Array.from(pairs.entries())
    .map(([key, value]) => `${key}=${value}`)
    .join("; ");
}

function stripHtml(html) {
  return String(html || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractHtmlError(html) {
  const errorMatch = String(html || "").match(/<div[^>]*class=["'][^"']*error[^"']*["'][^>]*>([\s\S]*?)<\/div>/i);
  if (errorMatch) {
    return stripHtml(errorMatch[1]);
  }

  const text = stripHtml(html);
  if (!text) return "";
  return text.slice(0, 120);
}

function isLoginPage(html) {
  const text = String(html || "");
  return /name=["']access_password["']/i.test(text) || /卡密登录/.test(text) || /刷卡进入/.test(text);
}

function buildHtmlHeaders(origin, extras = {}) {
  const headers = new Headers({
    Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9",
    Referer: `${origin}/`,
    ...extras
  });

  return headers;
}

async function loginToUpstream(env, options = {}) {
  const config = readConfig(env);

  if (!options.forceFresh) {
    const cachedCookie = getCachedSession(config);
    if (cachedCookie) {
      return { config, cookieHeader: cachedCookie };
    }
  }

  const bootstrapResponse = await fetch(`${config.origin}/`, {
    method: "GET",
    headers: buildHtmlHeaders(config.origin),
    redirect: "follow"
  });

  const bootstrapCookie = toCookieHeader(getSetCookieValues(bootstrapResponse.headers));
  const loginHeaders = buildHtmlHeaders(config.origin, {
    "Content-Type": "application/x-www-form-urlencoded"
  });

  if (bootstrapCookie) {
    loginHeaders.set("Cookie", bootstrapCookie);
  }

  const loginResponse = await fetch(`${config.origin}/`, {
    method: "POST",
    headers: loginHeaders,
    body: new URLSearchParams({ access_password: config.cdkey }).toString(),
    redirect: "manual"
  });

  const loginCookie = mergeCookieHeaders(
    bootstrapCookie,
    toCookieHeader(getSetCookieValues(loginResponse.headers))
  );

  if ([301, 302, 303, 307, 308].includes(loginResponse.status)) {
    if (!loginCookie) {
      throw new Error("上游登录没有返回有效会话");
    }
    setCachedSession(config, loginCookie);
    return { config, cookieHeader: loginCookie };
  }

  const loginHtml = await loginResponse.text();
  if (!loginResponse.ok || isLoginPage(loginHtml)) {
    throw new Error(extractHtmlError(loginHtml) || `上游登录失败（${loginResponse.status}）`);
  }

  const effectiveCookie = loginCookie || bootstrapCookie;
  if (!effectiveCookie) {
    throw new Error("上游登录成功响应中没有发现会话 Cookie");
  }

  setCachedSession(config, effectiveCookie);
  return { config, cookieHeader: effectiveCookie };
}

function buildProxyHeaders(request, origin, cookieHeader, hasBody) {
  const headers = new Headers({
    Accept: request.headers.get("accept") || "application/json, text/plain, */*",
    "Accept-Language": request.headers.get("accept-language") || "zh-CN,zh;q=0.9",
    Origin: origin,
    Referer: `${origin}/`,
    "X-Requested-With": "XMLHttpRequest"
  });

  if (cookieHeader) {
    headers.set("Cookie", cookieHeader);
  }

  if (hasBody) {
    const contentType = request.headers.get("content-type");
    if (contentType) {
      headers.set("Content-Type", contentType);
    }
  }

  return headers;
}

async function inspectUpstreamResponse(response) {
  const contentType = response.headers.get("content-type") || "";

  if (response.status === 401 || [301, 302, 303, 307, 308].includes(response.status)) {
    return {
      requiresRelogin: true,
      contentType
    };
  }

  if (/text\/html/i.test(contentType)) {
    const bodyText = await response.text();
    return {
      requiresRelogin: isLoginPage(bodyText),
      bodyText,
      contentType
    };
  }

  return {
    requiresRelogin: false,
    contentType
  };
}

async function finalizeUpstreamResponse(response, inspection) {
  const contentType = inspection.contentType || response.headers.get("content-type") || "";
  const bodyText = typeof inspection.bodyText === "string" ? inspection.bodyText : await response.text();

  if (!/application\/json/i.test(contentType)) {
    const status = response.ok ? 502 : response.status;
    return jsonResponse(
      {
        success: false,
        message: extractHtmlError(bodyText) || `上游返回了非 JSON 数据（${response.status}）`
      },
      status
    );
  }

  return new Response(bodyText, {
    status: response.status,
    headers: {
      "content-type": contentType,
      "cache-control": "no-store"
    }
  });
}

export async function proxyPhpRequest(context, options) {
  try {
    const { request, env } = context;
    const requestUrl = new URL(request.url);
    const method = request.method.toUpperCase();
    const search = new URLSearchParams(requestUrl.search);

    if (options.action) {
      search.set("action", options.action);
    }

    const bodyBytes = method === "GET" || method === "HEAD" ? null : await request.arrayBuffer();

    async function send(forceFresh = false) {
      const { config, cookieHeader } = await loginToUpstream(env, { forceFresh });
      const upstreamUrl = new URL(options.endpoint, `${config.origin}/`);
      upstreamUrl.search = search.toString();

      const response = await fetch(upstreamUrl, {
        method,
        headers: buildProxyHeaders(request, config.origin, cookieHeader, bodyBytes !== null),
        body: bodyBytes === null ? undefined : bodyBytes.slice(0),
        redirect: "manual"
      });

      return {
        config,
        response,
        inspection: await inspectUpstreamResponse(response)
      };
    }

    let result = await send(false);
    if (result.inspection.requiresRelogin) {
      clearCachedSession(result.config);
      result = await send(true);
      if (result.inspection.requiresRelogin) {
        return jsonResponse(
          {
            success: false,
            message: "上游登录成功后仍未建立有效会话"
          },
          502
        );
      }
    }

    return finalizeUpstreamResponse(result.response, result.inspection);
  } catch (error) {
    return jsonResponse(
      {
        success: false,
        message: error instanceof Error ? error.message : "代理请求失败"
      },
      502
    );
  }
}
