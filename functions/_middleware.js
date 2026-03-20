import {
  buildAccessDeniedResponse,
  buildExpiredSessionCookie,
  getRouteScope,
  parseSession,
  readClientDeviceId
} from "./_lib/auth.js";
import { verifyLicenseSession } from "./_lib/licenses.js";

function withExpiredSessionCookie(response, env) {
  const headers = new Headers(response.headers);
  headers.append("Set-Cookie", buildExpiredSessionCookie(env));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

export async function onRequest(context) {
  const pathname = new URL(context.request.url).pathname;
  const scope = getRouteScope(pathname);

  if (scope === "public") {
    return context.next();
  }

  const session = await parseSession(context.request, context.env);
  if (!session) {
    return buildAccessDeniedResponse(context.request, { scope });
  }

  if (scope === "admin") {
    if (session.kind === "admin") {
      return context.next();
    }
    return withExpiredSessionCookie(buildAccessDeniedResponse(context.request, { scope }), context.env);
  }

  if (session.kind === "admin") {
    return context.next();
  }

  if (session.kind !== "license") {
    return withExpiredSessionCookie(buildAccessDeniedResponse(context.request, { scope }), context.env);
  }

  const deviceId = readClientDeviceId(context.request, context.env);
  if (!deviceId || deviceId !== session.deviceId) {
    return withExpiredSessionCookie(buildAccessDeniedResponse(context.request, { scope }), context.env);
  }

  const licenseCheck = await verifyLicenseSession(context.env, session, context.request);
  if (!licenseCheck.ok) {
    return withExpiredSessionCookie(buildAccessDeniedResponse(context.request, { scope }), context.env);
  }

  return context.next();
}
