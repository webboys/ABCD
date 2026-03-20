import { buildExpiredSessionCookie, redirectTo } from "./_lib/auth.js";

export function onRequest(context) {
  return redirectTo("/login", {
    cookies: [buildExpiredSessionCookie(context.env)]
  });
}
