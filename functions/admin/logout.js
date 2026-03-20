import { buildExpiredSessionCookie, redirectTo } from "../_lib/auth.js";

export function onRequest(context) {
  return redirectTo("/admin/login", {
    cookies: [buildExpiredSessionCookie(context.env)]
  });
}
