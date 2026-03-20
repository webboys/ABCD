import { jsonResponse, proxyPhpRequest } from "./_lib/upstream.js";

const ALLOWED_TYPES = new Set(["success", "failed"]);

export async function onRequest(context) {
  const type = new URL(context.request.url).searchParams.get("type");

  if (!ALLOWED_TYPES.has(type)) {
    return jsonResponse(
      {
        success: false,
        message: "导出类型无效"
      },
      400
    );
  }

  return proxyPhpRequest(context, {
    endpoint: "export.php"
  });
}
