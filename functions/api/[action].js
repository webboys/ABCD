import { jsonResponse, proxyPhpRequest } from "../_lib/upstream.js";

const ALLOWED_ACTIONS = new Set([
  "get_data",
  "rerun",
  "cancel_account",
  "delete_account_single",
  "reset_all_failed",
  "delete_all",
  "import_accounts"
]);

export async function onRequest(context) {
  const action = context.params.action;

  if (!ALLOWED_ACTIONS.has(action)) {
    return jsonResponse(
      {
        success: false,
        message: "不支持的接口动作"
      },
      404
    );
  }

  return proxyPhpRequest(context, {
    endpoint: "api.php",
    action
  });
}
