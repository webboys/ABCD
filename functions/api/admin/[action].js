import { parseSession } from "../../_lib/auth.js";
import {
  deleteLicense,
  generateLicenses,
  getLicenseSummary,
  listLicenses,
  resetLicenseDevices,
  updateLicense
} from "../../_lib/licenses.js";

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "content-type": "application/json; charset=UTF-8",
      "cache-control": "no-store"
    }
  });
}

async function requireAdmin(context) {
  const session = await parseSession(context.request, context.env);
  return session?.kind === "admin";
}

async function readJson(request) {
  const contentType = request.headers.get("content-type") || "";
  if (!/application\/json/i.test(contentType)) {
    return {};
  }
  return request.json();
}

export async function onRequest(context) {
  if (!(await requireAdmin(context))) {
    return jsonResponse(
      {
        success: false,
        message: "请先登录管理员账号",
        requiresAdminLogin: true
      },
      401
    );
  }

  const action = context.params.action;

  try {
    if (context.request.method === "GET" && action === "licenses") {
      const url = new URL(context.request.url);
      const [summary, licenses] = await Promise.all([
        getLicenseSummary(context.env),
        listLicenses(context.env, {
          status: url.searchParams.get("status") || "all",
          search: url.searchParams.get("search") || "",
          limit: url.searchParams.get("limit") || "100"
        })
      ]);

      return jsonResponse({
        success: true,
        summary,
        licenses
      });
    }

    if (context.request.method !== "POST") {
      return jsonResponse(
        {
          success: false,
          message: "Method Not Allowed"
        },
        405
      );
    }

    const body = await readJson(context.request);

    if (action === "generate") {
      const result = await generateLicenses(context.env, body);
      return jsonResponse({
        success: true,
        message: `已生成 ${result.keys.length} 个卡密`,
        generated: result
      });
    }

    if (action === "update") {
      const license = await updateLicense(context.env, body);
      return jsonResponse({
        success: true,
        message: "卡密已更新",
        license
      });
    }

    if (action === "reset_devices") {
      const license = await resetLicenseDevices(context.env, body);
      return jsonResponse({
        success: true,
        message: "设备绑定已重置",
        license
      });
    }

    if (action === "delete") {
      await deleteLicense(context.env, body);
      return jsonResponse({
        success: true,
        message: "卡密已删除"
      });
    }

    return jsonResponse(
      {
        success: false,
        message: "不支持的管理动作"
      },
      404
    );
  } catch (error) {
    return jsonResponse(
      {
        success: false,
        message: error instanceof Error ? error.message : "管理员接口请求失败"
      },
      500
    );
  }
}
