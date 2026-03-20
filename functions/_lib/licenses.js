import { extractRequestMeta, getAuthConfig } from "./auth.js";

function requireDb(env) {
  if (!env?.DB) {
    throw new Error("缺少 D1 绑定 DB，请先在 Cloudflare Pages / Wrangler 中绑定数据库");
  }

  return env.DB;
}

function toIsoString(date) {
  return date instanceof Date ? date.toISOString() : new Date(date).toISOString();
}

function parseInteger(value, fallback) {
  const parsed = Number.parseInt(String(value ?? ""), 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function sanitizePrefix(rawValue) {
  const normalized = String(rawValue || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
    .slice(0, 8);

  return normalized || "PLANT";
}

function normalizeLicenseKey(rawValue) {
  return String(rawValue || "")
    .trim()
    .toUpperCase()
    .replace(/\s+/g, "")
    .replace(/[^A-Z0-9-]/g, "");
}

function keyPreview(licenseKey) {
  if (licenseKey.length <= 14) return licenseKey;
  return `${licenseKey.slice(0, 10)}...${licenseKey.slice(-4)}`;
}

function randomSegment(length) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => alphabet[byte % alphabet.length]).join("");
}

export function generateLicenseKey(prefix = "PLANT") {
  const cleanPrefix = sanitizePrefix(prefix);
  return `${cleanPrefix}-${randomSegment(5)}-${randomSegment(5)}-${randomSegment(5)}`;
}

async function sha256Hex(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function hashLicenseKey(env, licenseKey) {
  const config = getAuthConfig(env);
  const pepper = String(env?.LICENSE_KEY_PEPPER || config.sessionSecret || "license-pepper");
  return sha256Hex(`${pepper}::${normalizeLicenseKey(licenseKey)}`);
}

function rowToLicense(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    key_preview: row.key_preview,
    note: row.note || "",
    status: row.status,
    effective_status: row.effective_status || row.status,
    max_devices: Number(row.max_devices || 1),
    device_count: Number(row.device_count || 0),
    created_at: row.created_at || "",
    updated_at: row.updated_at || "",
    expires_at: row.expires_at || "",
    last_used_at: row.last_used_at || "",
    last_ip: row.last_ip || "",
    last_user_agent: row.last_user_agent || ""
  };
}

function currentIso() {
  return new Date().toISOString();
}

async function insertLog(env, licenseId, action, detail, request) {
  const db = requireDb(env);
  const meta = request ? extractRequestMeta(request) : { ip: "", userAgent: "" };

  await db
    .prepare(
      `INSERT INTO license_logs (license_id, action, detail, ip, user_agent, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
    )
    .bind(licenseId || null, action, detail || "", meta.ip, meta.userAgent, currentIso())
    .run();
}

async function getLicenseRowByHash(env, keyHash) {
  const db = requireDb(env);
  const nowIso = currentIso();
  const result = await db
    .prepare(
      `SELECT
         lk.*,
         CASE
           WHEN lk.status = 'disabled' THEN 'disabled'
           WHEN lk.expires_at IS NOT NULL AND lk.expires_at != '' AND lk.expires_at <= ?1 THEN 'expired'
           ELSE 'active'
         END AS effective_status,
         (SELECT COUNT(*) FROM license_devices ld WHERE ld.license_id = lk.id) AS device_count
       FROM license_keys lk
       WHERE lk.key_hash = ?2
       LIMIT 1`
    )
    .bind(nowIso, keyHash)
    .first();

  return rowToLicense(result);
}

async function getLicenseRowById(env, id) {
  const db = requireDb(env);
  const nowIso = currentIso();
  const result = await db
    .prepare(
      `SELECT
         lk.*,
         CASE
           WHEN lk.status = 'disabled' THEN 'disabled'
           WHEN lk.expires_at IS NOT NULL AND lk.expires_at != '' AND lk.expires_at <= ?1 THEN 'expired'
           ELSE 'active'
         END AS effective_status,
         (SELECT COUNT(*) FROM license_devices ld WHERE ld.license_id = lk.id) AS device_count
       FROM license_keys lk
       WHERE lk.id = ?2
       LIMIT 1`
    )
    .bind(nowIso, Number(id))
    .first();

  return rowToLicense(result);
}

async function deviceRowExists(env, licenseId, deviceId) {
  const db = requireDb(env);
  const row = await db
    .prepare("SELECT id FROM license_devices WHERE license_id = ?1 AND device_id = ?2 LIMIT 1")
    .bind(Number(licenseId), deviceId)
    .first();

  return Boolean(row);
}

function loginError(message) {
  return { ok: false, message };
}

export async function loginWithLicenseKey(env, rawLicenseKey, deviceId, request) {
  const licenseKey = normalizeLicenseKey(rawLicenseKey);
  if (!licenseKey) {
    return loginError("请输入有效卡密");
  }

  if (!deviceId) {
    return loginError("设备标识生成失败，请刷新后重试");
  }

  const keyHash = await hashLicenseKey(env, licenseKey);
  const license = await getLicenseRowByHash(env, keyHash);

  if (!license) {
    return loginError("卡密不存在");
  }

  if (license.effective_status === "disabled") {
    await insertLog(env, license.id, "login_denied", "license_disabled", request);
    return loginError("卡密已被禁用");
  }

  if (license.effective_status === "expired") {
    await insertLog(env, license.id, "login_denied", "license_expired", request);
    return loginError("卡密已过期");
  }

  const db = requireDb(env);
  const nowIso = currentIso();
  const meta = extractRequestMeta(request);
  const deviceExists = await deviceRowExists(env, license.id, deviceId);

  if (!deviceExists && license.device_count >= license.max_devices) {
    await insertLog(env, license.id, "login_denied", "device_limit_reached", request);
    return loginError(`该卡密最多允许 ${license.max_devices} 台设备登录`);
  }

  if (deviceExists) {
    await db
      .prepare(
        `UPDATE license_devices
         SET last_seen_at = ?1, last_ip = ?2, last_user_agent = ?3
         WHERE license_id = ?4 AND device_id = ?5`
      )
      .bind(nowIso, meta.ip, meta.userAgent, license.id, deviceId)
      .run();
  } else {
    await db
      .prepare(
        `INSERT INTO license_devices
           (license_id, device_id, first_seen_at, last_seen_at, last_ip, last_user_agent)
         VALUES (?1, ?2, ?3, ?3, ?4, ?5)`
      )
      .bind(license.id, deviceId, nowIso, meta.ip, meta.userAgent)
      .run();
  }

  await db
    .prepare(
      `UPDATE license_keys
       SET last_used_at = ?1, last_ip = ?2, last_user_agent = ?3, updated_at = ?1
       WHERE id = ?4`
    )
    .bind(nowIso, meta.ip, meta.userAgent, license.id)
    .run();

  await insertLog(env, license.id, "login_success", deviceExists ? "known_device" : "new_device", request);

  const freshRow = await getLicenseRowById(env, license.id);
  return {
    ok: true,
    license: freshRow
  };
}

export async function verifyLicenseSession(env, session, request) {
  if (!session?.licenseId) {
    return { ok: false, message: "会话无效，请重新登录" };
  }

  const license = await getLicenseRowById(env, session.licenseId);
  if (!license) {
    return { ok: false, message: "卡密不存在或已删除" };
  }

  if (license.effective_status === "disabled") {
    return { ok: false, message: "卡密已被禁用" };
  }

  if (license.effective_status === "expired") {
    return { ok: false, message: "卡密已过期" };
  }

  const deviceId = session.deviceId;
  if (!deviceId) {
    return { ok: false, message: "设备信息缺失，请重新登录" };
  }

  const activeDevice = await deviceRowExists(env, license.id, deviceId);
  if (!activeDevice) {
    await insertLog(env, license.id, "session_denied", "device_binding_missing", request);
    return { ok: false, message: "当前设备授权已失效，请重新登录" };
  }

  return {
    ok: true,
    license
  };
}

export async function generateLicenses(env, options = {}) {
  const db = requireDb(env);
  const quantity = Math.max(1, Math.min(200, parseInteger(options.quantity, 1)));
  const validityDays = Math.max(0, Math.min(3650, parseInteger(options.validityDays, 30)));
  const maxDevices = Math.max(1, Math.min(20, parseInteger(options.maxDevices, 1)));
  const note = String(options.note || "").trim().slice(0, 200);
  const prefix = sanitizePrefix(options.prefix);
  const expiresAt = validityDays > 0 ? toIsoString(new Date(Date.now() + validityDays * 24 * 60 * 60 * 1000)) : "";
  const createdAt = currentIso();
  const keys = [];

  while (keys.length < quantity) {
    const plainKey = generateLicenseKey(prefix);
    const preview = keyPreview(plainKey);
    const keyHash = await hashLicenseKey(env, plainKey);

    try {
      await db
        .prepare(
          `INSERT INTO license_keys
             (key_hash, key_preview, note, status, max_devices, created_at, updated_at, expires_at)
           VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?5, ?6)`
        )
        .bind(keyHash, preview, note, maxDevices, createdAt, expiresAt)
        .run();

      keys.push(plainKey);
    } catch (error) {
      if (!String(error?.message || "").toLowerCase().includes("unique")) {
        throw error;
      }
    }
  }

  return {
    keys,
    note,
    expires_at: expiresAt,
    max_devices: maxDevices
  };
}

export async function listLicenses(env, options = {}) {
  const db = requireDb(env);
  const nowIso = currentIso();
  const status = String(options.status || "all").trim().toLowerCase();
  const search = String(options.search || "").trim();
  const limit = Math.max(1, Math.min(200, parseInteger(options.limit, 100)));
  const where = [];
  const binds = [nowIso];

  if (status === "active") {
    where.push(`lk.status = 'active' AND (lk.expires_at IS NULL OR lk.expires_at = '' OR lk.expires_at > ?1)`);
  } else if (status === "disabled") {
    where.push(`lk.status = 'disabled'`);
  } else if (status === "expired") {
    where.push(`lk.status != 'disabled' AND lk.expires_at IS NOT NULL AND lk.expires_at != '' AND lk.expires_at <= ?1`);
  }

  if (search) {
    binds.push(`%${search}%`);
    const bindIndex = binds.length;
    const maybeId = Number.parseInt(search, 10);
    if (Number.isFinite(maybeId)) {
      binds.push(maybeId);
      where.push(`(lk.key_preview LIKE ?${bindIndex} OR lk.note LIKE ?${bindIndex} OR lk.id = ?${bindIndex + 1})`);
    } else {
      where.push(`(lk.key_preview LIKE ?${bindIndex} OR lk.note LIKE ?${bindIndex})`);
    }
  }

  binds.push(limit);
  const sql = `
    SELECT
      lk.*,
      CASE
        WHEN lk.status = 'disabled' THEN 'disabled'
        WHEN lk.expires_at IS NOT NULL AND lk.expires_at != '' AND lk.expires_at <= ?1 THEN 'expired'
        ELSE 'active'
      END AS effective_status,
      (SELECT COUNT(*) FROM license_devices ld WHERE ld.license_id = lk.id) AS device_count
    FROM license_keys lk
    ${where.length ? `WHERE ${where.join(" AND ")}` : ""}
    ORDER BY lk.id DESC
    LIMIT ?${binds.length}
  `;

  const result = await db.prepare(sql).bind(...binds).all();
  const rows = Array.isArray(result.results) ? result.results : [];
  return rows.map(rowToLicense);
}

export async function getLicenseSummary(env) {
  const db = requireDb(env);
  const nowIso = currentIso();
  const row = await db
    .prepare(
      `SELECT
         COUNT(*) AS total,
         SUM(CASE WHEN status = 'disabled' THEN 1 ELSE 0 END) AS disabled,
         SUM(CASE WHEN status != 'disabled' AND expires_at IS NOT NULL AND expires_at != '' AND expires_at <= ?1 THEN 1 ELSE 0 END) AS expired,
         SUM(CASE WHEN status = 'active' AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?1) THEN 1 ELSE 0 END) AS active
       FROM license_keys`
    )
    .bind(nowIso)
    .first();

  return {
    total: Number(row?.total || 0),
    active: Number(row?.active || 0),
    disabled: Number(row?.disabled || 0),
    expired: Number(row?.expired || 0)
  };
}

export async function updateLicense(env, input = {}) {
  const id = parseInteger(input.id, 0);
  if (!id) {
    throw new Error("缺少卡密 ID");
  }

  const current = await getLicenseRowById(env, id);
  if (!current) {
    throw new Error("卡密不存在");
  }

  const nextStatus = String(input.status || current.status).trim().toLowerCase();
  if (!["active", "disabled"].includes(nextStatus)) {
    throw new Error("卡密状态无效");
  }

  const maxDevices = Math.max(1, Math.min(20, parseInteger(input.maxDevices, current.max_devices)));
  const note = String(input.note ?? current.note).trim().slice(0, 200);
  const expiresAtInput = input.expiresAt;
  let expiresAt = current.expires_at || "";

  if (expiresAtInput === null || expiresAtInput === "") {
    expiresAt = "";
  } else if (expiresAtInput !== undefined) {
    const parsedDate = new Date(String(expiresAtInput));
    if (Number.isNaN(parsedDate.getTime())) {
      throw new Error("过期时间格式无效");
    }
    expiresAt = parsedDate.toISOString();
  }

  const db = requireDb(env);
  const updatedAt = currentIso();
  await db
    .prepare(
      `UPDATE license_keys
       SET status = ?1, note = ?2, max_devices = ?3, expires_at = ?4, updated_at = ?5
       WHERE id = ?6`
    )
    .bind(nextStatus, note, maxDevices, expiresAt, updatedAt, id)
    .run();

  return getLicenseRowById(env, id);
}

export async function resetLicenseDevices(env, input = {}) {
  const id = parseInteger(input.id, 0);
  if (!id) {
    throw new Error("缺少卡密 ID");
  }

  const db = requireDb(env);
  await db.prepare("DELETE FROM license_devices WHERE license_id = ?1").bind(id).run();
  await insertLog(env, id, "reset_devices", "admin_reset", null);
  return getLicenseRowById(env, id);
}

export async function deleteLicense(env, input = {}) {
  const id = parseInteger(input.id, 0);
  if (!id) {
    throw new Error("缺少卡密 ID");
  }

  const db = requireDb(env);
  await db.prepare("DELETE FROM license_devices WHERE license_id = ?1").bind(id).run();
  await db.prepare("DELETE FROM license_logs WHERE license_id = ?1").bind(id).run();
  await db.prepare("DELETE FROM license_keys WHERE id = ?1").bind(id).run();
}
