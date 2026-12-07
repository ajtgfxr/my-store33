import { json, readBody, normalizeDigits, validId, hashPassword, safeEqual,
  createSession, countAttempts, addAttempt, clearAttempts, purgeOldAttempts } from "../../lib/auth.js";

const MAX_FAILS = 5;
const DUMMY_SALT = "00112233445566778899aabbccddeeff";

export async function onRequestPost({ request, env }) {
  try {
    const body = await readBody(request);
    if (!body) return json({ ok: false, error: "BAD_REQUEST" }, 400);

    const id = normalizeDigits(body.id);
    const password = typeof body.password === "string" ? body.password.slice(0, 100) : "";
    if (!validId(id) || !password) return json({ ok: false, error: "BAD_CREDENTIALS" }, 401);

    await purgeOldAttempts(env);
    const idKey = "id:" + id;
    const ipKey = "ip:" + (request.headers.get("CF-Connecting-IP") || "unknown");
    if (await countAttempts(env, idKey) >= MAX_FAILS || await countAttempts(env, ipKey) >= MAX_FAILS * 4) {
      return json({ ok: false, error: "RATE_LIMIT" }, 429);
    }

    const user = await env.DB.prepare("SELECT id, pass_hash, salt FROM users WHERE id = ?").bind(id).first();
    // نفس وقت التنفيذ سواء الـ ID موجود أو لا
    const hash = await hashPassword(password, user ? user.salt : DUMMY_SALT);
    if (!user || !safeEqual(hash, user.pass_hash)) {
      await addAttempt(env, idKey);
      await addAttempt(env, ipKey);
      return json({ ok: false, error: "BAD_CREDENTIALS" }, 401);
    }

    await clearAttempts(env, idKey);
    const cookie = await createSession(env, user.id);
    return json({ ok: true, id: user.id }, 200, { "Set-Cookie": cookie });
  } catch (e) {
    return json({ ok: false, error: "SERVER_ERROR" }, 500);
  }
}
