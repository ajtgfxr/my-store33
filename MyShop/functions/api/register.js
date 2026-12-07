import { json, readBody, normalizeDigits, validId, validPass, randomHex, hashPassword,
  createSession, countAttempts, addAttempt, purgeOldAttempts } from "../../lib/auth.js";

export async function onRequestPost({ request, env }) {
  try {
    const body = await readBody(request);
    if (!body) return json({ ok: false, error: "BAD_REQUEST" }, 400);

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ipKey = "reg:" + ip;
    await purgeOldAttempts(env);
    if (await countAttempts(env, ipKey) >= 10) return json({ ok: false, error: "RATE_LIMIT" }, 429);
    await addAttempt(env, ipKey);

    const id = normalizeDigits(body.id);
    const password = body.password;
    if (!validId(id)) return json({ ok: false, error: "INVALID_ID" }, 400);
    if (!validPass(password)) return json({ ok: false, error: "WEAK_PASSWORD" }, 400);

    const exists = await env.DB.prepare("SELECT 1 FROM users WHERE id = ?").bind(id).first();
    if (exists) return json({ ok: false, error: "ID_TAKEN" }, 409);

    const salt = randomHex(16);
    const hash = await hashPassword(password, salt);
    try {
      await env.DB.prepare("INSERT INTO users (id, pass_hash, salt, created_at) VALUES (?, ?, ?, ?)")
        .bind(id, hash, salt, Date.now()).run();
    } catch (e) {
      return json({ ok: false, error: "ID_TAKEN" }, 409);
    }

    const cookie = await createSession(env, id);
    return json({ ok: true, id }, 200, { "Set-Cookie": cookie });
  } catch (e) {
    return json({ ok: false, error: "SERVER_ERROR" }, 500);
  }
}
