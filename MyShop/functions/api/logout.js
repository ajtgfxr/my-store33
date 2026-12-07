import { json, getCookie, sha256Hex, sessionCookie } from "../../lib/auth.js";

export async function onRequestPost({ request, env }) {
  try {
    const token = getCookie(request, "session");
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
    }
  } catch (e) {}
  return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
}
