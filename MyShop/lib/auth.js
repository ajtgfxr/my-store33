const enc = new TextEncoder();
const ITERATIONS = 100000;            // أقصى قيمة مسموحة في Cloudflare Workers
const SESSION_SEC = 60 * 60 * 24 * 7; // 7 أيام
export const WINDOW_MS = 10 * 60 * 1000;

const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const fromHex = h => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));

export const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });

export function normalizeDigits(s) {
  return String(s || "").replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d)).trim();
}
export const validId = id => /^\d{7}$/.test(id);
export const validPass = p => typeof p === "string" && p.length >= 6 && p.length <= 100;

export const randomHex = n => toHex(crypto.getRandomValues(new Uint8Array(n)));
export const sha256Hex = async s => toHex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

export async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromHex(saltHex), iterations: ITERATIONS }, key, 256);
  return toHex(bits);
}

export function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

export async function readBody(request) {
  const ct = request.headers.get("Content-Type") || "";
  if (!ct.includes("application/json")) return null;
  try {
    const text = await request.text();
    if (text.length > 2000) return null;
    return JSON.parse(text);
  } catch (e) { return null; }
}

export function getCookie(request, name) {
  const m = (request.headers.get("Cookie") || "").match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? m[1] : null;
}

export const sessionCookie = (token, maxAge = SESSION_SEC) =>
  `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;

export async function createSession(env, userId) {
  const token = randomHex(32);
  const now = Date.now();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now).run();
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256Hex(token), userId, now + SESSION_SEC * 1000).run();
  return sessionCookie(token);
}

export async function getUser(env, request) {
  const token = getCookie(request, "session");
  if (!token) return null;
  return await env.DB.prepare(
    "SELECT u.id AS id FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256Hex(token), Date.now()).first();
}

// حد المحاولات
export async function countAttempts(env, key) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM attempts WHERE key = ? AND ts > ?")
    .bind(key, Date.now() - WINDOW_MS).first();
  return r ? r.n : 0;
}
export async function addAttempt(env, key) {
  await env.DB.prepare("INSERT INTO attempts (key, ts) VALUES (?, ?)").bind(key, Date.now()).run();
}
export async function clearAttempts(env, key) {
  await env.DB.prepare("DELETE FROM attempts WHERE key = ?").bind(key).run();
}
export async function purgeOldAttempts(env) {
  await env.DB.prepare("DELETE FROM attempts WHERE ts < ?").bind(Date.now() - WINDOW_MS).run();
}
