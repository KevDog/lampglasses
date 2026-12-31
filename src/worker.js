const CATEGORIES = ["Illustration", "Flash", "Practice skin"];
const TYPES = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_IMAGES = 10;
const IMG_KEY = /^[0-9a-f-]{36}\/\d{1,2}-(full|thumb)\.(jpg|png|webp)$/;
const ID = /^[0-9a-f-]{36}$/;

const SESSION_COOKIE = "lg_session";
const SESSION_DAYS = 30;
const LOCK_WINDOW_S = 15 * 60;   // failures are counted over 15 minutes
const LOCK_PER_IP = 5;           // wrong guesses allowed per address in that window
const LOCK_GLOBAL = 30;          // wrong guesses allowed from everyone combined
const enc = new TextEncoder();

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", ...headers },
  });
const fail = (status, message) => json({ error: message }, status);

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// ---- Studio sign-in: one password, stored only as a PBKDF2 hash in the STUDIO_PASSWORD_HASH secret ----

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (bytes) => b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function sameBytes(a, b) { // constant time
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Parses "pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>"; null when missing or malformed. */
function parseHash(stored) {
  const m = /^pbkdf2-sha256\$(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$/.exec(String(stored || "").trim());
  if (!m) return null;
  const iterations = Number(m[1]);
  if (!(iterations >= 10000 && iterations <= 100000)) return null;
  try { return { iterations, salt: unb64(m[2]), hash: unb64(m[3]) }; } catch { return null; }
}
async function passwordMatches(password, parsed) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: parsed.salt, iterations: parsed.iterations }, key, parsed.hash.length * 8);
  return sameBytes(new Uint8Array(bits), parsed.hash);
}

/** Sessions are signed with a key derived from the password hash, so changing the password signs everyone out. */
async function sessionKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", enc.encode("lampglasses-session:" + env.STUDIO_PASSWORD_HASH.trim()));
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
async function signSession(env, exp) {
  const sig = await crypto.subtle.sign("HMAC", await sessionKey(env), enc.encode("session." + exp));
  return `${exp}.${b64url(sig)}`;
}
function readCookie(request, name) {
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}
const cookieHeader = (value, maxAge) =>
  `${SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;

/** Throws unless the request carries a valid session. Fails closed when no password is configured. */
async function requireAdmin(request, env) {
  if (!parseHash(env.STUDIO_PASSWORD_HASH)) throw new HttpError(403, "The Studio password has not been set up yet.");
  const token = readCookie(request, SESSION_COOKIE);
  const dot = token.indexOf(".");
  const exp = Number(token.slice(0, dot));
  if (dot < 1 || !Number.isInteger(exp) || exp <= Math.floor(Date.now() / 1000)) throw new HttpError(401, "Not signed in.");
  const expected = await signSession(env, exp);
  if (!sameBytes(enc.encode(token), enc.encode(expected))) throw new HttpError(401, "Not signed in.");
}

async function login(request, env) {
  const parsed = parseHash(env.STUDIO_PASSWORD_HASH);
  if (!parsed) throw new HttpError(403, "The Studio password has not been set up yet.");
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const now = Math.floor(Date.now() / 1000), since = now - LOCK_WINDOW_S;

  const counts = await env.DB.prepare(
    "SELECT COUNT(*) AS total, COALESCE(SUM(ip = ?1), 0) AS mine FROM auth_failures WHERE at > ?2"
  ).bind(ip, since).first();
  if (counts.mine >= LOCK_PER_IP || counts.total >= LOCK_GLOBAL) {
    throw new HttpError(429, "Too many wrong passwords. Wait 15 minutes and try again.");
  }

  const body = await request.json().catch(() => null);
  const password = typeof body?.password === "string" ? body.password : "";
  if (!password || password.length > 200 || !(await passwordMatches(password, parsed))) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM auth_failures WHERE at <= ?").bind(since),
      env.DB.prepare("INSERT INTO auth_failures (ip, at) VALUES (?, ?)").bind(ip, now),
    ]);
    throw new HttpError(401, "Wrong password.");
  }
  await env.DB.prepare("DELETE FROM auth_failures WHERE ip = ?").bind(ip).run();
  const maxAge = SESSION_DAYS * 86400;
  return json({ ok: true }, 200, { "set-cookie": cookieHeader(await signSession(env, now + maxAge), maxAge) });
}

function cleanText(value, max, name, required = false) {
  const s = String(value ?? "").trim();
  if (required && !s) throw new HttpError(400, `${name} is required.`);
  if (s.length > max) throw new HttpError(400, `${name} is too long (max ${max} characters).`);
  return s;
}
function cleanUrl(value, host, name) {
  const s = String(value ?? "").trim();
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol === "https:" && (u.hostname === host || u.hostname.endsWith("." + host))) return u.href;
  } catch {}
  throw new HttpError(400, `${name} link should start with https://www.${host}/`);
}
function cleanCategory(value) {
  if (!CATEGORIES.includes(value)) throw new HttpError(400, "Pick a category.");
  return value;
}

/** Checks the first bytes really are the image type the browser claimed. */
function looksLike(type, b) {
  if (type === "image/jpeg") return b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (type === "image/png") return b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
  if (type === "image/webp") return b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50;
  return false;
}
async function readImage(file, label) {
  if (!file || typeof file === "string") throw new HttpError(400, `${label} is missing.`);
  if (!TYPES[file.type]) throw new HttpError(400, `${label} must be a JPEG, PNG or WebP image.`);
  if (file.size > MAX_FILE_BYTES) throw new HttpError(413, `${label} is larger than 8 MB.`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!looksLike(file.type, bytes)) throw new HttpError(400, `${label} is not a valid image.`);
  return { bytes, type: file.type, ext: TYPES[file.type] };
}

function rowToPost(r) {
  return {
    id: r.id, title: r.title, category: r.category, medium: r.medium, caption: r.caption,
    instagram_url: r.instagram_url, tiktok_url: r.tiktok_url,
    images: JSON.parse(r.images), published: !!r.published, created_at: r.created_at,
  };
}

async function createPost(request, env) {
  const form = await request.formData();
  const title = cleanText(form.get("title"), 80, "Title", true);
  const category = cleanCategory(form.get("category"));
  const medium = cleanText(form.get("medium"), 80, "Medium");
  const caption = cleanText(form.get("caption"), 400, "Caption");
  const instagram_url = cleanUrl(form.get("instagram_url"), "instagram.com", "Instagram");
  const tiktok_url = cleanUrl(form.get("tiktok_url"), "tiktok.com", "TikTok");

  const fulls = form.getAll("full"), thumbs = form.getAll("thumb");
  const ws = form.getAll("w"), hs = form.getAll("h");
  if (!fulls.length) throw new HttpError(400, "Choose at least one photo.");
  if (fulls.length > MAX_IMAGES) throw new HttpError(400, `No more than ${MAX_IMAGES} photos per post.`);
  if (thumbs.length !== fulls.length) throw new HttpError(400, "Upload was incomplete. Try again.");

  const id = crypto.randomUUID();
  const images = [], written = [];
  try {
    for (let i = 0; i < fulls.length; i++) {
      const full = await readImage(fulls[i], `Photo ${i + 1}`);
      const thumb = await readImage(thumbs[i], `Photo ${i + 1} preview`);
      const w = Number.parseInt(ws[i], 10), h = Number.parseInt(hs[i], 10);
      if (!(w > 0 && w <= 20000 && h > 0 && h <= 20000)) throw new HttpError(400, `Photo ${i + 1} has no size.`);
      const fullKey = `${id}/${i}-full.${full.ext}`, thumbKey = `${id}/${i}-thumb.${thumb.ext}`;
      await env.MEDIA.put(fullKey, full.bytes, { httpMetadata: { contentType: full.type } });
      written.push(fullKey);
      await env.MEDIA.put(thumbKey, thumb.bytes, { httpMetadata: { contentType: thumb.type } });
      written.push(thumbKey);
      images.push({ full: fullKey, thumb: thumbKey, w, h });
    }
    const created_at = new Date().toISOString();
    await env.DB.prepare(
      "INSERT INTO posts (id, title, category, medium, caption, instagram_url, tiktok_url, images, published, created_at) VALUES (?,?,?,?,?,?,?,?,1,?)"
    ).bind(id, title, category, medium, caption, instagram_url, tiktok_url, JSON.stringify(images), created_at).run();
    return json(rowToPost({ id, title, category, medium, caption, instagram_url, tiktok_url, images: JSON.stringify(images), published: 1, created_at }), 201);
  } catch (err) {
    if (written.length) await env.MEDIA.delete(written); // do not leave orphaned photos behind
    throw err;
  }
}

async function updatePost(request, env, id) {
  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") throw new HttpError(400, "Nothing to save.");
  const sets = [], vals = [];
  const set = (col, v) => { sets.push(`${col} = ?`); vals.push(v); };
  if ("title" in body) set("title", cleanText(body.title, 80, "Title", true));
  if ("category" in body) set("category", cleanCategory(body.category));
  if ("medium" in body) set("medium", cleanText(body.medium, 80, "Medium"));
  if ("caption" in body) set("caption", cleanText(body.caption, 400, "Caption"));
  if ("instagram_url" in body) set("instagram_url", cleanUrl(body.instagram_url, "instagram.com", "Instagram"));
  if ("tiktok_url" in body) set("tiktok_url", cleanUrl(body.tiktok_url, "tiktok.com", "TikTok"));
  if ("published" in body) set("published", body.published ? 1 : 0);
  if (!sets.length) throw new HttpError(400, "Nothing to save.");
  const res = await env.DB.prepare(`UPDATE posts SET ${sets.join(", ")} WHERE id = ?`).bind(...vals, id).run();
  if (!res.meta.changes) throw new HttpError(404, "That post no longer exists.");
  const row = await env.DB.prepare("SELECT * FROM posts WHERE id = ?").bind(id).first();
  return json(rowToPost(row));
}

async function deletePost(env, id) {
  const row = await env.DB.prepare("SELECT images FROM posts WHERE id = ?").bind(id).first();
  if (!row) throw new HttpError(404, "That post no longer exists.");
  const keys = JSON.parse(row.images).flatMap((i) => [i.full, i.thumb]);
  await env.DB.prepare("DELETE FROM posts WHERE id = ?").bind(id).run();
  if (keys.length) await env.MEDIA.delete(keys);
  return json({ ok: true });
}

async function serveImage(request, env, key) {
  if (!IMG_KEY.test(key)) return new Response("Not found", { status: 404 });
  const obj = await env.MEDIA.get(key);
  if (!obj) return new Response("Not found", { status: 404 });
  return new Response(obj.body, {
    headers: {
      "content-type": obj.httpMetadata?.contentType || "application/octet-stream",
      "cache-control": "public, max-age=31536000, immutable",
      "x-content-type-options": "nosniff",
      etag: obj.httpEtag,
    },
  });
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname, method = request.method;

  if (path.startsWith("/img/")) {
    if (method !== "GET" && method !== "HEAD") return new Response("Method not allowed", { status: 405 });
    return serveImage(request, env, path.slice(5));
  }

  if (path === "/api/posts" && method === "GET") {
    const { results } = await env.DB.prepare("SELECT * FROM posts WHERE published = 1 ORDER BY created_at DESC").all();
    return json(results.map(rowToPost), 200, { "cache-control": "public, max-age=30" });
  }

  // Anything that changes state must come from this site's own pages.
  const sameOrigin = request.headers.get("origin") === url.origin;

  if (path === "/api/login" && method === "POST") {
    if (!sameOrigin) throw new HttpError(403, "Request refused.");
    return login(request, env);
  }
  if (path === "/api/logout" && method === "POST") {
    if (!sameOrigin) throw new HttpError(403, "Request refused.");
    return json({ ok: true }, 200, { "set-cookie": cookieHeader("", 0) });
  }

  if (path.startsWith("/api/admin/")) {
    if (method !== "GET" && !sameOrigin) throw new HttpError(403, "Request refused.");
    await requireAdmin(request, env);

    if (path === "/api/admin/me" && method === "GET") return json({ ok: true });
    if (path === "/api/admin/posts" && method === "GET") {
      const { results } = await env.DB.prepare("SELECT * FROM posts ORDER BY created_at DESC").all();
      return json(results.map(rowToPost));
    }
    if (path === "/api/admin/posts" && method === "POST") return createPost(request, env);
    const m = path.match(/^\/api\/admin\/posts\/([^/]+)$/);
    if (m && ID.test(m[1])) {
      if (method === "PATCH") return updatePost(request, env, m[1]);
      if (method === "DELETE") return deletePost(env, m[1]);
    }
  }
  return fail(404, "Not found.");
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (err) {
      if (err instanceof HttpError) return fail(err.status, err.message);
      console.error(err);
      return fail(500, "Something went wrong. Try again.");
    }
  },
};
