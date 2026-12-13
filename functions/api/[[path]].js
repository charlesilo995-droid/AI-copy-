const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
});

const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
const randomHex = (length = 32) => {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return hex(bytes);
};
const digest = async (value) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
const passwordHash = async (password, salt) => {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt), iterations: 120000 }, key, 256);
  return hex(bits);
};
const cookieToken = (request) => {
  const raw = request.headers.get("Cookie") || "";
  const match = raw.match(/(?:^|;\\s*)ai_copy_session=([a-f0-9]{64})(?:;|$)/);
  return match?.[1] || null;
};
const sessionCookie = (token, maxAge) => `ai_copy_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const readBody = async (request) => {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 20000) throw new Error("Request too large");
  return await request.json();
};
async function currentUser(request, env) {
  const token = cookieToken(request);
  if (!token) return null;
  const tokenHash = await digest(token);
  const row = await env.DB.prepare(
    "SELECT u.id, u.email, u.email_verified FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at > datetime('now')"
  ).bind(tokenHash).first();
  return row || null;
}
async function requireUser(request, env) {
  const user = await currentUser(request, env);
  return user ? { user } : { response: json({ error: "Please sign in to continue." }, 401) };
}

export async function onRequest({ request, env }) {
  if (!env.DB) return json({ error: "Database binding DB is not configured." }, 503);
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  try {
    if (path === "/api/health" && request.method === "GET") {
      await env.DB.prepare("SELECT 1 AS ok").first();
      return json({ ok: true, service: "AI Copy API", database: "connected" });
    }

    if (path === "/api/auth/register" && request.method === "POST") {
      const body = await readBody(request);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || email.length > 254) {
        return json({ error: "Enter a valid email address." }, 400);
      }
      if (password.length < 10 || password.length > 128) {
        return json({ error: "Password must be between 10 and 128 characters." }, 400);
      }
      const salt = randomHex(16);
      const hash = await passwordHash(password, salt);
      const id = crypto.randomUUID();
      try {
        await env.DB.prepare("INSERT INTO users (id,email,password_hash,password_salt) VALUES (?,?,?,?)")
          .bind(id, email, hash, salt).run();
      } catch {
        return json({ error: "An account with this email may already exist." }, 409);
      }
      const token = randomHex(32);
      const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);
      await env.DB.prepare("INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)")
        .bind(await digest(token), id, expiresAt).run();
      return json({
        ok: true,
        user: { id, email, emailVerified: false },
        notice: "Account created. Email verification will be enabled when the email delivery service is connected."
      }, 201, { "Set-Cookie": sessionCookie(token, 7 * 24 * 60 * 60) });
    }

    if (path === "/api/auth/login" && request.method === "POST") {
      const body = await readBody(request);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!email || !password || password.length > 128) return json({ error: "Enter your email and password." }, 400);
      const user = await env.DB.prepare("SELECT id,email,password_hash,password_salt,email_verified FROM users WHERE email=?")
        .bind(email).first();
      if (!user) return json({ error: "Email or password is incorrect." }, 401);
      const candidate = await passwordHash(password, user.password_salt);
      if (candidate !== user.password_hash) return json({ error: "Email or password is incorrect." }, 401);
      const token = randomHex(32);
      const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString().replace("T", " ").slice(0, 19);
      await env.DB.prepare("INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)")
        .bind(await digest(token), user.id, expiresAt).run();
      return json({ ok: true, user: { id: user.id, email: user.email, emailVerified: Boolean(user.email_verified) } },
        200, { "Set-Cookie": sessionCookie(token, 7 * 24 * 60 * 60) });
    }

    if (path === "/api/auth/logout" && request.method === "POST") {
      const token = cookieToken(request);
      if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
    }

    if (path === "/api/auth/me" && request.method === "GET") {
      const user = await currentUser(request, env);
      return user
        ? json({ ok: true, user: { id: user.id, email: user.email, emailVerified: Boolean(user.email_verified) } })
        : json({ ok: false, user: null }, 401);
    }

    const projectMatch = path.match(/^\/api\/projects\/([0-9a-f-]{36})$/i);
    if (projectMatch && request.method === "PATCH") {
      const auth = await requireUser(request, env);
      if (auth.response) return auth.response;
      const body = await readBody(request);
      const title = String(body.title || "Untitled video").trim().slice(0, 100) || "Untitled video";
      const style = String(body.style || "Cinematic").trim().slice(0, 40);
      const prompt = String(body.prompt || "").trim().slice(0, 4000);
      const audioName = String(body.audioName || "").trim().slice(0, 255) || null;
      const result = await env.DB.prepare("UPDATE projects SET title=?,style=?,prompt=?,audio_name=?,updated_at=datetime('now') WHERE id=? AND user_id=?").bind(title, style, prompt, audioName, projectMatch[1], auth.user.id).run();
      if (!result.meta?.changes) return json({ error: "Project not found." }, 404);
      return json({ ok: true, project: { id: projectMatch[1], title, style, prompt, audio_name: audioName } });
    }
    if (projectMatch && request.method === "DELETE") {
      const auth = await requireUser(request, env);
      if (auth.response) return auth.response;
      const result = await env.DB.prepare("DELETE FROM projects WHERE id=? AND user_id=?").bind(projectMatch[1], auth.user.id).run();
      if (!result.meta?.changes) return json({ error: "Project not found." }, 404);
      return json({ ok: true, deleted: projectMatch[1] });
    }
    if (path === "/api/projects" && request.method === "GET") {
      const auth = await requireUser(request, env);
      if (auth.response) return auth.response;
      const result = await env.DB.prepare(
        "SELECT id,title,style,prompt,audio_name,status,created_at,updated_at FROM projects WHERE user_id=? ORDER BY updated_at DESC LIMIT 100"
      ).bind(auth.user.id).all();
      return json({ ok: true, projects: result.results || [] });
    }

    if (path === "/api/projects" && request.method === "POST") {
      const auth = await requireUser(request, env);
      if (auth.response) return auth.response;
      const body = await readBody(request);
      const title = String(body.title || "Untitled video").trim().slice(0, 100);
      const style = String(body.style || "Cinematic").trim().slice(0, 40);
      const prompt = String(body.prompt || "").trim().slice(0, 4000);
      const audioName = String(body.audioName || "").trim().slice(0, 255) || null;
      const id = crypto.randomUUID();
      await env.DB.prepare("INSERT INTO projects (id,user_id,title,style,prompt,audio_name) VALUES (?,?,?,?,?,?)")
        .bind(id, auth.user.id, title || "Untitled video", style, prompt, audioName).run();
      return json({ ok: true, project: { id, title, style, prompt, audio_name: audioName, status: "draft" } }, 201);
    }

    return json({ error: "API route not found." }, 404);
  } catch (error) {
    if (error?.message === "Request too large") return json({ error: error.message }, 413);
    return json({ error: "The server could not complete this request." }, 500);
  }
}