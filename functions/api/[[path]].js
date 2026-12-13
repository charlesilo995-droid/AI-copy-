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
async function ensureAuthTokens(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS auth_tokens (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, purpose TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')))").run();
}
async function createAuthToken(env, request, user, purpose) {
  await ensureAuthTokens(env);
  await env.DB.prepare("DELETE FROM auth_tokens WHERE user_id=? AND purpose=?").bind(user.id,purpose).run();
  const token=randomHex(32);
  const expiresAt=new Date(Date.now()+(purpose==='verify'?86400000:3600000)).toISOString().replace('T',' ').slice(0,19);
  await env.DB.prepare("INSERT INTO auth_tokens (id,user_id,token_hash,purpose,expires_at) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),user.id,await digest(token),purpose,expiresAt).run();
  const base=env.APP_ORIGIN||new URL(request.url).origin;
  const link=new URL(purpose==='verify'?'/verify-email':'/reset-password',base); link.searchParams.set('token',token);
  if(!env.RESEND_API_KEY||!env.RESEND_FROM)return false;
  const subject=purpose==='verify'?'Verify your AI Copy email':'Reset your AI Copy password';
  const message=purpose==='verify'?'Confirm your email address to help secure your account.':'Use this one-time link to choose a new password. It expires in one hour.';
  const html='<div style="font-family:Arial,sans-serif;max-width:560px;margin:30px auto;padding:28px;background:#111522;color:#f5f7fb;border-radius:16px"><h1>AI COPY</h1><h2>'+subject+'</h2><p>'+message+'</p><p><a href="'+link+'" style="display:inline-block;padding:13px 22px;background:#8b5cf6;color:white;text-decoration:none;border-radius:9px">Continue</a></p></div>';
  const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{'Authorization':'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.RESEND_FROM,to:[user.email],subject,html,text:message+' '+link})});
  return response.ok;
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
      let emailSent = false;
      try { emailSent = await createAuthToken(env, request, { id, email }, "verify"); } catch {}
      return json({
        ok: true,
        user: { id, email, emailVerified: false },
        notice: emailSent ? "Account created. Check your inbox to verify your email." : "Account created. Email delivery is not configured yet; verification link could not be sent."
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

    if (path === "/api/auth/verify" && request.method === "POST") {
      await ensureAuthTokens(env); const body=await readBody(request); const token=String(body.token||'');
      if(!/^[a-f0-9]{64}$/.test(token))return json({error:'Verification link is invalid or expired.'},400);
      const row=await env.DB.prepare("SELECT id,user_id FROM auth_tokens WHERE token_hash=? AND purpose='verify' AND expires_at>datetime('now')").bind(await digest(token)).first();
      if(!row)return json({error:'Verification link is invalid or expired.'},400);
      await env.DB.prepare('UPDATE users SET email_verified=1 WHERE id=?').bind(row.user_id).run();
      await env.DB.prepare('DELETE FROM auth_tokens WHERE id=?').bind(row.id).run();
      return json({ok:true,message:'Your email is verified.'});
    }
    if (path === "/api/auth/resend-verification" && request.method === "POST") {
      const auth=await requireUser(request,env); if(auth.response)return auth.response;
      if(auth.user.email_verified)return json({ok:true,message:'Your email is already verified.'});
      try { const sent=await createAuthToken(env,request,auth.user,'verify'); return json({ok:true,sent,message:sent?'Verification email sent.':'Email delivery is not configured yet.'}); } catch { return json({error:'Could not send verification email.'},503); }
    }
    if (path === "/api/auth/forgot" && request.method === "POST") {
      await ensureAuthTokens(env); const body=await readBody(request); const email=String(body.email||'').trim().toLowerCase();
      if(!email||email.length>254||!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))return json({error:'Enter a valid email address.'},400);
      const user=await env.DB.prepare('SELECT id,email FROM users WHERE email=?').bind(email).first();
      if(user){try{await createAuthToken(env,request,user,'reset');}catch{}}
      return json({ok:true,message:'If an account exists for that email, a reset link will be sent.'});
    }
    if (path === "/api/auth/reset" && request.method === "POST") {
      await ensureAuthTokens(env); const body=await readBody(request); const token=String(body.token||''); const password=String(body.password||'');
      if(!/^[a-f0-9]{64}$/.test(token))return json({error:'Reset link is invalid or expired.'},400);
      if(password.length<10||password.length>128)return json({error:'Password must be between 10 and 128 characters.'},400);
      const row=await env.DB.prepare("SELECT id,user_id FROM auth_tokens WHERE token_hash=? AND purpose='reset' AND expires_at>datetime('now')").bind(await digest(token)).first();
      if(!row)return json({error:'Reset link is invalid or expired.'},400);
      const salt=randomHex(16); const hash=await passwordHash(password,salt);
      await env.DB.prepare('UPDATE users SET password_hash=?,password_salt=? WHERE id=?').bind(hash,salt,row.user_id).run();
      await env.DB.prepare('DELETE FROM auth_tokens WHERE user_id=?').bind(row.user_id).run();
      await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(row.user_id).run();
      return json({ok:true,message:'Password updated. Please sign in again.'});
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