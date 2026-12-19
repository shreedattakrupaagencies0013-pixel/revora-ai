// Revora AI - Cloudflare Worker
// Bindings: DB
// Secrets: OPENAI_API_KEY, BOOTSTRAP_SECRET

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { ...CORS, "Content-Type": "application/json" }
});

const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const now = () => new Date().toISOString();

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error("Invalid hex");
  }

  const bytes = new Uint8Array(hex.length / 2);

  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }

  return bytes;
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    enc.encode(value)
  );

  return bytesToHex(new Uint8Array(digest));
}

async function makePasswordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(String(password)),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return bytesToHex(salt) + ":" +
    bytesToHex(new Uint8Array(bits));
}

async function checkPassword(password, stored) {
  try {
    if (typeof stored !== "string") return false;

    const parts = stored.split(":");
    if (parts.length !== 2) return false;

    const [saltHex, expectedHex] = parts;

    if (!/^[0-9a-fA-F]{32}$/.test(saltHex)) return false;
    if (!/^[0-9a-fA-F]{64}$/.test(expectedHex)) return false;

    const salt = hexToBytes(saltHex);

    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(String(password)),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations: 100000,
        hash: "SHA-256"
      },
      key,
      256
    );

    const actual = bytesToHex(new Uint8Array(bits));

    return actual.toLowerCase() === expectedHex.toLowerCase();

  } catch {
    return false;
  }
}

async function body(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}

async function columns(db, table) {
  const result = await db.prepare(
    `PRAGMA table_info(${table})`
  ).all();

  return result.results || [];
}

async function insertRow(db, table, values) {
  const cols = await columns(db, table);
  const available = new Set(cols.map(c => c.name));

  const entries = Object.entries(values).filter(
    ([key, value]) => available.has(key) && value !== undefined
  );

  if (!entries.length) {
    throw new Error(`No matching columns in ${table}`);
  }

  const names = entries.map(([key]) => key);
  const valuesList = entries.map(([, value]) => value);

  return db.prepare(
    `INSERT INTO ${table} (${names.join(",")})
     VALUES (${names.map(() => "?").join(",")})`
  ).bind(...valuesList).run();
}

async function getSession(req, env) {
  const token = (req.headers.get("Authorization") || "")
    .replace(/^Bearer\s+/i, "")
    .trim();

  if (!token) return null;

  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(`
    SELECT s.*,
      u.name AS user_name,
      u.email AS user_email,
      a.name AS agency_name,
      sa.name AS super_name,
      sa.email AS super_email
    FROM sessions s
    LEFT JOIN users u ON CAST(u.id AS TEXT)=s.user_id
    LEFT JOIN agencies a ON a.id=s.agency_id
    LEFT JOIN super_admins sa ON sa.id=s.super_admin_id
    WHERE s.token_hash=? AND s.expires_at>?
    LIMIT 1
  `).bind(tokenHash, now()).first();

  return session ? { ...session, token } : null;
}

async function createSession(env, data) {
  const token = `${uid()}.${uid()}`;

  await insertRow(env.DB, "sessions", {
    id: uid(),
    token_hash: await sha256(token),
    user_id: data.user_id == null ? null : String(data.user_id),
    super_admin_id: data.super_admin_id || null,
    agency_id: data.agency_id || null,
    role: data.role,
    expires_at: new Date(
      Date.now() + 30 * 86400000
    ).toISOString(),
    created_at: now()
  });

  return token;
}

async function logActivity(env, agencyId, userId, action, details = "") {
  try {
    await insertRow(env.DB, "activity_logs", {
      id: uid(),
      agency_id: agencyId,
      user_id: userId || null,
      action,
      details,
      created_at: now()
    });
  } catch {}
}

async function generateKeywordSuggestions(
  env, business, keywords, language, rating
) {
  if (!env.OPENAI_API_KEY) {
    throw new Error("OPENAI_API_KEY secret is missing.");
  }

  const prompt = [
    `Create short ${language} review-writing prompts/sentence starters for a customer of "${business.name}" (${business.category || "business"}).`,
    `Business keywords supplied by the business: ${keywords.join(", ")}.`,
    `Star rating selected: ${rating}/5.`,
    "Important rules:",
    "- Do NOT write a first-person testimonial or claim that the writer visited, bought, ate, received service, or had any experience.",
    "- Do NOT invent facts, quality claims, staff behavior, prices, cleanliness, speed, outcomes, or customer emotions.",
    "- Treat keywords only as optional topics the real customer may mention if they personally experienced them.",
    "- Return 4 concise neutral prompts or sentence starters with [your real experience] placeholders.",
    "- Tell the customer to keep only statements that are true for them.",
    "- Do not ask for a positive review. Match the selected rating neutrally.",
    "Return plain text only."
  ].join("\n");

  const response = await fetch(
    "https://api.openai.com/v1/responses",
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.OPENAI_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "gpt-4.1-mini",
        input: prompt
      })
    }
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error?.message || "AI request failed.");
  }

  const output = (data.output || [])
    .flatMap(item => item.content || [])
    .filter(item => item.type === "output_text")
    .map(item => item.text)
    .join("\n")
    .trim();

  if (!output) {
    throw new Error("AI did not return suggestions.");
  }

  return output;
}
async function handleBootstrap(req, env) {
  const data = await body(req);

  if (!env.BOOTSTRAP_SECRET) {
    return json({ error: "BOOTSTRAP_SECRET missing" }, 500);
  }

  if (data.secret !== env.BOOTSTRAP_SECRET) {
    return json({ error: "Invalid bootstrap secret" }, 401);
  }

  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");
  const name = String(data.name || "Super Admin").trim();

  if (!email || !password || password.length < 8) {
    return json({
      error: "Valid email and password (minimum 8 characters) required"
    }, 400);
  }

  const existing = await env.DB.prepare(
    "SELECT id FROM super_admins WHERE email=? LIMIT 1"
  ).bind(email).first();

  if (existing) {
    return json({ error: "Super admin already exists" }, 409);
  }

  const id = uid();
  const passwordHash = await makePasswordHash(password);

  await insertRow(env.DB, "super_admins", {
    id,
    name,
    email,
    password_hash: passwordHash,
    created_at: now()
  });

  return json({ success: true, message: "Super admin created" });
}

async function handleLogin(req, env) {
  const data = await body(req);
  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (!email || !password) {
    return json({ error: "Email and password required" }, 400);
  }

  const admin = await env.DB.prepare(
    "SELECT * FROM super_admins WHERE lower(email)=? LIMIT 1"
  ).bind(email).first();

  if (admin) {
    const valid = await checkPassword(
      password,
      admin.password_hash
    );

    if (!valid) {
      return json({ error: "Invalid email or password" }, 401);
    }

    const token = await createSession(env, {
      super_admin_id: admin.id,
      role: "super_admin"
    });

    return json({
      success: true,
      token,
      user: {
        id: admin.id,
        name: admin.name,
        email: admin.email,
        role: "super_admin"
      }
    });
  }

  const user = await env.DB.prepare(
    "SELECT * FROM users WHERE lower(email)=? LIMIT 1"
  ).bind(email).first();

  if (!user) {
    return json({ error: "Invalid email or password" }, 401);
  }

  const valid = await checkPassword(password, user.password_hash);

  if (!valid) {
    return json({ error: "Invalid email or password" }, 401);
  }

  const token = await createSession(env, {
    user_id: user.id,
    agency_id: user.agency_id,
    role: user.role || "agency"
  });

  return json({
    success: true,
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      agency_id: user.agency_id,
      role: user.role || "agency"
    }
  });
}

async function handleMe(req, env) {
  const session = await getSession(req, env);

  if (!session) {
    return json({ error: "Unauthorized" }, 401);
  }

  return json({
    success: true,
    user: {
      id: session.super_admin_id || session.user_id,
      name: session.super_name || session.user_name,
      email: session.super_email || session.user_email,
      agency_id: session.agency_id,
      role: session.role
    }
  });
}

async function handleLogout(req, env) {
  const session = await getSession(req, env);

  if (session) {
    await env.DB.prepare(
      "DELETE FROM sessions WHERE id=?"
    ).bind(session.id).run();
  }

  return json({ success: true });
}

async function requireAuth(req, env) {
  const session = await getSession(req, env);

  if (!session) {
    return {
      error: json({ error: "Unauthorized" }, 401)
    };
  }

  return { session };
}

async function handleDashboard(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;
  const agencyId = s.agency_id;

  if (s.role === "super_admin") {
    const agencies = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM agencies"
    ).first();

    const businesses = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM businesses"
    ).first();

    const users = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    return json({
      success: true,
      stats: {
        agencies: agencies?.total || 0,
        businesses: businesses?.total || 0,
        users: users?.total || 0
      }
    });
  }

  const businesses = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM businesses WHERE agency_id=?"
  ).bind(agencyId).first();

  const qr = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM qr_codes WHERE agency_id=?"
  ).bind(agencyId).first();

  return json({
    success: true,
    stats: {
      businesses: businesses?.total || 0,
      qr_codes: qr?.total || 0
    }
  });
}

async function handleAgencies(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  if (auth.session.role !== "super_admin") {
    return json({ error: "Forbidden" }, 403);
  }

  if (req.method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id,name,email,created_at FROM agencies ORDER BY created_at DESC"
    ).all();

    return json({
      success: true,
      agencies: result.results || []
    });
  }

  if (req.method === "POST") {
    const data = await body(req);
    const name = String(data.name || "").trim();
    const email = String(data.email || "").trim().toLowerCase();

    if (!name || !email) {
      return json({ error: "Agency name and email required" }, 400);
    }

    const exists = await env.DB.prepare(
      "SELECT id FROM agencies WHERE lower(email)=? LIMIT 1"
    ).bind(email).first();

    if (exists) {
      return json({ error: "Agency email already exists" }, 409);
    }

    const id = uid();

    await insertRow(env.DB, "agencies", {
      id,
      name,
      email,
      status: "active",
      plan: "free",
      created_at: now()
    });

    return json({
      success: true,
      agency: { id, name, email }
    });
  }

  return json({ error: "Method not allowed" }, 405);
}

async function handleBusinesses(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (req.method === "GET") {
    let result;

    if (s.role === "super_admin") {
      result = await env.DB.prepare(
        "SELECT * FROM businesses ORDER BY created_at DESC"
      ).all();
    } else {
      result = await env.DB.prepare(
        "SELECT * FROM businesses WHERE agency_id=? ORDER BY created_at DESC"
      ).bind(s.agency_id).all();
    }

    return json({
      success: true,
      businesses: result.results || []
    });
  }

  if (req.method === "POST") {
    const data = await body(req);
    const name = String(data.name || "").trim();

    if (!name) {
      return json({ error: "Business name required" }, 400);
    }

    const id = uid();

    await insertRow(env.DB, "businesses", {
      id,
      agency_id: s.agency_id || data.agency_id,
      name,
      category: data.category || "",
      address: data.address || "",
      contact: data.contact || "",
      google_review_link: data.google_review_link || "",
      created_at: now()
    });

    return json({ success: true, id });
  }

  return json({ error: "Method not allowed" }, 405);
}
async function handleQR(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (req.method === "GET") {
    let result;

    if (s.role === "super_admin") {
      result = await env.DB.prepare(
        "SELECT * FROM qr_codes ORDER BY created_at DESC"
      ).all();
    } else {
      result = await env.DB.prepare(
        "SELECT * FROM qr_codes WHERE agency_id=? ORDER BY created_at DESC"
      ).bind(s.agency_id).all();
    }

    return json({ success: true, qr_codes: result.results || [] });
  }

  if (req.method === "POST") {
    const data = await body(req);
    const id = uid();
    const token = uid().replace(/-/g, "");

    await insertRow(env.DB, "qr_codes", {
      id,
      agency_id: s.agency_id || data.agency_id,
      business_id: data.business_id || null,
      token,
      name: data.name || "Review QR",
      created_at: now()
    });

    return json({ success: true, id, token });
  }

  return json({ error: "Method not allowed" }, 405);
}

async function handleReviews(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  let result;

  if (s.role === "super_admin") {
    result = await env.DB.prepare(
      "SELECT * FROM review_drafts ORDER BY created_at DESC LIMIT 200"
    ).all();
  } else {
    result = await env.DB.prepare(
      "SELECT * FROM review_drafts WHERE agency_id=? ORDER BY created_at DESC LIMIT 200"
    ).bind(s.agency_id).all();
  }

  return json({ success: true, reviews: result.results || [] });
}

async function handleAI(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const data = await body(req);
  const business = {
    name: data.business_name || "Business",
    category: data.category || ""
  };

  const keywords = Array.isArray(data.keywords)
    ? data.keywords.slice(0, 15).map(x => String(x))
    : [];

  const language = data.language || "Marathi";
  const rating = Math.max(1, Math.min(5, Number(data.rating || 5)));

  try {
    const output = await generateKeywordSuggestions(
      env, business, keywords, language, rating
    );

    return json({ success: true, suggestions: output });
  } catch (error) {
    return json({ error: error.message || "AI generation failed" }, 500);
  }
}

async function handleUsers(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (s.role !== "super_admin") {
    return json({ error: "Forbidden" }, 403);
  }

  const result = await env.DB.prepare(
    "SELECT id,agency_id,name,email,role,created_at FROM users ORDER BY created_at DESC"
  ).all();

  return json({ success: true, users: result.results || [] });
}

async function handlePlans(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const result = await env.DB.prepare(
    "SELECT * FROM plans ORDER BY created_at ASC"
  ).all().catch(() => ({ results: [] }));

  return json({ success: true, plans: result.results || [] });
}

async function handleSubscriptions(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;
  let result;

  if (s.role === "super_admin") {
    result = await env.DB.prepare(
      "SELECT * FROM subscriptions ORDER BY created_at DESC"
    ).all();
  } else {
    result = await env.DB.prepare(
      "SELECT * FROM subscriptions WHERE agency_id=? ORDER BY created_at DESC"
    ).bind(s.agency_id).all();
  }

  return json({ success: true, subscriptions: result.results || [] });
}

async function handleAIUsage(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;
  let result;

  if (s.role === "super_admin") {
    result = await env.DB.prepare(
      "SELECT * FROM ai_usage ORDER BY created_at DESC LIMIT 200"
    ).all();
  } else {
    result = await env.DB.prepare(
      "SELECT * FROM ai_usage WHERE agency_id=? ORDER BY created_at DESC LIMIT 200"
    ).bind(s.agency_id).all();
  }

  return json({ success: true, usage: result.results || [] });
}

async function handleSettings(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  return json({
    success: true,
    settings: {
      agency_id: auth.session.agency_id,
      role: auth.session.role
    }
  });
}

async function handlePublicQR(req, env, token) {
  const qr = await env.DB.prepare(
    "SELECT q.*, b.name AS business_name, b.category, b.address, b.google_review_link FROM qr_codes q LEFT JOIN businesses b ON b.id=q.business_id WHERE q.token=? LIMIT 1"
  ).bind(token).first();

  if (!qr) {
    return new Response("QR code not found", { status: 404 });
  }

  try {
    await insertRow(env.DB, "qr_scans", {
      id: uid(),
      qr_code_id: qr.id,
      business_id: qr.business_id,
      agency_id: qr.agency_id,
      created_at: now()
    });
  } catch {}

  const reviewLink = qr.google_review_link || "#";

  return new Response(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHTML(qr.business_name || qr.name || "Review")}</title>
<style>
body{font-family:Arial,sans-serif;background:#f3f5fa;margin:0;padding:25px;color:#202638}
main{max-width:430px;margin:40px auto;background:white;padding:28px;border-radius:18px;text-align:center;box-shadow:0 5px 25px #0001}
h2{margin-top:0}p{line-height:1.6;color:#596174}
a{display:block;background:#2457db;color:white;padding:15px;border-radius:10px;text-decoration:none;font-weight:bold}
</style>
</head>
<body>
<main>
<h2>${escapeHTML(qr.business_name || qr.name || "Review")}</h2>
<p>Share your honest feedback about your experience.</p>
<a href="${escapeHTML(reviewLink)}" target="_blank" rel="noopener">Write a Google Review</a>
</main>
</body>
</html>`, {
    headers: { "Content-Type": "text/html; charset=UTF-8" }
  });
}

function escapeHTML(value) {
  return String(value || "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

async function route(req, env) {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: CORS });
  }

  const url = new URL(req.url);
  let path = url.pathname.replace(/\/+$/, "") || "/";

  if (path === "/api/api") path = "/api";
  if (path.startsWith("/api/api/")) {
    path = path.replace("/api/api/", "/api/");
  }

  const publicQR = path.match(/^\/r\/([a-zA-Z0-9_-]+)$/);

  if (publicQR) {
    return handlePublicQR(req, env, publicQR[1]);
  }

  try {
    if (path === "/api/health") {
      return json({ success: true, service: "Revora AI" });
    }

    if (path === "/api/auth/bootstrap" && req.method === "POST") {
      return handleBootstrap(req, env);
    }

    if (path === "/api/auth/login" && req.method === "POST") {
      return handleLogin(req, env);
    }

    if (path === "/api/auth/me") {
      return handleMe(req, env);
    }

    if (path === "/api/auth/logout") {
      return handleLogout(req, env);
    }

    if (path === "/api/dashboard") return handleDashboard(req, env);
    if (path === "/api/agencies") return handleAgencies(req, env);
    if (path === "/api/businesses") return handleBusinesses(req, env);
    if (path === "/api/qr") return handleQR(req, env);
    if (path === "/api/reviews") return handleReviews(req, env);
    if (path === "/api/ai/generate") return handleAI(req, env);
    if (path === "/api/users") return handleUsers(req, env);
    if (path === "/api/plans") return handlePlans(req, env);
    if (path === "/api/subscriptions") return handleSubscriptions(req, env);
    if (path === "/api/ai-usage") return handleAIUsage(req, env);
    if (path === "/api/settings") return handleSettings(req, env);

    return json({ error: "API route not found", path }, 404);

  } catch (error) {
    console.error("Revora API error:", error);
    return json({
      error: error.message || "Internal server error"
    }, 500);
  }
}

export default {
  async fetch(request, env) {
    return route(request, env);
  }
};
