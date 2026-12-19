const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...cors,
      "Content-Type": "application/json"
    }
  });
}

function html(data, status = 200) {
  return new Response(data, {
    status,
    headers: {
      ...cors,
      "Content-Type": "text/html; charset=UTF-8"
    }
  });
}

const uid = () => crypto.randomUUID();

async function body(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}

function responseError(message, status = 400) {
  return json({ success: false, error: message }, status);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);

  const toHex = bytes =>
    Array.from(bytes)
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");

  return toHex(salt) + ":" + toHex(new Uint8Array(bits));
}

async function verifyPassword(password, stored) {
  try {
    const [saltHex, hashHex] = stored.split(":");

    const salt = new Uint8Array(
      saltHex.match(/.{2}/g).map(x => parseInt(x, 16))
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    }, key, 256);

    const actual = Array.from(new Uint8Array(bits))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");

    return actual === hashHex;
  } catch {
    return false;
  }
}

function getToken(req) {
  const auth = req.headers.get("Authorization") || "";
  return auth.startsWith("Bearer ") ? auth.slice(7) : "";
}

async function getSession(req, env) {
  const token = getToken(req);

  if (!token) return null;

  return await env.DB.prepare(`
    SELECT id, user_id, super_admin_id,
           agency_id, role, expires_at
    FROM sessions
    WHERE id = ?
      AND expires_at > datetime('now')
    LIMIT 1
  `).bind(token).first();
}

async function requireAuth(req, env) {
  const session = await getSession(req, env);

  if (!session) {
    return { error: responseError("Login required", 401) };
  }

  return { session };
}

function isSuperAdmin(session) {
  return session.role === "super_admin";
}

async function logActivity(env, agencyId, userId, action, details = "") {
  try {
    await env.DB.prepare(`
      INSERT INTO activity_logs
      (id, agency_id, user_id, action, details, created_at)
      VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(uid(), agencyId, userId, action, details).run();
  } catch (e) {
    console.log("Activity log:", e.message);
  }
}

// ADMIN PASSWORD RESET

async function handleAdminPasswordReset(req, env) {
  const data = await body(req);

  if (!env.BOOTSTRAP_SECRET ||
      data.secret !== env.BOOTSTRAP_SECRET) {
    return responseError("Unauthorized", 403);
  }

  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.new_password || "");

  if (!email || password.length < 8) {
    return responseError("Valid email and minimum 8 character password required");
  }

  const admin = await env.DB.prepare(`
    SELECT id FROM super_admins
    WHERE email = ?
    LIMIT 1
  `).bind(email).first();

  if (!admin) {
    return responseError("Admin email not found", 404);
  }

  const passwordHash = await hashPassword(password);

  await env.DB.prepare(`
    UPDATE super_admins
    SET password_hash = ?
    WHERE id = ?
  `).bind(passwordHash, admin.id).run();

  return json({
    success: true,
    message: "Admin password reset successful"
  });
}
// AUTH + BOOTSTRAP

async function handleBootstrap(req, env) {
  const data = await body(req);

  if (!env.BOOTSTRAP_SECRET ||
      data.secret !== env.BOOTSTRAP_SECRET) {
    return responseError("Invalid bootstrap secret", 403);
  }

  const existing = await env.DB.prepare(
    "SELECT id FROM super_admins LIMIT 1"
  ).first();

  if (existing) {
    return responseError("Super Admin already exists", 409);
  }

  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (!email || password.length < 8) {
    return responseError("Valid email and password required");
  }

  const passwordHash = await hashPassword(password);

  await env.DB.prepare(`
    INSERT INTO super_admins
    (id, name, email, password_hash, created_at)
    VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).bind(
    uid(),
    data.name || "Revora Admin",
    email,
    passwordHash
  ).run();

  return json({ success: true, message: "Admin created" });
}

async function handleLogin(req, env) {
  const data = await body(req);

  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (!email || !password) {
    return responseError("Email and password required");
  }

  const admin = await env.DB.prepare(`
    SELECT id, name, email, password_hash
    FROM super_admins
    WHERE email = ?
    LIMIT 1
  `).bind(email).first();

  let user;
  let role;
  let userId = null;
  let superAdminId = null;
  let agencyId = null;

  if (admin && await verifyPassword(password, admin.password_hash)) {
    user = admin;
    role = "super_admin";
    superAdminId = admin.id;
  } else {
    const normalUser = await env.DB.prepare(`
      SELECT id, agency_id, name, email, password_hash, role
      FROM users WHERE email = ? LIMIT 1
    `).bind(email).first();

    if (!normalUser ||
        !(await verifyPassword(password, normalUser.password_hash))) {
      return responseError("Invalid email or password", 401);
    }

    user = normalUser;
    role = normalUser.role || "agency_admin";
    userId = normalUser.id;
    agencyId = normalUser.agency_id;
  }

  const token = uid();

  await env.DB.prepare(`
    INSERT INTO sessions
    (id, user_id, super_admin_id, agency_id, role, expires_at)
    VALUES (?, ?, ?, ?, ?, datetime('now', '+7 days'))
  `).bind(token, userId, superAdminId, agencyId, role).run();

  return json({
    success: true,
    token,
    user: {
      id: userId || superAdminId,
      name: user.name,
      email: user.email,
      role,
      agency_id: agencyId
    }
  });
}

async function handleMe(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (isSuperAdmin(s)) {
    const admin = await env.DB.prepare(`
      SELECT id, name, email
      FROM super_admins WHERE id = ?
    `).bind(s.super_admin_id).first();

    return json({
      success: true,
      user: { ...admin, role: "super_admin", agency_id: null }
    });
  }

  const user = await env.DB.prepare(`
    SELECT id, name, email, role, agency_id
    FROM users WHERE id = ?
  `).bind(s.user_id).first();

  return json({ success: true, user });
}

async function handleLogout(req, env) {
  const token = getToken(req);

  if (token) {
    await env.DB.prepare(
      "DELETE FROM sessions WHERE id = ?"
    ).bind(token).run();
  }

  return json({ success: true });
}

// DASHBOARD

async function handleDashboard(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  if (isSuperAdmin(auth.session)) {
    const agencies = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM agencies"
    ).first();

    const users = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    const businesses = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM businesses"
    ).first();

    const reviews = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM review_drafts"
    ).first();

    return json({
      success: true,
      stats: {
        agencies: agencies.total,
        users: users.total,
        businesses: businesses.total,
        reviews: reviews.total
      }
    });
  }

  const agencyId = auth.session.agency_id;

  const businesses = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM businesses WHERE agency_id = ?"
  ).bind(agencyId).first();

  const reviews = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM review_drafts WHERE agency_id = ?"
  ).bind(agencyId).first();

  const qr = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM qr_codes WHERE agency_id = ?"
  ).bind(agencyId).first();

  return json({
    success: true,
    stats: {
      businesses: businesses.total,
      reviews: reviews.total,
      qr_codes: qr.total
    }
  });
}

// BUSINESS API

async function handleBusinesses(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (req.method === "GET") {
    const result = isSuperAdmin(s)
      ? await env.DB.prepare(
          "SELECT * FROM businesses ORDER BY created_at DESC"
        ).all()
      : await env.DB.prepare(
          "SELECT * FROM businesses WHERE agency_id = ? ORDER BY created_at DESC"
        ).bind(s.agency_id).all();

    return json({ success: true, businesses: result.results });
  }

  if (req.method === "POST") {
    const data = await body(req);
    const agencyId = isSuperAdmin(s) ? data.agency_id : s.agency_id;

    if (!agencyId || !data.name) {
      return responseError("Agency and business name required");
    }

    const id = uid();

    await env.DB.prepare(`
      INSERT INTO businesses
      (id, agency_id, name, google_review_link,
       category, contact, created_at)
      VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(
      id, agencyId, data.name,
      data.google_review_link || "",
      data.category || "",
      data.contact || ""
    ).run();

    return json({ success: true, id });
  }

  return responseError("Method not allowed", 405);
}
// ===============================
// PART 3: QR CODE + AI + API ROUTES
// ===============================

const WORKER_URL =
  "https://revora-ai.shreedattakrupaagencies0013.workers.dev";

// ---------- QR CODE ----------

async function handleQR(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  const data = await body(req);

  if (!data.business_id) {
    return json({ success: false, error: "Business ID required" }, 400);
  }

  const business = await env.DB.prepare(
    "SELECT * FROM businesses WHERE id = ? AND agency_id = ?"
  ).bind(data.business_id, session.agency_id).first();

  if (!business) {
    return json({ success: false, error: "Business not found" }, 404);
  }

  const qrId = uid();
  const token = uid().replaceAll("-", "");
  const landingUrl = `${WORKER_URL}/review/${token}`;

  await env.DB.prepare(`
    INSERT INTO qr_codes (id, agency_id, business_id, created_at)
    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
  `).bind(qrId, session.agency_id, business.id).run();

  await env.DB.prepare(`
    INSERT INTO qr_code_details
    (id, qr_id, business_id, token, landing_url, scan_count, status, created_at)
    VALUES (?, ?, ?, ?, ?, 0, 'active', CURRENT_TIMESTAMP)
  `).bind(uid(), qrId, business.id, token, landingUrl).run();

  return json({
    success: true,
    qr_id: qrId,
    token,
    landing_url: landingUrl
  });
}

// ---------- PUBLIC QR LANDING PAGE ----------

async function publicLanding(token, env) {
  const record = await env.DB.prepare(`
    SELECT q.token, q.status, b.name, b.category, b.google_review_link
    FROM qr_code_details q
    JOIN businesses b ON b.id = q.business_id
    WHERE q.token = ? AND q.status = 'active'
  `).bind(token).first();

  if (!record) {
    return new Response("QR code not found or inactive.", {
      status: 404,
      headers: { "Content-Type": "text/plain" }
    });
  }

  await env.DB.prepare(`
    UPDATE qr_code_details
    SET scan_count = scan_count + 1
    WHERE token = ?
  `).bind(token).run();

  await env.DB.prepare(`
    INSERT INTO qr_scans (id, qr_id, business_id, scanned_at)
    SELECT ?, qr_id, ?, CURRENT_TIMESTAMP
    FROM qr_code_details WHERE token = ?
  `).bind(uid(), record.business_id || "", token).run();

  const googleLink = record.google_review_link || "#";

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review ${record.name}</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f3f5fa;font-family:Arial,sans-serif;color:#202638}
.card{max-width:430px;margin:45px auto;padding:28px 22px;background:white;
border-radius:18px;text-align:center;box-shadow:0 8px 30px #0001}
.logo{font-size:27px;font-weight:800;color:#5b4be7}
h2{margin-top:25px}
p{color:#687085;line-height:1.6}
a{display:block;background:#5b4be7;color:white;text-decoration:none;
padding:15px;border-radius:10px;font-weight:bold;margin-top:25px}
.small{font-size:12px;margin-top:25px}
</style>
</head>
<body>
<div class="card">
<div class="logo">Revora AI</div>
<h2>${escapeHTML(record.name)}</h2>
<p>${escapeHTML(record.category || "Business")}</p>
<p>तुमचा प्रामाणिक अभिप्राय Google वर शेअर करा.</p>
<a href="${escapeHTML(googleLink)}" target="_blank" rel="noopener">
Continue to Google Review
</a>
<div class="small">Powered by Revora AI</div>
</div>
</body>
</html>`;

  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store"
    }
  });
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

// ---------- AI REVIEW SUGGESTIONS ----------

async function handleAIGenerate(req, env) {
  const session = await getSession(req, env);
  if (!session) {
    return json({ success: false, error: "Unauthorized" }, 401);
  }

  if (!env.OPENAI_API_KEY) {
    return json({ success: false, error: "AI service not configured" }, 500);
  }

  const data = await body(req);

  const businessName = String(data.business_name || "").trim();
  const category = String(data.category || "").trim();
  const keywords = String(data.keywords || "").trim();
  const rating = Number(data.rating || 5);
  const language = String(data.language || "Marathi").trim();

  if (!businessName) {
    return json({ success: false, error: "Business name required" }, 400);
  }

  if (!keywords) {
    return json({ success: false, error: "SEO keywords required" }, 400);
  }

  if (![1, 2, 3, 4, 5].includes(rating)) {
    return json({ success: false, error: "Invalid rating" }, 400);
  }

  const prompt = `
You are Revora AI, a genuine customer review writing assistant.

Business name: ${businessName}
Business category: ${category}
SEO keywords: ${keywords}
Star rating selected: ${rating}
Language: ${language}

Generate 3 short review-writing suggestions in ${language}.

IMPORTANT RULES:
- Do not pretend to be a customer.
- Do not invent customer experience, visits, purchases, services or facts.
- Do not claim the customer experienced something that was not provided.
- Use the SEO keywords naturally, without keyword stuffing.
- Give sentence starters or editable templates with [your experience] placeholders.
- Make it clear that the customer must edit the suggestions to reflect their real experience.
- Never pressure the customer to leave a positive review.
- Return only the suggestions, numbered 1 to 3.
`;

  try {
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

    const result = await response.json();

    if (!response.ok) {
      return json({
        success: false,
        error: result.error?.message || "AI generation failed"
      }, 500);
    }

    const generatedText =
      result.output_text ||
      result.output?.map(item =>
        item.content?.map(c => c.text || "").join("")
      ).join("\n") || "";

    const draftId = uid();

    await env.DB.prepare(`
      INSERT INTO review_drafts
      (id, agency_id, business_id, feedback, language, draft, rating, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(
      draftId,
      session.agency_id,
      data.business_id || null,
      `SEO Keywords: ${keywords}`,
      language,
      generatedText,
      rating
    ).run();

    return json({
      success: true,
      generatedText,
      draft_id: draftId
    });

  } catch (error) {
    return json({
      success: false,
      error: "AI service error"
    }, 500);
  }
}

// ---------- REVIEWS HISTORY ----------

async function handleReviews(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  const result = await env.DB.prepare(`
    SELECT * FROM review_drafts
    WHERE agency_id = ?
    ORDER BY created_at DESC
    LIMIT 100
  `).bind(session.agency_id).all();

  return json({ success: true, reviews: result.results || [] });
}

// ---------- AGENCIES ----------

async function handleAgencies(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  if (session.role !== "super_admin") {
    return json({ success: false, error: "Access denied" }, 403);
  }

  const result = await env.DB.prepare(`
    SELECT id, name, email, status, plan, created_at
    FROM agencies
    ORDER BY created_at DESC
  `).all();

  return json({ success: true, agencies: result.results || [] });
}

// ---------- USERS ----------

async function handleUsers(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  const result = await env.DB.prepare(`
    SELECT id, agency_id, name, email, role, created_at
    FROM users
    WHERE agency_id = ?
    ORDER BY created_at DESC
  `).bind(session.agency_id).all();

  return json({ success: true, users: result.results || [] });
}

// ---------- PLANS ----------

async function handlePlans(req, env) {
  const result = await env.DB.prepare(`
    SELECT * FROM plans
    WHERE status = 'active'
    ORDER BY price ASC
  `).all();

  return json({ success: true, plans: result.results || [] });
}

// ---------- SUBSCRIPTIONS ----------

async function handleSubscriptions(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  const result = await env.DB.prepare(`
    SELECT * FROM subscriptions
    WHERE agency_id = ?
    ORDER BY start_date DESC
  `).bind(session.agency_id).all();

  return json({
    success: true,
    subscriptions: result.results || []
  });
}

// ---------- AI USAGE ----------

async function handleAIUsage(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  const result = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM review_drafts
    WHERE agency_id = ?
  `).bind(session.agency_id).first();

  return json({
    success: true,
    total_generations: result?.total || 0
  });
}

// ---------- SETTINGS ----------

async function handleSettings(req, env) {
  const session = await getSession(req, env);
  if (!session) return json({ success: false, error: "Unauthorized" }, 401);

  if (req.method === "GET") {
    const result = await env.DB.prepare(`
      SELECT * FROM agency_settings WHERE agency_id = ?
    `).bind(session.agency_id).first();

    return json({ success: true, settings: result || {} });
  }

  if (req.method === "POST" || req.method === "PUT") {
    const data = await body(req);
    const settings = JSON.stringify(data.settings || {});

    const existing = await env.DB.prepare(`
      SELECT id FROM agency_settings WHERE agency_id = ?
    `).bind(session.agency_id).first();

    if (existing) {
      await env.DB.prepare(`
        UPDATE agency_settings
        SET settings = ?, updated_at = CURRENT_TIMESTAMP
        WHERE agency_id = ?
      `).bind(settings, session.agency_id).run();
    } else {
      await env.DB.prepare(`
        INSERT INTO agency_settings (id, agency_id, settings, created_at)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
      `).bind(uid(), session.agency_id, settings).run();
    }

    return json({ success: true, message: "Settings saved" });
  }

  return json({ success: false, error: "Method not allowed" }, 405);
}

// ---------- MAIN WORKER ----------
async function adminResetPage() {
  return new Response(`<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Revora Admin Password Reset</title>
<style>
body{font-family:Arial;background:#f3f5fa;padding:20px}
.card{max-width:400px;margin:40px auto;background:white;padding:25px;border-radius:15px}
input,button{width:100%;padding:13px;margin:10px 0;box-sizing:border-box}
button{background:#5b4be7;color:white;border:0;border-radius:8px}
</style>
</head>
<body>
<div class="card">
<h2>Revora AI Admin Reset</h2>
<form id="resetForm">
<input name="secret" type="password" placeholder="Bootstrap Secret" required>
<input name="email" type="email" value="shreedattakrupaagencies0013@gmail.com" required>
<input name="new_password" type="password" placeholder="New Password (8+ characters)" required>
<button type="submit">Reset Password</button>
</form>
<p id="result"></p>
</div>
<script>
document.getElementById("resetForm").onsubmit=async function(e){
e.preventDefault();
const f=new FormData(this);
const data=Object.fromEntries(f.entries());
const r=await fetch("/api/auth/reset-admin",{
method:"POST",
headers:{"Content-Type":"application/json"},
body:JSON.stringify(data)
});
const j=await r.json();
document.getElementById("result").textContent=
j.success?"Password Reset Successful":(j.error||"Reset Failed");
};
</script>
</body>
</html>`, {
headers:{"Content-Type":"text/html;charset=UTF-8","Cache-Control":"no-store"}
});
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }
    if (method === "GET" && path === "/admin-reset") {
  return adminResetPage();
    }

    try {
      // Public QR landing page
      if (method === "GET" && path.startsWith("/review/")) {
        const token = path.split("/")[2];
        return publicLanding(token, env);
      }

      // Admin password reset
      if (method === "POST" && path === "/api/auth/reset-admin") {
        return handleAdminPasswordReset(request, env);
      }

      // Authentication
      if (path === "/api/auth/bootstrap" && method === "POST") {
        return handleBootstrap(request, env);
      }

      if (path === "/api/auth/login" && method === "POST") {
        return handleLogin(request, env);
      }

      if (path === "/api/auth/me" && method === "GET") {
        return handleMe(request, env);
      }

      if (path === "/api/auth/logout" && method === "POST") {
        return handleLogout(request, env);
      }

      // Dashboard
      if (path === "/api/dashboard" && method === "GET") {
        return handleDashboard(request, env);
      }

      // Businesses
      if (path === "/api/businesses") {
        return handleBusinesses(request, env);
      }

      // QR
      if (path === "/api/qr" && method === "POST") {
        return handleQR(request, env);
      }

      // AI
      if (path === "/api/generate" && method === "POST") {
        return handleAIGenerate(request, env);
      }

      // Reviews
      if (path === "/api/reviews" && method === "GET") {
        return handleReviews(request, env);
      }

      // Agencies
      if (path === "/api/agencies" && method === "GET") {
        return handleAgencies(request, env);
      }

      // Users
      if (path === "/api/users" && method === "GET") {
        return handleUsers(request, env);
      }

      // Plans
      if (path === "/api/plans" && method === "GET") {
        return handlePlans(request, env);
      }

      // Subscriptions
      if (path === "/api/subscriptions" && method === "GET") {
        return handleSubscriptions(request, env);
      }

      // AI usage
      if (path === "/api/ai-usage" && method === "GET") {
        return handleAIUsage(request, env);
      }

      // Settings
      if (path === "/api/settings") {
        return handleSettings(request, env);
      }

      return json({
        success: false,
        error: "API route not found"
      }, 404);

    } catch (error) {
      return json({
        success: false,
        error: error.message || "Internal server error"
      }, 500);
    }
  }
};
