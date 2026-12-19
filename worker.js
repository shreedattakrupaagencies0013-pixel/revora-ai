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
    SELECT
      s.id,
      s.user_id,
      s.super_admin_id,
      s.agency_id,
      s.role,
      s.expires_at
    FROM sessions s
    WHERE s.id = ?
      AND s.expires_at > datetime('now')
    LIMIT 1
  `).bind(token).first();
}

async function requireAuth(req, env) {
  const session = await getSession(req, env);

  if (!session) {
    return {
      error: responseError("Login required", 401)
    };
  }

  return { session };
}

function isSuperAdmin(session) {
  return session.role === "super_admin";
}

async function getAgencyId(session, requestedAgencyId) {
  if (isSuperAdmin(session)) {
    return requestedAgencyId || null;
  }

  return session.agency_id;
}

async function logActivity(env, agencyId, userId, action, details = "") {
  try {
    await env.DB.prepare(`
      INSERT INTO activity_logs
      (id, agency_id, user_id, action, details, created_at)
      VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(
      uid(),
      agencyId,
      userId,
      action,
      details
    ).run();
  } catch (e) {
    console.log("Activity log:", e.message);
  }
}
// AUTH + BOOTSTRAP + DASHBOARD + BUSINESS API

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
  const id = uid();

  await env.DB.prepare(`
    INSERT INTO super_admins
    (id, name, email, password_hash, created_at)
    VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).bind(
    id,
    data.name || "Super Admin",
    email,
    passwordHash
  ).run();

  return json({
    success: true,
    message: "Super Admin created"
  });
}

async function handleLogin(req, env) {
  const data = await body(req);

  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (!email || !password) {
    return responseError("Email and password required");
  }

  let user = null;
  let role = "";
  let agencyId = null;
  let superAdminId = null;
  let userId = null;

  const admin = await env.DB.prepare(`
    SELECT id, name, email, password_hash
    FROM super_admins
    WHERE email = ?
    LIMIT 1
  `).bind(email).first();

  if (admin && await verifyPassword(password, admin.password_hash)) {
    role = "super_admin";
    superAdminId = admin.id;
    userId = null;
    user = admin;
  } else {
    const normalUser = await env.DB.prepare(`
      SELECT id, agency_id, name, email, password_hash, role
      FROM users
      WHERE email = ?
      LIMIT 1
    `).bind(email).first();

    if (!normalUser ||
        !(await verifyPassword(password, normalUser.password_hash))) {
      return responseError("Invalid email or password", 401);
    }

    user = normalUser;
    userId = normalUser.id;
    agencyId = normalUser.agency_id;
    role = normalUser.role || "agency_admin";
  }

  const token = uid();

  await env.DB.prepare(`
    INSERT INTO sessions
    (id, user_id, super_admin_id, agency_id, role, expires_at)
    VALUES (?, ?, ?, ?, ?, datetime('now', '+7 days'))
  `).bind(
    token,
    userId,
    superAdminId,
    agencyId,
    role
  ).run();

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
      FROM super_admins
      WHERE id = ?
    `).bind(s.super_admin_id).first();

    return json({
      success: true,
      user: {
        ...admin,
        role: "super_admin",
        agency_id: null
      }
    });
  }

  const user = await env.DB.prepare(`
    SELECT id, name, email, role, agency_id
    FROM users
    WHERE id = ?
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

  return json({ success: true, message: "Logged out" });
}

async function handleDashboard(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;
  const agencyId = s.agency_id;

  if (isSuperAdmin(s)) {
    const agencies = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM agencies"
    ).first();

    const users = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    const businesses = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM businesses"
    ).first();

    const drafts = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM review_drafts"
    ).first();

    return json({
      success: true,
      stats: {
        agencies: agencies.total,
        users: users.total,
        businesses: businesses.total,
        reviews: drafts.total
      }
    });
  }

  const businesses = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM businesses WHERE agency_id = ?
  `).bind(agencyId).first();

  const reviews = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM review_drafts WHERE agency_id = ?
  `).bind(agencyId).first();

  const qr = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM qr_codes WHERE agency_id = ?
  `).bind(agencyId).first();

  return json({
    success: true,
    stats: {
      businesses: businesses.total,
      reviews: reviews.total,
      qr_codes: qr.total
    }
  });
}

async function handleBusinesses(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (req.method === "GET") {
    if (isSuperAdmin(s)) {
      return json({
        success: true,
        businesses: await env.DB.prepare(`
          SELECT * FROM businesses ORDER BY created_at DESC
        `).all()
      });
    }

    return json({
      success: true,
      businesses: await env.DB.prepare(`
        SELECT * FROM businesses
        WHERE agency_id = ?
        ORDER BY created_at DESC
      `).bind(s.agency_id).all()
    });
  }

  if (req.method === "POST") {
    const data = await body(req);

    const agencyId = isSuperAdmin(s)
      ? data.agency_id
      : s.agency_id;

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
      id,
      agencyId,
      data.name,
      data.google_review_link || "",
      data.category || "",
      data.contact || ""
    ).run();

    await logActivity(env, agencyId, s.user_id, "business_created", data.name);

    return json({
      success: true,
      id,
      message: "Business created"
    });
  }

  return responseError("Method not allowed", 405);
}
// QR CODE API

async function handleQR(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (req.method === "GET") {
    let result;

    if (isSuperAdmin(s)) {
      result = await env.DB.prepare(`
        SELECT q.*, b.name AS business_name
        FROM qr_codes q
        LEFT JOIN businesses b ON b.id = q.business_id
        ORDER BY q.created_at DESC
      `).all();
    } else {
      result = await env.DB.prepare(`
        SELECT q.*, b.name AS business_name
        FROM qr_codes q
        LEFT JOIN businesses b ON b.id = q.business_id
        WHERE q.agency_id = ?
        ORDER BY q.created_at DESC
      `).bind(s.agency_id).all();
    }

    return json({ success: true, qr_codes: result.results });
  }

  if (req.method === "POST") {
    const data = await body(req);

    const agencyId = isSuperAdmin(s)
      ? data.agency_id
      : s.agency_id;

    if (!agencyId || !data.business_id) {
      return responseError("Agency and business required");
    }

    const business = await env.DB.prepare(`
      SELECT id, name
      FROM businesses
      WHERE id = ? AND agency_id = ?
    `).bind(data.business_id, agencyId).first();

    if (!business) {
      return responseError("Business not found", 404);
    }

    const qrId = uid();
    const detailId = uid();
    const token = uid().replace(/-/g, "");

    const landingUrl =
      new URL("/r/" + token, "https://revora-ai.shreedattakrupaagencies.workers.dev").toString();

    await env.DB.prepare(`
      INSERT INTO qr_codes
      (id, agency_id, business_id, created_at)
      VALUES (?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(qrId, agencyId, data.business_id).run();

    await env.DB.prepare(`
      INSERT INTO qr_code_details
      (id, qr_id, business_id, token, landing_url,
       scan_count, status, created_at)
      VALUES (?, ?, ?, ?, ?, 0, 'active', CURRENT_TIMESTAMP)
    `).bind(
      detailId,
      qrId,
      data.business_id,
      token,
      landingUrl
    ).run();

    return json({
      success: true,
      qr_id: qrId,
      token,
      landing_url: landingUrl,
      message: "QR created successfully"
    });
  }

  return responseError("Method not allowed", 405);
}


// PUBLIC QR LANDING PAGE

async function publicLanding(req, env, token) {
  const detail = await env.DB.prepare(`
    SELECT
      qd.id,
      qd.business_id,
      qd.landing_url,
      qd.status,
      b.name,
      b.google_review_link
    FROM qr_code_details qd
    JOIN businesses b ON b.id = qd.business_id
    WHERE qd.token = ?
    LIMIT 1
  `).bind(token).first();

  if (!detail || detail.status !== "active") {
    return html("<h2>QR Code not available</h2>", 404);
  }

  await env.DB.prepare(`
    UPDATE qr_code_details
    SET scan_count = scan_count + 1
    WHERE id = ?
  `).bind(detail.id).run();

  try {
    await env.DB.prepare(`
      INSERT INTO qr_scans
      (id, qr_id, business_id, scanned_at)
      SELECT ?, qr_id, business_id, CURRENT_TIMESTAMP
      FROM qr_code_details WHERE id = ?
    `).bind(uid(), detail.id).run();
  } catch (e) {
    console.log("QR scan tracking:", e.message);
  }

  const businessName = String(detail.name || "Business")
    .replace(/[&<>"']/g, c => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    })[c]);

  let reviewUrl = "#";

  try {
    const parsed = new URL(detail.google_review_link || "");
    if (parsed.protocol === "https:") {
      reviewUrl = parsed.href;
    }
  } catch {}

  const safeUrl = reviewUrl.replace(/&/g, "&amp;").replace(/"/g, "&quot;");

  return html(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Revora AI - ${businessName}</title>
      <style>
        *{box-sizing:border-box}
        body{
          margin:0;
          min-height:100vh;
          display:flex;
          align-items:center;
          justify-content:center;
          font-family:Arial,sans-serif;
          background:#f3f5fa;
          color:#202638;
          padding:20px
        }
        .card{
          width:100%;
          max-width:420px;
          background:white;
          padding:32px 24px;
          border-radius:20px;
          text-align:center;
          box-shadow:0 10px 35px rgba(0,0,0,.08)
        }
        .logo{
          font-size:27px;
          font-weight:bold;
          color:#2563eb;
          margin-bottom:24px
        }
        h2{font-size:23px;margin:12px 0}
        p{color:#667085;line-height:1.6}
        a{
          display:block;
          background:#2563eb;
          color:white;
          padding:16px;
          border-radius:12px;
          text-decoration:none;
          font-weight:bold;
          margin-top:25px
        }
        .small{font-size:12px;margin-top:25px}
      </style>
    </head>
    <body>
      <div class="card">
        <div class="logo">Revora AI</div>
        <h2>${businessName}</h2>
        <p>
          Share your genuine feedback about your experience.
          Your honest opinion matters.
        </p>
        <a href="${safeUrl}" ${reviewUrl === "#" ? 'onclick="return false"' : ""}>
          Continue to Google Review
        </a>
        <div class="small">Powered by Revora AI</div>
      </div>
    </body>
    </html>
  `);
}


// AI REVIEW GENERATOR

async function handleAIGenerate(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;
  const data = await body(req);

  const agencyId = isSuperAdmin(s)
    ? data.agency_id
    : s.agency_id;

  if (!agencyId) {
    return responseError("Agency required");
  }

  if (!env.OPENAI_API_KEY) {
    return responseError("AI API key not configured", 500);
  }

  const businessId = data.business_id;
  const rating = Number(data.rating || 5);
  const language = String(data.language || "English");
  const keywords = String(data.keywords || "").trim();

  if (!businessId || !keywords) {
    return responseError("Business and SEO keywords required");
  }

  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return responseError("Rating must be between 1 and 5");
  }

  const business = await env.DB.prepare(`
    SELECT id, name, category
    FROM businesses
    WHERE id = ? AND agency_id = ?
  `).bind(businessId, agencyId).first();

  if (!business) {
    return responseError("Business not found", 404);
  }

  const prompt = `
You are Revora AI, an ethical review-writing assistant.

Business name: ${business.name}
Business category: ${business.category || "Not provided"}
SEO keywords: ${keywords}
Star rating selected: ${rating} out of 5
Output language: ${language}

Create 3 short review-writing suggestions or sentence starters
that help a real customer write their own genuine review.

Rules:
- Never pretend to be a customer.
- Never invent a customer experience.
- Never claim the customer visited or purchased anything.
- Do not create fake first-person testimonials.
- Do not make unsupported claims about the business.
- Use keywords naturally, without keyword stuffing.
- Use placeholders such as [your actual experience] where needed.
- Respect the selected rating. Do not pressure customers to give
  positive reviews.
- Return only the suggestions in the requested language.
`;

  const aiResponse = await fetch(
    "https://api.openai.com/v1/responses",
    {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + env.OPENAI_API_KEY,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "gpt-4.1-mini",
        input: prompt
      })
    }
  );

  if (!aiResponse.ok) {
    const errorText = await aiResponse.text();
    console.log("OpenAI error:", errorText);
    return responseError("AI generation failed", 502);
  }

  const result = await aiResponse.json();

  let draft = "";

  for (const item of result.output || []) {
    for (const content of item.content || []) {
      if (content.type === "output_text") {
        draft += content.text;
      }
    }
  }

  if (!draft.trim()) {
    return responseError("AI returned an empty response", 502);
  }

  const draftId = uid();

  await env.DB.prepare(`
    INSERT INTO review_drafts
    (id, agency_id, business_id, feedback,
     language, draft, rating, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).bind(
    draftId,
    agencyId,
    businessId,
    "SEO Keywords: " + keywords,
    language,
    draft,
    rating
  ).run();

  try {
    await env.DB.prepare(`
      INSERT INTO ai_usage
      (id, agency_id, user_id, created_at)
      VALUES (?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(uid(), agencyId, s.user_id).run();
  } catch (e) {
    console.log("AI usage tracking:", e.message);
  }

  return json({
    success: true,
    id: draftId,
    draft,
    language,
    rating
  });
}


// REVIEWS HISTORY

async function handleReviews(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  let result;

  if (isSuperAdmin(s)) {
    result = await env.DB.prepare(`
      SELECT r.*, b.name AS business_name
      FROM review_drafts r
      LEFT JOIN businesses b ON b.id = r.business_id
      ORDER BY r.created_at DESC
      LIMIT 500
    `).all();
  } else {
    result = await env.DB.prepare(`
      SELECT r.*, b.name AS business_name
      FROM review_drafts r
      LEFT JOIN businesses b ON b.id = r.business_id
      WHERE r.agency_id = ?
      ORDER BY r.created_at DESC
      LIMIT 500
    `).bind(s.agency_id).all();
  }

  return json({
    success: true,
    reviews: result.results
  });
}


// AGENCY MANAGEMENT

async function handleAgencies(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (!isSuperAdmin(s)) {
    return responseError("Super Admin only", 403);
  }

  if (req.method === "GET") {
    const result = await env.DB.prepare(`
      SELECT a.*,
        (SELECT COUNT(*) FROM users u WHERE u.agency_id = a.id) AS users_count,
        (SELECT COUNT(*) FROM businesses b WHERE b.agency_id = a.id) AS businesses_count
      FROM agencies a
      ORDER BY a.created_at DESC
    `).all();

    return json({ success: true, agencies: result.results });
  }

  if (req.method === "POST") {
    const data = await body(req);

    const name = String(data.name || "").trim();
    const email = String(data.email || "").trim().toLowerCase();
    const password = String(data.password || "");

    if (!name || !email || password.length < 8) {
      return responseError("Name, email and password (minimum 8 characters) required");
    }

    const agencyId = uid();
    const userId = uid();
    const passwordHash = await hashPassword(password);

    try {
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO agencies
          (id, name, email, status, plan, created_at)
          VALUES (?, ?, ?, 'active', 'free', CURRENT_TIMESTAMP)
        `).bind(agencyId, name, email),

        env.DB.prepare(`
          INSERT INTO users
          (id, agency_id, name, email, password_hash, role, created_at)
          VALUES (?, ?, ?, ?, ?, 'agency_admin', CURRENT_TIMESTAMP)
        `).bind(userId, agencyId, name, email, passwordHash)
      ]);
    } catch (e) {
      return responseError("Agency creation failed: " + e.message, 400);
    }

    return json({
      success: true,
      agency_id: agencyId,
      user_id: userId,
      message: "Agency created successfully"
    });
  }

  return responseError("Method not allowed", 405);
}


// USERS

async function handleUsers(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  let result;

  if (isSuperAdmin(s)) {
    result = await env.DB.prepare(`
      SELECT id, agency_id, name, email, role, created_at
      FROM users
      ORDER BY created_at DESC
    `).all();
  } else {
    result = await env.DB.prepare(`
      SELECT id, agency_id, name, email, role, created_at
      FROM users
      WHERE agency_id = ?
      ORDER BY created_at DESC
    `).bind(s.agency_id).all();
  }

  return json({
    success: true,
    users: result.results
  });
}


// PLANS

async function handlePlans(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  if (req.method === "GET") {
    const result = await env.DB.prepare(`
      SELECT * FROM plans ORDER BY created_at DESC
    `).all();

    return json({ success: true, plans: result.results });
  }

  if (!isSuperAdmin(auth.session)) {
    return responseError("Super Admin only", 403);
  }

  const data = await body(req);

  if (!data.name) {
    return responseError("Plan name required");
  }

  const id = uid();

  await env.DB.prepare(`
    INSERT INTO plans
    (id, name, price, duration, features, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).bind(
    id,
    data.name,
    Number(data.price || 0),
    Number(data.duration || 30),
    JSON.stringify(data.features || []),
    data.status || "active"
  ).run();

  return json({ success: true, id });
}


// SUBSCRIPTIONS

async function handleSubscriptions(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (req.method === "GET") {
    let result;

    if (isSuperAdmin(s)) {
      result = await env.DB.prepare(`
        SELECT * FROM subscriptions
        ORDER BY start_date DESC
      `).all();
    } else {
      result = await env.DB.prepare(`
        SELECT * FROM subscriptions
        WHERE agency_id = ?
        ORDER BY start_date DESC
      `).bind(s.agency_id).all();
    }

    return json({ success: true, subscriptions: result.results });
  }

  if (!isSuperAdmin(s)) {
    return responseError("Super Admin only", 403);
  }

  const data = await body(req);

  if (!data.agency_id || !data.plan) {
    return responseError("Agency and plan required");
  }

  const id = uid();

  await env.DB.prepare(`
    INSERT INTO subscriptions
    (id, agency_id, plan, status, start_date, end_date)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(
    id,
    data.agency_id,
    data.plan,
    data.status || "active",
    data.start_date || new Date().toISOString(),
    data.end_date || null
  ).run();

  return json({ success: true, id });
}


// AI USAGE

async function handleAIUsage(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  let result;

  if (isSuperAdmin(s)) {
    result = await env.DB.prepare(`
      SELECT * FROM ai_usage
      ORDER BY created_at DESC
      LIMIT 500
    `).all();
  } else {
    result = await env.DB.prepare(`
      SELECT * FROM ai_usage
      WHERE agency_id = ?
      ORDER BY created_at DESC
      LIMIT 500
    `).bind(s.agency_id).all();
  }

  return json({ success: true, usage: result.results });
}


// SETTINGS

async function handleSettings(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;

  const s = auth.session;

  if (isSuperAdmin(s)) {
    return responseError("Agency settings are not available for Super Admin", 400);
  }

  if (req.method === "GET") {
    const result = await env.DB.prepare(`
      SELECT * FROM agency_settings
      WHERE agency_id = ?
      LIMIT 1
    `).bind(s.agency_id).first();

    return json({ success: true, settings: result || {} });
  }

  const data = await body(req);

  const existing = await env.DB.prepare(`
    SELECT id FROM agency_settings
    WHERE agency_id = ?
    LIMIT 1
  `).bind(s.agency_id).first();

  if (existing) {
    await env.DB.prepare(`
      UPDATE agency_settings
      SET settings = ?, updated_at = CURRENT_TIMESTAMP
      WHERE agency_id = ?
    `).bind(
      JSON.stringify(data),
      s.agency_id
    ).run();
  } else {
    await env.DB.prepare(`
      INSERT INTO agency_settings
      (id, agency_id, settings, created_at)
      VALUES (?, ?, ?, CURRENT_TIMESTAMP)
    `).bind(
      uid(),
      s.agency_id,
      JSON.stringify(data)
    ).run();
  }

  return json({ success: true, message: "Settings saved" });
}


// MAIN WORKER

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    const url = new URL(req.url);
    const path = url.pathname;

    try {
      // Public routes
      if (path === "/api/health") {
        return json({
          success: true,
          app: "Revora AI",
          status: "running"
        });
      }

      if (path.startsWith("/r/")) {
        const token = path.split("/")[2];
        if (!token) return html("Invalid QR", 400);
        return await publicLanding(req, env, token);
      }

      // Authentication
      if (path === "/api/auth/bootstrap" && req.method === "POST") {
        return await handleBootstrap(req, env);
      }

      if (path === "/api/auth/login" && req.method === "POST") {
        return await handleLogin(req, env);
      }

      if (path === "/api/auth/me") {
        return await handleMe(req, env);
      }

      if (path === "/api/auth/logout" && req.method === "POST") {
        return await handleLogout(req, env);
      }

      // Dashboard and application APIs
      if (path === "/api/dashboard") {
        return await handleDashboard(req, env);
      }

      if (path === "/api/businesses") {
        return await handleBusinesses(req, env);
      }

      if (path === "/api/qr") {
        return await handleQR(req, env);
      }

      if (path === "/api/ai/generate" && req.method === "POST") {
        return await handleAIGenerate(req, env);
      }

      if (path === "/api/reviews") {
        return await handleReviews(req, env);
      }

      if (path === "/api/agencies") {
        return await handleAgencies(req, env);
      }

      if (path === "/api/users") {
        return await handleUsers(req, env);
      }

      if (path === "/api/plans") {
        return await handlePlans(req, env);
      }

      if (path === "/api/subscriptions") {
        return await handleSubscriptions(req, env);
      }

      if (path === "/api/ai-usage") {
        return await handleAIUsage(req, env);
      }

      if (path === "/api/settings") {
        return await handleSettings(req, env);
      }

      return responseError("Route not found", 404);

    } catch (error) {
      console.error("Worker error:", error);

      return json({
        success: false,
        error: "Internal server error",
        details: error.message
      }, 500);
    }
  }
};
