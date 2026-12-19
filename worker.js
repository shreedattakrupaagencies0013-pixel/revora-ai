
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

const uid = () => crypto.randomUUID();

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: new TextEncoder().encode(salt),
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);

  return Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function createPasswordHash(password) {
  const salt = randomToken().slice(0, 32);
  return `${salt}:${await hashPassword(password, salt)}`;
}

async function verifyPassword(password, stored) {
  const [salt, originalHash] = (stored || "").split(":");

  if (!salt || !originalHash) return false;

  return (await hashPassword(password, salt)) === originalHash;
}

function dateString(date) {
  return date.toISOString().slice(0, 10);
}

// --------------------------------
// DATABASE SCHEMA HELPERS
// --------------------------------

async function tableExists(env, table) {
  const result = await env.DB.prepare(`
    SELECT name FROM sqlite_master
    WHERE type = 'table' AND name = ?
  `).bind(table).first();

  return !!result;
}

async function columnExists(env, table, column) {
  const result = await env.DB.prepare(
    `PRAGMA table_info("${table}")`
  ).all();

  return (result.results || []).some(
    item => item.name === column
  );
}

async function addColumnIfMissing(env, table, column, definition) {
  if (!(await tableExists(env, table))) return;

  if (!(await columnExists(env, table, column))) {
    await env.DB.prepare(
      `ALTER TABLE "${table}" ADD COLUMN "${column}" ${definition}`
    ).run();
  }
}

async function ensureSchema(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS agencies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE,
      status TEXT DEFAULT 'active',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS activity_logs (
      id TEXT PRIMARY KEY,
      agency_id TEXT,
      user_id TEXT,
      action TEXT,
      details TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  const columns = [
    ["businesses", "agency_id", "TEXT"],
    ["businesses", "name", "TEXT"],
    ["businesses", "google_review_link", "TEXT"],
    ["businesses", "category", "TEXT"],
    ["businesses", "contact", "TEXT"],
    ["businesses", "created_at", "TEXT"],

    ["review_drafts", "agency_id", "TEXT"],
    ["ai_usage", "agency_id", "TEXT"],
    ["plans", "status", "TEXT DEFAULT 'active'"],
    ["users", "agency_id", "TEXT"],
    ["users", "email", "TEXT"]
  ];

  for (const [table, column, definition] of columns) {
    await addColumnIfMissing(env, table, column, definition);
  }
}

// --------------------------------
// AUTHENTICATION
// --------------------------------

async function getUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ")
    ? auth.slice(7)
    : "";

  if (!token) return null;

  const tokenHash = await sha256(token);

  return await env.DB.prepare(`
    SELECT
      id,
      user_id,
      super_admin_id,
      agency_id,
      role,
      expires_at
    FROM sessions
    WHERE token_hash = ?
      AND expires_at > datetime('now')
  `).bind(tokenHash).first();
}

function requireRole(user, role) {
  return user && user.role === role;
}

async function createSession(env, user) {
  const token = randomToken();
  const tokenHash = await sha256(token);

  await env.DB.prepare(`
    INSERT INTO sessions (
      id,
      token_hash,
      user_id,
      super_admin_id,
      agency_id,
      role,
      expires_at
    )
    VALUES (?, ?, ?, ?, ?, ?, datetime('now', '+7 days'))
  `).bind(
    uid(),
    tokenHash,
    user.user_id || null,
    user.super_admin_id || null,
    user.agency_id || null,
    user.role
  ).run();

  return token;
}

async function logActivity(env, agencyId, userId, action, details = "") {
  if (!agencyId) return;

  await env.DB.prepare(`
    INSERT INTO activity_logs
    (id, agency_id, user_id, action, details)
    VALUES (?, ?, ?, ?, ?)
  `).bind(
    uid(),
    agencyId,
    userId || null,
    action,
    details
  ).run();
}

// --------------------------------
// AI REVIEW GENERATOR
// --------------------------------

async function generateAI(env, body) {
  const {
    businessName,
    feedback,
    keywords,
    rating,
    language
  } = body;

  if (!businessName || !String(businessName).trim()) {
    throw new Error("Business name is required.");
  }

  if (![1, 2, 3, 4, 5].includes(Number(rating))) {
    throw new Error("Select a valid star rating.");
  }

  if (!feedback || !String(feedback).trim()) {
    throw new Error("Please enter your genuine experience.");
  }

  if (!env.OPENAI_API_KEY) {
    throw new Error("AI API key is not configured.");
  }

  const allowedLanguages = ["Marathi", "Hindi", "English"];

  const selectedLanguage = allowedLanguages.includes(language)
    ? language
    : "Marathi";

  const safeKeywords = Array.isArray(keywords)
    ? keywords.slice(0, 15)
        .filter(k => typeof k === "string")
        .join(", ")
    : "";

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
        instructions:
          `Write a natural Google review draft in ${selectedLanguage}. ` +
          "Use only the customer's actual feedback and supplied details. " +
          "Never invent visits, purchases, services or experiences. " +
          "Keep the customer's selected star rating unchanged. " +
          "Return only the review text.",
        input:
          `Business: ${businessName}\n` +
          `Rating: ${rating}/5\n` +
          `Actual experience: ${feedback}\n` +
          `Optional topics: ${safeKeywords}`,
        max_output_tokens: 250
      })
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(result.error?.message || "AI generation failed.");
  }

  const generatedText = (result.output || [])
    .flatMap(item => item.content || [])
    .filter(item => item.type === "output_text")
    .map(item => item.text)
    .join("\n")
    .trim();

  if (!generatedText) {
    throw new Error("No AI response received.");
  }

  return generatedText;
}

// --------------------------------
// MAIN WORKER
// --------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    if (!path.startsWith("/api/")) {
      if (!env.ASSETS) {
        return new Response("ASSETS binding missing.", {
          status: 500
        });
      }

      return env.ASSETS.fetch(request);
    }

    if (!env.DB) {
      return json({ error: "Database binding DB is missing." }, 500);
    }

    try {
      await ensureSchema(env);

      // --------------------------------
      // SUPER ADMIN BOOTSTRAP
      // --------------------------------

      if (path === "/api/auth/bootstrap" && request.method === "POST") {
        if (!env.BOOTSTRAP_SECRET) {
          return json({ error: "BOOTSTRAP_SECRET missing." }, 500);
        }

        const body = await request.json();

        if (body.secret !== env.BOOTSTRAP_SECRET) {
          return json({ error: "Invalid setup secret." }, 401);
        }

        const count = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM super_admins"
        ).first();

        if (Number(count.total) > 0) {
          return json({ error: "Super Admin already exists." }, 403);
        }

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        const name = String(body.name || "Super Admin").trim();

        if (!email || password.length < 12) {
          return json({
            error: "Valid email and password of at least 12 characters required."
          }, 400);
        }

        await env.DB.prepare(`
          INSERT INTO super_admins
          (id, name, email, password_hash)
          VALUES (?, ?, ?, ?)
        `).bind(
          uid(),
          name,
          email,
          await createPasswordHash(password)
        ).run();

        return json({
          success: true,
          message: "Super Admin created."
        });
      }

      // --------------------------------
      // SUPER ADMIN PASSWORD RESET
      // --------------------------------

      if (
        path === "/api/auth/reset-super-admin-password" &&
        request.method === "POST"
      ) {
        if (!env.BOOTSTRAP_SECRET) {
          return json({ error: "Security key missing." }, 500);
        }

        const body = await request.json();

        if (body.secret !== env.BOOTSTRAP_SECRET) {
          return json({ error: "Invalid security key." }, 401);
        }

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!email || password.length < 12) {
          return json({
            error: "Email required. Password must be at least 12 characters."
          }, 400);
        }

        const account = await env.DB.prepare(
          "SELECT id FROM super_admins WHERE email = ?"
        ).bind(email).first();

        if (!account) {
          return json({ error: "Super Admin not found." }, 404);
        }

        await env.DB.prepare(
          "UPDATE super_admins SET password_hash = ? WHERE email = ?"
        ).bind(await createPasswordHash(password), email).run();

        await env.DB.prepare(
          "DELETE FROM sessions WHERE super_admin_id = ?"
        ).bind(account.id).run();

        return json({
          success: true,
          message: "Password reset successful."
        });
      }

      // --------------------------------
      // LOGIN
      // --------------------------------

      if (path === "/api/auth/login" && request.method === "POST") {
        const body = await request.json();

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!email || !password) {
          return json({ error: "Email and password required." }, 400);
        }

        let account = await env.DB.prepare(`
          SELECT id, name, email, password_hash
          FROM super_admins
          WHERE email = ?
        `).bind(email).first();

        let user;

        if (
          account &&
          await verifyPassword(password, account.password_hash)
        ) {
          user = {
            super_admin_id: account.id,
            user_id: null,
            agency_id: null,
            role: "super_admin",
            name: account.name,
            email: account.email
          };
        } else {
          account = await env.DB.prepare(`
            SELECT id, agency_id, name, email, password_hash, role
            FROM users
            WHERE email = ?
          `).bind(email).first();

          if (
            !account ||
            account.role !== "agency_admin" ||
            !(await verifyPassword(password, account.password_hash))
          ) {
            return json({ error: "Invalid email or password." }, 401);
          }

          const agency = await env.DB.prepare(`
            SELECT id, name, status
            FROM agencies
            WHERE id = ?
          `).bind(account.agency_id).first();

          if (!agency || agency.status !== "active") {
            return json({ error: "Agency account is inactive." }, 403);
          }

          user = {
            user_id: account.id,
            super_admin_id: null,
            agency_id: account.agency_id,
            role: "agency_admin",
            name: account.name,
            email: account.email
          };
        }

        const token = await createSession(env, user);

        return json({
          success: true,
          token,
          user: {
            name: user.name,
            email: user.email,
            role: user.role,
            agency_id: user.agency_id
          }
        });
      }

      // --------------------------------
      // AUTHENTICATED ROUTES
      // --------------------------------

      const user = await getUser(request, env);

      if (!user) {
        return json({ error: "Please log in again." }, 401);
      }

      // LOGOUT

      if (path === "/api/auth/logout" && request.method === "POST") {
        const token = (request.headers.get("Authorization") || "").slice(7);

        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(await sha256(token)).run();

        return json({ success: true, message: "Logged out." });
      }

      // CURRENT USER

      if (path === "/api/auth/me" && request.method === "GET") {
        return json({
          success: true,
          role: user.role,
          agency_id: user.agency_id
        });
      }

      // --------------------------------
      // AGENCY MANAGEMENT
      // --------------------------------

      if (path === "/api/agencies" && request.method === "GET") {
        if (!requireRole(user, "super_admin")) {
          return json({ error: "Super Admin access required." }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT id, name, email, status, created_at
          FROM agencies
          ORDER BY created_at DESC
        `).all();

        return json({
          success: true,
          agencies: result.results
        });
      }

      if (path === "/api/agencies" && request.method === "POST") {
        if (!requireRole(user, "super_admin")) {
          return json({ error: "Super Admin access required." }, 403);
        }

        const body = await request.json();

        const name = String(body.name || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const adminName = String(body.admin_name || name).trim();
        const password = String(body.password || "");

        if (!name || !email || !adminName || !password) {
          return json({
            error: "Agency name, email, admin name and password required."
          }, 400);
        }

        if (password.length < 12) {
          return json({
            error: "Password must be at least 12 characters."
          }, 400);
        }

        const existingAgency = await env.DB.prepare(
          "SELECT id FROM agencies WHERE email = ?"
        ).bind(email).first();

        if (existingAgency) {
          return json({ error: "Agency email already exists." }, 409);
        }

        const existingUser = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(email).first();

        if (existingUser) {
          return json({ error: "Admin email already exists." }, 409);
        }

        const agencyId = uid();
        const adminId = uid();
        const passwordHash = await createPasswordHash(password);

        await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO agencies
            (id, name, email, status, created_at)
            VALUES (?, ?, ?, 'active', CURRENT_TIMESTAMP)
          `).bind(agencyId, name, email),

          env.DB.prepare(`
            INSERT INTO users
            (id, name, email, agency_id, role, password_hash, created_at)
            VALUES (?, ?, ?, ?, 'agency_admin', ?, CURRENT_TIMESTAMP)
          `).bind(
            adminId,
            adminName,
            email,
            agencyId,
            passwordHash
          )
        ]);

        return json({
          success: true,
          message: "Agency and Admin created successfully.",
          agency: {
            id: agencyId,
            name,
            email,
            status: "active"
          },
          admin: {
            id: adminId,
            name: adminName,
            email,
            role: "agency_admin"
          }
        });
      }

      // --------------------------------
      // DASHBOARD
      // --------------------------------

      if (path === "/api/dashboard" && request.method === "GET") {
        if (requireRole(user, "super_admin")) {
          const agencies = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM agencies"
          ).first();

          const businesses = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM businesses"
          ).first();

          const reviews = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM review_drafts"
          ).first();

          const ai = await env.DB.prepare(
            "SELECT COALESCE(SUM(request_count), 0) AS total FROM ai_usage"
          ).first();

          return json({
            success: true,
            role: "super_admin",
            agencies: agencies.total,
            businesses: businesses.total,
            reviews: reviews.total,
            revenue: 0,
            ai_uses: ai.total
          });
        }

        const agencyId = user.agency_id;

        const businesses = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM businesses WHERE agency_id = ?"
        ).bind(agencyId).first();

        const reviews = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM review_drafts WHERE agency_id = ?"
        ).bind(agencyId).first();

        const ai = await env.DB.prepare(
          "SELECT COALESCE(SUM(request_count), 0) AS total FROM ai_usage WHERE agency_id = ?"
        ).bind(agencyId).first();

        return json({
          success: true,
          role: "agency_admin",
          businesses: businesses.total,
          reviews: reviews.total,
          ai_uses: ai.total
        });
      }

      // --------------------------------
      // BUSINESS LIST
      // --------------------------------

      if (path === "/api/businesses" && request.method === "GET") {
        let result;

        if (requireRole(user, "super_admin")) {
          result = await env.DB.prepare(`
            SELECT * FROM businesses
            ORDER BY created_at DESC
          `).all();
        } else {
          result = await env.DB.prepare(`
            SELECT * FROM businesses
            WHERE agency_id = ?
            ORDER BY created_at DESC
          `).bind(user.agency_id).all();
        }

        return json({
          success: true,
          businesses: result.results
        });
      }

      // ADD BUSINESS

      if (path === "/api/businesses" && request.method === "POST") {
        const body = await request.json();

        const name = String(body.name || "").trim();
        const reviewLink = String(body.google_review_link || "").trim();

        if (!name || !reviewLink) {
          return json({
            error: "Business name and Google review link required."
          }, 400);
        }

        let agencyId = user.agency_id;

        if (requireRole(user, "super_admin")) {
          agencyId = String(body.agency_id || "").trim();
        }

        if (!agencyId) {
          return json({ error: "Agency ID required." }, 400);
        }

        const agency = await env.DB.prepare(
          "SELECT id FROM agencies WHERE id = ?"
        ).bind(agencyId).first();

        if (!agency) {
          return json({ error: "Agency not found." }, 404);
        }

        const businessId = uid();

        await env.DB.prepare(`
          INSERT INTO businesses
          (id, agency_id, name, google_review_link, category, contact)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(
          businessId,
          agencyId,
          name,
          reviewLink,
          body.category || null,
          body.contact || null
        ).run();

        await logActivity(
          env,
          agencyId,
          user.user_id,
          "business_created",
          name
        );

        return json({
          success: true,
          business_id: businessId,
          message: "Business created successfully."
        });
      }

      // --------------------------------
      // AI GENERATION
      // --------------------------------

      if (path === "/api/generate" && request.method === "POST") {
        const body = await request.json();
        const generatedText = await generateAI(env, body);
        const agencyId = user.agency_id;

        if (agencyId) {
          const businessId = body.business_id || null;

          await env.DB.prepare(`
            INSERT INTO ai_usage
            (id, agency_id, user_id, business_id, request_count)
            VALUES (?, ?, ?, ?, 1)
          `).bind(
            uid(),
            agencyId,
            user.user_id,
            businessId
          ).run();

          if (businessId) {
            await env.DB.prepare(`
              INSERT INTO review_drafts
              (id, agency_id, business_id, feedback, language, draft, rating)
              VALUES (?, ?, ?, ?, ?, ?, ?)
            `).bind(
              uid(),
              agencyId,
              businessId,
              String(body.feedback || ""),
              String(body.language || "Marathi"),
              generatedText,
              Number(body.rating)
            ).run();
          }
        }

        return json({
          success: true,
          generatedText,
          review: generatedText,
          text: generatedText
        });
      }

      // --------------------------------
      // REVIEWS
      // --------------------------------

      if (path === "/api/reviews" && request.method === "GET") {
        let result;

        if (requireRole(user, "super_admin")) {
          result = await env.DB.prepare(`
            SELECT * FROM review_drafts
            ORDER BY created_at DESC
            LIMIT 500
          `).all();
        } else {
          result = await env.DB.prepare(`
            SELECT * FROM review_drafts
            WHERE agency_id = ?
            ORDER BY created_at DESC
            LIMIT 500
          `).bind(user.agency_id).all();
        }

        return json({
          success: true,
          reviews: result.results
        });
      }

      // --------------------------------
      // PLANS
      // --------------------------------

      if (path === "/api/plans" && request.method === "GET") {
        const result = await env.DB.prepare(`
          SELECT * FROM plans
          ORDER BY price ASC
        `).all();

        return json({
          success: true,
          plans: result.results
        });
      }

      if (path === "/api/plans" && request.method === "POST") {
        if (!requireRole(user, "super_admin")) {
          return json({ error: "Super Admin access required." }, 403);
        }

        const body = await request.json();

        if (!body.name || Number(body.price) < 0) {
          return json({
            error: "Valid plan name and price required."
          }, 400);
        }

        await env.DB.prepare(`
          INSERT INTO plans
          (id, name, price, duration_days, ai_limit, status)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(
          uid(),
          String(body.name),
          Number(body.price),
          Number(body.duration_days || 30),
          Number(body.ai_limit || 0),
          body.status || "active"
        ).run();

        return json({
          success: true,
          message: "Plan created."
        });
      }

      // --------------------------------
      // SUBSCRIPTIONS GET
      // --------------------------------

      if (path === "/api/subscriptions" && request.method === "GET") {
        let result;

        if (requireRole(user, "super_admin")) {
          result = await env.DB.prepare(`
            SELECT
              s.id,
              s.user_id,
              s.plan_name,
              s.start_date,
              s.end_date,
              u.agency_id,
              u.name AS user_name,
              u.email AS user_email
            FROM subscriptions s
            LEFT JOIN users u ON u.id = s.user_id
            ORDER BY s.start_date DESC
          `).all();
        } else {
          result = await env.DB.prepare(`
            SELECT id, user_id, plan_name, start_date, end_date
            FROM subscriptions
            WHERE user_id = ?
            ORDER BY start_date DESC
          `).bind(user.user_id).all();
        }

        const subscriptions = (result.results || []).map(s => ({
          ...s,
          plan: s.plan_name,
          status: s.end_date &&
            s.end_date < dateString(new Date())
              ? "expired"
              : "active"
        }));

        return json({
          success: true,
          subscriptions
        });
      }

      // --------------------------------
      // SUBSCRIPTIONS CREATE
      // --------------------------------

      if (path === "/api/subscriptions" && request.method === "POST") {
        if (!requireRole(user, "agency_admin")) {
          return json({
            error: "Agency Admin access required."
          }, 403);
        }

        const body = await request.json();
        const planName = String(body.plan_name || "").trim();

        if (!planName) {
          return json({ error: "Please select a plan." }, 400);
        }

        const plan = await env.DB.prepare(`
          SELECT id, name, price, duration_days
          FROM plans
          WHERE name = ?
          LIMIT 1
        `).bind(planName).first();

        if (!plan) {
          return json({ error: "Selected plan not found." }, 404);
        }

        const startDate = new Date();
        const duration = Math.max(1, Number(plan.duration_days || 30));
        const endDate = new Date(
          startDate.getTime() + duration * 86400000
        );

        const start = dateString(startDate);
        const end = dateString(endDate);
        const subscriptionId = uid();

        await env.DB.prepare(`
          INSERT INTO subscriptions
          (id, user_id, plan_name, start_date, end_date)
          VALUES (?, ?, ?, ?, ?)
        `).bind(
          subscriptionId,
          user.user_id,
          plan.name,
          start,
          end
        ).run();

        await logActivity(
          env,
          user.agency_id,
          user.user_id,
          "subscription_created",
          plan.name
        );

        return json({
          success: true,
          message: "Subscription created successfully.",
          subscription: {
            id: subscriptionId,
            user_id: user.user_id,
            plan_name: plan.name,
            start_date: start,
            end_date: end
          }
        });
      }

      // --------------------------------
      // AI USAGE
      // --------------------------------

      if (path === "/api/ai-usage" && request.method === "GET") {
        let result;

        if (requireRole(user, "super_admin")) {
          result = await env.DB.prepare(`
            SELECT agency_id, SUM(request_count) AS total
            FROM ai_usage
            GROUP BY agency_id
          `).all();
        } else {
          result = await env.DB.prepare(`
            SELECT SUM(request_count) AS total
            FROM ai_usage
            WHERE agency_id = ?
          `).bind(user.agency_id).all();
        }

        return json({
          success: true,
          usage: result.results
        });
      }

      // --------------------------------
      // USERS
      // --------------------------------

      if (path === "/api/users" && request.method === "GET") {
        if (requireRole(user, "super_admin")) {
          return json({
            error: "Use agency-specific user management."
          }, 400);
        }

        const result = await env.DB.prepare(`
          SELECT id, agency_id, name, email, role, created_at
          FROM users
          WHERE agency_id = ?
          ORDER BY created_at DESC
        `).bind(user.agency_id).all();

        return json({
          success: true,
          users: result.results
        });
      }

      return json({
        error: "API route not found."
      }, 404);

    } catch (error) {
      return json({
        error: error.message || "Server error."
      }, 500);
    }
  }
};
