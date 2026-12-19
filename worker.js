
// ============================================
// REVORA AI - CLOUDFLARE WORKER
// Bindings: DB
// Secrets: OPENAI_API_KEY, BOOTSTRAP_SECRET
// ============================================

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

const json = (data, status = 200) => new Response(
  JSON.stringify(data),
  {
    status,
    headers: {
      ...CORS,
      "Content-Type": "application/json"
    }
  }
);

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
  const allowed = [
    "agencies", "users", "businesses", "sessions",
    "super_admins", "activity_logs", "qr_codes",
    "qr_code_details", "qr_scans", "review_drafts",
    "ai_usage", "plans", "subscriptions",
    "agency_settings"
  ];

  if (!allowed.includes(table)) {
    throw new Error("Invalid table name");
  }

  const result = await db.prepare(
    `PRAGMA table_info(${table})`
  ).all();

  return result.results || [];
}

async function insertRow(db, table, values) {
  const cols = await columns(db, table);
  const available = new Set(cols.map(c => c.name));

  const entries = Object.entries(values).filter(
    ([key, value]) =>
      available.has(key) && value !== undefined
  );

  if (!entries.length) {
    throw new Error(`No matching columns in ${table}`);
  }

  const names = entries.map(([key]) => `"${key}"`);
  const valuesList = entries.map(([, value]) => value);

  return db.prepare(
    `INSERT INTO ${table} (${names.join(",")})
     VALUES (${names.map(() => "?").join(",")})`
  ).bind(...valuesList).run();
}

// ============================================
// SESSION
// ============================================

async function getSession(req, env) {
  const token = (
    req.headers.get("Authorization") || ""
  ).replace(/^Bearer\s+/i, "").trim();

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
    user_id: data.user_id == null
      ? null
      : String(data.user_id),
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

async function logActivity(
  env, agencyId, userId, action, details = ""
) {
  try {
    const numericUserId = userId == null
      ? null
      : Number(userId);

    await insertRow(env.DB, "activity_logs", {
      id: uid(),
      agency_id: agencyId,
      user_id: Number.isSafeInteger(numericUserId)
        ? numericUserId
        : null,
      action,
      details,
      created_at: now()
    });
  } catch {}
}

// ============================================
// AI KEYWORD SUGGESTIONS
// ============================================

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
    "- Do NOT write a first-person testimonial.",
    "- Do NOT claim the customer visited, bought or received a service.",
    "- Do NOT invent facts or customer experiences.",
    "- Treat keywords only as optional topics the real customer may mention.",
    "- Return 4 concise neutral prompts with [your real experience] placeholders.",
    "- Tell the customer to keep only statements that are true for them.",
    "- Do not ask for a positive review.",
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
    throw new Error(
      data.error?.message || "AI request failed."
    );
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

// ============================================
// PUBLIC QR LANDING PAGE
// ============================================

function escapeHtml(value) {
  return String(value || "").replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));
}

function publicLanding(business, googleLink) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Revora AI Review</title>
<style>
body{margin:0;font-family:Arial,sans-serif;background:#f3f5fa;color:#202638}
.wrap{max-width:480px;margin:50px auto;padding:20px}
.card{background:white;padding:28px;border-radius:18px;box-shadow:0 8px 30px #0001}
.brand{font-size:22px;font-weight:bold;color:#3157d5}
h2{margin-top:25px}
.muted{color:#667085;line-height:1.6}
.btn{display:block;text-align:center;text-decoration:none;background:#3157d5;color:white;padding:14px;border-radius:10px;font-weight:bold;margin-top:20px}
</style>
</head>
<body>
<div class="wrap">
<div class="card">
<div class="brand">Revora AI</div>
<h2>${escapeHtml(business)}</h2>
<p class="muted">Your honest feedback matters. Please share your own genuine experience on Google. Your rating and comments should reflect what you actually experienced.</p>
<a class="btn" href="${escapeHtml(googleLink)}" target="_blank" rel="noopener">Continue to Google Review</a>
<p class="muted" style="font-size:12px">Powered by Revora AI</p>
</div>
</div>
</body>
</html>`;
}

// ============================================
// MAIN WORKER
// ============================================

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") {
      return new Response(null, { headers: CORS });
    }

    const url = new URL(req.url);
    let path = url.pathname.replace(/\/+$/, "") || "/";

    if (path.startsWith("/api/api/")) {
      path = path.slice(4);
    } else if (
      !path.startsWith("/api/") &&
      !path.startsWith("/r/")
    ) {
      path = "/api" + (path === "/" ? "" : path);
    }

    try {

      // HEALTH
      if (path === "/api/health") {
        return json({
          ok: true,
          app: "Revora AI",
          time: now()
        });
      }

      // PUBLIC QR PAGE
      if (path.startsWith("/r/") && req.method === "GET") {
        const token = path.split("/")[2];

        const record = await env.DB.prepare(`
          SELECT d.id AS detail_id, d.qr_id, d.business_id,
                 b.name, b.business_name, b.google_review_link
          FROM qr_code_details d
          JOIN businesses b ON b.id=d.business_id
          WHERE d.token=? AND d.status='active'
          LIMIT 1
        `).bind(token).first();

        if (!record) {
          return new Response(
            "QR link not found or inactive.",
            { status: 404 }
          );
        }

        await env.DB.prepare(
          "UPDATE qr_code_details SET scan_count=scan_count+1 WHERE id=?"
        ).bind(record.detail_id).run();

        try {
          await insertRow(env.DB, "qr_scans", {
            id: uid(),
            qr_id: record.qr_id,
            business_id: record.business_id,
            scanned_at: now()
          });
        } catch {}

        return new Response(
          publicLanding(
            record.name || record.business_name,
            record.google_review_link
          ),
          {
            headers: {
              "Content-Type": "text/html; charset=utf-8"
            }
          }
        );
      }

      // SUPER ADMIN BOOTSTRAP
      if (
        path === "/api/auth/bootstrap" &&
        req.method === "POST"
      ) {
        const b = await body(req);

        if (
          !env.BOOTSTRAP_SECRET ||
          b.secret !== env.BOOTSTRAP_SECRET
        ) {
          return json({
            error: "Invalid bootstrap secret."
          }, 401);
        }

        const count = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM super_admins"
        ).first();

        if (count.total > 0) {
          return json({
            error: "Super Admin already exists."
          }, 409);
        }

        if (
          !b.name || !b.email || !b.password ||
          String(b.password).length < 8
        ) {
          return json({
            error: "Name, email and password (minimum 8 characters) are required."
          }, 400);
        }

        const id = uid();

        await insertRow(env.DB, "super_admins", {
          id,
          name: b.name,
          email: String(b.email).toLowerCase(),
          password_hash: await makePasswordHash(b.password),
          created_at: now()
        });

        const token = await createSession(env, {
          super_admin_id: id,
          role: "super_admin"
        });

        return json({
          ok: true,
          token,
          role: "super_admin"
        });
      }

      // LOGIN
      if (
        path === "/api/auth/login" &&
        req.method === "POST"
      ) {
        const b = await body(req);
        const email = String(b.email || "")
          .trim().toLowerCase();
        const password = String(b.password || "");

        const admin = await env.DB.prepare(
          "SELECT * FROM super_admins WHERE lower(email)=?"
        ).bind(email).first();

        if (
          admin &&
          await checkPassword(password, admin.password_hash)
        ) {
          const token = await createSession(env, {
            super_admin_id: admin.id,
            role: "super_admin"
          });

          return json({
            ok: true,
            token,
            role: "super_admin",
            name: admin.name,
            email: admin.email
          });
        }

        const user = await env.DB.prepare(
          "SELECT * FROM users WHERE lower(email)=?"
        ).bind(email).first();

        if (
          user &&
          await checkPassword(password, user.password_hash)
        ) {
          const agency = await env.DB.prepare(
            "SELECT status FROM agencies WHERE id=?"
          ).bind(user.agency_id).first();

          if (!agency || agency.status !== "active") {
            return json({
              error: "Agency is inactive."
            }, 403);
          }

          const token = await createSession(env, {
            user_id: user.id,
            agency_id: user.agency_id,
            role: user.role || "agency_admin"
          });

          return json({
            ok: true,
            token,
            role: user.role,
            name: user.name,
            email: user.email,
            agency_id: user.agency_id
          });
        }

        return json({
          error: "Invalid email or password."
        }, 401);
      }

      const session = await getSession(req, env);

      if (path.startsWith("/api/") && !session) {
        return json({
          error: "Please login first."
        }, 401);
      }

      const isSuper = session?.role === "super_admin";
      const agencyId = session?.agency_id;

      // AUTH ME
      if (
        path === "/api/auth/me" &&
        req.method === "GET"
      ) {
        return json({
          user: {
            name: session.super_name || session.user_name,
            email: session.super_email || session.user_email,
            role: session.role,
            agency_id: agencyId,
            agency_name: session.agency_name
          }
        });
      }

      // LOGOUT
      if (
        path === "/api/auth/logout" &&
        req.method === "POST"
      ) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash=?"
        ).bind(await sha256(session.token)).run();

        return json({ ok: true });
      }

      // DASHBOARD
      if (
        path === "/api/dashboard" &&
        req.method === "GET"
      ) {
        const count = async table => {
          const allowed = [
            "businesses", "review_drafts",
            "qr_codes", "agencies"
          ];

          if (!allowed.includes(table)) {
            throw new Error("Invalid count table");
          }

          if (isSuper) {
            return (await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM ${table}`
            ).first()).n;
          }

          return (await env.DB.prepare(
            `SELECT COUNT(*) AS n FROM ${table} WHERE agency_id=?`
          ).bind(agencyId).first()).n;
        };

        const [businesses, reviews, qr, ai, agencies] =
          await Promise.all([
            count("businesses"),
            count("review_drafts"),
            count("qr_codes"),
            isSuper
              ? env.DB.prepare(
                  "SELECT COALESCE(SUM(request_count),0) AS n FROM ai_usage"
                ).first().then(x => x.n)
              : env.DB.prepare(
                  "SELECT COALESCE(SUM(request_count),0) AS n FROM ai_usage WHERE agency_id=?"
                ).bind(agencyId).first().then(x => x.n),
            isSuper ? count("agencies") : Promise.resolve(0)
          ]);

        return json({
          businesses,
          reviews,
          qr_codes: qr,
          ai_uses: ai,
          agencies
        });
      }

      // AGENCIES GET
      if (
        path === "/api/agencies" &&
        req.method === "GET"
      ) {
        if (!isSuper) {
          return json({
            error: "Super Admin only."
          }, 403);
        }

        const result = await env.DB.prepare(
          "SELECT id,name,email,status,plan,created_at FROM agencies ORDER BY created_at DESC"
        ).all();

        return json({
          agencies: result.results || []
        });
      }

      // AGENCIES CREATE
      // users.id is INTEGER AUTOINCREMENT
      if (
        path === "/api/agencies" &&
        req.method === "POST"
      ) {
        if (!isSuper) {
          return json({
            error: "Super Admin only."
          }, 403);
        }

        const b = await body(req);

        if (
          !b.name || !b.email || !b.admin_name ||
          !b.password || String(b.password).length < 8
        ) {
          return json({
            error: "Agency name, admin name, email and password (8+ chars) are required."
          }, 400);
        }

        const id = uid();
        const email = String(b.email).trim().toLowerCase();
        const passwordHash = await makePasswordHash(b.password);

        await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO agencies
              (id,name,email,status,plan,created_at)
            VALUES (?, ?, ?, 'active', 'free', ?)
          `).bind(id, String(b.name).trim(), email, now()),

          // Do not send users.id.
          // SQLite INTEGER AUTOINCREMENT creates it.
          env.DB.prepare(`
            INSERT INTO users
              (agency_id,name,email,password_hash,role,created_at)
            VALUES (?, ?, ?, ?, 'agency_admin', ?)
          `).bind(
            id,
            String(b.admin_name).trim(),
            email,
            passwordHash,
            now()
          )
        ]);

        return json({
          ok: true,
          agency_id: id
        });
      }

      // BUSINESSES GET
      if (
        path === "/api/businesses" &&
        req.method === "GET"
      ) {
        const result = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM businesses ORDER BY created_at DESC"
            ).all()
          : await env.DB.prepare(
              "SELECT * FROM businesses WHERE agency_id=? ORDER BY created_at DESC"
            ).bind(agencyId).all();

        return json({
          businesses: result.results || []
        });
      }

      // ========================================
      // BUSINESS SAVE - INTEGER ID FIXED
      // ========================================

      if (
        path === "/api/businesses" &&
        req.method === "POST"
      ) {
        const b = await body(req);

        const businessName = String(
          b.business_name ||
          b.businessName ||
          b.name ||
          ""
        ).trim();

        const businessCategory = String(
          b.business_category ||
          b.businessCategory ||
          b.category ||
          ""
        ).trim();

        const address = String(
          b.address || ""
        ).trim();

        const googleReviewLink = String(
          b.google_review_link ||
          b.googleReviewLink ||
          b.review_link ||
          b.google_link ||
          ""
        ).trim();

        const contact = String(
          b.contact ||
          b.phone ||
          b.contact_number ||
          ""
        ).trim();

        const ownerAgency = isSuper
          ? String(b.agency_id || b.agencyId || "")
          : String(agencyId || "");

        if (
          !ownerAgency ||
          !businessName ||
          !googleReviewLink
        ) {
          return json({
            error: "Agency, business name and Google Review Link are required."
          }, 400);
        }

        const agency = await env.DB.prepare(
          "SELECT id FROM agencies WHERE id=? AND status='active'"
        ).bind(ownerAgency).first();

        if (!agency) {
          return json({
            error: "Agency not found or inactive."
          }, 404);
        }

        let ownerUserId;

        if (isSuper) {
          const agencyUser = await env.DB.prepare(
            "SELECT id FROM users WHERE agency_id=? ORDER BY id LIMIT 1"
          ).bind(ownerAgency).first();

          if (!agencyUser) {
            return json({
              error: "No user found for this agency."
            }, 400);
          }

          ownerUserId = Number(agencyUser.id);
        } else {
          ownerUserId = Number(session.user_id);
        }

        if (!Number.isSafeInteger(ownerUserId)) {
          return json({
            error: "Invalid user ID. Expected INTEGER."
          }, 400);
        }

        const saved = await insertRow(
          env.DB,
          "businesses",
          {
            // No id here. AUTOINCREMENT creates it.
            user_id: ownerUserId,
            business_name: businessName,
            business_category: businessCategory,
            address,
            google_review_link: googleReviewLink,
            created_at: now(),
            agency_id: ownerAgency,
            name: businessName,
            category: businessCategory,
            contact
          }
        );

        const businessId = saved.meta?.last_row_id;

        await logActivity(
          env,
          ownerAgency,
          ownerUserId,
          "business_created",
          businessName
        );

        return json({
          ok: true,
          business_id: businessId,
          message: "Business saved successfully."
        });
      }

      // ========================================
      // QR GET
      // ========================================

      if (
        path === "/api/qr" &&
        req.method === "GET"
      ) {
        const result = isSuper
          ? await env.DB.prepare(`
              SELECT q.*, b.name AS business_name,
                     d.token, d.landing_url, d.scan_count,
                     d.status AS qr_status
              FROM qr_codes q
              JOIN businesses b ON b.id=q.business_id
              LEFT JOIN qr_code_details d ON d.qr_id=q.id
              ORDER BY q.created_at DESC
            `).all()
          : await env.DB.prepare(`
              SELECT q.*, b.name AS business_name,
                     d.token, d.landing_url, d.scan_count,
                     d.status AS qr_status
              FROM qr_codes q
              JOIN businesses b ON b.id=q.business_id
              LEFT JOIN qr_code_details d ON d.qr_id=q.id
              WHERE q.agency_id=?
              ORDER BY q.created_at DESC
            `).bind(agencyId).all();

        return json({
          qr_codes: result.results || []
        });
      }

      // QR CREATE
      if (
        path === "/api/qr" &&
        req.method === "POST"
      ) {
        const b = await body(req);
        const ownerAgency = isSuper
          ? String(b.agency_id || "")
          : String(agencyId || "");

        const businessId = Number(b.business_id);

        if (!Number.isSafeInteger(businessId)) {
          return json({
            error: "Invalid business ID."
          }, 400);
        }

        const business = await env.DB.prepare(
          "SELECT * FROM businesses WHERE id=? AND agency_id=?"
        ).bind(businessId, ownerAgency).first();

        if (!business) {
          return json({
            error: "Business not found for this agency."
          }, 404);
        }

        const qrId = uid();
        const token = uid().replace(/-/g, "");
        const landingUrl = `${url.origin}/r/${token}`;

        await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO qr_codes
              (id,agency_id,business_id,created_at)
            VALUES (?, ?, ?, ?)
          `).bind(
            qrId,
            ownerAgency,
            business.id,
            now()
          ),

          env.DB.prepare(`
            INSERT INTO qr_code_details(
              id,qr_id,business_id,token,landing_url,
              scan_count,status,created_at
            )
            VALUES (?, ?, ?, ?, ?, 0, 'active', ?)
          `).bind(
            uid(),
            qrId,
            business.id,
            token,
            landingUrl,
            now()
          )
        ]);

        return json({
          ok: true,
          qr_id: qrId,
          landing_url: landingUrl,
          business_name:
            business.name || business.business_name
        });
      }

      // ========================================
      // AI KEYWORD GENERATION
      // ========================================

      if (
        path === "/api/ai/generate" &&
        req.method === "POST"
      ) {
        const b = await body(req);

        const ownerAgency = isSuper
          ? String(b.agency_id || "")
          : String(agencyId || "");

        const businessId = Number(b.business_id);

        if (!Number.isSafeInteger(businessId)) {
          return json({
            error: "Invalid business ID."
          }, 400);
        }

        const business = await env.DB.prepare(
          "SELECT * FROM businesses WHERE id=? AND agency_id=?"
        ).bind(businessId, ownerAgency).first();

        if (!business) {
          return json({
            error: "Business not found."
          }, 404);
        }

        const keywords = Array.isArray(b.keywords)
          ? b.keywords
              .map(x => String(x).trim())
              .filter(Boolean)
              .slice(0, 20)
          : String(b.keywords || "")
              .split(",")
              .map(x => x.trim())
              .filter(Boolean)
              .slice(0, 20);

        if (!keywords.length) {
          return json({
            error: "Enter at least one keyword."
          }, 400);
        }

        const rating = Math.min(
          5,
          Math.max(1, Number(b.rating || 5))
        );

        const language = String(
          b.language || "Marathi"
        );

        const suggestions = await generateKeywordSuggestions(
          env,
          {
            ...business,
            name: business.name || business.business_name,
            category:
              business.category ||
              business.business_category
          },
          keywords,
          language,
          rating
        );

        const draftId = uid();

        await insertRow(env.DB, "review_drafts", {
          id: draftId,
          agency_id: ownerAgency,
          business_id: business.id,
          feedback: `Business keywords: ${keywords.join(", ")}`,
          language,
          draft: suggestions,
          rating,
          created_at: now()
        });

        try {
          await insertRow(env.DB, "ai_usage", {
            id: uid(),
            agency_id: ownerAgency,
            user_id: Number(session.user_id),
            business_id: business.id,
            request_count: 1,
            created_at: now()
          });
        } catch {}

        await logActivity(
          env,
          ownerAgency,
          session.user_id,
          "keyword_suggestions_generated",
          business.name || business.business_name
        );

        return json({
          ok: true,
          draft_id: draftId,
          suggestions,
          note: "Suggestions only. Customer must write only about their genuine experience."
        });
      }

      // REVIEWS GET
      if (
        path === "/api/reviews" &&
        req.method === "GET"
      ) {
        const result = isSuper
          ? await env.DB.prepare(`
              SELECT r.*, b.name AS business_name
              FROM review_drafts r
              JOIN businesses b ON b.id=r.business_id
              ORDER BY r.created_at DESC LIMIT 300
            `).all()
          : await env.DB.prepare(`
              SELECT r.*, b.name AS business_name
              FROM review_drafts r
              JOIN businesses b ON b.id=r.business_id
              WHERE r.agency_id=?
              ORDER BY r.created_at DESC LIMIT 300
            `).bind(agencyId).all();

        return json({
          reviews: result.results || []
        });
      }

      // USERS GET
      if (
        path === "/api/users" &&
        req.method === "GET"
      ) {
        const result = isSuper
          ? await env.DB.prepare(`
              SELECT id,agency_id,name,email,role,created_at
              FROM users ORDER BY created_at DESC
            `).all()
          : await env.DB.prepare(`
              SELECT id,agency_id,name,email,role,created_at
              FROM users WHERE agency_id=?
              ORDER BY created_at DESC
            `).bind(agencyId).all();

        return json({
          users: result.results || []
        });
      }

      // PLANS GET
      if (
        path === "/api/plans" &&
        req.method === "GET"
      ) {
        const result = await env.DB.prepare(
          "SELECT * FROM plans ORDER BY price"
        ).all();

        return json({
          plans: result.results || []
        });
      }

      // PLANS CREATE
      if (
        path === "/api/plans" &&
        req.method === "POST"
      ) {
        if (!isSuper) {
          return json({
            error: "Super Admin only."
          }, 403);
        }

        const b = await body(req);

        const id = uid();

        await insertRow(env.DB, "plans", {
          id,
          name: b.name,
          price: Number(b.price || 0),
          duration_days: Number(b.duration_days || 30),
          ai_limit: Number(b.ai_limit || 0),
          status: "active",
          created_at: now()
        });

        return json({
          ok: true,
          id
        });
      }

      // SUBSCRIPTIONS GET
      if (
        path === "/api/subscriptions" &&
        req.method === "GET"
      ) {
        const result = isSuper
          ? await env.DB.prepare(`
              SELECT s.*, a.name AS agency_name
              FROM subscriptions s
              JOIN agencies a ON a.id=s.agency_id
              ORDER BY s.start_date DESC
            `).all()
          : await env.DB.prepare(`
              SELECT * FROM subscriptions
              WHERE agency_id=?
              ORDER BY start_date DESC
            `).bind(agencyId).all();

        return json({
          subscriptions: result.results || []
        });
      }

      // SUBSCRIPTIONS CREATE
      if (
        path === "/api/subscriptions" &&
        req.method === "POST"
      ) {
        if (!isSuper) {
          return json({
            error: "Super Admin only."
          }, 403);
        }

        const b = await body(req);
        const id = uid();

        await insertRow(env.DB, "subscriptions", {
          id,
          agency_id: b.agency_id,
          plan: b.plan || "free",
          status: b.status || "active",
          start_date: b.start_date || now(),
          end_date: b.end_date || null
        });

        return json({
          ok: true,
          id
        });
      }

      // AI USAGE GET
      if (
        path === "/api/ai-usage" &&
        req.method === "GET"
      ) {
        const result = isSuper
          ? await env.DB.prepare(`
              SELECT * FROM ai_usage
              ORDER BY created_at DESC LIMIT 300
            `).all()
          : await env.DB.prepare(`
              SELECT * FROM ai_usage
              WHERE agency_id=?
              ORDER BY created_at DESC LIMIT 300
            `).bind(agencyId).all();

        return json({
          usage: result.results || []
        });
      }

      // SETTINGS GET
      if (
        path === "/api/settings" &&
        req.method === "GET"
      ) {
        if (!agencyId) {
          return json({ settings: {} });
        }

        const settings = await env.DB.prepare(
          "SELECT * FROM agency_settings WHERE agency_id=?"
        ).bind(agencyId).first();

        return json({
          settings: settings || {}
        });
      }

      // SETTINGS SAVE
      if (
        path === "/api/settings" &&
        req.method === "POST"
      ) {
        if (!agencyId) {
          return json({
            error: "Agency not found."
          }, 400);
        }

        const b = await body(req);

        const old = await env.DB.prepare(
          "SELECT id FROM agency_settings WHERE agency_id=?"
        ).bind(agencyId).first();

        if (old) {
          await env.DB.prepare(`
            UPDATE agency_settings
            SET phone=?,logo_url=?,address=?,updated_at=?
            WHERE agency_id=?
          `).bind(
            b.phone || "",
            b.logo_url || "",
            b.address || "",
            now(),
            agencyId
          ).run();
        } else {
          await insertRow(env.DB, "agency_settings", {
            id: uid(),
            agency_id: agencyId,
            phone: b.phone || "",
            logo_url: b.logo_url || "",
            address: b.address || "",
            created_at: now(),
            updated_at: now()
          });
        }

        return json({ ok: true });
      }

      // UNKNOWN ROUTE
      return json({
        error: "API route not found.",
        path
      }, 404);

    } catch (error) {
      return json({
        error: error?.message || "Internal server error."
      }, 500);
    }
  }
};
