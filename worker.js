// REVORA AI - Cloudflare Worker
// Required Binding: DB (D1)
// Required Secrets: GEMINI_API_KEY, BOOTSTRAP_SECRET

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization,X-Bootstrap-Secret"
};

const APP_NAME = "REVORA AI";
const now = () => new Date().toISOString();
const uid = () => crypto.randomUUID();

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS,
      "Content-Type": "application/json; charset=utf-8"
    }
  });

const html = (body, status = 200) =>
  new Response(body, {
    status,
    headers: {
      ...CORS,
      "Content-Type": "text/html; charset=utf-8"
    }
  });

const err = (message, status = 400) =>
  json({ ok: false, error: message }, status);

const safe = (v) =>
  String(v ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));

const asText = (v) => v == null ? null : String(v);

const parseBody = async (req) => {
  try {
    return await req.json();
  } catch {
    return {};
  }
};

async function tableColumns(db, table) {
  const allowed = new Set([
    "activity_logs",
    "agencies",
    "ai_usage",
    "business_keywords",
    "businesses",
    "plans",
    "qr_code_details",
    "qr_codes",
    "qr_scans",
    "review_drafts",
    "reviews",
    "sessions",
    "subscriptions",
    "super_admins",
    "user_settings",
    "users"
  ]);

  if (!allowed.has(table)) {
    throw new Error("Invalid table");
  }

  const result = await db.prepare(
    `PRAGMA table_info("${table}")`
  ).all();

  return (result.results || []).map(x => x.name);
}

async function insertRow(db, table, values) {
  const cols = await tableColumns(db, table);

  const entries = Object.entries(values).filter(
    ([key, value]) =>
      cols.includes(key) && value !== undefined
  );

  if (!entries.length) {
    throw new Error(`No matching columns for ${table}`);
  }

  const names = entries.map(([key]) => `"${key}"`).join(",");
  const marks = entries.map(() => "?").join(",");

  return db.prepare(
    `INSERT INTO "${table}" (${names}) VALUES (${marks})`
  ).bind(
    ...entries.map(([, value]) => value)
  ).run();
}

async function updateRows(db, table, values, whereSql, whereArgs) {
  const cols = await tableColumns(db, table);

  const entries = Object.entries(values).filter(
    ([key, value]) =>
      cols.includes(key) && value !== undefined
  );

  if (!entries.length) return;

  const set = entries.map(([key]) => `"${key}"=?`).join(",");

  await db.prepare(
    `UPDATE "${table}" SET ${set} WHERE ${whereSql}`
  ).bind(
    ...entries.map(([, value]) => value),
    ...whereArgs
  ).run();
}

async function sha256(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);

  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function passwordHash(password) {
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
      iterations: 120000,
      hash: "SHA-256"
    },
    key,
    256
  );

  const b64 = (a) =>
    btoa(String.fromCharCode(...a));

  return `pbkdf2$120000$${b64(salt)}$${b64(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const [kind, rounds, salt64, hash64] =
      String(stored).split("$");

    if (kind !== "pbkdf2") return false;

    const salt = Uint8Array.from(
      atob(salt64),
      c => c.charCodeAt(0)
    );

    const expected = Uint8Array.from(
      atob(hash64),
      c => c.charCodeAt(0)
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const actual = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt,
          iterations: Number(rounds),
          hash: "SHA-256"
        },
        key,
        256
      )
    );

    if (actual.length !== expected.length) return false;

    let diff = 0;

    for (let i = 0; i < actual.length; i++) {
      diff |= actual[i] ^ expected[i];
    }

    return diff === 0;
  } catch {
    return false;
  }
}

async function logActivity(
  env,
  agencyId,
  userId,
  action,
  details = ""
) {
  try {
    await insertRow(env.DB, "activity_logs", {
      id: uid(),
      agency_id: asText(agencyId),
      user_id: asText(userId),
      action: String(action),
      details: typeof details === "string"
        ? details
        : JSON.stringify(details),
      created_at: now()
    });
  } catch (e) {
    console.error("activity_logs:", e);
  }
}

async function createSession(env, {
  userId = null,
  superAdminId = null,
  agencyId = null,
  role
}) {
  const token = `${uid()}.${uid()}`;

  await insertRow(env.DB, "sessions", {
    id: uid(),
    token_hash: await sha256(token),
    user_id: asText(userId),
    super_admin_id: asText(superAdminId),
    agency_id: asText(agencyId),
    role: String(role),
    expires_at: new Date(
      Date.now() + 7 * 86400000
    ).toISOString(),
    created_at: now()
  });

  return token;
}

async function getAuth(req, env) {
  const header = req.headers.get("Authorization") || "";

  const token = header.startsWith("Bearer ")
    ? header.slice(7).trim()
    : "";

  if (!token) return null;

  const hash = await sha256(token);

  const row = await env.DB.prepare(
    "SELECT * FROM sessions WHERE token_hash=? AND expires_at>? LIMIT 1"
  ).bind(hash, now()).first();

  if (!row) return null;

  return { ...row, token };
}

async function requireAuth(req, env, roles = []) {
  const auth = await getAuth(req, env);

  if (!auth) {
    return { error: err("Login required", 401) };
  }

  if (roles.length && !roles.includes(auth.role)) {
    return { error: err("Permission denied", 403) };
  }

  return { auth };
}
async function gemini(env, prompt) {
  if (!env.GEMINI_API_KEY) {
    throw new Error("GEMINI_API_KEY secret is missing");
  }

  const model = env.GEMINI_MODEL || "gemini-2.5-flash";

  const url =
    `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${env.GEMINI_API_KEY}`;

  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: {
        temperature: 0.7,
        maxOutputTokens: 700
      }
    })
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      data.error?.message || `Gemini error ${response.status}`
    );
  }

  return data.candidates?.[0]?.content?.parts
    ?.map(p => p.text || "")
    .join("")
    .trim() || "";
}

async function generateTemplates(
  env,
  business,
  feedback,
  rating,
  language,
  keywords
) {
  const prompt = `Create exactly 3 distinct, natural draft options for a real customer to edit before posting a Google review.
Business: ${business.business_name || business.name || ""}
Category: ${business.business_category || business.category || ""}
Location: ${business.address || ""}
Customer feedback supplied: ${feedback || "No feedback supplied"}
Rating selected: ${rating}/5
Language: ${language || "English"}
Optional relevant keywords: ${(keywords || []).join(", ")}
Rules: Never invent visits, purchases, experiences, facts, or claims. Do not pretend the AI is the customer. Keep each draft concise and based only on supplied feedback. If feedback is empty, create neutral editable prompts with [your experience] placeholder. Return valid JSON only as {"templates":["...","...","..."]}.`;

  const raw = await gemini(env, prompt);

  let parsed;

  try {
    const cleaned = raw
      .replace(/^```(?:json)?\s*/i, "")
      .replace(/\s*```$/, "");

    parsed = JSON.parse(cleaned);
  } catch {
    const lines = raw
      .split(/\n+/)
      .map(x => x.replace(/^\s*\d+[.)-]\s*/, "").trim())
      .filter(Boolean);

    parsed = { templates: lines.slice(0, 3) };
  }

  const templates = (parsed.templates || [])
    .filter(Boolean)
    .slice(0, 3);

  if (!templates.length) {
    throw new Error("AI did not return review templates");
  }

  while (templates.length < 3) {
    templates.push(templates[templates.length - 1]);
  }

  return templates;
}

function publicPage(data) {
  const business = data.business;
  const keywords = data.keywords || [];

  const bizName = safe(
    business.business_name || business.name || "Our Business"
  );

  const token = safe(data.token);
  const link = safe(business.google_review_link || "");

  const keywordOptions = keywords.map(k =>
    `<label class="chip">
      <input type="checkbox" value="${safe(k.keyword)}">
      ${safe(k.keyword)}
    </label>`
  ).join("");

  return `<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${bizName} | Review</title>

<style>
*{box-sizing:border-box}
body{margin:0;background:#f3f5f9;font-family:Arial,sans-serif;color:#182230}
.wrap{max-width:650px;margin:28px auto;padding:16px}
.card{background:white;border-radius:18px;padding:24px;box-shadow:0 8px 28px #18223012}
h1{font-size:25px;margin:0 0 8px}
.muted{color:#667085}
.stars{display:flex;gap:8px;margin:18px 0}
.star{border:1px solid #e5e7eb;background:white;border-radius:10px;padding:10px 13px;font-size:25px;cursor:pointer}
.star.active{background:#fff4cc;border-color:#f2bd35}
input,textarea,select{font:inherit}
textarea{width:100%;min-height:85px;border:1px solid #d0d5dd;border-radius:10px;padding:12px;margin:8px 0}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.chip{border:1px solid #e2e8f0;padding:7px 10px;border-radius:20px;font-size:13px}
.btn{border:0;border-radius:10px;padding:13px 16px;background:#2457d6;color:white;font-weight:700;cursor:pointer}
.btn.secondary{background:#172b4d}
.btn:disabled{opacity:.5}
.draft{border:1px solid #e4e7ec;border-radius:12px;padding:12px;margin:12px 0}
.draft textarea{min-height:110px}
.actions{display:flex;gap:8px;flex-wrap:wrap}
.actions .btn{flex:1}
.google{display:block;text-align:center;text-decoration:none;margin-top:16px;background:#138a52;color:white;padding:15px;border-radius:10px;font-weight:bold}
.status{margin-top:12px;color:#b42318;font-size:14px}
</style>
</head>

<body>
<div class="wrap">
<div class="card">

<h1>${bizName}</h1>

<div class="muted">
Share your genuine experience. Review drafts are editable suggestions.
</div>

<h3>Choose your rating</h3>

<div class="stars">
${[1,2,3,4,5].map(n =>
  `<button class="star" data-rating="${n}" aria-label="${n} stars">★</button>`
).join("")}
</div>

<label>Your feedback (optional)</label>

<textarea
id="feedback"
placeholder="Write your actual experience..."
></textarea>

<label>Language</label>

<select id="language">
<option>English</option>
<option>Marathi</option>
<option>Hindi</option>
</select>

${keywordOptions
  ? `<h3>Relevant keywords (optional)</h3>
     <div class="chips">${keywordOptions}</div>`
  : ""}

<button class="btn" id="generate">
Generate 3 AI Drafts
</button>

<div id="status" class="status"></div>
<div id="drafts"></div>

<a
class="google"
id="google"
href="${link}"
target="_blank"
rel="noopener"
style="display:none"
>
Continue to Google Review
</a>

</div>

<p class="muted" style="text-align:center;font-size:12px">
Powered by REVORA AI
</p>
</div>

<script>
const token=${JSON.stringify(token)};
let rating=5;

document.querySelectorAll(".star").forEach(b=>{
  b.onclick=()=>{
    rating=Number(b.dataset.rating);

    document.querySelectorAll(".star").forEach(x=>{
      x.classList.toggle(
        "active",
        Number(x.dataset.rating)<=rating
      );
    });
  };
});

document.querySelector('[data-rating="5"]').click();

document.getElementById("generate").onclick=async()=>{
  const btn=document.getElementById("generate");
  const status=document.getElementById("status");
  const drafts=document.getElementById("drafts");

  btn.disabled=true;
  btn.textContent="Generating...";
  status.textContent="";
  drafts.innerHTML="";

  const keywords=[
    ...document.querySelectorAll('.chip input:checked')
  ].map(x=>x.value);

  try{
    const r=await fetch(
      '/r/'+encodeURIComponent(token)+'/generate',
      {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({
          rating,
          feedback:document.getElementById('feedback').value,
          language:document.getElementById('language').value,
          keywords
        })
      }
    );

    const d=await r.json();

    if(!r.ok||!d.ok){
      throw new Error(d.error||'Generation failed');
    }

    d.templates.forEach((t,i)=>{
      const box=document.createElement('div');
      box.className='draft';

      const label=document.createElement('b');
      label.textContent='Review Draft '+(i+1);

      const area=document.createElement('textarea');
      area.value=t;

      const copy=document.createElement('button');
      copy.className='btn secondary';
      copy.textContent='Copy';

      copy.onclick=async()=>{
        await navigator.clipboard.writeText(area.value);
        copy.textContent='Copied!';
        setTimeout(()=>copy.textContent='Copy',1200);
      };

      box.append(label,area,copy);
      drafts.append(box);
    });

    document.getElementById('google').style.display='block';

  }catch(e){
    status.textContent=e.message;
  }finally{
    btn.disabled=false;
    btn.textContent='Generate 3 AI Drafts';
  }
};
</script>

</body>
</html>`;
}

async function getBusinessById(db, id) {
  return db.prepare(
    "SELECT * FROM businesses WHERE id=?"
  ).bind(Number(id)).first();
}

async function getQrByToken(db, token) {
  return db.prepare(
    "SELECT * FROM qr_code_details WHERE token=? AND status!='inactive' LIMIT 1"
  ).bind(token).first();
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") {
      return new Response(null, { headers: CORS });
    }

    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = req.method.toUpperCase();

    try {
      if (path === "/health") {
        return json({
          ok: true,
          app: APP_NAME,
          time: now()
        });
      }

      // Public QR landing page and AI generation
      if (path.startsWith("/r/")) {
        const parts = path.split("/").filter(Boolean);
        const token = parts[1];

        if (!token) {
          return err("QR token missing", 404);
        }

        const qr = await getQrByToken(env.DB, token);

        if (!qr) {
          return err("QR code not found or inactive", 404);
        }

        const business = await getBusinessById(
          env.DB,
          qr.business_id
        );

        if (!business) {
          return err("Business not found", 404);
        }

        if (parts[2] === "generate" && method === "POST") {
          const body = await parseBody(req);

          const rating = Math.max(
            1,
            Math.min(5, Number(body.rating || 5))
          );

          const feedback = String(body.feedback || "")
            .slice(0, 2000);

          const language = String(body.language || "English")
            .slice(0, 30);

          const keywords = Array.isArray(body.keywords)
            ? body.keywords.slice(0, 8).map(x => String(x).slice(0, 80))
            : [];

          const templates = await generateTemplates(
            env,
            business,
            feedback,
            rating,
            language,
            keywords
          );

          await insertRow(env.DB, "review_drafts", {
            id: uid(),
            agency_id: asText(business.agency_id),
            business_id: Number(business.id),
            feedback,
            language,
            draft: JSON.stringify(templates),
            rating,
            created_at: now()
          });

          await insertRow(env.DB, "ai_usage", {
            user_id: Number(business.user_id) || null,
            business_id: Number(business.id),
            action_type: "public_review_generation",
            tokens_used: 0,
            created_at: now(),
            agency_id: asText(business.agency_id)
          }).catch(e => console.error("ai_usage insert:", e));

          return json({
            ok: true,
            templates
          });
        }

        if (parts.length === 2 && method === "GET") {
          await insertRow(env.DB, "qr_scans", {
            id: uid(),
            qr_id: asText(qr.qr_id || qr.id),
            business_id: Number(business.id),
            scanned_at: now()
          }).catch(e => console.error("qr_scans insert:", e));

          await updateRows(
            env.DB,
            "qr_code_details",
            {
              scan_count: Number(qr.scan_count || 0) + 1
            },
            "id=?",
            [qr.id]
          ).catch(() => {});

          const kw = await env.DB.prepare(
            "SELECT keyword FROM business_keywords WHERE business_id=? ORDER BY created_at DESC LIMIT 30"
          ).bind(Number(business.id)).all();

          return html(publicPage({
            business,
            keywords: kw.results || [],
            token
          }));
        }

        return err("Not found", 404);
      }

      // Super Admin bootstrap
      if (
        path === "/api/super-admin/bootstrap" &&
        method === "POST"
      ) {
        if (
          !env.BOOTSTRAP_SECRET ||
          req.headers.get("X-Bootstrap-Secret") !== env.BOOTSTRAP_SECRET
        ) {
          return err("Invalid bootstrap secret", 403);
        }

        const count = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM super_admins"
        ).first();

        if (Number(count?.n || 0) > 0) {
          return err("Super Admin already exists", 409);
        }

        const b = await parseBody(req);

        if (
          !b.name ||
          !b.email ||
          !b.password ||
          String(b.password).length < 8
        ) {
          return err(
            "name, email and password (minimum 8 characters) required"
          );
        }

        const id = uid();

        await insertRow(env.DB, "super_admins", {
          id,
          name: String(b.name),
          email: String(b.email).toLowerCase(),
          password_hash: await passwordHash(String(b.password)),
          created_at: now()
        });

        return json({
          ok: true,
          message: "Super Admin created. Login now."
        });
      }
              return json({
          ok: true,
          message: "Super Admin created. Login now."
        });
      }

      // Login supports super_admin and agency user
      if (path === "/api/login" && method === "POST") {
        const b = await parseBody(req);

        if (!b.email || !b.password) {
          return err("Email and password required");
        }

        const email = String(b.email).toLowerCase().trim();

        const admin = await env.DB.prepare(
          "SELECT * FROM super_admins WHERE lower(email)=? LIMIT 1"
        ).bind(email).first();

        if (
          admin &&
          await verifyPassword(
            String(b.password),
            admin.password_hash
          )
        ) {
          const token = await createSession(env, {
            superAdminId: admin.id,
            role: "super_admin"
          });

          await logActivity(
            env,
            null,
            null,
            "super_admin_login",
            email
          );

          return json({
            ok: true,
            token,
            role: "super_admin",
            name: admin.name
          });
        }

        const user = await env.DB.prepare(
          "SELECT * FROM users WHERE lower(email)=? LIMIT 1"
        ).bind(email).first();

        if (
          user &&
          await verifyPassword(
            String(b.password),
            user.password_hash
          )
        ) {
          const role = String(user.role || "agency");

          const token = await createSession(env, {
            userId: user.id,
            agencyId: user.agency_id,
            role
          });

          await logActivity(
            env,
            user.agency_id,
            user.id,
            "agency_user_login",
            email
          );

          return json({
            ok: true,
            token,
            role,
            name: user.name,
            agency_id: user.agency_id
          });
        }

        return err("Invalid email or password", 401);
      }

      const authResult = await requireAuth(req, env);
      const auth = authResult.auth;

      const isSuper = auth?.role === "super_admin";
      const agencyId = auth?.agency_id || null;
      const userId = auth?.user_id || null;

      if (path === "/api/logout" && method === "POST") {
        if (!auth) {
          return err("Login required", 401);
        }

        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash=?"
        ).bind(await sha256(auth.token)).run();

        await logActivity(
          env,
          agencyId,
          userId,
          "logout"
        );

        return json({ ok: true });
      }

      if (!auth) return authResult.error;

      if (path === "/api/me" && method === "GET") {
        return json({
          ok: true,
          role: auth.role,
          user_id: userId,
          agency_id: agencyId
        });
      }

      // Super Admin: agencies list
      if (path === "/api/agencies" && method === "GET") {
        if (!isSuper) {
          return err("Super Admin only", 403);
        }

        const r = await env.DB.prepare(
          "SELECT * FROM agencies ORDER BY created_at DESC"
        ).all();

        return json({
          ok: true,
          agencies: r.results || []
        });
      }

      // Super Admin: create agency and login user
      if (path === "/api/agencies" && method === "POST") {
        if (!isSuper) {
          return err("Super Admin only", 403);
        }

        const b = await parseBody(req);

        if (!b.name || !b.email || !b.password) {
          return err("name, email and password required");
        }

        const id = uid();
        const email = String(b.email).toLowerCase().trim();

        await insertRow(env.DB, "agencies", {
          id,
          name: String(b.name),
          email,
          status: "active",
          created_at: now(),
          plan: String(b.plan || "Free")
        });

        const userIdNew = await insertRow(env.DB, "users", {
          name: String(b.name),
          email,
          password_hash: await passwordHash(
            String(b.password)
          ),
          created_at: now(),
          agency_id: id,
          role: "agency"
        });

        await logActivity(
          env,
          id,
          null,
          "agency_created",
          email
        );

        return json({
          ok: true,
          agency_id: id,
          user: userIdNew
        });
      }

      // Plans
      if (path === "/api/plans" && method === "GET") {
        const r = await env.DB.prepare(
          "SELECT * FROM plans ORDER BY id DESC"
        ).all();

        return json({
          ok: true,
          plans: r.results || []
        });
      }

      if (path === "/api/plans" && method === "POST") {
        if (!isSuper) {
          return err("Super Admin only", 403);
        }

        const b = await parseBody(req);

        if (!b.plan_name) {
          return err("plan_name required");
        }

        const result = await insertRow(env.DB, "plans", {
          plan_name: String(b.plan_name),
          price: Number(b.price || 0),
          duration_days: Number(b.duration_days || 30),
          max_businesses: Number(b.max_businesses || 1),
          max_ai_replies: Number(b.max_ai_replies || 50),
          is_active: b.is_active === false ? 0 : 1,
          created_at: now(),
          status: String(b.status || "active")
        });

        return json({
          ok: true,
          meta: result.meta
        });
      }

      // Businesses list
      if (path === "/api/businesses" && method === "GET") {
        const r = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM businesses ORDER BY created_at DESC"
            ).all()
          : await env.DB.prepare(
              "SELECT * FROM businesses WHERE agency_id=? ORDER BY created_at DESC"
            ).bind(String(agencyId)).all();

        return json({
          ok: true,
          businesses: r.results || []
        });
      }

      // Create business
      if (path === "/api/businesses" && method === "POST") {
        const b = await parseBody(req);

        if (!b.business_name && !b.name) {
          return err("business_name required");
        }

        const result = await insertRow(env.DB, "businesses", {
          user_id: Number(userId) || null,
          business_name: String(b.business_name || b.name),
          business_category: String(
            b.business_category || b.category || ""
          ),
          address: String(b.address || ""),
          google_review_link: String(
            b.google_review_link || ""
          ),
          created_at: now(),
          agency_id: asText(
            isSuper ? b.agency_id : agencyId
          ),
          name: String(b.business_name || b.name),
          category: String(
            b.business_category || b.category || ""
          ),
          contact: String(b.contact || "")
        });

        await logActivity(
          env,
          isSuper ? b.agency_id : agencyId,
          userId,
          "business_created",
          b.business_name || b.name
        );

        return json({
          ok: true,
          meta: result.meta
        });
      }

      // Business keywords GET
      if (
        path === "/api/business-keywords" &&
        method === "GET"
      ) {
        const id = url.searchParams.get("business_id");

        if (!id) {
          return err("business_id required");
        }

        const business = await getBusinessById(env.DB, id);

        if (
          !business ||
          (!isSuper &&
            String(business.agency_id) !== String(agencyId))
        ) {
          return err("Business not found", 404);
        }

        const r = await env.DB.prepare(
          "SELECT * FROM business_keywords WHERE business_id=? ORDER BY created_at DESC"
        ).bind(Number(id)).all();

        return json({
          ok: true,
          keywords: r.results || []
        });
      }

      // Business keywords POST
      if (
        path === "/api/business-keywords" &&
        method === "POST"
      ) {
        const b = await parseBody(req);

        const business = await getBusinessById(
          env.DB,
          b.business_id
        );

        if (
          !business ||
          (!isSuper &&
            String(business.agency_id) !== String(agencyId))
        ) {
          return err("Business not found", 404);
        }

        const words = Array.isArray(b.keywords)
          ? b.keywords
          : [b.keyword];

        for (const word of words.filter(Boolean).slice(0, 100)) {
          await insertRow(env.DB, "business_keywords", {
            id: uid(),
            agency_id: asText(business.agency_id),
            business_id: Number(b.business_id),
            keyword: String(word).trim(),
            created_at: now()
          });
        }

        await logActivity(
          env,
          business.agency_id,
          userId,
          "keywords_added",
          {
            business_id: b.business_id,
            count: words.length
          }
        );

        return json({ ok: true });
      }

      // AI SEO keyword generation
      if (path === "/api/ai/keywords" && method === "POST") {
        const b = await parseBody(req);

        const business = await getBusinessById(
          env.DB,
          b.business_id
        );

        if (
          !business ||
          (!isSuper &&
            String(business.agency_id) !== String(agencyId))
        ) {
          return err("Business not found", 404);
        }

        const prompt = `Suggest 15 short, relevant local SEO keywords for this Google Business Profile. Business: ${business.business_name}; Category: ${business.business_category}; Address: ${business.address}. Return only a JSON array of strings. No fake claims.`;

        const raw = await gemini(env, prompt);

        let keywords;

        try {
          keywords = JSON.parse(
            raw.replace(/^```json\s*/i, "")
               .replace(/\s*```$/, "")
          );
        } catch {
          keywords = raw
            .split(/[,;\n]+/)
            .map(x => x.replace(/^\W+|\W+$/g, ""))
            .filter(Boolean);
        }

        keywords = keywords.slice(0, 20);

        for (const word of keywords) {
          await insertRow(env.DB, "business_keywords", {
            id: uid(),
            agency_id: asText(business.agency_id),
            business_id: Number(b.business_id),
            keyword: String(word),
            created_at: now()
          });
        }

        await insertRow(env.DB, "ai_usage", {
          user_id: Number(userId) || null,
          business_id: Number(b.business_id),
          action_type: "keyword_generation",
          tokens_used: 0,
          created_at: now(),
          agency_id: asText(business.agency_id)
        }).catch(() => {});

        await logActivity(
          env,
          business.agency_id,
          userId,
          "ai_keywords_generated",
          { business_id: b.business_id }
        );

        return json({
          ok: true,
          keywords
        });
      }
          // QR creation and listing
      // qr_code_details is the canonical token table.

      if (path === "/api/qr-codes" && method === "GET") {
        const r = isSuper
          ? await env.DB.prepare(
              "SELECT q.*,b.business_name FROM qr_code_details q LEFT JOIN businesses b ON b.id=q.business_id ORDER BY q.created_at DESC"
            ).all()
          : await env.DB.prepare(
              "SELECT q.*,b.business_name FROM qr_code_details q LEFT JOIN businesses b ON b.id=q.business_id WHERE b.agency_id=? ORDER BY q.created_at DESC"
            ).bind(String(agencyId)).all();

        return json({
          ok: true,
          qr_codes: r.results || []
        });
      }

      // Create QR
      if (path === "/api/qr-codes" && method === "POST") {
        const b = await parseBody(req);

        const business = await getBusinessById(
          env.DB,
          b.business_id
        );

        if (
          !business ||
          (!isSuper &&
            String(business.agency_id) !== String(agencyId))
        ) {
          return err("Business not found", 404);
        }

        const qrId = uid();
        const token = uid().replace(/-/g, "");
        const landingUrl = `${url.origin}/r/${token}`;

        await insertRow(env.DB, "qr_code_details", {
          id: qrId,
          qr_id: qrId,
          business_id: Number(business.id),
          token,
          landing_url: landingUrl,
          scan_count: 0,
          status: "active",
          created_at: now()
        });

        await insertRow(env.DB, "qr_codes", {
          agency_id: asText(business.agency_id),
          business_id: Number(business.id),
          created_at: now()
        }).catch(e =>
          console.error("qr_codes auxiliary insert:", e)
        );

        await logActivity(
          env,
          business.agency_id,
          userId,
          "qr_created",
          { business_id: business.id }
        );

        return json({
          ok: true,
          qr_id: qrId,
          token,
          landing_url: landingUrl
        });
      }

      // Review drafts
      if (path === "/api/review-drafts" && method === "GET") {
        const r = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM review_drafts ORDER BY created_at DESC LIMIT 200"
            ).all()
          : await env.DB.prepare(
              "SELECT * FROM review_drafts WHERE agency_id=? ORDER BY created_at DESC LIMIT 200"
            ).bind(String(agencyId)).all();

        return json({
          ok: true,
          drafts: r.results || []
        });
      }

      // Reviews
      if (path === "/api/reviews" && method === "GET") {
        const r = isSuper
          ? await env.DB.prepare(
              "SELECT r.*,b.business_name FROM reviews r LEFT JOIN businesses b ON b.id=r.business_id ORDER BY r.created_at DESC LIMIT 200"
            ).all()
          : await env.DB.prepare(
              "SELECT r.*,b.business_name FROM reviews r LEFT JOIN businesses b ON b.id=r.business_id WHERE b.agency_id=? ORDER BY r.created_at DESC LIMIT 200"
            ).bind(String(agencyId)).all();

        return json({
          ok: true,
          reviews: r.results || []
        });
      }

      // Subscriptions
      if (path === "/api/subscriptions" && method === "GET") {
        const r = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM subscriptions ORDER BY created_at DESC"
            ).all()
          : await env.DB.prepare(
              "SELECT * FROM subscriptions WHERE agency_id=? ORDER BY created_at DESC"
            ).bind(String(agencyId)).all();

        return json({
          ok: true,
          subscriptions: r.results || []
        });
      }

      if (path === "/api/subscriptions" && method === "POST") {
        if (!isSuper) {
          return err("Super Admin only", 403);
        }

        const b = await parseBody(req);

        if (!b.user_id || !b.plan_name) {
          return err("user_id and plan_name required");
        }

        const start = b.start_date || now().slice(0, 10);
        const days = Number(b.duration_days || 30);

        const end = b.end_date ||
          new Date(
            Date.now() + days * 86400000
          ).toISOString().slice(0, 10);

        const result = await insertRow(env.DB, "subscriptions", {
          user_id: Number(b.user_id),
          plan_name: String(b.plan_name),
          status: String(b.status || "active"),
          created_at: now(),
          start_date: start,
          end_date: end,
          agency_id: asText(b.agency_id)
        });

        return json({
          ok: true,
          meta: result.meta
        });
      }

      // Activity Logs
      if (path === "/api/activity-logs" && method === "GET") {
        const limit = Math.min(
          200,
          Math.max(
            1,
            Number(url.searchParams.get("limit") || 100)
          )
        );

        const r = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT ?"
            ).bind(limit).all()
          : await env.DB.prepare(
              "SELECT * FROM activity_logs WHERE agency_id=? ORDER BY created_at DESC LIMIT ?"
            ).bind(String(agencyId), limit).all();

        return json({
          ok: true,
          logs: r.results || []
        });
      }

      // AI Usage
      if (path === "/api/ai-usage" && method === "GET") {
        const limit = Math.min(
          200,
          Math.max(
            1,
            Number(url.searchParams.get("limit") || 100)
          )
        );

        const r = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM ai_usage ORDER BY created_at DESC LIMIT ?"
            ).bind(limit).all()
          : await env.DB.prepare(
              "SELECT * FROM ai_usage WHERE agency_id=? ORDER BY created_at DESC LIMIT ?"
            ).bind(String(agencyId), limit).all();

        return json({
          ok: true,
          usage: r.results || []
        });
      }

      // Dashboard Summary
      if (path === "/api/dashboard" && method === "GET") {
        const count = async (
          table,
          where = "",
          args = []
        ) => {
          const row = await env.DB.prepare(
            `SELECT COUNT(*) AS total FROM "${table}" ${where}`
          ).bind(...args).first();

          return Number(row?.total || 0);
        };

        const whereBiz = isSuper
          ? ""
          : "WHERE agency_id=?";

        const argsBiz = isSuper
          ? []
          : [String(agencyId)];

        const businesses = await count(
          "businesses",
          whereBiz,
          argsBiz
        );

        const users = isSuper
          ? await count("users")
          : await count(
              "users",
              "WHERE agency_id=?",
              [String(agencyId)]
            );

        const qrCount = isSuper
          ? await count("qr_code_details")
          : await count(
              "qr_code_details",
              "WHERE business_id IN (SELECT id FROM businesses WHERE agency_id=?)",
              [String(agencyId)]
            );

        const drafts = isSuper
          ? await count("review_drafts")
          : await count(
              "review_drafts",
              "WHERE agency_id=?",
              [String(agencyId)]
            );

        const usage = isSuper
          ? await count("ai_usage")
          : await count(
              "ai_usage",
              "WHERE agency_id=?",
              [String(agencyId)]
            );

        return json({
          ok: true,
          summary: {
            businesses,
            users,
            qr_codes: qrCount,
            review_drafts: drafts,
            ai_usage_records: usage
          }
        });
      }

      // User Settings GET
      if (path === "/api/settings" && method === "GET") {
        const r = await env.DB.prepare(
          "SELECT * FROM user_settings WHERE user_id=? LIMIT 1"
        ).bind(Number(userId)).first();

        return json({
          ok: true,
          settings: r || null
        });
      }

      // User Settings UPDATE
      if (path === "/api/settings" && method === "PUT") {
        const b = await parseBody(req);

        const old = await env.DB.prepare(
          "SELECT * FROM user_settings WHERE user_id=? LIMIT 1"
        ).bind(Number(userId)).first();

        if (old) {
          await updateRows(
            env.DB,
            "user_settings",
            {
              language: b.language,
              theme: b.theme,
              notification_enabled:
                b.notification_enabled == null
                  ? undefined
                  : (b.notification_enabled ? 1 : 0)
            },
            "user_id=?",
            [Number(userId)]
          );
        } else {
          await insertRow(env.DB, "user_settings", {
            user_id: Number(userId),
            language: String(b.language || "English"),
            theme: String(b.theme || "light"),
            notification_enabled:
              b.notification_enabled === false ? 0 : 1,
            created_at: now()
          });
        }

        return json({ ok: true });
      }

      // Users List - Super Admin Only
      if (path === "/api/users" && method === "GET") {
        if (!isSuper) {
          return err("Super Admin only", 403);
        }

        const r = await env.DB.prepare(
          "SELECT id,name,email,created_at,agency_id,role FROM users ORDER BY created_at DESC"
        ).all();

        return json({
          ok: true,
          users: r.results || []
        });
      }

      return err("Route not found", 404);

    } catch (e) {
      console.error("REVORA WORKER ERROR:", e);

      return json({
        ok: false,
        error: e?.message || "Internal server error"
      }, 500);
    }
  }
};
