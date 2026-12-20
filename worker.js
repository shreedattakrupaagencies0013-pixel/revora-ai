
 // ============================================
 // REVORA AI - CLOUDFLARE WORKER
 // Professional Google Review QR Landing Page
 // Bindings: DB
 // Secrets: GEMINI_API_KEY, BOOTSTRAP_SECRET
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

// ============================================
// DATABASE HELPERS
// ============================================

async function columns(db, table) {
  const allowed = [
    "agencies",
    "users",
    "businesses",
    "sessions",
    "super_admins",
    "activity_logs",
    "qr_codes",
    "qr_code_details",
    "qr_scans",
    "review_drafts",
    "ai_usage",
    "plans",
    "subscriptions",
    "agency_settings",
    "business_keywords"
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
// GEMINI AI HELPER
// 

async function generateGeminiText(env, prompt) {
  if (!env.GEMINI_API_KEY) {
    throw new Error("GEMINI_API_KEY secret is missing in Cloudflare.");
  }

  const model = "gemini-3.8-flash";
  const maxAttempts = 3;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let response;
    let data = {};

    try {
      response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": env.GEMINI_API_KEY
          },
          body: JSON.stringify({
            contents: [{
              role: "user",
              parts: [{ text: prompt }]
            }],
            generationConfig: {
              temperature: 0.4,
              maxOutputTokens: 700
            }
          })
        }
      );

      data = await response.json().catch(() => ({}));

    } catch (error) {
      if (attempt === maxAttempts) {
        throw new Error("Gemini connection failed. Please try again.");
      }

      await new Promise(resolve =>
        setTimeout(resolve, 1000 * Math.pow(2, attempt - 1))
      );

      continue;
    }

    if (response.ok) {
      const output = (data.candidates || [])
        .flatMap(candidate => candidate.content?.parts || [])
        .map(part => part.text || "")
        .join("\n")
        .trim();

      if (!output) {
        throw new Error("Gemini AI did not return any text.");
      }

      return output;
    }

    const retryable = [429, 500, 502, 503, 504]
      .includes(response.status);

    if (!retryable || attempt === maxAttempts) {
      const error = new Error(
        data.error?.message ||
        `Gemini API error (${response.status})`
      );

      error.status = response.status;
      throw error;
    }

    const retryAfter = Number(response.headers.get("Retry-After"));
    const delay = Number.isFinite(retryAfter) && retryAfter > 0
      ? Math.min(retryAfter * 1000, 10000)
      : 1000 * Math.pow(2, attempt - 1) + Math.random() * 500;

    await new Promise(resolve => setTimeout(resolve, delay));
  }

  throw new Error("Gemini AI is temporarily unavailable. Please try again.");
}



// ============================================
// AI KEYWORD SUGGESTIONS
// ============================================

async function generateKeywordSuggestions(
  env, business, keywords, language, rating
) {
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

  return await generateGeminiText(env, prompt);
}

// ============================================
// HTML HELPERS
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

// ============================================
// PUBLIC CUSTOMER AI REVIEW GENERATOR
// ============================================

async function generatePublicReview(
  env,
  business,
  input,
  allowedKeywords = []
) {
  const rating = Number(input.rating);

  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    throw new Error("Please select a valid rating.");
  }

  const allowedLanguages = [
    "Marathi",
    "Hindi",
    "English"
  ];

  const language = allowedLanguages.includes(input.language)
    ? input.language
    : "Marathi";

  const submitted = Array.isArray(input.keywords)
    ? input.keywords
    : typeof input.keywords === "string"
      ? input.keywords.split(",")
      : [];

  const allowedMap = new Map(
    allowedKeywords.map(k => [
      String(k.keyword).trim().toLowerCase(),
      String(k.keyword).trim()
    ])
  );

  const keywords = [...new Set(
    submitted
      .map(k => String(k).trim().toLowerCase())
      .filter(k => allowedMap.has(k))
      .map(k => allowedMap.get(k))
  )].slice(0, 8);

  const prompt = `
Create a neutral, editable Google review writing template in ${language}.

Business: ${business.name || business.business_name}
Category: ${business.category || business.business_category || "Business"}
Customer selected rating: ${rating}/5

Optional topics selected by customer:
${keywords.length ? keywords.join(", ") : "No topics selected"}

STRICT RULES:
- Do not invent any customer experience.
- Do not claim the customer visited, purchased or received any service.
- Do not invent staff names, food quality, service quality or other facts.
- Do not write a completed fake first-person testimonial.
- Create a short editable template with clear placeholders.
- Keep the rating neutral; do not encourage positive or negative reviews.
- Include selected topics only as optional editable placeholders.
- The customer must fill in their own genuine experience.
- Return only the template in ${language}.
`;

  return await generateGeminiText(env, prompt);
}

// ============================================
// PROFESSIONAL GOOGLE REVIEW QR LANDING PAGE
// ============================================

function publicLanding(business, googleLink, token, keywords = []) {
  const safeName = escapeHtml(business);
  let safeLink = "";

  try {
    const parsed = new URL(String(googleLink || ""));
    if (parsed.protocol === "https:") {
      safeLink = parsed.href;
    }
  } catch {}

  const keywordHTML = keywords.length
    ? keywords.map(k => `
      <label class="keyword">
        <input type="checkbox" class="keywordCheck"
          value="${escapeHtml(k.keyword)}">
        <span>${escapeHtml(k.keyword)}</span>
      </label>
    `).join("")
    : `<p class="muted">No topics configured by business.</p>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#ffffff">
<title>Google Review | ${safeName}</title>

<style>
*{box-sizing:border-box}

body{
  margin:0;
  font-family:Arial,Helvetica,sans-serif;
  background:#f5f8ff;
  color:#172554;
}

.wrap{
  max-width:520px;
  margin:auto;
  padding:18px 14px 30px;
}

.top{
  display:flex;
  align-items:center;
  justify-content:space-between;
  padding:8px 4px 20px;
  gap:10px;
}

.brand{
  font-size:23px;
  font-weight:800;
  letter-spacing:-.7px;
  color:#1769e0;
}

.brand small{
  display:block;
  font-size:10px;
  color:#667085;
  font-weight:500;
  letter-spacing:1.5px;
  margin-top:3px;
}

.google-title{
  font-size:14px;
  font-weight:700;
  color:#475467;
  white-space:nowrap;
}

.google-title span:nth-child(1){color:#4285F4}
.google-title span:nth-child(2){color:#EA4335}
.google-title span:nth-child(3){color:#FBBC05}
.google-title span:nth-child(4){color:#4285F4}
.google-title span:nth-child(5){color:#34A853}
.google-title span:nth-child(6){color:#EA4335}

.card{
  background:#fff;
  border:1px solid #e6ecf5;
  border-radius:24px;
  padding:23px 19px;
  box-shadow:0 12px 35px rgba(31,72,140,.07);
}

.business{
  text-align:center;
  padding:10px 0 22px;
}

.business-icon{
  width:62px;
  height:62px;
  border-radius:20px;
  margin:0 auto 13px;
  display:flex;
  align-items:center;
  justify-content:center;
  background:linear-gradient(135deg,#e7f0ff,#f0f6ff);
  color:#1769e0;
  font-size:30px;
  font-weight:bold;
}

.business h1{
  font-size:25px;
  margin:0 0 8px;
  line-height:1.25;
  overflow-wrap:anywhere;
}

.business p{
  margin:0;
  color:#667085;
  font-size:13px;
}

.divider{
  height:1px;
  background:#edf0f5;
  margin:5px 0 22px;
}

.heading{
  font-size:23px;
  font-weight:800;
  text-align:center;
  margin:0 0 9px;
  letter-spacing:-.6px;
}

.heading span{color:#1769e0}

.subheading{
  text-align:center;
  color:#667085;
  font-size:14px;
  line-height:1.6;
  margin:0 0 24px;
}

.section-label{
  font-size:14px;
  font-weight:700;
  margin:20px 0 11px;
  display:block;
}

.stars{
  display:flex;
  justify-content:center;
  gap:9px;
}

.star{
  width:49px;
  height:49px;
  border:1px solid #dfe5ef;
  background:#fff;
  border-radius:14px;
  color:#cbd2df;
  font-size:29px;
  cursor:pointer;
  transition:.2s;
}

.star.active{
  color:#fbbc04;
  border-color:#fbbc04;
  background:#fff9e6;
  transform:translateY(-2px);
}

.rating-note{
  text-align:center;
  color:#667085;
  font-size:12px;
  margin-top:10px;
}

.keywordList{
  display:grid;
  grid-template-columns:1fr 1fr;
  gap:9px;
}

.keyword{
  display:flex;
  align-items:center;
  gap:8px;
  min-height:49px;
  padding:10px;
  border:1px solid #dfe7f3;
  border-radius:13px;
  background:#fff;
  cursor:pointer;
  font-size:12px;
  font-weight:600;
  color:#344054;
  transition:.2s;
  margin:0;
}

.keyword:has(input:checked){
  border-color:#4285f4;
  background:#edf4ff;
  color:#1558bd;
}

.keyword input{
  width:17px;
  height:17px;
  accent-color:#1769e0;
  flex-shrink:0;
}

select,textarea{
  width:100%;
  border:1px solid #dfe5ef;
  border-radius:13px;
  padding:14px;
  font:inherit;
  font-size:14px;
  outline:none;
  background:#fff;
  color:#172554;
}

select:focus,textarea:focus{
  border-color:#4285f4;
  box-shadow:0 0 0 3px #4285f41c;
}

.btn{
  width:100%;
  min-height:52px;
  border:0;
  border-radius:14px;
  padding:14px;
  font-size:15px;
  font-weight:700;
  cursor:pointer;
  margin-top:15px;
  transition:.2s;
}

.btn:disabled{
  opacity:.6;
  cursor:not-allowed;
}

.primary{
  color:white;
  background:linear-gradient(100deg,#4285f4,#1769e0);
  box-shadow:0 7px 18px #4285f43d;
}

.secondary{
  color:#1769e0;
  background:#edf4ff;
  border:1px solid #d6e5ff;
}

.google-btn{
  display:flex;
  align-items:center;
  justify-content:center;
  gap:10px;
  text-decoration:none;
  background:#fff;
  color:#1769e0;
  border:1px solid #cbdcf8;
  border-radius:14px;
  padding:16px;
  margin-top:12px;
  font-size:14px;
  font-weight:700;
  box-shadow:0 5px 15px #1d4ed80d;
}

.google-icon{
  font-size:23px;
  font-weight:800;
  color:#4285F4;
}

#message{
  font-size:13px;
  line-height:1.6;
  color:#667085;
  text-align:center;
  margin:13px 0 0;
}

#result{
  display:none;
  margin-top:23px;
  padding-top:18px;
  border-top:1px solid #edf0f5;
}

#reviewText{
  min-height:155px;
  line-height:1.7;
  resize:vertical;
}

.honesty{
  background:#f0f6ff;
  border:1px solid #dceaff;
  border-radius:13px;
  padding:13px;
  color:#475467;
  font-size:12px;
  line-height:1.6;
  margin-top:17px;
}

.footer{
  text-align:center;
  color:#98a2b3;
  font-size:11px;
  margin-top:21px;
}

@media(max-width:360px){
  .keywordList{grid-template-columns:1fr}
  .business h1{font-size:22px}
  .star{width:44px;height:46px}
  .card{padding:19px 14px}
}
</style>
</head>

<body>
<div class="wrap">

  <header class="top">
    <div class="brand">
      Revora AI
      <small>SMART REVIEW EXPERIENCE</small>
    </div>

    <div class="google-title">
      <span>G</span><span>o</span><span>o</span><span>g</span><span>l</span><span>e</span>
      Review
    </div>
  </header>

  <main class="card">

    <section class="business">
      <div class="business-icon">★</div>
      <h1>${safeName}</h1>
      <p>Your feedback helps this business improve.</p>
    </section>

    <div class="divider"></div>

    <h2 class="heading">
      Share Your <span>Experience</span>
    </h2>

    <p class="subheading">
      Your honest feedback matters. Share your genuine experience with us.
    </p>

    <label class="section-label">1. Select Your Rating</label>

    <div class="stars">
      ${[1,2,3,4,5].map(n => `
        <button class="star" type="button"
          data-rating="${n}" aria-label="${n} star">★</button>
      `).join("")}
    </div>

    <div class="rating-note" id="ratingNote">
      Tap to select your rating
    </div>

    <label class="section-label">
      2. Select Topics (Optional)
    </label>

    <div class="keywordList">
      ${keywordHTML}
    </div>

    <label class="section-label">3. Choose Your Language</label>

    <select id="language">
      <option value="Marathi">मराठी (Marathi)</option>
      <option value="Hindi">हिंदी (Hindi)</option>
      <option value="English">English</option>
    </select>

    <button class="btn primary" id="generate">
      ✨ Generate AI Review
    </button>

    <p id="message">
      Select your rating to get started.
    </p>

    <div id="result">

      <label class="section-label">
        Your Review Template
      </label>

      <textarea id="reviewText"
        placeholder="Your AI review template will appear here..."></textarea>

      <div class="honesty">
        Please edit this template using only your real experience.
        Remove any statement that does not apply to you.
      </div>

      <button class="btn secondary" id="copy">
        Copy Review
      </button>

      ${safeLink
        ? `<a class="google-btn"
             href="${escapeHtml(safeLink)}"
             target="_blank" rel="noopener">
             <span class="google-icon">G</span>
             Continue to Google Review →
           </a>`
        : `<p class="muted">Google Review link is not configured.</p>`
      }

    </div>

  </main>

  <footer class="footer">
    Thank you for sharing your feedback.
    <br><br>
    Powered by Revora AI
  </footer>

</div>

<script>
const token = ${JSON.stringify(token)};
let rating = 0;

const stars = document.querySelectorAll(".star");
const message = document.getElementById("message");
const generateButton = document.getElementById("generate");

stars.forEach(button => {
  button.addEventListener("click", () => {
    rating = Number(button.dataset.rating);

    stars.forEach(star => {
      star.classList.toggle(
        "active",
        Number(star.dataset.rating) <= rating
      );
    });

    document.getElementById("ratingNote").textContent =
      rating + " out of 5 stars selected";

    message.textContent = "";
  });
});

generateButton.addEventListener("click", async () => {
  const keywords = [
    ...document.querySelectorAll(".keywordCheck:checked")
  ].map(el => el.value);

  const language = document.getElementById("language").value;

  if (!rating) {
    message.textContent = "Please select your rating first.";
    return;
  }

  generateButton.disabled = true;
  generateButton.textContent = "Generating Your Review...";
  message.textContent = "Please wait while AI prepares your template.";

  try {
    const response = await fetch(
      "/r/" + encodeURIComponent(token) + "/generate",
      {
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({rating,keywords,language})
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Review generation failed.");
    }

    document.getElementById("reviewText").value = data.review;
    document.getElementById("result").style.display = "block";

    message.textContent =
      "Template generated. Please edit it to reflect your genuine experience.";

    document.getElementById("result").scrollIntoView({
      behavior:"smooth",
      block:"start"
    });

  } catch (error) {
    message.textContent = error.message || "Something went wrong.";
  } finally {
    generateButton.disabled = false;
    generateButton.textContent = "✨ Generate AI Review";
  }
});

document.getElementById("copy").addEventListener("click", async () => {
  const reviewText = document.getElementById("reviewText");
  const copyButton = document.getElementById("copy");

  try {
    await navigator.clipboard.writeText(reviewText.value);
    copyButton.textContent = "Copied!";
  } catch {
    reviewText.select();
    const copied = document.execCommand("copy");
    copyButton.textContent = copied
      ? "Copied!"
      : "Please copy manually.";
  }
});
</script>

</body>
</html>`;
}

// ============================================
// MAIN WORKER
// ============================================

export default {

  async fetch(req, env) {

    if (req.method === "OPTIONS") {
      return new Response(null, {
        headers: CORS
      });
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

      // ========================================
      // HEALTH
      // ========================================

      if (path === "/api/health") {
        return json({
          ok: true,
          app: "Revora AI",
          time: now()
        });
      }

      // ========================================
      // PUBLIC QR AI REVIEW GENERATE
      // ========================================

      if (
        /^\/r\/[^/]+\/generate$/.test(path) &&
        req.method === "POST"
      ) {

        const token = path.split("/")[2];

        const record = await env.DB.prepare(`
          SELECT
            d.business_id,
            d.token,
            b.name,
            b.business_name,
            b.category,
            b.business_category,
            b.agency_id
          FROM qr_code_details d
          JOIN businesses b ON b.id=d.business_id
          WHERE d.token=? AND d.status='active'
          LIMIT 1
        `).bind(token).first();

        if (!record) {
          return json({
            error: "QR link not found or inactive."
          }, 404);
        }

        const input = await body(req);
        const rating = Number(input.rating);

        if (
          !Number.isInteger(rating) ||
          rating < 1 ||
          rating > 5
        ) {
          return json({
            error: "Please select a valid rating."
          }, 400);
        }

        const language = [
          "Marathi",
          "Hindi",
          "English"
        ].includes(input.language)
          ? input.language
          : "Marathi";

        const keywordResult = await env.DB.prepare(`
          SELECT keyword
          FROM business_keywords
          WHERE business_id=? AND agency_id=?
          ORDER BY keyword COLLATE NOCASE
        `).bind(
          record.business_id,
          record.agency_id
        ).all();

        const review = await generatePublicReview(
          env,
          record,
          {
            rating,
            language,
            keywords: input.keywords
          },
          keywordResult.results || []
        );

        try {
          await insertRow(env.DB, "ai_usage", {
            id: uid(),
            agency_id: record.agency_id,
            business_id: record.business_id,
            request_count: 1,
            created_at: now()
          });
        } catch {}

        return json({
          ok: true,
          review,
          message: "Template generated. Please verify it reflects your genuine experience."
        });
      }

      // ========================================
      // PUBLIC QR PAGE
      // ========================================

      if (
        path.startsWith("/r/") &&
        req.method === "GET"
      ) {

        const token = path.split("/")[2];

        const record = await env.DB.prepare(`
          SELECT
            d.id AS detail_id,
            d.qr_id,
            d.business_id,
            d.token,
            b.name,
            b.business_name,
            b.category,
            b.business_category,
            b.google_review_link,
            b.agency_id
          FROM qr_code_details d
          JOIN businesses b ON b.id=d.business_id
          WHERE d.token=? AND d.status='active'
          LIMIT 1
        `).bind(token).first();

        if (!record) {
          return new Response(
            "QR link not found or inactive.",
            {
              status: 404,
              headers: {
                "Content-Type": "text/plain; charset=utf-8"
              }
            }
          );
        }

        await env.DB.prepare(`
          UPDATE qr_code_details
          SET scan_count=COALESCE(scan_count,0)+1
          WHERE id=?
        `).bind(record.detail_id).run();

        try {
          await insertRow(env.DB, "qr_scans", {
            id: uid(),
            qr_id: record.qr_id,
            business_id: record.business_id,
            scanned_at: now()
          });
        } catch {}

        const keywordResult = await env.DB.prepare(`
          SELECT id,keyword
          FROM business_keywords
          WHERE business_id=? AND agency_id=?
          ORDER BY keyword COLLATE NOCASE
        `).bind(
          record.business_id,
          record.agency_id
        ).all();

        return new Response(
          publicLanding(
            record.name || record.business_name,
            record.google_review_link,
            token,
            keywordResult.results || []
          ),
          {
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Cache-Control": "no-store"
            }
          }
        );
      }

      // ========================================
      // SUPER ADMIN BOOTSTRAP
      // ========================================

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
          !b.name ||
          !b.email ||
          !b.password ||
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

      // ========================================
      // LOGIN
      // ========================================

      if (
        path === "/api/auth/login" &&
        req.method === "POST"
      ) {

        const b = await body(req);

        const email = String(b.email || "")
          .trim()
          .toLowerCase();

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

      // ========================================
      // AUTHENTICATED SESSION
      // ========================================

      const session = await getSession(req, env);

      if (path.startsWith("/api/") && !session) {
        return json({
          error: "Please login first."
        }, 401);
      }

      const isSuper = session?.role === "super_admin";
      const agencyId = session?.agency_id;

      // ========================================
      // BUSINESS KEYWORDS GET / ADD / EDIT / DELETE
      // ========================================

      if (
        path === "/api/business-keywords" &&
        req.method === "GET"
      ) {

        const businessId = Number(
          url.searchParams.get("business_id")
        );

        if (!Number.isSafeInteger(businessId)) {
          return json({
            error: "Invalid business ID."
          }, 400);
        }

        const business = isSuper
          ? await env.DB.prepare(
              "SELECT id,agency_id FROM businesses WHERE id=?"
            ).bind(businessId).first()
          : await env.DB.prepare(
              "SELECT id,agency_id FROM businesses WHERE id=? AND agency_id=?"
            ).bind(businessId, agencyId).first();

        if (!business) {
          return json({
            error: "Business not found."
          }, 404);
        }

        const result = await env.DB.prepare(`
          SELECT id,business_id,keyword,created_at
          FROM business_keywords
          WHERE business_id=? AND agency_id=?
          ORDER BY keyword COLLATE NOCASE
        `).bind(
          businessId,
          business.agency_id
        ).all();

        return json({
          keywords: result.results || []
        });
      }

      if (
        path === "/api/business-keywords" &&
        req.method === "POST"
      ) {

        const b = await body(req);
        const businessId = Number(b.business_id);
        const keyword = String(b.keyword || "").trim();

        if (
          !Number.isSafeInteger(businessId) ||
          !keyword ||
          keyword.length > 80
        ) {
          return json({
            error: "Valid business and keyword (maximum 80 characters) are required."
          }, 400);
        }

        const business = isSuper
          ? await env.DB.prepare(
              "SELECT id,agency_id FROM businesses WHERE id=?"
            ).bind(businessId).first()
          : await env.DB.prepare(
              "SELECT id,agency_id FROM businesses WHERE id=? AND agency_id=?"
            ).bind(businessId, agencyId).first();

        if (!business) {
          return json({
            error: "Business not found."
          }, 404);
        }

        try {
          const id = uid();

          await env.DB.prepare(`
            INSERT INTO business_keywords
              (id,agency_id,business_id,keyword,created_at)
            VALUES (?,?,?,?,?)
          `).bind(
            id,
            business.agency_id,
            businessId,
            keyword,
            now()
          ).run();

          return json({
            ok: true,
            id,
            keyword,
            message: "Keyword saved successfully."
          });

        } catch (e) {
          if (String(e.message).includes("UNIQUE")) {
            return json({
              error: "Keyword already exists for this business."
            }, 409);
          }

          throw e;
        }
      }

      if (
        path === "/api/business-keywords" &&
        req.method === "PUT"
      ) {

        const b = await body(req);
        const id = String(b.id || "");
        const keyword = String(b.keyword || "").trim();

        if (
          !id ||
          !keyword ||
          keyword.length > 80
        ) {
          return json({
            error: "Keyword ID and valid keyword are required."
          }, 400);
        }

        const existing = await env.DB.prepare(`
          SELECT k.id,b.agency_id
          FROM business_keywords k
          JOIN businesses b ON b.id=k.business_id
          WHERE k.id=?
        `).bind(id).first();

        if (!existing) {
          return json({
            error: "Keyword not found."
          }, 404);
        }

        if (!isSuper && existing.agency_id !== agencyId) {
          return json({
            error: "Access denied."
          }, 403);
        }

        try {
          await env.DB.prepare(
            "UPDATE business_keywords SET keyword=? WHERE id=?"
          ).bind(keyword, id).run();

          return json({
            ok: true,
            message: "Keyword updated successfully."
          });

        } catch (e) {
          if (String(e.message).includes("UNIQUE")) {
            return json({
              error: "Keyword already exists for this business."
            }, 409);
          }

          throw e;
        }
      }

      if (
        path === "/api/business-keywords" &&
        req.method === "DELETE"
      ) {

        const id = String(
          url.searchParams.get("id") || ""
        );

        if (!id) {
          return json({
            error: "Keyword ID is required."
          }, 400);
        }

        const existing = await env.DB.prepare(`
          SELECT k.id,b.agency_id
          FROM business_keywords k
          JOIN businesses b ON b.id=k.business_id
          WHERE k.id=?
        `).bind(id).first();

        if (!existing) {
          return json({
            error: "Keyword not found."
          }, 404);
        }

        if (!isSuper && existing.agency_id !== agencyId) {
          return json({
            error: "Access denied."
          }, 403);
        }

        await env.DB.prepare(
          "DELETE FROM business_keywords WHERE id=?"
        ).bind(id).run();

        return json({
          ok: true,
          message: "Keyword deleted successfully."
        });
      }

      // ========================================
      // AUTH ME
      // ========================================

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

      // ========================================
      // LOGOUT
      // ========================================

      if (
        path === "/api/auth/logout" &&
        req.method === "POST"
      ) {

        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash=?"
        ).bind(await sha256(session.token)).run();

        return json({ ok: true });
      }

      // ========================================
      // DASHBOARD
      // ========================================

      if (
        path === "/api/dashboard" &&
        req.method === "GET"
      ) {

        const count = async table => {

          const allowed = [
            "businesses",
            "review_drafts",
            "qr_codes",
            "agencies"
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

        const [
          businesses,
          reviews,
          qr,
          ai,
          agencies
        ] = await Promise.all([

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

          isSuper
            ? count("agencies")
            : Promise.resolve(0)

        ]);

        return json({
          businesses,
          reviews,
          qr_codes: qr,
          ai_uses: ai,
          agencies
        });
      }

      // ========================================
      // AGENCIES GET
      // ========================================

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

      // ========================================
      // AGENCIES CREATE
      // ========================================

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
          !b.name ||
          !b.email ||
          !b.admin_name ||
          !b.password ||
          String(b.password).length < 8
        ) {
          return json({
            error: "Agency name, admin name, email and password (8+ chars) are required."
          }, 400);
        }

        const id = uid();

        const email = String(b.email)
          .trim()
          .toLowerCase();

        const passwordHash = await makePasswordHash(b.password);

        await env.DB.batch([

          env.DB.prepare(`
            INSERT INTO agencies
              (id,name,email,status,plan,created_at)
            VALUES (?, ?, ?, 'active', 'free', ?)
          `).bind(
            id,
            String(b.name).trim(),
            email,
            now()
          ),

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

      // ========================================
      // BUSINESSES GET
      // ========================================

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
      // BUSINESS SAVE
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

      // ========================================
      // QR CREATE
      // ========================================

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

        const landingUrl =
          `${url.origin}/r/${token}`;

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

      // ========================================
      // REVIEWS GET
      // ========================================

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

      // ========================================
      // USERS GET
      // ========================================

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

      // ========================================
      // PLANS GET
      // ========================================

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

      // ========================================
      // PLANS CREATE
      // ========================================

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

      // ========================================
      // SUBSCRIPTIONS GET
      // ========================================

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

      // ========================================
      // SUBSCRIPTIONS CREATE
      // ========================================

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

      // ========================================
      // AI USAGE GET
      // ========================================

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

      // ========================================
      // SETTINGS GET
      // ========================================

      if (
        path === "/api/settings" &&
        req.method === "GET"
      ) {

        if (!agencyId) {
          return json({
            settings: {}
          });
        }

        const settings = await env.DB.prepare(
          "SELECT * FROM agency_settings WHERE agency_id=?"
        ).bind(agencyId).first();

        return json({
          settings: settings || {}
        });
      }

      // ========================================
      // SETTINGS SAVE
      // ========================================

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

        return json({
          ok: true
        });
      }

      // ========================================
      // UNKNOWN ROUTE
      // ========================================

      return json({
        error: "API route not found.",
        path
      }, 404);

    
