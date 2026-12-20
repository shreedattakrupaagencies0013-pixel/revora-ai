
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
    "agencies", "users", "businesses", "sessions",
    "super_admins", "activity_logs", "qr_codes",
    "qr_code_details", "qr_scans", "review_drafts",
    "ai_usage", "plans", "subscriptions",
    "agency_settings", "business_keywords"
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
    user_id: data.user_id == null ? null : String(data.user_id),
    super_admin_id: data.super_admin_id || null,
    agency_id: data.agency_id || null,
    role: data.role,
    expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
    created_at: now()
  });

  return token;
}

async function logActivity(env, agencyId, userId, action, details = "") {
  try {
    const numericUserId = userId == null ? null : Number(userId);

    await insertRow(env.DB, "activity_logs", {
      id: uid(),
      agency_id: agencyId,
      user_id: Number.isSafeInteger(numericUserId) ? numericUserId : null,
      action,
      details,
      created_at: now()
    });
  } catch {}
}

// ============================================
// GEMINI AI HELPER - RETRY + FALLBACK
// ============================================

async function generateGeminiText(env, prompt) {
  if (!env.GEMINI_API_KEY) {
    throw new Error(
      "GEMINI_API_KEY secret is missing in Cloudflare."
    );
  }

  const models = [
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash"
  ];

  let lastError = "AI service is temporarily unavailable.";

  for (const model of models) {
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const response = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "x-goog-api-key": env.GEMINI_API_KEY
            },
            body: JSON.stringify({
              contents: [
                {
                  role: "user",
                  parts: [{ text: prompt }]
                }
              ],
              generationConfig: {
                maxOutputTokens: 700
              }
            }),
            signal: AbortSignal.timeout(15000)
          }
        );

        const raw = await response.text();

        let data = {};
        try {
          data = JSON.parse(raw);
        } catch {
          data = {};
        }

        if (!response.ok) {
          const apiMessage =
            data.error?.message ||
            `Gemini API error (${response.status})`;

          lastError = apiMessage;

          if (response.status === 429) {
            throw new Error(
              "Gemini API quota or rate limit reached. Please try again later."
            );
          }

          if (response.status === 400 || response.status === 403) {
            throw new Error(
              "Gemini API request or API key error: " + apiMessage
            );
          }

          if (
            [500, 502, 503, 504].includes(response.status) &&
            attempt === 1
          ) {
            await new Promise(resolve => setTimeout(resolve, 700));
            continue;
          }

          if ([404, 500, 502, 503, 504].includes(response.status)) {
            break;
          }

          throw new Error(apiMessage);
        }

        const output = (data.candidates || [])
          .flatMap(candidate => candidate.content?.parts || [])
          .map(part => part.text || "")
          .join("\n")
          .trim();

        if (output) return output;

        lastError = data.promptFeedback?.blockReason
          ? "Gemini blocked this request: " + data.promptFeedback.blockReason
          : "Gemini returned an empty response.";

        break;

      } catch (error) {
        lastError =
          error?.name === "TimeoutError" ||
          error?.name === "AbortError"
            ? "Gemini request timed out."
            : error?.message || "Gemini connection failed.";

        if (
          String(lastError).includes("quota") ||
          String(lastError).includes("API key") ||
          String(lastError).includes("request or API key")
        ) {
          throw new Error(lastError);
        }

        if (attempt === 1) {
          await new Promise(resolve => setTimeout(resolve, 500));
          continue;
        }

        break;
      }
    }
  }

  throw new Error(
    "AI Review could not be generated. " + lastError
  );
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

  const allowedLanguages = ["Marathi", "Hindi", "English"];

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
body{margin:0;font-family:Arial,Helvetica,sans-serif;background:#f5f8ff;color:#172554}
.wrap{max-width:520px;margin:auto;padding:18px 14px 30px}
.top{display:flex;align-items:center;justify-content:space-between;padding:8px 4px 20px;gap:10px}
.brand{font-size:23px;font-weight:800;letter-spacing:-.7px;color:#1769e0}
.brand small{display:block;font-size:10px;color:#667085;font-weight:500;letter-spacing:1.5px;margin-top:3px}
.google-title{font-size:14px;font-weight:700;color:#475467;white-space:nowrap}
.google-title span:nth-child(1){color:#4285F4}
.google-title span:nth-child(2){color:#EA4335}
.google-title span:nth-child(3){color:#FBBC05}
.google-title span:nth-child(4){color:#4285F4}
.google-title span:nth-child(5){color:#34A853}
.google-title span:nth-child(6){color:#EA4335}
.card{background:#fff;border:1px solid #e6ecf5;border-radius:24px;padding:23px 19px;box-shadow:0 12px 35px rgba(31,72,140,.07)}
.business{text-align:center;padding:10px 0 22px}
.business-icon{width:62px;height:62px;border-radius:20px;margin:0 auto 13px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#e7f0ff,#f0f6ff);color:#1769e0;font-size:30px;font-weight:bold}
.business h1{font-size:25px;margin:0 0 8px;line-height:1.25;overflow-wrap:anywhere}
.business p{margin:0;color:#667085;font-size:13px}
.divider{height:1px;background:#edf0f5;margin:5px 0 22px}
.heading{font-size:23px;font-weight:800;text-align:center;margin:0 0 9px;letter-spacing:-.6px}
.heading span{color:#1769e0}
.subheading{text-align:center;color:#667085;font-size:14px;line-height:1.6;margin:0 0 24px}
.section-label{font-size:14px;font-weight:700;margin:20px 0 11px;display:block}
.stars{display:flex;justify-content:center;gap:9px}
.star{width:49px;height:49px;border:1px solid #dfe5ef;background:#fff;border-radius:14px;color:#cbd2df;font-size:29px;cursor:pointer;transition:.2s}
.star.active{color:#fbbc04;border-color:#fbbc04;background:#fff9e6;transform:translateY(-2px)}
.rating-note{text-align:center;color:#667085;font-size:12px;margin-top:10px}
.keywordList{display:grid;grid-template-columns:1fr 1fr;gap:9px}
.keyword{display:flex;align-items:center;gap:8px;min-height:49px;padding:10px;border:1px solid #dfe7f3;border-radius:13px;background:#fff;cursor:pointer;font-size:12px;font-weight:600;color:#344054;transition:.2s;margin:0}
.keyword:has(input:checked){border-color:#4285f4;background:#edf4ff;color:#1558bd}
.keyword input{width:17px;height:17px;accent-color:#1769e0;flex-shrink:0}
select,textarea{width:100%;border:1px solid #dfe5ef;border-radius:13px;padding:14px;font:inherit;font-size:14px;outline:none;background:#fff;color:#172554}
select:focus,textarea:focus{border-color:#4285f4;box-shadow:0 0 0 3px #4285f41c}
.btn{width:100%;min-height:52px;border:0;border-radius:14px;padding:14px;font-size:15px;font-weight:700;cursor:pointer;margin-top:15px;transition:.2s}
.btn:disabled{opacity:.6;cursor:not-allowed}
.primary{color:white;background:linear-gradient(100deg,#4285f4,#1769e0);box-shadow:0 7px 18px #4285f43d}
.secondary{color:#1769e0;background:#edf4ff;border:1px solid #d6e5ff}
.google-btn{display:flex;align-items:center;justify-content:center;gap:10px;text-decoration:none;background:#fff;color:#1769e0;border:1px solid #cbdcf8;border-radius:14px;padding:16px;margin-top:12px;font-size:14px;font-weight:700;box-shadow:0 5px 15px #1d4ed80d}
.google-icon{font-size:23px;font-weight:800;color:#4285F4}
#message{font-size:13px;line-height:1.6;color:#667085;text-align:center;margin:13px 0 0;overflow-wrap:anywhere}
#result{display:none;margin-top:23px;padding-top:18px;border-top:1px solid #edf0f5}
#reviewText{min-height:155px;line-height:1.7;resize:vertical}
.honesty{background:#f0f6ff;border:1px solid #dceaff;border-radius:13px;padding:13px;color:#475467;font-size:12px;line-height:1.6;margin-top:17px}
.footer{text-align:center;color:#98a2b3;font-size:11px;margin-top:21px}
@media(max-width:360px){.keywordList{grid-template-columns:1fr}.business h1{font-size:22px}.star{width:44px;height:46px}.card{padding:19px 14px}}
</style>
</head>

<body>
<div class="wrap">
<header class="top">
  <div class="brand">Revora AI<small>SMART REVIEW EXPERIENCE</small></div>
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
  <h2 class="heading">Share Your <span>Experience</span></h2>
  <p class="subheading">Your honest feedback matters. Share your genuine experience with us.</p>

  <label class="section-label">1. Select Your Rating</label>
  <div class="stars">
    ${[1,2,3,4,5].map(n => `
      <button class="star" type="button"
        data-rating="${n}" aria-label="${n} star">★</button>
    `).join("")}
  </div>

  <div class="rating-note" id="ratingNote">Tap to select your rating</div>

  <label class="section-label">2. Select Topics (Optional)</label>
  <div class="keywordList">${keywordHTML}</div>

  <label class="section-label">3. Choose Your Language</label>
  <select id="language">
    <option value="Marathi">मराठी (Marathi)</option>
    <option value="Hindi">हिंदी (Hindi)</option>
    <option value="English">English</option>
  </select>

  <button class="btn primary" id="generate">✨ Generate AI Review</button>
  <p id="message">Select your rating to get started.</p>

  <div id="result">
    <label class="section-label">Your Review Template</label>
    <textarea id="reviewText" placeholder="Your AI review template will appear here..."></textarea>
    <div class="honesty">
      Please edit this template using only your real experience.
      Remove any statement that does not apply to you.
    </div>
    <button class="btn secondary" id="copy">Copy Review</button>

    ${safeLink
      ? `<a class="google-btn" href="${escapeHtml(safeLink)}" target="_blank" rel="noopener">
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

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 45000);

  try {
    const response = await fetch(
      "/r/" + encodeURIComponent(token) + "/generate",
      {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({rating, keywords, language}),
        signal: controller.signal
      }
    );

    let data = {};
    try {
      data = await response.json();
    } catch {
      throw new Error("Server returned an invalid response. Please try again.");
    }

    if (!response.ok) {
      throw new Error(data.error || "Review generation failed.");
    }

    if (!data.review) {
      throw new Error("AI did not return a review template. Please try again.");
    }

    document.getElementById("reviewText").value = data.review;
    document.getElementById("result").style.display = "block";

    message.textContent =
      "Template generated. Please edit it to reflect your genuine experience.";

    document.getElementById("result").scrollIntoView({
      behavior: "smooth",
      block: "start"
    });

  } catch (error) {
    message.textContent = error.name === "AbortError"
      ? "Request timed out. Please try again."
      : (error.message || "Something went wrong. Please try again.");

  } finally {
    clearTimeout(timeoutId);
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
    copyButton.textContent = copied ? "Copied!" : "Please copy manually.";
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
          return json({ error: "QR link not found or inactive." }, 404);
        }

        const input = await body(req);
        const rating = Number(input.rating);

        if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
          return json({ error: "Please select a valid rating." }, 400);
        }

        const language = ["Marathi", "Hindi", "English"].includes(input.language)
          ? input.language
          : "Marathi";

        const keywordResult = await env.DB.prepare(`
          SELECT keyword
          FROM business_keywords
          WHERE business_id=? AND agency_id=?
          ORDER BY keyword COLLATE NOCASE
        `).bind(record.business_id, record.agency_id).all();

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

      if (path.startsWith("/r/") && req.method === "GET") {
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
          return new Response("QR link not found or inactive.", {
            status: 404,
            headers: { "Content-Type": "text/plain; charset=utf-8" }
          });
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
        `).bind(record.business_id, record.agency_id).all();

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

      if (path === "/api/auth/bootstrap" && req.method === "POST") {
        const b = await body(req);

        if (!env.BOOTSTRAP_SECRET || b.secret !== env.BOOTSTRAP_SECRET) {
          return json({ error: "Invalid bootstrap secret." }, 401);
        }

        const count = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM super_admins"
        ).first();

        if (count.total > 0) {
          return json({ error: "Super Admin already exists." }, 409);
        }

        if (!b.name || !b.email || !b.password || String(b.password).length < 8) {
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

        return json({ ok: true, token, role: "super_admin" });
      }

      // ========================================
      // LOGIN
      // ========================================

      if (path === "/api/auth/login" && req.method === "POST") {
        const b = await body(req);
        const email = String(b.email || "").trim().toLowerCase();
        const password = String(b.password || "");

        const admin = await env.DB.prepare(
          "SELECT * FROM super_admins WHERE lower(email)=?"
        ).bind(email).first();

        if (admin && await checkPassword(password, admin.password_hash)) {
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

        if (user && await checkPassword(password, user.password_hash)) {
          const agency = await env.DB.prepare(
            "SELECT status FROM agencies WHERE id=?"
          ).bind(user.agency_id).first();

          if (!agency || agency.status !== "active") {
            return json({ error: "Agency is inactive." }, 403);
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

        return json({ error: "Invalid email or password." }, 401);
      }

      // ========================================
      // AUTHENTICATED SESSION
      // ========================================

      const session = await getSession(req, env);

      if (path.startsWith("/api/") && !session) {
        return json({ error: "Please login first." }, 401);
      }

      const isSuper = session?.role === "super_admin";
      const agencyId = session?.agency_id;

      // ========================================
      // BUSINESS KEYWORDS
      // ========================================

      if (path === "/api/business-keywords" && req.method === "GET") {
        const businessId = Number(url.searchParams.get("business_id"));

        if (!Number.isSafeInteger(businessId)) {
          return json({ error: "Invalid business ID." }, 400);
        }

        const business = isSuper
          ? await env.DB.prepare(
              "SELECT id,agency_id FROM businesses WHERE id=?"
            ).bind(businessId).first()
          : await env.DB.prepare(
              "SELECT id,agency_id FROM businesses WHERE id=? AND agency_id=?"
            ).bind(businessId, agencyId).first();

        if (!business) return json({ error: "Business not found." }, 404);

        const result = await env.DB.prepare(`
          SELECT id,business_id,keyword,created_at
          FROM business_keywords
          WHERE business_id=? AND agency_id=?
          ORDER BY keyword COLLATE NOCASE
        `).bind(businessId, business.agency_id).all();

        return json({ keywords: result.results || [] });
      }

      if (path === "/api/business-keywords" && req.method === "POST") {
        const b = await body(req);
        const businessId = Number(b.business_id);
        const keyword = String(b.keyword || "").trim();

        if (!Number.isSafeInteger(businessId) || !keyword || keyword.length > 80) {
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

        if (!business) return json({ error: "Business not found." }, 404);

        try {
          const id = uid();

          await env.DB.prepare(`
            INSERT INTO business_keywords
              (id,agency_id,business_id,keyword,created_at)
            VALUES (?,?,?,?,?)
          `).bind(id, business.agency_id, businessId, keyword, now()).run();

          return json({
            ok: true,
            id,
            keyword,
            message: "Keyword saved successfully."
          });

        } catch (e) {
          if (String(e.message).includes("UNIQUE")) {
            return json({ error: "Keyword already exists for this business." }, 409);
          }
          throw e;
        }
      }

      if (path === "/api/business-keywords" && req.method === "PUT") {
        const b = await body(req);
        const id = String(b.id || "");
        const keyword = String(b.keyword || "").trim();

        if (!id || !keyword || keyword.length > 80) {
          return json({ error: "Keyword ID and valid keyword are required." }, 400);
        }

        const existing = await env.DB.prepare(`
          SELECT k.id,b.agency_id
          FROM business_keywords k
          JOIN businesses b ON b.id=k.business_id
          WHERE k.id=?
        `).bind(id).first();

        if (!existing) return json({ error: "Keyword not found." }, 404);
        if (!isSuper && existing.agency_id !== agencyId) {
          return json({ error: "Access denied." }, 403);
        }

        try {
          await env.DB.prepare(
            "UPDATE business_keywords SET keyword=? WHERE id=?"
          ).bind(keyword, id).run();

          return json({ ok: true, message: "Keyword updated successfully." });

        } catch (e) {
          if (String(e.message).includes("UNIQUE")) {
            return json({ error: "Keyword already exists for this business." }, 409);
          }
          throw e;
        }
      }

      if (path === "/api/business-keywords" && req.method === "DELETE") {
        const id = String(url.searchParams.get("id") || "");

        if (!id) return json({ error: "Keyword ID is required." }, 400);

        const existing = await env.DB.prepare(`
          SELECT k.id,b.agency_id
          FROM business_keywords k
          JOIN businesses b ON b.id=k.business_id
          WHERE k.id=?
        `).bind(id).first();

        if (!existing) return json({ error: "Keyword not found." }, 404);
        if (!isSuper && existing.agency_id !== agencyId) {
          return json({ error: "Access denied." }, 403);
        }

        await env.DB.prepare(
          "DELETE FROM business_keywords WHERE id=?"
        ).bind(id).run();

        return json({ ok: true, message: "Keyword deleted successfully." });
      }

      // AUTH ME
      if (path === "/api/auth/me" && req.method === "GET") {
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
      if (path === "/api/auth/logout" && req.method === "POST") {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash=?"
        ).bind(await sha256(session.token)).run();

        return json({ ok: true });
      }

      // ========================================
      // DASHBOARD
      // ========================================

      if (path === "/api/dashboard" && req.method === "GET") {
        const count = async table => {
          const allowed = ["businesses", "review_drafts", "qr_codes", "agencies"];
          if (!allowed.includes(table)) throw new Error("Invalid count table");

          if (isSuper) {
            return (await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM ${table}`
            ).first()).n;
          }

          return (await env.DB.prepare(
            `SELECT COUNT(*) AS n FROM ${table} WHERE agency_id=?`
          ).bind(agencyId).first()).n;
        };

        const [businesses, reviews, qr, ai, agencies] = await Promise.all([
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
      if (path === "/api/agencies" && req.method === "GET") {
        if (!isSuper) return json({ error: "Super Admin only." }, 403);

        const result = await env.DB.prepare(
          "SELECT id,name,email,status,plan,created_at FROM agencies ORDER BY created_at DESC"
        ).all();

        return json({ agencies: result.results || [] });
      }

      // AGENCIES CREATE
      if (path === "/api/agencies" && req.method === "POST") {
        if (!isSuper) return json({ error: "Super Admin only." }, 403);

        const b = await body(req);

        if (!b.name || !b.email || !b.admin_name || !b.password ||
            String(b.password).length < 8) {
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

          env.DB.prepare(`
            INSERT INTO users
              (agency_id,name,email,password_hash,role,created_at)
            VALUES (?, ?, ?, ?, 'agency_admin', ?)
          `).bind(id, String(b.admin_name).trim(), email, passwordHash, now())
        ]);

        return json({ ok: true, agency_id: id });
      }

      // BUSINESSES GET
      if (path === "/api/businesses" && req.method === "GET") {
        const result = isSuper
          ? await env.DB.prepare(
              "SELECT * FROM businesses ORDER BY created_at DESC"
            ).all()
          : await env.DB.prepare(
              "SELECT * FROM businesses WHERE agency_id=? ORDER BY created_at DESC"
            ).bind(agencyId).all();

        return json({ businesses: result.results || [] });
      }

      // BUSINESS SAVE
      if (path === "/api/businesses" && req.method === "POST") {
        const b = await body(req);

        const businessName = String(
          b.business_name || b.businessName || b.name || ""
        ).trim();

        const businessCategory = String(
          b.business_category || b.businessCategory || b.category || ""
        ).trim();

        const address = String(b.address || "").trim();

        const googleReviewLink = String(
          b.google_review_link || b.googleReviewLink ||
          b.review_link || b.google_link || ""
        ).trim();

        const contact = String(
          b.contact || b.phone || b.contact_number || ""
        ).trim();

        const ownerAgency = isSuper
          ? String(b.agency_id || b.agencyId || "")
          : String(agencyId || "");

        if (!ownerAgency || !businessName || !googleReviewLink) {
          return json({
            error: "Agency, business name and Google Review Link are required."
          }, 400);
        }

        const agency = await env.DB.prepare(
          "SELECT id FROM agencies WHERE id=? AND status='active'"
        ).bind(ownerAgency).first();

        if (!agency) return json({ error: "Agency not found or inactive." }, 404);

        let ownerUserId;

        if (isSuper) {
          const agencyUser = await env.DB.prepare(
            "SELECT id FROM users WHERE agency_id=? ORDER BY id LIMIT 1"
          ).bind(ownerAgency).first();

          if (!agencyUser) return json({ error: "No user found for this agency." }, 400);
          ownerUserId = Number(agencyUser.id);
        } else {
          ownerUserId = Number(session.user_id);
        }

        if (!Number.isSafeInteger(ownerUserId)) {
          return json({ error: "Invalid user ID. Expected INTEGER." }, 400);
        }

        const saved = await insertRow(env.DB, "businesses", {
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
        });

        const businessId = saved.meta?.last_row_id;

        await logActivity(env, ownerAgency, ownerUserId, "business_created", businessName);

        return json({
          ok: true,
          business_id: businessId,
          message: "Business saved successfully."
        });
      }

      // QR GET
      if (path === "/api/qr" && req.method === "GET") {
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

        return json({ qr_codes: result.results || [] });
      }

      // QR CREATE
      if (path === "/api/qr" && req.method === "POST") {
        const b = await body(req);

        const ownerAgency = isSuper
          ? String(b.agency_id || "")
          : String(agencyId || "");

        const businessId = Number(b.business_id);

        if (!Number.isSafeInteger(businessId)) {
          return json({ error: "Invalid business ID." }, 400);
        }

        const business = await env.DB.prepare(
          "SELECT * FROM businesses WHERE id=? AND agency_id=?"
        ).bind(businessId, ownerAgency).first();

        if (!business) {
          return json({ error: "Business not found for this agency." }, 404);
        }

        const qrId = uid();
        const token = uid().replace(/-/g, "");
        const landingUrl = `${url.origin}/r/${token}`;

        await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO qr_codes
              (id,agency_id,business_id,created_at)
            VALUES (?, ?, ?, ?)
          `).bind(qrId, ownerAgency, business.id, now()),

          env.DB.prepare(`
            INSERT INTO qr_code_details(
              id,qr_id,business_id,token,landing_url,
              scan_count,status,created_at
            )
            VALUES (?, ?, ?, ?, ?, 0, 'active', ?)
          `).bind(uid(), qrId, business.id, token, landingUrl, now())
        ]);

        return json({
          ok: true,
          qr_id: qrId,
          landing_url: landingUrl,
          business_name: business.name || business.business_name
        });
      }

      // ========================================
      // AI KEYWORD GENERATION
      // ========================================

      if (path === "/api/ai/generate" && req.method === "POST") {
        const b = await body(req);

        const ownerAgency = isSuper
          ? String(b.agency_id || "")
          : String(agencyId || "");

        const businessId = Number(b.business_id);

        if (!Number.isSafeInteger(businessId)) {
          return json({ error: "Invalid business ID." }, 400);
        }

        const business = await env.DB.prepare(
          "SELECT * FROM businesses WHERE id=? AND agency_id=?"
        ).bind(businessId, ownerAgency).first();

        if (!business) return json({ error: "Business not found." }, 404);

        const keywords = Array.isArray(b.keywords)
          ? b.keywords.map(x => String(x).trim()).filter(Boolean).slice(0, 20)
          : String(b.keywords || "").split(",").map(x => x.trim()).filter(Boolean).slice(0, 20);

        if (!keywords.length) return json({ error: "Enter at least one keyword." }, 400);

        const rating = Math.min(5, Math.max(1, Number(b.rating || 5)));
        const language = String(b.language || "Marathi");

        const suggestions = await generateKeywordSuggestions(
          env,
          {
            ...business,
            name: business.name || business.business_name,
            category: business.category || business.business_category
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
      if (path === "/api/reviews" && req.method === "GET") {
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

        return json({ reviews: result.results || [] });
      }

      // USERS GET
      if (path === "/api/users" && req.method === "GET") {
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

        return json({ users: result.results || [] });
      }

      // PLANS GET
      if (path === "/api/plans" && req.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT * FROM plans ORDER BY price"
        ).all();

        return json({ plans: result.results || [] });
      }

      // PLANS CREATE
      if (path === "/api/plans" && req.method === "POST") {
        if (!isSuper) return json({ error: "Super Admin only." }, 403);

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

        return json({ ok: true, id });
      }

      // SUBSCRIPTIONS GET
      if (path === "/api/subscriptions" && req.method === "GET") {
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

        return json({ subscriptions: result.results || [] });
      }

      // SUBSCRIPTIONS CREATE
      if (path === "/api/subscriptions" && req.method === "POST") {
        if (!isSuper) return json({ error: "Super Admin only." }, 403);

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

        return json({ ok: true, id });
      }

      // AI USAGE GET
      if (path === "/api/ai-usage" && req.method === "GET") {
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

        return json({ usage: result.results || [] });
      }

      // SETTINGS GET
      if (path === "/api/settings" && req.method === "GET") {
        if (!agencyId) return json({ settings: {} });

        const settings = await env.DB.prepare(
          "SELECT * FROM agency_settings WHERE agency_id=?"
        ).bind(agencyId).first();

        return json({ settings: settings || {} });
      }

      // SETTINGS SAVE
      if (path === "/api/settings" && req.method === "POST") {
        if (!agencyId) return json({ error: "Agency not found." }, 400);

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
      // Keep detailed error in Cloudflare Worker Logs.
      console.error("REVORA WORKER ERROR:", error);

      return json({
        error: error?.message || "Internal server error."
      }, 500);
    }
  }
};

// ============================================
// PUBLIC QR LANDING PAGE
// ============================================

function publicLanding(business, token) {
  const businessName = escapeHtml(
    business.name || business.business_name || "Our Business"
  );

  const googleLink = escapeHtml(
    business.google_review_link || "#"
  );

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>REVORA AI - ${businessName}</title>
<style>
*{box-sizing:border-box}
body{
  margin:0;
  padding:20px;
  font-family:Arial,sans-serif;
  background:#f3f5fb;
  color:#20243a
}
.container{
  max-width:520px;
  margin:25px auto;
  background:white;
  padding:25px;
  border-radius:20px;
  box-shadow:0 8px 30px rgba(0,0,0,.08)
}
.brand{
  text-align:center;
  font-size:27px;
  font-weight:800;
  color:#5b43d6;
  letter-spacing:1px
}
.tagline{
  text-align:center;
  color:#777;
  font-size:13px;
  margin-top:5px
}
h2{text-align:center;margin-top:25px}
.business{
  text-align:center;
  font-weight:bold;
  font-size:20px;
  margin:15px 0
}
.label{
  display:block;
  margin:18px 0 8px;
  font-weight:bold
}
select,textarea{
  width:100%;
  padding:13px;
  border:1px solid #ddd;
  border-radius:10px;
  font-size:15px
}
.stars{
  display:flex;
  justify-content:center;
  gap:10px;
  margin:15px 0
}
.star{
  font-size:35px;
  color:#ccc;
  cursor:pointer
}
.star.active{color:#ffb400}
.keywords{
  display:flex;
  flex-wrap:wrap;
  gap:8px
}
.keyword{
  border:1px solid #ddd;
  padding:9px 12px;
  border-radius:20px;
  cursor:pointer;
  font-size:13px
}
.keyword.active{
  background:#5b43d6;
  color:white;
  border-color:#5b43d6
}
button{
  border:0;
  border-radius:10px;
  padding:13px;
  font-size:15px;
  font-weight:bold;
  cursor:pointer
}
.generate{
  width:100%;
  background:#5b43d6;
  color:white;
  margin-top:22px
}
.copy{
  background:#eef0ff;
  color:#5140bd;
  width:100%;
  margin-top:10px
}
.google{
  background:#16834a;
  color:white;
  width:100%;
  margin-top:12px
}
.card{
  border:1px solid #e4e4ee;
  border-radius:14px;
  padding:15px;
  margin-top:15px
}
.card h3{margin:0 0 10px}
.card textarea{min-height:110px;resize:vertical}
.notice{
  font-size:12px;
  color:#777;
  line-height:1.5;
  margin-top:18px;
  text-align:center
}
.status{
  text-align:center;
  margin-top:12px;
  font-size:13px;
  color:#555
}
.hidden{display:none}
</style>
</head>
<body>
<div class="container">

<div class="brand">REVORA AI</div>
<div class="tagline">Smart Review Assistant</div>

<h2>Share Your Experience</h2>
<div class="business">${businessName}</div>

<label class="label">Select Your Rating</label>
<div class="stars" id="stars">
  <span class="star" data-rating="1">★</span>
  <span class="star" data-rating="2">★</span>
  <span class="star" data-rating="3">★</span>
  <span class="star" data-rating="4">★</span>
  <span class="star" data-rating="5">★</span>
</div>

<label class="label">Select Language</label>
<select id="language">
  <option value="Marathi">मराठी</option>
  <option value="Hindi">हिंदी</option>
  <option value="English">English</option>
</select>

<label class="label">Choose Topics (Optional)</label>
<div class="keywords" id="keywords">
  ${(business.keywords || []).map(k =>
    `<span class="keyword" data-keyword="${escapeHtml(k.keyword)}">${escapeHtml(k.keyword)}</span>`
  ).join("")}
</div>

<button class="generate" id="generate">
Generate 3 AI Review Templates
</button>

<div class="status" id="status"></div>
<div id="results"></div>

<div class="notice">
REVORA AI helps you write your review.
Please edit the template and share only your genuine
personal experience. Your rating and review are your choice.
</div>

</div>

<script>
const TOKEN = ${JSON.stringify(token)};
const GOOGLE_LINK = ${JSON.stringify(
  business.google_review_link || ""
)};

let rating = 0;

document.querySelectorAll(".star").forEach(star => {
  star.addEventListener("click", () => {
    rating = Number(star.dataset.rating);

    document.querySelectorAll(".star").forEach(s => {
      s.classList.toggle(
        "active",
        Number(s.dataset.rating) <= rating
      );
    });
  });
});

document.querySelectorAll(".keyword").forEach(item => {
  item.addEventListener("click", () => {
    item.classList.toggle("active");
  });
});

const statusBox = document.getElementById("status");
const results = document.getElementById("results");
const generateButton = document.getElementById("generate");

generateButton.addEventListener("click", async () => {
  if (!rating) {
    statusBox.textContent = "Please select your rating.";
    return;
  }

  const keywords = Array.from(
    document.querySelectorAll(".keyword.active")
  ).map(item => item.dataset.keyword);

  generateButton.disabled = true;
  generateButton.textContent = "Generating...";
  statusBox.textContent = "REVORA AI is preparing your templates...";
  results.innerHTML = "";

  try {
    const response = await fetch(
      "/r/" + encodeURIComponent(TOKEN) + "/generate",
      {
        method: "POST",
        headers: {"Content-Type":"application/json"},
        body: JSON.stringify({
          rating,
          language: document.getElementById("language").value,
          keywords
        })
      }
    );

    const data = await response.json();

    if (!response.ok || !data.ok) {
      throw new Error(data.error || "Generation failed.");
    }

    if (!Array.isArray(data.reviews) || data.reviews.length !== 3) {
      throw new Error("Three templates were not returned.");
    }

    data.reviews.forEach((review, index) => {
      const card = document.createElement("div");
      card.className = "card";

      const heading = document.createElement("h3");
      heading.textContent = "Review Template " + (index + 1);

      const textarea = document.createElement("textarea");
      textarea.value = review;

      const copyButton = document.createElement("button");
      copyButton.className = "copy";
      copyButton.textContent = "Copy Review";

      copyButton.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(textarea.value);
          copyButton.textContent = "Copied!";
          setTimeout(() => {
            copyButton.textContent = "Copy Review";
          }, 1800);
        } catch {
          textarea.select();
          document.execCommand("copy");
          copyButton.textContent = "Copied!";
        }
      });

      const googleButton = document.createElement("button");
      googleButton.className = "google";
      googleButton.textContent = "Continue to Google Review";

      googleButton.addEventListener("click", () => {
        if (!GOOGLE_LINK) {
          statusBox.textContent = "Google review link is not available.";
          return;
        }

        window.open(GOOGLE_LINK, "_blank", "noopener");
      });

      card.appendChild(heading);
      card.appendChild(textarea);
      card.appendChild(copyButton);
      card.appendChild(googleButton);

      results.appendChild(card);
    });

    statusBox.textContent = "Three templates generated successfully.";

  } catch (error) {
    statusBox.textContent = error.message || "Something went wrong.";
  } finally {
    generateButton.disabled = false;
    generateButton.textContent = "Generate 3 AI Review Templates";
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
    try {
      if (req.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: CORS
        });
      }

      if (!env.DB) {
        return json({
          ok: false,
          error: "D1 database binding DB is missing."
        }, 500);
      }

      const url = new URL(req.url);
      let path = url.pathname.replace(/\/+$/, "") || "/";
      const method = req.method;

      // ======================================
      // HEALTH CHECK
      // ======================================

      if (path === "/api/health" && method === "GET") {
        return json({
          ok: true,
          app: "REVORA AI",
          status: "running",
          time: now()
        });
      }

      // ======================================
      // PUBLIC QR GENERATION
      // ======================================

      const publicGenerateMatch = path.match(
        /^\/r\/([^/]+)\/generate$/
      );

      if (publicGenerateMatch && method === "POST") {
        const token = decodeURIComponent(publicGenerateMatch[1]);
        const input = await body(req);

        const record = await env.DB.prepare(`
          SELECT
            q.id AS qr_id,
            q.token,
            q.status,
            q.business_id,
            b.user_id,
            b.agency_id,
            b.name,
            b.business_name,
            b.category,
            b.business_category,
            b.google_review_link
          FROM qr_code_details q
          JOIN businesses b ON b.id = q.business_id
          WHERE q.token = ?
            AND q.status = 'active'
          LIMIT 1
        `).bind(token).first();

        if (!record) {
          return json({
            ok: false,
            error: "Invalid or inactive QR code."
          }, 404);
        }

        const keywordRows = await env.DB.prepare(`
          SELECT keyword
          FROM business_keywords
          WHERE business_id = ?
          ORDER BY created_at DESC
        `).bind(record.business_id).all();

        const reviews = await generateMultipleReviews(
          env,
          record,
          input,
          keywordRows.results || []
        );

        // Save generated drafts
        for (const draft of reviews) {
          await insertRow(env.DB, "review_drafts", {
            id: uid(),
            agency_id: record.agency_id || null,
            business_id: record.business_id,
            feedback: "Public QR review template",
            language: input.language || "Marathi",
            draft,
            rating: Number(input.rating),
            created_at: now()
          });
        }

        // Record AI usage using business owner's user_id
        try {
          await insertRow(env.DB, "ai_usage", {
            user_id: Number(record.user_id),
            business_id: Number(record.business_id),
            action_type: "public_review_template",
            tokens_used: 0,
            agency_id: record.agency_id || null,
            created_at: now()
          });
        } catch (error) {
          console.error("Public AI usage log error:", error);
        }

        // Record QR scan
        try {
          await insertRow(env.DB, "qr_scans", {
            id: uid(),
            qr_id: record.qr_id,
            business_id: Number(record.business_id),
            scanned_at: now()
          });

          await env.DB.prepare(`
            UPDATE qr_code_details
            SET scan_count = COALESCE(scan_count, 0) + 1
            WHERE id = ?
          `).bind(record.qr_id).run();

        } catch (error) {
          console.error("QR scan log error:", error);
        }

        return json({
          ok: true,
          reviews,
          message: "Three review templates generated."
        });
      }

      // ======================================
      // PUBLIC QR LANDING PAGE
      // ======================================

      const publicMatch = path.match(/^\/r\/([^/]+)$/);

      if (publicMatch && method === "GET") {
        const token = decodeURIComponent(publicMatch[1]);

        const record = await env.DB.prepare(`
          SELECT
            q.token,
            q.status,
            b.name,
            b.business_name,
            b.category,
            b.business_category,
            b.google_review_link
          FROM qr_code_details q
          JOIN businesses b ON b.id = q.business_id
          WHERE q.token = ?
            AND q.status = 'active'
          LIMIT 1
        `).bind(token).first();

        if (!record) {
          return new Response("QR code not found or inactive.", {
            status: 404,
            headers: {
              ...CORS,
              "Content-Type": "text/plain;charset=UTF-8"
            }
          });
        }

        const keywordRows = await env.DB.prepare(`
          SELECT keyword
          FROM business_keywords
          WHERE business_id = (
            SELECT business_id
            FROM qr_code_details
            WHERE token = ?
          )
          ORDER BY created_at DESC
        `).bind(token).all();

        record.keywords = keywordRows.results || [];

        return new Response(
          publicLanding(record, token),
          {
            headers: {
              ...CORS,
              "Content-Type": "text/html;charset=UTF-8",
              "Cache-Control": "no-store"
            }
          }
        );
      }

      // ======================================
      // BOOTSTRAP SUPER ADMIN
      // ======================================

      if (path === "/api/auth/bootstrap" && method === "POST") {
        const supplied = req.headers.get("Authorization") || "";
        const secret = supplied.replace(/^Bearer\s+/i, "").trim();

        if (
          !env.BOOTSTRAP_SECRET ||
          secret !== env.BOOTSTRAP_SECRET
        ) {
          return json({
            ok: false,
            error: "Invalid bootstrap secret."
          }, 401);
        }

        const existing = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM super_admins"
        ).first();

        if (Number(existing?.total || 0) > 0) {
          return json({
            ok: false,
            error: "Super admin already exists."
          }, 409);
        }

        const input = await body(req);

        const name = String(input.name || "").trim();
        const email = String(input.email || "").trim().toLowerCase();
        const password = String(input.password || "");

        if (!name || !email || password.length < 8) {
          return json({
            ok: false,
            error: "Name, valid email and password (minimum 8 characters) are required."
          }, 400);
        }

        const id = uid();

        await insertRow(env.DB, "super_admins", {
          id,
          name,
          email,
          password_hash: await makePasswordHash(password),
          created_at: now()
        });

        return json({
          ok: true,
          message: "Super admin created."
        }, 201);
      }

      // ======================================
      // LOGIN
      // ======================================

      if (path === "/api/auth/login" && method === "POST") {
        const input = await body(req);

        const email = String(input.email || "").trim().toLowerCase();
        const password = String(input.password || "");

        if (!email || !password) {
          return json({
            ok: false,
            error: "Email and password are required."
          }, 400);
        }

        let account = await env.DB.prepare(`
          SELECT id, name, email, password_hash, agency_id, role
          FROM users
          WHERE email = ?
          LIMIT 1
        `).bind(email).first();

        let superAdmin = false;

        if (!account) {
          account = await env.DB.prepare(`
            SELECT id, name, email, password_hash
            FROM super_admins
            WHERE email = ?
            LIMIT 1
          `).bind(email).first();

          superAdmin = Boolean(account);
        }

        if (
          !account ||
          !(await checkPassword(password, account.password_hash))
        ) {
          return json({
            ok: false,
            error: "Invalid email or password."
          }, 401);
        }

        const token = await createSession(env, {
          user_id: superAdmin ? null : account.id,
          super_admin_id: superAdmin ? account.id : null,
          agency_id: account.agency_id || null,
          role: superAdmin ? "super_admin" : (account.role || "agency_admin")
        });

        return json({
          ok: true,
          token,
          user: {
            id: account.id,
            name: account.name,
            email: account.email,
            role: superAdmin ? "super_admin" : account.role,
            agency_id: account.agency_id || null
          }
        });
      }

      // ======================================
      // AUTHENTICATION GUARD
      // ======================================

      const session = await getSession(req, env);

      if (!session) {
        return json({
          ok: false,
          error: "Authentication required."
        }, 401);
      }

      const isSuper = session.role === "super_admin";
      const userId = session.user_id == null
        ? null
        : Number(session.user_id);

      // ======================================
      // CURRENT USER
      // ======================================

      if (path === "/api/auth/me" && method === "GET") {
        return json({
          ok: true,
          user: {
            id: session.user_id || session.super_admin_id,
            name: session.user_name || session.super_name,
            email: session.user_email || session.super_email,
            role: session.role,
            agency_id: session.agency_id
          }
        });
      }

      // ======================================
      // LOGOUT
      // ======================================

      if (path === "/api/auth/logout" && method === "POST") {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE id = ?"
        ).bind(session.id).run();

        return json({
          ok: true,
          message: "Logged out successfully."
        });
      }

      // ======================================
      // BUSINESS KEYWORDS - GET
      // ======================================

      if (path === "/api/business-keywords" && method === "GET") {
        const businessId = Number(url.searchParams.get("business_id"));

        if (!Number.isInteger(businessId) || businessId <= 0) {
          return json({
            ok: false,
            error: "Valid business_id is required."
          }, 400);
        }

        const business = await env.DB.prepare(`
          SELECT id
          FROM businesses
          WHERE id = ?
          ${isSuper ? "" : "AND agency_id = ?"}
          LIMIT 1
        `).bind(
          ...(
            isSuper
              ? [businessId]
              : [businessId, session.agency_id]
          )
        ).first();

        if (!business) {
          return json({
            ok: false,
            error: "Business not found."
          }, 404);
        }

        const result = await env.DB.prepare(`
          SELECT *
          FROM business_keywords
          WHERE business_id = ?
          ORDER BY created_at DESC
        `).bind(businessId).all();

        return json({
          ok: true,
          keywords: result.results || []
        });
      }

      // ======================================
      // BUSINESS KEYWORDS - ADD
      // ======================================

      if (path === "/api/business-keywords" && method === "POST") {
        const input = await body(req);
        const businessId = Number(input.business_id);
        const keyword = String(input.keyword || "").trim();

        if (
          !Number.isInteger(businessId) ||
          businessId <= 0 ||
          !keyword ||
          keyword.length > 100
        ) {
          return json({
            ok: false,
            error: "Valid business_id and keyword are required."
          }, 400);
        }

        const business = await env.DB.prepare(`
          SELECT id, agency_id
          FROM businesses
          WHERE id = ?
          ${isSuper ? "" : "AND agency_id = ?"}
          LIMIT 1
        `).bind(
          ...(isSuper
            ? [businessId]
            : [businessId, session.agency_id])
        ).first();

        if (!business) {
          return json({
            ok: false,
            error: "Business not found."
          }, 404);
        }

        try {
          await insertRow(env.DB, "business_keywords", {
            id: uid(),
            agency_id: business.agency_id || session.agency_id,
            business_id: businessId,
            keyword,
            created_at: now()
          });
        } catch (error) {
          if (String(error.message).includes("UNIQUE")) {
            return json({
              ok: false,
              error: "Keyword already exists."
            }, 409);
          }
          throw error;
        }

        return json({
          ok: true,
          message: "Keyword added."
        }, 201);
      }

      // ======================================
      // BUSINESS KEYWORDS - UPDATE
      // ======================================

      if (path === "/api/business-keywords" && method === "PUT") {
        const input = await body(req);
        const id = String(input.id || "").trim();
        const keyword = String(input.keyword || "").trim();

        if (!id || !keyword || keyword.length > 100) {
          return json({
            ok: false,
            error: "Keyword ID and valid keyword are required."
          }, 400);
        }

        const result = await env.DB.prepare(`
          UPDATE business_keywords
          SET keyword = ?
          WHERE id = ?
          ${isSuper ? "" : "AND agency_id = ?"}
        `).bind(
          ...(isSuper
            ? [keyword, id]
            : [keyword, id, session.agency_id])
        ).run();

        return json({
          ok: true,
          changes: result.meta?.changes || 0
        });
      }

      // ======================================
      // BUSINESS KEYWORDS - DELETE
      // ======================================

      if (path === "/api/business-keywords" && method === "DELETE") {
        const id = String(
          url.searchParams.get("id") || ""
        ).trim();

        if (!id) {
          return json({
            ok: false,
            error: "Keyword ID is required."
          }, 400);
        }

        const result = await env.DB.prepare(`
          DELETE FROM business_keywords
          WHERE id = ?
          ${isSuper ? "" : "AND agency_id = ?"}
        `).bind(
          ...(isSuper
            ? [id]
            : [id, session.agency_id])
        ).run();

        return json({
          ok: true,
          changes: result.meta?.changes || 0
        });
      }

      // ======================================
      // DASHBOARD
      // ======================================

      if (path === "/api/dashboard" && method === "GET") {
        const agencyFilter = isSuper
          ? ""
          : "WHERE agency_id = ?";

        const args = isSuper ? [] : [session.agency_id];

        const [businesses, drafts, scans, usage] = await Promise.all([
          env.DB.prepare(
            `SELECT COUNT(*) AS total FROM businesses ${agencyFilter}`
          ).bind(...args).first(),

          env.DB.prepare(
            `SELECT COUNT(*) AS total FROM review_drafts ${agencyFilter}`
          ).bind(...args).first(),

          env.DB.prepare(`
            SELECT COUNT(*) AS total
            FROM qr_scans q
            JOIN businesses b ON b.id = q.business_id
            WHERE ${isSuper ? "1=1" : "b.agency_id = ?"}
          `).bind(...args).first(),

          env.DB.prepare(`
            SELECT COUNT(*) AS total
            FROM ai_usage
            ${agencyFilter}
          `).bind(...args).first()
        ]);

        const response = {
          ok: true,
          total_businesses: Number(businesses?.total || 0),
          total_review_drafts: Number(drafts?.total || 0),
          total_qr_scans: Number(scans?.total || 0),
          ai_uses: Number(usage?.total || 0)
        };

        if (isSuper) {
          const agencies = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM agencies"
          ).first();

          const users = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM users"
          ).first();

          response.total_agencies = Number(agencies?.total || 0);
          response.total_users = Number(users?.total || 0);
        }

        return json(response);
      }

      // ======================================
      // AGENCIES - GET
      // ======================================

      if (path === "/api/agencies" && method === "GET") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT
            a.*,
            (SELECT COUNT(*) FROM users u
             WHERE u.agency_id = a.id) AS total_users,
            (SELECT COUNT(*) FROM businesses b
             WHERE b.agency_id = a.id) AS total_businesses
          FROM agencies a
          ORDER BY a.created_at DESC
        `).all();

        return json({
          ok: true,
          agencies: result.results || []
        });
      }

      // ======================================
      // AGENCIES - CREATE
      // ======================================

      if (path === "/api/agencies" && method === "POST") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const input = await body(req);
        const name = String(input.name || "").trim();
        const email = String(input.email || "").trim().toLowerCase();
        const password = String(input.password || "");

        if (!name || !email || password.length < 8) {
          return json({
            ok: false,
            error: "Name, email and password (minimum 8 characters) are required."
          }, 400);
        }

        const agencyId = uid();

        await insertRow(env.DB, "agencies", {
          id: agencyId,
          name,
          email,
          status: "active",
          plan: input.plan || "free",
          created_at: now()
        });

        const userResult = await insertRow(env.DB, "users", {
          name,
          email,
          password_hash: await makePasswordHash(password),
          agency_id: agencyId,
          role: "agency_admin",
          created_at: now()
        });

        await logActivity(
          env,
          agencyId,
          session.super_admin_id,
          "agency_created",
          name
        );

        return json({
          ok: true,
          agency_id: agencyId,
          user_id: userResult.meta?.last_row_id || null,
          message: "Agency created successfully."
        }, 201);
      }

      // ======================================
      // BUSINESSES - GET
      // ======================================

      if (path === "/api/businesses" && method === "GET") {
        const result = await env.DB.prepare(`
          SELECT
            b.*,
            (SELECT COUNT(*) FROM qr_code_details q
             WHERE q.business_id = b.id) AS total_qr_codes,
            (SELECT COUNT(*) FROM review_drafts r
             WHERE r.business_id = b.id) AS total_ai_drafts
          FROM businesses b
          ${isSuper ? "" : "WHERE b.agency_id = ?"}
          ORDER BY b.created_at DESC
        `).bind(
          ...(isSuper ? [] : [session.agency_id])
        ).all();

        return json({
          ok: true,
          businesses: result.results || []
        });
      }

      // ======================================
      // BUSINESSES - CREATE
      // ======================================

      if (path === "/api/businesses" && method === "POST") {
        const input = await body(req);

        const businessName = String(
          input.business_name || input.name || ""
        ).trim();

        if (!businessName) {
          return json({
            ok: false,
            error: "Business name is required."
          }, 400);
        }

        let ownerId = userId;

        if (isSuper) {
          ownerId = Number(input.user_id);
        }

        if (!Number.isInteger(ownerId) || ownerId <= 0) {
          return json({
            ok: false,
            error: "A valid business owner user_id is required."
          }, 400);
        }

        const owner = await env.DB.prepare(`
          SELECT id, agency_id
          FROM users
          WHERE id = ?
          LIMIT 1
        `).bind(ownerId).first();

        if (!owner) {
          return json({
            ok: false,
            error: "Business owner not found."
          }, 404);
        }

        if (
          !isSuper &&
          owner.agency_id !== session.agency_id
        ) {
          return json({
            ok: false,
            error: "You cannot assign a business to another agency."
          }, 403);
        }

        const result = await insertRow(env.DB, "businesses", {
          user_id: ownerId,
          business_name: businessName,
          business_category: input.business_category || input.category || "",
          address: input.address || "",
          google_review_link: input.google_review_link || "",
          agency_id: owner.agency_id || null,
          name: businessName,
          category: input.category || input.business_category || "",
          contact: input.contact || "",
          created_at: now()
        });

        const businessId = result.meta?.last_row_id;

        await logActivity(
          env,
          owner.agency_id,
          ownerId,
          "business_created",
          businessName
        );

        return json({
          ok: true,
          business_id: businessId,
          message: "Business created successfully."
        }, 201);
      }

      // ======================================
      // QR CODES - GET
      // ======================================

      if (path === "/api/qr" && method === "GET") {
        const result = await env.DB.prepare(`
          SELECT
            q.id AS qr_id,
            q.agency_id,
            q.business_id,
            q.created_at,
            d.id AS detail_id,
            d.token,
            d.landing_url,
            d.scan_count,
            d.status,
            b.name AS business_name
          FROM qr_codes q
          JOIN qr_code_details d ON d.qr_id = q.id
          JOIN businesses b ON b.id = q.business_id
          ${isSuper ? "" : "WHERE q.agency_id = ?"}
          ORDER BY q.created_at DESC
        `).bind(
          ...(isSuper ? [] : [session.agency_id])
        ).all();

        return json({
          ok: true,
          qr_codes: result.results || []
        });
      }

      // ======================================
      // QR CODES - CREATE
      // ======================================

      if (path === "/api/qr" && method === "POST") {
        const input = await body(req);
        const businessId = Number(input.business_id);

        if (!Number.isInteger(businessId) || businessId <= 0) {
          return json({
            ok: false,
            error: "Valid business_id is required."
          }, 400);
        }

        const business = await env.DB.prepare(`
          SELECT id, agency_id
          FROM businesses
          WHERE id = ?
          ${isSuper ? "" : "AND agency_id = ?"}
          LIMIT 1
        `).bind(
          ...(isSuper
            ? [businessId]
            : [businessId, session.agency_id])
        ).first();

        if (!business) {
          return json({
            ok: false,
            error: "Business not found."
          }, 404);
        }

        const qrId = uid();
        const detailId = uid();

        const token = uid().replace(/-/g, "").slice(0, 20);

        const landingUrl =
          `${url.origin}/r/${token}`;

        await insertRow(env.DB, "qr_codes", {
          id: qrId,
          agency_id: business.agency_id || session.agency_id,
          business_id: businessId,
          created_at: now()
        });

        await insertRow(env.DB, "qr_code_details", {
          id: detailId,
          qr_id: qrId,
          business_id: businessId,
          token,
          landing_url: landingUrl,
          scan_count: 0,
          status: "active",
          created_at: now()
        });

        await logActivity(
          env,
          business.agency_id,
          session.user_id,
          "qr_created",
          `Business ID: ${businessId}`
        );

        return json({
          ok: true,
          qr_id: qrId,
          token,
          landing_url: landingUrl,
          message: "QR code created successfully."
        }, 201);
      }

// ============================================
// AI GENERATE - AUTHENTICATED
// ============================================

      if (path === "/api/ai/generate" && method === "POST") {
        const input = await body(req);
        const businessId = Number(input.business_id);
        const rating = Number(input.rating);

        if (
          !Number.isInteger(businessId) ||
          businessId <= 0 ||
          !Number.isInteger(rating) ||
          rating < 1 ||
          rating > 5
        ) {
          return json({
            ok: false,
            error: "Valid business_id and rating are required."
          }, 400);
        }

        const business = await env.DB.prepare(`
          SELECT *
          FROM businesses
          WHERE id = ?
          ${isSuper ? "" : "AND agency_id = ?"}
          LIMIT 1
        `).bind(
          ...(isSuper
            ? [businessId]
            : [businessId, session.agency_id])
        ).first();

        if (!business) {
          return json({
            ok: false,
            error: "Business not found."
          }, 404);
        }

        const keywordRows = await env.DB.prepare(`
          SELECT keyword
          FROM business_keywords
          WHERE business_id = ?
        `).bind(businessId).all();

        const keywords = (keywordRows.results || [])
          .map(k => k.keyword);

        const language = String(input.language || "Marathi");

        const suggestions = await generateKeywordSuggestions(
          env,
          business,
          keywords,
          language,
          rating
        );

        await insertRow(env.DB, "ai_usage", {
          user_id: Number(business.user_id),
          business_id: businessId,
          action_type: "keyword_suggestions",
          tokens_used: 0,
          agency_id: business.agency_id || null,
          created_at: now()
        });

        await logActivity(
          env,
          business.agency_id,
          session.user_id,
          "ai_generated",
          `Business ID: ${businessId}`
        );

        return json({
          ok: true,
          suggestions,
          message: "AI suggestions generated."
        });
      }

// ============================================
// REVIEW DRAFTS - GET
// ============================================

      if (path === "/api/reviews" && method === "GET") {
        const businessId = url.searchParams.get("business_id");

        let sql = `
          SELECT
            r.*,
            b.name AS business_name
          FROM review_drafts r
          LEFT JOIN businesses b ON b.id = r.business_id
        `;

        const args = [];
        const conditions = [];

        if (!isSuper) {
          conditions.push("r.agency_id = ?");
          args.push(session.agency_id);
        }

        if (businessId) {
          const parsedId = Number(businessId);

          if (!Number.isInteger(parsedId) || parsedId <= 0) {
            return json({
              ok: false,
              error: "Invalid business_id."
            }, 400);
          }

          conditions.push("r.business_id = ?");
          args.push(parsedId);
        }

        if (conditions.length) {
          sql += " WHERE " + conditions.join(" AND ");
        }

        sql += " ORDER BY r.created_at DESC LIMIT 200";

        const result = await env.DB.prepare(sql)
          .bind(...args)
          .all();

        return json({
          ok: true,
          reviews: result.results || []
        });
      }

// ============================================
// USERS - GET
// ============================================

      if (path === "/api/users" && method === "GET") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT
            u.id,
            u.name,
            u.email,
            u.agency_id,
            u.role,
            u.created_at,
            a.name AS agency_name
          FROM users u
          LEFT JOIN agencies a ON a.id = u.agency_id
          ORDER BY u.created_at DESC
        `).all();

        return json({
          ok: true,
          users: result.results || []
        });
      }

// ============================================
// PLANS - GET
// ============================================

      if (path === "/api/plans" && method === "GET") {
        const result = await env.DB.prepare(`
          SELECT *
          FROM plans
          ORDER BY price ASC
        `).all();

        return json({
          ok: true,
          plans: result.results || []
        });
      }

// ============================================
// PLANS - CREATE
// ============================================

      if (path === "/api/plans" && method === "POST") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const input = await body(req);

        const planName = String(
          input.plan_name || input.name || ""
        ).trim();

        const price = Number(input.price ?? 0);
        const durationDays = Number(input.duration_days ?? 30);
        const maxBusinesses = Number(input.max_businesses ?? 1);
        const maxAiReplies = Number(input.max_ai_replies ?? 50);

        if (
          !planName ||
          planName.length > 80 ||
          !Number.isFinite(price) ||
          price < 0 ||
          !Number.isInteger(durationDays) ||
          durationDays < 1 ||
          !Number.isInteger(maxBusinesses) ||
          maxBusinesses < 1 ||
          !Number.isInteger(maxAiReplies) ||
          maxAiReplies < 0
        ) {
          return json({
            ok: false,
            error: "Please provide valid plan details."
          }, 400);
        }

        const active = input.is_active === false ||
          Number(input.is_active) === 0 ? 0 : 1;

        try {
          const result = await insertRow(env.DB, "plans", {
            plan_name: planName,
            price,
            duration_days: durationDays,
            max_businesses: maxBusinesses,
            max_ai_replies: maxAiReplies,
            is_active: active,
            status: active ? "active" : "inactive",
            created_at: now()
          });

          return json({
            ok: true,
            plan_id: result.meta?.last_row_id || null,
            message: "Plan created successfully."
          }, 201);

        } catch (error) {
          if (String(error.message).includes("UNIQUE")) {
            return json({
              ok: false,
              error: "This plan name already exists."
            }, 409);
          }
          throw error;
        }
      }

// ============================================
// SUBSCRIPTIONS - GET
// ============================================

      if (path === "/api/subscriptions" && method === "GET") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT
            s.*,
            u.name AS user_name,
            u.email AS user_email,
            a.name AS agency_name
          FROM subscriptions s
          LEFT JOIN users u ON u.id = s.user_id
          LEFT JOIN agencies a ON a.id = s.agency_id
          ORDER BY s.created_at DESC
        `).all();

        return json({
          ok: true,
          subscriptions: result.results || []
        });
      }

// ============================================
// SUBSCRIPTIONS - CREATE
// ============================================

      if (path === "/api/subscriptions" && method === "POST") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const input = await body(req);

        const ownerId = Number(input.user_id);
        const planName = String(input.plan_name || "").trim();
        const agencyId = String(input.agency_id || "").trim();

        if (
          !Number.isInteger(ownerId) ||
          ownerId <= 0 ||
          !planName ||
          !agencyId
        ) {
          return json({
            ok: false,
            error: "user_id, plan_name and agency_id are required."
          }, 400);
        }

        const [owner, plan, agency] = await Promise.all([
          env.DB.prepare(`
            SELECT id, agency_id
            FROM users
            WHERE id = ?
            LIMIT 1
          `).bind(ownerId).first(),

          env.DB.prepare(`
            SELECT plan_name, duration_days, is_active
            FROM plans
            WHERE plan_name = ?
            LIMIT 1
          `).bind(planName).first(),

          env.DB.prepare(`
            SELECT id
            FROM agencies
            WHERE id = ?
            LIMIT 1
          `).bind(agencyId).first()
        ]);

        if (!owner || owner.agency_id !== agencyId || !agency) {
          return json({
            ok: false,
            error: "User does not belong to this agency."
          }, 400);
        }

        if (!plan || Number(plan.is_active) !== 1) {
          return json({
            ok: false,
            error: "Active plan not found."
          }, 404);
        }

        const startDate = input.start_date
          ? new Date(input.start_date)
          : new Date();

        if (Number.isNaN(startDate.getTime())) {
          return json({
            ok: false,
            error: "Invalid start_date."
          }, 400);
        }

        const endDate = input.end_date
          ? new Date(input.end_date)
          : new Date(
              startDate.getTime() +
              Number(plan.duration_days) * 86400000
            );

        if (
          Number.isNaN(endDate.getTime()) ||
          endDate <= startDate
        ) {
          return json({
            ok: false,
            error: "Invalid subscription end_date."
          }, 400);
        }

        const result = await insertRow(env.DB, "subscriptions", {
          user_id: ownerId,
          plan_name: planName,
          status: "active",
          start_date: startDate.toISOString(),
          end_date: endDate.toISOString(),
          agency_id: agencyId,
          created_at: now()
        });

        return json({
          ok: true,
          subscription_id: result.meta?.last_row_id || null,
          message: "Subscription created successfully."
        }, 201);
      }

// ============================================
// AI USAGE - GET
// ============================================

      if (path === "/api/ai-usage" && method === "GET") {
        if (!isSuper) {
          return json({
            ok: false,
            error: "Super admin access required."
          }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT
            ai.*,
            u.name AS user_name,
            b.name AS business_name
          FROM ai_usage ai
          LEFT JOIN users u ON u.id = ai.user_id
          LEFT JOIN businesses b ON b.id = ai.business_id
          ORDER BY ai.created_at DESC
          LIMIT 500
        `).all();

        return json({
          ok: true,
          usage: result.results || []
        });
      }

// ============================================
// USER SETTINGS - GET
// ============================================

      if (path === "/api/settings" && method === "GET") {
        if (isSuper || !Number.isInteger(userId) || userId <= 0) {
          return json({
            ok: false,
            error: "User settings are not available for this account."
          }, 400);
        }

        let settings = await env.DB.prepare(`
          SELECT *
          FROM user_settings
          WHERE user_id = ?
          LIMIT 1
        `).bind(userId).first();

        if (!settings) {
          settings = {
            user_id: userId,
            language: "English",
            theme: "light",
            notification_enabled: 1
          };
        }

        return json({
          ok: true,
          settings
        });
      }

// ============================================
// USER SETTINGS - UPDATE
// ============================================

      if (path === "/api/settings" && method === "POST") {
        if (isSuper || !Number.isInteger(userId) || userId <= 0) {
          return json({
            ok: false,
            error: "User settings are not available for this account."
          }, 400);
        }

        const input = await body(req);

        const current = await env.DB.prepare(`
          SELECT *
          FROM user_settings
          WHERE user_id = ?
          LIMIT 1
        `).bind(userId).first();

        const language = input.language === undefined
          ? (current?.language || "English")
          : String(input.language);

        const theme = input.theme === undefined
          ? (current?.theme || "light")
          : String(input.theme);

        const notificationEnabled =
          input.notification_enabled === undefined
            ? Number(current?.notification_enabled ?? 1)
            : (input.notification_enabled ? 1 : 0);

        if (
          !["English", "Marathi", "Hindi"].includes(language) ||
          !["light", "dark"].includes(theme)
        ) {
          return json({
            ok: false,
            error: "Invalid language or theme."
          }, 400);
        }

        if (current) {
          await env.DB.prepare(`
            UPDATE user_settings
            SET language = ?,
                theme = ?,
                notification_enabled = ?
            WHERE user_id = ?
          `).bind(
            language,
            theme,
            notificationEnabled,
            userId
          ).run();

        } else {
          await insertRow(env.DB, "user_settings", {
            user_id: userId,
            language,
            theme,
            notification_enabled: notificationEnabled,
            created_at: now()
          });
        }

        return json({
          ok: true,
          settings: {
            user_id: userId,
            language,
            theme,
            notification_enabled: notificationEnabled
          },
          message: "Settings updated."
        });
      }

// ============================================
// UNKNOWN ROUTE
// ============================================

      return json({
        ok: false,
        error: "API route not found.",
        path
      }, 404);

    } catch (error) {
      console.error("REVORA AI Worker Error:", error);

      return json({
        ok: false,
        error: error?.message || "Internal server error."
      }, 500);
    }
  }
};
