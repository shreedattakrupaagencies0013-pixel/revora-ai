
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    // Website files
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    if (url.pathname !== "/api/generate") {
      return json({ error: "API route not found" }, 404);
    }

    if (request.method !== "POST") {
      return json({ error: "POST method required" }, 405);
    }

    try {
      const body = await request.json();

      const {
        businessName,
        keywords,
        rating,
        language
      } = body;

      if (!businessName || !businessName.trim()) {
        return json({ error: "Business name is required." }, 400);
      }

      if (!Array.isArray(keywords) || keywords.length === 0) {
        return json({ error: "Please select keywords." }, 400);
      }

      if (keywords.length > 20) {
        return json({ error: "Please select fewer keywords." }, 400);
      }

      if (!keywords.every(k =>
        typeof k === "string" && k.trim().length > 0 && k.length <= 80
      )) {
        return json({ error: "Invalid keywords." }, 400);
      }

      if (![1, 2, 3, 4, 5].includes(Number(rating))) {
        return json({ error: "Please select your star rating." }, 400);
      }

      if (!env.OPENAI_API_KEY) {
        return json({
          error: "AI API key is not configured."
        }, 500);
      }

      const allowedLanguages = ["Marathi", "Hindi", "English"];

      const selectedLanguage = allowedLanguages.includes(language)
        ? language
        : "English";

      const safeKeywords = keywords
        .map(k => k.trim())
        .join(", ");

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
              `Write a short, natural Google review draft in ${selectedLanguage}. ` +
              "Use only the business name, selected keywords and star rating provided. " +
              "Do not invent personal experiences, visits, purchases, services, staff interactions or facts. " +
              "Do not claim the customer experienced anything that was not provided. " +
              "Treat keywords as topics, not proof of an experience. " +
              "Do not change the selected rating. " +
              "Return only a brief review draft that the customer can edit.",
            input:
              `Business: ${businessName}\n` +
              `Customer rating: ${rating}/5\n` +
              `Selected keywords: ${safeKeywords}`,
            max_output_tokens: 180
          })
        }
      );

      const result = await response.json();

      if (!response.ok) {
        return json({
          error: result.error?.message || "AI generation failed."
        }, response.status);
      }

      const generatedText = (result.output || [])
        .flatMap(item => item.content || [])
        .filter(item => item.type === "output_text")
        .map(item => item.text)
        .join("\n")
        .trim();

      if (!generatedText) {
        return json({
          error: "No AI response received."
        }, 502);
      }

      return json({
        success: true,
        generatedText
      });

    } catch (error) {
      return json({
        error: "Server error. Please try again."
      }, 500);
    }
  }
};
