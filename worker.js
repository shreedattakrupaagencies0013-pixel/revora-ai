
const BUSINESS = "Dattakrupa Kirana Store";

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

    // Serve website files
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
        experience,
        rating,
        language
      } = body;

      if (!experience || experience.trim().length < 5) {
        return json({
          error: "Please enter your genuine experience."
        }, 400);
      }

      if (![1, 2, 3, 4, 5].includes(Number(rating))) {
        return json({
          error: "Please select your star rating."
        }, 400);
      }

      if (!env.OPENAI_API_KEY) {
        return json({
          error: "AI API key is not configured."
        }, 500);
      }

      const allowedLanguages = [
        "Marathi",
        "Hindi",
        "English"
      ];

      const selectedLanguage = allowedLanguages.includes(language)
        ? language
        : "English";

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
              "Use only the customer's genuine experience. " +
              "Do not invent facts, products, services or events. " +
              "Do not change the customer's rating or meaning. " +
              "Return only the review draft.",
            input:
              `Business: ${BUSINESS}\n` +
              `Customer rating: ${rating}/5\n` +
              `Actual experience: ${experience}`,
            max_output_tokens: 250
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
