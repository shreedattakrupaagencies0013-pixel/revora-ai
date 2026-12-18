
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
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

    // AI GENERATOR API
    if (url.pathname === "/api/generate") {
      if (request.method !== "POST") {
        return json({ error: "POST method required" }, 405);
      }

      try {
        const body = await request.json();

        const {
          businessName,
          keywords,
          feedback,
          rating,
          language
        } = body;

        if (!businessName || !businessName.trim()) {
          return json({ error: "Business name is required." }, 400);
        }

        if (![1, 2, 3, 4, 5].includes(Number(rating))) {
          return json({ error: "Please select star rating." }, 400);
        }

        const allowedLanguages = [
          "Marathi",
          "Hindi",
          "English"
        ];

        const selectedLanguage = allowedLanguages.includes(language)
          ? language
          : "English";

        // Supports both old keywords and new feedback
        let customerExperience = "";

        if (typeof feedback === "string" && feedback.trim()) {
          customerExperience = feedback.trim();
        } else if (Array.isArray(keywords) && keywords.length > 0) {
          customerExperience = keywords
            .filter(k => typeof k === "string")
            .map(k => k.trim())
            .join(", ");
        }

        if (!customerExperience) {
          return json({
            error: "Please enter your genuine experience."
          }, 400);
        }

        if (customerExperience.length > 2000) {
          return json({
            error: "Experience is too long."
          }, 400);
        }

        if (!env.OPENAI_API_KEY) {
          return json({
            error: "AI API key is not configured."
          }, 500);
        }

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
                "Use only the customer's actual experience. " +
                "Do not invent visits, purchases, services, staff interactions or facts. " +
                "Do not exaggerate or change the customer's selected rating. " +
                "Keep the customer's honest sentiment, including negative or mixed feedback. " +
                "Return only the editable review draft.",
              input:
                `Business: ${businessName}\n` +
                `Customer rating: ${rating}/5\n` +
                `Customer experience: ${customerExperience}`,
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
          generatedText,
          review: generatedText,
          text: generatedText
        });

      } catch (error) {
        return json({
          error: "Server error. Please try again."
        }, 500);
      }
    }

    return json({
      error: "API route not found"
    }, 404);
  }
};
