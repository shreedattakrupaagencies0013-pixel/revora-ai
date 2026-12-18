
const BUSINESS = "Dattakrupa Kirana Store";
const GOOGLE_REVIEW_URL = "https://g.page/r/CSFGz6OIaaZvEAE/review";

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

    if (url.pathname === "/api/config") {
      return json({
        business: BUSINESS,
        googleReviewUrl: GOOGLE_REVIEW_URL
      });
    }

    if (url.pathname !== "/api/generate") {
      return new Response("Revora AI Backend Running", {
        headers: cors
      });
    }

    if (request.method !== "POST") {
      return json({ error: "POST method required" }, 405);
    }

    try {
      const body = await request.json();

      const {
        mode,
        experience,
        customerName,
        review,
        rating,
        language,
        ownerPassword
      } = body;

      let instructions = "";
      let input = "";

      const languages = {
        mr: "Marathi",
        hi: "Hindi",
        en: "English"
      };

      const selectedLanguage = languages[language] || "English";

      if (mode === "customer") {
        if (!experience || experience.trim().length < 5) {
          return json({
            error: "Please enter your genuine customer experience."
          }, 400);
        }

        if (![1, 2, 3, 4, 5].includes(Number(rating))) {
          return json({
            error: "Please select your own star rating."
          }, 400);
        }

        instructions =
          `Write a natural, short Google review in ${selectedLanguage}. ` +
          `Use ONLY the customer's actual experience below. ` +
          `Never invent products, services, staff details or events. ` +
          `Do not change the customer's meaning or rating. ` +
          `Return only the review draft.`;

        input =
          `Business: ${BUSINESS}\n` +
          `Customer rating: ${rating}/5\n` +
          `Actual customer experience: ${experience}`;
      }

      else if (mode === "owner") {
        if (!env.OWNER_PASSWORD ||
            ownerPassword !== env.OWNER_PASSWORD) {
          return json({
            error: "Incorrect owner password."
          }, 401);
        }

        if (!review || !review.trim()) {
          return json({
            error: "Customer review is required."
          }, 400);
        }

        instructions =
          `Write a professional and polite business owner reply in ${selectedLanguage}. ` +
          `Address the customer by name when provided. ` +
          `Respond appropriately to the actual review and rating. ` +
          `For negative feedback, be empathetic and offer to resolve the concern. ` +
          `Never argue or invent facts. Return only the reply.`;

        input =
          `Business: ${BUSINESS}\n` +
          `Customer name: ${customerName || "Customer"}\n` +
          `Customer rating: ${rating || "Not provided"}/5\n` +
          `Customer review: ${review}`;
      }

      else {
        return json({ error: "Invalid generation mode." }, 400);
      }

      if (!env.OPENAI_API_KEY) {
        return json({ error: "AI API key is not configured." }, 500);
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
            instructions,
            input,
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

      const text = (result.output || [])
        .flatMap(item => item.content || [])
        .filter(item => item.type === "output_text")
        .map(item => item.text)
        .join("\n")
        .trim();

      if (!text) {
        return json({ error: "No AI response received." }, 502);
      }

      return json({
        success: true,
        mode,
        generatedText: text,
        business: BUSINESS,
        googleReviewUrl: GOOGLE_REVIEW_URL
      });

    } catch (error) {
      return json({
        error: "Server error. Please try again."
      }, 500);
    }
  }
};
