export interface TranslationResult {
  translatedText: string;
  detectedLanguage: string;
}

export async function detectAndTranslate(text: string): Promise<TranslationResult> {
  try {
    const response = await fetch("http://localhost:8000/translate", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: text,
    });

    if (!response.ok) {
      throw new Error("Translation API request failed");
    }

    const data = await response.json();

    return {
      translatedText: data.translatedText || text,
      detectedLanguage: data.detectedLanguage || "unknown",
    };
  } catch (error) {
    console.error("Translation error:", error);
    return {
      translatedText: text,
      detectedLanguage: "unknown",
    };
  }
}
