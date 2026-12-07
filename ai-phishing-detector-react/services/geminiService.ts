import { GoogleGenAI, Type } from "@google/genai";
import { DetectionStatus, AnalysisResult, InstagramProfile } from '../types';

const API_KEY = "AIzaSyDCv5wB6N54u5eOaYi451671PzYz4k1sLw"

if (!API_KEY) {
  // This will be handled by the environment, but it's good practice to have a check.
  console.error("API_KEY environment variable not set.");
}

const ai = new GoogleGenAI({ apiKey: API_KEY });

const responseSchema = {
  type: Type.OBJECT,
  properties: {
    classification: {
      type: Type.STRING,
      description:
        'The classification of the content. Must be one of: "Safe", "Suspicious", or "Phishing".',
    },
    explanation: {
      type: Type.STRING,
      description:
        "A brief explanation for the classification, highlighting any detected risks.",
    },
  },
  required: ["classification", "explanation"],
};

// Shared function for both URL & SMS/Email analysis
const runAnalysis = async (prompt: string): Promise<AnalysisResult> => {
  try {
    const response = await ai.models.generateContent({
      model: "gemini-2.5-flash",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
        responseSchema: responseSchema,
        temperature: 0,
      },
    });

    const jsonText = response.text.trim();
    const result = JSON.parse(jsonText);

    let classification: DetectionStatus;
    switch (result.classification) {
      case "Safe":
        classification = DetectionStatus.SAFE;
        break;
      case "Suspicious":
        classification = DetectionStatus.SUSPICIOUS;
        break;
      case "Phishing":
        classification = DetectionStatus.PHISHING;
        break;
      default:
        classification = DetectionStatus.SUSPICIOUS; // fallback
    }

    return {
      classification,
      explanation: result.explanation || "No explanation provided.",
    };
  } catch (error) {
    console.error("Error analyzing content with Gemini API:", error);
    return {
      classification: DetectionStatus.ERROR,
      explanation:
        "An error occurred during analysis. The AI model might be unavailable or the content could not be processed.",
    };
  }
};


export const analyzeUrl = async (url: string): Promise<AnalysisResult> => {
  let fullUrl = url.trim();
  if (fullUrl && !/^https?:\/\//i.test(fullUrl)) {
    fullUrl = `http://${fullUrl}`;
  }

  const prompt = `You are an expert cybersecurity analyst specializing in detecting phishing URLs. Your task is to analyze the following URL and determine if it's safe, suspicious, or a phishing attempt. Be highly critical and pay close attention to subtle tricks.

Analyze these key areas:
1.  **Domain Name Analysis:**
    *   **Impersonation:** Does the domain name try to impersonate a well-known brand (e.g., 'paypa1.com' instead of 'paypal.com', 'amazon-support.com')?
    *   **Typosquatting & Cybersquatting:** Are there subtle misspellings, extra characters, or swapped letters?
    *   **Hyphenation:** Look for suspicious use of hyphens to mimic subdomains or append keywords (e.g., \`www.bank-of-america-security.com\`).
2.  **Top-Level Domain (TLD):** Is the TLD unusual for the service it claims to be (e.g., a bank using a \`.info\` or \`.xyz\` domain)?
3.  **Keywords in Domain/Path:** Scrutinize the presence of words like 'login', 'verify', 'secure', 'account', 'update', 'free', 'gift'. While not always malicious, their presence in the main domain for a service you don't recognize is a red flag.
4.  **Subdomain Analysis:** Are the subdomains generic or trying to create a false sense of security (e.g., \`secure-login.some-random-site.com\`)?
5.  **URL Structure:** Is it overly long or complex with random characters, trying to hide the true domain?

Based on your analysis, classify the URL as "Safe", "Suspicious", or "Phishing" and provide a brief explanation, highlighting the specific red flags you discovered. Be particularly careful to distinguish between a path on a legitimate domain (e.g., \`google.com/maps\`) and a deceptive domain name (e.g., \`google.com-maps.net\`).

The URL to analyze is: \`${fullUrl}\``;
  return await runAnalysis(prompt);
};

export const analyzeText = async (text: string): Promise<AnalysisResult> => {
  const prompt = `You are an expert cybersecurity analyst. Your task is to analyze the following text from an SMS or email and determine if it's part of a phishing or scam attempt. Be highly critical.

Analyze these key areas:
1.  **Sender/Recipient Domains:** Scrutinize the domains in the 'From' and 'To' fields. Do they look fake, generic, or suspicious (e.g., 'faketechhub.com', 'examplemail.com')? Is there a mismatch between the sender's email domain and the company they claim to represent?
2.  **Sense of Urgency or Threats:** Does the message pressure you to act immediately? Phishers often use threats or urgent deadlines to prevent you from thinking critically.
3.  **Suspicious Links or Attachments:** (If present) Do links lead to unexpected domains? Are there unsolicited attachments?
4.  **Unusual Requests:** Does it ask for sensitive information like passwords, credit card details, or login credentials?
5.  **Poor Quality:** Look for spelling mistakes, bad grammar, or generic greetings like "Dear User."
6.  **Context:** Does the message make sense? Is it about an account you don't have or an order you didn't make?

Based on your analysis, classify the content as "Safe", "Suspicious", or "Phishing" and provide a brief explanation, highlighting the specific red flags you discovered.

The text to analyze is:
"""
${text}
"""`;
  return await runAnalysis(prompt);
};

export const analyzeInstagramProfile = async (profile: InstagramProfile): Promise<AnalysisResult> => {
    const prompt = `You are a social media analyst specializing in detecting fake and bot accounts. Your task is to analyze the following Instagram profile details and determine if it is likely a fake, bot, or genuine account.

Analyze these key areas:
1.  **Username:** Does the username look auto-generated (e.g., random characters, excessive numbers)? Is it a generic name?
2.  **Follower/Following Ratio:** Is the ratio suspicious? (e.g., following thousands with very few followers, or having thousands of followers with no posts).
3.  **Bio:** Is the bio empty, generic, full of spam, or contains suspicious links? Does it seem authentic?
4.  **Post Count:** Is the number of posts suspiciously low for the account's apparent age or follower count?
5.  **Private Status:** While many genuine accounts are private, this can now sometimes be used to hide a lack of content on fake profiles.

Based on your analysis of the provided data, classify the profile as "Safe" (likely a genuine user), "Suspicious" (has some red flags but could be real), or "Phishing" (has strong indicators of being a fake/bot/scam account). Provide a concise explanation for your classification, highlighting the specific red flags.

**Profile to Analyze:**
*   **Username:** \`@${profile.username}\`
*   **Number of Posts:** ${profile.posts || 'Not Provided'}
*   **Followers Count:** ${profile.followers || 'Not Provided'}
*   **Following Count:** ${profile.following || 'Not Provided'}
*   **Bio:** ${profile.bio ? `"""${profile.bio}"""` : 'Not Provided'}
*   **Is Private Account:** ${profile.isPrivate ? 'Yes' : 'No'}
`;
    return await runAnalysis(prompt);
};