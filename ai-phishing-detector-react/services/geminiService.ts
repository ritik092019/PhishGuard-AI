import { Type } from '@google/genai';
import { gemini } from './geminiClient';
import { GEMINI_MODEL } from './geminiModel';
import { DetectionStatus, AnalysisResult, InstagramProfile } from '../types';
import {
  XAI_SCHEMA_PROPERTIES,
  buildFallbackXAI,
  extractClientInstagramEvidence,
  extractClientTextEvidence,
  extractClientUrlEvidence,
  normalizeXAI,
} from './xaiService';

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
        'A concise 2-3 sentence summary explaining the verdict and primary reason.',
    },
    xai: {
      type: Type.OBJECT,
      properties: XAI_SCHEMA_PROPERTIES,
      required: ['short_description', 'detailed_analysis'],
    },
  },
  required: ['classification', 'explanation', 'xai'],
};

const runAnalysis = async (
  prompt: string,
  scanType: string,
  evidenceSummary: string[],
  uncertaintyDefault?: string,
): Promise<AnalysisResult> => {
  try {
    const response = await gemini.models.generateContent({
      model: GEMINI_MODEL,
      contents: prompt,
      config: {
        responseMimeType: 'application/json',
        responseSchema: responseSchema,
        temperature: 0,
      },
    });

    const jsonText = response.text.trim();
    const result = JSON.parse(jsonText);

    let classification: DetectionStatus;
    switch (result.classification) {
      case 'Safe':
        classification = DetectionStatus.SAFE;
        break;
      case 'Suspicious':
        classification = DetectionStatus.SUSPICIOUS;
        break;
      case 'Phishing':
        classification = DetectionStatus.PHISHING;
        break;
      default:
        classification = DetectionStatus.SUSPICIOUS;
    }

    const summaryText =
      (result.xai?.short_description as string | undefined)?.trim() ||
      (typeof result.explanation === 'string' ? result.explanation.trim() : '') ||
      'No explanation provided.';

    const fallbackXai = buildFallbackXAI({
      scanType,
      verdict: classification,
      summary: summaryText,
      evidence: evidenceSummary,
      uncertaintyNote: uncertaintyDefault,
    });

    const xai = normalizeXAI(result.xai, fallbackXai, 'gemini');

    return {
      classification,
      explanation: xai.short_description,
      xai,
    };
  } catch (error) {
    console.error('Error analyzing content with Gemini API:', error);
    return {
      classification: DetectionStatus.ERROR,
      explanation:
        'An error occurred during analysis. The AI model might be unavailable or the content could not be processed.',
    };
  }
};

export const analyzeUrl = async (url: string): Promise<AnalysisResult> => {
  let fullUrl = url.trim();
  if (fullUrl && !/^https?:\/\//i.test(fullUrl)) {
    fullUrl = `http://${fullUrl}`;
  }

  const evidence = extractClientUrlEvidence(fullUrl);
  const evidenceLines = Object.entries(evidence).map(([k, v]) => `${k}: ${JSON.stringify(v)}`);

  const prompt = `You are an expert cybersecurity analyst and Explainable AI (XAI) engine specializing in detecting phishing URLs.
Analyze the URL and extracted structural evidence below, classify it as "Safe", "Suspicious", or "Phishing", and generate a grounded XAI explanation.

STRICT EVIDENCE RULES:
- Base your findings ONLY on the URL string and extracted structural evidence provided below.
- Do NOT fabricate domain registration age, WHOIS records, SSL certificate issuers, VirusTotal counts, or ML confidence percentages.
- In detailed_analysis.ml_prediction, state explicitly: "Unavailable — evaluated by Gemini semantic and URL structural analysis without a local ML model."
- In detailed_analysis.rule_based_and_intel, list only the observed structural checks (e.g., HTTPS usage, IP host, matched keywords, subdomain count) and note that live WHOIS/threat-intel lookups were not run here.
- In detailed_analysis.uncertainty_note, note that live page content and DNS/WHOIS telemetry were not fetched.

EXTRACTED URL EVIDENCE:
${JSON.stringify(evidence, null, 2)}

The URL to analyze is: \`${fullUrl}\``;

  return await runAnalysis(
    prompt,
    'URL',
    evidenceLines,
    'Evaluated URL string and structural properties only; live webpage content and external WHOIS/VirusTotal intelligence were not queried.',
  );
};

export const analyzeText = async (text: string): Promise<AnalysisResult> => {
  const evidence = extractClientTextEvidence(text);
  const evidenceLines = Object.entries(evidence).map(([k, v]) => `${k}: ${JSON.stringify(v)}`);

  const prompt = `You are an expert cybersecurity analyst and Explainable AI (XAI) engine specializing in SMS and email phishing detection.
Analyze the message text and extracted text evidence below, classify it as "Safe", "Suspicious", or "Phishing", and generate a grounded XAI explanation.

STRICT EVIDENCE RULES:
- Cite ONLY patterns, sender claims, links, and urgency/financial cues actually present in the supplied message.
- Do NOT fabricate email headers, SPF/DKIM results, or ML confidence scores when not provided.
- In detailed_analysis.ml_prediction, state explicitly: "Unavailable — evaluated by Gemini semantic analysis without a local ML classifier."
- In detailed_analysis.uncertainty_note, communicate clearly if the message is too short or lacks sender header/domain context to be definitive.

EXTRACTED TEXT EVIDENCE:
${JSON.stringify(evidence, null, 2)}

The text to analyze is:
"""
${text}
"""`;

  return await runAnalysis(
    prompt,
    'SMS/Email',
    evidenceLines,
    'Assessment is based on message text content only; full SMTP headers and carrier reputation were not verified.',
  );
};

export const analyzeInstagramProfile = async (profile: InstagramProfile): Promise<AnalysisResult> => {
  const evidence = extractClientInstagramEvidence(profile);
  const evidenceLines = Object.entries(evidence).map(([k, v]) => `${k}: ${JSON.stringify(v)}`);
  const missingFields = (evidence.missing_optional_fields as string[]) || [];
  const uncertainty =
    missingFields.length > 0
      ? `Optional profile fields (${missingFields.join(', ')}) were not provided; live Instagram API data was not fetched, so confidence is limited.`
      : 'Analysis relies on user-submitted profile metrics without live Instagram platform verification.';

  const prompt = `You are a social media security analyst and Explainable AI (XAI) engine specializing in detecting fake, bot, or impersonation Instagram accounts.
Classify the profile as "Safe" (likely genuine), "Suspicious" (red flags present), or "Phishing" (strong fake/bot/scam indicators), and provide a grounded XAI explanation.

STRICT EVIDENCE RULES:
- Evaluate ONLY the provided profile fields below. Do NOT invent follower counts, post history, account age, or verification status if marked "Not provided".
- In detailed_analysis.ml_prediction, state explicitly: "Unavailable — evaluated by Gemini behavioral/profile analysis without an ML classifier."
- If optional fields are missing, clearly state the resulting uncertainty in detailed_analysis.uncertainty_note.

EXTRACTED PROFILE EVIDENCE:
${JSON.stringify(evidence, null, 2)}`;

  return await runAnalysis(prompt, 'Instagram Profile', evidenceLines, uncertainty);
};
