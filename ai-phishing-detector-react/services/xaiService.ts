import { Type } from '@google/genai';
import { gemini } from './geminiClient';
import { GEMINI_MODEL } from './geminiModel';
import { type InstagramProfile, type XAIDetailedAnalysis, type XAIExplanation } from '../types';

export const XAI_SCHEMA_PROPERTIES = {
  short_description: {
    type: Type.STRING,
    description:
      'A concise 2-3 sentence user-friendly summary explaining the detection verdict and primary reason.',
  },
  detailed_analysis: {
    type: Type.OBJECT,
    properties: {
      verdict_reasoning: {
        type: Type.STRING,
        description: 'Why the system generated this verdict based strictly on observed evidence.',
      },
      detected_threats: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Concrete threats detected (empty array if none).',
      },
      suspicious_indicators: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Suspicious patterns or anomalies found.',
      },
      supporting_evidence: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Extracted features, metadata, or structural facts observed.',
      },
      ml_prediction: {
        type: Type.STRING,
        description:
          'Actual ML prediction & confidence score if available, or an explicit statement that no ML score was available.',
      },
      rule_based_and_intel: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Rule-based findings and threat intelligence results (never fabricated).',
      },
      risk_score_factors: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Factors contributing to the overall risk assessment.',
      },
      potential_consequences: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Potential security consequences if the user trusts or interacts with the target.',
      },
      recommended_actions: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Practical preventive steps the user should take.',
      },
      uncertainty_note: {
        type: Type.STRING,
        description: 'Clear statement of limitations or uncertainty when evidence is incomplete.',
      },
    },
    required: [
      'verdict_reasoning',
      'detected_threats',
      'suspicious_indicators',
      'supporting_evidence',
      'ml_prediction',
      'rule_based_and_intel',
      'risk_score_factors',
      'potential_consequences',
      'recommended_actions',
    ],
  },
};

export const XAI_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: XAI_SCHEMA_PROPERTIES,
  required: ['short_description', 'detailed_analysis'],
};

const SUSPICIOUS_URL_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'secure',
  'account',
  'update',
  'confirm',
  'password',
  'banking',
  'wallet',
  'kyc',
  'otp',
  'suspended',
  'free',
  'gift',
];

export function extractClientUrlEvidence(rawUrl: string): Record<string, unknown> {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    const lower = rawUrl.toLowerCase();
    const matchedKeywords = SUSPICIOUS_URL_KEYWORDS.filter((kw) => lower.includes(kw));
    const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    const dotCount = host.split('.').length - 1;

    return {
      url: rawUrl,
      protocol: parsed.protocol,
      uses_https: parsed.protocol === 'https:',
      hostname: host,
      pathname: parsed.pathname || '/',
      has_query_params: Boolean(parsed.search),
      url_length: rawUrl.length,
      subdomain_count: Math.max(0, dotCount - 1),
      hyphen_count_in_host: (host.match(/-/g) || []).length,
      contains_at_symbol: rawUrl.includes('@'),
      uses_ip_address: isIpHost,
      matched_keywords: matchedKeywords,
    };
  } catch {
    return {
      url: rawUrl,
      parse_error: true,
      url_length: rawUrl.length,
    };
  }
}

export function extractClientTextEvidence(text: string): Record<string, unknown> {
  const urls = text.match(/https?:\/\/[^\s<>'"]+/gi) || [];
  const lower = text.toLowerCase();
  const urgencyTerms = ['urgent', 'immediately', 'suspended', 'locked', 'expire', 'verify', 'kyc', 'otp', 'winner', 'prize']
    .filter((t) => lower.includes(t));
  return {
    character_count: text.length,
    word_count: text.trim().split(/\s+/).filter(Boolean).length,
    embedded_urls: urls.slice(0, 10),
    embedded_url_count: urls.length,
    matched_urgency_or_scam_terms: urgencyTerms,
  };
}

export function extractClientInstagramEvidence(profile: InstagramProfile): Record<string, unknown> {
  const providedFields = [
    'username',
    profile.posts ? 'posts' : null,
    profile.followers ? 'followers' : null,
    profile.following ? 'following' : null,
    profile.bio ? 'bio' : null,
    'isPrivate',
  ].filter(Boolean);

  return {
    username: `@${profile.username}`,
    posts_count: profile.posts || 'Not provided',
    followers_count: profile.followers || 'Not provided',
    following_count: profile.following || 'Not provided',
    bio_provided: Boolean(profile.bio.trim()),
    bio_text: profile.bio || 'Not provided',
    is_private: profile.isPrivate,
    provided_fields: providedFields,
    missing_optional_fields: ['posts', 'followers', 'following', 'bio'].filter(
      (f) => !providedFields.includes(f),
    ),
  };
}

function toStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val.map((item) => String(item).trim()).filter(Boolean);
}

export function normalizeXAI(
  raw: unknown,
  fallback: XAIExplanation,
  generatedBy: 'gemini' | 'deterministic_fallback' = 'gemini',
): XAIExplanation {
  if (!raw || typeof raw !== 'object') return fallback;
  const obj = raw as Record<string, unknown>;
  const shortDesc =
    typeof obj.short_description === 'string' && obj.short_description.trim()
      ? obj.short_description.trim()
      : fallback.short_description;

  const rawDetailed =
    obj.detailed_analysis && typeof obj.detailed_analysis === 'object'
      ? (obj.detailed_analysis as Record<string, unknown>)
      : {};

  const detailed: XAIDetailedAnalysis = {
    verdict_reasoning:
      typeof rawDetailed.verdict_reasoning === 'string' && rawDetailed.verdict_reasoning.trim()
        ? rawDetailed.verdict_reasoning.trim()
        : fallback.detailed_analysis.verdict_reasoning,
    detected_threats: toStringArray(rawDetailed.detected_threats),
    suspicious_indicators: toStringArray(rawDetailed.suspicious_indicators),
    supporting_evidence: toStringArray(rawDetailed.supporting_evidence),
    ml_prediction:
      typeof rawDetailed.ml_prediction === 'string' && rawDetailed.ml_prediction.trim()
        ? rawDetailed.ml_prediction.trim()
        : fallback.detailed_analysis.ml_prediction,
    rule_based_and_intel: toStringArray(rawDetailed.rule_based_and_intel),
    risk_score_factors: toStringArray(rawDetailed.risk_score_factors),
    potential_consequences:
      toStringArray(rawDetailed.potential_consequences).length > 0
        ? toStringArray(rawDetailed.potential_consequences)
        : fallback.detailed_analysis.potential_consequences,
    recommended_actions:
      toStringArray(rawDetailed.recommended_actions).length > 0
        ? toStringArray(rawDetailed.recommended_actions)
        : fallback.detailed_analysis.recommended_actions,
    uncertainty_note:
      typeof rawDetailed.uncertainty_note === 'string' && rawDetailed.uncertainty_note.trim()
        ? rawDetailed.uncertainty_note.trim()
        : fallback.detailed_analysis.uncertainty_note ?? null,
  };

  return {
    short_description: shortDesc,
    detailed_analysis: detailed,
    generated_by: generatedBy,
  };
}

export function buildFallbackXAI(params: {
  scanType: string;
  verdict: string;
  summary: string;
  evidence?: string[];
  indicators?: string[];
  uncertaintyNote?: string;
}): XAIExplanation {
  const isDanger = params.verdict === 'Phishing' || params.verdict === 'Malicious';
  const isWarn = params.verdict === 'Suspicious';

  return {
    short_description:
      params.summary ||
      `This ${params.scanType} scan returned a ${params.verdict} verdict based on available evidence.`,
    detailed_analysis: {
      verdict_reasoning:
        params.summary || `Evaluated ${params.scanType} input and assigned verdict ${params.verdict}.`,
      detected_threats: isDanger && params.indicators?.length ? params.indicators : [],
      suspicious_indicators: params.indicators ?? [],
      supporting_evidence: params.evidence ?? [],
      ml_prediction: 'Unavailable — no local ML classifier score was generated for this scan.',
      rule_based_and_intel: params.evidence ?? [],
      risk_score_factors: params.indicators?.length
        ? params.indicators
        : ['No elevated risk factors observed in available input.'],
      potential_consequences: isDanger
        ? ['Credential theft, phishing deception, or malicious payload exposure.']
        : isWarn
        ? ['Potential social engineering or unverified risk if trusted without verification.']
        : ['Low apparent risk from inspected signals; standard verification still applies.'],
      recommended_actions: isDanger
        ? ['Do not open, execute, or submit sensitive information.', 'Verify via an official channel instead.']
        : isWarn
        ? ['Exercise caution and confirm authenticity before interacting.']
        : ['Verify domain/sender details before entering sensitive credentials.'],
      uncertainty_note: params.uncertaintyNote ?? null,
    },
    generated_by: 'deterministic_fallback',
  };
}

/**
 * Generate a Gemini-readable XAI explanation strictly from pre-computed detection evidence
 * (e.g., static malware analysis results from the FastAPI backend).
 */
export async function generateXAIWithGemini(
  evidence: Record<string, unknown>,
  fallback: XAIExplanation,
): Promise<XAIExplanation> {
  const prompt = `You are OminiShield's Explainable AI (XAI) security analyst.
Given ONLY the factual detection evidence JSON below, produce a clear Short Description (2-3 sentences) and a comprehensive Detailed Analysis.

STRICT ANTI-FABRICATION RULES:
- Base every claim strictly on the supplied JSON evidence.
- Do NOT invent YARA matches, VirusTotal scores, ML probabilities, domain ages, or metadata that are not present.
- If ML score or external reputation was not run / unavailable, state that explicitly in ml_prediction / rule_based_and_intel.
- Clearly communicate uncertainty in uncertainty_note when evidence is limited or inconclusive.

EVIDENCE JSON:
${JSON.stringify(evidence)}`;

  try {
    const response = await gemini.models.generateContent({
      model: GEMINI_MODEL,
      contents: prompt,
      config: {
        responseMimeType: 'application/json',
        responseSchema: XAI_RESPONSE_SCHEMA,
        temperature: 0.1,
      },
    });
    const parsed = JSON.parse(response.text.trim());
    return normalizeXAI(parsed, fallback, 'gemini');
  } catch (err) {
    console.warn('Gemini XAI generation failed, preserving grounded fallback:', err);
    return fallback;
  }
}
