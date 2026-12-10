export enum DetectionStatus {
  SAFE = 'Safe',
  SUSPICIOUS = 'Suspicious',
  PHISHING = 'Phishing',
  NONE = 'None',
  ERROR = 'Error'
}

export interface XAIDetailedAnalysis {
  verdict_reasoning: string;
  detected_threats: string[];
  suspicious_indicators: string[];
  supporting_evidence: string[];
  ml_prediction: string;
  rule_based_and_intel: string[];
  risk_score_factors: string[];
  potential_consequences: string[];
  recommended_actions: string[];
  uncertainty_note?: string | null;
}

export interface XAIExplanation {
  short_description: string;
  detailed_analysis: XAIDetailedAnalysis;
  generated_by?: 'gemini' | 'deterministic_fallback';
}

export interface AnalysisResult {
  classification: DetectionStatus;
  explanation: string;
  xai?: XAIExplanation;
}

export interface InstagramProfile {
  username: string;
  posts: string;
  followers: string;
  following: string;
  bio: string;
  isPrivate: boolean;
}

export interface ChatMessage {
    role: 'user' | 'model';
    content: string;
}
