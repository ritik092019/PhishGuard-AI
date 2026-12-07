export enum DetectionStatus {
  SAFE = 'Safe',
  SUSPICIOUS = 'Suspicious',
  PHISHING = 'Phishing',
  NONE = 'None',
  ERROR = 'Error'
}

export interface AnalysisResult {
  classification: DetectionStatus;
  explanation: string;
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
