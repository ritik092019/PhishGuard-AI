import type { XAIExplanation } from '../types';

export type FileVerdict = 'Safe' | 'Suspicious' | 'Malicious' | 'Unknown';

export interface FileVerificationInfo {
  detected_category: string;
  detected_label: string;
  mime_type: string;
  magic_hex: string;
  extension_mismatch: boolean;
  verified: boolean;
}

export interface EntropyInfo {
  overall_entropy: number;
  max_chunk_entropy: number;
  high_entropy_chunk_ratio: number;
  classification: 'normal' | 'elevated' | 'high';
}

export interface YaraMatch {
  rule: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  category: string;
  description: string;
  score: number;
  location: string;
  matched_identifiers: string[];
}

export interface DetectedThreat {
  rule: string;
  severity: string;
  category: string;
  description: string;
  location: string;
}

export interface VirusTotalResult {
  status: 'skipped_no_consent' | 'unavailable_no_key' | 'not_found' | 'checked' | 'error';
  message: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  reputation?: number | null;
  meaningful_name?: string | null;
  permalink: string | null;
}

export interface PeSectionInfo {
  name: string;
  virtual_size: number;
  raw_size: number;
  entropy: number;
}

export interface FileScanReport {
  filename: string;
  file_size_bytes: number;
  sha256: string;
  declared_extension: string;
  file_verification: FileVerificationInfo;
  entropy: EntropyInfo;
  metadata: Record<string, any>;
  yara_enabled: boolean;
  yara_matches: YaraMatch[];
  virustotal: VirusTotalResult;
  risk_score: number;
  verdict: FileVerdict;
  detected_threats: DetectedThreat[];
  suspicious_indicators: string[];
  recommended_actions: string[];
  static_analysis_only: boolean;
  temp_file_deleted: boolean;
  dashboard_event_id: number | null;
  xai?: XAIExplanation;
}

export interface FileScannerCapabilities {
  max_file_size_mb: number;
  max_file_size_bytes: number;
  supported_extensions: string[];
  yara_enabled: boolean;
  yara_rule_count: number;
  virustotal_configured: boolean;
  static_only: boolean;
}

export const SUPPORTED_FILE_EXTENSIONS = [
  '.pdf',
  '.exe',
  '.dll',
  '.apk',
  '.zip',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.docm',
  '.xlsm',
  '.pptm',
];

export const MAX_CLIENT_FILE_BYTES = 25 * 1024 * 1024;

export async function fetchFileScannerCapabilities(): Promise<FileScannerCapabilities | null> {
  try {
    const res = await fetch('/api/scan-file/capabilities');
    if (!res.ok) return null;
    return (await res.json()) as FileScannerCapabilities;
  } catch {
    return null;
  }
}

export async function scanUploadedFile(
  file: File,
  virustotalConsent: boolean,
): Promise<FileScanReport> {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('virustotal_consent', String(virustotalConsent));

  const res = await fetch('/api/scan-file', {
    method: 'POST',
    body: formData,
  });

  if (!res.ok) {
    let message = `File scan failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.detail) message = String(errBody.detail);
    } catch {
      // Keep default status message
    }
    throw new Error(message);
  }

  return (await res.json()) as FileScanReport;
}
