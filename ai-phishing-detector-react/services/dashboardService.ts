import { DetectionStatus } from '../types';

export type ActivityPeriod = 'daily' | 'weekly' | 'monthly';

export interface DashboardOverview {
  total_scans: number;
  threats_detected: number;
  confirmed_phishing: number;
  suspicious_count: number;
  websites_blocked: number;
  protection_score: number | null;
  live_protection_status: 'active' | 'partial' | 'standby';
  live_protection_label: string;
  average_risk_score: number | null;
}

export interface ActivityPoint {
  label: string;
  full_label: string;
  scans: number;
  threats: number;
}

export interface ThreatActivityData {
  period: ActivityPeriod;
  points: ActivityPoint[];
  total_in_period: number;
  threats_in_period: number;
}

export interface ThreatDistributionItem {
  key: string;
  label: string;
  color: string;
  count: number;
  percentage: number;
}

export interface ThreatDistributionData {
  total_threats: number;
  items: ThreatDistributionItem[];
}

export interface ScanEventRecord {
  id: number;
  created_at: string;
  scan_type: 'url' | 'email' | 'sms' | 'qr' | 'instagram' | 'file';
  source: string;
  target: string;
  verdict: 'Safe' | 'Suspicious' | 'Phishing' | 'Malicious' | 'Unknown' | 'Error';
  is_phishing: boolean;
  severity: 'low' | 'medium' | 'high' | 'critical';
  action_taken: string;
  risk_score: number | null;
  confidence: number | null;
  domain_reputation_risk: number | null;
  url_structure_risk: number | null;
  brand_impersonation_risk: number | null;
  ml_phishing_score: number | null;
  indicators: string[];
  explanation: string;
  details: Record<string, unknown>;
}

export interface ExtensionStatusData {
  connection_state: 'connected' | 'standby' | 'degraded' | 'disconnected';
  status_label: string;
  backend_online: boolean;
  model_loaded: boolean;
  endpoint: string;
  extension_recently_active: boolean;
  last_seen_at: string | null;
  extension_version: string | null;
  total_scanned: number;
  blocked_count: number;
  blurred_count: number;
  threats_detected: number;
}

export interface DashboardSummary {
  overview: DashboardOverview;
  activity: ThreatActivityData;
  distribution: ThreatDistributionData;
  recent_events: ScanEventRecord[];
  selected_risk: ScanEventRecord | null;
  extension_status: ExtensionStatusData;
}

export interface ScanHistoryResponse {
  total: number;
  limit: number;
  offset: number;
  items: ScanEventRecord[];
}

export interface RecordScanInput {
  scan_type: 'url' | 'email' | 'sms' | 'qr' | 'instagram' | 'file';
  source: string;
  target: string;
  verdict: DetectionStatus | string;
  explanation?: string;
  indicators?: string[];
  details?: Record<string, unknown>;
}

const API_BASE = '/api/dashboard';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody?.detail) message = String(errBody.detail);
    } catch {
      // Keep status message
    }
    throw new Error(message);
  }
  return response.json() as Promise<T>;
}

export function fetchDashboardSummary(period: ActivityPeriod = 'weekly', eventLimit = 10): Promise<DashboardSummary> {
  return fetchJson<DashboardSummary>(`${API_BASE}/summary?period=${encodeURIComponent(period)}&event_limit=${eventLimit}`);
}

export function fetchThreatActivity(period: ActivityPeriod): Promise<ThreatActivityData> {
  return fetchJson<ThreatActivityData>(`${API_BASE}/activity?period=${encodeURIComponent(period)}`);
}

export function fetchScanHistory(params: {
  search?: string;
  scan_type?: string;
  verdict?: string;
  source?: string;
  limit?: number;
  offset?: number;
}): Promise<ScanHistoryResponse> {
  const query = new URLSearchParams();
  if (params.search) query.set('search', params.search);
  if (params.scan_type && params.scan_type !== 'all') query.set('scan_type', params.scan_type);
  if (params.verdict && params.verdict !== 'all') query.set('verdict', params.verdict);
  if (params.source && params.source !== 'all') query.set('source', params.source);
  query.set('limit', String(params.limit ?? 25));
  query.set('offset', String(params.offset ?? 0));
  return fetchJson<ScanHistoryResponse>(`${API_BASE}/history?${query.toString()}`);
}

/**
 * Fire-and-forget telemetry call from existing web scanners.
 * Never throws so scanner UI and verdicts remain unaffected if the backend is offline.
 */
export async function recordScanEvent(input: RecordScanInput): Promise<void> {
  if (input.verdict === DetectionStatus.ERROR || input.verdict === DetectionStatus.NONE) {
    return;
  }
  try {
    await fetch(`${API_BASE}/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scan_type: input.scan_type,
        source: input.source,
        target: input.target,
        verdict: input.verdict,
        is_phishing: input.verdict === DetectionStatus.PHISHING,
        explanation: input.explanation ?? '',
        indicators: input.indicators ?? [],
        details: input.details ?? {},
      }),
      keepalive: true,
    });
  } catch {
    // Silent fallback when dashboard backend is not running
  }
}
