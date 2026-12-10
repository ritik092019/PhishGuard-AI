import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { type AnalysisResult, DetectionStatus, type XAIExplanation } from '../types';
import { type ScanEventRecord } from './dashboardService';
import { type FileScanReport } from './fileScannerService';

export type ReportSeverity = 'Low' | 'Medium' | 'High' | 'Critical' | 'Unknown';

export interface ThreatEntry {
  name: string;
  severity: string;
  category: string;
  description: string;
}

export interface EvidenceEntry {
  label: string;
  value: string;
}

export interface UnifiedPdfReportData {
  reportId: string;
  scanTimestamp: string;
  moduleName: string;
  scanType: string;
  source: string;
  analyzedTarget: string;
  verdict: string;
  severity: ReportSeverity;
  riskScore: number | null;
  confidenceScore: number | null;
  shortDescription: string;
  verdictReasoning: string;
  detectedThreats: ThreatEntry[];
  suspiciousIndicators: string[];
  supportingEvidence: EvidenceEntry[];
  mlPrediction: string;
  threatIntel: string[];
  riskScoreFactors: string[];
  potentialConsequences: string[];
  recommendedActions: string[];
  uncertaintyNote: string | null;
}

const RGB_DARK_HEADER: [number, number, number] = [14, 22, 18];
const RGB_ACCENT: [number, number, number] = [34, 197, 94];
const RGB_TEXT: [number, number, number] = [24, 32, 28];
const RGB_MUTED: [number, number, number] = [92, 107, 98];
const RGB_BORDER: [number, number, number] = [212, 220, 215];
const RGB_SURFACE: [number, number, number] = [246, 249, 247];

const VERDICT_COLORS: Record<string, { bg: [number, number, number]; fg: [number, number, number] }> = {
  Safe: { bg: [220, 252, 231], fg: [21, 128, 61] },
  Suspicious: { bg: [254, 243, 199], fg: [180, 83, 9] },
  Phishing: { bg: [254, 226, 226], fg: [185, 28, 28] },
  Malicious: { bg: [254, 226, 226], fg: [185, 28, 28] },
  Unknown: { bg: [226, 232, 240], fg: [71, 85, 105] },
  Error: { bg: [254, 226, 226], fg: [153, 27, 27] },
};

export function generateReportId(): string {
  const now = new Date();
  const datePart = now.toISOString().slice(0, 10).replace(/-/g, '');
  const rand = Math.random().toString(36).substring(2, 8).toUpperCase();
  return `OSR-${datePart}-${rand}`;
}

/**
 * Redact sensitive credentials, tokens, query secrets, and payment-card-like numbers
 * before embedding scanned content in an exported PDF report.
 */
export function redactSensitiveText(input: string): string {
  if (!input) return '';
  let out = input;

  // Redact sensitive URL query parameters
  out = out.replace(
    /([?&](?:token|access_token|auth|password|passwd|pwd|secret|api_key|apikey|key|otp|code|pin|session|sid)=)([^&\s#]+)/gi,
    '$1[REDACTED]',
  );

  // Redact Bearer tokens and common API key prefixes
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-]{8,}/gi, '$1[REDACTED]');
  out = out.replace(/\b(?:AIza|sk-|AQ\.)[A-Za-z0-9._\-]{10,}\b/g, '[REDACTED_API_KEY]');

  // Redact explicit password / OTP / PIN assignments in text
  out = out.replace(
    /\b(password|passcode|otp|pin|cvv)\s*[:=]\s*([^\s,;]+)/gi,
    '$1: [REDACTED]',
  );

  // Mask 13-19 digit card/account numbers while preserving last 4 digits
  out = out.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return match;
    return `****-****-****-${digits.slice(-4)}`;
  });

  return out;
}

function deriveSeverityFromVerdict(verdict: string, riskScore: number | null): ReportSeverity {
  const v = verdict.toLowerCase();
  if (v === 'malicious' || v === 'phishing') {
    return riskScore !== null && riskScore >= 85 ? 'Critical' : 'High';
  }
  if (v === 'suspicious') return 'Medium';
  if (v === 'unknown') return 'Unknown';
  return 'Low';
}

function getFallbackActions(verdict: string): string[] {
  const v = verdict.toLowerCase();
  if (v === 'phishing' || v === 'malicious') {
    return [
      'Do not open, execute, or enter credentials on the analyzed target.',
      'Quarantine or block the artifact and notify your security team if received via email or chat.',
      'Verify any urgent request independently through an official website or trusted phone number.',
    ];
  }
  if (v === 'suspicious') {
    return [
      'Treat the target with caution and inspect it in an isolated environment before trusting it.',
      'Avoid submitting passwords, OTP codes, or payment information.',
    ];
  }
  if (v === 'unknown') {
    return [
      'Avoid executing or trusting unrecognized content until its origin is verified.',
    ];
  }
  return [
    'No immediate threat was detected, though automated analysis is not a 100% guarantee.',
    'Continue checking HTTPS status, domain spelling, and sender identity before sharing sensitive data.',
  ];
}

function getFallbackConsequences(verdict: string): string[] {
  const v = verdict.toLowerCase();
  if (v === 'phishing' || v === 'malicious') {
    return [
      'Credential harvesting, unauthorized account takeover, or session hijacking.',
      'Potential malware infection, data exfiltration, or financial fraud.',
    ];
  }
  if (v === 'suspicious') {
    return [
      'Possible exposure to social engineering or deceptive redirects if interacted with.',
    ];
  }
  if (v === 'unknown') {
    return [
      'Risk remains unverified due to insufficient deterministic indicators.',
    ];
  }
  return [
    'Low apparent risk based on inspected static/semantic signals.',
  ];
}

export function buildReportFromAnalysisResult(params: {
  moduleName: string;
  scanType: string;
  source: string;
  target: string;
  result: AnalysisResult;
  extraEvidence?: EvidenceEntry[];
}): UnifiedPdfReportData {
  const { moduleName, scanType, source, target, result, extraEvidence = [] } = params;
  const verdict = result.classification;
  const xai: XAIExplanation | undefined = result.xai;
  const detailed = xai?.detailed_analysis;

  const detectedThreats: ThreatEntry[] = (detailed?.detected_threats ?? []).map((desc) => ({
    name: `${moduleName} Finding`,
    severity: verdict === DetectionStatus.PHISHING ? 'High' : 'Medium',
    category: scanType.toUpperCase(),
    description: redactSensitiveText(desc),
  }));

  const evidenceRows: EvidenceEntry[] = [
    ...extraEvidence.map((e) => ({ label: e.label, value: redactSensitiveText(e.value) })),
    ...(detailed?.supporting_evidence ?? []).map((line, i) => {
      const colonIdx = line.indexOf(':');
      if (colonIdx > 0 && colonIdx < 36) {
        return {
          label: line.slice(0, colonIdx).trim(),
          value: redactSensitiveText(line.slice(colonIdx + 1).trim()),
        };
      }
      return { label: `Evidence #${i + 1}`, value: redactSensitiveText(line) };
    }),
  ];

  return {
    reportId: generateReportId(),
    scanTimestamp: new Date().toISOString(),
    moduleName,
    scanType,
    source,
    analyzedTarget: redactSensitiveText(target),
    verdict,
    severity: deriveSeverityFromVerdict(verdict, null),
    riskScore: null,
    confidenceScore: null,
    shortDescription: redactSensitiveText(xai?.short_description || result.explanation),
    verdictReasoning: redactSensitiveText(
      detailed?.verdict_reasoning || result.explanation || 'Evaluated using Gemini AI analysis.',
    ),
    detectedThreats,
    suspiciousIndicators: (detailed?.suspicious_indicators ?? []).map(redactSensitiveText),
    supportingEvidence: evidenceRows,
    mlPrediction:
      detailed?.ml_prediction ||
      'Unavailable — evaluated via Gemini semantic/structural analysis without a local ML classifier.',
    threatIntel: (detailed?.rule_based_and_intel ?? []).map(redactSensitiveText),
    riskScoreFactors: (detailed?.risk_score_factors ?? []).map(redactSensitiveText),
    potentialConsequences:
      detailed?.potential_consequences?.length
        ? detailed.potential_consequences.map(redactSensitiveText)
        : getFallbackConsequences(verdict),
    recommendedActions:
      detailed?.recommended_actions?.length
        ? detailed.recommended_actions.map(redactSensitiveText)
        : getFallbackActions(verdict),
    uncertaintyNote: detailed?.uncertainty_note ? redactSensitiveText(detailed.uncertainty_note) : null,
  };
}

export function buildReportFromFileScan(report: FileScanReport): UnifiedPdfReportData {
  const xai = report.xai;
  const detailed = xai?.detailed_analysis;
  const vt = report.virustotal;

  const detectedThreats: ThreatEntry[] = report.detected_threats.map((t) => ({
    name: t.rule,
    severity: t.severity.toUpperCase(),
    category: t.category,
    description: redactSensitiveText(t.description),
  }));

  const evidenceRows: EvidenceEntry[] = [
    { label: 'Filename', value: report.filename },
    { label: 'SHA-256 Hash', value: report.sha256 },
    { label: 'File Size', value: `${report.file_size_bytes.toLocaleString()} bytes` },
    { label: 'Declared Extension', value: report.declared_extension },
    {
      label: 'Verified File Type',
      value: `${report.file_verification.detected_label} (${report.file_verification.mime_type})`,
    },
    {
      label: 'Extension Match',
      value: report.file_verification.extension_mismatch
        ? 'MISMATCH DETECTED'
        : report.file_verification.verified
        ? 'Verified'
        : 'Unrecognized header',
    },
    {
      label: 'Shannon Entropy',
      value: `${report.entropy.overall_entropy.toFixed(3)} / 8.000 (${report.entropy.classification}; max 4KB block ${report.entropy.max_chunk_entropy.toFixed(3)})`,
    },
    { label: 'YARA Engine', value: report.yara_enabled ? `Enabled (${report.yara_matches.length} matches)` : 'Disabled' },
    { label: 'Execution Safety', value: 'Static analysis only · Temporary file deleted' },
  ];

  if (report.metadata && typeof report.metadata === 'object') {
    for (const [k, v] of Object.entries(report.metadata)) {
      if (v === null || v === undefined || v === '' || (Array.isArray(v) && v.length === 0)) continue;
      if (k === 'sections' && Array.isArray(v)) {
        evidenceRows.push({
          label: 'PE Sections',
          value: v.map((s: any) => `${s.name} (entropy ${s.entropy})`).join(', '),
        });
      } else {
        const formatted = Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v);
        evidenceRows.push({ label: `Metadata: ${k}`, value: redactSensitiveText(formatted.slice(0, 300)) });
      }
    }
  }

  const threatIntel: string[] = [
    `VirusTotal SHA-256 lookup: ${vt.message}`,
    ...(vt.status === 'checked'
      ? [
          `VirusTotal breakdown — Malicious: ${vt.malicious}, Suspicious: ${vt.suspicious}, Harmless: ${vt.harmless}, Undetected: ${vt.undetected} (Total: ${vt.total_engines})`,
        ]
      : []),
    ...(detailed?.rule_based_and_intel ?? []),
  ];

  return {
    reportId: generateReportId(),
    scanTimestamp: new Date().toISOString(),
    moduleName: 'File & Malware Scanner',
    scanType: 'file',
    source: 'OminiShield Static Malware Analyzer',
    analyzedTarget: `${report.filename} (SHA-256: ${report.sha256})`,
    verdict: report.verdict,
    severity: deriveSeverityFromVerdict(report.verdict, report.risk_score),
    riskScore: report.risk_score,
    confidenceScore: null,
    shortDescription:
      xai?.short_description ||
      `Static analysis of ${report.filename} returned a ${report.verdict} verdict with a risk score of ${report.risk_score}/100.`,
    verdictReasoning:
      detailed?.verdict_reasoning ||
      `Static YARA rules, magic-byte header verification, Shannon entropy profiling, and optional SHA-256 intelligence produced a risk score of ${report.risk_score}/100.`,
    detectedThreats,
    suspiciousIndicators: report.suspicious_indicators.map(redactSensitiveText),
    supportingEvidence: evidenceRows,
    mlPrediction:
      detailed?.ml_prediction ||
      'Unavailable — static YARA signatures, entropy analysis, structural metadata, and optional VirusTotal hash intelligence were used.',
    threatIntel: Array.from(new Set(threatIntel.map(redactSensitiveText))),
    riskScoreFactors: detailed?.risk_score_factors?.length
      ? detailed.risk_score_factors
      : [`Calculated static risk score: ${report.risk_score}/100`],
    potentialConsequences:
      detailed?.potential_consequences?.length
        ? detailed.potential_consequences
        : getFallbackConsequences(report.verdict),
    recommendedActions:
      report.recommended_actions.length > 0
        ? report.recommended_actions
        : getFallbackActions(report.verdict),
    uncertaintyNote:
      detailed?.uncertainty_note ||
      (vt.status === 'skipped_no_consent'
        ? 'External VirusTotal hash reputation lookup was skipped because user consent was not granted.'
        : null),
  };
}

export function buildReportFromDashboardRecord(record: ScanEventRecord): UnifiedPdfReportData {
  const xai = (record.details?.xai as XAIExplanation | undefined) ?? undefined;
  const detailed = xai?.detailed_analysis;

  const evidenceRows: EvidenceEntry[] = [
    { label: 'Record ID', value: `#${record.id}` },
    { label: 'Scan Type', value: record.scan_type.toUpperCase() },
    { label: 'Detection Source', value: record.source },
    { label: 'Action Taken', value: record.action_taken },
  ];

  if (record.domain_reputation_risk !== null) {
    evidenceRows.push({ label: 'Domain Reputation Risk', value: `${Math.round(record.domain_reputation_risk)}/100` });
  }
  if (record.url_structure_risk !== null) {
    evidenceRows.push({ label: 'URL Structure Risk', value: `${Math.round(record.url_structure_risk)}/100` });
  }
  if (record.brand_impersonation_risk !== null) {
    evidenceRows.push({ label: 'Brand Impersonation Risk', value: `${Math.round(record.brand_impersonation_risk)}/100` });
  }
  if (record.ml_phishing_score !== null) {
    evidenceRows.push({ label: 'ML Phishing Score', value: `${Math.round(record.ml_phishing_score)}/100` });
  }

  for (const [k, v] of Object.entries(record.details || {})) {
    if (k === 'xai' || v === null || v === undefined) continue;
    const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v);
    evidenceRows.push({ label: k, value: redactSensitiveText(valStr.slice(0, 260)) });
  }

  const sevMap: Record<string, ReportSeverity> = {
    low: 'Low',
    medium: 'Medium',
    high: 'High',
    critical: 'Critical',
  };

  return {
    reportId: `OSR-DB-${record.id}`,
    scanTimestamp: record.created_at,
    moduleName: `Security Dashboard (${record.scan_type.toUpperCase()})`,
    scanType: record.scan_type,
    source: record.source,
    analyzedTarget: redactSensitiveText(record.target),
    verdict: record.verdict,
    severity: sevMap[record.severity] || deriveSeverityFromVerdict(record.verdict, record.risk_score),
    riskScore: record.risk_score,
    confidenceScore: record.confidence,
    shortDescription: redactSensitiveText(
      xai?.short_description ||
        record.explanation ||
        `Persisted ${record.scan_type.toUpperCase()} scan recorded a ${record.verdict} verdict.`,
    ),
    verdictReasoning: redactSensitiveText(
      detailed?.verdict_reasoning || record.explanation || 'Evaluated and persisted by OminiShield.',
    ),
    detectedThreats: (detailed?.detected_threats ?? (record.is_phishing ? record.indicators : [])).map((d) => ({
      name: 'Threat Indicator',
      severity: sevMap[record.severity] || 'High',
      category: record.scan_type.toUpperCase(),
      description: redactSensitiveText(d),
    })),
    suspiciousIndicators: (detailed?.suspicious_indicators ?? record.indicators).map(redactSensitiveText),
    supportingEvidence: evidenceRows,
    mlPrediction:
      detailed?.ml_prediction ||
      (record.ml_phishing_score !== null
        ? `ML phishing probability: ${Math.round(record.ml_phishing_score)}%${
            record.confidence !== null ? ` (confidence ${Math.round(record.confidence)}%)` : ''
          }.`
        : 'Unavailable — no ML probability score was recorded for this event.'),
    threatIntel: (detailed?.rule_based_and_intel ?? []).map(redactSensitiveText),
    riskScoreFactors:
      detailed?.risk_score_factors?.length
        ? detailed.risk_score_factors.map(redactSensitiveText)
        : record.risk_score !== null
        ? [`Recorded overall risk score: ${Math.round(record.risk_score)}/100`]
        : ['Numeric risk breakdown unavailable for this scan type.'],
    potentialConsequences:
      detailed?.potential_consequences?.length
        ? detailed.potential_consequences.map(redactSensitiveText)
        : getFallbackConsequences(record.verdict),
    recommendedActions:
      detailed?.recommended_actions?.length
        ? detailed.recommended_actions.map(redactSensitiveText)
        : getFallbackActions(record.verdict),
    uncertaintyNote: detailed?.uncertainty_note ? redactSensitiveText(detailed.uncertainty_note) : null,
  };
}

export function buildPdfFilename(data: UnifiedPdfReportData): string {
  const typeSlug = data.scanType.replace(/[^a-z0-9]+/gi, '-').toUpperCase();
  const targetSlug =
    data.analyzedTarget
      .replace(/^https?:\/\//i, '')
      .replace(/[^a-z0-9]+/gi, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 32) || 'scan';
  const dt = new Date(data.scanTimestamp);
  const stamp = Number.isNaN(dt.getTime())
    ? new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)
    : `${dt.getFullYear()}${String(dt.getMonth() + 1).padStart(2, '0')}${String(dt.getDate()).padStart(2, '0')}-${String(
        dt.getHours(),
      ).padStart(2, '0')}${String(dt.getMinutes()).padStart(2, '0')}${String(dt.getSeconds()).padStart(2, '0')}`;
  return `OminiShield-${typeSlug}-Report-${targetSlug}-${stamp}.pdf`;
}

function drawShieldLogo(doc: jsPDF, x: number, y: number, size: number) {
  // Vector badge + shield emblem
  doc.setFillColor(28, 46, 35);
  doc.setDrawColor(74, 222, 128);
  doc.setLineWidth(0.5);
  doc.roundedRect(x, y, size, size, 2.2, 2.2, 'FD');

  // Inner shield polygon
  const cx = x + size / 2;
  const topY = y + size * 0.2;
  const midY = y + size * 0.56;
  const botY = y + size * 0.82;
  const halfW = size * 0.26;

  doc.setDrawColor(161, 240, 182);
  doc.setLineWidth(0.6);
  doc.lines(
    [
      [halfW, size * 0.1],
      [0, midY - topY - size * 0.1],
      [-halfW, botY - midY],
      [-halfW, -(botY - midY)],
      [0, -(midY - topY - size * 0.1)],
    ],
    cx,
    topY,
    [1, 1],
    'S',
    true,
  );

  // Checkmark inside shield
  doc.setLineWidth(0.65);
  doc.line(cx - size * 0.1, y + size * 0.52, cx - size * 0.02, y + size * 0.6);
  doc.line(cx - size * 0.02, y + size * 0.6, cx + size * 0.12, y + size * 0.43);
}

function drawPageChrome(doc: jsPDF, data: UnifiedPdfReportData, pageNum: number, totalPages: number) {
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 15;

  if (pageNum === 1) {
    // Full executive header on Page 1
    doc.setFillColor(...RGB_DARK_HEADER);
    doc.rect(0, 0, pageWidth, 32, 'F');
    doc.setFillColor(...RGB_ACCENT);
    doc.rect(0, 32, pageWidth, 1, 'F');

    drawShieldLogo(doc, margin, 7, 16);

    doc.setTextColor(245, 250, 246);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(17);
    doc.text('OminiShield', margin + 20, 14.5);

    doc.setTextColor(161, 240, 182);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.text('Cybersecurity Threat & Malware Analysis Report', margin + 20, 21);

    doc.setTextColor(203, 213, 207);
    doc.setFontSize(8.2);
    doc.text(`Report ID: ${data.reportId}`, pageWidth - margin, 13.5, { align: 'right' });
    const formattedDate = new Date(data.scanTimestamp).toLocaleString();
    doc.text(`Generated: ${formattedDate}`, pageWidth - margin, 19.5, { align: 'right' });
    doc.text(`Module: ${data.moduleName}`, pageWidth - margin, 25.5, { align: 'right' });
  } else {
    // Compact running header on continuation pages
    doc.setFillColor(...RGB_DARK_HEADER);
    doc.rect(0, 0, pageWidth, 15, 'F');
    doc.setFillColor(...RGB_ACCENT);
    doc.rect(0, 15, pageWidth, 0.6, 'F');

    drawShieldLogo(doc, margin, 3.2, 8.5);
    doc.setTextColor(241, 245, 241);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.text('OminiShield Security Report', margin + 11.5, 9.2);

    doc.setTextColor(180, 194, 185);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.text(`${data.reportId} · ${data.moduleName}`, pageWidth - margin, 9.2, { align: 'right' });
  }

  // Footer on every page
  doc.setDrawColor(...RGB_BORDER);
  doc.setLineWidth(0.3);
  doc.line(margin, pageHeight - 14, pageWidth - margin, pageHeight - 14);

  doc.setTextColor(...RGB_MUTED);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.8);
  doc.text(
    'OminiShield Security Platform · Sensitive values redacted · For security review only',
    margin,
    pageHeight - 8.5,
  );
  doc.text(`Page ${pageNum} of ${totalPages}`, pageWidth - margin, pageHeight - 8.5, { align: 'right' });
}

export function generateSecurityPdfReport(data: UnifiedPdfReportData): string {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 15;
  const contentWidth = pageWidth - margin * 2;
  const bottomLimit = pageHeight - 20;

  let y = 40; // Below Page 1 header

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > bottomLimit) {
      doc.addPage();
      y = 22; // Below continuation running header
    }
  };

  const drawSectionTitle = (title: string) => {
    ensureSpace(12);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11.5);
    doc.setTextColor(...RGB_TEXT);
    doc.text(title, margin, y);
    doc.setDrawColor(...RGB_ACCENT);
    doc.setLineWidth(0.5);
    doc.line(margin, y + 1.8, margin + 28, y + 1.8);
    y += 7;
  };

  const drawWrappedParagraph = (text: string, fontSize = 9.5, color: [number, number, number] = RGB_TEXT) => {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(text || 'Unavailable', contentWidth) as string[];
    const lineHeight = fontSize * 0.45;
    for (const line of lines) {
      ensureSpace(lineHeight + 2);
      doc.text(line, margin, y);
      y += lineHeight;
    }
    y += 2;
  };

  const drawBulletList = (items: string[], emptyFallback: string) => {
    if (!items.length) {
      drawWrappedParagraph(emptyFallback, 9, RGB_MUTED);
      return;
    }
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.2);
    doc.setTextColor(...RGB_TEXT);
    for (const item of items) {
      const lines = doc.splitTextToSize(item, contentWidth - 6) as string[];
      const lineHeight = 4.2;
      ensureSpace(lines.length * lineHeight + 2);
      doc.setTextColor(...RGB_ACCENT);
      doc.text('•', margin + 1.5, y);
      doc.setTextColor(...RGB_TEXT);
      lines.forEach((ln, idx) => {
        doc.text(ln, margin + 6, y + idx * lineHeight);
      });
      y += lines.length * lineHeight + 1.5;
    }
    y += 1.5;
  };

  // --- 1. Executive Verdict & Risk Visualization Card ---
  ensureSpace(44);
  const verdictPalette = VERDICT_COLORS[data.verdict] || VERDICT_COLORS.Unknown;
  doc.setFillColor(...RGB_SURFACE);
  doc.setDrawColor(...RGB_BORDER);
  doc.setLineWidth(0.35);
  doc.roundedRect(margin, y, contentWidth, 34, 2.5, 2.5, 'FD');

  // Verdict badge
  doc.setFillColor(...verdictPalette.bg);
  doc.roundedRect(margin + 5, y + 5, 36, 8, 1.5, 1.5, 'F');
  doc.setTextColor(...verdictPalette.fg);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.text(data.verdict.toUpperCase(), margin + 23, y + 10.3, { align: 'center' });

  doc.setTextColor(...RGB_TEXT);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text(`Severity: ${data.severity}`, margin + 45, y + 10.3);

  const confText =
    data.confidenceScore !== null ? `${Math.round(data.confidenceScore)}%` : 'Unavailable';
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(...RGB_MUTED);
  doc.text(`Confidence: ${confText}`, margin + 45, y + 16.2);

  // Risk Score bar visualization on the right half of card
  const barX = margin + contentWidth - 72;
  const barW = 66;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.setTextColor(...RGB_TEXT);
  const riskLabel = data.riskScore !== null ? `Risk Score: ${Math.round(data.riskScore)} / 100` : 'Risk Score: Unavailable';
  doc.text(riskLabel, barX, y + 9.5);

  doc.setFillColor(226, 232, 240);
  doc.roundedRect(barX, y + 12.5, barW, 4, 1.5, 1.5, 'F');
  if (data.riskScore !== null) {
    const fillW = Math.max(2, (Math.min(100, Math.max(0, data.riskScore)) / 100) * barW);
    doc.setFillColor(...verdictPalette.fg);
    doc.roundedRect(barX, y + 12.5, fillW, 4, 1.5, 1.5, 'F');
  }

  // Target snippet inside card
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.2);
  doc.setTextColor(...RGB_MUTED);
  doc.text('ANALYZED TARGET:', margin + 5, y + 23.5);
  doc.setFont('courier', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...RGB_TEXT);
  const targetLines = (doc.splitTextToSize(data.analyzedTarget, contentWidth - 10) as string[]).slice(0, 2);
  doc.text(targetLines, margin + 5, y + 28);

  y += 40;

  // Scan Overview Table
  autoTable(doc, {
    startY: y,
    margin: { top: 22, bottom: 20, left: margin, right: margin },
    theme: 'grid',
    styles: {
      font: 'helvetica',
      fontSize: 8.6,
      cellPadding: 2.8,
      textColor: RGB_TEXT,
      lineColor: RGB_BORDER,
      lineWidth: 0.25,
      overflow: 'linebreak',
    },
    headStyles: {
      fillColor: RGB_DARK_HEADER,
      textColor: [241, 245, 241],
      fontStyle: 'bold',
    },
    columnStyles: {
      0: { cellWidth: 42, fontStyle: 'bold', fillColor: RGB_SURFACE },
      1: { cellWidth: contentWidth - 42 },
    },
    head: [['Scan Metadata Field', 'Recorded Value']],
    body: [
      ['Report ID', data.reportId],
      ['Scan Timestamp (UTC)', new Date(data.scanTimestamp).toISOString()],
      ['Detection Module', data.moduleName],
      ['Source / Engine', data.source],
      ['Verdict & Severity', `${data.verdict} (${data.severity})`],
      ['Risk / Confidence', `${data.riskScore !== null ? `${Math.round(data.riskScore)}/100` : 'Unavailable'} · Confidence: ${confText}`],
      ['Analyzed Input', data.analyzedTarget],
    ],
  });
  y = (doc as any).lastAutoTable.finalY + 8;

  // --- 2. Short Description & Detailed Technical Analysis ---
  drawSectionTitle('Executive Summary (Short Description)');
  drawWrappedParagraph(data.shortDescription, 9.6, RGB_TEXT);

  drawSectionTitle('Detailed Technical Analysis (Explainable AI)');
  drawWrappedParagraph(data.verdictReasoning, 9.3, RGB_TEXT);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.2);
  doc.setTextColor(...RGB_TEXT);
  ensureSpace(10);
  doc.text('ML Prediction & Confidence:', margin, y);
  y += 4.5;
  drawWrappedParagraph(data.mlPrediction, 9, RGB_MUTED);

  if (data.riskScoreFactors.length > 0) {
    ensureSpace(8);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.2);
    doc.setTextColor(...RGB_TEXT);
    doc.text('Risk Score Contributing Factors:', margin, y);
    y += 4.5;
    drawBulletList(data.riskScoreFactors, 'No contributing risk factors recorded.');
  }

  if (data.threatIntel.length > 0) {
    ensureSpace(8);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.2);
    doc.setTextColor(...RGB_TEXT);
    doc.text('Rule-Based Findings & Threat Intelligence:', margin, y);
    y += 4.5;
    drawBulletList(data.threatIntel, 'No external threat intelligence findings recorded.');
  }

  if (data.uncertaintyNote) {
    const noteLines = doc.splitTextToSize(`Scope & Uncertainty: ${data.uncertaintyNote}`, contentWidth - 8) as string[];
    const boxH = noteLines.length * 4.2 + 6;
    ensureSpace(boxH + 4);
    doc.setFillColor(254, 249, 231);
    doc.setDrawColor(245, 158, 11);
    doc.setLineWidth(0.35);
    doc.roundedRect(margin, y, contentWidth, boxH, 1.5, 1.5, 'FD');
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.7);
    doc.setTextColor(146, 64, 14);
    doc.text(noteLines, margin + 4, y + 5.2);
    y += boxH + 6;
  }

  // --- 3. Detected Threats & Suspicious Indicators ---
  drawSectionTitle('Detected Threats & Suspicious Indicators');
  if (data.detectedThreats.length > 0) {
    autoTable(doc, {
      startY: y,
      margin: { top: 22, bottom: 20, left: margin, right: margin },
      theme: 'grid',
      styles: {
        font: 'helvetica',
        fontSize: 8.4,
        cellPadding: 2.5,
        textColor: RGB_TEXT,
        lineColor: RGB_BORDER,
        overflow: 'linebreak',
      },
      headStyles: {
        fillColor: [153, 27, 27],
        textColor: [255, 255, 255],
        fontStyle: 'bold',
      },
      columnStyles: {
        0: { cellWidth: 38, fontStyle: 'bold' },
        1: { cellWidth: 22 },
        2: { cellWidth: 28 },
        3: { cellWidth: contentWidth - 88 },
      },
      head: [['Threat / Rule', 'Severity', 'Category', 'Description']],
      body: data.detectedThreats.map((t) => [t.name, t.severity, t.category, t.description]),
    });
    y = (doc as any).lastAutoTable.finalY + 6;
  } else {
    drawWrappedParagraph('No confirmed threat signatures or YARA malware rules triggered.', 9, RGB_MUTED);
  }

  ensureSpace(8);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.2);
  doc.setTextColor(...RGB_TEXT);
  doc.text('Suspicious Indicators Observed:', margin, y);
  y += 4.5;
  drawBulletList(data.suspiciousIndicators, 'No structural or heuristic anomalies flagged.');

  // --- 4. Supporting Evidence & Extracted Features ---
  drawSectionTitle('Supporting Evidence & Extracted Metadata');
  if (data.supportingEvidence.length > 0) {
    autoTable(doc, {
      startY: y,
      margin: { top: 22, bottom: 20, left: margin, right: margin },
      theme: 'striped',
      styles: {
        font: 'helvetica',
        fontSize: 8.3,
        cellPadding: 2.4,
        textColor: RGB_TEXT,
        lineColor: RGB_BORDER,
        overflow: 'linebreak',
      },
      headStyles: {
        fillColor: RGB_DARK_HEADER,
        textColor: [241, 245, 241],
        fontStyle: 'bold',
      },
      columnStyles: {
        0: { cellWidth: 48, fontStyle: 'bold' },
        1: { cellWidth: contentWidth - 48 },
      },
      head: [['Evidence / Feature', 'Observed Value']],
      body: data.supportingEvidence.map((e) => [e.label, e.value]),
    });
    y = (doc as any).lastAutoTable.finalY + 8;
  } else {
    drawWrappedParagraph('No additional extracted features recorded.', 9, RGB_MUTED);
  }

  // --- 5. Potential Security Consequences ---
  drawSectionTitle('Potential Security Consequences');
  drawBulletList(data.potentialConsequences, 'No specific security consequences identified.');

  // --- 6. Recommended Preventive Actions ---
  drawSectionTitle('Recommended Preventive Actions');
  drawBulletList(data.recommendedActions, 'Maintain standard endpoint and browser hygiene.');

  // --- 7. Final Conclusion & Security Disclaimer ---
  drawSectionTitle('Final Conclusion & Security Disclaimer');
  const conclusionText =
    `Conclusion: Based on all observed evidence in ${data.moduleName}, the analyzed target received a ${data.verdict} verdict (${data.severity} severity)` +
    (data.riskScore !== null ? ` with a risk score of ${Math.round(data.riskScore)}/100.` : '.') +
    ' Follow the recommended actions above before trusting or interacting with this artifact.';
  drawWrappedParagraph(conclusionText, 9.3, RGB_TEXT);

  const disclaimer =
    'Security Disclaimer: This report was generated dynamically by OminiShield using static inspection, rule-based heuristics, and/or AI-assisted analysis. Automated threat detection is not 100% foolproof and cannot replace manual incident response or sandboxing in high-assurance environments. Sensitive tokens and credentials detected in raw inputs are redacted automatically.';
  const discLines = doc.splitTextToSize(disclaimer, contentWidth - 8) as string[];
  const discH = discLines.length * 4 + 6;
  ensureSpace(discH + 4);
  doc.setFillColor(...RGB_SURFACE);
  doc.setDrawColor(...RGB_BORDER);
  doc.roundedRect(margin, y, contentWidth, discH, 1.5, 1.5, 'FD');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(...RGB_MUTED);
  doc.text(discLines, margin + 4, y + 4.8);

  // Stamp headers & footers across all generated pages
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i += 1) {
    doc.setPage(i);
    drawPageChrome(doc, data, i, totalPages);
  }

  const filename = buildPdfFilename(data);
  doc.save(filename);
  return filename;
}
