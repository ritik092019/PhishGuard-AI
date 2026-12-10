export function formatRelativeTime(isoString: string | null | undefined): string {
  if (!isoString) return 'Unavailable';
  const parsed = Date.parse(isoString);
  if (Number.isNaN(parsed)) return 'Unavailable';
  const diffSeconds = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes} min ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours} hr ago`;
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

export function formatExactTimestamp(isoString: string | null | undefined): string {
  if (!isoString) return 'Unavailable';
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return 'Unavailable';
  return parsed.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatSourceLabel(source: string): string {
  const map: Record<string, string> = {
    browser_extension: 'Browser extension',
    browser_extension_popup: 'Extension popup',
    web_url_scanner: 'URL scanner',
    web_qr_scanner: 'QR scanner',
    web_sms_scanner: 'SMS scanner',
    web_instagram_scanner: 'Instagram scanner',
    web_file_scanner: 'File scanner',
    api_backend: 'FastAPI engine',
  };
  return map[source] || source.replace(/_/g, ' ');
}

export function formatActionLabel(action: string): string {
  const map: Record<string, string> = {
    blocked: 'Blocked',
    blurred: 'Blurred',
    flagged: 'Flagged',
    allowed: 'Allowed',
    monitored: 'Monitored',
  };
  return map[action?.toLowerCase()] || action || 'Recorded';
}

export function getRiskTone(score: number | null): {
  label: string;
  color: string;
  barClass: string;
  badgeClass: string;
} {
  if (score === null || Number.isNaN(score)) {
    return {
      label: 'Unavailable — no risk score',
      color: '#94a3b8',
      barClass: 'bg-slate-500',
      badgeClass: 'bg-slate-800 text-slate-300 border-slate-700',
    };
  }
  if (score >= 70) {
    return {
      label: 'High risk — likely phishing',
      color: '#ef4444',
      barClass: 'bg-red-500',
      badgeClass: 'bg-red-500/15 text-red-400 border-red-500/30',
    };
  }
  if (score >= 40) {
    return {
      label: 'Medium risk — suspicious',
      color: '#f59e0b',
      barClass: 'bg-amber-500',
      badgeClass: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    };
  }
  return {
    label: 'Low risk — appears safe',
    color: '#22c55e',
    barClass: 'bg-emerald-500',
    badgeClass: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  };
}
