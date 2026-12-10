import React from 'react';
import { Shield, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { ScanEventRecord } from '../../services/dashboardService';
import { formatActionLabel, formatRelativeTime, formatSourceLabel } from './formatters';

interface RecentSecurityEventsProps {
  events: ScanEventRecord[];
  selectedId: number | null;
  onSelectEvent: (event: ScanEventRecord) => void;
  loading: boolean;
}

function getEventBadgeStyle(event: ScanEventRecord): { label: string; className: string } {
  const action = event.action_taken?.toLowerCase();
  if (action === 'blocked') {
    return {
      label: 'Blocked',
      className: 'bg-red-500/15 text-red-400 border-red-500/30',
    };
  }
  if (action === 'blurred') {
    return {
      label: 'Blurred',
      className: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
    };
  }
  if (event.verdict === 'Phishing' || event.verdict === 'Malicious') {
    return {
      label: event.verdict === 'Malicious' ? 'Malicious' : 'High risk',
      className: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    };
  }
  if (event.verdict === 'Suspicious') {
    return {
      label: 'Suspicious',
      className: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    };
  }
  if (event.verdict === 'Unknown') {
    return {
      label: 'Unknown',
      className: 'bg-slate-600/30 text-slate-300 border-slate-500/40',
    };
  }
  return {
    label: formatActionLabel(action),
    className: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  };
}

export const RecentSecurityEvents: React.FC<RecentSecurityEventsProps> = ({
  events,
  selectedId,
  onSelectEvent,
  loading,
}) => {
  return (
    <section className="dash-card rounded-xl border p-5">
      <div className="flex items-center justify-between gap-2 mb-4">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Recent security events</h2>
          <p className="text-xs dash-muted mt-0.5">Click any event to inspect its risk breakdown</p>
        </div>
      </div>

      {loading ? (
        <div className="space-y-3">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-14 animate-pulse rounded-lg bg-white/5" />
          ))}
        </div>
      ) : events.length === 0 ? (
        <div className="rounded-lg border border-dashed dash-border p-6 text-center">
          <Shield className="mx-auto h-6 w-6 dash-muted mb-2 opacity-70" />
          <p className="text-sm font-medium">No security events recorded yet</p>
          <p className="text-xs dash-muted mt-1">
            Events from the web scanners, API backend, and Chrome extension appear here automatically.
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-white/5">
          {events.map((event) => {
            const badge = getEventBadgeStyle(event);
            const isSelected = selectedId === event.id;
            const EventIcon =
              event.verdict === 'Phishing' || event.verdict === 'Malicious'
                ? ShieldAlert
                : event.verdict === 'Suspicious' || event.verdict === 'Unknown'
                ? Shield
                : ShieldCheck;

            return (
              <li key={event.id}>
                <button
                  type="button"
                  onClick={() => onSelectEvent(event)}
                  className={`w-full flex items-center justify-between gap-3 py-3 px-2.5 -mx-2.5 rounded-lg text-left transition-colors ${
                    isSelected ? 'bg-emerald-500/10 ring-1 ring-emerald-500/30' : 'hover:bg-white/5'
                  }`}
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <EventIcon className="h-4 w-4 shrink-0 mt-1 dash-muted" />
                    <div className="min-w-0">
                      <p className="text-sm font-semibold truncate" title={event.target}>
                        {event.target}
                      </p>
                      <p className="text-xs dash-muted mt-0.5">
                        {formatSourceLabel(event.source)} · {formatRelativeTime(event.created_at)} ·{' '}
                        <span className="uppercase">{event.scan_type}</span>
                      </p>
                    </div>
                  </div>

                  <span
                    className={`shrink-0 rounded-md border px-2.5 py-0.5 text-xs font-semibold ${badge.className}`}
                  >
                    {badge.label}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
};
