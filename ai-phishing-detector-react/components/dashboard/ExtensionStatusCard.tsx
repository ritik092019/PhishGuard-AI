import React from 'react';
import { Cpu, Globe, Radio, ShieldBan } from 'lucide-react';
import type { ExtensionStatusData } from '../../services/dashboardService';
import { formatRelativeTime } from './formatters';

interface ExtensionStatusCardProps {
  status: ExtensionStatusData | null;
  loading: boolean;
}

export const ExtensionStatusCard: React.FC<ExtensionStatusCardProps> = ({ status, loading }) => {
  const pillConfig: Record<
    NonNullable<ExtensionStatusData['connection_state']>,
    { label: string; badgeClass: string; dotClass: string }
  > = {
    connected: {
      label: 'Connected',
      badgeClass: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
      dotClass: 'bg-emerald-400',
    },
    standby: {
      label: 'Backend Ready',
      badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      dotClass: 'bg-amber-400',
    },
    degraded: {
      label: 'Model Unavailable',
      badgeClass: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
      dotClass: 'bg-orange-400',
    },
    disconnected: {
      label: 'Disconnected',
      badgeClass: 'bg-red-500/15 text-red-400 border-red-500/30',
      dotClass: 'bg-red-400',
    },
  };

  const state = status?.connection_state ?? 'disconnected';
  const pill = pillConfig[state];

  return (
    <section className="dash-card rounded-xl border p-5">
      <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
        <div className="flex items-center gap-2.5">
          <div className="h-9 w-9 rounded-lg border dash-border flex items-center justify-center dash-subsurface">
            <Globe className="h-4 w-4 text-emerald-400" />
          </div>
          <div>
            <h2 className="text-base font-semibold tracking-tight">Browser extension status</h2>
            <p className="text-xs dash-muted">
              {status ? status.status_label : 'Checking extension telemetry…'}
            </p>
          </div>
        </div>

        {loading ? (
          <div className="h-6 w-24 animate-pulse rounded-full bg-white/10" />
        ) : (
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold ${pill.badgeClass}`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${pill.dotClass}`} />
            {pill.label}
          </span>
        )}
      </div>

      {loading ? (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-16 animate-pulse rounded-lg bg-white/5" />
          ))}
        </div>
      ) : !status ? (
        <p className="text-xs dash-muted">Extension status unavailable because dashboard API is offline.</p>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="rounded-lg border dash-border dash-subsurface p-3">
              <span className="text-xs dash-muted flex items-center gap-1.5">
                <Radio className="h-3.5 w-3.5 text-blue-400" />
                Navigations scanned
              </span>
              <div className="mt-1.5 text-lg font-bold tabular-nums">
                {status.total_scanned.toLocaleString()}
              </div>
            </div>
            <div className="rounded-lg border dash-border dash-subsurface p-3">
              <span className="text-xs dash-muted flex items-center gap-1.5">
                <ShieldBan className="h-3.5 w-3.5 text-red-400" />
                Sites blocked
              </span>
              <div className="mt-1.5 text-lg font-bold text-red-400 tabular-nums">
                {status.blocked_count.toLocaleString()}
              </div>
            </div>
            <div className="rounded-lg border dash-border dash-subsurface p-3">
              <span className="text-xs dash-muted flex items-center gap-1.5">
                <Cpu className="h-3.5 w-3.5 text-emerald-400" />
                ML model status
              </span>
              <div className="mt-1.5 text-sm font-semibold">
                {status.backend_online
                  ? status.model_loaded
                    ? 'Loaded'
                    : 'Not loaded'
                  : 'Unavailable'}
              </div>
            </div>
            <div className="rounded-lg border dash-border dash-subsurface p-3">
              <span className="text-xs dash-muted">Last browser signal</span>
              <div className="mt-1.5 text-sm font-semibold">
                {status.last_seen_at ? formatRelativeTime(status.last_seen_at) : 'Never seen'}
              </div>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs dash-muted">
            <span>
              Extension backend: <code className="font-mono">{status.endpoint}</code>
            </span>
            <span>
              Blurred pages: {status.blurred_count}
              {status.extension_version ? ` · v${status.extension_version}` : ''}
            </span>
          </div>
        </>
      )}
    </section>
  );
};
