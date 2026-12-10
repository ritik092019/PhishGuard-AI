import React from 'react';
import { Shield } from 'lucide-react';

interface LaserScanOverlayProps {
  title?: string;
  subtitle?: string;
  compact?: boolean;
}

export const LaserScanOverlay: React.FC<LaserScanOverlayProps> = ({
  title = 'Running deep threat inspection…',
  subtitle = 'Evaluating structural indicators, signatures, and AI signals.',
  compact = false,
}) => {
  return (
    <div
      className={`laser-scan-box relative overflow-hidden rounded-xl border border-emerald-500/35 dash-subsurface ${
        compact ? 'p-4' : 'p-6 sm:p-8'
      }`}
      role="status"
      aria-live="polite"
    >
      <div className="laser-grid-bg" aria-hidden="true" />
      <div className="laser-beam" aria-hidden="true" />
      <div className="relative z-10 flex items-center gap-3.5">
        <span className="shield-pulse-badge h-10 w-10 rounded-xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-400 flex items-center justify-center shrink-0">
          <Shield className="h-5 w-5" />
        </span>
        <div className="min-w-0">
          <p className="text-sm font-semibold m-0">{title}</p>
          <p className="text-xs dash-muted mt-1 m-0">{subtitle}</p>
        </div>
      </div>
    </div>
  );
};
