import React from 'react';
import { motion } from 'framer-motion';
import { ScanSearch, ShieldAlert, ShieldBan, ShieldCheck } from 'lucide-react';
import type { DashboardOverview } from '../../services/dashboardService';

interface SecurityOverviewCardsProps {
  overview: DashboardOverview | null;
  loading: boolean;
}

export const SecurityOverviewCards: React.FC<SecurityOverviewCardsProps> = ({ overview, loading }) => {
  const scoreDisplay =
    overview && overview.protection_score !== null ? `${overview.protection_score}/100` : 'Unavailable';

  const scoreColor =
    overview && overview.protection_score !== null
      ? overview.protection_score >= 80
        ? 'text-emerald-400'
        : overview.protection_score >= 55
        ? 'text-amber-400'
        : 'text-red-400'
      : 'text-slate-400 text-xl';

  const cards = [
    {
      label: 'Total scans',
      value: overview ? overview.total_scans.toLocaleString() : '0',
      subtext: overview ? 'Persisted across web, API & extension' : 'Waiting for telemetry',
      valueClass: 'text-slate-200',
      Icon: ScanSearch,
      iconClass: 'text-blue-400/80',
    },
    {
      label: 'Threats detected',
      value: overview ? overview.threats_detected.toLocaleString() : '0',
      subtext: overview
        ? `${overview.confirmed_phishing} phishing · ${overview.suspicious_count} suspicious`
        : 'No threats recorded',
      valueClass: 'text-red-500',
      Icon: ShieldAlert,
      iconClass: 'text-red-400/90',
    },
    {
      label: 'Websites blocked',
      value: overview ? overview.websites_blocked.toLocaleString() : '0',
      subtext: 'Blocked by real-time protection',
      valueClass: 'text-orange-500',
      Icon: ShieldBan,
      iconClass: 'text-orange-400/90',
    },
    {
      label: 'Protection score',
      value: scoreDisplay,
      subtext:
        overview && overview.protection_score !== null
          ? 'Derived from threat mitigation & status'
          : 'Run a scan to calculate score',
      valueClass: scoreColor,
      Icon: ShieldCheck,
      iconClass: 'text-emerald-400/90',
    },
  ];

  return (
    <motion.div
      className="grid grid-cols-1 sm:grid-cols-2 gap-3.5"
      initial="hidden"
      animate="show"
      variants={{
        hidden: {},
        show: { transition: { staggerChildren: 0.06 } },
      }}
    >
      {cards.map(({ label, value, subtext, valueClass, Icon, iconClass }) => (
        <motion.div
          key={label}
          variants={{
            hidden: { opacity: 0, y: 10 },
            show: { opacity: 1, y: 0, transition: { duration: 0.25 } },
          }}
          whileHover={{ y: -2 }}
          className="dash-card group rounded-xl border p-4 transition-all duration-200 hover:border-emerald-500/40"
        >
          <div className="flex items-start justify-between gap-2">
            <span className="text-sm font-medium dash-muted">{label}</span>
            <Icon className={`h-4 w-4 shrink-0 transition-transform duration-200 group-hover:scale-110 ${iconClass}`} />
          </div>
          {loading ? (
            <div className="mt-3 h-8 w-24 animate-pulse rounded bg-white/10" />
          ) : (
            <div className={`mt-2.5 text-3xl font-bold tracking-tight ${valueClass}`}>{value}</div>
          )}
          <p className="mt-1.5 text-xs dash-muted">{subtext}</p>
        </motion.div>
      ))}
    </motion.div>
  );
};
