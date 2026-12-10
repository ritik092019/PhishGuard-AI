import React, { useCallback, useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { AlertCircle, Globe2, RefreshCw, ShieldCheck } from 'lucide-react';
import { SecurityGlobe } from '../motion/SecurityGlobe';
import {
  type ActivityPeriod,
  type DashboardSummary,
  type ScanEventRecord,
  type ThreatActivityData,
  fetchDashboardSummary,
  fetchScanHistory,
  fetchThreatActivity,
} from '../../services/dashboardService';
import { ExtensionStatusCard } from './ExtensionStatusCard';
import { RecentSecurityEvents } from './RecentSecurityEvents';
import { ScanHistoryTable } from './ScanHistoryTable';
import { SecurityOverviewCards } from './SecurityOverviewCards';
import { ThreatActivityChart } from './ThreatActivityChart';
import { ThreatDistributionChart } from './ThreatDistributionChart';
import { ThreatRiskAnalysis } from './ThreatRiskAnalysis';

const POLL_INTERVAL_MS = 15_000;

export default function SecurityDashboard() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [activity, setActivity] = useState<ThreatActivityData | null>(null);
  const [period, setPeriod] = useState<ActivityPeriod>('weekly');
  const [selectedRisk, setSelectedRisk] = useState<ScanEventRecord | null>(null);

  const [historyItems, setHistoryItems] = useState<ScanEventRecord[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [scanTypeFilter, setScanTypeFilter] = useState('all');
  const [verdictFilter, setVerdictFilter] = useState('all');
  const [sourceFilter, setSourceFilter] = useState('all');

  const [loadingSummary, setLoadingSummary] = useState(true);
  const [loadingActivity, setLoadingActivity] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<Date | null>(null);

  const userPinnedRiskRef = useRef(false);

  const loadSummary = useCallback(
    async (activePeriod: ActivityPeriod, isManual = false) => {
      if (isManual) setRefreshing(true);
      try {
        const data = await fetchDashboardSummary(activePeriod, 8);
        setSummary(data);
        setActivity(data.activity);
        if (!userPinnedRiskRef.current) {
          setSelectedRisk(data.selected_risk);
        }
        setError(null);
        setLastSyncedAt(new Date());
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to reach Security Dashboard backend.',
        );
      } finally {
        setLoadingSummary(false);
        setRefreshing(false);
      }
    },
    [],
  );

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const res = await fetchScanHistory({
        search,
        scan_type: scanTypeFilter,
        verdict: verdictFilter,
        source: sourceFilter,
        limit: 50,
        offset: 0,
      });
      setHistoryItems(res.items);
      setHistoryTotal(res.total);
    } catch {
      // Summary error banner already surfaces backend unavailability
      setHistoryItems([]);
      setHistoryTotal(0);
    } finally {
      setLoadingHistory(false);
    }
  }, [search, scanTypeFilter, verdictFilter, sourceFilter]);

  useEffect(() => {
    void loadSummary(period);
    const timer = window.setInterval(() => {
      void loadSummary(period);
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [loadSummary, period]);

  useEffect(() => {
    const debounce = window.setTimeout(() => {
      void loadHistory();
    }, 200);
    return () => window.clearTimeout(debounce);
  }, [loadHistory]);

  const handlePeriodChange = async (nextPeriod: ActivityPeriod) => {
    setPeriod(nextPeriod);
    setLoadingActivity(true);
    try {
      const nextActivity = await fetchThreatActivity(nextPeriod);
      setActivity(nextActivity);
    } catch {
      // Keep prior state or allow error banner on summary refresh
    } finally {
      setLoadingActivity(false);
    }
  };

  const handleSelectRisk = (record: ScanEventRecord) => {
    userPinnedRiskRef.current = true;
    setSelectedRisk(record);
  };

  const handleManualRefresh = () => {
    userPinnedRiskRef.current = false;
    void loadSummary(period, true);
    void loadHistory();
  };

  const protectionStatus = summary?.overview.live_protection_status;
  const protectionBadge = error
    ? {
        text: 'Telemetry unavailable',
        cls: 'bg-red-500/15 text-red-400 border-red-500/30',
        dot: 'bg-red-400',
      }
    : protectionStatus === 'active'
    ? {
        text: summary?.overview.live_protection_label || 'Protection active',
        cls: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        dot: 'bg-emerald-400',
      }
    : protectionStatus === 'partial'
    ? {
        text: summary?.overview.live_protection_label || 'API active · Extension offline',
        cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
        dot: 'bg-amber-400',
      }
    : {
        text: summary?.overview.live_protection_label || 'Awaiting activity',
        cls: 'bg-slate-700/40 text-slate-300 border-slate-600/60',
        dot: 'bg-slate-400',
      };

  return (
    <div className="shell workspace dashboard-page pb-12">
      <header className="dash-card rounded-2xl border px-5 py-4 mb-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <span className="shield-pulse-badge h-10 w-10 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 flex items-center justify-center shrink-0">
            <ShieldCheck className="h-5 w-5" />
          </span>
          <div className="min-w-0">
            <h1 className="text-lg sm:text-xl font-bold tracking-tight">
              OminiShield Security Center
            </h1>
            <p className="text-xs dash-muted">
              Real-time phishing telemetry across web scanners, FastAPI engine, and browser extension
              {lastSyncedAt ? ` · Updated ${lastSyncedAt.toLocaleTimeString()}` : ''}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold ${protectionBadge.cls}`}
          >
            <span className={`h-2 w-2 rounded-full ${protectionBadge.dot}`} />
            {protectionBadge.text}
          </span>
          <button
            type="button"
            onClick={handleManualRefresh}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border dash-border dash-subsurface px-3 py-1.5 text-xs font-semibold hover:border-emerald-500/50 transition-colors"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="mb-5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300 flex items-start gap-3"
        >
          <AlertCircle className="h-5 w-5 shrink-0 mt-0.5 text-red-400" />
          <div>
            <p className="font-semibold">Security Dashboard backend unavailable ({error})</p>
            <p className="text-xs text-red-200/80 mt-1">
              Start <code className="font-mono">phishguard-backend/main.py</code> on port{' '}
              <code className="font-mono">5000</code> to view persisted scan history, live threat metrics,
              and browser extension telemetry. Unavailable metrics are not fabricated.
            </p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-7 space-y-5">
          <SecurityOverviewCards overview={summary?.overview ?? null} loading={loadingSummary} />
          <ThreatActivityChart
            data={activity}
            period={period}
            onPeriodChange={handlePeriodChange}
            loading={loadingSummary || loadingActivity}
          />
          <ThreatDistributionChart
            data={summary?.distribution ?? null}
            loading={loadingSummary}
          />
          <RecentSecurityEvents
            events={summary?.recent_events ?? []}
            selectedId={selectedRisk?.id ?? null}
            onSelectEvent={handleSelectRisk}
            loading={loadingSummary}
          />
        </div>

        <div className="xl:col-span-5 space-y-5">
          <ThreatRiskAnalysis record={selectedRisk} loading={loadingSummary} />
          <ExtensionStatusCard
            status={summary?.extension_status ?? null}
            loading={loadingSummary}
          />
          <motion.section
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, delay: 0.1 }}
            className="dash-card rounded-xl border p-5"
          >
            <div className="flex items-center justify-between gap-2 mb-2">
              <div className="flex items-center gap-2">
                <Globe2 className="h-4 w-4 text-emerald-400" />
                <h2 className="text-base font-semibold tracking-tight">Protection Telemetry Mesh</h2>
              </div>
              <span className="text-[11px] dash-muted">
                {summary ? `${summary.overview.total_scans} total scans` : 'Offline'}
              </span>
            </div>
            <p className="text-xs dash-muted mb-2">
              Interactive 3D network topology reflecting active OminiShield scanner &amp; extension status.
            </p>
            <SecurityGlobe active={protectionStatus === 'active'} />
          </motion.section>
        </div>
      </div>

      <div className="mt-5">
        <ScanHistoryTable
          records={historyItems}
          total={historyTotal}
          loading={loadingHistory}
          search={search}
          scanType={scanTypeFilter}
          verdict={verdictFilter}
          source={sourceFilter}
          selectedId={selectedRisk?.id ?? null}
          onSearchChange={setSearch}
          onScanTypeChange={setScanTypeFilter}
          onVerdictChange={setVerdictFilter}
          onSourceChange={setSourceFilter}
          onInspect={handleSelectRisk}
        />
      </div>
    </div>
  );
}
