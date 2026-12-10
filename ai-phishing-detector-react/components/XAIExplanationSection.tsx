import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { XAIExplanation } from '../types';

interface XAIExplanationSectionProps {
  xai?: XAIExplanation | null;
  hideShortDescription?: boolean;
}

export const XAIExplanationSection: React.FC<XAIExplanationSectionProps> = ({
  xai,
  hideShortDescription = false,
}) => {
  const [expanded, setExpanded] = useState(false);

  if (!xai) return null;

  const { short_description, detailed_analysis, generated_by } = xai;

  return (
    <div className="xai-section mt-3 space-y-2.5">
      {!hideShortDescription && (
        <div className="xai-short-box rounded-lg border dash-border dash-subsurface p-3">
          <div className="flex items-center justify-between gap-2 mb-1">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
              <Sparkles className="h-3.5 w-3.5" />
              Explainable AI Summary
            </span>
            <span className="text-[11px] dash-muted">
              {generated_by === 'gemini' ? 'Gemini XAI' : 'Evidence-grounded'}
            </span>
          </div>
          <p className="text-xs sm:text-sm leading-relaxed m-0">{short_description}</p>
        </div>
      )}

      <div>
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="inline-flex items-center gap-1.5 rounded-lg border dash-border dash-subsurface px-3 py-1.5 text-xs font-semibold hover:border-emerald-500/50 transition-colors"
        >
          {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          {expanded ? 'Hide Detailed Analysis' : 'View Detailed Analysis'}
        </button>

        {expanded && (
          <div className="mt-3 rounded-xl border dash-border dash-subsurface p-4 space-y-4 text-xs">
            {/* 1. Verdict Reasoning */}
            <div>
              <h4 className="font-semibold flex items-center gap-1.5 mb-1">
                <Activity className="h-3.5 w-3.5 text-emerald-400" />
                Why this verdict was generated
              </h4>
              <p className="dash-muted leading-relaxed m-0">{detailed_analysis.verdict_reasoning}</p>
            </div>

            {/* 2. Detected Threats & Suspicious Indicators */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="rounded-lg border dash-border p-3">
                <h5 className="font-semibold flex items-center gap-1.5 mb-1.5">
                  <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
                  Detected threats
                </h5>
                {detailed_analysis.detected_threats.length === 0 ? (
                  <p className="dash-muted m-0">No confirmed threats flagged.</p>
                ) : (
                  <ul className="list-disc pl-4 space-y-1 m-0">
                    {detailed_analysis.detected_threats.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-lg border dash-border p-3">
                <h5 className="font-semibold flex items-center gap-1.5 mb-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                  Suspicious indicators
                </h5>
                {detailed_analysis.suspicious_indicators.length === 0 ? (
                  <p className="dash-muted m-0">No suspicious indicators flagged.</p>
                ) : (
                  <ul className="list-disc pl-4 space-y-1 m-0">
                    {detailed_analysis.suspicious_indicators.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            {/* 3. Supporting Evidence & ML Prediction */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="rounded-lg border dash-border p-3">
                <h5 className="font-semibold flex items-center gap-1.5 mb-1.5">
                  <Database className="h-3.5 w-3.5 text-blue-400" />
                  Supporting evidence &amp; extracted features
                </h5>
                {detailed_analysis.supporting_evidence.length === 0 ? (
                  <p className="dash-muted m-0">No extra extracted features recorded.</p>
                ) : (
                  <ul className="list-disc pl-4 space-y-1 dash-muted m-0">
                    {detailed_analysis.supporting_evidence.map((item, idx) => (
                      <li key={idx} className="break-words">{item}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-lg border dash-border p-3 space-y-2">
                <div>
                  <h5 className="font-semibold flex items-center gap-1.5 mb-1">
                    <Cpu className="h-3.5 w-3.5 text-purple-400" />
                    ML prediction &amp; confidence
                  </h5>
                  <p className="dash-muted leading-relaxed m-0">{detailed_analysis.ml_prediction}</p>
                </div>
                <div>
                  <h5 className="font-semibold mb-1">Rule-based &amp; threat intelligence</h5>
                  {detailed_analysis.rule_based_and_intel.length === 0 ? (
                    <p className="dash-muted m-0">No external threat intelligence results.</p>
                  ) : (
                    <ul className="list-disc pl-4 space-y-1 dash-muted m-0">
                      {detailed_analysis.rule_based_and_intel.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </div>

            {/* 4. Risk Factors, Consequences & Actions */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="rounded-lg border dash-border p-3">
                <h5 className="font-semibold mb-1.5">Risk score factors</h5>
                {detailed_analysis.risk_score_factors.length === 0 ? (
                  <p className="dash-muted m-0">No elevated risk factors.</p>
                ) : (
                  <ul className="list-disc pl-4 space-y-1 dash-muted m-0">
                    {detailed_analysis.risk_score_factors.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-lg border dash-border p-3">
                <h5 className="font-semibold mb-1.5">Potential consequences</h5>
                <ul className="list-disc pl-4 space-y-1 dash-muted m-0">
                  {detailed_analysis.potential_consequences.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              <div className="rounded-lg border dash-border p-3">
                <h5 className="font-semibold flex items-center gap-1.5 mb-1.5">
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                  Recommended actions
                </h5>
                <ul className="list-disc pl-4 space-y-1 dash-muted m-0">
                  {detailed_analysis.recommended_actions.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            </div>

            {/* 5. Uncertainty Note */}
            {detailed_analysis.uncertainty_note && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 flex items-start gap-2 text-amber-200">
                <HelpCircle className="h-4 w-4 shrink-0 mt-0.5 text-amber-400" />
                <div>
                  <span className="font-semibold block">Analysis scope &amp; uncertainty</span>
                  <span className="opacity-90">{detailed_analysis.uncertainty_note}</span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
