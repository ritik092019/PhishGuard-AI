import React, { useEffect, useState } from 'react';
import { motion, useReducedMotion } from 'framer-motion';

interface AnimatedScoreRingProps {
  score: number | null;
  color: string;
  size?: number;
  radius?: number;
  strokeWidth?: number;
}

export const AnimatedScoreRing: React.FC<AnimatedScoreRingProps> = ({
  score,
  color,
  size = 84,
  radius = 34,
  strokeWidth = 7,
}) => {
  const prefersReducedMotion = useReducedMotion();
  const [displayValue, setDisplayValue] = useState<number>(score !== null ? Math.round(score) : 0);

  const circumference = 2 * Math.PI * radius;
  const clamped = score !== null ? Math.max(0, Math.min(100, score)) : 0;
  const targetOffset = circumference - (clamped / 100) * circumference;
  const viewBoxSize = size;
  const center = viewBoxSize / 2;

  useEffect(() => {
    if (score === null) return;
    const target = Math.round(score);
    if (prefersReducedMotion) {
      setDisplayValue(target);
      return;
    }

    let rafId = 0;
    const duration = 550;
    const start = performance.now();
    const from = 0;

    const step = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayValue(Math.round(from + (target - from) * eased));
      if (progress < 1) rafId = requestAnimationFrame(step);
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [score, prefersReducedMotion]);

  return (
    <div
      className="relative shrink-0 flex items-center justify-center"
      style={{ width: size, height: size }}
    >
      <svg className="-rotate-90" width={size} height={size} viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`} aria-hidden="true">
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.16)"
          strokeWidth={strokeWidth}
        />
        {score !== null && (
          <motion.circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: prefersReducedMotion ? targetOffset : circumference }}
            animate={{ strokeDashoffset: targetOffset }}
            transition={{ duration: prefersReducedMotion ? 0 : 0.7, ease: [0.22, 1, 0.36, 1] }}
          />
        )}
      </svg>
      <span
        className="absolute text-lg font-bold tabular-nums"
        style={{ color: score !== null ? color : '#94a3b8' }}
      >
        {score !== null ? displayValue : '—'}
      </span>
    </div>
  );
};

interface AnimatedProgressBarProps {
  percentage: number;
  barClass: string;
}

export const AnimatedProgressBar: React.FC<AnimatedProgressBarProps> = ({
  percentage,
  barClass,
}) => {
  const prefersReducedMotion = useReducedMotion();
  const clamped = Math.max(0, Math.min(100, percentage));

  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-white/10">
      <motion.div
        className={`h-full rounded-full ${barClass}`}
        initial={{ width: prefersReducedMotion ? `${clamped}%` : '0%' }}
        animate={{ width: `${clamped}%` }}
        transition={{ duration: prefersReducedMotion ? 0 : 0.6, ease: [0.22, 1, 0.36, 1] }}
      />
    </div>
  );
};
