'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  DEFENSE_CONTROLS,
  WHAT_IF_SCENARIOS,
  buildAttackReplayFrames,
  evaluateDefenseInDepth,
  evaluateWhatIfReachability,
  type DefenseControlId,
  type DefenseStatus,
} from '@/workers/client';

export interface ReplayStepItem {
  id: string;
  label: string;
  detail: string;
  severity: string;
}

export interface DefenseAndReplayBarProps {
  ruleIds: string[];
  replaySteps: ReplayStepItem[];
  hardened: boolean;
  activeControls: DefenseControlId[];
  onToggleControl: (id: DefenseControlId) => void;
  activeWhatIf: string[];
  onToggleWhatIf: (id: string) => void;
  onReplayStepChange?: (activeStepIds: string[], blocked: boolean) => void;
}

const STATUS_BADGE_CLASS: Record<DefenseStatus, string> = {
  prevented: 'border-emerald-500/50 bg-emerald-950/50 text-emerald-300',
  contained: 'border-sky-500/50 bg-sky-950/50 text-sky-300',
  exposed: 'border-red-500/50 bg-red-950/50 text-red-300',
};

const STATUS_LABEL: Record<DefenseStatus, string> = {
  prevented: 'PREVENTED',
  contained: 'CONTAINED',
  exposed: 'EXPOSED',
};

export function DefenseAndReplayBar({
  ruleIds,
  replaySteps,
  hardened,
  activeControls,
  onToggleControl,
  activeWhatIf,
  onToggleWhatIf,
  onReplayStepChange,
}: DefenseAndReplayBarProps) {
  const [isPlaying, setIsPlaying] = useState(false);
  const [frameIndex, setFrameIndex] = useState<number>(-1);

  const defenseMap = useMemo(
    () => evaluateDefenseInDepth(ruleIds, activeControls),
    [ruleIds, activeControls],
  );

  const defenseSummary = useMemo(() => {
    let prevented = 0;
    let contained = 0;
    let exposed = 0;
    for (const status of Object.values(defenseMap)) {
      if (status === 'prevented') prevented++;
      else if (status === 'contained') contained++;
      else exposed++;
    }
    return { prevented, contained, exposed };
  }, [defenseMap]);

  const replayState = useMemo(
    () => buildAttackReplayFrames(replaySteps, hardened),
    [replaySteps, hardened],
  );

  const whatIfResult = useMemo(
    () => evaluateWhatIfReachability(activeWhatIf, ruleIds),
    [activeWhatIf, ruleIds],
  );

  useEffect(() => {
    if (!isPlaying || replayState.totalFrames === 0) return;
    const timer = setTimeout(() => {
      if (frameIndex + 1 < replayState.totalFrames) {
        const next = frameIndex + 1;
        setFrameIndex(next);
        const frame = replayState.frames[next];
        if (frame && onReplayStepChange) {
          onReplayStepChange(frame.activeStepIds, frame.blocked);
        }
      } else {
        setIsPlaying(false);
      }
    }, 900);
    return () => clearTimeout(timer);
  }, [isPlaying, frameIndex, replayState, onReplayStepChange]);

  const currentFrame =
    frameIndex >= 0 && frameIndex < replayState.frames.length
      ? replayState.frames[frameIndex]
      : null;

  const handlePlayAttack = () => {
    if (replayState.totalFrames === 0) return;
    setFrameIndex(0);
    setIsPlaying(true);
    const first = replayState.frames[0];
    if (first && onReplayStepChange) {
      onReplayStepChange(first.activeStepIds, first.blocked);
    }
  };

  const handleResetReplay = () => {
    setIsPlaying(false);
    setFrameIndex(-1);
    onReplayStepChange?.([], false);
  };

  const overallControlStatus = (controlId: DefenseControlId): DefenseStatus => {
    if (activeControls.includes(controlId)) return 'prevented';
    const statuses = Object.values(
      evaluateDefenseInDepth(ruleIds, [controlId]),
    );
    if (statuses.some((s) => s === 'prevented')) return 'exposed';
    if (statuses.some((s) => s === 'contained')) return 'contained';
    return 'exposed';
  };

  return (
    <section
      aria-label="Defense-in-Depth and Attack Replay"
      className="flex flex-col border-b border-[#27272a] bg-[#0d0d10] font-mono text-[11px]"
    >
      {/* Top Row: Defense-in-Depth Controls + Play Attack */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[10px] font-semibold tracking-wider text-zinc-500 uppercase">
            Defense
          </span>
          {DEFENSE_CONTROLS.map((ctrl) => {
            const enabled = activeControls.includes(ctrl.id);
            const status: DefenseStatus = enabled
              ? 'prevented'
              : ruleIds.length === 0
                ? 'prevented'
                : overallControlStatus(ctrl.id) === 'contained'
                  ? 'contained'
                  : 'exposed';
            return (
              <button
                key={ctrl.id}
                type="button"
                title={`${ctrl.description} (${STATUS_LABEL[status]})`}
                onClick={() => onToggleControl(ctrl.id)}
                className={`border px-2 py-0.5 text-[10px] uppercase transition-colors ${
                  enabled
                    ? 'border-emerald-500/60 bg-emerald-950/50 text-emerald-200'
                    : `${STATUS_BADGE_CLASS[status]} hover:border-zinc-500`
                }`}
              >
                {ctrl.label.replace(' Trusted Publishing', '')}
                <span className="ml-1 opacity-75">
                  {enabled ? '●' : status === 'contained' ? '◐' : '○'}
                </span>
              </button>
            );
          })}
          {ruleIds.length > 0 && (
            <span className="ml-1 text-[10px] text-zinc-500">
              {defenseSummary.prevented}G · {defenseSummary.contained}B ·{' '}
              {defenseSummary.exposed}R
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {currentFrame && (
            <span
              className={`border px-2 py-0.5 text-[10px] ${
                currentFrame.blocked
                  ? 'border-emerald-500/60 bg-emerald-950/50 text-emerald-200'
                  : 'border-red-500/60 bg-red-950/50 text-red-200'
              }`}
            >
              {currentFrame.blocked ? 'SHIELD' : 'HOP'}{' '}
              {currentFrame.stepIndex + 1}/{replayState.totalFrames}:{' '}
              {currentFrame.label}
            </span>
          )}
          <button
            type="button"
            disabled={replayState.totalFrames === 0}
            onClick={handlePlayAttack}
            className="border border-red-500/60 bg-red-950/40 px-2.5 py-0.5 text-[10px] font-semibold tracking-wider text-red-200 uppercase transition-colors hover:bg-red-900/50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isPlaying ? 'Replaying...' : 'Play Attack'}
          </button>
          {currentFrame && (
            <button
              type="button"
              onClick={handleResetReplay}
              className="border border-[#27272a] bg-[#111113] px-2 py-0.5 text-[10px] text-zinc-400 uppercase hover:text-zinc-100"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Bottom Row: What-If Attacker Toggles */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1e1e22] px-3 py-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[10px] font-semibold tracking-wider text-zinc-500 uppercase">
            What-If
          </span>
          {WHAT_IF_SCENARIOS.map((scenario) => {
            const active = activeWhatIf.includes(scenario.id);
            return (
              <button
                key={scenario.id}
                type="button"
                title={scenario.description}
                onClick={() => onToggleWhatIf(scenario.id)}
                className={`border px-2 py-0.5 text-[10px] uppercase transition-colors ${
                  active
                    ? 'border-amber-500/70 bg-amber-950/50 text-amber-200'
                    : 'border-[#27272a] bg-[#111113] text-zinc-400 hover:border-zinc-500 hover:text-zinc-200'
                }`}
              >
                {scenario.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-1.5 text-[10px]">
          <span className="text-zinc-500 uppercase">Reachable:</span>
          {whatIfResult.reachableTargets.length === 0 ? (
            <span className="text-zinc-600">none</span>
          ) : (
            whatIfResult.reachableTargets.map((target) => (
              <span
                key={target}
                className="border border-red-500/40 bg-red-950/40 px-1.5 py-0 text-red-300 uppercase"
              >
                {target}
              </span>
            ))
          )}
        </div>
      </div>
    </section>
  );
}
