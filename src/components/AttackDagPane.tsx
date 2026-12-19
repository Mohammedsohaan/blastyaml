'use client';

import { useMemo, useRef, useState } from 'react';
import dagre from '@dagrejs/dagre';
import { useGSAP } from '@gsap/react';
import gsap from 'gsap';
import type {
  AttackPath,
  DagEdge,
  DagNode,
  Finding,
} from '@/workers/client';

gsap.registerPlugin(useGSAP);

export interface HardenedDagPreview {
  nodes: DagNode[];
  edges: DagEdge[];
  attackPaths: AttackPath[];
  findings: Finding[];
}

export interface AttackDagPaneProps {
  nodes: DagNode[];
  edges: DagEdge[];
  attackPaths: AttackPath[];
  findings: Finding[];
  selectedFinding: Finding | null;
  onSelectFinding: (finding: Finding | null) => void;
  hardenedPreview?: HardenedDagPreview | null;
}

const NODE_W = 228;
const NODE_H = 66;
const FIT_PADDING = 32;

interface PositionedNode {
  node: DagNode;
  x: number;
  y: number;
  width: number;
  height: number;
}

interface PositionedEdge {
  edge: DagEdge;
  pathD: string;
}

const NODE_TYPE_TAG: Record<DagNode['type'], string> = {
  trigger: 'SRC',
  job: 'JOB',
  step: 'STEP',
  sink: 'SINK',
};

function pointsToSvgPath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  const segments = [`M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`];
  for (let i = 1; i < points.length; i++) {
    segments.push(`L ${points[i].x.toFixed(1)} ${points[i].y.toFixed(1)}`);
  }
  return segments.join(' ');
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, Math.max(0, maxLen - 1))}…`;
}

export function AttackDagPane({
  nodes,
  edges,
  attackPaths,
  findings,
  selectedFinding,
  onSelectFinding,
  hardenedPreview = null,
}: AttackDagPaneProps) {
  const svgWrapRef = useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [viewMode, setViewMode] = useState<'before' | 'after'>('before');
  const effectiveViewMode =
    viewMode === 'after' && hardenedPreview ? 'after' : 'before';

  const displayNodes =
    effectiveViewMode === 'after' && hardenedPreview
      ? hardenedPreview.nodes
      : nodes;
  const displayEdges =
    effectiveViewMode === 'after' && hardenedPreview
      ? hardenedPreview.edges
      : edges;
  const displayAttackPaths =
    effectiveViewMode === 'after' && hardenedPreview
      ? hardenedPreview.attackPaths
      : attackPaths;
  const displayFindings =
    effectiveViewMode === 'after' && hardenedPreview
      ? hardenedPreview.findings
      : findings;

  const graphKey = useMemo(
    () =>
      `${effectiveViewMode}::${displayNodes.map((n) => n.id).join('|')}::${displayEdges.length}`,
    [effectiveViewMode, displayNodes, displayEdges.length],
  );
  const [panState, setPanState] = useState<{
    key: string;
    x: number;
    y: number;
  }>({ key: '', x: 0, y: 0 });
  const pan =
    panState.key === graphKey
      ? { x: panState.x, y: panState.y }
      : { x: 0, y: 0 };
  const dragRef = useRef<{
    active: boolean;
    startX: number;
    startY: number;
    origPanX: number;
    origPanY: number;
  }>({
    active: false,
    startX: 0,
    startY: 0,
    origPanX: 0,
    origPanY: 0,
  });

  const activeAttackPath = useMemo(() => {
    if (!selectedFinding || effectiveViewMode === 'after') return null;
    return (
      displayAttackPaths.find((ap) => ap.findingId === selectedFinding.id) ??
      null
    );
  }, [displayAttackPaths, selectedFinding, effectiveViewMode]);

  const activeNodeSet = useMemo(() => {
    if (!activeAttackPath) return null;
    return new Set(activeAttackPath.nodes.map((n) => n.nodeId));
  }, [activeAttackPath]);

  const activeEdgeSet = useMemo(() => {
    if (!activeAttackPath) return null;
    return new Set(activeAttackPath.edgeIds);
  }, [activeAttackPath]);

  const layout = useMemo(() => {
    if (displayNodes.length === 0) {
      return {
        positionedNodes: [] as PositionedNode[],
        positionedEdges: [] as PositionedEdge[],
        minX: 0,
        minY: 0,
        width: 640,
        height: 360,
      };
    }

    const g = new dagre.graphlib.Graph({ multigraph: true });
    g.setGraph({
      rankdir: 'LR',
      nodesep: 28,
      ranksep: 64,
      marginx: 24,
      marginy: 24,
    });
    g.setDefaultEdgeLabel(() => ({}));

    const nodeIds = new Set<string>();
    for (const node of displayNodes) {
      nodeIds.add(node.id);
      g.setNode(node.id, { width: NODE_W, height: NODE_H });
    }

    const validEdges = displayEdges.filter(
      (e) => nodeIds.has(e.source) && nodeIds.has(e.target),
    );
    for (const edge of validEdges) {
      g.setEdge(edge.source, edge.target, {}, edge.id);
    }

    dagre.layout(g);

    const positionedNodes: PositionedNode[] = [];
    let minX = Number.POSITIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;

    for (const node of displayNodes) {
      const n = g.node(node.id);
      if (!n) continue;
      const topLeftX = n.x - NODE_W / 2;
      const topLeftY = n.y - NODE_H / 2;
      positionedNodes.push({
        node,
        x: topLeftX,
        y: topLeftY,
        width: NODE_W,
        height: NODE_H,
      });
      minX = Math.min(minX, topLeftX);
      minY = Math.min(minY, topLeftY);
      maxX = Math.max(maxX, topLeftX + NODE_W);
      maxY = Math.max(maxY, topLeftY + NODE_H);
    }

    const positionedEdges: PositionedEdge[] = [];
    for (const edge of validEdges) {
      const e = g.edge({ v: edge.source, w: edge.target, name: edge.id });
      if (e && Array.isArray(e.points)) {
        for (const pt of e.points) {
          minX = Math.min(minX, pt.x);
          minY = Math.min(minY, pt.y);
          maxX = Math.max(maxX, pt.x);
          maxY = Math.max(maxY, pt.y);
        }
        positionedEdges.push({
          edge,
          pathD: pointsToSvgPath(e.points),
        });
      }
    }

    if (!Number.isFinite(minX)) {
      minX = 0;
      minY = 0;
      maxX = 640;
      maxY = 360;
    }

    const paddedMinX = Math.floor(minX - FIT_PADDING);
    const paddedMinY = Math.floor(minY - FIT_PADDING);
    const boxWidth = Math.ceil(maxX - minX + FIT_PADDING * 2);
    const boxHeight = Math.ceil(maxY - minY + FIT_PADDING * 2);

    return {
      positionedNodes,
      positionedEdges,
      minX: paddedMinX,
      minY: paddedMinY,
      width: Math.max(boxWidth, 320),
      height: Math.max(boxHeight, 200),
    };
  }, [displayNodes, displayEdges]);

  const pulseSignature = useMemo(() => {
    const activeIds = activeEdgeSet
      ? Array.from(activeEdgeSet).join(',')
      : 'all';
    return `${layout.positionedEdges.length}:${activeIds}`;
  }, [layout.positionedEdges.length, activeEdgeSet]);

  useGSAP(
    () => {
      if (
        typeof window !== 'undefined' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches
      ) {
        return;
      }

      const pulseEdges = gsap.utils.toArray<SVGPathElement>('.by-pulse-edge');
      if (pulseEdges.length > 0) {
        gsap.to(pulseEdges, {
          strokeDashoffset: -32,
          duration: 0.85,
          repeat: -1,
          ease: 'none',
        });
      }

      const sinkDots = gsap.utils.toArray<SVGCircleElement>('.by-sink-beacon');
      if (sinkDots.length > 0) {
        gsap.to(sinkDots, {
          opacity: 0.35,
          scale: 1.35,
          transformOrigin: 'center center',
          duration: 0.7,
          yoyo: true,
          repeat: -1,
          ease: 'power1.inOut',
        });
      }
    },
    { scope: svgWrapRef, dependencies: [pulseSignature] },
  );

  const handleNodeClick = (node: DagNode) => {
    if (effectiveViewMode === 'after') return;
    // Match the highest-severity finding linked to this node or attack path
    const matchingPath = displayAttackPaths.find((ap) =>
      ap.nodes.some((n) => n.nodeId === node.id),
    );
    if (matchingPath) {
      const targetFinding = displayFindings.find(
        (f) => f.id === matchingPath.findingId,
      );
      if (targetFinding) {
        onSelectFinding(targetFinding);
        return;
      }
    }

    if (node.jobId !== undefined) {
      const byStepOrJob =
        displayFindings.find(
          (f) =>
            f.jobId === node.jobId &&
            (node.stepIndex === undefined || f.stepIndex === node.stepIndex),
        ) ?? displayFindings.find((f) => f.jobId === node.jobId);
      if (byStepOrJob) {
        onSelectFinding(byStepOrJob);
      }
    }
  };

  const pathPills = useMemo(() => {
    const counts = new Map<string, number>();
    const items = displayAttackPaths.map((ap) => {
      const finding = displayFindings.find((f) => f.id === ap.findingId) ?? null;
      const key = finding?.ruleId ?? ap.title;
      counts.set(key, (counts.get(key) ?? 0) + 1);
      return { ap, finding, key };
    });

    return items.map(({ ap, finding, key }) => {
      const hasDuplicates = (counts.get(key) ?? 0) > 1;
      const label =
        hasDuplicates && finding
          ? `${finding.ruleId} L${finding.range.start.line}`
          : key;
      const tooltip = finding
        ? `${finding.ruleId}: ${finding.title} (L${finding.range.start.line}:${finding.range.start.col})`
        : ap.title;
      return { ap, finding, label, tooltip };
    });
  }, [displayAttackPaths, displayFindings]);

  const resetViewport = () => {
    setZoom(1);
    setPanState({ key: graphKey, x: 0, y: 0 });
  };

  return (
    <section
      aria-label="Attack path DAG visualization"
      className="flex min-h-0 flex-1 flex-col bg-[#09090b]"
    >
      {/* Top DAG Toolbar */}
      <div className="flex flex-nowrap items-center justify-between gap-2 overflow-x-auto border-b border-zinc-800 bg-[#111113] px-2.5 py-1 font-mono text-[11px] text-zinc-400">
        <div className="flex shrink-0 flex-nowrap items-center gap-1.5 whitespace-nowrap">
          <span className="shrink-0 uppercase tracking-wider text-zinc-200">
            ATTACK DAG
          </span>
          {hardenedPreview && (
            <>
              <span className="text-zinc-700">|</span>
              <div
                role="group"
                aria-label="DAG comparison view"
                className="flex shrink-0 items-center border border-zinc-800 bg-[#09090b]"
              >
                <button
                  type="button"
                  onClick={() => setViewMode('before')}
                  className={`px-1.5 py-0.5 text-[10px] uppercase transition-colors ${
                    effectiveViewMode === 'before'
                      ? 'bg-red-950/70 text-red-200'
                      : 'text-zinc-500 hover:text-zinc-200'
                  }`}
                >
                  Before
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onSelectFinding(null);
                    setViewMode('after');
                  }}
                  className={`border-l border-zinc-800 px-1.5 py-0.5 text-[10px] uppercase transition-colors ${
                    effectiveViewMode === 'after'
                      ? 'bg-emerald-950/70 text-emerald-300'
                      : 'text-zinc-500 hover:text-zinc-200'
                  }`}
                >
                  After ({hardenedPreview.findings.length})
                </button>
              </div>
            </>
          )}
          <span className="text-zinc-700">|</span>
          <span className="shrink-0 tabular-nums">
            {displayNodes.length}N · {displayEdges.length}E
          </span>
          {displayAttackPaths.length > 0 && (
            <>
              <span className="text-zinc-700">|</span>
              <button
                type="button"
                onClick={() => onSelectFinding(null)}
                className={`shrink-0 whitespace-nowrap border px-1.5 py-0.5 text-[10px] uppercase transition-colors duration-150 ${
                  !selectedFinding
                    ? 'border-red-500/70 bg-red-950/60 text-red-200'
                    : 'border-zinc-800 bg-[#09090b] text-zinc-400 hover:border-zinc-600'
                }`}
              >
                ALL ({displayAttackPaths.length})
              </button>
              {pathPills.slice(0, 6).map(({ ap, finding, label, tooltip }) => {
                const isActive = selectedFinding?.id === ap.findingId;
                return (
                  <button
                    key={ap.id}
                    type="button"
                    title={tooltip}
                    onClick={() => onSelectFinding(finding)}
                    className={`shrink-0 whitespace-nowrap border px-1.5 py-0.5 text-[10px] uppercase transition-colors duration-150 ${
                      isActive
                        ? 'border-red-500 bg-red-600 text-white'
                        : 'border-zinc-800 bg-[#09090b] text-zinc-400 hover:border-zinc-600 hover:text-zinc-200'
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </>
          )}
        </div>

        {/* Zoom / Pan Controls */}
        <div className="flex shrink-0 flex-nowrap items-center gap-1 whitespace-nowrap">
          <button
            type="button"
            aria-label="Zoom out DAG"
            onClick={() => setZoom((z) => Math.max(0.45, Number((z - 0.15).toFixed(2))))}
            className="border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 text-zinc-300 transition-colors duration-150 hover:border-zinc-600"
          >
            -
          </button>
          <span className="min-w-[38px] text-center tabular-nums text-zinc-400">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            aria-label="Zoom in DAG"
            onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}
            className="border border-zinc-800 bg-[#09090b] px-2 py-0.5 text-zinc-300 transition-colors duration-150 hover:border-zinc-600"
          >
            +
          </button>
          <button
            type="button"
            onClick={resetViewport}
            className="border border-zinc-800 bg-[#09090b] px-2 py-0.5 text-[10px] uppercase text-zinc-400 transition-colors duration-150 hover:border-zinc-600 hover:text-zinc-200"
          >
            RESET
          </button>
        </div>
      </div>

      {/* SVG Canvas */}
      <div
        ref={svgWrapRef}
        onPointerDown={(e) => {
          if ((e.target as HTMLElement).closest('[data-dag-node="true"]')) {
            return;
          }
          dragRef.current = {
            active: true,
            startX: e.clientX,
            startY: e.clientY,
            origPanX: pan.x,
            origPanY: pan.y,
          };
        }}
        onPointerMove={(e) => {
          if (!dragRef.current.active) return;
          setPanState({
            key: graphKey,
            x: dragRef.current.origPanX + (e.clientX - dragRef.current.startX),
            y: dragRef.current.origPanY + (e.clientY - dragRef.current.startY),
          });
        }}
        onPointerUp={() => {
          dragRef.current.active = false;
        }}
        onPointerLeave={() => {
          dragRef.current.active = false;
        }}
        onWheel={(e) => {
          if (e.ctrlKey || e.metaKey) {
            e.preventDefault();
            const delta = e.deltaY > 0 ? -0.1 : 0.1;
            setZoom((z) =>
              Math.max(0.45, Math.min(1.8, Number((z + delta).toFixed(2)))),
            );
          }
        }}
        className="relative min-h-0 flex-1 cursor-grab overflow-auto bg-[#09090b] active:cursor-grabbing"
        style={{
          backgroundImage:
            'radial-gradient(#27272a 1px, transparent 1px)',
          backgroundSize: '20px 20px',
        }}
      >
        {displayNodes.length === 0 ? (
          <div className="flex h-full items-center justify-center p-8 font-mono text-xs text-zinc-500">
            No workflow jobs detected. Load a preset or define triggers and jobs in YAML.
          </div>
        ) : (
          <svg
            width={`${Math.round(zoom * 100)}%`}
            height={`${Math.round(zoom * 100)}%`}
            viewBox={`${layout.minX} ${layout.minY} ${layout.width} ${layout.height}`}
            preserveAspectRatio="xMidYMid meet"
            className="block min-h-[240px] min-w-[320px] select-none"
          >
            <defs>
              <marker
                id="arrow-neutral"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#52525b" />
              </marker>
              <marker
                id="arrow-taint"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
              </marker>
            </defs>

            <g transform={`translate(${pan.x}, ${pan.y})`}>
              {/* Base Edges */}
              {layout.positionedEdges.map(({ edge, pathD }) => {
                const isSelectedPathEdge = activeEdgeSet
                  ? activeEdgeSet.has(edge.id)
                  : edge.tainted;
                const dimmed = Boolean(activeEdgeSet && !isSelectedPathEdge);

                return (
                  <g key={edge.id} opacity={dimmed ? 0.2 : 1}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={edge.tainted ? '#7f1d1d' : '#3f3f46'}
                      strokeWidth={edge.tainted ? 2 : 1.25}
                      markerEnd={
                        edge.tainted
                          ? 'url(#arrow-taint)'
                          : 'url(#arrow-neutral)'
                      }
                    />
                    {edge.tainted && isSelectedPathEdge && (
                      <path
                        d={pathD}
                        fill="none"
                        stroke="#ef4444"
                        strokeWidth={2}
                        strokeDasharray="6 10"
                        className="by-pulse-edge"
                      />
                    )}
                  </g>
                );
              })}

              {/* DAG Nodes */}
              {layout.positionedNodes.map(({ node, x, y, width, height }) => {
                const inActivePath = activeNodeSet
                  ? activeNodeSet.has(node.id)
                  : true;
                const isCritical = node.severity === 'critical';
                const isSink = node.type === 'sink';
                const isHardenedClean =
                  effectiveViewMode === 'after' && !node.tainted;
                const borderColor = node.tainted
                  ? isCritical || isSink
                    ? '#ef4444'
                    : '#f59e0b'
                  : isHardenedClean
                    ? '#065f46'
                    : '#27272a';
                const accentBar = node.tainted
                  ? isCritical || isSink
                    ? '#ef4444'
                    : '#f59e0b'
                  : isHardenedClean
                    ? '#10b981'
                    : node.type === 'trigger'
                      ? '#52525b'
                      : '#3f3f46';

                return (
                  <g
                    key={node.id}
                    data-dag-node="true"
                    transform={`translate(${x}, ${y})`}
                    opacity={inActivePath ? 1 : 0.28}
                    onClick={() => handleNodeClick(node)}
                    className="cursor-pointer"
                  >
                    <title>{`${node.label}${node.subtitle ? `\n${node.subtitle}` : ''}`}</title>
                    <rect
                      width={width}
                      height={height}
                      fill="#111113"
                      stroke={borderColor}
                      strokeWidth={node.tainted ? 1.5 : 1}
                    />
                    <rect width={4} height={height} fill={accentBar} />

                    {/* Top Node Type Tag */}
                    <text
                      x={14}
                      y={17}
                      fill={node.tainted ? '#fca5a5' : '#71717a'}
                      fontSize="9"
                      fontFamily="var(--font-geist-mono), monospace"
                      letterSpacing="0.08em"
                    >
                      {NODE_TYPE_TAG[node.type]}
                      {node.severity ? ` · ${node.severity.toUpperCase()}` : ''}
                    </text>

                    {/* Taint Beacon on Sinks */}
                    {isSink && node.tainted && (
                      <circle
                        cx={width - 14}
                        cy={14}
                        r={4}
                        fill="#ef4444"
                        className="by-sink-beacon"
                      />
                    )}

                    {/* Primary Node Label */}
                    <text
                      x={14}
                      y={36}
                      fill="#f4f4f5"
                      fontSize="12"
                      fontWeight="600"
                      fontFamily="var(--font-geist-sans), sans-serif"
                    >
                      {truncateText(node.label, 27)}
                    </text>

                    {/* Subtitle */}
                    <text
                      x={14}
                      y={53}
                      fill="#a1a1aa"
                      fontSize="10"
                      fontFamily="var(--font-geist-mono), monospace"
                    >
                      {truncateText(node.subtitle ?? '', 31)}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}
      </div>
    </section>
  );
}
