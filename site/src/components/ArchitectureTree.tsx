// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useMemo, useState } from 'react';
import { TREE_NODES, type TreeNodeSpec, type TreeTrack } from '../data/treeData';
import { CodeBlock } from './CodeBlock';

const NODE_W = 228;
const NODE_H = 74;
const COL_X: Record<number, number> = {
  0: 28,
  1: 318,
  2: 612,
  3: 906,
};
const ROW_GAP = 94;
const TOP_PAD = 36;

interface PositionedNode {
  spec: TreeNodeSpec;
  x: number;
  y: number;
  childIds: string[];
}

function getAncestors(nodeId: string, byId: Map<string, TreeNodeSpec>): Set<string> {
  const result = new Set<string>();
  let cur: TreeNodeSpec | undefined = byId.get(nodeId);
  while (cur) {
    result.add(cur.id);
    cur = cur.parentId ? byId.get(cur.parentId) : undefined;
  }
  return result;
}

function getDescendants(nodeId: string, childrenMap: Map<string, string[]>): Set<string> {
  const result = new Set<string>();
  const stack = [nodeId];
  while (stack.length > 0) {
    const id = stack.pop()!;
    result.add(id);
    for (const childId of childrenMap.get(id) || []) {
      stack.push(childId);
    }
  }
  return result;
}

export const ArchitectureTree: React.FC = () => {
  const [stage, setStage] = useState<number>(4);
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [trackFilter, setTrackFilter] = useState<TreeTrack>('all');
  const [collapsedIds, setCollapsedIds] = useState<Set<string>>(() => new Set());
  const [selectedId, setSelectedId] = useState<string>('rt-bola');
  const [viewMode, setViewMode] = useState<'horizontal' | 'vertical'>(() =>
    typeof window !== 'undefined' && window.innerWidth < 820 ? 'vertical' : 'horizontal'
  );

  const byId = useMemo(() => {
    const map = new Map<string, TreeNodeSpec>();
    for (const n of TREE_NODES) map.set(n.id, n);
    return map;
  }, []);

  const childrenMap = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const n of TREE_NODES) {
      if (n.parentId) {
        const list = map.get(n.parentId) || [];
        list.push(n.id);
        map.set(n.parentId, list);
      }
    }
    return map;
  }, []);

  useEffect(() => {
    if (!isPlaying) return undefined;
    const timer = window.setInterval(() => {
      setStage((prev) => (prev >= 4 ? 1 : prev + 1));
    }, 2400);
    return () => window.clearInterval(timer);
  }, [isPlaying]);

  const isNodeAllowed = useMemo(() => {
    return (node: TreeNodeSpec): boolean => {
      if (node.stage > stage) return false;
      if (trackFilter === 'codeguard' && node.track !== 'core' && node.track !== 'codeguard') {
        return false;
      }
      if (trackFilter === 'runtime' && node.track !== 'core' && node.track !== 'runtime') {
        return false;
      }
      return true;
    };
  }, [stage, trackFilter]);

  const visibleNodes = useMemo(() => {
    const isVisible = (node: TreeNodeSpec): boolean => {
      if (!isNodeAllowed(node)) return false;
      let parentId = node.parentId;
      while (parentId) {
        if (collapsedIds.has(parentId)) return false;
        const parent = byId.get(parentId);
        if (!parent || !isNodeAllowed(parent)) return false;
        parentId = parent.parentId;
      }
      return true;
    };

    const filtered = TREE_NODES.filter(isVisible);
    const byLevel = new Map<number, TreeNodeSpec[]>();
    for (const n of filtered) {
      const bucket = byLevel.get(n.level) || [];
      bucket.push(n);
      byLevel.set(n.level, bucket);
    }

    const maxRows = Math.max(
      1,
      ...Array.from(byLevel.values()).map((bucket) => bucket.length)
    );
    const totalHeight = Math.max(360, TOP_PAD * 2 + (maxRows - 1) * ROW_GAP + NODE_H);

    const positioned: PositionedNode[] = [];
    const posMap = new Map<string, PositionedNode>();

    for (const level of [0, 1, 2, 3]) {
      const bucket = byLevel.get(level) || [];
      const groupHeight = bucket.length > 0 ? (bucket.length - 1) * ROW_GAP + NODE_H : 0;
      const startY = Math.round((totalHeight - groupHeight) / 2);

      bucket.forEach((spec, idx) => {
        const node: PositionedNode = {
          spec,
          x: COL_X[level],
          y: startY + idx * ROW_GAP,
          childIds: childrenMap.get(spec.id) || [],
        };
        positioned.push(node);
        posMap.set(spec.id, node);
      });
    }

    return { positioned, posMap, totalHeight };
  }, [isNodeAllowed, collapsedIds, byId, childrenMap]);

  const selectedNode = byId.get(selectedId) || TREE_NODES[0];

  const highlightedSet = useMemo(() => {
    const ancestors = getAncestors(selectedNode.id, byId);
    const descendants = getDescendants(selectedNode.id, childrenMap);
    return new Set([...ancestors, ...descendants]);
  }, [selectedNode.id, byId, childrenMap]);

  const toggleCollapse = (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    setIsPlaying(false);
    setCollapsedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleStep = () => {
    setIsPlaying(false);
    setStage((prev) => (prev >= 4 ? 1 : prev + 1));
  };

  const handleExpandAll = () => {
    setIsPlaying(false);
    setCollapsedIds(new Set());
    setStage(4);
  };

  const handleReset = () => {
    setIsPlaying(false);
    setCollapsedIds(new Set());
    setTrackFilter('all');
    setStage(1);
    setSelectedId('root');
  };

  const accentStroke = (accent: TreeNodeSpec['accent']) => {
    if (accent === 'blue') return '#3B82F6';
    if (accent === 'red') return '#EF4444';
    if (accent === 'muted') return 'var(--text-dim)';
    return 'var(--tree-neutral-accent)';
  };

  // Recursive Vertical Expanding Branch Tree for mobile & narrow viewports
  const renderVerticalBranch = (nodeId: string, depth: number): React.ReactNode => {
    const spec = byId.get(nodeId);
    if (!spec || !isNodeAllowed(spec)) return null;

    const visibleChildIds = (childrenMap.get(nodeId) || []).filter((cid) => {
      const child = byId.get(cid);
      return Boolean(child && isNodeAllowed(child));
    });
    const hasChildren = visibleChildIds.length > 0;
    const isCollapsed = collapsedIds.has(nodeId);
    const isSelected = spec.id === selectedNode.id;
    const inLineage = highlightedSet.has(spec.id);

    return (
      <li
        key={spec.id}
        className={`vtree-branch depth-${depth} accent-${spec.accent}${
          inLineage ? ' in-lineage' : ''
        }${spec.dashed ? ' is-dashed' : ''}`}
      >
        <div
          role="button"
          tabIndex={0}
          className={`vtree-node accent-${spec.accent}${isSelected ? ' is-selected' : ''}${
            !inLineage ? ' is-dimmed' : ''
          }${spec.dashed ? ' is-dashed' : ''}`}
          onClick={() => {
            setIsPlaying(false);
            setSelectedId(spec.id);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              setIsPlaying(false);
              setSelectedId(spec.id);
            }
          }}
        >
          <div className="vtree-node-main">
            <div className="vtree-node-top">
              <span className={`vtree-dot accent-${spec.accent}`} />
              <span className={`vtree-badge accent-${spec.accent}`}>{spec.badge}</span>
              <span className="vtree-level">L{spec.level + 1}</span>
            </div>
            <div className="vtree-title">{spec.title}</div>
            <div className="vtree-sub">{spec.subtitle}</div>
          </div>

          {hasChildren && (
            <button
              type="button"
              className="vtree-toggle"
              aria-label={isCollapsed ? `Expand ${spec.title} branch` : `Collapse ${spec.title} branch`}
              onClick={(e) => toggleCollapse(e, spec.id)}
            >
              {isCollapsed ? `+${visibleChildIds.length}` : '−'}
            </button>
          )}
        </div>

        {hasChildren && !isCollapsed && (
          <ul className={`vtree-children accent-${spec.accent}${isPlaying ? ' is-pulsing' : ''}`}>
            {visibleChildIds.map((cid) => renderVerticalBranch(cid, depth + 1))}
          </ul>
        )}
      </li>
    );
  };

  return (
    <div>
      {/* Controls bar */}
      <div className="tree-toolbar">
        <div className="tree-toolbar-group">
          <button
            type="button"
            className={`btn btn-sm ${isPlaying ? 'btn-blue' : 'btn-primary'}`}
            onClick={() => setIsPlaying((p) => !p)}
          >
            {isPlaying ? 'Pause Pulse' : 'Play Pipeline'}
          </button>
          <button type="button" className="btn btn-sm btn-secondary" onClick={handleStep}>
            Step Stage ({stage}/4)
          </button>
          <button type="button" className="btn btn-sm btn-ghost" onClick={handleExpandAll}>
            Expand All
          </button>
          <button type="button" className="btn btn-sm btn-ghost" onClick={handleReset}>
            Reset
          </button>
        </div>

        <div className="tree-toolbar-group">
          <span className="tree-stage-indicator">
            Stage {stage}/4 · Tap any node to inspect · +/− collapses branches
          </span>
          {(['all', 'codeguard', 'runtime'] as TreeTrack[]).map((track) => (
            <button
              key={track}
              type="button"
              className={`chip${trackFilter === track ? ' active' : ''}`}
              onClick={() => {
                setTrackFilter(track);
                setStage(4);
              }}
            >
              {track === 'all' ? 'All Pipelines' : track === 'codeguard' ? 'CodeGuard CLI' : 'Shield Runtime'}
            </button>
          ))}
          <button
            type="button"
            className={`chip${viewMode === 'vertical' ? ' active' : ''}`}
            onClick={() => setViewMode((m) => (m === 'horizontal' ? 'vertical' : 'horizontal'))}
          >
            {viewMode === 'horizontal' ? 'Vertical Branch Tree' : 'Horizontal SVG Tree'}
          </button>
        </div>
      </div>

      {/* Interactive Tree Canvas (Horizontal SVG Tree OR Vertical Branching Tree) */}
      <div className="tree-canvas-frame">
        {viewMode === 'vertical' ? (
          <div className="vtree-wrap" role="tree" aria-label="Klyvex Security vertical branching tree">
            <div className="vtree-legend">
              <span className="badge badge-blue">CodeGuard Branch</span>
              <span className="badge badge-red">Shield Runtime Branch</span>
              <span className="badge">Tap +/− to expand/collapse</span>
            </div>
            <ul className="vtree-root">{renderVerticalBranch('root', 0)}</ul>
          </div>
        ) : (
          <svg
            className="tree-svg"
            viewBox={`0 0 1164 ${visibleNodes.totalHeight}`}
            role="img"
            aria-label="Klyvex Security deterministic scan and runtime pipeline tree diagram"
          >
            <defs>
              <linearGradient id="nodeGlassFill" x1="0%" y1="0%" x2="0%" y2="100%">
                <stop offset="0%" stopColor="var(--tree-node-stop-0)" stopOpacity="0.97" />
                <stop offset="38%" stopColor="var(--tree-node-stop-1)" stopOpacity="0.95" />
                <stop offset="100%" stopColor="var(--tree-node-stop-2)" stopOpacity="0.98" />
              </linearGradient>
              <linearGradient id="edgeGradBlue" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="var(--tree-edge-start)" stopOpacity="0.85" />
                <stop offset="100%" stopColor="#3B82F6" stopOpacity="1" />
              </linearGradient>
              <linearGradient id="edgeGradRed" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="var(--tree-edge-start)" stopOpacity="0.85" />
                <stop offset="100%" stopColor="#EF4444" stopOpacity="1" />
              </linearGradient>
              <filter id="pulseGlowBlue" x="-50%" y="-50%" width="200%" height="200%">
                <feGaussianBlur stdDeviation="2.6" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Column Stage Headers */}
            {[
              { x: COL_X[0], label: '01 · TARGET INPUT' },
              { x: COL_X[1], label: '02 · ENGINE TRACKS' },
              { x: COL_X[2], label: '03 · ACTIVE DETECTORS' },
              { x: COL_X[3], label: '04 · SANITIZED OUTPUTS' },
            ].map((col) => (
              <text
                key={col.label}
                x={col.x}
                y={20}
                fill="var(--text-dim)"
                fontFamily="JetBrains Mono, monospace"
                fontSize="10.5"
                fontWeight="600"
                letterSpacing="0.08em"
              >
                {col.label}
              </text>
            ))}

            {/* Edges + Animated Data Pulses */}
            {visibleNodes.positioned.map((node) => {
              if (!node.spec.parentId) return null;
              const parent = visibleNodes.posMap.get(node.spec.parentId);
              if (!parent) return null;

              const x1 = parent.x + NODE_W;
              const y1 = parent.y + NODE_H / 2;
              const x2 = node.x;
              const y2 = node.y + NODE_H / 2;
              const dx = (x2 - x1) * 0.52;
              const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
              const edgeId = `edge-${parent.spec.id}-${node.spec.id}`;

              const onSelectedLineage =
                highlightedSet.has(parent.spec.id) && highlightedSet.has(node.spec.id);

              let edgeClass = 'tree-edge-base';
              if (node.spec.dashed) {
                edgeClass = 'tree-edge-base tree-edge-dashed';
              } else if (onSelectedLineage) {
                edgeClass =
                  node.spec.accent === 'red'
                    ? 'tree-edge-active-red'
                    : node.spec.accent === 'blue'
                      ? 'tree-edge-active-blue'
                      : 'tree-edge-active-white';
              }

              const pulseColor =
                node.spec.accent === 'red'
                  ? '#EF4444'
                  : node.spec.accent === 'blue'
                    ? '#3B82F6'
                    : 'var(--tree-neutral-accent)';

              return (
                <g key={edgeId}>
                  <path id={edgeId} d={d} className={edgeClass} />
                  {!node.spec.dashed && (onSelectedLineage || isPlaying) && (
                    <circle r="3.4" fill={pulseColor} filter="url(#pulseGlowBlue)">
                      <animateMotion
                        dur={onSelectedLineage ? '1.8s' : '3.0s'}
                        repeatCount="indefinite"
                        path={d}
                      />
                    </circle>
                  )}
                </g>
              );
            })}

            {/* Interactive Tree Nodes */}
            {visibleNodes.positioned.map(({ spec, x, y, childIds }) => {
              const isSelected = spec.id === selectedNode.id;
              const inLineage = highlightedSet.has(spec.id);
              const hasChildren = childIds.length > 0;
              const isCollapsed = collapsedIds.has(spec.id);
              const stripe = accentStroke(spec.accent);

              return (
                <g
                  key={spec.id}
                  transform={`translate(${x}, ${y})`}
                  className={[
                    'tree-node-group',
                    isSelected ? 'is-selected' : '',
                    !inLineage ? 'is-dimmed' : '',
                    `accent-${spec.accent}`,
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onClick={() => {
                    setIsPlaying(false);
                    setSelectedId(spec.id);
                  }}
                >
                  <rect
                    width={NODE_W}
                    height={NODE_H}
                    rx="11"
                    className="tree-node-rect"
                    strokeDasharray={spec.dashed ? '4 4' : undefined}
                  />
                  <line
                    x1="12"
                    y1="1.2"
                    x2={NODE_W - 12}
                    y2="1.2"
                    stroke="rgba(255,255,255,0.26)"
                    strokeWidth="1"
                    strokeLinecap="round"
                  />
                  <rect x="0" y="10" width="3.5" height={NODE_H - 20} rx="2" fill={stripe} />
                  <circle cx="18" cy="21" r="3.5" fill={stripe} />
                  <text
                    x="28"
                    y="24.5"
                    fill={spec.accent === 'muted' ? 'var(--text-dim)' : stripe}
                    fontFamily="JetBrains Mono, monospace"
                    fontSize="10"
                    fontWeight="700"
                    letterSpacing="0.06em"
                  >
                    {spec.badge}
                  </text>
                  <text
                    x="16"
                    y="45"
                    fill="var(--text)"
                    fontFamily="Inter, sans-serif"
                    fontSize="13.5"
                    fontWeight="700"
                  >
                    {spec.title}
                  </text>
                  <text
                    x="16"
                    y="62"
                    fill="var(--text-muted)"
                    fontFamily="JetBrains Mono, monospace"
                    fontSize="10.2"
                  >
                    {spec.subtitle}
                  </text>

                  {hasChildren && (
                    <g
                      transform={`translate(${NODE_W - 28}, 10)`}
                      onClick={(e) => toggleCollapse(e, spec.id)}
                    >
                      <rect
                        width="20"
                        height="20"
                        rx="6"
                        fill="var(--tree-toggle-bg)"
                        stroke="var(--border-strong)"
                        strokeWidth="1"
                      />
                      <text
                        x="10"
                        y="14"
                        textAnchor="middle"
                        fill="var(--text)"
                        fontFamily="JetBrains Mono, monospace"
                        fontSize="12"
                        fontWeight="700"
                      >
                        {isCollapsed ? '+' : '−'}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}
          </svg>
        )}
      </div>

      {/* Node Detail Inspector */}
      <div className="tree-inspector">
        <div className="tree-inspector-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <span
                className={`badge ${
                  selectedNode.accent === 'blue'
                    ? 'badge-blue'
                    : selectedNode.accent === 'red'
                      ? 'badge-red'
                      : ''
                }`}
              >
                {selectedNode.badge}
              </span>
              <span className="badge">Stage 0{selectedNode.stage}</span>
            </div>
            <h2 style={{ margin: '0 0 6px', fontSize: '1.35rem', color: 'var(--text)' }}>
              {selectedNode.title}
            </h2>
            <p style={{ margin: 0, color: 'var(--text-muted)', maxWidth: 760 }}>
              {selectedNode.summary}
            </p>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 240 }}>
            {selectedNode.guarantees.map((item) => (
              <div
                key={item}
                style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', display: 'flex', gap: 8 }}
              >
                <span style={{ color: selectedNode.accent === 'red' ? '#ef4444' : '#3b82f6' }}>
                  ■
                </span>
                <span>{item}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="tree-inspector-grid">
          <CodeBlock label={selectedNode.codeLabel} code={selectedNode.codeSnippet} />
          <CodeBlock label="Sanitized JSON Envelope" code={selectedNode.jsonPreview} />
        </div>
      </div>
    </div>
  );
};
