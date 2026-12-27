// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useRef } from 'react';

interface KsGravityCanvasProps {
  /** Reference to the hero section container for full-bleed overlay sizing & pointer tracking */
  containerRef: React.RefObject<HTMLElement | null>;
}

type ParticleRole =
  | 'shield'
  | 'letterK'
  | 'letterS'
  | 'blueEdge'
  | 'redNotch'
  | 'festiveGold'
  | 'festiveGreen'
  | 'ambient';

type ShardShape = 'shard' | 'diamond' | 'bar' | 'star' | 'dot';

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  tx: number;
  ty: number;
  angle: number;
  spin: number;
  baseSize: number;
  role: ParticleRole;
  shape: ShardShape;
  ambientTone: 'snow' | 'gold' | 'green' | 'red' | 'blue';
  phase: number;
  orbitAmp: number;
  orbitSpeed: number;
  springK: number;
  damping: number;
  alpha: number;
}

interface Palette {
  isLight: boolean;
  core: string;
  coreSoft: string;
  blue: string;
  red: string;
  gold: string;
  green: string;
  snow: string;
  haloBlue: string;
  haloRed: string;
  haloGold: string;
  haloGreen: string;
}

function getThemePalette(): Palette {
  const isLight =
    typeof document !== 'undefined' &&
    document.documentElement.getAttribute('data-theme') === 'light';

  if (isLight) {
    return {
      isLight: true,
      core: '#0b0d14',
      coreSoft: '#334155',
      blue: '#2563eb',
      red: '#dc2626',
      gold: '#d97706',
      green: '#059669',
      snow: 'rgba(15, 23, 42, 0.22)',
      haloBlue: 'rgba(37, 99, 235, 0.12)',
      haloRed: 'rgba(220, 38, 38, 0.11)',
      haloGold: 'rgba(217, 119, 6, 0.1)',
      haloGreen: 'rgba(5, 150, 105, 0.09)',
    };
  }

  return {
    isLight: false,
    core: '#ffffff',
    coreSoft: '#d2dcf0',
    blue: '#3b82f6',
    red: '#ef4444',
    gold: '#fbbf24',
    green: '#10b981',
    snow: 'rgba(241, 245, 255, 0.42)',
    haloBlue: 'rgba(59, 130, 246, 0.18)',
    haloRed: 'rgba(239, 68, 68, 0.17)',
    haloGold: 'rgba(251, 191, 36, 0.12)',
    haloGreen: 'rgba(16, 185, 129, 0.12)',
  };
}

/** Deterministic pseudo-random generator for repeatable architectural geometry */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface PolySegment {
  points: Array<[number, number]>;
  role: ParticleRole;
  density: number;
  spread: number;
}

/**
 * Architectural vector paths modeled directly after the Klyvex Security KS Shield crest
 * (normalized coordinates in [-1, 1] x [-1, 1]), enriched with subtle festive gold &
 * evergreen accents during the holiday window.
 */
const KS_VECTOR_PATHS: PolySegment[] = [
  // Outer pointed Shield Crest
  {
    role: 'shield',
    density: 1.08,
    spread: 0.022,
    points: [
      [0.0, -0.96],
      [-0.78, -0.66],
      [-0.78, 0.06],
      [-0.68, 0.42],
      [-0.4, 0.72],
      [0.0, 0.96],
      [0.4, 0.72],
      [0.68, 0.42],
      [0.78, 0.06],
      [0.78, -0.44],
    ],
  },
  // Top-right shield shoulder before the red corner bevel
  {
    role: 'shield',
    density: 0.95,
    spread: 0.02,
    points: [
      [0.0, -0.96],
      [0.44, -0.79],
      [0.62, -0.72],
    ],
  },
  // Signature Alert / Festive Red top-right corner notch shard
  {
    role: 'redNotch',
    density: 2.2,
    spread: 0.024,
    points: [
      [0.68, -0.71],
      [0.82, -0.65],
      [0.82, -0.51],
      [0.68, -0.71],
    ],
  },
  // Subtle Holiday Gold star crest highlight along the top shield crown
  {
    role: 'festiveGold',
    density: 0.52,
    spread: 0.026,
    points: [
      [-0.28, -0.86],
      [0.0, -0.97],
      [0.28, -0.86],
    ],
  },
  // Subtle Evergreen Pine accent framing the lower-left & lower-right shield bevels
  {
    role: 'festiveGreen',
    density: 0.45,
    spread: 0.024,
    points: [
      [-0.71, 0.36],
      [-0.43, 0.69],
      [0.0, 0.95],
      [0.43, 0.69],
      [0.71, 0.36],
    ],
  },
  // Architectural K — vertical spine
  {
    role: 'letterK',
    density: 1.32,
    spread: 0.028,
    points: [
      [-0.47, -0.49],
      [-0.47, 0.46],
    ],
  },
  // Architectural K — upper diagonal
  {
    role: 'letterK',
    density: 1.35,
    spread: 0.028,
    points: [
      [-0.45, 0.02],
      [0.02, -0.47],
      [0.24, -0.7],
    ],
  },
  // Architectural K — lower diagonal
  {
    role: 'letterK',
    density: 1.32,
    spread: 0.028,
    points: [
      [-0.27, -0.14],
      [0.14, 0.3],
    ],
  },
  // Architectural S — top bevel hook
  {
    role: 'letterS',
    density: 1.35,
    spread: 0.026,
    points: [
      [0.52, -0.17],
      [0.52, -0.45],
      [0.24, -0.54],
      [0.01, -0.26],
    ],
  },
  // Architectural S — core diagonal & lower wrap
  {
    role: 'letterS',
    density: 1.4,
    spread: 0.026,
    points: [
      [0.01, -0.26],
      [0.44, 0.17],
      [0.36, 0.45],
      [0.0, 0.64],
      [-0.26, 0.47],
      [-0.26, 0.25],
    ],
  },
  // Electric Blue inner S-crease energy edge
  {
    role: 'blueEdge',
    density: 1.6,
    spread: 0.018,
    points: [
      [-0.06, -0.19],
      [0.36, 0.21],
      [0.27, 0.41],
      [0.02, 0.54],
    ],
  },
];

function buildParticles(
  width: number,
  height: number,
  cx: number,
  cy: number,
  radius: number,
  compact: boolean,
): Particle[] {
  const rand = mulberry32(20261225);
  const particles: Particle[] = [];
  const baseStep = compact ? 0.068 : 0.044;

  for (const seg of KS_VECTOR_PATHS) {
    const pts = seg.points;
    for (let i = 0; i < pts.length - 1; i += 1) {
      const [x1, y1] = pts[i];
      const [x2, y2] = pts[i + 1];
      const dx = x2 - x1;
      const dy = y2 - y1;
      const segLen = Math.hypot(dx, dy);
      const tangent = Math.atan2(dy, dx);
      const count = Math.max(2, Math.round((segLen / baseStep) * seg.density));

      for (let k = 0; k < count; k += 1) {
        const t = count === 1 ? 0.5 : k / count;
        const nx = -dy / (segLen || 1);
        const ny = dx / (segLen || 1);
        const jitterN = (rand() - 0.5) * 2 * seg.spread;
        const jitterT = (rand() - 0.5) * 0.016;

        const px = x1 + dx * t + nx * jitterN + (dx / (segLen || 1)) * jitterT;
        const py = y1 + dy * t + ny * jitterN + (dy / (segLen || 1)) * jitterT;

        const tx = cx + px * radius;
        const ty = cy + py * radius;

        const spawnAngle = rand() * Math.PI * 2;
        const spawnDist = radius * (0.02 + rand() * 0.07);
        const sx = tx + Math.cos(spawnAngle) * spawnDist;
        const sy = ty + Math.sin(spawnAngle) * spawnDist;

        let shape: ShardShape = 'shard';
        if (seg.role === 'redNotch') {
          shape = 'diamond';
        } else if (seg.role === 'festiveGold') {
          shape = 'star';
        } else if (seg.role === 'festiveGreen') {
          shape = 'diamond';
        } else if (seg.role === 'blueEdge') {
          shape = rand() > 0.35 ? 'bar' : 'diamond';
        } else if (seg.role === 'shield') {
          shape = rand() > 0.45 ? 'bar' : 'shard';
        } else {
          const r = rand();
          shape = r > 0.62 ? 'shard' : r > 0.25 ? 'diamond' : 'bar';
        }

        const baseSize =
          seg.role === 'redNotch'
            ? 2.8 + rand() * 2.1
            : seg.role === 'festiveGold'
              ? 3.1 + rand() * 2.1
              : seg.role === 'festiveGreen'
                ? 2.5 + rand() * 1.8
                : seg.role === 'blueEdge'
                  ? 2.4 + rand() * 1.9
                  : seg.role === 'shield'
                    ? 2.1 + rand() * 1.8
                    : 2.6 + rand() * 2.1;

        particles.push({
          x: sx,
          y: sy,
          vx: (rand() - 0.5) * 0.9,
          vy: (rand() - 0.5) * 0.9,
          tx,
          ty,
          angle: tangent + (rand() - 0.5) * 0.35,
          spin: (rand() - 0.5) * 0.015,
          baseSize: compact ? baseSize * 0.88 : baseSize,
          role: seg.role,
          shape,
          ambientTone: 'snow',
          phase: rand() * Math.PI * 2,
          orbitAmp: seg.role === 'shield' ? 1.6 + rand() * 1.5 : 1.1 + rand() * 1.4,
          orbitSpeed: 0.65 + rand() * 0.95,
          springK: 0.06 + rand() * 0.025,
          damping: 0.82 + rand() * 0.05,
          alpha: 0.76 + rand() * 0.24,
        });
      }
    }
  }

  // Ambient festive zero-gravity field: drifting snow sparkles, holiday gold stars,
  // pine green diamonds, and holly red/ice blue flecks across the entire hero overlay
  const ambientCount = compact ? 52 : 118;
  for (let i = 0; i < ambientCount; i += 1) {
    const ax = rand() * width;
    const ay = rand() * height;
    const r = rand();
    const tonePick = rand();
    const ambientTone: Particle['ambientTone'] =
      tonePick < 0.42
        ? 'snow'
        : tonePick < 0.58
          ? 'gold'
          : tonePick < 0.74
            ? 'green'
            : tonePick < 0.88
              ? 'red'
              : 'blue';

    particles.push({
      x: ax,
      y: ay,
      vx: (rand() - 0.5) * 0.35,
      vy: (rand() - 0.5) * 0.35,
      tx: ax,
      ty: ay,
      angle: rand() * Math.PI * 2,
      spin: (rand() - 0.5) * 0.022,
      baseSize: ambientTone === 'gold' ? 2.4 + rand() * 2.2 : 1.6 + rand() * 2.3,
      role: 'ambient',
      shape:
        ambientTone === 'gold'
          ? 'star'
          : ambientTone === 'snow' && r > 0.55
            ? 'star'
            : r > 0.5
              ? 'diamond'
              : 'dot',
      ambientTone,
      phase: rand() * Math.PI * 2,
      orbitAmp: 10 + rand() * 18,
      orbitSpeed: 0.24 + rand() * 0.44,
      springK: 0.008 + rand() * 0.008,
      damping: 0.92,
      alpha: ambientTone === 'snow' ? 0.34 + rand() * 0.36 : 0.48 + rand() * 0.36,
    });
  }

  return particles;
}

function drawShard(
  ctx: CanvasRenderingContext2D,
  p: Particle,
  size: number,
  angle: number,
): void {
  ctx.save();
  ctx.translate(p.x, p.y);
  ctx.rotate(angle);

  if (p.shape === 'bar') {
    const w = size * 2.15;
    const h = Math.max(1.3, size * 0.68);
    ctx.beginPath();
    ctx.roundRect(-w * 0.5, -h * 0.5, w, h, h * 0.45);
    ctx.fill();
  } else if (p.shape === 'star') {
    // Crisp 4-point festive sparkle / snowflake star
    const outer = size * 1.45;
    const inner = size * 0.36;
    ctx.beginPath();
    for (let i = 0; i < 8; i += 1) {
      const r = i % 2 === 0 ? outer : inner;
      const a = (i * Math.PI) / 4;
      const sx = Math.cos(a) * r;
      const sy = Math.sin(a) * r;
      if (i === 0) ctx.moveTo(sx, sy);
      else ctx.lineTo(sx, sy);
    }
    ctx.closePath();
    ctx.fill();
  } else if (p.shape === 'diamond') {
    const s = size * 1.15;
    ctx.beginPath();
    ctx.moveTo(0, -s);
    ctx.lineTo(s * 0.76, 0);
    ctx.lineTo(0, s);
    ctx.lineTo(-s * 0.76, 0);
    ctx.closePath();
    ctx.fill();
  } else if (p.shape === 'shard') {
    const s = size * 1.3;
    ctx.beginPath();
    ctx.moveTo(s, 0);
    ctx.lineTo(-s * 0.72, -s * 0.62);
    ctx.lineTo(-s * 0.42, s * 0.65);
    ctx.closePath();
    ctx.fill();
  } else {
    ctx.beginPath();
    ctx.arc(0, 0, size * 0.78, 0, Math.PI * 2);
    ctx.fill();
  }

  ctx.restore();
}

export const KsGravityCanvas: React.FC<KsGravityCanvasProps> = ({
  containerRef,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const particlesRef = useRef<Particle[]>([]);
  const centerRef = useRef<{ cx: number; cy: number; radius: number; compact: boolean }>({
    cx: 480,
    cy: 220,
    radius: 165,
    compact: false,
  });

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let palette = getThemePalette();
    let width = container.clientWidth || 960;
    let height = container.clientHeight || 480;
    let rafId = 0;
    const startTime = performance.now();

    const pointer = {
      x: -9999,
      y: -9999,
      vx: 0,
      vy: 0,
      active: false,
      radius: 122,
    };

    const measureAndSeed = (preservePositions: boolean) => {
      const rect = container.getBoundingClientRect();
      width = Math.max(300, Math.round(rect.width));
      height = Math.max(240, Math.round(rect.height));

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const nextW = Math.round(width * dpr);
      const nextH = Math.round(height * dpr);
      if (canvas.width !== nextW || canvas.height !== nextH) {
        canvas.width = nextW;
        canvas.height = nextH;
      }
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const compact = width < 960;
      pointer.radius = compact ? 92 : 138;

      const cx = compact ? width * 0.54 : Math.min(width - 190, width * 0.74);
      const cy = compact ? Math.min(height * 0.34, 210) : height * 0.5;
      const radius = compact
        ? Math.min(width * 0.36, 152)
        : Math.min(width * 0.2, height * 0.41, 192);

      centerRef.current = { cx, cy, radius, compact };

      const prev = particlesRef.current;
      const next = buildParticles(width, height, cx, cy, radius, compact);
      if (preservePositions && prev.length === next.length) {
        for (let i = 0; i < next.length; i += 1) {
          next[i].x = prev[i].x;
          next[i].y = prev[i].y;
          next[i].vx = prev[i].vx;
          next[i].vy = prev[i].vy;
        }
      } else if (reducedMotion) {
        for (const p of next) {
          p.x = p.tx;
          p.y = p.ty;
        }
      }
      particlesRef.current = next;
    };

    const drawFrame = (now: number) => {
      if (document.hidden) {
        rafId = window.requestAnimationFrame(drawFrame);
        return;
      }

      const elapsed = (now - startTime) * 0.001;
      ctx.clearRect(0, 0, width, height);

      const { cx, cy, radius, compact } = centerRef.current;
      const crestAlphaScale = compact ? 0.42 : 0.94;

      // Soft multi-tone festive ambient glow behind the KS shield (zero gridlines)
      const blueAura = ctx.createRadialGradient(
        cx - radius * 0.18,
        cy + radius * 0.12,
        radius * 0.05,
        cx,
        cy,
        radius * 1.4,
      );
      blueAura.addColorStop(0, palette.haloBlue);
      blueAura.addColorStop(0.55, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = blueAura;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.4, 0, Math.PI * 2);
      ctx.fill();

      const redAura = ctx.createRadialGradient(
        cx + radius * 0.72,
        cy - radius * 0.62,
        4,
        cx + radius * 0.72,
        cy - radius * 0.62,
        radius * 0.78,
      );
      redAura.addColorStop(0, palette.haloRed);
      redAura.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = redAura;
      ctx.beginPath();
      ctx.arc(cx + radius * 0.72, cy - radius * 0.62, radius * 0.78, 0, Math.PI * 2);
      ctx.fill();

      const greenAura = ctx.createRadialGradient(
        cx - radius * 0.55,
        cy + radius * 0.64,
        4,
        cx - radius * 0.55,
        cy + radius * 0.64,
        radius * 0.72,
      );
      greenAura.addColorStop(0, palette.haloGreen);
      greenAura.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = greenAura;
      ctx.beginPath();
      ctx.arc(cx - radius * 0.55, cy + radius * 0.64, radius * 0.72, 0, Math.PI * 2);
      ctx.fill();

      const goldAura = ctx.createRadialGradient(
        cx,
        cy - radius * 0.92,
        2,
        cx,
        cy - radius * 0.92,
        radius * 0.55,
      );
      goldAura.addColorStop(0, palette.haloGold);
      goldAura.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = goldAura;
      ctx.beginPath();
      ctx.arc(cx, cy - radius * 0.92, radius * 0.55, 0, Math.PI * 2);
      ctx.fill();

      // Subtle cursor gravity lens glow when pointer moves across hero
      if (pointer.active && !reducedMotion) {
        const cursorGlow = ctx.createRadialGradient(
          pointer.x,
          pointer.y,
          2,
          pointer.x,
          pointer.y,
          pointer.radius * 1.15,
        );
        cursorGlow.addColorStop(0, palette.isLight ? 'rgba(37,99,235,0.1)' : 'rgba(251,191,36,0.11)');
        cursorGlow.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.fillStyle = cursorGlow;
        ctx.beginPath();
        ctx.arc(pointer.x, pointer.y, pointer.radius * 1.15, 0, Math.PI * 2);
        ctx.fill();
      }

      const particles = particlesRef.current;
      const total = particles.length;

      for (let i = 0; i < total; i += 1) {
        const p = particles[i];
        if (!reducedMotion) {
          const waveX = Math.cos(elapsed * p.orbitSpeed + p.phase) * p.orbitAmp;
          const waveY = Math.sin(elapsed * p.orbitSpeed * 0.85 + p.phase) * p.orbitAmp;
          const goalX = p.tx + waveX;
          const goalY = p.ty + waveY;

          p.vx += (goalX - p.x) * p.springK;
          p.vy += (goalY - p.y) * p.springK;

          if (pointer.active) {
            const dx = p.x - pointer.x;
            const dy = p.y - pointer.y;
            const distSq = dx * dx + dy * dy;
            const maxR = p.role === 'ambient' ? pointer.radius * 1.38 : pointer.radius;
            if (distSq < maxR * maxR && distSq > 0.01) {
              const dist = Math.sqrt(distSq);
              const strength = (1 - dist / maxR) * (p.role === 'ambient' ? 1.9 : 3.5);
              const nx = dx / dist;
              const ny = dy / dist;
              p.vx += nx * strength - ny * strength * 0.34 + pointer.vx * 0.07;
              p.vy += ny * strength + nx * strength * 0.34 + pointer.vy * 0.07;
            }
          }

          p.vx *= p.damping;
          p.vy *= p.damping;
          p.x += p.vx;
          p.y += p.vy;
        }
      }

      // Delicate architectural constellation filaments inside KS backbone
      ctx.lineWidth = 0.85;
      const maxLinkDist = radius * 0.17;
      const maxLinkSq = maxLinkDist * maxLinkDist;
      for (let i = 0; i < total; i += 1) {
        const a = particles[i];
        if (a.role === 'ambient' || a.role === 'festiveGold' || a.role === 'festiveGreen') continue;
        for (let step = 1; step <= 3; step += 1) {
          const b = particles[i + step];
          if (!b || b.role !== a.role) continue;
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dSq = dx * dx + dy * dy;
          if (dSq < maxLinkSq) {
            const fade = 1 - Math.sqrt(dSq) / maxLinkDist;
            if (a.role === 'blueEdge') {
              ctx.strokeStyle = palette.isLight
                ? `rgba(37, 99, 235, ${(fade * 0.42 * crestAlphaScale).toFixed(3)})`
                : `rgba(59, 130, 246, ${(fade * 0.5 * crestAlphaScale).toFixed(3)})`;
            } else if (a.role === 'redNotch') {
              ctx.strokeStyle = palette.isLight
                ? `rgba(220, 38, 38, ${(fade * 0.48 * crestAlphaScale).toFixed(3)})`
                : `rgba(239, 68, 68, ${(fade * 0.56 * crestAlphaScale).toFixed(3)})`;
            } else {
              ctx.strokeStyle = palette.isLight
                ? `rgba(15, 23, 42, ${(fade * 0.22 * crestAlphaScale).toFixed(3)})`
                : `rgba(255, 255, 255, ${(fade * 0.22 * crestAlphaScale).toFixed(3)})`;
            }
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }

      // Render shards & festive sparkles
      for (let i = 0; i < total; i += 1) {
        const p = particles[i];
        const speed = Math.hypot(p.vx, p.vy);
        const energized = Math.min(1, speed / 5.5);
        const twinkle = 0.78 + 0.22 * Math.sin(elapsed * 2.4 + p.phase);

        if (p.role === 'ambient') {
          ctx.globalAlpha = Math.min(1, p.alpha * twinkle);
          if (p.ambientTone === 'gold') ctx.fillStyle = palette.gold;
          else if (p.ambientTone === 'green') ctx.fillStyle = palette.green;
          else if (p.ambientTone === 'red') ctx.fillStyle = palette.red;
          else if (p.ambientTone === 'blue') ctx.fillStyle = palette.blue;
          else ctx.fillStyle = energized > 0.35 ? palette.gold : palette.snow;

          drawShard(ctx, p, p.baseSize * (1 + energized * 0.22), p.angle + elapsed * p.spin * 18);
          continue;
        }

        let fill = palette.core;
        if (p.role === 'redNotch') {
          fill = palette.red;
        } else if (p.role === 'blueEdge') {
          fill = palette.blue;
        } else if (p.role === 'festiveGold') {
          fill = palette.gold;
        } else if (p.role === 'festiveGreen') {
          fill = palette.green;
        } else if (energized > 0.44) {
          // Kinetic cursor energy flashes holiday gold, crimson, or emerald
          fill =
            p.role === 'letterS'
              ? palette.red
              : p.role === 'shield'
                ? palette.green
                : palette.gold;
        } else if (p.role === 'shield') {
          fill = palette.coreSoft;
        }

        ctx.globalAlpha =
          Math.min(1, p.alpha * (p.role === 'festiveGold' ? twinkle : 1) + energized * 0.2) *
          crestAlphaScale;
        ctx.fillStyle = fill;

        const dynamicAngle =
          p.angle +
          Math.sin(elapsed * 0.9 + p.phase) * 0.08 +
          (energized > 0.12 ? Math.atan2(p.vy, p.vx) * 0.25 : 0);

        drawShard(ctx, p, p.baseSize * (1 + energized * 0.28), dynamicAngle);
      }

      ctx.globalAlpha = 1;
      pointer.vx *= 0.85;
      pointer.vy *= 0.85;

      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };

    measureAndSeed(false);

    const onPointerMove = (e: PointerEvent) => {
      const rect = container.getBoundingClientRect();
      const nx = e.clientX - rect.left;
      const ny = e.clientY - rect.top;
      if (nx < -20 || ny < -20 || nx > rect.width + 20 || ny > rect.height + 20) {
        pointer.active = false;
        return;
      }
      pointer.vx = pointer.active ? nx - pointer.x : 0;
      pointer.vy = pointer.active ? ny - pointer.y : 0;
      pointer.x = nx;
      pointer.y = ny;
      pointer.active = true;
    };

    const onPointerLeave = () => {
      pointer.active = false;
      pointer.vx = 0;
      pointer.vy = 0;
    };

    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && target.closest('button, a, input, select, textarea')) return;

      const rect = container.getBoundingClientRect();
      const ix = e.clientX - rect.left;
      const iy = e.clientY - rect.top;
      for (const p of particlesRef.current) {
        const dx = p.x - ix;
        const dy = p.y - iy;
        const dist = Math.hypot(dx, dy) || 1;
        if (dist < 250) {
          const force = ((250 - dist) / 250) * 14.5;
          p.vx += (dx / dist) * force - (dy / dist) * (force * 0.28);
          p.vy += (dy / dist) * force + (dx / dist) * (force * 0.28);
        }
      }
    };

    const resizeObserver = new ResizeObserver(() => {
      measureAndSeed(true);
      if (reducedMotion) {
        drawFrame(performance.now());
      }
    });
    resizeObserver.observe(container);

    const themeObserver = new MutationObserver(() => {
      palette = getThemePalette();
      if (reducedMotion) {
        drawFrame(performance.now());
      }
    });
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });

    container.addEventListener('pointermove', onPointerMove, { passive: true });
    container.addEventListener('pointerleave', onPointerLeave);
    container.addEventListener('pointerdown', onPointerDown);

    if (reducedMotion) {
      drawFrame(startTime);
    } else {
      rafId = window.requestAnimationFrame(drawFrame);
    }

    return () => {
      window.cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      themeObserver.disconnect();
      container.removeEventListener('pointermove', onPointerMove);
      container.removeEventListener('pointerleave', onPointerLeave);
      container.removeEventListener('pointerdown', onPointerDown);
    };
  }, [containerRef]);

  return <canvas ref={canvasRef} className="ks-gravity-canvas" aria-hidden="true" />;
};
