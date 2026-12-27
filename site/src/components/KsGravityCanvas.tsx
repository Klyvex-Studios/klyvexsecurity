// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useRef } from 'react';

import type { SeasonalPhase } from '../lib/seasonalTheme';

interface KsGravityCanvasProps {
  /** Whether to form the signature KS Shield constellation in addition to the full-page festive particle field */
  showCrest?: boolean;
  /** Active seasonal mode ('holiday' festive gravity or 'new_year' 3D jubilation fireworks) */
  phase?: Exclude<SeasonalPhase, 'evergreen'>;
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
  showCrest: boolean,
): Particle[] {
  const rand = mulberry32(20261225);
  const particles: Particle[] = [];
  const baseStep = compact ? 0.068 : 0.044;

  if (showCrest) {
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
  }

  // Ambient festive zero-gravity field covering the ENTIRE viewport from navbar to footer
  const ambientCount = compact ? 64 : 145;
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

interface FireworkRocket {
  x: number;
  y: number;
  z: number;
  vx: number;
  vy: number;
  vz: number;
  targetY: number;
  color: string;
  trail: Array<{ x: number; y: number; z: number }>;
}

interface FireworkSpark3D {
  x: number;
  y: number;
  z: number;
  vx: number;
  vy: number;
  vz: number;
  life: number;
  maxLife: number;
  color: string;
  size: number;
  kind: 'spark' | 'graffiti' | 'ring';
  rot: number;
  rotSpeed: number;
  trail: Array<{ x: number; y: number; z: number }>;
}

interface FireworkFlash3D {
  x: number;
  y: number;
  z: number;
  color: string;
  life: number;
  maxLife: number;
  radius: number;
}

const NEW_YEAR_COLORS_DARK = [
  '#fbbf24', // celebration gold
  '#60a5fa', // electric blue
  '#f43f5e', // vibrant crimson/magenta
  '#34d399', // neon emerald
  '#a78bfa', // ultraviolet spray
  '#ffffff', // brilliant flash white
  '#fb923c', // warm tangerine
];

const NEW_YEAR_COLORS_LIGHT = [
  '#d97706', // rich gold
  '#2563eb', // electric blue
  '#e11d48', // vivid crimson
  '#059669', // emerald
  '#7c3aed', // royal violet
  '#ea580c', // celebration orange
  '#0f172a', // crisp ink accent
];

export const KsGravityCanvas: React.FC<KsGravityCanvasProps> = ({
  showCrest = true,
  phase = 'holiday',
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const particlesRef = useRef<Particle[]>([]);
  const centerRef = useRef<{ cx: number; cy: number; radius: number; compact: boolean }>({
    cx: 960,
    cy: 360,
    radius: 175,
    compact: false,
  });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let palette = getThemePalette();
    let width = window.innerWidth || 1280;
    let height = window.innerHeight || 768;
    let rafId = 0;
    const startTime = performance.now();

    // 3D Perspective Fireworks & Graffiti Jubilation state (active all day Jan 1)
    const isNewYear = phase === 'new_year';
    const rockets: FireworkRocket[] = [];
    const sparks3D: FireworkSpark3D[] = [];
    const flashes3D: FireworkFlash3D[] = [];
    let nextLaunchAt = 0;
    const FOV = 520;

    const project3D = (x: number, y: number, z: number) => {
      const denom = Math.max(90, FOV + z);
      const scale = FOV / denom;
      return {
        sx: width * 0.5 + (x - width * 0.5) * scale,
        sy: height * 0.45 + (y - height * 0.45) * scale,
        scale,
      };
    };

    const spawnBurst3D = (
      bx: number,
      by: number,
      bz: number,
      primaryColor: string,
      compactMode: boolean,
    ) => {
      const colors = palette.isLight ? NEW_YEAR_COLORS_LIGHT : NEW_YEAR_COLORS_DARK;
      const secondaryColor = colors[Math.floor(Math.random() * colors.length)];
      const sparkCount = compactMode ? 56 : 96;
      const burstType = Math.random();

      flashes3D.push({
        x: bx,
        y: by,
        z: bz,
        color: primaryColor,
        life: 0,
        maxLife: 24,
        radius: compactMode ? 85 : 135,
      });

      for (let i = 0; i < sparkCount; i += 1) {
        // Spherical 3D distribution (chrysanthemum, Saturn ring, or starburst)
        const u = Math.random();
        const v = Math.random();
        const theta = 2 * Math.PI * u;
        let phi = Math.acos(2 * v - 1);
        let speed = 2.4 + Math.random() * 5.2;

        if (burstType > 0.68 && i % 2 === 0) {
          // 3D equatorial Saturn ring tilt
          phi = Math.PI * 0.5 + (Math.random() - 0.5) * 0.22;
          speed = 4.2 + Math.random() * 2.2;
        }

        const vx = Math.sin(phi) * Math.cos(theta) * speed;
        const vy = Math.cos(phi) * speed;
        const vz = Math.sin(phi) * Math.sin(theta) * speed;

        const isGraffitiRibbon = i % 5 === 0;
        sparks3D.push({
          x: bx,
          y: by,
          z: bz,
          vx,
          vy,
          vz,
          life: 0,
          maxLife: isGraffitiRibbon ? 78 + Math.random() * 44 : 52 + Math.random() * 34,
          color: i % 3 === 0 ? secondaryColor : primaryColor,
          size: isGraffitiRibbon ? 3.2 + Math.random() * 2.8 : 2.1 + Math.random() * 2.1,
          kind: isGraffitiRibbon ? 'graffiti' : burstType > 0.68 && i % 2 === 0 ? 'ring' : 'spark',
          rot: Math.random() * Math.PI * 2,
          rotSpeed: (Math.random() - 0.5) * 0.24,
          trail: [{ x: bx, y: by, z: bz }],
        });
      }

      // Cap total active 3D sparks for silky 60fps performance
      if (sparks3D.length > 520) {
        sparks3D.splice(0, sparks3D.length - 520);
      }
    };

    const launchRocket3D = (fromX?: number, targetY?: number) => {
      const colors = palette.isLight ? NEW_YEAR_COLORS_LIGHT : NEW_YEAR_COLORS_DARK;
      const color = colors[Math.floor(Math.random() * colors.length)];
      const rx = fromX ?? width * (0.14 + Math.random() * 0.72);
      const rz = -140 + Math.random() * 320; // genuine 3D depth layer (foreground to deep sky)
      const destY = targetY ?? height * (0.14 + Math.random() * 0.42);
      rockets.push({
        x: rx,
        y: height + 20,
        z: rz,
        vx: (Math.random() - 0.5) * 1.4,
        vy: -(8.6 + Math.random() * 3.8),
        vz: (Math.random() - 0.5) * 1.2,
        targetY: destY,
        color,
        trail: [{ x: rx, y: height + 20, z: rz }],
      });
    };

    const pointer = {
      x: -9999,
      y: -9999,
      vx: 0,
      vy: 0,
      active: false,
      radius: 138,
    };

    const measureAndSeed = (preservePositions: boolean) => {
      width = Math.max(320, Math.round(window.innerWidth));
      height = Math.max(320, Math.round(window.innerHeight));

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
      pointer.radius = compact ? 92 : 140;

      const cx = compact ? width * 0.54 : Math.min(width - 190, width * 0.74);
      const cy = compact ? Math.min(height * 0.34, 240) : Math.min(height * 0.52, 390);
      const radius = compact
        ? Math.min(width * 0.36, 152)
        : Math.min(width * 0.2, height * 0.34, 192);

      centerRef.current = { cx, cy, radius, compact };

      const prev = particlesRef.current;
      const next = buildParticles(width, height, cx, cy, radius, compact, showCrest);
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
      const scrollY = window.scrollY || 0;
      // Gently parallax the KS crest upward as user scrolls past the hero, while ambient sparkles remain across the entire page
      const crestScrollOffset = showCrest ? scrollY * 0.72 : 0;
      const crestVisibility = showCrest
        ? Math.max(0, 1 - scrollY / Math.max(480, height * 0.9))
        : 0;
      const crestAlphaScale = (compact ? 0.42 : 0.94) * crestVisibility;
      const effCy = cy - crestScrollOffset;

      // Soft multi-tone festive ambient glow behind the KS shield (zero gridlines)
      if (showCrest && crestVisibility > 0.02) {
        ctx.save();
        ctx.globalAlpha = crestVisibility;

        const blueAura = ctx.createRadialGradient(
          cx - radius * 0.18,
          effCy + radius * 0.12,
          radius * 0.05,
          cx,
          effCy,
          radius * 1.4,
        );
        blueAura.addColorStop(0, palette.haloBlue);
        blueAura.addColorStop(0.55, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = blueAura;
        ctx.beginPath();
        ctx.arc(cx, effCy, radius * 1.4, 0, Math.PI * 2);
        ctx.fill();

        const redAura = ctx.createRadialGradient(
          cx + radius * 0.72,
          effCy - radius * 0.62,
          4,
          cx + radius * 0.72,
          effCy - radius * 0.62,
          radius * 0.78,
        );
        redAura.addColorStop(0, palette.haloRed);
        redAura.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = redAura;
        ctx.beginPath();
        ctx.arc(cx + radius * 0.72, effCy - radius * 0.62, radius * 0.78, 0, Math.PI * 2);
        ctx.fill();

        const greenAura = ctx.createRadialGradient(
          cx - radius * 0.55,
          effCy + radius * 0.64,
          4,
          cx - radius * 0.55,
          effCy + radius * 0.64,
          radius * 0.72,
        );
        greenAura.addColorStop(0, palette.haloGreen);
        greenAura.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = greenAura;
        ctx.beginPath();
        ctx.arc(cx - radius * 0.55, effCy + radius * 0.64, radius * 0.72, 0, Math.PI * 2);
        ctx.fill();

        const goldAura = ctx.createRadialGradient(
          cx,
          effCy - radius * 0.92,
          2,
          cx,
          effCy - radius * 0.92,
          radius * 0.55,
        );
        goldAura.addColorStop(0, palette.haloGold);
        goldAura.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = goldAura;
        ctx.beginPath();
        ctx.arc(cx, effCy - radius * 0.92, radius * 0.55, 0, Math.PI * 2);
        ctx.fill();

        ctx.restore();
      }

      // Subtle cursor gravity lens glow anywhere across the full page
      if (pointer.active && !reducedMotion) {
        const cursorGlow = ctx.createRadialGradient(
          pointer.x,
          pointer.y,
          2,
          pointer.x,
          pointer.y,
          pointer.radius * 1.15,
        );
        cursorGlow.addColorStop(0, palette.isLight ? 'rgba(37,99,235,0.09)' : 'rgba(251,191,36,0.1)');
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
          const goalY =
            p.role === 'ambient'
              ? p.ty + waveY
              : p.ty - crestScrollOffset + waveY;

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
      if (showCrest && crestAlphaScale > 0.02) {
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

        if (crestAlphaScale <= 0.02) continue;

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

      // 3D Perspective Jubilation Fireworks & Graffiti Ribbons (All Day Jan 1)
      if (isNewYear) {
        if (!reducedMotion && now >= nextLaunchAt) {
          launchRocket3D();
          if (Math.random() > 0.55) {
            launchRocket3D();
          }
          nextLaunchAt = now + (compact ? 1150 : 720) + Math.random() * 750;
        }

        // Update & render ascending 3D firework rockets
        for (let i = rockets.length - 1; i >= 0; i -= 1) {
          const r = rockets[i];
          if (!reducedMotion) {
            r.x += r.vx;
            r.y += r.vy;
            r.z += r.vz;
            r.vy += 0.08;
            r.trail.push({ x: r.x, y: r.y, z: r.z });
            if (r.trail.length > 9) r.trail.shift();
          }

          // Draw perspective rocket tail
          for (let t = 1; t < r.trail.length; t += 1) {
            const p0 = project3D(r.trail[t - 1].x, r.trail[t - 1].y, r.trail[t - 1].z);
            const p1 = project3D(r.trail[t].x, r.trail[t].y, r.trail[t].z);
            ctx.strokeStyle = r.color;
            ctx.globalAlpha = (t / r.trail.length) * 0.72;
            ctx.lineWidth = Math.max(1, 2.4 * p1.scale);
            ctx.beginPath();
            ctx.moveTo(p0.sx, p0.sy);
            ctx.lineTo(p1.sx, p1.sy);
            ctx.stroke();
          }

          const head = project3D(r.x, r.y, r.z);
          ctx.globalAlpha = 0.95;
          ctx.fillStyle = palette.isLight ? r.color : '#ffffff';
          ctx.beginPath();
          ctx.arc(head.sx, head.sy, Math.max(1.6, 2.8 * head.scale), 0, Math.PI * 2);
          ctx.fill();

          if (r.y <= r.targetY || r.vy >= -0.8) {
            spawnBurst3D(r.x, r.y, r.z, r.color, compact);
            rockets.splice(i, 1);
          }
        }

        // Render volumetric 3D burst bloom flashes
        for (let i = flashes3D.length - 1; i >= 0; i -= 1) {
          const f = flashes3D[i];
          if (!reducedMotion) f.life += 1;
          const p = f.life / f.maxLife;
          if (p >= 1) {
            flashes3D.splice(i, 1);
            continue;
          }
          const proj = project3D(f.x, f.y, f.z);
          const rNow = Math.max(12, f.radius * proj.scale * (0.35 + p * 0.9));
          const grad = ctx.createRadialGradient(proj.sx, proj.sy, 1, proj.sx, proj.sy, rNow);
          grad.addColorStop(0, f.color);
          grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
          ctx.globalAlpha = (1 - p) * (palette.isLight ? 0.28 : 0.42);
          ctx.fillStyle = grad;
          ctx.beginPath();
          ctx.arc(proj.sx, proj.sy, rNow, 0, Math.PI * 2);
          ctx.fill();
        }

        // Depth-sort 3D sparks (back-to-front painter's algorithm for crisp 3D depth)
        sparks3D.sort((a, b) => b.z - a.z);

        for (let i = sparks3D.length - 1; i >= 0; i -= 1) {
          const s = sparks3D[i];
          if (!reducedMotion) {
            s.life += 1;
            const drag = s.kind === 'graffiti' ? 0.965 : 0.972;
            s.vx *= drag;
            s.vy = s.vy * drag + (s.kind === 'graffiti' ? 0.045 : 0.072);
            s.vz *= drag;
            s.x += s.vx;
            s.y += s.vy;
            s.z += s.vz;
            s.rot += s.rotSpeed;
            s.trail.push({ x: s.x, y: s.y, z: s.z });
            if (s.trail.length > (s.kind === 'graffiti' ? 6 : 8)) s.trail.shift();
          }

          const progress = s.life / s.maxLife;
          if (progress >= 1) {
            sparks3D.splice(i, 1);
            continue;
          }

          const fade = Math.pow(1 - progress, 1.35);
          const proj = project3D(s.x, s.y, s.z);
          if (proj.sx < -40 || proj.sx > width + 40 || proj.sy < -40 || proj.sy > height + 40) {
            continue;
          }

          // Depth-modulated luminous trail
          if (s.trail.length > 1) {
            ctx.beginPath();
            const first = project3D(s.trail[0].x, s.trail[0].y, s.trail[0].z);
            ctx.moveTo(first.sx, first.sy);
            for (let t = 1; t < s.trail.length; t += 1) {
              const pt = project3D(s.trail[t].x, s.trail[t].y, s.trail[t].z);
              ctx.lineTo(pt.sx, pt.sy);
            }
            ctx.strokeStyle = s.color;
            ctx.globalAlpha = fade * (s.kind === 'graffiti' ? 0.6 : 0.72) * Math.min(1.2, proj.scale);
            ctx.lineWidth = Math.max(0.9, s.size * 0.55 * proj.scale);
            ctx.stroke();
          }

          // 3D tumbling graffiti paint-splatter ribbon or glowing 3D firework ember
          const scaledSize = Math.max(1.1, s.size * proj.scale);
          ctx.save();
          ctx.translate(proj.sx, proj.sy);
          ctx.rotate(s.rot);
          ctx.fillStyle = s.color;
          ctx.globalAlpha = Math.min(1, fade * (0.85 + 0.25 * Math.sin(elapsed * 18 + i)));

          if (s.kind === 'graffiti') {
            // Bold 3D spinning confetti / graffiti spray-ribbon
            const ribbonW = scaledSize * 2.5;
            const ribbonH = Math.max(1.4, scaledSize * (0.45 + 0.55 * Math.abs(Math.cos(s.rot * 1.6))));
            ctx.beginPath();
            ctx.roundRect(-ribbonW * 0.5, -ribbonH * 0.5, ribbonW, ribbonH, ribbonH * 0.4);
            ctx.fill();
          } else {
            // Glowing 3D star ember + subtle specular core
            ctx.beginPath();
            ctx.arc(0, 0, scaledSize, 0, Math.PI * 2);
            ctx.fill();
            if (!palette.isLight && proj.scale > 0.85) {
              ctx.fillStyle = '#ffffff';
              ctx.globalAlpha = fade * 0.65;
              ctx.beginPath();
              ctx.arc(0, 0, scaledSize * 0.42, 0, Math.PI * 2);
              ctx.fill();
            }
          }
          ctx.restore();
        }
        ctx.globalAlpha = 1;
      }

      pointer.vx *= 0.85;
      pointer.vy *= 0.85;

      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };

    measureAndSeed(false);

    // Seed immediate celebratory 3D firework bursts on Jan 1 so the sky opens alive right away
    if (isNewYear) {
      const colors = palette.isLight ? NEW_YEAR_COLORS_LIGHT : NEW_YEAR_COLORS_DARK;
      spawnBurst3D(width * 0.24, height * 0.26, -40, colors[0], width < 960);
      spawnBurst3D(width * 0.78, height * 0.22, 60, colors[1], width < 960);
      spawnBurst3D(width * 0.54, height * 0.34, -90, colors[2], width < 960);
      nextLaunchAt = startTime + 650;
    }

    const onPointerMove = (e: PointerEvent) => {
      const nx = e.clientX;
      const ny = e.clientY;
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

      const ix = e.clientX;
      const iy = e.clientY;
      if (isNewYear) {
        const colors = palette.isLight ? NEW_YEAR_COLORS_LIGHT : NEW_YEAR_COLORS_DARK;
        spawnBurst3D(ix, iy, -60, colors[Math.floor(Math.random() * colors.length)], width < 960);
      }
      for (const p of particlesRef.current) {
        const dx = p.x - ix;
        const dy = p.y - iy;
        const dist = Math.hypot(dx, dy) || 1;
        if (dist < 260) {
          const force = ((260 - dist) / 260) * 14.5;
          p.vx += (dx / dist) * force - (dy / dist) * (force * 0.28);
          p.vy += (dy / dist) * force + (dx / dist) * (force * 0.28);
        }
      }
    };

    const onResize = () => {
      measureAndSeed(true);
      if (reducedMotion) {
        drawFrame(performance.now());
      }
    };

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

    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    window.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('mouseleave', onPointerLeave);

    if (reducedMotion) {
      drawFrame(startTime);
    } else {
      rafId = window.requestAnimationFrame(drawFrame);
    }

    return () => {
      window.cancelAnimationFrame(rafId);
      themeObserver.disconnect();
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('mouseleave', onPointerLeave);
    };
  }, [showCrest, phase]);

  return <canvas ref={canvasRef} className="ks-gravity-canvas" aria-hidden="true" />;
};
