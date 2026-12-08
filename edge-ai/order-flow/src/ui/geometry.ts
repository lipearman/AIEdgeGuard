import type { Flow, FlowAsset } from '../model/flow';

/**
 * The board is drawn on one fixed canvas (W × H design pixels) and scaled to
 * the screen, so every line lands exactly on its tunnel and its tile.
 *
 *   sectors │ chart (every name from 0%) │ bend │ tunnel │ fan │ tiles · tall tiles · cards
 *                                                 green above the bar, red below
 */
export const W = 1680;
export const H = 668;

export const G = {
  top: 112,
  bottom: 642,
  sectorsX: 0,
  sectorsW: 158,
  chartX0: 196,
  chartX1: 690,
  tunnelX0: 758,
  tunnelX1: 844,
  portX: 912,
  tilesX: 920,
  tileW: 109,
  tileH: 52,
  tileGapX: 9,
  tileGapY: 7,
  tallX: 1274,
  tallW: 122,
  cardX: 1405,
  cardW: 275,
  barH: 18,
};

export const MID = 514;
const UPPER_H = MID - G.barH / 2 - G.top;
export const TILE_COLS = 3;
export const TILE_ROWS = Math.floor((UPPER_H + G.tileGapY) / (G.tileH + G.tileGapY));
export const TILES_PER_SIDE = TILE_COLS * TILE_ROWS;
export const TALL_PER_SIDE = 2;
export const NAMED_PER_SIDE = 5;

export type Slot = 'card' | 'tall' | 'tile' | 'more';

export interface Placed {
  asset: FlowAsset | null; // null: the "+N more" tile
  slot: Slot;
  x: number;
  y: number;
  w: number;
  h: number;
  /** Where its line arrives. */
  portY: number;
  more?: number;
}

export interface SideLayout {
  placed: Placed[];
  /** symbol → its placement (assets folded into "+N more" point at that tile) */
  bySymbol: Map<string, Placed>;
  tunnel: { y0: number; y1: number };
}

/**
 * Give observed and forwarded tracks the large tile grid and profile column.
 * Blocked tracks share the shorter row below the outcome bar.
 */
export function layoutSide(flow: Flow, side: 'bullish' | 'bearish'): SideLayout {
  const list = flow[side];
  const cards = flow.featured[side];
  const cardSet = new Set(cards.map(a => a.symbol));
  const blocked = side === 'bearish';
  const tall = blocked ? [] : [...list].filter(a => !cardSet.has(a.symbol) && !a.isBenchmark).sort((a, b) => b.strength - a.strength).slice(0, TALL_PER_SIDE);
  const tallSet = new Set(tall.map(a => a.symbol));
  const rest = list.filter(a => !cardSet.has(a.symbol) && !tallSet.has(a.symbol));

  const top = blocked ? MID + G.barH / 2 + 7 : G.top;
  const placed: Placed[] = [];

  const cardGap = 10;
  const cardH = blocked ? 92 : (UPPER_H - cardGap * 2) / 3;
  const cardW = blocked ? (W - G.tilesX - 2 * cardGap) / 3 : G.cardW;
  cards.forEach((asset, i) => {
    const x = blocked ? W - cardW - i * (cardW + cardGap) : G.cardX;
    const y = blocked ? top : top + i * (cardH + cardGap);
    placed.push({ asset, slot: 'card', x, y, w: cardW, h: cardH, portY: 0 });
  });

  const tallGap = 10;
  const tallH = (UPPER_H - tallGap) / 2;
  tall.forEach((asset, i) => {
    const y = top + i * (tallH + tallGap);
    placed.push({ asset, slot: 'tall', x: G.tallX, y, w: G.tallW, h: tallH, portY: 0 });
  });

  const tileColumns = blocked ? 6 : TILE_COLS;
  const tileCapacity = blocked ? tileColumns : TILES_PER_SIDE;
  const tileH = blocked ? 30 : G.tileH;
  const tileTop = blocked ? top + cardH + 5 : top;
  const tilePosition = (index: number) => ({
    x: G.tilesX + (index % tileColumns) * (G.tileW + G.tileGapX),
    y: tileTop + Math.floor(index / tileColumns) * (tileH + G.tileGapY),
    w: G.tileW, h: tileH,
  });
  const overflow = rest.length > tileCapacity ? rest.length - (tileCapacity - 1) : 0;
  const shown = overflow ? rest.slice(0, tileCapacity - 1) : rest;
  const bySymbol = new Map<string, Placed>();
  shown.forEach((asset, i) => {
    placed.push({ asset, slot: 'tile', ...tilePosition(i), portY: 0 });
  });
  if (overflow) {
    const more: Placed = { asset: null, slot: 'more', ...tilePosition(tileCapacity - 1), portY: 0, more: overflow };
    placed.push(more);
    for (const a of rest.slice(tileCapacity - 1)) bySymbol.set(a.symbol, more);
  }

  // Ports: each line arrives at the grid's left edge level with the element it
  // feeds; elements sharing a row are fanned a few pixels apart.
  const elementPort = (p: Placed) => {
    const cy = p.y + p.h / 2;
    if (p.slot === 'tile' || p.slot === 'more') {
      const col = Math.round((p.x - G.tilesX) / (G.tileW + G.tileGapX));
      return cy + (blocked ? (col - 2.5) * 3 : (col - 1) * 9);
    }
    if (blocked) return cy + ((W - cardW - p.x) / (cardW + cardGap)) * 6;
    return cy + (p.slot === 'tall' ? -5 : 5);
  };
  for (const p of placed) p.portY = elementPort(p);
  const more = placed.find(p => p.slot === 'more');
  for (const a of list) {
    const p = placed.find(x => x.asset?.symbol === a.symbol);
    if (p) bySymbol.set(a.symbol, p);
  }
  if (more) {
    const folded = list.filter(a => bySymbol.get(a.symbol) === more);
    folded.forEach((a, i) => bySymbol.set(a.symbol, { ...more, portY: more.portY - 8 + (16 * (i + 0.5)) / folded.length }));
  }
  const n = list.length;

  const tunnelH = Math.min(blocked ? 29 : UPPER_H * 0.42, 14 + n * 2.6);
  const tc = top + (blocked ? 55 : UPPER_H * 0.5);
  return { placed, bySymbol, tunnel: { y0: tc - tunnelH / 2, y1: tc + tunnelH / 2 } };
}


/** The y-scale of the chart: ±max move, with a little headroom, at least ±3× the window floor. */
/**
 * The chart's y-scale. With hundreds of names one +30% outlier would squash
 * everyone else into a thin band, so the scale follows the bulk of the board
 * (its largest moves after the top few) and lines beyond it ride the edge,
 * still labelled with their true move.
 */
export function chartScale(flow: Flow) {
  const peaks = flow.assets.map(a => a.points.reduce((m, p) => Math.max(m, Math.abs(p.pct)), 0)).sort((a, b) => b - a);
  const all = peaks[0] ?? 0;
  // Ignore the top 1.5% of names (at least the top one on a big board) when sizing the scale.
  const skip = flow.assets.length >= 60 ? Math.max(1, Math.floor(flow.assets.length * 0.015)) : 0;
  const bulk = peaks[skip] ?? all;
  let max = Math.max(flow.window.floor * 3, Math.min(all, bulk * 1.25)) * 1.06;
  if (!Number.isFinite(max) || max <= 0) max = 1;
  const clamped = (pct: number) => Math.max(-max, Math.min(max, pct));
  const unitsPerPixel = max / (MID - G.top - 6);
  const minimum = -(G.bottom - MID - 6) * unitsPerPixel;
  const y = (pct: number) => MID - Math.max(minimum, clamped(pct)) / unitsPerPixel;
  const step = niceStep(max / 5);
  const ticks: number[] = [];
  for (let v = Math.ceil(minimum / step) * step; v <= max + 1e-9; v += step) ticks.push(+v.toFixed(6));
  return { max, minimum, y, ticks, clipped: all > max || flow.bearish.some(a => a.points.some(point => point.pct < minimum)) };
}

export function niceStep(raw: number): number {
  const pow = 10 ** Math.floor(Math.log10(raw));
  const n = raw / pow;
  return (n < 1.5 ? 1 : n < 3 ? 2 : n < 7 ? 5 : 10) * pow;
}

export const timeX = (flow: Flow, t: number) =>
  G.chartX0 + ((t - flow.start) / Math.max(1, flow.end - flow.start)) * (G.chartX1 - G.chartX0);

/** Simplifies a long series to at most `max` points, keeping each bucket's last point and extremes. */
export function thin<T extends { pct: number }>(points: T[], max = 160): T[] {
  if (points.length <= max) return points;
  const step = points.length / max;
  const out: T[] = [points[0]];
  for (let i = 1; i < max; i++) {
    const from = Math.floor(i * step);
    const to = Math.min(points.length, Math.floor((i + 1) * step));
    let pick = points[to - 1];
    for (let j = from; j < to; j++) if (Math.abs(points[j].pct) > Math.abs(pick.pct) * 1.002) pick = points[j];
    out.push(pick);
  }
  out.push(points[points.length - 1]);
  return out;
}
