import type React from 'react';
import { createContext, useContext, useMemo } from 'react';
import type { Flow, FlowAsset } from '../model/flow';
import { G, H, MID, NAMED_PER_SIDE, W, chartScale, layoutSide, thin, timeX, type Placed, type SideLayout } from './geometry';
import { Candles } from './Candles';
import { clock, signedPct } from './format';
import { FONT, MONO, sideColor, sideInk } from './palette';
import { usePalette } from './usePalette';
import { totalLabel, type Layer, type Track } from '../edgeguard';

interface Props {
  tracks: Map<string, Track>;
  layer: Layer;
  flow: Flow;
  hot: string | null; // hovered or pinned symbol
  hotSector: string | null;
  onHover: (symbol: string | null) => void;
  onHoverSector: (sector: string | null) => void;
  onPick: (symbol: string) => void;
  timeZone?: string;
}

/** Rangebound names shown on the middle bar (the rest are counted). */
const BAR_CHIPS = 11;

const sideClass = (a: FlowAsset) => (a.side === 'bullish' ? 'bull' : a.side === 'bearish' ? 'bear' : 'flat');
const Tracks = createContext<Map<string, Track>>(new Map());
const routeLabel = (a: FlowAsset) => a.name;

export function Board({ flow, tracks, layer, hot, hotSector, onHover, onHoverSector, onPick, timeZone }: Props) {
  const scale = useMemo(() => chartScale(flow), [flow]);
  const bull = useMemo(() => layoutSide(flow, 'bullish'), [flow]);
  const bear = useMemo(() => layoutSide(flow, 'bearish'), [flow]);
  const sectorMembers = useMemo(() => new Set(hotSector ? flow.sectors.find(s => s.id === hotSector)?.symbols ?? [] : []), [flow, hotSector]);
  const focus = hot ? new Set([hot]) : hotSector ? sectorMembers : null;
  const maxMove = Math.max(1, ...flow.assets.map(a => a.price));

  return <Tracks.Provider value={tracks}>{
    <div className={`canvas${focus ? ' focusing' : ''}`} style={{ width: W, height: H }}>
      <Status flow={flow} layer={layer} timeZone={timeZone} />
      <Spread flow={flow} focus={focus} onHover={onHover} onPick={onPick} />
      <div className="source-heading" style={{ left: G.sectorsX, top: G.top }}>Source groups</div>
      <div className="plot-heading" style={{ left: G.chartX0, top: G.top - 19 }}>{layer === 'http' ? 'Request activity over time' : 'Alert activity over time'}</div>
      <div className="destination-heading" style={{ left: G.tilesX, top: G.top - 25 }}>{layer === 'http' ? 'Requested systems' : layer === 'ids' ? 'Observed endpoints' : 'Observed hosts'}</div>
      <Sectors flow={flow} hotSector={hotSector} onHoverSector={onHoverSector} />
      <Lines flow={flow} scale={scale} bull={bull} bear={bear} focus={focus} timeZone={timeZone} layer={layer} onPick={onPick} />
      <Bar flow={flow} focus={focus} onHover={onHover} onPick={onPick} />
      {[bull, bear].map((layout, si) => layout.placed.map(p => (
        <Element key={`${si}:${p.asset?.symbol ?? "more"}`} p={p} maxMove={maxMove} focus={focus} onHover={onHover} onPick={onPick} side={si === 0 ? 'bullish' : 'bearish'} layer={layer} />
      )))}
    </div>
  }</Tracks.Provider>;
}

/* ---------------------------------------------------------------- status */

function Status({ flow, layer, timeZone }: { flow: Flow; layer: Layer; timeZone?: string }) {
  const up = flow.bullish.length;
  const down = flow.bearish.length;
  const flat = flow.rangebound.length;
  return (
    <div className="status" style={{ left: 0, top: 0, width: W }}>
      <span className={`src${flow.live ? ' live' : ''}`}><i />{flow.source}{flow.note ? <em> · {flow.note}</em> : null}</span>
      <span className="split">
        {layer === 'http' ? <><b className="bull">{up} forwarded tracks</b> · <b>{flat} other tracks</b> · <b className="bear">{down} WAF-block tracks</b></> :
          <b className="bull">{up} observed alert tracks</b>}
      </span>
      <span className="muted">As of {clock(flow.asOf, timeZone)} · {flow.window.label} window {flow.window.scope}</span>
    </div>
  );
}

/* ---------------------------------------------------------------- spread strip */

function Spread({ flow, focus, onHover, onPick }: { flow: Flow; focus: Set<string> | null; onHover: (s: string | null) => void; onPick: (s: string) => void }) {
  const pal = usePalette();
  const tracks = useContext(Tracks);
  const x0 = G.chartX0;
  const x1 = G.chartX1;
  const cy = 58;
  const tick = { fill: pal.muted, fontSize: 10.5, fontFamily: MONO };
  const busiest = Math.max(1, ...flow.assets.map(a => a.price));
  const x = (index: number) => x0 + ((index + 100) / 200) * (x1 - x0);
  const big = flow.assets.length > 150;
  const r = big ? 2.3 : 3.3;
  const placed = useMemo(() => {
    // a simple beeswarm: stack dots that would overlap
    const data = flow.assets.map(a => ({ a, index: (a.side === 'bearish' ? -1 : 1) * 100 * Math.sqrt(a.price / busiest) }));
    data.sort((a, b) => a.index - b.index);
    const rows: number[] = [];
    const gap = r * 2;
    return data.map(({ a, index }) => {
      const px = x(index);
      let row = 0;
      while (rows[row] != null && px - rows[row] < gap) row++;
      rows[row] = px;
      const offset = row === 0 ? 0 : (row % 2 ? -1 : 1) * Math.ceil(row / 2) * (r * 1.8);
      return { a, px, py: cy + Math.max(-16, Math.min(16, offset)) };
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [flow, busiest, r]);
  const handlers = (sym: string) => ({ onMouseEnter: () => onHover(sym), onMouseLeave: () => onHover(null), onClick: () => onPick(sym) });
  const dots = useMemo(() => placed.map(({ a, px, py }) => a.isBenchmark ? (
    <rect key={a.symbol} className="dot bench" x={px - 4.2} y={py - 4.2} width={8.4} height={8.4} transform={`rotate(45 ${px} ${py})`} fill={pal.bench} {...handlers(a.symbol)}><title>{routeLabel(a)} · {totalLabel(a.price)}</title></rect>
  ) : (
    <circle key={a.symbol} className="dot" cx={px} cy={py} r={r} fill={tracks.get(a.symbol)?.outcome === 'unverified' ? '#f9be5c' : sideColor(pal, a.side)} {...handlers(a.symbol)}><title>{routeLabel(a)} · {totalLabel(a.price)} records</title></circle>
    // eslint-disable-next-line react-hooks/exhaustive-deps
  )), [placed, pal, r, tracks]);
  return (
    <svg className="spread" width={W} height={90} style={{ left: 0, top: 0 }} viewBox={`0 0 ${W} 90`}>
      <text className="cap" x={G.sectorsX} y={cy + 4} fill={pal.muted} fontSize={11} fontWeight={600} fontFamily={FONT} letterSpacing="0.06em">VOLUME SPREAD</text>
      <line className="axis" x1={x0} x2={x1} y1={cy} y2={cy} stroke={pal.line} />
      <line className="zero" x1={x(0)} x2={x(0)} y1={cy - 18} y2={cy + 18} stroke={pal.ink} strokeOpacity={0.35} />
      <text className="tick" x={x0} y={cy + 30} {...tick}>Larger block volume</text>
      <text className="tick" x={x(0)} y={cy + 30} textAnchor="middle" {...tick}>0</text>
      <text className="tick" x={x1} y={cy + 30} textAnchor="end" {...tick}>Larger observed volume</text>
      <g opacity={focus ? 0.2 : 1}>{dots}</g>
      {focus && placed.filter(p => focus.has(p.a.symbol)).map(({ a, px, py }) => (
        <circle key={`h${a.symbol}`} cx={px} cy={py} r={r + 1.2} fill={a.isBenchmark ? pal.bench : sideColor(pal, a.side)} stroke={pal.ink} strokeWidth={1.2} pointerEvents="none" />
      ))}
    </svg>
  );
}

/* ---------------------------------------------------------------- sectors */

function Sectors({ flow, hotSector, onHoverSector }: { flow: Flow; hotSector: string | null; onHoverSector: (s: string | null) => void }) {
  const sectors = flow.sectors.slice(0, 8);
  const n = sectors.length;
  const gap = 6;
  const top = G.top + 34;
  const h = Math.min(46, (G.bottom - top - gap * Math.max(0, n - 1)) / Math.max(1, n));
  return (
    <>
      {sectors.map((s, i) => {
        const count = s.bullish + s.bearish + s.rangebound;
        return (
          <div key={s.id} className={`sector ${s.lean === 'bullish' ? 'bull' : s.lean === 'bearish' ? 'bear' : 'flat'}${hotSector === s.id ? ' hot' : ''}`}
            style={{ left: G.sectorsX, top: top + i * (h + gap), width: G.sectorsW, height: h }}
            onMouseEnter={() => onHoverSector(s.id)} onMouseLeave={() => onHoverSector(null)} title={`${s.label}: ${totalLabel(s.changePct)} records in selected tracks`}>
            <div className="row"><span className="name">{s.label}</span><span className="pct">{totalLabel(s.changePct)}</span></div>
            <div className="splitbar">
              <i className="b" style={{ flexGrow: s.bullish / count }} />
              <i className="f" style={{ flexGrow: s.rangebound / count }} />
              <i className="r" style={{ flexGrow: s.bearish / count }} />
            </div>
          </div>
        );
      })}
    </>
  );
}

/* ---------------------------------------------------------------- the lines, tunnels and fan */

type Scale = ReturnType<typeof chartScale>;

interface LinePath { a: FlowAsset; d: string; ex: number; ey: number }

/** Every line's path, computed once per board (not on hover). */
function useLinePaths(flow: Flow, scale: Scale, bull: SideLayout, bear: SideLayout) {
  return useMemo(() => {
    const named = new Set([...flow.bullish.slice(0, NAMED_PER_SIDE), ...flow.bearish.slice(0, NAMED_PER_SIDE)].map(a => a.symbol));
    // Tunnel slots: each side's lines pass through in the order of their ports.
    const slots = new Map<string, number>();
    for (const [layout, list] of [[bull, flow.bullish], [bear, flow.bearish]] as const) {
      const ordered = [...list].sort((a, b) => layout.bySymbol.get(a.symbol)!.portY - layout.bySymbol.get(b.symbol)!.portY);
      const { y0, y1 } = layout.tunnel;
      ordered.forEach((a, i) => slots.set(a.symbol, ordered.length === 1 ? (y0 + y1) / 2 : y0 + 3 + ((y1 - y0 - 6) * i) / (ordered.length - 1)));
    }
    const flatOrder = [...flow.rangebound].sort((a, b) => b.changePct - a.changePct);
    flatOrder.forEach((a, i) => slots.set(a.symbol, MID - 5 + (10 * (i + 0.5)) / Math.max(1, flatOrder.length)));

    const detail = flow.assets.length > 200 ? 90 : 160;
    const paths: LinePath[] = flow.assets.map(a => {
      const pts = thin(a.points, detail);
      let d = '';
      pts.forEach((p, i) => { d += `${i ? 'L' : 'M'}${Math.min(G.chartX1, timeX(flow, p.t)).toFixed(1)},${scale.y(p.pct).toFixed(1)}`; });
      const last = pts[pts.length - 1];
      const ex = Math.min(G.chartX1, timeX(flow, last.t));
      const ey = scale.y(last.pct);
      const sy = slots.get(a.symbol) ?? MID;
      const bend = G.tunnelX0 - ex;
      d += `C${(ex + bend * 0.55).toFixed(1)},${ey.toFixed(1)} ${(G.tunnelX0 - bend * 0.25).toFixed(1)},${sy.toFixed(1)} ${G.tunnelX0},${sy.toFixed(1)}`;
      if (a.side === 'rangebound') {
        d += `L${G.tunnelX1 + 30},${sy.toFixed(1)}`;
      } else {
        const port = (a.side === 'bullish' ? bull : bear).bySymbol.get(a.symbol)?.portY ?? sy;
        d += `L${G.tunnelX1},${sy.toFixed(1)}C${G.tunnelX1 + 38},${sy.toFixed(1)} ${G.portX - 38},${port.toFixed(1)} ${G.portX},${port.toFixed(1)}`;
      }
      return { a, d, ex, ey };
    });

    // Labels for the biggest movers, pushed apart so they never collide.
    const labels = paths.filter(p => named.has(p.a.symbol) || p.a.isBenchmark).map(p => ({ ...p, ly: p.ey })).sort((u, v) => u.ly - v.ly);
    for (let i = 1; i < labels.length; i++) if (labels[i].ly - labels[i - 1].ly < 13) labels[i].ly = labels[i - 1].ly + 13;
    for (let i = labels.length - 2; i >= 0; i--) if (labels[i + 1].ly > G.bottom && labels[i + 1].ly - labels[i].ly < 13) labels[i].ly = labels[i + 1].ly - 13;
    // Quiet lines first, then the named ones, then the benchmark on top.
    const weight = (a: FlowAsset) => (a.isBenchmark ? 3 : named.has(a.symbol) ? 2 : 0);
    paths.sort((u, v) => weight(u.a) - weight(v.a));
    return { paths, labels, named };
  }, [flow, scale, bull, bear]);
}

/** Thinner, fainter lines when the board holds hundreds of names, so the shape still reads. */
const quietOpacity = (n: number) => Math.max(0.07, Math.min(0.28, 0.28 * Math.sqrt(60 / Math.max(60, n))));

function Lines({ flow, scale, bull, bear, focus, timeZone, layer, onPick }: { flow: Flow; scale: Scale; bull: SideLayout; bear: SideLayout; focus: Set<string> | null; timeZone?: string; layer: Layer; onPick: (symbol: string) => void }) {
  const pal = usePalette();
  const tracks = useContext(Tracks);
  const { paths, labels, named } = useLinePaths(flow, scale, bull, bear);
  const quiet = quietOpacity(flow.assets.length);
  const lineAttrs = (a: FlowAsset, hot = false) => a.isBenchmark
    ? { fill: 'none', stroke: pal.bench, strokeWidth: hot ? 2.4 : 1.7, strokeDasharray: '1.5 3.5', opacity: hot ? 1 : 0.85 }
    : { fill: 'none', stroke: sideColor(pal, a.side), strokeWidth: hot ? 2.6 : named.has(a.symbol) ? 2 : 1, opacity: hot ? 1 : named.has(a.symbol) ? 0.95 : a.side === 'rangebound' ? quiet * 1.15 : quiet };
  const gtext = { fill: pal.muted, fontSize: 10.5, fontFamily: MONO };
  const xTicks = timeTicks(flow);
  const hot = focus ? paths.filter(p => focus.has(p.a.symbol)) : [];

  // The base layer is the same element tree on every hover, so React leaves it alone.
  const base = useMemo(() => paths.map(({ a, d }) => <path key={a.symbol} d={d} {...lineAttrs(a)} />),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [paths, pal, quiet]);

  const ext = useMemo(() => [...flow.bullish, ...flow.bearish].map(a => {
    const p = (a.side === 'bullish' ? bull : bear).bySymbol.get(a.symbol);
    if (!p || (p.slot !== 'tall' && p.slot !== 'card')) return null;
    return { a, d: `M${G.portX},${p.portY.toFixed(1)}L${p.x},${p.portY.toFixed(1)}`, portY: p.portY };
  }).filter((x): x is { a: FlowAsset; d: string; portY: number } => x != null), [flow, bull, bear]);

  return (
    <svg className="lines" width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{ left: 0, top: 0 }}>
      <defs>
        <linearGradient id="tun-bull" x1="0" x2="1"><stop offset="0" stopColor={pal.bull} stopOpacity={0.08} /><stop offset="0.5" stopColor={pal.bull} stopOpacity={0.2} /><stop offset="1" stopColor={pal.bull} stopOpacity={0.08} /></linearGradient>
        <linearGradient id="tun-bear" x1="0" x2="1"><stop offset="0" stopColor={pal.bear} stopOpacity={0.08} /><stop offset="0.5" stopColor={pal.bear} stopOpacity={0.2} /><stop offset="1" stopColor={pal.bear} stopOpacity={0.08} /></linearGradient>
        <linearGradient id="half-bull" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={pal.bull} stopOpacity={0.07} /><stop offset="1" stopColor={pal.bull} stopOpacity={0} /></linearGradient>
        <linearGradient id="half-bear" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={pal.bear} stopOpacity={0} /><stop offset="1" stopColor={pal.bear} stopOpacity={0.07} /></linearGradient>
      </defs>
      {/* half washes behind the chart */}
      <rect className="wash" x={G.chartX0} y={G.top} width={G.chartX1 - G.chartX0} height={MID - G.top} fill="url(#half-bull)" />
      <rect className="wash" x={G.chartX0} y={MID} width={G.chartX1 - G.chartX0} height={G.bottom - MID} fill="url(#half-bear)" />
      {/* grid */}
      {flow.bearish.some(a => a.points.some(point => point.pct < scale.minimum)) &&
        <text x={G.chartX0 + 8} y={G.bottom - 7} {...gtext}>Larger negative values are clipped</text>}
      {scale.ticks.map(v => (
        <g key={v} className={`grid${v === 0 ? ' zero' : ''}`}>
          <line x1={G.chartX0} x2={G.chartX1} y1={scale.y(v)} y2={scale.y(v)} stroke={v === 0 ? pal.ink : pal.grid} strokeOpacity={v === 0 ? 0.4 : 1} strokeWidth={v === 0 ? 1.2 : 1} />
          <text x={G.chartX0 - 8} y={scale.y(v) + 4} textAnchor="end" {...gtext} fill={v === 0 ? pal.ink : pal.muted} fontWeight={v === 0 ? 600 : 400}>{v === 0 ? '0%' : signedPct(v, Math.abs(v) < 1 ? 1 : 0).replace('.0%', '%')}</text>
        </g>
      ))}
      {xTicks.map(t => (
        <g key={t} className="grid vt">
          <line x1={timeX(flow, t)} x2={timeX(flow, t)} y1={G.top} y2={G.bottom} stroke={pal.grid} strokeDasharray="2 4" />
          <text x={timeX(flow, t)} y={G.bottom + 18} textAnchor="middle" {...gtext}>{clock(t, timeZone)}</text>
        </g>
      ))}
      {flow.end > flow.asOf + 60_000 && (
        <g className="now">
          <line x1={timeX(flow, flow.asOf)} x2={timeX(flow, flow.asOf)} y1={G.top} y2={G.bottom} stroke={pal.ink} strokeOpacity={0.35} strokeDasharray="3 3" />
          <text x={timeX(flow, flow.asOf) + 4} y={G.bottom - 6} {...gtext} fontSize={10}>now</text>
        </g>
      )}
      {/* the zero line carried through to the bar */}
      <line className="zero-run" x1={G.chartX1} x2={G.tunnelX0} y1={MID} y2={MID} stroke={pal.ink} strokeOpacity={0.25} strokeWidth={1.2} />
      {/* tunnels */}
      {[{ l: bull, id: 'bull' }, { l: bear, id: 'bear' }].filter(({ l }) => l.placed.length > 0).map(({ l, id }) => (
        <g key={id} className={`tunnel ${id}`}>
          <rect x={G.tunnelX0 - 4} y={l.tunnel.y0 - 7} width={G.tunnelX1 - G.tunnelX0 + 8} height={l.tunnel.y1 - l.tunnel.y0 + 14} rx={10} fill={`url(#tun-${id})`} />
          <rect className="rim" x={G.tunnelX0 - 4} y={l.tunnel.y0 - 7} width={G.tunnelX1 - G.tunnelX0 + 8} height={l.tunnel.y1 - l.tunnel.y0 + 14} rx={10} fill="none" stroke={id === 'bull' ? pal.bull : pal.bear} strokeOpacity={0.4} />
        </g>
      ))}
      <g className="base" opacity={focus ? 0.22 : 1}>
        {base}
        {/* lines carried on to the tall tiles and cards, under the tiles */}
        {ext.map(e => <path key={e.a.symbol} d={e.d} fill="none" stroke={sideColor(pal, e.a.side)} strokeDasharray="2 3" opacity={e.a.side === 'bearish' ? .64 : .35} />)}
        {[...flow.bullish, ...flow.bearish].map(a => {
          const p = (a.side === 'bullish' ? bull : bear).bySymbol.get(a.symbol);
          return p ? <circle key={a.symbol} cx={G.portX} cy={p.portY} r={1.8} fill={sideColor(pal, a.side)} /> : null;
        })}
      </g>
      {/* the hovered line (or sector) drawn again, on top and at full strength */}
      {hot.map(({ a, d }) => <path key={a.symbol} className="hot" d={d} {...lineAttrs(a, true)} />)}
      {ext.filter(e => focus?.has(e.a.symbol)).map(e => <path key={`x${e.a.symbol}`} d={e.d} fill="none" stroke={sideColor(pal, e.a.side)} strokeWidth={2} />)}
      <g aria-hidden="true">
        {paths.map(({ a, d }) => <path key={a.symbol} d={d} fill="none" stroke="transparent" strokeWidth={6}
          style={{ pointerEvents: 'stroke', cursor: 'pointer' }} onClick={() => onPick(a.symbol)} />)}
      </g>
      {/* end labels */}
      <g opacity={focus ? 0.25 : 1}>
        {labels.map(({ a, ex, ey, ly }) => (
          <g key={a.symbol} className="lbl">
            {Math.abs(ly - ey) > 3 && <line x1={ex - 4} y1={ey} x2={ex - 10} y2={ly + 0.5} stroke={a.isBenchmark ? pal.ink : sideColor(pal, a.side)} />}
            <text x={ex - 12} y={ly + 4} textAnchor="end" fill={a.isBenchmark ? pal.ink : sideInk(pal, a.side)} fontSize={11} fontWeight={700} fontFamily={FONT} stroke={pal.bg} strokeWidth={3.5} strokeLinejoin="round" paintOrder="stroke">{(tracks.get(a.symbol)?.source || routeLabel(a)).slice(0, 34)} <tspan fontFamily={MONO} fontWeight={500}>{totalLabel(a.price)}</tspan></text>
          </g>
        ))}
      </g>
      {hot.length === 1 && !labels.some(l => l.a.symbol === hot[0].a.symbol) && (
        <text x={hot[0].ex - 12} y={hot[0].ey + 4} textAnchor="end" fill={hot[0].a.isBenchmark ? pal.ink : sideInk(pal, hot[0].a.side)} fontSize={11.5} fontWeight={700} fontFamily={FONT} stroke={pal.bg} strokeWidth={3.5} strokeLinejoin="round" paintOrder="stroke">{(tracks.get(hot[0].a.symbol)?.source || routeLabel(hot[0].a)).slice(0, 34)} <tspan fontFamily={MONO} fontWeight={500}>{totalLabel(hot[0].a.price)}</tspan></text>
      )}
      {/* tunnel captions */}
      {!!flow.bullish.length && <text className="tcap bull" x={(G.tunnelX0 + G.tunnelX1) / 2} y={bull.tunnel.y0 - 14} textAnchor="middle" fill={pal.bullInk} fontSize={10.5} fontWeight={700} fontFamily={FONT} letterSpacing="0.08em">{layer === 'http' ? 'FORWARDED' : 'OBSERVED ALERTS'} {flow.bullish.length}</text>}
      {!!flow.bearish.length && <text className="tcap bear" x={(G.tunnelX0 + G.tunnelX1) / 2} y={bear.tunnel.y1 + 24} textAnchor="middle" fill={pal.bearInk} fontSize={10.5} fontWeight={700} fontFamily={FONT} letterSpacing="0.08em">WAF BLOCKED {flow.bearish.length}</text>}
    </svg>
  );
}

function timeTicks(flow: Flow): number[] {
  const span = flow.end - flow.start;
  const steps = [5, 10, 15, 30, 60, 120, 180, 240, 360].map(m => m * 60_000);
  const step = steps.find(s => span / s <= 7) ?? 6 * 3600_000;
  const out: number[] = [];
  for (let t = Math.ceil(flow.start / step) * step; t <= flow.end; t += step) if (t > flow.start + step * 0.3) out.push(t);
  return out;
}

/* ---------------------------------------------------------------- the bar (rangebound) */

function Bar({ flow, focus, onHover, onPick }: { flow: Flow; focus: Set<string> | null; onHover: (s: string | null) => void; onPick: (s: string) => void }) {
  const names = flow.rangebound;
  if (!names.length) return null;
  return (
    <div className="bar" style={{ left: G.tunnelX1 + 30, top: MID - G.barH / 2, width: W - G.tunnelX1 - 30, height: G.barH }}>
      <span className="cap">Other HTTP outcomes · {names.length}</span>
      {names.slice(0, BAR_CHIPS).map(a => (
        <button key={a.symbol} className={`chip${focus?.has(a.symbol) ? ' hot' : ''}`} onMouseEnter={() => onHover(a.symbol)} onMouseLeave={() => onHover(null)} onClick={() => onPick(a.symbol)}>
          {a.buildUp.label} <span>{totalLabel(a.price)}</span>
        </button>
      ))}
      {names.length > BAR_CHIPS && <span className="cap">+{names.length - BAR_CHIPS} more</span>}
    </div>
  );
}

/* ---------------------------------------------------------------- tiles, tall tiles, cards */

function Element({ p, maxMove, focus, onHover, onPick, side, layer }: { p: Placed; maxMove: number; focus: Set<string> | null; onHover: (s: string | null) => void; onPick: (s: string) => void; side: 'bullish' | 'bearish'; layer: Layer }) {
  const tracks = useContext(Tracks);
  const style = { left: p.x, top: p.y, width: p.w, height: p.h };
  if (p.slot === 'more' || !p.asset) {
    return <div className={`tile more ${side === 'bullish' ? 'bull' : 'bear blocked-tile'}`} style={style}><b>+{p.more}</b><span>more routes</span></div>;
  }
  const a = p.asset;
  const track = tracks.get(a.symbol)!;
  const latest = track.records[0];
  const sc = sideClass(a);
  const hot = focus?.has(a.symbol);
  const dim = focus && !hot;
  const handlers = {
    role: 'button', tabIndex: 0,
    onMouseEnter: () => onHover(a.symbol), onMouseLeave: () => onHover(null), onClick: () => onPick(a.symbol),
    onKeyDown: (e: React.KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick(a.symbol); } },
    onFocus: () => onHover(a.symbol), onBlur: () => onHover(null),
  };
  const intensity = Math.min(1, a.price / maxMove);
  const cls = `${sc}${hot ? ' hot' : ''}${dim ? ' dim' : ''}`;

  if (p.slot === 'tile') {
    return (
      <div className={`tile ${cls}${a.side === 'bearish' ? ' blocked-tile' : ''}${a.isBenchmark ? ' benchmark' : ''}`} title={a.isBenchmark ? `${a.symbol}, the benchmark` : undefined} style={{ ...style, ['--k' as string]: (0.1 + intensity * 0.9).toFixed(3) }} {...handlers}>
        <span className="top"><b title={routeLabel(a)}>{routeLabel(a)}</b><span className="pct">{totalLabel(a.price)}</span></span>
        {a.side !== 'bearish' && <span className="bu"><i className="ring" />{track.source}</span>}
      </div>
    );
  }

  if (p.slot === 'tall') {
    return (
      <div className={`tall ${cls}`} style={style} {...handlers}>
        <span className="top"><b title={routeLabel(a)}>{routeLabel(a)}</b><span className="pct">{totalLabel(a.price)}</span></span>
        <span className="bu"><i className="ring" />{track.source}</span>
        <Profile a={a} height={p.h - 64} width={p.w - 16} />
      </div>
    );
  }

  return (
    <div className={`card ${cls}${a.side === 'bearish' ? ' blocked-card' : ''}`} style={style} {...handlers}>
      <span className="head">
        <span className="id"><b title={routeLabel(a)}>{routeLabel(a)}</b></span>
        <span className="right">
          <span className={`badge ${sc}`}>{a.buildUp.label}</span>
        </span>
      </span>
      <span className="mid">
        <span className="big">
          <span className="pct">{totalLabel(a.price)}</span>
          <span className="px">{layer === 'http' ? 'requests / events' : 'sensor alerts'}</span>
        </span>
        <Candles candles={a.candles} width={a.side === 'bearish' ? 94 : 122} height={a.side === 'bearish' ? 30 : 50} max={30} support={a.support} resistance={a.resistance} zone={a.zone} className="mini" />
      </span>
      <span className="foot">
        <span><em>Source</em><span title={track.source}>{track.source.slice(0, 22)}</span></span>
        <span><em>{layer === 'edr' ? 'Agent' : layer === 'ids' ? 'Transport' : 'Zone'}</em>{latest.agent_id || latest.protocol || latest.zone || '—'}</span>
        <span><em>Last seen UTC</em>{clock(Date.parse(latest.time), 'UTC')}</span>
      </span>
    </div>
  );
}

/** Open interest (or traded volume) by price around spot: puts / volume below on the left, calls / volume above on the right. */
function Profile({ a, width, height }: { a: FlowAsset; width: number; height: number }) {
  const pal = usePalette();
  const rows = [...a.profile].sort((x, y) => y.price - x.price);
  if (!rows.length) return <span className="noprof">no profile</span>;
  const max = Math.max(1, ...rows.map(r => Math.max(r.left, r.right)));
  const rh = Math.min(12, (height - 6) / rows.length);
  const mid = width / 2;
  const isOptions = a.support?.kind === 'options' || a.resistance?.kind === 'options';
  let spotY = 0;
  rows.forEach((r, i) => { if (r.price >= a.price) spotY = (i + 1) * rh; });
  return (
    <svg className="profile" width={width} height={rows.length * rh + 4} viewBox={`0 0 ${width} ${rows.length * rh + 4}`}>
      {rows.map((r, i) => (
        <g key={r.price}>
          {r.left > 0 && <rect className="pl" fill={pal.bullLine} opacity={0.75} x={mid - (r.left / max) * (mid - 2)} y={i * rh + 1} width={(r.left / max) * (mid - 2)} height={rh - 2} rx={1} />}
          {r.right > 0 && <rect className="pr" fill={pal.bearLine} opacity={0.75} x={mid} y={i * rh + 1} width={(r.right / max) * (mid - 2)} height={rh - 2} rx={1} />}
        </g>
      ))}
      <line className="spot" x1={0} x2={width} y1={spotY} y2={spotY} stroke={pal.ink} strokeOpacity={0.5} strokeDasharray="2 2" />
      <g className="spotTag"><rect x={mid - 26} y={spotY - 7} width={52} height={14} rx={7} fill={pal.ink} /><text x={mid} y={spotY + 3.5} textAnchor="middle" fill={pal.bg} fontSize={9} fontFamily={MONO} fontWeight={600}>{totalLabel(a.price)}</text></g>
      {isOptions && <text className="ptag" x={1} y={rows.length * rh + 3} fill={pal.muted} fontSize={8.5} fontFamily={FONT}>PUTS</text>}
      {isOptions && <text className="ptag" x={width - 1} y={rows.length * rh + 3} textAnchor="end" fill={pal.muted} fontSize={8.5} fontFamily={FONT}>CALLS</text>}
    </svg>
  );
}
