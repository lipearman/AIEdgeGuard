import type { Flow, FlowAsset } from '../model/flow';
import { chartScale, thin } from './geometry';
import { Candles } from './Candles';
import { clock } from './format';
import { totalLabel, type Track } from '../edgeguard';

interface Props {
  flow: Flow;
  tracks: Map<string, Track>;
  onPick: (symbol: string) => void;
  timeZone?: string;
}

const sideClass = (a: FlowAsset) => (a.side === 'bullish' ? 'bull' : a.side === 'bearish' ? 'bear' : 'flat');

/** The phone layout: the same readings, stacked. */
export function MobileBoard({ flow, tracks, onPick, timeZone }: Props) {
  return (
    <div className="mobile">
      <div className="m-status">
        <span className={`src${flow.live ? ' live' : ''}`}><i />{flow.source}</span>
        <span>{flow.assets.length} routes</span>
        <span className="muted">{clock(flow.asOf, timeZone)} · {flow.window.label}</span>
      </div>
      <MiniChart flow={flow} />
      <div className="m-sectors">
        {flow.sectors.map(s => (
          <span key={s.id} className={`m-sector ${s.lean === 'bullish' ? 'bull' : s.lean === 'bearish' ? 'bear' : 'flat'}`}>{s.label} <b>{totalLabel(s.changePct)}</b></span>
        ))}
      </div>
      {(['bullish', 'bearish'] as const).map(side => (
        <section key={side} className={`m-side ${side === 'bullish' ? 'bull' : 'bear'}`}>
          {!!flow[side].length && <h2>{side === 'bullish' ? 'Forwarded / observed' : 'WAF blocked'} <span>{flow[side].length}</span></h2>}
          {flow.featured[side].map(a => (
            <button key={a.symbol} className={`m-card ${sideClass(a)}`} onClick={() => onPick(a.symbol)}>
              <span className="l">
                <b>{a.name}</b>
                <span className="pct">{totalLabel(a.price)}</span>
                <span className="bu">{a.buildUp.label}</span>
                <span className="lv">{tracks.get(a.symbol)?.source}</span>
              </span>
              <Candles candles={a.candles} width={110} height={64} max={28} support={a.support} resistance={a.resistance} zone={a.zone} className="mini" />
            </button>
          ))}
          <div className="m-tiles">
            {flow[side].filter(a => !flow.featured[side].includes(a)).map(a => (
              <button key={a.symbol} className={`m-tile ${sideClass(a)}`} onClick={() => onPick(a.symbol)}>
                <b>{a.name}</b><span className="pct">{totalLabel(a.price)}</span>
                <span className="bu">{tracks.get(a.symbol)?.source}</span>
              </button>
            ))}
          </div>
          {side === 'bullish' && flow.rangebound.length > 0 && (
            <div className="m-flat">
              <span className="cap">Other HTTP / alert</span>
              {flow.rangebound.map(a => <button key={a.symbol} className="chip" onClick={() => onPick(a.symbol)}>{a.name} <span>{totalLabel(a.price)}</span></button>)}
            </div>
          )}
        </section>
      ))}
    </div>
  );
}

function MiniChart({ flow }: { flow: Flow }) {
  const w = 360;
  const h = 200;
  const s = chartScale(flow);
  const y = (pct: number) => h / 2 - (pct / s.max) * (h / 2 - 6);
  const x = (t: number) => ((t - flow.start) / Math.max(1, flow.end - flow.start)) * (w - 6);
  const named = new Set([...flow.bullish.slice(0, 3), ...flow.bearish.slice(0, 3)].map(a => a.symbol));
  const list = [...flow.assets].sort((a, b) => Number(named.has(a.symbol) || a.isBenchmark) - Number(named.has(b.symbol) || b.isBenchmark));
  return (
    <svg className="m-chart" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none">
      <line className="zero" x1={0} x2={w} y1={h / 2} y2={h / 2} />
      {list.map(a => (
        <path key={a.symbol} className={a.isBenchmark ? 'ln bench' : `ln ${sideClass(a)}${named.has(a.symbol) ? ' named' : ''}`}
          d={thin(a.points, 70).map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p.pct).toFixed(1)}`).join('')} />
      ))}
    </svg>
  );
}
