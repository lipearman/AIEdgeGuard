import { BUILDUPS, windowDef, type Flow, type FlowAsset, type FlowSector } from './model/flow';

export type Layer = 'http' | 'ids' | 'edr';
export type Window = '24h' | '4h' | '1h';
export type Top = '20' | '40' | '80';
export type Outcome = 'forwarded' | 'response' | 'upstream_error' | 'unverified' | 'waf_alert' | 'waf_block' | 'ids' | 'edr';
export interface EventRecord {
  id: number;
  collection: 'requests' | 'incidents';
  time: string;
  time_basis: string;
  source: string;
  target: string;
  target_key?: string[];
  target_detail: string;
  title: string;
  alert_id?: string;
  severity?: string;
  outcome: Outcome;
  zone?: string;
  country?: string;
  provider?: string;
  device?: string;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string;
  interface?: string;
  agent_id?: string;
  target_ip?: string;
  remote_ip?: string;
  sensor_level?: number | null;
  status?: number;
  origin_status?: number | null;
  origin_evidence?: string;
  duration_ms?: number;
  rule?: string;
}
export interface Track {
  source: string;
  destination: string;
  destination_detail: string;
  group: string;
  outcome: Outcome;
  counts: number[];
  total: number;
  records: EventRecord[];
}
export interface Telemetry {
  start: string;
  end: string;
  interval: number;
  total: number;
  track_count: number;
  sampled: boolean;
  tracks: Track[];
}

export const layerInfo = {
  http: { label: 'HTTP-WAF', source: 'Traefik + CrowdSec AppSec' },
  ids: { label: 'Network-IDS', source: 'Suricata EVE' },
  edr: { label: 'Host-EDR', source: 'Wazuh Manager' },
};

export const outcomeLabels: Record<Outcome, string> = {
  forwarded: 'Forwarded',
  response: 'Other HTTP responses',
  upstream_error: 'Upstream error',
  unverified: 'HTTP 403 · cause unverified',
  waf_alert: 'AppSec alert',
  waf_block: 'WAF blocked',
  ids: 'Network alert',
  edr: 'Host alert',
};
export const neutral = (outcome: Outcome) =>
  !(['forwarded', 'waf_block', 'ids', 'edr'] as Outcome[]).includes(outcome);
export const destination = (track: Track) => {
  const tail = track.destination_detail;
  if (!tail) return track.destination;
  if (tail.includes('@')) return tail.split('@')[0];
  return `${track.destination} · ${tail}`;
};

function trackKey(track: Track) {
  return JSON.stringify([
    track.source,
    track.records[0]?.target_key ?? [track.destination, track.destination_detail],
    track.outcome,
  ]);
}

export function telemetryFlow(data: Telemetry, layer: Layer, selected: Window) {
  const start = Date.parse(data.start);
  const end = Date.parse(data.end);
  const interval = data.interval * 60000;
  const maximum = Math.max(1, ...data.tracks.flatMap(track => track.counts));
  const tracks = new Map<string, Track>();
  const assets: FlowAsset[] = data.tracks.map((track, index) => {
    const symbol = trackKey(track);
    tracks.set(symbol, track);
    const side: FlowAsset['side'] = track.outcome === 'waf_block' ? 'bearish'
      : neutral(track.outcome) ? 'rangebound' : 'bullish';
    const sign = side === 'bearish' ? -1 : 1;
    const score = (value: number) => sign * 100 * Math.sqrt(value / maximum);
    const points: FlowAsset['points'] = [{ t: start, pct: 0 }];
    const candles = track.counts.map((value, slot) => {
      const t = Math.min(end, start + (slot + 1) * interval);
      points.push({ t, pct: score(value) });
      const before = track.counts[slot - 1] ?? 0;
      return { t, o: before, h: Math.max(before, value), l: Math.min(before, value), c: value, v: value };
    });
    return {
      symbol, name: destination(track), sector: track.group, sectorLabel: track.group,
      price: track.total, base: 0, changePct: points.at(-1)!.pct, side, points, candles,
      buildUp: { ...BUILDUPS.NEUTRAL, label: outcomeLabels[track.outcome] },
      oiChangePct: null, rvol: null, takerBuyShare: null, funding: null, oiValue: null,
      callPutRatio: null, checks: [], checksHeld: 0, checksCounted: 0,
      strength: track.total, rank: index + 1, support: null, resistance: null, zone: null,
      profile: track.counts.slice(-14).map((n, slot) => ({ price: slot, left: side === 'bearish' ? 0 : n, right: side === 'bearish' ? n : 0 })),
      isBenchmark: false,
    };
  });
  const bullish = assets.filter(a => a.side === 'bullish');
  const bearish = assets.filter(a => a.side === 'bearish');
  const rangebound = assets.filter(a => a.side === 'rangebound');
  const sectors = new Map<string, FlowSector>();
  for (const asset of assets) {
    const group = sectors.get(asset.sector) || { id: asset.sector, label: asset.sector,
      changePct: 0, lean: 'mixed', bullish: 0, bearish: 0, rangebound: 0, symbols: [] };
    group[asset.side]++;
    group.symbols.push(asset.symbol);
    group.changePct += asset.price;
    sectors.set(group.id, group);
  }
  const flow: Flow = {
    market: 'crypto',
    window: { ...windowDef('crypto', selected), scope: 'of retained telemetry' },
    start, end, asOf: end, source: layerInfo[layer].source, live: true,
    note: `${data.interval} min bins`, benchmark: null, assets, bullish, bearish, rangebound,
    sectors: [...sectors.values()].sort((a, b) => b.changePct - a.changePct),
    featured: { bullish: bullish.slice(0, 3), bearish: bearish.slice(0, 3) },
  };
  return { flow, tracks };
}

const formatter = new Intl.NumberFormat('en-US');
export const totalLabel = (n: number) => formatter.format(n);
