import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { destination, layerInfo, telemetryFlow, totalLabel, type Layer, type Top, type Track, type Window } from './edgeguard';
import { RecordDialog } from './ui/RecordDialog';
import { Board } from './ui/Board';
import { MobileBoard } from './ui/MobileBoard';
import { Search } from './ui/Search';
import { H, W } from './ui/geometry';
import { applyTheme, PALETTES, type Theme } from './ui/palette';
import { PaletteContext } from './ui/usePalette';
import { useGatewayLive } from './useGatewayLive';

const page = new URL(location.href);
const api = new URL('./api/v1/gateway-flow/', page);
const layers = Object.keys(layerInfo) as Layer[];
const windows: Window[] = ['24h', '4h', '1h'];
const sizes: Top[] = ['20', '40', '80'];
const selectParam = <T extends string,>(name: string, choices: T[], fallback: T) =>
  choices.find(value => value === page.searchParams.get(name)) ?? fallback;
const utc = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'medium',
});
const date = (value: string) => utc.format(new Date(value)) + ' UTC';

export function App() {
  const [layer, setLayer] = useState(selectParam('layer', layers, 'http'));
  const [window, setWindow] = useState(selectParam('window', windows, '24h'));
  const [top, setTop] = useState(selectParam('top', sizes, '80'));
  const [theme, setTheme] = useState<Theme>('dark');
  const [liveUpdates, setLiveUpdates] = useState(true);
  const { data, error, connection, refresh } = useGatewayLive(api, layer, window, top, liveUpdates);
  const [hover, setHover] = useState<string | null>(null);
  const [sector, setSector] = useState<string | null>(null);
  const [selected, setSelected] = useState<{ symbol: string; track: Track } | null>(null);
  const [wide, setWide] = useState(innerWidth >= 820);
  const [fitScreen, setFitScreen] = useState(true);
  const [scale, setScale] = useState(0);
  const stage = useRef<HTMLDivElement>(null);
  const frame = useRef<HTMLDivElement>(null);
  const hasTracks = (data?.tracks.length ?? 0) > 0;
  const fitted = wide && fitScreen && hasTracks;

  useLayoutEffect(() => applyTheme(theme), [theme]);
  useEffect(() => {
    const resize = () => setWide(innerWidth >= 820);
    addEventListener('resize', resize);
    return () => removeEventListener('resize', resize);
  }, []);
  useLayoutEffect(() => {
    const el = stage.current;
    const content = frame.current;
    if (!el || !content) return;
    const fit = () => {
      const widthScale = el.clientWidth / content.offsetWidth;
      const heightScale = fitted ? el.clientHeight / content.offsetHeight : Infinity;
      setScale(Math.max(0, Math.min(1.6, widthScale, heightScale)));
    };
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(el);
    observer.observe(content);
    return () => observer.disconnect();
  }, [wide, hasTracks, fitted]);
  useEffect(() => {
    const current = new URL(location.href);
    current.search = new URLSearchParams({ layer, window, top }).toString();
    history.replaceState(null, '', current);
  }, [layer, window, top]);
  const board = useMemo(() => data ? telemetryFlow(data, layer, window) : null, [data, layer, window]);
  const search = useMemo(() => board?.flow.assets.map(asset => {
    const track = board.tracks.get(asset.symbol)!;
    return { symbol: asset.symbol, name: `${destination(track)} · ${track.source} · ${track.destination}`, sector: asset.sector, candles: [] };
  }) ?? [], [board]);

  function selectTrack(symbol: string) {
    const track = board?.tracks.get(symbol);
    if (track) setSelected({ symbol, track });
  }

  function clear() {
    setSelected(null);
    setHover(null);
    setSector(null);
  }
  const updateLabel = !liveUpdates ? 'Live paused' : {
    connecting: 'Connecting…', streaming: 'Live stream', retrying: 'Reconnecting…', fallback: 'Refreshing · 5s',
  }[connection];
  return <PaletteContext.Provider value={PALETTES[theme]}>
    <div className={fitted ? 'app fit-screen' : 'app'}>
      <header className="topbar">
        <a className="brand" href={new URL('./mission', page).href}>
          <svg width="26" height="29" viewBox="0 0 32 36" fill="none" stroke="var(--bull)" strokeWidth="2.5" aria-hidden="true"><path d="M16 2c4 3 9 5 13 5v9c0 8-5 13-13 18C8 29 3 24 3 16V7c4 0 9-2 13-5Z"/><path d="m10 16 4 4 8-8"/></svg>
          <span><b>AIEdgeGuard</b><em>Gateway Flow</em></span>
        </a>
        <div className="controls">
          <Segment label="Time window" options={windows} value={window} name={value => value} select={value => { if (value !== window) { clear(); setWindow(value); } }} />
          <Segment label="Number of tracks" options={sizes} value={top} name={value => 'Top ' + value} select={value => { if (value !== top) { clear(); setTop(value); } }} />
        </div>
        <div className="actions">
          <Search assets={search} onPick={selectTrack} />
          <a className="btn" href={new URL('./dashboard', page).href}>Dashboard →</a>
          <a className="btn" href={new URL('./reports', page).href}>Reports</a>
          <a className="btn" href={new URL('./chat', page).href}>ASK AI</a>
          <button className="btn icon" aria-label="Toggle theme" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? '☀' : '☾'}</button>
        </div>
      </header>
      <div className="statusbar">
        <div className="gateway-telemetry">
          <span className="gateway-update-mode" data-state={liveUpdates && connection === 'streaming' ? 'live' : error ? 'error' : 'idle'} role="status">
            {updateLabel}
          </span>
          <b>{layerInfo[layer].source}</b>
          <span>{data ? `${totalLabel(data.total)} retained records · Updated ${date(data.end)}${data.sampled ? ' · bounded sample' : ''}${error ? ' · Refresh failed' : ''}` : error ? 'Telemetry could not be loaded' : 'Loading retained telemetry…'}</span>
        </div>
        <div className="gateway-layers">
          <Segment label="Sensor" options={layers} value={layer} name={value => layerInfo[value].label} select={value => { if (value !== layer) { clear(); setLayer(value); } }} />
        </div>
        <button className="btn" type="button" aria-label={liveUpdates ? 'Pause live updates' : 'Resume live updates'}
          onClick={() => setLiveUpdates(enabled => !enabled)}>{liveUpdates ? 'Pause' : 'Resume'}</button>
        <button className="btn" type="button" onClick={refresh}>Refresh</button>
        {wide && hasTracks && <div className="display-modes">
          <Segment label="Board size" options={['screen', 'width'] as const} value={fitScreen ? 'screen' : 'width'}
            name={value => value === 'screen' ? 'Fit screen' : 'Fit width'} select={value => setFitScreen(value === 'screen')} />
        </div>}
      </div>
      <main className="gateway-board">
        {board && board.tracks.size === 0 && <div className="loading">No retained records in this window.</div>}
        {board && board.tracks.size > 0 && wide &&
          <div className="stage" ref={stage} style={fitted ? undefined : { height: (H + 66) * scale }}>
            <div className="scaler" style={{ transform: `translateX(-50%) scale(${scale})`, width: W + 48 }}>
              <div className="frame" ref={frame}>
                <div className="frame-head">
                  <span className="fb"><b>Gateway Flow</b></span>
                  <span className="t"><b>{layerInfo[layer].label}</b> · {board.tracks.size} of {data?.track_count} routes · {window} · UTC</span>
                  <span className="hint">Select a destination or route to inspect the observed source and evidence</span>
                </div>
                <Board flow={board.flow} tracks={board.tracks} layer={layer}
                  hot={hover && board.tracks.has(hover) ? hover : selected && board.tracks.has(selected.symbol) ? selected.symbol : null}
                  hotSector={sector} onHover={setHover} onHoverSector={setSector} onPick={selectTrack} timeZone="UTC" />
              </div>
            </div>
          </div>}
        {board && board.tracks.size > 0 && !wide && <MobileBoard flow={board.flow} tracks={board.tracks} onPick={selectTrack} timeZone="UTC" />}
      </main>
      <footer className="foot">
        <details className="board-about">
          <summary>How to read the board</summary>
          <div>
            <p>Each line aggregates one observed source, destination and outcome. The activity index scales the count in each time bin relative to the busiest displayed bin. Card counts cover the selected window.</p>
            <p>Gateway peers can be proxies. CrowdSec block events remain separate from access-log 403s. Sensor alerts describe observed endpoints.</p>
          </div>
        </details>
        <div className="board-links muted"><a href="https://github.com/roan-maverick/Order-Flow-Board">Order Flow Board</a> · <a href={new URL('./static/order-flow/LICENSE', page).href}>MIT license</a> · <a href={new URL('./gateway-flow-classic', page).href}>Classic Gateway Flow</a></div>
      </footer>
      {selected && <RecordDialog key={selected.symbol} track={selected.track} layer={layer} onClose={() => setSelected(null)} />}
    </div>
  </PaletteContext.Provider>;
}

function Segment<T extends string>({ label, value, options, name, select }: {
  label: string; value: T; options: T[]; name: (value: T) => string; select: (value: T) => void;
}) {
  return <div className="seg" role="group" aria-label={label}>
    {options.map(option => <button key={option} type="button" className={option === value ? 'on' : ''}
      aria-pressed={option === value} onClick={() => select(option)}>{name(option)}</button>)}
  </div>;
}
