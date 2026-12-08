import { useEffect, useId, useRef, useState } from 'react';
import { layerInfo, outcomeLabels, totalLabel, type EventRecord, type Layer, type Track } from '../edgeguard';
import './record-dialog.css';

const timeFormat = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});

type Field = [label: string, value: string | number | null | undefined, technical?: boolean];

function present(value: Field[1]): value is string | number {
  return value != null && (typeof value !== 'string' || value.trim() !== '');
}

function FieldList({ fields }: { fields: Field[] }) {
  return <dl className="record-fields">{fields.filter(([, value]) => present(value)).map(([label, value, technical]) =>
    <div key={label}>
      <dt>{label}</dt>
      <dd className={technical ? 'record-mono' : undefined}>{value}</dd>
    </div>,
  )}</dl>;
}

function ruleTokens(value: EventRecord['rule']): string[] {
  if (!present(value)) return [];
  if (typeof value !== 'string' || !value.trim().startsWith('[')) return [String(value)];
  try {
    const list: unknown = JSON.parse(value);
    if (Array.isArray(list) && list.every(item => typeof item === 'string' || typeof item === 'number')) {
      return [...new Set(list.map(String).filter(item => item.trim() !== ''))];
    }
  } catch {
    // Older source records can contain literal rule labels that start with '['.
  }
  return [value];
}

function detectedBy(layer: Layer, row: EventRecord): string {
  if (layer !== 'http') return layerInfo[layer].source;
  return row.collection === 'requests' ? 'Traefik access log' : 'CrowdSec AppSec';
}

function recordGroups(row: EventRecord, track: Track, layer: Layer) {
  const connection: Field[] = [
    [row.collection === 'requests' ? 'Gateway peer' : 'Observed source', row.source, true],
    [layer === 'edr' ? 'Observed host' : track.outcome === 'waf_block' ? 'Requested target' : 'Destination', row.target, true],
    [layer === 'http' ? 'Traefik router' : 'Endpoint', layer === 'ids' ? null : row.target_detail, true],
    ['Network zone', row.zone], ['Country', row.country],
    ['Provider / AS', row.provider], ['Device (User-Agent)', row.device],
    ['Source port', row.source_port, true], ['Destination port', row.destination_port, true],
    ['Transport', row.protocol], ['Capture interface', row.interface, true],
    ['Agent ID', row.agent_id, true], ['Endpoint IP', row.target_ip, true],
    ['Observed remote IP', row.remote_ip, true],
  ];
  const evidence: Field[] = [
    ['Recorded by', detectedBy(layer, row)], ['Time basis', row.time_basis],
    ['Alert ID', row.alert_id, true], ['Sensor level', row.sensor_level],
    ['HTTP status', row.status, true], ['Origin status', row.origin_status, true],
    ['Origin evidence', row.origin_evidence], ['Duration (ms)', row.duration_ms, true],
  ];
  return { connection, evidence };
}

export function RecordDialog({ track, layer, onClose }: { track: Track; layer: Layer; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const [index, setIndex] = useState(0);
  const row = track.records[index];
  const blocked = track.outcome === 'waf_block';
  const verdictTone = blocked ? 'blocked' : ['unverified', 'upstream_error', 'waf_alert'].includes(track.outcome)
    ? 'review' : track.outcome === 'forwarded' ? 'forwarded' : 'neutral';
  const rule = ruleTokens(row.rule);
  const { connection, evidence } = recordGroups(row, track, layer);
  const timestamp = timeFormat.format(new Date(row.time)) + ' UTC';
  const description = track.outcome === 'unverified'
    ? 'Traefik recorded HTTP 403. The cause of the response is unverified.'
    : blocked ? 'CrowdSec recorded this block. The target comes from the alert when available.' : null;

  useEffect(() => {
    const previous = document.activeElement;
    const element = dialog.current;
    element?.showModal();
    return () => {
      if (element?.open) element.close();
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus({ preventScroll: true });
    };
  }, []);

  function move(next: number) {
    if (next < 0 || next >= track.records.length) return;
    setIndex(next);
    if (body.current) body.current.scrollTop = 0;
  }

  return <dialog className="edge-record" ref={dialog} aria-labelledby={titleId}
    onCancel={event => { event.preventDefault(); onClose(); }}
    onKeyDown={event => {
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.defaultPrevented) return;
      if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
        event.preventDefault();
        move(index + (event.key === 'ArrowLeft' ? -1 : 1));
      }
    }}>
    <div className="record-shell">
      <header className="record-head">
        <div>
          <div className="record-head-meta">
            <span className="record-verdict" data-tone={verdictTone}>{outcomeLabels[track.outcome]}</span>
            <span>{layerInfo[layer].label} · {totalLabel(track.total)} {track.total === 1 ? 'record' : 'records'}</span>
          </div>
          <h2 id={titleId}>Event details</h2>
        </div>
        <button className="btn record-close" type="button" autoFocus onClick={onClose} aria-label="Close event details" title="Close (Esc)">
          <svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" aria-hidden="true"><path d="m5 5 10 10M15 5 5 15" /></svg>
        </button>
      </header>

      <div className="record-body" ref={body}>
        <section className="record-overview" aria-label="Event summary">
          <div className="record-event-meta">
            <time dateTime={row.time}>{timestamp}</time>
            {row.severity && <span className="record-severity" data-severity={row.severity}>Severity <strong>{row.severity}</strong></span>}
          </div>
          <p className="record-event-title">{row.title || detectedBy(layer, row)}</p>
        </section>

        <section className="record-section" aria-label="Source and destination">
          <h3>Source &amp; destination</h3>
          <FieldList fields={connection} />
        </section>

        <section className="record-section" aria-label="Detection evidence">
          <h3>Detection evidence</h3>
          <FieldList fields={evidence} />
          {rule.length > 0 && <div className="record-rules">
            <strong>{layer === 'ids' ? 'Signature ID' : rule.length === 1 ? 'Rule ID' : 'Rule IDs'}</strong>
            <ul>{rule.map(value => <li key={value}><code>{value}</code></li>)}</ul>
          </div>}
          {description && <p className="record-note">{description}</p>}
        </section>
      </div>

      <footer className="record-nav" aria-label="Recent records">
        <button className="btn" type="button" onClick={() => move(index - 1)} disabled={index === 0} title="Newer (left arrow)">← Newer</button>
        <span role="status">Record <strong>{index + 1} of {track.records.length}</strong>{track.records.length < track.total && <small>Most recent {track.records.length}</small>}</span>
        <button className="btn" type="button" onClick={() => move(index + 1)} disabled={index + 1 >= track.records.length} title="Older (right arrow)">Older →</button>
      </footer>
    </div>
  </dialog>;
}
