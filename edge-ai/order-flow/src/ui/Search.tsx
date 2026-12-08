import { useEffect, useMemo, useRef, useState } from 'react';
import type { AssetSeries } from '../data/types';

/** Find any name on the board. Press "/" anywhere to jump here. */
export function Search({ assets, onPick }: { assets: AssetSeries[]; onPick: (symbol: string) => void }) {
  const [q, setQ] = useState('');
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (e.key === '/' && target?.tagName !== 'INPUT' && target?.tagName !== 'TEXTAREA') {
        e.preventDefault();
        input.current?.focus();
      }
    };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, []);

  const matches = useMemo(() => {
    const s = q.trim().toUpperCase();
    if (!s) return [];
    return assets.filter(a => a.name.toUpperCase().includes(s)).slice(0, 8);
  }, [q, assets]);

  const choose = (symbol: string) => {
    onPick(symbol);
    setQ('');
    setOpen(false);
    input.current?.blur();
  };

  return (
    <div className="search">
      <input
        ref={input}
        value={q}
        placeholder="Search IP or system  /"
        aria-label="Search IP, host or system"
        spellCheck={false}
        onChange={e => { setQ(e.target.value); setOpen(true); setActive(0); }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 150)}
        onKeyDown={e => {
          if (e.key === 'ArrowDown') { e.preventDefault(); setActive(i => Math.min(matches.length - 1, i + 1)); }
          else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(i => Math.max(0, i - 1)); }
          else if (e.key === 'Enter' && matches.length) {
            e.preventDefault();
            choose((matches[active] ?? matches[0]).symbol);
          }
          else if (e.key === 'Escape') { setQ(''); input.current?.blur(); }
        }}
      />
      {open && matches.length > 0 && (
        <ul role="listbox">
          {matches.map((a, i) => (
            <li key={a.symbol} role="option" aria-selected={i === active} className={i === active ? 'on' : ''} onMouseDown={() => choose(a.symbol)} onMouseEnter={() => setActive(i)}>
              <span>{a.name}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
