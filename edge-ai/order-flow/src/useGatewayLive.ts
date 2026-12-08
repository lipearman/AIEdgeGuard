import { useEffect, useRef, useState } from 'react';
import type { Layer, Telemetry, Top, Window } from './edgeguard';

const BOARD_BATCH_MS = 2_000;
const BACKUP_REFRESH_MS = 5_000;
const FALLBACK_CHECK_MS = 15_000;
const HEALTHY_REFRESH_MS = 60_000;

type Connection = 'connecting' | 'streaming' | 'retrying' | 'fallback';
export function useGatewayLive(api: URL, layer: Layer, windowId: Window, top: Top, live: boolean) {
  const viewKey = `${layer}:${windowId}:${top}`;
  const [result, setResult] = useState<{ key: string; data?: Telemetry; error: boolean }>();
  const [connection, setConnection] = useState<Connection>('connecting');
  const reload = useRef<() => void>(() => {});
  const updateForEvent = useRef<() => void>(() => {});
  const clearScheduled = useRef<() => void>(() => {});

  useEffect(() => {
    const lifetime = new AbortController();
    const url = new URL(layer, api);
    url.search = new URLSearchParams({ window: windowId, top, shape: 'order' }).toString();
    let pending = false;
    let dirty = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function load() {
      if (lifetime.signal.aborted) return;
      if (pending) {
        dirty = true;
        return;
      }
      clearTimeout(timer);
      timer = undefined;
      pending = true;
      try {
        const response = await fetch(url, {
          signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(15000)]),
          cache: 'no-store',
        });
        if (!response.ok) throw new Error(String(response.status));
        const data: Telemetry = await response.json();
        if (!lifetime.signal.aborted) setResult({ key: viewKey, data, error: false });
      } catch {
        if (!lifetime.signal.aborted) {
          setResult(previous => ({ key: viewKey, data: previous?.key === viewKey ? previous.data : undefined, error: true }));
        }
      } finally {
        pending = false;
        if (dirty && !lifetime.signal.aborted) {
          dirty = false;
          schedule();
        }
      }
    }
    function schedule() {
      if (timer === undefined && !lifetime.signal.aborted) {
        timer = setTimeout(() => {
          timer = undefined;
          void load();
        }, BOARD_BATCH_MS);
      }
    }
    reload.current = () => { void load(); };
    updateForEvent.current = schedule;
    clearScheduled.current = () => {
      clearTimeout(timer);
      timer = undefined;
      dirty = false;
    };
    void load();
    return () => {
      lifetime.abort();
      clearTimeout(timer);
      reload.current = () => {};
      updateForEvent.current = () => {};
      clearScheduled.current = () => {};
    };
  }, [api, layer, windowId, top, viewKey]);

  useEffect(() => {
    if (!live) return;
    let source: EventSource | undefined;
    let fallback: ReturnType<typeof setInterval> | undefined;
    let healthyRefresh: ReturnType<typeof setInterval> | undefined;
    function stop() {
      source?.close();
      source = undefined;
      clearInterval(fallback);
      clearInterval(healthyRefresh);
      fallback = undefined;
      clearScheduled.current();
    }
    function connect() {
      if (document.hidden || source) return;
      setConnection('connecting');
      const stream = new EventSource(new URL(`live/${layer}`, api));
      source = stream;
      function receive() {
        clearInterval(fallback);
        fallback = undefined;
        setConnection('streaming');
        updateForEvent.current();
      }
      stream.addEventListener('snapshot', receive);
      stream.addEventListener('telemetry', receive);
      stream.onerror = () => {
        setConnection('retrying');
        if (fallback === undefined) {
          fallback = setInterval(() => {
            setConnection('fallback');
            reload.current();
          }, BACKUP_REFRESH_MS);
        }
      };
      healthyRefresh = setInterval(() => reload.current(), HEALTHY_REFRESH_MS);
    }
    function visibilityChanged() {
      if (document.hidden) stop();
      else connect();
    }
    document.addEventListener('visibilitychange', visibilityChanged);
    const check = setInterval(() => {
      if (source?.readyState === EventSource.CLOSED) {
        stop();
        connect();
      }
    }, FALLBACK_CHECK_MS);
    connect();
    return () => {
      stop();
      clearInterval(check);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [api, layer, live]);

  return {
    data: result?.key === viewKey ? result.data : undefined,
    error: result?.key === viewKey && result.error,
    connection,
    refresh: () => reload.current(),
  };
}
