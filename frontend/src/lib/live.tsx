"use client";

// Live connection to /api/ws: snapshots every few seconds and events as they happen.
// Reconnects with backoff; while disconnected, the overview is polled so the screen never freezes
// on stale data without saying so.

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api, getToken, wsUrl } from "./api";
import type { EventItem, Overview } from "./types";

type LiveState = {
  overview: Overview | null;
  events: EventItem[];
  connected: boolean;
  lastUpdate: number | null;
  refresh: () => Promise<void>;
};

const LiveContext = createContext<LiveState>({
  overview: null, events: [], connected: false, lastUpdate: null, refresh: async () => {},
});

export function LiveProvider({ children }: { children: React.ReactNode }) {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [connected, setConnected] = useState(false);
  const [lastUpdate, setLastUpdate] = useState<number | null>(null);
  const retry = useRef(1000);

  const refresh = useCallback(async () => {
    try {
      const o = await api<Overview>("/api/monitoring/overview");
      setOverview(o);
      setEvents(o.recent_events);
      setLastUpdate(Date.now());
    } catch {
      /* shown as stale by lastUpdate */
    }
  }, []);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    refresh();

    const connect = () => {
      const token = getToken();
      if (!token || closed) return;
      ws = new WebSocket(wsUrl("/api/ws"));
      ws.onopen = () => ws?.send(JSON.stringify({ token }));
      ws.onmessage = (msg) => {
        const { type, data } = JSON.parse(msg.data);
        if (type === "hello") {
          setConnected(true);
          retry.current = 1000;
        } else if (type === "snapshot") {
          setOverview(data);
          setLastUpdate(Date.now());
        } else if (type === "event") {
          setEvents((prev) => [data as EventItem, ...prev].slice(0, 50));
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (closed) return;
        timer = setTimeout(connect, retry.current);
        retry.current = Math.min(retry.current * 2, 30000);
      };
    };
    connect();
    const poll = setInterval(() => {
      if (!ws || ws.readyState !== WebSocket.OPEN) refresh();
    }, 10000);
    return () => {
      closed = true;
      clearInterval(poll);
      if (timer) clearTimeout(timer);
      ws?.close();
    };
  }, [refresh]);

  return (
    <LiveContext.Provider value={{ overview, events, connected, lastUpdate, refresh }}>{children}</LiveContext.Provider>
  );
}

export const useLive = () => useContext(LiveContext);
