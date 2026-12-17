/**
 * Hosted deployments: the website (Netlify) and the API (Render) live on different domains.
 * When VITE_API_ORIGIN is set at build time, every "/api…" request, server-sent event stream and
 * WebSocket opened by the app is sent straight to that origin. Locally (Vite proxy / nginx in
 * Docker) the variable is empty and nothing changes.
 */
export const API_ORIGIN = ((import.meta.env.VITE_API_ORIGIN as string | undefined) ?? "").replace(/\/$/, "");

const isApi = (u: string) => u.startsWith("/api") || u.startsWith("/ws") || u.startsWith("/health");

if (API_ORIGIN && typeof window !== "undefined") {
  const here = window.location.origin;

  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    if (typeof input === "string" && isApi(input)) return nativeFetch(API_ORIGIN + input, init);
    if (input instanceof URL && input.origin === here && isApi(input.pathname)) {
      return nativeFetch(API_ORIGIN + input.pathname + input.search, init);
    }
    return nativeFetch(input, init);
  };

  const NativeEventSource = window.EventSource;
  window.EventSource = class extends NativeEventSource {
    constructor(url: string | URL, config?: EventSourceInit) {
      const u = String(url);
      super(isApi(u) ? API_ORIGIN + u : u, config);
    }
  } as typeof EventSource;

  const wsOrigin = API_ORIGIN.replace(/^http/, "ws");
  const NativeWebSocket = window.WebSocket;
  window.WebSocket = class extends NativeWebSocket {
    constructor(url: string | URL, protocols?: string | string[]) {
      let u = String(url);
      const local = u.match(/^wss?:\/\/[^/]+(\/.*)$/);
      if (local && u.includes(window.location.host) && isApi(local[1])) u = wsOrigin + local[1];
      else if (isApi(u)) u = wsOrigin + u;
      super(u, protocols);
    }
  } as typeof WebSocket;
}
