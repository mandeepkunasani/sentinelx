import { create } from "zustand";

export type Me = {
  id: string; email: string; full_name: string; role: string; organization_id: string;
  mfa_enabled: boolean; permissions: string[];
};

// Access token lives in memory only. The refresh token is kept in sessionStorage so a reload
// within the tab keeps you signed in; it is rotated on every use and reuse revokes the session.
// (Production hardening option: move it to an HttpOnly SameSite=Strict cookie — docs/security.md.)
type AuthState = {
  accessToken: string | null;
  refreshToken: string | null;
  me: Me | null;
  org: string;
  setTokens: (a: string, r: string) => void;
  setMe: (m: Me | null) => void;
  setOrg: (o: string) => void;
  logout: () => void;
  can: (perm: string) => boolean;
};

export const useAuth = create<AuthState>((set, get) => ({
  accessToken: null,
  refreshToken: sessionStorage.getItem("sx_rt"),
  me: null,
  org: localStorage.getItem("sx_org") ?? "",
  setTokens: (a, r) => {
    sessionStorage.setItem("sx_rt", r);
    set({ accessToken: a, refreshToken: r });
  },
  setMe: (me) => set({ me }),
  setOrg: (org) => {
    localStorage.setItem("sx_org", org);
    set({ org });
  },
  logout: () => {
    sessionStorage.removeItem("sx_rt");
    set({ accessToken: null, refreshToken: null, me: null });
  },
  can: (perm) => !!get().me?.permissions.includes(perm),
}));

type LiveEvent = { type: string; data: any; at: number };
type LiveState = {
  connected: boolean;
  events: LiveEvent[];
  unread: number;
  tick: number;                       // bumps on any alert/incident change -> pages refetch
  push: (e: LiveEvent) => void;
  setConnected: (c: boolean) => void;
  setUnread: (n: number) => void;
};

export const useLive = create<LiveState>((set) => ({
  connected: false,
  events: [],
  unread: 0,
  tick: 0,
  push: (e) => set((s) => ({ events: [e, ...s.events].slice(0, 50), tick: s.tick + 1 })),
  setConnected: (connected) => set({ connected }),
  setUnread: (unread) => set({ unread }),
}));
