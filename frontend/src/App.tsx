import { useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import Layout from "./components/Layout";
import { Spinner } from "./components/ui";
import { api } from "./lib/api";
import { connectLive } from "./lib/socket";
import { useAuth } from "./lib/store";
import Account from "./pages/Account";
import Admin from "./pages/Admin";
import AlertDetail from "./pages/AlertDetail";
import Alerts from "./pages/Alerts";
import Dashboard from "./pages/Dashboard";
import IncidentDetail from "./pages/IncidentDetail";
import Incidents from "./pages/Incidents";
import Intel from "./pages/Intel";
import Investigate from "./pages/Investigate";
import Login from "./pages/Login";
import Models from "./pages/Models";
import NetworkPage from "./pages/Network";

function Protected({ children }: { children: JSX.Element }) {
  const { accessToken, refreshToken, me, setTokens, setMe, logout } = useAuth();
  const [booting, setBooting] = useState(!me && !!(accessToken || refreshToken));
  const loc = useLocation();

  useEffect(() => {
    if (me || !(accessToken || refreshToken)) return;
    (async () => {
      try {
        if (!accessToken && refreshToken) {
          const r = await fetch("/api/v1/auth/refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ refresh_token: refreshToken }) });
          if (!r.ok) throw new Error("expired");
          const j = await r.json();
          setTokens(j.access_token, j.refresh_token);
        }
        setMe(await api("/auth/me"));
        connectLive();
      } catch {
        logout();
      } finally {
        setBooting(false);
      }
    })();
  }, [accessToken, refreshToken, me, setTokens, setMe, logout]);

  if (booting) return <div className="flex h-full items-center justify-center"><Spinner className="h-6 w-6" /></div>;
  if (!me && !accessToken && !refreshToken) return <Navigate to="/login" state={{ from: loc.pathname }} replace />;
  if (!me) return <div className="flex h-full items-center justify-center"><Spinner className="h-6 w-6" /></div>;
  return children;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Protected><Layout /></Protected>}>
        <Route index element={<Dashboard />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="alerts/:id" element={<AlertDetail />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="investigate" element={<Investigate />} />
        <Route path="network" element={<NetworkPage />} />
        <Route path="intel" element={<Intel />} />
        <Route path="models" element={<Models />} />
        <Route path="models/:id" element={<Models />} />
        <Route path="admin/*" element={<Admin />} />
        <Route path="account" element={<Account />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
