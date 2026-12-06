import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { api, getToken, setToken } from "./services/api";
import type { User } from "./types";
import { Spinner } from "./components/ui";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import LiveMonitor from "./pages/LiveMonitor";
import Policies from "./pages/Policies";
import DemoLab from "./pages/DemoLab";
import AuditLogs from "./pages/AuditLogs";
import Tasks from "./pages/Tasks";
import TaskDetail from "./pages/TaskDetail";
import Approvals from "./pages/Approvals";

interface AuthCtx { user: User; logout: () => void; }
const Ctx = createContext<AuthCtx | null>(null);
export const useAuth = () => useContext(Ctx)!;

const Shield = () => (
  <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 7v8c0 7 5 13 12 15 7-2 12-8 12-15V7z" fill="#19d3c0" /><path d="M10 16.5l4 4 8-9" stroke="#0a1020" strokeWidth="3" fill="none" strokeLinecap="round" strokeLinejoin="round" /></svg>
);

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(!!getToken());
  const [menu, setMenu] = useState(false);
  const nav = useNavigate();

  const logout = useCallback(() => { setToken(null); setUser(null); nav("/login"); }, [nav]);
  useEffect(() => { if (getToken()) api.me().then(setUser).catch(() => setToken(null)).finally(() => setBooting(false)); }, []);
  useEffect(() => { window.addEventListener("auth-expired", logout); return () => window.removeEventListener("auth-expired", logout); }, [logout]);

  if (booting) return <Spinner label="Checking session..." />;
  if (!user) {
    return (
      <Routes>
        <Route path="/login" element={<Login onLogin={(u) => { setUser(u); nav("/"); }} />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }
  const links: [string, string][] = [["/", "Overview"], ["/monitor", "Live Action Monitor"], ["/tasks", "Tasks"], ["/approvals", "Approvals"],
    ["/policies", "Policy Manager"], ["/demo", "Demo Lab"], ["/audit", "Audit Logs"]];
  return (
    <Ctx.Provider value={{ user, logout }}>
      <div className="shell">
        <div className="topbar"><div className="row"><Shield /><strong>AI Agent Firewall</strong></div><button className="btn sm" onClick={() => setMenu(!menu)} aria-expanded={menu}>Menu</button></div>
        <aside className={`side ${menu ? "open" : ""}`} onClick={() => setMenu(false)}>
          <div className="brand"><Shield /><span>AI Agent Firewall<small>Permission Guardian</small></span></div>
          <nav aria-label="Main">{links.map(([to, label]) => <NavLink key={to} to={to} end={to === "/"}>{label}</NavLink>)}</nav>
          <div className="me"><strong>{user.display_name}</strong>{user.role} - clearance {user.max_classification}
            <div style={{ marginTop: 8 }}><button className="btn sm" onClick={logout}>Sign out</button></div></div>
        </aside>
        <main className="main">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/monitor" element={<LiveMonitor />} />
            <Route path="/tasks" element={<Tasks />} />
            <Route path="/tasks/:id" element={<TaskDetail />} />
            <Route path="/approvals" element={<Approvals />} />
            <Route path="/policies" element={<Policies />} />
            <Route path="/demo" element={<DemoLab />} />
            <Route path="/audit" element={<AuditLogs />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </Ctx.Provider>
  );
}
