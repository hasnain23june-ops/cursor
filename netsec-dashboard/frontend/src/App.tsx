import { useEffect, useState } from "react";
import { NavLink, Navigate, Outlet, Route, Routes, useNavigate } from "react-router-dom";
import { api } from "./api";
import { AuditPage } from "./pages/AuditPage";
import { CompliancePage } from "./pages/CompliancePage";
import { CvePage } from "./pages/CvePage";
import { FindingsPage } from "./pages/FindingsPage";
import { JobDetail } from "./pages/JobDetail";
import { JobsPage } from "./pages/JobsPage";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { ScopePage } from "./pages/ScopePage";
import { ToolsPage } from "./pages/ToolsPage";
import type { Me } from "./types";

const NAV = [
  ["/", "Overview"],
  ["/scope", "Scope"],
  ["/tools", "Tools"],
  ["/jobs", "Jobs"],
  ["/findings", "Findings"],
  ["/cve", "CVE"],
  ["/compliance", "Compliance"],
  ["/audit", "Audit"],
];

function Guard() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  useEffect(() => {
    api<Me>("/api/auth/me", { redirectOn401: false })
      .then(setMe)
      .catch(() => setMe(null));
  }, []);
  if (me === undefined) return <div className="boot">Checking session…</div>;
  if (me === null) return <Navigate to="/login" replace />;
  return <Shell me={me} />;
}

function Shell({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  const navigate = useNavigate();
  async function signOut() {
    await api("/api/auth/logout", { method: "POST" });
    navigate("/login");
  }
  return (
    <div className="shell">
      <a className="skip" href="#content">
        Skip to content
      </a>
      {open && <button className="backdrop" aria-label="Close menu" onClick={() => setOpen(false)} />}
      <aside className={open ? "sidebar open" : "sidebar"}>
        <div className="mark">
          <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" rx="6" fill="#1b242d" />
            <path d="M8 23h16M16 23V8.5" stroke="#e0a45c" strokeWidth="1.7" fill="none" />
            <circle cx="16" cy="8.2" r="2.1" fill="#e0a45c" />
          </svg>
          <div>
            <strong>MERIDIAN</strong>
            <span>Lab console</span>
          </div>
        </div>
        <nav className="nav" aria-label="Primary">
          {NAV.map(([path, label]) => (
            <NavLink key={path} to={path} end={path === "/"} onClick={() => setOpen(false)}>
              {label}
            </NavLink>
          ))}
        </nav>
        <p className="sidebar-note">
          Authorized assessment only. Attack frameworks, exploits, payloads, credential attacks, and disruption tools are
          not part of this console.
        </p>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="btn menu-btn" type="button" onClick={() => setOpen(true)}>
              Menu
            </button>
            <span className="pill tone-live">Scope enforced</span>
            {me.demo_mode && <span className="pill tone-demo">Sample runs enabled</span>}
          </div>
          <div className="topbar-right">
            <span className="fine">{me.username}</span>
            <button className="btn quiet" type="button" onClick={() => void signOut()}>
              Sign out
            </button>
          </div>
        </header>
        <main id="content" className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Guard />}>
        <Route index element={<Overview />} />
        <Route path="scope" element={<ScopePage />} />
        <Route path="tools" element={<ToolsPage />} />
        <Route path="jobs" element={<JobsPage />} />
        <Route path="jobs/:id" element={<JobDetail />} />
        <Route path="findings" element={<FindingsPage />} />
        <Route path="cve" element={<CvePage />} />
        <Route path="cve/:id" element={<CvePage />} />
        <Route path="compliance" element={<CompliancePage />} />
        <Route path="audit" element={<AuditPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
