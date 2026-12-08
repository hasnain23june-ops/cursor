import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, api } from "../api";
import type { Me } from "../types";

export function Login() {
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    document.title = "Sign in · Meridian";
    api<Me>("/api/auth/me", { redirectOn401: false })
      .then(() => navigate("/"))
      .catch(() => undefined);
  }, [navigate]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/api/auth/login", {
        method: "POST",
        redirectOn401: false,
        body: JSON.stringify({ username, password }),
      });
      navigate("/");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={(event) => void submit(event)}>
        <div className="mark">
          <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" rx="6" fill="#1b242d" />
            <path d="M8 23h16M16 23V8.5" stroke="#e0a45c" strokeWidth="1.7" fill="none" />
            <circle cx="16" cy="8.2" r="2.1" fill="#e0a45c" />
          </svg>
          <div>
            <strong>MERIDIAN</strong>
            <span>Authorized network security operations</span>
          </div>
        </div>
        <h1>Sign in</h1>
        <p className="lede">One local operator account, taken from the server environment.</p>
        {error && (
          <div className="alert bad" role="alert">
            {error}
          </div>
        )}
        <div className="stack">
          <label>
            Username
            <input autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} required />
          </label>
          <label>
            Password
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
          <button className="btn primary" type="submit" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </div>
        <p className="fine">
          Test only networks you are allowed to assess. Attack frameworks, exploits, and disruption tools are outside this
          console. Demo credentials are in the project README and .env.example — change them before any real lab use.
        </p>
      </form>
    </div>
  );
}
