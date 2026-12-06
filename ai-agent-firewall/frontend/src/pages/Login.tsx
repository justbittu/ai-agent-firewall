import { useState, type FormEvent } from "react";
import { api, setToken } from "../services/api";
import type { User } from "../types";
import { ErrorBox } from "../components/ui";

export default function Login({ onLogin }: { onLogin: (u: User) => void }) {
  const [username, setUsername] = useState("alice");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try { const r = await api.login(username, password); setToken(r.access_token); onLogin(r.user); }
    catch (err) { setError(err); } finally { setBusy(false); }
  }
  return (
    <div className="login">
      <form className="panel" onSubmit={submit}>
        <h1>AI Agent Firewall</h1>
        <p className="dim" style={{ marginBottom: 14 }}>Sign in with a seeded demo account. The password is the DEMO_PASSWORD value in your .env file.</p>
        <div className="form-row"><div><label htmlFor="u">Demo account</label>
          <select id="u" value={username} onChange={(e) => setUsername(e.target.value)}>
            <option value="alice">alice - analyst (owns demo tasks)</option><option value="rita">rita - security reviewer (can approve)</option>
            <option value="adam">adam - administrator (can edit policies)</option><option value="bob">bob - junior analyst (limited)</option>
          </select></div></div>
        <div className="form-row"><div><label htmlFor="p">Password</label>
          <input id="p" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></div></div>
        {error != null && <ErrorBox error={error} />}
        <button className="btn primary" disabled={busy} style={{ width: "100%", marginTop: 10 }}>{busy ? "Signing in..." : "Sign in"}</button>
        <p className="dim small" style={{ marginTop: 12 }}>Demo-grade authentication only (see README limitations).</p>
      </form>
    </div>
  );
}
