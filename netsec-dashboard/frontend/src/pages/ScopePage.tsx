import { useEffect, useState, type FormEvent } from "react";
import { ApiError, api, formatUtc } from "../api";
import type { ScopeEntry } from "../types";
import { Alert, Empty, PageHeader, Pill } from "../ui";

export function ScopePage() {
  const [entries, setEntries] = useState<ScopeEntry[]>([]);
  const [kind, setKind] = useState<ScopeEntry["kind"]>("cidr");
  const [value, setValue] = useState("");
  const [label, setLabel] = useState("");
  const [error, setError] = useState("");

  async function load() {
    const data = await api<{ entries: ScopeEntry[] }>("/api/scope");
    setEntries(data.entries);
  }

  useEffect(() => {
    document.title = "Scope · Meridian";
    load().catch((err: Error) => setError(err.message));
  }, []);

  async function add(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      await api("/api/scope", { method: "POST", body: JSON.stringify({ kind, value, label }) });
      setValue("");
      setLabel("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not save scope");
    }
  }

  async function remove(id: string) {
    setError("");
    try {
      await api(`/api/scope/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not remove scope");
    }
  }

  return (
    <>
      <PageHeader
        kicker="Authorization"
        title="Scope"
        lede="CIDRs, hosts, and explicit DNS names the operator is allowed to test. Jobs are checked against this list on the server."
      />
      {error && <Alert tone="bad">{error}</Alert>}
      <form className="panel" onSubmit={(event) => void add(event)}>
        <h2>Add an entry</h2>
        <div className="form-grid">
          <label>
            Kind
            <select value={kind} onChange={(event) => setKind(event.target.value as ScopeEntry["kind"])}>
              <option value="cidr">CIDR</option>
              <option value="host">Host</option>
              <option value="hostname">Hostname</option>
            </select>
          </label>
          <label>
            Value
            <input value={value} onChange={(event) => setValue(event.target.value)} placeholder="10.10.10.0/24" required />
          </label>
          <label className="wide">
            Label
            <input value={label} onChange={(event) => setLabel(event.target.value)} placeholder="Lab servers" />
          </label>
        </div>
        <p className="fine">Prefixes shorter than IPv4 /8 or IPv6 /32 are rejected. A listed hostname is refused if DNS resolves it outside this scope.</p>
        <button className="btn primary" type="submit" style={{ marginTop: 10 }}>
          Add to scope
        </button>
      </form>
      <section className="panel" style={{ marginTop: 12 }}>
        <h2>Saved allow-list</h2>
        {entries.length === 0 ? (
          <Empty>No scope yet. Add a lab network before running a tool.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Value</th>
                  <th>Label</th>
                  <th>Added (UTC)</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id}>
                    <td>
                      <Pill tone="info">{entry.kind}</Pill>
                    </td>
                    <td className="mono">{entry.value}</td>
                    <td className="wrap">{entry.label || "—"}</td>
                    <td className="mono">{formatUtc(entry.created_at)}</td>
                    <td>
                      <button className="btn danger" type="button" onClick={() => void remove(entry.id)}>
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
