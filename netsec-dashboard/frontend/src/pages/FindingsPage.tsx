import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { Finding } from "../types";
import { Empty, PageHeader, Pill } from "../ui";

export function FindingsPage() {
  const [rows, setRows] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState("");
  const [tool, setTool] = useState("");
  const [q, setQ] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    document.title = "Findings · Meridian";
    const query = new URLSearchParams();
    if (severity) query.set("severity", severity);
    if (tool) query.set("tool", tool);
    if (q.trim()) query.set("q", q.trim());
    const handle = window.setTimeout(() => {
      api<{ findings: Finding[] }>(`/api/findings?${query.toString()}`)
        .then((data) => setRows(data.findings))
        .catch((err: Error) => setError(err.message));
    }, 150);
    return () => window.clearTimeout(handle);
  }, [severity, tool, q]);

  return (
    <>
      <PageHeader kicker="Evidence" title="Findings" lede="Parsed results across jobs. CVE hints are catalog matches, not proof a host is vulnerable." />
      {error && <div className="alert bad">{error}</div>}
      <div className="filters">
        <label>
          Severity
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All</option>
            {["critical", "high", "medium", "low", "info"].map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
        </label>
        <label>
          Tool
          <select value={tool} onChange={(event) => setTool(event.target.value)}>
            <option value="">All</option>
            {["nmap", "netdiscover", "tshark", "greenbone", "nessus", "nvd", "oscap"].map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
        </label>
        <label>
          Search
          <input value={q} onChange={(event) => setQ(event.target.value)} placeholder="host, title, CVE" />
        </label>
      </div>
      <section className="panel">
        {rows.length === 0 ? (
          <Empty>No findings match.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Target</th>
                  <th>Tool</th>
                  <th>CVE</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <Pill tone={row.severity}>{row.severity}</Pill>
                    </td>
                    <td className="wrap">
                      <Link to={`/jobs/${row.job_id}`}>{row.title}</Link>
                      {row.detail && <div className="fine">{row.detail}</div>}
                    </td>
                    <td className="mono">
                      {row.target || "—"}
                      {row.port ? `:${row.port}/${row.protocol || "tcp"}` : ""}
                    </td>
                    <td>{row.tool}</td>
                    <td>{row.cve_id ? <Link to={`/cve/${row.cve_id}`}>{row.cve_id}</Link> : "—"}</td>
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
