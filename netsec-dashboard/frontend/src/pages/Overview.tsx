import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, formatUtc } from "../api";
import type { Overview as OverviewData } from "../types";
import { Empty, PageHeader, Pill } from "../ui";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function Overview() {
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    document.title = "Overview · Meridian";
    api<OverviewData>("/api/overview")
      .then(setData)
      .catch((err: Error) => setError(err.message));
  }, []);

  const counts = data?.finding_counts || {};
  const max = Math.max(1, ...SEVERITIES.map((key) => counts[key] || 0));

  return (
    <>
      <PageHeader
        kicker="Operations"
        title="Overview"
        lede="Scope is the allow-list. Live mode runs a local tool or API. Demo mode is labeled sample data and sends nothing."
      />
      {error && <div className="alert bad">{error}</div>}
      <section className="stat-grid">
        <article className="panel stat">
          <strong>{data?.scope_count ?? "—"}</strong>
          <span>Scope entries</span>
        </article>
        <article className="panel stat">
          <strong>{data?.job_counts.succeeded ?? "—"}</strong>
          <span>Succeeded jobs</span>
        </article>
        <article className="panel stat">
          <strong>{data?.job_counts.refused ?? "—"}</strong>
          <span>Refused jobs</span>
        </article>
        <article className="panel stat">
          <strong>{(counts.critical || 0) + (counts.high || 0)}</strong>
          <span>High and critical findings</span>
        </article>
      </section>
      <div className="grid-2">
        <section className="panel">
          <h2>Findings by severity</h2>
          <div className="bars">
            {SEVERITIES.map((key) => (
              <div className="bar-row" key={key}>
                <span>{key}</span>
                <span className="bar-track">
                  <span className={`bar-fill tone-${key}`} style={{ width: `${((counts[key] || 0) / max) * 100}%` }} />
                </span>
                <span className="num">{counts[key] || 0}</span>
              </div>
            ))}
          </div>
        </section>
        <section className="panel">
          <h2>Tool availability · {data ? `${data.live_tools} live` : "…"}</h2>
          <div className="tool-strip">
            {(data?.tools || []).map((tool) => (
              <span key={tool.tool} className={`pill ${tool.available ? "tone-succeeded" : "tone-queued"}`}>
                {tool.label}
              </span>
            ))}
          </div>
          <p className="fine">A missing binary or API key fails the live job with an install note. Demo runs stay available.</p>
        </section>
      </div>
      <section className="panel" style={{ marginTop: 12 }}>
        <h2>Recent jobs</h2>
        {data && data.recent_jobs.length === 0 ? (
          <Empty>No jobs yet. Define scope, then run a tool.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>When (UTC)</th>
                  <th>Tool</th>
                  <th>Status</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {(data?.recent_jobs || []).map((job) => (
                  <tr key={job.id}>
                    <td className="mono">{formatUtc(job.created_at)}</td>
                    <td>
                      <Link to={`/jobs/${job.id}`}>
                        {job.tool} {job.action}
                      </Link>
                    </td>
                    <td>
                      <Pill tone={job.status}>{job.status}</Pill> {job.demo && <Pill tone="demo">demo</Pill>}
                    </td>
                    <td className="wrap">{job.summary || job.error}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="panel" style={{ marginTop: 12 }}>
        <h2>How to read this console</h2>
        <ul className="notes">
          <li>Every run is a job with status, raw output, parsed findings, timestamps, and an audit entry.</li>
          <li>Targets outside the saved scope are refused before a tool is started. The refusal is stored.</li>
          <li>Sample history is loaded so the console can be reviewed without Kali, Nessus, or Greenbone.</li>
        </ul>
      </section>
    </>
  );
}
