import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, api, formatUtc } from "../api";
import type { JobDetail, JobSummary } from "../types";
import { Alert, Empty, PageHeader, Pill } from "../ui";

export function CompliancePage() {
  const [jobs, setJobs] = useState<JobSummary[]>([]);
  const [active, setActive] = useState<JobDetail | null>(null);
  const [profile, setProfile] = useState("xccdf_org.ssgproject.content_profile_cis_level1_server");
  const [benchmark, setBenchmark] = useState("");
  const [benchmarks, setBenchmarks] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"live" | "demo" | null>(null);

  async function refresh(selectId?: string) {
    const data = await api<{ jobs: JobSummary[] }>("/api/jobs?tool=oscap");
    setJobs(data.jobs);
    const id = selectId || data.jobs.find((job) => job.status === "succeeded")?.id;
    if (id) setActive(await api<JobDetail>(`/api/jobs/${id}`));
  }

  useEffect(() => {
    document.title = "Compliance · Meridian";
    refresh().catch((err: Error) => setError(err.message));
    api<{ benchmarks: string[] }>("/api/tools/oscap/benchmarks")
      .then((data) => setBenchmarks(data.benchmarks))
      .catch(() => setBenchmarks([]));
  }, []);

  async function run(mode: "live" | "demo") {
    setBusy(mode);
    setError("");
    try {
      const job = await api<JobDetail>("/api/jobs", {
        method: "POST",
        body: JSON.stringify({ tool: "oscap", action: "eval", mode, params: { profile, benchmark } }),
      });
      await refresh(job.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Compliance run failed");
    } finally {
      setBusy(null);
    }
  }

  const score = active?.extra.compliance;

  return (
    <>
      <PageHeader
        kicker="Benchmarks"
        title="Compliance"
        lede="OpenSCAP evaluates a local CIS benchmark profile. If oscap or the XML is missing, the install note is on the failed job and a demo result is still available."
      />
      {error && <Alert tone="bad">{error}</Alert>}
      <section className="panel">
        <div className="form-grid">
          <label className="wide">
            Profile id
            <input value={profile} onChange={(event) => setProfile(event.target.value)} />
          </label>
          <label className="wide">
            Benchmark
            {benchmarks.length > 0 ? (
              <select value={benchmark} onChange={(event) => setBenchmark(event.target.value)}>
                <option value="">Select a file</option>
                {benchmarks.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            ) : (
              <input value={benchmark} onChange={(event) => setBenchmark(event.target.value)} placeholder="Optional for demo" />
            )}
          </label>
        </div>
        <div className="page-actions" style={{ marginTop: 12 }}>
          <button className="btn primary" type="button" disabled={busy !== null} onClick={() => void run("live")}>
            {busy === "live" ? "Running…" : "Run live"}
          </button>
          <button className="btn" type="button" disabled={busy !== null} onClick={() => void run("demo")}>
            {busy === "demo" ? "Running…" : "Run demo"}
          </button>
        </div>
      </section>
      {score && (
        <section className="stat-grid">
          <article className="panel stat">
            <strong>{score.pass}</strong>
            <span>Pass</span>
          </article>
          <article className="panel stat">
            <strong>{score.fail}</strong>
            <span>Fail</span>
          </article>
          <article className="panel stat">
            <strong>{score.score}</strong>
            <span>Score</span>
          </article>
        </section>
      )}
      <section className="panel">
        <h2>Rules {active ? `· ${active.id}` : ""}</h2>
        {!active || active.findings.length === 0 ? (
          <Empty>No compliance rules loaded.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Result</th>
                  <th>Rule</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {active.findings.map((finding) => (
                  <tr key={finding.id}>
                    <td>
                      <Pill tone={finding.result === "pass" ? "pass" : finding.result === "fail" ? "fail" : "info"}>
                        {finding.result || "—"}
                      </Pill>
                    </td>
                    <td className="wrap">{finding.title}</td>
                    <td>
                      <Pill tone={finding.severity}>{finding.severity}</Pill>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="panel" style={{ marginTop: 12 }}>
        <h2>Runs</h2>
        {jobs.length === 0 ? (
          <Empty>No OpenSCAP jobs yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>When (UTC)</th>
                  <th>Status</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.id}>
                    <td className="mono">{formatUtc(job.created_at)}</td>
                    <td>
                      <button className="btn plain" type="button" onClick={() => void refresh(job.id)}>
                        <Pill tone={job.status}>{job.status}</Pill>
                      </button>
                    </td>
                    <td className="wrap">
                      <Link to={`/jobs/${job.id}`}>{job.summary || job.error}</Link>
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
