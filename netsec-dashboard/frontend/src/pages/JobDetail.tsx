import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ApiError, api, formatUtc } from "../api";
import type { JobDetail as JobDetailData } from "../types";
import { Alert, Empty, PageHeader, Pill } from "../ui";

export function JobDetail() {
  const { id = "" } = useParams();
  const [job, setJob] = useState<JobDetailData | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let stop = false;
    let timer = 0;
    const tick = async () => {
      try {
        const next = await api<JobDetailData>(`/api/jobs/${id}`);
        if (stop) return;
        setJob(next);
        document.title = `${next.tool} ${next.action} · Meridian`;
        if (next.status === "queued" || next.status === "running") {
          timer = window.setTimeout(() => void tick(), 1200);
        }
      } catch (err) {
        if (!stop) setError(err instanceof ApiError ? err.message : "Could not load the job");
      }
    };
    void tick();
    return () => {
      stop = true;
      window.clearTimeout(timer);
    };
  }, [id]);

  async function stopCapture() {
    setError("");
    try {
      await api(`/api/jobs/${id}/stop`, { method: "POST" });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not stop the capture");
    }
  }

  if (!job && !error) return <p className="empty">Loading job…</p>;

  const hosts = job?.extra.hosts || [];
  const packets = job?.extra.packets || [];
  const protocols = job?.extra.protocols || [];
  const compliance = job?.extra.compliance;

  return (
    <>
      <PageHeader
        kicker="Job"
        title={job ? `${job.tool} · ${job.action}` : "Job"}
        lede={job?.summary || ""}
      >
        {job && (job.status === "running" || job.status === "queued") && job.tool === "tshark" && (
          <button className="btn danger" type="button" onClick={() => void stopCapture()}>
            Stop capture
          </button>
        )}
      </PageHeader>
      {error && <Alert tone="bad">{error}</Alert>}
      {job && (
        <>
          <div className="meta">
            <Pill tone={job.status}>{job.status}</Pill>
            {job.status === "refused" ? (
              <Pill tone="refused">{job.mode === "demo" ? "demo not run" : "live not run"}</Pill>
            ) : (
              <Pill tone={job.demo ? "demo" : "live"}>{job.demo ? "demo sample" : "live"}</Pill>
            )}
            <span className="mono">{job.id}</span>
            <span>Created {formatUtc(job.created_at)}</span>
            <span>Started {formatUtc(job.started_at)}</span>
            <span>Finished {formatUtc(job.finished_at)}</span>
          </div>
          {job.error && <Alert tone="bad">{job.error}</Alert>}
          <section className="panel">
            <h2>Request</h2>
            <p className="mono">{JSON.stringify(job.params)}</p>
            <p className="fine">Scope at request time: {job.scope_snapshot.join(", ") || "—"}</p>
            {job.extra.filter && <p className="fine">Capture filter: {job.extra.filter}</p>}
          </section>

          {hosts.length > 0 && (
            <section className="panel" style={{ marginTop: 12 }}>
              <h2>Hosts</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Address</th>
                      <th>State</th>
                      <th>Names</th>
                      <th>Ports</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hosts.map((host) => (
                      <tr key={host.address}>
                        <td className="mono">{host.address}</td>
                        <td>
                          <Pill tone={host.state === "up" ? "succeeded" : "queued"}>{host.state}</Pill>
                        </td>
                        <td>{host.hostnames.join(", ") || "—"}</td>
                        <td className="wrap">
                          {host.ports.length === 0
                            ? "—"
                            : host.ports
                                .map((port) => `${port.port}/${port.protocol} ${port.state} ${port.product} ${port.version}`.trim())
                                .join(" · ")}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {compliance && (
            <section className="panel stat-grid" style={{ marginTop: 12 }}>
              <article className="panel stat">
                <strong>{compliance.pass}</strong>
                <span>Pass</span>
              </article>
              <article className="panel stat">
                <strong>{compliance.fail}</strong>
                <span>Fail</span>
              </article>
              <article className="panel stat">
                <strong>{compliance.score}</strong>
                <span>Score</span>
              </article>
              <article className="panel stat">
                <strong style={{ fontSize: 14 }}>{compliance.profile}</strong>
                <span>Profile</span>
              </article>
            </section>
          )}

          {packets.length > 0 && (
            <section className="panel" style={{ marginTop: 12 }}>
              <h2>Packets</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Time</th>
                      <th>Source</th>
                      <th>Destination</th>
                      <th>Protocols</th>
                      <th>Len</th>
                      <th>Info</th>
                    </tr>
                  </thead>
                  <tbody>
                    {packets.map((packet) => (
                      <tr key={String(packet.n)}>
                        <td className="mono">{packet.n}</td>
                        <td className="mono">{packet.time}</td>
                        <td className="mono">{packet.src}</td>
                        <td className="mono">{packet.dst}</td>
                        <td>{packet.protocols}</td>
                        <td>{packet.length}</td>
                        <td className="wrap">{packet.info}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {protocols.length > 0 && (
            <section className="panel" style={{ marginTop: 12 }}>
              <h2>Protocol totals</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Protocol</th>
                      <th>Frames</th>
                      <th>Bytes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {protocols.map((row) => (
                      <tr key={row.name}>
                        <td>{row.name}</td>
                        <td>{row.frames}</td>
                        <td>{row.bytes}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <section className="panel" style={{ marginTop: 12 }}>
            <h2>Findings</h2>
            {job.findings.length === 0 ? (
              <Empty>No parsed findings for this job.</Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Title</th>
                      <th>Target</th>
                      <th>Result</th>
                      <th>CVE</th>
                    </tr>
                  </thead>
                  <tbody>
                    {job.findings.map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <Pill tone={finding.severity}>{finding.severity}</Pill>
                        </td>
                        <td className="wrap">{finding.title}</td>
                        <td className="mono">
                          {finding.target || "—"}
                          {finding.port ? `:${finding.port}` : ""}
                        </td>
                        <td>{finding.result || "—"}</td>
                        <td>{finding.cve_id ? <Link to={`/cve/${finding.cve_id}`}>{finding.cve_id}</Link> : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel" style={{ marginTop: 12 }}>
            <h2>Raw output</h2>
            {job.raw_output ? <pre className="terminal">{job.raw_output}</pre> : <Empty>No output was stored.</Empty>}
          </section>
        </>
      )}
    </>
  );
}
