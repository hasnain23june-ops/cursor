import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, formatUtc } from "../api";
import type { JobSummary } from "../types";
import { Empty, PageHeader, Pill } from "../ui";

export function JobsPage() {
  const [jobs, setJobs] = useState<JobSummary[]>([]);
  const [tool, setTool] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    document.title = "Jobs · Meridian";
  }, []);

  useEffect(() => {
    let stop = false;
    let timer = 0;
    const load = async () => {
      try {
        const query = new URLSearchParams();
        if (tool) query.set("tool", tool);
        if (status) query.set("status", status);
        const data = await api<{ jobs: JobSummary[] }>(`/api/jobs?${query.toString()}`);
        if (stop) return;
        setJobs(data.jobs);
        if (data.jobs.some((job) => job.status === "queued" || job.status === "running")) {
          timer = window.setTimeout(() => void load(), 1500);
        }
      } catch (err) {
        if (!stop) setError(err instanceof Error ? err.message : "Could not load jobs");
      }
    };
    void load();
    return () => {
      stop = true;
      window.clearTimeout(timer);
    };
  }, [tool, status]);

  return (
    <>
      <PageHeader kicker="Evidence" title="Jobs" lede="Every accepted, refused, and finished run. Open a row for raw output and parsed findings." />
      {error && <div className="alert bad">{error}</div>}
      <div className="filters">
        <label>
          Tool
          <select value={tool} onChange={(event) => setTool(event.target.value)}>
            <option value="">All</option>
            {["nmap", "netdiscover", "tshark", "greenbone", "nessus", "nvd", "oscap"].map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
        <label>
          Status
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All</option>
            {["queued", "running", "succeeded", "failed", "refused"].map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
      </div>
      <section className="panel">
        {jobs.length === 0 ? (
          <Empty>No jobs match this filter.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>When (UTC)</th>
                  <th>Job</th>
                  <th>Tool</th>
                  <th>Status</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.id}>
                    <td className="mono">{formatUtc(job.created_at)}</td>
                    <td className="mono">
                      <Link to={`/jobs/${job.id}`}>{job.id}</Link>
                    </td>
                    <td>
                      {job.tool} {job.action}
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
    </>
  );
}
