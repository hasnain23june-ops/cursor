import { useEffect, useState } from "react";
import { api, formatUtc } from "../api";
import type { AuditEvent } from "../types";
import { Empty, JobLink, PageHeader, Pill } from "../ui";

export function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    document.title = "Audit · Meridian";
    api<{ events: AuditEvent[] }>("/api/audit")
      .then((data) => setEvents(data.events))
      .catch((err: Error) => setError(err.message));
  }, []);

  return (
    <>
      <PageHeader
        kicker="Accountability"
        title="Audit"
        lede="Sign-in, scope changes, refused targets, and finished jobs. Sample history is labeled as such."
      />
      {error && <div className="alert bad">{error}</div>}
      <section className="panel">
        {events.length === 0 ? (
          <Empty>No audit events yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>When (UTC)</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Outcome</th>
                  <th>Detail</th>
                  <th>Job</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td className="mono">{formatUtc(event.created_at)}</td>
                    <td>{event.actor}</td>
                    <td className="mono">{event.action}</td>
                    <td className="mono wrap">{event.target || "—"}</td>
                    <td>
                      <Pill tone={event.outcome === "refused" || event.outcome === "failure" ? "failed" : event.outcome === "succeeded" ? "succeeded" : "info"}>
                        {event.outcome}
                      </Pill>
                    </td>
                    <td className="wrap">{event.detail}</td>
                    <td className="mono">
                      <JobLink id={event.job_id} />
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
