import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, api, formatUtc } from "../api";
import type { CveRecord, JobDetail } from "../types";
import { Alert, Empty, HttpsLink, PageHeader, Pill } from "../ui";

export function CvePage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [records, setRecords] = useState<CveRecord[]>([]);
  const [mode, setMode] = useState<"demo" | "live">("demo");
  const [keyword, setKeyword] = useState("nginx");
  const [cpe, setCpe] = useState("");
  const [cveId, setCveId] = useState(id || "");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    const data = await api<{ cves: CveRecord[] }>("/api/cves");
    setRecords(data.cves);
  }

  useEffect(() => {
    document.title = id ? `${id} · Meridian` : "CVE · Meridian";
    load().catch((err: Error) => setError(err.message));
  }, [id]);

  useEffect(() => {
    if (id) setCveId(id);
  }, [id]);

  const selected = records.find((row) => row.cve_id === id);

  async function lookup() {
    setBusy(true);
    setError("");
    const params: Record<string, string> = {};
    if (cveId.trim()) params.cve_id = cveId.trim();
    else if (cpe.trim()) params.cpe = cpe.trim();
    else params.keyword = keyword.trim();
    try {
      const job = await api<JobDetail>("/api/jobs", {
        method: "POST",
        body: JSON.stringify({ tool: "nvd", action: "lookup", mode, params }),
      });
      await load();
      const found = job.findings.find((item) => item.cve_id)?.cve_id;
      if (found) navigate(`/cve/${found}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Lookup failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        kicker="Intelligence"
        title="CVE"
        lede="Live lookups call NVD API 2.0. Demo lookups use the offline sample library and are marked as samples."
      />
      {error && <Alert tone="bad">{error}</Alert>}
      <section className="panel">
        <div className="form-grid">
          <label>
            Mode
            <select value={mode} onChange={(event) => setMode(event.target.value as "demo" | "live")}>
              <option value="demo">Demo</option>
              <option value="live">Live NVD</option>
            </select>
          </label>
          <label>
            Keyword
            <input value={keyword} onChange={(event) => setKeyword(event.target.value)} />
          </label>
          <label>
            CPE
            <input value={cpe} onChange={(event) => setCpe(event.target.value)} />
          </label>
          <label>
            CVE id
            <input value={cveId} onChange={(event) => setCveId(event.target.value)} />
          </label>
        </div>
        <button className="btn primary" type="button" style={{ marginTop: 12 }} disabled={busy} onClick={() => void lookup()}>
          {busy ? "Looking up…" : "Look up"}
        </button>
      </section>
      <div className="grid-2" style={{ marginTop: 12 }}>
        <section className="panel">
          <h2>Library</h2>
          {records.length === 0 ? (
            <Empty>No CVE records stored yet.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Severity</th>
                    <th>Score</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((row) => (
                    <tr key={row.cve_id}>
                      <td>
                        <Link to={`/cve/${row.cve_id}`}>{row.cve_id}</Link>
                      </td>
                      <td>
                        <Pill tone={row.severity.toLowerCase()}>{row.severity}</Pill>
                      </td>
                      <td>{row.score || "—"}</td>
                      <td>
                        <Pill tone={row.source === "demo" ? "demo" : "live"}>{row.source}</Pill>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <section className="panel">
          <h2>{selected ? selected.cve_id : "Detail"}</h2>
          {!id && <Empty>Select a CVE.</Empty>}
          {id && !selected && <Empty>That CVE is not in the local library yet. Run a lookup.</Empty>}
          {selected && (
            <div className="stack">
              <div>
                <Pill tone={selected.severity.toLowerCase()}>{selected.severity}</Pill>{" "}
                <Pill tone={selected.source === "demo" ? "demo" : "live"}>{selected.source === "demo" ? "sample record" : "NVD"}</Pill>
              </div>
              <p>
                CVSS {selected.score || "—"} · published {selected.published || "—"}
              </p>
              <p>{selected.description}</p>
              {selected.cpe && <p className="mono">{selected.cpe}</p>}
              <div className="stack">
                {selected.references.map((href) => (
                  <HttpsLink key={href} href={href} />
                ))}
              </div>
              <p className="fine">Fetched {formatUtc(selected.fetched_at)}</p>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
