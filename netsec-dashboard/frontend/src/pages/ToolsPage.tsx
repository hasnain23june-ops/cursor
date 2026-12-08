import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, api } from "../api";
import type { JobDetail, ToolInfo } from "../types";
import { Alert, PageHeader } from "../ui";

const DEFAULT_ACTION: Record<string, string> = {
  nmap: "discover",
  netdiscover: "active",
  tshark: "capture",
  greenbone: "start",
  nessus: "launch",
  nvd: "lookup",
  oscap: "eval",
};

export function ToolsPage() {
  const navigate = useNavigate();
  const [tools, setTools] = useState<ToolInfo[]>([]);
  const [selected, setSelected] = useState("nmap");
  const [action, setAction] = useState("discover");
  const [targets, setTargets] = useState("10.10.10.5");
  const [ports, setPorts] = useState("22,80,443,445,139,3389,8080,8443");
  const [iface, setIface] = useState("eth0");
  const [count, setCount] = useState("5");
  const [duration, setDuration] = useState("10");
  const [limit, setLimit] = useState("200");
  const [taskId, setTaskId] = useState("demo-task-1001");
  const [reportId, setReportId] = useState("");
  const [scanName, setScanName] = useState("Lab scope scan");
  const [scanId, setScanId] = useState("42");
  const [keyword, setKeyword] = useState("nginx");
  const [cpe, setCpe] = useState("");
  const [cveId, setCveId] = useState("");
  const [profile, setProfile] = useState("xccdf_org.ssgproject.content_profile_cis_level1_server");
  const [benchmark, setBenchmark] = useState("");
  const [interfaces, setInterfaces] = useState<Array<{ name: string; description: string }>>([]);
  const [benchmarks, setBenchmarks] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [errorJob, setErrorJob] = useState("");
  const [busy, setBusy] = useState<"live" | "demo" | null>(null);

  useEffect(() => {
    document.title = "Tools · Meridian";
    api<{ tools: ToolInfo[] }>("/api/tools")
      .then((data) => setTools(data.tools))
      .catch((err: Error) => setError(err.message));
  }, []);

  useEffect(() => {
    setAction(DEFAULT_ACTION[selected] || "");
    setError("");
    setErrorJob("");
  }, [selected]);

  useEffect(() => {
    if (selected !== "tshark") return;
    api<{ interfaces: Array<{ name: string; description: string }> }>("/api/tools/tshark/interfaces")
      .then((data) => {
        setInterfaces(data.interfaces);
        if (data.interfaces[0]) {
          setIface((current) => (data.interfaces.some((item) => item.name === current) ? current : data.interfaces[0].name));
        }
      })
      .catch(() => setInterfaces([]));
  }, [selected]);

  useEffect(() => {
    if (selected !== "oscap") return;
    api<{ benchmarks: string[] }>("/api/tools/oscap/benchmarks")
      .then((data) => setBenchmarks(data.benchmarks))
      .catch(() => setBenchmarks([]));
  }, [selected]);

  const current = tools.find((tool) => tool.tool === selected);

  function paramsFor(): Record<string, unknown> {
    if (selected === "nmap") return action === "scan" ? { targets, ports } : { targets };
    if (selected === "netdiscover") {
      return action === "active" ? { targets, count: Number(count) } : { interface: iface, count: Number(count) };
    }
    if (selected === "tshark") {
      return { targets, interface: iface, duration: Number(duration), packet_limit: Number(limit) };
    }
    if (selected === "greenbone") {
      const base: Record<string, unknown> = { targets };
      if (action === "start") base.name = scanName;
      if (action !== "start") base.task_id = taskId;
      if (action === "report" && reportId) base.report_id = reportId;
      return base;
    }
    if (selected === "nessus") return { scan_id: scanId, targets };
    if (selected === "nvd") {
      if (cveId.trim()) return { cve_id: cveId.trim() };
      if (cpe.trim()) return { cpe: cpe.trim() };
      return { keyword };
    }
    return { profile, benchmark };
  }

  async function run(mode: "live" | "demo") {
    setBusy(mode);
    setError("");
    setErrorJob("");
    try {
      const job = await api<JobDetail>("/api/jobs", {
        method: "POST",
        body: JSON.stringify({ tool: selected, action, mode, params: paramsFor() }),
      });
      navigate(`/jobs/${job.id}`);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        setErrorJob(err.jobId || "");
      } else {
        setError("The job could not be created.");
      }
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <PageHeader
        kicker="Adapters"
        title="Tools"
        lede="Live mode uses the binary or API on this host. Demo mode returns a labeled sample and does not send traffic."
      />
      {error && (
        <Alert tone="bad">
          {error} {errorJob && <Link to={`/jobs/${errorJob}`}>Open refused job</Link>}
        </Alert>
      )}
      <div className="split">
        <div className="tool-list" role="tablist" aria-label="Tools">
          {(tools.length ? tools : [{ tool: "nmap", label: "Nmap", available: false }]).map((tool) => (
            <button
              key={tool.tool}
              type="button"
              className={tool.tool === selected ? "on" : ""}
              onClick={() => setSelected(tool.tool)}
            >
              <span>{tool.label || tool.tool}</span>
              <span className={tool.available ? "dot on" : "dot"} title={tool.available ? "Live adapter ready" : "Live adapter unavailable"} />
            </button>
          ))}
        </div>
        <section className="panel">
          <h2>{current?.label || selected}</h2>
          <p className="lede">{current?.blurb}</p>
          <p className="fine">{current?.detail}</p>
          <div className="form-grid" style={{ marginTop: 12 }}>
            {selected !== "nvd" && selected !== "oscap" && selected !== "tshark" && (
              <label>
                Action
                <select value={action} onChange={(event) => setAction(event.target.value)}>
                  {(current?.actions || [action]).map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {selected !== "nvd" && selected !== "oscap" && !(selected === "netdiscover" && action === "passive") && (
              <label className="wide">
                Targets inside scope
                <textarea value={targets} onChange={(event) => setTargets(event.target.value)} />
              </label>
            )}
            {selected === "nmap" && action === "scan" && (
              <label className="wide">
                Ports
                <input value={ports} onChange={(event) => setPorts(event.target.value)} />
              </label>
            )}
            {selected === "netdiscover" && (
              <label>
                Count
                <input value={count} onChange={(event) => setCount(event.target.value)} />
              </label>
            )}
            {(selected === "tshark" || (selected === "netdiscover" && action === "passive")) && (
              <label>
                Interface
                {interfaces.length > 0 ? (
                  <select value={iface} onChange={(event) => setIface(event.target.value)}>
                    {interfaces.map((item) => (
                      <option key={item.name} value={item.name}>
                        {item.description || item.name}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input value={iface} onChange={(event) => setIface(event.target.value)} />
                )}
              </label>
            )}
            {selected === "tshark" && (
              <>
                <label>
                  Duration (seconds, 1–120)
                  <input value={duration} onChange={(event) => setDuration(event.target.value)} />
                </label>
                <label>
                  Packet limit
                  <input value={limit} onChange={(event) => setLimit(event.target.value)} />
                </label>
              </>
            )}
            {selected === "greenbone" && action === "start" && (
              <label>
                Task name
                <input value={scanName} onChange={(event) => setScanName(event.target.value)} />
              </label>
            )}
            {selected === "greenbone" && action !== "start" && (
              <label>
                Task id
                <input value={taskId} onChange={(event) => setTaskId(event.target.value)} />
              </label>
            )}
            {selected === "greenbone" && action === "report" && (
              <label>
                Report id (optional)
                <input value={reportId} onChange={(event) => setReportId(event.target.value)} />
              </label>
            )}
            {selected === "nessus" && (
              <label>
                Scan id
                <input value={scanId} onChange={(event) => setScanId(event.target.value)} />
              </label>
            )}
            {selected === "nvd" && (
              <>
                <label>
                  Keyword
                  <input value={keyword} onChange={(event) => setKeyword(event.target.value)} />
                </label>
                <label>
                  CPE 2.3
                  <input value={cpe} onChange={(event) => setCpe(event.target.value)} placeholder="cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*" />
                </label>
                <label className="wide">
                  CVE id
                  <input value={cveId} onChange={(event) => setCveId(event.target.value)} placeholder="CVE-2021-23017" />
                </label>
              </>
            )}
            {selected === "oscap" && (
              <>
                <label className="wide">
                  Profile id
                  <input value={profile} onChange={(event) => setProfile(event.target.value)} />
                </label>
                <label className="wide">
                  Benchmark XML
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
                    <input
                      value={benchmark}
                      onChange={(event) => setBenchmark(event.target.value)}
                      placeholder="data/benchmarks/ssg-ubuntu2404-ds.xml"
                    />
                  )}
                </label>
              </>
            )}
          </div>
          <div className="page-actions" style={{ marginTop: 12 }}>
            <button className="btn primary" type="button" disabled={busy !== null} onClick={() => void run("live")}>
              {busy === "live" ? "Starting…" : "Run live"}
            </button>
            <button className="btn" type="button" disabled={busy !== null} onClick={() => void run("demo")}>
              {busy === "demo" ? "Starting…" : "Run demo"}
            </button>
          </div>
          {current && !current.available && <pre className="hint">{current.install_hint}</pre>}
          {selected === "tshark" && (
            <p className="fine">The capture filter is built from the targets. Start a capture, then stop it from the job page. Packet injection is not available.</p>
          )}
        </section>
      </div>
    </>
  );
}
