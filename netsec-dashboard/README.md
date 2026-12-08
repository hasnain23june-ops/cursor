# Meridian

Authorized network security operations console for a lab or final-year project. An operator saves the CIDRs and hosts they are allowed to test, then runs discovery, service identification, vulnerability scanning, CVE lookup, and local CIS benchmark checks from one interface. Every run is a job with status, raw output, parsed findings, timestamps, and an audit entry.

Targets outside the saved scope are refused before a tool starts. The refusal is stored as a job and written to the audit log.

## Ethical use

Use Meridian only on networks and hosts you are authorized to assess: a course lab, a range you own, or a written permission. The console will not widen that boundary for you.

Attack frameworks are out of scope. Meridian does not integrate Yersinia or any other Layer-2 attack tool, and it has no exploit, payload, credential-attack, or disruption feature. Nmap is limited to TCP connect scans and the NSE selector `default and safe`, with the exploit, dos, intrusive, brute, fuzzer, and malware categories excluded. Packet capture cannot inject packets. Nessus and Greenbone are used as vulnerability scanners against in-scope targets only; credentialed or brute-force options are not exposed.

## Architecture

```text
Browser (React + Vite)
        |
        v
FastAPI  -- session cookie --> SQLite
   |
   +-- scope check (before any network tool)
   +-- adapters
         nmap | netdiscover | tshark | Greenbone GMP
         Nessus API | NVD API 2.0 | OpenSCAP
```

- The API and the built UI are one process. SQLite lives in `data/netsec.db`.
- Adapters share one interface: report whether the binary or API is available, and run either live or demo.
- Live mode runs the real tool or calls the real API. If the binary or credentials are missing, the job fails with an install or configuration note. It does not silently pretend the scan happened.
- Demo mode returns realistic sample output, marked `demo` on the job, and does not send traffic or contact a scanner.
- A fresh database is seeded with scope, jobs, findings, CVE records, a compliance run, and audit history so a reviewer can click through with no scanners installed.

## Project layout

```text
backend/app/            FastAPI app, models, scope gate, adapters
backend/tests/          Scope enforcement and nmap XML parser tests
frontend/               Vite + React + TypeScript console
data/benchmarks/        Optional OpenSCAP XML dropped in by the operator
docker-compose.yml      Runs the console. Scanner binaries are optional.
```

## Run with Docker

Docker runs the console. It does not install nmap, tshark, Greenbone, or OpenSCAP. Use demo mode inside the container, or run the API on a Kali host when you want live tools.

```bash
cp .env.example .env
docker compose up --build
```

Open http://localhost:8080 and sign in with the username and password from `.env`. The example file uses `admin` / `lab-console-demo`. Change that password before any real lab use.

## Run locally

Python 3.12 or Kali's Python 3.14, plus Node 22, is enough for the console. Scanner tools are detected on `PATH` when you choose **Run live**.

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements-dev.txt
cd frontend && npm install && npm run build && cd ..
make serve
```

The UI is served at http://127.0.0.1:8080.

For frontend development, run the API and Vite separately. Vite proxies `/api` to port 8000.

```bash
make dev-api
cd frontend && npm run dev
```

## Tests

```bash
make test
```

The suite checks that an out-of-scope target is rejected and stored as a refused job, and that the nmap XML parser reads hosts, services, and a safe-script result. It also checks that the nmap command cannot be pointed at an exploit script category.

## What is real, and what is demo

| Tool | Live | Demo |
| --- | --- | --- |
| Nmap | `nmap` on `PATH`. TCP connect (`-sT`), version detection, scripts limited to default and safe, excluding exploit and intrusive categories. | Sample XML parsed by the same parser. |
| netdiscover | `netdiscover` on `PATH`. Active mode takes one in-scope CIDR. Passive results outside scope are discarded and not stored. | Sample ARP table limited to the requested scope. |
| tshark | `tshark` on `PATH`. Start and stop a capture. The BPF filter is built from in-scope addresses. No injection flag exists. | Sample packets and protocol totals. Stop still works. |
| Greenbone | GMP over TLS when `GVM_HOST`, `GVM_USERNAME`, and `GVM_PASSWORD` are set and the port accepts a connection. | Sample task and findings. No connection. |
| Nessus | REST API using `NESSUS_URL`, `NESSUS_ACCESS_KEY`, and `NESSUS_SECRET_KEY`. The scan's own targets are read and must all sit inside scope before launch or import. | Sample report. Keys are never sent. |
| NVD | `GET https://services.nvd.nist.gov/rest/json/cves/2.0`. Optional `NVD_API_KEY`. | Three offline CVE records, labeled sample. |
| OpenSCAP | `oscap xccdf eval` on a benchmark XML inside an allowed directory. | Sample CIS pass/fail list. |

Seeded jobs are demo history. They are labeled in the raw output and in the audit log. They are not evidence that a scanner ran on this machine.

## How each tool is wired

**Nmap.** Discovery is `nmap -sn`. A port scan is `nmap -sT -sV --script "default and safe and not exploit and not dos and not intrusive and not brute and not fuzzer and not malware"`. Arguments are a list, not a shell string. Ports are validated. User-supplied script names are ignored. XML is parsed for hosts, open ports, service banners, and script output.

**netdiscover.** Active: `netdiscover -P -r <cidr>`. Passive: `netdiscover -p -P`, optionally `-i <iface>`. Parsed addresses that are not in scope are dropped from stored output.

**tshark.** `tshark -i <iface> -f <generated filter> -a duration:N -c N -w <capture file under data/captures>`. A job stop sends SIGTERM to that process group. After the capture, the same binary prints a packet table and `io,phs` protocol totals.

**Greenbone.** A small GMP client connects with TLS to `GVM_HOST:GVM_PORT` (default 9390), authenticates, and sends `create_target`, `create_task`, `start_task`, `get_tasks`, and `get_reports`. TLS is verified unless `GVM_TLS_VERIFY=false`. Before a status or report is stored, the task's hosts are read back and checked against scope. python-gvm is not required. The default port list is the common IANA TCP list `33d0cd82-57c6-11e1-8ed1-406186ea4fc5`, and the default config is Full and fast `daba56c8-73ec-11df-a475-002264764cea`. Override them with `GVM_PORT_LIST_ID` and `GVM_CONFIG_ID`.

**Nessus.** Keys are read from the environment and sent only as the `X-ApiKeys` header to the configured scanner origin. The console lists no credentialed-check form. Launch, status, and report all refuse the call when the scan document does not contain targets that sit inside scope.

**NVD.** Keyword, CPE 2.3, or CVE id. One of the three. Results are cached in SQLite. A demo record never overwrites a record previously fetched from NVD.

**OpenSCAP.** `oscap xccdf eval --profile <id> --results <file under data/captures> <benchmark>`. The benchmark path must be an XML file inside `data/benchmarks/`, `OSCAP_BENCHMARK_DIR`, or `/usr/share/xml/scap` or `/usr/share/scap`. `..` is rejected. This is a local benchmark evaluation, not a remote scan.

## What to install on Kali for live mode

The console itself is the Python app and the built UI. Install only the tools you intend to run:

```bash
sudo apt update
sudo apt install nmap netdiscover tshark openscap-utils scap-security-guide
```

Greenbone on Kali is a separate setup (`gvm-setup` or the current Greenbone packages, then `gvmd` listening on 9390). Point `GVM_HOST` at it. Lab installs often use a self-signed certificate; leave `GVM_TLS_VERIFY=true` unless you have decided to trust that scanner, in which case set it to `false` in `.env`.

`tshark` usually needs the capturing user in the `wireshark` group, or root, before a live capture can open an interface. A permission error is returned as the job error.

Nessus is not an apt package in the same sense. Install Nessus, create API keys under **Settings → My Account → API Keys**, and set:

```bash
NESSUS_URL=https://127.0.0.1:8834
NESSUS_ACCESS_KEY=...
NESSUS_SECRET_KEY=...
```

Never paste those keys into the browser or into a job form. `NESSUS_VERIFY_TLS` defaults to true.

OpenSCAP content from `scap-security-guide` is typically installed under `/usr/share/xml/scap/ssg/content/`. You can also copy a data-stream XML into `data/benchmarks/`. A profile id looks like `xccdf_org.ssgproject.content_profile_cis_level1_server`. If `oscap` or the XML is missing, the Tools page shows this same install note, and **Run demo** still returns a sample result.

NVD works without a key at a low rate limit. Request a key at https://nvd.nist.gov/developers/request-an-api-key and set `NVD_API_KEY` if you look up CVEs often.

## Scope rules

- A host entry is one IP. A CIDR entry is a network address such as `10.10.10.0/24`, not `10.10.10.5/24`.
- An IPv4 prefix shorter than `/8`, or an IPv6 prefix shorter than `/32`, is rejected so the console cannot be aimed at the public internet in one step.
- An IP or a smaller CIDR is allowed only when it falls inside a saved network, or matches a saved host exactly.
- A hostname is allowed only when that exact name is saved. If it resolves, every address must also sit in scope. If it does not resolve, the explicit listing is accepted and the job records that name.
- A job with one in-scope target and one out-of-scope target is refused entirely. Nothing is scanned.
- The check runs again when a queued job starts, so deleting scope after you click Run still stops the tool.

## Auth

One admin account, `ADMIN_USERNAME` and `ADMIN_PASSWORD`. The password is at least 8 characters and is not given a default in code. Sessions are random tokens in SQLite, stored in an HttpOnly, SameSite=Lax cookie. Set `COOKIE_SECURE=true` when you terminate TLS in front of the console. State-changing requests from another site are rejected.

There is no self-signup and no second role. This is a single-operator lab console.
