# Network Traffic / Flow Analyzer — Design Document

| Field | Value |
|-------|--------|
| **Title** | Network Traffic / Flow Analyzer (v0.1) |
| **Author / Owner** | oscars |
| **Reviewers** | TBD |
| **Date** | 2026-07-26 |
| **Revised** | 2026-07-26 (review pass: port_scan severity, RFC5737 iputil, scan two-pointer, dual-write, coalesce totals, global filters) |
| **Status** | Draft (implementation-ready after this revision) |
| **Related** | Patterns informed by `/Users/oscars/Sandbox/security-log-analyzer` (primary: detectors, findings, pandas + Parquet + SQLite meta) and `/Users/oscars/Sandbox/cve-trend-analyzer` (latest design-doc style); `/Users/oscars/Sandbox/data-cleaner` workflow shape only (**Polars** — patterns only, **no code coupling**) |
| **Target path** | `/Users/oscars/Sandbox/network-flow-analyzer/` |
| **Package name** | `net_flow_analyzer` |
| **Project name** | `network-flow-analyzer` |
| **CLI entry** | `net-flow-analyzer` |
| **Streamlit port** | **8504** (host and container; coexist with data-cleaner **8501**, security-log-analyzer **8502**, cve-trend-analyzer **8503**) |

---

## Overview

Security and network operators need a **local, explainable** way to analyze network flow / traffic records — top talkers, conversations, protocol/port mix, bandwidth over time, and simple anomalies such as port scans, volume spikes, rare destinations, and long-lived connections — **without** standing up a full NDR/SIEM or performing deep packet inspection.

This document specifies a **greenfield** Python application, **Network Flow Analyzer** (package `net_flow_analyzer`), that:

1. **Ingests** batch flow exports (primary: **Zeek `conn.log`** TSV/JSON; secondary: **generic CSV** with column mapping).
2. **Normalizes** into a canonical flow model and stages as Parquet.
3. **Explores** top talkers/listeners, port/protocol mix, bandwidth over time, and conversation aggregates.
4. **Detects anomalies** with threshold rules and simple statistics (no ML) via a ParamSpec/DetectorSpec registry.
5. **Surfaces findings** in Streamlit: **Import → Explore → Anomalies → Report**.
6. **Exports** JSON/CSV plus Markdown reports; provides **CLI parity** for headless parse/detect/report.

All processing is **local-only**. Filesystem + SQLite meta; bind `127.0.0.1`; no telemetry. The stack **mirrors** `security-log-analyzer` (closest sibling: **pandas**, Parquet staging, SQLite meta, detector registry, findings dual-write) and borrows multipage/services workflow shape from the family — while remaining a **separate repository and product** with **no shared library dependency**.

---

## Background & Motivation

### Current state

- Network telemetry is commonly available as **Zeek conn.log**, NetFlow/IPFIX exports, nfdump CSV, or Suricata eve flow — but ad-hoc analysis means shell + spreadsheets or heavy platforms (Elastic SIEM, Zeek + Elasticsearch, commercial NDR).
- Sibling apps establish a proven local analyst workflow:
  - `data-cleaner`: Import → Profile → Clean → Export
  - `security-log-analyzer`: Import → Explore → Anomalies → Report (detectors + findings)
  - `cve-trend-analyzer`: Import/Sync → Explore → Trends → Watchlist → Report

### Pain points

| Pain | Impact |
|------|--------|
| Full NDR/SIEM is overkill for offline review of a single export | High ops cost for short engagements |
| Grepping Zeek logs misses scan patterns and volume spikes | False negatives |
| Black-box ML traffic models lack audit trails | Hard to explain to stakeholders |
| Cloud traffic analytics require shipping flow records off-host | Privacy / compliance friction |
| One-off pandas scripts re-invent top-talkers and scan heuristics | Fragile, non-reproducible |

### Why a new app (not an extension of security-log-analyzer)

- Domain is **network flows**, not host auth events — different schema, detectors, and explore views.
- Core artifacts are **flows + findings + baselines**, not SSH AuthEvents.
- Avoiding product scope creep keeps both codebases small, independently versioned, and reviewable.

---

## Goals & Non-Goals

### Goals (v0.1)

1. Upload/parse **Zeek `conn.log`** (TSV with `#fields` header **and** JSON/JSONL) into a **canonical flow model**.
2. Support **generic CSV** with explicit column mapping as a secondary path (no NetFlow binary in v0.1).
3. Ship **sample fixtures** that exercise parsers and **all** v0.1 detectors.
4. Stage canonical flows as **Parquet** after parse; pin with `parse_job_id` + `flows_sha256`.
5. **Explore**: top talkers/listeners, port/protocol mix, bandwidth over time, conversation aggregates (src↔dst).
6. Run **explainable detectors**: threshold rules + statistical volume methods (no trained ML).
7. Streamlit UI: **Import → Explore → Anomalies → Report**.
8. Export findings as **JSON, CSV**, and a **Markdown** report (HTML optional).
9. Local persistence: filesystem for artifacts; **SQLite** for job/history metadata.
10. Docker + `pyproject.toml` + hatchling + pytest; CLI parity for headless use.
11. Comfortable interactive use for roughly **≤ 500k–1M flows**; best-effort larger via CLI/column-subset loads.

### Non-goals (v0.1)

| Explicitly out of scope | Rationale |
|-------------------------|-----------|
| Live packet capture (pcap/libpcap), DPI, L7 reconstruction | Batch files only; no root/capture privileges |
| Real-time streaming / tail pipelines | Batch analysis first |
| NetFlow v5/v9 / IPFIX binary parsers | Deferred v0.2; use nfdump→CSV or Zeek offline |
| Suricata eve as first-class parser | Deferred; CSV mapping may cover subset |
| GeoIP / threat intel enrichment | Offline-first; **v0.2** candidate |
| Multi-tenant SaaS / auth / RBAC | Local single-user tool |
| ML models / unsupervised clustering | Explainability mandate |
| Full NDR platform (session PCAP pivot, MITRE ATT&CK map) | Explicit product boundary |
| Alerting webhooks / Slack / PagerDuty | Export + manual review first |
| Cross-detector finding collapse | Same as sec-log: keep all findings; group by entity in Report |
| Multi-file merge into one source | Single file per source_id in v0.1; multi-file v0.2 |
| DuckDB / Polars engines | Deferred (see Alternatives) |
| IPv6-specific detectors / IPv6 sample fixtures | Best-effort parse + private class only (K24); fixtures IPv4 |

---

## Key Decisions

| # | Decision | Rationale |
|---|----------|-----------|
| K1 | **Project path** `network-flow-analyzer/`, package **`net_flow_analyzer`**, CLI **`net-flow-analyzer`** | Mirrors `security-log-analyzer` / `sec_log_analyzer` abbreviation for multi-word domain products; short imports; hyphen product, underscore package |
| K2 | **Greenfield app**; borrow patterns from siblings, **no shared library** | Independent versioning; flow domain must not drag log/CVE deps |
| K3 | **pandas** as primary tabular engine | Product family intent for security tools; Streamlit displays stay simple; comfort ≤ ~1M flows |
| K4 | **Canonical flows staged as Parquet** under `data/flows/{source_id}/flows.parquet` | Immutable raw + fast reload; mirrors `events.parquet` / `cves.parquet` |
| K5 | **Primary ingest format: Zeek `conn.log`** (TSV `#fields` + JSON/JSONL); **secondary: generic CSV** with column mapping | Zeek is offline-friendly, text-based (no root/pcap), has rich explainable fields (`conn_state`, orig/resp bytes, duration); CSV covers nfdump/text exports without binary NetFlow parsers |
| K6 | **Detector registry** with full `ParamSpec` + `DetectorSpec` (sec-log shape) | UI forms metadata-driven; unit tests target pure functions |
| K7 | **Rules + statistics only**; volume baseline uses **leave-one-out mean/std** (default) or **median/MAD** | Explainable findings; avoids spike-contaminated circular baselines (same contract as sec-log `rate_spike_zscore`) |
| K8 | **Filesystem primary; SQLite for sources / parse_jobs / analyses** | Large flow tables on disk as Parquet; meta queries stay simple |
| K9 | **Analysis-scoped workflow** with **parse_job_id + flows_sha256** pin | Lineage for reports; re-parse marks prior analyses `stale` |
| K10 | **Localhost-first Streamlit on port 8504**, no auth in v0.1 | Coexist with 8501–8503; flows may contain sensitive IPs/hostnames |
| K11 | **UTC-normalized timestamps**; explore/anomaly windows in UTC | Cross-sensor comparison; no business-hours TZ complexity required for flow rules in v0.1 |
| K12 | **Strict parse + quarantine** unparsed lines to `unparsed.jsonl` | Never silently drop; parse quality visible on Import |
| K13 | **Default detectors enabled with conservative thresholds**; all params UI-overridable | Usable out of box; tunable without code changes |
| K14 | **Findings Parquet = scalars + `*_json`**; dual-write order locked: (1) `analysis_config.json` (2) `findings.parquet`+fsync (3) `findings.json` (4) `summary.json` (5) SQLite **always** (`ok`\|`warn`\|`error`). Reader prefers Parquet; JSON fallback if parquet missing | Matches `sec_log_analyzer.services.detect_service`; config pins lineage before findings materialize |
| K15 | **Uploads path locked:** `data/_uploads/` | Matches data-cleaner / security-log-analyzer / cve-trend Import pattern |
| K16 | **Env prefix `NET_FLOW_*`** for paths/limits/host/port | Clear isolation from sibling env vars |
| K17 | **Direction labeling** via `iputil.is_private_ip`: `is_private_src` / `is_private_dst`; `direction` ∈ {`internal`, `outbound`, `inbound`, `external`, `unknown`}. **K17 always wins** over Zeek `local_orig`/`local_resp` (hints only, never override) | Enables fan-out / internal-to-external heuristics without GeoIP |
| K18 | **Bytes/packets model:** store `bytes_orig`, `bytes_resp`, `bytes_total`; **`bytes_total = coalesce(bytes_orig,0) + coalesce(bytes_resp,0)`** after unset→null (same for pkts). Prefer `orig_bytes`/`resp_bytes`, fall back **per side** to `orig_ip_bytes`/`resp_ip_bytes` | Preserves Zeek bidirectionality; avoids `<NA>` totals breaking volume_spike / top talkers |
| K19 | **v0.1 detectors (5):** `port_scan`, `host_scan`, `volume_spike`, `rare_destination`, `long_lived` | Coherent scan + volume + rarity + duration set; no ML; all explainable |
| K20 | **Single file per source** in v0.1 | Matches sec-log; multi-file merge deferred |
| K21 | **First-visit CTA:** primary **Load sample fixture**; secondary upload | Offline-first demos and CI |
| K22 | **`is_private_ip` contract matches sec-log:** explicit IPv4 nets only (RFC1918, loopback, link-local, `0.0.0.0/8`); IPv6 ULA/loopback/link-local/unspecified; **RFC5737 TEST-NET never private** (do **not** use `ipaddress.is_private` for IPv4 — Python 3.13+ treats TEST-NET as private). Bracket-strip `[addr]`. Malformed → not private | Fixes sample demos (`203.0.113.0/24`) and `exclude_private_*` filters |
| K23 | **Global analysis filters applied once** in `detect_service.run_analysis` after `load_flows(DETECT_COLUMNS)`, before any detector; detectors do **not** re-apply `exclude_private_*` / `only_outbound` | Same pattern as sec-log `exclude_private_ips` / `only_failures`; single behavior for all five detectors |
| K24 | **IPv6:** parse + private classification best-effort (no throw); fixtures remain **IPv4-only**; no IPv6-specific detectors in v0.1 | Sibling iputil already classifies ULA/loopback/link-local |
| K25 | **Parse materialization:** v0.1 may hold full `list[FlowRecord]` / DataFrame up to comfort tier (≤500k); chunked parquet write is an **allowed optimization**, not a schema requirement. Best-effort above comfort via CLI | Honest memory budget; avoid inventing a streaming API mid-v0.1 |

---

## Proposed Design

### High-level architecture

```mermaid
flowchart TB
  subgraph UI["Streamlit UI (thin) :8504"]
    Home[Home]
    Import[Import]
    Explore[Explore]
    Anomalies[Anomalies]
    Report[Report]
  end

  subgraph Services["Application services"]
    IS[ingest_service]
    PS[parse_service]
    ES[explore_service]
    DS[detect_service]
    RS[report_service]
  end

  subgraph Core["Core package"]
    Parsers[parsers/zeek_conn, csv_mapped]
    Normalize[normalize / iputil / timeutil]
    Detectors[detectors registry]
    Stats[stats windows / baselines]
    Models[canonical models + DTOs]
  end

  subgraph Storage["Local storage"]
    Raw["data/raw/{source_id}/"]
    Flows["data/flows/{source_id}/flows.parquet"]
    Baselines["data/baselines/{source_id}/"]
    Findings["data/findings/{analysis_id}/"]
    Meta["meta/app.db"]
  end

  UI --> Services
  Services --> Core
  IS --> Raw
  PS --> Flows
  PS --> Meta
  DS --> Baselines
  DS --> Findings
  DS --> Meta
  RS --> Findings
  ES --> Flows
```

### Data flow (end-to-end)

```mermaid
sequenceDiagram
  participant U as User
  participant UI as Streamlit / CLI
  participant Ing as ingest_service
  participant Par as parse_service
  participant Exp as explore_service
  participant Det as detect_service
  participant FS as Filesystem / SQLite
  participant Rpt as report_service

  U->>UI: Upload conn.log or load sample
  UI->>Ing: store_upload(file)
  Ing->>FS: raw/{source_id}/{ingest_id}/original.* + source.json
  Ing-->>UI: SourceInfo
  UI->>Par: parse_source(source_id, parser=zeek_conn_auto)
  Par->>FS: read raw
  Par->>Par: map rows → FlowRecord
  Par->>FS: flows.parquet + unparsed.jsonl + parse_report.json
  Par->>FS: INSERT parse_jobs; update sources
  Par-->>UI: ParseReport

  U->>UI: Explore filters / top talkers
  UI->>Exp: load_flows + aggregate
  Exp->>FS: column-subset Parquet
  Exp-->>UI: charts + tables

  U->>UI: Run detection (params)
  UI->>Det: run_analysis(source_id, config)
  Det->>FS: load flows.parquet (DETECT_COLUMNS)
  Det->>Det: baselines + detectors
  Det->>FS: analysis_config.json then findings.parquet then findings.json then summary.json
  Det->>FS: INSERT analyses always (status ok|warn|error; pin parse_job_id, flows_sha256)
  Det-->>UI: AnalysisSummary

  U->>UI: Export report
  UI->>Rpt: render_report(analysis_id)
  Rpt->>FS: report.md + findings.csv/json
```

### Package layout

```text
/Users/oscars/Sandbox/network-flow-analyzer/
  README.md
  pyproject.toml
  Dockerfile
  docker-compose.yml
  run.sh
  .gitignore
  .env.example
  app/
    Home.py
    ui_common.py
    pages/
      1_Import.py
      2_Explore.py
      3_Anomalies.py
      4_Report.py
  src/
    net_flow_analyzer/
      __init__.py              # __version__
      __main__.py              # python -m net_flow_analyzer
      config.py                # paths, env, size limits
      cli.py                   # parse / detect / analyze / report / ui
      core/
        models.py              # enums, FlowRecord, Finding, DTOs, AnalysisConfig
        ids.py                 # source / ingest / analysis / finding / flow IDs
        codecs.py              # flows + findings frame codecs (*_json)
      parsers/
        __init__.py            # registry + auto-detect
        base.py                # Parser protocol
        zeek_conn.py           # Zeek conn.log TSV + JSON/JSONL
        csv_mapped.py          # generic CSV + column map
      normalize/
        __init__.py
        flows.py               # intermediate → FlowRecord
        timeutil.py            # epoch / ISO → UTC
        iputil.py              # private IP, direction label
      stats/
        windows.py             # time bucketing contract
        baselines.py           # leave-one-out, MAD, IQR
        scores.py
      detectors/
        __init__.py
        registry.py            # ParamSpec, DetectorSpec, AnalysisContext
        _common.py             # shared finding builders, entity helpers
        port_scan.py
        host_scan.py
        volume_spike.py
        rare_destination.py
        long_lived.py
      services/
        ingest_service.py
        parse_service.py
        explore_service.py
        detect_service.py
        report_service.py
      meta/
        db.py                  # SQLite: sources, parse_jobs, analyses
      export/
        findings_export.py
        report_render.py       # Markdown required; HTML optional + escape
  data/
    samples/
      zeek_conn_portscan.log
      zeek_conn_hostscan.log
      zeek_conn_volume_spike.log
      zeek_conn_rare_dst.log
      zeek_conn_long_lived.log
      zeek_conn_mixed.json
      zeek_conn_unparsed_noise.log
      csv_flows_sample.csv
      README.md
    raw/
    flows/
    baselines/
    findings/
    _uploads/
  meta/
    app.db                     # runtime only (gitignored)
  tests/
    test_config.py
    test_ids.py
    test_models.py
    test_codecs.py
    test_parsers_zeek.py
    test_parsers_csv.py
    test_normalize.py
    test_iputil.py
    test_timeutil.py
    test_stats.py
    test_detectors_port_scan.py
    test_detectors_host_scan.py
    test_detectors_volume_spike.py
    test_detectors_rare_destination.py
    test_detectors_long_lived.py
    test_explore_service.py
    test_detect_service.py
    test_report_render.py
    test_meta_db.py
    test_cli.py
    test_services_pipeline.py
    fixtures/
      zeek_tsv_minimal.log
      zeek_json_minimal.json
      zeek_jsonl_lines.jsonl
      csv_header_map.csv
  docs/
    design.md                  # this document (copied into repo at implement time)
  scripts/
    gen_sample_flows.py        # fixed-seed synthetic Zeek/CSV samples
```

### Runtime data layout

```text
data/
  _uploads/                              # temp uploads only (K15)
  samples/                               # committed fixtures
    zeek_conn_*.log / *.json
    csv_flows_sample.csv
    README.md
  raw/{source_id}/{ingest_id}/
    original.log                         # immutable copy (extension preserved)
    source.json                          # SourceInfo snapshot
  flows/{source_id}/
    flows.parquet                        # canonical FlowRecord rows (latest parse)
    unparsed.jsonl
    parse_report.json                    # latest ParseReport
    flows_meta.json                      # parse_job_id, flows_sha256, n_flows, created_at
  baselines/{source_id}/
    baseline_{analysis_id}.json
  findings/{analysis_id}/
    analysis_config.json                 # includes parse_job_id, flows_sha256
    findings.parquet                     # scalar + *_json columns
    findings.json                        # nested list[Finding]
    summary.json                         # AnalysisSummary
    report.md
    report.html                          # optional
meta/
  app.db
```

### Domain objects (lifecycle)

```mermaid
stateDiagram-v2
  [*] --> Uploaded: ingest
  Uploaded --> Parsed: parse OK
  Uploaded --> ParseFailed: zero flows
  Parsed --> Explored: aggregates in session
  Parsed --> Analyzed: detect run
  Analyzed --> Reported: export
  Parsed --> Analyzed: re-run with new params
  Analyzed --> Stale: re-parse same source_id
```

| Object | Identity | Stored as |
|--------|----------|-----------|
| **Source** | `source_id` | raw files + `source.json` + SQLite row |
| **Parse job** | `parse_job_id` | SQLite history + latest files under `flows/{source_id}/` |
| **Parse artifact** | latest per `source_id` | overwrite `flows.parquet` with warning; history in `parse_jobs` |
| **Analysis** | `analysis_id` | findings dir + SQLite row; pins `parse_job_id` + `flows_sha256` |
| **Finding** | `finding_id` (8 hex) | rows in findings parquet/json |
| **Flow** | `flow_id` = `{source_id}:{line_no}` | row in `flows.parquet` |

#### Re-parse / lineage rules (locked)

1. Re-parse **overwrites** `flows/{source_id}/flows.parquet`, `unparsed.jsonl`, `parse_report.json`, `flows_meta.json`.
2. A new **`parse_jobs`** row is always inserted (history preserved).
3. `flows_sha256` = SHA-256 of the flows parquet file bytes after flush.
4. **`parse_service`** (not detect) calls `mark_analyses_stale(source_id, current_flows_sha256=...)` after a successful flows write. SQL uses NULL-safe condition (see Data Model). UI shows: “Flows re-parsed; findings may not match current flows.”
5. Findings directories are **not** deleted on re-parse (audit trail). Detect runs create **new** analysis_ids; they never “mark prior not applicable” themselves beyond reading current pin.
6. Drill-down: `load_flows_by_ids(source_id, flow_ids)` for Report/Anomalies; missing ids omitted with UI note “flow no longer in current parse.”

ID helpers (mirror `sec_log_analyzer.core.ids`):

```python
# src/net_flow_analyzer/core/ids.py
def make_source_id(original_name: str) -> str:
    return f"{slugify_filename(original_name)}_{short_id()}"

def make_ingest_id() -> str:
    return f"ingest_{utc_stamp()}_{short_id()}"

def make_parse_job_id() -> str:
    return f"parse_{utc_stamp()}_{short_id()}"

def make_analysis_id() -> str:
    return f"analysis_{utc_stamp()}_{short_id()}"

def make_finding_id() -> str:
    return short_id()  # 8 hex chars; unique within analysis

def make_flow_id(source_id: str, line_no: int) -> str:
    return f"{source_id}:{line_no}"  # v0.1 only; line_no always required
```

---

## Service DTOs (required schemas)

These types live in `core/models.py` alongside `FlowRecord` / `Finding`.

### `SourceInfo`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `source_id` | `str` | yes | Stable source identity |
| `ingest_id` | `str` | yes | This upload batch |
| `original_name` | `str` | yes | User-facing filename |
| `format` | `str` | yes | `zeek_conn_tsv` \| `zeek_conn_json` \| `csv` |
| `raw_path` | `str` | yes | Path to immutable original |
| `n_bytes` | `int` | yes | File size in bytes |
| `created_at` | `str` ISO-8601 UTC | yes | Ingest time |
| `column_map` | `dict \| null` | no | CSV mapping (src_ip → column name, …) |
| `tz_name` | `str` | no | Default `"UTC"` — for naive timestamps only |

Persisted as `data/raw/{source_id}/{ingest_id}/source.json` and partially in SQLite `sources`.

### `ParseReport`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `source_id` | `str` | yes | |
| `parse_job_id` | `str` | yes | Matches SQLite / `flows_meta.json` |
| `parser_id` | `str` | yes | e.g. `zeek_conn_tsv_v1`, `zeek_conn_json_v1`, `csv_mapped_v1` |
| `n_lines` | `int` | yes | Non-empty data lines considered |
| `n_flows` | `int` | yes | Successfully parsed |
| `n_unparsed` | `int` | yes | |
| `unparsed_rate` | `float` | yes | `n_unparsed / max(n_lines, 1)` |
| `duration_ms` | `int` | yes | Wall time |
| `flows_path` | `str` | yes | Path to `flows.parquet` |
| `unparsed_path` | `str` | yes | Path to `unparsed.jsonl` |
| `flows_sha256` | `str` | yes | Content pin for analyses |
| `warnings` | `list[str]` | yes | e.g. high unparsed rate, missing optional fields |
| `unparsed_samples` | `list[dict]` | yes | Up to 20 items: `{line_no, raw, reason}` |
| `created_at` | `str` ISO-8601 UTC | yes | |

### `AnalysisSummary`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `analysis_id` | `str` | yes | |
| `source_id` | `str` | yes | |
| `parse_job_id` | `str` | yes | Flows lineage |
| `flows_sha256` | `str` | yes | Must match current flows for non-stale |
| `status` | `str` | yes | `ok` \| `warn` \| `error` \| `stale` |
| `n_findings` | `int` | yes | |
| `by_detector` | `dict[str, int]` | yes | counts keyed by `detector_id` |
| `by_severity` | `dict[str, int]` | yes | counts keyed by severity |
| `duration_ms` | `int` | yes | |
| `warnings` | `list[str]` | yes | e.g. `"volume_spike skipped: n_buckets < 8"` |
| `findings_path` | `str` | yes | Directory or parquet path |
| `config_path` | `str` | yes | `analysis_config.json` |
| `analyzer_version` | `str` | yes | package version |
| `created_at` | `str` ISO-8601 UTC | yes | |

### `AnalysisConfig`

```python
@dataclass
class AnalysisConfig:
    source_id: str
    detector_ids: list[str]          # default: all with default_enabled
    params: dict[str, dict]          # detector_id → param overrides
    min_flows_for_stats: int = 50    # used when detector lacks requires_min_flows
    exclude_private_src: bool = False
    exclude_private_dst: bool = False
    only_outbound: bool = False      # keep direction in {outbound, external}
    # no geoip / allowlist UI in v0.1
```

`AnalysisContext` (detectors) mirrors config globals + `source_id` / `analysis_id`. Detectors receive the **already-filtered** frame; they must not re-apply global filters (K23).

#### Global filter application (locked — K23)

Applied **once** in `detect_service.run_analysis` after `load_flows(source_id, columns=DETECT_COLUMNS)`, **before** the detector loop:

```text
df = load_flows(source_id, columns=DETECT_COLUMNS)
# precedence (all optional; each is AND when enabled):
1. if exclude_private_src:  drop rows where is_private_src == True
2. if exclude_private_dst:  drop rows where is_private_dst == True
3. if only_outbound:        keep rows where direction in {"outbound", "external"}
# then for each detector:
#   if spec.requires_min_flows is not None and len(df) < requires_min_flows → skip + warning
#   elif detector is statistical (volume_spike, rare_destination) and
#        len(df) < config.min_flows_for_stats and requires_min_flows is None → skip + warning
#   else apply(df, params, ctx)
```

| Filter | Column | Keep when |
|--------|--------|-----------|
| `exclude_private_src` | `is_private_src` | `False` (fillna False) |
| `exclude_private_dst` | `is_private_dst` | `False` |
| `only_outbound` | `direction` | `∈ {outbound, external}` |

`min_flows_for_stats` is a **service-level floor** for statistical detectors that do not set a higher `requires_min_flows` on the `DetectorSpec` (e.g. `rare_destination` uses `requires_min_flows=100` and that wins).

---

## Canonical Flow Schema

All parsers emit the same logical row. Stored in Parquet with pandas-friendly dtypes.

### `FlowRecord` fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `flow_id` | `str` | yes | **Always** `{source_id}:{line_no}` (v0.1) |
| `timestamp` | `datetime64[ns, UTC]` | yes | Flow start time (UTC) |
| `timestamp_end` | `datetime64[ns, UTC]` | no | Start + duration when computable; NaT if unknown |
| `src_ip` | `str` | yes | Originator / source IP; `""` if missing (rare) |
| `dst_ip` | `str` | yes | Responder / destination IP |
| `src_port` | `Int64` | no | Source port; nullable for non-TCP/UDP |
| `dst_port` | `Int64` | no | Destination port |
| `proto` | `str` | yes | Lowercase: `tcp`, `udp`, `icmp`, `icmpv6`, `unknown`, … |
| `service` | `str` | no | Zeek service if present (`dns`, `http`, …) else `""` |
| `duration` | `float64` | no | Seconds; NaN if missing |
| `bytes_orig` | `Int64` | no | Originator → responder bytes; null if unset |
| `bytes_resp` | `Int64` | no | Responder → originator bytes; null if unset |
| `bytes_total` | `Int64` | yes | **`coalesce(bytes_orig, 0) + coalesce(bytes_resp, 0)`** (K18); always non-null integer ≥ 0 |
| `pkts_orig` | `Int64` | no | Originator packets; null if unset |
| `pkts_resp` | `Int64` | no | Responder packets; null if unset |
| `pkts_total` | `Int64` | yes | **`coalesce(pkts_orig, 0) + coalesce(pkts_resp, 0)`** (K18); always non-null integer ≥ 0 |
| `conn_state` | `str` | no | Zeek conn_state (`SF`, `S0`, `REJ`, …) or CSV flags; `""` if N/A |
| `history` | `str` | no | Zeek history string if present |
| `direction` | `str` | yes | `internal` \| `outbound` \| `inbound` \| `external` \| `unknown` (K17) |
| `is_private_src` | `bool` | yes | RFC1918 / loopback / link-local / ULA |
| `is_private_dst` | `bool` | yes | Same for destination |
| `zeek_uid` | `str` | no | Zeek `uid` when present (not primary key) |
| `line_no` | `Int64` | yes | 1-based data line (after header comments) |
| `parser_id` | `str` | yes | e.g. `zeek_conn_tsv_v1` |
| `tags_json` | `str` | yes | JSON array string; logical `tags: list[str]` |
| `raw` | `str` | no | Original line; **omit from detect/explore summary loads** |

#### Flows Parquet physical schema (locked — `FLOW_PARQUET_COLUMNS`)

Column order and pandas dtypes for `flows.parquet` (analogous to sec-log event columns):

| Column | Parquet / pandas type |
|--------|------------------------|
| `flow_id` | string |
| `timestamp` | timestamp[ns, UTC] |
| `timestamp_end` | timestamp[ns, UTC] (nullable) |
| `src_ip` | string |
| `dst_ip` | string |
| `src_port` | Int64 (nullable) |
| `dst_port` | Int64 (nullable) |
| `proto` | string |
| `service` | string |
| `duration` | float64 (nullable / NaN) |
| `bytes_orig` | Int64 (nullable) |
| `bytes_resp` | Int64 (nullable) |
| `bytes_total` | int64 (non-null; coalesce sum) |
| `pkts_orig` | Int64 (nullable) |
| `pkts_resp` | Int64 (nullable) |
| `pkts_total` | int64 (non-null; coalesce sum) |
| `conn_state` | string |
| `history` | string |
| `direction` | string |
| `is_private_src` | bool |
| `is_private_dst` | bool |
| `zeek_uid` | string |
| `line_no` | int64 |
| `parser_id` | string |
| `tags_json` | string (UTF-8 JSON array) |
| `raw` | string (optional; omit from DETECT_COLUMNS) |

| Logical | Physical |
|---------|----------|
| `tags: list[str]` | `tags_json` UTF-8 JSON array string |
| Nested evidence on findings | `metrics_json`, `evidence_json`, `flow_ids_json` |

```python
# core/codecs.py
def flows_to_frame(records: list[FlowRecord]) -> pd.DataFrame: ...
def frame_to_flows(df: pd.DataFrame) -> list[FlowRecord]: ...
def findings_to_frame(findings: list[Finding]) -> pd.DataFrame: ...
def frame_to_findings(df: pd.DataFrame) -> list[Finding]: ...
```

#### Bytes / packets total (locked — K18)

```python
def coalesce_total(a: int | None, b: int | None) -> int:
    """Always return int ≥ 0. Never leave total as pandas <NA>."""
    return (0 if a is None else int(a)) + (0 if b is None else int(b))

# After mapping Zeek unset "-" → None:
bytes_total = coalesce_total(bytes_orig, bytes_resp)
pkts_total  = coalesce_total(pkts_orig, pkts_resp)
```

| Case | Result |
|------|--------|
| both null | `0` |
| only `resp_bytes=100` | `bytes_total=100` |
| `orig=10`, `resp=20` | `30` |
| Prefer field | per side: `orig_bytes` else `orig_ip_bytes`; `resp_bytes` else `resp_ip_bytes` |

**Unit test (required):** only `resp_bytes=100` (orig unset) → `bytes_total == 100`.

### Direction derivation (locked — K17 / K22)

```text
src_priv = is_private_ip(src_ip)   # see contract below
dst_priv = is_private_ip(dst_ip)
if not src_ip or not dst_ip or malformed either:
    direction = "unknown"
elif src_priv and dst_priv:   direction = "internal"
elif src_priv and not dst_priv: direction = "outbound"
elif not src_priv and dst_priv: direction = "inbound"
else: direction = "external"  # both public (incl. RFC5737 TEST-NET)
```

#### `is_private_ip` contract (locked — K22; match sec-log `normalize/iputil.py`)

**Do not** call `ipaddress.IPv4Address.is_private` for classification — on Python 3.13+ it treats RFC5737 documentation nets as private and breaks fixtures.

```python
# normalize/iputil.py — normative contract
_V4_PRIVATE_NETS = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
)
# IPv4: True only if addr in _V4_PRIVATE_NETS
# IPv6: is_private (ULA) OR is_loopback OR is_link_local OR is_unspecified
# RFC5737 NEVER private: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
# Bracket-strip: "[203.0.113.50]" → "203.0.113.50"
# Empty / ValueError → False (not private); direction uses unknown if empty/malformed
```

| Input | `is_private_ip` | Notes |
|-------|-----------------|-------|
| `10.0.0.15` | True | RFC1918 |
| `203.0.113.50` | **False** | RFC5737 TEST-NET-3 |
| `198.51.100.1` | **False** | RFC5737 TEST-NET-2 |
| `192.0.2.1` | **False** | RFC5737 TEST-NET-1 |
| `127.0.0.1` | True | loopback |
| `::1` | True | IPv6 loopback |
| `fe80::1` | True | link-local |
| `fc00::1` | True | ULA |
| `""` / `not-an-ip` | False | not private; direction unknown if used as endpoint |

**Zeek `local_orig` / `local_resp`:** may be stored only as diagnostic tags if needed; **never** override K17 direction. Corporate public IP space marked `local_*` by Zeek still uses RFC1918-style `is_private_ip` only (K17 wins).

No GeoIP.

### Enums

```python
class Direction(str, Enum):
    INTERNAL = "internal"
    OUTBOUND = "outbound"
    INBOUND = "inbound"
    EXTERNAL = "external"
    UNKNOWN = "unknown"

class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class EntityType(str, Enum):
    IP = "ip"
    SRC_IP = "src_ip"
    DST_IP = "dst_ip"
    CONVERSATION = "conversation"  # "src_ip↔dst_ip"
    PORT = "port"
    GLOBAL = "global"

class AnalysisStatus(str, Enum):
    OK = "ok"
    WARN = "warn"
    ERROR = "error"
    STALE = "stale"
```

### Example normalized row (logical JSON)

```json
{
  "flow_id": "conn_log_a1b2c3d4:42",
  "timestamp": "2026-03-12T03:14:08.123000+00:00",
  "timestamp_end": "2026-03-12T03:14:10.500000+00:00",
  "src_ip": "10.0.0.15",
  "dst_ip": "203.0.113.50",
  "src_port": 51234,
  "dst_port": 443,
  "proto": "tcp",
  "service": "ssl",
  "duration": 2.377,
  "bytes_orig": 1200,
  "bytes_resp": 48000,
  "bytes_total": 49200,
  "pkts_orig": 12,
  "pkts_resp": 30,
  "pkts_total": 42,
  "conn_state": "SF",
  "history": "ShADadfF",
  "direction": "outbound",
  "is_private_src": true,
  "is_private_dst": false,
  "zeek_uid": "CHhAvVGS1DHFjwGM9",
  "line_no": 42,
  "parser_id": "zeek_conn_tsv_v1",
  "tags": [],
  "raw": "1710213248.123456\tCHhAvVGS1DHFjwGM9\t10.0.0.15\t51234\t203.0.113.50\t443\ttcp\tssl\t2.377\t..."
}
```

---

## Finding Schema

### `Finding` fields (logical)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `finding_id` | `str` | yes | Short unique id within analysis |
| `analysis_id` | `str` | yes | Parent analysis |
| `source_id` | `str` | yes | Flows source |
| `detector_id` | `str` | yes | e.g. `port_scan` |
| `title` | `str` | yes | Human one-liner |
| `description` | `str` | yes | Longer explanation |
| `severity` | `str` | yes | `low` \| `medium` \| `high` \| `critical` |
| `confidence` | `float` | yes | 0.0–1.0 heuristic |
| `t_start` | `datetime` UTC | yes | Window / span start |
| `t_end` | `datetime` UTC | yes | Window / span end |
| `entity_type` | `str` | yes | See `EntityType` |
| `entity_id` | `str` | yes | e.g. src IP or conversation key |
| `metrics` | `dict` | yes | Numeric evidence |
| `evidence` | `dict` | yes | Explainability payload (rule text, thresholds, samples) |
| `flow_ids` | `list[str]` | yes | Related flows (cap **100** stored; full count in `flow_count`) |
| `flow_count` | `int` | yes | Total related flows |
| `tags` | `list[str]` | no | e.g. `["scan","threshold"]` |
| `created_at` | `datetime` UTC | yes | Detection time |

### Findings Parquet physical schema (locked — K14)

| Column | Parquet / pandas type |
|--------|------------------------|
| `finding_id` | string |
| `analysis_id` | string |
| `source_id` | string |
| `detector_id` | string |
| `title` | string |
| `description` | string |
| `severity` | string |
| `confidence` | float64 |
| `t_start` | timestamp[ns, UTC] |
| `t_end` | timestamp[ns, UTC] |
| `entity_type` | string |
| `entity_id` | string |
| `metrics_json` | string (UTF-8 JSON object) |
| `evidence_json` | string (UTF-8 JSON object) |
| `flow_ids_json` | string (UTF-8 JSON array) |
| `flow_count` | int64 |
| `tags_json` | string (UTF-8 JSON array) |
| `created_at` | timestamp[ns, UTC] |

**Dual-write order (locked — K14; matches `sec_log_analyzer.services.detect_service`):**

```text
1. mkdir findings/{analysis_id}/
2. Write analysis_config.json  (includes analysis_id, parse_job_id, flows_sha256, full AnalysisConfig)
3. Run detectors on filtered frame
4. Write findings.parquet + best-effort fsync
5. Write findings.json (nested list[Finding])
6. Write summary.json (AnalysisSummary)
7. SQLite INSERT analyses ALWAYS with status ∈ {ok, warn, error}
```

| Failure mode | Behavior |
|--------------|----------|
| Detector exception | Catch per detector; append warning; continue others; may set `status=warn` |
| Parquet write fails | `status=error`; still write summary if possible; **SQLite row still inserted** with `error` (not silent omit) |
| Partial dir | Leave artifacts for debug; reader prefers Parquet via codec; if only JSON exists, load JSON (recovery) |

Do **not** skip the SQLite insert on error — lineage and UI history require a row. “Success” means `status in (ok, warn)` only.

### Finding merge (cross-detector policy)

**v0.1 keeps all findings; no cross-detector collapse.** The same src may produce `port_scan` + `host_scan` + `volume_spike`. Report page **groups by `entity_id`** for narrative; Anomalies table is sortable/filterable by `detector_id`.

---

## Parsers

### Strategy

1. Detect format from sample (first 50 non-empty lines) or user override.
2. Stream-parse lines (utf-8 `errors="replace"`); cap line length **64 KiB** (truncate + tag `line_truncated`).
3. Map to intermediate flat dict → `normalize.flows` → `FlowRecord`.
4. On miss → `unparsed.jsonl` with reason; never silent drop.
5. **Materialization (K25):** v0.1 may build a full in-memory frame for files up to comfort tier; optional chunked parquet write is an optimization only (same schema).

### Primary: Zeek `conn.log` (`zeek_conn_tsv_v1` / `zeek_conn_json_v1`)

#### TSV (default Zeek export)

```text
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count
1710213248.123456	CHhAvVGS1DHFjwGM9	10.0.0.15	51234	203.0.113.50	443	tcp	ssl	2.377	1200	48000	SF	T	F	0	ShADadfF	12	...	30	...
```

**Rules:**

| Rule | Detail |
|------|--------|
| Separator | Tab (or `#separator` directive); default `\t` |
| Header | Parse `#fields` for column names; if missing, use **default field order** below |
| Unset | `-` and `(empty)` → null / empty string per type |
| `ts` | Float epoch seconds (fractional) → UTC datetime |
| Required min | `ts`, `id.orig_h`, `id.resp_h`, `proto` — else unparsed `missing_required` |
| Bytes | Prefer `orig_bytes`/`resp_bytes` **per side**; fall back to `orig_ip_bytes`/`resp_ip_bytes` per side; then K18 coalesce for totals |
| Ports | Integer; unset → null |
| JSON mode | One JSON object per line **or** array of objects |
| JSON keys | Flatten nested `id: {orig_h, orig_p, resp_h, resp_p}` → dotted `id.orig_h` etc. **before** mapping (single normalize step) |
| Unknown columns | Ignore silently (not an error), including modern `ip_proto` |

#### Default `#fields` order when header absent (locked)

Used only when no `#fields` line is found (rare hand-exports). Positions 0-based:

```text
ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service, duration,
orig_bytes, resp_bytes, conn_state, local_orig, local_resp, missed_bytes, history,
orig_pkts, orig_ip_bytes, resp_pkts, resp_ip_bytes
```

If fewer columns than this list, map available prefix; missing required → unparsed.

#### Field mapping (Zeek → FlowRecord)

| Zeek field | FlowRecord |
|------------|------------|
| `ts` | `timestamp` |
| `uid` | `zeek_uid` |
| `id.orig_h` | `src_ip` |
| `id.orig_p` | `src_port` |
| `id.resp_h` | `dst_ip` |
| `id.resp_p` | `dst_port` |
| `proto` | `proto` (lowercased) |
| `service` | `service` |
| `duration` | `duration` |
| `orig_bytes` (else `orig_ip_bytes`) | `bytes_orig` |
| `resp_bytes` (else `resp_ip_bytes`) | `bytes_resp` |
| `orig_pkts` | `pkts_orig` |
| `resp_pkts` | `pkts_resp` |
| `conn_state` | `conn_state` |
| `history` | `history` |

**Ignored (not error):** `missed_bytes`, `local_orig`, `local_resp`, `orig_ip_bytes`/`resp_ip_bytes` when primary bytes present, `ip_proto`, `community_id`, `tunnel_parents`, any other unknown column.

`local_orig` / `local_resp`: **never** override K17 direction (K17 wins).

### Secondary: CSV mapped (`csv_mapped_v1`)

| Rule | Detail |
|------|--------|
| Delimiter | Auto-detect `,` / `;` / `\t` (csv.Sniffer) with `,` default |
| Header | Required |
| Mapping | User-supplied `column_map` on `SourceInfo` or **default aliases** (auto-fill) |
| Required mapped | `timestamp`, `src_ip`, `dst_ip` |
| Optional | ports, proto, split or total bytes/packets, duration, flags/state |

**Timestamp parsing (locked — CSV / timeutil):**

| Input form | Behavior |
|------------|----------|
| Numeric (int/float) | Treat as **Unix epoch seconds** (fractional OK) → UTC |
| ISO-8601 with offset or `Z` | Parse → convert to UTC |
| Naive datetime string | Localize with `SourceInfo.tz_name` (default **UTC**), then store UTC |
| Unparseable | Quarantine row reason `bad_timestamp` (fail closed; never assume host local silently) |

**Default column aliases (case-insensitive):**

| Canonical | Accepted header names |
|-----------|----------------------|
| `timestamp` | `ts`, `timestamp`, `start`, `StartTime`, `date_first_seen` |
| `src_ip` | `src_ip`, `src`, `source`, `sa`, `id.orig_h`, `SrcIP` |
| `dst_ip` | `dst_ip`, `dst`, `destination`, `da`, `id.resp_h`, `DstIP` |
| `src_port` | `src_port`, `sp`, `id.orig_p`, `SrcPort` |
| `dst_port` | `dst_port`, `dp`, `id.resp_p`, `DstPort` |
| `proto` | `proto`, `protocol`, `pr` |
| `bytes_orig` | `bytes_orig`, `orig_bytes`, `OutBytes`, `obytes`, `obyte`, `sa_bytes` |
| `bytes_resp` | `bytes_resp`, `resp_bytes`, `InBytes`, `ibytes`, `ibyte`, `da_bytes` |
| `bytes_total` | `bytes`, `bytes_total`, `octets`, `bytes_in_out` (single total column only) |
| `pkts_orig` | `pkts_orig`, `orig_pkts`, `OutPkts`, `opkts` |
| `pkts_resp` | `pkts_resp`, `resp_pkts`, `InPkts`, `ipkts` |
| `duration` | `duration`, `dur`, `Duration` |
| `conn_state` | `conn_state`, `flags`, `state` |

If split orig/resp columns map, compute totals via K18 coalesce. If only `bytes_total` maps, set `bytes_orig`/`bytes_resp` null and `bytes_total` from that column (coalesce with 0 if empty).

**Import UI (minimal — PR10):** alias auto-fill from header + per-canonical dropdown override; store result on `SourceInfo.column_map`. **Not** a full schema wizard.

### Auto-detect (v0.1)

```text
if any line starts with "#fields" or "#separator": → zeek_conn_tsv
elif first non-empty line parses as JSON object with id.orig_h or "id.orig_h": → zeek_conn_json
elif looks like JSONL of conn objects: → zeek_conn_json
elif header row matches CSV aliases (≥3 of ts/src/dst): → csv_mapped
else: fail with clear message; user must pick format + map
```

### Parser protocol

```python
class ParseResult(NamedTuple):
    flow: FlowRecord | None
    error: str | None

class FlowParser(Protocol):
    parser_id: str
    def try_parse_row(
        self,
        row: dict[str, Any] | str,
        *,
        line_no: int,
        source_id: str,
    ) -> ParseResult: ...
```

TSV path: convert line → dict via header, then `try_parse_row`.

---

## Detectors (v0.1)

### Registry: `ParamSpec` + `DetectorSpec`

Mirror `sec_log_analyzer.detectors.registry` closely enough that UI forms are metadata-driven.

```python
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

ParamKind = Literal["int", "float", "bool", "str", "enum"]

@dataclass
class AnalysisContext:
    source_id: str
    analysis_id: str
    min_flows_for_stats: int = 50
    exclude_private_src: bool = False   # informational; already applied in service
    exclude_private_dst: bool = False
    only_outbound: bool = False

    @classmethod
    def from_config(cls, config: AnalysisConfig, *, analysis_id: str) -> AnalysisContext: ...

@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: ParamKind
    label: str
    required: bool = True
    default: Any = None
    options: list[str] | None = None  # enum
    min: float | int | None = None
    max: float | int | None = None
    help: str = ""

DetectorFn = Callable[[pd.DataFrame, dict[str, Any], AnalysisContext], list[Finding]]

@dataclass(frozen=True)
class DetectorSpec:
    id: str
    name: str
    description: str
    category: str                   # rule | statistical
    params: tuple[ParamSpec, ...] = ()
    default_enabled: bool = True
    requires_min_flows: int | None = None  # on filtered frame; None = no Spec-level floor
    apply: DetectorFn | None = field(default=None, compare=False, hash=False, repr=False)

    def to_dict(self) -> dict[str, Any]: ...
    def default_params(self) -> dict[str, Any]: ...
    def resolve_params(self, overrides: dict[str, Any] | None = None) -> dict[str, Any]: ...
```

#### Catalog loading (locked — mirror sec-log)

```python
_REGISTRY: dict[str, DetectorSpec] = {}

def register(spec: DetectorSpec) -> DetectorSpec:
    _REGISTRY[spec.id] = spec
    return spec

def ensure_catalog_loaded() -> None:
    """Import detector modules so registration side-effects run."""
    # import (or reload) port_scan, host_scan, volume_spike, rare_destination, long_lived

def list_detectors() -> list[DetectorSpec]:
    ensure_catalog_loaded()
    order = ["port_scan", "host_scan", "volume_spike", "rare_destination", "long_lived"]
    ...

def clear_registry_for_tests() -> None:
    """Test helper — clear so ensure_catalog_loaded reloads modules."""
```

- Each detector module ends with `register(DetectorSpec(..., apply=...))`.
- UI/CLI call `list_detectors()` only (never import modules ad hoc).
- Stable list order above for UI checkboxes and CLI `list-detectors`.

**UI rule:** Anomalies page iterates `list_detectors()`, renders checkbox from `default_enabled` / session overrides, and builds widgets from each `ParamSpec`. No hand-wired per-detector forms beyond layout grouping.

```mermaid
flowchart LR
  Flows[flows.parquet] --> Load[load DETECT_COLUMNS]
  Load --> GFilt[global filters once K23]
  GFilt --> Base[baselines builder]
  GFilt --> D1[port_scan]
  GFilt --> D2[host_scan]
  GFilt --> D3[volume_spike]
  GFilt --> D4[rare_destination]
  GFilt --> D5[long_lived]
  Base --> D3
  D1 --> Merge[concat all findings + severity sort]
  D2 --> Merge
  D3 --> Merge
  D4 --> Merge
  D5 --> Merge
  Merge --> Findings[analysis_config + parquet + json + summary + SQLite]
```

### Detector summary table

| detector_id | Module | Type | default_enabled | requires_min_flows | Primary entity |
|-------------|--------|------|-----------------|--------------------|----------------|
| `port_scan` | port_scan.py | rule | true | None | src_ip |
| `host_scan` | host_scan.py | rule | true | None | src_ip |
| `volume_spike` | volume_spike.py | stats | true | None (uses `min_flows_for_stats`) | global / src_ip |
| `rare_destination` | rare_destination.py | stats | true | **100** | dst_ip |
| `long_lived` | long_lived.py | rule | true | None | conversation |

---

### Shared scan sliding-window primitive (locked)

Used by **both** `port_scan` and `host_scan`. Complexity: O(n) per `src_ip` with multiset counters (not O(n²) recompute).

```text
# Input frame already globally filtered (K23). Drop empty src_ip before groupby.
df = df[df["src_ip"].astype(str).str.len() > 0]
# dst_port null: treat as absent for nunique ports (do not count null as a port)
# dst_ip empty: drop those rows for host nunique (same as empty src)

for src_ip, g in df.groupby("src_ip", sort=False):
    rows = g.sort_values("timestamp").reset_index(drop=True)  # stable
    # two-pointer true sliding window (every right edge evaluated)
    left = 0
    port_counts = Counter()   # dst_port -> multiplicity in [left, right]
    host_counts = Counter()   # dst_ip -> multiplicity
    candidates = []
    for right in range(len(rows)):
        # add rows[right]
        add port/host of rows[right] to counters (skip null port for ports)
        ts_r = rows[right].timestamp
        while ts_r - rows[left].timestamp > window_minutes:
            # remove rows[left] from counters; left += 1
            ...
        n_ports = number of keys in port_counts with count > 0
        n_hosts = number of keys in host_counts with count > 0
        n_flows = right - left + 1
        if CANDIDATE_PREDICATE(n_ports, n_hosts):   # detector-specific
            candidates.append({
                t0: rows[left].timestamp,          # first flow in window
                t1: rows[right].timestamp,         # last flow in window
                n_ports, n_hosts, n_flows,
                peak_ports: n_ports, peak_hosts: n_hosts,
                flow_ids: slice (cap 100 later),
                sample_ports / sample_dsts: up to 10,
                conn_state_unsuccessful_frac: ...
            })
    # Partition candidates by (src_ip, calendar_day_utc(t0))
    # Within each partition, merge overlapping or touching intervals only:
    #   merge condition (locked): c.t0 <= merged[-1].t1
    #   (overlap or touch; do NOT merge when c.t0 > merged[-1].t1)
    #   on merge: t1 = max; peak_* = max; union samples; merge flow_ids
    # One Finding per merged interval
```

Streaming counters (increment on right, decrement on left) are **required** at comfort scale; recomputing nunique on each slice is forbidden for production path (unit tests may use either if results match).

---

### D1 — `port_scan` (vertical scan)

| | |
|--|--|
| **Intent** | One source probes **many distinct destination ports** (classic port scan) |
| **Category** | rule |
| **default_enabled** | `true` |
| **Input filter (detector-local)** | non-empty `src_ip`; `dst_port` not null for port counting; empty `src_ip` already dropped in shared primitive |
| **Entity** | `src_ip` (`entity_type=src_ip`) |
| **Severity (locked)** | `high` if `peak_ports ≥ 3 × min_ports` **or** `peak_ports ≥ 50`; else `medium`. **No host-based severity branch** (incompatible with `max_hosts` candidate filter) |
| **Confidence** | base `0.7`; if ≥50% of flows in merged span have `conn_state` in `{S0, REJ, RSTO, RSTR, SH, SHR}` → `0.9` and tag `mostly_unsuccessful`; else if any conn_state present → `0.85` |

#### Candidate predicate

```text
n_ports >= min_ports AND n_hosts <= max_hosts
```

(`max_hosts` keeps this vertical vs `host_scan`; default `max_hosts=5`.)

#### Finding payload

| Field | Content |
|-------|---------|
| `title` | `Port scan: {peak_ports} ports from {src_ip} in {window_minutes}m` |
| `metrics` | `peak_ports`, `peak_hosts`, `n_flows`, `window_minutes`, `min_ports`, `max_hosts` |
| `evidence` | `rule`, `sample_ports`, `sample_dsts`, `merge`, `conn_state_unsuccessful_frac` |
| `tags` | `["scan", "vertical"]` (+ `mostly_unsuccessful`) |

| Param | kind | default | min | max | help |
|-------|------|---------|-----|-----|------|
| `window_minutes` | int | 5 | 1 | 120 | Sliding window width |
| `min_ports` | int | 20 | 5 | 10000 | Distinct dst ports to flag |
| `max_hosts` | int | 5 | 1 | 1000 | Cap hosts to prefer vertical scan |

**Test fixture:** RFC5737 external src (`203.0.113.50`, **not** private) → ≥25 distinct ports on one internal host (`10.0.0.x`) within 3 minutes → ≥1 `port_scan`; **0** `host_scan` under defaults (separation).

---

### D2 — `host_scan` (horizontal / fan-out)

| | |
|--|--|
| **Intent** | One source contacts **many distinct destinations** (sweep / fan-out) |
| **Category** | rule |
| **default_enabled** | `true` |
| **Input filter (detector-local)** | non-empty `src_ip` and non-empty `dst_ip` |
| **Entity** | `src_ip` (`entity_type=src_ip`) |
| **Severity (locked)** | `high` if `peak_hosts ≥ 3 × min_hosts` **or** `peak_hosts ≥ 100`; else `medium` |
| **Confidence** | base `0.75`; same conn_state unsuccessful boost as port_scan → `0.9` + tag; else if any conn_state → `0.85` |

#### Candidate predicate

```text
n_hosts >= min_hosts AND n_ports <= max_ports
```

(`max_ports` default 3 — few ports, many hosts. Global `only_outbound` already applied in service when configured.)

#### Finding payload

| Field | Content |
|-------|---------|
| `title` | `Host scan: {peak_hosts} destinations from {src_ip} in {window_minutes}m` |
| `metrics` | `peak_hosts`, `peak_ports`, `n_flows`, `window_minutes`, `min_hosts`, `max_ports` |
| `evidence` | `rule`, `sample_dsts`, `sample_ports`, `merge`, `conn_state_unsuccessful_frac` |
| `tags` | `["scan", "horizontal"]` (+ `mostly_unsuccessful`) |

| Param | kind | default | min | max | help |
|-------|------|---------|-----|-----|------|
| `window_minutes` | int | 10 | 1 | 240 | Sliding window width |
| `min_hosts` | int | 30 | 5 | 100000 | Distinct dst IPs |
| `max_ports` | int | 3 | 1 | 100 | Keep horizontal focus |

**False positives:** CDN multi-edge, load balancers, legitimate discovery — mitigate by raising `min_hosts` or enabling `only_outbound`.

**Separation test:** hostscan sample → ≥1 `host_scan` and **0** `port_scan` under defaults (many hosts, few ports).

---

### D3 — `volume_spike`

| | |
|--|--|
| **Intent** | Bytes (or flows) rate spike vs **robust** baseline |
| **Category** | statistical |
| **requires_min_flows** | None on Spec; service skips if `len(df) < min_flows_for_stats` (default 50) + detector needs ≥ **8** observed buckets |

#### Baseline contract (locked — non-circular)

**Default `baseline_mode = "leave_one_out"`:**

For each group and each candidate bucket \(i\) with value \(x_i\):

1. Let \(X_{-i}\) be all **other** observed bucket values in the group (exclude \(i\)).
2. If \(|X_{-i}| < 7\), skip group.
3. \(\mu_{-i} = \mathrm{mean}(X_{-i})\), \(\sigma_{-i} = \mathrm{std}(X_{-i}, ddof=1)\).
4. If \(\sigma_{-i} < 1e-9\), skip bucket (or fall back to MAD path).
5. \(z_i = (x_i - \mu_{-i}) / \sigma_{-i}\).
6. Flag if \(z_i \ge z\_threshold\) **and** absolute floor:  
   - if `metric == "bytes"`: \(x_i \ge min\_bucket\_bytes\)  
   - if `metric == "flows"`: \(x_i \ge min\_bucket\_flows\)

**Optional `baseline_mode = "mad"`:** robust z \(0.6745 \cdot (x_i - \mathrm{median}) / \mathrm{MAD}\).

**Observed buckets only** (no zero-fill) — same as sec-log.  
Bucket value: sum of `bytes_total` (metric=bytes) or flow count (metric=flows).

| Param | kind | default | min | max | options | help |
|-------|------|---------|-----|-----|---------|------|
| `bucket_minutes` | int | 10 | 1 | 1440 | | Time bucket width |
| `z_threshold` | float | 3.0 | 1 | 10 | | Z / robust-z flag threshold |
| `metric` | enum | `bytes` | | | `bytes`, `flows` | What to aggregate per bucket |
| `group_by` | enum | `global` | | | `global`, `src_ip` | Grouping key |
| `min_bucket_bytes` | int | **10000** | 0 | 10**12 | | Absolute floor when metric=bytes |
| `min_bucket_flows` | int | **5** | 1 | 1000000 | | Absolute floor when metric=flows |
| `baseline_mode` | enum | `leave_one_out` | | | `leave_one_out`, `mad` | Baseline method |

Both floor params always appear in ParamSpec UI (no dynamic default swap). Only the floor for the selected `metric` is applied.

**Severity:** `critical` if \(z \ge 5\); `high` if \(z \ge 4\); else `medium`.  
**Evidence:** `{formula, baseline_mode, mean, std, value, z, bucket_start, metric, min_bucket_bytes|min_bucket_flows}`.

**Required unit test:** steady low byte buckets then one 20× spike → ≥1 finding.

---

### D4 — `rare_destination`

| | |
|--|--|
| **Intent** | Destination IPs that appear rarely in the file but with non-trivial volume |
| **Category** | statistical |
| **requires_min_flows** | **100** on `DetectorSpec` (skip if filtered frame shorter) |
| **Entity** | `dst_ip` |

**Defaults invariant (locked):**

\[
\frac{\texttt{min\_flows}}{\texttt{max\_prevalence}} \le \texttt{min\_total\_flows}
\]

With defaults \(5 / 0.05 = 100\), so `min_total_flows` defaults to **100** (aligned with `requires_min_flows`).

| Param | kind | default | min | max | help |
|-------|------|---------|-----|-----|------|
| `max_prevalence` | float | **0.05** | 0.001 | 0.5 | Flag if dst share of flows ≤ this |
| `min_flows` | int | 5 | 1 | 10000 | Min flows to that dst |
| `min_total_flows` | int | **100** | 10 | 10000000 | Skip detector if fewer flows in filtered frame |
| `min_bytes` | int | 0 | 0 | 10**15 | Optional byte floor (0 = off) |

**Runtime:** also skip if `len(df) < max(requires_min_flows, min_total_flows)` with warning.

Algorithm: among non-empty `dst_ip`, \(p(dst)=count(dst)/N\); flag if `count >= min_flows` and \(p(dst) \le\) `max_prevalence` and (`min_bytes==0` or sum(bytes_total)≥min_bytes).

**Confidence:** `0.7` default.  
**metrics:** `count`, `prevalence`, `bytes_total_sum`, `N`.  
**evidence:** `rule`, `max_prevalence`, `min_flows`.

**Sample:** `zeek_conn_rare_dst.log` with ≥100 flows; one rare dst with 5–8 flows (p ≤ 0.05).

---

### D5 — `long_lived`

| | |
|--|--|
| **Intent** | Connections with unusually long duration (C2 / tunnels / forgotten sessions) |
| **Category** | rule |
| **Entity** | `conversation` = `{src_ip}↔{dst_ip}:{dst_port}/{proto}` |

| Param | kind | default | min | max | help |
|-------|------|---------|-----|-----|------|
| `min_duration_seconds` | float | 3600 | 60 | 864000 | Absolute floor (1h default) |
| `min_bytes` | int | 0 | 0 | 10**15 | Ignore empty long idles if raised |

#### Algorithm (locked)

```text
1) Filter rows where duration is not null/NaN and duration >= min_duration_seconds
2) If min_bytes > 0: also require bytes_total >= min_bytes
3) Sort candidates by (duration DESC, flow_id ASC) for determinism
4) Cap at MAX_FINDINGS = 200 (after sort); if more, emit AnalysisSummary warning:
     "long_lived truncated: {N}→200"
5) One Finding per remaining flow row (not aggregated per conversation in v0.1)
```

Severity: `medium` if duration < 6h; `high` if ≥ 6h; `critical` if ≥ 24h.  
Confidence: `0.8`.  
metrics: `duration`, `bytes_total`, `min_duration_seconds`.  
evidence: `rule`, `conversation_key`, `flow_id`.

**False positives:** long-lived databases, VPN, monitoring — tune threshold; not a malware verdict.

---

## Explore Aggregations

Implemented in `explore_service.py` on column-subset loads:

| View | Implementation sketch |
|------|------------------------|
| Top talkers (src) | `groupby(src_ip).agg(bytes_total=sum, flows=count).nlargest` — **talker = Zeek originator `src_ip`**, not necessarily “client” in all `conn_state`s |
| Top listeners (dst) | same on `dst_ip` (responder) |
| Top conversations | `groupby([src_ip,dst_ip])` sum bytes + count |
| Port mix | `value_counts(dst_port)` head N |
| Protocol mix | `value_counts(proto)` |
| Bandwidth over time | `Grouper(key=timestamp, freq=bucket, origin="epoch")` sum `bytes_total` |
| Direction mix | `value_counts(direction)` |
| Conn state mix | `value_counts(conn_state)` if present |
| Time range KPIs | min/max timestamp, n_flows, sum bytes, n_unique src/dst |

### Filter semantics (locked)

| Filter | Semantics |
|--------|-----------|
| `time_start` / `time_end` | Inclusive UTC bounds on `timestamp` |
| `src_ip` / `dst_ip` | Exact or prefix match (UI: exact default; `*` suffix = startswith) |
| `proto` | Membership list (OR) |
| `dst_port` | Exact int or list |
| `direction` | Membership |
| `min_bytes` | `bytes_total >=` |
| `exclude_private_src` / `exclude_private_dst` | Drop private endpoints |

---

## Statistical Methods (implementation contract)

### Time bucketing

**Contract:** bucket start = UTC timestamp floored to a multiple of `minutes` minutes (aligned to UTC epoch).

**Preferred:** `pd.Grouper(key="timestamp", freq=f"{minutes}min", origin="epoch")` with unit tests on known instants.

### Baseline object

```python
@dataclass
class RateBaseline:
    group_by: str
    bucket_minutes: int
    metric: str
    baseline_mode: str  # leave_one_out | mad
    stats: dict[str, dict]
```

Persisted under `data/baselines/{source_id}/baseline_{analysis_id}.json`.

---

## API / Interface Changes

Primary service surfaces (no HTTP API in v0.1 — local library + CLI + Streamlit):

```python
# ingest / parse
def store_upload(
    path: Path,
    original_name: str | None = None,
    *,
    format: str | None = None,
    column_map: dict[str, str] | None = None,
    tz_name: str = "UTC",
) -> SourceInfo: ...

def parse_source(
    source_id: str,
    *,
    parser_id: str | None = None,
    column_map: dict[str, str] | None = None,
) -> ParseReport: ...

def load_sample(sample_name: str, *, parse: bool = True) -> SourceInfo | tuple[SourceInfo, ParseReport]:
    """Copy sample → ingest; parse by default (K21 first-visit CTA).
    parse=True (default): return (SourceInfo, ParseReport) after parse_source.
    parse=False: return SourceInfo only (tests/debug).
    UI primary button always uses parse=True.
    """
    ...

# load / explore
def load_flows(
    source_id: str,
    *,
    columns: list[str] | None = None,
) -> pd.DataFrame: ...

def load_flows_by_ids(
    source_id: str,
    flow_ids: list[str],
    *,
    columns: list[str] | None = None,
) -> pd.DataFrame:
    """Report/Anomalies drill-down; missing ids omitted (stale analysis OK)."""
    ...

def filter_flows(df: pd.DataFrame, **filters) -> pd.DataFrame: ...
def flow_summary(df: pd.DataFrame) -> dict: ...
def top_talkers(df, *, n: int = 20, by: str = "src_ip") -> pd.DataFrame: ...
def top_conversations(df, *, n: int = 20) -> pd.DataFrame: ...
def bandwidth_over_time(df, *, bucket_minutes: int = 10) -> pd.DataFrame: ...
def port_protocol_mix(df) -> dict[str, pd.DataFrame]: ...

# detect
def run_analysis(source_id: str, config: AnalysisConfig) -> AnalysisSummary: ...
def load_findings(analysis_id: str) -> list[Finding]: ...
def list_analyses(source_id: str | None = None) -> list[dict]: ...
def list_detectors() -> list[DetectorSpec]: ...

# report
def export_findings(analysis_id: str, fmt: Literal["json", "csv", "parquet"]) -> Path: ...
def render_report(analysis_id: str, fmt: Literal["md", "html"] = "md") -> Path: ...
def build_report(analysis_id: str, *, title: str | None = None) -> AnalysisSummary: ...
```

### CLI command surface

Entry points: `net-flow-analyzer` and `python -m net_flow_analyzer`.

```bash
# UI
net-flow-analyzer ui

# parse → detect → report
net-flow-analyzer analyze data/samples/zeek_conn_portscan.log --report
net-flow-analyzer parse data/samples/zeek_conn_mixed.json
net-flow-analyzer detect --source-id <source_id> --report
net-flow-analyzer report --analysis-id <analysis_id> --format md

# inventory
net-flow-analyzer list-detectors
net-flow-analyzer list-sources --with-analyses

# CSV with map (JSON file or inline)
net-flow-analyzer parse flows.csv --format csv --column-map map.json
```

CLI stdout/stderr on `analyze` / `detect` **must** print: `n_flows`, `unparsed_rate` (from parse), `n_findings`, `by_detector`, `status`, and any warnings (including detector skips). `--quiet` prints only ids.

Exit codes: `0` ok, `1` usage/input error, `2` parse/detect error status.

---

## Data Model Changes (SQLite meta)

```sql
CREATE TABLE IF NOT EXISTS sources (
    source_id     TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    format        TEXT,              -- zeek_conn_tsv | zeek_conn_json | csv
    raw_path      TEXT NOT NULL,
    n_bytes       INTEGER,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS parse_jobs (
    parse_job_id  TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL,
    parser_id     TEXT,
    n_lines       INTEGER,
    n_flows       INTEGER,
    n_unparsed    INTEGER,
    flows_path    TEXT,
    flows_sha256  TEXT,
    report_json   TEXT,
    created_at    TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES sources(source_id)
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id   TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL,
    parse_job_id  TEXT,
    flows_sha256  TEXT,
    status        TEXT,              -- ok | warn | error | stale
    n_findings    INTEGER,
    config_json   TEXT,
    summary_json  TEXT,
    findings_path TEXT,
    created_at    TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES sources(source_id)
);

CREATE INDEX IF NOT EXISTS idx_analyses_source ON analyses(source_id);
CREATE INDEX IF NOT EXISTS idx_parse_source ON parse_jobs(source_id);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_parse_created ON parse_jobs(created_at DESC);
```

On re-parse (`parse_service` **must** call `mark_analyses_stale` after successful flows write — not on detect):

```sql
UPDATE analyses
SET status = 'stale'
WHERE source_id = ?
  AND status IN ('ok', 'warn')
  AND (flows_sha256 IS NULL OR flows_sha256 != ?);
```

NULL-safe condition matches sec-log (`events_sha256 IS NULL OR != ?`). Findings dirs are **not** deleted.

`meta/db.py` mirrors sibling style: `connect()` context manager, `init_db()`, `log_source()`, `log_parse_job()`, `log_analysis()`, `mark_analyses_stale(source_id, current_flows_sha256=...)`.

---

## UI Design (Streamlit)

| Page | File | Responsibilities |
|------|------|------------------|
| **Home** | `Home.py` | Workflow map; active SourceInfo / AnalysisSummary metrics; stale warning; quick links |
| **1 Import** | `1_Import.py` | **Primary CTA: Load sample**; upload; size guidance; format auto/manual; CSV column map; parse; ParseReport + unparsed samples |
| **2 Explore** | `2_Explore.py` | Filters; top talkers/listeners/conversations; port/proto mix; bandwidth chart; preview ≤ `PREVIEW_ROWS`. Glossary: **talker = `src_ip` (Zeek originator)**; listener = `dst_ip` (responder) |
| **3 Anomalies** | `3_Anomalies.py` | Registry-driven toggles + ParamSpec forms; Run analysis; findings table; evidence expander |
| **4 Report** | `4_Report.py` | Group by entity; download JSON/CSV/MD; HTML if available |

### Session state keys

```python
{
  "source_id": None,
  "source_meta": None,        # SourceInfo as dict
  "parse_report": None,       # ParseReport as dict
  "flows_path": None,
  "filter_state": {
      "time_start": None,
      "time_end": None,
      "src_ip": "",
      "dst_ip": "",
      "proto": [],
      "direction": [],
  },
  "analysis_id": None,
  "analysis_summary": None,
  "findings_path": None,
}
```

`ui_common.py` provides `init_app()`, `page_header()`, `require_source()`, `set_active_source()`, sidebar chrome (source id, n_flows, last parse).

### Thin UI rule

Pages call services only; no Parquet merge or detector logic in `app/`. Same discipline as `security-log-analyzer/app/ui_common.py`.

---

## Sample Data Strategy

| File | Contents | Detectors / parsers exercised |
|------|----------|-------------------------------|
| `zeek_conn_portscan.log` | RFC5737 external → many ports on one private host | `port_scan` |
| `zeek_conn_hostscan.log` | One src → many dst IPs, few ports | `host_scan` |
| `zeek_conn_volume_spike.log` | Steady baseline + 20× byte spike bucket | `volume_spike` |
| `zeek_conn_rare_dst.log` | ≥100 flows; one rare dst with 5–8 flows | `rare_destination` |
| `zeek_conn_long_lived.log` | Mix of short flows + multi-hour conn | `long_lived` |
| `zeek_conn_mixed.json` | JSON-mode Zeek objects; **parser smoke only** (no multi-detector acceptance set) | `zeek_conn_json_v1` |
| `zeek_conn_unparsed_noise.log` | Valid conn lines + garbage/malformed → unparsed.jsonl | parse quality |
| `csv_flows_sample.csv` | Header aliases for CSV path | `csv_mapped_v1` |

- Synthetic only; **RFC 5737** documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`) + private `10.0.0.0/8`.
- **RFC5737 must classify as non-private** under K22 so portscan/hostscan samples yield `direction=inbound`/`outbound`/`external` as intended (not `internal`).
- Generator: `scripts/gen_sample_flows.py` with fixed seed.
- **CI rule:** dedicated samples → expected detector_ids via services (no Streamlit). **PR4 tests parse counts only** (no detector assertions until PR9).

**Acceptance (pipeline — PR9+):**

| Sample | Expectation under defaults |
|--------|----------------------------|
| portscan | ≥1 `port_scan`; **0** `host_scan` (vertical separation) |
| hostscan | ≥1 `host_scan`; **0** `port_scan` (horizontal separation) |
| volume_spike | ≥1 `volume_spike` |
| rare_dst | ≥1 `rare_destination` |
| long_lived | ≥1 `long_lived` |
| unparsed_noise | `n_unparsed ≥ 1`; `n_flows ≥ 1`; unparsed samples non-empty |
| mixed.json | parse OK (`n_flows ≥ 1`); **no** required detector_id set (parser smoke) |
| csv_flows_sample | parse OK via aliases |

---

## Sizing & Performance Targets

### Soft targets (honest)

| Tier | Flows | Typical text size | Expectation |
|------|-------|-------------------|-------------|
| **Comfortable interactive** | ≤ **500,000** | ≤ ~80–120 MB Zeek TSV | Full UI path; all detectors on laptop (8–16 GB RAM) |
| **Best-effort UI** | 500k–**1,000,000** | ≤ ~250 MB | Warn; column-subset detect; Explore samples only |
| **CLI / offline** | up to **~2M** | ≤ ~500 MB | Prefer `net-flow-analyzer detect`; Streamlit optional |

### Memory budget (planning)

| Phase | Columns loaded | Peak RSS guide (500k) | Peak RSS guide (1M) |
|-------|----------------|----------------------|---------------------|
| Parse write | May materialize full frame ≤ comfort (K25); chunked write optional optimization | ~0.5–1.5 GB | ~1–3 GB if materializing `raw` |
| Detect | **DETECT_COLUMNS** (no `raw`) | ~0.3–0.9 GB | ~0.6–1.8 GB |
| Explore summary | subset + sample 5k | low | low |
| Explore drill-down | `load_flows_by_ids` + `raw` only for selected ids | small | small |

```python
DETECT_COLUMNS = [
    "flow_id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "proto", "service", "duration", "bytes_total", "bytes_orig", "bytes_resp",
    "pkts_total", "conn_state", "direction",
    "is_private_src", "is_private_dst", "line_no", "tags_json",
]
# intentionally exclude: raw, history, zeek_uid (load on drill-down / explore detail)
# service included for free Explore reuse of same column set when desired
```

**Ingest size UX:**

| Condition | UI |
|-----------|-----|
| `< 50 MB` and est. flows `< 500k` | ok |
| `50–200 MB` or est. `500k–1M` | warning + expected duration |
| `> 200 MB` or est. `> 1M` | require checkbox; suggest CLI |

Env: `NET_FLOW_MAX_UPLOAD_MB=250`, `NET_FLOW_COMFORT_FLOWS=500000`, `NET_FLOW_PREVIEW_ROWS=5000`.

Detect target: ≤ **45 s** for **500k** flows with all detectors (comfortable tier).

---

## Local Storage Approach

| Concern | Approach |
|---------|----------|
| Uploads temp | **`data/_uploads/`** only (K15) |
| Immutable raw | Never modify under `raw/` |
| Fast reload | Parquet via pyarrow; column projection |
| Baselines | JSON per analysis |
| Findings | Parquet (scalars+`*_json`) then JSON nested |
| Meta | SQLite `meta/app.db` |
| Config paths | `NET_FLOW_DATA_DIR`, `NET_FLOW_META_DIR` |
| Secrets | None; bind `127.0.0.1:8504` |

### `config.py` sketch

```python
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = _env_path("NET_FLOW_DATA_DIR", PROJECT_ROOT / "data")
META_DIR = _env_path("NET_FLOW_META_DIR", PROJECT_ROOT / "meta")
RAW_DIR = DATA_DIR / "raw"
FLOWS_DIR = DATA_DIR / "flows"
BASELINES_DIR = DATA_DIR / "baselines"
FINDINGS_DIR = DATA_DIR / "findings"
UPLOADS_DIR = DATA_DIR / "_uploads"  # locked (K15)
SAMPLES_DIR = DATA_DIR / "samples"
DB_PATH = META_DIR / "app.db"
MAX_UPLOAD_MB = float(os.environ.get("NET_FLOW_MAX_UPLOAD_MB", "250"))
COMFORT_FLOWS = int(os.environ.get("NET_FLOW_COMFORT_FLOWS", "500000"))
PREVIEW_ROWS = int(os.environ.get("NET_FLOW_PREVIEW_ROWS", "5000"))
LARGE_FILE_MB = float(os.environ.get("NET_FLOW_LARGE_FILE_MB", "50"))
VERY_LARGE_FILE_MB = float(os.environ.get("NET_FLOW_VERY_LARGE_FILE_MB", "200"))
APP_HOST = os.environ.get("NET_FLOW_HOST", "127.0.0.1")
APP_PORT = int(os.environ.get("NET_FLOW_PORT", "8504"))
```

### Dependencies (`pyproject.toml`)

Match sibling hatchling layout:

```toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "network-flow-analyzer"
version = "0.1.0"
description = "Local Network Traffic / Flow Analyzer (Zeek conn.log + explainable detectors)"
readme = "README.md"
requires-python = ">=3.11"
dependencies = [
  "streamlit>=1.32.0",
  "pandas>=2.1.0",
  "pyarrow>=15.0.0",
  "python-dateutil>=2.9.0",
  "python-dotenv>=1.0.0",
]

[project.optional-dependencies]
dev = [
  "pytest>=8.0.0",
  "ruff>=0.4.0",
]

[project.scripts]
net-flow-analyzer = "net_flow_analyzer.cli:main"

[tool.hatch.build.targets.wheel]
packages = ["src/net_flow_analyzer"]

[tool.pytest.ini_options]
testpaths = ["tests"]
pythonpath = ["src"]

[tool.ruff]
line-length = 100
target-version = "py311"
```

### Docker Compose ports

```yaml
services:
  network-flow-analyzer:
    build: .
    ports:
      - "127.0.0.1:8504:8504"
    volumes:
      - ./data:/app/data
      - ./meta:/app/meta
    environment:
      NET_FLOW_DATA_DIR: /app/data
      NET_FLOW_META_DIR: /app/meta
      NET_FLOW_HOST: "0.0.0.0"
      NET_FLOW_PORT: "8504"
    restart: unless-stopped
```

`run.sh` mirrors siblings: create `.venv`, `pip install -e ".[dev]"`, streamlit on **127.0.0.1:8504**, `--browser.gatherUsageStats false`.

---

## Testing Strategy

| Layer | What |
|-------|------|
| Unit | Zeek TSV `#fields` mapping; unset `-` handling; epoch ts; default field order without header |
| Unit | Zeek JSON/JSONL + nested `id` flatten |
| Unit | CSV alias mapping + required field validation; naive ts + `tz_name`; `bad_timestamp` quarantine |
| Unit | `is_private_ip`: `203.0.113.50` → False; RFC1918 True; `::1`/`fe80::1`/`fc00::1`; invalid → False |
| Unit | Direction K17; K17 wins over local_* |
| Unit | `bytes_total` coalesce: only resp=100 → total 100 |
| Unit | leave-one-out volume spike; MAD path; dual floor params |
| Unit | port_scan two-pointer merge → single finding; severity without host branch |
| Unit | host_scan confidence + separation from port_scan |
| Unit | rare_destination prevalence math + `requires_min_flows=100` |
| Unit | long_lived sort-by-duration cap 200 + warning |
| Unit | codecs round-trip flows + findings; FLOW_PARQUET_COLUMNS dtypes |
| Unit | HTML escape if HTML enabled |
| Integration | dedicated samples → expected detector_ids + separation asserts (no Streamlit) |
| Smoke | registry lists **5** detectors; ParamSpec present; `clear_registry_for_tests` |
| CLI | `analyze` sample end-to-end; prints by_detector |

Coverage: parsers + detectors + stats ≥ **80%**.

---

## Security & Privacy Considerations

### Threat model (v0.1)

| Threat | Severity | Mitigation |
|--------|----------|------------|
| Flow records contain internal IPs, hosts, traffic patterns / byte volumes that may infer business relationships | High | Local-only; no telemetry; README warning |
| Streamlit exposed on LAN without auth | High | Default `127.0.0.1`; compose `127.0.0.1:8504:8504` |
| Path traversal via filename | Medium | slugify; controlled dirs under `data/` |
| Huge upload DoS | Medium | size gates; `NET_FLOW_MAX_UPLOAD_MB` |
| Log injection in HTML report | Medium | **`html.escape` on all flow-derived fields** if HTML |
| Secrets in raw flow attributes | Low–Medium | treat raw as sensitive; omit from default loads |

### Privacy principles

1. **No outbound network calls** in v0.1 app code (no GeoIP/threat feeds).
2. Gitignore raw/flows/findings/meta db.
3. Synthetic samples with RFC 5737 IPs.
4. Report footer confidentiality disclaimer.
5. Streamlit `gatherUsageStats` **false**.

### AuthN/Z

None in v0.1. Same single-user trust model as siblings.

---

## Observability

| Signal | Where |
|--------|-------|
| Parse metrics | `ParseReport`: n_flows, unparsed_rate, duration_ms |
| Analysis metrics | `AnalysisSummary`: by_detector, warnings, duration_ms |
| Structured logs | `logging` to stderr; INFO/WARN/ERROR |
| UI indicators | size vs comfort; stale analyses; unparsed % |

No Prometheus/OpenTelemetry in v0.1.

---

## Rollout Plan

1. Scaffold + models + Zeek parser + samples (offline path green).
2. Explore services + CSV parser.
3. Detectors + detect service + headless tests.
4. Streamlit Import/Explore/Anomalies/Report.
5. Polished CLI + docs; tag **v0.1.0**.

**Feature flags:** none required. Optional env `NET_FLOW_ALLOW_LARGE=0` to hard-block very large uploads in locked-down demos.

**Rollback:** delete findings dirs; re-parse source; revert git tag. Version in `analysis_config.json`.

---

## Alternatives Considered

### A1 — Extend security-log-analyzer

| | |
|--|--|
| **Idea** | Add a “Network flows” page group to the log analyzer |
| **Pros** | One install, shared detector registry chrome |
| **Cons** | Divergent schemas; confuses events vs flows; port/package coupling |
| **Decision** | **Rejected** — greenfield product (locked) |

### A2 — Primary format NetFlow/IPFIX binary

| | |
|--|--|
| **Idea** | Parse v5/v9/IPFIX natively |
| **Pros** | Common in enterprise routers |
| **Cons** | Binary complexity; template state; needs root/export tooling; harder fixtures |
| **Decision** | **Deferred to v0.2** — recommend nfdump/Zeek export → TSV/CSV for v0.1 (K5) |

### A3 — Suricata eve flow as primary

| | |
|--|--|
| **Idea** | JSON eve as main path |
| **Pros** | Rich IDS context |
| **Cons** | Often includes alert noise; less pure “flow” model; Zeek conn is cleaner for offline explainability |
| **Decision** | **Deferred** — CSV map may cover; dedicated parser v0.2 |

### A4 — Polars or DuckDB for aggregations

| | |
|--|--|
| **Idea** | Faster group-by on multi-million flows |
| **Pros** | Better >1M performance |
| **Cons** | Extra skill surface; family stack specifies pandas for security tools |
| **Decision** | **Deferred** — revisit if comfort tier often exceeded |

### A5 — ML anomaly models

| | |
|--|--|
| **Idea** | Isolation forest / autoencoder on flow features |
| **Pros** | Catch novel patterns |
| **Cons** | Violates explainability mandate |
| **Decision** | **Rejected for v0.1** |

### A6 — Live capture / stream tail

| | |
|--|--|
| **Idea** | libpcap or zeek live pipe |
| **Pros** | Real-time monitoring |
| **Cons** | Privileges, long-running process model, different product |
| **Decision** | **Rejected for v0.1** — batch files only |

### A7 — Package name `network_flow_analyzer` (full)

| | |
|--|--|
| **Idea** | Full words like `cve_trend_analyzer` |
| **Pros** | Maximum clarity |
| **Cons** | Longer imports; sec-log sibling uses abbreviated `sec_log_analyzer` |
| **Decision** | **Rejected** — use `net_flow_analyzer` (K1) for parity with closest detector/findings sibling |

### A8 — First-class nfdump text parser

| | |
|--|--|
| **Idea** | Dedicated nfdump `-o csv` / line format parser |
| **Pros** | Common NetFlow export path |
| **Cons** | Format variants; v0.1 CSV aliases (`InBytes`/`OutBytes`, etc.) cover typical exports |
| **Decision** | **Deferred** — use generic CSV secondary path (K5); nfdump-specific parser only if aliases prove insufficient |

---

## Risks

| Risk | Severity | Mitigation |
|------|----------|------------|
| Zeek field set varies by version/site | Medium | `#fields` driven parse; required-min set; quarantine; fixtures for common subsets |
| Python 3.13+ treats RFC5737 as private | High | K22 explicit nets; unit tests on `203.0.113.50` |
| Port scan FP on legitimate scanners / NATs | Medium | Tunable thresholds; vertical vs horizontal split; confidence from conn_state |
| Host scan FP on CDN / multi-edge | Medium | `min_hosts`, `max_ports`, direction filters |
| Memory on large conn.log | Medium | Soft targets; column projection; K25 materialization honesty; CLI path |
| Duration missing (partial Zeek logs) | Low | long_lived skips NaN; warning in summary |
| CSV mapping errors | Medium | Validate required fields; show unparsed samples |
| Finding noise (multi-detector) | Low | Explicit product choice; group by entity in Report |
| ReDoS / huge lines | Low | No heavy regex on full line; 64 KiB cap |

---

## Open Questions

1. ~~Primary format?~~ → **Locked (K5):** Zeek conn.log + CSV secondary.
2. ~~Package name?~~ → **Locked (K1):** `net_flow_analyzer`.
3. ~~Port?~~ → **Locked (K10):** 8504.
4. ~~Detector set?~~ → **Locked (K19):** five detectors listed above.
5. ~~NetFlow binary in v0.1?~~ → **Locked out**; v0.2.
6. ~~HTML report in v0.1?~~ → **Locked:** Markdown **required**; HTML optional if time, with escape tests.
7. ~~Explore Insights separate page?~~ → **Locked no**; Insights = Explore aggregates.
8. ~~RFC5737 private-IP?~~ → **Locked (K22):** never private; match sec-log iputil.
9. ~~Dual-write / global filters?~~ → **Locked (K14, K23).**

**Remaining open questions:** none blocking implementation. Optional product polish (multi-file, nfdump first-class, GeoIP) deferred.

---

## References

- `/Users/oscars/Sandbox/security-log-analyzer/docs/design.md` — primary pattern source (detectors, findings, Parquet, SQLite meta, PR plan rigor)
- `/Users/oscars/Sandbox/cve-trend-analyzer/docs/design.md` — latest design-doc style and key-decision format
- `/Users/oscars/Sandbox/security-log-analyzer/README.md`
- `/Users/oscars/Sandbox/data-cleaner/docs/architecture-overview.md` — multipage + services shape (**Polars** — not copied)
- [Zeek log formats / conn.log](https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html) — field semantics, conn_state
- [Zeek log file formats](https://docs.zeek.org/en/current/log-formats.html) — TSV headers, JSON
- RFC 5737 documentation IPs
- Robust statistics: leave-one-out z-score; MAD (same contract as sec-log)

---

## Implementation Notes for Engineers

### Detect dual-write order (locked — K14)

1. Create `analysis_id` + findings dir  
2. Write `analysis_config.json` (pins `parse_job_id`, `flows_sha256`, full config)  
3. Load `DETECT_COLUMNS` from `flows.parquet`  
4. Apply global filters once (K23)  
5. Run detectors → `list[Finding]` (per-detector try/except; skip on `requires_min_flows`)  
6. Write `findings.parquet` + best-effort fsync  
7. Write `findings.json`  
8. Write `summary.json`  
9. SQLite INSERT analyses **always** with status `ok` \| `warn` \| `error`  

Stale marking is **not** performed here — only on re-parse via `parse_service` → `mark_analyses_stale`.

### Report contents (Markdown)

1. Title, generated time, analyzer version  
2. SourceInfo + ParseReport quality  
3. Flow KPIs (n_flows, time span, top talkers summary)  
4. Findings by severity / detector  
5. Grouped by `entity_id`  
6. Evidence sections  
7. Method appendix (detector formulas, baseline mode)  
8. Confidentiality footer  
9. HTML: all interpolated fields via `html.escape`

### `.gitignore` essentials

```gitignore
data/raw/**
data/flows/**
data/baselines/**
data/findings/**
data/_uploads/**
!data/**/.gitkeep
!data/samples/**
meta/*.db
.env
.venv/
```

---

## PR Plan

Ordered, independently reviewable PRs. Each leaves `main` installable and tests green for the introduced surface. **Do not create the project directory until implementation phase** — this plan is the implementation backlog after design review.

### PR1 — Project scaffold

| | |
|--|--|
| **Title** | `chore: scaffold network-flow-analyzer package, Docker, and empty Streamlit app` |
| **Files/components** | Full hatchling `pyproject.toml`, `README.md` (security/privacy blurb), `Dockerfile`, `docker-compose.yml` (**8504**), `run.sh`, `.gitignore`, `.env.example`, `src/net_flow_analyzer/{__init__,__main__,config,cli}.py`, `core/ids.py`, `app/*` stubs, `tests/test_config.py`, `data/**/.gitkeep`, `meta/.gitkeep` |
| **Depends on** | — |
| **Description** | Installable package; env prefix `NET_FLOW_*`; localhost **8504**; volume mounts; `ensure_runtime_dirs()`. |

### PR2 — Domain models + codecs + SQLite meta

| | |
|--|--|
| **Title** | `feat: add FlowRecord/Finding/SourceInfo/ParseReport DTOs, Parquet codecs, SQLite meta` |
| **Files/components** | `core/models.py`, `core/codecs.py` (flows + findings), `meta/db.py` (sources, parse_jobs, analyses with sha256/stale), tests |
| **Depends on** | PR1 |
| **Description** | Full field tables; `*_json` codec round-trips; DDL with indexes. |

### PR3 — Zeek conn.log parser + normalize + iputil

| | |
|--|--|
| **Title** | `feat: parse Zeek conn.log TSV/JSON into canonical FlowRecord` |
| **Files/components** | `parsers/{base,zeek_conn}.py`, `normalize/{flows,timeutil,iputil}.py`, fixtures `zeek_tsv_minimal`, `zeek_json_minimal`, direction + RFC5737 private tests |
| **Depends on** | PR2 |
| **Description** | `#fields` driven TSV; default field order; unset; epoch ts; JSON flatten nested `id`; K18 coalesce totals; K22 iputil (TEST-NET never private); K17 direction wins over local_*; **no CSV yet**. |

### PR4 — Ingest + parse services + Zeek samples + size helpers

| | |
|--|--|
| **Title** | `feat: ingest/parse services, Zeek samples, and size warning helpers` |
| **Files/components** | `ingest_service`, `parse_service`, size assess helper, Zeek samples (portscan, hostscan, volume, rare, long_lived, mixed JSON, unparsed_noise), tests |
| **Depends on** | PR3 |
| **Description** | Raw copy, flows.parquet, flows_sha256, ParseReport, `mark_analyses_stale` on re-parse, size tiers; first-visit sample CTA (`load_sample(parse=True)`). **No detector assertions** — parse counts / unparsed_rate / sha only. Detector acceptance lives in PR9. |

### PR5 — CSV mapped parser + sample

| | |
|--|--|
| **Title** | `feat: generic CSV flow parser with column mapping aliases` |
| **Files/components** | `parsers/csv_mapped.py`, `csv_flows_sample.csv`, mapping validation tests |
| **Depends on** | PR3 (PR4 optional) |
| **Description** | Secondary format (K5); default aliases (incl. InBytes/OutBytes); required field checks; timestamp rules; unparsed reasons. |

### PR6 — Stats primitives + detector registry shell

| | |
|--|--|
| **Title** | `feat: stats helpers and ParamSpec/DetectorSpec registry` |
| **Files/components** | `stats/*` (leave-one-out, MAD, windows), `detectors/registry.py`, `_common.py`, tests |
| **Depends on** | PR2 |
| **Description** | Metadata-complete registry; spike unit test for leave-one-out; parallelizable with PR3–PR5. |

### PR7 — Rule detectors (port_scan, host_scan, long_lived)

| | |
|--|--|
| **Title** | `feat: port-scan, host-scan, and long-lived detectors` |
| **Files/components** | `port_scan.py`, `host_scan.py`, `long_lived.py`, merge algorithm tests |
| **Depends on** | PR6 (PR4 samples optional; synthetic frames OK) |
| **Description** | Locked sliding-window merge; vertical vs horizontal separation; duration severity buckets. |

### PR8 — Statistical detectors (volume_spike, rare_destination)

| | |
|--|--|
| **Title** | `feat: volume-spike and rare-destination detectors` |
| **Files/components** | `volume_spike.py`, `rare_destination.py`, tests including 20× spike + prevalence invariant |
| **Depends on** | **PR6 only** (not PR7) |
| **Description** | Parallel with PR7; leave-one-out/MAD; evidence fields. |

### PR9 — Detect service + dual-write + headless pipeline

| | |
|--|--|
| **Title** | `feat: run_analysis pipeline, findings dual-write, minimal CLI entry` |
| **Files/components** | `detect_service.py`, `findings_export.py`, `cli.py` minimal (`parse`/`detect`/`analyze`), integration tests on samples (incl. vertical/horizontal separation) |
| **Depends on** | PR4, PR7, PR8 |
| **Description** | Global filters once (K23); dual-write K14 order (config first); SQLite always; column-subset load; **CI without Streamlit**. Detector acceptance asserts live here. |

### PR10 — Explore service + Import/Explore UI

| | |
|--|--|
| **Title** | `feat: explore aggregations and Streamlit Import/Explore pages` |
| **Files/components** | `explore_service.py`, pages 1–2, Home metrics, size warnings; CSV map UI **if PR5 merged** (else Zeek-only Import) |
| **Depends on** | PR4; **PR5 optional** (soft) |
| **Description** | Thin UI; top talkers glossary (src_ip=originator); ParseReport; sample CTA (K21). CSV dropdown map only when `csv_mapped` available — not a schema wizard. |

### PR11 — Anomalies/Report UI + Markdown export

| | |
|--|--|
| **Title** | `feat: Anomalies/Report pages, registry forms, MD export` |
| **Files/components** | pages 3–4, `report_service.py`, `report_render.py`, HTML escape tests if HTML present |
| **Depends on** | PR6, PR9, PR10 |
| **Description** | ParamSpec-driven forms; entity-grouped report; **MD required**; HTML optional. |

### PR12 — Polished CLI + docs + tag v0.1.0

| | |
|--|--|
| **Title** | `feat: polished CLI, design/walkthrough docs; release v0.1.0` |
| **Files/components** | full CLI UX, `docs/design.md`, `docs/walkthrough.md`, README expansion, version bump |
| **Depends on** | PR11 |
| **Description** | Copy this design into repo; size/max upload docs; no new detectors. |

### PR dependency graph

```mermaid
flowchart TD
  PR1[PR1 scaffold] --> PR2[PR2 models+codecs+meta]
  PR2 --> PR3[PR3 Zeek parser + K22 iputil]
  PR2 --> PR6[PR6 stats+registry]
  PR3 --> PR4[PR4 ingest/parse+samples no detector asserts]
  PR3 --> PR5[PR5 CSV mapped]
  PR6 --> PR7[PR7 rule detectors]
  PR6 --> PR8[PR8 stat detectors]
  PR4 --> PR9[PR9 detect service+headless]
  PR7 --> PR9
  PR8 --> PR9
  PR4 --> PR10[PR10 Explore UI]
  PR5 -.->|optional CSV map UI| PR10
  PR6 --> PR11[PR11 Anomalies/Report UI]
  PR9 --> PR11
  PR10 --> PR11
  PR11 --> PR12[PR12 CLI polish v0.1.0]
```

---

*End of design document — Network Traffic / Flow Analyzer v0.1 (review-revised).*
