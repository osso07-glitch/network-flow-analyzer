# v0.1 Walkthrough

End-to-end paths for **Network Flow Analyzer** `0.1.0`.

## UI path (recommended)

```bash
cd network-flow-analyzer
./run.sh
```

Open http://127.0.0.1:8504

1. **Import** → Sample fixtures → `zeek_conn_portscan.log` → **Ingest & parse**
2. **Explore** → top talkers, ports/protocols, bandwidth over time, conversations
3. **Anomalies** → leave defaults (or tune ParamSpecs) → **Run analysis**
4. **Report** → Generate Markdown → download JSON / CSV / MD

Also try: `zeek_conn_hostscan.log`, `zeek_conn_volume_spike.log`,
`zeek_conn_rare_dst.log`, `zeek_conn_long_lived.log`, `zeek_conn_mixed.json`,
`csv_flows_sample.csv`.

## Headless path (CI / no Streamlit)

```bash
# one shot (parse + detect + report)
python -m net_flow_analyzer analyze data/samples/zeek_conn_portscan.log --report

# or step by step
python -m net_flow_analyzer parse data/samples/zeek_conn_portscan.log
python -m net_flow_analyzer detect --source-id <source_id> --report
python -m net_flow_analyzer report --analysis-id <analysis_id> --format md

# inventory
python -m net_flow_analyzer list-detectors
python -m net_flow_analyzer list-sources --with-analyses
python -m net_flow_analyzer list-analyses
```

`analyze` / `detect` JSON stdout includes design observability fields:
`n_flows`, `unparsed_rate`, `n_findings`, `by_detector`, `status`, `warnings`.
`--quiet` prints only ids.

Artifacts land under:

```text
data/raw/{source_id}/...
data/flows/{source_id}/flows.parquet
data/findings/{analysis_id}/findings.parquet|json|report.md
meta/app.db
```

## Detectors (v0.1)

| id | Type |
|----|------|
| `port_scan` | rule |
| `host_scan` | rule |
| `volume_spike` | statistical |
| `rare_destination` | statistical |
| `long_lived` | rule |

## Security notes

- Default bind: **127.0.0.1:8504** (Docker compose same)
- **No authentication**
- Flow records may include internal IPs, hostnames, peer endpoints — keep local
- HTML reports escape flow-derived text
- Cap uploads with `NET_FLOW_MAX_UPLOAD_MB` (default 250)

## Design

Full specs: [design.md](design.md).
