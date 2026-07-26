# Network Flow Analyzer

Local **Network Traffic / Flow Analyzer** for Zeek `conn.log` and generic CSV flow exports.

**Import → Explore → Anomalies (rules + stats) → Report**

**Status:** **v0.1.0** scaffold — package, Docker, empty Streamlit multipage shell.

## Docs

| Doc | What |
|-----|------|
| [docs/design.md](docs/design.md) | Full v0.1 design (schemas, detectors, PR plan) |

## Quick start (local)

**Recommended — project runner** (creates `.venv`, installs deps):

```bash
cd network-flow-analyzer
chmod +x run.sh
./run.sh
```

Open **http://127.0.0.1:8504**

### Manual

```bash
cd network-flow-analyzer
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
net-flow-analyzer ui
# or: streamlit run app/Home.py --server.address 127.0.0.1 --server.port 8504
```

```bash
pytest
```

## CLI

```bash
net-flow-analyzer ui
# same via:
python -m net_flow_analyzer ui
```

Headless parse / detect / report commands land in later PRs.

## Quick start (Docker)

```bash
cd network-flow-analyzer
docker compose up --build
```

Open http://127.0.0.1:8504  
Data persists in `./data` and `./meta`.

## Security & privacy

| Topic | v0.1 behavior |
|-------|----------------|
| Bind address | **127.0.0.1** only (compose + defaults) |
| Auth | **None** — do not expose to the network |
| Data | Local filesystem + SQLite; **no telemetry** |
| Uploads | Cap via `NET_FLOW_MAX_UPLOAD_MB` (default **250**) |
| Content | Flow records may include internal IPs, hostnames, and peer endpoints — treat as sensitive |

## Layout

```text
app/                      Streamlit multipage UI (thin shell)
src/net_flow_analyzer/    parsers, detectors, services (built out in later PRs)
data/samples/             sample flow fixtures (later PRs)
data/raw|flows|findings   runtime artifacts (gitignored bodies)
meta/                     SQLite job history
docs/                     design
tests/
```

## v0.1 scope (planned)

**In**

- Zeek `conn.log` (TSV `#fields` + JSON/JSONL) and generic CSV with column mapping
- Canonical flows as Parquet; 5 explainable detectors (port/host scan, volume spike, rare destination, long-lived)
- Streamlit UI + headless CLI
- JSON/CSV findings + Markdown reports

**Out**

- Live packet capture / DPI
- NetFlow/IPFIX binary parsers
- ML models / multi-tenant SaaS
- GeoIP / threat intel enrichment

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `NET_FLOW_DATA_DIR` | `./data` | Artifacts root |
| `NET_FLOW_META_DIR` | `./meta` | SQLite location |
| `NET_FLOW_HOST` | `127.0.0.1` | Streamlit bind host |
| `NET_FLOW_PORT` | `8504` | Streamlit port |
| `NET_FLOW_MAX_UPLOAD_MB` | `250` | Upload hard cap |
| `NET_FLOW_COMFORT_FLOWS` | `500000` | Soft interactive size |
| `NET_FLOW_PREVIEW_ROWS` | `5000` | Preview / sample row cap |
| `NET_FLOW_LARGE_FILE_MB` | `50` | Soft “large” warning |
| `NET_FLOW_VERY_LARGE_FILE_MB` | `200` | Requires confirm in UI |

## License

Local tool for personal / internal use. Treat uploaded flow data as sensitive.
