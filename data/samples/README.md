# Sample network flow logs

Deterministic synthetic Zeek `conn.log` fixtures for demos, Import first-visit CTA,
and tests. IPs use RFC5737 documentation ranges plus private `10.0.0.0/8`.

| File | Purpose |
|------|---------|
| `zeek_conn_portscan.log` | Vertical scan: RFC5737 external → many ports on one private host |
| `zeek_conn_hostscan.log` | Horizontal scan: one src → many private dst IPs, few ports |
| `zeek_conn_volume_spike.log` | ≥8×10-minute buckets with **varied** baseline totals (non-zero LOO σ) then ~25× spike |
| `zeek_conn_rare_dst.log` | ≥100 flows; one rare destination with 5–8 flows |
| `zeek_conn_long_lived.log` | Mix of short flows + multi-hour connections |
| `zeek_conn_mixed.json` | JSON-mode Zeek objects (parser smoke) |
| `zeek_conn_unparsed_noise.log` | Valid conn lines + garbage for unparsed quarantine |

**IP contract (K22):** RFC5737 TEST-NET (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) is **never** private. Private hosts use `10.0.0.0/8`.

**PR4 tests:** parse counts, `unparsed_rate`, and `flows_sha256` only — no
detector_id assertions (those land with detector acceptance later).

Load via service:

```python
from net_flow_analyzer.services import load_sample

info, report = load_sample("zeek_conn_portscan.log")  # parse=True by default
# bare stems and conn_* aliases also resolve, e.g. load_sample("conn_portscan")
```
