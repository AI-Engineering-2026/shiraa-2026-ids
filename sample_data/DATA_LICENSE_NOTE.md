# Shareable Demo Sample Datasets — Provenance & Licensing Note

All files in `sample_data/` (`demo_network_flows.csv`, `demo_network_flows.parquet`, and `demo_reordered_columns.csv`) are **100% synthetic network flow feature tables** generated from scratch by [`scripts/generate_demo_samples.py`](../scripts/generate_demo_samples.py).

## Guarantees

1. **Zero Proprietary or Research Dataset Rows**: Not a single row, IP address, flow ID, or timestamp was copied from `ids_bundle_v2_ft/golden_input.parquet`, server captures, or original CIC-IDS datasets.
2. **RFC-5737 Reserved Documentation IP Ranges Only**:
   - `192.0.2.15` & `192.0.2.28` (`TEST-NET-1`): Synthetic benign workstation traffic (HTTPS `443`, DNS `53`, NTP `123`).
   - `198.51.100.10`, `198.51.100.20`, `198.51.100.53` (`TEST-NET-2`): Synthetic target service endpoints.
   - `203.0.113.45` & `203.0.113.88` (`TEST-NET-3`): Synthetic PortScan burst (`80` flows) and HTTP Flood burst (`60` flows).
3. **Zero Fabricated Detection Scores**: These files contain **only** raw input flow features (`83` modified-CICFlowMeter features + `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Timestamp`). All detection probabilities and alerts shown in the Demo are computed live at runtime by the real unmodified `IDSRuntime` ensemble.
4. **Safe to Share**: You may freely include `sample_data/` in Hackathon demo videos, slides, or public repositories without exposing sensitive infrastructure or licensed datasets.
