# Example configurations

These files are **partial overrides**. `config.py` deep-merges them over the
validated defaults, so you only need to list the settings you want to change.
Lists such as `allowlists.domains` are replaced wholesale when present.

Use one with:

```bash
# Linux / macOS
export DNSMON_CONFIG=configs/high-security.yaml
# Windows PowerShell
$env:DNSMON_CONFIG = "configs/high-security.yaml"

python config.py
streamlit run dashboard.py
```

| File | Purpose |
|---|---|
| `high-security.yaml` | More sensitive thresholds for a monitored, low-noise network. Expect more alerts. |
| `demo-offline.yaml` | Local demo: offline enrichment, anonymous API for convenience. Never expose this to a network. |

Validate a configuration before deploying:

```bash
python -c "from config import load_config; c = load_config('configs/high-security.yaml'); print(c.hash(), c.detectors.dga.score_threshold)"
```

Unknown keys fail fast with a Pydantic error naming the field.
