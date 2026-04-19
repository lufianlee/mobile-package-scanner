# APK / IPA Analyzer

Web-based static analyzer for Android (`.apk`, `.xapk`, `.apks`) and iOS (`.ipa`)
packages, with **AWS Bedrock (Claude Sonnet)** acting as a candidate filter on top
of regex + entropy detectors.

The LLM is intentionally placed at **Layer 3** — it never scans raw binaries.
A cheap pattern stage produces candidate strings; the LLM only decides which
candidates are real secrets / PII and surfaces compositional vulnerabilities.

> Inspired by the architecture of
> [Mobile Security Framework (MobSF)](https://github.com/MobSF/Mobile-Security-Framework-MobSF),
> rebuilt from scratch with a thin FastAPI core and an LLM-as-filter design.

---

## Features

- **Android**: `.apk`, `.xapk` (APKPure bundle), `.apks` (bundletool split).
  Parses AndroidManifest, exported components, permissions; extracts DEX
  printable strings; walks every APK in a bundle for text resources.
- **iOS**: `.ipa`. Parses `Info.plist` (URL schemes, ATS, usage descriptions);
  extracts Mach-O `__cstring` / `__cfstring` strings via `lief`; lists linked
  libraries.
- **L1 Regex secret/PII signatures**: AWS / GCP / GitHub / Slack / Stripe /
  Twilio / SendGrid / JWT / PEM keys / basic-auth-in-URL / Korean RRN / phone
  / business no / passport / credit card / etc. (YAML-driven, easy to extend.)
- **L2 Shannon entropy** for unknown-shape secrets (deduplicated, configurable
  threshold).
- **L3 AWS Bedrock Claude Sonnet** as a candidate filter. JSON-schema-strict
  classification of regex+entropy candidates (`is_real`, `category`,
  `confidence`, `reasoning`); compositional structural-vuln finder with CWE,
  exploit scenario, remediation; executive summary.
- **Bedrock auth**: bearer-token API key (preferred) or SigV4 (IAM Role /
  AWS_PROFILE). Auto-detected at runtime; auth mode is logged and surfaced in
  the report metadata.
- **HTML / JSON report**, smart polling (no full-page reload thrash), persistent
  `<details>` open state, raw `key=value` rendering with copy-on-doubleclick.
- **Cost guards**: per-scan call budget, per-batch size, hard cap on candidates
  fed to the LLM (regex hits prioritized, entropy hits fill remainder).

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│ Browser → FastAPI upload → SHA-256 dedupe → BackgroundTask       │
└────────────────────────────────┬─────────────────────────────────┘
                                 │
                ┌────────────────┴────────────────┐
                │  EXTRACT                         │
                │  ── .xapk/.apks → unzip → base   │
                │  ── .apk        → androguard     │
                │  ── .ipa        → unzip + lief   │
                └────────────────┬────────────────┘
                                 │
                ┌────────────────┴────────────────┐
                │  L1 REGEX     L2 ENTROPY         │
                │  (YAML rules) (Shannon, dedup)   │
                └────────────────┬────────────────┘
                                 │ regex first, entropy fills
                                 │ up to candidates_for_llm cap
                ┌────────────────┴────────────────┐
                │  L3 BEDROCK CLAUDE SONNET        │
                │  ── secret_classifier (batched)  │
                │  ── structural_analyzer          │
                └────────────────┬────────────────┘
                                 │
                ┌────────────────┴────────────────┐
                │  SQLModel persist → HTML / JSON  │
                └──────────────────────────────────┘
```

### Directory layout

```
app/
├── main.py                       # FastAPI app, upload, report, status API
├── config.py                     # pydantic-settings (APKA_* env vars)
├── db.py / models.py             # SQLModel + SQLite
├── analyzer/
│   ├── pipeline.py               # orchestrator (Android / iOS)
│   ├── android.py                # APK / XAPK / APKS extraction
│   ├── ios.py                    # IPA + Mach-O extraction
│   ├── entropy.py                # Shannon entropy
│   └── regex_scanner.py          # YAML-driven L1 + key=value extraction
├── bedrock/
│   ├── client.py                 # boto3 Converse API wrapper, retries, budget
│   ├── prompts.py                # system + user templates (KO output)
│   ├── secret_classifier.py      # L3 candidate filter
│   └── structural_analyzer.py    # compositional vuln analysis
├── signatures/
│   ├── api_keys.yaml             # cloud / SaaS key patterns
│   └── pii_patterns.yaml         # PII patterns (Korea-leaning)
├── templates/                    # Jinja2: upload, report, base
└── static/style.css

tests/                            # pytest unit tests for L1/L2 + helpers
```

---

## Quick start

### Local (macOS / Linux)

```sh
# 1. Python 3.11+ and a Bedrock-enabled AWS account
python3 --version    # >=3.11

# 2. Install
python3 -m venv .venv
.venv/bin/pip install -e .

# 3. Bedrock auth (pick ONE)
#    a) Bedrock API key (recommended for dev)
echo 'export AWS_BEARER_TOKEN_BEDROCK="<your_ABSK_key>"' >> ~/.zshrc
source ~/.zshrc
#    b) IAM Role / AWS_PROFILE — handled automatically by boto3 default chain

# 4. Run
./run.sh                                         # uvicorn with --reload
# or
.venv/bin/uvicorn app.main:app --port 8000

# 5. Open
open http://127.0.0.1:8000
```

### Docker

```sh
docker compose up --build
# Forwards AWS_BEARER_TOKEN_BEDROCK and ~/.aws from the host.
# In production drop the ~/.aws mount and use an IAM Task Role.
```

### Running tests

```sh
.venv/bin/pytest tests/
```

---

## Configuration

All settings are read from environment variables with the `APKA_` prefix
(see `.env.example`).

| Variable | Default | Notes |
|---|---|---|
| `APKA_APP_NAME` | `APK / IPA Analyzer` | Window title |
| `APKA_DATA_DIR` | `./data` | Uploads + SQLite live here |
| `APKA_DB_URL` | `sqlite:///./data/apka.db` | Override for Postgres if desired |
| `APKA_MAX_UPLOAD_MB` | `500` | Upload size cap |
| `APKA_BEDROCK_ENABLED` | `true` | Set `false` to disable LLM stage entirely |
| `APKA_BEDROCK_REGION` | `us-east-1` | Region of the inference profile |
| `APKA_BEDROCK_MODEL_ID` | `us.anthropic.claude-sonnet-4-5-20250929-v1:0` | Cross-region inference profile ID |
| `APKA_BEDROCK_MAX_TOKENS` | `4096` | Per-response cap |
| `APKA_BEDROCK_TEMPERATURE` | `0.1` | Low — we want deterministic JSON |
| `APKA_BEDROCK_TIMEOUT_SECONDS` | `60` | Per-call read timeout |
| `APKA_BEDROCK_MAX_RETRIES` | `3` | botocore adaptive retry attempts |
| `APKA_BEDROCK_PER_SCAN_BUDGET_CALLS` | `30` | Hard ceiling on Bedrock calls per scan |
| `APKA_BEDROCK_CLASSIFIER_BATCH_SIZE` | `25` | Candidates per LLM call |
| `APKA_BEDROCK_MAX_CANDIDATES_FOR_LLM` | `400` | Total candidates ever sent (regex first) |
| `APKA_ENTROPY_THRESHOLD` | `5.0` | Shannon entropy cutoff for L2 |

### AWS credentials

**Never** put AWS keys in `.env`. Use one of:

1. **Bedrock API key** (`AWS_BEARER_TOKEN_BEDROCK`) — boto3 ≥ 1.40 picks it up
   automatically for `bedrock-runtime`. Best for dev.
2. **IAM Role** (ECS Task / EC2 Instance / Lambda execution). Best for prod.
3. `AWS_PROFILE` referencing `~/.aws/credentials`.

The chosen mode is logged on first scan: `BedrockClient ready: ... auth=bearer_token | sigv4`
and surfaced in `llm_metadata.auth` in the report.

---

## Security notes

- **Raw values are stored.** Once detected, regex/entropy candidates and
  LLM-confirmed secrets keep the raw string in SQLite and render it in the
  report (toggleable via template). This is appropriate for a local analyst
  tool but means the report itself becomes credential-bearing — protect it
  the same way you protect the source APK.
- **Bearer tokens never enter source code or `.env`.** The token lives only
  in your shell rc file (or container env).
- **Uploads & extraction artifacts** live under `data/` (gitignored). The
  pipeline extracts each scan into a `tempfile.TemporaryDirectory`, which is
  wiped after the run; only the original upload + DB row persist.
- **No outbound network** beyond Bedrock and (transitively) AWS auth metadata.
- **`androguard`, `lief`** parse untrusted binaries — run the service with
  least privilege, ideally in a container.

---

## Extending detection

### Add a new secret/PII signature

Drop a YAML rule into `app/signatures/`:

```yaml
rules:
  - id: my_provider_token
    category: my_provider_key
    description: "MyProvider API token"
    pattern: 'mp_(?:live|test)_[A-Za-z0-9]{32}'
    severity: high
```

The scanner auto-discovers any `*.yaml` in that directory on next request.

### Tune the LLM filter

`app/bedrock/prompts.py` contains the system prompts (Korean output by default).
The classifier returns strict JSON; loosen / tighten guidance there.

---

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Upload page + recent scans list |
| `POST` | `/upload` | Multipart upload (`file=@/path/to/app.apk`) |
| `GET` | `/scan/{id}` | HTML report |
| `GET` | `/api/scan/{id}` | Full JSON report |
| `GET` | `/api/scan/{id}/status` | Lightweight status poll |
| `GET` | `/healthz` | Liveness probe |

Example:

```sh
curl -F "file=@/path/to/app.apk" http://127.0.0.1:8000/upload
# → {"scan_id": 1, "sha256": "...", "reused": false, "status": "pending"}

curl http://127.0.0.1:8000/api/scan/1
```

---

## Tech stack

- **FastAPI** + uvicorn (single-worker, in-process `BackgroundTasks` queue)
- **SQLModel** (SQLAlchemy 2 + pydantic) on SQLite
- **androguard 4** for APK parsing
- **lief** for Mach-O parsing
- **boto3 ≥ 1.40** Converse API + Bedrock API key support
- **Jinja2** templates, vanilla CSS (no frontend toolchain)

---

## License

MIT — see `LICENSE` (TBD).
