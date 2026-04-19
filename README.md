# APK / IPA Analyzer

Web-based static analyzer for Android (`.apk`, `.xapk`, `.apks`) and iOS (`.ipa`)
packages. Inspired by the architecture of
[Mobile Security Framework (MobSF)](https://github.com/MobSF/Mobile-Security-Framework-MobSF),
rebuilt from scratch with a thin FastAPI core and **AWS Bedrock (Claude Sonnet)
as a candidate filter** sitting on top of regex + entropy + libsast detectors.

The LLM is intentionally placed at **Layer 3** — it never scans raw binaries.
Cheap pattern stages produce candidate strings / findings; the LLM only decides
which secret/PII candidates are real and surfaces compositional vulnerabilities
that pattern matching alone misses.

---

## Static analysis coverage

### Android (`.apk`, `.xapk`, `.apks`, `.aab`)

| Area | What we check | Module |
|---|---|---|
| **Manifest security** | debuggable, allowBackup, cleartextTraffic, networkSecurityConfig presence, testOnly, exported components without permission, exported provider grant-uri-permission abuse, taskAffinity hijack, high-priority intent filters, weak custom-permission protection level, low min/target SDK | `analyzer/manifest_security.py` |
| **Permission classification** | dangerous / normal / signature / signatureOrSystem / custom / unknown — with KO descriptions and abuse-risk flag for high-impact perms (`SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`, `QUERY_ALL_PACKAGES`, etc.) | `analyzer/permissions_db.py` |
| **Network Security Config** | `network_security_config.xml` parsing — base-config cleartext, custom trust anchors, per-domain cleartext exceptions, pin-set inventory | `analyzer/network_security.py` |
| **Deep links** | `<intent-filter>` with `VIEW`+`BROWSABLE` enumeration: schemes, hosts, path patterns, autoVerify | `analyzer/android_libs.py:deep_links` |
| **Signing certificates** | V1/V2/V3 scheme presence, X.509 subject/issuer/serial/validity, signature & public-key algorithm, SHA-1 / SHA-256 fingerprints, Android **debug-cert detection**, weak hash (MD2/MD5/SHA-1) | `analyzer/android_cert.py` |
| **Tracker / SDK detection** | Built-in starter list of ~38 SDKs (AdMob, Firebase, Crashlytics, Meta, AppsFlyer, Adjust, Branch, Amplitude, Mixpanel, Sentry, Bugsnag, Datadog, OneSignal, Kakao, Naver, LINE, WeChat, TikTok, AppLovin, ironSource, Unity Ads, ...) matched against DEX strings + file paths | `analyzer/trackers.py` |
| **Sensitive API usage** | DEX-string-based detection: `Runtime.exec`, `DexClassLoader`, reflection, `addJavascriptInterface`, `MODE_WORLD_*`, `getDeviceId`/`getSubscriberId`, clipboard, root checks, anti-debug, OkHttp pinning, raw `SSLSocket` | `analyzer/sensitive_api.py` |
| **Code SAST** | YAML-driven libsast scan over `.java/.kt/.smali`. ~26 rules covering insecure TLS / hostname verifier, WebView abuse, weak crypto (MD5/SHA-1/DES/RC4/AES-ECB), low PBKDF2 iterations, static IV, world-readable storage, insecure RNG, hardcoded credentials, log leakage, clipboard listener, screen-capture protection | `analyzer/code_sast.py` + `signatures/sast/android.yaml` |
| **Hardcoded keystores / keys / certs** | File-extension scan inside the APK for `.jks/.bks/.p12/.pfx/.pem/.cer/.crt/.key/.pub/.enc` | `analyzer/hardcoded_files.py` |
| **Native library inventory** | `lib/<abi>/*.so` listing per ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`, ...) with file sizes | `analyzer/android_libs.py` |
| **Network indicators** | URL / email / IPv4 / domain extraction (with private-IP flag, dedup, host extraction from URLs) | `analyzer/url_extractor.py` |
| **L1 regex secrets/PII** | AWS / GCP / GitHub / Slack / Stripe / Twilio / SendGrid / Mailgun / Square / JWT / PEM keys / basic-auth-in-URL / Korean RRN / phone / business no / passport / credit card / Naver / Kakao | `signatures/api_keys.yaml`, `signatures/pii_patterns.yaml` |
| **L2 entropy** | Shannon entropy with configurable threshold (`APKA_ENTROPY_THRESHOLD`, default 5.0) over DEX strings, deduplicated | `analyzer/entropy.py` |
| **L3 LLM filter** | AWS Bedrock Claude Sonnet — JSON-strict candidate classification (`is_real`, `category`, `confidence`, `reasoning`); structural-vulnerability finder with CWE / exploit scenario / remediation; KO executive summary | `bedrock/{client,secret_classifier,structural_analyzer}.py` |

### iOS (`.ipa`)

| Area | What we check | Module |
|---|---|---|
| **Info.plist** | bundle id, version, min OS, supported platforms, URL schemes, NS\*UsageDescription inventory | `analyzer/ios.py` |
| **App Transport Security (ATS)** | `NSAllowsArbitraryLoads`, `NSAllowsArbitraryLoadsInWebContent`, `NSAllowsArbitraryLoadsForMedia`, per-domain `NSExceptionDomains` (cleartext, min TLS, forward-secrecy, includeSubdomains) | `analyzer/ios_ats.py` |
| **Mach-O binary security flags** | PIE, NX heap, stack execution, stack canary, ARC, FairPlay encryption, RPATH presence — via `lief` | `analyzer/ios_binary_sec.py` |
| **Linked frameworks / dylibs** | `<App>.app/Frameworks/*.framework` enumeration + linked library list from Mach-O | `analyzer/ios_ats.py:list_frameworks` |
| **Code SAST** | YAML rules for Swift / ObjC: `UIWebView` deprecated, JS-enabled WebViews, weak crypto (`CC_MD5/CC_SHA1/kCCAlgorithmDES/3DES/RC4/ECB`), `NSLog`/`print`, ATS bypass in code, `UserDefaults` secret storage, jailbreak references, `arc4random`, hardcoded credentials | `signatures/sast/ios.yaml` |
| **Hardcoded keys/certs** | Same extension scan as Android | `analyzer/hardcoded_files.py` |
| **Network indicators** | URL/email/IP/domain extraction over Mach-O `__cstring/__cfstring` + bundle text files | `analyzer/url_extractor.py` |
| **Secrets / structural** | Same L1/L2/L3 pipeline as Android | shared |

### Shared

- **Reports**: HTML (Jinja2) with smart polling (no full-page reload while scanning), persistent `<details>` open state across reloads, raw `key=value` rendering with copy-on-doubleclick.
- **Cost guards**: per-scan Bedrock call budget, per-batch size, hard cap on candidates fed to the LLM (regex hits prioritized over entropy).
- **Bedrock auth**: bearer-token API key (preferred for dev) or SigV4 (IAM Role / `AWS_PROFILE`); auto-detected at runtime, surfaced in report metadata.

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
   ┌─────────────────────────────┼─────────────────────────────┐
   │   STATIC ANALYZERS  (run in single thread, fail-soft)     │
   │   ─ manifest_security      ─ permissions_db                │
   │   ─ network_security       ─ android_libs (libs+deeplinks) │
   │   ─ android_cert           ─ trackers                      │
   │   ─ sensitive_api          ─ hardcoded_files               │
   │   ─ code_sast (libsast)    ─ url_extractor                 │
   │   ─ ios_binary_sec         ─ ios_ats (+ frameworks)        │
   └─────────────────────────────┬─────────────────────────────┘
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
├── main.py                          # FastAPI: upload, report, status API, healthz
├── config.py                        # pydantic-settings (APKA_* env vars)
├── db.py / models.py                # SQLModel + SQLite
├── analyzer/
│   ├── pipeline.py                  # orchestrator (Android / iOS)
│   ├── android.py                   # APK / XAPK / APKS extraction (androguard)
│   ├── android_cert.py              # signing certs (V1/V2/V3, fingerprints, debug detect)
│   ├── android_libs.py              # native lib inventory + deep-link enumeration
│   ├── manifest_security.py         # 12+ manifest security rules
│   ├── network_security.py          # network_security_config.xml parser
│   ├── permissions_db.py            # permission classification DB
│   ├── trackers.py                  # tracker / SDK detection
│   ├── sensitive_api.py             # DEX-string sensitive API detection
│   ├── hardcoded_files.py           # keystore / cert / private-key file scan
│   ├── code_sast.py                 # libsast wrapper
│   ├── ios.py                       # IPA + Mach-O extraction (lief)
│   ├── ios_ats.py                   # ATS analysis + frameworks listing
│   ├── ios_binary_sec.py            # PIE/NX/ARC/canary/encrypted via lief
│   ├── url_extractor.py             # URL / email / IP / domain extraction
│   ├── entropy.py                   # Shannon entropy
│   └── regex_scanner.py             # YAML-driven L1 + key=value extraction
├── bedrock/
│   ├── client.py                    # boto3 Converse API; bearer-token + SigV4 auto
│   ├── prompts.py                   # KO output, JSON-strict
│   ├── secret_classifier.py         # L3 candidate filter
│   └── structural_analyzer.py       # compositional vuln analysis
├── signatures/
│   ├── api_keys.yaml                # cloud / SaaS key patterns
│   ├── pii_patterns.yaml            # PII patterns (Korea-leaning)
│   └── sast/
│       ├── android.yaml             # ~26 Android SAST rules
│       └── ios.yaml                 # ~16 iOS SAST rules
├── templates/                       # Jinja2: upload, report, base
└── static/style.css

tests/                               # pytest unit tests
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

### Tests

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
| `APKA_BEDROCK_CACHE_ENABLED` | `true` | SHA-256 file cache for LLM responses |
| `APKA_MAX_CONCURRENT_SCANS` | `2` | In-process concurrent-scan semaphore |
| `APKA_APPLINK_VERIFY` | `false` | Fetch `/.well-known/assetlinks.json` (network) |

### AWS credentials

**Never** put AWS keys in `.env`. Use one of:

1. **Bedrock API key** (`AWS_BEARER_TOKEN_BEDROCK`) — boto3 ≥ 1.40 picks it up
   automatically for `bedrock-runtime`. Best for dev.
2. **IAM Role** (ECS Task / EC2 Instance / Lambda execution). Best for prod.
3. `AWS_PROFILE` referencing `~/.aws/credentials`.

The chosen mode is logged on first scan: `BedrockClient ready: ... auth=bearer_token | sigv4`
and surfaced in `llm_metadata.auth` in the report.

---

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Upload page + recent scans list |
| `POST` | `/upload` | Multipart upload (`file=@/path/to/app.apk`) |
| `GET` | `/scan/{id}` | HTML report |
| `GET` | `/api/scan/{id}` | Full JSON report (all analyzer outputs) |
| `GET` | `/api/scan/{id}/status` | Lightweight status poll |
| `GET` | `/scan/{id}/export.html` | Self-contained HTML (CSS inlined, JS-free) |
| `GET` | `/scan/{id}/export.md` | Markdown report download |
| `GET` | `/scan/{id}/export.sarif` | SARIF v2.1.0 JSON |
| `GET` | `/scan/{id}/export.csv` | One-row-per-finding CSV |
| `GET` | `/scan/{id}/export.pdf` | PDF (requires `weasyprint`) |
| `GET` | `/healthz` | Liveness probe (also reports `pdf_available`) |

```sh
curl -F "file=@/path/to/app.apk" http://127.0.0.1:8000/upload
# → {"scan_id": 1, "sha256": "...", "reused": false, "status": "pending"}
curl http://127.0.0.1:8000/api/scan/1 | jq .
```

---

## Security notes

- **Raw values are stored.** Once detected, regex/entropy candidates and
  LLM-confirmed secrets keep the raw string in SQLite and render it in the
  report. This is appropriate for a local analyst tool but means the report
  itself becomes credential-bearing — protect it the same way you protect the
  source APK.
- **Bearer tokens never enter source code or `.env`.** The token lives only
  in your shell rc file (or container env).
- **Uploads & extraction artifacts** live under `data/` (gitignored). The
  pipeline extracts each scan into a `tempfile.TemporaryDirectory`, which is
  wiped after the run; only the original upload + DB row persist.
- **No outbound network** beyond Bedrock and (transitively) AWS auth metadata.
- **`androguard`, `lief`** parse untrusted binaries — run the service with
  least privilege, ideally in a container.

---

## Phase 3 additions

The following items were closed in Phase 3:

- [x] **Source ZIP analysis** — `analyzer/source_zip.py`; auto-detects Android / iOS / mixed via marker files; runs SAST + dep parsing + indicator extraction
- [x] **AAB (bundletool) input** — synthesises a base APK from `base/manifest` + `base/dex` so androguard can parse it
- [x] **AppX / MSIX (Windows)** — `analyzer/appx.py`; identity, capabilities (with risky-cap flagging), dependencies, applications
- [x] **iOS embedded.mobileprovision** — `analyzer/provisioning_profile.py`; UUID, team, validity, devices, entitlements, distribution type heuristic
- [x] **iOS multi-arch Mach-O** — every FAT slice inspected; aggregated flags reported
- [x] **strings.xml structured analysis** — parses every `res/values*/strings.xml`; flags suspicious key names
- [x] **Permission ↔ code mapping** — built-in DB; reports declared-but-unused (over-privileged) and used-but-undeclared (runtime-risk) sets
- [x] **Gradle / Podfile / Cartfile / Package.swift dependency parsing** — `analyzer/dependencies.py`
- [x] **App-link (assetlinks.json) HTTP verification** — opt-in via `APKA_APPLINK_VERIFY=true` (off by default to keep scans hermetic)
- [x] **Hardcoded URL/email/IP/domain → source-file mapping** — every indicator carries its source labels
- [x] **MASVS / OWASP Mobile Top 10 risk dashboard** — aggregated severity + composite score (0-100) on every report
- [x] **NIAP / DoD compliance rule pack** — `signatures/sast/niap.yaml`
- [x] **SAST rule pack expansion** — Android 26 → 50, iOS 16 → 32, plus 10 NIAP rules
- [x] **Larger tracker DB** — JSON-backed, ~100 trackers across ad / analytics / attribution / crash / performance / push / engagement / payment / mapping / social
- [x] **Bedrock response cache** — SHA-256-keyed file cache under `data/bedrock_cache/`; configurable via `APKA_BEDROCK_CACHE_ENABLED`
- [x] **Concurrent-scan semaphore** — `APKA_MAX_CONCURRENT_SCANS` (default 2) caps in-flight heavy scans
- [x] **Markdown export** — `GET /scan/{id}/export.md`
- [x] **SARIF v2.1.0 export** — `GET /scan/{id}/export.sarif` (CI / GitHub code-scanning compatible)
- [x] **CSV export** — `GET /scan/{id}/export.csv` (one row per finding)
- [x] **PDF export** — `GET /scan/{id}/export.pdf` via `weasyprint` (graceful 503 if not installed; print CSS also lets the browser save as PDF)

### Still deferred

Out of scope for this project (separate tooling, kept out by design):

- Dynamic instrumentation (Frida), emulator / device control, network proxying
- Malware signature lookup (VT, Quark, Abuse)
- Domain reputation / threat-intel enrichment

Operations / authentication features (intended to be added at deployment time):

- REST API token authentication (currently open; trusted local-use only)
- User / session authentication (no SSO)
- Scan-management UI (delete, manual re-run buttons)

---

## Tech stack

- **FastAPI** + uvicorn (single-worker, in-process `BackgroundTasks` queue)
- **SQLModel** (SQLAlchemy 2 + pydantic) on SQLite
- **androguard 4** for APK parsing
- **lief** for Mach-O parsing
- **libsast** for YAML-driven SAST
- **boto3 ≥ 1.40** Converse API + Bedrock API key support
- **Jinja2** templates, vanilla CSS (no frontend toolchain)

---

## License

This project is MIT licensed — see [`LICENSE`](LICENSE).

### License matrix

| Component | License | Shipped with source tree? | Notes |
|---|---|---|---|
| `app/**/*.py`, templates, CSS, `docker-compose.yml`, `Dockerfile`, `README.md`, `LICENSE` | **MIT** | ✅ yes | This project's code |
| `app/signatures/api_keys.yaml`, `app/signatures/pii_patterns.yaml` | **MIT** | ✅ yes | Authored for this project |
| `app/signatures/sast/android.yaml`, `android_extra.yaml`, `ios.yaml`, `ios_extra.yaml`, `niap.yaml` | **MIT** | ✅ yes | Authored for this project (patterns themselves — common security idioms documented in OWASP / CWE — are not copyrightable) |
| `app/signatures/trackers_db.json` (curated baseline, prefixed by vendor IDs) | **MIT** | ✅ yes | Authored for this project |
| `app/signatures/trackers_db.json` (entries with `_source: "exodus"`, added by `apka update-trackers`) | Exodus Privacy terms | ✅ yes (attribution in file) | Exodus publishes its data under its own terms — see their site |
| `app/signatures/sast/mobsf_*.yaml` (only present after `apka update-rules`) | **GPL-3.0** | ❌ `.gitignore`d | Downloaded from MobSF on demand; each file carries an attribution header |
| Python dependencies (FastAPI, uvicorn, SQLModel, boto3, androguard, lief, libsast, tldextract, certifi, pyyaml, jinja2, pydantic-settings) | various (MIT / Apache / BSD / LGPL) | ❌ installed via pip | See each package |

### GPL-3.0 consent for `update-rules`

The first real (non-`--dry-run`) invocation of `apka update-rules` requires
`--agree-gpl-3`:

```sh
apka update-rules --pack android --dry-run          # OK, no consent needed
apka update-rules --pack android                    # refuses with GPL notice
apka update-rules --pack android --agree-gpl-3      # records consent + syncs
apka update-rules --pack ios                        # subsequent runs honor stored consent
```

Consent is cached at `data/.gpl_consent`; delete that file to revoke.

### Redistribution guidance

| Action | GPL-3.0 impact |
|---|---|
| Running scans locally / on your CI | None — not a distribution |
| Hosting the web UI as an internal SaaS | None (not "conveying" per GPL-3.0) |
| Shipping binaries / Docker images **without** `mobsf_*.yaml` files | Remains MIT-only |
| Shipping binaries / Docker images **with** `mobsf_*.yaml` files | Combined work becomes GPL-3.0 — you must publish the complete source under GPL-3.0 |

This guidance is informational, not legal advice. If you plan to
redistribute publicly, consult a lawyer.
