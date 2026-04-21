# APK / IPA Analyzer

Android (`.apk`, `.xapk`, `.apks`, `.aab`) · iOS (`.ipa`) · Windows (`.appx` /
`.msix` / `.appxbundle`) · 소스 ZIP 아카이브를 대상으로 하는 **웹 기반 정적
보안 분석 도구**입니다.
[Mobile Security Framework (MobSF)](https://github.com/MobSF/Mobile-Security-Framework-MobSF)의
아키텍처에서 영감을 받아, 얇은 FastAPI 코어 위에 **LLM 기반 후보 필터(L3)**를
정규식(L1) · 엔트로피(L2) · libsast SAST 위에 얹어 재구현했습니다.

LLM은 의도적으로 **파이프라인의 맨 마지막 레이어**에 배치되어 있어 원본
바이너리를 직접 스캔하지 않습니다. 값싼 패턴 단계에서 후보 문자열과 finding을
생성한 뒤, LLM은 그 후보 중 실제 위협을 분류하고 패턴 매칭만으로는 놓치는
**조합형(compositional) 취약점**을 찾아냅니다.

> **v1.1 주요 변경**
> - LLM 백엔드 추상화 — **AWS Bedrock · OpenAI · Anthropic** 3가지 프로바이더 지원
> - **부분/풀 LLM 스캔 모드** — 업로드 시 선택 가능 (풀 모드는 후보 전체를 LLM에 전달)
> - UI 전면 개편 — 드래그앤드롭 업로드, 모던 타이포그래피, 상태 Pill + 애니메이션

---

## 정적 분석 커버리지

### Android (`.apk`, `.xapk`, `.apks`, `.aab`)

| 영역 | 점검 항목 | 모듈 |
|---|---|---|
| **매니페스트 보안** | debuggable, allowBackup, cleartextTraffic, networkSecurityConfig 존재 여부, testOnly, permission 없이 export된 컴포넌트, exported provider의 grant-uri-permission 남용, taskAffinity 하이재킹, 고우선순위 intent filter, 약한 custom-permission protectionLevel, 낮은 min/target SDK | `analyzer/manifest_security.py` |
| **권한 분류** | dangerous / normal / signature / signatureOrSystem / custom / unknown — 한국어 설명 + 고위험 권한(`SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`, `QUERY_ALL_PACKAGES` 등)에 abuse-risk 플래그 | `analyzer/permissions_db.py` |
| **Network Security Config** | `network_security_config.xml` 파싱 — base-config cleartext, custom trust anchor, per-domain cleartext 예외, pin-set 인벤토리 | `analyzer/network_security.py` |
| **딥링크** | `VIEW`+`BROWSABLE` 조합 `<intent-filter>` 열거 — scheme, host, pathPattern, autoVerify | `analyzer/android_libs.py:deep_links` |
| **서명 인증서** | V1/V2/V3 스킴 존재, X.509 subject/issuer/serial/validity, 서명 · 공개키 알고리즘, SHA-1 / SHA-256 지문, Android **디버그 인증서 탐지**, 약한 해시(MD2/MD5/SHA-1) | `analyzer/android_cert.py` |
| **Tracker / SDK 탐지** | JSON DB 기반 약 100개 SDK (AdMob, Firebase, Crashlytics, Meta, AppsFlyer, Adjust, Branch, Amplitude, Mixpanel, Sentry, Bugsnag, Datadog, OneSignal, Kakao, Naver, LINE, WeChat, TikTok, AppLovin, ironSource, Unity Ads …) — DEX 문자열 + 파일 경로 매칭 | `analyzer/trackers.py` |
| **민감 API 사용** | DEX 문자열 기반 탐지 — `Runtime.exec`, `DexClassLoader`, reflection, `addJavascriptInterface`, `MODE_WORLD_*`, `getDeviceId` / `getSubscriberId`, clipboard, 루트 체크, anti-debug, OkHttp pinning, raw `SSLSocket` | `analyzer/sensitive_api.py` |
| **코드 SAST** | YAML 기반 libsast 스캔 (`.java/.kt/.smali`). 불안전 TLS · hostname verifier, WebView 남용, 약한 암호(MD5/SHA-1/DES/RC4/AES-ECB), 낮은 PBKDF2 iteration, static IV, world-readable 저장, 불안전 RNG, 하드코딩 자격증명, 로그 유출, clipboard listener, 캡처 방지 — Android 50+ / iOS 32+ / NIAP 10 룰 | `analyzer/code_sast.py` + `signatures/sast/*.yaml` |
| **하드코딩 키스토어 / 키 / 인증서** | APK 내부 파일 확장자 스캔 — `.jks/.bks/.p12/.pfx/.pem/.cer/.crt/.key/.pub/.enc` | `analyzer/hardcoded_files.py` |
| **네이티브 라이브러리 인벤토리** | `lib/<abi>/*.so` ABI별 목록 (`arm64-v8a`, `armeabi-v7a`, `x86_64` …) + 파일 크기 | `analyzer/android_libs.py` |
| **네트워크 지표** | URL / email / IPv4 / 도메인 추출 — 사설 IP 플래그, 중복 제거, URL에서 호스트 자동 추출 | `analyzer/url_extractor.py` |
| **ARSC resolver 기반 매니페스트 해석** | `@7F...` 리소스 참조를 ARSC에서 실제 값으로 resolve → meta-data에 숨겨진 비밀키 탐지, FileProvider 경로, 백업 정책, `<queries>`, `stamp`, multi-process 컴포넌트 | `analyzer/arsc_resolver.py` 외 |
| **L1 정규식 secrets / PII** | AWS / GCP / GitHub / Slack / Stripe / Twilio / SendGrid / Mailgun / Square / JWT / PEM 키 / basic-auth-in-URL / 주민등록번호 / 휴대폰 / 사업자번호 / 여권번호 / 신용카드 / 네이버 / 카카오 | `signatures/api_keys.yaml`, `signatures/pii_patterns.yaml` |
| **L2 엔트로피** | Shannon 엔트로피 — 임계값 조정 가능 (`APKA_ENTROPY_THRESHOLD`, 기본 5.0), DEX 문자열 대상, 중복 제거 | `analyzer/entropy.py` |
| **L3 LLM 필터** | Bedrock / OpenAI / Anthropic — JSON 엄격 반환 후보 분류(`is_real`, `category`, `confidence`, `reasoning`), 구조적 취약점 탐지(CWE / 공격 시나리오 / 조치), 한국어 경영진 요약 | `llm/{client,secret_classifier,structural_analyzer}.py` |

### iOS (`.ipa`)

| 영역 | 점검 항목 | 모듈 |
|---|---|---|
| **Info.plist** | bundle id, version, min OS, supported platforms, URL 스킴, NS\*UsageDescription 인벤토리 | `analyzer/ios.py` |
| **App Transport Security (ATS)** | `NSAllowsArbitraryLoads`, `NSAllowsArbitraryLoadsInWebContent`, `NSAllowsArbitraryLoadsForMedia`, 도메인별 `NSExceptionDomains` (cleartext, 최소 TLS, PFS, includeSubdomains) | `analyzer/ios_ats.py` |
| **Mach-O 바이너리 보안 플래그** | PIE, NX heap, stack execution, stack canary, ARC, FairPlay 암호화, RPATH — `lief` 기반, multi-arch FAT slice 모두 검사 | `analyzer/ios_binary_sec.py` |
| **링크된 프레임워크 / dylib** | `<App>.app/Frameworks/*.framework` 열거 + Mach-O 링크 라이브러리 목록 | `analyzer/ios_ats.py:list_frameworks` |
| **코드 SAST** | Swift / ObjC YAML 룰 — `UIWebView` deprecated, JS-enabled WebView, 약한 암호(`CC_MD5/CC_SHA1/DES/3DES/RC4/ECB`), `NSLog`/`print`, 코드 레벨 ATS 우회, `UserDefaults` 비밀 저장, 탈옥 감지, `arc4random`, 하드코딩 자격증명 | `signatures/sast/ios.yaml` |
| **Provisioning Profile** | UUID, team, 유효기간, 프로비저닝된 디바이스, entitlement, distribution type 휴리스틱 | `analyzer/provisioning_profile.py` |
| **하드코딩 키 / 인증서** | Android와 동일한 확장자 스캔 | `analyzer/hardcoded_files.py` |
| **네트워크 지표** | Mach-O `__cstring/__cfstring` + 번들 텍스트 파일에서 URL / email / IP / 도메인 추출 | `analyzer/url_extractor.py` |
| **Secrets / 구조 분석** | Android와 동일한 L1 / L2 / L3 파이프라인 | shared |

### 소스 ZIP · Windows AppX / MSIX

- **소스 ZIP** (`.zip`): marker 파일로 Android / iOS / mixed 자동 감지 → SAST + 의존성 파싱 + 지표 추출
- **AAB (bundletool)**: `base/manifest` + `base/dex`로부터 임시 base APK 합성 후 androguard로 파싱
- **AppX / MSIX** (`analyzer/appx.py`): identity, capabilities (위험 capability 플래그), dependencies, applications

### 공통

- **리포트**: Jinja2 HTML + 스마트 폴링 (스캔 중 전체 새로고침 없이 상태 갱신), `<details>` 접힘 상태 세션 저장, 원본 `key=value`는 더블클릭 복사 지원
- **비용 가드**: 스캔당 LLM 호출 예산, 배치 사이즈, LLM에 넣는 후보 수 하드 캡 (정규식 우선, 엔트로피가 잔여분 채움) — **풀 모드에서는 자동으로 예산 상향**
- **다중 LLM 프로바이더**: Bedrock (bearer-token / SigV4), OpenAI (Bearer), Anthropic (x-api-key) — 프로바이더별 응답 캐시 분리

---

## 아키텍처

```
┌──────────────────────────────────────────────────────────────────┐
│ Browser → FastAPI /upload → SHA-256 dedupe → BackgroundTask      │
│         (llm_mode: partial | full 선택)                          │
└────────────────────────────────┬─────────────────────────────────┘
                                 │
                ┌────────────────┴────────────────┐
                │  EXTRACT                         │
                │  ── .xapk/.apks → unzip → base   │
                │  ── .apk/.aab   → androguard     │
                │  ── .ipa        → unzip + lief   │
                │  ── .appx/.msix → unzip + AppX   │
                │  ── .zip source → auto-detect    │
                └────────────────┬────────────────┘
                                 │
   ┌─────────────────────────────┼─────────────────────────────┐
   │   STATIC ANALYZERS  (single thread, fail-soft)            │
   │   ─ manifest_security      ─ permissions_db                │
   │   ─ network_security       ─ android_libs (libs+deeplinks) │
   │   ─ android_cert           ─ trackers                      │
   │   ─ sensitive_api          ─ hardcoded_files               │
   │   ─ code_sast (libsast)    ─ url_extractor                 │
   │   ─ ios_binary_sec         ─ ios_ats (+ frameworks)        │
   │   ─ arsc_resolver          ─ backup_rules / file_provider  │
   └─────────────────────────────┬─────────────────────────────┘
                                 │
                ┌────────────────┴────────────────┐
                │  L1 REGEX     L2 ENTROPY         │
                │  (YAML rules) (Shannon, dedup)   │
                └────────────────┬────────────────┘
                                 │ partial: regex 우선 → 400 cap
                                 │ full:    전체 후보, 예산 자동 상향
                ┌────────────────┴────────────────┐
                │  L3 LLM  (Bedrock / OpenAI /     │
                │          Anthropic — 택1)         │
                │  ── secret_classifier (batched)  │
                │  ── structural_analyzer          │
                └────────────────┬────────────────┘
                                 │
                ┌────────────────┴────────────────┐
                │  SQLModel persist → HTML / JSON  │
                └──────────────────────────────────┘
```

### 디렉터리 구조

```
app/
├── main.py                          # FastAPI: upload, report, status API, healthz
├── config.py                        # pydantic-settings (APKA_* 환경변수)
├── db.py / models.py                # SQLModel + SQLite (+ 가벼운 자동 마이그레이션)
├── analyzer/
│   ├── pipeline.py                  # 오케스트레이터 (Android / iOS / Windows / source)
│   ├── android.py                   # APK / XAPK / APKS 추출 (androguard)
│   ├── android_cert.py              # 서명 인증서 (V1/V2/V3, 지문, debug 탐지)
│   ├── android_libs.py              # 네이티브 라이브러리 + 딥링크
│   ├── manifest_security.py         # 12+ 매니페스트 보안 룰
│   ├── network_security.py          # network_security_config.xml 파서
│   ├── permissions_db.py            # 권한 분류 DB
│   ├── perm_code_mapping.py         # 권한↔코드 매핑 (over/under-privileging)
│   ├── arsc_resolver.py             # ARSC resolver — @7F... → 실제 값
│   ├── backup_rules.py              # dataExtractionRules / fullBackupContent
│   ├── file_provider.py             # FileProvider 경로 분석
│   ├── trackers.py                  # SDK / tracker 탐지
│   ├── sensitive_api.py             # DEX 기반 민감 API
│   ├── hardcoded_files.py           # keystore / cert / key 스캔
│   ├── code_sast.py                 # libsast 래퍼
│   ├── ios.py                       # IPA + Mach-O 추출 (lief)
│   ├── ios_ats.py                   # ATS + frameworks 목록
│   ├── ios_binary_sec.py            # PIE/NX/ARC/canary/encrypted
│   ├── provisioning_profile.py      # embedded.mobileprovision 파싱
│   ├── appx.py                      # Windows AppX / MSIX
│   ├── source_zip.py                # 소스 ZIP 자동 감지
│   ├── dependencies.py              # Gradle / Podfile / Cartfile / SPM
│   ├── applink.py                   # /.well-known/assetlinks.json 검증 (opt-in)
│   ├── strings_xml.py               # strings.xml 의심 키 탐지
│   ├── url_extractor.py             # URL / email / IP / 도메인 추출
│   ├── entropy.py                   # Shannon 엔트로피
│   ├── scoring.py                   # MASVS / OWASP MT10 + composite score
│   └── regex_scanner.py             # YAML 기반 L1 + key=value 추출
├── llm/
│   ├── client.py                    # 프로바이더 비종속 LLMClient facade
│   ├── bedrock_backend.py           # AWS Bedrock Converse API
│   ├── openai_backend.py            # OpenAI Chat Completions
│   ├── anthropic_backend.py         # Anthropic Messages API
│   ├── _http.py                     # 공용 urllib 래퍼
│   ├── cache.py                     # SHA-256 파일 캐시 (provider-tagged)
│   ├── prompts.py                   # 한국어 반환, JSON-strict
│   ├── secret_classifier.py         # L3 후보 필터
│   └── structural_analyzer.py       # 조합형 취약점 분석
├── output/                          # HTML / Markdown / SARIF / CSV / PDF export
├── signatures/
│   ├── api_keys.yaml                # 클라우드 / SaaS 키 패턴
│   ├── pii_patterns.yaml            # PII 패턴 (한국 중심)
│   ├── trackers_db.json             # tracker / SDK DB (~100 entries)
│   └── sast/
│       ├── android.yaml · android_extra.yaml
│       ├── ios.yaml     · ios_extra.yaml
│       └── niap.yaml                # NIAP / DoD 룰팩
├── templates/                       # Jinja2: upload, report, base
└── static/style.css                 # 모던 테마 (CSS 토큰, 드롭 존, Pill 배지)

tests/                               # pytest 유닛 테스트
```

---

## 빠른 시작

### 로컬 (macOS / Linux)

```sh
# 1. Python 3.11+
python3 --version    # >=3.11

# 2. 설치
python3 -m venv .venv
.venv/bin/pip install -e .

# 3. LLM 프로바이더 선택 (택 1)
#    a) AWS Bedrock (bearer token)
export AWS_BEARER_TOKEN_BEDROCK="<your_ABSK_key>"
export APKA_LLM_PROVIDER=bedrock   # (기본값)

#    b) Anthropic API 키 직접 사용
export APKA_LLM_PROVIDER=anthropic
export APKA_ANTHROPIC_API_KEY="sk-ant-..."

#    c) OpenAI API 키 사용
export APKA_LLM_PROVIDER=openai
export APKA_OPENAI_API_KEY="sk-..."

# 4. 구동
./run.sh                                         # uvicorn --reload
# 또는
.venv/bin/uvicorn app.main:app --port 8000

# 5. 열기
open http://127.0.0.1:8000
```

### 사용 흐름

1. 브라우저에서 `http://127.0.0.1:8000/` 접속
2. 업로드 존에 파일을 **드래그앤드롭** (또는 클릭해서 선택)
3. **LLM 스캔 모드** 선택:
   - ⚡ **부분 스캔** (기본): 상위 400 후보만 LLM에 전달, 최대 30 call — 빠르고 비용 예측 가능
   - ✦ **풀 스캔**: 모든 후보를 LLM에 전달, 호출 한도 자동 상향 — 더 많은 finding 가능, 시간·비용 증가
4. "분석 시작" → 스캔이 끝나면 리포트 페이지로 이동
5. 이미 부분 모드로 스캔된 파일을 풀 모드로 다시 돌리려면 리포트 페이지의 **✦ 풀 스캔으로 재분석** 버튼 사용

### Docker

```sh
docker compose up --build
# AWS_BEARER_TOKEN_BEDROCK, ~/.aws, APKA_* 환경변수를 호스트에서 전달.
# 프로덕션에선 ~/.aws 마운트 대신 IAM Task Role 사용을 권장.
```

### 테스트

```sh
.venv/bin/pytest tests/
```

---

## 설정

모든 값은 `APKA_` 접두가 붙은 환경변수로 읽힙니다 (`.env` 파일 또는 쉘).

### 공용 LLM 설정

| 변수 | 기본값 | 설명 |
|---|---|---|
| `APKA_LLM_ENABLED` | `true` | `false`로 두면 LLM 단계 전체를 건너뜀 |
| `APKA_LLM_PROVIDER` | `bedrock` | `bedrock` / `openai` / `anthropic` 중 택 1 |
| `APKA_LLM_MAX_TOKENS` | `4096` | 응답당 토큰 상한 |
| `APKA_LLM_TEMPERATURE` | `0.1` | JSON 결정성을 위해 낮게 유지 |
| `APKA_LLM_TIMEOUT_SECONDS` | `60` | 호출당 read timeout |
| `APKA_LLM_PER_SCAN_BUDGET_CALLS` | `30` | 부분 모드 호출 한도 (풀 모드는 필요한 만큼 자동 상향) |
| `APKA_LLM_CLASSIFIER_BATCH_SIZE` | `25` | LLM 한 번에 넘기는 후보 수 |
| `APKA_LLM_MAX_CANDIDATES_FOR_LLM` | `400` | 부분 모드에서 LLM에 전달할 후보 총량 |
| `APKA_LLM_CACHE_ENABLED` | `true` | SHA-256 키 파일 캐시 (`data/llm_cache/`) |

### Bedrock 전용

| 변수 | 기본값 | 설명 |
|---|---|---|
| `APKA_BEDROCK_REGION` | `us-east-1` | 추론 프로파일 리전 |
| `APKA_BEDROCK_MODEL_ID` | `us.anthropic.claude-sonnet-4-5-20250929-v1:0` | Cross-region inference profile ID |
| `APKA_BEDROCK_MAX_RETRIES` | `3` | botocore adaptive retry |

인증은 다음 중 하나를 자동 감지합니다:

1. **Bedrock API key** (`AWS_BEARER_TOKEN_BEDROCK`) — boto3 ≥ 1.40이 자동 사용. 개발용으로 권장.
2. **IAM Role** (ECS Task / EC2 / Lambda) — 프로덕션용 권장.
3. `AWS_PROFILE` → `~/.aws/credentials`.

### OpenAI 전용

| 변수 | 기본값 | 설명 |
|---|---|---|
| `APKA_OPENAI_API_KEY` | (없음, 필수) | 환경변수로만 주입 — 파일에 커밋 금지 |
| `APKA_OPENAI_MODEL` | `gpt-4o` | 모델 ID |
| `APKA_OPENAI_BASE_URL` | `https://api.openai.com/v1` | Azure / 프록시 게이트웨이로 변경 가능 (이 경우 `response_format=json_object` 자동 재시도) |

### Anthropic 전용

| 변수 | 기본값 | 설명 |
|---|---|---|
| `APKA_ANTHROPIC_API_KEY` | (없음, 필수) | 환경변수로만 주입 |
| `APKA_ANTHROPIC_MODEL` | `claude-sonnet-4-5-20250929` | 모델 ID |
| `APKA_ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | 자가 호스팅 게이트웨이 사용 시 변경 |
| `APKA_ANTHROPIC_API_VERSION` | `2023-06-01` | `anthropic-version` 헤더 |

### 기타 공용

| 변수 | 기본값 | 설명 |
|---|---|---|
| `APKA_APP_NAME` | `APK / IPA Analyzer` | 탭 제목 |
| `APKA_DATA_DIR` | `./data` | 업로드 + SQLite 저장소 |
| `APKA_DB_URL` | `sqlite:///./data/apka.db` | Postgres로 교체 가능 |
| `APKA_MAX_UPLOAD_MB` | `500` | 업로드 크기 상한 |
| `APKA_ENTROPY_THRESHOLD` | `5.0` | L2 엔트로피 컷오프 |
| `APKA_MAX_CONCURRENT_SCANS` | `2` | 동시 스캔 세마포어 |
| `APKA_APPLINK_VERIFY` | `false` | `/.well-known/assetlinks.json` 실제 fetch (네트워크 사용) |

> **레거시 호환**: 기존 `APKA_BEDROCK_ENABLED`, `APKA_BEDROCK_MAX_TOKENS`,
> `APKA_BEDROCK_PER_SCAN_BUDGET_CALLS` 등 레거시 키를 그대로 두어도 자동으로
> 새 `APKA_LLM_*` 필드에 매핑됩니다. 기존 `.env` 파일을 수정하지 않아도 됩니다.

---

## API

| 메서드 | 경로 | 설명 |
|---|---|---|
| `GET` | `/` | 업로드 페이지 + 최근 스캔 목록 |
| `POST` | `/upload` | Multipart 업로드 (`file=@app.apk`, `llm_mode=partial|full`) |
| `GET` | `/scan/{id}` | HTML 리포트 |
| `GET` | `/api/scan/{id}` | 전체 JSON 리포트 |
| `GET` | `/api/scan/{id}/status` | 경량 상태 폴링 |
| `POST` | `/scan/{id}/rescan?llm_mode=full` | 저장된 업로드로 재분석 (모드 변경 가능) |
| `GET` | `/scan/{id}/export.html` | 오프라인 HTML (CSS inline, JS 없음) |
| `GET` | `/scan/{id}/export.md` | Markdown |
| `GET` | `/scan/{id}/export.sarif` | SARIF v2.1.0 |
| `GET` | `/scan/{id}/export.csv` | 발견 1건당 1행 CSV |
| `GET` | `/scan/{id}/export.pdf` | PDF (`weasyprint` 설치 시) |
| `GET` | `/healthz` | Liveness + `pdf_available` |

```sh
# 부분 스캔 (기본)
curl -F "file=@/path/to/app.apk" http://127.0.0.1:8000/upload
# → {"scan_id": 1, "sha256": "...", "reused": false, "status": "pending", "llm_mode": "partial"}

# 풀 스캔
curl -F "file=@/path/to/app.apk" -F "llm_mode=full" http://127.0.0.1:8000/upload

# 이미 스캔된 id를 풀 모드로 재분석
curl -X POST "http://127.0.0.1:8000/scan/1/rescan?llm_mode=full"

# 전체 결과 JSON
curl http://127.0.0.1:8000/api/scan/1 | jq .
```

---

## 보안 주의사항

- **원본 값이 저장됩니다.** 일단 탐지된 정규식·엔트로피 후보 및 LLM이 확정한
  secret은 원본 문자열 그대로 SQLite에 남고 리포트에 렌더됩니다. 로컬 분석가
  도구로서는 적절한 trade-off지만, **리포트 파일 자체가 자격증명을 담는다는 점을
  명심**하고 원본 APK와 동일한 수준으로 보호해야 합니다.
- **API 키 / bearer 토큰은 소스나 `.env`에 커밋하지 않습니다.** 쉘 rc 파일이나
  컨테이너 환경변수에서만 주입하세요.
- **업로드 및 추출 산출물**은 `data/` 아래에 저장됩니다 (gitignore됨). 각 스캔은
  `tempfile.TemporaryDirectory`로 추출되며 실행 후 삭제됩니다 — 원본 업로드와
  DB 레코드만 영속 저장됩니다.
- **외부 네트워크 호출**은 선택한 LLM 프로바이더 + (opt-in) app-link 검증 외에는
  없습니다. `APKA_APPLINK_VERIFY=false` 기본값을 유지하면 스캔은 hermetic합니다.
- **`androguard`, `lief`는 신뢰할 수 없는 바이너리를 파싱**합니다. 최소 권한으로,
  가능하면 컨테이너 안에서 실행하세요.

---

## 리포트 export

| 포맷 | 용도 |
|---|---|
| **HTML** (web) | 기본 뷰, 폴링·토글 JS 포함 |
| **HTML** (`export.html`) | CSS 인라인 + JS 제거 — 오프라인 공유/아카이브 |
| **Markdown** | CI 로그 · 이슈 트래커 붙여넣기 용 |
| **SARIF v2.1.0** | GitHub code-scanning / 다른 SARIF 뷰어 호환 |
| **CSV** | 발견 1건당 1행, 스프레드시트 분석 |
| **PDF** | `weasyprint` 설치 시 — 미설치면 503 (프린트 CSS로 브라우저 "PDF로 저장"도 가능) |

---

## MASVS / OWASP Mobile Top 10 대시보드

모든 리포트 상단에 **composite score (0–100, 낮을수록 위험)** + 심각도 카운트
+ OWASP M1~M10 분류 + MASVS 매핑이 자동 집계됩니다. 가중치:

```
critical 10.0 · high 7.0 · medium 4.0 · warning 4.0 · low 1.5 · info 0.5
```

---

## 기술 스택

- **FastAPI** + uvicorn (단일 워커, 인프로세스 `BackgroundTasks`)
- **SQLModel** (SQLAlchemy 2 + pydantic) on SQLite
- **androguard 4** — APK 파싱
- **lief** — Mach-O 파싱
- **libsast** — YAML 기반 SAST
- **boto3 ≥ 1.40** — Bedrock Converse API + bearer-token 지원
- **urllib 표준 라이브러리** — OpenAI / Anthropic 백엔드 (외부 HTTP 의존성 無)
- **Jinja2** + 순수 CSS (프론트엔드 툴체인 없음), Inter + JetBrains Mono 웹폰트

---

## 범위 밖 기능

본 프로젝트의 설계에서 의도적으로 제외된 항목:

- 동적 계측 (Frida), 에뮬레이터 / 디바이스 제어, 네트워크 프록시
- 악성코드 시그니처 룩업 (VT, Quark, Abuse)
- 도메인 평판 / threat-intel 연동

배포 시 추가가 예상되는 운영 기능:

- REST API 토큰 인증 (현재는 로컬 신뢰 사용 전제로 미구현)
- 사용자 / 세션 인증 (SSO 없음)
- 스캔 관리 UI (삭제, 수동 재실행 버튼 — 일부는 이미 제공)

---

## 라이선스

본 프로젝트는 **MIT 라이선스**입니다 — [`LICENSE`](LICENSE) 참조.

### 구성 요소별 라이선스 매트릭스

| 구성 요소 | 라이선스 | 소스 트리에 포함? | 비고 |
|---|---|---|---|
| `app/**/*.py`, 템플릿, CSS, `docker-compose.yml`, `Dockerfile`, `README.md`, `LICENSE` | **MIT** | ✅ | 본 프로젝트 코드 |
| `app/signatures/api_keys.yaml`, `app/signatures/pii_patterns.yaml` | **MIT** | ✅ | 본 프로젝트에서 작성 |
| `app/signatures/sast/android*.yaml`, `ios*.yaml`, `niap.yaml` | **MIT** | ✅ | 본 프로젝트에서 작성 (패턴 자체 — OWASP / CWE에서 공유되는 보안 이디엄 — 은 저작권 대상 아님) |
| `app/signatures/trackers_db.json` (본 프로젝트 baseline) | **MIT** | ✅ | 본 프로젝트에서 작성 |
| `app/signatures/trackers_db.json` (`_source: "exodus"` 항목) | Exodus Privacy 약관 | ✅ (파일 내 귀속 표기) | Exodus 자체 약관 — 해당 사이트 참조 |
| `app/signatures/sast/mobsf_*.yaml` (`apka update-rules` 실행 시에만 존재) | **GPL-3.0** | ❌ (`.gitignore`) | MobSF에서 on-demand 다운로드, 파일마다 귀속 헤더 포함 |
| Python 의존성 (FastAPI, uvicorn, SQLModel, boto3, androguard, lief, libsast, tldextract, certifi, pyyaml, jinja2, pydantic-settings) | 다양 (MIT / Apache / BSD / LGPL) | ❌ pip 설치 | 각 패키지 참조 |

### `update-rules`의 GPL-3.0 동의

`apka update-rules`의 첫 실제 실행(non-`--dry-run`)은 `--agree-gpl-3`을 요구합니다:

```sh
apka update-rules --pack android --dry-run          # 동의 불필요
apka update-rules --pack android                    # GPL 경고와 함께 거부
apka update-rules --pack android --agree-gpl-3      # 동의 기록 + 동기화
apka update-rules --pack ios                        # 이후 실행은 저장된 동의 사용
```

동의는 `data/.gpl_consent`에 캐시됩니다. 파일을 삭제하면 동의 철회.

### 재배포 가이드

| 행위 | GPL-3.0 영향 |
|---|---|
| 로컬 / CI에서 스캔 실행 | 없음 — 배포 아님 |
| 사내 SaaS로 웹 UI 호스팅 | 없음 (GPL-3.0의 "convey"에 해당하지 않음) |
| `mobsf_*.yaml` **없이** 바이너리 / Docker 이미지 배포 | MIT만 적용 |
| `mobsf_*.yaml` **포함**한 바이너리 / Docker 이미지 배포 | 결합 저작물이 GPL-3.0이 되어 전체 소스를 GPL-3.0으로 공개해야 함 |

본 가이드는 정보 제공용이며 법률 자문이 아닙니다. 공개 재배포 계획이 있다면
변호사와 상의하세요.
