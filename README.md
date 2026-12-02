# Hub-and-Spoke GCP AI Usage & Model Budget Dashboard

[`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api/tree/main) (`v1.4.12`)를 백엔드로 사용하여 **고객사 자신의 허브 프로젝트**와 **여러 스포크 프로젝트**의 Google Cloud AI(**Gemini Platform**, **Antigravity**, **Gemini Enterprise**) 사용량을 **유저별·모델별로 트래킹**하고, **예산 상한 초과 시 IAM Deny v2로 자동/수동 차단**하는 경량 BFF 대시보드입니다.

외부 Python/JS 패키지 의존성 없이 Python 3.12 표준 라이브러리와 모던 HTML/CSS/Vanilla JS만으로 동작합니다.

> [!TIP]
> **Gemini Platform 직접 API 호출(`vertexai=True` / `aiplatform.googleapis.com`) 커버리지**: OAuth/ADC(개인 계정 · 워크로드 SA · 헤더 라벨을 전송하는 사내 포털 공유 SA) 호출은 별도 프록시 없이 토큰·비용 로깅, 사용자 귀속, IAM Deny v2 403 차단까지 지원합니다. 반면 AI Studio 키(`vertexai=False`, `generativelanguage.googleapis.com`) 및 Express Mode / 표준 API Key는 개인 IAM 주체가 없어 유저별 추적·차단이 불가하므로(표준 API Key는 프로젝트 월간 캡만 가능), 전체 호출 방식별 비교 표와 `constraints/gcp.restrictServiceUsage` 우회 차단 가이드는 [`gcp-ai-usage-caps-api` README 섹션 7](https://github.com/ldu1225/gcp-ai-usage-caps-api#7-gemini-platform-api-호출-방식별-로깅--사용자-귀속--차단)을 참고하세요.

## 데모 영상 (실환경 · 8분 21초)

![Gemini 거버넌스 REST API 실환경 데모 영상](docs/assets/video/gov-demo-poster.jpg)

아키텍처 → Caps API `v1.4.3` 명세서(75경로 · 100오퍼레이션 · 전 기능 빌링 권한 0 · 27/27 PASS) → 이 콘솔 투어(사용량 원장 · 빌링 권한 불필요 정책 탭) → 5개 실환경 케이스(즉시 차단 · 예산 초과 자동 차단 + G1~G7 · **Anthropic `claude-opus-5-5` 금지 모델 실시간 403 차단** · Claude 조직 정책 영향도 미리보기 · **`v1.4.3` 빌링 권한 0 프로젝트 월간 하드캡 `403 → 당월 해제 200`**) → Gemini·Claude 비용 정산 및 감사 로그. 모든 조직 번호·프로젝트 ID·계정 정보는 전면 마스킹되어 있으며 한국어 내레이션과 자막이 포함되어 있습니다.

- 영상(MP4, 80 MB)은 GitHub 100 MB 파일 제한 때문에 저장소 대신 엔게이지먼트 허브에서 제공합니다. 작성자 데모 환경 주소는 저장소에 싣지 않으니 담당자에게 링크를 요청하세요.

## 배포 모델 (고객사별 독립 설치)

> [!TIP]
> 처음 설치한다면 [Caps API 빠른 시작 가이드](https://github.com/ldu1225/gcp-ai-usage-caps-api/blob/main/docs/quickstart.md)를 따라 하세요. 허브 프로젝트 고르기, 사전 준비, Caps API 설치, 이 콘솔 연결(§8)과 5분 동작 확인을 순서대로 안내합니다.

> [!IMPORTANT]
> 이 콘솔에는 **기본 API 주소·프로젝트 ID·API 키가 없습니다.** 공용·벤더 환경에 붙는 일은 없으며, 설정이 없으면 시작하지 않습니다.
>
> 1. 고객사가 **자기 허브 프로젝트**에 [`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api)를 배포합니다(`scripts/install.sh` / `scripts/deploy.sh`). 배포가 끝나면 **API URL**과 그 배포 전용 **부트스트랩 관리자 키**(허브의 Secret Manager `gcp-ai-usage-caps-api-bootstrap-key`)가 생깁니다.
> 2. 그 API에서 **이 콘솔 전용 최소 권한 키**를 발급합니다(`bash scripts/issue_api_key.sh --project <HUB_PROJECT> --name caps-dashboard`, 또는 `POST /v1/admin/api-keys`). 키는 고객사 API가 발급하고 그 API에서만 유효합니다. 팀·회사 간에 키를 공유하지 마세요.
> 3. 이 콘솔을 **자기 프로젝트**에 띄우고 `CAPS_API_BASE_URL`(1의 URL), `CAPS_API_KEY`(2의 키), `HUB_PROJECT`, `SPOKE_PROJECTS`(여러 개 가능)를 설정합니다.

| 환경 | URL |
|---|---|
| Cloud Run | `deploy.sh` 실행 후 출력되는 고객사 자신의 서비스 URL |
| 로컬 | `http://localhost:8090` (`python3 server.py`) |

로그인 비밀번호는 로컬 콘솔과 같은 관리자 비밀번호입니다(`deploy.sh`가 `.local_admin_hash`를 Secret Manager로 옮깁니다).


## 주요 기능

1. **개요 & 유저 트래킹 (Hub · Spoke 프로젝트)**
   - 프로젝트별 필터(`전체`, `<HUB_PROJECT> (Hub)`, `<SPOKE_PROJECT> (Spoke)` …), 기간 선택, 실시간 로그 병합(`fresh`) 및 부분 로그 장애 경고 배너(`degraded_sources`) 지원
   - 유저별 요청 수, 토큰, 공식 Cloud Billing Catalog SKU 추정 비용, Hub/Spoke 분리 비용, 예산 소진율, 상태(`active`/`over_cap`/`suspended`/`blocked`) 및 집행 배지(`propagating`/`enforced`/`notify_only`) 조회
   - 유저 상세 모달: 일별 사용량 SVG 차트, 프로젝트별/모델별 상세 내역, 적용 중인 모델 규칙 확인
   - 유저별 개별 예산 캡(`PUT /v1/caps/users/{email}` — 합산 또는 Hub/Spoke 프로젝트별 상한) 및 즉시 차단/해제(`POST /v1/users/{email}/block|unblock`)
2. **모델 예산 & 자동 차단**
   - 전역/유저별 모델 예산 규칙(`PUT /v1/model-rules/default`, `PUT /v1/users/{email}/model-rules`): 모델 ID 또는 패턴(`gemini-4-argon`, `claude-*`, `*`)별로 **월 예산($ USD)**, 토큰, RPM 상한 지정 및 초과 시 `block_service`(IAM Deny v2 자동 차단) 집행
   - `POST /v1/model-rules/evaluate` 기반 Dry-Run 미리보기 및 즉시 평가·차단
   - 실시간 Model Garden 카탈로그 + 로그 관측 모델 + 공식 SKU 단가 조회 및 프로젝트별 Org Policy(`constraints/vertexai.allowedModels`) 허용/차단(Dry-Run 포함)
3. **허브/스포크 정책**
   - 전역 지출 캡 정책(`PUT /v1/caps/policy`) 및 Hub/Spoke별 기본 상한(`project_defaults`)
   - 안전 게이트 G1–G7 포함 지출 캡 집행(`POST /v1/caps/enforce`)
   - Hub / Spoke 프로젝트별 **빌링 권한 불필요** 프로젝트 월간 하드캡(`log_iam_deny`, `gcp-ai-caps-project-cap`) 설정·당월 해제(`lift`)·삭제 및 Gemini Platform 추론 요청 로그 상태 조회·활성화
4. **사용량 원장 (Caps API v1.4.0+)**
   - `GET /v1/usage/facts` 기반: UTC 시간·일 버킷 × 원하는 차원(사용자·서비스·프로젝트·모델·리전·클라이언트·앱·에이전트·트래픽·추론 수준) 칩 선택
   - 버킷별 요청·정가 비용 차트, 모달리티별 토큰(텍스트·이미지·오디오·영상·문서), 리전·클라이언트·에이전트·앱 분해
   - SKU별 정가 비용 라인(`billing[]`, 오디오·이미지 토큰은 해당 모달리티 SKU), `fact_id`·`revision`이 보이는 Fact 행
   - `GET /v1/usage/exports` 일별 JSONL 목록과 다운로드(BFF `/api/ledger/export` 프록시), `data_refreshed_at`·`data_complete_through` 표시
5. **위반 & 감사 로그**
   - 모델 예산/정책 위반 이벤트(`GET /v1/model-violations`) 및 거버넌스 감사 로그(`GET /v1/audit-logs`)

## 로컬 실행 방법 (고객사 포털 입장 · 100% REST API 전용)

이 대시보드는 **GCP SDK, `gcloud`, BigQuery, GCS, IAM API를 일절 직접 호출하지 않으며**, 오직 `gcp-ai-usage-caps-api`의 REST 엔드포인트(`/v1/*`)와 발급받은 Scoped M2M API Key(`Authorization: Bearer gcpai_...`)만으로 동작합니다.

기본적으로 `127.0.0.1:8090`에 바인딩됩니다. `.env`(gitignored, [`.env.example`](.env.example) 참고) 또는 환경 변수에 **고객사 자신의** `CAPS_API_BASE_URL`, `CAPS_API_KEY`, `HUB_PROJECT`, `SPOKE_PROJECTS`를 설정한 뒤 실행합니다. 하나라도 빠지면 콘솔은 시작하지 않습니다.

```bash
CAPS_API_BASE_URL="https://gcp-ai-usage-caps-api-<HUB_PROJECT_NUMBER>.<REGION>.run.app" \
CAPS_API_KEY="gcpai_..." \
HUB_PROJECT="<your-hub-project>" \
SPOKE_PROJECTS="<spoke-a>,<spoke-b>" \
python3 server.py
```

또는 `.env` 파일에 설정해 둔 경우:

```bash
python3 server.py
```

브라우저에서 **`http://localhost:8090`** 으로 접속해 최초 로컬 관리자 비밀번호(12자 이상)를 설정하면 설정한 허브·스포크 프로젝트를 제어할 수 있습니다.

## Cloud Run 배포

명령 한 번으로 **고객사 자신의 프로젝트**에 배포합니다. 기본 프로젝트는 없습니다. 환경 변수 또는 `.env`의 `PROJECT_ID`·`CAPS_API_BASE_URL`·`HUB_PROJECT`·`SPOKE_PROJECTS`와 로컬 관리자 비밀번호 해시(`.local_admin_hash`)를 읽습니다.

```bash
PROJECT_ID=<console-project> \
CAPS_API_BASE_URL=https://gcp-ai-usage-caps-api-<HUB_PROJECT_NUMBER>.<REGION>.run.app \
HUB_PROJECT=<your-hub-project> SPOKE_PROJECTS=<spoke-a>,<spoke-b> \
CAPS_API_PROJECT=<project-running-your-caps-api> \
bash deploy.sh          # REGION=asia-northeast3 SERVICE_NAME=caps-dashboard (선택)
```

`CAPS_API_KEY`를 주지 않고 `CAPS_API_PROJECT`를 주면, 스크립트가 그 프로젝트 Secret Manager의 부트스트랩 관리자 키로 **고객사 Caps API에서 콘솔 전용 키를 새로 발급**해 바로 Secret Manager에 저장합니다(화면에 출력하지 않음). 발급 범위: `usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `models:write`.

**Cloud Build 기본 풀이 막힌 조직**(조직 정책 `cloudbuild.allowedWorkerPools` 또는 VPC-SC): `WORKER_POOL=projects/<P>/locations/<REGION>/workerPools/<POOL>`을 함께 주면 그 비공개 풀에서 빌드합니다. 정책이 있는데 `WORKER_POOL`이 없으면 스크립트가 바로 멈추고 안내합니다. 비공개 풀은 PyPI(`pip install`)에 나갈 수 있어야 합니다.

재배포 시에는 이미 배포된 콘솔이 쓰던 키(Secret Manager `caps-dashboard-api-key`)를 그대로 유지합니다. `.env`의 `CAPS_API_KEY`는 로컬 콘솔용이며 **최초 배포 때만** 사용됩니다. 키를 바꾸려면 `CAPS_API_KEY=...`를 환경 변수로 명시하거나 `ROTATE_API_KEY=1`을 사용하세요.

스크립트가 하는 일:

1. Cloud Run · Cloud Build · Artifact Registry · Secret Manager API 활성화
2. 전용 서비스 계정 `caps-dashboard-sa` 생성. 권한은 아래 시크릿 3개 읽기뿐입니다(콘솔은 Caps REST API만 호출하고 Google Cloud API를 직접 부르지 않습니다).
3. Secret Manager에 `caps-dashboard-api-key`(`CAPS_API_KEY`), `caps-dashboard-session-secret`(`DASHBOARD_SESSION_SECRET`, 최초 1회 생성), `caps-dashboard-admin-hash`(`DASHBOARD_ADMIN_PASSWORD_HASH`) 저장. 값이 바뀐 경우에만 새 버전을 추가합니다.
4. `gcloud run deploy --source`로 빌드·배포. `.gcloudignore`가 `.env`, `.local_admin_hash`를 업로드에서 제외합니다.

다른 비밀번호를 쓰려면 해시를 만들어 `DASHBOARD_ADMIN_PASSWORD_HASH`로 넘깁니다.

```bash
# scrypt 비밀번호 해시 생성 예시 (로컬에서 1회 실행 후 Secret Manager에 저장)
python3 -c 'import getpass, sys; sys.path.insert(0, "."); from app.security import hash_password; print(hash_password(getpass.getpass("Admin password (12+ chars): ")))'
```

## 테스트 실행

```bash
python3 -m unittest discover -s tests -v
```

## 2026-11 리디자인 (영상 촬영용 프리미엄 UI)

- **API 호출 보기 (API Call Inspector)**: 헤더의 `API 호출 보기` 버튼을 누르면, BFF가 화면 동작마다 호출한 `gcp-ai-usage-caps-api` `/v1/*` 요청이 실시간으로 표시됩니다(메서드, 경로, 상태, 지연, 요청 본문, 응답 일부). 호출 기록은 세션별 링 버퍼(`GET /api/_trace?since=`)에 저장되며 Authorization 헤더와 API 키는 기록하지 않습니다.
- **사용자 드릴다운**: Hub/Spoke별 및 모델별 비용, 일별 추이, 한도 게이지, 감사 이력, IAM Deny 집행 상태(`propagating` → `enforced`)를 경과 시간과 함께 실시간으로 추적합니다(`GET /api/user/cap?fresh=true` 폴링).
- **비용 탐색기** (`GET /api/costs`), **모델 거버넌스** (Org Policy Dry-run → 적용, 모델 규칙 평가), **정책 & G1–G7**, **감사 & 위반** 탭.
- 개요의 **서비스 거버넌스 커버리지** 카드는 Caps API가 통제하는 Google Cloud AI 서비스(Gemini Platform · Antigravity · Gemini Enterprise)를 보여줍니다. 화면의 모든 수치는 Caps API에서 받은 값입니다.
- Playwright 촬영용 selector 목록: [`UI_IDS.md`](UI_IDS.md)
- 로컬 테스트 인스턴스: `PORT=8097 DASHBOARD_ADMIN_PASSWORD='<12자 이상>' python3 server.py`. 이 경우 비밀번호는 메모리에서만 해시되며 `.local_admin_hash`를 변경하지 않습니다.
