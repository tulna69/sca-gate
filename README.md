# Risk-based SCA Security Gate (syft + grype + conftest + DefectDojo + Jenkins)

Tutorial PDF (22 trang: kiến trúc, sơ đồ BPMN, VEX, 10 kịch bản thực chiến với log build thật): `docs/SCA-Security-Gate-Tutorial.pdf`

**Phạm vi hiện tại: quét lockfile ở PR và khi merge, dev sở hữu mọi finding.** Quét container image nằm ngoài phạm vi.

```
service ─syft→ SBOM ─grype→ grype.json ─conftest(rego)→ tier + deny/warn
                                              │
   PR job  : chỉ ĐỌC DefectDojo (known) ──────┘  → gate #1 (chặn finding MỚI) + freeze (P0/P1 quá hạn chưa gỡ)
   main job: import → sync SLA theo tier → gate #2 (SLA của service)
```

## Bắt đầu nhanh
Yêu cầu: Docker và Docker Compose (macOS hoặc Linux), `openssl`.
```bash
git clone <repo này> && cd sca-gate
./run.sh up && ./run.sh wait     # lần đầu tự tạo .env từ .env.example (mật khẩu ngẫu nhiên). DefectDojo: http://localhost:8080
./run.sh jenkins                 # (tùy chọn) Jenkins http://localhost:8090 (admin / JENKINS_ADMIN_PASSWORD trong .env)
SRC_DIR=/đường/dẫn/repo-có-lockfile ./run.sh scan <service> main   # onboard một service
```
Mật khẩu DefectDojo và Jenkins nằm trong `.env` (không commit). Phiên bản công cụ được ghim trong `.env.example`.

## Chạy local (Jenkins)
`./run.sh jenkins` tự tạo `DD_TOKEN` (lưu vào `.env`), build image Jenkins (docker CLI + plugin), nạp cấu hình từ
`jenkins/casc.yaml`: user, credential `dd-token` và job:

| Job | Chạy | Làm gì |
|---|---|---|
| `sca-gate` | bấm "Build with Parameters" hoặc gọi từ pipeline của service. Tham số: `SERVICE`, `MODE`, `REPO_URL` + `REF` (clone repo GitHub/GitLab; trống = dùng `SRC_DIR`), `ENFORCE` (1 chặn, 0 chỉ báo cáo); `SRC_DIR`, `SLA_SIMULATE_DAYS` chỉ để demo | `pr`: scan + policy + freeze, chỉ đọc DefectDojo. `main`: + import + sync SLA + SLA gate |

Jenkins chạy `./run.sh` qua docker.sock của máy (repo được mount cùng đường dẫn). Build đỏ = gate fail (exit code bên dưới).
Pipeline nằm ở `jenkins/Jenkinsfile` (stage Checkout → Policy tests → SCA gate); token DefectDojo lấy từ Jenkins credentials.
Áp dụng vào repo có sẵn (onboard không chặn → pilot `ENFORCE=0` → bật chặn → freeze): xem chương 6 và 7 của PDF.

## Chạy tay (không cần Jenkins)
```bash
./run.sh test                        # unit test: policy rego + logic SLA
SRC_DIR=<thư mục repo> ./run.sh scan goof main      # onboard: import + SLA theo tier + SLA gate
SRC_DIR=<thư mục repo> ./run.sh scan goof pr        # job PR: chỉ đọc DefectDojo + freeze
SLA_SIMULATE_DAYS=16 SRC_DIR=<thư mục repo> ./run.sh scan goof pr   # giả lập quá hạn SLA ⇒ freeze (chỉ đổi cách tính, không đổi dữ liệu)
NO_DD=1 SRC_DIR=<thư mục repo> ./run.sh scan goof pr   # chỉ policy, không cần DefectDojo
ENFORCE=0 SRC_DIR=<thư mục repo> ./run.sh scan goof pr # chỉ báo cáo vi phạm, không chặn (pilot)
./run.sh down -v                     # dọn (xóa cả data DefectDojo và Jenkins)
```
Exit code: `0` ok · `1` policy/SLA/freeze fail · `10-12` lỗi tool · `13` DB grype quá cũ · `14` VEX sai · `20` DefectDojo không với tới (fail-closed).

## Tier và SLA (policy/sca.rego là nguồn duy nhất)
| Tier | Điều kiện | SLA | Finding mới |
|---|---|---|---|
| P0 | CISA KEV | 7d | Chặn |
| P1 | Critical hoặc EPSS ≥ 0.30 | 15d | Chặn nếu có bản vá, ngược lại cảnh báo |
| P2 | High | 30d | Cảnh báo |
| P3 | Medium | 90d | Cảnh báo |
| P4 | Low/Unknown | – | Bỏ qua |

Finding đã biết (đang mở trong DefectDojo) chỉ cảnh báo; quá hạn SLA do SLA gate (job main) và freeze (job PR) xử lý.

## SLA theo tier nằm trong DefectDojo
`dd.py sync` đặt `sla_start_date = since + SLA(tier) − SLA(severity)` để hạn của DefectDojo (`sla_expiration_date`,
cột SLA trong UI) bằng SLA của tier. `sla_expiration_date` là read-only qua API, `sla_start_date` ghi được.
Idempotent. DefectDojo tự đếm ngược khi đọc (`sla_expiration_date − hôm nay`), không cần cron phụ.
Tag `tier-Px` + `since-YYYY-MM-DD`: tier tăng ⇒ `since` = hôm nay (đồng hồ mới).

## Kiểm soát bypass
- **VEX** (`vex/<service>.openvex.json`, OpenVEX, chỉ `not_affected`): grype loại finding khỏi kết quả (`--vex`), build in danh sách đã loại; sai định dạng ⇒ exit 14; đổi version thì statement hết khớp (`[VEX-STALE]`), quá 180 ngày `[VEX-REVIEW]`. Dùng khi có bằng chứng lỗi không áp dụng; chưa sửa được thì dùng exception.
- **Exception** (`policy/data/exceptions.json`) chỉ có hiệu lực khi hợp lệ: `approved_by`, `ticket`, `reason`, `created`,
  còn hạn, hạn ≤ trần theo tier (P0 7d, P1 15d, P2 60d, P3 90d), **P0/P1 bắt buộc `mitigation`**.
  Không hợp lệ ⇒ không áp dụng + cảnh báo `[EXCEPTION-INVALID]`. Finding có exception vẫn vào DefectDojo nhưng chưa gắn tier (hạn theo severity mặc định).
- **Deploy freeze**: service có P0/P1 quá hạn mà PR chưa gỡ ⇒ chặn; PR sửa xong thì được qua.
- **DB grype quá cũ** (> `MAX_DB_AGE_HOURS`, mặc định 48h) ⇒ exit 13.

## Owner
Mọi finding từ lockfile do **dev** của service sửa; DefectDojo gắn tag `owner-app` và `fix-by-dev`.

## Lưu ý
- POC local: Jenkins chạy `root` để dùng docker.sock, image `latest`, secret trong `.env`, DefectDojo đơn lẻ, chưa load test.
- Gate chỉ chạy lúc build/merge. Quét lại liên tục service đã deploy (CVE mới vào KEV khi không có commit) nằm ngoài phạm vi, cần hệ thống giám sát riêng.
- Ép buộc gate (required check, chặn sửa pipeline) phải cấu hình ở nền tảng Git/CI thật; local Jenkins không làm thay.
- Freeze yêu cầu PR gỡ **toàn bộ** finding P0/P1 quá hạn của service; trường hợp khác dùng exception.
- DefectDojo lưu GHSA và CVE là các finding riêng, nên số đếm trong DefectDojo có thể lớn hơn số đếm chuẩn hóa của policy.
