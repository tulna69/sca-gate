"""DefectDojo helper cho SCA gate (chỉ dùng stdlib, an toàn khi chạy song song nhiều service).

  dd.py wait            chờ DefectDojo sẵn sàng
  dd.py known           ghi /out/known.json = finding đang active của service (+ tên service) cho policy.
                        Read-only. DefectDojo không với tới được => exit 20 (fail-closed).
  dd.py upload          reimport grype.json vào DefectDojo (1 service = 1 product), gắn tag sca-gate
  dd.py sync            đặt SLA theo tier cho từng finding (qua sla_start_date) + tag tier-Px. Idempotent.
  dd.py sla             SLA gate của service, đọc THẲNG từ DefectDojo (sla_days_remaining + tag tier).
  dd.py freeze          (job PR, read-only) chặn nếu service có finding P0/P1 QUÁ HẠN SLA mà PR này vẫn chưa gỡ.
                        PR sửa xong các finding đó thì được qua (không chặn nhầm bản fix).
  dd.py token           in API token của DD_USER (dùng 1 lần để tạo DD_TOKEN cho Jenkins)
  dd.py dbcheck         fail (exit 13) nếu DB lỗ hổng của grype cũ hơn MAX_DB_AGE_HOURS (quét bằng DB cũ = mù KEV/EPSS mới)

Env: DD_URL, DD_TOKEN (khuyên dùng, API key của service account) hoặc DD_USER/DD_PASSWORD,
     DD_PRODUCT (tên service), DD_ENGAGEMENT, CI_BRANCH/CI_COMMIT/CI_BUILD, SLA_SIMULATE_DAYS, DUE_SOON_DAYS,
     FREEZE_TIERS (mặc định P0,P1), MAX_DB_AGE_HOURS (mặc định 48)
"""
import concurrent.futures as cf
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

URL = os.environ.get("DD_URL", "http://nginx:8080").rstrip("/")
PRODUCT = os.environ.get("DD_PRODUCT", "")
ENGAGEMENT = os.environ.get("DD_ENGAGEMENT", "sca-gate")
SIMULATE = int(os.environ.get("SLA_SIMULATE_DAYS", "0") or 0)
DUE_SOON = int(os.environ.get("DUE_SOON_DAYS", "3") or 3)
FREEZE_TIERS = set(filter(None, os.environ.get("FREEZE_TIERS", "P0,P1").split(",")))
MAX_DB_AGE_H = int(os.environ.get("MAX_DB_AGE_HOURS", "48") or 48)
RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
_token = os.environ.get("DD_TOKEN") or None


class Unreachable(Exception):
    pass


def call(method, path, body=None, data=None, headers=None, auth=True):
    h = dict(headers or {})
    if auth:
        h["Authorization"] = f"Token {_get_token()}"
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(URL + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode()[:300]}")
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        raise Unreachable(str(e))


def _get_token():
    global _token
    if not _token:
        _token = call("POST", "/api/v2/api-token-auth/",
                      {"username": os.environ["DD_USER"], "password": os.environ["DD_PASSWORD"]}, auth=False)["token"]
    return _token


def paged(path):
    out, url = [], path + ("&" if "?" in path else "?") + "limit=200"
    while url:
        r = call("GET", url)
        out += r["results"]
        nxt = r.get("next")
        url = nxt.replace(URL, "") if nxt else None
    return out


def find_product(name):
    r = call("GET", f"/api/v2/products/?name={urllib.parse.quote(name)}")["results"]
    return next((p for p in r if p["name"] == name), None)


def engagement_id(pid):
    r = call("GET", f"/api/v2/engagements/?product={pid}&name={urllib.parse.quote(ENGAGEMENT)}")["results"]
    return next((e["id"] for e in r if e["name"] == ENGAGEMENT), None)


def live_findings(pid):
    """Finding còn hiệu lực: active, không phải duplicate / false positive / risk accepted / out of scope.
    Chỉ tính finding của ENGAGEMENT hiện tại."""
    eid = engagement_id(pid)
    if eid is None:
        return []
    fs = paged(f"/api/v2/findings/?product={pid}&test__engagement={eid}&active=true&prefetch=vulnerability_ids")
    return [f for f in fs if not (f.get("duplicate") or f.get("false_p") or f.get("risk_accepted") or f.get("out_of_scope"))]


def multipart(fields, file_field, filename, content):
    b = uuid.uuid4().hex
    out = b""
    for k, v in fields.items():
        out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    out += (f'--{b}\r\nContent-Disposition: form-data; name="{file_field}"; '
            f'filename="{filename}"\r\nContent-Type: application/json\r\n\r\n').encode()
    out += content + f"\r\n--{b}--\r\n".encode()
    return out, {"Content-Type": f"multipart/form-data; boundary={b}"}


# ---------------------------------------------------------------- commands
def cmd_wait():
    for i in range(120):
        try:
            call("GET", "/api/v2/users/?limit=1")
            print("DefectDojo ready")
            return 0
        except Exception as e:
            if i % 6 == 0:
                print(f"waiting for DefectDojo... ({str(e)[:80]})")
            time.sleep(5)
    print("DefectDojo not ready")
    return 1


def cmd_known():
    known = []
    try:
        p = find_product(PRODUCT)
        if p:
            for f in live_findings(p["id"]):
                for v in f.get("vulnerability_ids") or []:
                    known.append(f"{v['vulnerability_id']}|{f.get('component_name')}")
    except Unreachable as e:
        print(f"[ERROR] không kết nối được DefectDojo ({e}). Fail-closed: không thể phân biệt finding mới/cũ.")
        return 20
    json.dump({"known": sorted(set(known)), "service": PRODUCT}, open("/out/known.json", "w"))
    print(f"service={PRODUCT} known findings: {len(set(known))}")
    return 0


def cmd_upload():
    fields = {
        "scan_type": "Anchore Grype", "product_name": PRODUCT,
        "product_type_name": "Research and Development", "engagement_name": ENGAGEMENT,
        "auto_create_context": "true", "close_old_findings": "true",
        "close_old_findings_product_scope": "false", "minimum_severity": "Info",
        "test_title": "grype-sca",
    }
    for k, env in (("branch_tag", "CI_BRANCH"), ("commit_hash", "CI_COMMIT"), ("build_id", "CI_BUILD")):
        if os.environ.get(env):
            fields[k] = os.environ[env]
    content = open("/out/grype.json", "rb").read()
    body, h = multipart(fields, "file", "grype.json", content)
    r = call("POST", "/api/v2/reimport-scan/", data=body, headers=h)
    st = r.get("statistics", {})
    g = lambda a, b: st.get(a, {}).get(b, {}).get("total", {}).get("total", 0)
    print(f"reimport OK [{PRODUCT}]: created={g('delta','created')} closed={g('delta','closed')} "
          f"reactivated={g('delta','reactivated')} active_now={st.get('after',{}).get('total',{}).get('active',0)}")
    return 0


def conftest_tiers():
    """Single source of truth cho tier/SLA = output JSON của conftest (policy rego)."""
    m = {}
    for r in json.load(open("/out/conftest.json")):
        for item in r.get("failures", []) + r.get("warnings", []):
            md = item.get("metadata", {})
            if "sla_days" not in md:  # vd. cảnh báo [EXCEPTION-INVALID]
                continue
            for a in md.get("aliases") or [md.get("id")]:
                m[(a, md["package"])] = md
    return m


def tier_of(f):
    return next((t[5:] for t in f.get("tags") or [] if t.startswith("tier-")), None)


def since_of(f):
    return next((t[6:] for t in f.get("tags") or [] if t.startswith("since-")), None)


def plan_one(f, md, sev_days, today):
    """Tính (sla_start_date, tags) mong muốn cho 1 finding; None nếu đã đúng.

    Đồng hồ SLA của tier bắt đầu từ `since` (tag since-YYYY-MM-DD):
      - lần đầu thấy finding                  -> since = ngày phát hiện
      - tier TĂNG (vd P2->P0 khi CVE vào KEV)  -> since = hôm nay (đồng hồ mới của tier mới, như CISA tính từ ngày vào KEV)
      - tier giảm / không đổi                  -> giữ since cũ
    DefectDojo: hạn = sla_start_date + SLA(severity)  =>  sla_start_date = since + SLA(tier) - SLA(severity).
    """
    old, old_since, new = tier_of(f), since_of(f), md["tier"]
    if old and old_since and (old == new or RANK.get(new, 9) > RANK.get(old, 9)):
        since = old_since
    elif old and RANK.get(new, 9) < RANK.get(old, 9):
        since = today.isoformat()
    else:
        since = f["date"]
    start = (dt.date.fromisoformat(since) + dt.timedelta(days=md["sla_days"] - sev_days)).isoformat()
    owner = {f"owner-{md['owner']}", f"fix-by-{md['team']}"} if md.get("owner") else set()
    tags = sorted({t for t in (f.get("tags") or []) if not t.startswith(("tier-", "since-", "owner-", "fix-by-"))}
                  | {f"tier-{new}", f"since-{since}"} | owner)
    if start == f.get("sla_start_date") and tags == sorted(f.get("tags") or []):
        return None
    return {"sla_start_date": start, "tags": tags, "escalated": bool(old and RANK.get(new, 9) < RANK.get(old, 9))}


def cmd_sync():
    """Đặt hạn SLA theo tier ngay trong DefectDojo (idempotent). SLA(severity) lấy từ cấu hình SLA hiện tại của product;
    nếu cấu hình đổi sau lần sync, hạn lệch cho tới lần sync kế tiếp."""
    tiers = conftest_tiers()
    p = find_product(PRODUCT)
    cfg = call("GET", f"/api/v2/sla_configurations/{p['sla_configuration']}/")
    fs = live_findings(p["id"])
    today = dt.date.today()

    def plan(f):
        md = next((tiers[(v["vulnerability_id"], f.get("component_name"))] for v in f.get("vulnerability_ids") or []
                   if (v["vulnerability_id"], f.get("component_name")) in tiers), None)
        sev_days = cfg.get(f["severity"].lower())
        if not md or not sev_days:
            return None
        r = plan_one(f, md, sev_days, today)
        return (f["id"], r, f"{f['title'][:40]} {tier_of(f)}->{md['tier']}") if r else None

    todo = [x for x in map(plan, fs) if x]
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(lambda t: call("PATCH", f"/api/v2/findings/{t[0]}/",
                                   {k: v for k, v in t[1].items() if k != "escalated"}), todo))
    esc = [t for t in todo if t[1]["escalated"]]
    print(f"sync [{PRODUCT}]: {len(fs)} finding hiệu lực, cập nhật {len(todo)}, đã đúng {len(fs) - len(todo)}, "
          f"leo tier (đồng hồ SLA đặt lại) {len(esc)}")
    for t in esc:
        print(f"  ESCALATED: {t[2]}")
    return 0


def cmd_sla():
    products = [p for p in [find_product(PRODUCT)] if p]
    rows, per = [], {}
    for p in products:
        for f in live_findings(p["id"]):
            t = tier_of(f)
            left = f.get("sla_days_remaining")
            if not t or left is None:
                continue
            left -= SIMULATE
            rows.append((p["name"], t, f["title"], left))
            d = per.setdefault(p["name"], {"total": 0, "overdue": 0, "due_soon": 0})
            d["total"] += 1
            d["overdue"] += left < 0
            d["due_soon"] += 0 <= left <= DUE_SOON
    rows = sorted(set(rows), key=lambda r: (r[3], r[0], r[1]))
    bad = [r for r in rows if r[3] <= DUE_SOON]
    print(f"{'SERVICE':<11}{'TIER':<5}{'FINDING':<46}{'LEFT':>5}  STATUS")
    for r in bad[:25]:
        print(f"{r[0]:<11}{r[1]:<5}{r[2][:44]:<46}{r[3]:>5}  {'OVERDUE' if r[3] < 0 else 'DUE-SOON'}")
    if len(bad) > 25:
        print(f"... và {len(bad) - 25} dòng nữa")
    print("\nPER SERVICE (total / due-soon / overdue)")
    for n, d in sorted(per.items()):
        print(f"  {n:<11}{d['total']:>4} /{d['due_soon']:>3} /{d['overdue']:>3}")
    if not per:
        print("  (không có finding nào đang chịu SLA)")
    if SIMULATE:
        print(f"(simulated +{SIMULATE} days)")
    over = sum(d["overdue"] for d in per.values())
    if over:
        print(f"\nSLA GATE FAILED: {over} finding quá hạn SLA ở {sum(1 for d in per.values() if d['overdue'])} service")
        return 1
    print("\nSLA gate passed")
    return 0


def cmd_freeze():
    """Job PR: service có finding P0/P1 quá hạn SLA => chặn merge/deploy, TRỪ khi PR này gỡ chúng (bản fix)."""
    p = find_product(PRODUCT)
    if not p:
        print(f"service {PRODUCT} chưa có trong DefectDojo: chưa có SLA nào để kiểm tra")
        return 0
    present = conftest_tiers()  # finding còn trong bản quét của PR này (đã trừ exception hợp lệ)
    blocked, cleared = [], []
    for f in live_findings(p["id"]):
        t, left = tier_of(f), f.get("sla_days_remaining")
        if t not in FREEZE_TIERS or left is None or left - SIMULATE >= 0:
            continue
        ids = [v["vulnerability_id"] for v in f.get("vulnerability_ids") or []]
        row = (t, f["title"][:44], left - SIMULATE)
        (blocked if any((i, f.get("component_name")) in present for i in ids) else cleared).append(row)
    for r in sorted(set(cleared)):
        print(f"  CLEARED by this PR : [{r[0]}] {r[1]:<44} ({r[2]}d)")
    for r in sorted(set(blocked)):
        print(f"  OVERDUE, NOT FIXED : [{r[0]}] {r[1]:<44} ({r[2]}d)")
    if blocked:
        print(f"\nDEPLOY FREEZE [{PRODUCT}]: {len(set(blocked))} finding {'/'.join(sorted(FREEZE_TIERS))} quá hạn SLA "
              f"mà PR này chưa gỡ. Chỉ PR sửa các finding này (hoặc exception hợp lệ) mới được merge.")
        return 1
    print(f"freeze check [{PRODUCT}]: OK ({len(set(cleared))} finding quá hạn được PR này gỡ)" if cleared
          else f"freeze check [{PRODUCT}]: OK (không có finding {'/'.join(sorted(FREEZE_TIERS))} quá hạn)")
    return 0


def cmd_dbcheck():
    db = json.load(open("/out/grype.json")).get("descriptor", {}).get("db", {})
    built = db.get("status", {}).get("built")
    if not built:
        print("[ERROR] báo cáo grype không có thông tin DB -> không kiểm tra được độ mới. Fail-closed.")
        return 13
    age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(built.replace("Z", "+00:00"))).total_seconds() / 3600
    kev = db.get("providers", {}).get("kev", {}).get("captured", "?")
    if age > MAX_DB_AGE_H:
        print(f"[ERROR] DB lỗ hổng của grype cũ {age:.0f}h (> {MAX_DB_AGE_H}h): built={built}. Fail-closed: KEV/EPSS có thể thiếu.")
        return 13
    print(f"grype DB tuổi {age:.0f}h (built {built}, KEV captured {kev}) <= {MAX_DB_AGE_H}h: OK")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    fns = {"wait": cmd_wait, "known": cmd_known, "upload": cmd_upload, "sync": cmd_sync,
           "sla": cmd_sla, "freeze": cmd_freeze, "dbcheck": cmd_dbcheck,
           "token": lambda: print(_get_token()) or 0}
    if cmd not in fns:
        sys.exit(__doc__)
    try:
        sys.exit(fns[cmd]())
    except Unreachable as e:
        print(f"[ERROR] DefectDojo không phản hồi: {e}")
        sys.exit(20)
