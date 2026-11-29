"""VEX (OpenVEX) cho gate. Chỉ nhận statement not_affected; grype tự loại finding tương ứng.
  vexlint.py lint   <vex.json>              kiểm tra tài liệu, lỗi => exit 14 (fail-closed)
  vexlint.py report <vex.json> <grype.json> statement nào đã loại finding (audit), nào không khớp (stale)
"""
import datetime as dt
import json
import sys

JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
REVIEW_AFTER_DAYS = 180


def lint(doc):
    errs = []
    if not str(doc.get("@context", "")).startswith("https://openvex.dev/ns"):
        errs.append("thiếu @context OpenVEX")
    for k in ("author", "timestamp"):
        if not doc.get(k):
            errs.append(f"thiếu '{k}' ở cấp tài liệu")
    sts = doc.get("statements")
    if not isinstance(sts, list) or not sts:
        return errs + ["không có statement nào"]
    for i, s in enumerate(sts, 1):
        v = (s.get("vulnerability") or {}).get("name", "")
        tag = f"statement #{i} ({v or '?'})"
        if not v:
            errs.append(f"{tag}: thiếu vulnerability.name")
        if s.get("status") != "not_affected":
            errs.append(f"{tag}: chỉ nhận status=not_affected (đã ảnh hưởng mà chưa sửa được thì dùng exception)")
        if s.get("justification") not in JUSTIFICATIONS:
            errs.append(f"{tag}: justification phải thuộc {sorted(JUSTIFICATIONS)}")
        if len((s.get("impact_statement") or "").strip()) < 15:
            errs.append(f"{tag}: impact_statement phải nêu bằng chứng (>= 15 ký tự)")
        if not s.get("timestamp"):
            errs.append(f"{tag}: thiếu timestamp")
        prods = s.get("products") or []
        if not prods:
            errs.append(f"{tag}: thiếu products")
        for p in prods:
            pid = p.get("@id", "")
            if not pid.startswith("pkg:") or "@" not in pid:
                errs.append(f"{tag}: product phải là purl có version cụ thể (pkg:npm/x@1.2.3), gặp '{pid}'")
    return errs


def ids(s):
    v = s["vulnerability"]
    return {v.get("name")} | set(v.get("aliases") or [])


def report(doc, grype, today=None):
    today = today or dt.date.today()
    applied = [m for m in grype.get("ignoredMatches", [])
               if any(r.get("namespace") == "vex" for r in m.get("appliedIgnoreRules", []))]
    lines, stale, old = [], [], []
    for s in doc["statements"]:
        hit = [m for m in applied if m["vulnerability"]["id"] in ids(s) | {a["id"] for a in m.get("relatedVulnerabilities", [])}
               and m["artifact"].get("purl") in {p["@id"] for p in s["products"]}]
        name = s["vulnerability"]["name"]
        if hit:
            for m in hit:
                lines.append(f"  loại: {name} @ {m['artifact']['name']}@{m['artifact']['version']}  ({s['justification']})")
        else:
            stale.append(f"  [VEX-STALE] {name} {s['products'][0]['@id']}: không còn khớp finding nào, xóa statement")
        try:
            age = (today - dt.date.fromisoformat(s["timestamp"][:10])).days
            if age > REVIEW_AFTER_DAYS:
                old.append(f"  [VEX-REVIEW] {name}: statement {age} ngày tuổi, cần security xác nhận lại")
        except ValueError:
            pass
    return lines, stale, old


def main(argv):
    doc = json.load(open(argv[2]))
    if argv[1] == "lint":
        errs = lint(doc)
        for e in errs:
            print(f"[VEX-INVALID] {e}")
        print(f"VEX: {len(doc.get('statements', []))} statement" + (" hợp lệ" if not errs else f", {len(errs)} lỗi"))
        return 14 if errs else 0
    lines, stale, old = report(doc, json.load(open(argv[3])))
    print(f"VEX đã loại {len(lines)} finding khỏi kết quả (audit):")
    print("\n".join(lines + stale + old))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
