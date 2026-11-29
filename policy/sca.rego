package main

import rego.v1

# ============================================================
# Risk-based SCA gate. Input: grype JSON report.
#
# Tier (ưu tiên theo rủi ro thực tế, không chỉ CVSS severity):
#   P0  CISA KEV (đang bị khai thác)            SLA 7d   -> BLOCK
#   P1  Critical HOẶC EPSS >= 0.30              SLA 15d  -> BLOCK nếu đã có bản fix
#   P2  High                                    SLA 30d  -> warn
#   P3  Medium                                  SLA 90d  -> warn
#   P4  Low/Negligible/Unknown                  không SLA
# Finding có exception còn hạn (data/exceptions.json) sẽ được bỏ qua.
#
# Gate theo 2 lớp (thực tế):
#   - Finding MỚI (chưa có trong DefectDojo)  : P0 / P1+fix  -> BLOCK ngay
#   - Finding ĐÃ BIẾT (đang đếm SLA)          : chỉ warn; vi phạm SLA do gate #2 xử lý
# data.service = tên service đang quét (để áp exception theo service)
# data.known = ["<alias>|<package>", ...] do scripts/dd.py known sinh ra.
# ============================================================

epss_block := 0.30

sla_days := {"P0": 7, "P1": 15, "P2": 30, "P3": 90}

# ---------- owner: mọi finding từ lockfile do dev sửa ----------
owner(_) := "app"

team(_) := "dev"

# ---------- helpers ----------
is_kev(m) := true if count(m.vulnerability.knownExploited) > 0 else := false

epss(m) := v if {
	v := max([e.epss | some e in m.vulnerability.epss])
} else := 0

has_fix(m) := true if count(m.vulnerability.fix.versions) > 0 else := false

# Alias: GHSA-xxx thường trỏ tới CVE-xxx -> dùng CVE làm id chuẩn để khử trùng
aliases(m) := array.concat([m.vulnerability.id], [r.id | some r in m.relatedVulnerabilities])

canon(m) := c if {
	cves := sort([a | some a in aliases(m); startswith(a, "CVE-")])
	c := cves[0]
} else := m.vulnerability.id

tier(m) := "P0" if {
	is_kev(m)
} else := "P1" if {
	m.vulnerability.severity == "Critical"
} else := "P1" if {
	epss(m) >= epss_block
} else := "P2" if {
	m.vulnerability.severity == "High"
} else := "P3" if {
	m.vulnerability.severity == "Medium"
} else := "P4"

# ---------- exception (risk acceptance) có kiểm soát ----------
# Exception chỉ có hiệu lực khi HỢP LỆ: có approved_by + ticket + reason + created, còn hạn,
# thời hạn <= trần theo tier, và P0/P1 bắt buộc có biện pháp bù (mitigation).
# Exception không hợp lệ KHÔNG được áp dụng và sinh cảnh báo [EXCEPTION-INVALID].
# (Ai được sửa data/exceptions.json do quyền ghi + review của repo policy kiểm soát; thiết lập ở nền tảng Git/CI.)
max_exception_days := {"P0": 7, "P1": 15, "P2": 60, "P3": 90}

day_ns := 86400000000000

parse_day(s) := time.parse_rfc3339_ns(sprintf("%sT00:00:00Z", [s]))

nonempty(e, k) if trim_space(e[k]) != ""

# exception áp dụng cho mọi service nếu không có trường "service", ngược lại chỉ cho service đó
exception_scope(e) if not e.service

exception_scope(e) if e.service == data.service

exception_problems(e, t) := (({"thiếu approved_by" | not nonempty(e, "approved_by")} |
{"thiếu ticket" | not nonempty(e, "ticket")}) |
({"thiếu reason" | not nonempty(e, "reason")} | {"thiếu created" | not nonempty(e, "created")})) |
(({"P0/P1 bắt buộc có mitigation (biện pháp bù)" | t in {"P0", "P1"}; not nonempty(e, "mitigation")} |
{"đã hết hạn" | time.parse_rfc3339_ns(sprintf("%sT23:59:59Z", [e.expires])) <= time.now_ns()}) |
{sprintf("thời hạn %d ngày vượt trần %d ngày của %s", [days, max_exception_days[t], t]) |
	nonempty(e, "created")
	days := round((parse_day(e.expires) - parse_day(e.created)) / day_ns)
	days > max_exception_days[t]
})

excepted(m) if {
	some e in data.exceptions
	exception_scope(e)
	e.id in aliases(m)
	e.package == m.artifact.name
	count(exception_problems(e, tier(m))) == 0
}

is_known(m) if {
	some a in aliases(m)
	sprintf("%s|%s", [a, m.artifact.name]) in data.known
}

# Gộp alias của mọi match cùng (CVE chuẩn, package) -> các dòng trùng thành 1
all_aliases(m) := sort({a |
	some mm in input.matches
	canon(mm) == canon(m)
	mm.artifact.name == m.artifact.name
	some a in aliases(mm)
})

finding(m, t) := {
	"msg": sprintf("[%s/%s] %s %s@%s sev=%s epss=%v kev=%v fix=%v SLA=%dd", [
		t, owner(m), canon(m), m.artifact.name, m.artifact.version,
		m.vulnerability.severity, round(epss(m) * 100) / 100, is_kev(m),
		m.vulnerability.fix.versions, sla_days[t],
	]),
	"id": canon(m),
	"aliases": all_aliases(m),
	"package": m.artifact.name,
	"version": m.artifact.version,
	"tier": t,
	"owner": owner(m),
	"team": team(m),
	"sla_days": sla_days[t],
	"fix_available": has_fix(m),
}

new_blocker(m, t) if {
	t == "P0"
	not is_known(m)
}

new_blocker(m, t) if {
	t == "P1"
	has_fix(m)
	not is_known(m)
}

# ---------- BLOCK: finding mới nguy hiểm ----------
deny contains finding(m, t) if {
	some m in input.matches
	t := tier(m)
	new_blocker(m, t)
	not excepted(m)
}

# ---------- WARN: vẫn chịu SLA ----------
warn contains finding(m, t) if {
	some m in input.matches
	t := tier(m)
	t in {"P0", "P1", "P2", "P3"}
	not new_blocker(m, t)
	not excepted(m)
}

# ---------- WARN: exception khớp finding nhưng không hợp lệ ----------
warn contains {
	"msg": sprintf("[EXCEPTION-INVALID] %s %s: %s", [canon(m), m.artifact.name, concat("; ", problems)]),
	"id": canon(m),
	"package": m.artifact.name,
} if {
	some m in input.matches
	some e in data.exceptions
	exception_scope(e)
	e.id in aliases(m)
	e.package == m.artifact.name
	problems := exception_problems(e, tier(m))
	count(problems) > 0
}
