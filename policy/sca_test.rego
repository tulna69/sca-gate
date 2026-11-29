package main

import rego.v1

mk(sev, epss_v, kev, fixes) := {"matches": [{
	"vulnerability": {
		"id": "CVE-X", "severity": sev,
		"epss": [{"epss": epss_v}],
		"knownExploited": kev,
		"fix": {"versions": fixes},
	},
	"relatedVulnerabilities": [],
	"artifact": {"name": "pkg", "version": "1.0"},
}]}

test_kev_blocks if count(deny) == 1 with input as mk("Low", 0.0, [{"cve": "CVE-X"}], [])
test_critical_with_fix_blocks if count(deny) == 1 with input as mk("Critical", 0.0, [], ["2.0"])
test_critical_no_fix_warns if {
	count(deny) == 0 with input as mk("Critical", 0.0, [], [])
	count(warn) == 1 with input as mk("Critical", 0.0, [], [])
}
test_high_epss_with_fix_blocks if count(deny) == 1 with input as mk("High", 0.9, [], ["2.0"])
test_high_low_epss_warns if {
	count(deny) == 0 with input as mk("High", 0.01, [], ["2.0"])
	count(warn) == 1 with input as mk("High", 0.01, [], ["2.0"])
}
test_low_ignored if {
	count(deny) == 0 with input as mk("Low", 0.01, [], ["2.0"])
	count(warn) == 0 with input as mk("Low", 0.01, [], ["2.0"])
}
# exception đầy đủ & hợp lệ (7 ngày, trong trần P0/P1)
exc(extra) := object.union({
	"id": "CVE-X", "package": "pkg", "reason": "r", "approved_by": "sec", "ticket": "SEC-1",
	"mitigation": "waf rule", "created": "2199-12-25", "expires": "2200-01-01",
}, extra)

test_exception_skips if count(deny) == 0 with input as mk("Critical", 0.0, [], ["2.0"])
	with data.exceptions as [exc({})]

test_expired_exception_blocks if count(deny) == 1 with input as mk("Critical", 0.0, [], ["2.0"])
	with data.exceptions as [exc({"created": "1999-12-25", "expires": "2000-01-01"})]

test_exception_missing_approver_blocks if {
	count(deny) == 1 with input as mk("Critical", 0.0, [], ["2.0"]) with data.exceptions as [object.remove(exc({}), ["approved_by"])]
	count(warn) == 1 with input as mk("Critical", 0.0, [], ["2.0"]) with data.exceptions as [object.remove(exc({}), ["approved_by"])]
}

test_p1_exception_needs_mitigation if count(deny) == 1 with input as mk("Critical", 0.0, [], ["2.0"])
	with data.exceptions as [object.remove(exc({}), ["mitigation"])]

test_p0_exception_over_ceiling_blocks if count(deny) == 1 with input as mk("Low", 0.0, [{"cve": "CVE-X"}], [])
	with data.exceptions as [exc({"created": "2199-12-01", "expires": "2200-01-01"})]

test_p0_exception_valid_skips if count(deny) == 0 with input as mk("Low", 0.0, [{"cve": "CVE-X"}], [])
	with data.exceptions as [exc({})]

test_p2_exception_without_mitigation_ok if {
	count(warn) == 0 with input as mk("High", 0.01, [], ["2.0"]) with data.exceptions as [object.remove(exc({"created": "2199-11-05"}), ["mitigation"])]
}

test_known_p1_warns_not_blocks if {
	count(deny) == 0 with input as mk("Critical", 0.0, [], ["2.0"]) with data.known as ["CVE-X|pkg"]
	count(warn) == 1 with input as mk("Critical", 0.0, [], ["2.0"]) with data.known as ["CVE-X|pkg"]
}

test_known_kev_warns_not_blocks if count(deny) == 0 with input as mk("Low", 0.0, [{"cve": "CVE-X"}], []) with data.known as ["CVE-X|pkg"]

test_service_scoped_exception_applies if count(deny) == 0 with input as mk("Critical", 0.0, [], ["2.0"])
	with data.service as "goof"
	with data.exceptions as [exc({"service": "goof"})]

test_service_scoped_exception_other_service_blocks if count(deny) == 1 with input as mk("Critical", 0.0, [], ["2.0"])
	with data.service as "other"
	with data.exceptions as [exc({"service": "goof"})]
