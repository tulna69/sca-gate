#!/usr/bin/env bash
# Risk-based SCA gate: syft -> grype -> conftest (policy) -> DefectDojo (SLA theo tier)
#   ./run.sh up | down [-v]
#   ./run.sh test                         unit-test policy rego
#   ./run.sh scan <service> [pr|main]     pr  : scan + policy + deploy-freeze, KHÔNG ghi DefectDojo (job PR)
#                                         main: + import + sync SLA + SLA gate (job main/release)
#       SRC_DIR=<thư mục>  thư mục mã nguồn cần quét (bắt buộc khi chạy tay)
#       ENFORCE=0          chỉ báo cáo, không chặn (pilot 2-4 tuần trước khi bật chặn)
#   ./run.sh wait                         chờ DefectDojo khởi động xong (chỉ dùng sau `up`)
#   ./run.sh jenkins                      dựng Jenkins local (http://localhost:$JENKINS_PORT) có sẵn job sca-gate
#   VEX: đặt vex/<service>.openvex.json (OpenVEX, chỉ not_affected) thì gate tự áp dụng; lint sai => exit 14
# Exit code: 0 ok | 1 policy/SLA fail | 10-12 lỗi tool | 13 DB grype quá cũ | 14 VEX sai | 20 DefectDojo không với tới (fail-closed)
set -uo pipefail
cd "$(dirname "$0")"
DC="docker compose"
# Lần đầu: tạo .env từ .env.example, thay CHANGE_ME bằng giá trị ngẫu nhiên
if [ ! -f .env ] && [ -f .env.example ]; then
  rnd() { openssl rand -hex "$1"; }
  sed -e "s|CHANGE_ME_ADMIN|$(rnd 6)|" -e "s|CHANGE_ME_SECRET|$(rnd 24)|" -e "s|CHANGE_ME_AES|$(rnd 16)|" \
      -e "s|CHANGE_ME_PG|$(rnd 6)|" -e "s|CHANGE_ME_JENKINS|$(rnd 6)|" .env.example > .env
  echo "đã tạo .env (mật khẩu ngẫu nhiên, xem trong file)"
fi
run() { $DC run --rm -T "$@"; }

# ENFORCE=0 (giai đoạn pilot): vi phạm chính sách chỉ báo, không chặn. Lỗi công cụ / fail-closed (10-13, 20) vẫn đỏ.
verdict() {
  [ "$1" = 0 ] && return 0
  [ "${ENFORCE:-1}" = 0 ] && { echo "REPORT-ONLY (ENFORCE=0): có vi phạm nhưng KHÔNG chặn build"; return 0; }
  return 1
}

scan() {
  local svc=$1 mode=${2:-main}
  export SERVICE=$svc DD_PRODUCT=$svc OUT_DIR=./out/$svc
  [ "$mode" = "pr" ] && OUT_DIR=./out/_pr/$svc   # job PR không ghi đè kết quả của job main
  [ -n "${SRC_DIR:-}" ] || { echo "thiếu SRC_DIR (thư mục mã nguồn cần quét)"; return 2; }
  export SRC_DIR
  [ -d "$SRC_DIR" ] || { echo "không thấy $SRC_DIR"; return 2; }
  mkdir -p "$OUT_DIR"
  rm -f "${OUT_DIR:?}"/grype.json "${OUT_DIR:?}"/conftest.json "${OUT_DIR:?}"/known.json
  echo "##### service=$svc mode=$mode src=$SRC_DIR"
  echo "== 1/5 syft: SBOM (CycloneDX)"
  run syft dir:/src -o cyclonedx-json=/out/sbom.cdx.json -q || return 10
  echo "== 2/5 grype: vuln scan từ SBOM + kiểm tra độ mới của DB"
  local VX=() VEXSRC="vex/$svc.openvex.json"   # VEX do security duyệt: not_affected thì grype loại finding
  rm -f "$OUT_DIR/vex.openvex.json"
  if [ -f "$VEXSRC" ]; then
    cp "$VEXSRC" "$OUT_DIR/vex.openvex.json"
    run --entrypoint python gate -I /scripts/vexlint.py lint /out/vex.openvex.json || return 14
    VX=(--vex /out/vex.openvex.json)
  fi
  run grype sbom:/out/sbom.cdx.json -o json --file /out/grype.json -q ${VX[@]+"${VX[@]}"} || return 11
  [ -f "$OUT_DIR/vex.openvex.json" ] && run --entrypoint python gate -I /scripts/vexlint.py report /out/vex.openvex.json /out/grype.json
  run gate dbcheck || return 13
  echo "== 3/5 conftest: risk policy (finding MỚI vs ĐÃ BIẾT)"
  if [ "${NO_DD:-0}" = "1" ]; then
    echo "{\"known\":[],\"service\":\"$svc\"}" > "$OUT_DIR/known.json"
  else
    run gate known || return 20
  fi
  local C="test /out/grype.json -p /policy -d /policy/data -d /out/known.json"
  run conftest $C --no-fail -o json > "$OUT_DIR/conftest.json"
  run conftest $C --all-namespaces --no-color; local prc=$?
  if [ "$mode" = "pr" ] || [ "${NO_DD:-0}" = "1" ]; then
    local frc=0
    if [ "${NO_DD:-0}" != "1" ]; then
      echo "== 4/5 DefectDojo (chỉ đọc): deploy freeze nếu có P0/P1 quá hạn SLA chưa được gỡ"
      run gate freeze; frc=$?
    fi
    echo; echo "RESULT[$svc/$mode]: policy=$([ $prc = 0 ] && echo PASS || echo FAIL)  freeze=$([ $frc = 0 ] && echo PASS || echo FAIL)"
    verdict $(( prc + frc )); return
  fi
  echo "== 4/5 DefectDojo: import + SLA theo tier"
  run gate upload && run gate sync || return 12
  echo "== 5/5 DefectDojo: SLA gate"
  run gate sla; local src=$?
  echo; echo "RESULT[$svc/$mode]: policy=$([ $prc = 0 ] && echo PASS || echo FAIL)  sla=$([ $src = 0 ] && echo PASS || echo FAIL)"
  verdict $(( prc + src ))
}

case "${1:-}" in
up)   $DC up -d; echo "DefectDojo: http://localhost:$(grep ^DD_PORT .env | cut -d= -f2)  (user/pass trong .env)";;
test) run conftest verify -p /policy && run --entrypoint python gate -I /scripts/test_dd.py && run --entrypoint python gate -I /scripts/test_vex.py;;
wait) run gate wait;;
scan) shift; scan "${1:?thiếu <service>}" "${2:-main}";;
jenkins)   # cần DefectDojo đang chạy (./run.sh up && ./run.sh wait)
  sed "s|^SCA_HOME=.*|SCA_HOME=$PWD|" .env > .env.tmp && mv .env.tmp .env
  if ! grep -q '^DD_TOKEN=.\+' .env; then
    tok=$(run gate token 2>/dev/null | tail -1)
    [ -n "$tok" ] || { echo "không lấy được DD_TOKEN: DefectDojo chạy chưa? (./run.sh up && ./run.sh wait)"; exit 20; }
    echo "DD_TOKEN=$tok" >> .env
  fi
  $DC --profile jenkins up -d --build jenkins
  echo "Jenkins: http://localhost:$(grep ^JENKINS_PORT .env | cut -d= -f2)  (admin / JENKINS_ADMIN_PASSWORD trong .env)";;
down) shift; $DC --profile tools --profile jenkins down "$@";;
*)    sed -n '2,13p' "$0";;
esac
