#!/usr/bin/env bash
# Disposable hosted public CI only. No deployment, no real data, no credentials.
set -Eeuo pipefail
mode=${1:?}; [[ $mode == expiry || $mode == crash ]]
test "${GITHUB_ACTIONS:-}" = true; test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${PUBLIC_REPO:-}" = true; test "${EVENT_NAME:-}" = workflow_dispatch
test "$(id -u)" -ne 0; test "$(cat /proc/1/comm)" = systemd; test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
root="$GITHUB_WORKSPACE"; stage=/var/lib/mas-rc3-ext06; unit=mas-rc3-ext06.service
py=/opt/hostedtoolcache/Python/3.14.10/x64/bin/python3.14
# Fail closed on drift. Do not silently relax accepted executable pins.
echo 'ee456eb76dd1a7a1b86a41a8002901f24a7b7ae9ca89ea8ceae77dc5a9f94cba  /opt/hostedtoolcache/Python/3.14.10/x64/bin/python3.14' | sha256sum -c -
echo '6fa7bcff852a5498e63940784fb42f1419e7a54ac4272ea470bec9c46f2fb254  /usr/sbin/nginx' | sha256sum -c -
test "$(dpkg-query -W -f='${Version}' nginx)" = '1.24.0-2ubuntu7.21'
(cd "$root" && sha256sum -c SHA256SUMS.txt)
"$py" -I -B "$root/rc3/ci/verify_inputs.py"
wheels=$(mktemp -d "$RUNNER_TEMP/ext06-wheels.XXXXXXXX")
"$py" -I -B -m pip --isolated --disable-pip-version-check --no-input --no-cache-dir download --index-url https://pypi.org/simple --no-deps --only-binary=:all: --require-hashes -r "$root/rc3/lab/requirements-linux.lock" -d "$wheels"
"$py" -I -B "$root/rc3/ci/verify_inputs.py" "$wheels"
for dir in /var /var/lib; do test -d "$dir" && test ! -L "$dir"; test "$(stat -c '%u %a' "$dir")" = '0 755'; done
test ! -e "$stage" && test ! -L "$stage"
sudo -n install -d -o root -g root -m 0755 "$stage" "$stage/rc3" "$stage/rc3/lab" "$stage/rc3/ci" "$stage/rc3/ingress" "$stage/ext" "$stage/wheels"
# Stage only pinned, explicit source paths. Never execute candidate Python as root.
while read -r hash path; do
  case "$path" in rc3/*|ext/*) sudo -n install -o root -g root -m 0444 "$root/$path" "$stage/$path";; esac
done < "$root/SHA256SUMS.txt"
for wheel in "$wheels"/*.whl; do sudo -n install -o root -g root -m 0444 "$wheel" "$stage/wheels/$(basename "$wheel")"; done
(cd "$stage" && grep -E '  (rc3|ext)/' "$root/SHA256SUMS.txt" | sha256sum -c -)
venv="$stage/venv"
sudo -n install -d -o "$(id -u)" -g "$(id -g)" -m 0755 "$venv"
base=(--quiet --property=Type=exec --property=PrivateNetwork=yes --property=PrivateTmp=yes --property=ProtectSystem=strict --property=ProtectHome=yes --property=ProtectControlGroups=yes --property=NoNewPrivileges=yes --property=KillMode=control-group --property=Restart=no --property=TasksMax=128 --property=MemoryMax=1G --property=TimeoutStopSec=1s --property=SendSIGKILL=yes --property=WorkingDirectory=/tmp)
clean=(/usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin HOME=/tmp LANG=C.UTF-8 PIP_CONFIG_FILE=/dev/null)
prep(){ sudo -n systemd-run "${base[@]}" --wait --pipe --collect --property=RuntimeMaxSec=180s --uid="$(id -u)" --gid="$(id -g)" --property="ReadWritePaths=$venv" "${clean[@]}" "$@"; }
prep "$py" -I -B -m venv "$venv"
prep "$venv/bin/python" -I -B -m pip --isolated --disable-pip-version-check --no-input --no-cache-dir install --no-index --no-deps --only-binary=:all: --require-hashes --no-compile --find-links "$stage/wheels" -r "$stage/rc3/lab/requirements-linux.lock"
sudo -n chown -R --no-dereference root:root "$venv"; sudo -n chmod -R go-w "$venv"
sudo -n systemd-run "${base[@]}" --wait --pipe --collect --property=RuntimeMaxSec=30s --property=DynamicUser=yes "${clean[@]}" "$venv/bin/python" -I -B -m pip --isolated --disable-pip-version-check check
# Persistent one-shot marker remains until disposable VM deletion. No rearm.
sudo -n mkdir -m 0700 "$stage/consumed"; sudo -n sync -f "$stage"
cleanup(){
  local rc=$?
  sudo -n systemctl stop "$unit" >/dev/null 2>&1 || true
  if ((rc)); then
    sudo -n systemctl show "$unit" -p Result -p ActiveState -p ExecMainStatus || true
    # Export bounded allowlisted metadata only. Never print raw journal.
    sudo -n journalctl -u "$unit" --no-pager -o cat | LC_ALL=C grep -Ex '^(EXT06_DIAG_(NATIVE|SDK) (PHASE (ENTRY|CONTEXT|INVENTORY|FIXTURE|SOCKET|CLIENT|NEGATIVE|FREEZE|APP|SERVE)|ERROR (AssertionError|RuntimeError|ValueError|TypeError|ImportError|ModuleNotFoundError|AttributeError|OSError|PermissionError|FileNotFoundError|CalledProcessError|TimeoutError|ConnectError|HTTPStatusError|SSLError|ExceptionGroup|ReadTimeout|RemoteProtocolError|McpError|ConnectionRefusedError|KeyError|Other) (native_seam\.py|sdk_uds\.py|test_mtls\.py|sdk_child\.py|server\.py|lab_core\.py|assert_contract\.py|admission\.py|unknown):[0-9]{1,5})|INSTALLED_PINS_PASS 29|EXT06_REAL_SDK_MTLS_PASS|EXT06_NEGATIVE_SEAM_PASS|EXT06_READY_FROZEN_INGRESS)$' | head -n 40 || true
  fi
  return "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
read -r wall_end start end < <(/usr/bin/python3 -I -B -c 'import time; n=time.clock_gettime_ns(time.CLOCK_BOOTTIME); print(int(time.time())+60,n,n+60_000_000_000)')
sudo -n systemd-run "${base[@]}" --unit="$unit" --property=DynamicUser=yes --property=RuntimeMaxSec=54s --property=LimitNOFILE=128 --property=StandardOutput=journal --property=StandardError=journal "${clean[@]}" MAS_LAB_MODE=local MAS_LAB_BUILD=ffffffffffffffffffffffffffffffff MAS_LAB_HOST=127.0.0.1:18082 "MAS_LAB_EXPIRES_UNIX=$wall_end" "MAS_LAB_LEASE_END_NS=$end" "$venv/bin/python" -I -B "$stage/ext/native_seam.py"
ready=0
for i in {1..120}; do
  if sudo -n journalctl -u "$unit" --no-pager -o cat | grep -Fx 'EXT06_READY_FROZEN_INGRESS' >/dev/null; then ready=1;break;fi
  a=$(sudo -n systemctl show "$unit" -p ActiveState --value); [[ $a == active || $a == activating ]] || exit 1
  sleep .25
done
test "$ready" = 1
for marker in EXT06_REAL_SDK_MTLS_PASS EXT06_NEGATIVE_SEAM_PASS; do sudo -n journalctl -u "$unit" --no-pager -o cat | grep -Fx "$marker"; done
main=$(sudo -n systemctl show "$unit" -p MainPID --value); cg=$(sudo -n systemctl show "$unit" -p ControlGroup --value)
test "$cg" = "/system.slice/$unit"; [[ $main =~ ^[1-9][0-9]*$ ]]
for pair in KillMode:control-group Restart:no PrivateNetwork:yes DynamicUser:yes; do test "$(sudo -n systemctl show "$unit" -p "${pair%%:*}" --value)" = "${pair#*:}"; done
test "$(sudo -n nsenter --target "$main" --net -- ip -o link show | awk -F': ' '{print $2}')" = lo
# Observer inspects listener addresses only, no candidate code as root.
sudo -n nsenter --target "$main" --net -- ss -H -ltn | awk '{print $4}' | grep -E '^127\.0\.0\.1:[0-9]+$'
test "$(sudo -n nsenter --target "$main" --net -- ss -H -ltn | wc -l)" = 1
mapfile -t pids < <(sudo -n cat "/sys/fs/cgroup$cg/cgroup.procs"); test "${#pids[@]}" -ge 3
uid=$(awk '/^Uid:/{print $2}' "/proc/$main/status"); test "$uid" -ne 0
for pid in "${pids[@]}"; do test "$(awk '/^Uid:/{print $2}' "/proc/$pid/status")" = "$uid"; done
if [[ $mode == crash ]]; then sudo -n systemctl kill --kill-whom=main --signal=SIGKILL "$unit"; fi
while :; do
 now=$(/usr/bin/python3 -I -B -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))'); test "$now" -lt "$end"
 a=$(sudo -n systemctl show "$unit" -p ActiveState --value)
 case "$a" in inactive|failed) break;; active|activating|deactivating|reloading|refreshing|maintenance) sleep .2;; *) exit 1;; esac
done
result=$(sudo -n systemctl show "$unit" -p Result --value)
if [[ $mode == expiry ]]; then test "$result" = timeout; test "$((now-start))" -ge 45000000000; else test "$result" = signal; fi
for pid in "${pids[@]}"; do test ! -e "/proc/$pid"; done
if test -e "/sys/fs/cgroup$cg/cgroup.procs"; then test -z "$(sudo -n cat "/sys/fs/cgroup$cg/cgroup.procs")"; fi
sleep 2
test "$(sudo -n systemctl show "$unit" -p MainPID --value)" = 0
test "$(sudo -n systemctl show "$unit" -p NRestarts --value)" = 0
now=$(/usr/bin/python3 -I -B -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))'); test "$now" -lt "$end"
# Canary is a synthetic value. Never export raw certificate or request logs.
if sudo -n journalctl -u "$unit" --no-pager -o cat | grep -F 'MAS_EXT06_SYNTHETIC_4CA9' >/dev/null; then exit 1; fi
printf 'EXT06_NATIVE_%s_PASS\n' "${mode^^}"
