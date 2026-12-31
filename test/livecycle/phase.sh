#!/bin/bash
# ./phase.sh update|prepare|rollover|cleanup   run a phase and check the result
# ./phase.sh prepare renew                     renew the certificate in any case
# ./phase.sh check                             check only, change nothing
# ./phase.sh teardown                          remove the test records from the DNS
D="$(dirname "$(realpath "$0")")"
RUN="$D/run" # state, keys and logs, ignored by git
REPO="$(dirname "$(dirname "$D")")"
CREDS="${CDM_CREDS:-$REPO/test_inwxcreds.conf}"
PY="$REPO/.venv/bin/python"
[ -x "$PY" ] || PY=python3
umask 077
mkdir -p "$RUN/log"
sed "s#@RUN@#$RUN#" "$D/testcycle.conf" > "$RUN/testcycle.conf"

cdm() { # phase, further arguments
  local log="$RUN/log/$(date +%Y%m%d-%H%M%S)-$1.log"
  echo "== running $1 (log: $log)"
  if ! (cd "$REPO" && "$PY" -m cryptdomainmgr "--$1" "$RUN/testcycle.conf" "$CREDS" "${@:2}") > "$log" 2>&1; then
    echo "ERROR in phase $1, end of the log:"; tail -n 25 "$log"; exit 1
  fi
  echo "Phase $1 successful"
}

case "$1" in
  update|rollover|cleanup) cdm "$1" ;;
  prepare)
    if [ "$2" = "renew" ]; then cdm prepare --config-content '[cert]  extraflags=-x'; else cdm prepare; fi ;;
  check) ;;
  teardown)
    cdm cleanup --config-content '[domain:test.entroserv.de]  tlsa.tcp.443=  dkim.testdkim='
    cdm update --config-content '[domain:test.entroserv.de]  acme='
    ;;
  *) sed -n '2,5p' "$0"; exit 1 ;;
esac

# the name servers publish changes with a delay: repeat a failed check
tries=1
[ "$1" = "check" ] || tries="${CDM_CHECK_TRIES:-19}"
for ((i = 1; ; i++)); do
  out="$("$PY" "$D/check.py" "$1" 2>&1)"; rc=$?
  if [ $rc -eq 0 ] || [ $i -ge $tries ]; then break; fi
  [ $i -eq 1 ] && echo "== waiting for the name server (up to $(((tries - 1) * 10)) s)"
  sleep "${CDM_CHECK_PAUSE:-10}"
done
echo "$out"
exit $rc
