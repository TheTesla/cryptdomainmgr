#!/bin/bash

# First run all phases at once, then repeat them forever.
#
# $1               config content for the repeated phases, e.g.
#                  "[cdm]    postwait=172800"
# CDM_PHASE_PAUSE  seconds to wait before each repeated phase, only used
#                  if postwait is not configured (default: 2 days)
# CDM_CONFIG_DIR   directory of the config files

set -e

CONFIG_DIR="${CDM_CONFIG_DIR:-/etc/cryptdomainmgr}"
EXTRA=()
if [ -n "$1" ]; then
  EXTRA=(--config-content "$1")
fi

PAUSE="${CDM_PHASE_PAUSE:-172800}"
if [[ "$1" == *postwait* ]] || grep -qsE '^[[:space:]]*postwait' "$CONFIG_DIR"/*; then
  PAUSE=""
fi

phase() {
  echo
  echo "    Running cryptdomainmgr ${1^^}"
  echo "----------------------------------------"
  cryptdomainmgr "--$1" "$CONFIG_DIR"/* "${@:2}"
}

for p in update prepare rollover cleanup; do
  phase "$p"
done

while true; do
  for p in prepare rollover cleanup; do
    if [ -n "$PAUSE" ]; then
      sleep "$PAUSE"
    fi
    phase "$p" "${EXTRA[@]}"
  done
done
