#!/usr/bin/env bash
##
# @file run-tests.sh
# @brief One-command test harness for SneakyTurtle.
#
# Runs every automated suite, prints a summary table and exits non-zero if any suite failed.
# Full output of each suite is kept in a log directory so a failure can be read afterwards.
#
# Suites:
#   unit      Rust unit tests of the app (crypto, storage, contact codes); needs no network
#   integ     Rust integration tests (chat::integration_tests, names start with "it_")
#   relay     Relay server crate: config, dashboard HTTP API and real libp2p relaying
#   frontend  TypeScript tests (vitest): formatting, theme, Rust <-> TS name contracts
#
# Usage:
#   scripts/run-tests.sh [-l] [-v] [-k] [-o DIR] [suite ...]
#     -l      list the suites and exit
#     -v      verbose: stream each suite's output instead of only the summary
#     -k      keep going after a failure (default); use -f to stop at the first one
#     -f      fail fast
#     -o DIR  log directory (default: target/test-logs)
#   With no suite names, all suites run.
#
# Environment:
#   TAURI_DIR   Cargo project holding the app's Rust code (default: src-tauri). Set it to a
#               crate that compiles without the GTK/WebKit system libraries if you are on a
#               machine that lacks them; unit and integ then run there.
#   CARGO_ARGS  Extra arguments for every cargo invocation (for example "--offline").
##
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAURI_DIR="${TAURI_DIR:-$ROOT/src-tauri}"
LOG_DIR="$ROOT/target/test-logs"
VERBOSE=0
FAIL_FAST=0
ALL_SUITES=(unit integ relay frontend)

if [ -t 1 ]; then GREEN=$'\e[32m'; RED=$'\e[31m'; DIM=$'\e[2m'; OFF=$'\e[0m'; else GREEN=; RED=; DIM=; OFF=; fi

usage() { sed -n '/^# Usage:/,/^# Environment:/p' "$0" | sed '$d;s/^# \{0,1\}//'; }

while getopts "lvkfo:h" opt; do
  case "$opt" in
    l) printf '%s\n' "${ALL_SUITES[@]}"; exit 0 ;;
    v) VERBOSE=1 ;;
    k) FAIL_FAST=0 ;;
    f) FAIL_FAST=1 ;;
    o) LOG_DIR="$OPTARG" ;;
    h|*) usage; exit 2 ;;
  esac
done
shift $((OPTIND - 1))

SUITES=("$@")
[ ${#SUITES[@]} -eq 0 ] && SUITES=("${ALL_SUITES[@]}")
for s in "${SUITES[@]}"; do
  case " ${ALL_SUITES[*]} " in *" $s "*) ;; *) echo "unknown suite: $s (try -l)" >&2; exit 2 ;; esac
done

mkdir -p "$LOG_DIR"
[ -d "$HOME/.cargo/bin" ] && export PATH="$HOME/.cargo/bin:$PATH"

# Counters filled by run_suite.
declare -A STATUS COUNT SECS

##
# @brief Run one command, log it, and record status, test count and duration.
# @param $1 suite name
# @param $2 directory to run in
# @param $@ the command
run_suite() {
  local name="$1" dir="$2"; shift 2
  local log="$LOG_DIR/$name.log" start=$SECONDS rc
  if [ ! -d "$dir" ]; then
    STATUS[$name]="SKIP"; COUNT[$name]="-"; SECS[$name]=0
    echo "$name: directory $dir not found" >"$log"
    return 0
  fi
  printf '%s▶ %s%s\n' "$DIM" "$name" "$OFF"
  if [ $VERBOSE -eq 1 ]; then
    (cd "$dir" && "$@") 2>&1 | tee "$log"; rc=${PIPESTATUS[0]}
  else
    (cd "$dir" && "$@") >"$log" 2>&1; rc=$?
  fi
  SECS[$name]=$((SECONDS - start))
  COUNT[$name]="$(count_tests "$log")"
  if [ $rc -eq 0 ]; then STATUS[$name]="PASS"; else STATUS[$name]="FAIL"; fi
  return $rc
}

##
# @brief Pull the number of passed tests out of cargo's or vitest's summary lines.
count_tests() {
  local log="$1" n
  n=$(grep -E '^test result:' "$log" | sed -E 's/.* ([0-9]+) passed.*/\1/' | paste -sd+ - | bc 2>/dev/null)
  [ -z "$n" ] && n=$(sed -E 's/\x1b\[[0-9;]*m//g' "$log" | grep -E '^ *Tests ' | sed -E 's/.* ([0-9]+) passed.*/\1/' | tail -1)
  echo "${n:-?}"
}

for suite in "${SUITES[@]}"; do
  case "$suite" in
    unit)     run_suite unit "$TAURI_DIR" cargo test ${CARGO_ARGS:-} --lib -- --skip chat::integration_tests ;;
    integ)    run_suite integ "$TAURI_DIR" cargo test ${CARGO_ARGS:-} --lib chat::integration_tests ;;
    relay)    run_suite relay "$ROOT/relay" cargo test ${CARGO_ARGS:-} ;;
    frontend) run_suite frontend "$ROOT" npx --no-install vitest run ;;
  esac
  rc=$?
  if [ $rc -ne 0 ] && [ $FAIL_FAST -eq 1 ]; then break; fi
done

echo
printf '%-10s %-6s %7s %6s\n' SUITE RESULT TESTS TIME
printf '%-10s %-6s %7s %6s\n' ---------- ------ ------- ------
failed=0
for suite in "${SUITES[@]}"; do
  st="${STATUS[$suite]:-NOT-RUN}"
  case "$st" in PASS) col=$GREEN ;; FAIL) col=$RED; failed=1 ;; *) col=$DIM ;; esac
  printf '%-10s %s%-6s%s %7s %5ss\n' "$suite" "$col" "$st" "$OFF" "${COUNT[$suite]:--}" "${SECS[$suite]:-0}"
done
echo
if [ $failed -eq 1 ]; then
  echo "Failures: see logs in $LOG_DIR (failed tests are listed under 'failures:' in each log)."
  exit 1
fi
echo "Logs: $LOG_DIR"
