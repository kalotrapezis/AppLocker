#!/bin/bash
# Settles whether this reader ever authenticates without the right finger.
# Answers 0m's last open question. Writes a report you can paste back.
# Usage: tools/fp-truth-test.sh [case]   (no arg = all)
set -u
REPORT="${HOME}/fp-report.txt"
USER_NAME="${SUDO_USER:-$USER}"

say() { printf '%s\n' "$*" | tee -a "$REPORT"; }
rule() { say "------------------------------------------------------------"; }

# One verify. Echoes just the verdict word: match | no-match | error | nothing
one_verify() {
  local out
  out=$(timeout "${1:-15}" fprintd-verify "$USER_NAME" 2>&1)
  printf '%s\n' "$out" >> "$REPORT.raw"
  case "$out" in
    *verify-match*)     echo match ;;
    *verify-no-match*)  echo no-match ;;
    *verify-retry*|*verify-swipe*|*verify-finger*) echo retry ;;
    *rror*|*isconnect*) echo error ;;
    *)                  echo nothing ;;
  esac
}

ask() { read -r -p "$1 [Enter when ready] " _ </dev/tty; }

case_0_env() {
  rule; say "CASE 0 — environment (no finger needed)"
  say "when:        $(date '+%F %T')"
  say "reader:      $(lsusb | grep -i 'fing\|chipsail' || echo 'NOT ON THE BUS')"
  say "enrolled:    $(fprintd-list "$USER_NAME" 2>&1 | grep -o '#[0-9]*: .*' | tr '\n' ' ')"
  say "kde-fp PAM:  $(grep -h 'pam_fprintd\|pam_deny' /etc/pam.d/kde-fingerprint 2>/dev/null | tr -s ' \t' ' ' | tr '\n' '|')"
  say "kde PAM:     $(grep -h 'pam_fprintd\|pam_applocker' /etc/pam.d/kde 2>/dev/null | tr -s ' \t' ' ' | tr '\n' '|')"
  say "sudo PAM:    $(grep -h 'pam_fprintd\|pam_applocker' /etc/pam.d/sudo 2>/dev/null | tr -s ' \t' ' ' | tr '\n' '|')"
  local d
  d=$(journalctl --since today 2>/dev/null | grep -c 'usb .*: USB disconnect')
  say "USB disconnects today: $d   (0l measured 38/day when the link is bad)"
}

case_1_untouched() {
  rule; say "CASE 1 👻 UNTOUCHED SENSOR x5.  THE question. Touch NOTHING."
  ask "Hands off the reader."
  local i r matches=0
  for i in 1 2 3 4 5; do
    r=$(one_verify 12); say "  run $i: $r"
    [ "$r" = match ] && matches=$((matches+1))
  done
  say "VERDICT: $matches/5 matched with no finger."
  [ "$matches" -gt 0 ] \
    && say "  => BYPASS IS REAL. Fingerprint must stay off everywhere." \
    || say "  => no phantom match. The reader does not open on nothing."
}

case_2_one_press() {
  rule; say "CASE 2 👯 ONE press, TWO verifies. Press on the FIRST only."
  ask "Press ONCE when the first prompt appears, then hand off."
  local a b
  a=$(one_verify 15); say "  press   : $a"
  b=$(one_verify 15); say "  no press: $b"
  [ "$b" = match ] \
    && say "VERDICT: one press authenticated TWICE => this is the Nov-24 pattern." \
    || say "VERDICT: one press = one auth. Correct behaviour."
}

case_3_wrong_finger() {
  rule; say "CASE 3 🦹 WRONG finger (anything but right index)."
  ask "Use a finger you never enrolled."
  local r; r=$(one_verify 15); say "  result: $r"
  [ "$r" = match ] \
    && say "VERDICT: WRONG FINGER ACCEPTED => the chip does not discriminate." \
    || say "VERDICT: wrong finger refused. The chip discriminates."
}

case_4_reliability() {
  rule; say "CASE 4 👮 RIGHT finger x5. Measures the USB link, not security."
  ask "Press your right index on each prompt."
  local i r ok=0 err=0
  for i in 1 2 3 4 5; do
    r=$(one_verify 15); say "  run $i: $r"
    [ "$r" = match ] && ok=$((ok+1))
    [ "$r" = error ] || [ "$r" = nothing ] && err=$((err+1))
  done
  say "VERDICT: $ok/5 genuine matches, $err/5 device failures."
  [ "$err" -gt 0 ] && say "  => the link is flaky (0f/0l). Physical fix, not software."
}

: > "$REPORT"; : > "$REPORT.raw"
say "AppLocker fingerprint truth test — user $USER_NAME"
command -v fprintd-verify >/dev/null || { say "fprintd-verify missing: apt install fprintd"; exit 1; }

case "${1:-all}" in
  0) case_0_env ;;
  1) case_1_untouched ;;
  2) case_2_one_press ;;
  3) case_3_wrong_finger ;;
  4) case_4_reliability ;;
  all) case_0_env; case_1_untouched; case_2_one_press; case_3_wrong_finger; case_4_reliability ;;
  *) say "unknown case: $1 (use 0..4 or all)"; exit 2 ;;
esac
rule; say "Report: $REPORT   (raw fprintd output: $REPORT.raw)"
