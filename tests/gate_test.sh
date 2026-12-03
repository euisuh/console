#!/usr/bin/env bash
# End-to-end check of the nginx notes gate against a running stack.
# Usage: CRED_ID=... CRED_PW=... tests/gate_test.sh [base_url]
set -euo pipefail
BASE="${1:-http://127.0.0.1:8088}"
: "${CRED_ID:?set CRED_ID}" "${CRED_PW:?set CRED_PW}"
fail=0

check() { # name expected actual
  if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected $2, got $3"; fail=1; fi
}
status() { curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$@"; }
login() { # id pw -> prints "code<TAB>cookie"
  local hdr; hdr=$(mktemp)
  local code; code=$(curl -s -o /dev/null -D "$hdr" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    --data "$(python3 -c 'import json,sys; print(json.dumps({"id":sys.argv[1],"password":sys.argv[2]}))' "$1" "$2")" \
    "$BASE/notes/api/auth")
  local cookie; cookie=$(grep -i '^set-cookie: notes_session=' "$hdr" | sed -E 's/^[Ss]et-[Cc]ookie: (notes_session=[^;]*).*/\1/' | tr -d '\r' || true)
  rm -f "$hdr"
  printf '%s\t%s' "$code" "$cookie"
}

GATE="302 $BASE/credential?service=notes"
for p in /notes /notes/index.html /notes-app.jsx; do
  check "no session: $p redirects to gate" "$GATE" "$(status "$BASE$p")"
done
check "forged cookie: /notes/index.html refused" "$GATE" \
  "$(status -H 'Cookie: notes_session=eyJzdWIiOiJ4In0.forged.sig' "$BASE/notes/index.html")"

IFS=$'\t' read -r code cookie < <(login "$CRED_ID" "wrong-$CRED_PW") || true
check "wrong credential: 401" "401" "$code"
check "wrong credential: no cookie" "" "${cookie:-}"

IFS=$'\t' read -r code cookie < <(login "$CRED_ID" "$CRED_PW") || true
check "valid credential: 200" "200" "$code"
for p in /notes /notes/index.html /notes-app.jsx; do
  check "valid session: $p served" "200 " "$(status -H "Cookie: $cookie" "$BASE$p")"
done
check "credential page stays public" "200 " "$(status "$BASE/credential")"

exit $fail
