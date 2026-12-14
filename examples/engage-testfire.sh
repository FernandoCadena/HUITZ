#!/usr/bin/env bash
# Example: drive HUITZ against the AltoroMutual deliberately-vulnerable test app.
#
# Run this on your Kali host where HUITZ is serving, the Kali tools are
# installed, the network can reach the target, and your LLM key is configured.
#
#   export HUITZ_URL=http://127.0.0.1:8799
#   export HUITZ_API_TOKEN=<your token>
#   ./examples/engage-testfire.sh
#
# Only run this against a host you are authorized to test. AltoroMutual/testfire
# is published as an intentionally vulnerable demo app; this script scopes a
# single host and lets HUITZ's guardrails gate anything intrusive to approval.
set -euo pipefail

URL="${HUITZ_URL:-http://127.0.0.1:8799}"
TARGET="${TARGET:-demotestfire.azurewebsites.net}"
: "${HUITZ_API_TOKEN:?set HUITZ_API_TOKEN}"
AUTH="Authorization: Bearer ${HUITZ_API_TOKEN}"

jqr() { python3 -c "import sys,json;print(json.load(sys.stdin)$1)"; }

echo "==> Preflight: is HUITZ configured to execute tools?"
curl -s "${URL}/api/tools" -H "$AUTH" | python3 -c '
import sys,json; d=json.load(sys.stdin); c=d["coverage"]
print(f"   installed {c[\"installed\"]}/{c[\"total\"]} catalog tools")' || true

echo "==> 1) Create engagement"
CO=$(curl -s -XPOST "${URL}/api/companies" -H "$AUTH" \
  -d '{"name":"testfire"}' | jqr '["id"]')
echo "   company=$CO"

echo "==> 2) Authorize scope (single host)"
curl -s -XPOST "${URL}/api/companies/${CO}/scope" -H "$AUTH" \
  -d "{\"kind\":\"domain\",\"value\":\"${TARGET}\",\"note\":\"authorized test app\"}" >/dev/null

echo "==> 3) Launch autonomous task"
TASK=$(curl -s -XPOST "${URL}/api/tasks" -H "$AUTH" -d "{
  \"company_id\":\"${CO}\",
  \"goal\":\"Assess the login at https://${TARGET}/login.jsp. Fingerprint the stack, enumerate the app, and test the login form for authentication and injection flaws. Record findings with evidence.\",
  \"skills\":[\"web-quick-triage\",\"offensive-sqli\",\"offensive-business-logic\"]
}" | jqr '["id"]')
echo "   task=$TASK"

echo "==> 4) Watch it. Useful calls:"
cat <<EOF
   # live state / budget
   curl -s ${URL}/api/tasks/${TASK} -H '${AUTH}' | python3 -m json.tool

   # exploration graph (what it planned)
   curl -s ${URL}/api/tasks/${TASK}/intents -H '${AUTH}' | python3 -m json.tool

   # commands it ran (evidence)
   curl -s ${URL}/api/tasks/${TASK}/commands -H '${AUTH}' | python3 -m json.tool

   # PENDING APPROVALS (intrusive actions wait here)
   curl -s "${URL}/api/tasks/${TASK}/approvals?pending=true" -H '${AUTH}' | python3 -m json.tool
   # approve one:
   curl -s -XPOST ${URL}/api/approvals/<approval-id>/decide -H '${AUTH}' -d '{"approved":true,"by":"you"}'

   # findings
   curl -s ${URL}/api/companies/${CO}/findings -H '${AUTH}' | python3 -m json.tool

   # full audit trail
   curl -s ${URL}/api/tasks/${TASK}/audit -H '${AUTH}' | python3 -m json.tool
EOF
