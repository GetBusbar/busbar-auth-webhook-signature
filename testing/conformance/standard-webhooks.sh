#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run the published Standard Webhooks v1 known answer against the packaged verifier.
set -eu

out=${CONFORMANCE_OUT:?}
row=${CONFORMANCE_SUITE:?}
runner=${BUSBAR_PLUGIN_CONFORMANCE_BIN:?}
image=${BUSBAR_PLUGIN_CDYLIB:?}
revision=d897a9ffdcbb694d8b7fcfbbe18aba43fe0dbddf
digest=b14cf85776116f14644f7cc113da82ac89b9ebd453576aa58a4d2cabf0cefd68
source="https://raw.githubusercontent.com/standard-webhooks/standard-webhooks/$revision/libraries/javascript/ecosystem-tests/shared/cases.mjs"
fixture="$out/standard-webhooks-upstream.mjs"

# The upstream file is fetched at its pinned commit, not vendored: its published test-vector
# signing secret then never sits in this repository. Fail closed on any byte difference.
curl -fsSL --retry 3 --connect-timeout 30 --max-time 120 --max-filesize 1048576 \
    -o "$fixture.part" "$source"
printf '%s  %s\n' "$digest" "$fixture.part" > "$out/upstream.sha256"
sha256sum -c "$out/upstream.sha256"
mv "$fixture.part" "$fixture"

# The pinned source is upstream's unmodified libraries/javascript/ecosystem-tests/shared/cases.mjs.
# Read its fixed v1 fixture as data. The consumer has no signing, challenge or v2a interface.
secret=$(sed -n 's/^const SECRET = "\([^"]*\)";$/\1/p' "$fixture")
message_id=$(sed -n 's/^const MSG_ID = "\([^"]*\)";$/\1/p' "$fixture")
payload=$(sed -n "s/^const PAYLOAD = '\(.*\)';$/\1/p" "$fixture")
timestamp=$(sed -n 's/^const FIXED_TIMESTAMP = new Date(\([0-9][0-9]*\) \* 1000);$/\1/p' "$fixture")
signature=$(sed -n 's/^ *"\(v1,[A-Za-z0-9+/=]\{1,\}\)",$/\1/p' "$fixture" | sed -n '1p')
: "${secret:?missing fixture secret}"
: "${message_id:?missing fixture message ID}"
: "${payload:?missing fixture payload}"
: "${timestamp:?missing fixture timestamp}"
: "${signature:?missing fixture signature}"

# Independently reproduce upstream's known answer before interpreting the verifier result.
key=$(printf '%s' "${secret#whsec_}" | openssl base64 -d -A | od -An -v -tx1 | tr -d ' \n')
reference=$(printf '%s.%s.%s' "$message_id" "$timestamp" "$payload" |
    openssl dgst -sha256 -mac HMAC -macopt "hexkey:$key" -binary | openssl base64 -A)
control=fail
if [ "v1,$reference" = "$signature" ]; then control=pass; fi
printf '%s\n' "$control" > "$out/reference-control.txt"

case_header() {
    cat <<'TOML'
format = "busbar.conformance.cases/1"
kind = "auth"
[image]
former_names = ["webhook-signature"]
TOML
}

write_case() {
    name=$1
    body=$2
    now=$3
    expectation=$4
    cat <<TOML

[[auth]]
name = "$name"
settings = { variant = "standard-webhooks", subject = "conformance-sender", signing_secret = { env = "WEBHOOK_SECRET" } }
[auth.needs]
secrets = [{ pointer = "/signing_secret", value = "$secret" }]

[[auth.cases]]
method = "POST"
path = "/v1/webhooks/inbound"
authority = "edge.example.com"
peer = "203.0.113.9:4000"
now_s = $now
headers = [["webhook-id", "$message_id"], ["webhook-timestamp", "$timestamp"], ["webhook-signature", "$signature"]]
body = $(jq -cn --arg body "$body" '$body')
expect = { $expectation }
TOML
}

identify='subject = "conformance-sender"'
reject='rejected = "BAD_CREDENTIAL"'
{
    case_header
    write_case 'official v1 known-answer delivery' "$payload" "$timestamp" "$identify"
    write_case 'tampered payload' "$payload " "$timestamp" "$reject"
    write_case 'expired timestamp' "$payload" "$((timestamp + 301))" "$reject"
} > "$out/subject.toml"
{
    case_header
    write_case 'tampered payload must fail the acceptance assertion' "$payload " "$timestamp" "$identify"
} > "$out/negative.toml"

subject_rc=0
"$runner" --image "$image" --kind auth --cases "$out/subject.toml" --out "$out/subject" || subject_rc=$?
negative_rc=0
"$runner" --image "$image" --kind auth --cases "$out/negative.toml" --out "$out/negative" || negative_rc=$?

# The runner numbers suites from zero. Consume each expected ID exactly once, in any order.
count_cases() {
    awk -v expected="$2" '
        BEGIN {
            for (i = 0; i < expected; i++) pending["suite." i] = 1
        }
        /^[[:space:]]/ { next } # Indented lines are case details.
        /^PASS[[:space:]]+admit[[:space:]]/ { admitted = 1 }
        {
            id = ($1 == "NOT" && $2 == "RUN") ? $3 : $2
            if (id !~ /^suite\./) next
            if (!(id in pending)) invalid = 1
            delete pending[id]
            total++
            if ($1 == "PASS") passed++
            if ($1 == "FAIL") failed++
        }
        END {
            if (!admitted || invalid || total != expected) exit 1
            printf "%d %d %d\n", total, passed, failed
        }
    ' "$1"
}

negative=not-red
if [ "$negative_rc" -eq 1 ] && [ "$(count_cases "$out/negative/report.txt" 1)" = '1 0 1' ] &&
    grep -q ', got rejected (code ' "$out/negative/report.txt"; then
    negative=graded-red
fi

counts=$(count_cases "$out/subject/report.txt" 3) || counts='0 0 0'
read -r total passed failed <<EOF_COUNTS
$counts
EOF_COUNTS
status=fail
if [ "$subject_rc" -eq 0 ] && [ "$total $passed $failed" = '3 3 0' ] &&
    [ "$control" = pass ] && [ "$negative" = graded-red ]; then
    status=pass
fi
jq -n --arg revision "$revision" --arg control "$control" --arg negative "$negative" \
    --argjson passed "$passed" --argjson failed "$failed" '
    {schema:"busbar.conformance.report/1", kind:"conformance", origin:"third-party",
     suite:{name:"Standard Webhooks v1 verifier vectors", version:"v1", commit:$revision},
     total:3, passed:$passed, failed:$failed, skipped:(3-$passed-$failed),
     controls:{control:$control, negative_control:$negative}}' > "$out/report.json"
jq -n --arg row "$row" --arg status "$status" '
    {schema:"busbar.conformance.verdict/1", suite:$row, status:$status, armed:true,
     standard:"Standard Webhooks", spec_version:"v1"}' > "$out/verdict.json"
test "$status" = pass
