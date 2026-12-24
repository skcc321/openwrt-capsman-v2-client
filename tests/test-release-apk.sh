#!/bin/bash
# Offline checks for the release packaging scripts and workflow:
# argument/guard handling of scripts/ci-build-apk.sh, the publish flow of
# scripts/ci-publish-release.sh against a stub `gh`, and the workflow's
# permission and secret surface.  No network, no SDK download.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
ok()   { echo "ok   $*"; }
bad()  { echo "FAIL $*"; fails=$((fails + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
# expect_fail NAME PATTERN CMD...: must exit non-zero and mention PATTERN
expect_fail() {
    local name=$1 pat=$2 out; shift 2
    if out=$("$@" 2>&1); then bad "$name (succeeded)"; return; fi
    if grep -q -- "$pat" <<<"$out"; then ok "$name"; else bad "$name (message: $out)"; fi
}

build=$root/scripts/ci-build-apk.sh
pub=$root/scripts/ci-publish-release.sh
version=$(tr -d '\n' < "$root/VERSION")
# publish tests use a version no real tag has, so only the stub knows it
pv=9.9.8

# --- ci-build-apk.sh guards -------------------------------------------------
check "--list names a target" bash -c "'$build' --list | grep -qx qualcommax-ipq50xx"
check "--list is the release target only" test "$("$build" --list | tr '\n' ' ')" = "qualcommax-ipq50xx "
expect_fail "usage error"        "usage" "$build"
expect_fail "unknown target"     "unknown target" env APK_SIGN_KEY_FILE= "$build" nonesuch "$tmp/o"
expect_fail "key required"       "APK_SIGN_KEY_FILE" env -u APK_SIGN_KEY_FILE "$build" qualcommax-ipq50xx "$tmp/o"
echo "not a key" > "$tmp/junk.pem"
expect_fail "junk key rejected"  "PEM private key" env APK_SIGN_KEY_FILE="$tmp/junk.pem" "$build" qualcommax-ipq50xx "$tmp/o"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/k.pem" 2>/dev/null
expect_fail "tag must match VERSION" "does not match VERSION" \
    env APK_SIGN_KEY_FILE="$tmp/k.pem" RELEASE_TAG=v0.0.0-wrong "$build" qualcommax-ipq50xx "$tmp/o"
openssl pkey -in "$tmp/k.pem" -pubout -out "$tmp/pubonly.pem"
expect_fail "public key is not a signing key" "PEM private key" \
    env APK_SIGN_KEY_FILE="$tmp/pubonly.pem" "$build" qualcommax-ipq50xx "$tmp/o"

# --- ci-publish-release.sh against a stub gh -------------------------------
mkdir -p "$tmp/bin"
cat > "$tmp/bin/gh" <<'STUB'
#!/bin/bash
# records calls; the "release" is the directory $STUB_REL
echo "gh $*" >> "$STUB_LOG"
case "$1 $2" in
"release view")
    if [ "${3:-}" = "$STUB_TAG" ] && [ -d "$STUB_REL" ] && [ "${4:-}" = "" ]; then exit 0; fi
    if [ "${4:-}" = "--json" ]; then ls "$STUB_REL"; exit 0; fi
    exit 1 ;;
"release create") mkdir -p "$STUB_REL"; shift 3
    for a in "$@"; do if [ -f "$a" ]; then cp "$a" "$STUB_REL/"; fi; done ;;
"release upload") shift 3
    for a in "$@"; do if [ -f "$a" ]; then cp "$a" "$STUB_REL/"; fi; done ;;
"release edit") ;;
"release delete-asset") rm -f "$STUB_REL/$4" ;;
"release download") d=; while [ $# -gt 0 ]; do [ "$1" = --dir ] && d=$2; shift; done
    cp "$STUB_REL/SHA256SUMS" "$d/" ;;
*) echo "stub gh: unexpected $*" >&2; exit 2 ;;
esac
STUB
chmod +x "$tmp/bin/gh"
export STUB_LOG=$tmp/gh.log STUB_TAG=v$pv STUB_REL=$tmp/release PATH="$tmp/bin:$PATH" GH_REPO=o/r

mkdir "$tmp/out"
apk=capagent-$pv-r1_aarch64_cortex-a53.apk
echo payload > "$tmp/out/$apk"
echo index > "$tmp/out/packages-aarch64_cortex-a53.adb"
cp "$tmp/pubonly.pem" "$tmp/out/capagent-apk.pub.pem"
printf 'package:      %s\nsource_sha:   %s\n' "$apk" 0000 > "$tmp/out/BUILD-INFO.qualcommax-ipq50xx.txt"

check "publish creates the release" bash -c "'$pub' v$pv '$tmp/out' >/dev/null 2>&1"
check "create uses --verify-tag"    grep -q -- "release create v$pv .*--verify-tag" "$STUB_LOG"
check "assets uploaded"             bash -c "cd '$tmp/release' && ls | grep -qx '$apk' && ls | grep -qx SHA256SUMS && ls | grep -qx BUILD-INFO.txt && ls | grep -qx capagent-apk.pub.pem"
check "index uploaded"               bash -c "cd '$tmp/release' && ls | grep -qx packages-aarch64_cortex-a53.adb && grep -q packages-aarch64_cortex-a53.adb SHA256SUMS"
check "SHA256SUMS matches payload"  bash -c "cd '$tmp/release' && sha256sum -c SHA256SUMS >/dev/null"
check "no private key published"    bash -c "! grep -rq 'PRIVATE KEY' '$tmp/release'"
: > "$STUB_LOG"
check "re-run updates in place"     bash -c "'$pub' v$pv '$tmp/out' >/dev/null 2>&1"
check "re-run uses upload --clobber" grep -q -- "release upload v$pv .*--clobber" "$STUB_LOG"
check "re-run does not re-create"   bash -c "! grep -q 'release create' '$STUB_LOG'"
echo stale > "$tmp/release/capagent-apk-deadbeef.pub.pem"
check "re-run removes stale assets" bash -c "'$pub' v$pv '$tmp/out' >/dev/null 2>&1 && [ ! -e '$tmp/release/capagent-apk-deadbeef.pub.pem' ]"
cp "$tmp/k.pem" "$tmp/out/capagent-apk.pub.pem"
expect_fail "refuses a private key" "private key" "$pub" "v$pv" "$tmp/out"
cp "$tmp/pubonly.pem" "$tmp/out/capagent-apk.pub.pem"
echo "package: x" > "$tmp/out/BUILD-INFO.other.txt"
expect_fail "package/info mismatch" "BUILD-INFO" "$pub" "v$pv" "$tmp/out"
rm "$tmp/out/BUILD-INFO.other.txt"
expect_fail "apk of another version" "does not belong" "$pub" v9.9.9 "$tmp/out"
expect_fail "CI needs the tag in the checkout" "not found in the checkout" env GITHUB_ACTIONS=true "$pub" "v$pv" "$tmp/out"
mv "$tmp/out/packages-aarch64_cortex-a53.adb" "$tmp/idx"
expect_fail "index required per package" "repository indexes" "$pub" "v$pv" "$tmp/out"
mv "$tmp/idx" "$tmp/out/packages-aarch64_cortex-a53.adb"

# the real tag in this checkout (upstream tags are fetched) pins the source SHA
if want=$(git -C "$root" rev-parse -q --verify "refs/tags/v$version^{commit}"); then
    mkdir "$tmp/real"
    ra=capagent-$version-r1_aarch64_cortex-a53.apk
    echo payload > "$tmp/real/$ra"; echo index > "$tmp/real/packages-aarch64_cortex-a53.adb"; cp "$tmp/pubonly.pem" "$tmp/real/capagent-apk.pub.pem"
    printf 'package:      %s\nsource_sha:   %s\n' "$ra" 0000 > "$tmp/real/BUILD-INFO.t.txt"
    expect_fail "source SHA must match the tag" "was not built from" env STUB_TAG=v$version "$pub" "v$version" "$tmp/real"
    printf 'package:      %s\nsource_sha:   %s\n' "$ra" "$want" > "$tmp/real/BUILD-INFO.t.txt"
    # invoked as the workflow does: relative script path, from the repo root
    check "matching source SHA publishes" bash -c "cd '$root' && env GITHUB_ACTIONS=true STUB_TAG=v$version STUB_REL='$tmp/release2' scripts/ci-publish-release.sh v$version '$tmp/real' >/dev/null 2>&1"
else
    echo "skip source-SHA check: tag v$version not in this checkout"
fi

# --- workflow surface ---------------------------------------------------------
wf=$root/.github/workflows/release-apk.yml
# The pushed fork branch carries the workflow as docs/fork/ (a token without
# the workflow scope cannot push .github/workflows); the owner moves it.
[ -f "$wf" ] || wf=$root/docs/fork/release-apk.workflow.yml
check "triggers: tag push + dispatch only" test "$(sed -n '/^on:/,/^[a-z]/p' "$wf" | grep -oE '^  [a-z_]+:' | tr -d ' :\n')" = "pushworkflow_dispatch"
check "default permissions read-only"      bash -c "sed -n '/^permissions:/,/^$/p' '$wf' | grep -q 'contents: read'"
check "contents: write only on the job"    test "$(grep -c 'contents: write' "$wf")" = 1
check "one secret, APK_SIGNING_KEY"        test "$(grep -o 'secrets\.[A-Z_]*' "$wf" | sort -u | tr '\n' ' ')" = "secrets.APK_SIGNING_KEY "
check "no key material in the repo"       bash -c "! git -C '$root' grep -qE -- '-----BEGIN [A-Z ]*PRIVATE KEY' -- . ':!tests/test-release-apk.sh'"

[ "$fails" -eq 0 ] && echo "all release-apk tests passed" || { echo "$fails failure(s)"; exit 1; }
