#!/bin/bash
# Publish the packages built by scripts/ci-build-apk.sh as a GitHub Release.
#
#   GH_REPO=owner/repo GH_TOKEN=... scripts/ci-publish-release.sh TAG DIR
#
# DIR holds what ci-build-apk.sh wrote: capagent-*.apk, the public key and
# BUILD-INFO.<target>.txt.  This adds SHA256SUMS and BUILD-INFO.txt, creates
# the release for the existing TAG (or updates it when re-run), uploads the
# files and reads the result back.  Works in any repository that has the tag;
# GH_REPO selects it.  Needs the gh CLI and a token with contents: write.
set -euo pipefail

die() { echo "ci-publish-release: $*" >&2; exit 1; }
[ $# -eq 2 ] || die "usage: $0 TAG DIR"
TAG=$1; DIR=$2
REPO=$(cd "$(dirname "$0")/.." && pwd)   # before cd: $0 may be relative
[ -n "${GH_REPO:-}" ] || die "GH_REPO (owner/repo) is required"
cd "$DIR"

shopt -s nullglob
apks=(capagent-*.apk)
infos=(BUILD-INFO.*.txt)
[ ${#apks[@]} -gt 0 ] || die "no capagent-*.apk in $DIR"
[ ${#infos[@]} -eq ${#apks[@]} ] || die "${#apks[@]} packages but ${#infos[@]} BUILD-INFO files"
KEY=capagent-apk.pub.pem
[ -f "$KEY" ] || die "$KEY missing"
indexes=(packages-*.adb)
[ ${#indexes[@]} -eq ${#apks[@]} ] || die "${#apks[@]} packages but ${#indexes[@]} repository indexes"
! grep -q 'PRIVATE' "$KEY" || die "refusing to publish a private key"

# the release must be of this tag: names carry its version, and each build
# record names the commit the tag points at (checked in CI, where the tag is
# always present; a local run without the tag only warns)
for f in "${apks[@]}"; do
    [[ $f == capagent-${TAG#v}-r*_*.apk ]] || die "$f does not belong to $TAG"
    grep -qxF "package:      $f" <(cat "${infos[@]}") || die "no BUILD-INFO record for $f"
done
want=$(git -C "$REPO" rev-parse -q --verify "refs/tags/$TAG^{commit}" || true)
if [ -n "$want" ]; then
    for f in "${infos[@]}"; do
        grep -qxF "source_sha:   $want" "$f" || die "$f was not built from $TAG ($want)"
    done
elif [ -n "${GITHUB_ACTIONS:-}" ]; then
    die "tag $TAG not found in the checkout"
else
    echo "ci-publish-release: warning: tag $TAG not found locally; source SHA not checked" >&2
fi

for f in "${infos[@]}"; do cat "$f"; echo; done > BUILD-INFO.txt
sha256sum "${apks[@]}" "${indexes[@]}" "$KEY" > SHA256SUMS

{
    echo "capagent ${TAG#v}: signed OpenWrt apk packages, built by CI from this tag."
    echo
    echo "| file | SHA-256 |"
    echo "|---|---|"
    while read -r sum name; do echo "| \`$name\` | \`$sum\` |"; done < SHA256SUMS
    echo
    echo "Router (OpenWrt 25.12 or newer, apk). As a repository, so that \`apk upgrade\` works:"
    echo
    echo '```sh'
    echo 'ARCH=$(apk --print-arch)'
    echo "U=https://github.com/$GH_REPO/releases/latest/download"
    echo "wget -O /etc/apk/keys/capagent-apk.pem \$U/$KEY"
    echo 'sha256sum /etc/apk/keys/capagent-apk.pem   # compare with the key hash in the table'
    echo 'echo "$U/packages-$ARCH.adb" >> /etc/apk/repositories.d/customfeeds.list'
    echo 'apk update && apk add capagent'
    echo '```'
    echo
    echo "Or install one file: copy the key to /etc/apk/keys/ and run \`apk add ./capagent-${TAG#v}-r1_<arch>.apk\`."
    echo
    echo "The public key proves the package was signed by the holder of the matching"
    echo "private key. Compare the key's SHA-256 above with the value the repository"
    echo "owner published out of band before trusting it. \`BUILD-INFO.txt\` records"
    echo "the source commit, SDK and mbedTLS inputs. See docs/RELEASE-APK.md."
} > RELEASE-NOTES.md

files=("${apks[@]}" "${indexes[@]}" "$KEY" SHA256SUMS BUILD-INFO.txt)
if gh release view "$TAG" >/dev/null 2>&1; then
    echo "== release $TAG exists: replacing its assets" >&2
    gh release upload "$TAG" "${files[@]}" --clobber
    gh release edit "$TAG" --notes-file RELEASE-NOTES.md
else
    echo "== creating release $TAG" >&2
    gh release create "$TAG" "${files[@]}" --verify-tag \
        --title "capagent ${TAG#v}" --notes-file RELEASE-NOTES.md
fi

# converge: drop assets of an earlier run that this run no longer produces
# (a rotated key's old .pub.pem, a removed target), so the release matches SHA256SUMS
while IFS= read -r name; do
    [ -n "$name" ] || continue
    grep -qxF "$name" < <(printf '%s\n' "${files[@]}") || gh release delete-asset "$TAG" "$name" --yes </dev/null
done < <(gh release view "$TAG" --json assets --jq '.assets[].name')

# read back: exactly our files are attached, and the published SHA256SUMS is ours
published=$(gh release view "$TAG" --json assets --jq '.assets[].name')
for f in "${files[@]}"; do
    grep -qxF "$f" <<<"$published" || die "asset $f missing after upload"
done
rb=$(mktemp -d)
trap 'rm -rf "$rb"' EXIT
gh release download "$TAG" --pattern SHA256SUMS --dir "$rb"
[ "$(grep -c . <<<"$published")" -eq "${#files[@]}" ] || die "unexpected assets on the release: $published"
cmp SHA256SUMS "$rb/SHA256SUMS" || die "published SHA256SUMS differs from the local one"
echo "== published $TAG: ${files[*]}" >&2
