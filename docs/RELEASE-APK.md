# Release packages (signed `.apk` and an `apk` repository)

Pushing a tag `vMAJOR.MINOR.PATCH` runs `.github/workflows/release-apk.yml`.
On `fork/release-3` the file is stored as `docs/fork/release-apk.workflow.yml`
(a token without the `workflow` scope cannot push into `.github/workflows`):
the repository owner moves it to `.github/workflows/release-apk.yml`.
It builds the static `capagent`, wraps it in the OpenWrt package from
`openwrt/capagent`, **signs it**, builds a **signed repository index** for it,
and attaches everything to the GitHub Release of that tag. The same file works
unchanged in a fork and in the upstream repository: it uses only the built-in
token and one repository secret supplied by the owner of that repository.

Packages use OpenWrt's `apk` format, so they target OpenWrt 25.12 and newer
(and OpenWrt main). OpenWrt 24.10 and older use `opkg`/`.ipk` and are not
built here.

## What a release contains

| asset | purpose |
|---|---|
| `capagent-<version>-r1_<arch>.apk` | the package, one per supported package architecture |
| `packages-<arch>.adb` | the signed `apk` index of that package (see "Install on a router") |
| `capagent-apk.pub.pem` | public half of the signing key (fixed name, so `releases/latest/download/` URLs are stable) |
| `SHA256SUMS` | SHA-256 of the packages, indexes and the public key |
| `BUILD-INFO.txt` | version, **source commit SHA**, SDK and mbedTLS inputs with their hashes, binary hash |

The tag must equal `v` + the content of `VERSION` (a mismatch fails the
build), and the release is built from the tagged commit. The package
release number is `r1`; the file name carries the package architecture so
several targets can share one release. The index uses the same file names
(`apk mkndx --pkgname-spec '${name}-${version}_${arch}.apk'`).

Supported targets are listed by `scripts/ci-build-apk.sh --list`. Today:

| target | OpenWrt SDK | package arch | devices |
|---|---|---|---|
| `qualcommax-ipq50xx` | 25.12.7 (pinned by SHA-256) | `aarch64_cortex-a53` | Xiaomi AX3000 RA80 (IPQ5018) |

One package per architecture serves every OpenWrt 25.12.x release and main:
the binary is static (own musl, own mbedTLS), the package depends on `libc`
and `iw` only, and `apk` 3.0.5 (25.12) and 3.0.10 (main) read each other's
packages and indexes. The SDKs of 25.12.6 and 25.12.7 produce byte-identical
packages. The workflow builds with the pinned release SDK only; the daily
OpenWrt **main** SDK (`qualcommax-ipq50xx-snapshot`) is a manual comparison
target (`scripts/ci-build-apk.sh qualcommax-ipq50xx-snapshot ...` with a
throw-away key; it yields a different binary because GCC 15 changes it) and is
deliberately not run next to the release key. When a new 25.12.x SDK is out, change `REL` and
`SDK_SHA256` of the `qualcommax-ipq50xx` row (hash from the release's
`sha256sums`). Other rows: `qualcommax-ipq50xx-25.12.6`, `x86-64-25.12.6`
(only to run the install test in a QEMU guest).

Adding a target is one more row in `target_info()` and `TARGETS` in
`scripts/ci-build-apk.sh` (release, SDK path, SDK SHA-256, package arch, ELF
machine). The SDK and mbedTLS downloads are pinned by SHA-256 and verified
before use.

## Owner setup (once per repository)

0. On `fork/release-3`: `git mv docs/fork/release-apk.workflow.yml
   .github/workflows/release-apk.yml`, commit and push it (a token with the
   `workflow` scope, i.e. the owner). Without this file a tag push does
   nothing. Move it, do not keep both copies.

1. Create a signing key. Keep the private key out of the repository (`*.pem`
   is ignored) and out of chat; RSA 3072 is what was tested:

   ```sh
   umask 077
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out capagent-apk-signing.pem
   ```

2. Store it as the repository secret `APK_SIGNING_KEY` (Settings → Secrets
   and variables → Actions → Repository secrets; the full PEM text), or:

   ```sh
   gh secret set APK_SIGNING_KEY --repo OWNER/REPO < capagent-apk-signing.pem
   ```

   This is the only secret. The release itself is created with the
   workflow's own `GITHUB_TOKEN` (`contents: write`, granted to the one job
   only). If the secret is missing the workflow fails; it never publishes an
   unsigned package.

3. Publish the public key's SHA-256 somewhere users can compare it with
   (README, signed tag message, your site):
   `openssl pkey -in capagent-apk-signing.pem -pubout | sha256sum` is the
   hash of the exact public-key file the build uploads (also listed in
   `SHA256SUMS`).

4. Release: `git tag v0.7.3 && git push origin v0.7.3`. To rebuild an
   existing release, run the workflow from that tag (Actions → Release APK →
   Run workflow, "Use workflow from" = the tag); assets are replaced, stale ones (an old key, a dropped target) are
   deleted, and the release notes are rewritten (this
   fails if the repository enables immutable releases). Running it from a
   branch fails on purpose.

Hardening (optional, recommended upstream): a repository secret can be read by
a workflow on any branch that someone with write access pushes. To limit the
key to release tags, store it as an *environment* secret instead (Settings →
Environments → `release`, deployment tags `v*`, optionally required
reviewers), add `environment: release` to the job, and restrict who may create
`v*` tags with a tag ruleset. The default here stays a plain repository secret
so the workflow works unchanged in any fork.

Rotating the key: see "Key rotation" below.

## Install on a router (repository: `apk add`, `apk upgrade`)

On the router (OpenWrt 25.12 or newer). `OWNER/REPO` is the repository that
published the release:

```sh
ARCH=$(apk --print-arch)                       # must be a package arch in the release
U=https://github.com/OWNER/REPO/releases/latest/download
wget -O /etc/apk/keys/capagent-apk.pem "$U/capagent-apk.pub.pem"
sha256sum /etc/apk/keys/capagent-apk.pem       # compare with the hash the owner published
echo "$U/packages-$ARCH.adb" >> /etc/apk/repositories.d/customfeeds.list
apk update && apk add capagent
```

Later: `apk update && apk upgrade` (the init script lets procd restart the
daemon when the binary changed). Remove: `apk del capagent`; delete the key
file and the feed line if you no longer want to trust them: `apk` trusts a key
in `/etc/apk/keys/` for **every** package and index it handles, not only
capagent.

`sysupgrade` keeps `/etc/apk/repositories.d/customfeeds.list` and the `/etc/cap`
files the package lists in `/lib/upgrade/keep.d`, but **not** the key and not
the installed package. After a firmware upgrade run, on the new image:
`apk add capagent`. To keep the key add its path to `/etc/sysupgrade.conf`:
`echo /etc/apk/keys/capagent-apk.pem >> /etc/sysupgrade.conf` (do not add the
whole directory: it would overwrite the keys of the new release).

A single file also installs: copy `capagent-apk.pub.pem` to `/etc/apk/keys/`,
then `apk add ./capagent-<version>-r1_<arch>.apk`. Without the key `apk`
rejects the package as having an untrusted signature; do not use
`--allow-untrusted`.

The key shipped next to the package only proves the package and key belong
together. Authenticity needs the key hash from the repository owner through
a second channel (step 3 above).

## Key rotation

An index can carry several signatures; `apk` accepts it if one of them is
made by a trusted key. To rotate: generate the new key, publish its public
half next to the old one for one release, sign that release's indexes with
both (`apk adbsign --allow-untrusted --sign-key new.pem packages-<arch>.adb`
after the normal build, which signs with the old key), ship the new public key
to users (`wget` as above, a second file name), and from the next release sign
with the new key only and delete the old key from `/etc/apk/keys/`. Tested on
the host: an index signed by both keys verifies against a keys directory with
only the old key and against one with only the new key. (This is a procedure
for the owner; the workflow does not automate it.)

## Reproduce locally

The workflow is two scripts, runnable on any Linux x86_64 host with GNU awk,
curl, zstd, bzip2, openssl, python3 and the OpenWrt SDK host tools:

```sh
APK_SIGN_KEY_FILE=/path/to/private.pem RELEASE_TAG=v$(cat VERSION) \
    scripts/ci-build-apk.sh qualcommax-ipq50xx /tmp/out /tmp/work   # outside the checkout
```

It verifies the signatures of the package and the index with the public key
(and that both fail without it), the package name, version and architecture,
and that the binary is a static AArch64 ELF. With the same RSA key, commit and
`SOURCE_DATE_EPOCH` two fresh builds gave byte-identical packages and indexes
(RSA PKCS#1 signatures are deterministic; an EC key is accepted but is not
expected to repeat). `tests/test-release-apk.sh` runs the offline guard and
publish tests (stub `gh`); it needs no network.

## Not covered

* The workflow tests do not install the AArch64 package on a router.
  Install, upgrade and removal from a feed were run in a QEMU x86_64 guest
  with the same scripts, outside this repository.
* The GitHub download redirect (`releases/latest/download/...` answers 302 to
  the asset storage) was tested against a local stand-in server with the
  SDK's `apk`, not against github.com.
* The package does not supply a patched `wpad`; the stock one lacks the
  external-RSN support capagent needs.
* mbedTLS 3.6.7 (the SDK recipe's version) builds the released binary; the
  mipsel CI job uses 3.6.2. Both are pinned by SHA-256.
* The package depends on what `openwrt/capagent/Makefile` declares; this
  workflow does not change the package contents.
