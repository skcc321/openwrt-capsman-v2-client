#!/bin/bash
# Build the signed capagent .apk for one OpenWrt target (25.12+ uses apk).
#
#   scripts/ci-build-apk.sh --list                 # supported targets
#   APK_SIGN_KEY_FILE=/path/private.pem \
#       scripts/ci-build-apk.sh TARGET OUTDIR [WORKDIR]
#
# What it does, in order (this is the same code the release workflow runs):
#   1. fetch the pinned OpenWrt SDK and mbedTLS, verify their SHA-256;
#   2. build the static capagent for the target's musl ABI (native/Makefile);
#   3. build the package with the SDK's own `make package/capagent/compile`,
#      with `apk mkpkg --sign-key` so the package is signed at creation;
#   4. verify: signature (accepted with the public key, rejected without it),
#      package arch/version/depends, binary ELF machine;
#   5. write OUTDIR/capagent-<ver>-r<rel>_<arch>.apk, the public key and
#      OUTDIR/BUILD-INFO.<target>.txt (version, source SHA, SHA-256, inputs).
#
# The private key is read from APK_SIGN_KEY_FILE only; it is never copied into
# OUTDIR or the repository.  Needs Linux x86_64 with GNU awk, curl, zstd,
# bzip2, openssl, python3 and the usual OpenWrt SDK host tools.
#
# Environment:
#   APK_SIGN_KEY_FILE        PEM private key (RSA or EC) that signs the package
#   PKG_RELEASE         apk release number, default 1
#   RELEASE_TAG         if set (CI), must equal v$(cat VERSION)
#   SOURCE_DATE_EPOCH   default: commit time of HEAD (reproducible output)
set -euo pipefail
# The SDK refuses to build, and packs wrong modes, under any other umask.
umask 022

# target table: name | openwrt release | target path | sdk tarball sha256 |
# toolchain arch/gcc | package arch.   Add a row per supported device family.
# The SDK hash comes from the release's sha256sums file.
OPENWRT_BASE=https://downloads.openwrt.org/releases
MBEDTLS_VER=3.6.7
MBEDTLS_SHA256=a7e8bcbec0e6f761b4af24f25677626b35f762f68eef79c08677a363212d11f6
MBEDTLS_URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$MBEDTLS_VER/mbedtls-$MBEDTLS_VER.tar.bz2

target_info() {
    case $1 in
    # Xiaomi AX3000 RA80 and other IPQ5018 devices
    qualcommax-ipq50xx-25.12.6)
        REL=25.12.6 TPATH=qualcommax/ipq50xx GCC=14.3.0
        SDK_SHA256=ac000dad1a2d14e1af7bc1baf77bdb181f3e9e4db1cf7c98b75252869d79b788
        PKG_ARCH=aarch64_cortex-a53 ELF_MACHINE=AArch64 ;;
    qualcommax-ipq50xx|qualcommax-ipq50xx-25.12.7)
        REL=25.12.7 TPATH=qualcommax/ipq50xx GCC=14.3.0
        SDK_SHA256=7813ca1f482df01a39e792cbf64b97fd7a24545bfbdafb3dfa7ee2da54bdc129
        PKG_ARCH=aarch64_cortex-a53 ELF_MACHINE=AArch64 ;;
    # main: the SDK tarball is replaced daily, so its hash cannot be pinned in
    # the repository; it is read from the https sha256sums file of that day and
    # recorded in BUILD-INFO.  GCC and the file name are discovered the same way.
    qualcommax-ipq50xx-snapshot)
        REL=snapshot TPATH=qualcommax/ipq50xx GCC=
        PKG_ARCH=aarch64_cortex-a53 ELF_MACHINE=AArch64 ;;
    # x86_64 is only used to run the install/upgrade/remove test in a QEMU guest
    x86-64-25.12.6)
        REL=25.12.6 TPATH=x86/64 GCC=14.3.0
        SDK_SHA256=1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc
        PKG_ARCH=x86_64 ELF_MACHINE=X86-64 ;;
    *) return 1 ;;
    esac
    SDK_NAME=openwrt-sdk-$REL-${TPATH//\//-}_gcc-${GCC}_musl.Linux-x86_64
    if [ "$REL" = snapshot ]; then
        # name and hash of today's SDK, from the https sha256sums of the target
        sums=$(curl -fsSL --retry 3 --proto '=https' "https://downloads.openwrt.org/snapshots/targets/$TPATH/sha256sums") ||
            die "cannot read the snapshot sha256sums"
        read -r SDK_SHA256 SDK_NAME < <(awk -v re="^[*]openwrt-sdk-${TPATH//\//-}_gcc-[0-9.]+_musl[.]Linux-x86_64[.]tar[.]zst$" \
            '$2 ~ re {sub(/^[*]/, "", $2); sub(/[.]tar[.]zst$/, "", $2); print $1, $2}' <<<"$sums")
        [[ ${SDK_SHA256:-} =~ ^[0-9a-f]{64}$ ]] && [ -n "${SDK_NAME:-}" ] || die "no snapshot SDK for $TPATH in sha256sums"
    fi
}
TARGETS="qualcommax-ipq50xx"

die() { echo "ci-build-apk: $*" >&2; exit 1; }
say() { echo "== $*" >&2; }

if [ "${1:-}" = "--list" ]; then
    for t in $TARGETS; do echo "$t"; done
    exit 0
fi
[ $# -ge 2 ] && [ $# -le 3 ] || die "usage: $0 TARGET OUTDIR [WORKDIR] | --list"
TARGET=$1
target_info "$TARGET" || die "unknown target '$TARGET' (see --list)"
[ "$(uname -sm)" = "Linux x86_64" ] || die "the OpenWrt SDK needs Linux x86_64"
KEY=${APK_SIGN_KEY_FILE:-}
[ -n "$KEY" ] && [ -r "$KEY" ] || die "APK_SIGN_KEY_FILE must name a readable PEM private key"
openssl pkey -in "$KEY" -noout -passin pass: 2>/dev/null || die "APK_SIGN_KEY_FILE is not an unencrypted PEM private key"
for tool in curl sha256sum tar zstd bzip2 make openssl python3 git readelf; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

REPO=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$2"; OUT=$(cd "$2" && pwd)
WORK=${3:-$(mktemp -d)}
mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
[[ $WORK != *' '* ]] || die "WORKDIR must not contain spaces"

VERSION=$(tr -d '\n' < "$REPO/VERSION")
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(_p[0-9]+)?$ ]] || die "VERSION '$VERSION' is not MAJOR.MINOR.PATCH"
# a release build must be for the version the tag names
[ -z "${RELEASE_TAG:-}" ] || [ "$RELEASE_TAG" = "v$VERSION" ] ||
    die "tag $RELEASE_TAG does not match VERSION $VERSION (expected v$VERSION)"
RELEASE=${PKG_RELEASE:-1}
[[ $RELEASE =~ ^[0-9]+$ ]] || die "PKG_RELEASE must be a number"
SRC_SHA=$(git -C "$REPO" rev-parse HEAD)
git -C "$REPO" diff --quiet HEAD -- || die "tracked files are modified; build from a clean checkout"
: "${SOURCE_DATE_EPOCH:=$(git -C "$REPO" show -s --format=%ct HEAD)}"
export SOURCE_DATE_EPOCH LC_ALL=C TZ=UTC

fetch() { # URL SHA256 FILE: download, verify, then move into place
    # a cached file is re-hashed too: a reused WORKDIR must not smuggle in other inputs
    if [ -f "$3" ]; then
        echo "$2  $3" | sha256sum -c - >/dev/null 2>&1 && return 0
        rm -f "$3"
    fi
    curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' -o "$3.part" "$1"
    echo "$2  $3.part" | sha256sum -c - >&2 || { rm -f "$3.part"; die "checksum mismatch: $1"; }
    mv "$3.part" "$3"
}

# 1. pinned inputs ----------------------------------------------------------
awk_v=$(awk --version 2>&1 || true)
grep -q 'GNU Awk' <<<"$awk_v" || die "GNU awk (gawk) is required by the SDK"
SDK=$WORK/$SDK_NAME
# the stamp ties an unpacked SDK to the pinned hash it came from
if [ "$(cat "$SDK/.pinned-sha256" 2>/dev/null)" != "$SDK_SHA256" ]; then
    say "SDK $SDK_NAME"
    if [ "$REL" = snapshot ]; then
        SDK_URL=https://downloads.openwrt.org/snapshots/targets/$TPATH/$SDK_NAME.tar.zst
    else
        SDK_URL=$OPENWRT_BASE/$REL/targets/$TPATH/$SDK_NAME.tar.zst
    fi
    fetch "$SDK_URL" "$SDK_SHA256" "$WORK/$SDK_NAME.tar.zst"
    rm -rf "$SDK"
    tar --zstd -xf "$WORK/$SDK_NAME.tar.zst" -C "$WORK"
    [ -f "$SDK/rules.mk" ] || die "SDK unpacked without rules.mk"
    echo "$SDK_SHA256" > "$SDK/.pinned-sha256"
fi
fetch "$MBEDTLS_URL" "$MBEDTLS_SHA256" "$WORK/mbedtls-$MBEDTLS_VER.tar.bz2"

# 2. static capagent --------------------------------------------------------
tc=("$SDK"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
[ ${#tc[@]} = 1 ] && [ -x "${tc[0]}" ] || die "expected exactly one SDK cross gcc"
CC=${tc[0]}; CROSS=${CC%gcc}
export STAGING_DIR=$SDK/staging_dir

MBED=$WORK/mbedtls-$MBEDTLS_VER-${SDK_SHA256:0:8}-$TARGET   # built by this SDK's compiler
if [ ! -f "$MBED/library/libmbedcrypto.a" ]; then
    say "mbedTLS $MBEDTLS_VER (static, CCM enabled)"
    rm -rf "$MBED"; mkdir -p "$MBED"
    tar -xjf "$WORK/mbedtls-$MBEDTLS_VER.tar.bz2" --strip-components=1 -C "$MBED"
    # docs/BUILD.md: the secure datachan needs AES-CCM
    (cd "$MBED" && python3 scripts/config.py set MBEDTLS_CCM_C &&
        make -j"$(nproc)" lib CC="$CC" AR="${CROSS}ar" >&2)
fi

say "capagent $VERSION ($SRC_SHA) for $PKG_ARCH"
SRC=$WORK/source
rm -rf "$SRC"; mkdir -p "$SRC"
git -C "$REPO" archive HEAD | tar -x -C "$SRC"
make -C "$SRC/native" -j"$(nproc)" CC="$CC" STRIP="${CROSS}strip" \
    MBEDTLS_INC="$MBED/include" MBEDTLS_LIB="$MBED/library" >&2
# native/Makefile names the output capagent-mipsel whatever the target is
BIN=$SRC/native/capagent-mipsel
# capture first: grep -q closing the pipe early would make readelf fail under pipefail
elf_h=$(readelf -h "$BIN"); elf_l=$(readelf -lW "$BIN")
grep -q "Machine:.*$ELF_MACHINE" <<<"$elf_h" || die "binary is not $ELF_MACHINE"
! grep -q INTERP <<<"$elf_l" || die "binary is not static"

# 3. package, signed at creation ---------------------------------------------
# The SDK's package-pack.mk calls `apk mkpkg` without a signing key, and
# `apk adbsign` cannot add one to a finished package (it drops the payload).
# Pass the key through one variable; the replace must match exactly once, so
# an SDK change fails the build instead of silently producing unsigned output.
python3 - "$SDK/include/package-pack.mk" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = '$(STAGING_DIR_HOST)/bin/apk mkpkg \\\n'
new = '$(STAGING_DIR_HOST)/bin/apk mkpkg $(if $(APK_SIGN_KEY_FILE),--sign-key "$(APK_SIGN_KEY_FILE)") \\\n'
if new not in s:
    if s.count(old) != 1:
        sys.exit("unexpected package-pack.mk in SDK")
    open(p, "w").write(s.replace(old, new))
PY
cd "$SDK"
# the SDK tarball ships without host/, where its prerequisite check writes
mkdir -p host
[ -f .config ] || make defconfig >&2
rm -rf package/capagent; mkdir -p package/capagent
cp -a "$SRC/openwrt/capagent/." package/capagent/
make package/capagent/clean >&2
make -j1 package/capagent/compile V=s CONFIG_PACKAGE_capagent=m \
    PKG_VERSION="$VERSION" PKG_RELEASE="$RELEASE" CAPAGENT_BIN="$BIN" \
    MULTI_CAP="$SRC/scripts/multi-cap.sh" PKG_SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    APK_SIGN_KEY_FILE="$KEY" >&2
shopt -s globstar nullglob
built=(bin/**/capagent-"$VERSION-r$RELEASE".apk)
[ ${#built[@]} = 1 ] || die "expected exactly one built capagent-$VERSION-r$RELEASE.apk, got ${#built[@]}"

# 4. verify -------------------------------------------------------------------
APK=$SDK/staging_dir/host/bin/apk
KEYS=$WORK/keys-$TARGET; NOKEYS=$WORK/nokeys-$TARGET
rm -rf "$KEYS" "$NOKEYS"; mkdir -p "$KEYS" "$NOKEYS"
openssl pkey -in "$KEY" -pubout -out "$KEYS/capagent-apk-signing.pub.pem"
"$APK" verify --keys-dir "$KEYS" "${built[0]}" >&2 || die "signature does not verify with the public key"
if "$APK" verify --keys-dir "$NOKEYS" "${built[0]}" >/dev/null 2>&1; then
    die "package verifies without the signing key: it is not signed"
fi
dump=$("$APK" adbdump "${built[0]}")
grep -q "^  name: capagent$" <<<"$dump" || die "unexpected package name"
grep -q "^  version: $VERSION-r$RELEASE$" <<<"$dump" || die "unexpected package version"
grep -q "^  arch: $PKG_ARCH$" <<<"$dump" || die "package arch is not $PKG_ARCH"

# 4b. repository index --------------------------------------------------------
# One signed index per package architecture.  The file name rule
# ${name}-${version}_${arch}.apk is the release asset name, so the same index
# works from a GitHub Release (flat directory) and from any static host.
INDEX=packages-$PKG_ARCH.adb
(cd "$(dirname "${built[0]}")" && "$APK" mkndx --keys-dir "$KEYS" \
    --pkgname-spec '${name}-${version}_${arch}.apk' --sign "$KEY" \
    --output "$WORK/$INDEX" "$(basename "${built[0]}")") >&2
"$APK" verify --keys-dir "$KEYS" "$WORK/$INDEX" >&2 || die "index does not verify with the public key"
if "$APK" verify --keys-dir "$NOKEYS" "$WORK/$INDEX" >/dev/null 2>&1; then
    die "index verifies without the signing key: it is not signed"
fi
"$APK" adbdump "$WORK/$INDEX" | grep -q "^  - name: capagent$" || die "index does not list capagent"

# 5. outputs ------------------------------------------------------------------
FINAL=capagent-$VERSION-r${RELEASE}_$PKG_ARCH.apk
[ ! -e "$OUT/$FINAL" ] || die "$OUT/$FINAL already exists; use an empty OUTDIR"
# fixed name: the feed instructions use .../releases/latest/download/capagent-apk.pub.pem
PUBNAME=capagent-apk.pub.pem
cp "${built[0]}" "$OUT/$FINAL"
[ ! -e "$OUT/$INDEX" ] || die "$OUT/$INDEX already exists; use an empty OUTDIR"
cp "$WORK/$INDEX" "$OUT/$INDEX"
cp "$KEYS/capagent-apk-signing.pub.pem" "$OUT/$PUBNAME"
{
    echo "package:      $FINAL"
    echo "version:      $VERSION-r$RELEASE"
    echo "source_sha:   $SRC_SHA"
    echo "source_date:  $SOURCE_DATE_EPOCH"
    echo "target:       $TARGET (OpenWrt $REL, arch $PKG_ARCH)"
    echo "sdk:          $SDK_NAME.tar.zst sha256 $SDK_SHA256"
    echo "mbedtls:      $MBEDTLS_VER sha256 $MBEDTLS_SHA256"
    echo "binary_sha256: $(sha256sum "$BIN" | cut -d' ' -f1) (built binary; the package copy is further stripped by the SDK)"
    echo "apk_sha256:   $(sha256sum "$OUT/$FINAL" | cut -d' ' -f1)"
    echo "index_sha256: $(sha256sum "$OUT/$INDEX" | cut -d' ' -f1) ($INDEX)"
    echo "signing_key_sha256: $(sha256sum "$KEYS/capagent-apk-signing.pub.pem" | cut -d' ' -f1) (public key file $PUBNAME)"
} > "$OUT/BUILD-INFO.$TARGET.txt"
say "built $OUT/$FINAL"
cat "$OUT/BUILD-INFO.$TARGET.txt" >&2
