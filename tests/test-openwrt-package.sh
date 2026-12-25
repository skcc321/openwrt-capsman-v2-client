#!/bin/sh
# Offline dry-run of openwrt/capagent/Makefile's install recipe (no SDK).
# A stub rules.mk/package.mk supplies the INSTALL_* macros with the real SDK
# modes, then the package's own Package/capagent/install is run into a scratch
# root and the staged tree is checked against what the init script and the
# sysupgrade flow need at run time.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pkgtest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/top/include" "$tmp/dest"
cat > "$tmp/top/rules.mk" <<'MK'
INCLUDE_DIR:=$(TOPDIR)/include
INSTALL_DIR:=install -d -m0755
INSTALL_BIN:=install -m0755
INSTALL_CONF:=install -m0600
INSTALL_DATA:=install -m0644
MK
cat > "$tmp/top/include/package.mk" <<'MK'
define BuildPackage
stage:
	$$(call Package/$(1)/install,$$(DEST))
endef
MK
printf '#!/bin/sh\n' > "$tmp/capagent-bin"

make -s -C "$root/openwrt/capagent" stage TOPDIR="$tmp/top" DEST="$tmp/dest" \
	CAPAGENT_BIN="$tmp/capagent-bin" MULTI_CAP="$root/scripts/multi-cap.sh"

fail=0
want() { # <mode> <path>
	got=$(stat -c %a "$tmp/dest/$2" 2>/dev/null || echo missing)
	if [ "$got" = "$1" ]; then
		echo "ok   $2 ($1)"
	else
		echo "FAIL $2: want mode $1, got $got"
		fail=1
	fi
}
want 755 usr/sbin/capagent
want 755 etc/init.d/capagent
# etc/init.d/capagent runs this wait-and-exec wrapper only if it is installed.
want 755 usr/sbin/capagent-preflight
want 600 etc/cap/capagent.conf
want 755 usr/sbin/capagent-uci-cleanup
want 755 etc/uci-defaults/98-cap-dhcp138
want 755 etc/uci-defaults/99-cap-firewall
want 755 etc/udhcpc.user.d/99-cap-dhcp138
# sysupgrade without -n must keep the enrolled certificates and identity map.
want 644 lib/upgrade/keep.d/capagent
if [ -f "$tmp/dest/lib/upgrade/keep.d/capagent" ]; then
	grep -qx '/etc/cap/' "$tmp/dest/lib/upgrade/keep.d/capagent" || {
		echo "FAIL keep.d/capagent does not list /etc/cap/"
		fail=1
	}
fi
cmp -s "$root/openwrt/capagent/files/capagent-preflight" \
	"$tmp/dest/usr/sbin/capagent-preflight" || {
	echo "FAIL installed preflight differs from files/capagent-preflight"
	fail=1
}
# prerm must call the cleanup on removal only: guarded against upgrade and image build
prerm=$(sed -n '/^define Package\/capagent\/prerm/,/^endef/p' "$root/openwrt/capagent/Makefile")
printf '%s\n' "$prerm" | grep 'capagent-uci-cleanup' | grep -q 'PKG_UPGRADE.*= 1' &&
printf '%s\n' "$prerm" | grep 'capagent-uci-cleanup' | grep -q 'IPKG_INSTROOT' || {
	echo "FAIL prerm does not call capagent-uci-cleanup behind the upgrade and IPKG_INSTROOT guards"
	fail=1
}
# HE5GHZ=indoor in capagent.conf is the only way to reach the opt-in 5 GHz
# HE channel advertisement (CAPAGENT_HE20_5GHZ); the init script must pass
# exactly that value and nothing else through to the agent.
grep -q 'HE5GHZ:-}" = indoor.*CAPAGENT_HE20_5GHZ=indoor' "$root/openwrt/capagent/files/capagent.init" || {
	echo "FAIL init does not map HE5GHZ=indoor to CAPAGENT_HE20_5GHZ=indoor"
	fail=1
}
exit $fail
