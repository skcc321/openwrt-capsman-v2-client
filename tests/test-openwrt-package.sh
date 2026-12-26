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
# prerm must run the cleanup on removal only: not on upgrade, not in an image build.  Run the
# real prerm text from the Makefile (make's $$ unescaped) with the cleanup replaced by a stub.
sed -n '/^define Package\/capagent\/prerm/,/^endef/p' "$root/openwrt/capagent/Makefile" |
	sed '1d;$d' | sed 's/\$\$/$/g' > "$tmp/prerm.sh"
printf '#!/bin/sh\ntouch "%s/cleanup-ran"\n' "$tmp" > "$tmp/stub-cleanup"
chmod +x "$tmp/stub-cleanup"
sed -i "s|/usr/sbin/capagent-uci-cleanup|$tmp/stub-cleanup|" "$tmp/prerm.sh"
prerm_ran() { # <env assignment...> -> 0 when the cleanup ran
	rm -f "$tmp/cleanup-ran"
	env -u IPKG_INSTROOT -u PKG_UPGRADE "$@" sh "$tmp/prerm.sh" >/dev/null 2>&1
	[ -e "$tmp/cleanup-ran" ]
}
grep -q 'stub-cleanup' "$tmp/prerm.sh" || { echo "FAIL prerm does not call capagent-uci-cleanup"; fail=1; }
prerm_ran FOO=1 || { echo "FAIL prerm: cleanup did not run on removal"; fail=1; }
prerm_ran PKG_UPGRADE=1 && { echo "FAIL prerm: cleanup ran on upgrade"; fail=1; }
prerm_ran IPKG_INSTROOT=/tmp/root && { echo "FAIL prerm: cleanup ran in an image build"; fail=1; }
exit $fail
