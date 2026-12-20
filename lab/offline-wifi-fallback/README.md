# Offline Wi-Fi fallback — lab prototype only

Exported from CAPsMAN Lab commit `1a79613` (Run 216). This does not change capagent, procd, CI or the OpenWrt package. Do not install this as a service. The host model exercises an explicit, exclusive handoff and conditional rollback; the guest exercises native Wi-Fi with the controller absent and restoration after an injected takeover failure. Neither test proves takeover by a real CHR or recovery on physical hardware.

From this directory:

```sh
python3 -B tests/test-ra80-fallback-handoff.py
python3 -I tests/run-ra80-fallback-vm.py tests/ra80-fallback-guest.sh
```

The optional guest test requires bubblewrap, QEMU and the lab's OpenWrt 25.12.6 x86/64 ext4 hwsim fixture at `build/x86/ib/bin/targets/x86/64/openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz`. The runner checks the exact compressed image digest. The image is not included. The VM has no NIC, uses a temporary snapshot and runs in a separate network namespace. The fixture credentials are synthetic and intentionally public; do not supply production credentials or use arbitrary guest input (the serial console echoes it).

Run 216 exercised native WPA2-PSK on VLAN 71, SAE with required PMF on VLAN 72, and representative VLAN reachability and isolation before and after restoring native BSSes. Real CHR/capagent takeover, DHCP, on-air HE and persistent cold boot remain unverified.
