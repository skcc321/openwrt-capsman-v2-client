#!/usr/bin/env python3
"""Run a shell fixture in a disposable, NIC-less OpenWrt guest over serial."""
import argparse
import gzip
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile
import time
import hashlib
import shutil
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / 'build/x86/ib/bin/targets/x86/64/openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz'
IMAGE_SHA = '873fe9d530b731e8b7efb1852bcf03eed89d60f7b388770754093a56d09a5294'


def run(disk, script):
    # No home, physical device, host network namespace, host socket, or writable
    # bind. QEMU's only guest I/O is its serial pipe and test disk snapshot.
    cmd = ['bwrap', '--unshare-all', '--die-with-parent', '--clearenv',
           '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'TMPDIR', '/tmp',
           '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib',
           '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc',
           '--tmpfs', '/tmp', '--tmpfs', '/var/tmp', '--ro-bind', str(disk), '/fixture.img', '--',
           '/usr/bin/qemu-system-x86_64', '-machine', 'pc,accel=tcg', '-m', '384',
           '-nodefaults', '-no-user-config', '-display', 'none', '-monitor', 'none',
           '-serial', 'stdio', '-nic', 'none', '-no-reboot', '-snapshot',
           '-drive', 'file=/fixture.img,format=raw,if=ide']
    print('QEMU:', ' '.join(cmd), flush=True)
    # Serial echoes input. Accept plain synthetic ASCII only, with lines short
    # enough for the guest terminal's canonical input buffer.
    if not re.fullmatch(rb'[\t\n -~]+\n', script) or any(len(line) > 900 for line in script.splitlines()):
        raise ValueError('expected newline-terminated ASCII fixture with short lines')
    token = uuid.uuid4().hex.encode()
    marker = b'FIXTURE_EXIT_' + token
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as sel:
        assert vm.stdin is not None and vm.stdout is not None
        sel.register(vm.stdout, selectors.EVENT_READ)
        stage = 0
        buf = b''
        deadline = time.monotonic() + 300
        try:
            while (remaining := deadline - time.monotonic()) > 0 and sel.select(remaining):
                chunk = os.read(vm.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError(f'guest exited before receipt (status={vm.wait()})')
                print(chunk.decode(errors='replace'), end='', flush=True)
                buf = (buf + chunk)[-65536:]
                if stage == 0 and b'Please press Enter to activate this console.' in buf:
                    vm.stdin.write(b'\n')
                    vm.stdin.flush()
                    stage = 1
                if stage == 1 and re.search(rb'root@[^\r\n]+:~# ', buf):
                    vm.stdin.write(b'printf "INPUT_%s\\n" READY\n')
                    vm.stdin.flush()
                    stage = 2
                if stage == 2 and b'INPUT_READY' in buf:
                    delim = b'INPUT_' + token
                    prelude = b"umask 077; cat > /tmp/fixture.sh <<'" + delim + b"'\n"
                    digest = hashlib.sha256(script).hexdigest().encode()
                    epilogue = (delim + b"\n[ \"$(sha256sum /tmp/fixture.sh)\" = '" + digest
                                + b"  /tmp/fixture.sh' ] && FIXTURE_TOKEN=" + token
                                + b" sh /tmp/fixture.sh; printf '\\n%s=%s\\n' '"
                                + marker + b"' \"$?\"\n")
                    vm.stdin.write(prelude + script + epilogue)
                    vm.stdin.flush()
                    stage = 3
                match = re.search(rb'\n' + marker + rb'=(\d+)\r?\n', buf)
                if match:
                    status = int(match[1])
                    if status == 0 and not re.search(rb'\nFIXTURE_DONE_' + token + rb'\r?\n', buf):
                        raise RuntimeError('exit 0 without the fixture completion marker')
                    return status
            raise TimeoutError('no fixture exit marker')
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path, help='synthetic guest shell fixture; its contents are echoed')
    args = parser.parse_args()
    station = (ROOT / 'scripts/vcap-station-guest.sh').read_bytes()
    if not station.endswith(b'\n') or b'END_REUSED_STATION' in station.splitlines():
        raise ValueError('invalid station fixture heredoc framing')
    payload = (b"cat > /tmp/fixture-station.sh <<'END_REUSED_STATION'\n" + station
               + b'END_REUSED_STATION\n' + args.fixture.read_bytes())
    logs = ROOT / 'logs'
    logs.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fallback-vm-', dir=logs) as work:
        disk = Path(work) / 'base.img'
        with IMAGE.open('rb') as image:
            if hashlib.file_digest(image, 'sha256').hexdigest() != IMAGE_SHA:
                raise ValueError('guest image does not match the pinned fixture')
            image.seek(0)
            with gzip.GzipFile(fileobj=image) as src, disk.open('wb') as dst:
                shutil.copyfileobj(src, dst)
        return run(disk, payload)


if __name__ == '__main__':
    raise SystemExit(main())
