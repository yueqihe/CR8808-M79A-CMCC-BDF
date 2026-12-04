"""One-entry SSH installer. --check and --verify never write flash."""
import argparse
import base64
from contextlib import contextmanager
import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import socket
import sys
import time

from ssh2.exceptions import AuthenticationError
from ssh2.session import Session

BASE = Path(__file__).resolve().parent
BACKUPS = BASE / 'backups'
TAG = '/usr/share/cr8808-m79a-firmware.json'
PEB = 131072


class SSH:
    def __init__(self, host, password, port=22):
        self.sock = socket.create_connection((host, port), timeout=8)
        try:
            self.session = Session()
            self.session.set_timeout(12000)
            self.session.handshake(self.sock)
            self.fingerprint = base64.b64encode(hashlib.sha256(self.session.hostkey()[0]).digest()).decode().rstrip('=')
            self.session.userauth_password('root', password)
        except BaseException:
            self.sock.close()
            raise

    def finish(self, channel, timeout=60, destination=None):
        output, errors = [], []
        deadline = time.monotonic() + timeout
        self.session.set_blocking(False)
        try:
            while True:
                size, data = channel.read(65536)
                errsize, errdata = channel.read_stderr(65536)
                if size > 0:
                    if destination is None:
                        output.append(data)
                    else:
                        destination.write(data)
                if errsize > 0:
                    errors.append(errdata)
                if size < 0 and size != -37 or errsize < 0 and errsize != -37:
                    raise RuntimeError('SSH read error: %s/%s' % (size, errsize))
                if channel.eof() and size <= 0 and errsize <= 0:
                    break
                if time.monotonic() > deadline:
                    raise RuntimeError('SSH command timed out; the remote command may still be running. Check router state before retrying.')
                if size <= 0 and errsize <= 0:
                    directions = self.session.block_directions()
                    select.select([self.sock], [self.sock] if directions & 2 else [], [], .2)
        finally:
            self.session.set_blocking(True)
        status = channel.get_exit_status()
        channel.close()
        if status:
            raise RuntimeError('Remote command failed (%d): %s' % (status, b''.join(errors).decode('utf-8', 'replace')))
        return b''.join(output)

    def run(self, command, timeout=60, destination=None):
        channel = self.session.open_session()
        channel.execute(command)
        return self.finish(channel, timeout, destination)

    def text(self, command, timeout=60):
        return self.run(command, timeout).decode('utf-8', 'replace').strip()

    @contextmanager
    def flash_lock(self):
        channel = self.session.open_session()
        try:
            channel.execute("flock -xn /tmp/ra81-cmcc-flash.lock sh -c 'echo LOCKED; cat >/dev/null'")
            marker = b''
            while b'\n' not in marker and len(marker) < 64:
                size, data = channel.read(64)
                if size <= 0:
                    break
                marker += data
            if marker != b'LOCKED\n':
                raise RuntimeError('无法取得刷写锁，请确认没有其他安装器正在运行。')
            yield
        finally:
            try:
                channel.send_eof()
                channel.close()
            except Exception:
                pass

    def stream_file(self, source, command, timeout=180):
        channel = self.session.open_session()
        try:
            channel.execute(command)
            with source.open('rb') as stream:
                for block in iter(lambda: stream.read(65536), b''):
                    while block:
                        status, written = channel.write(block)
                        if status < 0 or not 0 < written <= len(block):
                            raise RuntimeError('SSH 文件传输中断。')
                        block = block[written:]
            if channel.send_eof() != 0:
                raise RuntimeError('SSH 文件传输未正常结束。')
            return self.finish(channel, timeout=timeout).decode('utf-8', 'replace').strip()
        except BaseException:
            try:
                channel.close()
            except Exception:
                pass
            raise

    def close(self):
        try:
            self.session.disconnect()
        except Exception:
            pass
        self.sock.close()


def load_image():
    manifest = json.loads((BASE / 'manifest.json').read_text(encoding='utf-8'))
    image = BASE / manifest['image']
    if image.parent != BASE or image.suffix != '.ubi':
        raise RuntimeError('Unexpected image path')
    data = image.read_bytes()
    if len(data) != manifest['image_size'] or hashlib.sha256(data).hexdigest() != manifest['image_sha256']:
        raise RuntimeError('Firmware SHA256/size mismatch')
    if len(data) % PEB or data[:4] != b'UBI#':
        raise RuntimeError('Expected raw UBI image')
    return manifest, image


def md5s(client, paths):
    result = {}
    for line in client.text('md5sum ' + ' '.join(shlex.quote(x) for x in paths)).splitlines():
        digest, name = line.split(None, 1)
        if not re.fullmatch('[0-9a-f]{32}', digest):
            raise RuntimeError('Invalid checksum response')
        result[name] = digest
    return result


def format_mib(size):
    return f'{size / (1024 ** 2):.2f} MiB'


def print_flash_resources(client):
    command = """awk '$1 == "MemTotal:" || $1 == "MemAvailable:" || $1 == "MemFree:" {
    print $1, $2
}' /proc/meminfo
for path in /tmp /overlay /data; do
    df -k "$path" 2>/dev/null | awk -v path="$path" '
        END { if (NR > 1 && NF >= 5) print path, $(NF - 4), $(NF - 2) }
    '
done
"""
    try:
        output = client.text(command, timeout=10)
    except (OSError, RuntimeError) as exc:
        print(f'路由器内存和文件系统空间读取失败。{exc}')
        output = ''
    resources = {}
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        key, *values = fields
        expected_count = 2 if key.startswith('/') else 1
        if len(values) == expected_count and all(value.isascii() and value.isdecimal() for value in values):
            resources[key] = [format_mib(int(value) * 1024) for value in values]

    unknown = '未报告'
    total, = resources.get('MemTotal:', [unknown])
    available, = resources.get('MemAvailable:', [unknown])
    free, = resources.get('MemFree:', [unknown])
    print(f'路由器内存  总量 {total}  可用 {available}  空闲 {free}')
    for path in ('/tmp', '/overlay', '/data'):
        capacity, available = resources.get(path, [unknown, unknown])
        print(f'路由器 {path}  总量 {capacity}  可用 {available}')
    print('完整镜像分块传输，路由器内存和文件系统读数用于排查。')
    try:
        backup_free = format_mib(shutil.disk_usage(BACKUPS.parent).free)
    except OSError as exc:
        print(f'电脑备份目录所在驱动器空间读取失败。{exc}')
    else:
        print(f'电脑备份目录所在驱动器  可用 {backup_free}')


def inspect(client, manifest, strict_boot_slot=True):
    parts = {}
    for line in client.text('cat /proc/mtd').splitlines():
        match = re.fullmatch(r'mtd(\d+): ([0-9a-f]+) ([0-9a-f]+) "([^"]+)"', line)
        if match:
            n, size, erase, name = match.groups()
            parts[name] = {'mtd': int(n), 'size': int(size, 16), 'erase': int(erase, 16)}
    for name in ['rootfs', 'rootfs_1']:
        part = parts.get(name)
        if part is None:
            raise RuntimeError(f'分区布局不匹配，找不到 {name}。')
        if part['size'] != 0x02400000 or part['erase'] != PEB:
            raise RuntimeError(
                f'{name}（mtd{part["mtd"]}）分区布局不匹配，'
                f'容量 {format_mib(part["size"])}，擦除块 {part["erase"] // 1024} KiB。'
                f'RA81 预期容量 36 MiB，擦除块 {PEB // 1024} KiB。'
            )
    version = client.text('cat /usr/share/xiaoqiang/xiaoqiang_version')
    if not re.search(r"option\s+HARDWARE\s+['\"]?RA81\b", version):
        raise RuntimeError('Expected running RA81 firmware')
    if client.text('bdata get wl_pa_type') != 'xpa':
        raise RuntimeError('Expected the stock xpa profile of the selected CR8808 M79 A')
    cmdline = client.text('cat /proc/cmdline')
    active_match = re.search(r'\bubi\.mtd=(rootfs(?:_1)?)\b', cmdline)
    if not active_match or 'cnss2.bdf_integrated=0x24' not in cmdline:
        raise RuntimeError('Unrecognized boot arguments')
    active_name = active_match.group(1)
    active = 0 if active_name == 'rootfs' else 1
    if strict_boot_slot and client.text('nvram get flag_boot_rootfs') != str(active):
        raise RuntimeError('NVRAM boot slot differs from the running slot')
    expected = manifest['ra81_boot_partition_md5']
    if md5s(client, sorted(expected)) != expected:
        raise RuntimeError('Boot partition checksum differs from the verified converted RA81 bootloader')
    names = ['flag_ota_reboot', 'flag_boot_rootfs', 'flag_last_success', 'flag_boot_success',
             'flag_try_sys1_failed', 'flag_try_sys2_failed']
    flags = {name: client.text('nvram get ' + name) for name in names}
    if client.text('nvram get restore_defaults') != '0':
        raise RuntimeError('restore_defaults must be 0 before this upgrade')
    legacy = {}
    if client.text('uci -q get firewall.m79a_board_data || true') == 'include':
        for field in ['path', 'reload', 'enabled']:
            value = client.text('uci -q get firewall.m79a_board_data.' + field + ' || true')
            if value:
                legacy[field] = value
        if legacy.get('path') != '/data/router-debug/m79a-bdf-start.sh':
            raise RuntimeError('Existing BDF include is not the known task-owned hook')
    critical = {}
    for name in ['0:ART', 'bdata']:
        if name not in parts:
            raise RuntimeError('Missing calibration/board-data partition')
        node = '/dev/mtd%dro' % parts[name]['mtd']
        critical.update(md5s(client, [node]))
    return {'active_slot': active, 'active_name': active_name, 'parts': parts,
            'flags_before': flags, 'legacy_bdf_include': legacy,
            'critical_md5': critical, 'hostkey_sha256': client.fingerprint}


def save_state(folder, state):
    text = json.dumps(state, ensure_ascii=False, indent=2)
    (folder / 'state.json').write_text(text, encoding='utf-8')
    (BACKUPS / 'latest.json').write_text(text, encoding='utf-8')


def switch_commands(slot):
    if slot not in (0, 1):
        raise ValueError('Invalid boot slot')
    # Same boot-selection recipe as xmir-patcher activate_boot.py.
    return ('nvram set flag_ota_reboot=0; nvram set flag_boot_success=1; '
            'nvram set flag_last_success={0}; nvram set flag_try_sys1_failed=0; '
            'nvram set flag_try_sys2_failed=0; nvram set flag_boot_rootfs={0}; '
            'nvram commit').format(slot)


def restore_legacy_include(client, legacy):
    if not set(legacy).issubset({'path', 'reload', 'enabled'}):
        raise RuntimeError('Invalid saved include fields')
    if legacy:
        if legacy.get('path') != '/data/router-debug/m79a-bdf-start.sh':
            raise RuntimeError('Invalid saved BDF include path')
        client.run('test -s /data/router-debug/m79a-bdf-start.sh && '
                   'test -s /data/router-debug/bdf/2g-stock-b10.bin && '
                   'test -s /data/router-debug/bdf/5g-stock-b50.bin')
    client.run('uci -q delete firewall.m79a_board_data || true')
    if legacy:
        client.run('uci set firewall.m79a_board_data=include')
    for field, value in legacy.items():
        client.run('uci set ' + shlex.quote('firewall.m79a_board_data.' + field + '=' + value))
    client.run('uci commit firewall')


def verify(client, manifest):
    info = inspect(client, manifest)
    tag = json.loads(client.text('cat ' + TAG))
    if tag.get('build_id') != manifest['build_id']:
        raise RuntimeError('The running root filesystem is not this test build')
    expected = manifest['embedded_bdf_md5']
    if md5s(client, sorted(expected)) != expected:
        raise RuntimeError('Running BDF checksum mismatch')
    mounts = client.text('cat /proc/mounts')
    for line in mounts.splitlines():
        if line.split()[1].startswith('/lib/firmware/'):
            raise RuntimeError('A firmware bind mount is still active; cannot attribute files to the built-in image')
    if client.text('uci -q get firewall.m79a_board_data || true'):
        raise RuntimeError('Legacy BDF startup hook still exists')
    if md5s(client, sorted(manifest['driver_md5'])) != manifest['driver_md5']:
        raise RuntimeError('Wireless module checksum mismatch')
    if (BACKUPS / 'latest.json').exists():
        before = json.loads((BACKUPS / 'latest.json').read_text(encoding='utf-8'))
        if before.get('critical_md5') != info['critical_md5']:
            raise RuntimeError('ART/bdata differs from the saved pre-flash baseline')
    print('VERIFIED: test-build marker, built-in CMCC BDF, official drivers, no BDF overlay.')
    radio = client.text('iwinfo wl1 info 2>/dev/null || true')
    info['radio_2g_running'] = 'ESSID:' in radio and 'Mode: Master' in radio
    print(radio or '2.4G interface is not running; wireless startup has NOT passed verification.')
    print('RF signal and actual transfer speeds require your phone/computer test.')
    return info


def plan_flash(client, manifest, image):
    print_flash_resources(client)
    image_size = image.stat().st_size
    print(f'完整镜像大小  {format_mib(image_size)}')
    info = inspect(client, manifest)
    target = 1 - info['active_slot']
    name = 'rootfs' if target == 0 else 'rootfs_1'
    part = info['parts'][name]
    margin = part['size'] - image_size
    required_margin = 8 * PEB
    print(f'当前槽 {info["active_slot"]}  目标槽 {target}（{name} / mtd{part["mtd"]}）')
    print(f'目标分区  容量 {format_mib(part["size"])}  '
          f'容量减镜像 {format_mib(margin)}  至少预留 {format_mib(required_margin)}')
    if client.text('uci -q get xiaoqiang.common.INITTED || true') != 'YES':
        raise RuntimeError('Complete the AX3000 web setup before enabling SSH and installing this package')
    if margin < required_margin:
        raise RuntimeError('目标分区容量不足，无法同时容纳镜像并满足预留空间。')
    attached = client.text('for cmcc_u in /sys/class/ubi/ubi[0-9]*; do '
                           '[ ! -f "$cmcc_u/mtd_num" ] || cat "$cmcc_u/mtd_num"; done')
    target_attached = str(part['mtd']) in attached.split()
    print('目标分区 UBI 状态  ' + ('已挂接' if target_attached else '未挂接'))
    if target_attached:
        raise RuntimeError('The intended inactive slot is attached as a UBI device')
    bad = client.text('cat /sys/class/mtd/mtd%d/bad_blocks' % part['mtd'])
    print(f'目标分区坏块数  {bad or "未报告"}')
    if bad != '0':
        raise RuntimeError('Inactive slot has bad blocks; this conservative raw-readback installer will not proceed')
    usage = client.text('mtd -h 2>&1 || true')
    if not re.search(r'(?m)^\s*write <imagefile>\|-\s+[^\n]*stdin', usage):
        raise RuntimeError('设备的 mtd 工具未报告支持从标准输入刷写。')
    return info, target, name, part


def flash(client, host, manifest, image):
    info, target, name, part = plan_flash(client, manifest, image)
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    folder = BACKUPS / stamp
    folder.mkdir(parents=True, exist_ok=False)
    info.update(host=host, target_slot=target, target_name=name,
                build_id=manifest['build_id'], image_sha256=manifest['image_sha256'])
    save_state(folder, info)
    print('Backing up inactive partition and current configuration to', folder)
    old_image = folder / ('previous_' + name + '.bin')
    with old_image.open('wb') as stream:
        client.run('cat /dev/mtd%dro' % part['mtd'], timeout=180, destination=stream)
    if old_image.stat().st_size != part['size']:
        raise RuntimeError('Incomplete inactive-slot backup')
    for node, digest in info['critical_md5'].items():
        with (folder / (Path(node).name + '.bin')).open('wb') as stream:
            client.run('cat ' + shlex.quote(node), destination=stream)
        if hashlib.md5((folder / (Path(node).name + '.bin')).read_bytes()).hexdigest() != digest:
            raise RuntimeError('Calibration backup mismatch')
    (folder / 'config.tar.gz').write_bytes(client.run(
        'tar -czf - /etc/config/firewall /etc/config/wireless /etc/config/qcacfg80211'))
    print('正在分块写入备用槽 %s（mtd%d）。' % (name, part['mtd']), flush=True)
    count = image.stat().st_size // PEB
    script = '''set -e
[ "$(nvram get flag_boot_rootfs)" = "{active}" ]
[ "$(cat /sys/class/mtd/mtd{number}/name)" = {part} ]
for cmcc_ubi in /sys/class/ubi/ubi[0-9]*/mtd_num; do
    [ ! -e "$cmcc_ubi" ] || [ "$(cat "$cmcc_ubi")" != "{number}" ] || exit 1
done
mtd -q -q -e {part} write - {part}
sync
cmcc_sum=$(dd if=/dev/mtd{number}ro bs=131072 count={count} 2>/dev/null | md5sum)
[ "${{cmcc_sum%% *}}" = "{md5}" ] || {{ echo 'Readback mismatch; boot slot was NOT changed' >&2; exit 1; }}
echo 'FLASH_READBACK_VERIFIED'
'''.format(active=info['active_slot'], part=shlex.quote(name),
           number=part['mtd'], count=count, md5=manifest['image_md5'])
    result = client.stream_file(image, script)
    print(result)
    if 'FLASH_READBACK_VERIFIED' not in result.splitlines():
        raise RuntimeError('Missing explicit readback-success marker; boot slot was not changed')
    if md5s(client, sorted(info['critical_md5'])) != info['critical_md5']:
        raise RuntimeError('ART/bdata changed unexpectedly; boot slot was not changed')
    info['flash_readback_verified'] = True
    save_state(folder, info)
    # Embedded files must work without the former /data BDF hook. Recover the
    # old slot/configuration if activation fails after the verified write.
    try:
        restore_legacy_include(client, {})
        client.run(switch_commands(target))
        if client.text('nvram get flag_boot_rootfs') != str(target):
            raise RuntimeError('Boot-slot activation could not be verified')
    except Exception:
        try:
            restore_legacy_include(client, info['legacy_bdf_include'])
            client.run(switch_commands(info['active_slot']))
            info['activation_failure_recovered'] = client.text('nvram get flag_boot_rootfs') == str(info['active_slot'])
        except Exception:
            info['activation_failure_recovered'] = False
        save_state(folder, info)
        print('Activation stopped. Old-slot recovery confirmed:', info['activation_failure_recovered'])
        print('Open the same launcher and choose rollback to reconcile configuration before another reboot.')
        raise
    info['activated_slot'] = target
    save_state(folder, info)
    client.run('sync; (sleep 2; reboot) </dev/null >/tmp/ra81-cmcc-reboot.log 2>&1 &')
    print('Image readback and boot-slot switch verified; reboot requested.')
    print('Waiting for the integrated startup verification. RF/throughput still requires your test.')
    return info, folder


def rollback(client, host, manifest):
    info = inspect(client, manifest, strict_boot_slot=False)
    saved = json.loads((BACKUPS / 'latest.json').read_text(encoding='utf-8'))
    if saved.get('host') != host or saved.get('build_id') != manifest['build_id']:
        raise RuntimeError('No matching saved flash session')
    old = saved['active_slot']
    if old not in (0, 1) or saved.get('target_slot') != 1 - old:
        raise RuntimeError('Invalid saved slot state')
    if saved['critical_md5'] != info['critical_md5']:
        raise RuntimeError('This does not match the saved device calibration')
    legacy = saved.get('legacy_bdf_include', {})
    changed = legacy != info['legacy_bdf_include']
    if changed:
        restore_legacy_include(client, legacy)
    if info['active_slot'] == old and not changed and info['flags_before']['flag_boot_rootfs'] == str(old):
        print('Already running the original slot with its original BDF hook; no changes made.')
        return
    client.run(switch_commands(old))
    client.run('sync; (sleep 2; reboot) </dev/null >/tmp/ra81-cmcc-rollback.log 2>&1 &')
    print('Selected the preserved original slot and requested reboot.')


def wait_for_verification(host, password, port, manifest, old_boot, expected_fingerprint, timeout=180):
    deadline = time.monotonic() + timeout
    radio_deadline = None
    verified = None
    verified_boot = None
    announced = False
    while time.monotonic() < deadline:
        client = None
        try:
            client = SSH(host, password, port)
            if client.fingerprint != expected_fingerprint:
                raise RuntimeError('SSH host key changed; automatic verification stopped')
            boot = client.text('cat /proc/sys/kernel/random/boot_id')
            if boot != old_boot:
                if not announced:
                    print('新系统已连接，正在核验固件和内置适配。', flush=True)
                    announced = True
                if verified_boot != boot:
                    verified = None
                if verified is None:
                    verified = verify(client, manifest)
                    verified_boot = boot
                    radio_deadline = min(deadline, time.monotonic() + 90)
                radio = client.text('iwinfo wl1 info 2>/dev/null || true')
                verified['radio_2g_running'] = 'ESSID:' in radio and 'Mode: Master' in radio
                if verified['radio_2g_running']:
                    print(radio)
                    print('安装与启动核验完成。请再用手机测试信号和实际上传下载。')
                    return verified
                if time.monotonic() >= radio_deadline:
                    print('固件与内置文件核验通过；2.4G 接口尚未启动或被禁用，需要继续检查。')
                    return verified
        except (OSError, EOFError):
            pass
        except Exception as exc:
            # A reachable new system with a checksum/tag/identity failure must
            # not be treated as a transient connection delay.
            if client is not None:
                raise
            if 'Authentication' in type(exc).__name__:
                raise RuntimeError('重启后 SSH 认证失败。恢复已有的 SSH 访问后，选择「4. 核验已安装的完整系统」。') from exc
        finally:
            if client is not None:
                client.close()
        time.sleep(4)
    raise RuntimeError('等待重启或 SSH 恢复超时。请检查指示灯、后台和 SSH，再从同一入口选择核验；不要重复刷写。')


def install(client, host, password, port, manifest, image):
    current_tag = client.text('cat ' + TAG + ' 2>/dev/null || true')
    if current_tag:
        try:
            current = json.loads(current_tag)
        except ValueError:
            current = {}
        if current.get('build_id') == manifest['build_id']:
            print('当前已经是这份测试固件，直接核验，不重复刷写。')
            return verify(client, manifest)
    old_boot = client.text('cat /proc/sys/kernel/random/boot_id')
    fingerprint = client.fingerprint
    with client.flash_lock():
        state, folder = flash(client, host, manifest, image)
    client.close()
    print('正在等待路由器重启，窗口会自动继续核验。', flush=True)
    verified = wait_for_verification(host, password, port, manifest, old_boot, fingerprint)
    state['post_boot_files_verified'] = True
    state['post_boot_radio_2g_running'] = verified['radio_2g_running']
    save_state(folder, state)
    return verified


def apply_persistent_patch(client, manifest):
    script = BASE / 'persistent-bdf.sh'
    data = script.read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest['persistent_patch_sha256']:
        raise RuntimeError('持久补丁文件校验失败，请重新解压。')
    print('正在核对路由器现有的 RA81 系统卷。', flush=True)
    # A closed SSH stdin can also mean an interrupted upload. Check the
    # complete script on the router before executing any part of it.
    command = '''set -e
umask 077
patch_path=$(mktemp /tmp/ra81-cmcc-patch.XXXXXX)
trap 'rm -f "$patch_path"' EXIT
cat > "$patch_path"
patch_sum=$(md5sum "$patch_path")
[ "${{patch_sum%% *}}" = "{digest}" ] || {{ echo 'Persistent patch transfer checksum mismatch' >&2; exit 1; }}
sh "$patch_path"
'''.format(digest=hashlib.md5(data).hexdigest())
    output = client.stream_file(script, command, timeout=240)
    print(output)
    if 'Persistent patch installed and verified.' in output:
        print('安装成功，请正常重启。重启后可再选「2. 安装或核验持久补丁」。')
    elif 'Verified persistent CMCC patch in the running system volume.' in output:
        print('已核验当前运行的系统卷含有持久补丁。')
    else:
        raise RuntimeError('安装器没有收到持久补丁的校验成功标记。')


def choose_action():
    print('\nCR8808 M79 A / RA81 1.0.68 集合安装包')
    print('请先完成 AX3000 初始化，并确认路由器的 LAN SSH 可用。')
    print('如未开启，请使用设备支持的管理入口开启 LAN SSH，再输入路由器 IP 和 SSH 密码。')
    print('1. 刷入内置 CMCC 校准的完整系统')
    print('2. 安装或核验持久补丁')
    print('3. 检查完整系统的刷写条件')
    print('4. 核验已安装的完整系统')
    print('5. 回退完整系统刷写')
    print('0. 退出')
    actions = {'0': 'exit', '1': 'flash', '2': 'patch', '3': 'check', '4': 'verify', '5': 'rollback'}
    while True:
        choice = input('选择操作：').strip()
        if choice in actions:
            return actions[choice]
        print('请输入 0 至 5。')


def run_action(action, args, *, interactive=False):
    if action == 'patch':
        manifest = json.loads((BASE / 'manifest.json').read_text(encoding='utf-8'))
    else:
        manifest, image = load_image()
        print('Build:', manifest['build_id'])
        print('Image SHA256:', manifest['image_sha256'])
    if interactive:
        args.host = input('路由器 IP [%s]：' % args.host).strip() or args.host
    password = (os.environ[args.password_env] if args.password_env
                else getpass.getpass('路由器 SSH 密码：'))
    if not password:
        raise RuntimeError('请输入当前 SSH 密码。')
    try:
        client = SSH(args.host, password, args.port)
    except AuthenticationError as exc:
        raise RuntimeError('SSH 认证失败，请核对 root SSH 密码。') from exc
    except OSError as exc:
        raise RuntimeError('无法连接 %s:%d。请检查 LAN 接线、IP 和 SSH 状态。'
                           % (args.host, args.port)) from exc
    try:
        print('SSH host key SHA256:' + client.fingerprint)
        if action == 'flash':
            install(client, args.host, password, args.port, manifest, image)
        elif action == 'patch':
            apply_persistent_patch(client, manifest)
        elif action == 'verify':
            verify(client, manifest)
        elif action == 'rollback':
            with client.flash_lock():
                rollback(client, args.host, manifest)
        else:
            info, target, _, _ = plan_flash(client, manifest, image)
            print('CHECK PASSED: running slot %d; test image would use slot %d.' %
                  (info['active_slot'], target))
            print('Read-only check only. No files uploaded, no flash/boot flags/configuration changed.')
    finally:
        client.close()


def run_menu(args):
    while True:
        try:
            action = choose_action()
        except (EOFError, KeyboardInterrupt):
            return
        if action == 'exit':
            return
        try:
            run_action(action, args, interactive=True)
        except EOFError:
            return
        except KeyboardInterrupt:
            print('\n操作已中断，返回主菜单。', file=sys.stderr)
        except Exception as exc:
            print(f'\n操作失败：{exc}', file=sys.stderr)


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='192.168.31.1')
    parser.add_argument('--port', default=22, type=int)
    parser.add_argument('--password-env', help='Read password from this environment variable')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--flash', action='store_true')
    modes.add_argument('--patch', action='store_true', help='Apply or verify the persistent BDF patch')
    modes.add_argument('--verify', action='store_true')
    modes.add_argument('--rollback', action='store_true')
    modes.add_argument('--wizard', action='store_true', help='Show the single-entry operator menu')
    args = parser.parse_args()
    if args.wizard or not any((args.check, args.flash, args.patch, args.verify, args.rollback)):
        run_menu(args)
        return
    action = ('flash' if args.flash else 'patch' if args.patch else 'verify' if args.verify
              else 'rollback' if args.rollback else 'check')
    run_action(action, args)


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('STOPPED:', str(exc), file=sys.stderr)
        raise SystemExit(1)
