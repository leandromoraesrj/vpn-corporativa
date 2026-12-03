from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class DnsRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        script = (ROOT / 'vpn-diagnose').read_text()
        source = script.split("<<'PY_DNS_RECOVERY'\n", 1)[1].split('\nPY_DNS_RECOVERY', 1)[0]
        self.module = types.ModuleType('dns_recovery_test')
        exec(compile(source, 'vpn-diagnose:dns', 'exec'), self.module.__dict__)
        self.module.RESOLV_CONF = self.root / 'resolv.conf'
        self.module.STUB_CONF = self.root / 'stub-resolv.conf'
        self.module.LOCK = self.root / 'lock'
        self.module.ROOT_UID = os.getuid()
        self.module.RESOLVED_UID = os.getuid()
        self.original = self.module.F5_MARKER + b'\nnameserver 10.10.10.10\n'
        self.module.RESOLV_CONF.write_bytes(self.original)
        self.module.STUB_CONF.write_text('nameserver 127.0.0.53\n')
        self.module.RESOLV_CONF.chmod(0o644)
        self.module.STUB_CONF.chmod(0o644)
        self.commands = []
        self.command_mock = mock.patch.object(self.module, 'command', side_effect=self.command).start()
        self.addCleanup(mock.patch.stopall)
        self.vpn_mock = mock.patch.object(self.module, 'no_active_vpn', return_value=True).start()
        mock.patch.object(self.module.os, 'geteuid', return_value=0).start()

    def command(self, args):
        self.commands.append(args)
        return '203.0.113.10\n'

    def recover(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = self.module.recover_dns()
        return result, output.getvalue()

    def test_recovers_f5_file_and_restarts_resolver_only(self):
        result, output = self.recover()
        self.assertEqual(result, 0)
        self.assertTrue(self.module.RESOLV_CONF.is_symlink())
        self.assertEqual(self.module.RESOLV_CONF.resolve(), self.module.STUB_CONF)
        self.assertIn(['systemctl', 'restart', 'systemd-resolved'], self.commands)
        self.assertIn(['getent', 'ahostsv4', 'example.com'], self.commands)
        self.assertIn('nenhum foi interrompido', output)
        self.assertFalse(list(self.root.glob('.vpn-dns-*')))

    def test_preserves_managed_symlink_and_does_not_restart(self):
        self.module.RESOLV_CONF.unlink()
        self.module.RESOLV_CONF.symlink_to(self.module.STUB_CONF)
        result, _ = self.recover()
        self.assertEqual(result, 0)
        self.assertEqual(self.commands, [])

    def test_preserves_custom_static_dns(self):
        self.module.RESOLV_CONF.write_text('nameserver 192.0.2.53\n')
        result, _ = self.recover()
        self.assertEqual(result, 0)
        self.assertFalse(self.module.RESOLV_CONF.is_symlink())
        self.assertEqual(self.commands, [])

    def test_active_vpn_blocks_repair(self):
        self.vpn_mock.return_value = False
        result, output = self.recover()
        self.assertEqual(result, 2)
        self.assertIn('reparo adiado', output)
        self.assertEqual(self.module.RESOLV_CONF.read_bytes(), self.original)
        self.assertEqual(self.commands, [])

    def test_vpn_starting_during_probe_blocks_repair(self):
        self.vpn_mock.side_effect = [True, False]
        with self.assertRaisesRegex(RuntimeError, 'VPN iniciou'):
            self.recover()
        self.assertFalse(self.module.RESOLV_CONF.is_symlink())

    def test_concurrent_file_edit_is_preserved(self):
        def probe(args):
            if args[0] == 'resolvectl':
                self.module.RESOLV_CONF.write_text('nameserver 192.0.2.99\n')
            return ''
        self.command_mock.side_effect = probe
        with self.assertRaisesRegex(RuntimeError, 'mudou durante'):
            self.recover()
        self.assertEqual(self.module.RESOLV_CONF.read_text(), 'nameserver 192.0.2.99\n')

    def test_writer_between_last_check_and_atomic_exchange_is_preserved(self):
        real_exchange = self.module.exchange_paths
        calls = 0
        def exchange(first, second):
            nonlocal calls
            calls += 1
            if calls == 1:
                self.module.RESOLV_CONF.write_text('nameserver 192.0.2.101\n')
            real_exchange(first, second)
        with mock.patch.object(self.module, 'exchange_paths', side_effect=exchange):
            with self.assertRaisesRegex(RuntimeError, 'mudou durante a troca'):
                self.recover()
        self.assertEqual(self.module.RESOLV_CONF.read_text(), 'nameserver 192.0.2.101\n')
        self.assertFalse(list(self.root.glob('.vpn-dns-*')))

    def test_writer_during_rollback_is_retained_in_backup(self):
        real_exchange = self.module.exchange_paths
        calls = 0
        def exchange(first, second):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.module.RESOLV_CONF.unlink()
                self.module.RESOLV_CONF.write_text('nameserver 192.0.2.102\n')
            real_exchange(first, second)
        self.command_mock.side_effect = lambda args: (_ for _ in ()).throw(RuntimeError('failed')) if args[0] == 'getent' else ''
        with mock.patch.object(self.module, 'exchange_paths', side_effect=exchange):
            with self.assertRaisesRegex(RuntimeError, 'rollback automático bloqueado'):
                self.recover()
        backups = list(self.root.glob('.vpn-dns-*/resolv.conf'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(self.module.RESOLV_CONF.read_text(), 'nameserver 192.0.2.102\n')
        self.assertEqual(backups[0].read_bytes(), self.original)

    def test_unavailable_atomic_exchange_preserves_original(self):
        with mock.patch.object(self.module, 'exchange_paths', side_effect=OSError('not supported')):
            with self.assertRaises(OSError):
                self.recover()
        self.assertEqual(self.module.RESOLV_CONF.read_bytes(), self.original)
        self.assertFalse(list(self.root.glob('.vpn-dns-*')))

    def test_inactive_resolver_or_failed_probe_does_not_touch_dns(self):
        for failed_command in ('systemctl', 'resolvectl'):
            with self.subTest(command=failed_command):
                def probe(args):
                    if args[0] == failed_command:
                        raise RuntimeError('indisponível')
                    return ''
                self.command_mock.side_effect = probe
                with self.assertRaises(RuntimeError):
                    self.recover()
                self.assertEqual(self.module.RESOLV_CONF.read_bytes(), self.original)
                self.assertFalse(self.module.RESOLV_CONF.is_symlink())

    def test_failed_restart_or_validation_rolls_back_file_and_mode(self):
        for stage in ('restart', 'getent'):
            with self.subTest(stage=stage):
                self.module.RESOLV_CONF.chmod(0o640)
                def probe(args):
                    if args[0] == stage or (stage == 'restart' and args[:2] == ['systemctl', 'restart']):
                        raise RuntimeError('falhou')
                    return ''
                self.command_mock.side_effect = probe
                with self.assertRaisesRegex(RuntimeError, 'original restaurado'):
                    self.recover()
                self.assertFalse(self.module.RESOLV_CONF.is_symlink())
                self.assertEqual(self.module.RESOLV_CONF.read_bytes(), self.original)
                self.assertEqual(self.module.RESOLV_CONF.stat().st_mode & 0o777, 0o640)
                self.assertFalse(list(self.root.glob('.vpn-dns-*')))

    def test_failed_validation_does_not_overwrite_another_writer(self):
        def probe(args):
            if args[0] == 'getent':
                self.module.RESOLV_CONF.unlink()
                self.module.RESOLV_CONF.write_text('nameserver 192.0.2.100\n')
                raise RuntimeError('falhou')
            return ''
        self.command_mock.side_effect = probe
        with self.assertRaisesRegex(RuntimeError, 'rollback automático bloqueado'):
            self.recover()
        self.assertEqual(self.module.RESOLV_CONF.read_text(), 'nameserver 192.0.2.100\n')

    def test_unsafe_original_permissions_block_repair(self):
        self.module.RESOLV_CONF.chmod(0o666)
        with self.assertRaisesRegex(RuntimeError, 'permissões inesperadas'):
            self.recover()

    def test_unsafe_stub_and_stub_symlink_block_repair(self):
        for mode in ('world-writable', 'wrong-content', 'symlink'):
            with self.subTest(mode=mode):
                self.module.STUB_CONF.unlink()
                self.module.STUB_CONF.write_text('nameserver 127.0.0.53\n')
                self.module.STUB_CONF.chmod(0o644)
                if mode == 'world-writable':
                    self.module.STUB_CONF.chmod(0o666)
                elif mode == 'wrong-content':
                    self.module.STUB_CONF.write_text('nameserver 192.0.2.53\n')
                else:
                    self.module.STUB_CONF.unlink()
                    self.module.STUB_CONF.symlink_to(self.module.RESOLV_CONF)
                with self.assertRaisesRegex(RuntimeError, 'stub'):
                    self.recover()
                self.assertEqual(self.module.RESOLV_CONF.read_bytes(), self.original)

    def test_lock_contention_blocks_repair(self):
        import fcntl
        with self.module.LOCK.open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.recover()
        self.assertFalse(self.module.RESOLV_CONF.is_symlink())


class ActiveVpnDetectionTests(unittest.TestCase):
    def setUp(self):
        script = (ROOT / 'vpn-diagnose').read_text()
        source = script.split("<<'PY_DNS_RECOVERY'\n", 1)[1].split('\nPY_DNS_RECOVERY', 1)[0]
        self.module = types.ModuleType('dns_detection_test')
        exec(compile(source, 'vpn-diagnose:dns', 'exec'), self.module.__dict__)

    def check(self, links, process_code=1):
        with mock.patch.object(self.module, 'command', return_value=json.dumps(links)), mock.patch.object(
            self.module.subprocess, 'run', return_value=subprocess.CompletedProcess([], process_code)
        ):
            return self.module.no_active_vpn()

    def test_primary_f5_custom_and_wireguard_interfaces_block_repair(self):
        for name, kind in [('ppp0', 'ppp'), ('tun0', 'tun'), ('vpn1', 'tun'), ('wg0', 'wireguard')]:
            with self.subTest(name=name):
                self.assertFalse(self.check([{'ifname': name, 'flags': ['UP'], 'linkinfo': {'info_kind': kind}}]))

    def test_tailscale_and_docker_do_not_block_recovery(self):
        self.assertTrue(self.check([
            {'ifname': 'tailscale0', 'flags': ['UP'], 'linkinfo': {'info_kind': 'tun'}},
            {'ifname': 'br-test', 'flags': ['UP'], 'linkinfo': {'info_kind': 'bridge'}},
        ]))

    def test_connecting_process_blocks_repair_without_interface(self):
        self.assertFalse(self.check([{'ifname': 'lo'}], process_code=0))

    def test_failed_process_or_interface_inventory_blocks_repair(self):
        with self.assertRaises(RuntimeError):
            self.check([{'ifname': 'lo'}], process_code=2)
        with self.assertRaises(RuntimeError):
            self.check([])


class DockerDnsDiagnosticTests(unittest.TestCase):
    def test_checks_running_containers_without_restarting_them(self):
        source = (ROOT / 'vpn-diagnose').read_text()
        function = source[source.index('check_docker_dns() {'):].split('\n}\n', 1)[0] + '\n}\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / 'docker'
            docker.write_text('''#!/bin/bash
if [[ "$1" == ps ]]; then
    echo service
elif [[ "$1" == exec && "$2" == service && "$3" == getent ]]; then
    exit "$DNS_TEST_RESULT"
else
    echo "UNEXPECTED DOCKER MUTATION" >&2
    exit 99
fi
''')
            docker.chmod(0o755)
            shell = '''set -uo pipefail
STATUS_DOCKER=OK
ok() { echo "OK:$*"; }
info() { echo "INFO:$*"; }
warn() { echo "WARN:$*"; }
fail() { echo "FAIL:$*"; }
''' + function + '\ncheck_docker_dns\necho "STATUS:$STATUS_DOCKER"\n'
            for code, status in [(0, 'OK'), (1, 'FALHA'), (127, 'OK'), (124, 'FALHA')]:
                with self.subTest(code=code):
                    environment = dict(os.environ, PATH=f'{root}:/usr/bin:/bin', DNS_TEST_RESULT=str(code))
                    result = subprocess.run(['bash', '-c', shell], env=environment, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('STATUS:' + status, result.stdout)
                    self.assertNotIn('UNEXPECTED', result.stderr)
                    if code == 127:
                        self.assertIn('DNS não verificado', result.stdout)


class TcpProbeArgumentSafetyTests(unittest.TestCase):
    def test_gateway_arguments_are_not_evaluated_as_shell_code(self):
        source = (ROOT / 'vpn-diagnose').read_text()
        function = source[source.index('tcp_test() {'):].split('\n}\n', 1)[0] + '\n}\n'
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'executed'
            result = subprocess.run(
                ['bash', '-c', function + '\ntcp_test "$1" "$2"\n',
                 'probe', '127.0.0.1', f'$(touch {marker})'],
                capture_output=True, text=True, timeout=6,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
