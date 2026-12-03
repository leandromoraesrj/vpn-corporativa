from __future__ import annotations

import fcntl
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from vpn_app import privileged_validation as validation

ROOT = Path(__file__).resolve().parents[1]
CHAIN = ROOT / 'certificates/letsencrypt-yr-chain.pem'


class CertificateChainTests(unittest.TestCase):
    def test_first_installation_decodes_real_nul_framed_fields(self):
        script = (ROOT / 'install.sh').read_text()
        start = script.index('import sys\nfrom vpn_app.config_store import validate_connection')
        code = script[start:script.index("\n'", start)]
        result = subprocess.run(['python3', '-B', '-c', code],
                                input=b'vpn.example\x00443\x00user\x00' + b'a' * 64 + b'\x00',
                                capture_output=True, cwd=ROOT, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [b'vpn.example', b'443', b'user', b'a' * 64])

    def test_official_intermediates_chain_to_existing_system_roots(self):
        roots = validation.SYSTEM_CA_FILE.read_bytes()
        bundle = validation.verified_ca_bundle(CHAIN)
        self.assertTrue(bundle.startswith(roots.rstrip()))
        self.assertTrue(bundle.endswith(CHAIN.read_bytes().strip() + b'\n'))

    def test_missing_optional_chain_preserves_system_trust(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(validation, 'SUPPLEMENTAL_CHAIN', Path(directory) / 'missing.pem'):
                self.assertEqual(validation.verified_ca_bundle(), validation.SYSTEM_CA_FILE.read_bytes())

    def test_explicit_missing_source_chain_fails_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'ausente'):
                validation.verified_ca_bundle(Path(directory) / 'missing.pem')

    def test_malformed_data_and_non_certificate_payloads_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'chain.pem'
            for content in [b'', b'not a certificate', CHAIN.read_bytes() + b'extra-data']:
                with self.subTest(content=content[:10]):
                    path.write_bytes(content)
                    with self.assertRaises(ValueError):
                        validation.verified_ca_bundle(path)

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'chain.pem'
            path.symlink_to(CHAIN)
            with self.assertRaises(OSError):
                validation.verified_ca_bundle(path)

    def test_chain_cannot_add_a_new_trusted_root(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            key = path / 'key.pem'
            certificate = path / 'root.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', str(key), '-out', str(certificate), '-days', '1',
                            '-subj', '/CN=Untrusted Test Root', '-addext', 'basicConstraints=critical,CA:TRUE'],
                           capture_output=True, check=True, timeout=10)
            with self.assertRaisesRegex(ValueError, 'raízes do sistema'):
                validation.verified_ca_bundle(certificate)

    def test_removing_the_existing_anchor_makes_supplemental_chain_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / 'empty.pem'
            empty.write_bytes(b'')
            with mock.patch.object(validation, 'SYSTEM_CA_FILE', empty):
                with self.assertRaisesRegex(ValueError, 'raízes do sistema'):
                    validation.verified_ca_bundle(CHAIN)

    def test_ca_descriptor_is_sealed_and_closed_after_use(self):
        with validation.sealed_ca_fd(b'CA DATA') as fd:
            self.assertEqual(os.read(fd, 1024), b'CA DATA')
            self.assertTrue(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE)
            with self.assertRaises(PermissionError):
                os.write(fd, b'changed')
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_launcher_keeps_pin_and_accepts_only_memory_ca_descriptor(self):
        spec = importlib.util.spec_from_file_location('launcher_ca_test', ROOT / 'vpn-openfortivpn.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'connection.conf'
            pin = 'a' * 64
            path.write_text('host = gateway.example\nport = 443\nusername = user\n'
                            f'trusted-cert = {pin}\nset-routes = 0\nset-dns = 0\n')
            content = module.config_with_password(path, 'fixture', '/proc/self/fd/5')
            self.assertIn(f'trusted-cert = {pin}'.encode(), content)
            self.assertIn(b'ca-file = /proc/self/fd/5', content)
            for unsafe in ['/tmp/ca.pem', '/proc/self/fd/5\ninsecure-ssl = 1']:
                with self.assertRaises(ValueError):
                    module.config_with_password(path, 'fixture', unsafe)


if __name__ == '__main__':
    unittest.main()
