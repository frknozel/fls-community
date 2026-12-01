#!/usr/bin/python3
"""Automatic runtime fixtures: real tar/hash/publisher, fake download-only APT.

Every command is intercepted. No network, installed packages, source metadata,
services, production paths or environment bypasses are used.
"""
import fcntl
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('automatic_runtime_fixture', ROOT / 'bin/ensure-recovery-runtime.py')
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


class AutomaticRuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='fls-automatic-runtime-fixture-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.owner, self.gid = os.getuid(), os.getgid()
        self.app = self.base / 'app'
        (self.app / 'bin').mkdir(parents=True)
        self.helper = self.app / 'bin/prepare-recovery-runtime.py'
        self.helper.write_bytes((ROOT / 'bin/prepare-recovery-runtime.py').read_bytes())
        self.php = re.search(rb'php(\d+\.\d+)-cli', self.helper.read_bytes())[1].decode()
        self.other_php = '8.3' if self.php != '8.3' else '8.5'
        self.destination = self.base / 'published/runtime'
        self.destination.parent.mkdir(mode=0o750)
        self.os_release = self.base / 'os-release'
        self.os_release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.calls, self.published = [], []
        self.download_error = self.offline_error = False
        self.omit_dependency = self.corrupt_package = False
        self.changed_helper = False
        self.publication_error = False
        self.publication_race = False
        self.replace_parent = False
        self.fail_guard_after_publish = False
        self.guard_ok = True
        self.forbidden = False
        self.metadata_error = False
        self.payloads = {}
        processes = patch.object(subprocess, 'Popen', side_effect=AssertionError('real child process forbidden'))
        process_spy = processes.start(); self.addCleanup(processes.stop)
        self.addCleanup(lambda: self.assertEqual(process_spy.call_count, 0))
        self.loader = tool.load_runtime
        replacement = patch.object(tool, 'load_runtime', side_effect=self.load_runtime)
        replacement.start(); self.addCleanup(replacement.stop)

    def load_runtime(self, app, owner=0):
        runtime, path, digest = self.loader(app, owner)
        self.roots = set(runtime.REQUIRED) | {'age'}
        self.packages = self.roots | ({'libfixture1'} if not self.omit_dependency else set())
        self.payloads = {name: ('authenticated fixture package: ' + name).encode() for name in self.packages}
        # Preserve the installed helper's parser, tar builder and publisher.
        # Only fixture numeric ownership is translated for unprivileged CI.
        runtime.checked = lambda path: self.checked_input(path)
        runtime.grp = types.SimpleNamespace(getgrnam=lambda name: types.SimpleNamespace(gr_gid=self.gid))
        real_os = runtime.os
        runtime.os = types.SimpleNamespace(**{**vars(real_os), 'geteuid': lambda: 0,
                          'chown': lambda path, uid, gid: os.chown(path, self.owner, self.gid)})
        def directory(path, gid):
            path = Path(path)
            if path.exists():
                self.assertEqual(path.stat().st_uid, self.owner)
                self.assertEqual(path.stat().st_mode & 0o777, 0o750)
            else:
                path.mkdir(mode=0o750)
            return path
        runtime.directory = directory
        actual_publish = runtime.publish
        def publish(*args):
            self.published.append(args)
            if self.publication_error:
                raise OSError('synthetic private publication detail')
            result = actual_publish(*args)
            if self.publication_race:
                shutil.copytree(args[2], self.destination)
            if self.fail_guard_after_publish:
                self.guard_ok = False
            return result
        runtime.publish = publish
        return runtime, path, digest

    def checked_input(self, path):
        path = Path(path)
        tool.trusted_read(path, tool.MAX_PACKAGE_BYTES, owner=self.owner)
        return path

    def control(self, name, *, repository=False):
        text = 'Package: ' + name + '\nVersion: 1.0\nArchitecture: amd64\nDescription: fixture\n'
        if name == 'mariadb-server':
            text += 'Depends: libfixture1\n'
        if repository:
            text += 'Size: ' + str(len(self.payloads[name])) + '\nSHA256: ' + hashlib.sha256(self.payloads[name]).hexdigest() + '\n'
            if self.metadata_error:
                text = text.replace('SHA256: ', 'Untrusted-SHA256: ')
        return text

    def runner(self, command, **options):
        self.assertFalse(self.forbidden, 'APT/commands forbidden for cache reuse')
        self.assertIs(options['stdin'], subprocess.DEVNULL)
        self.assertGreater(options['timeout'], 0)
        self.assertLessEqual(options['timeout'], 900)
        self.assertNotIn('shell', options)
        environment = options['env']
        self.assertEqual(set(environment), {'PATH', 'LANG', 'DEBIAN_FRONTEND', 'APT_CONFIG'})
        config_path = Path(environment['APT_CONFIG'])
        self.assertTrue(config_path.is_relative_to(Path('/tmp')))
        config = config_path.read_text()
        self.assertIn('Dir::Etc::parts "-"', config)
        self.assertIn('AllowUnauthenticated "false"', config)
        self.assertIn('Acquire::Retries "0"', config)
        self.calls.append((list(command), config))
        status = 0
        if command[:2] == ['/usr/bin/apt-cache', 'depends']:
            options['stdout'].write(('\n'.join(sorted(self.packages)) + '\n  Depends: libfixture1\n <virtual-fixture>\n').encode())
        elif command[:3] == ['/usr/bin/apt-cache', '--no-all-versions', 'show']:
            options['stdout'].write(('\n'.join(self.control(name, repository=True) for name in sorted(self.packages))).encode())
        elif command[:2] == ['/usr/bin/apt-get', 'download']:
            self.assertEqual(set(command[2:]), {name + '=1.0' for name in self.packages})
            status = 100 if self.download_error else 0
            for name, payload in self.payloads.items():
                if self.corrupt_package and name == 'age': payload += b'corrupt'
                (Path(options['cwd']) / (name + '_1.0_amd64.deb')).write_bytes(payload)
        elif command[:2] == ['/usr/bin/dpkg-deb', '--field']:
            options['stdout'].write(self.control(Path(command[2]).name.split('_')[0]).encode())
        elif command[:2] == ['/usr/bin/dpkg-deb', '--extract']:
            age = Path(command[-1]) / 'usr/bin/age'
            age.parent.mkdir(parents=True)
            age.write_bytes(b'fixture offline age executable'); age.chmod(0o755)
        elif command[:2] == ['/usr/bin/apt-get', 'update'] or '--simulate' in command:
            # Both commands MUST use local-only sources and a genuinely empty
            # dpkg database. No installed host package can satisfy a dependency.
            folder = config_path.parent
            self.assertEqual((folder / 'status').read_bytes(), b'')
            self.assertEqual((folder / 'offline.list').read_text(),
                             'deb [trusted=yes] file:' + str(folder.parent / 'guest-debs') + ' ./\n')
            self.assertIn('Dir::Etc::sourceparts "-"', config)
            self.assertIn('Dir::State::status ' + json.dumps(str(folder / 'status')), config)
            if '--simulate' in command:
                self.assertEqual(command[:6], ['/usr/bin/apt-get', '--simulate', '--no-remove', '--no-install-recommends', 'install', 'acl'])
                index = (folder.parent / 'guest-debs/Packages').read_text()
                self.assertIn('Depends: libfixture1', index)
                status = 100 if self.offline_error or 'Package: libfixture1\n' not in index else 0
                if self.changed_helper:
                    self.helper.write_bytes(self.helper.read_bytes() + b'\n# changed during download\n')
                if self.replace_parent:
                    self.destination.parent.rename(self.base / 'displaced-published')
                    self.destination.parent.mkdir(mode=0o750)
        else:
            raise AssertionError('Unapproved host command: ' + repr(command))
        return types.SimpleNamespace(returncode=status)

    def ensure(self, **changes):
        options = {'owner': self.owner, 'gid': self.gid, 'runner': self.runner,
                   'disk_usage': lambda path: types.SimpleNamespace(free=50 * 1024 ** 3),
                   'os_release': self.os_release}
        return tool.ensure_runtime(self.app, self.destination, **{**options, **changes})

    def test_missing_cache_downloads_verified_dependencies_and_publishes_real_runtime(self):
        metadata = self.ensure()
        self.assertEqual(metadata['schema'], 'fls-recovery-runtime-v1')
        self.assertEqual(metadata['package_count'], len(self.packages))
        self.assertEqual(metadata['sha256'], hashlib.sha256((self.destination / 'runtime.tar.gz').read_bytes()).hexdigest())
        self.assertEqual(len(self.published), 1)
        self.assertTrue(any('--simulate' in command for command, _ in self.calls))
        self.assertEqual(sum(command[:2] == ['/usr/bin/apt-get', 'update'] for command, _ in self.calls), 1)
        self.assertFalse(list(self.app.rglob('__pycache__')))
        for path in self.destination.iterdir(): self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o750)

    def test_existing_verified_cache_is_reused_without_commands_or_publication(self):
        metadata = self.ensure()
        before = {path.name: path.read_bytes() for path in self.destination.iterdir()}
        self.calls.clear(); self.published.clear(); self.forbidden = True
        self.assertEqual(self.ensure(), metadata)
        self.assertEqual(self.calls, []); self.assertEqual(self.published, [])
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.destination.iterdir()})

    def test_empty_precreated_cache_can_be_filled(self):
        self.destination.mkdir(mode=0o750)
        self.assertEqual(self.ensure()['package_count'], len(self.packages))

    def test_dependency_missing_from_download_closure_blocks_publication(self):
        self.omit_dependency = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_offline_dependencies_incomplete'):
            self.ensure()
        self.assertEqual(self.published, []); self.assertFalse(self.destination.exists())

    def test_failed_offline_simulation_never_calls_publisher(self):
        self.offline_error = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_offline_dependencies_incomplete'):
            self.ensure()
        self.assertEqual(self.published, [])

    def test_stale_repository_download_failure_does_not_refresh_or_install(self):
        self.download_error = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_download_failed'):
            self.ensure()
        self.assertFalse(self.destination.exists()); self.assertEqual(self.published, [])
        self.assertFalse(any('update' in command or 'install' in command or 'upgrade' in command for command, _ in self.calls))

    def test_authenticated_metadata_hash_mismatch_blocks_runtime(self):
        self.corrupt_package = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_download_mismatch'):
            self.ensure()
        self.assertEqual(self.published, [])

    def test_missing_repository_sha256_is_rejected_before_download(self):
        self.metadata_error = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_package_metadata_failed'):
            self.ensure()
        self.assertFalse(any('download' in command for command, _ in self.calls))

    def test_source_helper_change_during_preparation_blocks_publication(self):
        self.changed_helper = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_helper_changed'):
            self.ensure()
        self.assertEqual(self.published, [])

    def test_private_publish_failure_never_makes_a_public_cache(self):
        self.publication_error = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_preparation_failed'):
            self.ensure()
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.destination.parent.glob('.automatic-runtime-*')))

    def test_concurrent_good_cache_is_preserved_instead_of_replaced(self):
        self.publication_race = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_publication_conflict'):
            self.ensure()
        before = {path.name: path.read_bytes() for path in self.destination.iterdir()}
        self.forbidden = True
        self.assertEqual(self.ensure()['schema'], 'fls-recovery-runtime-v1')
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.destination.iterdir()})

    def test_corrupted_existing_cache_fails_closed_without_rebuild(self):
        self.ensure(); self.calls.clear(); self.forbidden = True
        path = self.destination / 'runtime.tar.gz'; path.write_bytes(b'corrupt')
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.assertEqual(path.read_bytes(), b'corrupt'); self.assertEqual(self.calls, [])

    def test_existing_partial_cache_is_preserved_and_never_reported_ready(self):
        self.destination.mkdir(mode=0o750)
        path = self.destination / 'runtime.tar.gz'; path.write_bytes(b'private partial artifact'); path.chmod(0o640)
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.assertEqual(self.calls, []); self.assertEqual(path.read_bytes(), b'private partial artifact')

    def test_wrong_php_cache_is_not_reused_or_automatically_replaced(self):
        self.ensure(); self.calls.clear()
        before = (self.destination / 'runtime.tar.gz').read_bytes()
        self.helper.write_bytes(self.helper.read_bytes().replace(('php' + self.php).encode(), ('php' + self.other_php).encode()))
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.assertEqual(self.calls, [])
        self.assertEqual((self.destination / 'runtime.tar.gz').read_bytes(), before)

    def test_alternate_php_helper_is_used_without_original_family_download(self):
        self.helper.write_bytes(self.helper.read_bytes().replace(('php' + self.php).encode(), ('php' + self.other_php).encode()))
        self.ensure()
        self.assertIn('php' + self.other_php + '-cli', self.roots)
        self.assertNotIn('php' + self.php + '-cli', self.roots)
        self.assertFalse(any('php' + self.php in argument for command, _ in self.calls for argument in command))

    def test_mixed_php_helper_is_rejected_before_any_command(self):
        self.helper.write_bytes(self.helper.read_bytes().replace(('php' + self.php + '-cli').encode(), ('php' + self.other_php + '-cli').encode()))
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_php_contract_invalid'): self.ensure()
        self.assertEqual(self.calls, [])

    def test_runtime_metadata_schema_timestamp_and_maximum_fail_without_apt(self):
        self.ensure(); self.calls.clear()
        path = self.destination / 'runtime.json'; original = path.read_bytes()
        for field, value in [('schema', 'stale-v0'), ('created_at_utc', 'invalid'),
                             ('bytes', tool.MAX_RUNTIME + 1), ('package_count', True)]:
            path.write_bytes(original); metadata = json.loads(original); metadata[field] = value
            path.write_text(json.dumps(metadata))
            with self.subTest(field=field), self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.assertEqual(self.calls, [])

    def test_descriptor_accepts_exact_maximum_and_rejects_plus_one_without_big_files(self):
        metadata = {'schema': 'fls-recovery-runtime-v1', 'filename': 'runtime.tar.gz',
                    'bytes': tool.MAX_RUNTIME, 'sha256': 'a' * 64,
                    'created_at_utc': '2026-01-01T00:00:00Z', 'package_count': tool.MAX_PACKAGES,
                    'ubuntu': '24.04', 'architecture': 'amd64'}
        self.assertEqual(tool._description(metadata), metadata)
        for changes in ({'bytes': tool.MAX_RUNTIME + 1}, {'package_count': tool.MAX_PACKAGES + 1}):
            with self.subTest(changes=changes), self.assertRaises(tool.RuntimePreparationError):
                tool._description({**metadata, **changes})

    def test_manifest_inner_hash_and_unlisted_member_are_checked_even_with_valid_outer_hash(self):
        self.ensure(); self.calls.clear()
        path = self.destination / 'runtime.tar.gz'
        with tarfile.open(path) as archive:
            rows = [(member, archive.extractfile(member).read()) for member in archive]
        original = path.read_bytes()
        for failure in ('manifest', 'extra'):
            with tarfile.open(path, 'w:gz') as output:
                for member, data in rows:
                    member = copy.copy(member)
                    if member.name == 'runtime/manifest.json' and failure == 'manifest':
                        value = json.loads(data); value['packages'][0]['sha256'] = '0' * 64
                        data = json.dumps(value).encode(); member.size = len(data)
                    output.addfile(member, io.BytesIO(data))
                if failure == 'extra':
                    member = tarfile.TarInfo('../escape'); member.size = 1
                    output.addfile(member, io.BytesIO(b'x'))
            description = self.destination / 'runtime.json'
            metadata = json.loads(description.read_bytes())
            metadata.update(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            description.write_text(json.dumps(metadata))
            with self.subTest(failure=failure), self.assertRaises(tool.RuntimePreparationError): self.ensure()
            path.write_bytes(original)
        self.assertEqual(self.calls, [])

    def test_untrusted_helper_file_and_ancestor_fail_before_import_or_commands(self):
        self.helper.chmod(0o666)
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.helper.chmod(0o644); self.app.chmod(0o777)
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.app.chmod(0o755)
        saved = self.helper.with_suffix('.saved'); self.helper.rename(saved); self.helper.symlink_to(saved)
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.assertEqual(self.calls, [])

    def test_cache_writable_metadata_and_linked_archive_are_rejected(self):
        self.ensure(); self.calls.clear()
        metadata = self.destination / 'runtime.json'; metadata.chmod(0o660)
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        metadata.chmod(0o640)
        os.link(self.destination / 'runtime.tar.gz', self.base / 'extra-link')
        with self.assertRaises(tool.RuntimePreparationError): self.ensure()
        self.assertEqual(self.calls, [])

    def test_concurrent_preparation_fails_busy_without_commands(self):
        lock_path = self.destination.parent / '.automatic-runtime.lock'
        with lock_path.open('xb') as lock:
            lock_path.chmod(0o600); fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_preparation_busy'): self.ensure()
        self.assertEqual(self.calls, [])

    def test_low_space_rejected_before_any_download(self):
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_space_insufficient'):
            self.ensure(disk_usage=lambda path: types.SimpleNamespace(free=1024))
        self.assertEqual(self.calls, [])

    def test_replaced_publication_parent_after_download_never_receives_runtime(self):
        self.replace_parent = True
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_publication_parent_changed'):
            self.ensure()
        self.assertEqual(self.published, [])
        self.assertEqual(list(self.destination.parent.iterdir()), [])
        self.assertFalse((self.base / 'displaced-published/runtime').exists())

    def test_storage_guard_loss_after_private_build_prevents_public_commit(self):
        self.fail_guard_after_publish = True
        def guard():
            if not self.guard_ok: raise ValueError('fixture depot unavailable')
        with self.assertRaises(tool.RuntimePreparationError): self.ensure(guard=guard)
        self.assertEqual(len(self.published), 1)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.destination.parent.glob('.automatic-runtime-*')))

    def test_timeout_is_typed_and_does_not_publish(self):
        def timeout(command, **options): raise subprocess.TimeoutExpired(command, options['timeout'])
        with self.assertRaisesRegex(tool.RuntimePreparationError, 'runtime_preparation_timeout'):
            self.ensure(runner=timeout)
        self.assertFalse(self.destination.exists())

    def test_default_cli_plan_does_not_inspect_files_or_run_commands(self):
        with patch.object(tool, 'ensure_runtime', side_effect=AssertionError('runtime touched')), \
             patch('sys.stdout', new_callable=io.StringIO) as output:
            self.assertEqual(tool.main([]), 0)
        self.assertEqual(json.loads(output.getvalue())['mode'], 'read-only-plan')


if __name__ == '__main__':
    unittest.main(verbosity=2)
