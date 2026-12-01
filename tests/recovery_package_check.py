#!/usr/bin/python3
"""Synthetic files only: package binding, immutable publication and strict tar."""
import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bin'))
import fls_recovery_package as package


class RecoveryPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='fls-recovery-package-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name); self.root.chmod(0o700)
        self.uid, self.gid = os.getuid(), os.getgid()
        self.app = self.root / 'app'; (self.app / 'bin').mkdir(parents=True, mode=0o700)
        for name in package.CODE.values():
            self.write(self.app / 'bin' / name, ('# synthetic installed code: ' + name + '\n').encode(), 0o644)
        self.write(self.app / 'bin/fls_storage.py',
                   b'def storage_state():\n    return {"fixture": True}\n', 0o644)
        self.runtime = self.root / 'runtime'; self.runtime.mkdir(mode=0o700)
        self.runtime_data = b'offline synthetic runtime without installation secrets\n' * 23000
        self.write(self.runtime / 'runtime.tar.gz', self.runtime_data, 0o640)
        self.runtime_description = {'schema': 'fls-recovery-runtime-v1', 'filename': 'runtime.tar.gz',
            'bytes': len(self.runtime_data), 'sha256': self.sha(self.runtime_data), 'ubuntu': '24.04',
            'architecture': 'amd64', 'package_count': 3, 'created_at_utc': '2026-12-01T00:00:00Z'}
        self.write(self.runtime / 'runtime.json', self.json(self.runtime_description), 0o640)
        self.machine = self.root / 'machine-id'; self.write(self.machine, b'a' * 32 + b'\n', 0o644)
        self.input = self.root / 'input'; self.input.mkdir(mode=0o700)
        self.output = self.root / 'output'; self.output.mkdir(mode=0o700)
        filename = 'fls-system-20261201-010203Z.tar.gz'
        data = b'synthetic independently verified backup; private fixture marker\n' * 100
        self.inner = {'filename': filename, 'bytes': len(data), 'sha256': self.sha(data),
                      'files': [self.input / (filename + suffix) for suffix in ('', '.sha256', '.verification.json')]}
        self.report = {'schema': 'fls-system-backup-verification-v1', **self.binding(),
                       **{field: True for field in package.PROOFS}, 'production_database_modified': False,
                       'os_boot_tested': False, 'all_table_schemas_restored': 80}
        self.write(self.inner['files'][0], data)
        self.write(self.inner['files'][1], (self.inner['sha256'] + '  ' + filename + '\n').encode())
        self.write(self.inner['files'][2], self.json(self.report))
        self.arguments = {'app': self.app, 'runtime_dir': self.runtime,
                          'machine_id': self.machine, 'uid': self.uid, 'gid': self.gid}

    @staticmethod
    def sha(data): return hashlib.sha256(data).hexdigest()

    @staticmethod
    def json(data): return (json.dumps(data, sort_keys=True) + '\n').encode()

    @staticmethod
    def write(path, data, mode=0o600):
        path.write_bytes(data); path.chmod(mode)

    def binding(self): return {key: self.inner[key] for key in ('filename', 'bytes', 'sha256')}

    def build(self, output=None):
        return package.build_package(self.inner, output or self.output, **self.arguments)

    def metadata(self, backup=None, **changes):
        return package.package_metadata(self.output, backup or self.inner,
                                        mode=changes.get('mode', 0o600), uid=self.uid, gid=self.gid)

    def assert_no_finals(self):
        self.assertEqual(list(self.output.iterdir()), [])

    def rewrite(self, result, mutate):
        """Change a small fixture archive and its transport hashes to reach tar checks."""
        with tarfile.open(result['files'][0], 'r:gz') as archive:
            rows = [(member, archive.extractfile(member).read()) for member in archive.getmembers()]
        rows = mutate(rows)
        raw = io.BytesIO()
        with gzip.GzipFile(fileobj=raw, mode='wb', mtime=0, filename='') as compressed:
            with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
                for member, data in rows:
                    archive.addfile(member, io.BytesIO(data) if member.isreg() else None)
        self.write(result['files'][0], raw.getvalue())
        self.rehash_outer(result)

    def rehash_outer(self, result):
        data = result['files'][0].read_bytes(); sha = self.sha(data)
        self.write(result['files'][1], (sha + '  ' + result['filename'] + '\n').encode())
        report = json.loads(result['files'][2].read_bytes()); report.update(bytes=len(data), sha256=sha)
        self.write(result['files'][2], self.json(report))

    def test_complete_layout_exact_pins_and_original_three_files_preserved(self):
        original = {path: path.read_bytes() for path in self.inner['files']}
        result = self.build(); self.assertEqual(result['backup'], self.binding())
        self.assertEqual(result['filename'], 'fls-system-20261201-010203Z.recovery.tar.gz')
        self.assertEqual(self.metadata(), result)
        with tarfile.open(result['files'][0], 'r:gz') as archive:
            members = archive.getmembers(); self.assertEqual(len(members), 13)
            self.assertEqual({member.name for member in members}, set(package._layout(self.binding())))
            manifest = json.load(archive.extractfile('manifest.json'))
            plan = json.load(archive.extractfile('fls-recovery/plan.json'))
            self.assertEqual(len(manifest['files']), 12); self.assertNotIn('manifest.json', manifest['files'])
            self.assertNotIn(result['filename'], manifest['files'])
            self.assertEqual(plan['backup'], self.binding()); self.assertEqual(plan['encrypted_copies'], [])
            self.assertEqual(plan['source_machine_sha256'], self.sha(b'a' * 32))
            self.assertEqual(plan['runtime'], {key: self.runtime_description[key] for key in ('bytes', 'sha256')})
            for member in members:
                self.assertTrue(member.isreg()); self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 0))
                if member.name != 'manifest.json':
                    body = archive.extractfile(member).read()
                    self.assertEqual(manifest['files'][member.name]['sha256'], self.sha(body))
            for path, data in original.items():
                self.assertEqual(archive.extractfile('backup/' + path.name).read(), data)
            self.assertIn(b'sudo python3 fls-recovery/start.py', archive.extractfile('README.txt').read())
        for path, data in original.items(): self.assertEqual(path.read_bytes(), data)
        self.assertEqual(len(result['files']), 3)
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in result['files']))
        self.assertIs(result['report']['os_boot_tested'], False)

    def test_deterministic_bytes_despite_input_mtimes_and_output_directories(self):
        one = self.build(); second = self.root / 'second'; second.mkdir(mode=0o700)
        for path in [*self.inner['files'], self.machine, *self.app.joinpath('bin').iterdir()]:
            os.utime(path, (12345678, 12345678))
        two = self.build(second)
        for left, right in zip(one['files'], two['files']): self.assertEqual(left.read_bytes(), right.read_bytes())

    def test_source_upgrade_does_not_rewrite_or_reinterpret_frozen_package(self):
        one = self.build(); frozen = one['files'][0].read_bytes()
        code = self.app / 'bin/recovery-bootstrap.py'; self.write(code, b'# changed installed generation\n', 0o644)
        self.assertEqual(self.metadata(), one); self.assertEqual(one['files'][0].read_bytes(), frozen)
        second = self.root / 'upgraded'; second.mkdir(mode=0o700)
        two = self.build(second)
        self.assertNotEqual(one['report']['code_sha256'], two['report']['code_sha256'])
        self.assertNotEqual(one['sha256'], two['sha256'])

    def test_runtime_missing_invalid_and_hash_mismatch_fail_before_publication(self):
        path = self.runtime / 'runtime.tar.gz'; body = path.read_bytes(); path.unlink()
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_runtime_missing'): self.build()
        self.write(path, body + b'bad', 0o640)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_runtime_checksum_mismatch'): self.build()
        self.write(path, body, 0o640)
        for field, value in [('bytes', package.MAX_RUNTIME + 1), ('bytes', True), ('package_count', True), ('architecture', 'arm64')]:
            with self.subTest(field=field):
                self.write(self.runtime / 'runtime.json', self.json({**self.runtime_description, field: value}), 0o640)
                with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_runtime_invalid'): self.build()
        self.assert_no_finals()

    def test_bad_backup_hash_report_or_required_marker_is_not_packaged(self):
        path = self.inner['files'][0]; body = path.read_bytes(); self.write(path, body + b'bad')
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_backup_checksum_mismatch'): self.build()
        self.write(path, body)
        for field, value in [('independent_mariadb_restore', False), ('sha256', '0' * 64),
                             ('os_boot_tested', True), ('recovery_package_required', False)]:
            with self.subTest(field=field):
                self.write(self.inner['files'][2], self.json({**self.report, field: value}))
                with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_backup_unverified'): self.build()
        self.assert_no_finals()

    def test_symlink_hardlink_and_writable_inputs_rejected(self):
        paths = [self.machine, self.inner['files'][0], self.runtime / 'runtime.tar.gz',
                 self.app / 'bin/system-backup.py']
        for path in paths:
            with self.subTest(path=path.name):
                saved = path.with_name(path.name + '.kept'); path.rename(saved); path.symlink_to(saved)
                with self.assertRaises(package.RecoveryPackageError): self.build()
                path.unlink(); saved.rename(path)
        code = self.app / 'bin/system-backup.py'; linked = code.with_name('hard-link')
        os.link(code, linked)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_input_unsafe'): self.build()
        linked.unlink(); code.chmod(0o666)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_input_unsafe'): self.build()
        self.assert_no_finals()

    def test_writable_or_symlink_ancestor_rejected(self):
        folder = self.app / 'bin'; folder.chmod(0o777)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_directory_unsafe'): self.build()
        folder.chmod(0o700); saved = self.root / 'saved-bin'; folder.rename(saved); folder.symlink_to(saved, target_is_directory=True)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_directory_unsafe'): self.build()
        self.assert_no_finals()

    def test_mutation_after_stream_write_is_detected_and_nothing_published(self):
        original = package._write_archive
        def changed(*args, **kwargs):
            original(*args, **kwargs)
            path = self.app / 'bin/system-backup.py'; self.write(path, b'x' * path.stat().st_size, 0o644)
        with mock.patch.object(package, '_write_archive', changed):
            with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_input_changed'): self.build()
        self.assert_no_finals()

    def test_failed_verification_does_not_publish(self):
        with mock.patch.object(package, '_verify_archive', side_effect=package.RecoveryPackageError('fixture_verification_failed')):
            with self.assertRaisesRegex(package.RecoveryPackageError, 'fixture_verification_failed'): self.build()
        self.assert_no_finals()

    def test_runtime_description_mutation_during_build_is_not_ignored(self):
        original = package._write_archive
        def changed(*args, **kwargs):
            original(*args, **kwargs)
            self.write(self.runtime / 'runtime.json', self.json({**self.runtime_description, 'package_count': 4}), 0o640)
        with mock.patch.object(package, '_write_archive', changed):
            with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_input_changed'): self.build()
        self.assert_no_finals()

    def test_existing_final_file_is_never_overwritten(self):
        for suffix in ('', '.sha256', '.verification.json'):
            with self.subTest(suffix=suffix):
                path = self.output / (package.package_filename(self.inner) + suffix)
                self.write(path, b'existing evidence')
                with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_conflict'): self.build()
                self.assertEqual(path.read_bytes(), b'existing evidence'); path.unlink()

    def test_late_publication_conflict_rolls_back_only_owned_new_links(self):
        original = os.link; calls = []
        def collide(source, target, **kwargs):
            target_path = self.output / target
            calls.append(target_path)
            if len(calls) == 2:
                self.write(target_path, b'concurrent existing file')
            return original(source, target, **kwargs)
        with mock.patch.object(package.os, 'link', collide):
            with self.assertRaises(FileExistsError): self.build()
        self.assertFalse(calls[0].exists()); self.assertEqual(calls[1].read_bytes(), b'concurrent existing file')

    def test_final_directory_sync_failure_preserves_evidence_and_never_returns_success(self):
        original = package._sync_directory
        def fail_final(path, **options):
            if path == self.output: raise OSError('synthetic final directory sync failure')
            original(path, **options)
        with mock.patch.object(package, '_sync_directory', fail_final):
            with self.assertRaises(OSError): self.build()
        self.assertEqual(len(list(self.output.iterdir())), 3)
        self.assertTrue(all(path.exists() for path in self.inner['files']))
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_conflict'): self.build()

    def test_modified_outer_checksum_report_and_wrong_catalog_rejected(self):
        result = self.build(); archive = result['files'][0]; saved = archive.read_bytes()
        self.write(archive, saved + b'tamper')
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_checksum_mismatch'): self.metadata()
        self.write(archive, saved)
        bad = copy.deepcopy(result['report']); bad['code_sha256']['fls-recovery/start.py'] = '0' * 64
        self.write(result['files'][2], self.json(bad))
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_report_invalid'): self.metadata()
        self.write(result['files'][2], self.json(result['report']))
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_manifest_invalid'):
            self.metadata({**self.inner, 'sha256': '0' * 64})

    def test_extra_duplicate_traversal_and_link_members_are_rejected(self):
        result = self.build(); originals = [path.read_bytes() for path in result['files']]
        for kind in ('extra', 'duplicate', 'traversal', 'link'):
            with self.subTest(kind=kind):
                for path, data in zip(result['files'], originals): self.write(path, data)
                def mutate(rows):
                    info = tarfile.TarInfo('unexpected.py' if kind == 'extra' else '../escape' if kind == 'traversal' else rows[0][0].name)
                    info.mode = 0o644; info.uid = info.gid = 0; info.size = 1
                    if kind == 'link': info.type = tarfile.SYMTYPE; info.linkname = '/etc/passwd'; info.size = 0
                    return rows + [(info, b'x')]
                self.rewrite(result, mutate)
                with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_members_invalid'): self.metadata()

    def test_truncated_gzip_and_nonzero_trailer_are_rejected(self):
        result = self.build(); original = [path.read_bytes() for path in result['files']]
        self.write(result['files'][0], original[0][:-6]); self.rehash_outer(result)
        with self.assertRaises(package.RecoveryPackageError): self.metadata()
        for path, data in zip(result['files'], original): self.write(path, data)
        raw = gzip.decompress(original[0]) + b'nonzero appended archive data'
        self.write(result['files'][0], gzip.compress(raw, mtime=0)); self.rehash_outer(result)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_trailing_data'): self.metadata()

    def test_manifest_member_hash_changes_are_rejected_even_with_transport_hash_updated(self):
        result = self.build()
        def mutate(rows):
            result_rows = []
            for info, data in rows:
                if info.name == 'manifest.json':
                    value = json.loads(data); value['files']['fls-recovery/start.py']['sha256'] = '0' * 64
                    data = self.json(value); info.size = len(data)
                result_rows.append((info, data))
            return result_rows
        self.rewrite(result, mutate)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_package_manifest_invalid'): self.metadata()

    def test_duplicate_json_keys_are_rejected_before_publication(self):
        self.write(self.runtime / 'runtime.json', b'{"schema":"a","schema":"b"}', 0o640)
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_json_duplicate'): self.build()
        self.assert_no_finals()

    def test_complete_backup_marks_required_before_preparation_and_preserves_inner(self):
        original = self.inner['files'][0].read_bytes(); calls = []
        def prepare(**kwargs):
            self.assertIs(json.loads(self.inner['files'][2].read_bytes())['recovery_package_required'], True)
            calls.append(kwargs)
        result = package.complete_backup(self.inner, self.output, preparer=prepare, **self.arguments)
        self.assertEqual(calls, [{'app': self.app, 'destination': self.runtime}])
        self.assertEqual(result['backup'], self.binding()); self.assertEqual(self.inner['files'][0].read_bytes(), original)

    def test_runtime_preparation_failure_retains_required_marker_without_outer(self):
        def prepare(**kwargs): raise package.RecoveryPackageError('fixture_runtime_unavailable')
        with self.assertRaisesRegex(package.RecoveryPackageError, 'fixture_runtime_unavailable'):
            package.complete_backup(self.inner, self.output, preparer=prepare, **self.arguments)
        self.assertIs(json.loads(self.inner['files'][2].read_bytes())['recovery_package_required'], True)
        self.assert_no_finals()

    def test_default_preparer_uses_only_trusted_installed_helper(self):
        self.write(self.app / 'bin/ensure-recovery-runtime.py',
                   b'def ensure_runtime(*, app, destination, guard):\n    guard()\n    return {"fixture": True}\n', 0o644)
        guard = mock.Mock()
        result = package.complete_backup(self.inner, self.output, guard=guard, **self.arguments)
        self.assertEqual(result['backup'], self.binding())
        self.assertGreaterEqual(guard.call_count, 8)

    def test_preparer_raw_error_text_is_not_a_public_error_code(self):
        def prepare(**kwargs): raise ValueError('secret=synthetic-private-value')
        with self.assertRaisesRegex(package.RecoveryPackageError, '^recovery_runtime_preparation_failed$'):
            package.complete_backup(self.inner, self.output, preparer=prepare, **self.arguments)
        self.assert_no_finals()

    def test_default_storage_guard_failure_precedes_marker_or_preparation(self):
        self.write(self.app / 'bin/fls_storage.py',
                   b'def storage_state():\n    raise RuntimeError("secret-fixture-missing-depot")\n', 0o644)
        original = self.inner['files'][2].read_bytes()
        prepare = mock.Mock()
        with self.assertRaisesRegex(package.RecoveryPackageError, '^recovery_source_storage_unavailable$'):
            package.complete_backup(self.inner, self.output, preparer=prepare, **self.arguments)
        prepare.assert_not_called()
        self.assertEqual(self.inner['files'][2].read_bytes(), original)
        self.assert_no_finals()

    def test_source_storage_lost_during_runtime_preparation_prevents_staging(self):
        state = {'available': True}
        def guard():
            if not state['available']: raise RuntimeError('synthetic removed depot')
        def prepare(**options): state['available'] = False
        with mock.patch.object(package.tempfile, 'TemporaryDirectory', wraps=tempfile.TemporaryDirectory) as temporary:
            with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_source_storage_unavailable'):
                package.complete_backup(self.inner, self.output, preparer=prepare, guard=guard, **self.arguments)
        self.assertTrue(all(row.kwargs.get('prefix') != '.recovery-package-' for row in temporary.call_args_list))
        self.assert_no_finals()

    def test_lost_or_replaced_output_directory_before_staging_never_writes_underlay(self):
        for replace in (False, True):
            with self.subTest(replace=replace):
                held = self.root / ('held-' + str(replace)); calls = []
                def guard():
                    calls.append(True)
                    if len(calls) == 2:
                        self.output.rename(held)
                        if replace: self.output.mkdir(mode=0o700)
                with mock.patch.object(package.tempfile, 'TemporaryDirectory', wraps=tempfile.TemporaryDirectory) as temporary:
                    with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_directory_changed'):
                        package.build_package(self.inner, self.output, guard=guard, **self.arguments)
                    temporary.assert_not_called()
                self.assertEqual(list(held.iterdir()), [])
                if replace:
                    self.assertEqual(list(self.output.iterdir()), []); self.output.rmdir()
                held.rename(self.output)

    def test_replaced_output_before_publication_never_links_into_underlay(self):
        held = self.root / 'held-output'; calls = []
        def guard():
            calls.append(True)
            if len(calls) == 3:
                self.output.rename(held); self.output.mkdir(mode=0o700)
        with mock.patch.object(package.os, 'link', wraps=os.link) as link:
            with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_directory_changed'):
                package.build_package(self.inner, self.output, guard=guard, **self.arguments)
            link.assert_not_called()
        self.assert_no_finals()
        self.assertTrue(all(path.exists() for path in self.inner['files']))

    def test_storage_failure_after_first_publication_rolls_back_only_pinned_directory(self):
        calls = []
        def guard():
            calls.append(True)
            if len(calls) == 4: raise RuntimeError('synthetic lost storage after first link')
        with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_source_storage_unavailable'):
            package.build_package(self.inner, self.output, guard=guard, **self.arguments)
        self.assert_no_finals()

    def test_strict_descriptor_and_engine_limits(self):
        for changes in ({'bytes': True}, {'bytes': package.MAX_BACKUP + 1},
                        {'filename': '../fls-system-20261201-010203Z.tar.gz'},
                        {'filename': 'fls-system-20261340-010203Z.tar.gz'}):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(package.RecoveryPackageError, 'recovery_backup_descriptor_invalid'):
                    package.build_package({**self.inner, **changes}, self.output, **self.arguments)
        self.assert_no_finals()


if __name__ == '__main__': unittest.main()
