"""Freeze a verified system backup and its matching offline recovery kit.

Only trusted installed code is packaged. Uploaded archive code is never imported.
The original backup's three files are retained; the new envelope has no self hash.
"""
import contextlib
import datetime as dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import types

SCHEMA = 'fls-recovery-package-v1'
MAX_BACKUP = MAX_RUNTIME = 2 * 1024 ** 3
MAX_CODE = 2 * 1024 ** 2
MAX_REPORT = 4 * 1024 ** 2
MAX_PACKAGE = MAX_BACKUP + MAX_RUNTIME + 32 * 1024 ** 2
CHUNK = 1024 ** 2
NAME = re.compile(r'fls-system-(\d{8}-\d{6}Z)\.tar\.gz\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')
CODE = {
    'start.py': 'recovery-bootstrap.py',
    'bin/fls_recovery_engine.py': 'fls_recovery_engine.py',
    'bin/system-backup.py': 'system-backup.py',
    'bin/provision-disk-management.py': 'provision-disk-management.py',
    'bin/fls_storage.py': 'fls_storage.py',
}
PROOFS = (
    'all_payload_hashes_match', 'all_system_file_hashes_match',
    'independent_mariadb_restore', 'configuration_rows_roundtrip_exact',
    'non_configuration_tables_empty_before_seeds', 'safe_restore_verified',
    'signing_key_pairs_match', 'encrypted_credentials_decrypted',
    'sql_accounts_restored', 'credential_auth_verified',
    'raw_logs_archives_runtime_history_absent',
    'current_source_and_native_helpers_included',
)
INSTRUCTIONS = '''FLS offline single-disk recovery rehearsal

This package contains a private system backup and its matching kit. Keep the
package, checksum and verification report offline; never upload them to GitHub.
An age recovery private key, if used for outer encryption, must be kept separately.
Decrypt the complete package before extraction; an encrypted package cannot run
the age executable stored inside itself. The clean offline target needs a trusted
age executable beforehand when outer encryption is used.

On a separate, clean Ubuntu 24.04 amd64 target with plain ext4 and a verifiable
unique disk identity, prepare Python 3, OpenSSL, systemd and iproute2. Do not install
FLS first. Check the package against the checksum retained from its trusted source.
Create a NEW private directory and extract the recovery.tar.gz into it. From that
directory run:

  sudo python3 fls-recovery/start.py

The packaged backup in the sibling backup/ directory is preloaded through the
normal size/hash checks. No restore is automatically applied. Compare the HTTPS
certificate fingerprint and use the one-time console code on port 8444. Review
the backup preview, then explicitly confirm TAMAM in the wizard. On success use
the paused rehearsal application on 8443 and the administrator credentials from
the backup. Collection and external jobs remain disabled. Test a normal target
reboot; this is not production activation or recovery of historical logs.

Keep the original plan and kit together. This kit matches this backup, not one
particular target VM; it can be reused on other compatible clean targets. Do not
edit hashes, source identity or replay markers. A failed/unknown apply needs
diagnosis and a clean target before another attempt, not blind replay.
'''


class RecoveryPackageError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(value, code):
    if not value:
        raise RecoveryPackageError(code)


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False) + '\n').encode()


def _unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'recovery_json_duplicate')
        value[key] = item
    return value


def _json(data):
    try:
        result = json.loads(data, object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError) as error:
        if isinstance(error, RecoveryPackageError):
            raise
        raise RecoveryPackageError('recovery_json_invalid') from error
    require(isinstance(result, dict), 'recovery_json_invalid')
    return result


def _descriptor(value):
    require(isinstance(value, dict) and isinstance(value.get('filename'), str)
            and NAME.fullmatch(value['filename']) and type(value.get('bytes')) is int
            and 0 < value['bytes'] <= MAX_BACKUP and isinstance(value.get('sha256'), str)
            and SHA.fullmatch(value['sha256']), 'recovery_backup_descriptor_invalid')
    try:
        dt.datetime.strptime(NAME.fullmatch(value['filename'])[1], '%Y%m%d-%H%M%SZ')
    except ValueError as error:
        raise RecoveryPackageError('recovery_backup_descriptor_invalid') from error
    return {key: value[key] for key in ('filename', 'bytes', 'sha256')}


def package_filename(backup_descriptor):
    return _descriptor(backup_descriptor)['filename'][:-7] + '.recovery.tar.gz'


def _directory(path, uid):
    path = Path(path).absolute()
    try:
        require(path.resolve(strict=True) == path, 'recovery_directory_unsafe')
        for parent in (path, *path.parents):
            info = parent.lstat()
            sticky = parent in (Path('/tmp'), Path('/var/tmp')) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, uid)
                    and (not info.st_mode & 0o022 or sticky), 'recovery_directory_unsafe')
    except OSError as error:
        raise RecoveryPackageError('recovery_directory_unsafe') from error
    return path


def _same(left, right):
    return all(getattr(left, field) == getattr(right, field) for field in
               ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns',
                'st_mode', 'st_uid', 'st_gid', 'st_nlink'))


class _DirectoryPin:
    """Keep publication tied to the opened directory, including across unmounts."""
    def __init__(self, path, uid):
        self.path, self.uid = _directory(path, uid), uid
        try:
            self.descriptor = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            raise RecoveryPackageError('recovery_directory_changed') from error
        try:
            self.info = os.fstat(self.descriptor)
            self.check()
        except Exception:
            self.close()
            raise

    def check(self):
        try:
            _directory(self.path, self.uid)
            fields = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode')
            require(all(getattr(self.info, field) == getattr(current, field)
                        for current in (os.fstat(self.descriptor), self.path.lstat()) for field in fields),
                    'recovery_directory_changed')
        except (OSError, RecoveryPackageError) as error:
            raise RecoveryPackageError('recovery_directory_changed') from error

    def close(self):
        os.close(self.descriptor)


def _guard(guard):
    if guard is not None:
        try:
            guard()
        except Exception as error:
            raise RecoveryPackageError('recovery_source_storage_unavailable') from error


class _Pinned:
    def __init__(self, path, uid, maximum, *, mode=None, gid=None, missing='recovery_input_missing'):
        self.path, self.uid = Path(path).absolute(), uid
        self.stream = None
        _directory(self.path.parent, uid)
        try:
            before = self.path.lstat()
            descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            self.stream = os.fdopen(descriptor, 'rb')
            self.info = os.fstat(self.stream.fileno())
            require(_same(before, self.info) and stat.S_ISREG(self.info.st_mode)
                    and self.info.st_uid == uid and self.info.st_nlink == 1
                    and not self.info.st_mode & 0o022 and 0 < self.info.st_size <= maximum
                    and (mode is None or stat.S_IMODE(self.info.st_mode) == mode)
                    and (gid is None or self.info.st_gid == gid), 'recovery_input_unsafe')
            self.check()
        except FileNotFoundError as error:
            self.close()
            raise RecoveryPackageError(missing) from error
        except OSError as error:
            self.close()
            raise RecoveryPackageError('recovery_input_unsafe') from error
        except Exception:
            self.close()
            raise

    def check(self):
        try:
            _directory(self.path.parent, self.uid)
            require(_same(self.info, os.fstat(self.stream.fileno()))
                    and _same(self.info, self.path.lstat()), 'recovery_input_changed')
        except OSError as error:
            raise RecoveryPackageError('recovery_input_changed') from error

    def read(self):
        self.check(); self.stream.seek(0)
        data = self.stream.read(self.info.st_size + 1)
        require(len(data) == self.info.st_size, 'recovery_input_changed')
        self.check()
        return data

    def metadata(self):
        self.check(); self.stream.seek(0)
        digest = hashlib.sha256(); remaining = self.info.st_size
        while remaining:
            block = self.stream.read(min(CHUNK, remaining))
            require(bool(block), 'recovery_input_changed')
            digest.update(block); remaining -= len(block)
        require(not self.stream.read(1), 'recovery_input_changed')
        self.check(); self.stream.seek(0)
        return {'bytes': self.info.st_size, 'sha256': digest.hexdigest()}

    def close(self):
        if self.stream is not None:
            self.stream.close()


def _pin(stack, path, uid, maximum, **options):
    value = _Pinned(path, uid, maximum, **options)
    stack.callback(value.close)
    return value


def _backup_report(report, backup):
    require(report.get('schema') == 'fls-system-backup-verification-v1'
            and _descriptor(report) == backup
            and all(report.get(key) == value for key, value in backup.items())
            and all(report.get(field) is True for field in PROOFS)
            and report.get('production_database_modified') is False
            and report.get('os_boot_tested') is False
            and ('recovery_package_required' not in report or report['recovery_package_required'] is True),
            'recovery_backup_unverified')


def _inner(stack, value, uid):
    backup = _descriptor(value)
    paths = value.get('files')
    require(isinstance(paths, (list, tuple)) and len(paths) == 3, 'recovery_backup_files_invalid')
    expected = [backup['filename'], backup['filename'] + '.sha256', backup['filename'] + '.verification.json']
    paths = [Path(path).absolute() for path in paths]
    require([path.name for path in paths] == expected and len({path.parent for path in paths}) == 1,
            'recovery_backup_files_invalid')
    pins = [_pin(stack, path, uid, maximum) for path, maximum in
            zip(paths, (MAX_BACKUP, 1024, MAX_REPORT))]
    require(pins[0].metadata() == {key: backup[key] for key in ('bytes', 'sha256')},
            'recovery_backup_checksum_mismatch')
    require(pins[1].read() == (backup['sha256'] + '  ' + backup['filename'] + '\n').encode(),
            'recovery_backup_checksum_mismatch')
    _backup_report(_json(pins[2].read()), backup)
    return backup, pins


def _layout(backup):
    modes = {'README.txt': 0o644, 'manifest.json': 0o644}
    for name in CODE:
        modes['fls-recovery/' + name] = 0o755 if name == 'start.py' else 0o644
    for name in ('runtime.tar.gz', 'plan.json', 'README.txt'):
        modes['fls-recovery/' + name] = 0o644
    for suffix in ('', '.sha256', '.verification.json'):
        modes['backup/' + backup['filename'] + suffix] = 0o600
    return modes


def _runtime(stack, folder, uid):
    folder = Path(folder).absolute()
    require(folder.exists(), 'recovery_runtime_missing')
    description = _pin(stack, folder / 'runtime.json', uid, 65536, missing='recovery_runtime_missing')
    value = _json(description.read())
    require(value.get('schema') == 'fls-recovery-runtime-v1' and value.get('filename') == 'runtime.tar.gz'
            and type(value.get('bytes')) is int and 0 < value['bytes'] <= MAX_RUNTIME
            and isinstance(value.get('sha256'), str) and SHA.fullmatch(value['sha256'])
            and value.get('ubuntu') == '24.04' and value.get('architecture') == 'amd64'
            and type(value.get('package_count')) is int and 0 < value['package_count'] <= 10000,
            'recovery_runtime_invalid')
    archive = _pin(stack, folder / 'runtime.tar.gz', uid, MAX_RUNTIME, missing='recovery_runtime_missing')
    descriptor = {key: value[key] for key in ('bytes', 'sha256')}
    require(archive.metadata() == descriptor, 'recovery_runtime_checksum_mismatch')
    return archive, descriptor, description


def _entry_metadata(value, mode):
    metadata = value.metadata() if isinstance(value, _Pinned) else {
        'bytes': len(value), 'sha256': hashlib.sha256(value).hexdigest()}
    return {**metadata, 'mode': mode}


def _sync_directory(path, *, descriptor=None):
    opened = descriptor is None
    if opened:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        if opened: os.close(descriptor)


def _write(path, data, uid, gid, *, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        os.fchown(stream.fileno(), uid, gid); os.fchmod(stream.fileno(), mode)
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


def _write_archive(path, entries, uid, gid):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        os.fchown(output.fileno(), uid, gid); os.fchmod(output.fileno(), 0o600)
        with gzip.GzipFile(filename='', fileobj=output, mode='wb', compresslevel=1, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
                for name in sorted(entries):
                    value, mode = entries[name]
                    info = tarfile.TarInfo(name)
                    info.mode, info.uid, info.gid, info.mtime = mode, 0, 0, 0
                    info.uname = info.gname = 'root'
                    if isinstance(value, _Pinned):
                        value.check(); value.stream.seek(0)
                        info.size = value.info.st_size
                        archive.addfile(info, value.stream); value.check()
                    else:
                        info.size = len(value); archive.addfile(info, io.BytesIO(value))
        output.flush(); os.fsync(output.fileno())


def _verify_archive(pin, backup):
    """Read strict USTAR records without extraction, PAX extensions or imports."""
    allowed = _layout(backup); observed, small = {}, {}
    large = {'backup/' + backup['filename']: MAX_BACKUP, 'fls-recovery/runtime.tar.gz': MAX_RUNTIME}
    decoded = 0
    pin.check(); pin.stream.seek(0)
    try:
        with gzip.GzipFile(fileobj=pin.stream, mode='rb') as stream:
            def take(amount):
                nonlocal decoded
                data = stream.read(amount)
                decoded += len(data)
                require(decoded <= MAX_PACKAGE, 'recovery_package_too_large')
                require(len(data) == amount, 'recovery_package_truncated')
                return data
            while True:
                header = take(512)
                if header == bytes(512):
                    require(take(512) == bytes(512), 'recovery_package_trailing_data')
                    while True:
                        rest = stream.read(CHUNK); decoded += len(rest)
                        require(decoded <= MAX_PACKAGE, 'recovery_package_too_large')
                        if not rest: break
                        require(not any(rest), 'recovery_package_trailing_data')
                    break
                member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
                name = member.name
                require(name in allowed and name not in observed and member.isreg()
                        and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and member.mode == allowed[name] and member.uid == member.gid == 0,
                        'recovery_package_members_invalid')
                maximum = large.get(name, MAX_CODE if name.removeprefix('fls-recovery/') in CODE else
                                    MAX_REPORT if name.endswith('.verification.json') else 65536)
                require(0 < member.size <= maximum, 'recovery_package_member_size')
                digest = hashlib.sha256(); remaining = member.size; chunks = []
                while remaining:
                    block = take(min(CHUNK, remaining)); digest.update(block); remaining -= len(block)
                    if name not in large: chunks.append(block)
                observed[name] = {'bytes': member.size, 'sha256': digest.hexdigest(), 'mode': member.mode}
                if name not in large: small[name] = b''.join(chunks)
                padding = (-member.size) % 512
                if padding: require(not any(take(padding)), 'recovery_package_padding_invalid')
    except RecoveryPackageError:
        raise
    except (OSError, EOFError, ValueError, tarfile.TarError, UnicodeError) as error:
        raise RecoveryPackageError('recovery_package_archive_invalid') from error
    pin.check()
    require(set(observed) == set(allowed), 'recovery_package_members_invalid')
    manifest = _json(small['manifest.json'])
    require(set(manifest) == {'schema', 'mode', 'created_at', 'backup', 'source_machine_sha256',
                              'runtime', 'code_sha256', 'files'}
            and manifest['schema'] == SCHEMA and manifest['mode'] == 'single-disk-rehearsal'
            and _descriptor(manifest['backup']) == backup and manifest['backup'] == backup,
            'recovery_package_manifest_invalid')
    expected = {name: value for name, value in observed.items() if name != 'manifest.json'}
    require(isinstance(manifest['files'], dict) and set(manifest['files']) == set(expected),
            'recovery_package_manifest_invalid')
    for name, value in manifest['files'].items():
        require(isinstance(value, dict) and set(value) == {'bytes', 'sha256', 'mode'}
                and type(value['bytes']) is int and type(value['mode']) is int
                and value == expected[name], 'recovery_package_manifest_invalid')
    plan = _json(small['fls-recovery/plan.json'])
    require(set(plan) == {'schema', 'mode', 'created_at', 'source_machine_sha256',
                          'backup', 'encrypted_copies', 'runtime'}
            and plan['schema'] == 'fls-recovery-plan-v1' and plan['mode'] == 'single-disk-rehearsal'
            and _descriptor(plan['backup']) == backup and plan['backup'] == backup and plan['encrypted_copies'] == []
            and isinstance(plan['source_machine_sha256'], str) and SHA.fullmatch(plan['source_machine_sha256'])
            and manifest['source_machine_sha256'] == plan['source_machine_sha256']
            and plan['created_at'] == manifest['created_at'], 'recovery_package_plan_invalid')
    runtime = {key: observed['fls-recovery/runtime.tar.gz'][key] for key in ('bytes', 'sha256')}
    code = {'fls-recovery/' + name: observed['fls-recovery/' + name]['sha256'] for name in CODE}
    require(isinstance(plan['runtime'], dict) and type(plan['runtime'].get('bytes')) is int
            and isinstance(manifest['runtime'], dict) and type(manifest['runtime'].get('bytes')) is int
            and plan['runtime'] == runtime and manifest['runtime'] == runtime
            and manifest['code_sha256'] == code, 'recovery_package_kit_pin_invalid')
    require({key: observed['backup/' + backup['filename']][key] for key in ('bytes', 'sha256')}
            == {key: backup[key] for key in ('bytes', 'sha256')}, 'recovery_backup_checksum_mismatch')
    require(small['backup/' + backup['filename'] + '.sha256'] ==
            (backup['sha256'] + '  ' + backup['filename'] + '\n').encode(), 'recovery_backup_checksum_mismatch')
    _backup_report(_json(small['backup/' + backup['filename'] + '.verification.json']), backup)
    return {'manifest_sha256': observed['manifest.json']['sha256'], 'code_sha256': code,
            'runtime': runtime, 'source_machine_sha256': plan['source_machine_sha256']}


def _report(backup, filename, metadata, verification):
    return {'schema': SCHEMA, 'filename': filename, **metadata, 'backup': backup,
            'verified': True, 'all_members_verified': True, 'kit_members': 8,
            **verification, 'production_database_modified': False, 'os_boot_tested': False}


def package_metadata(folder, backup_descriptor, *, mode=0o640, gid, uid=0):
    """Validate the published outer three files against the exact inner catalog."""
    backup = _descriptor(backup_descriptor); folder = _directory(folder, uid)
    filename = package_filename(backup)
    paths = [folder / (filename + suffix) for suffix in ('', '.sha256', '.verification.json')]
    with contextlib.ExitStack() as stack:
        directory = _DirectoryPin(folder, uid); stack.callback(directory.close)
        archive, checksum, report = [_pin(stack, path, uid, maximum, mode=mode, gid=gid)
            for path, maximum in zip(paths, (MAX_PACKAGE, 1024, MAX_REPORT))]
        metadata = archive.metadata()
        require(checksum.read() == (metadata['sha256'] + '  ' + filename + '\n').encode(),
                'recovery_package_checksum_mismatch')
        verification = _verify_archive(archive, backup)
        frozen = _report(backup, filename, metadata, verification)
        require(_json(report.read()) == frozen, 'recovery_package_report_invalid')
        for pin in (archive, checksum, report): pin.check()
        directory.check()
    return {'filename': filename, **metadata, 'files': paths, 'backup': backup, 'report': frozen}


def build_package(backup_descriptor, output_dir, *, app=Path('/var/www/fls'),
                  runtime_dir=Path('/var/lib/fls-recovery-download/recovery-runtime'),
                  machine_id=Path('/etc/machine-id'), uid=0, gid=0, guard=None):
    """Build a frozen, deterministic envelope; retain the original three files."""
    backup = _descriptor(backup_descriptor); output = _directory(output_dir, uid)
    filename = package_filename(backup)
    finals = [output / (filename + suffix) for suffix in ('', '.sha256', '.verification.json')]
    require(all(not path.exists() and not path.is_symlink() for path in finals), 'recovery_package_conflict')
    with contextlib.ExitStack() as stack:
        directory = _DirectoryPin(output, uid); stack.callback(directory.close)
        _guard(guard); directory.check()
        backup, inner = _inner(stack, backup_descriptor, uid)
        code = {name: _pin(stack, Path(app) / 'bin' / source, uid, MAX_CODE,
                           missing='recovery_code_missing') for name, source in CODE.items()}
        runtime, runtime_descriptor, runtime_description = _runtime(stack, runtime_dir, uid)
        identity = _pin(stack, machine_id, uid, 128)
        try: machine = identity.read().decode('ascii').strip()
        except UnicodeError as error: raise RecoveryPackageError('recovery_machine_invalid') from error
        require(re.fullmatch(r'[a-f0-9]{32}', machine), 'recovery_machine_invalid')
        created = dt.datetime.strptime(NAME.fullmatch(backup['filename'])[1], '%Y%m%d-%H%M%SZ').strftime('%Y-%m-%dT%H:%M:%SZ')
        source_hash = hashlib.sha256(machine.encode('ascii')).hexdigest()
        plan = {'schema': 'fls-recovery-plan-v1', 'mode': 'single-disk-rehearsal', 'created_at': created,
                'source_machine_sha256': source_hash, 'backup': backup, 'encrypted_copies': [],
                'runtime': runtime_descriptor}
        instructions = (INSTRUCTIONS + '\nSelected backup: ' + backup['filename'] + '\nSHA-256: ' + backup['sha256'] + '\n').encode()
        entries = {'README.txt': (instructions, 0o644),
                   'fls-recovery/plan.json': (_json_bytes(plan), 0o644),
                   'fls-recovery/README.txt': (instructions, 0o644),
                   'fls-recovery/runtime.tar.gz': (runtime, 0o644)}
        for name, pin in code.items(): entries['fls-recovery/' + name] = (pin, 0o755 if name == 'start.py' else 0o644)
        for pin in inner: entries['backup/' + pin.path.name] = (pin, 0o600)
        mapping = {name: _entry_metadata(value, mode) for name, (value, mode) in entries.items()}
        manifest = {'schema': SCHEMA, 'mode': 'single-disk-rehearsal', 'created_at': created,
                    'backup': backup, 'source_machine_sha256': source_hash, 'runtime': runtime_descriptor,
                    'code_sha256': {'fls-recovery/' + name: mapping['fls-recovery/' + name]['sha256'] for name in CODE},
                    'files': mapping}
        entries['manifest.json'] = (_json_bytes(manifest), 0o644)
        _guard(guard); directory.check()
        with tempfile.TemporaryDirectory(prefix='.recovery-package-', dir=output) as temporary:
            stage = Path(temporary); stage.chmod(0o700)
            directory.check()
            archive = stage / filename
            _write_archive(archive, entries, uid, gid)
            directory.check()
            with contextlib.ExitStack() as verification_stack:
                frozen = _pin(verification_stack, archive, uid, MAX_PACKAGE, mode=0o600, gid=gid)
                metadata = frozen.metadata(); verified = _verify_archive(frozen, backup)
            for pin in (*inner, *code.values(), runtime, runtime_description, identity): pin.check()
            report = _report(backup, filename, metadata, verified)
            directory.check()
            _write(stage / (filename + '.sha256'), (metadata['sha256'] + '  ' + filename + '\n').encode(), uid, gid)
            _write(stage / (filename + '.verification.json'), _json_bytes(report), uid, gid)
            _sync_directory(stage)
            package_metadata(stage, backup, mode=0o600, uid=uid, gid=gid)
            published = []
            try:
                for target in finals:
                    _guard(guard); directory.check()
                    source = stage / target.name
                    os.link(source, target.name, dst_dir_fd=directory.descriptor,
                            follow_symlinks=False); published.append((source, target))
                _guard(guard); directory.check()
                for source, _ in published: source.unlink()
                _sync_directory(output, descriptor=directory.descriptor)
                directory.check()
            except Exception:
                # If the final directory fsync failed after temporary links were
                # removed, retain the complete orphan set for diagnosis. No
                # successful descriptor/catalog admission is returned.
                for source, target in published:
                    try:
                        if source.exists() and os.path.samestat(source.stat(),
                                os.stat(target.name, dir_fd=directory.descriptor, follow_symlinks=False)):
                            os.unlink(target.name, dir_fd=directory.descriptor)
                    except FileNotFoundError:
                        pass
                _sync_directory(output, descriptor=directory.descriptor)
                raise
        _guard(guard); directory.check()
        result = package_metadata(output, backup, mode=0o600, uid=uid, gid=gid)
        directory.check()
        return result


def complete_backup(backup_descriptor, output_dir, *, app=Path('/var/www/fls'),
                    runtime_dir=Path('/var/lib/fls-recovery-download/recovery-runtime'),
                    machine_id=Path('/etc/machine-id'), uid=0, gid=0, preparer=None, guard=None):
    """Shared CLI/worker boundary: mark required, ensure runtime, build the set."""
    if guard is None:
        path = Path(app) / 'bin/fls_storage.py'
        with contextlib.ExitStack() as stack:
            source = _pin(stack, path, uid, MAX_CODE)
            module = types.ModuleType('fls_recovery_package_storage'); module.__file__ = str(path)
            exec(compile(source.read(), str(path), 'exec'), module.__dict__)
            source.check()
            require(callable(getattr(module, 'storage_state', None)), 'recovery_storage_helper_invalid')
            guard = module.storage_state
    _guard(guard)
    with contextlib.ExitStack() as stack:
        _, pins = _inner(stack, backup_descriptor, uid)
        report_pin = pins[2]; report = _json(report_pin.read())
        if report.get('recovery_package_required') is not True:
            report['recovery_package_required'] = True
            with tempfile.TemporaryDirectory(prefix='.recovery-required-', dir=report_pin.path.parent) as temporary:
                temporary = Path(temporary); temporary.chmod(0o700)
                replacement = temporary / 'report.json'
                _write(replacement, _json_bytes(report), report_pin.info.st_uid, report_pin.info.st_gid,
                       mode=stat.S_IMODE(report_pin.info.st_mode))
                _guard(guard); report_pin.check(); os.replace(replacement, report_pin.path)
                _sync_directory(report_pin.path.parent)
    if preparer is None:
        with contextlib.ExitStack() as stack:
            path = Path(app) / 'bin/ensure-recovery-runtime.py'
            source = _pin(stack, path, uid, MAX_CODE)
            module = types.ModuleType('fls_recovery_runtime_preparer'); module.__file__ = str(path)
            exec(compile(source.read(), str(path), 'exec'), module.__dict__)
            source.check()
            def preparer(**options):
                return module.ensure_runtime(**options, guard=guard)
    try:
        _guard(guard)
        preparer(app=Path(app), destination=Path(runtime_dir))
    except RecoveryPackageError:
        raise
    except Exception as error:
        code = getattr(error, 'code', '')
        raise RecoveryPackageError(code if isinstance(code, str) and re.fullmatch(r'[a-z0-9_]{1,64}', code)
                                   else 'recovery_runtime_preparation_failed') from error
    return build_package(backup_descriptor, output_dir, app=app, runtime_dir=runtime_dir,
                         machine_id=machine_id, uid=uid, gid=gid, guard=guard)
