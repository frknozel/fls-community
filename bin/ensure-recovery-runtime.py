#!/usr/bin/python3
"""Ensure a verified offline runtime using download-only, isolated APT state.

Imports and the default CLI plan have no effects. Existing caches are verified
without APT or network access. Host package metadata is never refreshed and host
packages, services and application files are never modified.
"""
import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import types

APP = Path('/var/www/fls')
DESTINATION = Path('/var/lib/fls-recovery-download/recovery-runtime')
MAX_RUNTIME = 2 * 1024 ** 3  # Also accepted by the shipped recovery bootstrap.
MAX_PACKAGES = 512
MAX_PACKAGE_BYTES = 4 * 1024 ** 3
RESERVE = 1024 ** 3
BASE_PACKAGES = {'mariadb-server', 'nginx', 'python3-pymysql',
                 'python3-cryptography', 'python3-psutil', 'rsyslog', 'acl',
                 'curl', 'ca-certificates'}
PHP_MODULES = {'cli', 'fpm', 'mysql', 'mbstring', 'curl', 'xml'}
SHA = re.compile(r'[a-f0-9]{64}\Z')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]*(?::amd64)?\Z')
DEB = re.compile(r'[A-Za-z0-9+_.:%~\-]+\.deb\Z')


class RuntimePreparationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(value, code):
    if not value:
        raise RuntimePreparationError(code)


def fingerprint(info):
    return tuple(getattr(info, key) for key in ('st_dev', 'st_ino', 'st_size',
                 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_uid', 'st_gid', 'st_nlink'))


def trusted_directory(path, owner=0):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, 'runtime_path_redirected')
    for parent in (path, *path.parents):
        info = parent.lstat()
        sticky_tmp = parent == Path('/tmp') and info.st_mode & stat.S_ISVTX
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, owner)
                and (not info.st_mode & 0o022 or sticky_tmp), 'runtime_directory_unsafe')
    return path


def trusted_read(path, maximum, *, owner=0, mode=None, gid=None):
    path = Path(path).absolute()
    trusted_directory(path.parent, owner)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == owner
                and before.st_nlink == 1 and not before.st_mode & 0o022
                and 0 < before.st_size <= maximum
                and (mode is None or stat.S_IMODE(before.st_mode) == mode)
                and (gid is None or before.st_gid == gid), 'runtime_file_unsafe')
        value = stream.read(maximum + 1)
        require(len(value) == before.st_size and fingerprint(before)
                == fingerprint(os.fstat(stream.fileno())) == fingerprint(path.lstat()),
                'runtime_file_changed')
    return value


def load_runtime(app, owner=0):
    path = Path(app) / 'bin/prepare-recovery-runtime.py'
    data = trusted_read(path, 4 * 1024 ** 2, owner=owner)
    module = types.ModuleType('fls_automatic_recovery_runtime')
    module.__file__ = str(path)
    exec(compile(data, str(path), 'exec'), module.__dict__)
    roots = getattr(module, 'REQUIRED', None)
    require(isinstance(roots, (set, frozenset)) and BASE_PACKAGES.issubset(roots)
            and all(isinstance(name, str) and PACKAGE.fullmatch(name) for name in roots)
            and callable(getattr(module, 'publish', None))
            and callable(getattr(module, 'package_inventory', None)), 'runtime_helper_contract_invalid')
    php = [re.fullmatch(r'php(\d+\.\d+)-([a-z]+)', name) for name in roots if name.startswith('php')]
    require(len(php) == len(PHP_MODULES) and all(php)
            and len({item[1] for item in php}) == 1
            and {item[2] for item in php} == PHP_MODULES, 'runtime_php_contract_invalid')
    return module, path, hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def pinned_parent(path, original):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid')
    def check():
        opened, current = os.fstat(fd), path.lstat()
        require(all(getattr(original, key) == getattr(opened, key) == getattr(current, key)
                    for key in fields), 'runtime_publication_parent_changed')
    try:
        check()
        yield fd, check
    finally:
        os.close(fd)


def _description(value):
    fields = {'schema', 'filename', 'bytes', 'sha256', 'created_at_utc',
              'package_count', 'ubuntu', 'architecture'}
    require(isinstance(value, dict) and set(value) == fields
            and value['schema'] == 'fls-recovery-runtime-v1'
            and value['filename'] == 'runtime.tar.gz'
            and type(value['bytes']) is int and 0 < value['bytes'] <= MAX_RUNTIME
            and isinstance(value['sha256'], str) and SHA.fullmatch(value['sha256'])
            and type(value['package_count']) is int and 1 <= value['package_count'] <= MAX_PACKAGES
            and value['ubuntu'] == '24.04' and value['architecture'] == 'amd64',
            'runtime_metadata_invalid')
    try:
        created = dt.datetime.fromisoformat(value['created_at_utc'].replace('Z', '+00:00'))
        require(created.tzinfo is not None and created <= dt.datetime.now(dt.timezone.utc)
                + dt.timedelta(minutes=5), 'runtime_metadata_invalid')
    except (AttributeError, ValueError, TypeError):
        raise RuntimePreparationError('runtime_metadata_invalid') from None
    return value


def verify_cache(destination, roots, *, owner=0, gid=0):
    destination = Path(destination)
    if not destination.exists() and not destination.is_symlink():
        return None
    trusted_directory(destination, owner)
    info = destination.lstat()
    require(info.st_uid == owner and info.st_gid == gid and stat.S_IMODE(info.st_mode) == 0o750,
            'runtime_cache_permissions')
    if not any(destination.iterdir()):
        return None
    metadata = _description(json.loads(trusted_read(destination / 'runtime.json', 65536,
                            owner=owner, mode=0o640, gid=gid)))
    path = destination / 'runtime.tar.gz'
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == owner and before.st_gid == gid
                and stat.S_IMODE(before.st_mode) == 0o640 and before.st_nlink == 1
                and before.st_size == metadata['bytes'], 'runtime_cache_permissions')
        digest, count = hashlib.sha256(), 0
        while block := stream.read(1024 ** 2):
            count += len(block)
            require(count <= metadata['bytes'], 'runtime_file_changed')
            digest.update(block)
        require(count == metadata['bytes'] and digest.hexdigest() == metadata['sha256'],
                'runtime_checksum_mismatch')
        stream.seek(0)
        observed, manifest, total = {}, None, 0
        with tarfile.open(fileobj=stream, mode='r|gz') as archive:
            for member in archive:
                require(member.isfile() and not member.issparse() and not member.mode & 0o6000
                        and member.name not in observed and len(observed) < MAX_PACKAGES + 3
                        and (member.name in ('runtime/manifest.json', 'runtime/guest-debs/Packages', 'runtime/tools/age')
                             or (member.name.startswith('runtime/guest-debs/')
                                 and DEB.fullmatch(member.name.removeprefix('runtime/guest-debs/'))))
                        and 0 < member.size <= MAX_PACKAGE_BYTES, 'runtime_contents_invalid')
                total += member.size
                require(total <= MAX_PACKAGE_BYTES + 64 * 1024 ** 2, 'runtime_contents_invalid')
                source = archive.extractfile(member)
                if member.name == 'runtime/manifest.json':
                    require(member.size <= 4 * 1024 ** 2, 'runtime_contents_invalid')
                    data = source.read(member.size + 1)
                    require(len(data) == member.size, 'runtime_contents_invalid')
                    manifest = json.loads(data)
                    actual = hashlib.sha256(data).hexdigest()
                else:
                    actual = hashlib.file_digest(source, 'sha256').hexdigest()
                observed[member.name] = {'bytes': member.size, 'sha256': actual}
        require(fingerprint(before) == fingerprint(os.fstat(stream.fileno()))
                == fingerprint(path.lstat()), 'runtime_file_changed')
    require(isinstance(manifest, dict) and manifest.get('schema') == 'fls-recovery-runtime-contents-v1'
            and manifest.get('ubuntu') == '24.04' and manifest.get('architecture') == 'amd64'
            and isinstance(manifest.get('packages'), list)
            and len(manifest['packages']) == metadata['package_count'], 'runtime_contents_invalid')
    expected, names = {'runtime/manifest.json'}, set()
    for row in manifest['packages']:
        require(isinstance(row, dict) and isinstance(row.get('filename'), str)
                and DEB.fullmatch(row['filename']) and isinstance(row.get('package'), str)
                and PACKAGE.fullmatch(row['package']) and row['package'] not in names
                and row.get('architecture') in ('amd64', 'all')
                and type(row.get('bytes')) is int and row['bytes'] > 0
                and isinstance(row.get('sha256'), str) and SHA.fullmatch(row['sha256']),
                'runtime_contents_invalid')
        name = 'runtime/guest-debs/' + row['filename']
        require(name not in expected and observed.get(name) == {'bytes': row['bytes'], 'sha256': row['sha256']},
                'runtime_contents_invalid')
        expected.add(name); names.add(row['package'])
    expected.update(('runtime/guest-debs/Packages', 'runtime/tools/age'))
    require(set(observed) == expected and set(roots).issubset(names)
            and observed['runtime/tools/age'] == manifest.get('age')
            and observed['runtime/guest-debs/Packages']['sha256'] == manifest.get('packages_index_sha256'),
            'runtime_required_packages_missing')
    # A cache for another PHP edition must never satisfy this installed helper.
    require({name for name in names if re.fullmatch(r'php\d+\.\d+-(?:cli|fpm|mysql|mbstring|curl|xml)', name)}
            == {name for name in roots if name.startswith('php')}, 'runtime_php_contract_invalid')
    return metadata


def write_private(path, data):
    with Path(path).open('xb') as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(data)


def apt_config(base, offline=False):
    folder = base / ('offline-apt' if offline else 'download-apt')
    folder.mkdir(mode=0o700)
    for name in ('lists/partial', 'archives/partial', 'log'):
        (folder / name).mkdir(mode=0o700, parents=True)
    settings = {'Dir::Etc::main': '-', 'Dir::Etc::parts': '-',
                'Dir::Cache::pkgcache': str(folder / 'pkgcache.bin'),
                'Dir::Cache::srcpkgcache': str(folder / 'srcpkgcache.bin'),
                'Dir::Cache::archives': str(folder / 'archives'), 'Dir::Log': str(folder / 'log'),
                'APT::Sandbox::User': 'root', 'APT::Architecture': 'amd64',
                'Acquire::Languages': 'none', 'Acquire::Retries': '0',
                'Acquire::http::Timeout': '30', 'Acquire::https::Timeout': '30',
                'APT::Get::AllowUnauthenticated': 'false', 'Acquire::AllowInsecureRepositories': 'false',
                'Acquire::AllowDowngradeToInsecureRepositories': 'false'}
    if offline:
        write_private(folder / 'status', b'')
        write_private(folder / 'offline.list', ('deb [trusted=yes] file:' + str(base / 'guest-debs') + ' ./\n').encode())
        settings.update({'Dir::Etc::sourcelist': str(folder / 'offline.list'), 'Dir::Etc::sourceparts': '-',
                         'Dir::State::status': str(folder / 'status'), 'Dir::State::lists': str(folder / 'lists'),
                         'Dir::State::extended_states': str(folder / 'extended_states')})
    config = folder / 'apt.conf'
    write_private(config, ''.join(key + ' ' + json.dumps(value) + ';\n' for key, value in settings.items()).encode())
    return {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
            'DEBIAN_FRONTEND': 'noninteractive', 'APT_CONFIG': str(config)}


def prepare(runtime, stage, runner, disk_usage, *, owner=0):
    deadline = time.monotonic() + 900
    environment = apt_config(stage)
    log_path = stage / 'private.log'
    with log_path.open('xb') as log:
        os.fchmod(log.fileno(), 0o600)
        def run(command, code, *, env=environment, capture=False, timeout=120, cwd=None):
            remaining = int(deadline - time.monotonic())
            require(remaining > 0, 'runtime_preparation_timeout')
            if capture:
                output = tempfile.TemporaryFile(dir=stage)
            else:
                output = log
            try:
                result = runner(command, env=env, stdout=output, stderr=log,
                                stdin=subprocess.DEVNULL, cwd=cwd,
                                timeout=min(timeout, remaining), check=False)
                require(result.returncode == 0, code)
                if capture:
                    output.seek(0); value = output.read(16 * 1024 ** 2 + 1)
                    require(len(value) <= 16 * 1024 ** 2, 'runtime_metadata_too_large')
                    return value.decode('utf-8')
            finally:
                if capture: output.close()
        roots = sorted(runtime.REQUIRED | {'age'})
        dependency_text = run(['/usr/bin/apt-cache', 'depends', '--recurse', '--important', '--no-recommends',
                               '--no-suggests', '--no-conflicts', '--no-breaks', '--no-replaces', '--no-enhances', *roots],
                              'runtime_dependency_resolution_failed', capture=True)
        packages = sorted({line for line in dependency_text.splitlines()
                           if line and not line[0].isspace() and not line.startswith('<')})
        require(1 <= len(packages) <= MAX_PACKAGES and all(PACKAGE.fullmatch(name) for name in packages)
                and set(roots).issubset(packages), 'runtime_dependency_resolution_failed')
        controls = run(['/usr/bin/apt-cache', '--no-all-versions', 'show', *packages],
                       'runtime_package_metadata_failed', capture=True)
        selected = {}
        for paragraph in controls.strip().split('\n\n'):
            fields = dict(line.split(': ', 1) for line in paragraph.splitlines()
                          if line and not line[0].isspace() and ': ' in line)
            name = fields.get('Package', '')
            require(PACKAGE.fullmatch(name) and name not in selected
                    and fields.get('Architecture') in ('amd64', 'all')
                    and re.fullmatch(r'[A-Za-z0-9.+:~_\-]+', fields.get('Version', ''))
                    and re.fullmatch(r'[1-9][0-9]{0,10}', fields.get('Size', ''))
                    and SHA.fullmatch(fields.get('SHA256', '')), 'runtime_package_metadata_failed')
            selected[name] = fields
        require(set(selected) == {name.removesuffix(':amd64') for name in packages}, 'runtime_package_metadata_failed')
        total = sum(int(row['Size']) for row in selected.values())
        require(total <= MAX_PACKAGE_BYTES and disk_usage(stage).free > total * 3 + RESERVE,
                'runtime_space_insufficient')
        folder = stage / 'guest-debs'; folder.mkdir(mode=0o700)
        run(['/usr/bin/apt-get', 'download', *[name + '=' + row['Version'] for name, row in sorted(selected.items())]],
            'runtime_download_failed', cwd=folder, timeout=600)
        def metadata_read(command, **options):
            require(len(command) == 3 and command[:2] == ['dpkg-deb', '--field']
                    and Path(command[2]).parent == folder and DEB.fullmatch(Path(command[2]).name),
                    'runtime_metadata_command_invalid')
            return run(['/usr/bin/dpkg-deb', '--field', command[2]], 'runtime_package_metadata_failed', capture=True, timeout=30)
        runtime.subprocess = types.SimpleNamespace(check_output=metadata_read)
        rows, index = runtime.package_inventory(folder)
        require(len(rows) == len(selected), 'runtime_download_mismatch')
        for row in rows:
            expected = selected.get(row['package'], {})
            require(row['version'] == expected.get('Version') and row['bytes'] == int(expected.get('Size', '0'))
                    and row['sha256'] == expected.get('SHA256'), 'runtime_download_mismatch')
        write_private(folder / 'Packages', index)
        ages = [row for row in rows if row['package'] == 'age']
        require(len(ages) == 1, 'runtime_age_missing')
        extracted = stage / 'age-extracted'; extracted.mkdir(mode=0o700)
        run(['/usr/bin/dpkg-deb', '--extract', str(folder / ages[0]['filename']), str(extracted)],
            'runtime_age_extraction_failed')
        age = extracted / 'usr/bin/age'
        trusted_read(age, 32 * 1024 ** 2, owner=owner)
        offline = apt_config(stage, offline=True)
        run(['/usr/bin/apt-get', 'update'], 'runtime_offline_dependencies_incomplete', env=offline)
        run(['/usr/bin/apt-get', '--simulate', '--no-remove', '--no-install-recommends', 'install', *roots],
            'runtime_offline_dependencies_incomplete', env=offline)
        require(disk_usage(stage).free > total + RESERVE, 'runtime_space_insufficient')
        # publish/build uses these already verified controls. Do not retain the
        # command adapter after its private log has closed or reopen host APT.
        def verified_inventory(candidate):
            require(Path(candidate) == folder, 'runtime_package_directory_changed')
            return rows, index
        runtime.package_inventory = verified_inventory
        return folder, age


def ensure_runtime(app=APP, destination=DESTINATION, *, owner=0, gid=None,
                   runner=subprocess.run, temporary=tempfile.TemporaryDirectory,
                   disk_usage=shutil.disk_usage, os_release=Path('/usr/lib/os-release'), guard=None):
    """Return verified runtime metadata, creating only an absent/empty cache.

    Injection parameters are explicit fixture hooks, never environment bypasses.
    Invalid or partially published existing caches fail closed and are preserved.
    """
    try:
        require(os.geteuid() == owner, 'runtime_root_required')
        if gid is None:
            import grp
            gid = grp.getgrnam('fls-web').gr_gid
        destination = Path(destination).absolute()
        parent = trusted_directory(destination.parent, owner)
        parent_info = parent.lstat()
        runtime, helper_path, helper_sha = load_runtime(app, owner)
        if guard is not None: guard()
        fd = os.open(parent / '.automatic-runtime.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'rb') as lock, pinned_parent(parent, parent_info) as (parent_fd, parent_check):
            def publication_check():
                if guard is not None: guard()
                parent_check()
            info = os.fstat(lock.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600, 'runtime_lock_unsafe')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimePreparationError('runtime_preparation_busy') from None
            cached = verify_cache(destination, runtime.REQUIRED, owner=owner, gid=gid)
            if cached is not None:
                return cached
            release = dict(line.split('=', 1) for line in trusted_read(os_release, 65536, owner=owner).decode().splitlines() if '=' in line)
            require(release.get('ID', '').strip('"') == 'ubuntu' and release.get('VERSION_ID', '').strip('"') == '24.04'
                    and os.uname().machine == 'x86_64', 'runtime_ubuntu_24_04_amd64_required')
            require(disk_usage('/tmp').free > RESERVE * 2, 'runtime_space_insufficient')
            with temporary(prefix='fls-automatic-runtime-', dir='/tmp') as temporary_path:
                stage = Path(temporary_path); stage.chmod(0o700)
                trusted_directory(stage, owner)
                packages, age = prepare(runtime, stage, runner, disk_usage, owner=owner)
                require(hashlib.sha256(trusted_read(helper_path, 4 * 1024 ** 2, owner=owner)).hexdigest()
                        == helper_sha, 'runtime_helper_changed')
                require(disk_usage(parent).free > sum(path.stat().st_size for path in packages.glob('*.deb'))
                        + RESERVE, 'runtime_space_insufficient')
                # Build using the installed helper in a new directory, then
                # verify it before touching the public destination.
                publication_check()
                with temporary(prefix='.automatic-runtime-', dir=parent) as publication:
                    candidate = Path(publication) / 'runtime'
                    publication_check()
                    runtime.publish(packages, age, candidate)
                    result = verify_cache(candidate, runtime.REQUIRED, owner=owner, gid=gid)
                    require(result is not None, 'runtime_publication_invalid')
                    publication_check()
                    if destination.exists():
                        require(verify_cache(destination, runtime.REQUIRED, owner=owner, gid=gid) is None,
                                'runtime_publication_conflict')
                        os.rmdir(destination.name, dir_fd=parent_fd)  # Still-empty verified cache only.
                    source_fd = os.open(publication, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        publication_check()
                        os.rename(candidate.name, destination.name, src_dir_fd=source_fd, dst_dir_fd=parent_fd)
                        os.fsync(parent_fd)
                    finally:
                        os.close(source_fd)
                    publication_check()
                    return verify_cache(destination, runtime.REQUIRED, owner=owner, gid=gid)
    except RuntimePreparationError:
        raise
    except subprocess.TimeoutExpired:
        raise RuntimePreparationError('runtime_preparation_timeout') from None
    except (PermissionError, FileNotFoundError, NotADirectoryError, KeyError):
        raise RuntimePreparationError('runtime_prerequisite_unavailable') from None
    except Exception:
        raise RuntimePreparationError('runtime_preparation_failed') from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ensure', action='store_true')
    options = parser.parse_args(argv)
    if not options.ensure:
        print(json.dumps({'mode': 'read-only-plan', 'destination': str(DESTINATION),
                          'host_packages_installed': False, 'source_metadata_refreshed': False}))
        return 0
    try:
        print(json.dumps({'ok': True, 'runtime': ensure_runtime(), 'host_packages_installed': False}))
        return 0
    except RuntimePreparationError as error:
        print(json.dumps({'ok': False, 'error_code': error.code}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
