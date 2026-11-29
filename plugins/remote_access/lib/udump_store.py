##########################################################################
# Required Notice: Copyright ETOILE401 SAS (http://www.lab401.com)
#
# Copyright (c) 2026: ETOILE401 SAS & https://github.com/quantum-x/
# Copyright (c) 2026: jareckib
#
# This software is licensed under the PolyForm Noncommercial License 1.0.0.
# You may not use this software for commercial purposes.
#
# A copy of the license is available at:
# https://polyformproject.org/licenses/noncommercial/1.0.0
#
# This entire header "Required Notice" must remain in place.
##########################################################################
# Module: Implements safe filesystem operations, verified transfers and editor backup recovery.

"""UDUMP file operations, anchored to an open directory descriptor.
No shell commands, no network listener. Linux/Python 3.8.
"""
import os
import stat
import secrets
import hashlib
import ast
import errno
import json
import re
import fcntl
from contextlib import contextmanager, nullcontext

DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

class IntegrityError(ValueError):
    pass

class Store:
    def __init__(self, root='/mnt/upan', require_mount=False, overlay_mount_id=None):
        self.root = root
        self.require_mount = require_mount
        self.overlay_mount_id = overlay_mount_id
        if require_mount and not os.path.ismount(root):
            raise PermissionError('UDUMP not mounted')
        fd = os.open(root, DIR)
        try:
            st = os.fstat(fd)
            self.identity = (st.st_dev, st.st_ino)
            if overlay_mount_id is not None and self._mount_id(fd) != overlay_mount_id:
                raise PermissionError('Foreign filesystem')
        finally:
            os.close(fd)

    @staticmethod
    def _mount_id(fd):
        # Linux 4.14 exposes the mount ID of an open descriptor in fdinfo.
        with open('/proc/self/fdinfo/%d' % fd) as info:
            for line in info:
                if line.startswith('mnt_id:'):
                    return int(line.split(':', 1)[1].strip())
        raise PermissionError('Foreign filesystem')

    def _same_mount(self, parent, st, name=None, child=None):
        if self.overlay_mount_id is None:
            return st.st_dev == os.fstat(parent).st_dev
        # OverlayFS can report the underlying st_dev for regular files.
        # Verify the actual VFS mount, not the underlying inode's device.
        owned = child is None
        if owned:
            if name is None:
                return False
            child = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=parent)
        try:
            observed = os.fstat(child)
            return (self._mount_id(parent) == self.overlay_mount_id and
                    self._mount_id(child) == self.overlay_mount_id and
                    (observed.st_dev, observed.st_ino) == (st.st_dev, st.st_ino))
        finally:
            if owned:
                os.close(child)

    @staticmethod
    def parts(path):
        if not isinstance(path, str) or '\x00' in path or '\\' in path:
            raise ValueError('Invalid path')
        if path == '':
            return []
        parts = path.split('/')
        if any(p in ('', '.', '..') or Store.TXN.fullmatch(p) for p in parts):
            raise ValueError('Invalid path')
        return parts

    @contextmanager
    def directory(self, parts):
        if self.require_mount and not os.path.ismount(self.root):
            raise PermissionError('UDUMP not mounted')
        fd = os.open(self.root, DIR)
        try:
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) != self.identity or (self.overlay_mount_id is not None and self._mount_id(fd) != self.overlay_mount_id):
                raise PermissionError('UDUMP changed')
            for part in parts:
                child = os.open(part, DIR, dir_fd=fd)
                try:
                    if not self._same_mount(fd, os.fstat(child), child=child):
                        raise PermissionError('Foreign filesystem')
                except BaseException:
                    os.close(child)
                    raise
                os.close(fd)
                fd = child
            yield fd
        finally:
            os.close(fd)

    # Reserved namespace. Never sweep legacy .upload-* / .bak files by suffix.
    TXN = re.compile(r'\.icopy-ra-txn-[0-9a-f]{32}\Z', re.IGNORECASE)

    def _signature(self, fd, name):
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not self._same_mount(fd, st, name=name):
            raise PermissionError('Invalid transaction target')
        return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode]

    def _digest(self, fd, name):
        with os.fdopen(os.open(name, FILE, dir_fd=fd), 'rb') as source:
            st = os.fstat(source.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not self._same_mount(fd, st, child=source.fileno()):
                raise PermissionError('Invalid transaction file')
            data = source.read(262145)
            if len(data) > 262144:
                raise ValueError('Invalid transaction size')
            return hashlib.sha256(data).hexdigest()

    @contextmanager
    def _locked(self, fd):
        # Nonblocking: a USB upload worker must not deadlock the RPC thread.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            if not self._recover(fd):
                raise OSError("Pending file recovery")
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)

    def _recover(self, fd):
        clean = True
        for name in os.listdir(fd):
            if not self.TXN.fullmatch(name):
                continue
            try:
                if not self._recover_one(fd, name):
                    clean = False
            except (OSError, ValueError, TypeError, KeyError):
                # Unknown or conflicting state: preserve evidence, never guess.
                clean = False
        return clean

    def _recover_one(self, fd, name):
        txn = os.open(name, DIR, dir_fd=fd)
        try:
            if not self._same_mount(fd, os.fstat(txn), child=txn):
                return
            entries = set(os.listdir(txn))
            if not entries <= {'new', 'old', 'journal', 'owner'}:
                return False
            for item in entries:
                self._signature(txn, item)
            if entries:
                if 'owner' not in entries:
                    return False
                with os.fdopen(os.open('owner', FILE, dir_fd=txn), 'rb') as owner:
                    if owner.read(128) != ('iCopy Remote Access v1:' + name).encode('ascii'):
                        return False
            if 'journal' in entries and 'new' not in entries and 'old' in entries:
                with os.fdopen(os.open('journal', FILE, dir_fd=txn), 'rb') as stream:
                    raw = stream.read(8193)
                if len(raw) > 8192:
                    return
                record = json.loads(raw.decode('utf-8'))
                target = record['name']
                if len(self.parts(target)) != 1 or self.TXN.fullmatch(target):
                    return
                backup = target + '.bak'
                if (self._digest(fd, target) != record['new'] or
                        self._digest(txn, 'old') != record['old'] or
                        self._signature(fd, backup) != record['backup']):
                    return
                os.replace('old', backup, src_dir_fd=txn, dst_dir_fd=fd)
                self._sync_directory(fd)
                entries.remove('old')
            elif 'journal' in entries and 'new' not in entries and 'old' not in entries:
                # Backup already published; only journal remains.
                pass
            # Abort: remove journal before staged new, so an interrupted cleanup
            # cannot masquerade as a completed edit. Keep owner until last.
            for item in ('journal', 'old', 'new', 'owner'):
                if item in entries:
                    os.unlink(item, dir_fd=txn)
                    self._sync_directory(txn)
        finally:
            os.close(txn)
        os.rmdir(name, dir_fd=fd)
        self._sync_directory(fd)
        return True

    @contextmanager
    def _transaction(self, fd):
        name = '.icopy-ra-txn-' + secrets.token_hex(16)
        os.mkdir(name, 0o700, dir_fd=fd)
        txn = os.open(name, DIR, dir_fd=fd)
        try:
            self._sync_directory(fd)
            with os.fdopen(os.open('owner', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   0o600, dir_fd=txn), 'wb') as owner:
                owner.write(('iCopy Remote Access v1:' + name).encode('ascii'))
                owner.flush()
                os.fsync(owner.fileno())
            self._sync_directory(txn)
            yield txn
        finally:
            os.close(txn)
            # If publishing the backup failed after commit, recovery retains
            # the staged old original until it can safely finish.
            self._recover_one(fd, name)

    @contextmanager
    def parent(self, path):
        parts = self.parts(path)
        if not parts:
            raise ValueError('Root operation denied')
        with self.directory(parts[:-1]) as fd:
            yield fd, parts[-1]

    def list(self, path=''):
        with self.directory(self.parts(path)) as fd:
            try:
                with self._locked(fd):
                    pass
            except OSError:
                pass
            result = []
            for name in sorted(os.listdir(fd)):
                if self.TXN.fullmatch(name):
                    # Transaction internals cannot be accessed through File Manager.
                    continue
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                kind = 'directory' if stat.S_ISDIR(st.st_mode) else 'file' if stat.S_ISREG(st.st_mode) else 'symlink' if stat.S_ISLNK(st.st_mode) else 'blocked'
                try:
                    same_mount = self._same_mount(fd, st, name=name)
                except OSError:
                    same_mount = False
                if not same_mount or (kind == 'file' and st.st_nlink != 1):
                    kind = 'blocked'
                result.append(dict(name=name, kind=kind, size=st.st_size,
                                   mode=format(st.st_mode & 0o777, "03o")))
            return result

    @contextmanager
    def download(self, path):
        with self.parent(path) as (fd, name):
            f = os.open(name, FILE, dir_fd=fd)
            try:
                st = os.fstat(f)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not self._same_mount(fd, st, child=f):
                    raise PermissionError('Not a regular local file')
                with os.fdopen(f, 'rb', closefd=False) as stream:
                    yield stream, st.st_size
            finally:
                os.close(f)

    def mkdir(self, path):
        with self.parent(path) as (fd, name), self._locked(fd):
            os.mkdir(name, dir_fd=fd)

    def delete(self, path, progress=None, check=None):
        with self.parent(path) as (fd, name), self._locked(fd):
            if progress is None and check is None:
                self._delete_tree(fd, name, 0)
                return
            # Counting is for UI only. Failure to list (e.g. an empty mode-000
            # directory) must not prevent the original rmdir/unlink operation.
            total = -1
            if progress is not None:
                try:
                    total = self._delete_count(fd, name, 0, check)
                except OSError:
                    total = -1
            done = 0
            if progress is not None:
                progress(done, total)
            def removed():
                nonlocal done
                done += 1
                if progress is not None:
                    progress(done, total)
            self._delete_tree(fd, name, 0, removed, check)
            if progress is not None:
                progress(done, done)

    def _delete_count(self, fd, name, depth, check=None):
        if check is not None:
            check()
        if depth > 128 or self.TXN.fullmatch(name):
            raise PermissionError('Protected entry or depth limit')
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not self._same_mount(fd, st, name=name):
            raise PermissionError('Foreign filesystem')
        if not stat.S_ISDIR(st.st_mode):
            return 1
        child = os.open(name, DIR, dir_fd=fd)
        try:
            observed = os.fstat(child)
            if (observed.st_dev, observed.st_ino) != (st.st_dev, st.st_ino) or not self._same_mount(fd, observed, child=child):
                raise PermissionError('Directory changed')
            return 1 + sum(self._delete_count(child, entry, depth + 1, check) for entry in os.listdir(child))
        finally:
            os.close(child)

    def _delete_tree(self, fd, name, depth, removed=None, check=None):
        if check is not None:
            check()
        if depth > 128 or self.TXN.fullmatch(name):
            raise PermissionError('Protected entry or depth limit')
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not self._same_mount(fd, st, name=name):
            raise PermissionError('Foreign filesystem')
        if stat.S_ISDIR(st.st_mode):
            # Empty directories need only write/search access to their parent.
            # Let Linux decide whether recursion is necessary.
            try:
                os.rmdir(name, dir_fd=fd)
                if removed is not None:
                    removed()
                return
            except OSError as exc:
                if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    raise
            child = os.open(name, DIR, dir_fd=fd)
            try:
                observed = os.fstat(child)
                if (observed.st_dev, observed.st_ino) != (st.st_dev, st.st_ino) or not self._same_mount(fd, observed, child=child):
                    raise PermissionError('Directory changed')
                for entry in os.listdir(child):
                    self._delete_tree(child, entry, depth + 1, removed, check)
                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != (st.st_dev, st.st_ino):
                    raise PermissionError('Directory changed')
                if check is not None:
                    check()
                os.rmdir(name, dir_fd=fd)
                if removed is not None:
                    removed()
            finally:
                os.close(child)
        elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            os.unlink(name, dir_fd=fd)
            if removed is not None:
                removed()
        else:
            raise PermissionError('Special file')

    def delete_verified(self, path, identity):
        # Compare the still-current source with the file descriptor used for
        # the last complete download. This is not a filesystem CAS primitive.
        with self.parent(path) as (fd, name), self._locked(fd):
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            current = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not self._same_mount(fd, st, name=name) or current != identity:
                raise FileExistsError('Source changed')
            os.unlink(name, dir_fd=fd)
            self._sync_directory(fd)

    def upload(self, path, stream, size, overwrite=False, authorize=None, commit_guard=None, expected_sha256=None, backup=False, expected_target=None):
        if type(backup) is not bool or (backup and not overwrite):
            raise ValueError("Invalid backup option")
        if expected_target is not None and (not overwrite or not isinstance(expected_target, str) or not re.fullmatch('[0-9a-f]{64}', expected_target)):
            raise ValueError('Invalid target digest')
        if type(size) is not int or size < 0:
            raise ValueError('Invalid size')
        with self.parent(path) as (fd, name), self._locked(fd), self._transaction(fd) as txn:
            space = os.fstatvfs(fd)
            if size > space.f_bavail * space.f_frsize:
                raise OSError('Insufficient space')
            previous = None
            if overwrite and (authorize is not None or backup or expected_target is not None):
                try:
                    previous = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if not stat.S_ISREG(previous.st_mode) or previous.st_nlink != 1 or not self._same_mount(fd, previous, name=name):
                        raise PermissionError('Invalid overwrite target')
                except FileNotFoundError:
                    pass
            if expected_target is not None and previous is None:
                raise FileExistsError('Overwrite target changed')
            temp = 'new'
            out = os.open(temp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=txn)
            try:
                with os.fdopen(out, 'w+b') as target:
                    remaining = size
                    while remaining:
                        chunk = stream.read(min(remaining, 65536))
                        if not chunk or len(chunk) > remaining:
                            raise IOError('Incomplete upload')
                        target.write(chunk)
                        remaining -= len(chunk)
                    target.flush()
                    if previous is not None:
                        actual = os.fstat(target.fileno())
                        if (actual.st_uid, actual.st_gid) != (previous.st_uid, previous.st_gid):
                            os.fchown(target.fileno(), previous.st_uid, previous.st_gid)
                        os.fchmod(target.fileno(), previous.st_mode & 0o777)
                    os.fsync(target.fileno())
                    if expected_sha256 is not None:
                        target.seek(0)
                        digest = hashlib.sha256()
                        count = 0
                        for chunk in iter(lambda: target.read(65536), b''):
                            digest.update(chunk)
                            count += len(chunk)
                        if count != size or digest.hexdigest() != expected_sha256:
                            raise IntegrityError('SHA-256 mismatch')
                if expected_target is not None and self._stream_digest(fd, name, authorize) != expected_target:
                    raise FileExistsError('Overwrite target changed')
                backup_name = name + '.bak'
                backup_signature = None
                if backup and previous is not None:
                    backup_signature = self._signature(fd, backup_name)
                    # Stream the original, including binary files larger than the editor limit.
                    with os.fdopen(os.open(name, FILE, dir_fd=fd), 'rb') as source:
                        st = os.fstat(source.fileno())
                        if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) != (previous.st_dev, previous.st_ino, previous.st_size, previous.st_mtime_ns, previous.st_ctime_ns):
                            raise PermissionError('Overwrite target changed')
                        with os.fdopen(os.open('old', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=txn), 'w+b') as saved:
                            digest = hashlib.sha256()
                            count = 0
                            for chunk in iter(lambda: source.read(65536), b''):
                                if authorize is not None and not authorize():
                                    raise PermissionError('Session expired')
                                saved.write(chunk)
                                digest.update(chunk)
                                count += len(chunk)
                            saved.flush()
                            actual = os.fstat(saved.fileno())
                            if (actual.st_uid, actual.st_gid) != (st.st_uid, st.st_gid):
                                os.fchown(saved.fileno(), st.st_uid, st.st_gid)
                            os.fchmod(saved.fileno(), st.st_mode & 0o777)
                            os.fsync(saved.fileno())
                            saved.seek(0)
                            check = hashlib.sha256()
                            for chunk in iter(lambda: saved.read(65536), b''):
                                check.update(chunk)
                            if count != st.st_size or check.digest() != digest.digest():
                                raise IntegrityError('Backup SHA-256 mismatch')
                self._sync_directory(txn)
                with (commit_guard() if commit_guard is not None else nullcontext()):
                    if authorize is not None and not authorize():
                        raise PermissionError('Session expired')
                    if not overwrite:
                        # FAT32 lacks hard links. Atomic no-replace via renameat2.
                        self._rename_noreplace(txn, temp, fd, name)
                    else:
                        if authorize is not None or backup or expected_target is not None:
                            try:
                                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                            except FileNotFoundError:
                                current = None
                            if previous is None:
                                # Do not overwrite a newly-created file that was not approved.
                                self._rename_noreplace(txn, temp, fd, name)
                                self._sync_directory(fd)
                                return
                            if current is None or not self._same_mount(fd, current, name=name) or (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns,current.st_ctime_ns) != (previous.st_dev,previous.st_ino,previous.st_size,previous.st_mtime_ns,previous.st_ctime_ns):
                                raise PermissionError('Overwrite target changed')
                        if backup and previous is not None:
                            if self._signature(fd, backup_name) != backup_signature:
                                raise FileExistsError('Backup changed')
                            # Publish the verified backup before replacing the original.
                            os.replace('old', backup_name, src_dir_fd=txn, dst_dir_fd=fd)
                            self._sync_directory(fd)
                        os.replace(temp, name, src_dir_fd=txn, dst_dir_fd=fd)
                    self._sync_directory(fd)
            finally:
                try:
                    os.unlink(temp, dir_fd=txn)
                except FileNotFoundError:
                    pass

    @staticmethod
    def _sync_directory(fd):
        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise

    def edit(self, path, data, expected, authorize, validate_only=False, backup=True):
        if type(backup) is not bool:
            raise ValueError("Invalid backup option")
        # UTF-8 text only; check on the device, without executing the code.
        if len(data) > 262144 or b'\x00' in data:
            raise ValueError('Not a supported text file')
        data.decode('utf-8')
        if path.lower().endswith('.py'):
            try:
                ast.parse(data, filename=path, feature_version=(3, 8))
                compile(data, path, 'exec')
            except SyntaxError as exc:
                return {'syntax_line': exc.lineno or 1, 'syntax_error': True}
        if validate_only:
            return {}
        with self.parent(path) as (fd, name), self._locked(fd), self._transaction(fd) as txn:
            def read_original():
                with os.fdopen(os.open(name, FILE, dir_fd=fd), 'rb') as source:
                    st = os.fstat(source.fileno())
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not self._same_mount(fd, st, child=source.fileno()):
                        raise PermissionError('Invalid edit target')
                    old = source.read(262145)
                    if len(old) > 262144 or hashlib.sha256(old).hexdigest() != expected:
                        raise FileExistsError('Original changed')
                    return st, old
            previous, old = read_original()
            # Keep one backup with the original filename plus .bak.
            keep_backup = backup
            backup = name + '.bak'
            backup_temp = 'old'
            temp = 'new'
            def write_file(filename, content):
                with os.fdopen(os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=txn), 'wb') as out:
                    out.write(content); out.flush()
                    actual = os.fstat(out.fileno())
                    if (actual.st_uid, actual.st_gid) != (previous.st_uid, previous.st_gid):
                        os.fchown(out.fileno(), previous.st_uid, previous.st_gid)
                    os.fchmod(out.fileno(), previous.st_mode & 0o777)
                    os.fsync(out.fileno())
            authorize()
            write_file(temp, data)
            if self._digest(txn, temp) != hashlib.sha256(data).hexdigest():
                raise IntegrityError('SHA-256 mismatch')
            if not keep_backup:
                self._sync_directory(txn)
                authorize()
                current, _ = read_original()
                if (current.st_dev, current.st_ino, current.st_mtime_ns, current.st_mode) != (previous.st_dev, previous.st_ino, previous.st_mtime_ns, previous.st_mode):
                    raise FileExistsError('Original changed')
                os.replace(temp, name, src_dir_fd=txn, dst_dir_fd=fd)
                self._sync_directory(fd)
                return {'backup': ''}
            write_file(backup_temp, old)
            if self._digest(txn, backup_temp) != expected:
                raise IntegrityError('Backup SHA-256 mismatch')
            previous_backup = self._signature(fd, backup)
            record = dict(name=name, old=hashlib.sha256(old).hexdigest(),
                          new=hashlib.sha256(data).hexdigest(), backup=previous_backup)
            with os.fdopen(os.open('journal', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   0o600, dir_fd=txn), 'wb') as journal:
                journal.write(json.dumps(record).encode('utf-8'))
                journal.flush()
                os.fsync(journal.fileno())
            self._sync_directory(txn)
            authorize()
            current, _ = read_original()
            if (current.st_dev, current.st_ino, current.st_mtime_ns, current.st_mode) != (previous.st_dev, previous.st_ino, previous.st_mtime_ns, previous.st_mode):
                raise FileExistsError('Original changed')
            if self._signature(fd, backup) != previous_backup:
                raise FileExistsError('Backup changed')
            # Commit original first. Until this succeeds, the previous .bak
            # is untouched. The old original is durable in the transaction.
            os.replace(temp, name, src_dir_fd=txn, dst_dir_fd=fd)
            self._sync_directory(fd)
            self._sync_directory(txn)
            if self._signature(fd, backup) != previous_backup:
                raise FileExistsError('Backup changed')
            os.replace(backup_temp, backup, src_dir_fd=txn, dst_dir_fd=fd)
            self._sync_directory(fd)
            self._sync_directory(txn)
            return {'backup': backup}

    @staticmethod
    def _rename_noreplace(srcfd, src, dstfd, dst):
        """Atomic no-clobber rename, including old ARM libc without renameat2."""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        fn = getattr(libc, 'renameat2', None)
        args = (ctypes.c_int(srcfd), ctypes.c_char_p(os.fsencode(src)),
                ctypes.c_int(dstfd), ctypes.c_char_p(os.fsencode(dst)), ctypes.c_uint(1))
        if fn is not None:
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            if fn(*args) == 0:
                return
            err = ctypes.get_errno()
            if err != errno.ENOSYS:
                raise OSError(err, os.strerror(err), dst)
        # Linux ARM EABI (iCopy NanoPi, kernel 4.14) implements the syscall
        # even when the installed libc predates its public wrapper.
        machine = os.uname().machine.lower()
        number = (382 if machine.startswith('armv') or machine == 'arm' else
                  {'aarch64': 276, 'arm64': 276, 'x86_64': 316, 'i686': 353,
                   'i386': 353, 'riscv64': 276}.get(machine))
        syscall = getattr(libc, 'syscall', None)
        if number is None or syscall is None:
            raise NotImplementedError('Atomic no-replace unavailable')
        syscall.restype = ctypes.c_long
        if syscall(ctypes.c_long(number), *args) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), dst)

    def _stream_digest(self, fd, name, authorize=None, output=None):
        digest = hashlib.sha256()
        with os.fdopen(os.open(name, FILE, dir_fd=fd), 'rb') as inp:
            st = os.fstat(inp.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not self._same_mount(fd, st, child=inp.fileno()):
                raise PermissionError('Invalid transaction file')
            for chunk in iter(lambda: inp.read(65536), b''):
                if authorize is not None and not authorize():
                    raise PermissionError('Session expired')
                digest.update(chunk)
                if output is not None: output.write(chunk)
        return digest.hexdigest()

    def rename(self, source, destination, overwrite=False, backup=False, authorize=None, expected_target=None):
        if type(overwrite) is not bool or type(backup) is not bool or (backup and not overwrite):
            raise ValueError('Invalid backup option')
        if overwrite:
            if expected_target is not None and (not isinstance(expected_target, str) or not re.fullmatch('[0-9a-f]{64}', expected_target)):
                raise ValueError('Invalid target digest')
            return self._rename_overwrite(source, destination, backup, authorize, expected_target)
        if expected_target is not None:
            raise ValueError('Invalid target digest')
        with self.parent(source) as (a, old), self.parent(destination) as (b, new):
            st = os.stat(old, dir_fd=a, follow_symlinks=False)
            if not self._same_mount(a, st, name=old) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise PermissionError('Invalid source')
            same = (os.fstat(a).st_dev, os.fstat(a).st_ino) == (os.fstat(b).st_dev, os.fstat(b).st_ino)
            with self._locked(a), (nullcontext() if same else self._locked(b)):
                # Recheck the selected source after acquiring the lock.
                current = os.stat(old, dir_fd=a, follow_symlinks=False)
                if (current.st_dev, current.st_ino, current.st_mode) != (st.st_dev, st.st_ino, st.st_mode) or not self._same_mount(a, current, name=old):
                    raise PermissionError('Source changed')
                self._rename_noreplace(a, old, b, new)
                self._sync_directory(a)
                if not same:
                    self._sync_directory(b)

    def _rename_overwrite(self, source, destination, backup, authorize, expected_target):
        # Only sibling regular files; never replace directories, aliases or mounts.
        src, dst = self.parts(source), self.parts(destination)
        if src[:-1] != dst[:-1] or src == dst or (backup and src[-1] == dst[-1]+'.bak'):
            raise ValueError('Invalid rename target')
        with self.parent(source) as (fd, old), self._locked(fd), self._transaction(fd) as txn:
            new = dst[-1]
            original, target = self._signature(fd, old), self._signature(fd, new)
            if original is None or target is None or original[:2] == target[:2]:
                raise FileExistsError('Rename target changed')
            def check():
                if authorize is not None and not authorize():
                    raise PermissionError('Session expired')
            expected = self._stream_digest(fd, old, authorize)
            if expected_target is not None and self._stream_digest(fd, new, authorize) != expected_target:
                raise FileExistsError('Rename target changed')
            bak = new + '.bak'
            if backup:
                before_bak = self._signature(fd, bak)
                if before_bak is not None and before_bak[:2] in (original[:2], target[:2]):
                    raise FileExistsError('Backup aliases source or target')
                st = os.stat(new, dir_fd=fd, follow_symlinks=False)
                with os.fdopen(os.open('old', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=txn), 'wb') as out:
                    digest = self._stream_digest(fd, new, authorize, out)
                    out.flush(); actual = os.fstat(out.fileno())
                    if (actual.st_uid, actual.st_gid) != (st.st_uid, st.st_gid): os.fchown(out.fileno(), st.st_uid, st.st_gid)
                    os.fchmod(out.fileno(), st.st_mode & 0o777); os.fsync(out.fileno())
                if self._stream_digest(txn, 'old', authorize) != digest:
                    raise IntegrityError('Backup SHA-256 mismatch')
                self._sync_directory(txn)
                if self._signature(fd, bak) != before_bak:
                    raise FileExistsError('Backup changed')
            check()
            if self._signature(fd, old) != original or self._signature(fd, new) != target:
                raise FileExistsError('Rename target changed')
            if backup:
                os.replace('old', bak, src_dir_fd=txn, dst_dir_fd=fd)
                self._sync_directory(fd)
            os.replace(old, new, src_dir_fd=fd, dst_dir_fd=fd)
            self._sync_directory(fd)
            if self._stream_digest(fd, new) != expected:
                raise IntegrityError('SHA-256 mismatch')

# Copyright (c) 2026: jareckib
