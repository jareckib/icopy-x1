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

# Copyright (c) 2026 jareckib
# Licensed under PolyForm Noncommercial 1.0.0.
# Module: Handles authenticated USB file requests, transfer integrity and file sessions.

"""Bounded file RPC inside the authenticated USB connection. No network listener."""
import base64
import json
import hashlib
import re
import os
import errno
import queue
import secrets
from contextlib import contextmanager
import threading
import time
from udump_store import Store, IntegrityError
from expert_store import ExpertStore, mounted_partitions, PARTITIONS
from battery_guard import BatteryBlocked

CHUNK = 24576
MAX_SIZE = 4294967295


def storage_available():
    # Reject even an idle mass-storage export: another host may start using it.
    if any(os.path.exists('/sys/module/' + name) for name in
           ('g_mass_storage', 'g_acm_ms', 'g_multi')):
        raise PermissionError('USB storage is exported')


class Upload:
    """Feed Store's existing atomic upload without buffering the whole file."""
    def __init__(self, store, path, size, overwrite, authorize, expected, backup=False, expected_target=None):
        self.queue = queue.Queue(1)
        self.cancelled = threading.Event()
        self.finished = threading.Event()
        self.commit = threading.Event()
        self.error = None
        self.size, self.received = size, 0
        self.expected = expected
        self.thread = threading.Thread(target=self._run,
            args=(store, path, overwrite, authorize, backup, expected_target), daemon=True)
        self.thread.start()

    def read(self, size):
        while not self.cancelled.is_set():
            try:
                chunk = self.queue.get(timeout=.2)
                if len(chunk) > size:
                    raise ValueError('Unexpected upload chunk')
                return chunk
            except queue.Empty:
                pass
        raise IOError('Upload cancelled')

    def _run(self, store, path, overwrite, authorize, backup, expected_target):
        try:
            store.upload(path, self, self.size, overwrite,
                         authorize=lambda: not self.cancelled.is_set() and authorize(),
                         commit_guard=self._commit_guard, expected_sha256=self.expected, backup=backup, expected_target=expected_target)
        except Exception as exc:
            self.error = exc
        finally:
            self.finished.set()

    def put(self, data):
        if not data or len(data) > CHUNK or self.received + len(data) > self.size:
            raise ValueError('Invalid upload size')
        end = time.monotonic() + 4
        while True:
            if self.finished.is_set():
                raise self.error or IOError('Upload already complete')
            try:
                self.queue.put(data, timeout=.1)
                self.received += len(data)
                return
            except queue.Full:
                if time.monotonic() > end:
                    raise IOError('Upload stalled')

    @contextmanager
    def _commit_guard(self):
        while not self.commit.wait(.1):
            if self.cancelled.is_set():
                raise IOError("Upload cancelled")
        if self.cancelled.is_set():
            raise IOError("Upload cancelled")
        yield

    def finish(self):
        if self.received != self.size:
            raise ValueError('Incomplete upload')
        self.commit.set()
        if not self.finished.wait(.15):
            return False
        if self.error:
            raise self.error
        return True

    def close(self):
        self.cancelled.set()
        self.thread.join(4)


class DeleteJob:
    """One authenticated recursive delete, with observational progress only."""
    def __init__(self, store, path, guard):
        self.finished = threading.Event()
        self.cancelled = threading.Event()
        self.state = (0, -1)
        self.error = None
        self.guard = guard
        self.thread = threading.Thread(target=self._run, args=(store, path), daemon=True)
        self.thread.start()

    def _check(self):
        if self.cancelled.is_set():
            raise InterruptedError('Delete interrupted')
        self.guard()

    def _progress(self, done, total):
        self.state = (done, total)

    def _run(self, store, path):
        try:
            store.delete(path, self._progress, self._check)
        except Exception as exc:
            self.error = exc
        finally:
            self.finished.set()

    def status(self):
        pending = not self.finished.is_set()
        if not pending and self.error is not None:
            raise self.error
        done, total = self.state
        return dict(pending=pending, done=done, total=total)

    def close(self):
        self.cancelled.set()
        self.thread.join(4)



class SerialFiles:
    def __init__(self, battery, clock=time.monotonic, standard=None, expert=None,
                 guard=storage_available):
        self.battery, self.clock, self.guard = battery, clock, guard
        self.standard_factory = standard or self._standard
        self.expert_factory = expert or ExpertStore
        self.lock = threading.RLock()
        self.store = None
        self.expert = False
        self.upload = self.download = None
        self.delete_job = None
        self.edit_buffer = None
        self.download_context = None
        self.download_remaining = 0
        self.download_hash = self.download_identity = None
        self.confirming = False
        self.lease = None
        self.generation = 0
        self.last_download = None
        self.download_path = None

    @staticmethod
    def _standard():
        roots = mounted_partitions()
        if roots.get('UDUMP') != '/mnt/upan':
            raise PermissionError('UDUMP not mounted')
        return Store('/mnt/upan', require_mount=True)

    def cancel_transfer(self):
        self.edit_buffer = None
        self.last_download = None
        if self.delete_job is not None:
            self.delete_job.close()
            if self.delete_job.finished.is_set():
                self.delete_job = None
        if self.upload is not None:
            self.upload.close()
            self.upload = None
        if self.download_context is not None:
            self.download_context.__exit__(None, None, None)
        self.download_context = self.download = None
        self.download_hash = self.download_identity = None

    def close(self):
        with self.lock:
            self.cancel_transfer()
            self.store = None
            self.expert = self.confirming = False
            self.lease = None
            self.generation += 1

    def grant_expert(self):
        # Called only by authenticated USB mode selection or the local plugin menu.
        with self.lock:
            if not self.lease or self.upload or self.download or self.edit_buffer is not None:
                raise PermissionError("No idle file session")
            self.guard()
            self.battery.require_write(True)
            if self.expert:
                return
            store = self.expert_factory()
            self.cancel_transfer()
            self.store, self.expert = store, True
            self.generation += 1
            self.confirming = False

    def select_normal(self):
        # Physical mode selection must not interrupt any in-flight operation.
        with self.lock:
            if not self.lease or self.upload or self.download or self.edit_buffer is not None:
                raise PermissionError('No idle file session')
            if self.expert:
                self.guard()
                store = self.standard_factory()
                self.cancel_transfer()
                self.store = store
                self.expert = self.confirming = False
                self.generation += 1

    @staticmethod
    def _identity(stream):
        st = os.fstat(stream.fileno())
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def _authorize(self):
        self.guard()
        self.battery.require_write(self.expert)
        return True

    def request(self, raw, launch_expert=False):
        with self.lock:
            request = None
            try:
                request = json.loads(raw.decode('utf-8'))
                if not isinstance(request, dict):
                    raise ValueError('Invalid request')
                result = self._request(request, launch_expert=launch_expert)
                result.setdefault('status', 200)
            except BatteryBlocked as exc:
                result = {'status': 423}
            except FileNotFoundError as exc:
                result = {'status': 404}
            except FileExistsError as exc:
                result = {'status': 409}
            except PermissionError as exc:
                result = {'status': 403}
            except IntegrityError as exc:
                result = {'status': 422}
            except (ValueError, TypeError, KeyError, UnicodeError) as exc:
                result = {'status': 400}
            except (OSError, RuntimeError, NotImplementedError) as exc:
                result = {'status': 500}
            if result['status'] not in (200, 401, 412):
                self.cancel_transfer()
            level, charging = self.battery.header()
            result.update(battery=level, charging=charging, minimum='30' if self.expert or launch_expert or (isinstance(request, dict) and request.get('op') == 'expert') else '15')
            encoded = json.dumps(result, ensure_ascii=True).encode('utf-8')
            if len(encoded) > 120000:
                return b'{"status":413}'
            return encoded

    def _request(self, r, launch_expert=False):
        op, path = r.get('op'), r.get('path', '')
        if op == 'open':
            self.guard()
            self.close()
            if self.delete_job is not None:
                return {'status': 409}
            if launch_expert:
                self.battery.require_write(True)
                self.store = self.expert_factory()
                self.expert = True
            else:
                self.store = self.standard_factory()
            self.lease = secrets.token_hex(16)
            return {'lease': self.lease, 'expert': self.expert, 'generation': self.generation, 'integrity': 1}
        if not self.lease or r.get('lease') != self.lease:
            return {'status': 401}
        if op == 'close':
            self.close()
            return {}
        if op == 'cancel':
            self.cancel_transfer()
            return {}
        self.guard()
        if op == 'info':
            return {'expert': self.expert, 'generation': self.generation, 'rename_overwrite_supported': True}
        if r.get('generation') != self.generation:
            return {'status': 412}
        if self.delete_job is not None:
            if op != 'delete_status':
                return {'status': 412}
            job = self.delete_job
            try:
                result = job.status()
            except Exception:
                self.delete_job = None
                raise
            if not result['pending']:
                self.delete_job = None
            return result
        if op == 'expert':
            # Explicit selection in the current authenticated file lease.
            if self.upload or self.download or self.edit_buffer is not None:
                return {'status': 412}
            self.grant_expert()
            return {'expert': True, 'generation': self.generation, 'integrity': 1}
        if op == 'standard':
            self.cancel_transfer()
            self.store = self.standard_factory()
            self.expert = self.confirming = False
            self.generation += 1
            return {'expert': False, 'generation': self.generation, 'integrity': 1}
        if op == 'list':
            entries = self.store.list(path)
            # Pagination bounds the wire message even for large dump collections.
            offset = r.get('offset', 0)
            if type(offset) is not int or offset < 0:
                raise ValueError('Invalid offset')
            page = entries[offset:offset+32]
            if self.expert and path == '':
                for entry in page:
                    if entry.get('mounted', True):
                        root = self.store.stores[entry['name']].root
                        try:
                            entry['readonly'] = bool(os.statvfs(root).f_flag & os.ST_RDONLY)
                        except OSError:
                            entry['mounted'] = False
                            entry['readonly'] = True
                    else:
                        entry['readonly'] = True
            return {'entries': page, 'next': offset+32 if offset+32 < len(entries) else -1}
        if op == 'download_open':
            self.cancel_transfer()
            context = self.store.download(path)
            stream, size = context.__enter__()
            self.download_context, self.download = context, stream
            self.download_remaining = size
            self.download_hash = hashlib.sha256()
            self.download_identity = self._identity(stream)
            self.download_path = path
            if size > MAX_SIZE:
                self.cancel_transfer()
                raise ValueError('File too large')
            return {'size': size}
        if op == 'download_read':
            if self.download is None:
                raise ValueError('No download')
            data = self.download.read(min(CHUNK, self.download_remaining))
            if not data and self.download_remaining:
                raise IOError('Incomplete download')
            self.download_remaining -= len(data)
            self.download_hash.update(data)
            return {'data': base64.b64encode(data).decode('ascii')}
        if op == 'download_finish':
            if self.download is None or self.download_remaining != 0:
                raise ValueError('Incomplete download')
            if self._identity(self.download) != self.download_identity:
                raise FileExistsError('Source changed')
            result = {'sha256': self.download_hash.hexdigest()}
            receipt = (self.download_path, self.download_identity, result['sha256'])
            self.cancel_transfer()
            self.last_download = receipt
            return result
        self._authorize()
        if op == 'delete_verified':
            receipt = self.last_download
            self.last_download = None
            if not receipt or receipt[0] != path or receipt[2] != r.get('sha256'):
                raise PermissionError('No verified source')
            self.store.delete_verified(path, receipt[1])
            return {}
        self.last_download = None
        if op == 'edit_open':
            self.cancel_transfer()
            size = r.get('size')
            expected = r.get('expected', '')
            if type(size) is not int or not 0 <= size <= 262144 or not isinstance(expected, str) or len(expected) != 64:
                raise ValueError('Invalid edit')
            self.edit_buffer = (path, size, expected, bytearray())
            return {"backup_supported": True}
        if op == 'edit_write':
            if self.edit_buffer is None:
                raise ValueError('No edit')
            _, size, _, buf = self.edit_buffer
            chunk = base64.b64decode(r['data'], validate=True)
            if not chunk or len(chunk) > CHUNK or len(buf) + len(chunk) > size:
                raise ValueError('Invalid edit chunk')
            buf.extend(chunk)
            return {}
        if op == 'edit_finish':
            if self.edit_buffer is None:
                raise ValueError('No edit')
            path, size, expected, buf = self.edit_buffer
            self.edit_buffer = None
            if len(buf) != size:
                raise ValueError('Incomplete edit')
            return self.store.edit(path, bytes(buf), expected, self._authorize, r.get('validate_only') is True, r.get('backup', True))
        if op == 'upload_open':
            self.cancel_transfer()
            size, overwrite = r.get('size'), r.get('overwrite', False)
            if type(size) is not int or not 0 <= size <= MAX_SIZE or type(overwrite) is not bool:
                raise ValueError('Invalid upload')
            backup = r.get('backup', False)
            if type(backup) is not bool or (backup and not overwrite):
                raise ValueError('Invalid backup option')
            expected = r.get('sha256')
            if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
                raise ValueError('SHA-256 required')
            expected_target = r.get('expected_target')
            if expected_target is not None and (not overwrite or not isinstance(expected_target, str) or not re.fullmatch('[0-9a-f]{64}', expected_target)):
                raise ValueError('Invalid target digest')
            self.upload = Upload(self.store, path, size, overwrite, self._authorize, expected, backup, expected_target)
            return {"backup_supported": True, "expected_target_supported": True}
        elif op == 'upload_write':
            if self.upload is None:
                raise ValueError('No upload')
            self.upload.put(base64.b64decode(r['data'], validate=True))
        elif op == 'upload_finish':
            if self.upload is None:
                raise ValueError('No upload')
            if not self.upload.finish():
                return {'pending': True}
            digest = self.upload.expected
            self.upload = None
            return {'sha256': digest}
        elif op == 'mkdir':
            self.store.mkdir(path)
        elif op == 'rename':
            try:
                self.store.rename(path, r['destination'], r.get('overwrite', False), r.get('backup', False), self._authorize, r.get('expected_target'))
            except NotImplementedError:
                return {'status': 501}
            except OSError as exc:
                if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL, errno.EXDEV):
                    return {'status': 501}
                raise
        elif op == 'delete_start':
            self.cancel_transfer()
            # The existing authenticated lease/generation and write guard have
            # already been checked. Never run a second deletion for status polls.
            self.delete_job = DeleteJob(self.store, path, self.guard)
            return {'pending': True, 'done': 0, 'total': -1}
        elif op == 'delete':
            self.store.delete(path)
        elif op == 'chmod' and self.expert:
            mode = r.get('mode', '')
            if not isinstance(mode, str) or len(mode) != 3 or any(c not in '01234567' for c in mode):
                raise ValueError('Invalid mode')
            self.store.chmod(path, int(mode, 8))
        else:
            raise ValueError('Unknown file operation')
        return {}

# Copyright (c) 2026: jareckib
