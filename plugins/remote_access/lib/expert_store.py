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
# Module: Discovers verified partitions and OverlayFS; provides Expert Mode file access.

"""Explicitly authorized, mounted-partition-only expert filesystem view."""
import os
import re
import stat
from contextlib import contextmanager
from udump_store import Store, FILE, DIR

PARTITIONS = (('UDUMP', 4), ('Userdata', 3), ('RootFS', 2), ('Boot', 1))

def _unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), value)

def partition_devices():
    """Inventory by Emergency Backup's mmcblk0 P1-P4 mapping.

    Prefer kernel sysfs identity; support device nodes and /proc/partitions
    when sysfs is unavailable. Never infer a mount from partition existence.
    """
    devices = {}
    conflicts = set()
    for label, number in PARTITIONS:
        name = 'mmcblk0p%d' % number
        device = None
        try:
            with open('/sys/class/block/' + name + '/dev') as source:
                value = source.read().strip()
            if re.fullmatch(r'[0-9]+:[0-9]+', value):
                device = value
        except OSError:
            pass
        try:
            st = os.stat('/dev/' + name)
            if stat.S_ISBLK(st.st_mode):
                node = '%d:%d' % (os.major(st.st_rdev), os.minor(st.st_rdev))
                if device is not None and device != node:
                    # Conflicting identity: refuse to use either as a mount.
                    conflicts.add(label)
                    continue
                device = node
        except OSError:
            pass
        if device is not None:
            devices[label] = device
    if len(devices) < len(PARTITIONS):
        try:
            with open('/proc/partitions') as source:
                for line in source:
                    fields = line.split()
                    if len(fields) != 4 or not all(v.isdigit() for v in fields[:3]):
                        continue
                    for label, number in PARTITIONS:
                        if label not in conflicts and fields[3] == 'mmcblk0p%d' % number and int(fields[2]) > 0:
                            devices.setdefault(label, '%d:%d' % (int(fields[0]), int(fields[1])))
        except OSError:
            pass
    # Ambiguous identities are unsafe, e.g. malformed sysfs/proc fixture.
    return {label: dev for label, dev in devices.items() if list(devices.values()).count(dev) == 1}


def mounted_partitions(mountinfo='/proc/self/mountinfo', devices=None):
    """Only expose verified, complete, currently visible partition mounts."""
    devices = partition_devices() if devices is None else devices
    labels = {device: label for label, device in devices.items()}
    candidates = {}
    try:
        with open(mountinfo) as source:
            for line in source:
                fields = line.split(' - ', 1)[0].split()
                if len(fields) < 6 or fields[2] not in labels or _unescape(fields[3]) != '/':
                    continue
                label = labels[fields[2]]
                path = _unescape(fields[4])
                if label == 'UDUMP' and path != '/mnt/upan':
                    continue
                try:
                    st = os.stat(path)
                    if (not stat.S_ISDIR(st.st_mode) or os.path.realpath(path) != path or
                            '%d:%d' % (os.major(st.st_dev), os.minor(st.st_dev)) != fields[2] or
                            not os.path.ismount(path)):
                        continue
                except OSError:
                    continue
                candidates.setdefault(label, []).append(path)
    except OSError:
        # Physical detection is still available, but no filesystem access.
        return {}
    return {label: min(paths, key=lambda path: (len(path), path))
            for label, paths in candidates.items()}

def overlay_system(devices, mountinfo='/proc/self/mountinfo', cmdline='/proc/cmdline'):
    """Recognize the merged iCopy system, never expose hidden overlay layers."""
    if not {'RootFS', 'Userdata'} <= set(devices):
        return None
    try:
        with open(cmdline) as source:
            args = source.read().split()
        if ([v for v in args if v.startswith('root=')] != ['root=/dev/mmcblk0p2'] or
                [v for v in args if v.startswith('data=')] != ['data=/dev/mmcblk0p3']):
            return None
        with open(mountinfo) as source:
            for line in source:
                before, sep, after = line.partition(' - ')
                fields, fs = before.split(), after.split()
                if not sep or len(fields) < 6 or len(fs) < 3:
                    continue
                if fields[3:5] != ['/', '/'] or fs[0] != 'overlay':
                    continue
                opts = set(fs[2].split(','))
                if not {'lowerdir=/root', 'upperdir=/data/root', 'workdir=/data/work'} <= opts:
                    continue
                fd = os.open('/', DIR)
                try:
                    st = os.fstat(fd)
                    if ('%d:%d' % (os.major(st.st_dev), os.minor(st.st_dev)) == fields[2]
                            and Store._mount_id(fd) == int(fields[0])):
                        return int(fields[0])
                finally:
                    os.close(fd)
    except (OSError, ValueError):
        pass
    return None


class ExpertStore:
    expert = True
    def __init__(self, roots=None, require_mount=True):
        self.stores = {}
        self.detected = set()
        self.live = roots is None
        self.require_mount = require_mount
        if self.live:
            self._discover()
        else:
            self.detected = set(roots) & set(dict(PARTITIONS))
            self.stores = {k: Store(v, require_mount=require_mount) for k, v in roots.items()
                           if k in self.detected}
        if not self.detected:
            raise PermissionError('No mounted partitions')

    def _discover(self):
        devices = partition_devices()
        self.detected = set(devices)
        roots = mounted_partitions(devices=devices)
        system_mount = overlay_system(devices)
        if system_mount is not None:
            self.detected.difference_update(('RootFS', 'Userdata'))
            self.detected.add('System')
            roots.pop('RootFS', None)
            roots.pop('Userdata', None)
            roots['System'] = '/'
        stores = {}
        for label, path in roots.items():
            try:
                previous = self.stores.get(label)
                if previous is not None:
                    # Never silently retarget a partition within a session.
                    if previous.root != path or (label == 'System' and previous.overlay_mount_id != system_mount):
                        continue
                    with previous.directory([]):
                        pass
                    stores[label] = previous
                else:
                    candidate = Store(path, require_mount=self.require_mount,
                                      overlay_mount_id=system_mount if label == 'System' else None)
                    dev = candidate.identity[0]
                    if label == 'System' or '%d:%d' % (os.major(dev), os.minor(dev)) == devices[label]:
                        stores[label] = candidate
            except OSError:
                continue
        # Keep original anchors for the session even when a mount disappears.
        self.stores.update(stores)
        self.available = set(stores)

    def select(self, path, root_ok=False):
        parts = Store.parts(path)
        if not parts or parts[0] not in self.stores or (self.live and parts[0] not in self.available) or (len(parts)==1 and not root_ok):
            raise PermissionError('Partition root protected')
        return self.stores[parts[0]], '/'.join(parts[1:])

    def list(self, path=''):
        if path == '':
            if self.live:
                self._discover()
            available = self.available if self.live else set(self.stores)
            return [dict(name=k, kind='directory', size=0, mounted=k in available)
                    for k in ('UDUMP', 'System', 'Userdata', 'RootFS', 'Boot') if k in self.detected]
        store, sub = self.select(path, True)
        return store.list(sub)

    @contextmanager
    def download(self, path):
        store, sub = self.select(path)
        with store.download(sub) as result:
            yield result

    def mkdir(self, path):
        store, sub = self.select(path); store.mkdir(sub)

    def delete(self, path, progress=None, check=None):
        store, sub = self.select(path); store.delete(sub, progress, check)

    def delete_verified(self, path, identity):
        store, sub = self.select(path); store.delete_verified(sub, identity)

    def upload(self, path, stream, size, overwrite=False, authorize=None, commit_guard=None, expected_sha256=None, backup=False, expected_target=None):
        store, sub = self.select(path); store.upload(sub, stream, size, overwrite, authorize, commit_guard, expected_sha256, backup, expected_target)

    def edit(self, path, data, expected, authorize, validate_only=False, backup=True):
        store, sub = self.select(path)
        return store.edit(sub, data, expected, authorize, validate_only, backup)

    def rename(self, path, dest, overwrite=False, backup=False, authorize=None, expected_target=None):
        store, sub = self.select(path); other, dst = self.select(dest)
        if store is not other:
            raise PermissionError('Cross-partition rename denied')
        store.rename(sub, dst, overwrite, backup, authorize, expected_target)

    def chmod(self, path, mode):
        if type(mode) is not int or not 0 <= mode <= 0o777:
            raise ValueError('Invalid mode')
        store, sub = self.select(path)
        with store.parent(sub) as (fd, name):
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise PermissionError('Special file')
            child = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try:
                actual = os.fstat(child)
                if (actual.st_dev, actual.st_ino) != (st.st_dev, st.st_ino) or not store._same_mount(fd, actual, child=child):
                    raise PermissionError('File changed')
                if stat.S_ISREG(actual.st_mode) and actual.st_nlink != 1:
                    raise PermissionError('Hard link')
                # O_PATH pins the inode without requiring read permission.
                # Linux procfs resolves this descriptor to the pinned object.
                os.chmod("/proc/self/fd/%d" % child, mode)
            finally:
                os.close(child)

# Copyright (c) 2026: jareckib
