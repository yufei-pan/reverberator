import contextlib
import errno
import gc
import os
import pwd
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from types import SimpleNamespace
import pytest
import reverberator as rv
from tests.harness import (JobPaths, a_mode_other_than, create_job, is_a_copy, write_committed_version, wait_until, committed_versions, run_backup, seed_monitor, event_entry,
	reads_the_file_before, write_rule, write_tree)
from tests.scratch_images import attach_loop, flush_scratch, LoopImage, missing, MKFS, MOUNT_OPTIONS, needs_mount, PulledDisk, SambaShare, SCRATCH, ScratchTmpfs
from tests.test_long_paths import (cannot_store_line, name_lines, probe_folders_left, read, shown_failure, unstored_on_disk_line, version_names, watched, write,
	BACKSLASH_LINE, L1_MTIME_NS, LINK_READ_BACK_LINE, changes, l1_tree, writes_to_the_version)
from tests.vault_oracle import check_vault, landing, snapshot_tree, version_number
from tests.test_pool_writer import MERGERFS_OPTIONS, needs_mergerfs, real_pool

pytestmark = [
	pytest.mark.privileged,
	pytest.mark.skipif(
		os.geteuid() != 0 and os.environ.get('REVERB_PRIVILEGED') != '1',
		reason='requires root or REVERB_PRIVILEGED=1',
	),
]


def test_a_mount_in_a_tree_is_walked_into(tmp_path):
	# what is mounted over a folder is not the number that the listing above gave for it: it is opened a second time, through real folders
	root = str(tmp_path / 'tree')
	os.makedirs(os.path.join(root, 'm'))
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', os.path.join(root, 'm')])
	try:
		write_tree(os.path.join(root, 'm'), {'d/e/f': 'x'})
		assert sorted(rel for _, rel, _ in rv.iter_tree_entries(root)) == ['m/', 'm/d/', 'm/d/e/', 'm/d/e/f']
	finally:
		subprocess.check_call(['umount', os.path.join(root, 'm')])


def test_unmount_self_destruct_does_not_delete_vault(job, poll_fast, tmp_path):
	# Spec: bind-mount onto monitor, or mount a tmpfs. Bind-umount does not
	# emit IN_UNMOUNT on this kernel; tmpfs umount does.
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', job.monitor])
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('keep')
	try:
		v0 = write_committed_version(job, 0, {'a.txt': 'keep'})
		to_process = rv.ChangeEventQueue()
		lock = threading.Lock()
		flag = threading.Event()
		irm = rv.inotify_resource_manager()
		result = []

		def run():
			result.append(rv.watchFolder(
				monitor_path=job.monitor,
				to_process=to_process,
				to_process_lock=lock,
				to_process_flag=flag,
				irm=irm,
				min_snapshot_delay_seconds=0,
				max_shapshot_delay_seconds=60,
			))

		t = threading.Thread(target=run, daemon=True)
		t.start()
		probe = os.path.join(job.monitor, '.watch_ready')
		def ready():
			if os.path.exists(probe):
				os.remove(probe)
			open(probe, 'w').write('1')
			with lock:
				return any(e.event == 'create' and e.path.endswith('.watch_ready') for e in to_process)
		wait_until(ready, timeout=2, message='watcher did not start')
		subprocess.check_call(['umount', job.monitor])
		t.join(timeout=5)
		# the root's IN_UNMOUNT, or the watcher's look at the mount table the umount brings, whichever it reads first (spec section 14): the
		# monitor's thread can hand that table over before the watcher reads the event, and a table taken in the same loop turn is looked at
		# before the events, finding the bare folder there (WATCH_RESULT_ROOT_REPLACED). Both queue the self_destruct event and leave the vault
		# as it is
		assert result in ([rv.WATCH_RESULT_SELF_DESTRUCT], [rv.WATCH_RESULT_ROOT_REPLACED])
		assert os.path.isdir(v0)
		assert committed_versions(job) == [v0]
		with lock:
			assert any(e.event == 'self_destruct' for e in to_process)
	finally:
		rv.GREEN_LIGHT.clear()
		subprocess.call(['umount', job.monitor])
		rv.GREEN_LIGHT.set()


# ---- round 0.55.9, spec section 5 (Task 1): a name longer than the vault's filesystem takes, on real filesystems and a real mergerfs pool.
# The VM gate's (Task 21), each run on 0.55.8 first. What each filesystem reports, and each step's outcome, is printed as E1 lines, which the
# gate's log keeps: a filesystem whose mkfs the VM lacks is named there, not skipped

MIB = 1024 * 1024
# the cause in the name rule's NOT BACKED UP line on a vault reporting 255
LIMIT_255_LINE = "a name in its path is longer than the limit of 255 the vault's filesystem reports"
# the long name of E1's monitored disk: 100 CJK characters, 300 bytes, which vfat holds (it counts 255 UTF-16 units)
E1_LONG = '文' * 100
# what each filesystem the VM may make is made and mounted with (mkfs, mount type, the image's MiB, mount options past loop): ext4, f2fs and
# XFS as LoopImage makes them (scratch_images.py's MKFS and MOUNT_OPTIONS: f2fs with the live disks' features and options), XFS needing 300
# MiB; vfat mounted utf8, so it holds a name by its characters; the drivers whose mkfs the VM lacks (ntfs3, hfsplus, jfs, exfat in the
# design's probe of 2026-12-07) are named, not run
E1_FILESYSTEMS = {
	'ext4': (MKFS['ext4'], 'ext4', 64, MOUNT_OPTIONS.get('ext4', '')),
	'f2fs': (MKFS['f2fs'], 'f2fs', 64, MOUNT_OPTIONS.get('f2fs', '')),
	'xfs': (MKFS['xfs'], 'xfs', 300, MOUNT_OPTIONS.get('xfs', '')),
	'vfat': (['mkfs.vfat'], 'vfat', 64, 'utf8'),
	'ntfs3': (['mkfs.ntfs', '-F', '-f', '-q'], 'ntfs3', 64, ''),
	'hfsplus': (['mkfs.hfsplus', '-v', 'e1'], 'hfsplus', 64, ''),
	'jfs': (['mkfs.jfs', '-q'], 'jfs', 64, ''),
	'exfat': (['mkfs.exfat'], 'exfat', 64, ''),
}


def e1(*parts):
	print('E1', *parts, file=sys.__stdout__, flush=True)


def write_minix3(path, size_mib=64, ninodes=16384):
	"""A minix v3 image (1,024-byte blocks, 60-byte names) with an empty root, made by hand where the VM has no mkfs.minix (the design's probe's)."""
	bs, zones = 1024, size_mib * MIB // 1024
	imap = -(-(ninodes + 1) // (bs * 8))
	itable = ninodes * 64 // bs
	zmap = -(-zones // (bs * 8))
	first = 2 + imap + zmap + itable
	def bitmap(blocks, valid):
		bits = bytearray(blocks * bs)
		for n in list(range(2)) + list(range(valid, blocks * bs * 8)):
			bits[n // 8] |= 1 << (n % 8)
		return bytes(bits)
	image = bytearray(zones * bs)
	super_block = struct.pack('<IHHHHHHIIhhHB', ninodes, 0, imap, zmap, first, 0, 0, 0x7fffffff, zones, 0x4d5a, 0, bs, 3)
	image[bs:bs + len(super_block)] = super_block
	image[2 * bs:(2 + imap) * bs] = bitmap(imap, ninodes + 1)
	image[(2 + imap) * bs:(2 + imap + zmap) * bs] = bitmap(zmap, zones - first + 1)
	inode_at = (2 + imap + zmap) * bs
	image[inode_at:inode_at + 64] = struct.pack('<HHHHIIII10I', 0o40755, 2, 0, 0, 128, 0, 0, 0, first, *([0] * 9))
	for n, name in enumerate((b'.', b'..')):
		image[first * bs + n * 64:first * bs + (n + 1) * 64] = struct.pack('<I60s', 1, name)
	with open(path, 'wb') as f:
		f.write(image)


def take_off(*command):
	"""
	Run command, an unmount, again for up to 5 s where it fails: a mount can be busy for a moment after its last user is gone (a pool under a job's last look, once in the test VM).
	"""
	for left in range(50, -1, -1):
		if subprocess.run(command, check=not left).returncode == 0:
			return
		time.sleep(0.1)


@contextlib.contextmanager
def loop_filesystem(folder, name, mkfs, fstype, size_mib=64, options=''):
	"""
	A new filesystem made by mkfs (a command, or 'minix by hand': write_minix3()) on an image in folder, mounted on a loop device at
	folder/<name>.mnt with options (a mount -o list, loop added): that mount point. Unmounted, the loop device detached and the image removed
	at the end.
	"""
	image, mount_point = os.path.join(folder, f'{name}.img'), os.path.join(folder, f'{name}.mnt')
	os.makedirs(mount_point)
	try:
		if mkfs == 'minix by hand':
			write_minix3(image, size_mib)
		else:
			with open(image, 'wb') as f:
				f.truncate(size_mib * MIB)
			subprocess.run([*mkfs, image], check=True, stdout=subprocess.DEVNULL)
		subprocess.run(['mount', '-t', fstype, '-o', f'loop,{options}' if options else 'loop', image, mount_point], check=True)
		try:
			yield mount_point
		finally:
			take_off('umount', mount_point)
	finally:
		with contextlib.suppress(FileNotFoundError):
			os.remove(image)
		os.rmdir(mount_point)


def e1_job(monitor_disk, vault_disk, name):
	"""A job whose monitored folder is <monitor_disk>/<name> and whose vault is <vault_disk>/<name>, both made."""
	monitor, vault = os.path.join(monitor_disk, name), os.path.join(vault_disk, name)
	os.makedirs(monitor)
	os.makedirs(vault)
	return JobPaths(vault, monitor, vault, 'job', os.path.join(vault, 'job'), os.path.join(vault, 'rule.tsv'))


def test_e1_the_name_limit_each_filesystem_reports(tmp_path):
	# pin: PC_NAME_MAX of each filesystem the VM can make, logged, as the name rule takes it from the vault itself: 255 on ext4, f2fs and
	# XFS, 1,530 on vfat (255 UTF-16 units of up to 6 bytes, the design's probe of 2026-12-07); a filesystem whose mkfs is missing is named
	reported = {}
	for name, (mkfs, fstype, size_mib, options) in E1_FILESYSTEMS.items():
		if not shutil.which(mkfs[0]):
			e1('PC_NAME_MAX', name, f'not run: the VM has no {mkfs[0]}')
			continue
		with loop_filesystem(str(tmp_path), name, mkfs, fstype, size_mib, options) as mount_point:
			reported[name] = os.pathconf(mount_point, 'PC_NAME_MAX')
			e1('PC_NAME_MAX', name, reported[name], 'f_namemax', os.statvfs(mount_point).f_namemax)
	assert {name: reported[name] for name in ('ext4', 'f2fs', 'xfs', 'vfat')} == {'ext4': 255, 'f2fs': 255, 'xfs': 255, 'vfat': 1530}


@pytest.mark.parametrize('vault_filesystem', ['ext4', 'f2fs'])
def test_e1_a_long_name_on_a_vfat_monitored_disk(tmp_path, capsys, vault_filesystem):
	# FAILS: 0.55.8 fails (a) at every attempt with a traceback ending OSError: [Errno 36] File name too long (os.makedirs() or kind_at() of V0),
	# and (b) at every attempt with "cannot look at <path> in the version: File name too long; ...". A 64 MiB vfat loop mounted utf8 as the
	# monitored disk, holding a name of 300 bytes ('文' * 100) beside a.txt, and the vault on an ext4, then an f2fs loop (255 bytes):
	# (a) a first version with the long name: V0 holds a.txt, one line; (b) V0, then the long file alone: no version, its line; then with a
	# sibling change: the sibling backed up; (c) the long file renamed short, a long file moved into another folder, a short one renamed long,
	# and a change in a long-named folder holding files: no failed attempt, each where its name fits
	with loop_filesystem(str(tmp_path), 'monitored', *E1_FILESYSTEMS['vfat']) as monitored, \
			loop_filesystem(str(tmp_path), 'vault', *E1_FILESYSTEMS[vault_filesystem]) as vault_disk:
		e1('vault', vault_filesystem, 'PC_NAME_MAX', os.pathconf(vault_disk, 'PC_NAME_MAX'), 'monitored vfat PC_NAME_MAX', os.pathconf(monitored, 'PC_NAME_MAX'))
		# (a)
		job = e1_job(monitored, vault_disk, 'a')
		seed_monitor(job, {'a.txt': 'a', E1_LONG: 'long'})
		capsys.readouterr()
		run_backup(job)
		assert version_names(job, 0) == ['a.txt'] and name_lines(capsys) == {rv.shown(os.path.join(job.monitor, E1_LONG)): LIMIT_255_LINE}
		e1(vault_filesystem, '(a) passed')
		# (b)
		job = e1_job(monitored, vault_disk, 'b')
		seed_monitor(job, {'a.txt': 'a'})
		versions = run_backup(job)
		long_file = os.path.join(job.monitor, E1_LONG)
		write(long_file, 'long')
		capsys.readouterr()
		assert watched(job, ('create', long_file)) == versions and name_lines(capsys) == {rv.shown(long_file): LIMIT_255_LINE}
		write(os.path.join(job.monitor, 'a.txt'), 'a2')
		write(long_file, 'long2')
		versions = watched(job, ('modify', os.path.join(job.monitor, 'a.txt')), ('modify', long_file))
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
		assert name_lines(capsys) == {rv.shown(long_file): LIMIT_255_LINE}
		e1(vault_filesystem, '(b) passed')
		# (c)
		job = e1_job(monitored, vault_disk, 'c')
		other, folder = '漢' * 100, '字' * 90
		seed_monitor(job, {'a.txt': 'a', 's': 's', 'other/b': 'b', E1_LONG: 'one', other: 'two', f'{folder}/x': 'x'})
		capsys.readouterr()
		run_backup(job)
		assert version_names(job, 0) == ['a.txt', 'other', 'other/b', 's'] and len(name_lines(capsys)) == 3
		at = lambda rel: os.path.join(job.monitor, rel)
		os.rename(at(E1_LONG), at('r'))
		versions = watched(job, ('move', at('r'), at(E1_LONG)))
		assert len(versions) == 2 and read(os.path.join(versions[-1], 'r')) == 'one' and name_lines(capsys) == {}
		os.rename(at(other), at('other/g'))
		versions = watched(job, ('move', at('other/g'), at(other)))
		assert len(versions) == 3 and read(os.path.join(versions[-1], 'other', 'g')) == 'two' and name_lines(capsys) == {}
		os.rename(at('s'), at(E1_LONG))
		versions = watched(job, ('move', at(E1_LONG), at('s')))
		assert len(versions) == 4 and 's' not in version_names(job, 3) and 's' in version_names(job, 2)
		assert name_lines(capsys) == {rv.shown(at(E1_LONG)): LIMIT_255_LINE}
		write(at(f'{folder}/x'), 'x2')
		write(at('a.txt'), 'a2')
		versions = watched(job, ('modify', at(f'{folder}/x')), ('modify', at('a.txt')))
		assert len(versions) == 5 and read(os.path.join(versions[-1], 'a.txt')) == 'a2' and name_lines(capsys) == {rv.shown(at(f'{folder}/x')): LIMIT_255_LINE}
		e1(vault_filesystem, '(c) passed')


@needs_mergerfs
def test_e1_a_long_name_beside_a_sibling_on_the_real_pool(tmp_path, capsys):
	# FAILS: on 0.55.8 the backup of the long file's create raises OSError: [Errno 36] File name too long out of do_backup(), from the
	# rename of the long file's copy from its .reverberator-partial temporary name onto its own (replace_entry()'s os.replace), and the test
	# fails with that traceback at its first watched batch. E1's step (b) on a real mergerfs pool of two
	# f2fs disks, the monitored disk a vfat loop holding a name of 300 bytes: the long file alone makes no version, with its line; with a
	# sibling change, the sibling is backed up. The pool's PC_NAME_MAX and each disk's are logged: mergerfs reports its disks' smallest
	with real_pool() as root, loop_filesystem(str(tmp_path), 'monitored', *E1_FILESYSTEMS['vfat']) as monitored:
		vault = os.path.join(root, 'vault')
		branches = [branch.rpartition('=')[0] for branch in os.getxattr(os.path.join(vault, '.mergerfs'), 'user.mergerfs.branches').decode().split(':')]
		e1('pool PC_NAME_MAX', os.pathconf(vault, 'PC_NAME_MAX'), 'disks', [(branch, os.pathconf(branch, 'PC_NAME_MAX')) for branch in branches])
		assert os.pathconf(vault, 'PC_NAME_MAX') == min(os.pathconf(branch, 'PC_NAME_MAX') for branch in branches) == 255
		monitor = os.path.join(monitored, 'd')
		os.makedirs(monitor)
		job = JobPaths(root, monitor, vault, 'job', os.path.join(vault, 'job'), os.path.join(root, 'rule.tsv'))
		seed_monitor(job, {'a.txt': 'a'})
		versions = run_backup(job)
		long_file = os.path.join(monitor, E1_LONG)
		write(long_file, 'long')
		capsys.readouterr()
		assert watched(job, ('create', long_file)) == versions and name_lines(capsys) == {rv.shown(long_file): LIMIT_255_LINE}
		write(os.path.join(monitor, 'a.txt'), 'a2')
		versions = watched(job, ('modify', os.path.join(monitor, 'a.txt')), ('modify', long_file))
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
		assert name_lines(capsys) == {rv.shown(long_file): LIMIT_255_LINE}


@pytest.mark.skipif(not shutil.which('mergerfs') or not shutil.which('mkfs.ext4') or not os.path.exists('/dev/fuse'), reason='needs mergerfs, mkfs.ext4 and /dev/fuse')
@pytest.mark.parametrize('policy', ['pfrd', 'epmfs'])
def test_c_m_a_held_long_name_through_a_pool_reporting_a_shorter_limit(tmp_path, policy):
	# pin: C-m's premise, which the sweep and the growth scan rest on, as they stay path-only (spec section 5): a name a version holds past a
	# pool's limit is reached on the disk that holds it. A pool of an ext4 disk holding a 200-byte name, a minix v3 disk of 60-byte names added
	# to its list at runtime, so the pool reports 60: under pfrd and under epmfs an lstat, a link and a rename (and back) within its folder,
	# and an unlink, reach the ext4 disk and work; a link and a rename into a folder only the short disk holds work on the held name's disk
	# under pfrd (mergerfs makes the folder there) and answer EXDEV under epmfs, which keeps paths. Should one answer otherwise, section 5's
	# held names are revisited
	base = str(tmp_path)
	long, other, moved = 'x' * 200, 'y' * 200, 'z' * 200
	minix = ['mkfs.minix', '-3'] if shutil.which('mkfs.minix') else 'minix by hand'
	pool = os.path.join(base, 'pool')
	with loop_filesystem(base, 'a', *E1_FILESYSTEMS['ext4']) as a, loop_filesystem(base, 'b', minix, 'minix') as b:
		assert os.pathconf(b, 'PC_NAME_MAX') == 60
		os.makedirs(pool)
		subprocess.run(['mergerfs', a, pool, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', f'category.create={policy}')], check=True)
		try:
			os.mkdir(os.path.join(pool, 'd'))
			write(os.path.join(pool, 'd', long), 'held')
			os.setxattr(os.path.join(pool, '.mergerfs'), 'user.mergerfs.branches', os.fsencode('+>' + b))
			assert os.pathconf(pool, 'PC_NAME_MAX') == 60
			held = lambda *parts: os.path.join(pool, *parts)
			on_a = lambda *parts: os.path.lexists(os.path.join(a, *parts))
			assert os.lstat(held('d', long)).st_size == 4
			os.link(held('d', long), held('d', other))
			assert on_a('d', other)
			os.rename(held('d', long), held('d', moved))
			assert on_a('d', moved) and not on_a('d', long)
			os.rename(held('d', moved), held('d', long))
			os.unlink(held('d', other))
			assert on_a('d', long) and not on_a('d', other)
			os.mkdir(os.path.join(b, 'only'))
			if policy == 'pfrd':
				os.link(held('d', long), held('only', long))
				assert on_a('only', long)
				os.unlink(held('only', long))
				os.rename(held('d', long), held('only', long))
				assert on_a('only', long) and read(held('only', long)) == 'held'
				os.rename(held('only', long), held('d', long))
			else:
				for call in (os.link, os.rename):
					with pytest.raises(OSError) as refused:
						call(held('d', long), held('only', long))
					assert refused.value.errno == errno.EXDEV
			os.unlink(held('d', long))
			assert not on_a('d', long)
			e1('C-m', policy, 'passed')
		finally:
			subprocess.run(['fusermount3', '-u', pool], check=False)


# ---- round 0.55.9, spec section 5 (Task 2, [Q48] [Q55]): the vault's probe asked on each filesystem the VM can make, a measurement for the
# gate's log (Task 21's step 6): what each driver answers a create of a long name, the answer the probe off a pool takes

# the names asked: 300 ASCII bytes, 86 CJK characters (258 bytes), 255 CJK characters (765 bytes, the most 255 UTF-16 units hold in UTF-8),
# 300 bytes that are not UTF-8, and 120 of 'ǚ' (240 bytes, so never asked off a pool, but 360 UTF-16 units where a driver decomposes it, as
# hfsplus may: whether a vault refuses, below the 255 bytes NAME_BYTES_WITHIN_UNITS trusts, a name the probe never asks about)
E1_PROBE_NAMES = {
	'300 ASCII': b'a' * 300,
	'258 CJK': ('文' * 86).encode(),
	'765 CJK': ('文' * 255).encode(),
	'300 not UTF-8': b'\xe9' * 300,
	'240 decomposable': ('ǚ' * 120).encode(),
}
# on the filesystems that refuse a colon (vfat, exFAT), also names holding one, so EINVAL's rule (a character refused, or a name the driver
# cannot encode) follows what the drivers answer: 85 CJK characters and a colon (256 bytes, 86 units), a name the probe asks about that fits
# in 255 units, so the answer is the colon's; and 300 ASCII bytes holding one, past 255 units, whose answer shows which the driver checks first
E1_PROBE_COLON_NAMES = {
	'256 CJK with a colon': ('文' * 85).encode() + b':',
	'300 ASCII with a colon': b'a' * 150 + b':' + b'a' * 149,
}
E1_PROBE_COLON_REFUSED = ('vfat', 'exfat')
# E1's filesystems, and ntfs-3g, a FUSE vault (Q55's case), on an image mkfs.ntfs makes, mounted by its own driver
E1_PROBE_FILESYSTEMS = {**E1_FILESYSTEMS, 'ntfs-3g': (['mkfs.ntfs', '-F', '-f', '-q'], 'ntfs-3g', 64, '')}


def test_the_vaults_answer_to_a_long_name_on_each_filesystem(tmp_path):
	# FAILS: 0.55.8 has no VaultNames (AttributeError); on the branch a measurement: it logs each answer (created, or refused with its errno),
	# and asserts of a JobFailure only that it names its errno (the cause's, the end of its text); a refusal or a creation is not asserted. A
	# filesystem whose tools the VM has but which is not made or mounted is logged, the others still asked, and fails the test at the end, as
	# does ext4, f2fs, xfs or vfat with no answers
	answered, not_mounted = [], []
	for filesystem, (mkfs, fstype, size_mib, options) in E1_PROBE_FILESYSTEMS.items():
		missing = [tool for tool in [mkfs[0]] + (['mount.ntfs-3g'] if fstype == 'ntfs-3g' else []) if not shutil.which(tool)]
		if missing:
			e1('probe', filesystem, f'not run: the VM has no {", ".join(missing)}')
			continue
		with contextlib.ExitStack() as mounted:
			try:
				mount_point = mounted.enter_context(loop_filesystem(str(tmp_path), filesystem, mkfs, fstype, size_mib, options))
			except subprocess.CalledProcessError as failure:
				e1('probe', filesystem, f'not made or mounted: {failure}')
				not_mounted.append(filesystem)
				continue
			job_vault = os.path.join(mount_point, 'job')
			os.makedirs(job_vault)
			names = rv.VaultNames(job_vault, False)
			e1('probe', filesystem, 'PC_NAME_MAX', names.limit, 'threshold', names.threshold)
			asked = dict(E1_PROBE_NAMES, **(E1_PROBE_COLON_NAMES if filesystem in E1_PROBE_COLON_REFUSED else {}))
			for label, name in asked.items():
				try:
					# None, taken; else the errno of its refusal (too long, or, from round 0.55.9's Q60, a name it cannot store)
					refusal = names.probe(name)
					answer = 'created' if refusal is None else f'refused: {errno.errorcode[refusal]}'
				except rv.JobFailure as failure:
					cause = failure.__cause__
					assert isinstance(cause, OSError) and cause.errno in errno.errorcode and str(failure).endswith(os.strerror(cause.errno)), failure
					answer = f'failed: {errno.errorcode[cause.errno]} ({failure})'
				e1('probe', filesystem, label, f'{len(name)} bytes', answer)
			answered.append(filesystem)
	assert not_mounted == [], f'not made or mounted: {not_mounted}'
	assert [filesystem for filesystem in ('ext4', 'f2fs', 'xfs', 'vfat') if filesystem not in answered] == []


# ---- round 0.55.9, Q60 (the user's answer, 2026-12-08, "Leave it out, warn (Recommended)"): names whose bytes are not UTF-8, backed up onto a
# vault on NTFS, through ntfs3 and through ntfs-3g, and onto a mergerfs pool with an NTFS disk. The VM gate's. Each step's outcome is printed
# as a Q60 line, which the gate's log keeps, before it is asserted

# a name of 8 bytes and one of 255 whose bytes are not UTF-8 (Latin-1's é), and a folder of such a name. 255 bytes, the most a name of the VM's
# own disk (ext4, NAME_MAX 255) can be, where the monitored folder is: a longer one, which E1's probe measured on each driver (300 bytes), can
# not be made there (Errno 36)
Q60_SHORT, Q60_LONG, Q60_FOLDER = os.fsdecode(b'caf\xe9.txt'), os.fsdecode(b'\xe9' * 255), os.fsdecode(b'd\xff')
# what each NTFS driver answered a create of a name of 300 bytes that is not UTF-8 in staging (E1's probe, the test VM's run of 2026-12-08),
# and of 8 bytes (this test's step (a), the same run)
Q60_REFUSALS = {'ntfs3': errno.EINVAL, 'ntfs-3g': errno.EILSEQ}


def q60(*parts):
	print('Q60', *(rv.shown(part) for part in parts), file=sys.__stdout__, flush=True)


def q60_lacking(*filesystems):
	"""
	What the VM lacks to make the filesystems of E1_PROBE_FILESYSTEMS on loop images, named, as the tests that make them skip for: each
	one's mkfs tool (and mount.ntfs-3g for ntfs-3g), mount and umount (which loop_filesystem() runs), root and CAP_SYS_ADMIN, as
	skip_lacking() asks (a skip at the VM gate is a failure; without CAP_SYS_ADMIN the mount errored instead of skipping).
	"""
	tools = []
	for filesystem in filesystems:
		mkfs, fstype = E1_PROBE_FILESYSTEMS[filesystem][:2]
		tools += [mkfs[0]] + (['mount.ntfs-3g'] if fstype == 'ntfs-3g' else [])
	return missing('mount', 'umount', *tools, scratch=False)


@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_q60_names_that_are_not_utf8_on_an_ntfs_vault(tmp_path, capsys, driver):
	# FAILS: on 0.55.8's reverberator.py in the test VM (2026-12-08) step (a) fails at the first version, on both drivers, with a traceback
	# ending OSError: [Errno 22] Invalid argument (ntfs3) and OSError: [Errno 84] Invalid or incomplete multibyte or wide character (ntfs-3g):
	# the short name is asked of nothing and its copy meets the driver's refusal. On c587acc (the same run) step (a) passed on both, V0
	# holding a.txt, b and b/c.txt with the short name's cause line (Invalid argument on ntfs3, Invalid or incomplete multibyte or wide
	# character on ntfs-3g); on 2b08ad0 (the test VM, 2026-12-09) all four steps passed on both drivers. A 64 MiB NTFS image made by
	# mkfs.ntfs, mounted through driver as the vault, the monitored folder on the VM's own disk, which takes any bytes: (a) a first version
	# with a.txt, b/c.txt and the short name: V0 holds a.txt and b/c.txt, the short one left out with its line; (b) a batch creating the long
	# name and a folder of such a name holding x, and changing a.txt and b/c.txt: the version holds both changes, the two left out, one line
	# each; (c) a file created in that folder beside a change of a.txt: the version holds the change, the new file's line; (d) a symlink whose
	# text is not UTF-8 (the short name as text) created beside a change of a.txt: the version holds the change, the link is left out with its
	# own line (the driver's answer to such a text ran in the test VM on 2026-12-09: cp's refusal gave the line). Each cannot-store line names the refusal the driver
	# gives (EINVAL on ntfs3, EILSEQ on ntfs-3g); every [ERROR] line of a step is a NOT BACKED UP line, and no probe folder is left in staging. A step a vault on NTFS fails for another reason fails here, with its Q60 line naming the step and the error (as the
	# daemon prints it). Since round 0.56 (spec section 20) step (a) holds no first-version line at error level either, as the fresh vault has
	# no staging folder before V0: on 0.55.9 and on Task 18's base 0fc82a6 step (a) fails there, on that line (reasoned, not run: the VM gate's)
	mkfs, fstype, size_mib, options = E1_PROBE_FILESYSTEMS[driver]
	lacking = q60_lacking(driver)
	if lacking:
		q60(driver, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	cause = cannot_store_line(Q60_REFUSALS[driver])
	def step(label, call, *args):
		try:
			result = shown_failure(call, *args)
		except AssertionError as failure:
			q60(driver, label, 'failed:', str(failure))
			raise
		q60(driver, label, 'ran')
		return result
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib, options) as vault_disk:
		job = e1_job(str(tmp_path), vault_disk, 'q60')
		q60(driver, 'vault PC_NAME_MAX', os.pathconf(vault_disk, 'PC_NAME_MAX'), 'monitored on', subprocess.run(['stat', '-f', '-c', '%T', job.monitor],
			capture_output=True, text=True).stdout.strip())
		at = lambda rel: os.path.join(job.monitor, rel)
		unprobed = SimpleNamespace(job_vault=job.job_vault)
		# (a)
		seed_monitor(job, {'a.txt': 'a', 'b/c.txt': 'c', Q60_SHORT: 's'})
		capsys.readouterr()
		step('(a) first version', run_backup, job)
		lines = name_lines(capsys, strict=True)
		q60(driver, '(a)', version_names(job, 0), lines)
		assert version_names(job, 0) == ['a.txt', 'b', 'b/c.txt'] and lines == {rv.shown(at(Q60_SHORT)): cause} and probe_folders_left(unprobed) == []
		# (b)
		write(at(Q60_LONG), 'l')
		os.makedirs(at(Q60_FOLDER))
		write(at(f'{Q60_FOLDER}/x'), 'x')
		write(at('a.txt'), 'a2')
		write(at('b/c.txt'), 'c2')
		versions = step('(b) a batch', watched, job, ('create', at(Q60_LONG)), ('create', at(Q60_FOLDER) + '/'), ('create', at(f'{Q60_FOLDER}/x')),
			('modify', at('a.txt')), ('modify', at('b/c.txt')))
		lines = name_lines(capsys, strict=True)
		q60(driver, '(b)', len(versions), version_names(job, 1) if len(versions) == 2 else None, lines)
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'b', 'b/c.txt'] and probe_folders_left(unprobed) == []
		assert read(os.path.join(versions[-1], 'a.txt')) == 'a2' and read(os.path.join(versions[-1], 'b', 'c.txt')) == 'c2'
		assert lines == {rv.shown(at(Q60_LONG)): cause, rv.shown(at(Q60_FOLDER)): cause}
		# (c)
		write(at(f'{Q60_FOLDER}/new'), 'n')
		write(at('a.txt'), 'a3')
		versions = step('(c) a create in the folder', watched, job, ('create', at(f'{Q60_FOLDER}/new')), ('modify', at('a.txt')))
		lines = name_lines(capsys, strict=True)
		q60(driver, '(c)', len(versions), lines)
		assert len(versions) == 3 and read(os.path.join(versions[-1], 'a.txt')) == 'a3' and lines == {rv.shown(at(f'{Q60_FOLDER}/new')): cause}
		assert probe_folders_left(unprobed) == []
		# (d)
		os.symlink(Q60_SHORT, at('l'))
		write(at('a.txt'), 'a4')
		versions = step('(d) a link whose text is not UTF-8', watched, job, ('create', at('l')), ('modify', at('a.txt')))
		lines = name_lines(capsys, strict=True)
		q60(driver, '(d)', len(versions), version_names(job, 3) if len(versions) == 4 else None, lines)
		assert len(versions) == 4 and read(os.path.join(versions[-1], 'a.txt')) == 'a4' and 'l' not in version_names(job, 3)
		assert lines == {rv.shown(at('l')): rv.LINK_UNSTORED} and probe_folders_left(unprobed) == []
		q60(driver, 'passed')


# the type the mount table names for each driver's disk, which the name rule reads on a pool (rv.NAMES_AS_UTF16): ntfs-3g's as fuseblk, with no
# subtype (run in the test VM on 2026-12-09: test_q60_a_name_that_is_not_utf8_on_a_pool_with_an_ntfs_disk asserts it before it goes on, and passed)
Q60_TYPES = {'ntfs3': b'ntfs3', 'ntfs-3g': b'fuseblk', 'ext4': b'ext4'}
# what each driver does with a name that is not UTF-8, as a literal and not read from the code under test (rv.NAMES_AS_UTF16): ntfs3 and ntfs-3g
# refuse it (the cannot-store line names the disk and its type), ext4 stores it
Q60_REFUSES = {'ntfs3': True, 'ntfs-3g': True, 'ext4': False}


def probe_entries(*disks):
	"""Each entry under disks whose name starts as the name rule's probe folder's does (rv.NAME_PROBE_PREFIX): none, as nothing probes on a pool."""
	return [os.path.join(root, name) for disk in disks for root, folders, files in os.walk(disk) for name in folders + files
		if name.startswith(rv.NAME_PROBE_PREFIX)]


@pytest.mark.skipif(not shutil.which('mergerfs') or not shutil.which('mkfs.ext4') or not shutil.which('fusermount3') or not os.path.exists('/dev/fuse'),
	reason='needs mergerfs, mkfs.ext4, fusermount3 and /dev/fuse')
@pytest.mark.parametrize('second', ['ntfs3', 'ntfs-3g', 'ext4'])
def test_q60_a_name_that_is_not_utf8_on_a_pool_with_an_ntfs_disk(tmp_path, capsys, second):
	# FAILS: on 2cbfe8e (the Q60 build's base) every case, the ext4 control too, failed before step (a), at the test's own cause line, with
	# AttributeError: module 'reverberator' has no attribute 'NAMES_AS_UTF16' (run in the test VM on 2026-12-09, this test's file as it was
	# then, which read that constant for the expected answer against that base's reverberator.py): the base has no such constant, so no case
	# reached step (a). The expected answer is now the literal Q60_REFUSES, so a base reaches step (a); no run of this version on 2cbfe8e
	# was made, and what step (a) does there is not known. On the commits between, reasoned, not run: on c587acc,
	# which asks nothing of a name that is not UTF-8 on a pool, the copy lands on the NTFS disk, first under ff, and fails every attempt there
	# (EINVAL on ntfs3, EILSEQ on ntfs-3g, as step (a) of the NTFS vault test met them on 0.55.8); from 5913a03 to 861e975, which asked each disk
	# by a probe written on it, the line's cause names the driver's error, not the disk and its type (the 'ext4' control passes on both).
	# A mergerfs pool of a disk of the parameter's filesystem, first, and an ext4 disk, under category.create=ff, so every new
	# name lands on the first disk; the job's vault on the pool, the monitored folder on the VM's own disk. The premise: the mount table
	# names the first disk's type as the name rule reads it (ntfs3, fuseblk for ntfs-3g, ext4), printed and asserted (run on 2026-12-09: ntfs-3g's
	# mount shows fuseblk). (a) a first version with a.txt and the short name: on a pool with an NTFS disk V0 holds a.txt alone and the name is left out
	# with the cannot-store line naming that disk and its type; on the control V0 holds both, with no line; (b) a batch changing a.txt and the
	# name: the same again, the version holding a.txt's change, and the name's on the control; (c) a symlink whose text is not UTF-8 (the
	# short name as text) created beside a change of a.txt: the version holds the change, and the link is left out with its own line from cp's
	# refusal on the NTFS disk (the driver's answer to such a text ran in the test VM on 2026-12-09), or kept on the control. Every
	# [ERROR] line of a step is a NOT BACKED UP line, and no entry of a probe's name is on either disk after each step. Each step prints a Q60
	# line. Since round 0.56 (spec section 20) that holds at step (a) too, with no first-version line at error level, as the fresh vault has no
	# staging folder before V0: on 0.55.9 and on Task 18's base 0fc82a6 step (a) fails there, on that line (reasoned, not run: the VM gate's)
	lacking = q60_lacking(second)
	label = f'pool {second}+ext4'
	if lacking:
		q60(label, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	base, pool = str(tmp_path), os.path.join(str(tmp_path), 'pool')
	with loop_filesystem(base, 'a', *E1_PROBE_FILESYSTEMS[second]) as a, loop_filesystem(base, 'b', *E1_FILESYSTEMS['ext4']) as b:
		first = os.path.realpath(a)
		fstype = rv.mount_fingerprint(rv.read_mount_table(), first)[4]
		q60(label, 'first disk', first, 'type', os.fsdecode(fstype))
		assert fstype == Q60_TYPES[second]
		cause = unstored_on_disk_line(os.fsdecode(fstype), first) if Q60_REFUSES[second] else None
		os.makedirs(pool)
		subprocess.run(['mergerfs', f'{a}:{b}', pool, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff')], check=True)
		try:
			job = e1_job(base, pool, 'q60pool')
			q60(label, 'pool PC_NAME_MAX', os.pathconf(pool, 'PC_NAME_MAX'), 'disks', [(disk, os.pathconf(disk, 'PC_NAME_MAX')) for disk in (a, b)])
			at = lambda rel: os.path.join(job.monitor, rel)
			def step(name, call, *args):
				try:
					result = shown_failure(call, *args)
				except AssertionError as failure:
					q60(label, name, 'failed:', str(failure))
					raise
				q60(label, name, 'ran')
				return result
			# (a)
			seed_monitor(job, {'a.txt': 'a', Q60_SHORT: 's'})
			capsys.readouterr()
			step('(a) first version', run_backup, job)
			lines = name_lines(capsys, strict=True)
			q60(label, '(a)', version_names(job, 0), lines)
			if cause is None:
				assert version_names(job, 0) == sorted(['a.txt', Q60_SHORT]) and lines == {}
			else:
				assert version_names(job, 0) == ['a.txt'] and lines == {rv.shown(at(Q60_SHORT)): cause}
			assert probe_entries(a, b) == []
			# (b)
			write(at('a.txt'), 'a2')
			write(at(Q60_SHORT), 's2')
			versions = step('(b) a batch', watched, job, ('modify', at('a.txt')), ('modify', at(Q60_SHORT)))
			lines = name_lines(capsys, strict=True)
			q60(label, '(b)', len(versions), version_names(job, 1) if len(versions) == 2 else None, lines)
			assert len(versions) == 2 and read(os.path.join(versions[-1], 'a.txt')) == 'a2' and probe_entries(a, b) == []
			if cause is None:
				assert read(os.path.join(versions[-1], Q60_SHORT)) == 's2' and lines == {}
			else:
				assert version_names(job, 1) == ['a.txt'] and lines == {rv.shown(at(Q60_SHORT)): cause}
			# (c)
			os.symlink(Q60_SHORT, at('l'))
			write(at('a.txt'), 'a3')
			versions = step('(c) a link whose text is not UTF-8', watched, job, ('create', at('l')), ('modify', at('a.txt')))
			lines = name_lines(capsys, strict=True)
			q60(label, '(c)', len(versions), version_names(job, 2) if len(versions) == 3 else None, lines)
			assert len(versions) == 3 and read(os.path.join(versions[-1], 'a.txt')) == 'a3' and probe_entries(a, b) == []
			if cause is None:
				assert os.readlink(os.path.join(versions[-1], 'l')) == Q60_SHORT and lines == {}
			else:
				assert 'l' not in version_names(job, 2) and lines == {rv.shown(at('l')): rv.LINK_UNSTORED}
			q60(label, 'passed')
		finally:
			subprocess.run(['fusermount3', '-u', '-z', pool], check=True)


# ---- round 0.56, spec section 3 (the tests file's section 3, VM): off a pool, on a vault on NTFS mounted with windows_names (ntfs3's option,
# ntfs-3g's -o windows_names, on a loop device so its mount shows fuseblk), a name of a class NTFS reserves is left out with the cannot-store
# line, one probe a batch for each class; without the option every name is backed up. The VM gate's (Task 24). Each step prints an N1 line,
# which the gate's log keeps, before it is asserted, and so does each probe, with its time (Task 24's measurement of the probe on NTFS)

# the names both drivers refused with the option in the test VM (N1, 2026-12-09, and round 0.56's Step 0, 2026-12-13, at create and mkdir):
# each reserved character, each of the 31 control characters, a last dot or space, and each device name, alone or with an extension, in any case
N1_REFUSED = ([f'a{c}b' for c in '"*:<>?\\|'] + [f'a{chr(c)}' for c in range(1, 32)] + ['a.', 'a ', 'a..', 'a. ']
	+ ['CON', 'PRN', 'AUX', 'NUL', *(f'COM{n}' for n in range(1, 10)), *(f'LPT{n}' for n in range(1, 10)), 'con.txt', 'com1.txt', 'LPT9.txt'])
# and the names both took with it (the same runs): names like a device name that are none, the superscript forms, the console names, a first
# space or dot, DEL. 'CON .txt' and 'a\x7f' rest on N1's record in the spec, Step 0's log has no row for them. CONIN$ and conin$ are both here:
# the VM created both in one folder, on both drivers, and listdir showed both (Task 24's probe P7: "CONIN$ and conin$ do not collide"; the
# pairs CONOUT$ and conout$, CLOCK$ and clock$ were measured the same way, and no other names), so a folding of case does not make those pairs
# one (the wave's re-review, t14 F1: a theory that they would had taken conin$ out)
N1_TAKEN = ['COM0', 'LPT0', 'COM0.txt', 'CONx', 'CON1', 'COM10', 'LPT10', 'CON .txt', 'a.con', 'x-CON', ' a', '.a', 'a.b', 'a\x7f',
	'COM¹', 'COM²', 'COM³', 'LPT¹', 'LPT²', 'LPT³', 'COM¹.txt', 'CONIN$', 'CONOUT$', 'conin$', 'CLOCK$']
# what each class's probe asks (spec section 3), as a batch meeting all five asks them, sorted
N1_CLASS_PROBES = sorted(['a:b', 'a\\b', 'a\x01', 'a.', 'CON'])


def n1(*parts):
	print('N1', *(rv.shown(part) for part in parts), file=sys.__stdout__, flush=True)


def timed_probes(monkeypatch, label) -> list:
	'''The names VaultNames.probe() asks the vault about (not those it answers from answers), as str, each printed as an N1 line with its time.'''
	asked, real = [], rv.VaultNames.probe
	def probe(self, name):
		fresh, start = name not in self.answers, time.perf_counter_ns()
		answer = real(self, name)
		if fresh:
			took = time.perf_counter_ns() - start
			asked.append(os.fsdecode(name))
			n1(label, 'probe', os.fsdecode(name), 'taken' if answer is None else errno.errorcode.get(answer, answer), f'{took / 1e6:.3f} ms')
		return answer
	monkeypatch.setattr(rv.VaultNames, 'probe', probe)
	return asked


@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_n1s_names_are_left_out_on_ntfs_with_windows_names(tmp_path, capsys, monkeypatch, driver):
	# FAILS (reasoned, not run): on 0.55.9 (68ffb80), which asks nothing of a name of valid UTF-8 within the threshold, step (a) fails at the
	# first version on both drivers with a raw OSError: [Errno 22] Invalid argument out of finish_copies() (the rename of a reserved name's copy
	# into place, replace_entry()), as the container's stand-in made it fail on 4f13afe (its code is Task 9's base, 8ad9d21, which differs by
	# docs alone). A 64 MiB NTFS image made by mkfs.ntfs,
	# mounted through driver with windows_names as the vault (ntfs-3g on a loop device, so the table names its mount fuseblk: the premise,
	# printed and asserted), the monitored folder on the VM's own disk, which takes any name: (a) a first version of N1_REFUSED, N1_TAKEN and
	# ok holds N1_TAKEN and ok, each of N1_REFUSED left out with the cannot-store line (EINVAL on both drivers, Step 0), each class asked once;
	# (b) a batch making a folder d:e holding f, a folder g holding CON.txt and h, and changing ok holds the change, g and g/h, d:e and g/CON.txt
	# left out with their lines, the two classes met asked once. Every [ERROR] line of a step is a NOT BACKED UP line (since round 0.56's spec
	# section 20 a fresh vault's first-version line is at the default level), and no probe folder is left in staging
	mkfs, fstype, size_mib, _ = E1_PROBE_FILESYSTEMS[driver]
	lacking = q60_lacking(driver)
	if lacking:
		n1(driver, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	cause = cannot_store_line(errno.EINVAL)
	asked = timed_probes(monkeypatch, driver)
	# a line for each name left out, and not for the first 20 of a cause alone
	monkeypatch.setattr(rv, 'RESTORE_SUMMARY_LINES', 1000)
	def step(label, call, *args):
		try:
			result = shown_failure(call, *args)
		except AssertionError as failure:
			n1(driver, label, 'failed:', str(failure))
			raise
		n1(driver, label, 'ran')
		return result
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib, 'windows_names') as vault_disk:
		mounted = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		n1(driver, 'vault type', os.fsdecode(mounted))
		assert mounted == Q60_TYPES[driver]
		job = e1_job(str(tmp_path), vault_disk, 'n1')
		at = lambda rel: os.path.join(job.monitor, rel)
		unprobed = SimpleNamespace(job_vault=job.job_vault)
		# (a)
		seed_monitor(job, {**{name: name for name in N1_REFUSED + N1_TAKEN}, 'ok': 'ok'})
		capsys.readouterr()
		step('(a) first version', run_backup, job)
		lines = name_lines(capsys, strict=True)
		n1(driver, '(a)', version_names(job, 0), sorted(lines), asked)
		assert version_names(job, 0) == sorted(N1_TAKEN + ['ok']) and lines == {rv.shown(at(name)): cause for name in N1_REFUSED}
		assert sorted(asked) == N1_CLASS_PROBES and probe_folders_left(unprobed) == []
		asked.clear()
		# (b)
		os.makedirs(at('d:e'))
		write(at('d:e/f'), 'f')
		os.makedirs(at('g'))
		write(at('g/CON.txt'), 'c')
		write(at('g/h'), 'h')
		write(at('ok'), 'ok2')
		versions = step('(b) a batch', watched, job, ('create', at('d:e') + '/'), ('create', at('d:e/f')), ('create', at('g') + '/'),
			('create', at('g/CON.txt')), ('create', at('g/h')), ('modify', at('ok')))
		lines = name_lines(capsys, strict=True)
		n1(driver, '(b)', len(versions), version_names(job, 1) if len(versions) == 2 else None, sorted(lines), asked)
		assert len(versions) == 2 and version_names(job, 1) == sorted(N1_TAKEN + ['g', 'g/h', 'ok']) and read(os.path.join(versions[-1], 'ok')) == 'ok2'
		assert lines == {rv.shown(at('d:e')): cause, rv.shown(at('g/CON.txt')): cause}
		assert sorted(asked) == ['CON', 'a:b'] and probe_folders_left(unprobed) == []
		n1(driver, 'passed')


@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_without_windows_names_every_name_but_a_backslash_on_ntfs3_is_backed_up(tmp_path, capsys, monkeypatch, driver):
	# FAILS: [ntfs3] 0.56 backs a\b up at step (a) (this test run on 0.56 in the test VM, 2026-12-17: a\b in V0), with no line (the same run: no line printed; round
	# 0.56's VM red R1: ntfs3 reads a backslash in the vault's own links back as a slash, measured 3 of 3).
	# pin: [ntfs-3g] passes on 0.56, which backs every name up, as here: ntfs-3g keeps a link's text (V-R1).
	# Round 0.56.1, spec section 3 [Q102 (a)]; this test was test_without_windows_names_every_name_is_backed_up, whose run on 0.55.9 (Task 24's
	# VM session, 2026-12-14) failed at step (a) on the first-version line alone, logged at error level there. N1 found both drivers taking
	# every name without the option (Step 0 ran ntfs3 so again). The same image and driver as above, mounted with no option: (a) a first
	# version of N1_REFUSED, N1_TAKEN and ok holds them all but, on ntfs3, a\b (of N1_REFUSED), left out with the backslash line (its class's
	# probe taken first), and no other line; (b) a batch changing ok, a:b and con.txt (a\b is not among them) holds the three changes, with no
	# line. The probes asked are printed, not asserted. Every [ERROR] line of a step is a NOT BACKED UP line (a fresh vault's first-version line
	# is at the default level since round 0.56's spec section 20)
	mkfs, fstype, size_mib, options = E1_PROBE_FILESYSTEMS[driver]
	lacking = q60_lacking(driver)
	if lacking:
		n1(driver, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	label = f'{driver} without windows_names'
	asked = timed_probes(monkeypatch, label)
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib, options) as vault_disk:
		# the premise, as the test above asserts it: with another type the head would never run its NTFS branch, and the pin would pass untested
		mounted = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		n1(label, 'vault type', os.fsdecode(mounted))
		assert mounted == Q60_TYPES[driver]
		job = e1_job(str(tmp_path), vault_disk, 'n1')
		at = lambda rel: os.path.join(job.monitor, rel)
		every = N1_REFUSED + N1_TAKEN + ['ok']
		# what ntfs3 reads back slashed in the vault's links (round 0.56's VM red R1), as a literal: never read from the code under test
		left_out = ['a\\b'] if driver == 'ntfs3' else []
		seed_monitor(job, {name: name for name in every})
		capsys.readouterr()
		shown_failure(run_backup, job)
		lines = name_lines(capsys, strict=True)
		n1(label, '(a)', len(version_names(job, 0)), sorted(lines), asked)
		assert version_names(job, 0) == sorted(set(every) - set(left_out))
		assert lines == {rv.shown(at(name)): BACKSLASH_LINE for name in left_out}
		for name in ('ok', 'a:b', 'con.txt'):
			write(at(name), name + '2')
		versions = shown_failure(watched, job, *(('modify', at(name)) for name in ('ok', 'a:b', 'con.txt')))
		lines = name_lines(capsys, strict=True)
		n1(label, '(b)', len(versions), sorted(lines), asked)
		assert len(versions) == 2 and all(read(os.path.join(versions[-1], name)) == name + '2' for name in ('ok', 'a:b', 'con.txt')) and lines == {}
		n1(label, 'passed')


@pytest.mark.skipif(not shutil.which('mergerfs') or not shutil.which('mkfs.ext4') or not shutil.which('fusermount3') or not os.path.exists('/dev/fuse'),
	reason='needs mergerfs, mkfs.ext4, fusermount3 and /dev/fuse')
def test_a_backslash_name_on_a_real_pool_with_an_ntfs3_disk_is_left_out_naming_it(tmp_path, capsys):
	# FAILS: 0.56 backs a\b up on the ntfs3 disk, first under ff (run on 0.56 in the test VM, 2026-12-17: V0 held a.txt and a\b), with no line
	# (the same run: no line printed; round 0.56's VM red R1 measured the read-back off a pool).
	# Round 0.56.1, spec section 3 [Q102 (a)]: a mergerfs pool (2.42.0) of an ntfs3 disk, first, and an ext4 disk, under category.create=ff, so
	# every new name lands on the ntfs3 disk, made as test_q60_a_name_that_is_not_utf8_on_a_pool_with_an_ntfs_disk makes it; the job's vault on
	# the pool, the monitored folder on the VM's own disk. The premise: the mount table types the first disk ntfs3, printed and asserted. V0 of
	# a.txt and a\b holds a.txt alone, a\b left out with the backslash line naming the ntfs3 disk; every [ERROR] line is a NOT BACKED UP line,
	# and no entry of a probe's name is on either disk (nothing is written to ask). Each step prints a Q60 line
	lacking = q60_lacking('ntfs3')
	label = 'pool ntfs3+ext4, a backslash'
	if lacking:
		q60(label, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	base, pool = str(tmp_path), os.path.join(str(tmp_path), 'pool')
	with loop_filesystem(base, 'a', *E1_PROBE_FILESYSTEMS['ntfs3']) as a, loop_filesystem(base, 'b', *E1_FILESYSTEMS['ext4']) as b:
		first = os.path.realpath(a)
		fstype = rv.mount_fingerprint(rv.read_mount_table(), first)[4]
		q60(label, 'first disk', first, 'type', os.fsdecode(fstype))
		assert fstype == b'ntfs3'
		os.makedirs(pool)
		subprocess.run(['mergerfs', f'{a}:{b}', pool, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff')], check=True)
		try:
			job = e1_job(base, pool, 'r1pool')
			at = lambda rel: os.path.join(job.monitor, rel)
			seed_monitor(job, {'a.txt': 'a', 'a\\b': 'b'})
			capsys.readouterr()
			try:
				shown_failure(run_backup, job)
			except AssertionError as failure:
				q60(label, '(a) first version failed:', str(failure))
				raise
			lines = name_lines(capsys, strict=True)
			q60(label, '(a)', version_names(job, 0), lines)
			assert version_names(job, 0) == ['a.txt'] and lines == {rv.shown(at('a\\b')): f"{BACKSLASH_LINE}, on the pool's disk {first}"}
			assert probe_entries(a, b) == []
			q60(label, 'passed')
		finally:
			subprocess.run(['fusermount3', '-u', '-z', pool], check=True)


@pytest.mark.parametrize('windows', ['windows_names', 'no_option'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_a_link_whose_text_holds_a_backslash_on_real_ntfs(tmp_path, capsys, driver, windows):
	# FAILS: [ntfs3-*] 0.56 keeps l reading x/y (V-R1, measured), and so makes a version at each full comparison (reasoned from the row the
	# slashed text gives, not run).
	# pin: [ntfs-3g-*] passes on 0.56: ntfs-3g keeps a link's text with and without windows_names (V-R1).
	# Round 0.56.1, spec section 3, the link read-back [Q102 (a)]. A 64 MiB NTFS image made by mkfs.ntfs, mounted through driver with
	# windows_names or with no option as the vault (ntfs-3g on a loop device, so the table names its mount fuseblk: the premise, printed and
	# asserted), the monitored folder on the VM's own disk: V0 of ok and l -> x\y. On ntfs3, with the option and without, V0 holds ok alone, l
	# left out with LINK_READ_BACK_LINE, and a full comparison then makes no version (the drop-out probe reads its probe link back), l's line
	# again; on ntfs-3g V0's l reads x\y, no line (no full comparison asserted there: without -o permissions it makes a version by Q97 (a)'s
	# limitation, "On ntfs-3g mounted without permissions, a mode or an owner is not kept"). Every [ERROR] line of a step is a NOT BACKED UP
	# line. Each step prints a Q60 line. The full comparison runs at the daemon's margin of 10 s (round 0.56.2, spec section 7: the margin 0 this
	# test once set had no reason but ntfs3's own names), so it compares the extended attributes of the monitored ok, which the seed made
	# just before the matched time (full_comparison() takes that time before the backup that makes V0, so V0's copy of ok is newer than the
	# window; compare_entry() tests the monitored entry's ctime against it): it now also pins that ntfs3's own names ($LXUID, $LXGID, $LXMOD) make no version there; its [ntfs3-*] cases fail on
	# 0.56.1 at the full comparison's assertion, a version of attribute rows for ok (V-LX: 0.56.1 compared those names as the entry's own)
	mkfs, fstype, size_mib, default = E1_PROBE_FILESYSTEMS[driver]
	label = f'{driver} {windows}, a link whose text holds a backslash'
	lacking = q60_lacking(driver)
	if lacking:
		q60(label, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib, 'windows_names' if windows == 'windows_names' else default) as vault_disk:
		mounted = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		q60(label, 'vault type', os.fsdecode(mounted))
		assert mounted == Q60_TYPES[driver]
		job = e1_job(str(tmp_path), vault_disk, 'r1link')
		link = os.path.join(job.monitor, 'l')
		seed_monitor(job, {'ok': 'ok'})
		os.symlink('x\\y', link)
		capsys.readouterr()
		versions = full_comparison(job)
		lines = name_lines(capsys, strict=True)
		copy = os.path.join(versions[0], 'l')
		q60(label, 'V0', version_names(job, 0), lines, os.readlink(copy) if os.path.lexists(copy) else None)
		if driver == 'ntfs-3g':
			assert version_names(job, 0) == ['l', 'ok'] and os.readlink(copy) == 'x\\y' and lines == {}
			q60(label, 'passed')
			return
		assert version_names(job, 0) == ['ok'] and lines == {rv.shown(link): LINK_READ_BACK_LINE}
		now = full_comparison(job)
		lines = name_lines(capsys, strict=True)
		q60(label, 'full comparison', len(now) - len(versions), 'versions', lines)
		assert now == versions and lines == {rv.shown(link): LINK_READ_BACK_LINE}
		q60(label, 'passed')


# ---- round 0.56, spec section 4 (Q66 (d), the user's answer of 2026-12-09, and Q65 (iii), chief's decision): off a pool, a name of a class NTFS
# reserves, held from before windows_names, stops each attempt that writes it anew with the plain line, until the way out (the vault mounted
# without the option for one backup that records its delete). The VM gate's (Task 24 step 8), not run in the container

@pytest.mark.parametrize('kind', ['file', 'folder'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_a_held_reserved_name_off_a_pool_and_its_way_out(tmp_path, capsys, driver, kind):
	# FAILS (reasoned, not run): on 0.55.9 (68ffb80) ok's change fails at the hand-over's forward link of a:b with a raw OSError: [Errno 22]
	# Invalid argument and a traceback, as the container's stand-in made it fail on 471f9ca, Task 10's base
	# (test_a_held_reserved_name_off_a_pool_gives_the_line). Not run here: the VM gate's. A 64 MiB NTFS image made by mkfs.ntfs, mounted through
	# driver without windows_names as the vault (ntfs-3g on a loop device, so its mount is typed fuseblk), the monitored folder on the VM's own
	# disk: V0 holds a:b (a file, or a folder holding x) beside ok. Mounted again with windows_names: ok's change fails with the plain line naming
	# a:b (Invalid argument on both drivers, N1), no traceback, no version, at the next attempt too (the stop; the delete of a:b is not recorded
	# while the option is on, as the name rule leaves it out off a pool). The way out: mounted without the option for one backup that records
	# a:b's delete, which commits, the newest version without a:b; then with it again, ok's change commits. check_vault() and wrong_lists() give
	# no line
	from tests import version_view_ground_truth as view_truth
	from tests.test_long_paths import an_attempt, remove, stopped_with
	from tests.vault_oracle import check_vault, snapshot_tree
	mkfs, fstype, size_mib, _ = E1_PROBE_FILESYSTEMS[driver]
	lacking = q60_lacking(driver)
	if lacking:
		n1(driver, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib) as vault_disk:
		image = os.path.join(str(tmp_path), 'vault.img')
		def mounted(options):
			# the same image mounted again on its loop device, with options or none
			subprocess.run(['umount', vault_disk], check=True)
			subprocess.run(['mount', '-t', fstype, '-o', f'loop,{options}' if options else 'loop', image, vault_disk], check=True)
		job = e1_job(str(tmp_path), vault_disk, 'held')
		seed_monitor(job, {'ok': 'ok', **({'a:b': 'r'} if kind == 'file' else {'a:b/x': 'x'})})
		shown_failure(run_backup, job)
		assert 'a:b' in version_names(job, 0)
		expected = {0: snapshot_tree(job.monitor)}
		mounted('windows_names')
		vault_type = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		n1(driver, 'held a:b', 'vault type', os.fsdecode(vault_type))
		# the premise: the loop device is what types ntfs-3g's mount fuseblk, and with another type the line would not be tested on NTFS
		assert vault_type == Q60_TYPES[driver]
		write(os.path.join(job.monitor, 'ok'), 'ok2')
		for _ in range(2):
			stopped_with(job, capsys, 'a:b')
		mounted('')
		remove(os.path.join(job.monitor, 'a:b'))
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None and 'a:b' not in version_names(job, 1), reason
		expected[1] = snapshot_tree(job.monitor)
		mounted('windows_names')
		write(os.path.join(job.monitor, 'ok'), 'ok3')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, reason
		expected[2] = snapshot_tree(job.monitor)
		rv.get_vault_info(job.job_vault)
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		n1(driver, 'held a:b', 'passed')


# ---- round 0.56.1, spec section 2 [Q96 (a), chief's decision of 2026-12-15; Q97 (a), the user's answer of 2026-12-15]: a monitored time is
# compared with a vault time at the vault's time unit, by the type of the vault's mount (100 ns on ntfs3, and on fuseblk, as ntfs-3g on a loop
# device shows), so a vault on NTFS makes no version at a full comparison that finds nothing. The VM gate's (round 0.56.1's Task 19 step 6),
# not run in the container; V-N1's eight cases ran again in the test VM, 2026-12-20, passing on 0.56.1 and on the branch (c94a676's code, reverted after by 345fe8f, and
# tests), there 20 runs of 20, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 5). Each step prints a T9 line, which the gate's log keeps, before it is asserted. Full comparisons run at margin 0
# (VERIFY_CTIME_MARGIN_SECONDS 0, each one's matched time recorded), as V-N1 is specified, so no extended attribute is compared by a ctime the
# test's own chown or utime gave. ntfs3's own attributes ($LXUID, $LXGID and $LXMOD: the three the 2026-12-17 run listed, an entry's owner, group
# and mode) are compared by no release from round 0.56.2 on (spec section 7: a name without a kernel namespace is a driver's own): the steps
# that showed what 0.56.1 made of them, which printed and asserted only their premise then, now assert what they find (V-N1's listing of the
# attribute names, a pin of its premise; the move into a new folder, linked; the full comparison after a batch in its two cases, no version), and
# the move and the full comparison's matched_time_carried case fail on 0.56.1. The ntfs-3g case of the pre-1970 test prints what it finds and
# asserts one version for each full comparison (the known limitation, Q109 (a): each comparison makes a version, as on 0.56.1), so a pass
# of it says that the limitation holds and no more, and it does not fail on 0.56 either

# V-N1's vaults, as (E1_PROBE_FILESYSTEMS' key, mount options past loop): ntfs3 with and without windows_names, ntfs-3g with permissions (without
# it: test_ntfs_3g_without_permissions_keeps_the_mounts_mode_and_owner_and_says_nothing), ext4 the control
T9_VAULTS = {'ntfs3': ('ntfs3', ''), 'ntfs3_windows_names': ('ntfs3', 'windows_names'), 'ntfs-3g_permissions': ('ntfs-3g', 'permissions'),
	'ext4': ('ext4', '')}
# the owner and group of the monitored files root does not own: nobody, uid and gid 65534
NOBODY = 65534


def t9(*parts):
	print('T9', *parts, file=sys.__stdout__, flush=True)


@contextlib.contextmanager
def t9_vault(tmp_path, label, name):
	"""
	A job (e1_job(), of name) whose vault is a new filesystem of T9_VAULTS' label (or of E1_PROBE_FILESYSTEMS' label, with no option) on a loop
	device (loop_filesystem()), the monitored folder on the VM's own disk; it skips for the tools the VM lacks (q60_lacking()). The type the table
	names its mount is printed and asserted (Q60_TYPES: ntfs-3g's fuseblk), the premise: with another type the unit is not the one under test.
	"""
	filesystem = T9_VAULTS.get(label, (label, ''))[0]
	lacking = q60_lacking(filesystem)
	if lacking:
		t9(label, f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with loop_filesystem(str(tmp_path), 'vault', *t9_made(label)) as vault_disk:
		mounted = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		t9(label, 'vault type', os.fsdecode(mounted))
		assert mounted == Q60_TYPES[filesystem]
		yield e1_job(str(tmp_path), vault_disk, name)


def t9_made(label) -> tuple:
	"""
	What a filesystem of T9_VAULTS' label (or of E1_PROBE_FILESYSTEMS' label, with no option) is made and mounted with, loop_filesystem()'s
	(mkfs, fstype, size_mib, options): E1_PROBE_FILESYSTEMS' row, the label's options after its own, and ext4 with 256-byte inodes.
	"""
	filesystem, options = T9_VAULTS.get(label, (label, ''))
	mkfs, fstype, size_mib, default = E1_PROBE_FILESYSTEMS[filesystem]
	if filesystem == 'ext4':
		# the control keeps ns: 256-byte inodes, as an older mke2fs gives an image this small 128-byte ones (from memory, not checked), which
		# keep whole seconds (measured in the test VM, 2026-12-17, on ext2 and ext4 made with -I 128; V-N1 asserts the read-back time)
		mkfs = [*mkfs, '-I', '256']
	return mkfs, fstype, size_mib, ','.join(option for option in (default, options) if option)


def full_comparison(job, **options) -> list:
	"""
	One full comparison, or a first version (run_backup() with no entries, its matched time recorded): the committed versions. The margin is the
	test's: the daemon's VERIFY_CTIME_MARGIN_SECONDS (10 s) unless the test sets it (the round 0.56.1 tests below set 0).
	"""
	return shown_failure(run_backup, job, matched_since=time.time_ns(), **options)


@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
@pytest.mark.parametrize('vault', list(T9_VAULTS))
def test_an_ntfs_vault_makes_no_version_at_a_full_comparison_on_each_driver(tmp_path, capsys, monkeypatch, vault, osa):
	# FAILS: [ntfs3-*] [ntfs3_windows_names-*] [ntfs-3g_permissions-*] 0.56 makes a version at each full comparison, every file modified (L1,
	# measured in the test VM on 2026-12-14 on both drivers, 0.55.9 the same: the copy's time cut to 100 ns). pin: [ext4-osa] [ext4-no_osa] the
	# control, which keeps ns: no version on 0.56 either.
	# V-N1: L1's shape (a, owned by root, b by nobody, 65534, and d/c, each and d with an mtime ending ...123456789) on a vault of each driver on a
	# loop device, Only Sync Attributes on and off: V0, then five full comparisons make no version. V0's read-back time of a and owner of b are
	# printed, and so are each copy's owner, group and mode, asserted equal to its monitored entry's (a premise); every [ERROR] line is a NOT
	# BACKED UP line. The attribute names V0's a and d list, the monitored entry's and the copy's, are printed too, before the time's and the
	# owner's premise asserts, so a premise that fails still records the names, and asserted after them as the premise spec section 7 measures
	# (a pin, round 0.56.2: ntfs3's copy lists its three own names, $LXGID, $LXMOD and $LXUID, the monitored entry none; ntfs-3g with permissions
	# and ext4 none). No batch runs between the comparisons: this pins the time, and ntfs3's own attributes, which a batch that records no
	# matched time before a full comparison would compare on 0.56.1, are test_a_full_comparison_after_a_batch_on_real_ntfs3_makes_no_version's
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, vault, 'vn1') as job:
		l1_tree(job)
		os.chown(os.path.join(job.monitor, 'b'), NOBODY, NOBODY)
		capsys.readouterr()
		versions = full_comparison(job, only_sync_attributes=osa)
		a, b = (os.lstat(os.path.join(versions[0], rel)) for rel in ('a', 'b'))
		t9(vault, osa, 'V0: a read back', a.st_mtime_ns, 'monitored', L1_MTIME_NS, 'b owned by', b.st_uid, b.st_gid)
		# printed before any premise's assert (Task 19 keeps the line), so a premise that fails still leaves the names: the extended attribute
		# names listed for a and d, the monitored entry's then V0's copy's (an OSError's errno name where the listing is refused)
		def listed(path):
			try:
				return sorted(os.listxattr(path, follow_symlinks=False))
			except OSError as e:
				return errno.errorcode.get(e.errno, e.errno)
		names = {rel: [listed(os.path.join(top, rel)) for top in (job.monitor, versions[0])] for rel in ('a', 'd')}
		t9(vault, osa, 'V0: extended attribute names listed, monitored then copy:', names)
		# the premise: NTFS cuts the copy's time to 100 ns (L1), the control keeps it
		assert a.st_mtime_ns == (L1_MTIME_NS if vault == 'ext4' else L1_MTIME_NS // 100 * 100)
		# the premise too: each copy holds its monitored entry's owner and mode (a root's, b nobody's, d and d/c), as a copy that lost either
		# would read below as a failure of the unit
		own = {rel: [(st.st_uid, st.st_gid, oct(st.st_mode & 0o7777)) for st in (os.lstat(os.path.join(top, rel)) for top in (job.monitor, versions[0]))]
			for rel in ('a', 'b', 'd', 'd/c')}
		t9(vault, osa, 'V0: owner, group and mode, monitored then copy:', own)
		assert all(monitored == copy for monitored, copy in own.values()), own
		# the premise spec section 7 measures (a pin): ntfs3's copy lists its own three names, which the daemon never compares, and
		# a and d list none else (asserted for a and d only: b and d/c are not listed here). A listing premise alone: at margin 0 a full comparison's window is V0's own start, every monitored entry's ctime is before it
		# (l1_tree's utime and the test's own chown of b), so the five full comparisons below compare no attribute, and show nothing of what these names do to a
		# version; test_a_full_comparison_after_a_batch_on_real_ntfs3_makes_no_version is the test that does
		assert names == {rel: [[], ['$LXGID', '$LXMOD', '$LXUID'] if vault.startswith('ntfs3') else []] for rel in ('a', 'd')}, names
		for n in range(1, 6):
			now = full_comparison(job, only_sync_attributes=osa)
			t9(vault, osa, f'full comparison {n}:', len(now) - len(versions), 'versions', changes(now[-1]) if now != versions else [])
			assert now == versions
		name_lines(capsys, strict=True)
		t9(vault, osa, 'passed')


@pytest.mark.parametrize('vault', ['ntfs3', pytest.param('ntfs-3g_permissions', id='ntfs-3g_permissions_a_version_each_time')])
def test_a_time_before_1970_on_each_ntfs_driver_makes_no_version(tmp_path, capsys, monkeypatch, vault):
	# FAILS: [ntfs3] 0.56 makes a version (V1) at the first full comparison after V0 (the copy's cut time; run in the test VM, 2026-12-17, where the test failed
	# there, so a later one's is by the code). pin: [ntfs-3g_permissions_a_version_each_time] a known
	# limitation's: each full comparison makes a version, as on 0.56.1 (passes there, by the measured run below), run in Task 19 step 8 of
	# round 0.56.2; the id was ntfs-3g_permissions_recorded_not_asserted until round 0.56.2 (spec section 18): until then that case
	# asserted its premise alone, and it asserts one version for each full comparison now.
	# Review Focus 3 on each driver: one file, old, its mtime -123456789 ns, its copy's read-back time printed and asserted. [ntfs3]: a floor
	# cut, -123456800 (to 100 ns), which times_differ() keeps in the monitored time's unit, as the container's stand-in cuts it (a cut toward
	# zero, -123456700, would make a version at each full comparison); V0, then three full comparisons make no version (the floor measured in
	# the test VM, 2026-12-17: old's copy read back -123456800, one value; that it is ntfs3's conversion of a normalized timespec, tv_nsec never
	# negative, is reasoned, not run). [ntfs-3g_permissions]: ntfs-3g reads a time before 1970 that is not a whole second back toward zero, to
	# the second (its ntfs2timespec() in include/ntfs-3g/ntfstime.h, read from its source as of its release 2026.12.17 and that function
	# compiled alone: -1.5 s gives -1 s, so not a clamp to 0; not run on a mount beyond the one value below), so old's copy reads back 0 and
	# each of the three full comparisons makes one version (measured in the test VM, 2026-12-17, on 0.56 and on round 0.56.1's code alike:
	# read back 0, and one version at each of three full comparisons); a known limitation (Q109 (a), chief's decision, 2026-12-17;
	# docs/limitations.md, "On a vault on NTFS or a CIFS share, a change inside one 100-ns unit is not found")
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, vault, 'old') as job:
		l1_tree(job, {'old': 'o'}, mtime_ns=-123456789)
		capsys.readouterr()
		versions = full_comparison(job)
		name_lines(capsys, strict=True)
		copy = os.path.join(versions[0], 'old')
		# the premise: V0 holds old (a refused or mangled copy would fail the lstat below with FileNotFoundError, which says nothing of the daemon)
		assert os.path.lexists(copy), f'old is not in {versions[0]}'
		read_back = os.lstat(copy).st_mtime_ns
		t9(vault, 'before 1970: old read back', read_back, 'monitored', -123456789)
		# ntfs3 floors to 100 ns; ntfs-3g cuts toward zero, to the whole second
		assert read_back == (-123456800 if vault == 'ntfs3' else 0), read_back
		seen = versions
		for n in range(1, 4):
			now = full_comparison(job)
			t9(vault, 'before 1970:', f'full comparison {n}:', len(now) - len(seen), 'versions')
			if vault == 'ntfs3':
				assert now == versions
			else:
				assert len(now) == len(seen) + 1, f'full comparison {n}: {len(now) - len(seen)} versions where one is the known limitation\'s'
			seen = now


def test_a_job_vault_reached_through_a_link_onto_real_ntfs3_takes_its_unit(tmp_path, monkeypatch):
	# FAILS: 0.56 makes a version at each full comparison (the copy's cut time).
	# Review Focus 2's twin on a real ntfs3 mount: the job's Vault Path a link on the VM's own disk to a folder on the mount (/backup ->
	# <mount>/backup, a common way to name a vault), so the unit comes from the mount holding the vault's real path: V0 of L1's shape, then three
	# full comparisons make no version
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, 'ntfs3', 'rf2') as on_mount:
		link = os.path.join(str(tmp_path), 'backup')
		os.symlink(on_mount.vault, link)
		job = on_mount._replace(vault=link, job_vault=os.path.join(link, on_mount.job_name))
		l1_tree(job)
		versions = full_comparison(job)
		t9('ntfs3', 'through a link: V0 at', os.path.realpath(versions[0]))
		assert os.path.realpath(versions[0]).startswith(os.path.realpath(on_mount.vault) + '/')
		for n in range(1, 4):
			now = full_comparison(job)
			t9('ntfs3', 'through a link:', f'full comparison {n}:', len(now) - len(versions), 'versions')
			assert now == versions


def test_only_sync_attributes_on_real_ntfs3_keeps_the_inode_at_a_chmod(tmp_path, monkeypatch):
	# FAILS: 0.56 copies a, a new inode: the attrib branch's record_vouches() and same_contents() compare the copy's cut time exactly.
	# Test 5 on a real ntfs3 vault: with Only Sync Attributes (run_backup()'s default), V0 of L1's shape, then a chmod of a, its attrib event
	# alone: V1's a is V0's a by inode, synced and not copied, and holds the chmod's mode (printed first)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, 'ntfs3', 'chmod') as job:
		l1_tree(job)
		full_comparison(job)
		a = os.path.join(job.monitor, 'a')
		mode = a_mode_other_than(a)
		os.chmod(a, mode)
		writes = writes_to_the_version(monkeypatch)
		versions = shown_failure(watched, job, ('attrib', a))
		kept = len(versions) == 2 and reads_the_file_before(versions[-1], 'a')
		in_v1 = os.lstat(os.path.join(versions[-1], 'a')).st_mode & 0o7777
		t9('ntfs3', 'chmod: V0 inode kept', kept, 'writes', writes, 'mode in V1', oct(in_v1), 'chmod to', oct(mode))
		assert kept and writes == [('sync', 'a')] and in_v1 == mode


@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
def test_a_move_into_a_new_folder_on_real_ntfs3_is_linked(tmp_path, monkeypatch, osa):
	# Renamed from test_a_move_into_a_new_folder_on_real_ntfs3_prints_what_is_linked, which printed and asserted only its premise (V1 is made). It
	# now pins that n/a is linked (round 0.56.2, spec section 7: a name without a kernel namespace is a driver's own, which entry_metadata() leaves
	# out, so same_file() matches the vault's copy, its time equal at 100 ns); 0.56.1 copied it, not linked, with Only Sync Attributes on and off
	# (run in the container against a stand-in for ntfs3's names, on the code before Task 14b's build, c0749e9, by Task 14b's builder with a relaxed copy of the container's test 6, test_ntfs3s_own_names_make_no_version_and_a_move_is_linked, in its report's item 6: n/a was copied; on real ntfs3 this test, V2, run on 0.56.1 in the test VM, 2026-12-20: linked False in both cases (the cause, the vault entry's own $LXUID, $LXGID and $LXMOD, which ntfs3 lists, differing from the monitored file's none, is reasoned: the run shows the assertion alone); on the branch (c94a676's code and tests, reverted after by 345fe8f) 20 runs of 20, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 5)).
	# Test 6 on a real ntfs3 vault, Only Sync Attributes on and off: V0 of a (5,000 bytes, its mtime ending ...123456789), then mkdir n; mv a n/a,
	# seen as a delete and a create (the watcher's events of a move into a folder made in the batch): V1's n/a is V0's a by inode. Printed first:
	# whether it is, and the files copied or synced (the spy sees TreeWriter.copy() and file_meta() only, not a folder's)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, 'ntfs3', 'move') as job:
		l1_tree(job, {'a': 'a' * 5000})
		full_comparison(job, only_sync_attributes=osa)
		at = lambda rel: os.path.join(job.monitor, rel)
		os.mkdir(at('n'))
		os.rename(at('a'), at('n/a'))
		writes = writes_to_the_version(monkeypatch)
		versions = shown_failure(watched, job, ('delete', at('a')), ('create', at('n') + '/'), only_sync_attributes=osa)
		linked = len(versions) == 2 and reads_the_file_before(versions[-1], 'n/a', 'a')
		t9('ntfs3', osa, 'mkdir n; mv a n/a: linked', linked, 'files copied or synced', writes)
		assert linked


@pytest.mark.parametrize('recorded', [True, False], ids=['matched_time_recorded', 'matched_time_carried'])
def test_a_full_comparison_after_a_batch_on_real_ntfs3_makes_no_version(tmp_path, monkeypatch, recorded):
	# Renamed from test_a_full_comparison_after_a_batch_on_real_ntfs3_prints_its_rows, which printed what it found and asserted only its premise
	# (the batch makes V1). It now pins no version in both cases (round 0.56.2, spec section 7: ntfs3's own names, without a kernel namespace, are
	# never compared): [matched_time_carried] 0.56.1 made one, of attribute rows for a, its one row an attrib of a (run in the test VM,
	# 2026-12-17); [matched_time_recorded] none on 0.56.1 either (the same run), a pin. A full comparison compares the extended attributes of an
	# entry whose ctime is at or after the recorded matched time less VERIFY_CTIME_MARGIN_SECONDS (0 here, 10 s in the daemon), and ntfs3 lists
	# attributes of its own that the monitored file lacks. V-N1 has no batch between its full comparisons and so cannot show it.
	# [matched_time_recorded] the batch passes matched_since, the wall time after its write, as the backuper passes the read time of a batch that
	# read all it watches: a's ctime is before the matched time, so the full comparison compares none of a's attributes (reasoned from
	# compare_entry(), not run); [matched_time_carried] the batch passes none, as one that records none does (a path it could not read, a folder
	# not watched, a paused inner mount; watched()'s default), so V0's matched time is carried over and a's ctime is after it.
	# V0 of L1's shape, then one batch changing a (a modify, V1), then a full comparison at margin 0: the versions it made and their change list's
	# rows are printed, then asserted none
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, 'ntfs3', 'after') as job:
		l1_tree(job)
		full_comparison(job)
		a = os.path.join(job.monitor, 'a')
		write(a, 'a, changed')
		after_batch = shown_failure(watched, job, ('modify', a), **({'matched_since': time.time_ns()} if recorded else {}))
		assert len(after_batch) == 2
		now = full_comparison(job)
		t9('ntfs3', 'matched time', 'recorded' if recorded else 'carried', 'by the batch that changed a: the full comparison after it made',
			len(now) - len(after_batch), 'versions', changes(now[-1]) if len(now) > len(after_batch) else [])
		assert now == after_batch


def test_ntfs_3g_without_permissions_keeps_the_mounts_mode_and_owner_and_says_nothing(tmp_path, capsys, monkeypatch):
	# FAILS: 0.56 lists every file as modified at each full comparison (the 100-ns cut, L1), same among them.
	# pin: the rest, Q97 (a)'s limitation (the user's answer of 2026-12-15, "README line, no code (Recommended)"; docs/limitations.md, "On ntfs-3g
	# mounted without permissions, a mode or an owner is not kept"): a later fix of it (Q97 (b) or (c)) changes this test, rightly.
	# An NTFS image on a loop device mounted by ntfs-3g with no option (fuseblk, the premise), the monitored folder on the VM's own disk holding
	# same, root:root 0777, the mount's, and other, 65534:65534 0640, each with an mtime ending ...123456789 set by os.utime() (write_tree() sets
	# none, and a time that is a multiple of 100 ns would not be cut, so the FAILS note holds every run): V0, then three full comparisons, each
	# committing a version whose change list holds other alone, as an attrib; other reads 0777 root:root in every version; no line of the run
	# names a mode, an owner or permissions (nothing warns, Q97 (a)'s text), and no line is a traceback or an [ERROR] line
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_vault(tmp_path, 'ntfs-3g', 'q97') as job:
		write_tree(job.monitor, {'same': 's', 'other': 'o'})
		for name, owner, mode in (('same', 0, 0o777), ('other', NOBODY, 0o640)):
			path = os.path.join(job.monitor, name)
			os.chown(path, owner, owner)
			os.chmod(path, mode)
			os.utime(path, ns=(L1_MTIME_NS, L1_MTIME_NS))
		other = os.path.join(job.monitor, 'other')
		capsys.readouterr()
		versions = full_comparison(job)
		for n in range(1, 4):
			now = full_comparison(job)
			rows = changes(now[-1]) if len(now) > len(versions) else []
			t9('ntfs-3g', f'full comparison {n}:', len(now) - len(versions), 'versions', rows)
			assert len(now) == len(versions) + 1 and rows == [('attrib', other)]
			versions = now
		for version in versions:
			st = os.lstat(os.path.join(job.job_vault, *landing(job.job_vault, os.path.basename(version), 'other')))
			t9('ntfs-3g', os.path.basename(version), 'other', oct(st.st_mode & 0o7777), st.st_uid, st.st_gid)
			assert (st.st_mode & 0o7777, st.st_uid, st.st_gid) == (0o777, 0, 0)
		out = capsys.readouterr()
		text = out.out + out.err
		for folder in {str(tmp_path), os.path.realpath(str(tmp_path))}:
			# the test's own folder names hold its name's words
			text = text.replace(folder, '<tmp>')
		named = [line for line in text.splitlines() if re.search(r'owner|\bmode\b|permission', line, re.IGNORECASE)]
		t9('ntfs-3g', 'lines naming a mode, an owner or permissions', named)
		assert named == [] and 'Traceback' not in text and [line for line in text.splitlines() if '[ERROR]' in line] == []


@pytest.mark.parametrize('vault', ['ntfs-3g', 'ntfs-3g_permissions'])
def test_a_whole_job_restore_from_ntfs_3g_gives_the_roots_record(tmp_path, capsys, vault):
	# FAILS: [ntfs-3g] 0.56 gives the top folder 0777 root:root, which ntfs-3g shows for the version folder, and the version folder's own times, exit
	# 0, no line (round 0.56's VM run V-R2): 0.56 reads the record only where the version folder's listing names it, and ntfs-3g lists no trusted.*
	# name, though a read by its name finds it. [ntfs-3g_permissions] the same with the version folder's own mode and owner, the daemon's: 0755
	# (measured on 0.56 in the test VM, 2026-12-17, against the root's 0750); the branch passed in that session (c122ac6), and its run on the final
	# code is the VM gate's (Task 21; round 0.56.1, spec §4). The vault on an NTFS image mounted by ntfs-3g (t9_vault(): fuseblk, the
	# premise), off a pool; the monitored root, on the VM's own disk, at 0750 and 65534:65534 before V0: a whole-job restore of V0 gives the top
	# folder that mode and owner and the record's mtime (the root's as V0 read it), exit 0, with no warning. The premise, printed (a T9 line)
	# and asserted before the restore, as the test would pass on 0.56 without it: ntfs-3g's listing of V0's folder leaves the record out, and a
	# getxattr by its name finds it (measured on both cases in the test VM, 2026-12-17: the listing empty, the record found by its name)
	with t9_vault(tmp_path, vault, 'r2') as job:
		write_tree(job.monitor, {'a.txt': 'a'})
		os.chown(job.monitor, NOBODY, NOBODY)
		os.chmod(job.monitor, 0o750)
		v0 = run_backup(job)[-1]
		try:
			listed = sorted(os.listxattr(v0, follow_symlinks=False))
		except OSError as e:
			listed = errno.errorcode.get(e.errno, e.errno)
		try:
			by_name = os.getxattr(v0, rv.ROOT_META_XATTR, follow_symlinks=False)
		except OSError as e:
			by_name = errno.errorcode.get(e.errno, e.errno)
		t9(vault, "V0's folder: extended attribute names listed", listed, 'the record by its name:', 'found' if isinstance(by_name, bytes) else by_name)
		# a refused listing leaves an errno name, where the `not in` would be a substring test that passes
		assert isinstance(listed, list) and rv.ROOT_META_XATTR not in listed and isinstance(by_name, bytes), (listed, by_name)
		root = os.lstat(job.monitor)
		write_rule(job)
		out = os.path.join(str(tmp_path), 'out')
		os.mkdir(out)
		capsys.readouterr()
		code = rv.run_command(['restore', job.monitor + '/', out, '--version', '0', '--rule', job.rule_path, '--state_dir', os.path.join(str(tmp_path), 'state')])
		err = capsys.readouterr().err
		st = os.lstat(os.path.join(out, os.path.basename(job.monitor)))
		assert (code, st.st_mode & 0o7777, st.st_uid, st.st_gid, st.st_mtime_ns) == (0, 0o750, NOBODY, NOBODY, root.st_mtime_ns), err
		assert 'cannot be read' not in err, err


# ---- round 0.56.2, spec section 7 (V-LX and V-LX2, the test VM, 2026-12-17 and 2026-12-19; the main session's rulings of 2026-12-19, R7-1 and
# R7-2): an extended attribute's name is compared, recorded and removed only where it starts with one of the kernel's namespaces, so ntfs3's own
# names ($LXUID, $LXGID, $LXMOD, $LXDEV) make no version; a resumed restore compares times at 100 ns; a size is compared for a regular file
# alone. The VM gate's (Task 19 step 5), not run in the container, each run on 0.56.1 first; each reaches the code through the daemon's
# doors (run_backup(), watched()) or the restore command. Each step prints a T9 line before it is asserted. Run in the test VM, 2026-12-20,
# each on 0.56.1 and 20 times on the branch (c94a676's code, reverted after by 345fe8f; V4 with 905d96e's tests, its fix): V1 to V5, and V6's ntfs-3g case, each as its
# comment says, and once more on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 5). The device nodes' ntfs3 cases (Q126 (a), chief's decision of 2026-12-20, the vault side; the monitored half a pin) joined
# test_device_nodes_on_real_ntfs with the device part's build, which changed its body; its three cases ran in Task 19's session B, on 0.56.1
# and 20 times on ce795e6's code under Linux 7.0.14, each as its comment says


@contextlib.contextmanager
def t9_disks(tmp_path, **labels):
	"""
	A new filesystem of each label (t9_made()) on a loop device of its own (loop_filesystem(), its image and mount point in tmp_path named by its
	keyword), {keyword: mount point}; it skips for the tools the VM lacks (q60_lacking()). The type the table names each mount is printed and
	asserted (Q60_TYPES), the premise, as t9_vault() does. The disk named target, a restore's destination, has its mount root set to 0755 and
	that mode printed and asserted: a restore refuses a destination whose folder another user can change (unsafe_folder_on_path(), exit 2),
	and ntfs3's mount root is 0777 (measured in the test VM, 2026-12-20), so an operator restoring onto ntfs3 makes the root theirs alone first.
	A chmod, not a mount option: ntfs3 takes uid=, gid=, umask=, dmask= and fmask= (kernel.org's ntfs3 page), but what they do to the modes a
	restore sets on the entries below the root has not been run here, and the chmod is what the test VM's scratch run measured.
	"""
	filesystems = {name: T9_VAULTS.get(label, (label, ''))[0] for name, label in labels.items()}
	lacking = q60_lacking(*filesystems.values())
	if lacking:
		t9(*labels.values(), f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with contextlib.ExitStack() as stack:
		disks = {}
		for name, label in labels.items():
			disks[name] = stack.enter_context(loop_filesystem(str(tmp_path), name, *t9_made(label)))
			mounted = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(disks[name]))[4]
			t9(label, name, 'type', os.fsdecode(mounted))
			assert mounted == Q60_TYPES[filesystems[name]]
			if name == 'target':
				os.chmod(disks[name], 0o755)
				root_mode = os.lstat(disks[name]).st_mode & 0o7777
				t9(label, name, 'mount root mode', oct(root_mode))
				assert root_mode == 0o755
		yield disks


def remount(tmp_path, name, label):
	"""The loop filesystem t9_disks() made of label as name unmounted and mounted again with its options, so each inode is loaded anew."""
	_, fstype, _, options = t9_made(label)
	mount_point = os.path.join(str(tmp_path), f'{name}.mnt')
	subprocess.run(['umount', mount_point], check=True)
	subprocess.run(['mount', '-t', fstype, '-o', f'loop,{options}' if options else 'loop', os.path.join(str(tmp_path), f'{name}.img'), mount_point],
		check=True)


def test_ntfs3s_own_names_make_no_version_at_the_daemons_margin(tmp_path):
	# FAILS: 0.56.1 makes a version of attribute rows at the full comparison of each trial but age11-delay0's (its file changed 11 s before the
	# batch's read time, outside the margin: a pin), at each of the chain's three and at each of the two batches (V-LX step 11, run on 0.56.1's code
	# in the test VM, 2026-12-17).
	# V1, V-LX's step 11 on the branch: a job (t9_vault()) whose vault is on ntfs3, the monitored folder on the VM's own disk, at the daemon's
	# VERIFY_CTIME_MARGIN_SECONDS (10 s), Only Sync Attributes on: V0 of L1's shape and t0 to t7 by a full comparison. Five trials, 12 s apart, each
	# a file changed, age seconds later a batch of it that records its read time (it makes a version, the premise), then one full comparison
	# delay seconds after that time: age0-delay0, age0-delay5, age0-delay11, age5-delay0 and age11-delay0. The chain: t5 changed and its batch,
	# then full comparisons at once, 5 s and 11 s after its read time. Then a chmod of t6 to its own mode and a chown of t7 to its own owner, 12 s
	# apart, each with its batch. No full comparison makes a version, and neither of the two batches does
	t9('ntfs3', 'V1', 'the margin', rv.VERIFY_CTIME_MARGIN_SECONDS)
	assert rv.VERIFY_CTIME_MARGIN_SECONDS == 10
	with t9_vault(tmp_path, 'ntfs3', 'v1') as job:
		l1_tree(job, {'a': 'a', 'b': 'b', 'd/c': 'c', **{f't{n}': f't{n}' for n in range(8)}})
		versions = full_comparison(job)
		for label, name, age, delay in (('age0-delay0', 't0', 0, 0), ('age0-delay5', 't1', 0, 5), ('age0-delay11', 't2', 0, 11),
				('age5-delay0', 't3', 5, 0), ('age11-delay0', 't4', 11, 0)):
			time.sleep(12)
			path = os.path.join(job.monitor, name)
			write(path, f'{name} changed {label}')
			time.sleep(age)
			read_time = time.time_ns()
			after_batch = shown_failure(watched, job, ('modify', path), matched_since=read_time)
			time.sleep(max(0, delay - (time.time_ns() - read_time) / 1e9))
			now = full_comparison(job)
			t9('ntfs3', 'V1', label, 'the batch made', len(after_batch) - len(versions), 'versions, the full comparison', len(now) - len(after_batch),
				changes(now[-1]) if now != after_batch else [])
			assert len(after_batch) == len(versions) + 1 and now == after_batch
			versions = now
		time.sleep(12)
		path = os.path.join(job.monitor, 't5')
		write(path, 't5 changed chain')
		read_time = time.time_ns()
		after_batch = shown_failure(watched, job, ('modify', path), matched_since=read_time)
		t9('ntfs3', 'V1', 'chain, t5 changed: the batch made', len(after_batch) - len(versions), 'versions')
		assert len(after_batch) == len(versions) + 1
		for delay in (0, 5, 11):
			time.sleep(max(0, delay - (time.time_ns() - read_time) / 1e9))
			now = full_comparison(job)
			t9('ntfs3', 'V1', f'the chain, a full comparison {delay} s after the batch:', len(now) - len(after_batch), 'versions',
				changes(now[-1]) if now != after_batch else [])
			assert now == after_batch
		versions = after_batch
		for name, what, change in (('t6', 'mode', lambda path, st: os.chmod(path, st.st_mode & 0o7777)),
				('t7', 'owner', lambda path, st: os.chown(path, st.st_uid, st.st_gid))):
			time.sleep(12)
			path = os.path.join(job.monitor, name)
			change(path, os.lstat(path))
			now = shown_failure(watched, job, ('attrib', path), matched_since=time.time_ns())
			t9('ntfs3', 'V1', f'{name} given its own {what}, and its batch:', len(now) - len(versions), 'versions', changes(now[-1]) if now != versions else [])
			assert now == versions


def test_a_monitored_tree_on_real_ntfs3_backed_up_to_ext4_makes_no_version(tmp_path):
	# FAILS: 0.56.1 makes a version of attribute rows at the full comparison, and copies n/a (spec section 7's outcome (5), reasoned from the code
	# and V-LX steps 8 and 9: the monitored entries list ntfs3's own names, which the ext4 copies refuse, cp -a and copystat() silently). Run on
	# 0.56.1 in the test VM, 2026-12-20: it fails at the full comparison's assertion, now == after_batch (the batch's own count holds, 2 == 1 + 1;
	# the full comparison after it made one version more, of attribute rows), so the copy of n/a
	# is not reached there and stays reasoned; on the branch (c94a676's code and tests, reverted after by 345fe8f) 20 runs of 20, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 5).
	# V3: a job whose monitored folder is on an ntfs3 image and whose vault is on an ext4 one (t9_disks()), at the daemon's margin (10 s), Only Sync
	# Attributes on: V0 of L1's shape and a of 5,000 bytes by a full comparison, the premise printed and asserted (the monitored a lists ntfs3's
	# three names, its copy none); b changed and its batch, which records its read time, then a full comparison at once: no version; mkdir n;
	# mv a n/a, seen as a delete and a create, and its batch: its n/a is the version before's a by inode
	with t9_disks(tmp_path, monitored='ntfs3', vault='ext4') as disks:
		job = e1_job(disks['monitored'], disks['vault'], 'v3')
		l1_tree(job, {'a': 'a' * 5000, 'b': 'b', 'd/c': 'c'})
		versions = full_comparison(job)
		at = lambda rel: os.path.join(job.monitor, rel)
		names = [sorted(os.listxattr(path, follow_symlinks=False)) for path in (at('a'), os.path.join(versions[0], 'a'))]
		t9('ntfs3', 'V3: a lists, monitored then copy:', names)
		assert names == [['$LXGID', '$LXMOD', '$LXUID'], []]
		write(at('b'), 'b, changed')
		# the premise of 0.56.1's failure: a's ctime (set by l1_tree, before V0) inside the margin of the batch's matched time, as the full comparison
		# after it compares an entry's attributes only then; with the margin passed, 0.56.1 would make no version here and this test would pass on it
		read_time = time.time_ns()
		age = read_time - os.lstat(at('a')).st_ctime_ns
		t9('ntfs3', 'V3: a changed, ns before the batch read it:', age, 'margin', rv.VERIFY_CTIME_MARGIN_SECONDS * 10 ** 9)
		assert age < rv.VERIFY_CTIME_MARGIN_SECONDS * 10 ** 9
		after_batch = shown_failure(watched, job, ('modify', at('b')), matched_since=read_time)
		now = full_comparison(job)
		t9('ntfs3', 'V3: the batch made', len(after_batch) - len(versions), 'versions, the full comparison after it', len(now) - len(after_batch),
			changes(now[-1]) if now != after_batch else [])
		assert len(after_batch) == len(versions) + 1 and now == after_batch
		os.mkdir(at('n'))
		os.rename(at('a'), at('n/a'))
		versions = shown_failure(watched, job, ('delete', at('a')), ('create', at('n') + '/'))
		linked = len(versions) == len(now) + 1 and reads_the_file_before(versions[-1], 'n/a', 'a')
		t9('ntfs3', 'V3: mkdir n; mv a n/a: linked', linked)
		assert linked


@pytest.mark.parametrize('direction', ['onto_ntfs3', 'from_ntfs3'])
def test_a_restore_run_again_onto_or_from_real_ntfs3_keeps_what_it_restored(tmp_path, capsys, direction):
	# FAILS: [onto_ntfs3] 0.56.1 copies a.txt and sub/c.txt again at the run again: already_restored() compared the mtime exactly, which ntfs3 cut
	# to 100 ns on the target's copy, and the names ntfs3 lists there, which the vault's copy lacks; [from_ntfs3] the same, by the names ntfs3
	# lists on the vault's copies (spec section 7's outcome (6): V-LX step 9 measured already_restored() False on both counts, 2026-12-17). This
	# test ran on 0.56.1 in the test VM, 2026-12-20: the first run exits 1, and the run again exits 0 printing `Restored 5 entries (3 B) from V0
	# to <target>/proj` in both cases, the two files copied again, their inodes not kept, so it fails at the last assertion (an ext4 to ext4
	# control, run the same day by a scratch copy of this test, kept them: `Restored 3 entries (1 B) ..., keeping 2 already there`); on the
	# branch (c94a676's code, reverted after by 345fe8f, with 905d96e's tests) 20 runs of 20 in both cases, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 5).
	# V4: a job whose vault is on an ext4 image and the restore's target on an ntfs3 one [onto_ntfs3], or the vault on ntfs3 and the target on
	# ext4 [from_ntfs3] (t9_disks(), whose target mount root is 0755), the monitored folder on the VM's own disk: V0 of proj/a.txt, proj/b.txt
	# and proj/sub/c.txt, their mtimes ending ...123456789 (L1's), then V1 of a changed proj/a.txt (V1 holds the unchanged b.txt that V0 reads);
	# V1's proj/b.txt moved aside in the vault, so a restore of proj from V0 exits 1 and keeps its marker (as
	# test_failures_keep_the_marker_and_a_rerun_retries in tests/test_restore_in_place.py runs it: with one version only the file moved aside is
	# V0's own, and the restore fails nowhere, measured in the test VM, 2026-12-20); b.txt moved back; the run again exits 0, keeping the two
	# files the first run restored, their inodes the same, and restores b.txt
	vault_label, target_label = ('ext4', 'ntfs3') if direction == 'onto_ntfs3' else ('ntfs3', 'ext4')
	with t9_disks(tmp_path, vault=vault_label, target=target_label) as disks:
		job = e1_job(str(tmp_path), disks['vault'], 'v4')
		l1_tree(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/sub/c.txt': 'c'})
		run_backup(job)
		write(os.path.join(job.monitor, 'proj', 'a.txt'), 'a1')
		v1 = run_backup(job, OrderedDict([event_entry(job, 'proj/a.txt', 'modify')]))[-1]
		write_rule(job)
		held, aside = os.path.join(v1, 'proj', 'b.txt'), os.path.join(disks['vault'], 'b.txt.aside')
		os.rename(held, aside)
		target = os.path.join(disks['target'], 'proj')
		def restored():
			capsys.readouterr()
			code = rv.run_command(['restore', os.path.join(job.monitor, 'proj'), disks['target'], '--version', '0', '--rule', job.rule_path,
				'--state_dir', os.path.join(str(tmp_path), 'state')])
			return code, capsys.readouterr().out
		code, out = restored()
		t9(direction, 'V4: the first run', code, out.strip().splitlines()[-1:])
		assert code == rv.EXIT_COMMAND_FAILED and os.path.isfile(os.path.join(target, rv.RESTORE_MARKER_NAME)), out
		kept = ('a.txt', 'sub/c.txt')
		before = {rel: os.lstat(os.path.join(target, rel)).st_ino for rel in kept}
		os.rename(aside, held)
		code, out = restored()
		after = {rel: os.lstat(os.path.join(target, rel)).st_ino for rel in kept}
		t9(direction, 'V4: the run again', code, out.strip().splitlines()[-1:], 'inodes kept', after == before)
		assert (code, after) == (0, before) and 'keeping 2 already there' in out and os.path.isfile(os.path.join(target, 'b.txt')), out


@pytest.mark.parametrize('label', ['ntfs3', 'ntfs3_windows_names'])
@pytest.mark.parametrize('how', ['inside_a_restored_folder', 'as_the_target_itself'])
def test_a_restore_onto_real_ntfs3_of_a_link_holding_a_backslash(tmp_path, capsys, how, label):
	# FAILS: 0.56.1 restores the link slashed: exit 0, counted restored, the target's l reading a/b (V-R1: ntfs3 reads a backslash in a link's
	# text back as a slash, with and without windows_names, measured on the vault's own links, 2026-12-15; a restore's target reasoned from it);
	# at the first assertion, (code, l there) == (0, True) where the branch gives (1, False). Run in the test VM, 2026-12-20, once t9_disks() made
	# the target's root 0755 (an earlier run that day stopped on both trees at exit 2, the target mount's root being 0777: a restore refuses a
	# destination another user can change): on 0.56.1 all four cases fail at that first assertion, (0, True) == (1, False); on the branch
	# (c94a676's code, reverted after by 345fe8f, with 905d96e's tests) 20 runs of 20 in each case, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 5).
	# Round 0.56.2, spec section 6 (Q123 (a), chief's decision of 2026-12-17): a job whose vault is on an ext4 image (which keeps the text) and
	# the restore's target on an ntfs3 one, with the option or without (t9_disks()), the monitored folder on the VM's own disk: V0 of proj/ok and
	# proj/l -> a\b. [inside_a_restored_folder] proj restored into the target's disk, [as_the_target_itself] proj/l: exit 1 with FAILED proj/l
	# and rv.LINK_SLASHED_ON_RESTORE, no run again offered, nothing at l's place; ok restored where proj was in the first, and in the second
	# nothing else on the target's disk (proj/l is refused there, so nothing is placed). The VM gate's (Task 19 step 4), run there as said above
	with t9_disks(tmp_path, vault='ext4', target=label) as disks:
		job = e1_job(str(tmp_path), disks['vault'], 'q123')
		os.makedirs(os.path.join(job.monitor, 'proj'))
		write(os.path.join(job.monitor, 'proj', 'ok'), 'ok')
		os.symlink('a\\b', os.path.join(job.monitor, 'proj', 'l'))
		v0 = run_backup(job)[-1]
		assert os.readlink(os.path.join(v0, 'proj', 'l')) == 'a\\b'
		write_rule(job)
		path = os.path.join(job.monitor, 'proj') if how == 'inside_a_restored_folder' else os.path.join(job.monitor, 'proj', 'l')
		capsys.readouterr()
		code = rv.run_command(['restore', path, disks['target'], '--version', '0', '--rule', job.rule_path, '--state_dir', os.path.join(str(tmp_path), 'state')])
		out, err = capsys.readouterr()
		placed = os.path.join(disks['target'], 'proj', 'l') if how == 'inside_a_restored_folder' else os.path.join(disks['target'], 'l')
		t9(label, how, 'restore', code, out.strip().splitlines()[-1:], 'l there', os.path.lexists(placed))
		# the outcome first, on names 0.56.1 has: its run of this test then fails here (exit 0, l there), not at a name it lacks
		assert (code, os.path.lexists(placed)) == (rv.EXIT_COMMAND_FAILED, False), (code, out, err)
		line = f'FAILED proj/l: {rv.LINK_SLASHED_ON_RESTORE}'
		assert line in out.splitlines() and line in err.splitlines(), (code, out, err)
		assert 'run the same restore again' not in out + err
		if how == 'inside_a_restored_folder':
			assert read(os.path.join(disks['target'], 'proj', 'ok')) == 'ok'
			assert not os.path.lexists(os.path.join(disks['target'], 'proj', rv.RESTORE_MARKER_NAME))
		else:
			assert [name for name in os.listdir(disks['target']) if name not in ('lost+found', '$RECYCLE.BIN', 'System Volume Information')] == []


def test_a_root_record_0_56_1_wrote_of_real_ntfs3_makes_no_version_after_the_upgrade(tmp_path, monkeypatch):
	# pin: passes on 0.56.1 too, whose record of the root and reading of it both hold ntfs3's names, as on the branch, which reads both without them.
	# V5, spec section 7's point (a): a job whose monitored folder is a folder on an ntfs3 image (chowned 1000:1000, 0750, so ntfs3 lists its three
	# names on it, V-LX's extra (a): printed and asserted, the premise) and whose vault is on an ext4 one (t9_disks()): V0, then its record of the
	# root written again as 0.56.1 writes it (root_meta_now()'s fields, every name the root lists but the daemon's own), then a full comparison:
	# no version. Full comparisons at margin 0, as the round 0.56.1 tests', so that the root's record alone is compared (at the daemon's 10 s
	# 0.56.1 would also compare a.txt's names against its ext4 copy, outcome (5), which V3 runs)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with t9_disks(tmp_path, monitored='ntfs3', vault='ext4') as disks:
		job = e1_job(disks['monitored'], disks['vault'], 'v5')
		seed_monitor(job, {'a.txt': 'a'})
		os.chown(job.monitor, 1000, 1000)
		os.chmod(job.monitor, 0o750)
		versions = full_comparison(job)
		names = sorted(os.listxattr(job.monitor, follow_symlinks=False))
		t9('ntfs3', 'V5: the monitored root lists', names)
		assert {'$LXGID', '$LXMOD', '$LXUID'} <= set(names)
		st = os.lstat(job.monitor)
		record = rv.encode_root_meta(rv.RootMeta(st.st_uid, st.st_gid, st.st_mode & 0o7777, st.st_atime_ns, st.st_mtime_ns,
			{name: os.getxattr(job.monitor, name, follow_symlinks=False) for name in names if not name.startswith(rv.ROOT_META_PREFIX)}, None, False))
		os.setxattr(versions[-1], rv.ROOT_META_XATTR, record, follow_symlinks=False)
		now = full_comparison(job)
		t9('ntfs3', 'V5: the full comparison after the record was written as 0.56.1 writes it made', len(now) - len(versions), 'versions',
			changes(now[-1]) if now != versions else [])
		assert now == versions


@pytest.mark.parametrize('driver', ['ntfs-3g', 'ntfs3', 'ntfs3_monitored'])
def test_device_nodes_on_real_ntfs(tmp_path, capsys, driver):
	# FAILS: [ntfs-3g] 0.56.1 makes a version of modify rows for the two device nodes at each full comparison: ntfs-3g with permissions reports a
	# device node's size as 24, which the row read from the vault holds, against the monitored node's 0 (V-LX2 (b) and (c), run on 0.56.1's code
	# in the test VM, 2026-12-19); its restore is right there, a pin. [ntfs3] [Q126] 0.56.1 copies c and b into V0 with no line, so it fails at
	# V0's names (V-LX2 (c), run on 0.56.1's code in the test VM, 2026-12-19, by its own steps: the nodes in V0, a restore of V0 after the
	# vault's remount giving them as 0:0, and its full comparisons making a version of attribute rows, $LXDEV compared, inside the attribute
	# window). pin: [ntfs3_monitored] [Q126] the monitored half (no rule: the main session's pick for the half chief's decision of 2026-12-20
	# left) backs the nodes up as they read on both, 0:0 (0.56.1's compare reads no st_rdev, V-LX2 (c)). Run in the test VM in Task 19's session
	# B, under Linux 7.0.14, each case once on 0.56.1 (its module under ce795e6's tests) and 20 times on ce795e6's code: [ntfs-3g] fails on
	# 0.56.1 after the vault's first remount (sizes 24, modify rows for c and b), [ntfs3] fails at V0's names (V0 holds dev/b and dev/c),
	# [ntfs3_monitored] passes there, the premise holding (the nodes read 0:0 after the remount); all three 20 of 20 on the branch.
	# V6, V-LX2 (c) on the branch (spec section 7): a job whose monitored folder holds a.txt and, in dev/, c 240 7, b 240 8 and a FIFO, each 0640
	# 1000:1000. [ntfs-3g] the size of a node: the monitored folder on ext4, the vault on an NTFS image mounted by ntfs-3g with permissions (fuseblk:
	# t9_disks()): V0, then two full comparisons, each after the vault's remount: no version; a restore of V0 gives the nodes 240:7 and 240:8.
	# [ntfs3] Q126 (a), chief's decision of 2026-12-20, the vault side: the monitored folder on ext4 holding w too, c 0 0 (a whiteout's number),
	# the vault on ntfs3: V0 holds a.txt, dev, dev/p and dev/w, c's and b's NOT BACKED UP lines (the vault's filesystem cannot read their numbers
	# back), no node with a number in any version, no version at the two full comparisons after the vault's remounts (each with those two lines
	# again), and a restore of V0 gives w as c 0:0 and no c or b. [ntfs3_monitored] the monitored folder on ntfs3, the nodes made there and that
	# disk mounted again before V0, so they read 0:0 (V-LX2 (a), the premise, printed and asserted), the vault on ext4: V0 holds c and b as they
	# read, c 0:0 and b 0:0, with no line, and a restore of V0 gives them so. Written with the device part's build; run as the FAILS line above
	# says (Task 19's session B)
	vault_side = driver != 'ntfs3_monitored'
	label = {'ntfs-3g': 'ntfs-3g_permissions', 'ntfs3': 'ntfs3', 'ntfs3_monitored': 'ntfs3'}[driver]
	disks_made = t9_disks(tmp_path, monitored='ext4', vault=label) if vault_side else t9_disks(tmp_path, monitored=label, vault='ext4')
	with disks_made as disks:
		job = e1_job(disks['monitored'], disks['vault'], 'v6')
		seed_monitor(job, {'a.txt': 'a'})
		os.mkdir(os.path.join(job.monitor, 'dev'))
		nodes = [('c', stat.S_IFCHR, os.makedev(240, 7)), ('b', stat.S_IFBLK, os.makedev(240, 8)), ('p', stat.S_IFIFO, 0)]
		if driver == 'ntfs3':
			# [Q126] a node at 0:0, as an overlayfs whiteout is: kept on an ntfs3 vault, as it reads back right
			nodes.append(('w', stat.S_IFCHR, 0))
		for name, kind, device in nodes:
			path = os.path.join(job.monitor, 'dev', name)
			os.mknod(path, kind | 0o640, device)
			os.chmod(path, 0o640)
			os.chown(path, 1000, 1000)
		if driver == 'ntfs3_monitored':
			# [Q126] the premise (V-LX2 (a)): once ntfs3 loads them again, the monitored nodes read 0:0
			remount(tmp_path, 'monitored', label)
			read_back = {name: (os.major(st.st_rdev), os.minor(st.st_rdev)) for name, st in ((name, os.lstat(os.path.join(job.monitor, 'dev', name)))
				for name in ('c', 'b'))}
			t9(driver, 'V6: the monitored nodes after the remount:', read_back)
			assert read_back == {'c': (0, 0), 'b': (0, 0)}
		capsys.readouterr()
		versions = full_comparison(job)
		left_out = {}
		if driver == 'ntfs3':
			# [Q126] c and b left out with their line, the whiteout-like w kept
			left_out = {rv.shown(os.path.join(job.monitor, 'dev', name)): "the vault's filesystem (ntfs3) may be read under a kernel before Linux 7.1, "
				'whose ntfs3 does not read a device number back once it loads the node again' for name in ('c', 'b')}
			names = version_names(job, 0)
			t9(driver, "V6: V0's names", names)
			assert names == ['a.txt', 'dev', 'dev/p', 'dev/w']
		assert name_lines(capsys, strict=True) == left_out
		if vault_side:
			for n in (1, 2):
				remount(tmp_path, 'vault', label)
				# the premise of 0.56.1's failure on ntfs-3g (V-LX2 (b)): the vault's nodes report a size of 24, the monitored ones 0; printed, not
				# asserted, as a driver that reports 0 is no failure of the daemon, only of this test's claim on 0.56.1
				held = [name for name in ('c', 'b', 'p', 'w') if os.path.lexists(os.path.join(versions[0], 'dev', name))]
				t9(driver, f"V6: the vault copies' sizes after remount {n}:", {name: os.lstat(os.path.join(versions[0], 'dev', name)).st_size for name in held})
				now = full_comparison(job)
				t9(driver, f'V6: the full comparison after remount {n}:', len(now) - len(versions), 'versions', changes(now[-1]) if now != versions else [])
				assert now == versions
				assert name_lines(capsys, strict=True) == left_out
		write_rule(job)
		out = os.path.join(str(tmp_path), 'out')
		os.mkdir(out)
		code = rv.run_command(['restore', job.monitor + '/', out, '--version', '0', '--rule', job.rule_path, '--state_dir', os.path.join(str(tmp_path), 'state')])
		restored = {name: (stat.S_IFMT(st.st_mode), os.major(st.st_rdev), os.minor(st.st_rdev))
			for name, st in ((name, os.lstat(os.path.join(out, 'v6', 'dev', name))) for name in ('c', 'b', 'w') if os.path.lexists(os.path.join(out, 'v6', 'dev', name)))}
		t9(driver, 'V6: a restore of V0', code, restored)
		assert (code, restored) == (0, {'ntfs-3g': {'c': (stat.S_IFCHR, 240, 7), 'b': (stat.S_IFBLK, 240, 8)}, 'ntfs3': {'w': (stat.S_IFCHR, 0, 0)},
			'ntfs3_monitored': {'c': (stat.S_IFCHR, 0, 0), 'b': (stat.S_IFBLK, 0, 0)}}[driver])


# ---- round 0.56.1, spec section 6 [Q99 (a), chief's decision of 2026-12-15]: off a pool, exchange_in() asks the batch's name rule before its
# first rename, so route A of the held-name entry's clause stops with the plain line and that folder not renamed. The VM gate's (Task 19), not
# run in the container, where tests/test_long_paths.py runs the same steps with a stand-in for ntfs3

@pytest.mark.parametrize('name', ['CON', 'a.'])
def test_route_a_on_real_ntfs3_stops_before_any_rename(tmp_path, capsys, monkeypatch, name):
	# FAILS: on 0.56 (V-Q86, the test VM, round 0.56.1's design): the attempt stops with the plain line, but V0/p/<name> is gone and its link
	# left in staging (the rename of the folder onto the name refused, and so the undo). Not run here: the VM gate's. A 64 MiB NTFS image made by
	# mkfs.ntfs, mounted through ntfs3 without windows_names as the vault (ntfs3 answers RENAME_EXCHANGE with EINVAL, so the writer takes two
	# renames), the monitored folder on the VM's own disk: V0 holds p/s and p/<name>/x (a device name, and a name with a last dot) beside a.txt; a
	# batch changing p/s is cut right after unfold('p') (V0's p a real folder of forward links); the vault mounted again with windows_names (the
	# premise: typed ntfs3), p deleted: the attempt stops with the plain line naming p/<name>, V0/p/<name> still its forward link, which is read
	# (readlink) and listed (version_names()), and no link in staging; of the renames the stopped attempt made (record_renames()) none onto V0/p/<name>
	# or into staging, only the sibling p/s's record at most; mounted again without the option, the next attempt commits, V0 whole and the newest
	# version without p. check_vault() and wrong_lists() give no line
	from tests import version_view_ground_truth as view_truth
	from tests.test_long_paths import an_attempt, cut_after_unfold, record_renames, staged_links, stopped_with
	from tests.vault_oracle import check_vault, snapshot_tree
	mkfs, fstype, size_mib, _ = E1_PROBE_FILESYSTEMS['ntfs3']
	lacking = q60_lacking('ntfs3')
	if lacking:
		n1('ntfs3', f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib) as vault_disk:
		image = os.path.join(str(tmp_path), 'vault.img')
		def mounted(options):
			# the same image mounted again on its loop device, with options or none; the cut batch's handles closed first, so it unmounts
			gc.collect()
			subprocess.run(['umount', vault_disk], check=True)
			subprocess.run(['mount', '-t', fstype, '-o', f'loop,{options}' if options else 'loop', image, vault_disk], check=True)
		job = e1_job(str(tmp_path), vault_disk, 'route_a')
		seed_monitor(job, {'p/s': 's', f'p/{name}/x': 'x', 'a.txt': 'a'})
		shown_failure(run_backup, job)
		names = version_names(job, 0)
		assert f'p/{name}' in names
		expected = {0: snapshot_tree(job.monitor)}
		write(os.path.join(job.monitor, 'p', 's'), 's2')
		previous = cut_after_unfold(job, monkeypatch, 'p', ('modify', 'p/s'))
		kept = os.path.join(previous, 'p', name)
		link = os.readlink(kept)
		mounted('windows_names')
		vault_type = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		n1('ntfs3', f'route A {name}', 'vault type', os.fsdecode(vault_type))
		assert vault_type == Q60_TYPES['ntfs3']
		shutil.rmtree(os.path.join(job.monitor, 'p'))
		renames = record_renames(monkeypatch)
		stopped_with(job, capsys, f'p/{name}')
		# no rename of the folder or of its link (they would land in staging or on V0/p/<name>): the sibling p/s's record may be the only one
		landed = {os.path.relpath(dest, previous) for _, dest in renames}
		n1('ntfs3', f'route A {name}', 'stopped; V0 link kept:', os.path.islink(kept), 'staged links:', staged_links(job), 'renamed onto:', sorted(landed))
		assert landed <= {'p/s'}, renames
		assert os.path.islink(kept) and os.readlink(kept) == link and staged_links(job) == []
		# the version before read whole, as the oracle reads it: p/<name> there still
		assert version_names(job, 0) == names
		mounted('')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, out[-4000:]
		expected[1] = snapshot_tree(job.monitor)
		assert version_names(job, 0) == names and version_names(job, 1) == ['a.txt']
		rv.get_vault_info(job.job_vault)
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		n1('ntfs3', f'route A {name}', 'passed')


@pytest.mark.parametrize('name', ['CON', 'a.'])
def test_a_held_name_above_the_renamed_folder_is_not_asked_on_real_ntfs3(tmp_path, capsys, monkeypatch, name):
	# pin: the VM twin of tests/test_long_paths.py's test_a_held_name_above_the_renamed_folder_is_not_asked (round 0.56.1, Task 11's review, N4):
	# it commits on 0.56 and on the branch (run in the test VM, 2026-12-17, both names), and measures its premise (measured there: it holds):
	# ntfs3 with windows_names takes a rename onto a name it accepts (q) inside a held reserved folder (p/<name>), as the stand-in models, which asks
	# the path's last name alone (N1 measured the name that is made, V-Q86 a rename out of a held name). Where it does not, the fix of Task 11
	# turns 8d5a20b's stop back into 0.56's loss one level down: V0 without p/<name>/q, its link left in staging, the attempt failing with the
	# plain line, so this test fails at its commit. Not run here: the VM gate's. A 64 MiB NTFS image made by mkfs.ntfs, mounted through ntfs3
	# without windows_names as the vault (ntfs3 answers RENAME_EXCHANGE with EINVAL, so the writer takes two renames), the monitored folder on the
	# VM's own disk: V0 holds p/s, p/<name>/x and p/<name>/q/y (a device name, and a name with a last dot) beside a.txt; a batch changing
	# p/<name>/x is cut right after unfold('p/<name>') (V0's p and p/<name> real folders, p/<name>/q a link); the vault mounted again with
	# windows_names (the premise: typed ntfs3), p deleted: the next attempt's record of p's entries renames the folder of q in onto p/<name>/q (a
	# rename onto a valid name inside the held folder, asserted from the renames the attempt made, record_renames()) and commits, V0 whole and the
	# newest version without p. check_vault() and wrong_lists() give no line
	from tests import version_view_ground_truth as view_truth
	from tests.test_long_paths import an_attempt, cut_after_unfold, record_renames
	from tests.vault_oracle import check_vault, snapshot_tree
	mkfs, fstype, size_mib, _ = E1_PROBE_FILESYSTEMS['ntfs3']
	lacking = q60_lacking('ntfs3')
	if lacking:
		n1('ntfs3', f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib) as vault_disk:
		image = os.path.join(str(tmp_path), 'vault.img')
		def mounted(options):
			# the same image mounted again on its loop device, with options or none; the cut batch's handles closed first, so it unmounts
			gc.collect()
			subprocess.run(['umount', vault_disk], check=True)
			subprocess.run(['mount', '-t', fstype, '-o', f'loop,{options}' if options else 'loop', image, vault_disk], check=True)
		job = e1_job(str(tmp_path), vault_disk, 'route_a_deeper')
		seed_monitor(job, {'p/s': 's', f'p/{name}/x': 'x', f'p/{name}/q/y': 'y', 'a.txt': 'a'})
		shown_failure(run_backup, job)
		names = version_names(job, 0)
		assert f'p/{name}/q/y' in names
		expected = {0: snapshot_tree(job.monitor)}
		write(os.path.join(job.monitor, 'p', name, 'x'), 'x2')
		previous = cut_after_unfold(job, monkeypatch, f'p/{name}', ('modify', f'p/{name}/x'))
		q = os.path.join(previous, 'p', name, 'q')
		assert os.path.islink(q)
		mounted('windows_names')
		vault_type = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		n1('ntfs3', f'route A deeper {name}', 'vault type', os.fsdecode(vault_type))
		assert vault_type == Q60_TYPES['ntfs3']
		shutil.rmtree(os.path.join(job.monitor, 'p'))
		renames = record_renames(monkeypatch)
		reason, out, _ = an_attempt(job, capsys)
		onto_q = os.path.normpath(q) in [os.path.normpath(dest) for _, dest in renames]
		n1('ntfs3', f'route A deeper {name}', 'attempt:', 'committed' if reason is None else reason, 'renamed onto V0/p/<name>/q:', onto_q)
		assert reason is None, out[-4000:]
		assert onto_q, renames
		expected[1] = snapshot_tree(job.monitor)
		assert version_names(job, 0) == names and version_names(job, 1) == ['a.txt']
		rv.get_vault_info(job.job_vault)
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		n1('ntfs3', f'route A deeper {name}', 'passed')


def test_route_b_on_real_ntfs3_stops_until_the_vault_is_mounted_without_the_option(tmp_path, capsys, monkeypatch):
	# pin: route B (round 0.56.2, Q121 (a): no code, a clause of the held-name entry), as on 0.56.1, where VM probe V-B5 ran these steps (the
	# test VM, 2026-12-19); the branch has no code for route B (spec section 10). On 0.56.1 every assert here holds but the last (the test VM, 2026-12-20),
	# which reads ntfs3's own attributes ($LXUID, $LXGID, $LXMOD), as the oracle does for that code (it has no XATTR_NAMESPACES, which the
	# oracle's namespaced() reads): a run on 0.56.1 reads that failure as expected. Not run here: the VM gate's (Task 19). A 64 MiB NTFS
	# image made by mkfs.ntfs, mounted through ntfs3 without windows_names as the vault (ntfs3 answers RENAME_EXCHANGE with EINVAL, so the writer takes two
	# renames), the monitored folder on the VM's own disk: V0 holds p/s and p/CON/x beside a.txt; a batch changing p/CON/x is cut between
	# exchange_in()'s two renames at p/CON (tests/test_long_paths.py's cut_between_the_two_renames(): V0's link of p/CON in staging, the folder
	# not in its place); the vault mounted again with windows_names (the premise: typed ntfs3): two attempts each fail with the plain line naming
	# p/CON at the scan's put-back of that link, refused, V0 reads without p/CON, and history of a.txt warns of the cut record and exits 1; the
	# vault mounted again without the option (the way out), the next attempt commits, V0 whole and the newest version holding p/CON/x's change,
	# history exit 0 with no warning. check_vault() and wrong_lists() give no line
	from tests import version_view_ground_truth as view_truth
	from tests.test_history import cut_warning, recorded_in
	from tests.test_long_paths import an_attempt, cut_between_the_two_renames, stopped_with
	from tests.vault_oracle import check_vault, snapshot_tree
	mkfs, fstype, size_mib, _ = E1_PROBE_FILESYSTEMS['ntfs3']
	lacking = q60_lacking('ntfs3')
	if lacking:
		n1('ntfs3', f'not run: the VM has no {", ".join(lacking)}')
		pytest.skip(f'needs {", ".join(lacking)}')
	with loop_filesystem(str(tmp_path), 'vault', mkfs, fstype, size_mib) as vault_disk:
		image = os.path.join(str(tmp_path), 'vault.img')
		def mounted(options):
			# the same image mounted again on its loop device, with options or none; the cut batch's handles closed first, so it unmounts
			gc.collect()
			subprocess.run(['umount', vault_disk], check=True)
			subprocess.run(['mount', '-t', fstype, '-o', f'loop,{options}' if options else 'loop', image, vault_disk], check=True)
		def history_of_a():
			# history of a.txt as an operator runs it: (exit code, stderr)
			capsys.readouterr()
			code = rv.run_command(['history', os.path.join(job.monitor, 'a.txt'), '--rule', job.rule_path, '--state_dir', os.path.join(str(tmp_path), 'state')])
			return code, capsys.readouterr().err
		job = e1_job(str(tmp_path), vault_disk, 'route_b')
		seed_monitor(job, {'p/s': 's', 'p/CON/x': 'x', 'a.txt': 'a'})
		shown_failure(run_backup, job)
		write_rule(job)
		names = version_names(job, 0)
		assert 'p/CON/x' in names
		expected = {0: snapshot_tree(job.monitor)}
		write(os.path.join(job.monitor, 'p', 'CON', 'x'), 'x2')
		previous, _ = cut_between_the_two_renames(job, monkeypatch, 'p/CON', 'p/CON/x')
		kept = os.path.join(previous, 'p', 'CON')
		mounted('windows_names')
		vault_type = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(vault_disk))[4]
		n1('ntfs3', 'route B', 'vault type', os.fsdecode(vault_type))
		assert vault_type == Q60_TYPES['ntfs3']
		for _ in range(2):
			stopped_with(job, capsys, 'p/CON')
			assert not os.path.lexists(kept) and 'p/CON' not in version_names(job, 0)
		code, err = history_of_a()
		n1('ntfs3', 'route B', 'stopped twice; history exit', code)
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, recorded_in('p/CON', 0))), err
		mounted('')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, out[-4000:]
		expected[1] = snapshot_tree(job.monitor)
		versions = committed_versions(job)
		assert len(versions) == 2 and version_names(job, 0) == names
		with open(os.path.join(versions[-1], 'p', 'CON', 'x')) as f:
			assert f.read() == 'x2'
		assert history_of_a() == (0, '')
		rv.get_vault_info(job.job_vault)
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		n1('ntfs3', 'route B', 'passed')


# ---- round 0.55.9, spec section 14 (Task 9): a monitored folder that is itself the mount point of a disk mounted outside fstab, with an N/A
# signature: an ext4 loop mounted there by hand, or a real mergerfs pool over two ext4 loops mounted there. The VM gate's (Task 21), each run on
# 0.55.8 first. The job's two threads run as the daemon starts them, through run_job() (tests/test_inotify.py's _a_supervised_job()), the retry
# shortened to 2 s and the minimum snapshot delay 5 s, so the batch a mount's look queues comes after the mount. The mount's mountinfo id and
# device are printed as Q41 lines before each unmount and after each mount: where they come back changed, the batch after the mount fails its
# attempt on 0.55.8 too, which is then not blind, and the lines say so

# the minimum snapshot delay and the first retry of these tests, in seconds (above)
Q41_DELAY, Q41_RETRY = 5, 2
NEEDS_POOL = pytest.mark.skipif(not shutil.which('mergerfs') or not shutil.which('fusermount3') or not os.path.exists('/dev/fuse'),
	reason='needs mergerfs, fusermount3 and /dev/fuse')
Q41_KINDS = ['ext4', pytest.param('pool', marks=NEEDS_POOL)]
# scratch_images.py's check of what an ext4 loop needs (root with CAP_SYS_ADMIN, the tools), less its REVERB_SCRATCH: these images are made
# under tmp_path
EXT4_MISSING = missing('mkfs.ext4', 'losetup', 'mount', 'umount', scratch=False)
needs_ext4 = pytest.mark.skipif(bool(EXT4_MISSING), reason=f'needs {", ".join(EXT4_MISSING)}, for ext4 on a loop image')


def q41(*parts):
	print('Q41', *parts, file=sys.__stdout__, flush=True)


class MonitoredMount:
	"""
	The folder <base>/m, the mount point of a disk mounted by hand (no fstab line), mounted at the start: kind 'ext4', an ext4 loop image
	attached to one loop device for the whole test, so it comes back on the same device as a real disk does (a mount -o loop of the image
	each time would take a new device, a change 0.55.8 sees); 'pool', a mergerfs pool over two ext4 loops mounted at <base>/d1 and <base>/d2.
	mount() and unmount() (lazy too) put it there and take it away, each printing the mount's id and device (fingerprint()) and returning
	them; close() takes everything down and removes the images. A setup that fails part way takes down what it put up before it raises, so a
	test's finally has nothing to close.
	"""
	def __init__(self, base, kind):
		self.kind, self.point = kind, os.path.join(base, 'm')
		self.images, self.disks, self.device = [], [], None
		try:
			os.makedirs(self.point)
			for name in (['disk'] if kind == 'ext4' else ['d1', 'd2']):
				image = os.path.join(base, f'{name}.img')
				self.images.append(image)
				with open(image, 'wb') as f:
					f.truncate(64 * MIB)
				subprocess.run([*MKFS['ext4'], image], check=True, stdout=subprocess.DEVNULL)
				if kind == 'ext4':
					self.device = attach_loop(image)
				else:
					disk = os.path.join(base, name)
					os.makedirs(disk)
					subprocess.run(['mount', '-t', 'ext4', '-o', 'loop', image, disk], check=True)
					self.disks.append(disk)
			self.mount()
		except BaseException:
			self.close()
			raise

	def fingerprint(self):
		"""The mount id and device mountinfo gives the topmost mount at the point, or None (the test paths need no unescaping)."""
		found = None
		with open('/proc/self/mountinfo', encoding='utf-8') as f:
			for line in f:
				fields = line.split()
				if fields[4] == self.point:
					found = (fields[0], fields[2])
		return found

	def mount(self):
		if self.kind == 'ext4':
			subprocess.run(['mount', '-t', 'ext4', self.device, self.point], check=True)
		else:
			subprocess.run(['mergerfs', ':'.join(self.disks), self.point, '-o', MERGERFS_OPTIONS], check=True)
		fingerprint = self.fingerprint()
		q41(self.kind, 'mounted: mount id and device', fingerprint)
		return fingerprint

	def unmount(self, lazy=False):
		fingerprint = self.fingerprint()
		q41(self.kind, 'before the', 'lazy unmount' if lazy else 'unmount', ': mount id and device', fingerprint)
		if self.kind == 'ext4':
			take_off('umount', *(['-l'] if lazy else []), self.point)
		else:
			take_off('fusermount3', '-u', *(['-z'] if lazy else []), self.point)
		return fingerprint

	def close(self):
		# each step tried whatever the one before it did, so a failed one leaves no more behind than its own part. lazily: a pool's
		# mergerfs, detached with a file still open, lets its disks go only once it has ended
		def attempt(what, call):
			# a step that fails says so in a q41 line and leaves the rest to be tried: a missing command (FileNotFoundError) fails as a nonzero exit does
			try:
				call()
			except (OSError, subprocess.CalledProcessError) as e:
				q41(self.kind, 'close: the', what, 'failed:', repr(e))
		if self.fingerprint() is not None:
			attempt('lazy unmount', lambda: self.unmount(lazy=True))
		for disk in self.disks:
			attempt(f'lazy unmount of {disk}', lambda disk=disk: subprocess.run(['umount', '-l', disk], check=False))
		if self.device is not None:
			# a device still held by a lazy unmount is detached once the last user lets it go
			attempt('detach of the loop device', lambda: subprocess.run(['losetup', '-d', self.device], check=False))
		for image in self.images:
			attempt(f'removal of {image}', lambda image=image: os.path.lexists(image) and os.remove(image))


def mount_point_job(base, monitor):
	"""A job whose monitored folder is monitor and whose vault is <base>/vault, off the monitored disk."""
	vault = os.path.join(base, 'vault')
	os.makedirs(vault)
	return JobPaths(base, monitor, vault, 'job', os.path.join(vault, 'job'), os.path.join(base, 'rule.tsv'))


def backups_ended(monkeypatch):
	"""A list that gets one item for each rv.do_backup() call that returns or raises from now on."""
	ended = []
	real = rv.do_backup
	def do_backup(*args, **kwargs):
		try:
			return real(*args, **kwargs)
		finally:
			ended.append(None)
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	return ended


def in_the_newest_version(job, *rels):
	versions = committed_versions(job)
	return bool(versions) and all(os.path.lexists(os.path.join(versions[-1], rel)) for rel in rels)


@needs_ext4
@pytest.mark.parametrize('kind', Q41_KINDS)
def test_a_monitored_mount_point_mounted_again_is_backed_up_with_no_restart(tmp_path, poll_fast, monkeypatch, kind):
	# FAILS: on 0.55.8 where the mount came back with the same id and device, as the Q41 lines show (spec section 14's VM test 1). The
	# monitored folder is unmounted, then mounted again once the watcher watches the bare folder under it (its second 'Adding watch for'):
	# the watcher looks at the table the mount brings, finds another device and inode than the bare folder's, and watches the disk afresh,
	# so a file written after the batch that follows the mount has ended is in a version within a minute, with no restart; an attempt fails
	# only where the mount's logged id or device came back changed. 0.55.8, with them unchanged (a quick remount may give both back, for
	# the pool's FUSE device too, as the kernel hands out the lowest free ones: by reading), fails no attempt and keeps watching the bare
	# folder the disk hides: that file is in no version after three minutes. Where they changed, 0.55.8 fails the batch after the mount too
	# and watches the disk at its next attempt: not blind, so it passes there, as the Q41 lines show
	from tests.test_inotify import _a_supervised_job
	disk = MonitoredMount(str(tmp_path), kind)
	try:
		job = mount_point_job(str(tmp_path), disk.point)
		seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
		ended = backups_ended(monkeypatch)
		with _a_supervised_job(job, monkeypatch, min_snapshot_delay_seconds=Q41_DELAY, retry_seconds=Q41_RETRY) as run:
			before = disk.unmount()
			wait_until(lambda: len(run.watcher_said('Adding watch for ')) == 2, timeout=10, message='the bare folder under the mount point is not watched')
			after = disk.mount()
			count = len(ended)
			wait_until(lambda: len(ended) > count, timeout=60, message='no batch after the mount')
			write(os.path.join(disk.point, 'late.txt'), 'written after the mount')
			started = time.monotonic()
			wait_until(lambda: in_the_newest_version(job, 'late.txt', 'a.txt', 'd/x.txt'), timeout=180,
				message='the file written after the mount is in no version after three minutes')
			took = time.monotonic() - started
			q41(kind, 'the file written after the mount is in a version after', f'{took:.1f} s; attempts', run.attempts)
			assert took <= 60
			assert run.attempts == ([1] if after == before else [1, 2])
	finally:
		disk.close()


@needs_ext4
@pytest.mark.parametrize('kind', Q41_KINDS)
def test_a_monitored_mount_point_out_past_the_retry_is_compared_whole_when_back(tmp_path, poll_fast, monkeypatch, kind):
	# FAILS: spec section 14's VM test 2. Unmounted past the retry: the batch after the unmount fails the attempt, and the retry over the bare
	# folder commits the empty version (Q38's, approved), as on 0.55.8. Mounted again: the watcher looks at the table the mount brings and
	# watches the disk afresh, the next batch fails that attempt (the mount differs from the bare folder's), and the next attempt's version
	# holds every file again and one written after the mount, within a minute, with no restart. On 0.55.8 the retry's watcher stays on the
	# bare folder the disk hides: nothing written after the mount is backed up within three minutes
	from tests.test_inotify import _a_supervised_job
	disk = MonitoredMount(str(tmp_path), kind)
	try:
		job = mount_point_job(str(tmp_path), disk.point)
		seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
		with _a_supervised_job(job, monkeypatch, min_snapshot_delay_seconds=Q41_DELAY, retry_seconds=Q41_RETRY) as run:
			disk.unmount()
			wait_until(lambda: len(run.attempts) == 2, timeout=30, message='the batch after the unmount did not fail the attempt')
			wait_until(lambda: len(committed_versions(job)) == 2 and not in_the_newest_version(job, 'a.txt'), timeout=30,
				message='the retry over the bare folder committed no empty version')
			disk.mount()
			write(os.path.join(disk.point, 'late.txt'), 'written after the mount')
			started = time.monotonic()
			wait_until(lambda: in_the_newest_version(job, 'a.txt', 'd/x.txt', 'late.txt'), timeout=180,
				message='nothing written after the mount is in a version after three minutes')
			took = time.monotonic() - started
			q41(kind, 'every file and the one written after the mount are in a version after', f'{took:.1f} s; attempts', run.attempts)
			assert took <= 60
			assert run.attempts == [1, 2, 3]
	finally:
		disk.close()


@needs_ext4
@pytest.mark.parametrize('kind', Q41_KINDS)
def test_a_lazy_unmount_of_the_monitored_mount_point_fails_the_next_batch(tmp_path, poll_fast, monkeypatch, kind):
	# FAILS: spec section 14's VM test 3. A lazy unmount with a file on the disk held open read-only and nothing under the disk changed, so
	# no IN_UNMOUNT comes while it is held: the watcher looks at the table the detach brings, finds the bare folder there and watches it
	# afresh, and the job's next batch fails the attempt (the monitored filesystem changed under it) within the minimum snapshot delay and a
	# few seconds. 0.55.8 does not until that file is let go (a write under the detached disk would reach its old root watch and fail its
	# batch, so none is made)
	from tests.test_inotify import _a_supervised_job
	disk = MonitoredMount(str(tmp_path), kind)
	held = None
	try:
		job = mount_point_job(str(tmp_path), disk.point)
		seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
		with _a_supervised_job(job, monkeypatch, min_snapshot_delay_seconds=Q41_DELAY, retry_seconds=Q41_RETRY) as run:
			held = open(os.path.join(disk.point, 'a.txt'), 'rb')
			disk.unmount(lazy=True)
			started = time.monotonic()
			wait_until(lambda: len(run.attempts) >= 2, timeout=60, message='no failed attempt while a file on the detached disk is held open')
			took = time.monotonic() - started
			q41(kind, 'the attempt failed', f'{took:.1f} s after the lazy unmount')
			assert took <= Q41_DELAY + 10
			assert (f'Job failed: the monitored filesystem changed under {disk.point}', 'error') in run.backuper_lines
	finally:
		if held is not None:
			held.close()
		disk.close()


@needs_ext4
@NEEDS_POOL
def test_a_mergerfs_root_keeps_its_device_and_inode_across_tables(tmp_path, poll_fast, monkeypatch):
	# FAILS: spec section 14's VM test 4, the pool alone (the container's idle job): a mergerfs root's device and inode stay the same across
	# tables, so over three monitor passes one stat of the monitored folder a table, no difference, no second watch and no full comparison.
	# The stat count is new: 0.55.8 stats nothing after its start, and passes the rest
	from tests.test_inotify import _a_supervised_job, _passes, _root_looks
	disk = MonitoredMount(str(tmp_path), 'pool')
	try:
		job = mount_point_job(str(tmp_path), disk.point)
		seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
		with _a_supervised_job(job, monkeypatch, min_snapshot_delay_seconds=Q41_DELAY, retry_seconds=Q41_RETRY) as run:
			seen = _root_looks(job, monkeypatch)
			for _ in range(3):
				_passes(seen, 1)
				root = os.stat(disk.point)
				q41('pool root: device and inode', root.st_dev, root.st_ino)
			assert seen.count('table') >= 3 and seen == ['stat', 'table'] * seen.count('table'), seen
			assert run.watcher_said('The monitored folder ') == [] and len(run.watcher_said('Adding watch for ')) == 1
			assert run.full_comparisons() == 0 and run.attempts == [1]
	finally:
		disk.close()


# ---- round 0.56, spec section 17 (the tests file's section 17, VM): an extended attribute the vault refuses, on real filesystems. Not run in
# the container: the VM gate's (Task 24), each run on 0.55.9 first. Nothing in the harness sets VERIFY_CTIME_MARGIN_SECONDS (10), so each test
# sets it to 0 itself: at the default margin a full comparison within 10 s of the change reads the entry's attributes again. A batch is the
# backup of its entry's event, as the container tests of section 17 run one. The big attribute is 6,000 bytes of user.big, which ext4 holds
# only with ea_inode: on ext4 without it a set raises ENOSPC, which copystat() lets out (Step 0 of round 0.56's Task 17, the test VM,
# 2026-12-13)
BIG_XATTR = b'v' * 6000
# the line the test VM recorded (Step 0, 2026-12-13, coreutils 9.7) for a file with an ACL copied by the daemon's cp onto a vault mounted
# noacl (f2fs: ext4 refuses the noacl option on that kernel), verbatim but for the partial file's path
NOACL_LINE = re.compile(re.escape("cp: preserving permissions for '") + "([^']*)" + re.escape("': Operation not supported"))
# what makes a vault on ext4 that refuses user.big
EXT4_WITHOUT_EA_INODE = ['mkfs.ext4', '-q', '-F', '-O', '^ea_inode']


@contextlib.contextmanager
def refusing_vault(tmp_path, vault_mkfs, vault_type, vault_options=''):
	"""
	A job whose monitored folder is on ext4 with ea_inode (it holds user.big, and ACLs) and whose vault is on a filesystem vault_mkfs makes,
	mounted as vault_type with vault_options: 64 MiB loop images, unmounted and removed at the end.
	"""
	with loop_filesystem(str(tmp_path), 'monitored', ['mkfs.ext4', '-q', '-F', '-O', 'ea_inode'], 'ext4') as monitored_disk:
		with loop_filesystem(str(tmp_path), 'vault', vault_mkfs, vault_type, 64, vault_options) as vault_disk:
			yield e1_job(monitored_disk, vault_disk, 'refused')


def skip_lacking(*tools):
	"""A skip naming each of tools, mount and umount (which loop_filesystem() runs), root and CAP_SYS_ADMIN this machine lacks (a skip at the VM gate is a failure)."""
	lacking = missing('mount', 'umount', *tools, scratch=False)
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')


def logged(capsys) -> str:
	"""What was logged since the last read."""
	out = capsys.readouterr()
	return out.out + out.err


def test_a_created_file_with_a_big_xattr_has_one_warning_and_no_retry(tmp_path, poll_fast, monkeypatch, capsys):
	# Margin 0. On a vault on ext4 without ea_inode, a file created with a 6,000-byte user.big and
	# backed up by its create's batch: the daemon's cp -a copies it whole, prints nothing and exits 0, as coreutils' manual says of -a (it
	# keeps extended attributes "but ignore any failure to do that and print no corresponding diagnostic"), and the daemon names the attribute: the copy in the version without
	# user.big, one WARNING, no ERROR line, no mark, the batch's own time recorded; the full comparison after it makes no version
	from tests.test_io_errors import _marked_rows, _matched
	skip_lacking('mkfs.ext4')
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	rv.REFUSED_ATTRIBUTES_SAID.clear()
	with refusing_vault(tmp_path, EXT4_WITHOUT_EA_INODE, 'ext4') as job:
		seed_monitor(job, {'a.txt': 'a'})
		run_backup(job, matched_since=time.time_ns())
		new = os.path.join(job.monitor, 'n.txt')
		seed_monitor(job, {'n.txt': 'n'})
		os.setxattr(new, 'user.big', BIG_XATTR)
		capsys.readouterr()
		since = time.time_ns()
		v1 = run_backup(job, OrderedDict([event_entry(job, 'n.txt', 'create')]), matched_since=since)[-1]
		text = logged(capsys)
		assert 'without all of its metadata' not in text and 'Failed to copy metadata ' not in text, text
		assert text.count(f'Copied {new} without its extended attributes user.big, which the vault does not take (No space left on device)') == 1, text
		assert read(os.path.join(v1, 'n.txt')) == 'n' and 'user.big' not in os.listxattr(os.path.join(v1, 'n.txt'))
		assert _marked_rows(job) == [] and _matched(job) == (os.path.basename(v1), since)
		assert run_backup(job, matched_since=time.time_ns())[-1] == v1, 'the full comparison after the batch made a version'
		assert 'Failed to copy metadata ' not in logged(capsys)


@pytest.mark.parametrize('kind', ['folder', 'file'])
def test_a_new_folder_and_a_setfattr_with_a_big_xattr_are_retried_once(tmp_path, poll_fast, monkeypatch, capsys, kind):
	# FAILS: on 0.55.9 a version per full comparison: the batch whose copy was refused holds the matched time back (the first assert to fail
	# there was the time's, before this test gave the entry a mode of its own; with it, the mode-and-time assert, which comes before the
	# mark's and the time's, fails first, on a copy left at its creation mode where the refused attribute ended copystat() before its mode:
	# small-1 ran it in the test VM with the pin beside it (-k big_xattr matched three tests: these two cases and the pin
	# test_a_created_file_with_a_big_xattr_has_one_warning_and_no_retry, quiet then): 3 passed on 70e0d66 under umask 022 and 027, and with 0a4281d's reverberator.py
	# (0.55.9's) the [folder] and [file] cases fail at the mode-and-time assert under both (round 0.56.1 spec section 18). For the file the mark's comes
	# before the time's, as 0.55.9 marks no file row), so each full comparison reads the entry's
	# extended attributes again, finds user.big missing from its copy and copies it again, refused again, for good. Margin 0. On a vault on
	# ext4 without ea_inode, user.big (6,000 bytes) refused with ENOSPC through copy_file_meta()'s copystat(): (folder) a batch creating d
	# with it; (file) setfattr on a.txt and the batch of its attrib, Only Sync Attributes on. An ERROR line; the version's entry with the
	# entry's mode and mtime and without user.big, its row marked, the batch's time recorded; the first full comparison makes one version,
	# its ERROR line again (the mark's one retry), the row then the entry's own; the second makes none, with no ERROR line
	from tests.test_io_errors import _marked_rows, _matched, _row
	skip_lacking('mkfs.ext4')
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with refusing_vault(tmp_path, EXT4_WITHOUT_EA_INODE, 'ext4') as job:
		seed_monitor(job, {'a.txt': 'a'})
		run_backup(job, matched_since=time.time_ns())
		rel, event = ('d', 'create') if kind == 'folder' else ('a.txt', 'attrib')
		row = rel + '/' if kind == 'folder' else rel
		entry = os.path.join(job.monitor, rel)
		if kind == 'folder':
			os.mkdir(entry)
		os.setxattr(entry, 'user.big', BIG_XATTR)
		# a mode of its own, which the copy must keep (a copy left at its creation mode would pass the mode assert below otherwise), as the
		# container's test of the same does: one that differs from what the process's umask made it, whatever the umask (a fixed one is the
		# umask's own under 027, and the chmod then changes nothing: the wave's re-review, t14 F2)
		os.chmod(entry, a_mode_other_than(entry))
		capsys.readouterr()
		since = time.time_ns()
		v1 = run_backup(job, OrderedDict([event_entry(job, row, event)]), matched_since=since)[-1]
		assert logged(capsys).count('Failed to copy metadata ') == 1
		copy, source = os.lstat(os.path.join(v1, rel)), os.lstat(entry)
		assert (copy.st_mode, copy.st_mtime_ns) == (source.st_mode, source.st_mtime_ns)
		assert 'user.big' not in os.listxattr(os.path.join(v1, rel))
		assert _marked_rows(job) == [row]
		assert _matched(job) == (os.path.basename(v1), since)
		v2 = run_backup(job, matched_since=time.time_ns())[-1]
		assert v2 != v1, 'the full comparison after the failing version made no version'
		assert logged(capsys).count('Failed to copy metadata ') == 1
		assert _row(job, row).mode == source.st_mode
		assert run_backup(job, matched_since=time.time_ns())[-1] == v2, 'a refusal every time was tried more than once more'
		assert 'Failed to copy metadata ' not in logged(capsys)


def test_a_noacl_vaults_cp_line(tmp_path, poll_fast, monkeypatch, capsys):
	# FAILS: on 0.55.9 a version per full comparison: cp's line is a phrase COPY_METADATA_FAILURES lists, a WARNING and an accepted copy that
	# holds the matched time back and marks no file row (the first assert to fail there: the mark's), so each full comparison reads the file's
	# extended attributes again, finds its ACL (system.posix_acl_access) missing from the copy and copies it again, with the same line, for
	# good. Margin 0; Only Sync Attributes off (the cp route of the tests file's item 8, whose container test prints this line). The vault on
	# f2fs mounted noacl; a file created with an ACL (setfacl -m u:nobody:rwx) and backed up by its create's batch: the daemon's cp copies it
	# whole and prints Step 0's line verbatim, naming its partial file; a WARNING with that line alone, the copy in place with the file's mode
	# and mtime and no ACL, the row marked, the batch's time recorded. The line's fault is the ACL's alone (run in Task 24's VM session,
	# 2026-12-14: PASS on the branch, so cp leaves the copy at the source's mode when the ACL is refused, as expected; FAIL on 0.55.9 at the mark
	# assert), which leaves nothing the row compares, so the mark's retry is the last: the first full comparison makes one version
	# (a whole copy by cp, the same line), the second none
	from tests.test_io_errors import _marked_rows, _matched, _row
	skip_lacking('mkfs.ext4', 'mkfs.f2fs', 'setfacl')
	try:
		pwd.getpwnam('nobody')
	except KeyError:
		pytest.skip('needs the user nobody (setfacl -m u:nobody)')
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)

	def warned() -> int:
		# each WARNING's cp lines are Step 0's line alone, naming a copy in the vault's staging
		errors = re.findall(r' without all of its metadata: (.*)', logged(capsys))
		for error in errors:
			found = NOACL_LINE.fullmatch(error)
			assert found and '; ' not in error, error
			assert found.group(1).startswith(job.job_vault + os.sep) and is_a_copy(found.group(1)), error
		return len(errors)
	with refusing_vault(tmp_path, ['mkfs.f2fs', '-q', '-f'], 'f2fs', 'noacl') as job:
		seed_monitor(job, {'a.txt': 'a'})
		run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)
		new = os.path.join(job.monitor, 'n.txt')
		seed_monitor(job, {'n.txt': 'n'})
		subprocess.run(['setfacl', '-m', 'u:nobody:rwx', new], check=True)
		assert 'system.posix_acl_access' in os.listxattr(new)
		capsys.readouterr()
		since = time.time_ns()
		v1 = run_backup(job, OrderedDict([event_entry(job, 'n.txt', 'create')]), matched_since=since, only_sync_attributes=False)[-1]
		assert warned() == 1
		copy, source = os.lstat(os.path.join(v1, 'n.txt')), os.lstat(new)
		assert (copy.st_mode, copy.st_mtime_ns) == (source.st_mode, source.st_mtime_ns), 'the line left more than the ACL unlike the file'
		assert 'system.posix_acl_access' not in os.listxattr(os.path.join(v1, 'n.txt'))
		assert _marked_rows(job) == ['n.txt']
		assert _matched(job) == (os.path.basename(v1), since)
		v2 = run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)[-1]
		assert v2 != v1, 'the full comparison after the batch made no version: no retry'
		assert warned() == 1
		assert _row(job, 'n.txt').mode == source.st_mode
		assert run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)[-1] == v2, 'the retry was not the last'
		assert warned() == 0


# ---- round 0.56.4, spec section E3 (Task 2): a vault disk that is full just as a backup is finished

def free_bytes(path) -> int:
	found = os.statvfs(path)
	return found.f_bavail * found.f_frsize


@needs_mount
def test_a_vault_disk_full_as_a_backup_ends_goes_on_once_64_kib_are_free(tmp_path, poll_fast, monkeypatch):
	# FAILS: 'database or disk is full' again with 64 KiB free, as the next attempt lists the vault database anew (its version, whose change list
	# was whole, is kept) in one transaction, whose journal takes about 340 KiB at 3,000 files, the database's size. The vault on a tmpfs of its
	# own, of 64 MiB; V0 and V1; as V2's change list is written the disk is filled until 4 KiB are free, so the commit after it fails. The filler
	# cut until 64 KiB are free, the next attempt commits with no new version, and V0, V1 and V2 read as the monitored tree was at each
	page = 4096
	with ScratchTmpfs(str(tmp_path / 'disk')) as disk:
		job = e1_job(str(tmp_path / 'monitored'), disk.folder, 'full')
		seed_monitor(job, {f'folder-{i // 20:04d}/some-file-{i:06d}.txt': f'{i}\n' for i in range(3000)})
		expected = {0: snapshot_tree(job.monitor)}
		run_backup(job)
		for number in (1, 2):
			seed_monitor(job, {f'folder-0000/some-file-{number:06d}.txt': f'changed in {number}'})
			expected[number] = snapshot_tree(job.monitor)
			if number == 1:
				run_backup(job)
		filler = os.path.join(disk.folder, 'filler')
		real_write = rv.prepare_change_list
		filled = []
		def write(*args, **kwargs):
			with open(filler, 'wb', buffering=0) as f:
				while free_bytes(disk.folder) > page:
					f.write(bytes(page))
			filled.append(free_bytes(disk.folder))
			return real_write(*args, **kwargs)
		with monkeypatch.context() as patched, pytest.raises(sqlite3.OperationalError, match='database or disk is full'):
			patched.setattr(rv, 'prepare_change_list', write)
			run_backup(job)
		assert filled == [page]
		# from what the failed backup left free (12 KiB where it was run, its journal let go)
		os.truncate(filler, os.path.getsize(filler) - (64 * 1024 - free_bytes(disk.folder)))
		assert free_bytes(disk.folder) == 64 * 1024
		assert len(run_backup(job)) == len(expected)
		assert check_vault(job.job_vault, expected, set()) == []


# ---- round 0.56.5, the look at the newest version (VaultManifest.hold_to_folder()): the vault's f2fs replaced while its job runs, and a vault on a real share

@pytest.mark.parametrize('how', ['the_disk_itself_found_again', 'a_copy_of_its_image', 'a_copy_of_its_files'])
def test_what_the_vaults_f2fs_lacks_once_it_is_back_is_told_by_the_running_job(process_env, run_reverberator, how):
	# pin: passes on 0.56.4, which looks at each comparison (the test VM's to run, on both). The vault's disk, an f2fs alone, goes under a running job and is back with files of the newest version missing: itself, pulled and
	# found again (a disk of scsi_debug; the job waits for its signature), or a copy of its image or of its files, on another loop device, put there while the daemon is held still. The old mount leaves by umount -l, as the daemon has its database open there. The loss
	# is told within two minutes, at most one attempt fails and the next version is whole (told_by_the_running_job_and_copied_again()). The copy of the image keeps the inode numbers SQLite goes by, so the database stays writable and the running attempt's own look
	# says the loss: where that state is not told, a look stands for another filesystem than the database's. In the other two the attempt can fail at the database, and the next one's first look says it whatever the running one kept, so neither shows that
	from tests.test_process import told_by_the_running_job_and_copied_again, held_still, with_files_missing
	lacking = missing('mkfs.f2fs', 'mount', 'umount', *(('modprobe', 'modinfo') if how == 'the_disk_itself_found_again' else ('losetup',)))
	if not lacking and how == 'the_disk_itself_found_again' and subprocess.run(['modinfo', 'scsi_debug'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
		lacking.append('the kernel module scsi_debug')
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	os.makedirs(SCRATCH, exist_ok=True)
	base = os.path.realpath(tempfile.mkdtemp(prefix='replaced-', dir=SCRATCH))
	try:
		job, aside, images = create_job(base), os.path.join(base, 'aside'), os.path.join(base, 'images')
		os.mkdir(aside)
		with contextlib.ExitStack() as disks:
			def in_its_place(disk):
				newest = with_files_missing(disk.mount_point)
				subprocess.run(['umount', disk.mount_point], check=True)
				if os.path.ismount(job.vault):
					subprocess.run(['umount', '-l', job.vault], check=True)
				disk.mount_point = job.vault
				disk.mount()
				return newest
			if how == 'the_disk_itself_found_again':
				disk = disks.enter_context(PulledDisk(job.vault))
				def replace(daemon):
					disk.pull()
					subprocess.run(['umount', '-l', job.vault], check=True)
					disk.find()
					disk.mount_point = aside
					disk.mount()
					return in_its_place(disk)
			else:
				disk = disks.enter_context(LoopImage(images, 64, mount_point=job.vault))
				def replace(daemon):
					with held_still(daemon):
						flush_scratch(job.vault)
						copy = disks.enter_context(LoopImage(images, 64, source=disk.image if how == 'a_copy_of_its_image' else None))
						if how == 'a_copy_of_its_files':
							subprocess.run(['cp', '-a', job.vault + '/.', copy.mount_point], check=True)
						return in_its_place(copy)
			told_by_the_running_job_and_copied_again(job, process_env, run_reverberator, replace, 'auto' if how == 'the_disk_itself_found_again' else 'N/A')
	finally:
		shutil.rmtree(base)


def test_on_a_real_share_what_a_cut_backup_took_is_told_and_copied_again(tmp_path, monkeypatch, capsys):
	# FAILS on 0.56.4: the WARNING counts two entries of three, b/ and b/y.txt, and the next version lacks c.txt (the test VM's to run, on both). V0 to V2 on a vault on a Samba share mounted with mfsymlinks, whose client lists
	# links as files (asserted); V3 cut in its replay, its folder removed by hand: the next start tells the three, and the next version holds each file
	from tests import version_view_ground_truth as view_truth
	from tests.test_r_scan import a_change_backed_up, cut_batch, folder_of, gone_from, told, two_versions
	lacking = missing('smbd', 'mount', 'umount', 'mount.cifs')
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	if view_truth.ENABLED:
		# its reading of modes, owners and sizes was not made for a share
		monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped)
	shared, at = str(tmp_path / 'shared'), str(tmp_path / 'at')
	os.makedirs(shared)
	os.makedirs(at)
	with SambaShare(shared, str(tmp_path / 'first')) as share:
		# a mount of its own, as a vault's database needs nobrl (reference, on a vault on a CIFS share)
		subprocess.run(['mount', '-t', 'cifs', '-o', f'guest,vers=3.1.1,mfsymlinks,nobrl,nounix,port={share.port}', '//127.0.0.1/share', at], check=True)
		try:
			job = JobPaths(str(tmp_path), str(tmp_path / 'monitored'), at, 'job', os.path.join(at, 'job'), str(tmp_path / 'rule.tsv'))
			os.makedirs(job.monitor)
			a_change_backed_up(job, two_versions(job), 2)
			gone, newest = cut_batch(job), folder_of(job, 2)
			shutil.rmtree(gone)
			with os.scandir(newest) as entries:
				listed = {entry.name: entry.is_symlink() for entry in entries}
			assert listed == {'a': False, 'b': False, 'c.txt': False} and os.path.islink(os.path.join(newest, 'c.txt')) and not os.path.exists(os.path.join(newest, 'c.txt'))
			capsys.readouterr()
			made = run_backup(job)[-1]
			assert gone_from(job.job_vault, os.path.basename(newest), 3, 'b/', os.path.basename(gone)) in told(capsys.readouterr().out)
			assert version_number(os.path.basename(made)) == 3
			for rel in ('a/x.txt', 'b/y.txt', 'c.txt'):
				assert read(os.path.join(made, rel)) == read(os.path.join(job.monitor, rel)), rel
			run_backup(job)
			assert not [line for line in told(capsys.readouterr().out) if ' gone from ' in line]
		finally:
			subprocess.run(['umount', '-l', at], check=True)


@contextlib.contextmanager
def job_on_a_share(tmp_path, monkeypatch, fstype='cifs'):
	'''A job whose vault is a Samba share mounted without posix as fstype, the type the mount table then gives it, asserted; its monitored folder is the machine's own.'''
	from tests import version_view_ground_truth as view_truth
	lacking = missing('smbd', 'mount', 'umount', 'mount.' + fstype)
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	if view_truth.ENABLED:
		# its reading of modes, owners and sizes was not made for a share
		monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped)
	shared, at = str(tmp_path / 'shared'), str(tmp_path / 'at')
	os.makedirs(shared)
	os.makedirs(at)
	with SambaShare(shared, str(tmp_path / 'first')) as share:
		subprocess.run(['mount', '-t', fstype, '-o', f'guest,vers=3.1.1,mfsymlinks,nobrl,nounix,port={share.port}', '//127.0.0.1/share', at], check=True)
		try:
			assert rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(at))[4] == fstype.encode()
			job = JobPaths(str(tmp_path), str(tmp_path / 'monitored'), at, 'job', os.path.join(at, 'job'), str(tmp_path / 'rule.tsv'))
			os.makedirs(job.monitor)
			yield job
		finally:
			subprocess.run(['umount', '-l', at], check=True)


def test_on_a_real_share_the_names_it_refuses_are_left_out_and_the_rest_is_backed_up(tmp_path, monkeypatch, capsys):
	# FAILS on 0.56.4: no version is ever made (the test VM's to run). What a server answers for a name that is not UTF-8, and whether it takes a name
	# Windows gives a device (CON, aux.c), are printed, not known: whatever they are, the job goes on. One it takes may be listed under a short name of
	# the server's own, and opens by the name it was given
	with job_on_a_share(tmp_path, monkeypatch) as job:
		at = lambda name: os.path.join(job.monitor, name)
		unit, folder, latin, ok = 'dev-disk-by\\x2duuid.swap', 'd\\e', os.fsdecode(b'caf\xe9'), 'ok'
		seed_monitor(job, {unit: 'u', folder + '/f': 'f', latin: 'c', 'CON': 'n', 'aux.c': 'x', 'a:b': 'colon', ok: 'ok'})
		capsys.readouterr()
		version = shown_failure(run_backup, job)[-1]
		lines, held = name_lines(capsys), set(os.listdir(version))
		n1('share', sorted(held), lines)
		assert {'a:b', ok} <= held and read(os.path.join(version, 'a:b')) == 'colon' and not {unit, folder} & held
		assert {name: lines.get(rv.shown(at(name))) for name in (unit, folder)} == dict.fromkeys((unit, folder), cannot_store_line(errno.EINVAL))
		# looked up by name: the listing may give another
		stored = {name: text for name, text in ((latin, 'c'), ('CON', 'n'), ('aux.c', 'x')) if os.path.lexists(os.path.join(version, name))}
		assert all((name in stored) != (rv.shown(at(name)) in lines) for name in (latin, 'CON', 'aux.c'))
		assert {name: read(os.path.join(version, name)) for name in stored} == stored
		write(at(folder + '/g'), 'g')
		write(at(ok), 'ok2')
		versions = shown_failure(watched, job, ('create', at(folder + '/g')), ('attrib', at(folder) + '/'), ('modify', at(ok)))
		assert len(versions) == 2 and read(os.path.join(versions[-1], ok)) == 'ok2'
		assert {name: read(os.path.join(versions[-1], name)) for name in stored} == stored
		assert set(name_lines(capsys).values()) == {cannot_store_line(errno.EINVAL)}


def test_on_a_real_share_mounted_as_smb3_a_full_comparison_that_finds_nothing_makes_no_version(tmp_path, monkeypatch, capsys):
	# FAILS on 0.56.4: a version of every file at each (by the code; the test VM's to run). The modes are the ones such a mount shows, as it keeps none
	with job_on_a_share(tmp_path, monkeypatch, 'smb3') as job:
		seed_monitor(job, {'a': 'a', 'd/b': 'b'})
		for rel in ('a', 'd/b', 'd'):
			os.chmod(os.path.join(job.monitor, rel), 0o755)
			os.utime(os.path.join(job.monitor, rel), ns=(L1_MTIME_NS, L1_MTIME_NS))
		versions = shown_failure(run_backup, job)
		assert os.lstat(os.path.join(versions[0], 'a')).st_mtime_ns == L1_MTIME_NS // 100 * 100
		for _ in range(2):
			assert shown_failure(run_backup, job) == versions
