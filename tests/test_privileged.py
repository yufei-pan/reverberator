import contextlib
import errno
import os
import shutil
import struct
import subprocess
import sys
import threading
import pytest
import reverberator as rv
from tests.harness import JobPaths, write_committed_version, wait_until, committed_versions, run_backup, seed_monitor
from tests.scratch_images import MKFS, MOUNT_OPTIONS
from tests.test_long_paths import name_lines, read, version_names, watched, write
from tests.test_pool_writer import MERGERFS_OPTIONS, needs_mergerfs, real_pool

pytestmark = [
	pytest.mark.privileged,
	pytest.mark.skipif(
		os.geteuid() != 0 and os.environ.get('REVERB_PRIVILEGED') != '1',
		reason='requires root or REVERB_PRIVILEGED=1',
	),
]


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
		assert result == [rv.WATCH_RESULT_SELF_DESTRUCT]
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
			subprocess.run(['umount', mount_point], check=True)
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
	# FAILS: 0.55.8 fails at every attempt with "cannot look at <path> in the version: File name too long; ...". E1's step (b) on a real
	# mergerfs pool of two f2fs disks, the monitored disk a vfat loop holding a name of 300 bytes: the long file alone makes no version, with
	# its line; with a sibling change, the sibling is backed up. The pool's PC_NAME_MAX and each disk's are logged: mergerfs reports its
	# disks' smallest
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
	# FAILS: 0.55.8 has no VaultNames (AttributeError); on the branch a measurement: it asserts that each answer is refused, created, or a
	# JobFailure naming its errno, and logs each; a filesystem whose tools the VM has but which is not made or mounted is logged, the others
	# still asked, and fails the test at the end, as does ext4, f2fs, xfs or vfat with no answers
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
					answer = 'refused' if names.probe(name) else 'created'
				except rv.JobFailure as failure:
					cause = failure.__cause__
					assert isinstance(cause, OSError) and cause.errno in errno.errorcode and str(failure).endswith(os.strerror(cause.errno)), failure
					answer = f'failed: {errno.errorcode[cause.errno]} ({failure})'
				e1('probe', filesystem, label, f'{len(name)} bytes', answer)
			answered.append(filesystem)
	assert not_mounted == [], f'not made or mounted: {not_mounted}'
	assert [filesystem for filesystem in ('ext4', 'f2fs', 'xfs', 'vfat') if filesystem not in answered] == []
