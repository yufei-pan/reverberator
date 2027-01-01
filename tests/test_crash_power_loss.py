'''
The power loss model of the crash runs (spec section 9), behind REVERB_SCRATCH: a fresh f2fs loop image with the live disks'
features and mount options; a child runs batch 3 and at step c the filesystem stops with no checkpoint (the shutdown ioctl with
flag 2, as f2fs_io shutdown 2); then umount, mount, the scan and a retry, and the oracle reads every version. The sweeps run on
ext4 and XFS images too (spec section 5.2): design R rests on what each keeps of a rename across a power cut. The vault's syncs flush the loop image for real
here, as a committed copy means its bytes are on the disk.

The shutdown and the flush go through tests/scratch_images.py, which refuses anything but a loop image this process attached
under REVERB_SCRATCH: this host holds many live f2fs mounts, and a shutdown of one takes a production filesystem down.
REVERB_CRASH_FULL=1 runs every step; by default a stride.
'''
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
from collections import Counter, deque

import pytest

import reverberator as rv
from tests.conftest import REAL_SYNC_VAULT_FILESYSTEMS
from tests import scratch_images, version_view_ground_truth as view_truth
from tests.crash_batches import after_retries, batch3_of, build_base, prepare, raw_events, restore
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, kill_own_group, kill_run, KillPoints, retry, run_do_backup
from tests.harness import committed_versions, create_job
from tests.scratch_images import flush_scratch, LoopImage, needs_ext4, needs_f2fs, needs_xfs, NotOurLoopImage, our_mount_point, SCRATCH, shut_down_scratch
from tests.test_crash_harness import kill_points, lose_the_manifest
from tests.vault_oracle import check_vault, rows_match_vault, snapshot_tree, unlisted_changes, version_number

# the loop image of a run: a sparse file, so what the vault writes is all it takes of tmpfs. XFS needs 300 MiB at least
IMAGE_MIB = 512
# the filesystems a sweep runs on, each skipped with what it lacks
FILESYSTEMS = [pytest.param('f2fs', marks=needs_f2fs), pytest.param('ext4', marks=needs_ext4), pytest.param('xfs', marks=needs_xfs)]


def flushing_for_real(module):
	'''
	The vault's syncs flush the loop image, at the binding: the real helper above it syncs through the handles each unit opened
	before its writes, as the daemon does, and an fd's path finds its image (flush_scratch()). A stub higher up would commit copies
	that a power loss loses, and never run through the handles.
	'''
	module.sync_vault_filesystems = REAL_SYNC_VAULT_FILESYSTEMS
	module.LIBC_SYNCFS = lambda fd: flush_scratch(os.readlink(f'/proc/self/fd/{fd}')) or 0


def recorded_version(job_vault):
	try:
		connection = sqlite3.connect(f'file:{os.path.join(job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True)
		try:
			row = connection.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
		finally:
			connection.close()
	except sqlite3.Error as e:
		return f'unreadable: {e}'
	return None if row is None else row[0]


def state_after(job_vault, old_list_of_2):
	'''What the remount left, in words: which of the commit's steps a power loss kept.'''
	names = os.listdir(job_vault)
	folders = {version_number(name): name for name in names if version_number(name) is not None}
	lists = {number: [name for name in names if rv.change_list_names(name, folder)] for number, folder in folders.items()}
	manifest_names_3 = (rv.vault_version_number(recorded_version(job_vault) or '') or 0) >= 3
	private = any(name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX) for name in names)
	if 3 not in folders:
		return 'no version 3 folder; manifest names 3' if manifest_names_3 else ('V0 still there' if 0 in folders else 'V0 pruned, no version 3 folder')
	if not lists[3]:
		if manifest_names_3:
			held = 'list in its private folder' if private else 'list nowhere'
			return f'manifest names 3, {held}, previous list ' + ('under its old name' if old_list_of_2 in lists.get(2, ()) else 'renamed')
		return 'skeleton or tree of version 3, not committed' + (', a private list' if private else '')
	placed_old_name = old_list_of_2 in lists.get(2, ())
	return 'list of 3 placed, previous list under its old name' if placed_old_name else 'list of 3 placed, previous list renamed'


@pytest.mark.unit
def test_the_helper_refuses_all_but_a_loop_image_of_this_test(tmp_path, monkeypatch):
	ran = []
	# what findmnt answers for a path under the scratch folder, as the helper reads it: no host's mount table is asked
	found = ['']
	def recording(command, *args, **kwargs):
		ran.append(command[0])
		return subprocess.CompletedProcess(command, 0, found[0], '')
	monkeypatch.setattr(scratch_images.subprocess, 'run', recording)
	monkeypatch.delenv('REVERB_SCRATCH', raising=False)
	for call in (flush_scratch, shut_down_scratch):
		with pytest.raises(NotOurLoopImage):
			call(str(tmp_path))
	monkeypatch.setenv('REVERB_SCRATCH', 'relative/path')
	with pytest.raises(NotOurLoopImage):
		our_mount_point(str(tmp_path))
	# outside the scratch folder, a live disk's path among them: not even looked at
	scratch = tmp_path / 'scratch'
	scratch.mkdir()
	monkeypatch.setenv('REVERB_SCRATCH', str(scratch))
	# nothing of the kernel is reached: the shutdown ioctl, and the open of a path it would be issued on (the planted ones, and the scratch
	# folder), fail the test if called, so that an open of a planted path made before the checks of our_mount_point() would show (a sweep
	# of the tests that could reach a live disk, 2026-12-13). The root check is pinned alone, by the stand-in findmnt, which answers nothing
	# here, so that its removal shows as a findmnt that ran (ran == [] below). The two loop-device checks (the /dev/loopN pattern and the
	# attached-image check) overlap: either alone refuses the answers the stand-in gives for a path under the scratch folder, below, so only
	# both removed shows. Other opens go to the real function
	planted = {'/', '/mnt/disk1', '/mnt/fast2', str(tmp_path), str(scratch)}
	reached = []
	real_open = os.open
	def kernel_ioctl(*args, **kwargs):
		reached.append(('ioctl', args))
		raise AssertionError(f'the helper issued an ioctl: {args}')
	def guarded_open(path, *args, **kwargs):
		if isinstance(path, (str, bytes, os.PathLike)) and os.fsdecode(path) in planted:
			reached.append(('open', path))
			raise AssertionError(f'the helper opened {path}')
		return real_open(path, *args, **kwargs)
	monkeypatch.setattr(scratch_images.fcntl, 'ioctl', kernel_ioctl)
	monkeypatch.setattr(scratch_images.os, 'open', guarded_open)
	for path in ('/', '/mnt/disk1', '/mnt/fast2', str(tmp_path)):
		for call in (flush_scratch, shut_down_scratch):
			with pytest.raises(NotOurLoopImage):
				call(path)
	assert ran == [] and reached == []
	# under it, on a filesystem that is no loop device (findmnt names none, or a disk): only findmnt runs
	for answer in ('', f'/dev/nvme0n1 {scratch}\n'):
		found[0] = answer
		for call in (flush_scratch, shut_down_scratch):
			with pytest.raises(NotOurLoopImage):
				call(str(scratch))
	assert ran == ['findmnt'] * 4 and reached == []


@pytest.mark.unit
def test_the_helper_refuses_a_loop_device_of_someone_else(monkeypatch, tmp_path):
	# as findmnt answers for a path under the scratch folder: a loop device this test never attached, and one holding another image
	scratch = tmp_path / 'scratch'
	scratch.mkdir()
	monkeypatch.setenv('REVERB_SCRATCH', str(scratch))
	answers = {'findmnt': f'/dev/loop7 {scratch}/mnt\n', 'losetup': '/elsewhere/image\n'}
	ran = []
	def answering(command, *args, **kwargs):
		ran.append(command[0])
		return subprocess.CompletedProcess(command, 0, answers.get(command[0], ''), '')
	monkeypatch.setattr(scratch_images.subprocess, 'run', answering)
	monkeypatch.setattr(scratch_images, 'ATTACHED', {})
	with pytest.raises(NotOurLoopImage):
		shut_down_scratch(str(scratch))
	monkeypatch.setattr(scratch_images, 'ATTACHED', {'/dev/loop7': f'{scratch}/image'})
	with pytest.raises(NotOurLoopImage):
		shut_down_scratch(str(scratch))
	answers['findmnt'] = '/dev/nvme0n1 /mnt/fast2\n'
	with pytest.raises(NotOurLoopImage):
		flush_scratch(str(scratch))
	assert 'sync' not in ran


@pytest.mark.unit
def test_a_loop_device_taken_by_another_run_between_find_and_set_up_is_tried_again(monkeypatch, tmp_path):
	# losetup -f finds a free device and then sets it up: two runs at once can both find the same one, and the second exits 1. nothing has been
	# done to the vault then, so it is not a run gone wrong
	answers = [subprocess.CompletedProcess(['losetup'], 1, '', 'losetup: cannot find free device'), subprocess.CompletedProcess(['losetup'], 1, '', ''),
		subprocess.CompletedProcess(['losetup'], 0, '/dev/loop9\n', '')]
	tried = []
	def answering(command, *args, **kwargs):
		tried.append(command[0])
		return answers.pop(0)
	monkeypatch.setattr(scratch_images.subprocess, 'run', answering)
	monkeypatch.setattr(scratch_images.time, 'sleep', lambda seconds: None)
	monkeypatch.setattr(scratch_images, 'ATTACHED', {})
	image = LoopImage(str(tmp_path), 1)
	image.image = str(tmp_path / 'image')
	image.attach()
	assert image.device == '/dev/loop9' and tried == ['losetup'] * 3 and scratch_images.ATTACHED == {'/dev/loop9': image.image}
	# a device that never comes is an error, after a few tries
	answers[:] = [subprocess.CompletedProcess(['losetup'], 1, '', 'busy')] * scratch_images.ATTACH_TRIES
	with pytest.raises(subprocess.CalledProcessError):
		image.attach()


@pytest.mark.unit
def test_no_test_calls_f2fs_io_or_syncfs_but_through_the_helper():
	# the shutdown is the kernel's ioctl now (FS_IOC_SHUTDOWN on f2fs and ext4, XFS_IOC_GOINGDOWN on XFS, one number: 0x8004587D), issued from
	# Python by scratch_images.py alone, so the guard names the ioctl as well as f2fs_io, which no test runs any more
	tests = os.path.dirname(os.path.abspath(__file__))
	for name in sorted(os.listdir(tests)):
		if not name.endswith('.py') or name in ('scratch_images.py', os.path.basename(__file__)):
			continue
		with open(os.path.join(tests, name), encoding='utf-8') as f:
			text = f.read()
		assert not re.search(r"""['"]f2fs_io['"]|['"]sync['"],\s*['"]-f['"]|FS_IOC_SHUTDOWN|0x8004587[dD]|GOINGDOWN""", text), name


@pytest.mark.privileged
@needs_f2fs
def test_the_helper_refuses_a_loop_image_it_did_not_attach():
	# mounted as the other tests mount it, by mount -o loop: not attached here
	with scratch_images.f2fs_mount(os.path.join(SCRATCH, 'unattached'), 64) as mount_point:
		with pytest.raises(NotOurLoopImage):
			shut_down_scratch(mount_point)
		with pytest.raises(NotOurLoopImage):
			flush_scratch(mount_point)
		# and it still works: nothing went down
		with open(os.path.join(mount_point, 'alive'), 'w') as f:
			f.write('alive')


@pytest.mark.privileged
@needs_f2fs
def test_the_helper_takes_only_while_attached():
	with LoopImage(os.path.join(SCRATCH, 'attached'), 64) as image:
		assert our_mount_point(image.mount_point) == os.path.realpath(image.mount_point)
		flush_scratch(image.mount_point)
		path = image.mount_point
	with pytest.raises(NotOurLoopImage):
		flush_scratch(path)


@pytest.fixture(params=[False, True], ids=['attributes_copied', 'only_sync_attributes'])
def only_sync(request):
	return request.param


def old_list_name(job_vault, number):
	folder = next(name for name in os.listdir(job_vault) if version_number(name) == number)
	return next(name for name in os.listdir(job_vault) if rv.change_list_names(name, folder))


def sweep(only_sync, tmp_name, flush_step=None, filesystem='f2fs'):
	"""
	Batch 3 at each step, the power going there; a retry, and the oracle, on a loop image of filesystem. flush_step(step) names the
	step before which the filesystem was last checkpointed (synced), None to have none: with none, most steps only roll back to
	before the batch.
	"""
	from tests.crash_batches import link_shape_wrong
	options = {'only_sync_attributes': only_sync}
	with LoopImage(os.path.join(SCRATCH, tmp_name), IMAGE_MIB, filesystem=filesystem) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		vault = prepare(root, **options)
		job = vault.job
		def fresh():
			restore(vault)
			flush_scratch(root)
			return old_list_name(job.job_vault, 2)
		fresh()
		total = kill_run(job, fault=flushing_for_real, options=options).steps
		assert total > 0
		wrong = []
		states = Counter()
		points = kill_points(total)
		for point in points:
			old_list = fresh()
			flush_at = None if flush_step is None else (flush_step(point), lambda: flush_scratch(root))
			cut = kill_run(job, point, fault=flushing_for_real, options=options, before_kill=lambda: shut_down_scratch(image.mount_point), flush_at=flush_at)
			if not cut.killed:
				# past the end: the power goes right after the batch
				shut_down_scratch(image.mount_point)
			image.remount()
			state = state_after(job.job_vault, old_list)
			states[state] += 1
			again = retry(job, fault=flushing_for_real, options=options)
			if cut.error is not None or (point <= total and not cut.killed) or again.error is not None or again.committed is not True:
				wrong.append((point, state, cut, again))
				continue
			problems = (check_vault(job.job_vault, after_retries(job.job_vault, vault.expected), set(), free_file_meta=only_sync) + view_truth.wrong_lists(job.job_vault)
				+ rows_match_vault(job.job_vault) + unlisted_changes(job.job_vault, job.monitor, after_retries(job.job_vault, vault.expected)) + link_shape_wrong(job.job_vault))
			if problems:
				wrong.append((point, state, problems[:8]))
		print(f'power loss on {filesystem}: {len(points)} of {total} steps run, {len(wrong)} wrong; what the remount left: {dict(states)}')
		assert not wrong, f'{len(wrong)} of {len(points)} steps wrong: {wrong[:4]}'


@pytest.mark.privileged
@pytest.mark.parametrize('filesystem', FILESYSTEMS)
def test_every_step_survives_a_power_loss(only_sync, filesystem):
	sweep(only_sync, 'power-loss', filesystem=filesystem)


@pytest.mark.privileged
@pytest.mark.parametrize('filesystem', FILESYSTEMS)
@pytest.mark.parametrize('flush_step', [lambda step: max(1, step // 2), lambda step: max(1, step - 1)], ids=['midway', 'just_before'])
def test_every_step_survives_a_power_loss_after_a_checkpoint(only_sync, flush_step, filesystem):
	# with no checkpoint the run mostly rolls back to before the batch: here the state at an earlier step is on the disk, and what came after it is lost
	sweep(only_sync, 'power-loss-checkpoint', flush_step, filesystem)


class TracedSteps(KillPoints):
	'''
	KillPoints that kills nothing and keeps each step it counts in trace, in their order (step n at trace[n - 1], as KillPoints numbers them
	from 1): its kind and the paths its call names, as given (a commit's and an exchange's, counted through wrappers, carry the last event's).
	An uncut run's trace finds a window of steps by what each does.
	'''
	def __init__(self, job_vault: str):
		super().__init__(job_vault)
		self.trace = []
		self.call = threading.local()
		# KillPoints' own lock covers the step's number and not this append, and is not reentrant: copy threads count steps at once, so the
		# number and the append go under a lock of this class, and trace[n - 1] is step n
		self.order = threading.Lock()

	def hook(self, event: str, args: tuple) -> None:
		self.call.args = args
		super().hook(event, args)

	def step(self, kind: str) -> None:
		with self.order:
			super().step(kind)
			self.trace.append([kind] + [os.fsdecode(arg) for arg in getattr(self.call, 'args', ())[:2] if isinstance(arg, (str, bytes))])


def list_rows(path):
	'''(path, event, source) of each row of the change list at path, sorted: what two runs of one batch write alike (a row's time is its run's).'''
	return sorted((row.path, row.event, row.source_path) for row in rv.iter_change_list(path))


@pytest.mark.privileged
@pytest.mark.parametrize('filesystem', FILESYSTEMS)
@pytest.mark.parametrize('database', ['removed', 'kept'])
def test_a_power_loss_in_the_change_lists_write_never_places_part_of_it(filesystem, database):
	# FAILS: [kept] on 0.56.1 (e4b2801): where the remount left the list at its name, the retry over the database the remount left (naming V2,
	# as the kill comes before the commit) rolls that state forward, V3's list a new file (not the private one's inode), where round 0.56.2
	# places the list whatever the database names (spec 1, the user's answer of 2026-12-17, Q113 (a); the gates' run, Task 19 step 18 selects
	# these with -k "change_lists_write and kept"). Run so in the test VM in Task 19's session B: on 0.56.1 (its module under ce795e6's tests)
	# 1 of 6 kill points wrong on each of f2fs, ext4 and XFS, the commit's, the list at its name not placed; on ce795e6, 0 of 6 on each.
	# pin: [removed] passed in the test VM on c122ac6, round 0.56.1's branch before its release (below, 0 of 6 wrong): that run's code is
	# c122ac6's, not 0.56.1 as released (e4b2801); session B's run of 0.56.1's module under ce795e6's tests states no [removed] result. It
	# passes on c75a135: Task 20's gates on c75a135, 2026-12-21, runs 4a and 8e (all six cases).
	# [removed] is round 0.56.1's case, as it was written:
	# FAILS on 0.56, the base of round 0.56.1's Task 4: where the remount left the list at its name, the retry over the lost database rolls the tree forward, V3's list
	# a new file (not the private one's inode), where this expects the private list placed. Run in the test VM on c122ac6, 2026-12-17: on 0.56 it fails
	# first at an AttributeError, rv.WHOLE_LIST_FOLDER_PREFIX, a name 0.56 lacks; with the two names the test reads added to a scratch copy of
	# 0.56 as aliases (WHOLE_LIST_FOLDER_PREFIX = CHANGE_LIST_FOLDER_PREFIX, 0.56's own prefix, which its private folder carries, and
	# CHANGE_LIST_TEMP_NAME = 'writing' + CONTENT_FILE_EXTENSION_NAME; informational, not 0.56 itself) it fails so on f2fs, ext4 and XFS, 1 of
	# 4 kill points wrong (the commit's), the list at its name not placed. On 0.56's write
	# a checkpoint inside the write keeps part of a list at its name (reasoned: the write's design check's power-cut rows; not seen in that
	# run), which the placement would take. On round 0.56.1's branch (c122ac6, before its release): 6 kill points, 0 wrong, on each of the
	# three. Spec 1, VM test 6
	# (Q105's write on the real filesystems; Task 19 step 18): batch 3 cut at each kill point from its change list's private folder's mkdir to
	# its commit point (both found by what the step does, in an uncut run's trace), the filesystem checkpointed just before it (flush_at at the
	# step before the kill's, as sweep()'s just_before: fsync is no kill point and the commit is, so at the commit's kill point the checkpoint
	# comes before the list's rename, and one at the kill step itself would take the rename with it and pass without the private folder's
	# flush), the power going there. After the remount a file at the list's name in a private folder, where one shows, holds every row of the
	# uncut run's list (path, event and source), and one shows at the commit's kill point, past the private folder's flush; then the database
	# removed (its journal with it) and a retry: where the remount left the list at its name, that file placed (V3's list then has its inode);
	# where it left only the temporary name or nothing, the tree rolled forward; no private folder left; each exact (check_vault,
	# rows_match_vault, every list by the oracle's count, the links' shape). [kept] the same, with the retry over the database as the remount
	# left it, not removed
	from tests.crash_batches import link_shape_wrong
	with LoopImage(os.path.join(SCRATCH, 'power-loss-list'), IMAGE_MIB, filesystem=filesystem) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		vault = prepare(root)
		job = vault.job
		def fresh():
			restore(vault)
			flush_scratch(root)
		fresh()
		trace = os.path.join(root, 'trace.json')
		points = TracedSteps(job.job_vault)
		def traced():
			entries, touched = batch3_of(job)
			try:
				return run_do_backup(job, entries, touched=touched)
			finally:
				with open(trace, 'w') as f:
					json.dump(points.trace, f)
		uncut = in_child(job, None, traced, fault=flushing_for_real, points=points, deadline=CHILD_ANSWER_SECONDS)
		assert uncut.error is None and uncut.committed is True, uncut
		with open(trace) as f:
			steps = json.load(f)
		made = next(number for number, step in enumerate(steps, 1) if step[0] == 'mkdir' and os.path.basename(step[1]).startswith(rv.WHOLE_LIST_FOLDER_PREFIX))
		committed = next(number for number, step in enumerate(steps, 1) if number > made and step[0] == 'commit')
		v3 = next(name for name in os.listdir(job.job_vault) if version_number(name) == 3)
		[whole] = [name for name in os.listdir(job.job_vault) if rv.change_list_names(name, v3)]
		rows = list_rows(os.path.join(job.job_vault, whole))
		assert rows
		wrong = []
		states = Counter()
		for point in range(made, committed + 1):
			fresh()
			cut = kill_run(job, point, fault=flushing_for_real, before_kill=lambda: shut_down_scratch(image.mount_point),
				flush_at=(max(1, point - 1), lambda: flush_scratch(root)))
			if not cut.killed:
				wrong.append((point, 'the cut run', cut))
				continue
			image.remount()
			v3 = next(name for name in os.listdir(job.job_vault) if version_number(name) == 3)
			private = [os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
			listed = [os.path.join(folder, name) for folder in private for name in os.listdir(folder) if rv.change_list_names(name, v3)]
			temporary = [folder for folder in private if os.path.lexists(os.path.join(folder, rv.CHANGE_LIST_TEMP_NAME))]
			state = 'the list at its name' if listed else 'the temporary name' if temporary else 'no list'
			states[state] += 1
			if len(listed) > 1 or (listed and list_rows(listed[0]) != rows):
				wrong.append((point, 'part of the list, or lists, at the list\'s name', listed))
				continue
			if point == committed and not listed:
				wrong.append((point, 'no list at its name past the private folder\'s flush', state))
				continue
			inode = os.lstat(listed[0]).st_ino if listed else None
			if database == 'removed':
				lose_the_manifest(job)
			again = retry(job, fault=flushing_for_real)
			if again.error is not None or again.committed is not True:
				wrong.append((point, state, 'the retry', again))
				continue
			[now] = [name for name in os.listdir(job.job_vault) if rv.change_list_names(name, v3)]
			# a rename keeps the inode: a list placed is the private file; a list of a roll-forward is a new one, which can take the number a
			# removed temporary name freed, so only the placement is told by it
			if listed and os.lstat(os.path.join(job.job_vault, now)).st_ino != inode:
				wrong.append((point, state, 'the list at its name not placed'))
				continue
			problems = (check_vault(job.job_vault, after_retries(job.job_vault, vault.expected), set()) + view_truth.wrong_lists(job.job_vault)
				+ rows_match_vault(job.job_vault) + unlisted_changes(job.job_vault, job.monitor, after_retries(job.job_vault, vault.expected)) + link_shape_wrong(job.job_vault)
				+ [f'a private folder left: {name}' for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)])
			if problems:
				wrong.append((point, state, problems[:8]))
		print(f'the change list\'s write on {filesystem}, the database {database}: {committed - made + 1} kill points from step {made} to {committed}, {len(wrong)} wrong; what the remount left: {dict(states)}')
		assert not wrong, f'{len(wrong)} of {committed - made + 1} kill points wrong: {wrong[:4]}'


def keeping_the_placement_and_losing_the_rename(job_vault):
	def fault(module):
		flushing_for_real(module)
		real_rename = module.os.rename
		def rename(source, dest, **kwargs):
			# the previous version's list only: its old name stays, and the placement goes on
			if rv.change_list_names(os.path.basename(source), next(name for name in os.listdir(job_vault) if version_number(name) == 2)) and os.path.basename(dest) != os.path.basename(source):
				return None
			return real_rename(source, dest, **kwargs)
		module.os.rename = rename
	return fault


@pytest.mark.privileged
@pytest.mark.parametrize('filesystem', FILESYSTEMS)
def test_a_power_loss_that_keeps_the_placement_and_loses_the_rename_is_finished(filesystem):
	# a kernel may keep them in either order, as nothing syncs between them: this f2fs never showed this one by itself
	from tests.crash_batches import link_shape_wrong
	with LoopImage(os.path.join(SCRATCH, 'power-loss-order'), IMAGE_MIB, filesystem=filesystem) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		vault = prepare(root)
		job = vault.job
		restore(vault)
		flush_scratch(root)
		old_list = old_list_name(job.job_vault, 2)
		cut = kill_run(job, fault=keeping_the_placement_and_losing_the_rename(job.job_vault))
		assert cut.error is None and cut.committed is True, cut
		# stands for the checkpoint f2fs makes within its interval: off a pool nothing syncs the placement since L2 (the
		# commit makes no folder fsync after it), so without this the cut would lose it too, and the state this test is
		# about (the placement kept, the previous list's rename lost: the fault skipped it) would not be made
		flush_scratch(root)
		shut_down_scratch(image.mount_point)
		image.remount()
		assert state_after(job.job_vault, old_list) == 'list of 3 placed, previous list under its old name'
		manifest = rv.VaultManifest(job.job_vault)
		try:
			rv.get_vault_info(job.job_vault, manifest=manifest)
		finally:
			manifest.close()
		assert old_list not in os.listdir(job.job_vault)
		assert check_vault(job.job_vault, vault.expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == [] and link_shape_wrong(job.job_vault) == []


def two_renames(module):
	'''flushing_for_real(), on a vault whose records take two renames (TreeWriter.exchange_in()), as a pool's or a filesystem's with no exchange do.'''
	flushing_for_real(module)
	module.exchanged = lambda a, b: False


def cut_between_the_renames(job_vault):
	'''A fault for batch 3: two_renames(), and the child dies right after the first rename of a forward link of the version before into staging.'''
	def fault(module):
		two_renames(module)
		staging = os.path.normpath(module.staging_path(job_vault))
		real_rename = module.os.rename
		def rename(source, dest, *args, **kwargs):
			real_rename(source, dest, *args, **kwargs)
			moved = os.path.normpath(os.fspath(dest))
			if os.path.dirname(moved) == staging and os.path.islink(moved):
				kill_own_group()
		module.os.rename = rename
	return fault


def power_goes_in_the_put_back(mount, link, step, checkpoint):
	'''
	A fault for the retry: two_renames(), and the power goes as the scan gives the link back (give_links_back()): right after the first os.symlink(), os.link() or os.unlink() it makes, or, with step 'flush', before
	the flush that follows (the first flush_or_fail() of prepare_roll_forward()); with checkpoint, after a checkpoint (flush_scratch()) that took what was written.
	'''
	def fault(module):
		two_renames(module)
		def cut():
			assert os.path.islink(link) == (step != 'symlink'), f'{link} after {step}'
			if checkpoint:
				flush_scratch(mount)
			shut_down_scratch(mount)
			kill_own_group()
		if step == 'flush':
			real_flush = module.flush_or_fail
			def flush(*args, **kwargs):
				if sys._getframe(1).f_code.co_name == 'prepare_roll_forward':
					cut()
				return real_flush(*args, **kwargs)
			module.flush_or_fail = flush
			return
		real = getattr(module.os, step)
		def call(*args, **kwargs):
			answer = real(*args, **kwargs)
			# the hard link is link_or_copy()'s, a call below it
			if 'give_links_back' in (sys._getframe(1).f_code.co_name, sys._getframe(2).f_code.co_name):
				cut()
			return answer
		setattr(module.os, step, call)
	return fault


@pytest.mark.privileged
@pytest.mark.parametrize('filesystem', FILESYSTEMS)
@pytest.mark.parametrize('checkpoint', [False, True], ids=['no_checkpoint', 'checkpoint_after_it'])
@pytest.mark.parametrize('step', ['symlink', 'link', 'unlink', 'flush'])
@pytest.mark.parametrize('manifest', ['kept', 'lost'])
def test_a_power_loss_at_each_step_of_the_link_given_back(manifest, step, checkpoint, filesystem):
	# batch 3 on a vault of two renames, cut between them (the forward link moved to staging, the folder not in its place);
	# the next start gives the link back (by the rows, or over a lost manifest by the staged link's text), and the power goes after each of its calls and before its
	# flush. What the remount leaves (the link gone, or there; its name in staging, or not) is taken up right: the start after
	# commits, and every version reads right by the oracle. A checkpoint inside symlink(2), which on f2fs can keep a link with no text, is no state this run can force. No run here makes a no-copy link (link_kept(); link_shape_wrong() reads [] all the same):
	# two_renames() has batch 3 record its ops in pre_record() before its replay, and the cut is at the first forward link those records move into
	# staging, before any link_kept(); the first retry dies as it makes the tree ready, and the last resumes the cut tree, a
	# roll-forward, whose names are {}
	from tests.crash_batches import link_shape_wrong
	with LoopImage(os.path.join(SCRATCH, 'power-loss-put-back'), IMAGE_MIB, filesystem=filesystem) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		vault = prepare(root)
		job = vault.job
		restore(vault)
		flush_scratch(root)
		cut = kill_run(job, fault=cut_between_the_renames(job.job_vault))
		assert cut.killed, cut
		# the cut's state on the disk: the power loss below takes only what the retry wrote
		flush_scratch(root)
		staging = rv.staging_path(job.job_vault)
		# the cut batch's tree: the newest version folder, which no list commits
		tree = max((name for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name))),
			key=version_number)
		previous = committed_versions(job)[-1]
		assert os.path.basename(previous) != tree
		rels = [rv.staged_forward_rel(os.readlink(os.path.join(staging, name)), tree) for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name))]
		assert len(rels) == 1 and rels[0] is not None, rels
		link = os.path.join(previous, rels[0])
		assert not os.path.lexists(link)
		if manifest == 'lost':
			for name in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
				if os.path.lexists(os.path.join(job.job_vault, name)):
					os.remove(os.path.join(job.job_vault, name))
			flush_scratch(root)
		lost = retry(job, fault=power_goes_in_the_put_back(image.mount_point, link, step, checkpoint))
		assert lost.killed, lost
		image.remount()
		assert all(os.readlink(at) for at in [os.path.join(staging, name) for name in os.listdir(staging)] + [link] if os.path.islink(at))
		left = 'gone' if not os.path.lexists(link) else 'a link' if os.path.islink(link) else 'something else'
		again = retry(job, fault=two_renames)
		assert again.error is None and again.committed is True, (left, again)
		problems = (check_vault(job.job_vault, after_retries(job.job_vault, vault.expected), set()) + view_truth.wrong_lists(job.job_vault) + rows_match_vault(job.job_vault)
			+ unlisted_changes(job.job_vault, job.monitor, after_retries(job.job_vault, vault.expected))
			+ link_shape_wrong(job.job_vault))
		assert problems == [], (left, problems[:8])


@pytest.mark.privileged
@needs_f2fs
def test_a_committed_copy_survives_a_power_cut():
	# a plain batch, no outside checkpoint: a folder's fsync in the commit is a checkpoint, which keeps a new file's size and not its data
	with LoopImage(os.path.join(SCRATCH, 'power-loss-commit'), IMAGE_MIB) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		job = create_job(root)
		base = build_base(job)
		files = {'plain-8k.bin': 8 << 10, 'plain-1m.bin': 1 << 20, 'a/x.txt': 8 << 10}
		data = {rel: random.Random(rel).randbytes(size) for rel, size in files.items()}
		for rel, contents in data.items():
			with open(os.path.join(job.monitor, rel), 'wb') as f:
				f.write(contents)
		wanted = snapshot_tree(job.monitor)
		raw = raw_events(job.monitor, [(False, 'create', 'plain-8k.bin', None), (False, 'create', 'plain-1m.bin', None), (False, 'modify', 'a/x.txt', None)])
		# the monitored tree shares the image, and the retry must find it
		flush_scratch(root)
		def batch():
			return run_do_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), touched=rv.touched_scopes(raw, job.monitor))
		cut = in_child(job, None, batch, flushing_for_real, deadline=CHILD_ANSWER_SECONDS)
		assert cut.error is None and cut.committed is True, cut
		shut_down_scratch(image.mount_point)
		image.remount()
		version = next(name for name in os.listdir(job.job_vault) if version_number(name) == 3)
		for rel, contents in data.items():
			with open(os.path.join(job.job_vault, version, rel), 'rb') as f:
				assert f.read() == contents, rel
		again = retry(job, fault=flushing_for_real)
		assert again.error is None and again.committed is True, again
		# the limits come after the commit, and off a pool nothing writes their removal out: the version removed for Keep N Versions, V0, can be back after the cut. It is then whole, and the next backup removes it
		def numbers():
			return sorted(version_number(name) for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name)))
		every = {**base, 3: wanted}
		back = numbers()
		assert back[-3:] == [1, 2, 3] and check_vault(job.job_vault, {number: every[number] for number in back}, set()) == [], back
		with open(os.path.join(job.monitor, 'after-the-cut.txt'), 'w') as f:
			f.write('next\n')
		every[4] = snapshot_tree(job.monitor)
		raw = raw_events(job.monitor, [(False, 'create', 'after-the-cut.txt', None)])
		following = in_child(job, None, batch, flushing_for_real, deadline=CHILD_ANSWER_SECONDS)
		assert following.error is None and following.committed is True, following
		assert check_vault(job.job_vault, {number: every[number] for number in (2, 3, 4)}, set()) == []


@pytest.mark.privileged
@needs_f2fs
def test_a_cut_after_the_change_list_is_written_keeps_every_copy_right():
	# the list's fsync is a checkpoint, which keeps a new file's size and not its data: the copies must be flushed before it. a chmod
	# with Only Sync Attributes off copies a file whose row does not change, so the retry compares its copy by size, mtime and tail
	# and a copy of all NUL passes when the file ends in NUL
	options = {'only_sync_attributes': False}
	rel = 'probe.bin'
	wanted = random.Random(1).randbytes(256 << 10) + bytes(128 << 10)
	def power_goes_after_the_list(mount):
		def fault(module):
			flushing_for_real(module)
			real_prepare = module.prepare_change_list
			def prepare(*args, **kwargs):
				prepared = real_prepare(*args, **kwargs)
				shut_down_scratch(mount)
				kill_own_group()
			module.prepare_change_list = prepare
		return fault
	with LoopImage(os.path.join(SCRATCH, 'power-loss-list'), 256) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		job = create_job(root)
		build_base(job, **options)
		path = os.path.join(job.monitor, rel)
		with open(path, 'wb') as f:
			f.write(wanted)
		raw = raw_events(job.monitor, [(False, 'create', rel, None)])
		def batch(raw):
			return lambda: run_do_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), options, touched=rv.touched_scopes(raw, job.monitor))
		first = in_child(job, None, batch(raw), flushing_for_real, deadline=CHILD_ANSWER_SECONDS)
		assert first.committed is True, first
		os.chmod(path, 0o640)
		raw = raw_events(job.monitor, [(False, 'attrib', rel, None)])
		flush_scratch(root)
		cut = in_child(job, None, batch(raw), power_goes_after_the_list(image.mount_point), deadline=CHILD_ANSWER_SECONDS)
		assert cut.killed, cut
		image.remount()
		again = retry(job, fault=flushing_for_real, options=options)
		assert again.error is None and again.committed is True, again
		newest = max(version_number(name) for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name)))
		assert newest == 4
		folder = next(name for name in os.listdir(job.job_vault) if version_number(name) == newest)
		with open(os.path.join(job.job_vault, folder, rel), 'rb') as f:
			assert f.read() == wanted


def power_goes_before_the_flush(job_vault, mount, rel):
	'''A fault for a batch: at its commit flush the cut batch's tree is checkpointed (a folder's fsync), then the power goes.'''
	def fault(module):
		flushing_for_real(module)
		def flush(*args, **kwargs):
			# the checkpoint: the cut batch's tree, the newest version folder, holds the copy, and its fsync checkpoints the disk
			tree = max((name for name in os.listdir(job_vault) if version_number(name) is not None), key=version_number)
			assert os.path.isfile(os.path.join(job_vault, tree, rel)), tree
			fd = os.open(os.path.join(job_vault, tree), os.O_RDONLY | os.O_DIRECTORY)
			try:
				os.fsync(fd)
			finally:
				os.close(fd)
			shut_down_scratch(mount)
			kill_own_group()
		module.flush_copies = flush
	return fault


@pytest.mark.privileged
@needs_f2fs
def test_a_power_cut_after_a_checkpoint_before_the_commit_flush_copies_an_attribute_changes_copy_again():
	# tests 7 and 8 of the flush round under a real power loss. A chmod with Only Sync Attributes off copies a file whose row does
	# not change; a folder's fsync is a checkpoint, which keeps the copy's size and mtime and not its data, and the power goes
	# before the commit flush. A read-back by size, mtime and last 64 KiB passes a copy of all NUL when the file ends in 128 KiB of
	# zeros, so the retry must copy what the cut batch wrote again. 0.55.2 read it back and kept it all NUL
	options = {'only_sync_attributes': False}
	rel = 'probe.bin'
	wanted = random.Random(2).randbytes(256 << 10) + bytes(128 << 10)
	with LoopImage(os.path.join(SCRATCH, 'power-loss-before-flush'), 256) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		job = create_job(root)
		build_base(job, **options)
		path = os.path.join(job.monitor, rel)
		with open(path, 'wb') as f:
			f.write(wanted)
		raw = raw_events(job.monitor, [(False, 'create', rel, None)])
		def batch(raw):
			return lambda: run_do_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), options, touched=rv.touched_scopes(raw, job.monitor))
		first = in_child(job, None, batch(raw), flushing_for_real, deadline=CHILD_ANSWER_SECONDS)
		assert first.committed is True, first
		os.chmod(path, 0o640)
		raw = raw_events(job.monitor, [(False, 'attrib', rel, None)])
		flush_scratch(root)
		cut = in_child(job, None, batch(raw), power_goes_before_the_flush(job.job_vault, image.mount_point, rel), deadline=CHILD_ANSWER_SECONDS)
		assert cut.killed, cut
		image.remount()
		again = retry(job, fault=flushing_for_real, options=options)
		assert again.error is None and again.committed is True, again
		newest = max(version_number(name) for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name)))
		assert newest == 4
		folder = next(name for name in os.listdir(job.job_vault) if version_number(name) == newest)
		with open(os.path.join(job.job_vault, folder, rel), 'rb') as f:
			assert f.read() == wanted


def newest_bytes(job_vault, rel):
	newest = max((name for name in os.listdir(job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job_vault, name))), key=version_number)
	with open(os.path.join(job_vault, newest, rel), 'rb') as f:
		return f.read()


@pytest.mark.privileged
@needs_f2fs
def test_a_power_cut_before_the_flush_under_a_paused_mount_keeps_version_ns_bytes(monkeypatch):
	# F1 under a real power loss. The file is on a folder the fake mount table calls an inner mount; a chmod with Only Sync Attributes
	# off copies it, the checkpoint keeps the copy's size and mtime and not its data, and the power goes before the commit flush. The
	# retry runs with that mount not mounted, so the roll-forward cannot copy the file again; then a full comparison with it back.
	# The scan put version n's entry back at the name, under version n's row: the newest version holds the file's bytes after both,
	# and the comparison finds the chmod and copies it. On 82732dd the retry kept the cut copy, all NUL, with a row read from it
	# (the new mode), and the comparison read it back and kept it (the file ends in 128 KiB of zeros)
	options = {'only_sync_attributes': False}
	rel = 'disk/probe.bin'
	wanted = random.Random(3).randbytes(256 << 10) + bytes(128 << 10)
	with LoopImage(os.path.join(SCRATCH, 'power-loss-paused-mount'), 256) as image:
		root = tempfile.mkdtemp(prefix='reverb-crash-', dir=image.mount_point)
		job = create_job(root)
		disk, aside = os.path.join(job.monitor, 'disk'), os.path.join(root, 'aside')
		def mounted(*rels):
			table = [('/', ('1',))] + [(os.path.join(job.monitor, name.rstrip('/')), (name,)) for name in rels]
			monkeypatch.setattr(rv, 'current_mount_table', lambda: table)
		mounted('disk/')
		build_base(job, **options)
		os.makedirs(disk, exist_ok=True)
		path = os.path.join(job.monitor, rel)
		with open(path, 'wb') as f:
			f.write(wanted)
		raw = raw_events(job.monitor, [(True, 'create', 'disk', None), (False, 'create', rel, None)])
		def batch(raw):
			return lambda: run_do_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), options, touched=rv.touched_scopes(raw, job.monitor))
		first = in_child(job, None, batch(raw), flushing_for_real, deadline=CHILD_ANSWER_SECONDS)
		assert first.committed is True, first
		os.chmod(path, 0o640)
		raw = raw_events(job.monitor, [(False, 'attrib', rel, None)])
		flush_scratch(root)
		cut = in_child(job, None, batch(raw), power_goes_before_the_flush(job.job_vault, image.mount_point, rel), deadline=CHILD_ANSWER_SECONDS)
		assert cut.killed, cut
		image.remount()
		# the inner disk is not mounted when the daemon comes back: its folder is the empty one it leaves
		os.rename(disk, aside)
		os.mkdir(disk)
		mounted()
		again = retry(job, fault=flushing_for_real, options=options)
		assert again.error is None and again.committed is True, again
		assert newest_bytes(job.job_vault, rel) == wanted, 'after the retry'
		os.rmdir(disk)
		os.rename(aside, disk)
		mounted('disk/')
		again = retry(job, fault=flushing_for_real, options=options)
		assert again.error is None and again.committed is True, again
		assert newest_bytes(job.job_vault, rel) == wanted, 'after the full comparison with the mount back'
