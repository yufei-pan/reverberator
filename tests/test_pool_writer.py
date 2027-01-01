'''
The writer on a mergerfs pool, and on a filesystem with no RENAME_EXCHANGE (spec section 5, plan S11): the hand-over and each folder record
go by two renames, the tree keeps every entry until its apply phase, and every disk is flushed before a change
that needs what came before it. Most of it runs with fake_pool. The kill sweep on a real mergerfs of two f2fs images needs
REVERB_SCRATCH, root, /dev/fuse and mergerfs. A process kill loses nothing written, so every kill must pass; what a power cut does to
each disk is tests/test_pool_cut.py's.

REVERB_CRASH_FULL=1 runs every kill point; by default a stride of them.
'''
import contextlib
import errno
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.conftest import REAL_SYNC_VAULT_FILESYSTEMS
from tests.crash_batches import after_retries, backup_events, batch3_of, OPTIONS, past_inline, prepare, put_text, restore
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, kill_run, KillPoints, retry, run_do_backup
from tests.harness import running_job, committed_versions, create_job, event_entry, recording_renames, renames_noted, run_backup, seed_monitor, skeleton_on_the_disks, wait_for_committed_count, wait_until, write_fstab, write_rule, write_tree
from tests.scratch_images import LoopImage, missing, needs_f2fs, needs_mount, SCRATCH, ScratchTmpfs
from tests.test_r_sizes import assert_sizes, Run
from tests.test_tree_writer import a_vault, V1, V2
from tests.vault_oracle import check_vault, read_view, rows_match_vault, sha256_of, snapshot_tree, unfinished_tree_of, unlisted_changes, version_number

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason='the root record is a trusted.* attribute, and a file is chowned')

DEFAULT_KILL_POINTS = 40
MERGERFS_OPTIONS = ('allow_other,fsname=reverb_pool_writer_test,read-thread-count=-1,func.readdir=cor,passthrough.io=rw,readahead=2048,'
	# the release's own, but for the free space, as an image is smaller than the 4 GiB a branch must have free by default
	'security_capability=false,category.create=pfrd,lazy-umount-mountpoint=true,minfreespace=1M')
needs_mergerfs = pytest.mark.skipif(not SCRATCH or os.geteuid() != 0 or not shutil.which('mergerfs') or not shutil.which('mkfs.f2fs') or not os.path.exists('/dev/fuse'),
	reason='needs REVERB_SCRATCH, root, /dev/fuse, mergerfs and mkfs.f2fs')
# the held-name pool tests (ext4_and_ntfs_pool()) make their disks with loop_filesystem() in tmp_path, from mkfs.ext4 and mkfs.ntfs (which the pool
# skips on, by name), so they need no mkfs.f2fs; but they mount loop images and a pool, as root, so they stay in the test VM (REVERB_SCRATCH, the
# user's rule for root, loop and mount tests), and name what they run: mount, umount (loop_filesystem()) and fusermount3 (the pool's teardown),
# root and CAP_SYS_ADMIN, as skip_lacking() does (the wave's re-review, t13 F2, t12 F1 and F3)
POOL_MISSING = missing('mergerfs', 'mount', 'umount', 'fusermount3') + ([] if os.path.exists('/dev/fuse') else ['/dev/fuse'])
needs_a_mergerfs_pool = pytest.mark.skipif(bool(POOL_MISSING), reason=f'needs {", ".join(POOL_MISSING)}')
PREPARED = {}
ROOTS = []


def no_exchange(module, code=errno.EINVAL):
	'''A filesystem with no RENAME_EXCHANGE, in the module given (a crash child's fault, or the test's own).'''
	def refused(a, b):
		raise OSError(code, os.strerror(code), a, None, b)
	module.rename_exchange = refused


def kill_points(total, default=DEFAULT_KILL_POINTS):
	every = list(range(1, total + 3))
	if os.environ.get('REVERB_CRASH_FULL'):
		return every
	return sorted({*every[::max(1, total // default)], *every[-5:]})


def prepared(key, tmp_path_factory, **options):
	if key not in PREPARED:
		root = str(tmp_path_factory.mktemp('pool_writer'))
		ROOTS.append(root)
		PREPARED[key] = prepare(root, **options)
	restore(PREPARED[key])
	return PREPARED[key]


@pytest.fixture(params=[False, True], ids=['attributes_copied', 'only_sync_attributes'])
def crash_vault(request, tmp_path_factory):
	return prepared(request.param, tmp_path_factory, only_sync_attributes=request.param)


@pytest.fixture
def plain_vault(tmp_path_factory):
	return prepared(False, tmp_path_factory, only_sync_attributes=False)


@pytest.fixture(scope='module', autouse=True)
def forget_the_vaults():
	yield
	PREPARED.clear()


def wrong_after_retry(vault):
	'''
	What is wrong with the vault once a batch or a retry ended: every version read by the oracle, each list against what the oracle counts, each
	checked row against the entry it names (rows_match_vault()), each change of a version against its list's rows (unlisted_changes()), and the
	shape of the links (link_shape_wrong()).
	'''
	from tests.crash_batches import link_shape_wrong
	job_vault = vault.job.job_vault
	want = after_retries(job_vault, vault.expected)
	return (check_vault(job_vault, want, set(), free_file_meta=bool(vault.options.get('only_sync_attributes')))
		+ view_truth.wrong_lists(job_vault) + rows_match_vault(job_vault) + unlisted_changes(job_vault, vault.job.monitor, want) + link_shape_wrong(job_vault))


def sweep(vault, fault=None, default=DEFAULT_KILL_POINTS):
	'''Batch 3 killed at each kill point and retried: what went wrong, and how many points ran.'''
	options = vault.options
	uncut = kill_run(vault.job, fault=fault, options=options)
	assert uncut.error is None and uncut.committed is True, uncut.error
	assert wrong_after_retry(vault) == []
	wrong = []
	points = kill_points(uncut.steps, default)
	for point in points:
		restore(vault)
		cut = kill_run(vault.job, point, fault=fault, options=options)
		if cut.error is not None or (point <= uncut.steps and not cut.killed):
			wrong.append((point, 'the cut run', cut))
			continue
		again = retry(vault.job, fault=fault, options=options)
		if again.error is not None or again.committed is not True:
			wrong.append((point, 'the retry', again))
			continue
		problems = wrong_after_retry(vault)
		if problems:
			wrong.append((point, problems[:8]))
	print(f'{len(points)} of {uncut.steps} kill points run; {len(wrong)} wrong')
	return wrong


# --- no RENAME_EXCHANGE ---

@pytest.mark.unit
def test_a_filesystem_without_exchange_uses_two_renames(crash_vault):
	wrong = sweep(crash_vault, no_exchange)
	assert not wrong, f'{len(wrong)} kill points wrong: {wrong[:4]}'


@pytest.mark.unit
@pytest.mark.parametrize('code', [errno.EINVAL, errno.ENOSYS, errno.ENOTSUP])
def test_each_answer_of_no_exchange_turns_to_two_renames(tmp_path, monkeypatch, code):
	job_vault, newest = a_vault(str(tmp_path), {'d/f': 'x', 'g': 'y'})
	before = read_view(job_vault, V1)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'rename_exchange', lambda a, b: no_exchange(rv, code) or rv.rename_exchange(a, b))
		writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
		assert writer.two_renames
		writer.remove_now('d')
	assert read_view(job_vault, V1) == before


@pytest.mark.unit
def test_another_error_of_the_exchange_stops_the_hand_over(tmp_path, monkeypatch):
	job_vault, newest = a_vault(str(tmp_path), {'f': 'x'})
	monkeypatch.setattr(rv, 'rename_exchange', lambda a, b: no_exchange(rv, errno.EIO) or rv.rename_exchange(a, b))
	with pytest.raises(OSError) as failure:
		rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	assert failure.value.errno == errno.EIO
	assert os.path.isfile(os.path.join(newest, 'f'))


class StepKinds(KillPoints):
	'''
	The steps of an uncut run, each numbered as KillPoints numbers it, written to path with its kind, a line a step, under the count's lock (a
	copy's thread may take a step beside the batch's): a crash child is a fork, so the steps it took come back in a file.
	'''
	def __init__(self, job_vault: str, path: str):
		super().__init__(job_vault)
		self.path = path

	def step(self, kind: str) -> None:
		with self.lock:
			number = next(self.steps)
			self.counts[kind] += 1
			with open(self.path, 'a') as f:
				f.write(f'{number} {kind}\n')


@pytest.mark.unit
def test_a_roll_forward_finds_out_at_its_first_exchange(plain_vault, tmp_path):
	# it makes no hand-over to find out by, so its writer starts on exchanges, and the first record of a folder turns it to two renames. The cut is
	# right after batch 3's hand-over, its first exchange, read from an uncut run's steps: the tree stands, with every record still to make
	job = plain_vault.job
	kinds = str(tmp_path / 'kinds')
	def batch():
		entries, touched = batch3_of(job)
		return run_do_backup(job, entries, plain_vault.options, touched=touched)
	uncut = in_child(job, None, batch, points=StepKinds(job.job_vault, kinds), deadline=CHILD_ANSWER_SECONDS)
	assert uncut.error is None and uncut.committed is True, uncut.error
	with open(kinds) as f:
		exchange = min(int(number) for number, kind in map(str.split, f) if kind == 'exchange')
	restore(plain_vault)
	cut = kill_run(job, exchange + 1, options=plain_vault.options)
	assert cut.killed
	assert rv.get_vault_info(job.job_vault).tree is not None
	refused = str(tmp_path / 'refused')
	def no_exchange_seen(module):
		# no_exchange(), each refusal written to refused (the retry is a fork)
		no_exchange(module)
		refuse = module.rename_exchange
		def exchange_refused(a, b):
			with open(refused, 'a') as f:
				f.write('x\n')
			return refuse(a, b)
		module.rename_exchange = exchange_refused
	assert retry(job, fault=no_exchange_seen, options=plain_vault.options).committed is True
	# its first exchange refused, and no other tried: the writer turned to two renames there
	with open(refused) as f:
		assert f.read() == 'x\n'
	assert wrong_after_retry(plain_vault) == []


# --- a batch on a pool ---

@pytest.fixture
def steps(monkeypatch):
	'''Each flush of a disk and each rename under a vault, in order: ('flush',) or ('rename', source, dest).'''
	seen = []
	real_rename = os.rename
	def rename(source, dest, **kwargs):
		seen.append(('rename', os.path.basename(source), os.path.basename(dest)))
		return real_rename(source, dest, **kwargs)
	monkeypatch.setattr(os, 'rename', rename)
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: seen.append(('flush',)) or [])
	return seen


@pytest.mark.unit
def test_hand_over_flushes_between_its_renames(tmp_path, fake_pool, steps):
	job_vault, newest = a_vault(str(tmp_path), {'d/f': 'x', 'g': 'y'})
	fake_pool.add(job_vault, ['a', 'b'])
	before = read_view(job_vault, V1)
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	assert steps == [('flush',), ('rename', V1, V2), ('flush',), ('rename', f'skel-{V1}', V1), ('flush',)]
	assert writer.two_renames and not writer.needs_flush
	assert read_view(job_vault, V1) == before
	assert read_view(job_vault, V2) == before
	assert os.listdir(os.path.join(job_vault, rv.STAGING_NAME)) == []
	assert os.readlink(os.path.join(newest, 'g')) == rv.forward_text('g', V2)


@pytest.mark.unit
def test_a_hand_over_keeps_its_folders_times_and_record_across_the_renames(tmp_path, fake_pool, monkeypatch):
	job_vault, newest = a_vault(str(tmp_path), {'f': 'x'})
	fake_pool.add(job_vault, ['a', 'b'])
	st, record = os.lstat(newest), os.getxattr(newest, rv.ROOT_META_XATTR)
	real = os.rename
	def rename(source, dest, **kwargs):
		real(source, dest, **kwargs)
		# as f2fs does to a folder moved into another parent
		if os.path.basename(source).startswith(rv.SKELETON_PREFIX):
			os.utime(dest)
	monkeypatch.setattr(os, 'rename', rename)
	rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	assert os.lstat(newest).st_mtime_ns == st.st_mtime_ns
	assert os.getxattr(newest, rv.ROOT_META_XATTR) == record


@pytest.mark.unit
def test_a_hand_over_on_a_pool_refuses_a_taken_name_with_nothing_changed(tmp_path, fake_pool):
	job_vault, newest = a_vault(str(tmp_path), {'f': 'x'})
	fake_pool.add(job_vault, ['a', 'b'])
	os.mkdir(os.path.join(job_vault, V2))
	with pytest.raises(FileExistsError):
		rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	assert os.path.isfile(os.path.join(newest, 'f'))


@pytest.mark.unit
@pytest.mark.parametrize('failing_flush', [1, 2, 3, 4])
def test_a_failed_flush_in_the_hand_over_is_a_cut_the_scan_finishes(plain_vault, fake_pool, failing_flush, tmp_path, monkeypatch):
	# The batch's flushes: the hand-over's three (before the tree's rename, after it, after the skeleton's), then the replay's, before its first record. The prune of V0 (Keep is 3) comes after the commit.
	# The second of the hand-over's (failing_flush 2) is a cut past the tree's rename: the tree under the new version's name, no list, and the
	# skeleton in staging, which the retry's scan renames in on each disk that holds a part of it (spec section 10), never through the pool.
	# FakePool's writes land in the pool's view alone, so the parts go on the disks' own staging, as a real pool keeps each on the disk it was made
	# on, and the retry's renames on the disks are carried to the view (recording_renames(); the retry is a fork, so it notes them in a file).
	# Cut before the tree's rename the skeleton is only removed, as staging's leftover: nothing to rename
	job = plain_vault.job
	branches = fake_pool.add(job.vault, ['a', 'b'])
	flushes = []
	def failing(module):
		def flush(job_vault, job_name):
			flushes.append(1)
			return ['/dev/fake'] if len(flushes) == failing_flush else []
		module.flush_vault_disks = flush
	failed = kill_run(job, fault=failing, options=plain_vault.options)
	assert 'failed a sync' in failed.error
	staging = rv.staging_path(job.job_vault)
	left = [name for name in os.listdir(staging) if name.startswith(rv.SKELETON_PREFIX)] if os.path.isdir(staging) else []
	assert len(left) <= 1
	version = left[0].removeprefix(rv.SKELETON_PREFIX) if left else None
	past_the_tree = version is not None and any(version_number(name) == version_number(version) + 1 for name in os.listdir(job.job_vault))
	assert past_the_tree == (failing_flush == 2), 'the hand-over cut after its tree rename is the second flush of the batch'
	# V0's folder and its list: a batch that did not commit prunes nothing
	of_v0 = lambda: [name for name in os.listdir(job.job_vault) if name.startswith('V0--')]
	assert len(of_v0()) == 2, of_v0()
	noted = str(tmp_path / 'renames')
	if past_the_tree:
		skeleton = os.path.join(staging, left[0])
		names = sorted(os.listdir(skeleton))
		skeleton_on_the_disks(skeleton, job.vault, {branches[0]: names[:1], branches[1]: names[1:]})
		recording_renames(monkeypatch, job.vault, branches, through=True, noted=noted)
	assert retry(job, options=plain_vault.options).committed is True
	# the retry commits, and its prune takes V0 with its list
	assert of_v0() == [], of_v0()
	assert wrong_after_retry(plain_vault) == []
	if past_the_tree:
		on_disks, through = renames_noted(noted)
		part, in_version = os.path.relpath(skeleton, job.vault), os.path.relpath(os.path.join(job.job_vault, version), job.vault)
		assert on_disks == [(os.path.join(disk, part), os.path.join(disk, in_version)) for disk in branches]
		# a retry that finishes a cut makes no hand-over, so no skeleton is renamed through the pool: the repair renames each part on its own disk
		assert not [source for source, _ in through if os.path.basename(source).startswith(rv.SKELETON_PREFIX)]


@pytest.mark.unit
def test_the_tree_keeps_every_entry_until_its_apply_phase(plain_vault, fake_pool, monkeypatch):
	job = plain_vault.job
	fake_pool.add(job.vault, ['a', 'b'])
	newest = max(rv.list_versions(job.job_vault), key=lambda version: version.number)
	before = read_view(job.job_vault, newest.name)
	views = []
	def flush(job_vault, job_name):
		folders = [name for name in os.listdir(job_vault) if version_number(name) == newest.number + 1]
		# past the first rename the tree has the new name; between the two its old name reads as nothing
		views.append((read_view(job_vault, folders[0]) if folders else None, read_view(job_vault, newest.name) if os.path.lexists(newest.path) else None))
		return []
	monkeypatch.setattr(rv, 'flush_vault_disks', flush)
	entries, touched = batch3_of(job)
	_, manifest, committed = rv.do_backup(entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, touched=touched, **OPTIONS)
	manifest.close()
	assert committed is True
	# the prune's first, then the hand-over's three, the replay's pass, and at least the commit
	window = next(index for index, (_, previous) in enumerate(views) if previous is None)
	assert len(views) >= window + 4
	assert views[window - 1] == (None, before)
	assert views[window] == (before, None)
	assert views[window + 1] == (before, before)
	# the moment that counts: every record of the replay is made, and the tree has not changed
	assert views[window + 2] == (before, before)
	assert views[-1][1] == before
	assert read_view(job.job_vault, newest.name) == before


def pool_writer(tmp_path, fake_pool, entries):
	job_vault, newest = a_vault(str(tmp_path), entries)
	fake_pool.add(job_vault, ['a', 'b'])
	return rv.hand_over(job_vault, newest, os.path.join(job_vault, V2)), job_vault, newest


@pytest.mark.unit
def test_inline_records_are_noops_after_the_pass(tmp_path, fake_pool, steps):
	writer, job_vault, newest = pool_writer(tmp_path, fake_pool, {'d/f': 'x', 'd/e/g': 'y', 'h': 'z', 'keep/i': 'k'})
	del steps[:]
	writer.pre_record([(rv.ENTRY_OP, 'd/f'), (rv.ENTRY_OP, 'h'), (rv.ENTRY_OP, 'd/e'), (rv.FOLDER_OP, 'keep')])
	assert steps.count(('flush',)) == 1
	assert not writer.needs_flush
	for rel in ('d/f', 'h', 'd/e/g'):
		assert not os.path.islink(os.path.join(newest, rel))
		assert os.path.exists(os.path.join(writer.tree, rel))
	before = snapshot_tree(newest)
	del steps[:]
	writer.record('d/f', False)
	writer.hl_record('h')
	writer.ensure_real('keep')
	assert not writer.needs_flush
	writer.remove_now('d/f')
	writer.remove_now('d/e')
	writer.rename('h', 'keep/h')
	assert steps.count(('flush',)) == 0
	assert snapshot_tree(newest) == before


@pytest.mark.unit
def test_a_pass_with_nothing_to_record_flushes_nothing(tmp_path, fake_pool, steps):
	writer, _, _ = pool_writer(tmp_path, fake_pool, {'f': 'x'})
	del steps[:]
	writer.pre_record([(rv.ENTRY_OP, 'new/where/never')])
	writer.pre_record([])
	assert steps == []


@pytest.mark.unit
def test_an_inline_record_after_a_change_flushes_first(tmp_path, fake_pool, monkeypatch):
	writer, job_vault, newest = pool_writer(tmp_path, fake_pool, {'d/f': 'x', 'g': 'y'})
	seen = []
	def flush(job_vault, job_name):
		# the record is made, the tree not changed yet
		seen.append((os.path.islink(os.path.join(newest, 'g')), os.path.exists(os.path.join(writer.tree, 'g'))))
		return []
	monkeypatch.setattr(rv, 'flush_vault_disks', flush)
	writer.remove_now('g')
	assert seen == [(False, True)]
	assert not os.path.lexists(os.path.join(writer.tree, 'g'))
	with open(os.path.join(newest, 'g')) as f:
		assert f.read() == 'y'


@pytest.mark.unit
def test_each_verb_flushes_a_record_before_its_change(tmp_path, fake_pool, monkeypatch):
	writer, job_vault, newest = pool_writer(tmp_path, fake_pool, {'a/f': '1', 'b/f': '2', 'c/f': '3', 'd/f': '4', 'e/f': '5'})
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	made = []
	assert writer.make_folders('a/new/deep', made)
	assert len(flushes) == 1
	assert writer.make_folder('b')
	assert len(flushes) == 2
	st = os.lstat(writer.path('c'))
	writer.folder_times('c', st)
	assert len(flushes) == 3
	assert writer.folder_meta(rv.Opened(writer.path('d'), writer.tree), 'd', [])
	assert len(flushes) == 4
	assert writer.rename('e/f', 'moved')
	assert len(flushes) == 5
	assert not writer.needs_flush


@pytest.mark.unit
def test_a_record_on_a_pool_leaves_the_tree_as_it_was(tmp_path, fake_pool):
	writer, job_vault, newest = pool_writer(tmp_path, fake_pool, {'d/e/f': 'x', 'g': 'y'})
	tree = snapshot_tree(writer.tree)
	before = read_view(job_vault, V1)
	writer.record('d', False)
	writer.record('g', False)
	assert snapshot_tree(writer.tree) == tree
	assert read_view(job_vault, V1) == before
	assert not os.path.islink(os.path.join(newest, 'd/e'))
	assert os.lstat(os.path.join(newest, 'g')).st_ino == os.lstat(writer.path('g')).st_ino


@pytest.mark.unit
def test_a_batch_with_nothing_copied_flushes_on_a_pool_before_it_commits(tmp_path, fake_pool, monkeypatch):
	job = create_job(str(tmp_path))
	write_rule(job)
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	run_backup(job)
	seed_monitor(job, {'c.txt': 'c'})
	run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'create')]))
	fake_pool.add(job.vault, ['x', 'y'])
	seen = []
	real_commit = rv.VaultManifest.commit
	def commit(self, *args, **kwargs):
		if args:
			seen.append('commit')
		return real_commit(self, *args, **kwargs)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	real_flush_copies = rv.flush_copies
	# the commit's own flush, as the end of the batch's settling can flush just before it
	monkeypatch.setattr(rv, 'flush_copies', lambda *args: seen.append('commit flush') or real_flush_copies(*args))
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: seen.append('flush') or [])
	os.remove(os.path.join(job.monitor, 'a.txt'))
	run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'delete')]))
	assert seen[-3:] == ['commit flush', 'flush', 'commit']


@pytest.mark.unit
def test_a_batch_on_a_pool_flushes_by_the_phase_not_by_the_entry(tmp_path, fake_pool, monkeypatch):
	# each flush is a checkpoint on every disk: the replay's records go in one pass and the settling's in one, whatever the batch's size
	job = create_job(str(tmp_path))
	write_rule(job)
	names = [f'd{number}/f.txt' for number in range(20)]
	seed_monitor(job, {name: name for name in names})
	run_backup(job)
	seed_monitor(job, {'c.txt': 'c'})
	run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'create')]))
	fake_pool.add(job.vault, ['x', 'y'])
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	for name in names:
		os.remove(os.path.join(job.monitor, name))
	run_backup(job, OrderedDict(event_entry(job, name, 'delete') for name in names))
	# the prune, the hand-over's three, the replay, the settling, the commit
	assert 0 < len(flushes) <= 7


@pytest.mark.unit
def test_entries_the_sweep_removes_in_many_folders_are_recorded_in_one_pass(tmp_path, fake_pool, monkeypatch):
	# a verification's sweep removes what no row tracks, from folders the batch had no event in: the settling's pass records them all and flushes
	# once. taken out, each removal records inline, with a flush before it: one per folder (Review 3's surviving mutant of the pass)
	job = create_job(str(tmp_path))
	write_rule(job)
	folders = [f'd{number}' for number in range(20)]
	seed_monitor(job, {f'{name}/f.txt': name for name in folders})
	run_backup(job)
	seed_monitor(job, {'c.txt': 'c'})
	run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'create')]))
	fake_pool.add(job.vault, ['x', 'y'])
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	newest = max((name for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)), key=rv.vault_version_number)
	for name in folders:
		with open(os.path.join(job.job_vault, newest, name, 'stray.txt'), 'w') as f:
			f.write('no row tracks it')
	seed_monitor(job, {'c2.txt': 'c'})
	run_backup(job, OrderedDict([event_entry(job, 'c2.txt', 'create')]), touched=rv.TouchedScopes([f'{name}/' for name in folders], []))
	newest = max((name for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)), key=rv.vault_version_number)
	assert not any(os.path.lexists(os.path.join(job.job_vault, newest, name, 'stray.txt')) for name in folders)
	# the prune, the hand-over's three, the replay, the settling, the commit
	assert 0 < len(flushes) <= 7, len(flushes)


@pytest.mark.unit
def test_a_cut_between_a_records_renames_gets_its_link_back(plain_vault, fake_pool):
	job = plain_vault.job
	fake_pool.add(job.vault, ['a', 'b'])
	# dead between the two renames of g's folder: the link gone, the folder not yet in
	def watching(module):
		real = module.TreeWriter.exchange_in
		def exchange_in(self, rel, st, holder):
			if rel == 'g':
				os.rename(self.kept_path(rel), self.staged())
				os._exit(9)
			return real(self, rel, st, holder)
		module.TreeWriter.exchange_in = exchange_in
	kill_run(job, fault=watching, options=plain_vault.options)
	newest = max(rv.list_versions(job.job_vault), key=lambda version: version.number)
	assert not os.path.lexists(os.path.join(newest.path, 'g'))
	assert retry(job, options=plain_vault.options).committed is True
	assert wrong_after_retry(plain_vault) == []


# --- the prune ---

def two_versions(job):
	write_rule(job)
	seed_monitor(job, {'a.txt': 'a', 'D/x.txt': 'x'})
	run_backup(job)
	seed_monitor(job, {'b.txt': 'b'})
	run_backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	return rv.get_vault_info(job.job_vault).vault_info_dict


def lists_of(job, entry):
	return [name for name in os.listdir(job.job_vault) if rv.change_list_names(name, os.path.basename(entry.path))]


def staged_by_the_prune(monkeypatch, entry):
	'''Where the prune renames entry's folder in staging, recorded by an os.rename stand-in as the prune runs: a list, filled then.'''
	staged = []
	real_rename = rv.os.rename
	def rename(src, dst, **kwargs):
		if src == entry.path:
			staged.append(dst)
		return real_rename(src, dst, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', rename)
	return staged


@pytest.fixture
def job(tmp_path):
	return create_job(str(tmp_path))


@pytest.mark.unit
def test_a_prune_flushes_after_its_rename(job, fake_pool, monkeypatch):
	info = two_versions(job)
	fake_pool.add(job.vault, ['a', 'b'])
	v0 = info[0]
	staged = staged_by_the_prune(monkeypatch, v0)
	seen = []
	def flush(job_vault, job_name):
		seen.append((os.path.lexists(v0.path), os.path.isdir(staged[0]), bool(lists_of(job, v0))))
		return []
	monkeypatch.setattr(rv, 'flush_vault_disks', flush)
	assert rv.prune_oldest(info, 'job') is True
	# gone from the versions, still whole in staging, its list there
	assert seen == [(False, True, True)]
	assert len(staged) == 1 and os.path.dirname(staged[0]) == rv.staging_path(job.job_vault)
	assert not os.path.lexists(staged[0]) and not lists_of(job, v0)


@pytest.mark.unit
def test_a_prune_off_a_pool_flushes_nothing(job, monkeypatch):
	info = two_versions(job)
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: pytest.fail('a flush off a pool'))
	assert rv.prune_oldest(info, 'job') is True


@pytest.mark.unit
def test_a_prune_whose_flush_fails_removes_nothing_more(job, fake_pool, monkeypatch):
	info = two_versions(job)
	fake_pool.add(job.vault, ['a', 'b'])
	v0 = info[0]
	staged = staged_by_the_prune(monkeypatch, v0)
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: ['/dev/fake'])
	with pytest.raises(rv.JobFailure):
		rv.prune_oldest(info, 'job')
	assert len(staged) == 1 and os.path.dirname(staged[0]) == rv.staging_path(job.job_vault)
	assert os.path.isdir(staged[0]) and lists_of(job, v0)
	assert list(info) == [0, 1]


@pytest.mark.unit
def test_a_disk_mounted_again_during_a_prune_keeps_the_oldest_version(job, fake_pool):
	info = two_versions(job)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	# the batch's guard, as it began: the disk came back since
	guard = rv.PoolGuard([job.job_vault])
	fake_pool.drop(a)
	fake_pool.mount(a)
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.prune_tree_version(info, 'job', guard)
	assert failure.value.reason == f'disk {a} of pool {job.vault} was mounted again during this step'
	assert os.path.isdir(info[0].path) and lists_of(job, info[0]) and list(info) == [0, 1]


@pytest.mark.unit
def test_a_prune_never_finishes_an_oldest_version_a_missing_disk_hides_on_r(job, fake_pool, tmp_path):
	# V0's folder lived on disk a alone: with it out, the rename would find nothing
	info = two_versions(job)
	v0 = info[0]
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.drop(a)
	hidden = str(tmp_path / 'hidden_v0')
	os.rename(v0.path, hidden)
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.prune_tree_version(info, 'job')
	assert failure.value.reason == f'disk {a} of pool {job.vault} is not mounted'
	assert lists_of(job, v0) and list(info) == [0, 1]
	os.rename(hidden, v0.path)
	fake_pool.mount(a)
	assert rv.prune_tree_version(rv.get_vault_info(job.job_vault).vault_info_dict, 'job') is True
	assert not os.path.lexists(v0.path) and not lists_of(job, v0)


@pytest.mark.unit
def test_a_disk_dropping_during_the_removal_keeps_the_oldest_versions_lists_on_r(job, fake_pool, tmp_path, monkeypatch):
	# the part of V0 on disk a goes out of sight while rm -rf runs, and is back with the disk
	info = two_versions(job)
	v0 = info[0]
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	staged = staged_by_the_prune(monkeypatch, v0)
	real = rv.multiCMD.run_command
	hidden = str(tmp_path / 'hidden_part')
	# one rm runs on each disk, side by side: the first takes the part out of sight, and every rm waits for it
	moving = threading.Lock()
	moved = []
	def running(command, *args, **kwargs):
		if command[:2] == ['rm', '-rf']:
			with moving:
				if not moved:
					fake_pool.drop(a)
					os.makedirs(hidden)
					os.rename(os.path.join(staged[0], 'D'), os.path.join(hidden, 'D'))
					moved.append(command)
		return real(command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD, 'run_command', running)
	with pytest.raises(rv.PoolNotReady):
		rv.prune_tree_version(info, 'job', rv.PoolGuard([job.job_vault]))
	monkeypatch.setattr(rv.multiCMD, 'run_command', real)
	assert len(staged) == 1 and lists_of(job, v0) and list(info) == [0, 1]
	# back with the disk, in staging, where the scan removes it. The list of the folder gone stays on a pool (Q79 (a), the user's answer,
	# 2026-12-14: a disk out of the pool's list could hide the folder, so the scan keeps the list), a change list whose contents nothing reads,
	# which the oracle would call a list with no version folder: the test asserts it is kept (the final review, Task 26's item 1: this test is
	# root-only, so the container could not see it turn red). Nothing reads the vault after that, as the test makes no backup (the version view's
	# oracle wraps do_backup()), so the list needs no removal here
	os.makedirs(staged[0])
	os.rename(os.path.join(hidden, 'D'), os.path.join(staged[0], 'D'))
	fake_pool.mount(a)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1]
	assert os.listdir(os.path.join(job.job_vault, rv.STAGING_NAME)) == []
	assert len(lists_of(job, v0)) == 1


# --- readers in the hand-over's window ---

def stacked(job):
	write_rule(job)
	os.makedirs(rv.state_dir_path(), exist_ok=True)
	seed_monitor(job, {'top.txt': 't0', 'd/x': 'x0'})
	run_backup(job)
	seed_monitor(job, {'d/x': 'x1'})
	run_backup(job, OrderedDict([event_entry(job, 'd/x', 'modify')]))


def in_the_window(job, monkeypatch, at_flush):
	'''A batch on two renames, at_flush {which flush, from 1: what runs there}. The second comes between the two: the version's folder is not there.'''
	monkeypatch.setattr(rv, 'rename_exchange', lambda a, b: no_exchange(rv) or rv.rename_exchange(a, b))
	newest = max(rv.list_versions(job.job_vault), key=lambda version: version.number)
	flushes = []
	def flush(job_vault, job_name):
		flushes.append(1)
		assert os.path.lexists(newest.path) == (len(flushes) != 2)
		assert rv.backup_is_running('job')
		at_flush.get(len(flushes), lambda: None)()
		return []
	monkeypatch.setattr(rv, 'flush_vault_disks', flush)
	seed_monitor(job, {'d/x': 'x2'})
	run_backup(job, OrderedDict([event_entry(job, 'd/x', 'modify')]))
	assert len(flushes) >= 3


def waits_seen(monkeypatch):
	waiting = threading.Event()
	real_wait = rv.wait_for_backup
	def wait(*args, **kwargs):
		waiting.set()
		return real_wait(*args, **kwargs)
	monkeypatch.setattr(rv, 'wait_for_backup', wait)
	return waiting


@pytest.mark.unit
def test_history_waits_through_the_hand_over_window(job, monkeypatch, capsys):
	stacked(job)
	waiting = waits_seen(monkeypatch)
	result = []
	reader = threading.Thread(target=lambda: result.append(rv.run_command(['history', os.path.join(job.monitor, 'd/x'), '--rule', job.rule_path])))
	def arrive():
		reader.start()
		assert waiting.wait(30)
		assert not result
	in_the_window(job, monkeypatch, {2: arrive})
	reader.join(30)
	assert not reader.is_alive()
	assert result == [0]
	lines = [line.split()[0] for line in capsys.readouterr().out.splitlines() if line.startswith('V') and line[1].isdigit()]
	assert lines == ['V2', 'V1', 'V0']


def restore_thread(job, out, result):
	return threading.Thread(target=lambda: result.append(rv.run_command(['restore', os.path.join(job.monitor, 'd/x'), str(out), '--version', '1', '--rule', job.rule_path])))


@pytest.mark.unit
def test_a_restore_waits_on_the_lock(job, tmp_path, monkeypatch):
	# come while the batch holds its locks, before the first rename: it reads what it picks, and waits there through the window
	stacked(job)
	at_the_lock = threading.Event()
	real_locks = rv.command_restore_locks
	@contextlib.contextmanager
	def locks(job_name, state_dir=None):
		at_the_lock.set()
		with real_locks(job_name, state_dir):
			yield
	monkeypatch.setattr(rv, 'command_restore_locks', locks)
	out = tmp_path / 'out'
	out.mkdir()
	result = []
	reader = restore_thread(job, out, result)
	def arrive():
		reader.start()
		assert at_the_lock.wait(30)
	in_the_window(job, monkeypatch, {1: arrive, 2: lambda: pytest.fail('the restore ended in the window') if result else None})
	reader.join(30)
	assert not reader.is_alive()
	assert result == [0]
	with open(out / 'x') as f:
		assert f.read() == 'x1'


@pytest.mark.unit
def test_a_restore_coming_in_the_window_waits_for_the_batch(job, tmp_path, monkeypatch):
	stacked(job)
	waiting = waits_seen(monkeypatch)
	out = tmp_path / 'out'
	out.mkdir()
	result = []
	reader = restore_thread(job, out, result)
	def arrive():
		reader.start()
		assert waiting.wait(30)
		assert not result
	in_the_window(job, monkeypatch, {2: arrive})
	reader.join(30)
	assert not reader.is_alive()
	assert result == [0]
	with open(out / 'x') as f:
		assert f.read() == 'x1'


@pytest.mark.unit
def test_a_prunes_list_with_no_folder_makes_no_reader_wait(job, monkeypatch):
	# the oldest went at its rename, and its list goes after the removal: no reader waits on that
	info = two_versions(job)
	os.makedirs(rv.state_dir_path(), exist_ok=True)
	os.rename(info[0].path, os.path.join(job.job_vault, rv.STAGING_NAME, 'gone'))
	monkeypatch.setattr(rv, 'backup_is_running', lambda job_name, state_dir=None: True)
	monkeypatch.setattr(rv, 'wait_for_backup', lambda job_name, state_dir=None: pytest.fail('a wait'))
	assert [version.number for version in rv.versions_of_a_batch(job.job_vault, 'job')] == [1]


# --- a real pool ---

@contextlib.contextmanager
def exdev_pool(options=MERGERFS_OPTIONS, size_mib=256):
	"""
	A folder under REVERB_SCRATCH to make a job in, its vault a mergerfs over two new f2fs images, with options, by default those the pool tests run
	with: SimpleNamespace(root, vault, branches, disks (the two LoopImages, whose mount points are branches), mount(options, listed), unmount()).
	unmount() takes the pool off (fusermount3 -u -z) and
	mount(options) mounts the same branches at the vault again with options, so a test can mount the pool again with other options; with listed,
	those of the branches alone. options None: no -o at all, only the branches given, so every setting is mergerfs's own default. Its teardown
	takes a pool still mounted off lazily, as tests/test_restore_sync.py's a_real_pool() does, so a pool mergerfs aborted (ENOTCONN) comes off too.
	"""
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='pool-writer-', dir=SCRATCH)
	vault = os.path.join(root, 'vault')
	os.mkdir(vault)
	try:
		with LoopImage(os.path.join(root, 'a'), size_mib) as first, LoopImage(os.path.join(root, 'b'), size_mib) as second:
			branches = [first.mount_point, second.mount_point]
			mounted = []
			def mount(given, listed=None):
				subprocess.run(['mergerfs', ':'.join(branches if listed is None else listed), vault, *(() if given is None else ('-o', given))], check=True)
				mounted.append(given)
			def unmount():
				subprocess.run(['fusermount3', '-u', '-z', vault], check=True)
				mounted.clear()
			mount(options)
			try:
				yield SimpleNamespace(root=root, vault=vault, branches=branches, disks=(first, second), mount=mount, unmount=unmount)
			finally:
				if mounted:
					unmount()
	finally:
		shutil.rmtree(root)


@contextlib.contextmanager
def real_pool(size_mib=256, options=MERGERFS_OPTIONS):
	"""
	A folder under REVERB_SCRATCH to make a job in, its vault a mergerfs over two new f2fs images, with options, by default those the pool tests run with
	(exdev_pool()'s, its root yielded). The monitored tree stays off the pool unless a test puts it on (create_job()'s own folder is beside the vault):
	a pool moves the mtime of folders above a new entry, and no event says so. test_a_tmpfs_under_a_real_branch_is_paused_when_unmounted() monitors
	a folder of the pool.
	"""
	with exdev_pool(options, size_mib) as pool:
		yield pool.root


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('only_sync_attributes', [False, True], ids=['attributes_copied', 'only_sync_attributes'])
def test_every_kill_point_on_a_pool(only_sync_attributes):
	with real_pool() as root:
		vault = prepare(root, only_sync_attributes=only_sync_attributes)
		restore(vault)
		wrong = sweep(vault, default=int(os.environ.get('REVERB_POOL_KILL_POINTS', 110)))
		assert not wrong, f'{len(wrong)} kill points wrong: {wrong[:4]}'


@pytest.mark.privileged
@needs_mergerfs
def test_hard_links_on_a_pool_read_as_one_inode_and_their_count_as_it_is():
	with real_pool() as root:
		first, second = os.path.join(root, 'vault', 'first'), os.path.join(root, 'vault', 'second')
		with open(first, 'w') as f:
			f.write('x')
		os.link(first, second)
		# what same_landing() goes by
		assert rv.same_inode(os.lstat(first), os.lstat(second))
		assert rv.links_now(first) == rv.links_now(second) == 2
		os.lstat(second)
		os.remove(first)
		# the count an lstat would show for a second is 2: mergerfs keeps each name's attributes that long
		assert rv.links_now(second) == 1


def on_branch(job, branch, *rels):
	'''The path of rels in the job's vault folder on one disk of its pool, read there directly.'''
	return os.path.join(branch, job.job_name, *rels)


def there_on_disk(path):
	'''Whether path, read on a disk directly, is there: nothing there is ENOENT or ENOTDIR (False), any other failed look raises (VersionLookError), never "not there".'''
	return rv.kind_in_version(path) is not None


def free_bytes(branch):
	st = os.statvfs(branch)
	return st.f_bavail * st.f_frsize


def kept_on_the_fuller_disk(job, branches):
	'''
	kept.bin (past the inline size) backed up with what else the monitored folder holds into a vault on a real pool of branches (two disks), V0
	committed, and the disk holding kept.bin's copy (old) made the fuller by a 64 MiB filler at its top, outside the job, so a create policy that
	weighs free space puts new entries on the other (new). Under a create policy that keeps paths, everything V0 holds is on old, as its
	folder is made on one disk. SimpleNamespace(v0, old, new, expected): V0's folder name, and {0: the monitored tree V0 holds}.
	'''
	put_text(job.monitor, 'kept.bin', past_inline('KB'))
	run_backup(job, only_sync_attributes=False)
	expected = {0: snapshot_tree(job.monitor)}
	v0 = os.path.basename(committed_versions(job)[0])
	[old] = [branch for branch in branches if there_on_disk(on_branch(job, branch, v0, 'kept.bin'))]
	[new] = [branch for branch in branches if branch != old]
	with open(os.path.join(old, 'filler'), 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, 64 << 20)
	assert free_bytes(old) + (32 << 20) < free_bytes(new), (free_bytes(old), free_bytes(new))
	return SimpleNamespace(v0=v0, old=old, new=new, expected=expected)


def split_layout(job, branches):
	'''
	The split layout of a vault on a real pool whose create policy keeps paths (epmfs), as P19 ran it on mergerfs 2.42.0 (2026-11-23):
	kept_on_the_fuller_disk(), then the job's folder and V0's made on the other disk too, with the attributes they have on the old copy's
	(as a pool that ran pfrd before, or mergerfs.balance, leaves them). epmfs then makes a new folder on the other disk, so a link or a rename
	from the old copy's disk into it crosses the disks; staging is on the old copy's disk alone, so the hand-over and the record stay there.
	Its SimpleNamespace(v0, old, new, expected).
	'''
	layout = kept_on_the_fuller_disk(job, branches)
	for rels in ((), (layout.v0,)):
		os.makedirs(on_branch(job, layout.new, *rels), exist_ok=True)
		shutil.copystat(on_branch(job, layout.old, *rels), on_branch(job, layout.new, *rels))
	return layout


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('answer', ['linked', 'exdev'])
def test_a_link_into_a_new_folder_on_a_pool_is_made_or_fails_the_attempt_as_mergerfs_answers(answer, monkeypatch):
	# pin: the no-copy move on a real mergerfs pool (spec section 9, The pool): kept.bin moved into a
	# new folder, its old copy on one disk (old) and the new folder made on the other (new), and each outcome mergerfs 2.42.0 gives that link
	# without aborting forced by its own settings, each named here:
	# - 'linked': MERGERFS_OPTIONS as they are, category.create=pfrd, which preserves no path: mergerfs makes the folder on the old copy's disk
	#   too, and the link there, one inode across the two versions. For the batch the old copy's disk is under minfreespace (set through the
	#   control file, user.mergerfs.minfreespace, between the two disks' free space), so pfrd puts every new entry on the other disk, the new
	#   folder among them; a link or a rename, and the folders mergerfs makes for it, still go to the disk of their source
	# - 'exdev': category.create=epmfs and link-exdev=passthrough in pfrd's place, as P19 ran them on mergerfs 2.42.0 (2026-11-23): epmfs preserves
	#   paths. The link is made in staging, on the old copy's disk, and the rename of it into a folder that only the other disk holds answers EXDEV:
	#   the attempt fails, and nothing of it is committed. The version's folder is on both disks (as a pool that ran pfrd before, or
	#   mergerfs.balance, leaves it) and the old copy's disk is the fuller, so epmfs makes the new folder on the other; staging is on the old
	#   copy's disk alone. From round 0.56 the job vault's wait holds the job on such a pool while ignorepponrename is not true (spec §8), so the
	#   daemon meets this EXDEV only where the setting is changed during a backup, after that wait; the batch here is run directly, with no wait,
	#   as such a backup's is past it. Once the setting is back, the next attempt goes on
	# This test sets no link-exdev symlink mode: on 2.42.0 each aborts mergerfs at a link across disks under epmfs (P19). The symlink mode
	# tests below set one only where mergerfs does not apply it (ignorepponrename true, or pfrd). The symlink is forced by the unit stand-ins
	# at the copy name, and link_kept()'s inode check stays the guard for a mergerfs that fixes the abort
	options = MERGERFS_OPTIONS
	if answer == 'exdev':
		assert 'category.create=pfrd' in options
		options = options.replace('category.create=pfrd', 'category.create=epmfs') + ',link-exdev=passthrough'
	with real_pool(options=options) as root:
		job = create_job(root)
		branches = rv.read_pool_branches(job.vault)
		# V0, and the old copy's disk the fuller, by a quarter of its image, at its top, outside the job; for 'exdev' the split layout
		layout = (split_layout if answer == 'exdev' else kept_on_the_fuller_disk)(job, branches)
		v0, old, new, expected = layout.v0, layout.old, layout.new, layout.expected
		def on(branch, *rels):
			return on_branch(job, branch, *rels)
		there, free = there_on_disk, free_bytes
		if answer == 'linked':
			control, floor = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), (free(old) + free(new)) // 2
			os.setxattr(control, 'user.mergerfs.minfreespace', str(floor).encode())
			# read back (mergerfs gives it as a count of bytes), and the create policy seen to take it: folders made at the pool's top, outside the job,
			# each on the other disk alone. Were the floor not taken, pfrd would put each there with the chance of that disk's share of the free
			# space, so they are as many as make all of them landing there by chance under one in a million
			share = free(new) / (free(old) + free(new))
			assert int(os.getxattr(control, 'user.mergerfs.minfreespace')) == floor
			probes = [f'probe{number}' for number in range(math.ceil(math.log(1e-6) / math.log(share)))]
			for name in probes:
				os.mkdir(os.path.join(job.vault, name))
			landed = {name: [branch for branch in branches if there(os.path.join(branch, name))] for name in probes}
			for name in probes:
				os.rmdir(os.path.join(job.vault, name))
			assert all(disks == [new] for disks in landed.values()), landed
		# what each link into a folder new answers: 0 when made, else its errno
		answers = []
		real_link = os.link
		def link(source, dest, *args, **kwargs):
			# the link of the old copy, made in a folder of staging and renamed into the folder new
			into_new = os.path.basename(os.fspath(source)) == 'kept.bin' and os.path.basename(os.path.dirname(os.path.dirname(os.fspath(dest)))) == rv.STAGING_NAME
			try:
				real_link(source, dest, *args, **kwargs)
			except OSError as e:
				if into_new:
					answers.append(e.errno)
				raise
			if into_new:
				answers.append(0)
		monkeypatch.setattr(os, 'link', link)
		os.mkdir(os.path.join(job.monitor, 'new'))
		os.rename(os.path.join(job.monitor, 'kept.bin'), os.path.join(job.monitor, 'new', 'kept.bin'))
		expected[1] = snapshot_tree(job.monitor)
		# as the watcher records a move into a folder new to the batch: the source's delete, and the new folder's create
		events = [(False, 'delete', 'kept.bin', None), (True, 'create', 'new', None)]
		if answer == 'exdev':
			with pytest.raises(OSError) as failed:
				backup_events(job, events)
			assert failed.value.errno == errno.EXDEV and len(committed_versions(job)) == 1
			# the setting back: the next attempt empties staging, and goes on
			os.setxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.ignorepponrename', b'true')
			backup_events(job, events)
			assert os.listdir(os.path.join(job.job_vault, rv.STAGING_NAME)) == []
		else:
			backup_events(job, events)
		monkeypatch.setattr(os, 'link', real_link)
		v1 = os.path.basename(committed_versions(job)[1])
		newest, before = {}, {}
		read_view(job.job_vault, v1, newest)
		read_view(job.job_vault, v0, before)
		# the old copy on its disk, and the new folder made on the other
		assert os.path.isfile(on(old, v0, 'kept.bin')) and os.path.isdir(on(new, v1, 'new'))
		# the link, made on the old copy's disk
		assert answers and set(answers) == {0}
		if answer == 'linked':
			assert newest['new/kept.bin'] == before['kept.bin']
			assert os.path.samefile(on(old, v1, 'new', 'kept.bin'), on(old, v0, 'kept.bin'))
		assert check_vault(job.job_vault, expected, set()) == []
		assert view_truth.wrong_lists(job.job_vault) == []
		# the new folder on each disk that holds it, the one mergerfs made for the link among them, with the times the batch gave it
		made = [branch for branch in branches if there(on(branch, v1, 'new'))]
		# (for 'exdev' the retry, with the setting back, makes the folder on the old copy's disk for the link that it renames into it)
		assert made == branches, made
		for branch in made:
			assert os.lstat(on(branch, v1, 'new')).st_mtime_ns == expected[1]['new'].mtime_ns, branch


# ---- spec §8 (round 0.56, Q64 (a)): a vault pool whose create policy keeps paths, with ignorepponrename false or true, on mergerfs 2.42.0
# (the VM gate, Task 24 step 4); and round 0.55.9's pins of the exdev options' symlink modes, which mergerfs applies only where paths are kept.
# Every runtime value set to the exdev options is rel-symlink, then passthrough again (Step 0's probe of round 0.55.9 ran both on 2.42.0); the
# runtime value of ignorepponrename, set true, is test_epmfs_without_ignorepponrename_waits_until_it_is_set's

EPMFS_OPTIONS = MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=epmfs')


def pool_answers(vault):
	'''None while a look through the pool at vault works, else its errno (ENOTCONN once mergerfs has aborted).'''
	try:
		os.listdir(vault)
	except OSError as e:
		return e.errno
	return None


def kept_paths_marker(job):
	'''The job vault's waiting marker while ignorepponrename is not true on the vault's pool under epmfs (spec §8's reason, word for word).'''
	pool = os.path.realpath(job.vault)
	return (f'reverberator job {job.job_name} FAILED: waiting 0 min for {job.job_vault}: ignorepponrename is not true on pool {pool}, whose '
		f'create policy epmfs keeps paths: waiting for it (setfattr -n user.mergerfs.ignorepponrename -v true {pool}/.mergerfs, and '
		"ignorepponrename=true in the pool's mount options; or a create policy that keeps no path, pfrd, the default since mergerfs 2.41.0)")


def goes_on_line(job):
	return f'reverberator job {job.job_name} goes on: {job.job_vault} is ready again after 0 min'


def actions_reason(pool, value, erofs=False):
	'''
	The job vault's wait's reason while the action policies of the pool at pool (its real path) read value, not every one all or epall (round
	0.56.1's spec §9, word for word, its acts named as round 0.56.2's spec §16 names them: a link, times and extended attributes too): erofs,
	the text for a value whose only policy outside all and epall is erofs (alone, or beside all or epall); else the text for one that may act
	on one disk.
	'''
	way_out = (f"setfattr -n user.mergerfs.category.action -v epall {pool}/.mergerfs, and category.action=epall in the pool's mount options, "
		"after any func. option of that category; epall is mergerfs's default")
	acts = 'a rename, a link, a removal, or a change of a mode, an owner, times or extended attributes'
	if erofs:
		return f'the action policies of pool {pool} are {value}, and erofs refuses {acts} where it is set: waiting for it ({way_out})'
	return (f"the action policies of pool {pool} are {value}, of which one may act on a folder's part on one disk only ({acts}): waiting for it "
		f'({way_out})')


def job_vault_wait_reason(job):
	'''What a poll of the job vault's wait (wait_for_path() with vault) gives now: the disk check's reason, else the pool settings'; None where the poll finds no problem (the wait then ends once the vault's path is a folder: the job vault's wait has no flag).'''
	table = rv.read_mount_table()
	return rv.vault_disk_problem(job.job_vault, table, vault=True) or rv.vault_pool_keeps_paths(job.job_vault, table)


def set_pool_option(vault, option, value):
	'''option set at runtime through the pool's control file, and read back.'''
	control = os.path.join(vault, rv.MERGERFS_CONTROL_FILE)
	os.setxattr(control, f'user.mergerfs.{option}', value.encode())
	assert os.getxattr(control, f'user.mergerfs.{option}') == value.encode()


class Captured:
	'''What capsys captured so far, kept across reads (tests/test_pool_pause.py's Output does the same, as a fixture; that module imports this class for its real-pool tests).'''
	def __init__(self, capsys):
		self.capsys = capsys
		self.text = ''

	def __call__(self) -> str:
		out = self.capsys.readouterr()
		self.text += out.out + out.err
		return self.text


def backuper_on(job):
	'''
	rv.backuper() of job in a thread, as the daemon runs it (Only Sync Attributes off, every version kept): SimpleNamespace(queue(*events), stop()).
	queue() hands it events (is_dir, event, rel, moved-from rel or None) as the watcher would; stop() ends the job and its thread.
	'''
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	to_process, lock, flag, monitor_flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), threading.Event()
	monitor_flag.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, to_process, lock, job.monitor, job.vault, 'N/A', flag, monitor_flag),
		kwargs=dict(job=control, only_sync_attributes=False, keep_n_versions=0), daemon=True)
	thread.start()
	def queue(*events):
		now = time.monotonic()
		with lock:
			for number, (is_dir, event, rel, source) in enumerate(events):
				to_process.append(rv.ChangeEvent(now + number * 0.001, is_dir, event, os.path.join(job.monitor, rel),
					None if source is None else os.path.join(job.monitor, source)))
		flag.set()
	def stop():
		control.fail('test done')
		thread.join(timeout=60)
		assert not thread.is_alive()
	return SimpleNamespace(queue=queue, stop=stop)


def tidied(job):
	'''
	Wait until the daemon has removed its private folder of a change list, which it does once the list has its name, so
	wait_for_committed_count() can return before that (seen on a busy VM): check_vault() takes such a folder for one left over.
	'''
	wait_until(lambda: not [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)], message='a private folder of a change list stayed')


def moves_across_the_disks(job, pool, split=True):
	'''
	On the pool (exdev_pool(), epmfs), the split layout with moved.bin beside kept.bin in V0 (so on the old copy's disk), then the backuper started
	and a folder d committed in its first batch (V1), which epmfs makes on the other disk alone, while V1's kept.bin and moved.bin (V0's files,
	handed over) stay on the old copy's disk alone; then two moves in the monitored folder, whose events are not queued yet: kept.bin into d, and
	moved.bin into n, a new folder made with it. The monitored folder is off the pool, so those are plain renames: what crosses the disks is the
	batch's writes in the vault, the two moves spec 1 names, kept.bin's copy moved into d (a cross-disk move) and moved.bin's into n, which
	epmfs makes on the other disk alone (a move into a new folder). split False: the layout's V0 alone, for a pool whose create policy keeps no
	path, where d may land on either disk. SimpleNamespace(layout, run, events), the layout's expected holding V1's and the moves' trees (2).
	'''
	put_text(job.monitor, 'moved.bin', past_inline('MB'))
	layout = (split_layout if split else kept_on_the_fuller_disk)(job, pool.branches)
	if split:
		assert there_on_disk(on_branch(job, layout.old, layout.v0, 'moved.bin'))
	os.mkdir(os.path.join(job.monitor, 'd'))
	layout.expected[1] = snapshot_tree(job.monitor)
	run = backuper_on(job)
	try:
		wait_for_committed_count(job, 2, timeout=60)
		v1 = os.path.basename(committed_versions(job)[1])
		if split:
			assert [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, v1, 'd'))] == [layout.new]
			# the moves' sources: the hand-over renamed V0's tree to V1's name, moving no file
			for name in ('kept.bin', 'moved.bin'):
				assert [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, v1, name))] == [layout.old], name
		os.rename(os.path.join(job.monitor, 'kept.bin'), os.path.join(job.monitor, 'd', 'kept.bin'))
		os.mkdir(os.path.join(job.monitor, 'n'))
		os.rename(os.path.join(job.monitor, 'moved.bin'), os.path.join(job.monitor, 'n', 'moved.bin'))
		layout.expected[2] = snapshot_tree(job.monitor)
	except BaseException:
		run.stop()
		raise
	# a move into a watched folder is a move event; one into a folder new to the batch, the source's delete and the new folder's create
	events = [(False, 'move', 'd/kept.bin', 'kept.bin'), (False, 'delete', 'moved.bin', None), (True, 'create', 'n', None)]
	return SimpleNamespace(layout=layout, run=run, events=events)


@pytest.mark.privileged
@needs_mergerfs
def test_epmfs_without_ignorepponrename_waits_until_it_is_set(capsys, monkeypatch, poll_fast):
	# FAILS: on 0.55.9, which reads both exdev options alone, at passthrough here, and nothing more, the job makes V0 at once. A pool under
	# epmfs with ignorepponrename false (mergerfs 2.42.0's default): the job waits before its first write, the marker naming the setting, and
	# makes no version. ignorepponrename set true at runtime, through the control file (the reason's way out): the job goes on (the asserts allow
	# 60 s and 10 s, a VM's generous timeouts: the marker's goes-on line comes only after a FAILED marker, past the grace, final review t26-1)
	# and V0 commits. The pool mounted again with its own options, which do not set it: the runtime value is gone (read back false), so the
	# next batch waits again; mounted again with ignorepponrename=true among its options, that batch goes on, and the one after it commits
	# with no wait. Every version right. The pool is in fstab, as one the job's vault is on should be, so that between an unmount and the
	# mount after it the wait is for the pool, and nothing is made under its bare mount point
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	output = Captured(capsys)
	with exdev_pool(EPMFS_OPTIONS) as pool:
		write_fstab(pool.vault)
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		assert os.getxattr(control, 'user.mergerfs.ignorepponrename') == b'false'
		job = create_job(pool.root)
		put_text(job.monitor, 'a.txt', 'a')
		expected = {0: snapshot_tree(job.monitor)}
		run = backuper_on(job)
		try:
			marker = kept_paths_marker(job)
			wait_until(lambda: marker in output(), timeout=60, message='no waiting marker')
			assert committed_versions(job) == [] and not os.path.lexists(job.job_vault)
			set_pool_option(pool.vault, 'ignorepponrename', 'true')
			wait_for_committed_count(job, 1, timeout=60)
			wait_until(lambda: goes_on_line(job) in output(), timeout=10, message='no goes on line')
			pool.unmount()
			pool.mount(EPMFS_OPTIONS)
			assert os.getxattr(control, 'user.mergerfs.ignorepponrename') == b'false'
			put_text(job.monitor, 'b.txt', 'b')
			expected[1] = snapshot_tree(job.monitor)
			run.queue((False, 'create', 'b.txt', None))
			wait_until(lambda: output().count(marker) >= 2, timeout=60, message='no second waiting marker')
			assert len(committed_versions(job)) == 1
			pool.unmount()
			# the pool off, the job's wait is for the pool (fstab names it): some polls run, and nothing is made under the bare mount point
			time.sleep(20 * poll_fast)
			assert not os.path.lexists(job.job_vault)
			pool.mount(f'{EPMFS_OPTIONS},ignorepponrename=true')
			assert os.getxattr(control, 'user.mergerfs.ignorepponrename') == b'true'
			wait_for_committed_count(job, 2, timeout=60)
			seen = output().count(marker)
			put_text(job.monitor, 'c.txt', 'c')
			expected[2] = snapshot_tree(job.monitor)
			run.queue((False, 'create', 'c.txt', None))
			wait_for_committed_count(job, 3, timeout=60)
			assert output().count(marker) == seen
			tidied(job)
			assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		finally:
			run.stop()


@pytest.mark.privileged
@needs_mergerfs
def test_mergerfs_answers_enodata_for_an_option_it_does_not_know():
	# pin: mergerfs's own behaviour, which read_pool_option() reads as not answered (None), as a mergerfs older than the option gives it, and
	# the job vault's wait as not knowing whether the pool keeps paths (spec §8): the control file's getxattr of a name it does not know
	# answers ENODATA (Step 0 of round 0.55.9, on 2.42.0)
	with exdev_pool() as pool:
		with pytest.raises(OSError) as raised:
			os.getxattr(os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.no-such-option-reverb')
		assert raised.value.errno == errno.ENODATA


@pytest.mark.privileged
@needs_mergerfs
def test_each_exdev_option_takes_at_runtime():
	# pin: mergerfs's own behaviour, which test_ignorepponrename_true_keeps_a_symlink_mode_from_aborting's runtime set relies on: link-exdev and
	# rename-exdev each read passthrough by default and take rel-symlink, then passthrough again, at runtime (Step 0 of round 0.55.9, on 2.42.0)
	with exdev_pool() as pool:
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		for option in ('link-exdev', 'rename-exdev'):
			assert os.getxattr(control, f'user.mergerfs.{option}') == b'passthrough'
			for value in ('rel-symlink', 'passthrough'):
				set_pool_option(pool.vault, option, value)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('policy', ['pfrd', 'epmfs'])
def test_the_create_policy_reads_one_name(policy):
	# pin: mergerfs's own behaviour, which vault_pool_keeps_paths() judges by name: category.create reads the one policy the mount set (Step 0
	# of round 0.55.9, on 2.42.0), and ignorepponrename reads false by default
	with exdev_pool(MERGERFS_OPTIONS if policy == 'pfrd' else EPMFS_OPTIONS) as pool:
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		assert os.getxattr(control, 'user.mergerfs.category.create') == policy.encode()
		assert os.getxattr(control, 'user.mergerfs.ignorepponrename') == b'false'


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('option', ['link-exdev', 'rename-exdev', 'both'])
def test_ignorepponrename_true_keeps_a_symlink_mode_from_aborting(option, capsys, monkeypatch, poll_fast):
	# pin: mergerfs's own behaviour, on 0.55.8, 0.55.9 and now (none waits there): with ignorepponrename true (a mount option) under epmfs and
	# option at rel-symlink ('both': link-exdev and rename-exdev together), a cross-disk move and a move into a new folder do not abort the
	# pool: the job goes on, the batch commits, check_vault() right. link-exdev's is Step 0's on 2.42.0 (P4: the link and the rename went to
	# their source's disk, making the folder there); rename-exdev's and both's rest on that route, which never reaches mergerfs's exdev
	# handling, as P4 set link-exdev alone: these runs show it. Round 0.56 reads neither option (spec §8), so the removal of round 0.55.9's
	# symlink-mode wait rests on docs/deps.md's 2.42.0 line until 'both' runs (tests §8 item 9)
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	output = Captured(capsys)
	with exdev_pool(f'{EPMFS_OPTIONS},ignorepponrename=true') as pool:
		job = create_job(pool.root)
		moved = moves_across_the_disks(job, pool)
		try:
			for name in (('link-exdev', 'rename-exdev') if option == 'both' else (option,)):
				set_pool_option(pool.vault, name, 'rel-symlink')
			moved.run.queue(*moved.events)
			wait_for_committed_count(job, 3, timeout=60)
			assert pool_answers(pool.vault) is None and 'FAILED: waiting' not in output()
			tidied(job)
			assert check_vault(job.job_vault, moved.layout.expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		finally:
			moved.run.stop()


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('case', ['modify', 'move_onto', 'delete', 'change_in_a_folder'])
def test_records_across_disks_commit_with_ignorepponrename(case):
	# pin: mergerfs's own behaviour, which the job vault's wait lets a pool that keeps paths run on, on 0.55.9 and now (a batch run directly,
	# with no wait). VM (5) of round 0.56's design: epmfs, the job's folder and staging on both disks and V0's folder on the old copy's disk
	# alone, so the record of an entry the batch changes, a link into staging on the entry's disk then a rename into the version before,
	# whose folder the batch makes on the other disk, crosses the disks. With ignorepponrename false every attempt failed with EXDEV
	# (recording <rel> in <V0> failed); with it true (a mount option) the rename takes the entry's disk, making V0's folder there too: a
	# modify, a move onto the entry, its delete, and a change of a file in a folder each commit at the first attempt, the vault right,
	# staging empty on both disks
	with exdev_pool(f'{EPMFS_OPTIONS},ignorepponrename=true') as pool:
		assert os.getxattr(os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.ignorepponrename') == b'true'
		job = create_job(pool.root)
		put_text(job.monitor, 'other.bin', past_inline('OB'))
		put_text(job.monitor, 'sub/in.bin', past_inline('SB'))
		layout = kept_on_the_fuller_disk(job, pool.branches)
		# the job's folder and staging made on the other disk too, with their attributes on the old copy's, V0's folder not: the folder the
		# batch makes in V0's place goes where epmfs puts it, the other disk
		for rels in ((), (rv.STAGING_NAME,)):
			os.makedirs(on_branch(job, layout.new, *rels), exist_ok=True)
			shutil.copystat(on_branch(job, layout.old, *rels), on_branch(job, layout.new, *rels))
		assert [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, layout.v0))] == [layout.old]
		if case == 'modify':
			put_text(job.monitor, 'kept.bin', past_inline('K2'))
			events = [(False, 'modify', 'kept.bin', None)]
		elif case == 'move_onto':
			os.replace(os.path.join(job.monitor, 'other.bin'), os.path.join(job.monitor, 'kept.bin'))
			events = [(False, 'move', 'kept.bin', 'other.bin')]
		elif case == 'delete':
			os.remove(os.path.join(job.monitor, 'kept.bin'))
			events = [(False, 'delete', 'kept.bin', None)]
		else:
			put_text(job.monitor, 'sub/in.bin', past_inline('S2'))
			events = [(False, 'modify', 'sub/in.bin', None)]
		layout.expected[1] = snapshot_tree(job.monitor)
		backup_events(job, events)
		assert check_vault(job.job_vault, layout.expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		# V0's folder on both disks: the batch made it on the other, and the record's rename made it on the entry's
		assert [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, layout.v0))] == pool.branches
		for branch in pool.branches:
			staging = on_branch(job, branch, rv.STAGING_NAME)
			assert not os.path.isdir(staging) or os.listdir(staging) == [], (branch, os.listdir(staging))


@pytest.mark.privileged
@needs_mergerfs
def test_a_pfrd_pool_with_a_symlink_mode_goes_on(capsys, monkeypatch, poll_fast):
	# pin: on 0.55.8 and now: link-exdev=rel-symlink under pfrd, a create policy that keeps no path, where mergerfs makes a link or rename on its
	# source's disk and the option does nothing: the job goes on, the batch commits, check_vault() right
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	output = Captured(capsys)
	with exdev_pool() as pool:
		job = create_job(pool.root)
		moved = moves_across_the_disks(job, pool, split=False)
		try:
			set_pool_option(pool.vault, 'link-exdev', 'rel-symlink')
			moved.run.queue(*moved.events)
			wait_for_committed_count(job, 3, timeout=60)
			assert pool_answers(pool.vault) is None and 'FAILED: waiting' not in output()
			tidied(job)
			assert check_vault(job.job_vault, moved.layout.expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		finally:
			moved.run.stop()


# ---- spec §12, part 1 (round 0.56): a disk of the vault's pool that is read-only and holds part of the job vault, on mergerfs 2.42.0 (the VM
# gate, Task 24 step 3). VM (3)'s shape: pfrd over two f2fs images, 24 files spread over both disks, one change of a file on disk a

def read_only_shape(job, pool):
	"""
	V0 of 24 files past the inline size in three folders, committed on the pool, which pfrd spreads over both disks (the assert below reads the
	files alone: all 24 on one disk is 2 in 2**24, were each placed by a coin; the folders' own mkdirs, draws too, do not count there):
	(expected: {0: the monitored tree's snapshot, which V0 must read as}, and the rel of a file of V0 on disk a, which the test's change modifies).
	"""
	for number in range(24):
		put_text(job.monitor, f'd{number % 3}/f{number}.bin', past_inline(f'F{number}'))
	run_backup(job, only_sync_attributes=False)
	expected = {0: snapshot_tree(job.monitor)}
	v0 = os.path.basename(committed_versions(job)[0])
	held = {}
	for branch in pool.branches:
		top = on_branch(job, branch, v0)
		held[branch] = sorted(os.path.relpath(os.path.join(folder, name), top) for folder, _, names in os.walk(top) for name in names if name.endswith('.bin'))
	a, b = pool.branches
	assert held[a] and held[b], held
	return expected, held[a][0]


def disk_listing(job, pool):
	"""
	What the job vault's folder holds on each disk of the pool, read on the disks directly: {branch: sorted (rel, st_size, st_mtime_ns,
	st_mode) of each entry, by lstat}, so a rewrite in place of a file shows too.
	"""
	listing = {}
	for branch in pool.branches:
		top = on_branch(job, branch)
		found = []
		for folder, folders, names in os.walk(top):
			for name in folders + names:
				path = os.path.join(folder, name)
				st = os.lstat(path)
				found.append((os.path.relpath(path, top), st.st_size, st.st_mtime_ns, st.st_mode))
		listing[branch] = sorted(found)
	return listing


def set_branch_mode(pool, branch, mode):
	"""branch's mode in the pool's list set at runtime (user.mergerfs.branches written whole, every other branch RW), and read back from the control file."""
	control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
	os.setxattr(control, 'user.mergerfs.branches', ':'.join(f'{other}={mode if other == branch else "RW"}' for other in pool.branches).encode())
	# read back as mergerfs gives it (<path>=<mode>[,<minfreespace>] for each branch), not through the daemon's parser, which a run on the base lacks
	given = {os.path.realpath(path): mode_part.split(',')[0] for path, _, mode_part in
		(part.rpartition('=') for part in os.getxattr(control, 'user.mergerfs.branches').decode().split(':'))}
	assert given[os.path.realpath(branch)] == mode, given


def make_read_only(pool, branch, how, read_only=True):
	"""branch made read-only (read_only False: writable again) by a remount ('remount') or by its mode in the pool's list ('mode')."""
	if how == 'remount':
		subprocess.run(['mount', '-o', f'remount,{"ro" if read_only else "rw"}', branch], check=True)
	else:
		set_branch_mode(pool, branch, 'RO' if read_only else 'RW')


def commands_read(job, capsys, rel, version=None):
	'''
	history of rel, then a restore of it (from version; with none, as for a path no version shows) into a new folder beside the job, as an
	operator runs them, with the job's rule: (history's (exit code, stdout, stderr), the restore's, the folder restored into).
	'''
	write_rule(job)
	def run(*argv):
		capsys.readouterr()
		code = rv.run_command([*argv, '--rule', job.rule_path])
		captured = capsys.readouterr()
		return code, captured.out, captured.err
	path = os.path.join(job.monitor, rel)
	out = tempfile.mkdtemp(prefix='restored-', dir=job.root)
	return run('history', path), run('restore', path, out, *(() if version is None else ('--version', str(version)))), out


def read_only_reason(job, branch):
	"""The job vault's wait's reason while branch, holding part of the job vault, is read-only (spec §12's text)."""
	branch = os.path.realpath(branch)
	return (f'disk {branch} of pool {os.path.realpath(job.vault)} is read-only and holds part of {job.job_vault}: waiting for it to be writable '
		f'(mount -o remount,rw {branch}, or its mode set back to RW in user.mergerfs.branches; an NTFS disk that Windows left hibernated is mounted '
		"read-only: end the hibernation, or take the disk out of the pool's list and mount the pool again)")


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('how', ['remount', 'mode'], ids=['by_remount', 'by_mode'])
def test_a_read_only_disk_makes_the_job_wait_and_commits_right_once_writable(how, capsys, monkeypatch, poll_fast):
	# FAILS: on 0.55.9 (68ffb80), which never asks whether a disk is read-only, the batch goes on with b read-only: no waiting marker (VM (3),
	# by remount: 12 of 80 such batches committed versions that read wrong, 15 to 29 lines, after b was writable again and a full comparison
	# ran). VM (3)'s shape, b read-only by a remount or by its mode set to RO in the pool's list at runtime, then one file on a changed and the
	# backuper started: the job waits before its scan with b's reason, nothing written on either disk. b writable again: the start's batch
	# commits, check_vault() right (0 wrong lines)
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	output = Captured(capsys)
	with exdev_pool() as pool:
		job = create_job(pool.root)
		expected, changed = read_only_shape(job, pool)
		b = pool.branches[1]
		on_disks = disk_listing(job, pool)
		make_read_only(pool, b, how)
		run = None
		try:
			put_text(job.monitor, changed, past_inline('changed'))
			expected[1] = snapshot_tree(job.monitor)
			run = backuper_on(job)
			marker = f'reverberator job {job.job_name} FAILED: waiting 0 min for {job.job_vault}: {read_only_reason(job, b)}'
			wait_until(lambda: marker in output(), timeout=60, message='no waiting marker')
			assert disk_listing(job, pool) == on_disks and len(committed_versions(job)) == 1
			make_read_only(pool, b, how, False)
			wait_for_committed_count(job, 2, timeout=60)
			wait_until(lambda: goes_on_line(job) in output(), timeout=10, message='no goes on line')
			tidied(job)
			assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		finally:
			if run is not None:
				run.stop()
			make_read_only(pool, b, how, False)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('at', ['tree', 'skeleton'], ids=['after_the_tree_rename', 'after_the_skeleton_rename'])
def test_a_disk_set_ro_between_the_tree_rename_and_the_second_flush_fails_the_attempt(at, monkeypatch, capsys):
	# FAILS: on 0.55.9 (68ffb80), which never asks whether a disk is read-only, and for two different lines (the VM gate's run of Task 24, step 3):
	# 'tree': the attempt commits (pytest.raises(PoolNotReady): DID NOT RAISE); 'skeleton': it fails at the rename wrapper below, whose real
	# os.rename meets EROFS on b, read-only by then, at the next rename (the unfold of d0 into staging, which unfold() wraps in a JobFailure
	# 'recording d0 in <V0> failed: [Errno 30] Read-only file system'), so no PoolNotReady there either. VM (3)'s shape, b's mode set to RO by a hook
	# (a remount read-only fails while a file there is open for writing, so the mode is the trigger) right after the hand-over's tree rename
	# ('tree': the second flush's look fails the attempt, skel-<V> kept in staging) or right after its skeleton's rename ('skeleton': the third
	# flush's), then RW again: the next attempt's scan finishes the hand-over and its batch commits, 0 wrong lines.
	# The flush is the daemon's own, put back here: conftest stands in for sync_vault_filesystems() in every test, and that stand-in never looks
	# at the pool, so with it the PoolNotReady came from the guard's poll in pre_record(), after the skeleton's rename, and V0's name stood on one
	# disk or both (the VM gate: 'tree' failed at the count of versions, 1 and not 0). The syncfs binding stays conftest's stand-in.
	# Round 0.56.1 (spec section 7): with b writable again, before the next scan, history and a restore of the changed file. 'tree': V0's name
	# is not there, skel-V0 in staging, V1 with no change list, so no version shows the file: each warns of the cut hand-over, history exits 1
	# and the restore 2 (never backed up); FAILS on 0.56 (round 0.56's Task 24, P3c: no warning). 'skeleton': V0 stands as the skeleton's
	# forward links into V1, which holds its tree, and no skeleton is left in staging: nothing reads short, no warning, exit 0 (pin; the spec's
	# VM line had this case warn too, which the code does not, and the spec now says so: the hand-over's renames both reached every disk before the hook, and the attempt
	# failed at the flush after them). The ground truth has no line for either (V0's name not there for 'tree': not compared). After the next
	# attempt's commit: no warning, exit 0, V1's copy restored
	monkeypatch.setattr(rv, 'sync_vault_filesystems', REAL_SYNC_VAULT_FILESYSTEMS)
	from tests.test_history import cut_warning, handed_over
	with exdev_pool() as pool:
		job = create_job(pool.root)
		expected, changed = read_only_shape(job, pool)
		b = pool.branches[1]
		put_text(job.monitor, changed, past_inline('changed'))
		expected[1] = snapshot_tree(job.monitor)
		staging = rv.staging_path(job.job_vault)
		hooked = []
		real_rename = os.rename
		def rename(source, target, *args, **kwargs):
			real_rename(source, target, *args, **kwargs)
			source, target = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
			if at == 'tree':
				reached = os.path.dirname(source) == job.job_vault and rv.is_version_folder_name(os.path.basename(source))
			else:
				reached = os.path.dirname(source) == staging and os.path.basename(source).startswith(rv.SKELETON_PREFIX)
			if not hooked and reached and os.path.dirname(target) == job.job_vault:
				hooked.append(target)
				set_branch_mode(pool, b, 'RO')
		try:
			with monkeypatch.context() as hook:
				hook.setattr(os, 'rename', rename)
				with pytest.raises(rv.PoolNotReady) as failure:
					backup_events(job, [(False, 'modify', changed, None)])
			assert hooked and failure.value.reason == read_only_reason(job, b)
			# the cut after the tree rename hides V0 (its folder is renamed to the new version's, whose list is not made, and the skeleton is not
			# renamed in yet) until the next attempt's scan finishes it; after the skeleton's rename V0 stands as its forward links
			assert len(committed_versions(job)) == (0 if at == 'tree' else 1)
			if at == 'tree':
				assert [name for name in os.listdir(staging) if name.startswith(rv.SKELETON_PREFIX)]
		finally:
			set_branch_mode(pool, b, 'RW')
		path = os.path.join(job.monitor, changed)
		history, restored, _ = commands_read(job, capsys, changed, None if at == 'tree' else 0)
		if at == 'tree':
			warning, none = cut_warning(job, handed_over(0)), f'no kept version holds {path}: there is none in {job.job_vault}\n'
			assert history == (rv.EXIT_COMMAND_FAILED, f'job {job.job_name}, vault {job.job_vault}\n{none}', warning)
			assert restored == (rv.EXIT_USAGE, '', f'{warning}{none}')
		else:
			assert (history[0], history[2], restored[0], restored[2]) == (0, '', 0, '')
		_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **OPTIONS)
		manifest.close()
		assert committed is True and len(committed_versions(job)) == 2
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		history, restored, out = commands_read(job, capsys, changed, 1)
		assert (history[0], history[2], restored[0], restored[2]) == (0, '', 0, '')
		with open(os.path.join(out, os.path.basename(changed))) as f:
			assert f.read() == past_inline('changed')


@pytest.mark.privileged
@needs_mergerfs
def test_the_hibernated_disks_way_out(poll_fast):
	# FAILS: on 0.55.9 (68ffb80) the job vault's wait never asks whether a disk is read-only: with b read-only the path is there, the wait ends
	# at once with True, the first wait_until passes on `results`, and the test fails at `assert not results` ("the wait ended with b
	# read-only"). The way out the read-only reason
	# names for a disk that cannot be made writable (an NTFS disk Windows left hibernated, which ntfs-3g mounts read-only; b remounted read-only
	# stands in for it): b taken out of the pool's list through its control file, the wait goes on, now for b out of the list; the pool mounted
	# again over a alone, the wait ends (spec §12: run before the reason's text is fixed). The pool is in fstab, as a vault's should be
	with exdev_pool() as pool:
		write_fstab(pool.vault)
		job = create_job(pool.root)
		read_only_shape(job, pool)
		a, b = pool.branches
		subprocess.run(['mount', '-o', 'remount,ro', b], check=True)
		control = rv.JobControl(job.job_name)
		control.start_attempt()
		results = []
		thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, None, job.job_vault, 'job vault not made yet', vault=True)),
			daemon=True)
		thread.start()
		waiting = lambda reason: results or (control._waits and control._waits[0][2] == reason)
		try:
			wait_until(lambda: waiting(read_only_reason(job, b)), timeout=10, message='the wait neither waited nor ended')
			assert not results, 'the wait ended with b read-only'
			os.setxattr(os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode('-' + b))
			left = (f'disk {os.path.realpath(b)} left pool {os.path.realpath(pool.vault)}: waiting for it to be listed again (mount the pool again if it '
				'was taken out for good)')
			wait_until(lambda: waiting(left), timeout=10, message='the wait neither went on nor ended')
			assert not results, 'the wait ended with b taken out of the list'
			pool.unmount()
			pool.mount(MERGERFS_OPTIONS, [a])
			thread.join(timeout=10)
			assert results == [True]
		finally:
			control.fail('test done')
			thread.join(timeout=10)
			subprocess.run(['mount', '-o', 'remount,rw', b], check=True)


@pytest.mark.privileged
@needs_mergerfs
def test_a_new_job_vault_is_closed_on_each_disk_of_a_real_pool_that_gets_it():
	# FAILS: 0755 on both disks. The job vault's wait makes the folder through the pool, on the disk its create policy picks; with that disk taking no new
	# entries (NC), the next folder made in it goes to the other disk, where mergerfs first makes the job vault with the mode the pool shows
	with exdev_pool() as pool:
		job = create_job(pool.root)
		assert rv.wait_for_path(running_job(), None, job.job_vault, 'job vault not made yet', create=True, vault=True)
		parts = [os.path.join(branch, job.job_name) for branch in pool.branches]
		[first] = [branch for branch, part in zip(pool.branches, parts) if os.path.isdir(part)]
		set_branch_mode(pool, first, 'NC')
		os.mkdir(os.path.join(job.job_vault, 'x'))
		assert [stat.S_IMODE(os.lstat(part).st_mode) for part in parts] == [0o700, 0o700]
		os.rmdir(os.path.join(job.job_vault, 'x'))
		set_branch_mode(pool, first, 'RW')
		seed_monitor(job, {f'd{n}/{name}': name for n in range(3) for name in 'abcdefgh'})
		run_backup(job)
		assert [stat.S_IMODE(os.lstat(part).st_mode) for part in parts] == [0o700, 0o700]
		assert check_vault(job.job_vault, {0: snapshot_tree(job.monitor)}, set()) == []


# ---- spec §12, part 2 (round 0.56): on a pool, a look at the old name after each folder rename, on mergerfs 2.42.0 (the VM gate, Task 24
# step 3). Item 11: VM (3)'s shape, a disk's mode set to RO by a hook just before one of the three folder renames the look follows. Item
# 12: VM P1's shape, a staged folder on an ext4 disk and an NTFS disk renamed onto a name the NTFS disk refuses

def parts_on_disks(pool, job, path):
	"""The disks of the pool (its branches, in their order) holding a part of path, a path in the job vault through the pool, read on each disk directly."""
	rel = os.path.relpath(path, job.job_vault)
	return [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, rel))]


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('at, ro', [pytest.param('record', 'the_links_disk', id='before_a_records_folder_rename-the_links_disk'),
	pytest.param('record', 'the_other_disk', id='before_a_records_folder_rename-the_other_disk'), pytest.param('move', None, id='before_a_folder_move')])
def test_a_disk_set_ro_before_a_rename_fails_the_attempt(at, ro, monkeypatch, capsys):
	# FAILS: on 0.55.9 (68ffb80), which looks at nothing after a folder rename, the attempt goes on and commits (the test's assertion "the
	# attempt committed"), silently: the version before short of the part the record's rename left in staging, which the next scan removes
	# ('record'). Not 'move' as far as "the attempt committed": there
	# 0.55.9 fails the attempt by itself, so it passed on both in the VM gate's run of Task 24, step 3, before the text check below was added:
	# the tree's part is left under the move's old name on the read-only disk, and the removal of that old name from the version meets EROFS,
	# a JobFailure ('removing <V1>/d0 from the version failed: [Errno 30] Read-only file system'), which is a failed attempt; but its text is not
	# the look's, so with the check below 'move' fails on 0.55.9 there (reasoned from that text, not run). Not run on 0.55.9 nor here: the VM
	# gate's. VM (3)'s shape (pfrd over two f2fs images, 24 files over both disks in d0 to d2).
	# A hook sets the mode of a disk holding part of the folder to RO in the pool's list just before the rename the look follows, past the
	# batch's checks of the pool (a remount read-only fails while a file there is open for writing, so the mode is the trigger, as in the
	# test above): mergerfs renames the other disk's part alone and answers done.
	# - 'record': exchange_in()'s second rename, the folder of the changed file's folder built in staging, onto the version before's;
	# - 'move': the tree's folder of the changed file renamed to e (mv <folder> e).
	# The attempt fails with a JobFailure (the look's; or the error of the link's rename back, raised in its place, where the link sat on the
	# disk set RO: the put-backs give it back at the next scan). The mode back to RW, the next attempt commits, and check_vault() and
	# wrong_lists() give no line. pfrd places each part: where the folder had a part on one disk only the test says so and fails; run it again.
	# Each mkdir and each entry made is a draw of mergerfs's create category (a folder's own mkdir among them: make_real_folder()'s,
	# make_staged_folder()'s), so, were each placed by a coin (not measured): for 'record' the holder built in staging is 9 draws (its mkdir and
	# a link for each of the folder's 8 entries), on one disk 2 x (1/2)^9, about 1 in 256; for 'move' the test takes a folder of V0 with a part
	# on each disk, of three of 9 draws each (its mkdir and its 8 files), so none such is about 1 in 256^3.
	# Round 0.56.1 (spec section 7): with the disk writable again, before the next scan, history and a restore of the changed file (for 'move',
	# of a file of the moved folder at its old path, from V0). 'record', where the link's rename back failed: the link stays in staging and V0
	# shows nothing at the folder, nor the changed file: each warns of the cut record naming the folder, history exits 1 and the restore 2
	# (never backed up); FAILS on 0.56 (round 0.56's Task 24, P3c: no warning); the ground truth's lines are exactly V0's entries at and
	# below the folder, taken out once looked at, and the scan runs apart from the next batch, so the batch around it does not read V0's
	# folder given back as a change. 'record' where the look failed it (the link put back) and 'move' (the move's source recorded into V0 by
	# hard links before the rename; reasoned): no warning, exit 0, every read whole (pin). After the next attempt's commit: no warning, exit 0; for 'move', history and a restore from V0 of the same file at
	# its old path, a pin written by reading, not run here (the VM session of Task 19 runs it).
	# Round 0.56.2 (spec section 15 item 4), 'record' forced both ways, where pfrd left it to the link's disk (half the runs each): the hook
	# sets read-only the disk the skeleton's forward link of the folder was made on (read back on each disk just before the record's first
	# rename moves it to staging) in one case, the other disk in the other. The pool keeps pfrd: the holder the hooked rename moves is built
	# after V0 (make_staged_folder()'s mkdir and a symlink an entry, all of mergerfs's create category), and under ff every part of it would
	# land on the first disk, so it would never have a part on each; pfrd spreads them (where it put them on one disk, the test says so: run
	# again).
	# FAILS: [before_a_records_folder_rename-the_links_disk] on 0.56: the link's rename back fails, the cut record warns (as above; a pin on
	# this change's parent, which has the warning); round 0.56.1's VM runs of the unforced case failed so on 0.56 wherever pfrd put the link
	# on the disk set read-only (8 of 11 runs, then 6 of 8), and the forced case ran in the test VM, 2026-12-20 (Task 19 step 7): on 0.56 it fails
	# at history's assertion, exit 0 with no warning, and the pin below passes; on the branch (c94a676's code, reverted after by 345fe8f, with 905d96e's tests) 20 runs of
	# 20 for each, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 4b). pin:
	# [before_a_records_folder_rename-the_other_disk] the look fails the attempt, the link put back: no warning, exit 0
	from tests.test_history import cut_prune, cut_warning, recorded_in
	with exdev_pool() as pool:
		job = create_job(pool.root)
		expected, changed = read_only_shape(job, pool)
		folder = os.path.dirname(changed)
		options = dict(OPTIONS)
		previous = committed_versions(job)[-1]
		staging = os.path.abspath(rv.staging_path(job.job_vault))
		before = read_view(job.job_vault, os.path.basename(previous))
		if at == 'move':
			# the folder moved is one with a part on each disk, as the look needs (pfrd places each file and each folder's own mkdir: one of d0
			# to d2 may sit on one disk alone, about 1 in 256 each, 9 draws)
			on_both = [name for name in ('d0', 'd1', 'd2') if len(parts_on_disks(pool, job, os.path.join(previous, name))) == 2]
			assert on_both, 'no folder of V0 has a part on each disk (pfrd placed them so): run again'
			folder = on_both[0]
			os.rename(os.path.join(job.monitor, folder), os.path.join(job.monitor, 'e'))
			events = [(True, 'move', 'e', folder)]
		else:
			put_text(job.monitor, changed, past_inline('changed'))
			events = [(False, 'modify', changed, None)]
		expected[max(expected) + 1] = snapshot_tree(job.monitor)
		def reached(source, target):
			if at == 'record':
				# the holder onto the version before's folder, from staging, or from round 0.56.2 from its folder of its own there (<staging>/<6
				# hex>/<folder>, spec section 10: exchange_in()'s rename inside staging comes first, onto that name, and is no rename onto the target)
				return target == os.path.join(previous, folder) and staging in (os.path.dirname(source), os.path.dirname(os.path.dirname(source)))
			return (os.path.basename(source), os.path.basename(target)) == (folder, 'e') and os.path.dirname(source) == os.path.dirname(target) != previous
		# [(the folder renamed, the disks holding part of it then)], the disk set RO, and for 'record' [the disks holding the skeleton's forward link
		# of the folder], read just before the record's first rename moves it from the version before into staging
		hooked, set_ro, links = [], [], []
		real_rename = os.rename
		def rename(source, target, *args, **kwargs):
			source_path, target_path = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
			if at == 'record' and not links and source_path == os.path.join(previous, folder) and os.path.dirname(target_path) == staging:
				links.append([branch for branch in pool.branches if os.path.islink(on_branch(job, branch, os.path.basename(previous), folder))])
			# for 'record', the first such rename is exchange_in()'s of the holder onto the version before's folder (the undo renames the link from
			# staging onto the same target after it); for 'move', reached() matches the move's own rename
			if not hooked and reached(source_path, target_path):
				holding = parts_on_disks(pool, job, source_path)
				hooked.append((source_path, holding))
				if len(holding) == 2:
					if at == 'record':
						# the link's disk, or the other one; [] where the link was read on no disk or on both, which the assert below names
						disk = [] if not links or len(links[0]) != 1 else [links[0][0] if ro == 'the_links_disk' else next(other for other in holding if other != links[0][0])]
					else:
						disk = [holding[1]]
					for branch in disk:
						set_ro.append(branch)
						set_branch_mode(pool, branch, 'RO')
			return real_rename(source, target, *args, **kwargs)
		failure = None
		try:
			with monkeypatch.context() as hook:
				hook.setattr(os, 'rename', rename)
				try:
					backup_events(job, events, **options)
				except rv.JobFailure as e:
					failure = e
		finally:
			if set_ro:
				set_branch_mode(pool, set_ro[0], 'RW')
		assert hooked, 'the rename was never reached'
		assert len(hooked[0][1]) == 2, f'{hooked[0][0]} had a part on {hooked[0][1]} alone (pfrd placed it so): run again'
		if at == 'record':
			assert links and len(links[0]) == 1, f'the forward link of {folder} in {previous}, read on each disk before its move to staging: {links}'
		assert failure is not None, 'the attempt committed'
		# the look's text, so the test pins the look and not the commit's guard (PoolNotReady, whose text is a read-only disk's); for 'record', where
		# the link sat on the disk set RO ('the_links_disk') its rename back fails, and record()'s wrapper of that error is the failure; where it sat
		# on the other disk the look's
		reasons = ('recording ',) if ro == 'the_links_disk' else ('a disk of the pool left part of',)
		assert failure.reason.startswith(reasons), failure.reason
		if failure.reason.startswith('recording '):
			# record()'s wrapper names any error of the rename back: this one is the read-only disk's
			assert 'Read-only file system' in failure.reason, failure.reason
		if at == 'record' and failure.reason.startswith('recording '):
			path = os.path.join(job.monitor, changed)
			warning = cut_warning(job, recorded_in(folder, 0))
			history, restored, _ = commands_read(job, capsys, changed)
			assert history == (rv.EXIT_COMMAND_FAILED, f'job {job.job_name}, vault {job.job_vault}\n{path} was never backed up\n', warning)
			assert restored == (rv.EXIT_USAGE, '', f'{warning}{path} was never backed up\n')
			name = os.path.basename(previous)
			lost = [line for line in view_truth.WRONG if line.startswith(f'{name}:')]
			named = {line.split(': read ', 1)[0] for line in lost}
			assert not view_truth.ENABLED or named == {f'{name}:{rel!r}' for rel in before if rel == folder or rel.startswith(folder + '/')}, lost
			view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]
		else:
			rel = changed if at == 'record' else os.path.join(folder, sorted(os.listdir(os.path.join(job.monitor, 'e')))[0])
			history, restored, _ = commands_read(job, capsys, rel, 0)
			assert (history[0], history[2], restored[0], restored[2]) == (0, '', 0, '')
		if at == 'record':
			# the next attempt's scan, apart from its batch: it puts V0's link back, which the ground truth around a batch would read as a change
			rv.get_vault_info(job.job_vault)
		_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **options)
		manifest.close()
		assert committed is True and len(committed_versions(job)) == 2
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		if at == 'record':
			history, restored, _ = commands_read(job, capsys, changed, 1)
			assert (history[0], history[2], restored[0], restored[2]) == (0, '', 0, '')
		elif at == 'move':
			# a pin: nothing was cut, and the commit made the move: V0 still holds the file at its old path, and no warning stands
			history, restored, _ = commands_read(job, capsys, rel, 0)
			assert (history[0], history[2], restored[0], restored[2]) == (0, '', 0, '')


@pytest.mark.privileged
@needs_mergerfs
def test_a_disk_set_ro_before_the_prunes_rename_leaves_a_cut_prune_that_the_next_scan_ends(monkeypatch, capsys):
	# The limits are kept after the backup's commit, so the version is made, and the prune that fails is one WARNING. V0 and V1 are kept (Keep N Versions 2), a file is changed, and just before the
	# prune renames V0's folder into staging a disk holding part of it is set RO in the pool's list, as in the test above. V0's folder holds the parts of the skeleton's mkdir and its links and of the
	# holder of the folder its record made real: where pfrd put them on one disk alone, about 1 in 4096 or fewer, the test says so and fails; run it again.
	# Then: history and a restore of the changed file from V1 warn of the cut prune of V0 and exit 1, the restore giving V1's bytes; the ground truth's lines are V0's entries the rename moved and that V0's list is
	# no longer named for what V0 holds; staging holds a name of the prune's form holding V0's folder name; the next attempt's scan, apart from its batch, ends the prune whatever the limits say.
	# 0.56.1 gave no warning (history and the restore exit 0, V0 short until a prune).
	from tests.test_history import cut_prune, cut_warning
	with exdev_pool() as pool:
		job = create_job(pool.root)
		_, changed = read_only_shape(job, pool)
		put_text(job.monitor, changed, past_inline('first change'))
		backup_events(job, [(False, 'modify', changed, None)])
		expected = {1: snapshot_tree(job.monitor)}
		oldest, previous = committed_versions(job)
		staging = os.path.abspath(rv.staging_path(job.job_vault))
		before_oldest = read_view(job.job_vault, os.path.basename(oldest))
		put_text(job.monitor, changed, past_inline('changed'))
		expected[2] = snapshot_tree(job.monitor)
		# [(V0's folder, the disks holding part of it then)], and the disk set RO
		hooked, set_ro = [], []
		real_rename = os.rename
		def rename(source, target, *args, **kwargs):
			source_path, target_path = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
			if not hooked and source_path == oldest and os.path.dirname(target_path) == staging:
				holding = parts_on_disks(pool, job, source_path)
				hooked.append((source_path, holding))
				if len(holding) == 2:
					set_ro.append(holding[1])
					set_branch_mode(pool, holding[1], 'RO')
			return real_rename(source, target, *args, **kwargs)
		options = {**OPTIONS, 'keep_n_versions': 2}
		capsys.readouterr()
		try:
			with monkeypatch.context() as hook:
				hook.setattr(os, 'rename', rename)
				# no JobFailure: the backup is made
				backup_events(job, [(False, 'modify', changed, None)], **options)
		finally:
			if set_ro:
				set_branch_mode(pool, set_ro[0], 'RW')
		said = ''.join(capsys.readouterr())
		assert hooked, 'the rename was never reached'
		assert len(hooked[0][1]) == 2, f'{hooked[0][0]} had a part on {hooked[0][1]} alone (pfrd placed it so): run again'
		failed = [line for line in said.split('\n') if 'keeping the limits after it failed' in line]
		assert len(failed) == 1 and 'a disk of the pool left part of' in failed[0] and '[WARNING]' in failed[0], failed
		newest = committed_versions(job)[-1]
		assert newest not in (oldest, previous)
		name = os.path.basename(oldest)
		lost = [line for line in view_truth.WRONG if line.startswith(f'{name}:')]
		listed = [line for line in lost if line.startswith(f'{name}: its list should be ')]
		named = {line.split(': read ', 1)[0] for line in lost if line not in listed}
		assert not view_truth.ENABLED or (named and len(listed) == 1 and named <= {f'{name}:{rel!r}' for rel in before_oldest}), lost
		view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]
		warning = cut_warning(job, cut_prune(0))
		history, restored, out = commands_read(job, capsys, changed, 1)
		assert (history[0], history[2], restored[0], restored[2]) == (rv.EXIT_COMMAND_FAILED, warning, rv.EXIT_COMMAND_FAILED, warning)
		with open(os.path.join(out, os.path.basename(changed))) as f:
			assert f.read() == past_inline('first change')
		staged_v0 = lambda: [entry for entry in os.listdir(staging) if re.fullmatch(f'[0-9a-f]{{32}}-{re.escape(name)}', entry)]
		assert staged_v0(), os.listdir(staging)
		rv.get_vault_info(job.job_vault)
		assert committed_versions(job) == [previous, newest] and staged_v0() == []
		_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **options)
		manifest.close()
		assert committed is True and len(committed_versions(job)) == 2
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_one_disk_rename_policy_set_after_the_wait_fails_the_hand_over(capsys):
	# FAILS: 0.56 has no look after its renames through the pool, so under func.rename=epmfs such a rename of V0's folder moves one disk's part
	# and answers done, and the attempt goes on past the part kept at V0. Run on 0.56 in the test VM, 2026-12-17, it fails otherwise than at
	# DID NOT RAISE: hand_over() runs before do_reverb_backup() on 0.56 too, so its tree rename is the first such rename, split and unlooked
	# at (by the code, not seen), and the record step's exchange_in() (reached through ensure_real() and unfold()) then met the part kept at V0:
	# its rename raised IsADirectoryError ([Errno 21]), which unfold() re-raised as JobFailure ("recording d0 in <V0> failed: [Errno 21] Is a
	# directory"); the ground truth's wrapper (checking_do_backup) met that as an EIO read of V0, the OSError the test sees. VM (10) of round
	# 0.56.1's spec, section 9: a pool over two f2fs
	# disks, create policy pfrd, V0's folder with entries on both (read_only_shape()); func.rename=epmfs set at runtime right before the batch,
	# where a hook right after the job vault's wait would set it (do_backup() runs no wait). On the branch the tree's rename moves the part of
	# the disk with the most free space and leaves the other's at V0: the look fails the attempt with its text, nothing committed, the kept
	# part listed at V0 through the pool, and V0 reading
	# short until the next scan (the ground truth's lines, taken out once looked at). The next attempt waits while epmfs stays: a poll of its
	# job vault's wait gives the action policies' reason, category.action listing epmfs (on 0.56, which reads no category.action, it gives
	# none). With epall again the wait ends, the next attempt's scan finishes the rename on the disks themselves (finish_tree_rename(),
	# finish_skeleton_rename()), and its roll-forward commits, with no wrong line.
	# Round 0.56.2 (spec section 15 item 2), while V0 reads short, before the next scan: history and a restore of a file of each part, as an
	# operator meets them, each with rule (1)'s warning (a hand-over cut past its tree's rename: the skeleton in staging, V1 standing with no
	# list), history exiting 1. Which disk's part the rename moved is the free space's choice, read at run time: a file of the part moved (V0
	# no longer shows it, nor does any listed version) is never backed up for the restore, exit 2 after the same warning, as
	# tests/test_restore.py's test of a cut hand-over has it; one of the part kept (V0 still shows it) is restored from V0, exit 1. The changed
	# file is on the first disk (read_only_shape()), so in one set or the other. A pin on 0.56.1, by reading: its run there in the test VM,
	# 2026-12-20, fails earlier, at the wait's reason (the job_vault_wait_reason() assertion below), whose text round 0.56.2's Task 10 changed,
	# so this part is not reached on 0.56.1; on the branch (c94a676's code and tests, reverted after by 345fe8f) 20 runs of 20, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 4b)
	from tests.test_history import cut_warning, handed_over
	with exdev_pool() as pool:
		job = create_job(pool.root)
		expected, changed = read_only_shape(job, pool)
		put_text(job.monitor, changed, past_inline('changed'))
		expected[1] = snapshot_tree(job.monitor)
		v0 = committed_versions(job)[-1]
		name = os.path.basename(v0)
		before = read_view(job.job_vault, name)
		set_pool_option(pool.vault, 'func.rename', 'epmfs')
		try:
			with pytest.raises(rv.JobFailure) as failure:
				backup_events(job, [(False, 'modify', changed, None)])
			listed = os.getxattr(os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.category.action').decode()
			assert 'epmfs' in listed.split(','), listed
			assert job_vault_wait_reason(job) == actions_reason(os.path.realpath(pool.vault), listed)
		finally:
			set_pool_option(pool.vault, 'func.rename', 'epall')
		assert job_vault_wait_reason(job) is None
		[v1] = [os.path.join(job.job_vault, folder) for folder in os.listdir(job.job_vault) if version_number(folder) == 1]
		assert failure.value.reason == (f'a disk of the pool left part of {v0} behind when it was renamed to {v1} (a disk that turned read-only '
			f"meanwhile, or a rename policy that picks one disk): the next attempt's scan finishes the rename{rv.KEEP_CUT_FOLDER}")
		# one disk's part renamed, the other's kept at V0, which the pool lists; nothing committed
		kept = [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, name))]
		assert len(kept) == 1 and os.listdir(v0) and committed_versions(job) == [v0], kept
		# the ground truth's lines: V0's entries the pool no longer shows there, each on the disk that renamed its part, and maybe a folder on
		# both disks that the pool now shows from the kept disk, with that disk's attributes (the version's root record among them). Every
		# other entry V0 still shows, a file or a link of the kept disk, reads as before, so a line for one is a kept entry that reads wrong
		# in the cut window (the final review, Haiku s-37 #1: the bound was every entry V0 had, which no line can leave): the test fails
		# on it, and only the lines vouched for are taken out. Judged by reading, as the VM runs it
		after = read_view(job.job_vault, name)
		gone = sorted(rel for rel in before if rel not in after)
		moved = [branch for branch in pool.branches if branch not in kept]
		assert gone and all(there_on_disk(on_branch(job, moved[0], os.path.basename(v1), rel)) for rel in gone), gone
		folders = sorted(rel for rel in before if rel in after and after[rel].kind in ('d', 'root'))
		vouched = {f'{name}:{rel!r}' for rel in gone + folders}
		lost = [line for line in view_truth.WRONG if line.startswith(f'{name}:')]
		named = {line.split(': read ', 1)[0] for line in lost}
		assert not view_truth.ENABLED or {f'{name}:{rel!r}' for rel in gone} <= named <= vouched, (lost, gone, folders)
		view_truth.WRONG[:] = [line for line in view_truth.WRONG if line.split(': read ', 1)[0] not in vouched]
		# the commands while V0 reads short: a file of the part moved, and one of the part kept, each where its set has one
		warning = cut_warning(job, handed_over(0))
		moved_files = [rel for rel in gone if before[rel].kind == 'f']
		kept_files = sorted(rel for rel in before if rel in after and before[rel].kind == 'f')
		# both disks hold V0 files (read_only_shape()) and every file on the moved disk leaves V0's view, so each set has one
		assert moved_files and kept_files, (gone, sorted(after))
		if moved_files:
			path = os.path.join(job.monitor, moved_files[0])
			history, restored, out = commands_read(job, capsys, moved_files[0])
			assert history == (rv.EXIT_COMMAND_FAILED, f'job {job.job_name}, vault {job.job_vault}\n{path} was never backed up\n', warning), history
			assert restored == (rv.EXIT_USAGE, '', f'{warning}{path} was never backed up\n'), restored
			assert os.listdir(out) == []
		if kept_files:
			history, restored, out = commands_read(job, capsys, kept_files[0], 0)
			assert (history[0], history[2], restored[0], restored[2]) == (rv.EXIT_COMMAND_FAILED, warning, rv.EXIT_COMMAND_FAILED, warning), (history, restored)
			assert sha256_of(os.path.join(out, os.path.basename(kept_files[0]))) == before[kept_files[0]].data
		# the next attempt: its scan, which leaves V0 the skeleton's links, then its first batch, the roll-forward
		rv.get_vault_info(job.job_vault)
		assert sorted(os.listdir(v0)) == sorted(os.listdir(v1)) and all(os.path.islink(os.path.join(v0, entry)) for entry in os.listdir(v0))
		_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **OPTIONS)
		manifest.close()
		assert committed is True and committed_versions(job) == [v0, v1]
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('first', ['ext4', 'ntfs'], ids=['ext4_first', 'ntfs_first'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_a_rename_onto_a_name_one_disk_refuses_is_a_failed_attempt(tmp_path, monkeypatch, driver, first):
	# FAILS: on 0.56.1 (e4b2801) at the reason: there the staged folder's first rename is the one onto V0's d\xff, made after V0's link of
	# d\xff left for staging, so the look after it gives its own line (a disk of the pool left part of <holder> behind when it was renamed onto
	# <V0>/d\xff ...: the version before is put back as it was) and V0's link was moved out and back (run in the test VM, 2026-12-20, all
	# four cases failing at the reason; the link's move out and back read from the line, not asserted, as the test stops at the reason first; on
	# 0.55.9, 68ffb80, which looked at nothing after that rename, VM P1 ran: the record returned, V0's d\xff holding a alone, short of b,
	# silently). Round 0.56.2 (spec section 10, prototype R: VM P1's pin rewritten for it): a pool of an ext4 disk and an NTFS one (ntfs3 or
	# ntfs-3g), category.create=ff, the NTFS disk first or last in its list. V0 holds the folder d\xff (bytes not UTF-8, which NTFS cannot
	# store) with a and b and top.txt, written while the pool lists the ext4 disk alone (as VM N2 did; with the NTFS disk listed the name is left
	# out), V1 a change of top.txt, so V0's d\xff is a forward link. Then the NTFS disk joins the list, and a writer of V1 records d\xff in V0
	# (record(), its folder built in staging by hard links, which land on the ext4 disk). A hook makes VM P1's layout just before the staged
	# folder's first rename, R's onto d\xff inside staging (<staging>/<6 hex>/d\xff), on the disks directly: the staged folder on both disks, a
	# on the ext4 disk, b on the NTFS disk (the daemon's own creates do not put an entry there: under ff with the NTFS disk first the hand-over
	# or the record of a folder above fails on the name first, round 0.56's spec §4, docs/superpowers/specs/2026-12-09-r0560-design.md; with it
	# last every create lands on the ext4 disk). The rename through the pool answers done, the ext4
	# disk's part moved and b left under the staged name on the NTFS disk (V-B2's shape (ii)); the look finds it: JobFailure with R's line naming
	# d\xff, V0's link never renamed, b still in the staged folder on the NTFS disk. The next scan removes what staging holds, and check_vault()
	# and wrong_lists() give no line
	from tests.test_privileged import E1_FILESYSTEMS, E1_PROBE_FILESYSTEMS, loop_filesystem, q60_lacking
	lacking = q60_lacking('ext4', driver)
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	held = os.fsdecode(b'd\xff')
	root = str(tmp_path)
	with loop_filesystem(root, 'e', *E1_FILESYSTEMS['ext4']) as ext4, loop_filesystem(root, 'n', *E1_PROBE_FILESYSTEMS[driver]) as ntfs:
		ext4, ntfs = os.path.realpath(ext4), os.path.realpath(ntfs)
		job = create_job(root)
		subprocess.run(['mergerfs', ext4, job.vault, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff')], check=True)
		try:
			seed_monitor(job, {f'{held}/a': 'A', f'{held}/b': 'B', 'top.txt': 't0'})
			run_backup(job)
			expected = {0: snapshot_tree(job.monitor)}
			put_text(job.monitor, 'top.txt', 't1')
			backup_events(job, [(False, 'modify', 'top.txt', None)])
			expected[1] = snapshot_tree(job.monitor)
			v0, v1 = committed_versions(job)
			kept = os.path.join(v0, held)
			assert os.readlink(kept) == rv.forward_text(held, os.path.basename(v1))
			os.setxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode(('+<' if first == 'ntfs' else '+>') + ntfs))
			assert [os.path.realpath(disk) for disk in rv.read_pool_branches(os.path.realpath(job.vault))] == ([ntfs, ext4] if first == 'ntfs' else [ext4, ntfs])
			staging = rv.staging_path(job.job_vault)
			staged_rel = os.path.relpath(staging, job.job_vault)
			laid, renamed = [], []
			real_rename = os.rename
			def rename(source, target, *args, **kwargs):
				source_path, target_path = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
				renamed.append((source_path, target_path))
				# the staged folder's first rename onto the held name: R's inside staging (on 0.56.1 the one onto V0's d\xff)
				if (not laid and os.path.dirname(source_path) == os.path.abspath(staging) and os.path.basename(target_path) == held
						and os.path.isdir(source_path) and not os.path.islink(source_path)):
					# VM P1's layout: b moved from the staged folder on the ext4 disk to the same folder on the NTFS disk
					name = os.path.basename(source_path)
					on_ext4, on_ntfs = (os.path.join(disk, job.job_name, staged_rel, name) for disk in (ext4, ntfs))
					os.makedirs(on_ntfs, exist_ok=True)
					shutil.copy2(os.path.join(on_ext4, 'b'), os.path.join(on_ntfs, 'b'))
					os.remove(os.path.join(on_ext4, 'b'))
					laid.append((source_path, on_ntfs))
				return real_rename(source, target, *args, **kwargs)
			writer = rv.TreeWriter(v1, previous=v0, job_vault=job.job_vault, pooled=True)
			with monkeypatch.context() as hook:
				hook.setattr(os, 'rename', rename)
				with pytest.raises(rv.JobFailure) as failure:
					writer.record(held, True)
			assert laid, "the staged folder's rename onto the held name was never reached"
			holder, on_ntfs = laid[0]
			# rv.HELD_NAME_LIMITATION is the held-name entry's title, which 0.56.1 has too
			assert failure.value.reason == (f'a disk of the pool refused the name of {held} when its folder was renamed onto it in staging (or is '
				f'read-only): the version before is as it was; where the disk refused a name a version holds from before, docs/limitations.md, "{rv.HELD_NAME_LIMITATION}", '
				'gives the way out')
			# V0's link never renamed: not into staging and back
			assert [pair for pair in renamed if os.path.abspath(kept) in pair] == []
			assert os.readlink(kept) == rv.forward_text(held, os.path.basename(v1))
			assert os.listdir(on_ntfs) == ['b']
			rv.get_vault_info(job.job_vault)
			assert os.listdir(staging) == []
			assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		finally:
			subprocess.run(['fusermount3', '-u', '-z', job.vault], check=True)


# ---- spec §4 (round 0.56, Q66 (d), the user's answer of 2026-12-09): a name a version holds that a disk of the vault's pool refuses (bytes that
# are not UTF-8, on an NTFS disk) stops each attempt that writes it anew with one plain line naming the entry and its way out, and the way out
# frees the job (VM N2, VM P2). The VM gate's (Task 24 step 8), not run in the container: mergerfs 2.42.0, an ext4 disk and an NTFS one
# (ntfs3, or ntfs-3g on a loop device, so its mount is typed fuseblk). Each attempt runs through backuper() (tests/test_long_paths.py's
# an_attempt()), whose first batch compares the whole tree

# each driver's words for the refusal of such a name (the test VM, 2026-12-08 and 2026-12-09: ntfs3 EINVAL, ntfs-3g EILSEQ)
HELD_STRERROR = {'ntfs3': os.strerror(errno.EINVAL), 'ntfs-3g': os.strerror(errno.EILSEQ)}


@contextlib.contextmanager
def ext4_and_ntfs_pool(tmp_path, driver, policy='ff'):
	"""
	A job whose vault is a mergerfs pool listing an ext4 disk alone, under the create policy policy, with an NTFS disk of driver made and
	mounted beside it, not listed (ntfs_listed() lists it): SimpleNamespace(job, ext4, ntfs, control), the disks' real mount points, which are
	of the same length (so a disk joining puts no path past the limit). The monitored folder is on the VM's own disk, which takes any bytes.
	Skips where the VM lacks a tool.
	"""
	from tests.test_privileged import E1_FILESYSTEMS, E1_PROBE_FILESYSTEMS, loop_filesystem, q60_lacking
	lacking = q60_lacking('ext4', driver)
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	root = str(tmp_path)
	with loop_filesystem(root, 'e', *E1_FILESYSTEMS['ext4']) as ext4, loop_filesystem(root, 'n', *E1_PROBE_FILESYSTEMS[driver]) as ntfs:
		job = create_job(root)
		subprocess.run(['mergerfs', ext4, job.vault, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', f'category.create={policy}')], check=True)
		try:
			yield SimpleNamespace(job=job, ext4=os.path.realpath(ext4), ntfs=os.path.realpath(ntfs), control=os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE))
		finally:
			subprocess.run(['fusermount3', '-u', '-z', job.vault], check=True)


def ntfs_listed(pool, first):
	"""The pool's NTFS disk listed first (first) or last, through the control file: taken out where listed, then put back at that end; the list read back."""
	def listed():
		return [os.path.realpath(disk) for disk in rv.read_pool_branches(os.path.realpath(pool.job.vault))]
	if pool.ntfs in listed():
		os.setxattr(pool.control, 'user.mergerfs.branches', os.fsencode('-' + pool.ntfs))
	os.setxattr(pool.control, 'user.mergerfs.branches', os.fsencode(('+<' if first else '+>') + pool.ntfs))
	assert listed() == ([pool.ntfs, pool.ext4] if first else [pool.ext4, pool.ntfs]), listed()


def held_layout(job, kind, where):
	"""V0 of job holding a held name of kind (a file caf\\xe9, or a folder d\\xff holding x) at the top or below p, beside a.txt and p/s: the held name's rel, and {0: V0's view}."""
	from tests.test_long_paths import HELD_FILE, HELD_FOLDER
	rel = (HELD_FILE if kind == 'file' else HELD_FOLDER) if where == 'top' else f'p/{HELD_FILE if kind == "file" else HELD_FOLDER}'
	seed_monitor(job, {'a.txt': 'a', 'p/s': 's', **({rel: 'h'} if kind == 'file' else {f'{rel}/x': 'x'})})
	run_backup(job)
	return rel, {0: snapshot_tree(job.monitor)}


def no_wrong_line(job, expected, stopped=False):
	"""
	The vault scanned (staging's leftovers of failed attempts gone), and every version read as expected, every change list right. stopped: the
	attempts before it were stopped by the plain line, and a stop that came after the hand-over's tree rename left the cut batch's tree, a version
	folder with no list one number past the newest, which the scan keeps for the next attempt's roll-forward (read_job_vault_r()): judged as that,
	no version and no list of its own, current_version naming the newest listed (check_vault()'s unfinished_tree), not as a version missing its
	list. The older version's list is still the one its own commit named, as the tree commits only at the roll-forward's end, so with a tree there
	the lists are not counted (wrong_lists() counts the tree's files as the newest version's, and the skeleton's links as the older one's)
	"""
	rv.get_vault_info(job.job_vault)
	tree = stopped and unfinished_tree_of(os.listdir(job.job_vault)) is not None
	assert check_vault(job.job_vault, expected, set(), unfinished_tree=stopped) == [] and (tree or view_truth.wrong_lists(job.job_vault) == [])


@pytest.mark.privileged
@needs_a_mergerfs_pool
@pytest.mark.parametrize('where', ['top', 'below'])
@pytest.mark.parametrize('kind', ['file', 'folder'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_n2s_held_names_stop_with_the_plain_line(tmp_path, capsys, driver, kind, where):
	# FAILS: on 0.55.9 (68ffb80), N2's raw errors (the test VM, 2026-12-09, run with the pool's calls and the daemon): at the top the hand-over's
	# forward link of the held name, a traceback ending OSError: [Errno 22] Invalid argument (ntfs3) or [Errno 84] Invalid or incomplete multibyte
	# or wide character (ntfs-3g); below p, recording p/s in <V0> failed: [Errno 22] ..., naming the sibling. This test ran on the branch in the
	# test VM, 2026-12-17 (c122ac6, in Task 19's eight-module session, run 4): 8 of 8 passed; it did not run on 0.55.9 or 0.56 there (the failure above
	# is N2's own run), and its run on the final code is the VM gate's (Task 21).
	# A pool of an ext4 disk alone under ff: V0 holds the held name (a file caf\xe9, or a folder d\xff holding x) at the top or below p, beside
	# a.txt and p/s. Then the NTFS disk joins the list first (VM N2's shape): a.txt's change (top) or p/s's (below) fails the attempt with the
	# plain line naming the held entry (caf\xe9 or p/caf\xe9, d\xff or p/d\xff), in the driver's words, with no traceback and no version; the
	# next attempt the same (the stop). Every version reads as it did (check_vault()), every change list right where the stop leaves no tree
	# (no_wrong_line(): with a cut tree left, no list is checked). What a stop leaves differs by
	# where the name is (round 0.56's VM gate, its Task 24, step 8, 8 of 8): at the top the hand-over's forward link of it fails before the tree's
	# rename, so nothing is left; below p the stop comes at unfold(p), after the hand-over, so V1 stands as the cut batch's tree, with no list
	# and current_version still at V0, and the second attempt's scan finds it and makes it ready for its roll-forward, which stops at the same
	# entry. The state is judged as that tree (no_wrong_line(stopped=True)), not as a version with no list
	from tests.test_long_paths import stopped_with
	with ext4_and_ntfs_pool(tmp_path, driver) as pool:
		rel, expected = held_layout(pool.job, kind, where)
		ntfs_listed(pool, first=True)
		put_text(pool.job.monitor, 'a.txt' if where == 'top' else 'p/s', 'changed')
		for _ in range(2):
			stopped_with(pool.job, capsys, rel, HELD_STRERROR[driver])
		assert (unfinished_tree_of(os.listdir(pool.job.job_vault)) is not None) == (where == 'below')
		no_wrong_line(pool.job, expected, stopped=True)


@pytest.mark.privileged
@needs_a_mergerfs_pool
@pytest.mark.parametrize('way', ['delete', 'rename'])
@pytest.mark.parametrize('where', ['top', 'below'])
@pytest.mark.parametrize('kind', ['file', 'folder'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_the_held_names_way_out(tmp_path, capsys, driver, kind, where, way):
	# pin: the way out docs/limitations.md's part on held names (rv.HELD_NAME_LIMITATION) names, which commits on 0.55.9 too (VM N2 ran the
	# delete at the top, below and both; VM P2 the rename of a held folder to a name the vault takes, with ext4 first; the order back is
	# reasoned before this test's first run). Run in the test VM, 2026-12-17 (c122ac6): the 16 cases passed on the branch and the 8 below p on 0.56
	# too (pins); the other 8 did not run on 0.56, and the run on the final code is the VM gate's (Task 21). As above, the stop met once with the NTFS disk first (here only that the attempt
	# fails and makes no version: its plain line is the test above's, which 0.55.9 fails); then the ext4 disk first
	# for one backup that records the held name's delete, or its rename to plain (a name the vault takes): it commits, the newest version
	# without the held name (with plain for the rename); then the NTFS disk first again: a.txt's change commits, then p/s's. check_vault() and
	# wrong_lists() give no line
	from tests.test_long_paths import an_attempt, remove, version_names
	with ext4_and_ntfs_pool(tmp_path, driver) as pool:
		job = pool.job
		rel, expected = held_layout(job, kind, where)
		ntfs_listed(pool, first=True)
		put_text(job.monitor, 'a.txt' if where == 'top' else 'p/s', 'changed')
		before = committed_versions(job)
		reason, _, _ = an_attempt(job, capsys)
		assert reason is not None and committed_versions(job) == before, 'the attempt with the NTFS disk first did not stop'
		ntfs_listed(pool, first=False)
		held = os.path.join(job.monitor, rel)
		if way == 'delete':
			remove(held)
		else:
			os.rename(held, os.path.join(os.path.dirname(held), 'plain'))
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, reason
		expected[1] = snapshot_tree(job.monitor)
		assert rel not in version_names(job, 1) and (way == 'delete' or os.path.join(os.path.dirname(rel), 'plain') in version_names(job, 1))
		ntfs_listed(pool, first=True)
		for changed in ('a.txt', 'p/s'):
			put_text(job.monitor, changed, f'{changed} again')
			reason, out, _ = an_attempt(job, capsys)
			assert reason is None, reason
			expected[max(expected) + 1] = snapshot_tree(job.monitor)
		no_wrong_line(job, expected)


@pytest.mark.privileged
@needs_a_mergerfs_pool
@pytest.mark.parametrize('kind', ['file', 'folder'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_after_the_held_names_way_out_a_whole_job_restore_of_v0_gives_the_roots_record(tmp_path, capsys, driver, kind):
	# FAILS: (the figures are V-R2's, measured on 0.56 in the VM on these steps, with the ext4 disk first for the way out and the restore, for a
	# held file; this test's own run on 0.56 in the test VM, 2026-12-17, measured the modes for a held file and a held folder alike): 0.56
	# gives the top folder root:root 0755 (ntfs3) or 0777 (ntfs-3g) and the version folder's own times, exit 0, no line; the test fails on
	# 0.56 at the mode, owner and times asserts. After
	# the way out V0's part on the ext4 disk holds no record, the pool shows that part, and 0.56 reads the record only where the version
	# folder's listing names it. Where the record is on each part is printed (an N1 line), before the premise's assert. Run on 0.56 and on the
	# branch in the test VM, 2026-12-17 (c122ac6); its run on the final code is the VM gate's (Task 21; round 0.56.1, spec §4). The monitored
	# root at 0750 and 65534:65534 before V0,
	# which holds a held name below p (held_layout()); the stop with the NTFS disk first, then the way out (the held name's delete) with the ext4
	# disk first, which commits, leaving V0's part on the ext4 disk with no record (ENODATA, asserted: the premise); then, the ext4 disk still
	# first, a whole-job restore of V0 gives the top folder that mode and owner and the record's mtime (the monitored root's as V0 read it),
	# exit 0, with no warning
	from tests.test_long_paths import an_attempt, remove
	with ext4_and_ntfs_pool(tmp_path, driver) as pool:
		job = pool.job
		os.chown(job.monitor, 65534, 65534)
		os.chmod(job.monitor, 0o750)
		rel, expected = held_layout(job, kind, 'below')
		ntfs_listed(pool, first=True)
		put_text(job.monitor, 'p/s', 'changed')
		reason, _, _ = an_attempt(job, capsys)
		assert reason is not None, 'the attempt with the NTFS disk first did not stop'
		ntfs_listed(pool, first=False)
		remove(os.path.join(job.monitor, rel))
		reason, _, _ = an_attempt(job, capsys)
		assert reason is None, reason
		# the premise, V-R2's state: V0's part on the ext4 disk, which the pool shows, holds no record. Where the record is on each part, the
		# ext4 disk's and the NTFS disk's, is printed first (an N1 line: the record's size in bytes, or the errno name where the read fails),
		# so a premise that fails still tells where it is, and the restore's result below can be read against it
		from tests.test_privileged import n1
		v0 = committed_versions(job)[0]
		inside = os.path.relpath(os.path.realpath(v0), os.path.realpath(job.vault))
		record_on = {}
		for disk, mount in (('ext4', pool.ext4), ('ntfs', pool.ntfs)):
			try:
				record_on[disk] = len(os.getxattr(os.path.join(mount, inside), rv.ROOT_META_XATTR))
			except OSError as e:
				record_on[disk] = errno.errorcode.get(e.errno, e.errno)
		n1(driver, f'way out of a held {kind}', "V0's record by part (bytes, or the errno):", record_on)
		assert record_on['ext4'] == 'ENODATA', record_on
		write_rule(job)
		out = os.path.join(str(tmp_path), 'out')
		os.mkdir(out)
		code = rv.run_command(['restore', job.monitor + '/', out, '--version', '0', '--rule', job.rule_path, '--state_dir', os.path.join(job.root, 'state')])
		err = capsys.readouterr().err
		st = os.lstat(os.path.join(out, os.path.basename(job.monitor)))
		root = expected[0]['']
		assert (root.mode, root.uid, root.gid) == (0o750, 65534, 65534)
		assert (code, st.st_mode & 0o7777, st.st_uid, st.st_gid, st.st_mtime_ns) == (0, 0o750, 65534, 65534, root.mtime_ns), err
		assert 'cannot be read' not in err, err


@pytest.mark.privileged
@needs_a_mergerfs_pool
@pytest.mark.parametrize('kind', ['file', 'folder'])
@pytest.mark.parametrize('driver', ['ntfs3', 'ntfs-3g'])
def test_the_held_names_way_out_from_pfrd(tmp_path, capsys, driver, kind):
	# pin: the way out under pfrd (the default since mergerfs 2.41.0), where the order of the list decides nothing, reasoned before this test's first
	# run; it commits on 0.55.9 too (not run). Run on the branch in the test VM, 2026-12-17 (c122ac6, in Task 19's eight-module session, run 4): 4 of 4
	# passed; not run on 0.56, and the run on the final code is the VM gate's (Task 21). A pool of the ext4 disk alone under pfrd: V0 holds the held name at the top beside a.txt; the
	# NTFS disk joins the list first. The way out: category.create=ff with the ext4 disk first for the one backup that records the held name's
	# delete, which commits, the newest version without it; then both back (pfrd, the NTFS disk first): a.txt's change commits. No attempt
	# runs under pfrd before the way out, as whether one stops goes by chance there. check_vault() and wrong_lists() give no line
	from tests.test_long_paths import an_attempt, remove, version_names
	with ext4_and_ntfs_pool(tmp_path, driver, policy='pfrd') as pool:
		job = pool.job
		rel, expected = held_layout(job, kind, 'top')
		ntfs_listed(pool, first=True)
		set_pool_option(job.vault, 'category.create', 'ff')
		ntfs_listed(pool, first=False)
		remove(os.path.join(job.monitor, rel))
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None and rel not in version_names(job, 1), reason
		expected[1] = snapshot_tree(job.monitor)
		set_pool_option(job.vault, 'category.create', 'pfrd')
		ntfs_listed(pool, first=True)
		put_text(job.monitor, 'a.txt', 'a again')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, reason
		expected[2] = snapshot_tree(job.monitor)
		no_wrong_line(job, expected)


# ---- round 0.56.2, spec section 10 [Q121 (a), chief's decision of 2026-12-17]: on a pool TreeWriter.exchange_in() first renames the folder it takes
# into the version before onto its own name inside staging (prototype R, built on VM probe V-B2's answer (i)), so route A (the held name's
# parent real in the version before after a cut, the name since refused by a disk) stops before the version before is touched; route B (a cut
# between the two renames) has no code, a clause of the held-name entry written from VM probe V-B5's run (the test VM, 2026-12-19, on 0.56.1's
# code). V-B5 on a real pool and V-B6 as tests: the VM gate's (Task 19), not run in the container, where tests/test_long_paths.py runs the same
# steps on the stand-in pool. The NTFS disk is ntfs3, mounted again with or without windows_names under the running pool


def ntfs_mounted_again(pool, tmp_path, options):
	'''
	The pool's NTFS disk (ext4_and_ntfs_pool(), ntfs3) mounted again from its image at its mount point (each `mount -o loop` attaches a new
	loop device), with options or none, under the running pool, the cut batch's handles closed first so it unmounts: 20 tries of the unmount, 0.5 s apart, as VM probe V-B5's run made them, then
	one more that must work (mergerfs can hold a branch's file for a moment after an attempt); the option read back from the mount table.
	'''
	import gc
	gc.collect()
	for _ in range(20):
		if subprocess.run(['umount', pool.ntfs]).returncode == 0:
			break
		time.sleep(0.5)
	else:
		subprocess.run(['umount', pool.ntfs], check=True)
	subprocess.run(['mount', '-t', 'ntfs3', '-o', f'loop,{options}' if options else 'loop', os.path.join(str(tmp_path), 'n.img'), pool.ntfs], check=True)
	# the option as the kernel shows it: the filesystem's own options, the line's last field
	with open('/proc/self/mountinfo') as f:
		shown = [line.split()[-1].split(',') for line in f if line.split()[4] == pool.ntfs]
	assert shown and ('windows_names' in options) == ('windows_names' in shown[-1]), shown


@pytest.mark.privileged
@needs_a_mergerfs_pool
@pytest.mark.parametrize('way', ['the_option_off', 'the_ext4_disk_first_then_the_option_off'])
def test_route_b_on_a_real_pool_stops_until_the_ntfs_disk_is_mounted_without_the_option(tmp_path, capsys, monkeypatch, way):
	# pin: route B, which no order of acts can close without RENAME_EXCHANGE (Q121 (a): no code, a clause of the held-name entry), as on 0.56.1,
	# where VM probe V-B5 ran these steps (the test VM, 2026-12-19, mergerfs 2.42.0) and the branch changes nothing of its outcome: R's rename
	# inside staging comes before the link moves, so at the cut the built folder sits at <staging>/<wrapper>/CON, one level deeper than on
	# 0.56.1, and nothing reads that differently (the put-backs and cut_backup_problems() read staging's top, where a folder is no link, and
	# empty_staging() removes the wrapper). On 0.56.1 every assert here held but the last (the test VM, 2026-12-20, the test as it then stood),
	# which reads ntfs3's own attributes ($LXUID, $LXGID, $LXMOD), as the oracle does for that code (it has no XATTR_NAMESPACES, which the
	# oracle's namespaced() reads): a run on 0.56.1 reads that failure as expected. Not run here: the VM gate's. A pool of an ntfs3 disk
	# without windows_names, listed first, and an ext4 disk, category.create=ff (ext4_and_ntfs_pool()): V0 of p/s, p/CON/x and a.txt, all on the NTFS disk;
	# a batch changing p/CON/x cut between exchange_in()'s two renames at p/CON (tests/test_long_paths.py's cut_between_the_two_renames()); the NTFS disk mounted again
	# with windows_names under the running pool. Two attempts each fail with the plain line naming p/CON at the scan's put-back of that link,
	# refused, V0 reads without p/CON, and history of a.txt warns of the cut record and exits 1. [the_option_off] the NTFS disk mounted again
	# without the option: the next attempt commits, V0 whole and V1 holding p/CON/x's change, history exit 0 with no warning.
	# [the_ext4_disk_first_then_the_option_off] the ext4 disk listed first (the NTFS disk keeping the option): the put-back lands on the ext4
	# disk and V0 reads whole again, history exit 0 with no warning, but the attempt fails again with the plain line naming p/CON, at the
	# record of p/CON/x, whose hard link is staged on the NTFS disk, where V1's tree is, and renamed onto V0's p/CON/x, which mergerfs makes
	# p/CON for on that disk first, refused (V-B5: rename(<staging>/<x>, <V0>/p/CON/x) EINVAL); then the NTFS disk mounted again without the
	# option: the next attempt commits. So listing a disk that takes the name first is no way out alone. check_vault() and wrong_lists() give
	# no line
	from tests.test_history import cut_warning, recorded_in
	from tests.test_long_paths import an_attempt, cut_between_the_two_renames, stopped_with, version_names, write
	with ext4_and_ntfs_pool(tmp_path, 'ntfs3') as pool:
		job = pool.job
		ntfs_listed(pool, first=True)
		seed_monitor(job, {'p/s': 's', 'p/CON/x': 'x', 'a.txt': 'a'})
		run_backup(job)
		expected = {0: snapshot_tree(job.monitor)}
		names = version_names(job, 0)
		assert 'p/CON/x' in names and not os.path.lexists(os.path.join(pool.ext4, job.job_name))
		write(os.path.join(job.monitor, 'p', 'CON', 'x'), 'x2')
		previous, _ = cut_between_the_two_renames(job, monkeypatch, 'p/CON', 'p/CON/x')
		kept = os.path.join(previous, 'p', 'CON')
		ntfs_mounted_again(pool, tmp_path, 'windows_names')
		for _ in range(2):
			stopped_with(job, capsys, 'p/CON')
			assert not os.path.lexists(kept) and 'p/CON' not in version_names(job, 0)
		history, _, _ = commands_read(job, capsys, 'a.txt', 0)
		assert (history[0], history[2]) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, recorded_in('p/CON', 0))), history
		if way == 'the_ext4_disk_first_then_the_option_off':
			ntfs_listed(pool, first=False)
			stopped_with(job, capsys, 'p/CON')
			assert version_names(job, 0) == names
			# where it stopped: the unfold of p/CON went through on the ext4 disk (V0's p/CON a real folder there, V-B5's log), so the stop is at
			# a record below it, p/CON/x's: x is still the forward link the unfold made, not a failure of the unfold's own renames
			assert os.path.isdir(kept) and not os.path.islink(kept) and os.path.islink(os.path.join(kept, 'x'))
			history, _, _ = commands_read(job, capsys, 'a.txt', 0)
			assert (history[0], history[2]) == (0, ''), history
		ntfs_mounted_again(pool, tmp_path, '')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, out[-4000:]
		expected[1] = snapshot_tree(job.monitor)
		versions = committed_versions(job)
		assert len(versions) == 2 and version_names(job, 0) == names
		with open(os.path.join(versions[-1], 'p', 'CON', 'x')) as f:
			assert f.read() == 'x2'
		history, _, _ = commands_read(job, capsys, 'a.txt', 0)
		assert (history[0], history[2]) == (0, ''), history
		if way == 'the_ext4_disk_first_then_the_option_off':
			# V0's p and p/CON are on the ext4 disk now, which the oracle judges whole (an exact time), but their times are the NTFS disk's: V0
			# was written there and the daemon never held more of them than the 100 ns it stores. The put-back made p's path on the ext4 disk
			# (mergerfs makes the folder there, with times no record gives, which the next step sets): give_back_folder_times() gives p its
			# row's time, which the first backup read back from the NTFS disk; unfold() hands exchange_in() the time of the tree's p/CON, an
			# lstat of that folder on the NTFS disk, for the new folder. No step has the monitored folder's exact ns to give, so these two are
			# told to the oracle as the NTFS disk stored them (the test VM, 2026-12-20: before this, the test failed here alone in 21 of 21
			# runs, every behaviour assert before it holding, and each held time the test VM's log of those runs shows, of the 20 runs of a loop and of one run
			# alone with the full diff, was the monitor's cut to a multiple of 100 ns; with it, 21 of 21 passed)
			for rel in ('p', 'p/CON'):
				expected[0][rel] = expected[0][rel]._replace(mtime_ns=expected[0][rel].mtime_ns // 100 * 100)
		no_wrong_line(job, expected)


@pytest.mark.privileged
@needs_a_mergerfs_pool
@pytest.mark.parametrize('name', ['CON', 'a.'])
def test_route_a_on_a_real_pool_keeps_the_version_before_whole(tmp_path, capsys, monkeypatch, name):
	# FAILS: on 0.56.1 (e4b2801) at the assertion on V0's link: the record of p's delete moves V0's link of p/<name> to staging, then mergerfs
	# refuses the folder's rename onto p/<name> (its parts on the NTFS disk, which refuses the name) and so the undo: the attempt stops with the
	# plain line, but V0 lists no p/<name> (design check B's probes A1 and A2 on the stand-in pool, and V-B2's answers on a real one; this test
	# is VM probe V-B6, run in the test VM on 2026-12-20: on 0.56.1 both cases fail there at the assertion on V0's link, "the version before
	# lost its link", and on the branch (beb75ee) both passed in 20 of 20 runs).
	# Not run here: the VM gate's (Task 19). A pool of an ntfs3 disk without windows_names, listed first, and an ext4 disk, category.create=ff
	# (ext4_and_ntfs_pool()): V0 of p/s, p/<name>/x and a.txt, on the NTFS disk; a batch changing p/s cut right after unfold('p') (V0's p a
	# real folder of forward links); the NTFS disk mounted again with windows_names; p deleted. On the branch the record of p/<name>/x unfolds
	# p/<name> in staging and exchange_in() renames that folder onto <wrapper>/<name> first, which the NTFS disk, holding all of it, refuses:
	# the attempt stops with the plain line naming p/<name> (or, where a disk took the name and another kept its part, R's line), V0's link of
	# p/<name> unchanged, no link at the top of staging, V0 whole. The NTFS disk mounted again without the option (the way out V-B5 ran: listing
	# the ext4 disk first alone leaves the record of p/<name>/x refused, as there), the next attempt commits, V0 whole and the newest version
	# without p. check_vault() and wrong_lists() give no line
	from tests.test_long_paths import an_attempt, cut_after_unfold, moved_links, plain_line, version_names, write
	with ext4_and_ntfs_pool(tmp_path, 'ntfs3') as pool:
		job = pool.job
		ntfs_listed(pool, first=True)
		seed_monitor(job, {'p/s': 's', f'p/{name}/x': 'x', 'a.txt': 'a'})
		run_backup(job)
		expected = {0: snapshot_tree(job.monitor)}
		names = version_names(job, 0)
		assert f'p/{name}/x' in names
		write(os.path.join(job.monitor, 'p', 's'), 's2')
		previous = cut_after_unfold(job, monkeypatch, 'p', ('modify', 'p/s'))
		kept = os.path.join(previous, 'p', name)
		link = os.readlink(kept)
		ntfs_mounted_again(pool, tmp_path, 'windows_names')
		shutil.rmtree(os.path.join(job.monitor, 'p'))
		before = committed_versions(job)
		reason, out, _ = an_attempt(job, capsys)
		partial = (f'a disk of the pool refused the name of p/{name} when its folder was renamed onto it in staging (or is read-only): the version '
			f'before is as it was; where the disk refused a name a version holds from before, docs/limitations.md, "{rv.HELD_NAME_LIMITATION}", gives the way out')
		assert reason in (plain_line(f'p/{name}'), partial) and committed_versions(job) == before, (reason, out[-4000:])
		assert os.path.islink(kept) and os.readlink(kept) == link, 'the version before lost its link'
		assert moved_links(job) == [] and version_names(job, 0) == names
		ntfs_mounted_again(pool, tmp_path, '')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None, out[-4000:]
		expected[1] = snapshot_tree(job.monitor)
		assert version_names(job, 0) == names and version_names(job, 1) == ['a.txt']
		no_wrong_line(job, expected)


@pytest.mark.privileged
@needs_a_mergerfs_pool
def test_on_a_real_pool_a_held_folder_past_a_fallen_limit_is_deleted(tmp_path, capsys, monkeypatch):
	# pin: as on 0.56.1 (the test VM, 2026-12-20: it passed on 0.56.1 and on the branch, there in 20 of 20 runs; the VM gate's, Task 19;
	# V-B6's second half): R's rename inside staging is the same call as the
	# rename onto the version before, so where the shorter disk holds only the bare staged folder, mergerfs answers it done and removes that
	# part (VM probe V-B2's shape (i), run with this disk of 60-byte names and a 120-byte name) and the delete commits, as tests/test_long_paths.py's
	# test_on_a_pool_a_held_folder_past_a_fallen_limit_is_deleted pins on the stand-in (Q63 (a): its delete is backed up). A pool of an ext4 disk
	# alone, category.create=ff: V0 of q/s, q/<120 bytes>/x and a.txt; a minix v3 disk of 60-byte names joins the list last, so the pool reports 60
	# and every create still lands on the ext4 disk (the change lists' names, of about 70 bytes, among them); the 120-byte folder deleted: a hook
	# makes the bare staged folder on the minix disk directly just before the staged folder's first rename onto the 120-byte name (R's inside
	# staging; on 0.56.1 the one onto V0's), so that rename meets a part the shorter disk cannot rename; the attempt commits, the bare part gone,
	# V0 whole and the newest version without the folder. check_vault() and wrong_lists() give no line
	from tests.test_long_paths import an_attempt, version_names
	from tests.test_privileged import E1_FILESYSTEMS, loop_filesystem, q60_lacking
	lacking = q60_lacking('ext4')
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	minix = ['mkfs.minix', '-3'] if shutil.which('mkfs.minix') else 'minix by hand'
	root = str(tmp_path)
	long = 'g' * 120
	with loop_filesystem(root, 'e', *E1_FILESYSTEMS['ext4']) as ext4, loop_filesystem(root, 'm', minix, 'minix') as short:
		job = create_job(root)
		subprocess.run(['mergerfs', ext4, job.vault, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff')], check=True)
		try:
			seed_monitor(job, {'q/s': 's', f'q/{long}/x': 'x', 'a.txt': 'a'})
			run_backup(job)
			expected = {0: snapshot_tree(job.monitor)}
			names = version_names(job, 0)
			os.setxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode('+>' + os.path.realpath(short)))
			assert os.pathconf(job.vault, 'PC_NAME_MAX') == 60
			shutil.rmtree(os.path.join(job.monitor, 'q', long))
			staging = os.path.abspath(rv.staging_path(job.job_vault))
			staged_rel = os.path.relpath(staging, job.job_vault)
			laid = []
			real_rename = os.rename
			def rename(source, target, *args, **kwargs):
				source_path, target_path = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
				if (not laid and os.path.dirname(source_path) == staging and os.path.basename(target_path) == long and os.path.isdir(source_path)
						and not os.path.islink(source_path)):
					bare = os.path.join(os.path.realpath(short), job.job_name, staged_rel, os.path.basename(source_path))
					os.makedirs(bare)
					laid.append(bare)
				return real_rename(source, target, *args, **kwargs)
			with monkeypatch.context() as hook:
				hook.setattr(os, 'rename', rename)
				reason, out, _ = an_attempt(job, capsys)
			assert laid, "the staged folder's rename onto the 120-byte name was never reached"
			assert reason is None, out[-4000:]
			assert not os.path.lexists(laid[0])
			expected[1] = snapshot_tree(job.monitor)
			assert version_names(job, 0) == names and f'q/{long}' not in version_names(job, 1)
			no_wrong_line(job, expected)
		finally:
			subprocess.run(['fusermount3', '-u', '-z', job.vault], check=True)


# ---- spec §6 (round 0.56, not built: Q67 (b), the user's answer of 2026-12-09, a known limitation): a held name's rename lands on the disk that
# holds it (VM N4), a held folder moved to a name the vault takes is renamed in the version or stops (VM P2), and a held name moved to another
# name the rules refuse is in the newest version under neither name. The VM gate's (Task 24 step 9), not run in the container

N4_SHAPES = [('ntfs3', 'file not UTF-8'), ('ntfs-3g', 'file not UTF-8'), ('minix', 'file of 200 bytes'), ('ntfs3', 'folder, ext4 first'),
	('ntfs-3g', 'folder, ext4 first'), ('ntfs3', 'folder, NTFS first'), ('ntfs-3g', 'folder, NTFS first')]


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('disk, shape', N4_SHAPES)
def test_n4s_renames_land_on_the_disk_that_holds_them(tmp_path, capsys, disk, shape):
	# pin: as built, and on 0.55.9 too, but for the line 'folder, NTFS first' stops with (on 0.55.9 a raw error, which Task 10 made the plain
	# line); VM N4's and P2's runs on 68ffb80, 2026-12-09, mergerfs 2.42.0, with the pool's calls and the daemon; here as a test first. Not run
	# here: the VM gate's. A pool under ff of an ext4 disk alone, V0 holding a held name beside a.txt; then the other disk joins the list: an
	# NTFS disk of the driver the case names (ntfs3 or ntfs-3g), or a minix v3 disk of 60-byte names, so the pool reports 60. Each move comes
	# as an attempt's second batch, a move event (tests/test_long_paths.py's an_attempt()). 'file not UTF-8': with the NTFS disk first, a
	# rename through the pool of a name that is not UTF-8, on the ext4 disk alone, to another such name lands on the ext4 disk (N4: the source's disk decides); with the ext4 disk first, the held caf\xe9 moved to th\xe9
	# commits with the newest version holding neither name (V0 holds caf\xe9), one line for th\xe9 naming the NTFS disk
	# (docs/limitations.md, "A held name moved to a name the rules refuse is in the newest version under neither name"). 'file of 200 bytes':
	# the same for a 200-byte name moved to another past the pool's 60, with the line of the pool's limit. In both, nothing of the job vault is
	# on the other disk: the vault's own files stay on the ext4 disk, which ff lists first and V0 was made on before the other disk joined (and
	# minix could not hold the change lists' names of about 70 bytes besides).
	# 'folder, ...': the held folder d\xff with x moved to plain, a name the vault takes (VM P2): with the ext4 disk first it is renamed in the
	# version, on the ext4 disk, and commits, the newest version holding plain/x and not d\xff; with the NTFS disk first the attempt stops with
	# section 4's line naming d\xff (the hand-over's forward link of it). check_vault() and wrong_lists() give no line
	from tests.test_long_paths import HELD_FILE, HELD_FOLDER, OTHER_FILE, an_attempt, not_backed_up_in, stopped_with, unstored_on_disk_line, version_names
	from tests.test_privileged import E1_FILESYSTEMS, loop_filesystem, q60_lacking
	def moved(job, old, new):
		# change() for an_attempt(): old renamed to new in the monitored tree, given as a move event (a folder's rels ending with /)
		def change():
			os.rename(os.path.join(job.monitor, old.rstrip('/')), os.path.join(job.monitor, new.rstrip('/')))
			return [('move', new, old)]
		return change
	def left_out(out):
		# {path as printed: [the cause of each of its NOT BACKED UP lines]} of what an attempt logged
		return {path: [rest.partition('; ')[0] for rest in rests] for path, rests in not_backed_up_in(out).items()}
	def neither(job, capsys, held, other, cause, expected):
		# held moved to other, a name the rules refuse: it commits with the newest version holding neither (V0 holds held), one line
		reason, out, _ = an_attempt(job, capsys, moved(job, held, other))
		assert reason is None, reason
		assert version_names(job, 1) == ['a.txt'] and held in version_names(job, 0), out[-4000:]
		assert left_out(out) == {rv.shown(os.path.join(job.monitor, other)): [cause]}
		expected[1] = {rel: view for rel, view in snapshot_tree(job.monitor).items() if rel != other}
	if disk == 'minix':
		# the ext4 disk is made by mkfs.ext4, which the case lacked a skip for (the VM gate's probe with it off the PATH: FileNotFoundError, an error
		# and not a skip); the minix disk is made by mkfs.minix or by hand, and a kernel without minix is not asked for here (not run)
		lacking = q60_lacking('ext4')
		if lacking:
			pytest.skip(f'needs {", ".join(lacking)}')
		minix = ['mkfs.minix', '-3'] if shutil.which('mkfs.minix') else 'minix by hand'
		root = str(tmp_path)
		with loop_filesystem(root, 'e', *E1_FILESYSTEMS['ext4']) as ext4, loop_filesystem(root, 'm', minix, 'minix') as short:
			job = create_job(root)
			subprocess.run(['mergerfs', ext4, job.vault, '-o', MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff')], check=True)
			try:
				held = 'x' * 200
				seed_monitor(job, {'a.txt': 'a', held: 'h'})
				run_backup(job)
				expected = {0: snapshot_tree(job.monitor)}
				os.setxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode('+>' + os.path.realpath(short)))
				assert os.pathconf(job.vault, 'PC_NAME_MAX') == 60
				neither(job, capsys, held, 'y' * 200, "a name in its path is longer than the limit of 60 the vault's filesystem reports", expected)
				assert not os.path.lexists(os.path.join(short, job.job_name))
				no_wrong_line(job, expected)
			finally:
				subprocess.run(['fusermount3', '-u', '-z', job.vault], check=True)
		return
	with ext4_and_ntfs_pool(tmp_path, disk) as pool:
		job = pool.job
		held = HELD_FOLDER if shape.startswith('folder') else HELD_FILE
		seed_monitor(job, {'a.txt': 'a', **({f'{held}/x': 'x'} if shape.startswith('folder') else {held: 'h'})})
		run_backup(job)
		expected = {0: snapshot_tree(job.monitor)}
		if shape == 'file not UTF-8':
			scratch = os.path.join(pool.ext4, 'n4')
			os.mkdir(scratch)
			with open(os.path.join(scratch, HELD_FILE), 'w') as f:
				f.write('n4')
			ntfs_listed(pool, first=True)
			os.rename(os.path.join(job.vault, 'n4', HELD_FILE), os.path.join(job.vault, 'n4', OTHER_FILE))
			assert os.listdir(scratch) == [OTHER_FILE] and not os.path.lexists(os.path.join(pool.ntfs, 'n4'))
			shutil.rmtree(scratch)
			ntfs_listed(pool, first=False)
			neither(job, capsys, held, OTHER_FILE, unstored_on_disk_line({'ntfs3': 'ntfs3', 'ntfs-3g': 'fuseblk'}[disk], pool.ntfs), expected)
		elif shape == 'folder, NTFS first':
			ntfs_listed(pool, first=True)
			stopped_with(job, capsys, held, HELD_STRERROR[disk], change=moved(job, held + '/', 'plain/'))
		else:
			ntfs_listed(pool, first=False)
			reason, out, _ = an_attempt(job, capsys, moved(job, held + '/', 'plain/'))
			assert reason is None, reason
			assert 'plain/x' in version_names(job, 1) and held not in version_names(job, 1) and f'{held}/x' in version_names(job, 0), out[-4000:]
			newest = os.path.basename(committed_versions(job)[-1])
			assert os.path.isfile(os.path.join(pool.ext4, job.job_name, newest, 'plain', 'x'))
			expected[1] = snapshot_tree(job.monitor)
		if shape != 'folder, NTFS first':
			assert not os.path.lexists(os.path.join(pool.ntfs, job.job_name))
		no_wrong_line(job, expected)


# ---- spec 2 (round 0.55.9): a move between a pool's disks, on mergerfs 2.42.0 (the VM gate)

@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('moved', [('kept.bin', 's'), ('s',)], ids=['a file and a folder', 'a folder alone'])
def test_a_move_between_a_pools_disks_fails_the_attempt_while_the_pool_keeps_paths(monkeypatch, moved):
	# FAILS: 0.55.8 logs ERROR Failed to move <source> to <target>, a traceback ending in OSError: [Errno 18] Invalid cross-device link, and
	# Doing delete & copy instead, for each move (P19's run on 2.42.0, 2026-11-23). Spec 2 on a real pool: epmfs with both exdev options at
	# passthrough, the split layout; kept.bin and a folder s, or s alone, both in V0 on the old copy's disk, moved into d, a folder V1 made on the
	# other disk alone, so mergerfs answers a move's rename with EXDEV. A copy is made in staging, on the old copy's disk, and the rename of it into d
	# answers EXDEV too: the attempt fails at the first, so of the file and folder only the file's move is tried, nothing of it is committed, and once
	# ignorepponrename is true the next one goes on. From round 0.56 the job vault's wait holds the job on such a pool while ignorepponrename is not true (spec §8), so the daemon
	# meets this EXDEV only where the setting or the create policy is changed during a backup, after that wait; the batches here are run directly,
	# with no wait, as such a backup's are past it
	with exdev_pool(EPMFS_OPTIONS) as pool:
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		assert [os.getxattr(control, f'user.mergerfs.{option}') for option in ('link-exdev', 'rename-exdev')] == [b'passthrough'] * 2
		job = create_job(pool.root)
		put_text(job.monitor, 's/in.bin', past_inline('SB'))
		layout = split_layout(job, pool.branches)
		assert there_on_disk(on_branch(job, layout.old, layout.v0, 's', 'in.bin'))
		os.mkdir(os.path.join(job.monitor, 'd'))
		layout.expected[1] = snapshot_tree(job.monitor)
		backup_events(job, [(True, 'create', 'd', None)], keep_n_versions=0)
		v1 = os.path.basename(committed_versions(job)[1])
		assert [branch for branch in pool.branches if there_on_disk(on_branch(job, branch, v1, 'd'))] == [layout.new]
		for name in moved:
			os.rename(os.path.join(job.monitor, name), os.path.join(job.monitor, 'd', name))
		layout.expected[2] = snapshot_tree(job.monitor)
		lines = []
		real_log = rv.backuperTeeLogToTl
		def log(path, message, **kwargs):
			lines.append((bool(kwargs.get('error')), bool(kwargs.get('warning')), str(message)))
			return real_log(path, message, **kwargs)
		monkeypatch.setattr(rv, 'backuperTeeLogToTl', log)
		# what mergerfs answers each move's own rename (<version>/<name> to <version>/d/<name>): its errno, 0 when made
		answers = {}
		real_rename = os.rename
		def rename(src, dst, *args, **kwargs):
			folder = os.path.dirname(os.fspath(dst))
			own = os.path.basename(folder) == 'd' and os.path.basename(os.fspath(src)) == os.path.basename(os.fspath(dst)) and \
				os.path.dirname(os.fspath(src)) == os.path.dirname(folder)
			try:
				real_rename(src, dst, *args, **kwargs)
			except OSError as e:
				if own:
					answers[os.path.basename(os.fspath(dst))] = e.errno
				raise
			if own:
				answers[os.path.basename(os.fspath(dst))] = 0
		monkeypatch.setattr(os, 'rename', rename)
		events = [event for event in [(False, 'move', 'd/kept.bin', 'kept.bin'), (True, 'move', 'd/s', 's')] if os.path.basename(event[2]) in moved]
		with pytest.raises(OSError) as failed:
			backup_events(job, events, keep_n_versions=0)
		assert failed.value.errno == errno.EXDEV and len(committed_versions(job)) == 2 and answers[moved[0]] == errno.EXDEV
		assert [message for error, warning, message in lines if 'Traceback' in message or 'Doing delete & copy instead' in message] == []
		os.setxattr(control, 'user.mergerfs.ignorepponrename', b'true')
		backup_events(job, events, keep_n_versions=0)
		assert os.listdir(os.path.join(job.job_vault, rv.STAGING_NAME)) == []
		v2 = committed_versions(job)[2]
		assert check_vault(job.job_vault, layout.expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []


@pytest.mark.privileged
@needs_mergerfs
def test_sizes_on_a_vault_read_as_no_pool_whose_attributes_lag_match_the_oracle(monkeypatch):
	# the shape of any FUSE filesystem with no exchange that keeps a name's attributes for a second and is not read as a pool: the records
	# take links_now() off two renames, and the sizes at the end must read the same way, an lstat a second old sees no drop
	with real_pool() as root:
		monkeypatch.setattr(rv, 'mergerfs_mount', lambda mount_table, path: None)
		writers = []
		real_hand_over = rv.hand_over
		monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: writers.append(real_hand_over(*args, **kwargs)) or writers[-1])
		job = create_job(root)
		names = [f'f{number}' for number in range(40)]
		for name in names:
			put_text(job.monitor, name, name * 1000)
		one = Run(job, only_sync_attributes=False)
		try:
			one.backup()
			for round_ in range(3):
				# a walk looked at each file, so the kernel holds its attributes
				newest = one.info.vault_info_dict[max(one.info.vault_info_dict)].path
				for name in names:
					os.lstat(os.path.join(newest, name))
				for name in names:
					put_text(job.monitor, name, str(round_) * 2000)
				one.events([(False, 'modify', name, None) for name in names])
				assert_sizes(one)
			assert writers and all(writer.two_renames for writer in writers)
		finally:
			one.close()


@pytest.mark.privileged
@needs_mergerfs
@needs_mount
def test_a_job_vault_on_a_real_mount_of_its_own_on_a_branch_commits_and_is_synced_through_it(monkeypatch):
	# F2's test 6, the daemon's case (the test VM): test_vault_units.py's test_a_job_vault_on_a_filesystem_of_its_own_on_a_branch_commits
	# with a real tmpfs mounted at the job vault's folder on a branch of a real mergerfs pool. The unit opens its handle at that
	# folder, on the tmpfs, and the commit flush syncs through it. On 0.55.4 the handle was the branch root's, on the branch's f2fs,
	# and every sync raised "is not on a filesystem this step opened"
	# conftest stubs the helper that opens and uses the handles for every test; this one runs it, with the binding below it recorded
	monkeypatch.setattr(rv, 'sync_vault_filesystems', REAL_SYNC_VAULT_FILESYSTEMS)
	with real_pool() as root:
		job = create_job(root)
		branches = rv.read_pool_branches(job.vault)
		for branch in branches:
			os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
		with ScratchTmpfs(os.path.join(branches[0], job.job_name)) as own:
			synced = []
			# conftest's binding without the syncfs: it only checks that the fd is open, so no live disk is synced
			stand_in = rv.LIBC_SYNCFS
			monkeypatch.setattr(rv, 'LIBC_SYNCFS', lambda fd: synced.append(os.fstat(fd).st_dev) or stand_in(fd))
			seed_monitor(job, {'a.txt': 'a' * 5000, 'd/b.txt': 'b'})
			run_backup(job)
			put_text(job.monitor, 'a.txt', 'a2' * 5000)
			synced.clear()
			backup_events(job, [(False, 'modify', 'a.txt', None)])
			assert len(committed_versions(job)) == 2
			assert os.stat(own.folder).st_dev in synced


@pytest.mark.privileged
@needs_mergerfs
def test_a_tmpfs_under_a_real_branch_is_paused_when_unmounted(monkeypatch):
	# fails on main (taken as deleted, then copied back): the monitored path on a real mergerfs pool (real_pool()'s, the vault off it),
	# a tmpfs (bound from one kept aside, so it comes back with what it held) mounted under the first branch at the monitored path's
	# place; a first version; the tmpfs unmounted and a.txt changed, a full comparison: the version keeps the tmpfs's files, "Inner
	# mounts not mounted" logged; mounted again, the next full comparison copies nothing under it
	from tests.test_inner_mounts import _lines, _read, tracked_inner_mounts
	with real_pool() as root:
		pool = os.path.join(root, 'vault')
		job = create_job(os.path.join(root, 'job'))._replace(monitor=os.path.join(pool, 'data'))
		place = os.path.join(rv.read_pool_branches(pool)[0], 'data', 'sub')
		store = os.path.join(root, 'store')
		os.makedirs(place)
		os.makedirs(store)
		subprocess.check_call(['mount', '-t', 'tmpfs', '-o', 'size=16m', 'tmpfs', store])
		try:
			# written on the tmpfs itself: through the pool, a create can land on another branch
			for rel, text in (('f.txt', 'f'), ('g/h.txt', 'h')):
				put_text(store, rel, text)
			subprocess.check_call(['mount', '--bind', store, place])
			put_text(job.monitor, 'a.txt', 'a')
			run_backup(job)
			assert _read(os.path.join(committed_versions(job)[0], 'sub', 'g', 'h.txt')) == 'h'
			subprocess.check_call(['umount', place])
			assert os.listdir(os.path.join(job.monitor, 'sub')) == []
			put_text(job.monitor, 'a.txt', 'changed')
			lines = _lines(monkeypatch)
			run_backup(job)
			v1 = committed_versions(job)[1]
			assert _read(os.path.join(v1, 'sub', 'f.txt')) == 'f' and _read(os.path.join(v1, 'sub', 'g', 'h.txt')) == 'h'
			assert _read(os.path.join(v1, 'a.txt')) == 'changed'
			assert f'Inner mounts not mounted, keeping their last backed-up contents: {os.path.realpath(place)}/, sub/' in lines
			subprocess.check_call(['mount', '--bind', store, place])
			copied = []
			real = rv.copy_entry
			def recorder(source_path, *args, **kwargs):
				copied.append(source_path)
				return real(source_path, *args, **kwargs)
			monkeypatch.setattr(rv, 'copy_entry', recorder)
			run_backup(job)
			assert [path for path in copied if path.startswith(os.path.join(job.monitor, 'sub') + '/')] == []
			assert _read(os.path.join(committed_versions(job)[-1], 'sub', 'g', 'h.txt')) == 'h'
			# the batch that found nothing to change still records the mount it met, so the next one pauses it again when it goes
			assert tracked_inner_mounts(job) == [os.path.realpath(place) + '/', 'sub/']
		finally:
			subprocess.call(['umount', place], stderr=subprocess.DEVNULL)
			subprocess.call(['umount', store])


@pytest.mark.privileged
@needs_mergerfs
def test_a_branch_removed_through_the_control_file_during_a_batch_fails_it(monkeypatch):
	# D5, the entry's "check it by a run" (the test VM): test_pool_guards.py's test_a_disk_dropped_from_the_pools_list_during_a_batch_fails_it
	# on a real mergerfs pool (real_pool()'s, the job vault on it). Between the batch's copies and its commit flush a branch is taken out
	# of the pool through mergerfs's control file, its disk still mounted: the attempt fails naming it, nothing commits; the branch is
	# put back, and the next attempt, a full comparison, rolls forward. Every version reads as the tree it was taken from (the oracle).
	# On main the batch commits, its flush syncing only the branch the pool still lists. The version view oracle reads V0 through the
	# pool as the failed batch ends, with the branch still out, so V0's entries only that branch holds read as nothing then (the VM
	# gate's vmg1-1 on 28e879c: f3, f5 and f7, as the create policy placed them, an error at teardown): the test looks at those lines
	# (each such entry is on the branch, and V0 reads as before once it is back) and takes them out, the plugin's negative control
	with real_pool() as root:
		job = create_job(root)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		branch = rv.read_pool_branches(job.vault)[1]
		files = {f'f{i}.txt': past_inline(f'F{i}') for i in range(8)}
		seed_monitor(job, {**files, 'd/a.txt': 'a0'})
		run_backup(job, only_sync_attributes=False)
		expected = {0: snapshot_tree(job.monitor)}
		v0 = os.path.basename(committed_versions(job)[0])
		held = {}
		before = read_view(job.job_vault, v0, ntfs=held)
		for name in files:
			put_text(job.monitor, name, past_inline(f'G{name}'))
		put_text(job.monitor, 'd/new.txt', 'n')
		real, removed = rv.flush_copies, []
		def flushing(*args, **kwargs):
			if not removed:
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + branch))
				removed.append(True)
			return real(*args, **kwargs)
		monkeypatch.setattr(rv, 'flush_copies', flushing)
		hidden = None
		try:
			with pytest.raises(rv.PoolNotReady) as failure:
				backup_events(job, [(False, 'modify', name, None) for name in files] + [(False, 'create', 'd/new.txt', None)])
		finally:
			if removed:
				# V0 as the oracle read it after the batch: through the pool, the branch out
				hidden = read_view(job.job_vault, v0)
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + branch))
		# the record's text, written out: built by left_text(), the code under test, it would agree with any text
		assert removed and failure.value.reason == (f'disk {os.path.realpath(branch)} left pool {os.path.realpath(job.vault)}: waiting for it '
			'to be listed again (mount the pool again if it was taken out for good)')
		assert len(committed_versions(job)) == 1
		# the oracle's lines on V0 are its entries that read otherwise with the branch out: those only that branch holds read as nothing
		# (each is on the branch's disk), and a forward link whose target only that branch holds reads as leading nowhere (the create
		# policy places each entry at random, so which entries, if any, differs from run to run); V0 reads as it did before the batch
		# once the branch is back
		gone = sorted(rel for rel in before if rel not in hidden)
		unreached = sorted(rel for rel in before if rel in hidden and hidden[rel].kind == 'dangling' and before[rel].kind != 'dangling')
		on_branch = os.path.join(branch, os.path.relpath(job.job_vault, job.vault), v0)
		assert all(os.path.lexists(os.path.join(on_branch, rel)) for rel in gone), (gone, on_branch)
		assert view_truth.differences(job.job_vault, {v0: (before, held)}, False) == []
		lost = [line for line in view_truth.WRONG if line.startswith(f'{v0}:')]
		named = {line.split(': read ', 1)[0] for line in lost}
		assert not view_truth.ENABLED or ({f'{v0}:{rel!r}' for rel in gone} <= named <= {f'{v0}:{rel!r}' for rel in gone + unreached}), (lost, gone, unreached)
		view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]
		monkeypatch.setattr(rv, 'flush_copies', real)
		assert rv.read_pool_branches(job.vault)[-1] == branch
		expected[1] = snapshot_tree(job.monitor)
		run_backup(job, only_sync_attributes=False)
		assert len(committed_versions(job)) == 2
		assert check_vault(job.job_vault, expected, set()) == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_branch_out_at_the_commits_flush_and_back_by_its_check_fails_the_batch(monkeypatch):
	# spec 3.2 (round 0.55.7), the test VM: test_vault_units.py's test_a_branch_out_at_the_commits_flush_and_back_by_its_check_fails_the_step
	# on a real mergerfs pool (real_pool()'s, the job vault on it). A branch is taken out of the pool through mergerfs's control file just
	# before the batch's commit flush, its disk still mounted, and put back as the flush ends, before the commit's check. The flush asks
	# the pool's own check first, whose record names it: the attempt fails, nothing commits; the next attempt, a full comparison, rolls
	# forward. Every version reads as the tree it was taken from (the oracle). On 8310b8d the flush synced only the branch the pool listed
	# then, the check found the pool whole again, and the batch committed
	# conftest stubs the helper that opens and uses the handles for every test; this one runs it, over conftest's syncfs stand-in
	monkeypatch.setattr(rv, 'sync_vault_filesystems', REAL_SYNC_VAULT_FILESYSTEMS)
	with real_pool() as root:
		job = create_job(root)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		branch = rv.read_pool_branches(job.vault)[1]
		files = {f'f{i}.txt': past_inline(f'F{i}') for i in range(8)}
		seed_monitor(job, {**files, 'd/a.txt': 'a0'})
		run_backup(job, only_sync_attributes=False)
		expected = {0: snapshot_tree(job.monitor)}
		for name in files:
			put_text(job.monitor, name, past_inline(f'G{name}'))
		real, out = rv.flush_copies, []
		def flushing(*args, **kwargs):
			if out:
				return real(*args, **kwargs)
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + branch))
			out.append(True)
			try:
				return real(*args, **kwargs)
			finally:
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + branch))
		monkeypatch.setattr(rv, 'flush_copies', flushing)
		with pytest.raises(rv.PoolNotReady) as failure:
			backup_events(job, [(False, 'modify', name, None) for name in files])
		# the record's text, written out: built by left_text(), the code under test, it would agree with any text
		assert out and failure.value.reason == (f'disk {os.path.realpath(branch)} left pool {os.path.realpath(job.vault)}: waiting for it '
			'to be listed again (mount the pool again if it was taken out for good)')
		assert len(committed_versions(job)) == 1 and rv.read_pool_branches(job.vault)[-1] == branch
		expected[1] = snapshot_tree(job.monitor)
		run_backup(job, only_sync_attributes=False)
		assert len(committed_versions(job)) == 2
		assert check_vault(job.job_vault, expected, set()) == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_branch_out_at_the_flush_after_the_swap_and_back_fails_the_batch(monkeypatch):
	# FAILS: 0.55.8 commits (its flush read the list with the branch out and flushed the job vault's folder on the other alone, and the
	# commit's check found the pool whole again). Spec 3 (round 0.55.9), the test VM: test_vault_units.py's
	# test_a_disk_out_at_the_flush_after_the_swap_fails_the_batch_after_flushing_both on a real mergerfs pool (real_pool()'s, the job vault
	# on it). A branch is taken out of the pool through mergerfs's control file for the flush of the job vault's folder after
	# current_version moves, its disk still mounted, and put back as that flush ends, before the commit's check. The flush asks the pool's
	# own check, whose record names it: the folder is flushed on both disks, and the batch fails with the record's text, its list still
	# private; the next attempt's scan finishes the commit (finish_r_commit()), and every version reads as the tree it was taken from
	# conftest stubs the helper that opens and uses the handles for every test; this one runs it, over conftest's syncfs stand-in
	monkeypatch.setattr(rv, 'sync_vault_filesystems', REAL_SYNC_VAULT_FILESYSTEMS)
	with real_pool() as root:
		job = create_job(root)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		branch = rv.read_pool_branches(job.vault)[1]
		files = {f'f{i}.txt': past_inline(f'F{i}') for i in range(8)}
		seed_monitor(job, {**files, 'd/a.txt': 'a0'})
		run_backup(job, only_sync_attributes=False)
		expected = {0: snapshot_tree(job.monitor)}
		for name in files:
			put_text(job.monitor, name, past_inline(f'G{name}'))
		expected[1] = snapshot_tree(job.monitor)
		real_swap, real_flush, swapped, out = rv.swap_current_version, rv.fsync_vault_folder, [], []
		def swapping(job_vault, text):
			swapped.append(text)
			return real_swap(job_vault, text)
		def flushing(*args, **kwargs):
			if out or not swapped:
				return real_flush(*args, **kwargs)
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + branch))
			out.append(args)
			try:
				return real_flush(*args, **kwargs)
			finally:
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + branch))
		monkeypatch.setattr(rv, 'swap_current_version', swapping)
		monkeypatch.setattr(rv, 'fsync_vault_folder', flushing)
		with pytest.raises(rv.PoolNotReady) as failure:
			backup_events(job, [(False, 'modify', name, None) for name in files])
		# the record's text, written out: built by left_text(), the code under test, it would agree with any text
		assert out == [(job.job_vault,)] and failure.value.reason == (f'disk {os.path.realpath(branch)} left pool {os.path.realpath(job.vault)}: '
			'waiting for it to be listed again (mount the pool again if it was taken out for good)')
		assert os.readlink(os.path.join(job.job_vault, 'current_version')) == swapped[0]
		assert len(committed_versions(job)) == 1 and rv.read_pool_branches(job.vault)[-1] == branch
		assert [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
		monkeypatch.setattr(rv, 'swap_current_version', real_swap)
		monkeypatch.setattr(rv, 'fsync_vault_folder', real_flush)
		run_backup(job, only_sync_attributes=False)
		assert [os.path.basename(path) for path in committed_versions(job)][1:] == swapped
		assert check_vault(job.job_vault, expected, set()) == []


@contextlib.contextmanager
def surplus_pool(root, branch):
	'''A mergerfs at root/p over the one branch given (a folder, or a link to one), with the options the pool tests run with: its mount point while the block runs.'''
	mount = os.path.join(root, 'p')
	os.mkdir(mount)
	subprocess.run(['mergerfs', branch, mount, '-o', MERGERFS_OPTIONS], check=True)
	try:
		yield mount
	finally:
		subprocess.run(['fusermount3', '-u', mount], check=True)


def chain_of_length(start, length):
	'''The path, length bytes long, of a folder under start at the end of a chain of names of 200 bytes; the folders above it made, not it.'''
	room = length - len(os.fsencode(start)) - 1
	parts = []
	while room > 201:
		parts.append('c' * 200)
		room -= 201
	parts.append('c' * room)
	path = os.path.join(start, *parts)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	assert len(os.fsencode(path)) == length
	return path


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('reached', ['as_spelled', 'through_a_shorter_link', 'branch_given_as_a_link'])
def test_a_real_pool_refuses_a_path_past_the_limit_by_the_length_of_its_branch(reached):
	# why the longest path that a version holds (rv.LONGEST_REL) leaves 55 bytes free: mergerfs writes <branch>/<the path below its
	# mount point>, so on a pool whose branch path is S bytes longer than its mount point, a pool path of 4,095 - S bytes is 4,095 on the
	# branch and is made, and one of 4,095 - S + 1 is refused (ENAMETOOLONG), where S is the branch's length over the
	# mount point's, plus what a shorter link into the pool leaves out of the vault's path (through_a_shorter_link), with the branch as
	# the guard resolves it (branch_given_as_a_link: mergerfs is given a link 120 bytes long to a folder of about 60, so a mergerfs
	# that writes through the link as given refuses a path that S takes). Fails, saying so, when mergerfs refuses nothing past the
	# limit, or refuses at another length than S says
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='pool-surplus-', dir=SCRATCH)
	try:
		real_branch = os.path.join(root, 'disks', 'b' * 60)
		os.makedirs(real_branch)
		branch = real_branch
		if reached == 'branch_given_as_a_link':
			branch = os.path.join(root, 'k' * 120)
			os.symlink(real_branch, branch)
		with surplus_pool(root, branch) as mount:
			vault = os.path.join(mount, 'v' * 40)
			os.mkdir(vault)
			job_vault = vault
			if reached == 'through_a_shorter_link':
				job_vault = os.path.join(root, 'l')
				os.symlink(vault, job_vault)
				assert len(os.fsencode(os.path.realpath(job_vault))) > len(os.fsencode(job_vault))
			surplus = len(os.fsencode(real_branch)) - len(os.fsencode(mount)) + len(os.fsencode(vault)) - len(os.fsencode(job_vault))
			assert surplus > 0
			fits = chain_of_length(job_vault, rv.PATH_LIMIT - surplus)
			try:
				os.mkdir(fits)
			except OSError as e:
				pytest.fail(f'mergerfs refused a path of {rv.PATH_LIMIT - surplus} bytes through the pool, {rv.PATH_LIMIT} on its branch ({surplus} bytes more): {e}; it writes a longer path than the branch and the rest of it')
			refused = chain_of_length(job_vault, rv.PATH_LIMIT - surplus + 1)
			try:
				os.mkdir(refused)
			except OSError as e:
				assert e.errno == errno.ENAMETOOLONG, e
			else:
				pytest.fail(f'mergerfs made a folder whose path is {rv.PATH_LIMIT - surplus + 1} bytes through the pool and {rv.PATH_LIMIT + 1} on its branch: it refuses no such path, and the longest path of a version needs no room for it')
	finally:
		shutil.rmtree(root)


# E3 (spec 7): a file big enough that its space reads back by df (statvfs) on a 256 MiB image, an eighth of it; and what a batch may
# write beside it (its change list, the vault database's pages, f2fs's node blocks), a margin not measured here: the VM gate's run shows it
NEAR_LIMIT_BYTES = 32 << 20
NEAR_LIMIT_SLACK = 4 << 20


def used_bytes(disk):
	st = os.statvfs(disk)
	return (st.f_blocks - st.f_bfree) * st.f_frsize


def file_at_length(top, length, size):
	'''A file of size bytes under top, its whole path length bytes, past the limit when length is: a chain of 200-byte folders made through folder handles. Its path below top.'''
	names = []
	left = length - len(os.fsencode(top)) - 1
	fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
	try:
		while left > 201:
			os.mkdir('c' * 200, dir_fd=fd)
			inner = os.open('c' * 200, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
			os.close(fd)
			fd = inner
			names.append('c' * 200)
			left -= 201
		with os.fdopen(os.open('f' * left, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=fd), 'wb') as f:
			f.write(b'Z' * size)
	finally:
		os.close(fd)
	return '/'.join(names + ['f' * left])


def forgets_written(monkeypatch):
	'''
	Each write of the forget command (forget_pool_cache()'s os.setxattr of MERGERFS_FORGET_XATTR on a pool's control file), a list of the files
	written, filled as they come: none is expected of the prune's and the leftover's removals, which go on each disk behind the pool, so a forget
	coming back at either door shows (that this recorder sees a forget written is pinned in the container, tests/test_r_scan.py's
	test_the_recorder_of_the_pool_writer_tests_sees_a_forget_when_one_is_written). (Until round 0.56's final wave each also ran with the command refused, ENODATA, as a mergerfs before
	2.41.0 is said to answer; no door writes it, so that run was the same code twice.) Every other os.setxattr goes to the function current here.
	'''
	written = []
	real_setxattr = rv.os.setxattr
	def setxattr(path, attribute, *args, **kwargs):
		if os.fsdecode(attribute) == rv.MERGERFS_FORGET_XATTR:
			written.append(os.fsdecode(path))
		return real_setxattr(path, attribute, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'setxattr', setxattr)
	return written


def staging_left_on_disks(staging, vault, disks):
	'''What staging, a folder below vault, holds on each of disks (a pool's branches, or the filesystem itself): {disk: names}, the disks lacking it left out.'''
	places = {disk: disk + staging[len(vault):] for disk in disks}
	return {disk: sorted(os.listdir(place)) for disk, place in places.items() if os.path.isdir(place) and os.listdir(place)}


def a_pruned_version_near_the_limit_is_removed(root, disks, monkeypatch):
	'''
	E3 (spec 7), the vault at root/vault on disks (a pool's branches, or the one filesystem there): V0 holds a file of NEAR_LIMIT_BYTES whose
	path on its disk is within 10 bytes of the 4,095-byte limit, as a release before 0.56.12 stored one,
	deleted from the tree at the second backup, and pruned at the third under Keep N Versions (2); then a leftover an older release's prune
	left in staging, V0--<timestamp> holding such a file, made on a disk, which the scan removes: on a pool renamed through the pool to a
	name used once (rv.once_only_name(), 32 hex), then removed on its disk under that name; off a pool by its own name, with no rename.
	Each goes with no line, staging empty through the vault and on each disk, its space back on its disk, and no forget written
	(forgets_written()).
	'''
	job = create_job(root)
	assert job.vault == os.path.join(root, 'vault') and len({len(os.fsencode(disk)) for disk in disks}) == 1
	lines = []
	real_log = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (lines.append(message), real_log(path, message, **kwargs))[1])
	forgets = forgets_written(monkeypatch)
	def on_disks(path):
		return [disk + path[len(job.vault):] for disk in disks]
	# a version's folder: the job vault's path, a slash, and 29 bytes (V<n>-- and a 25-byte timestamp) up to V9
	version_bytes = len(os.fsencode(job.job_vault)) + 30
	on_disk_extra = len(os.fsencode(disks[0])) - len(os.fsencode(job.vault))
	folder = chain_of_length(job.monitor, len(os.fsencode(job.monitor)) + rv.PATH_LIMIT - 55 - on_disk_extra - version_bytes)
	os.mkdir(folder)
	# as a release before 0.56.12 stored it
	monkeypatch.setattr(rv, 'LONGEST_REL', rv.PATH_LIMIT)
	rel = os.path.relpath(os.path.join(folder, 'f' * 50), job.monitor)
	with open(os.path.join(job.monitor, rel), 'wb') as f:
		f.write(b'Z' * NEAR_LIMIT_BYTES)
	put_text(job.monitor, 's.txt', 's0')
	run_backup(job, only_sync_attributes=False)
	os.remove(os.path.join(job.monitor, rel))
	backup_events(job, [(False, 'delete', rel, None)], keep_n_versions=2)
	v0 = committed_versions(job)[0]
	held = [path for path in on_disks(os.path.join(v0, rel)) if os.path.lexists(path)]
	assert len(held) == 1 and rv.PATH_LIMIT - 10 <= len(os.fsencode(held[0])) <= rv.PATH_LIMIT, held
	holder = disks[on_disks(os.path.join(v0, rel)).index(held[0])]
	before = {disk: used_bytes(disk) for disk in disks}
	put_text(job.monitor, 's.txt', 's2')
	# at once, as batches can come back to back: the batch before wrote into V0's folders and the version view oracle read every version
	# before this one, so on a pool the prune comes within the pool's cache time of a look at V0's folders, whose numbers its rename
	# changes: through the pool its rm would stop on its way back out of them, on each disk it does not (remove_staged())
	backup_events(job, [(False, 'modify', 's.txt', None)], keep_n_versions=2)
	assert [version_number(os.path.basename(path)) for path in committed_versions(job)] == [1, 2]
	staging = rv.staging_path(job.job_vault)
	# the prune's own removal, before any scan: a scan's empty_staging() clears what a prune left in staging with no line, so a prune that skipped a
	# disk would pass after one. no line naming staging, nor one of the prune's own that does not (its list's, its rename's), staging empty
	# through the pool and on each disk
	assert [line for line in lines if staging in line or 'Cannot remove' in line] == [] and os.listdir(staging) == []
	assert staging_left_on_disks(staging, job.vault, disks) == {}
	rv.get_vault_info(job.job_vault)
	assert [line for line in lines if staging in line or 'Cannot remove' in line] == [] and os.listdir(staging) == []
	after = {disk: used_bytes(disk) for disk in disks}
	assert after[holder] <= before[holder] - NEAR_LIMIT_BYTES + NEAR_LIMIT_SLACK, (before, after)
	assert all(after[disk] <= before[disk] + NEAR_LIMIT_SLACK for disk in disks), (before, after)
	# an older release's leftover, under its own name: its file 4,091 bytes by its path in a version on its disk, 22 bytes more here
	disk_staging = next(path for path in on_disks(staging) if os.path.isdir(path))
	disk = disks[on_disks(staging).index(disk_staging)]
	before = used_bytes(disk)
	leftover = os.path.join(disk_staging, 'V0--2030-01-01_00-00-00_+0000')
	os.mkdir(leftover)
	deep = file_at_length(leftover, rv.PATH_LIMIT - 4 + len(os.fsencode(rv.STAGING_NAME)) + 1, NEAR_LIMIT_BYTES)
	assert len(os.fsencode(os.path.join(leftover, deep))) > rv.PATH_LIMIT
	lines.clear()
	renamed = []
	real_rename = rv.os.rename
	def rename(src, dst, *args, **kwargs):
		renamed.append((os.fsdecode(src), os.fsdecode(dst)))
		return real_rename(src, dst, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv.os, 'rename', rename)
		rv.get_vault_info(job.job_vault)
	assert [line for line in lines if staging in line] == [] and os.listdir(staging) == []
	# through the pool or inside a branch's staging folder: on a pool the leftover leaves through the pool, renamed once, to a name used once,
	# and goes on its disk under that name (mergerfs keeps no node under a name the daemon names again); off a pool by its own name
	moves = [(src, dst) for src, dst in renamed if any(src.startswith(place + '/') for place in [staging, *on_disks(staging)])]
	if disks == [job.vault]:
		assert moves == [], moves
	else:
		assert len(moves) == 1 and moves[0][0] == os.path.join(staging, os.path.basename(leftover)), moves
		assert os.path.dirname(moves[0][1]) == staging and re.fullmatch('[0-9a-f]{32}', os.path.basename(moves[0][1])), moves
	assert used_bytes(disk) <= before + NEAR_LIMIT_SLACK
	assert staging_left_on_disks(staging, job.vault, disks) == {} and forgets == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_pruned_version_near_the_path_limit_on_a_pool_is_removed(monkeypatch):
	# FAILS: on 0.55.8 the prune renames V0 into staging under its own name, 22 bytes longer, and its rm runs through the pool, so its file's
	# whole path on its disk passes the limit: rm's unlink of the file cannot reach it there, and rm says nothing of it, so its folder stays
	# (Cannot remove <vault>/job/.reverberator_staging/V0--..., what is left of ..., for now: rm: cannot remove '<the file's folder>':
	# Directory not empty (and 1 more)), its space not back, with a line at each later scan; the leftover the same. On the fix the staged
	# folder and the leftover are removed on each disk directly (remove_staged()), the leftover after a rename through the pool to a name used
	# once (32 hex), so mergerfs keeps no node under a name a rename through the pool meets again: no line, staging empty through the pool and
	# on each disk, the space back, no forget written (expected of the last pass's code, not yet run).
	# On 5913a03 (round 0.55.9 before the per-disk removal; the test VM, 2026-12-08, 3 runs of 3 each) it failed, with the pool's forget refused
	# (a mergerfs before 2.41.0, modelled then; that run is gone, as no door writes the forget now), at the first look at the lines, the prune's: Cannot remove
	# <vault>/job/.reverberator_staging/<6 hex>, what is left of ..., for now: rm: fts_read failed: No such file or directory (its rm through the
	# pool stops on its way back out of V0's folders unless the pool's cache is dropped first); with the forget allowed it passed that and failed
	# at the assertion on the leftover's rename then (no rename, as written then): the scan renamed the
	# leftover V0--<timestamp> in staging to a short name before its rm, which the assertion as it is now fails as a name not used once. On
	# 886f027 it fails at that assertion (reasoned, not run): the leftover goes by its own name, with no rename
	with real_pool() as root:
		a_pruned_version_near_the_limit_is_removed(root, rv.read_pool_branches(os.path.join(root, 'vault')), monkeypatch)


@pytest.mark.privileged
@needs_f2fs
def test_a_pruned_version_near_the_path_limit_off_a_pool_is_removed(monkeypatch):
	# E3's control, the vault on one f2fs loop off a pool: rm -rf reaches any depth through folder handles, so 0.55.8 removes the pruned version
	# and the leftover, with no line, staging empty and the space back, and this passes there, as on 886f027 (reasoned, not run): off a pool the
	# leftover goes by its own name, with no rename. FAILS on 5913a03 (reasoned, not run): its empty_staging() renames any folder named longer
	# than 6 characters before its rm, off a pool as well, so the shared helper's no-rename assertion (off a pool) fails on the leftover
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='pool-writer-', dir=SCRATCH)
	try:
		with LoopImage(os.path.join(root, 'a'), 256, mount_point=os.path.join(root, 'vault')):
			a_pruned_version_near_the_limit_is_removed(root, [os.path.join(root, 'vault')], monkeypatch)
	finally:
		shutil.rmtree(root)


# deeper than the four folders whose handles rm keeps on its way down: past them it climbs back out of a folder by '..', and checks that
# '..' is the folder it came from by its number
CHAIN_DEPTH = 12


# a pool whose caches hold 10 s, not mergerfs's 1 s: no flush between a look, a rename and an rm can outlast them
CACHED_POOL_OPTIONS = MERGERFS_OPTIONS + ',cache.attr=10,cache.entry=10'


def chain_looked_at(top):
	'''A chain of CHAIN_DEPTH folders under top, made, a file f at its end holding x; each folder down it looked at through the pool, as a batch writing into the version, or a restore reading it, does. The chain's names.'''
	chain = [f'd{i}' for i in range(CHAIN_DEPTH)]
	os.makedirs(os.path.join(top, *chain))
	with open(os.path.join(top, *chain, 'f'), 'w') as f:
		f.write('x')
	for depth in range(1, CHAIN_DEPTH + 1):
		os.lstat(os.path.join(top, *chain[:depth]))
	return chain


def logged(monkeypatch):
	'''Each line the daemon logs from now on, a list filled as they come; they are logged too.'''
	lines = []
	real_log = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (lines.append(message), real_log(path, message, **kwargs))[1])
	return lines


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('door', ['prune', 'leftover'])
def test_a_deep_folder_looked_at_through_a_pool_is_removed_at_once_after_its_rename(monkeypatch, door):
	# FAILS: on 0.55.8 the prune, at the rm through the pool of what it renamed into staging (Cannot remove
	# <vault>/job/.reverberator_staging/<the version's name>, what is left of ..., for now: rm: fts_read failed: No such file or directory),
	# the folder left (and 0.54's conversion, whose door round 0.56 removed with it); the leftover passes there,
	# as 0.55.8 removes it by its own name with no rename. In round 0.55.9 before the pool's cache was dropped (3281f15) all three fail so,
	# the leftover renamed short first (3 runs of 3 a door in the VM, the conversion's with an extended attribute on each folder); after it
	# (c587acc) all three fail so where mergerfs refuses the forget, as one before 2.41.0 does (modelled then), and fail on its write of the
	# forget where it takes it.
	# mergerfs numbers a folder by its path (inodecalc hybrid-hash, its default), so the rename gives each folder in the chain a new number,
	# while the kernel keeps the old one of each folder the look below reached for the pool's cache time; rm through the pool records that
	# one on its way down, '..' answers the new one on its way back up, and rm stops. The fix removes a staged name on each disk directly
	# (remove_staged()), where no cache of the pool's stands between rm and the folders: no line, staging empty through the pool and on each
	# disk, no forget written. Since round 0.55.9's last pass the leftover is first renamed through the pool to a
	# name used once (empty_staging(), as the prune's own rename is), so the rename after the look is through the pool at each door; the rm
	# then runs on each disk as before (expected to pass, not yet run so). That rename is not asserted here (E3's leftover half and
	# tests/test_r_scan.py assert it). The caches are held 10 s here, so no flush between the rename and the rm can outlast them: E3 on a pool
	# runs the defaults
	with exdev_pool(CACHED_POOL_OPTIONS) as pool:
		job_vault = os.path.join(pool.vault, 'job')
		staging = rv.staging_path(job_vault)
		os.makedirs(staging)
		name = 'V0--2026-12-08_00-00-00_+0000'
		# the version, or an older release's leftover in staging under the version's own name
		top = os.path.join(staging if door == 'leftover' else job_vault, name)
		chain = chain_looked_at(top)
		lines = logged(monkeypatch)
		forgets = forgets_written(monkeypatch)
		if door == 'prune':
			rv.prune_version(job_vault, rv.VaultEntry(0, top, None, 0, 0))
			assert not os.path.lexists(top)
		else:
			rv.empty_staging(job_vault)
		# no line naming staging, as E3 checks, nor one of the step's own that does not
		assert [line for line in lines if staging in line or 'Cannot remove' in line] == [] and os.listdir(staging) == []
		assert staging_left_on_disks(staging, pool.vault, pool.branches) == {} and forgets == []


# version names the rules of a link go by (vault_version_number() reads their numbers), for remove_mixed_names()'s own calls
MIXED_PREVIOUS, MIXED_TREE = 'V1--2026-01-01_00-00-00_-0800', 'V2--2026-01-02_00-00-00_-0800'


def part_on_disk(path):
	'''What a disk holds at path: a folder's files with their texts ({name: text}), or a file's text.'''
	if os.path.isdir(path) and not os.path.islink(path):
		return {name: part_on_disk(os.path.join(path, name)) for name in os.listdir(path)}
	with open(path) as f:
		return f.read()


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('staging_on', [None, 'a', 'b'], ids=['no_staging', 'staging_on_a', 'staging_on_b'])
def test_a_real_mixed_name_is_renamed_through_the_pool_then_removed(monkeypatch, staging_on):
	# FAILS: 0.55.9 makes no rename (it removed each disk's part under its own name, behind the pool).
	# pin: [staging_on_a] [staging_on_b] most likely pass on 0.56 too (by reading, not run): 0.56's remove_mixed_names() already renames
	# through the pool after makedirs(exist_ok=True); they pin the staging folder's place (round 0.56.1's final review).
	# On a real mergerfs pool of two f2fs
	# disks under the pool tests' options (category.create=pfrd), a cut batch's tree holds sub/X, a folder holding a file on disk a and a file
	# on disk b, made on the disks, beside same/, a folder on both; the version before holds nothing there, on disk a alone; the staging
	# folder is on no disk, on disk a, or on disk b (round 0.56.1 spec section 14, t20 V1: Task 20's Step 0 ran the three by hand), made there.
	# sub/X is looked at through the pool first, as an outside look (ls) makes one. remove_mixed_names() makes one os.rename through the pool
	# (recorded, passed on), from sub/X's pool path to .reverberator_staging/<32 hex>; at its first rm both parts are under that name, each on
	# its own disk (a's the folder with its file, b's the file), and each disk's rm names its own part alone; then both are gone, from each
	# disk and through the pool, sub/, same/ and the version before as they were (on disk a alone: b holds none of it, t20 V2), staging empty
	# through the pool and on each disk, no 'Cannot remove' line, and the pool still answers (mergerfs did not abort). Task 20's Step 0 ran the
	# rename alone on 2.42.0 (pfrd, ff, and epmfs and mfs with ignorepponrename true): both parts moved, the call done. Root and mergerfs only:
	# the VM gate runs it
	with exdev_pool() as pool:
		disks = [os.path.realpath(branch) for branch in pool.branches]
		a, b = (os.path.join(disk, 'job') for disk in disks)
		job_vault = os.path.join(pool.vault, 'job')
		previous, tree = os.path.join(job_vault, MIXED_PREVIOUS), os.path.join(job_vault, MIXED_TREE)
		os.makedirs(os.path.join(a, MIXED_PREVIOUS))
		if staging_on is not None:
			os.makedirs(os.path.join({'a': a, 'b': b}[staging_on], rv.STAGING_NAME))
		for disk, rel, text in ((a, 'sub/X/f', 'in-a'), (b, 'sub/X', 'file-b'), (a, 'same/x', 'x'), (b, 'same/y', 'y')):
			put_text(os.path.join(disk, MIXED_TREE), rel, text)
		kept = [snapshot_tree(os.path.join(a, MIXED_PREVIOUS))] + [snapshot_tree(os.path.join(disk, MIXED_TREE, 'same')) for disk in (a, b)]
		for rel in ('sub', 'sub/X', 'sub/X/f'):
			with contextlib.suppress(OSError):
				os.lstat(os.path.join(tree, rel))
		on_disks, through = recording_renames(monkeypatch, pool.vault, disks, through=True)
		lines = logged(monkeypatch)
		rms, at_first_rm, lock = [], [], threading.Lock()
		real_run = rv.multiCMD.run_command
		def run(command, *args, **kwargs):
			if list(command[:2]) == ['rm', '-rf']:
				# the disks' rms run side by side: the first looks at both parts before either goes
				with lock:
					if not at_first_rm and through:
						staged = os.path.relpath(through[0][1], os.path.realpath(job_vault))
						at_first_rm.append((part_on_disk(os.path.join(a, staged)), part_on_disk(os.path.join(b, staged))))
					rms.append([os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)) for path in command[2:]])
			return real_run(command, *args, **kwargs)
		monkeypatch.setattr(rv.multiCMD, 'run_command', run)
		# a guard 0.55.9's PoolGuard takes too (it has no vault=), as the VM gate runs this there first
		rv.remove_mixed_names(previous, tree, rv.PoolGuard([job_vault]))
		assert [at for at, _ in through] == [os.path.join(os.path.realpath(tree), 'sub', 'X')], through
		[(_, to)] = through
		assert os.path.dirname(to) == os.path.realpath(rv.staging_path(job_vault)) and re.fullmatch('[0-9a-f]{32}', os.path.basename(to)), through
		assert on_disks == [] and at_first_rm == [({'f': 'in-a'}, 'file-b')], at_first_rm
		staged = os.path.relpath(to, os.path.realpath(job_vault))
		assert sorted(rms) == sorted([os.path.join(disk, staged)] for disk in (a, b)), rms
		assert not os.path.lexists(os.path.join(tree, 'sub', 'X')) and not any(os.path.lexists(os.path.join(disk, MIXED_TREE, 'sub', 'X')) for disk in (a, b))
		assert os.listdir(os.path.join(tree, 'sub')) == [] and sorted(os.listdir(os.path.join(tree, 'same'))) == ['x', 'y']
		assert [snapshot_tree(os.path.join(a, MIXED_PREVIOUS))] + [snapshot_tree(os.path.join(disk, MIXED_TREE, 'same')) for disk in (a, b)] == kept
		staging = rv.staging_path(job_vault)
		assert os.listdir(staging) == [] and staging_left_on_disks(staging, pool.vault, pool.branches) == {}
		assert all(set(os.listdir(disk)) <= {MIXED_PREVIOUS, MIXED_TREE, rv.STAGING_NAME} for disk in (a, b))
		assert not os.path.lexists(os.path.join(b, MIXED_PREVIOUS))
		assert [line for line in lines if 'Cannot remove' in line] == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_batch_deleting_a_deep_folder_of_the_newest_version_just_looked_at_commits_on_a_pool(monkeypatch):
	# pin: the hand-over renames the newest version through the pool, so each of its folders gets a new number, while the kernel keeps the
	# old one of each folder looked at just before, within the pool's cache time; the batch's rm -rf of a deleted 12-deep folder in it
	# (TreeWriter.remove_queued(), through the pool) still goes, as on a pool every record keeps a copy, whose walk reads each folder of the
	# deleted one after the hand-over's rename, and the kernel asks the pool again after a read. The batch commits, the folder gone from the
	# new version and kept whole in the one before, with no error line
	with exdev_pool(CACHED_POOL_OPTIONS) as pool:
		job = create_job(pool.root)
		chain = [f'd{i}' for i in range(CHAIN_DEPTH)]
		put_text(job.monitor, os.path.join(*chain, 'f'), 'x')
		put_text(job.monitor, 's.txt', 's0')
		run_backup(job, only_sync_attributes=False)
		newest = committed_versions(job)[-1]
		for depth in range(1, CHAIN_DEPTH + 1):
			os.lstat(os.path.join(newest, *chain[:depth]))
		shutil.rmtree(os.path.join(job.monitor, chain[0]))
		errors = []
		real_log = rv.backuperTeeLogToTl
		monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: ((errors.append(message) if kwargs.get('error') else None), real_log(path, message, **kwargs))[1])
		backup_events(job, [(True, 'delete', chain[0], None)], only_sync_attributes=False)
		before, after = committed_versions(job)
		assert not os.path.lexists(os.path.join(after, chain[0]))
		with open(os.path.join(before, *chain, 'f')) as f:
			assert f.read() == 'x'
		assert errors == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_moved_folder_a_location_pattern_now_skips_is_removed_on_a_pool(monkeypatch):
	# M1 (the prune fix's re-review), run to see whether it is real: NOT REPRODUCED, 3 runs of 3 on both trees (the test VM, 2026-12-08, on
	# 5913a03 and on 618b333): a pin, which both pass. A folder moved to where a location-dependent Skip List pattern skips
	# part of it has that part removed through the pool in the same batch (delete_path(), TreeWriter.remove_queued()): in those runs
	# right after TreeWriter.rename() moved it there through the pool, since 0.56.12 right before it, at the old place; the second folder here is removed right after it (both orders pass on a real pool). The record of the move reads each folder of it first (copy_file_meta()'s
	# stat, after the hand-over), so the kernel might hold their numbers from before a rename for the pool's cache time, and the part
	# holds a 12-deep chain: an rm through the pool would stop on its way back out (rm: fts_read failed), failing the attempt. It does not (the run shows only that the
	# removal passes; reasoned why: a read after the rename refreshes the numbers, as the hand-over pin's does). The move is checked to be a rename here (no "Not renaming" warning, which a failed rename's copy fallback logs, at warning level for a rename that fails or answers EXDEV, which errors == [] cannot see, and at error level for a folder the version has none of), so a pass means
	# the removal went with a rename, not with a copy.
	# What it holds: a rename of the folder, and rms through the pool on both sides of it in one batch. What it does not: that a folder recorded whole ahead of the replay is read again after the rename, as record()
	# has it read. With such a folder not walked again it passes too, as the removal after the rename records, and so reads, its own folders first (run on a real pool, also with the whole
	# moved folder removed, a part deeper in it, and after a second move)
	with exdev_pool(CACHED_POOL_OPTIONS) as pool:
		job = create_job(pool.root)
		chain = [f'd{i}' for i in range(CHAIN_DEPTH)]
		put_text(job.monitor, os.path.join('archive', 'foo', 'build', *chain, 'f'), 'x')
		# and a folder as deep that is removed right after the move, in the same batch: the version is renamed first, and the comparison after the replay has this one removed at its new place
		put_text(job.monitor, os.path.join('archive', 'foo', 'gone', *chain, 'f'), 'g')
		put_text(job.monitor, os.path.join('archive', 'foo', 'src.c'), 's')
		os.makedirs(os.path.join(job.monitor, 'projects'))
		skip_list = rv.SkipList(job.monitor, ['projects/*/build/'])
		assert skip_list.location_dependent
		run_backup(job, only_sync_attributes=False, skip_list=skip_list)
		newest = committed_versions(job)[-1]
		for depth in range(CHAIN_DEPTH + 1):
			for folder in ('build', 'gone'):
				os.lstat(os.path.join(newest, 'archive', 'foo', folder, *chain[:depth]))
		source, target = os.path.join(job.monitor, 'archive', 'foo'), os.path.join(job.monitor, 'projects', 'foo')
		os.rename(source, target)
		shutil.rmtree(os.path.join(target, 'gone'))
		errors, lines = [], []
		real_log = rv.backuperTeeLogToTl
		monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (lines.append(message), (errors.append(message) if kwargs.get('error') else None), real_log(path, message, **kwargs))[2])
		backup_events(job, [(True, 'move', 'projects/foo', 'archive/foo'), (True, 'delete', 'projects/foo/gone', None)], only_sync_attributes=False, skip_list=skip_list)
		# the move was renamed in the version: a failed rename's copy fallback logs a warning ("Not renaming ...") that errors == [] does not see
		assert [line for line in lines if line.startswith('Not renaming')] == [] and any(line.startswith('Moved ') for line in lines), lines
		before, after = committed_versions(job)
		assert not os.path.lexists(os.path.join(after, 'projects', 'foo', 'build')) and not os.path.lexists(os.path.join(after, 'projects', 'foo', 'gone'))
		assert os.path.isfile(os.path.join(after, 'projects', 'foo', 'src.c'))
		with open(os.path.join(before, 'archive', 'foo', 'build', *chain, 'f')) as f:
			assert f.read() == 'x'
		with open(os.path.join(before, 'archive', 'foo', 'gone', *chain, 'f')) as f:
			assert f.read() == 'g'
		assert errors == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_vault_started_over_by_hand_on_a_real_pool_loses_current_version_on_each_disk(monkeypatch):
	# FAILS: on 0.56.1 at the first state's refusal, the sixth text's wording (0.56.1's says "Nothing in the vault is changed" and ends
	# "which lets the job start at V0"; this round's says "is removed" and ends naming the next attempt): run in the test VM in Task 19's
	# session B (0.56.1's module under ce795e6's tests), its first failure there; on ce795e6 it passed, 20 of 20. Past that point,
	# reasoned from the code, not run: on 0.56.1 (and on round 0.56.2 before spec 3) the link stays on the disk the commit's swap wrote,
	# with no line, so the WARNING's count would read 0, and the second state's refusal is not raised there either ('DID NOT RAISE').
	# Spec 3, the VM test, P2's shape on a real mergerfs pool (real_pool(): two f2fs disks, pfrd): V0 and V1 backed up, current_version on exactly one disk (the commit's own swap, asserted); every
	# version folder and change list removed by hand through the pool, current_version left; a fresh daemon. The scan refuses with the
	# sixth text, both disks' job folders as they were (each folder's own entry too; the database and its journal aside); its way out
	# taken (the vault database moved aside, keeping it, and an empty file made in its place): the scan reads no version, logs the pool's
	# WARNING once ("Removing <job vault>/current_version: it names V1..., and no version of <job vault> shows, which a disk out of the
	# pool's list can hide"), and leaves no current_version on either disk nor through the pool, which its forget (Task 5's review: a look
	# through the pool within its cache time, about a second, would show the link behind it otherwise; reasoned, not run) has dropped. Then
	# a second state: a link naming V1 made on the first disk and a regular file named current_version on the second (the pool shows the
	# first's): the scan refuses with no_link_error()'s line naming the second disk's path, the first disk's link untouched. Root and
	# mergerfs only: the VM gate runs it
	from tests.test_r_scan import folder_of, no_version_folder_on_a_pool, two_versions as two_backed_up, untouched
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		disks = rv.read_pool_branches(job.vault)
		two_backed_up(job)
		v1 = os.path.basename(folder_of(job, 1))
		places = [os.path.join(disk, job.job_name, 'current_version') for disk in disks]
		assert [os.path.lexists(place) for place in places].count(True) == 1 and os.readlink(os.path.join(vault, 'current_version')) == v1
		# the two committed backups left no private folder (a change list placed at its name has none), so the names starting with V (the version
		# folders and their change lists) are all the vault holds of them
		assert not [name for name in os.listdir(vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
		for name in os.listdir(vault):
			path = os.path.join(vault, name)
			if name.startswith('V'):
				shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)
		rv.VAULTS_WITH_VERSIONS.clear()
		def but_the_database(disk):
			folder = os.path.join(disk, job.job_name)
			return {rel: seen for rel, seen in untouched(folder).items() if not rel.startswith(rv.MANIFEST_FILE_NAME)} if os.path.isdir(folder) else None
		before = [but_the_database(disk) for disk in disks]
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		assert refused.value.reason == no_version_folder_on_a_pool(vault, v1) and not refused.value.permanent
		assert [but_the_database(disk) for disk in disks] == before
		database = os.path.join(vault, rv.MANIFEST_FILE_NAME)
		shutil.move(database, os.path.join(root, 'kept database'))
		open(database, 'x').close()
		lines = logged(monkeypatch)
		info = rv.get_vault_info(vault)
		warning = f"Removing {os.path.join(vault, 'current_version')}: it names {v1}, and no version of {vault} shows, which a disk out of the pool's list can hide"
		assert lines.count(warning) == 1, lines
		assert info.vault_info_dict == {} and info.tree is None
		assert not any(os.path.lexists(place) for place in places) and not os.path.lexists(os.path.join(vault, 'current_version'))
		# the second state, made on the disks
		for disk in disks:
			os.makedirs(os.path.join(disk, job.job_name), exist_ok=True)
		os.symlink(v1, places[0])
		with open(places[1], 'x') as f:
			f.write(v1)
		before = [untouched(os.path.join(disk, job.job_name)) for disk in disks]
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		assert refused.value.reason == f"{places[1]} is no link, which the daemon's own never is: it is left as it is (move it away, and the next attempt goes on, or names what is next)"
		assert os.readlink(places[0]) == v1 and [untouched(os.path.join(disk, job.job_name)) for disk in disks] == before


def in_place_on_a_real_pool(pool, tmp_path):
	"""
	Round 0.56.2, spec section 5, Task 2 item 2's shape: a folder mon/proj on the pool, a.txt written on disk a and b.txt on disk b, V0 backed up
	from the pool, then a.txt changed and new.txt made through it (pfrd puts new.txt on either disk). The restore --in-place of V0 would move one
	disk's part aside, or the writable disks' parts, and answer done, where the pool's rename policy picks one disk or a disk is read-only. The
	monitored folder is on the pool, the vault off it. Returns (the job, whose monitored folder is mon on the pool; the folder the restore
	builds as its target, mon/proj on the pool's real path; what is there, {name: text} as the pool shows it).
	"""
	job = create_job(str(tmp_path))._replace(monitor=os.path.join(pool.vault, 'mon'))
	for disk, name, text in ((pool.branches[0], 'a.txt', 'a-v0'), (pool.branches[1], 'b.txt', 'b-v0')):
		os.makedirs(os.path.join(disk, 'mon', 'proj'), exist_ok=True)
		with open(os.path.join(disk, 'mon', 'proj', name), 'w') as f:
			f.write(text)
	run_backup(job)
	write_rule(job)
	put_text(job.monitor, 'proj/a.txt', 'a-now')
	put_text(job.monitor, 'proj/new.txt', 'new-now')
	return job, os.path.join(os.path.realpath(job.monitor), 'proj'), {'a.txt': 'a-now', 'b.txt': 'b-v0', 'new.txt': 'new-now'}


def refused_then_restored_whole(job, target, there, tmp_path, capsys, refusal, fix):
	"""
	The restore --in-place of V0 refused with the line refusal, exit 1 and no output beside it, nothing moved (no folder moved aside, the folder
	whole through the pool, each disk's part where it was); then fix() makes the pool right as the line says, and the same restore exits 0
	with one folder moved aside holding all of what was there, and the folder restored (Task 2 item 2's run: epall before the first restore).
	"""
	from tests.test_restore import restore as run_restore, tree
	def asides():
		return sorted(name for name in os.listdir(os.path.dirname(target)) if name.startswith('proj.before-restore-'))
	parts = [tree(os.path.join(disk, 'mon', 'proj')) for disk in job_branches(job)]
	# the disks hold the folder's three files between them (tree() of a folder that is not there is {}, which would make the comparison below pass for any state)
	assert sorted(name for part in parts for name in part) == sorted(there)
	code, out, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), '--in-place', '--version', '0')
	assert err == refusal
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert asides() == [] and tree(target) == there
	assert [tree(os.path.join(disk, 'mon', 'proj')) for disk in job_branches(job)] == parts
	fix()
	code, out, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), '--in-place', '--version', '0')
	[name] = asides()
	aside = os.path.join(os.path.dirname(target), name)
	assert (code, out, err) == (0, f'Moved {target} aside to {aside}\nRestored 3 entries (8 B) from V0 to {target}\n', '')
	assert tree(aside) == there and tree(target) == {'a.txt': 'a-v0', 'b.txt': 'b-v0'}


def job_branches(job):
	"""The disks of the pool the job's monitored folder is on (read from the pool itself)."""
	return rv.read_pool_branches(os.path.dirname(job.monitor))


@pytest.mark.privileged
@needs_mergerfs
def test_in_place_restore_on_a_real_pool_whose_rename_policy_picks_one_disk(tmp_path, capsys):
	# FAILS: 0.56.1 says "taken meanwhile" (<target> was taken meanwhile, right after what was there was moved aside to <aside>: ...), as
	# Task 2 item 2's run showed in the test VM (2026-12-17, mergerfs 2.42.0, func.rename=epmfs over two disks), and with category.action set
	# to epall after that split, run again it moved the rest aside under a second name, two folders, neither whole; 9e8215c moves one disk's
	# part and says its long line after it; 907c45d's frame ended "put the pool right as that says". From the design check of that
	# line, the restore asks the pool before it moves the folder, as the job vault's wait does (refuse_pool_split()): it judges rename's own policy by the
	# wait's rule (the wait judges category.action and names no policy of rename's), in the restore's frame, naming the pool and its way out (round 0.56.3:
	# before a version is picked the move alone is known);
	# nothing moved; the way out as the line gives it (the setfattr); then the same restore exits 0 with one folder moved aside holding all of what
	# was there (as the run recorded in docs/progress/r0562.md showed with epall set before its first restore; this test refuses under epmfs first
	# and sets epall after that refusal). Not run in the container. Run in the test VM, 2026-12-20 (Task 19 step 3): on 0.56.1 it fails as above
	# ("taken meanwhile"); on the branch (c94a676's code and tests, reverted after by 345fe8f) 20 runs of 20, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 4b),
	# those runs with category.action's list in the refusal, where round 0.56.3 names rename's policy
	from tests.test_restore_pool import rename_policy_refusal
	with exdev_pool(f'{MERGERFS_OPTIONS},func.rename=epmfs') as pool:
		job, target, there = in_place_on_a_real_pool(pool, tmp_path)
		control = os.path.join(os.path.realpath(pool.vault), rv.MERGERFS_CONTROL_FILE)
		policy = rv.read_pool_option(pool.vault, 'func.rename')
		assert policy == 'epmfs', policy
		def fix():
			subprocess.run(['setfattr', '-n', 'user.mergerfs.category.action', '-v', 'epall', control], check=True)
		refused_then_restored_whole(job, target, there, tmp_path, capsys, rename_policy_refusal(target, os.path.realpath(pool.vault), policy), fix)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('how', ['remount', 'mode'], ids=['by_remount', 'by_mode'])
def test_in_place_restore_on_a_real_pool_with_a_read_only_disk(how, tmp_path, capsys):
	# FAILS: on 0.56.1, whose restore moves disk a's part aside (mergerfs's action policies pass over a disk mounted read-only, under the
	# default epall the rename then moves the writable disks' parts and answers done: docs/deps.md, run on 2.42.0 for the daemon's renames with
	# a remounted disk; a disk listed RO is passed over by mergerfs's docs) and says "taken meanwhile" (run in the test VM, 2026-12-20, both
	# cases), and on 9e8215c, which says its long line after the move, naming no disk. Round 0.56.2, spec section 5:
	# the monitored folder mon/proj on a pool under mergerfs's default action policies (epall), disk b made read-only by a remount, or by its
	# mode RO in the pool's list. The restore --in-place of V0 asks the pool first (pool_state() with vault, the job vault's wait's look): refused
	# with the wait's reason for disk b in the restore's frame, with its way out, nothing moved; b writable again (the policy being epall
	# already: no setfattr); then the same restore exits 0 with one folder moved aside holding all of what was there. Not run in the container.
	# Run in the test VM, 2026-12-20 (Task 19 step 3): on the branch (c94a676's code and tests, reverted after by 345fe8f) 20 runs of 20 in each case, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 4b), the remount and the
	# mode set back each ending in exit 0 with one folder moved aside holding all of it
	from tests.test_restore_pool import read_only_refusal
	with exdev_pool() as pool:
		job, target, there = in_place_on_a_real_pool(pool, tmp_path)
		b = os.path.realpath(pool.branches[1])
		assert rv.read_pool_option(pool.vault, 'category.action') == 'epall'
		make_read_only(pool, pool.branches[1], how)
		def fix():
			make_read_only(pool, pool.branches[1], how, False)
		refused_then_restored_whole(job, target, there, tmp_path, capsys, read_only_refusal(target, os.path.realpath(pool.vault), b), fix)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('kind', ['link', 'node'])
@pytest.mark.parametrize('beside', ['a_one_disk_rename', 'a_read_only_disk'])
def test_in_place_of_a_link_or_a_node_on_two_disks_of_a_real_pool_loses_nothing(kind, beside, tmp_path, capsys):
	# FAILS: 0.56.2 refuses the restore, a link's by the folder it is in, a node's by its own path. Round 0.56.3, spec D4: a link, or a character device node,
	# on both disks of the pool, as a create policy of all or epall puts it, under a rename policy that picks one disk (func.rename=epmfs), or beside a disk
	# remounted read-only. The first restore --in-place of V0 moves one disk's copy aside, finds the other's at the name, and says so and to run the restore
	# again, exit 1; the same restore again moves that one aside too and exits 0, each disk's old copy under a name aside and V0's in place.
	# [a_read_only_disk] The run after the first ends at the read-only disk's own error, exit 1, until it is writable again. By mergerfs's docs and the
	# stand-in's run (tests/test_restore_pool.py): not run in the container
	from tests.test_restore import restore as run_restore
	def put(path, now):
		if kind == 'link':
			os.symlink('/nowhere-now' if now else '/nowhere-v0', path)
		else:
			os.mknod(path, stat.S_IFCHR | 0o600, os.makedev(1, 5 if now else 3))
	def is_now(path):
		return os.readlink(path) == '/nowhere-now' if kind == 'link' else os.lstat(path).st_rdev == os.makedev(1, 5)
	with exdev_pool(f'{MERGERFS_OPTIONS},func.rename=epmfs' if beside == 'a_one_disk_rename' else MERGERFS_OPTIONS) as pool:
		job = create_job(str(tmp_path))._replace(monitor=os.path.join(pool.vault, 'mon'))
		places = [os.path.join(disk, 'mon', 'proj') for disk in pool.branches]
		for place in places:
			os.makedirs(place)
			put(os.path.join(place, 'entry'), False)
		run_backup(job)
		write_rule(job)
		for place in places:
			os.unlink(os.path.join(place, 'entry'))
			put(os.path.join(place, 'entry'), True)
		# past the time the kernel keeps what the pool showed (cache.entry and cache.attr, 1 s)
		time.sleep(1.5)
		if beside == 'a_read_only_disk':
			make_read_only(pool, pool.branches[1], 'remount')
		target = os.path.join(os.path.realpath(job.monitor), 'proj', 'entry')
		argv = (os.path.join(job.monitor, 'proj', 'entry'), '--in-place', '--version', '0')
		def asides():
			return [sorted(name for name in os.listdir(place) if name.startswith('entry.before-restore-')) for place in places]
		code, out, err = run_restore(tmp_path, capsys, *argv)
		assert code == rv.EXIT_COMMAND_FAILED and f'{target} appeared while restoring; left untouched; run the restore again to move that aside too' in err, (code, out, err)
		split = asides()
		# one disk's copy went aside, the other's is at the name still
		assert sorted(len(names) for names in split) == [0, 1] and (beside == 'a_one_disk_rename' or split[1] == []), split
		[kept] = [place for place, names in zip(places, split) if not names]
		assert is_now(os.path.join(kept, 'entry')) and is_now(target)
		if beside == 'a_read_only_disk':
			code, out, err = run_restore(tmp_path, capsys, *argv)
			assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and err.startswith(f'Cannot move {target} aside: [Errno {errno.EROFS}] '), (code, out, err)
			assert asides() == split
			make_read_only(pool, pool.branches[1], 'remount', False)
		code, out, err = run_restore(tmp_path, capsys, *argv)
		assert (code, err) == (0, ''), (code, out, err)
		assert [len(names) for names in asides()] == [1, 1] and not is_now(target)
		assert all(is_now(os.path.join(place, name)) for place, names in zip(places, asides()) for name in names)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('way', ['mounted', 'taken_out'])
def test_a_restore_onto_a_real_pool_with_a_disk_not_mounted_is_refused_and_each_way_out_ends_it(way, tmp_path, capsys):
	# FAILS: 0.56.2 exits 0, its files on disk a or in b's bare mount point, as pfrd draws (run for the spec in the test VM, 2026-12-21, on default policies).
	# Round 0.56.3, spec D8: a pool of two f2fs disks, disk b unmounted and named by fstab (its bare mount point is on REVERB_SCRATCH's filesystem,
	# which is not the root filesystem, where a pool's disk is told without fstab). A folder and a file restored to a destination on the pool are refused,
	# nothing made on either disk; then b mounted again, or the command the text prints in parentheses run as printed, by sh, which takes b out of
	# the list; and the same two restores exit 0, every file on a disk that is mounted. Not run in the container
	from tests.test_restore import restore as run_restore, tree
	from tests.test_restore_pool import branches_text
	with exdev_pool() as pool:
		job = create_job(str(tmp_path))
		seed_monitor(job, {'proj/a.txt': 'a-v0', 'proj/sub/b.txt': 'b-v0'})
		run_backup(job)
		write_rule(job)
		a, b = pool.branches
		for disk in (a, b):
			os.mkdir(os.path.join(disk, 'out'))
		listed = rv.read_pool_branches(pool.vault)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		subprocess.run(['umount', b], check=True)
		write_fstab(b)
		restores = [(os.path.join(job.monitor, rel), os.path.join(out, os.path.basename(rel))) for rel in ('proj', 'proj/a.txt')]
		for path, target in restores:
			text = branches_text(target, os.path.realpath(pool.vault), listed[1:])
			assert run_restore(tmp_path, capsys, path, out, '--version', '0') == (rv.EXIT_COMMAND_FAILED, '', text)
			assert os.listdir(b) == [] and os.listdir(os.path.join(a, 'out')) == []
		if way == 'mounted':
			pool.disks[1].mount()
		else:
			[command] = re.findall(r'\((setfattr [^)]*)\)', text)
			subprocess.run(['sh', '-c', command], check=True)
			assert rv.read_pool_branches(pool.vault) == listed[:1]
		for path, target in restores:
			code, said, err = run_restore(tmp_path, capsys, path, out, '--version', '0')
			assert (code, err) == (0, ''), (code, said, err)
		found = {'a.txt': 'a-v0', 'proj/': None, 'proj/a.txt': 'a-v0', 'proj/sub/': None, 'proj/sub/b.txt': 'b-v0'}
		assert tree(out) == found
		held = [tree(os.path.join(disk, 'out')) for disk in (a, b)]
		assert {**held[0], **held[1]} == found
		assert way == 'mounted' or (held[0] == found and os.listdir(b) == [])


# V0's folders in the tests below: a mode, an owner, a group and a time of its own for each
FOLDERS_GIVEN = {'': (0o751, 1238, 1239, 1_650_000_000), 'proj': (0o750, 1236, 1237, 1_700_000_000), 'proj/sub': (0o710, 1234, 1235, 1_600_000_000)}


def folders_backed_up(job):
	"""V0 of proj/a.txt and proj/sub/b.txt, the monitored folder and each folder in it as FOLDERS_GIVEN says, with an attribute that names it; the job's rule written."""
	seed_monitor(job, {'proj/a.txt': 'a-v0', 'proj/sub/b.txt': 'b-v0'})
	for rel, (mode, uid, gid, mtime) in sorted(FOLDERS_GIVEN.items(), reverse=True):
		place = os.path.join(job.monitor, rel)
		os.setxattr(place, 'user.of', b'of ' + rel.encode())
		os.chown(place, uid, gid)
		os.chmod(place, mode)
		os.utime(place, (mtime, mtime))
	run_backup(job)
	write_rule(job)


def folders_wrong(tops, rels):
	"""Each folder rels[rel] below one of tops that has not what FOLDERS_GIVEN gives rel: [(the folder, what it has)], every one read before any is judged."""
	def has(place):
		st = os.lstat(place)
		return (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, int(st.st_mtime)), os.getxattr(place, 'user.of')
	found = [(os.path.normpath(os.path.join(top, below)), rel) for top in tops for rel, below in rels.items()]
	read = [(place, rel, has(place)) for place, rel in found]
	return [(place, held) for place, rel, held in read if held != (FOLDERS_GIVEN[rel], b'of ' + rel.encode())]


@pytest.mark.privileged
@needs_mergerfs
def test_a_folder_restored_onto_a_real_pool_whose_action_policies_pick_one_disk_is_handed_over_on_each_disk(tmp_path, capsys, monkeypatch):
	# FAILS: 0.56.2 exits 0, one disk's part of the folder left at the restore's own mode 0700, which the pool shows where that disk is the first listed (run
	# for the spec in the test VM, 2026-12-21, category.action=epmfs). Round 0.56.3, spec D5: a pool of two f2fs disks with category.action=epmfs, and func.mkdir=all,
	# so each folder is made on both disks whatever the create policy draws. A folder restored to a destination on it exits 0 with no word, and the pool, read
	# at once (its answer to the restore's last calls is a fresh look at a disk's part, by its source), and each disk have the mode, owner, time and attribute
	# of V0's folders. Not run in the container
	from tests.test_restore import restore as run_restore, tree
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all,category.action=epmfs') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		held = [os.path.join(disk, 'out') for disk in pool.branches]
		for place in held:
			os.mkdir(place)
		real = os.path.realpath(pool.vault)
		assert [rv.read_pool_option(real, f'func.{name}') for name in ('setxattr', 'chmod', 'utimens', 'chown')] == ['epmfs'] * 4
		out = os.path.join(real, 'out')
		# the pool is looked at right before the first part's call, so the kernel holds the restore's own mode when the parts are handed over, and read again at once
		hand_over, before = rv.hand_over_folders, []
		def handing(*args, **kwargs):
			before.extend(stat.S_IMODE(os.lstat(os.path.join(out, rel)).st_mode) for rel in ('proj', 'proj/sub'))
			return hand_over(*args, **kwargs)
		monkeypatch.setattr(rv, 'hand_over_folders', handing)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
		wrong = folders_wrong([out, *held], {'proj': 'proj', 'proj/sub': 'proj/sub'})
		assert (code, err, wrong) == (0, '', []), (code, said, err, wrong)
		assert tree(out) == {'proj/': None, 'proj/a.txt': 'a-v0', 'proj/sub/': None, 'proj/sub/b.txt': 'b-v0'}


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('given', [1, 2, 3], ids=['one_part', 'both_parts', 'the_pool_too'])
def test_accept_after_a_restore_cut_among_a_folders_disks_of_a_real_pool_hands_every_part_over(given, tmp_path, capsys):
	# FAILS: on 0.56.2 a folder has one hand-over, through the pool. Round 0.56.3, spec D5: the restore is killed once proj/sub was handed over on so many of its disks
	# (then through the pool): --accept passes over a folder the pool shows with its owner, so the first listed disk's part, which the pool shows, is handed over last
	# of the disks', and the accept leaves no disk's part behind. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	class Killed(BaseException):
		pass
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all,category.action=epmfs') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		held = [os.path.join(disk, 'out') for disk in pool.branches]
		for place in held:
			os.mkdir(place)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		argv = (os.path.join(job.monitor, 'proj'), out, '--version', '0')
		left, restore_folder_meta = [given], rv.restore_folder_meta
		def killed(*args, **kwargs):
			reason = restore_folder_meta(*args, **kwargs)
			left[0] -= 1
			if left[0] == 0:
				raise Killed
			return reason
		with pytest.MonkeyPatch.context() as cut:
			cut.setattr(rv, 'restore_folder_meta', killed)
			with pytest.raises(Killed):
				run_restore(tmp_path, capsys, *argv)
		assert [os.lstat(os.path.join(place, 'proj', 'sub')).st_uid for place in held] == [0 if given == 1 else 1234, 1234]
		# past the time the kernel keeps what the pool showed (cache.attr, 1 s)
		time.sleep(1.5)
		code, said, err = run_restore(tmp_path, capsys, *argv, '--accept')
		wrong = folders_wrong([out, *held], {'proj': 'proj', 'proj/sub': 'proj/sub'})
		assert (code, err, wrong) == (0, '', []), (code, said, err, wrong)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('form', ['picked_up', 'accepted'])
def test_an_unfinished_restore_on_a_real_pool_beside_a_disk_remounted_read_only_is_refused_until_it_is_writable(form, tmp_path, capsys):
	# FAILS: 0.56.2 exits 0, the read-only disk's part left at 0700 and root. Round 0.56.3, spec D5: an unfinished restore's folder on both f2fs disks of a pool (func.mkdir=all),
	# its marker on disk b, which is remounted read-only: refused with b's own error, no way to take b out of the pool named, as the marker would go with it, nothing
	# copied, the marker kept; b writable again, the same restore exits 0 and the pool and each disk have the mode, owner, time and attribute of V0's folders. Not run
	# in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore, tree
	from tests.test_restore_pool import takes_no_change_text
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		held = [os.path.join(os.path.realpath(disk), 'out') for disk in pool.branches]
		for place in held:
			os.mkdir(place)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		target = os.path.join(out, 'proj')
		os.mkdir(target, 0o700)
		[v0] = rv.list_versions(job.job_vault)
		rv.write_restore_marker(target, job.job_name, 'proj', v0, made=True, new=True)
		assert [stat.S_IMODE(os.lstat(os.path.join(place, 'proj')).st_mode) for place in held] == [0o700, 0o700]
		marker = os.path.join(held[1], 'proj', rv.RESTORE_MARKER_NAME)
		if not os.path.lexists(marker):
			# pfrd draws the disk by free space: where it drew a, the marker is moved onto b, as its rename would have left it there
			shutil.move(os.path.join(held[0], 'proj', rv.RESTORE_MARKER_NAME), marker)
			time.sleep(1.5)
		argv = (os.path.join(job.monitor, 'proj'), out, '--version', '0', *(['--accept'] if form == 'accepted' else []))
		make_read_only(pool, pool.branches[1], 'remount')
		pooled = os.path.realpath(pool.vault)
		text = takes_no_change_text(os.path.join(held[1], 'proj'), target, errno.EROFS, pooled, rv.read_pool_branches(pooled)[1], marker=True)
		assert run_restore(tmp_path, capsys, *argv) == (rv.EXIT_COMMAND_FAILED, '', text)
		assert os.listdir(target) == [rv.RESTORE_MARKER_NAME]
		make_read_only(pool, pool.branches[1], 'remount', False)
		code, said, err = run_restore(tmp_path, capsys, *argv)
		wrong = folders_wrong([out, *held], {'proj': 'proj'} if form == 'accepted' else {'proj': 'proj', 'proj/sub': 'proj/sub'})
		assert (code, err, wrong) == (0, '', []), (code, said, err, wrong)
		assert tree(target) == ({} if form == 'accepted' else {'a.txt': 'a-v0', 'sub/': None, 'sub/b.txt': 'b-v0'})


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('form', ['first_run', 'picked_up', 'accepted'])
def test_a_whole_job_restored_onto_a_real_pool_beside_a_read_only_disk_listed_first_goes_on_with_one_warning(form, tmp_path, capsys):
	# FAILS: 0.56.2 exits 0 with no word. Round 0.56.3, spec D5: disk a, the first listed, is read-only and holds the empty monitored folder alone, 0755 and root's: the whole
	# job restored in place, an unfinished one picked up, and one accepted, exit 0 with the one warning that names a's folder, which the pool shows; what is
	# restored is on disk b, its folders as V0 has them. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore, tree
	with exdev_pool() as pool:
		job = create_job(str(tmp_path))._replace(monitor=os.path.join(pool.vault, 'mon'))
		a, b = [os.path.join(os.path.realpath(disk), 'mon') for disk in pool.branches]
		for place in (a, b):
			os.mkdir(place)
		folders_backed_up(job)
		for place in (a, b):
			shutil.rmtree(place)
			os.mkdir(place, 0o755 if place == a or form == 'first_run' else 0o700)
		make_read_only(pool, pool.branches[0], 'remount')
		# past the time the kernel keeps what the pool showed (cache.entry and cache.attr, 1 s)
		time.sleep(1.5)
		target = os.path.realpath(job.monitor)
		if form != 'first_run':
			[v0] = rv.list_versions(job.job_vault)
			rv.write_restore_marker(target, job.job_name, '', v0)
		code, said, err = run_restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes', *(['--accept'] if form == 'accepted' else []))
		assert code == 0, (code, said, err)
		assert [line for line in err.splitlines() if not line.startswith('Restoring the whole job into ')] == [
			f"WARNING .: restored without all of its metadata: [Errno {errno.EROFS}] {os.strerror(errno.EROFS)}: '{a}'"], err
		assert folders_wrong([b], {'': ''} if form == 'accepted' else {rel: rel for rel in FOLDERS_GIVEN}) == []
		assert tree(target) == tree(b) == ({} if form == 'accepted' else {'proj/': None, 'proj/a.txt': 'a-v0', 'proj/sub/': None, 'proj/sub/b.txt': 'b-v0'})
		assert os.listdir(a) == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_part_made_on_a_disk_of_a_real_pool_while_a_folder_is_copied_is_handed_over(tmp_path, capsys, monkeypatch):
	# the pool's default create policy (pfrd) draws the disk of each file: a part of the restored folder that appears on the other disk during the copy, as a
	# create there would clone it, is handed over with the rest, under an action policy that picks one disk, so the calls on the part itself alone reach it.
	# Not run in the container
	from tests.test_restore import restore as run_restore
	with exdev_pool(f'{MERGERFS_OPTIONS},category.action=epmfs') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		held = [os.path.join(os.path.realpath(disk), 'out') for disk in pool.branches]
		for place in held:
			os.mkdir(place)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		finish = rv.finish_restore_copies
		def finishing(*args):
			for place in held:
				if not os.path.isdir(os.path.join(place, 'proj')):
					os.mkdir(os.path.join(place, 'proj'), 0o700)
			return finish(*args)
		monkeypatch.setattr(rv, 'finish_restore_copies', finishing)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
		wrong = folders_wrong([out, *held], {'proj': 'proj'})
		assert (code, err, wrong) == (0, '', []), (code, said, err, wrong)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('whose', ['a_part', 'a_folder_above'])
def test_a_restore_on_a_real_pool_refuses_what_another_user_could_change_on_the_second_disk(whose, tmp_path, capsys):
	# FAILS: 0.56.2 restores. The pool shows the first disk's folder, root's: on the second, the target's part of an unfinished restore, or the folder above the
	# target, is another user's (uid 65534): refused before anything is copied. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		held = [os.path.join(os.path.realpath(disk), 'out') for disk in pool.branches]
		for place in held:
			os.mkdir(place)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		target = os.path.join(out, 'proj')
		if whose == 'a_part':
			os.mkdir(target, 0o700)
			[v0] = rv.list_versions(job.job_vault)
			rv.write_restore_marker(target, job.job_name, 'proj', v0, made=True, new=True)
			named = os.path.join(held[1], 'proj')
			text = f'{named}, what {target} is on a disk of its pool, belongs to uid 65534: not restoring into it.'
		else:
			named = held[1]
			text = f'another user can change {named}'
		os.chown(named, 65534, 65534)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
		assert code != 0 and text in err, (code, said, err)
		assert not os.path.exists(target) or os.listdir(target) == [rv.RESTORE_MARKER_NAME]


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('first', ['writable', 'read_only'])
def test_a_whole_job_restored_onto_a_real_pool_whose_roots_others_can_write(first, tmp_path, capsys, monkeypatch):
	# both disks' monitored roots 0777, a chmod through the pool picking one disk (func.chmod=epmfs). Both disks writable: each part is made private itself and the
	# restore goes on. The first listed read-only: the pool shows its open mode, refused with nothing copied. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore, tree
	with exdev_pool(f'{MERGERFS_OPTIONS},func.chmod=epmfs') as pool:
		job = create_job(str(tmp_path))._replace(monitor=os.path.join(pool.vault, 'mon'))
		a, b = [os.path.join(os.path.realpath(disk), 'mon') for disk in pool.branches]
		for place in (a, b):
			os.mkdir(place)
		folders_backed_up(job)
		for place in (a, b):
			shutil.rmtree(place)
			os.mkdir(place)
			os.chmod(place, 0o777)
		if first == 'read_only':
			make_read_only(pool, pool.branches[0], 'remount')
		# past the time the kernel keeps what the pool showed (cache.entry and cache.attr, 1 s)
		time.sleep(1.5)
		target, finish, during = os.path.realpath(job.monitor), rv.finish_restore_copies, []
		monkeypatch.setattr(rv, 'finish_restore_copies', lambda *args: during.append([stat.S_IMODE(os.lstat(root).st_mode) for root in (a, b)]) or finish(*args))
		code, said, err = run_restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
		if first == 'read_only':
			assert code == rv.EXIT_COMMAND_FAILED and f'Not restoring into {target}: other users can write to {a},' in err, (code, said, err)
			assert os.listdir(a) == os.listdir(b) == during == [] and stat.S_IMODE(os.lstat(b).st_mode) == 0o777
		else:
			assert code == 0 and during and all(modes == [0o700, 0o700] for modes in during), (code, said, err, during)
			assert tree(target) == {'proj/': None, 'proj/a.txt': 'a-v0', 'proj/sub/': None, 'proj/sub/b.txt': 'b-v0'}


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('rel', ['proj', 'proj/a.txt'], ids=['a_folder', 'a_file'])
def test_a_restore_below_a_sticky_folder_of_a_real_pool_that_a_disk_lacks_is_refused(rel, tmp_path, capsys):
	# FAILS: 0.56.2 restores. tmp (1777) and tmp/out on the first disk alone: mergerfs makes tmp on the second with that mode for a file its create policy puts there,
	# and any user can then put a link at tmp/out there, which the restore's copies would go through. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	with exdev_pool() as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		sticky = os.path.join(os.path.realpath(pool.branches[0]), 'tmp')
		os.makedirs(os.path.join(sticky, 'out'))
		os.chmod(sticky, 0o1777)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, rel), os.path.join(os.path.realpath(pool.vault), 'tmp', 'out'), '--version', '0')
		assert code != 0 and f'another user can change {sticky};' in err, (code, said, err)
		assert os.listdir(os.path.join(sticky, 'out')) == [] and os.listdir(pool.branches[1]) in ([], ['lost+found'])


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('form', ['picked_up', 'accepted'])
@pytest.mark.parametrize('mode', [0o777, 0o755], ids=['open_to_all', 'roots_0755'])
def test_an_unfinished_restore_on_a_real_pool_with_an_open_part_that_holds_a_link_is_refused(form, mode, tmp_path, capsys):
	# FAILS: 0.56.2 takes the part of a disk that was out during the first run, with the link another user (uid 65534) put in it, and gives what the link leads to the
	# folder's mode and owner. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		a, b = [os.path.join(os.path.realpath(disk), 'out') for disk in pool.branches]
		for place in (a, b):
			os.mkdir(place)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		target, part = os.path.join(out, 'proj'), os.path.join(b, 'proj')
		os.mkdir(target, 0o700)
		[v0] = rv.list_versions(job.job_vault)
		# the disk whose part holds the link was out when this restore began
		rv.write_restore_marker(target, job.job_name, 'proj', v0, made=True, new=True, disks=rv.read_pool_branches(pool.vault)[:1])
		os.mkdir(os.path.join(a, 'proj', 'sub'), 0o700)
		elsewhere = tmp_path / 'elsewhere'
		elsewhere.mkdir(mode=0o755)
		os.symlink(elsewhere, os.path.join(part, 'sub'))
		os.lchown(os.path.join(part, 'sub'), 65534, 65534)
		# [roots_0755] a disk's old folder is most often root's 0755: not open to others' writes, and holding what users own
		os.chmod(part, mode)
		before = os.lstat(elsewhere)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0', *(['--accept'] if form == 'accepted' else []))
		assert code == rv.EXIT_COMMAND_FAILED and f'{part}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool' in err, (code, said, err)
		after = os.lstat(elsewhere)
		assert (after.st_mode, after.st_uid, after.st_ctime_ns) == (before.st_mode, before.st_uid, before.st_ctime_ns) and os.listdir(elsewhere) == []
		assert [stat.S_IMODE(os.lstat(place).st_mode) for place in (os.path.join(a, 'proj'), part)] == [0o700, mode]


def as_user(*command):
	'''command run as uid 65534, with no other group.'''
	return subprocess.run(command, user=65534, group=65534, extra_groups=[], capture_output=True, text=True)


def users_folder(path):
	'''A folder of uid 65534's at path, the folders above it in the pool's scratch folder searchable by that user; skips where that user cannot reach it.'''
	os.makedirs(path, exist_ok=True)
	os.chown(path, 65534, 65534)
	os.chmod(os.path.dirname(path), 0o755)
	if as_user('test', '-x', path).returncode:
		pytest.skip(f'uid 65534 cannot reach {path}')
	return path


def emptied_job_on(pool, tmp_path, *more):
	'''A job whose monitored folder is the pool's root, backed up (folders_backed_up()), then each disk (the pool's, and more) emptied, as disks just replaced are.'''
	job = create_job(str(tmp_path))._replace(monitor=pool.vault)
	folders_backed_up(job)
	for disk in (*pool.branches, *more):
		for entry in os.scandir(disk):
			if entry.name != 'lost+found':
				shutil.rmtree(entry.path) if entry.is_dir(follow_symlinks=False) else os.unlink(entry.path)
	# past the time the kernel keeps what the pool showed (cache.entry and cache.attr, 1 s)
	time.sleep(1.5)
	return job


@pytest.mark.privileged
@needs_mergerfs
def test_a_whole_job_is_refused_where_a_users_fuse_mount_covers_a_disk_of_a_real_pool(tmp_path, capsys):
	# FAILS: restored. The disks' roots root's 2775 with the user's group, who mounts a FUSE filesystem of their own over one (no allow_other): root's look there
	# answers EACCES or, from a daemon that says so (the test below), EIO, and the user unmounts once the restore has started
	from tests.test_restore import restore as run_restore
	with exdev_pool() as pool:
		job = emptied_job_on(pool, tmp_path)
		a, b = map(os.path.realpath, pool.branches)
		for disk in (a, b):
			os.chown(disk, 0, 65534)
			os.chmod(disk, 0o2775)
		open_the_way_to_the_disks(pool)
		# past the time the kernel keeps what the pool showed, as emptied_job_on() does
		time.sleep(1.5)
		source = users_folder(os.path.join(pool.root, 'theirs'))
		mounted = as_user('mergerfs', source, b, '-o', 'fsname=reverb_user_mount')
		if mounted.returncode:
			pytest.skip(f'uid 65534 cannot mount a FUSE filesystem here: {mounted.stderr.strip()}')
		try:
			assert rv.other_users_mounts().get(b) == 65534
			code, said, err = run_restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
			assert code == rv.EXIT_COMMAND_FAILED and f"{b}, what {os.path.realpath(pool.vault)} is on a disk of its pool, is under a mount of uid 65534's" in err, (code, said, err)
			assert [name for name in os.listdir(a) if name != 'lost+found'] == []
		finally:
			subprocess.run(['umount', '-l', b], check=True)


# a FUSE daemon that answers its root as a folder until the file named stands, then as a regular file: the kernel marks the inode bad, and answers every later
# look there EIO, before it asks whose process looks. It speaks the protocol on /dev/fuse itself, mounted by fusermount3, so it needs no FUSE library
BAD_ROOT = '''
import errno, os, socket, stat, struct, subprocess, sys
mine, theirs = socket.socketpair()
subprocess.run(['fusermount3', '-o', 'rw,nosuid,nodev', '--', sys.argv[1]], pass_fds=(theirs.fileno(),), env={**os.environ, '_FUSE_COMMFD': str(theirs.fileno())}, check=True)
# fusermount3 sends the /dev/fuse handle of the mount back over the socket
fd = socket.recv_fds(mine, 1, 1)[1][0]
while True:
	# one request a read; the kernel wants room for at least 8 KiB
	request = os.read(fd, 1 << 20)
	_, opcode, unique = struct.unpack_from('<IIQ', request)
	error, reply = 0, b''
	if opcode == 26:  # INIT: protocol 7.31, no option on, writes of one page
		reply = struct.pack('<IIIIHHIIHHI28x', 7, 31, 0, 0, 0, 0, 4096, 1, 0, 0, 0)
	elif opcode == 3:  # GETATTR, of the root, valid for no time
		kind = stat.S_IFREG if os.path.exists(sys.argv[2]) else stat.S_IFDIR
		reply = struct.pack('<QII6Q10I', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, kind | 0o777, 2, 65534, 65534, 0, 4096, 0)
	elif opcode in (2, 42):  # FORGET and BATCH_FORGET take no reply
		continue
	else:
		error = -errno.ENOSYS
	os.write(fd, struct.pack('<IiQ', 16 + len(reply), error, unique) + reply)
'''


def open_the_way_to_the_disks(pool):
	'''The folders above each disk of pool searchable by others: LoopImage makes its own by mkdtemp (0700), which keeps uid 65534 off the disk.'''
	os.chmod(pool.root, 0o755)
	for branch in pool.branches:
		for folder in (os.path.dirname(branch), os.path.dirname(os.path.dirname(branch))):
			os.chmod(folder, 0o755)


@pytest.mark.privileged
@needs_mergerfs
def test_a_users_fuse_mount_that_answers_root_eio_is_refused_on_a_real_pool(tmp_path, capsys):
	# FAILS: restored, an EIO being passed over as a dead disk's, with that disk left open. Skips where uid 65534 cannot run this interpreter or fusermount3
	from tests.test_restore import restore as run_restore
	with exdev_pool() as pool:
		job = emptied_job_on(pool, tmp_path)
		a, b = map(os.path.realpath, pool.branches)
		# the pool's root shows the first disk's, which emptied_job_on() leaves the backed up folder's owner's: the whole job wants it this user's
		os.chown(a, 0, 0)
		os.chown(b, 0, 65534)
		os.chmod(b, 0o2775)
		open_the_way_to_the_disks(pool)
		time.sleep(1.5)
		turned = os.path.join(pool.root, 'turned')
		try:
			daemon = subprocess.Popen([sys.executable, '-c', BAD_ROOT, b, turned], user=65534, group=65534, extra_groups=[], stderr=subprocess.PIPE, text=True)
		except PermissionError as e:
			# that user cannot execute this interpreter: Popen raises before there is a process to ask
			pytest.skip(f'uid 65534 cannot run {sys.executable}: {e}')
		try:
			# 10 s: a mount takes milliseconds, and a daemon that cannot start has exited by then
			wait_until(lambda: daemon.poll() is not None or rv.other_users_mounts().get(b) == 65534, timeout=10)
			if daemon.poll() is not None:
				pytest.skip(f'no FUSE daemon of uid 65534 here: {daemon.stderr.read().strip()[-300:]}')
			with open(turned, 'w', encoding='utf-8'):
				pass
			as_user('stat', b)
			with pytest.raises(OSError) as refused:
				os.lstat(b)
			assert refused.value.errno == errno.EIO, refused.value
			code, said, err = run_restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
			assert code == rv.EXIT_COMMAND_FAILED and "is under a mount of uid 65534's" in err, (code, said, err)
		finally:
			daemon.terminate()
			daemon.wait(timeout=10)
			subprocess.run(['umount', '-l', b])


@pytest.mark.privileged
@needs_mergerfs
def test_a_link_at_a_disks_listed_name_on_a_real_pool_is_refused(tmp_path, capsys):
	# FAILS: restored. A disk that was not there when the pool was mounted is listed by the name given, and a link made there afterwards is gone through by mergerfs
	from tests.test_restore import restore as run_restore
	with exdev_pool() as pool:
		name = os.path.join(pool.root, 'names', 'b')
		os.mkdir(os.path.dirname(name))
		pool.unmount()
		pool.mount(MERGERFS_OPTIONS, [pool.branches[0], name])
		os.symlink(pool.branches[1], name)
		assert name in rv.read_pool_branches(os.path.realpath(pool.vault))
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		os.mkdir(out)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
		assert code != 0 and f'{name} is a symlink, not a folder' in err, (code, said, err)
		assert not os.path.lexists(os.path.join(out, 'proj'))


@pytest.mark.privileged
@needs_mergerfs
def test_a_whole_job_is_refused_where_a_disk_of_a_real_pool_takes_no_mode(tmp_path, capsys):
	# FAILS: restored, an ntfs-3g disk mounted umask=000 saying it took the chmod and showing 0777 still, where any user can put a link
	from tests.test_restore import restore as run_restore
	from tests.test_privileged import loop_filesystem
	if not shutil.which('ntfs-3g') or not shutil.which('mkfs.ntfs'):
		pytest.skip('needs ntfs-3g and mkfs.ntfs')
	with exdev_pool() as pool, loop_filesystem(pool.root, 'n', ['mkfs.ntfs', '-F', '-f', '-q'], 'ntfs-3g', 64, 'umask=000') as ntfs:
		ntfs = os.path.realpath(ntfs)
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + ntfs))
		try:
			job = emptied_job_on(pool, tmp_path, ntfs)
			# the disks' roots are the backed up folder's owner's: the whole job wants the root the pool shows this user's
			for disk in pool.branches:
				os.chown(disk, 0, 0)
			time.sleep(1.5)
			code, said, err = run_restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
			assert code == rv.EXIT_COMMAND_FAILED and f'other users can write to {ntfs},' in err and 'another umask' in err, (code, said, err)
			assert [name for name in os.listdir(pool.branches[0]) if name != 'lost+found'] == []
		finally:
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + ntfs))


@pytest.mark.privileged
@needs_mergerfs
def test_accept_on_a_real_pool_names_a_part_not_handed_over_and_prints_no_command(tmp_path, capsys):
	# FAILS: a chown and chmod line for root, on a path the user the run hands the folders above to can turn
	from tests.test_restore import restore as run_restore
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		a, b = [os.path.join(os.path.realpath(disk), 'out') for disk in pool.branches]
		for place in (a, b):
			os.mkdir(place)
		args = (os.path.join(job.monitor, 'proj'), out, '--version', '0')
		code, said, err = run_restore(tmp_path, capsys, *args)
		assert code == 0, (code, said, err)
		# the restore handed proj over to its backed up owner, which the claim of a run again refuses: each part as the run's own first, private
		for disk in (a, b):
			os.chown(os.path.join(disk, 'proj'), 0, 0)
			os.chmod(os.path.join(disk, 'proj'), 0o700)
		time.sleep(1.5)
		[v0] = rv.list_versions(job.job_vault)
		rv.write_restore_marker(os.path.join(out, 'proj'), job.job_name, 'proj', v0, made=True, new=True)
		# as a disk that took no change in the first hand-over leaves it: root's, under a folder the pool shows handed over
		part = os.path.join(b, 'proj', 'sub')
		assert os.lstat(os.path.join(a, 'proj', 'sub')).st_uid != 0
		os.chown(part, 0, 0)
		code, said, err = run_restore(tmp_path, capsys, *args, '--accept')
		assert f'{part}, its part on a disk of the pool' in err and 'chown' not in said + err and 'chmod' not in said + err, (code, said, err)


@pytest.mark.privileged
@needs_mergerfs
def test_a_refusal_picked_up_on_a_real_pool_never_opens_a_part_more_than_it_was(tmp_path, capsys, monkeypatch):
	# FAILS: the undo's first call, through the pool under a chmod policy that acts on all, opened the second disk's private part until the next call
	from tests.test_restore import restore as run_restore
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all,func.chmod=all') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		a, b = [os.path.join(os.path.realpath(disk), 'out') for disk in pool.branches]
		for place in (a, b):
			os.mkdir(place)
		target, open_part, private = os.path.join(out, 'proj'), os.path.join(a, 'proj'), os.path.join(b, 'proj')
		os.mkdir(target, 0o700)
		[v0] = rv.list_versions(job.job_vault)
		# the first disk was out when this restore began
		rv.write_restore_marker(target, job.job_name, 'proj', v0, made=True, new=True, disks=rv.read_pool_branches(pool.vault)[1:])
		# 0755, not 0777: the pool shows the first disk's mode, and a folder others can write to is refused before the claim
		for place, mode in ((open_part, 0o755), (private, 0o700)):
			with open(os.path.join(place, 'held'), 'w', encoding='utf-8'):
				pass
			os.chmod(place, mode)
		time.sleep(1.5)
		fchmod, seen = os.fchmod, []
		def recording(fd, mode):
			fchmod(fd, mode)
			seen.append(stat.S_IMODE(os.lstat(private).st_mode))
		monkeypatch.setattr(os, 'fchmod', recording)
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
		assert code == rv.EXIT_COMMAND_FAILED and f'{open_part}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool' in err, (code, said, err)
		assert seen and not [mode for mode in seen if mode & 0o077], seen
		assert [stat.S_IMODE(os.lstat(place).st_mode) for place in (open_part, private)] == [0o755, 0o700]


try:
	UNIQUE_IDS = rv.statx_mount('/') is not None
except OSError:
	UNIQUE_IDS = False


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.skipif(not UNIQUE_IDS, reason='needs unique mount ids (a kernel of 6.8 on): before them the daemon writes no pool-disks.json, so no command sees a disk out of the list')
def test_a_restore_on_a_real_pool_says_what_a_disk_out_of_its_list_holds(tmp_path, capsys):
	# FAILS: exit 0 with no line, on 0.56.2 as before this change. Round 0.56.3, spec D3: a pool of two f2fs disks, b holding an old copy of the folder that is
	# restored and taken out of the list through the control file, still mounted; the daemon's record, in its form, says this mount of the pool listed both. The
	# folder restored to a destination on the pool: exit 0, one line naming b's copy, which is left as it was. Then b is listed again, as the line says: last, the
	# pool shows the restored file and b's other one beside it; first, b's old file in place of the restored one, as mergerfs's search takes the first disk of
	# the list that holds a name (its default, ff). Not run in the container
	from tests.test_restore import restore as run_restore, tree
	from tests.test_restore_pool import left_line, recorded
	with exdev_pool() as pool:
		job = create_job(str(tmp_path))
		seed_monitor(job, {'proj/a.txt': 'a-v0'})
		run_backup(job)
		write_rule(job)
		a, b = map(os.path.realpath, pool.branches)
		os.mkdir(os.path.join(a, 'out'))
		copy = os.path.join(b, 'out', 'proj')
		put_text(copy, 'a.txt', 'a-old')
		put_text(copy, 'old.txt', 'old')
		real = os.path.realpath(pool.vault)
		assert rv.read_pool_branches(real) == [a, b]
		recorded(str(tmp_path / 'state'), real, rv.statx_mount(real)[0], [a, b])
		def edit(value, listed):
			os.setxattr(os.path.join(real, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode(value))
			assert rv.read_pool_branches(real) == listed
			# past the time the kernel keeps what the pool showed (cache.entry and cache.attr, 1 s)
			time.sleep(1.5)
		edit(f'-{b}', [a])
		out = os.path.join(real, 'out')
		code, said, err = run_restore(tmp_path, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
		assert (code, err) == (0, left_line(copy)), (code, said, err)
		assert tree(out) == {'proj/': None, 'proj/a.txt': 'a-v0'}
		assert tree(copy) == {'a.txt': 'a-old', 'old.txt': 'old'}
		edit(f'+>{b}', [a, b])
		assert tree(out) == {'proj/': None, 'proj/a.txt': 'a-v0', 'proj/old.txt': 'old'}
		edit(f'-{b}', [a])
		edit(f'+<{b}', [b, a])
		assert tree(out) == {'proj/': None, 'proj/a.txt': 'a-old', 'proj/old.txt': 'old'}


# ---- round 0.56.2, spec section 9 (Q118 (a)): V-A4 to V-A8 of design check A as tests, on a real mergerfs pool over a folder of each of two
# f2fs disks, not their mount points. A branch counts as its disk where something is mounted at it, or where it is a folder, held by a mount off
# the root filesystem's device, carrying mergerfs's branch marker (the file .mergerfs.branch in it, or the attribute user.mergerfs.branch on
# it, read on the folder at every look). 0.56.1 (e4b2801) takes a folder branch for not mounted, so each fails there at its wait, the pool's
# text naming the folders; none reads a name of the daemon 0.56.1 lacks, the marker's names written out here. Root, mergerfs and REVERB_SCRATCH:
# the VM gate runs them (Task 15 step 5, Task 19); not run in the build

MARKER_FILE, MARKER_ATTRIBUTE = '.mergerfs.branch', 'user.mergerfs.branch'


@contextlib.contextmanager
def folder_pool(root, at=None, marked=True, options=MERGERFS_OPTIONS, size_mib=256):
	"""
	Two f2fs disks on loop images under root (LoopImage), each holding a folder media, and a mergerfs pool over the two folders at `at` (root/vault,
	create_job()'s vault, by default), with options. marked: mark() runs first, giving the first folder the marker file and the second the
	attribute with no value (setfattr -n, as mergerfs's docs set it), each on the disk while it is mounted, never through the pool.
	SimpleNamespace(pool, its real path; disks, the two LoopImages; branches, the folders as mergerfs lists them, real paths; mark();
	mount_pool(listed), the pool mounted at `at` over listed (the branches, by default); unmount_pool(), fusermount3 -u -z). The pool comes off
	lazily at the end, then the disks.
	"""
	at = os.path.join(root, 'vault') if at is None else at
	os.makedirs(at, exist_ok=True)
	with LoopImage(os.path.join(root, 'a'), size_mib) as first, LoopImage(os.path.join(root, 'b'), size_mib) as second:
		branches = [os.path.join(os.path.realpath(disk.mount_point), 'media') for disk in (first, second)]
		for branch in branches:
			os.mkdir(branch)
		def mark():
			open(os.path.join(branches[0], MARKER_FILE), 'x').close()
			os.setxattr(branches[1], MARKER_ATTRIBUTE, b'')
		mounted = []
		def mount_pool(listed=None):
			subprocess.run(['mergerfs', ':'.join(branches if listed is None else listed), at, '-o', options], check=True)
			mounted.append(listed)
		def unmount_pool():
			subprocess.run(['fusermount3', '-u', '-z', at], check=True)
			mounted.clear()
		if marked:
			mark()
		mount_pool()
		try:
			yield SimpleNamespace(pool=os.path.realpath(at), disks=[first, second], branches=branches, mark=mark, mount_pool=mount_pool,
				unmount_pool=unmount_pool)
		finally:
			if mounted:
				unmount_pool()


def folders_not_mounted(pool, *branches):
	'''pool_state()'s text for branches of the pool at pool that are not mounted.'''
	if len(branches) == 1:
		return f'disk {branches[0]} of pool {pool} is not mounted'
	return f'disks {", ".join(branches)} of pool {pool} are not mounted'


def waited(job, reason):
	'''
	A backup of job (run_backup(), do_backup() as the daemon calls it) refused with PoolNotReady, its reason reason: its guard's first look,
	at the layout check, before any version is written (the daemon's wait for the vault, on the same look, holds the batch before that). That
	holds for a vault with no layout yet (V-A4's first backup): the layout check asks the guard only when its database does not record layout 'r',
	or when its look or read of the database fails (check_vault_layout()'s except branch asks whatever the record), so once V0 is made a
	backup called without the daemon's wait, with a disk out, can fail at the database's open instead (waits()).
	'''
	with pytest.raises(rv.PoolNotReady) as refused:
		run_backup(job)
	assert refused.value.reason == reason


def waits(job, reason):
	'''
	The daemon's wait for job's vault names reason (vault_disk_problem(), the look the backuper makes before do_backup(), which holds the batch
	there): asked through that door once V0 is made, as do_backup() called without the wait while a disk is out is not certain to reach a guard.
	The layout check asks none for a vault whose database records 'r' and reads without a failure (a failed look or read asks it whatever the
	record), and VaultManifest._open() creates the journal through the pool, where the
	create policy (pfrd) may pick the disk that is out: a JobFailure at the database's open in place of PoolNotReady, by that draw.
	'''
	assert rv.vault_disk_problem(job.job_vault, vault=True) == reason


@pytest.mark.privileged
@needs_mergerfs
def test_a_vault_on_a_real_pool_of_marked_folders_backs_up_and_waits_for_a_disk_out(capsys):
	# FAILS: on 0.56.1 at its wait once the folders are marked: the vault's look still says disks <a>/media, <b>/media of pool <pool> are not
	# mounted (its first assertion, unmarked, holds there too). V-A4: the job vault on a real pool over the folder media of two f2fs disks.
	# Unmarked, the vault's wait (vault_disk_problem(), the job vault's look) names both folders and a backup is refused with it. Marked (the
	# file on a's folder, the attribute on b's): V0 backed up; history and a restore of a.txt exit 0 with nothing on stderr. a is unmounted between
	# batches: the daemon's wait for the vault (waits(): vault_disk_problem(), asked through its own door, as a backup called without the wait
	# is not certain to reach a guard where the vault database sits on b: waited()'s and waits()'s docstrings) names a's folder; a folder media
	# made in a's bare mount point, with no marker, still waits (mergerfs writes into a plain folder that stands where a branch's disk was, so a
	# file written through the pool meanwhile may land there, hidden once the disk is back: the test prints where it landed, then removes the
	# file, and the folder after it); a mounted again: V1 backed up. A batch whose guard was taken before a was unmounted
	# and mounted again fails once, the disk mounted again during this step, and the next commits
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='folder-pool-', dir=SCRATCH)
	try:
		with folder_pool(root, marked=False) as pool:
			job = create_job(root)
			a, b = pool.branches
			assert rv.read_pool_branches(job.vault) == [a, b]
			assert rv.vault_disk_problem(job.job_vault, vault=True) == folders_not_mounted(pool.pool, a, b)
			seed_monitor(job, {'a.txt': 'a0', 'd/b.txt': 'b0'})
			waited(job, folders_not_mounted(pool.pool, a, b))
			pool.mark()
			assert rv.vault_disk_problem(job.job_vault, vault=True) is None
			[v0] = run_backup(job)
			(code, out, err), restored, _ = commands_read(job, capsys, 'a.txt', 0)
			assert (code, err) == (0, '') and 'V0' in out, (code, out, err)
			assert (restored[0], restored[2]) == (0, ''), restored
			first = pool.disks[0]
			subprocess.run(['umount', first.mount_point], check=True)
			waits(job, folders_not_mounted(pool.pool, a))
			os.mkdir(a)
			try:
				waits(job, folders_not_mounted(pool.pool, a))
				put_text(job.vault, 'through-the-pool.txt', 'x')
				print('V-A4: a file written through the pool with a out landed in', [place for place in (a, b) if os.path.lexists(os.path.join(place, 'through-the-pool.txt'))])
				os.remove(os.path.join(job.vault, 'through-the-pool.txt'))
			finally:
				shutil.rmtree(a)
			first.mount()
			assert rv.vault_disk_problem(job.job_vault, vault=True) is None
			put_text(job.monitor, 'a.txt', 'a1')
			assert len(run_backup(job)) == 2
			guard = rv.PoolGuard([job.job_vault, job.monitor], vault=job.job_vault)
			assert guard.problem() is None
			subprocess.run(['umount', first.mount_point], check=True)
			first.mount()
			put_text(job.monitor, 'a.txt', 'a2')
			with pytest.raises(rv.PoolNotReady) as across:
				run_backup(job, pool_guard=guard)
			assert across.value.reason == f'disk {a} of pool {pool.pool} was mounted again during this step'
			assert len(run_backup(job)) == 3
	finally:
		shutil.rmtree(root)


@pytest.mark.privileged
@needs_mergerfs
def test_a_lazy_unmount_of_a_marked_folders_disk_waits_and_goes_on_when_it_is_mounted_again():
	# FAILS: on 0.56.1 at its wait: the pool of marked folders is never whole there (disks <a>/media, <b>/media of pool <pool> are not mounted).
	# V-A5: a.txt written on a's folder, held open through the pool; a is unmounted lazily (umount -l): the pool's look names a's folder not
	# mounted (its bare mount point holds no media folder), and a guard taken before says so; the file closed and a mounted again: whole, and
	# that guard says a was mounted again during this step
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='folder-pool-', dir=SCRATCH)
	try:
		with folder_pool(root) as pool:
			a, _ = pool.branches
			put_text(a, 'a.txt', 'a')
			assert rv.pool_problem(pool.pool) is None
			guard = rv.PoolGuard([pool.pool])
			held = open(os.path.join(pool.pool, 'a.txt'), 'rb')
			try:
				subprocess.run(['umount', '-l', pool.disks[0].mount_point], check=True)
				assert rv.pool_problem(pool.pool) == folders_not_mounted(pool.pool, a)
				assert guard.problem() == folders_not_mounted(pool.pool, a)
			finally:
				held.close()
			pool.disks[0].mount()
			assert rv.pool_problem(pool.pool) is None
			assert guard.problem() == f'disk {a} of pool {pool.pool} was mounted again during this step'
	finally:
		shutil.rmtree(root)


@pytest.mark.privileged
@needs_mergerfs
def test_a_failed_f2fs_disk_under_a_real_marked_folder_is_named():
	# FAILS: on 0.56.1 at its wait: the pool of marked folders is never whole there, and the f2fs check of a folder branch is never reached
	# (disks <a>/media, <b>/media of pool <pool> are not mounted). V-A6: a, whose folder carries the marker file, shut down as the suite fails an
	# f2fs disk (shut_down_scratch(): the shutdown ioctl, its checkpoint stopped with CP_ERROR_FLAG): the pool's look names a's folder as failed
	from tests.scratch_images import shut_down_scratch
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='folder-pool-', dir=SCRATCH)
	try:
		with folder_pool(root) as pool:
			a, _ = pool.branches
			assert rv.pool_problem(pool.pool) is None
			shut_down_scratch(pool.disks[0].mount_point)
			assert rv.pool_problem(pool.pool) == f'disk {a} of pool {pool.pool} has failed: its f2fs checkpoint reports an error'
	finally:
		shutil.rmtree(root)


@pytest.mark.privileged
@needs_mergerfs
def test_a_whole_job_restore_from_a_real_pool_of_marked_folders_gives_the_record_or_says_its_disk_is_not_read(capsys):
	# FAILS: on 0.56.1 at its backup of V0, the first thing it runs there (run_backup(): PoolNotReady, disks <a>/media, <b>/media of pool <pool>
	# are not mounted), so no run on 0.56.1 reaches its restore. What 0.56.1's whole-job restore would do past that is reasoned, not run: it
	# has no wait of its own and reads the record only on a branch with a mount id, so a whole-job restore with a disk out is held there too
	# (exit 1, the pool's warning), and only with --accept would it give the top folder the version folder's own. V-A7: the monitored root 0750 with times of its own, V0 backed up to the marked pool; where the record (trusted.*, root's)
	# sits on both disks' places of V0, b's is removed by hand, so a alone holds it, and V0 is given a part and its change list on b if it has
	# none, so the pool shows V0 with a out. Restored whole into a new folder: exit 0, nothing on stderr, the top folder as recorded. a is unmounted (its folder
	# then gone from the bare mount point: not mounted): the same restore into another folder is held (exit 1, the pool's warning), and --accept
	# keeps it: exit 1, the top folder the version folder's owner and times as the pool shows it (b's part), closed (mode 0700), and one line saying a disk of the pool is not read
	line = "WARNING .: a disk of its pool is not read, and the record of the monitored root may be on it; it gets the version folder's own owner and times, and is closed to other users (mode 0700), which chown and chmod change"
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='folder-pool-', dir=SCRATCH)
	try:
		with folder_pool(root) as pool:
			job = create_job(root)
			a, b = pool.branches
			seed_monitor(job, {f'd{n}/f.txt': str(n) for n in range(8)})
			os.chmod(job.monitor, 0o750)
			os.utime(job.monitor, ns=(5 * 10 ** 9, 6 * 10 ** 9))
			[v0] = run_backup(job)
			write_rule(job)
			rel = os.path.relpath(os.path.realpath(v0), pool.pool)
			places = [os.path.join(branch, rel) for branch in (a, b)]
			held = []
			for place in places:
				try:
					held.append(os.getxattr(place, rv.ROOT_META_XATTR, follow_symlinks=False))
				except OSError:
					held.append(None)
			print('V-A7: the record on the disks a and b:', [value is not None for value in held])
			record = next((value for value in held if value is not None), None)
			assert record is not None, 'the root record is on neither disk\'s copy of V0 (the V-A7 line printed in this test shows which)'
			assert rv.decode_root_meta(record).mode == 0o750
			if not os.path.isdir(places[0]):
				os.makedirs(places[0])
			os.setxattr(places[0], rv.ROOT_META_XATTR, record)
			os.makedirs(places[1], exist_ok=True)
			if held[1] is not None:
				os.removexattr(places[1], rv.ROOT_META_XATTR)
			# V0's change list on b too: the create policy (pfrd) put it on one of the two disks, and with it on a alone the pool shows no list for
			# V0 once a is out, so the restore says "never backed up" (exit 2) where this test expects the held one (exit 1)
			[kept] = rv.list_versions(job.job_vault)
			listed = [os.path.join(branch, os.path.relpath(os.path.realpath(kept.change_list), pool.pool)) for branch in (a, b)]
			if not os.path.lexists(listed[1]):
				shutil.copy2(listed[0], listed[1])
			def given(top):
				st = os.lstat(top)
				return stat.S_IMODE(st.st_mode), st.st_mtime_ns
			def restore(dest, *extra):
				capsys.readouterr()
				code = rv.run_command(['restore', job.monitor, dest, '--version', '0', '--rule', job.rule_path, *extra])
				captured = capsys.readouterr()
				return code, captured.out, captured.err
			first = os.path.join(root, 'restored-1')
			os.mkdir(first)
			code, out, err = restore(first)
			assert (code, err) == (0, ''), out
			assert given(os.path.join(first, 'monitor')) == (0o750, 6 * 10 ** 9)
			subprocess.run(['umount', pool.disks[0].mount_point], check=True)
			# past mergerfs's attribute cache (cache.attr, 1 s by default), so the version folder reads as b's part shows it
			time.sleep(2)
			own = given(os.path.realpath(v0))
			assert own != (0o750, 6 * 10 ** 9), 'the version folder reads as the record: the line below could not be told by the folder'
			second = os.path.join(root, 'restored-2')
			os.mkdir(second)
			code, out, err = restore(second)
			assert code == rv.EXIT_COMMAND_FAILED and folders_not_mounted(pool.pool, a) in err and line not in err.splitlines(), (out, err)
			code, out, err = restore(second, '--accept')
			assert code == rv.EXIT_COMMAND_FAILED and err.splitlines().count(line) == 1, (out, err)
			assert given(os.path.join(second, 'monitor')) == (0o700, own[1])
	finally:
		shutil.rmtree(root)


@pytest.mark.privileged
@needs_mergerfs
def test_an_inner_pool_of_real_marked_folders_waits_for_a_disk_out_of_its_list_and_goes_on_its_two_ways(capsys):
	# FAILS: on 0.56.1 at its wait: the inner pool of marked folders is never whole there (disks <a>/media, <b>/media of pool <inner> are not
	# mounted). V-A8, Q72 (a) on folders: the pool mounted at <monitored>/inner over the marked folders, a.txt on a's and x.txt on b's (written on
	# the disks themselves). Whole: the batch's inner pools name it, V0 holds both, and the marker file of a's folder, which the pool shows at its
	# root, a file of the monitored tree that a backup holds as any file (V-A2's batch half; the pool's attribute marker is no entry). b's folder taken out of the list through the control file:
	# the inner pool's look (vault_disk_problem(), as the batch's wait for it reads it) names the pool and b's folder, and a backup is refused
	# with it (a batch's guard holding the inner pool, built by batch() below from the live mount table: the backuper's own takes the batch's
	# table snapshot and the job's skip list, which this state does not change). b listed again: whole, and a whole comparison records no
	# delete (x.txt in the newest version). b out again, then the pool mounted again without it: the wait ends (a new mount, whose list is its
	# own), and the next backup records x.txt deleted, as history says
	from tests.test_pool_guards import record_text
	def batch(job):
		'''
		A whole comparison (do_backup()) through a guard like the backuper's, holding the batch's inner pools (spec §13 of round 0.56), read from the
		live mount table, with no skip list (the backuper's takes its batch's table and fstab snapshot and the job's skip list):
		whether it committed, and the versions then.
		'''
		guard = rv.PoolGuard([job.job_vault, job.monitor, *rv.batch_inner_pools(rv.read_mount_table(), job.monitor)], vault=job.job_vault)
		_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
			only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0', pool_guard=guard)
		manifest.close()
		return committed, committed_versions(job)
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='folder-pool-', dir=SCRATCH)
	try:
		job = create_job(root)
		inner = os.path.join(job.monitor, 'inner')
		put_text(job.monitor, 'top.txt', 'top')
		with folder_pool(root, at=inner) as pool:
			a, b = pool.branches
			put_text(a, 'a.txt', 'a')
			put_text(b, 'x.txt', 'x')
			control = os.path.join(inner, rv.MERGERFS_CONTROL_FILE)
			assert rv.vault_disk_problem(pool.pool) is None
			assert rv.batch_inner_pools(rv.read_mount_table(), job.monitor) == [pool.pool]
			committed, [v0] = batch(job)
			assert committed and sorted(os.listdir(os.path.join(v0, 'inner'))) == [MARKER_FILE, 'a.txt', 'x.txt']
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
			assert rv.read_pool_branches(inner) == [a]
			assert rv.vault_disk_problem(pool.pool) == record_text(inner, b)
			with pytest.raises(rv.PoolNotReady) as refused:
				batch(job)
			assert refused.value.reason == record_text(inner, b)
			# the refused batch made no version and recorded no delete (it would show as x.txt missing from the next one)
			assert committed_versions(job) == [v0]
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
			assert rv.vault_disk_problem(pool.pool) is None
			wait_until(lambda: os.path.lexists(os.path.join(inner, 'x.txt')), timeout=10, message='the pool does not show what b holds again')
			_, versions = batch(job)
			assert os.path.isfile(os.path.join(versions[-1], 'inner', 'x.txt'))
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
			assert rv.vault_disk_problem(pool.pool) == record_text(inner, b)
			pool.unmount_pool()
			pool.mount_pool([a])
			assert rv.read_pool_branches(inner) == [a]
			assert rv.vault_disk_problem(pool.pool) is None
			committed, versions = batch(job)
			assert committed and sorted(os.listdir(os.path.join(versions[-1], 'inner'))) == [MARKER_FILE, 'a.txt']
			write_rule(job)
			capsys.readouterr()
			code = rv.run_command(['history', os.path.join(inner, 'x.txt'), '--rule', job.rule_path])
			out = capsys.readouterr().out
			assert code == 0 and 'deleted' in out, out
	finally:
		shutil.rmtree(root)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('again', ['run_again', 'accept'])
@pytest.mark.parametrize('listed_at', ['+<', '+>'], ids=['listed_first', 'listed_last'])
def test_a_restore_stopped_on_a_real_pool_beside_an_ntfs_disk_that_shows_one_mode_goes_on(listed_at, again, tmp_path, capsys, monkeypatch):
	# FAILS: refused. An ntfs-3g disk mounted umask=022 shows 0755 whatever is asked, so the pool makes the other disks' parts with that mode, which the claim of a
	# run again closes: those disks the marker names, so they go on. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	from tests.test_privileged import loop_filesystem
	from tests.test_restore_pool import stopped_at_the_first_copy
	if not shutil.which('ntfs-3g') or not shutil.which('mkfs.ntfs'):
		pytest.skip('needs ntfs-3g and mkfs.ntfs')
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all') as pool, loop_filesystem(pool.root, 'n', ['mkfs.ntfs', '-F', '-f', '-q'], 'ntfs-3g', 64, 'umask=022') as ntfs:
		ntfs = os.path.realpath(ntfs)
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode(listed_at + ntfs))
		try:
			job = create_job(str(tmp_path))
			folders_backed_up(job)
			a, b = [os.path.realpath(disk) for disk in pool.branches]
			for disk in (a, b, ntfs):
				os.mkdir(os.path.join(disk, 'out'))
			time.sleep(1.5)
			out = os.path.join(os.path.realpath(pool.vault), 'out')
			target = os.path.join(out, 'proj')
			args = (os.path.join(job.monitor, 'proj'), out, '--version', '0')
			stopped_at_the_first_copy(monkeypatch)
			code, said, err = run_restore(tmp_path, capsys, *args)
			assert code == rv.EXIT_COMMAND_FAILED and 'run the same restore again to pick it up' in err, (code, said, err)
			assert sorted(rv.read_restore_marker(target)['disks']) == sorted(rv.read_pool_branches(os.path.realpath(pool.vault)))
			# a part with a copy, as the pool makes it on the next disk a copy lands on: with the mode it shows
			for disk in (a, b):
				part = os.path.join(disk, 'out', 'proj')
				os.makedirs(part, exist_ok=True)
				os.chmod(part, 0o755)
				write_tree(part, {'held': 'x'})
			time.sleep(1.5)
			code, said, err = run_restore(tmp_path, capsys, *args, *(['--accept'] if again == 'accept' else []))
			assert code == 0, (code, said, err)
			assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
		finally:
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + ntfs))


@pytest.mark.privileged
@needs_mergerfs
def test_a_disk_added_to_a_real_pool_while_a_restore_copies_leaves_the_run_again_to_finish(tmp_path, capsys, monkeypatch):
	# FAILS: refused as holding something, and the way out, what the new disk holds moved away, takes the marker with it, so no run can finish the restore. A new
	# disk, much larger, added by +> during the copy under default policies, the restore stopped, its marker written anew where pfrd puts a new file, then run
	# again. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	from tests.test_privileged import loop_filesystem
	from tests.test_restore_pool import stopped_at_the_first_copy
	if not shutil.which('mkfs.ext4'):
		pytest.skip('needs mkfs.ext4')
	with exdev_pool() as pool, loop_filesystem(pool.root, 'n', ['mkfs.ext4', '-F', '-q'], 'ext4', 2048) as new:
		new = os.path.realpath(new)
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		a, b = [os.path.realpath(disk) for disk in pool.branches]
		for disk in (a, b):
			os.mkdir(os.path.join(disk, 'out'))
		time.sleep(1.5)
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		args = (os.path.join(job.monitor, 'proj'), out, '--version', '0')
		stopped_at_the_first_copy(monkeypatch, lambda: os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + new)))
		try:
			code, said, err = run_restore(tmp_path, capsys, *args)
			assert code == rv.EXIT_COMMAND_FAILED, (code, said, err)
			time.sleep(1.5)
			part = os.path.join(new, 'out', 'proj')
			marker = os.path.join(part, rv.RESTORE_MARKER_NAME)
			if not os.path.lexists(marker):
				# pfrd draws by free space, nearly all of it the new disk's: where it drew another, the marker is moved as its rename would have left it
				[held] = [there for there in (os.path.join(disk, 'out', 'proj', rv.RESTORE_MARKER_NAME) for disk in (a, b)) if os.path.lexists(there)]
				os.makedirs(part, 0o700, exist_ok=True)
				shutil.move(held, marker)
				time.sleep(1.5)
			copies = os.listdir(part) != [rv.RESTORE_MARKER_NAME]
			code, said, err = run_restore(tmp_path, capsys, *args)
			if copies:
				# copies landed there too: refused once, the marker excepted by the text
				assert code == rv.EXIT_COMMAND_FAILED and f'but for {rv.RESTORE_MARKER_NAME}, and run the restore again' in err, (code, said, err)
				aside = os.path.join(new, 'aside')
				os.mkdir(aside)
				for name in os.listdir(part):
					if name != rv.RESTORE_MARKER_NAME:
						os.rename(os.path.join(part, name), os.path.join(aside, name))
				time.sleep(1.5)
				code, said, err = run_restore(tmp_path, capsys, *args)
			assert code == 0, (code, said, err)
		finally:
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + new))


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('again', ['run_again', 'accept'])
def test_a_disk_taken_out_by_the_printed_command_and_listed_again_is_refused_with_its_old_tree(again, tmp_path, capsys, monkeypatch):
	# FAILS at run_again and accept: a part of mode 0700, as a restore of 0.56.2's leaves one that was handed over, is taken, and the link in it gets the version
	# folder's mode and owner. Disk b is not mounted: refused, taken out by the command the text prints, the restore stopped, b mounted and listed again with its
	# old tree. Refused until that tree is moved away there. Not run in the container but on the tests' stand-in pool
	from tests.test_restore import restore as run_restore
	from tests.test_restore_pool import stopped_at_the_first_copy
	with exdev_pool(f'{MERGERFS_OPTIONS},func.mkdir=all') as pool:
		job = create_job(str(tmp_path))
		folders_backed_up(job)
		a, b = pool.branches
		listed = rv.read_pool_branches(pool.vault)
		for disk in (a, b):
			os.mkdir(os.path.join(disk, 'out'))
		old = os.path.join(listed[1], 'out', 'proj')
		os.mkdir(old, 0o700)
		elsewhere = tmp_path / 'elsewhere'
		elsewhere.mkdir(mode=0o755)
		os.symlink(elsewhere, os.path.join(old, 'sub'))
		os.lchown(os.path.join(old, 'sub'), 65534, 65534)
		write_tree(old, {'mine.txt': 'newer than the backup'})
		out = os.path.join(os.path.realpath(pool.vault), 'out')
		target = os.path.join(out, 'proj')
		args = (os.path.join(job.monitor, 'proj'), out, '--version', '0')
		subprocess.run(['umount', b], check=True)
		write_fstab(b)
		code, said, err = run_restore(tmp_path, capsys, *args)
		assert code == rv.EXIT_COMMAND_FAILED, (code, said, err)
		[command] = re.findall(r'\((setfattr [^)]*)\)', err)
		subprocess.run(['sh', '-c', command], check=True)
		assert rv.read_pool_branches(pool.vault) == listed[:1]
		time.sleep(1.5)
		stopped_at_the_first_copy(monkeypatch)
		code, said, err = run_restore(tmp_path, capsys, *args)
		assert code == rv.EXIT_COMMAND_FAILED and 'run the same restore again to pick it up' in err, (code, said, err)
		assert rv.read_restore_marker(target)['disks'] == listed[:1]
		pool.disks[1].mount()
		os.setxattr(os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode('+>' + listed[1]))
		time.sleep(1.5)
		before = os.lstat(elsewhere)
		options = ['--accept'] if again == 'accept' else []
		code, said, err = run_restore(tmp_path, capsys, *args, *options)
		text = f'{old}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool, or failed, when this restore began'
		assert code == rv.EXIT_COMMAND_FAILED and text in err, (code, said, err)
		after = os.lstat(elsewhere)
		assert (after.st_mode, after.st_uid, after.st_ctime_ns) == (before.st_mode, before.st_uid, before.st_ctime_ns) and os.listdir(elsewhere) == []
		with open(os.path.join(old, 'mine.txt'), encoding='utf-8') as file:
			assert file.read() == 'newer than the backup'
		os.rename(old, os.path.join(listed[1], 'aside'))
		time.sleep(1.5)
		code, said, err = run_restore(tmp_path, capsys, *args, *options)
		assert code == 0, (code, said, err)
