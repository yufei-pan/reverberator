'''
The pool's repairs after a cut, and the pool cut test (spec section 5), the release gate of 0.55.

Each disk of a mergerfs pool comes back from a power cut at its own last checkpoint. So each branch here is its own f2fs image, with the
live features and options, under mergerfs. A run is (K, c_1..c_d): a child runs the batch, counting each change of the job vault and each
flush as a step; after step c_i disk i is synced by itself, directly on the branch; after step K every disk stops with no checkpoint
(f2fs_io shutdown 2) and the child dies. With f the last flush before K, each c_i lies in [f, K], as a flush took every disk there. Then the
pool comes back, a fresh daemon-side call scans and retries, the oracle reads every kept version, and the commands read one file of each.

Each worker is a process in a mount namespace of its own, which keeps thousands of mounts out of the host's table, and lets every worker
mount its pool at the paths the template was built on. The monitored tree is off the pool, on the scratch folder, and only read.

REVERB_POOL_CUT=full runs every run the spec names; by default a sample. Needs REVERB_SCRATCH, root, /dev/fuse, mergerfs and mkfs.f2fs. The
seed and every run go in a JSONL under REVERB_SCRATCH; a failed run keeps its images beside it, one set of them.
'''
import contextlib
import errno
import functools
import gc
import glob
import itertools
import json
import os
import pickle
import random
import re
import select
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections import OrderedDict
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import after_retries, apply_batch3, batch3_of, build_base, expected_of, put_text, UNREADABLE
from tests.conftest import HANG_SECONDS, note_wait_seconds, REAL_SYNC_VAULT_FILESYSTEMS
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, kernel_wait_of, kill_own_group, KillPoints, MUTATING_EVENTS, retry, run_do_backup
from tests.harness import committed_versions, create_job, event_entry, run_backup, seed_monitor, wait_for_committed_count, wait_until, write_rule, write_tree
from tests.scratch_images import flush_scratch, LoopImage, MOUNT_OPTIONS, SCRATCH, ScratchTmpfs, shut_down_scratch
from tests.test_crash_harness import lose_the_manifest
from tests.test_pool_writer import backuper_on, EPMFS_OPTIONS, exdev_pool, MERGERFS_OPTIONS, needs_mergerfs, pool_writer, real_pool
from tests.test_r_scan import (a_change_backed_up, a_daemons_start, batches_ended, Cut, cut_in_its_lists_write, cut_once_its_list_has_its_name, cut_third_batch, done_as_printed,
	empty_manifest, folder_of, folder_of_its_list_not_shown, gone_from, kept_versions_wrong, list_of, no_database_on_a_pool, not_at_its_name,
	not_vouched, privates, the_next_second, told, two_folders_of, two_versions, untouched, walked_name, walks_counted, zero_list)
from tests.test_tree_writer import a_vault as a_vault_of_two_names
from tests.vault_oracle import check_vault, read_view, rows_match_vault, sha256_of, snapshot_tree, unlisted_changes, version_number

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason='the root record is a trusted.* attribute, and a file is chowned')

# the product's own do_backup(), as the module is imported before any test's plugin stands in front of it (tests/version_view_ground_truth.py)
REAL_DO_BACKUP = rv.do_backup

FULL = os.environ.get('REVERB_POOL_CUT') == 'full'
IMAGE_MIB = 256
SEED = 20261106
SAMPLED = {2: 2000, 3: 2000}
# by default, over all the shapes
SAMPLE_RUNS = 30
SCRATCH_BYTES = 2 << 30
# a control may need another template to show
CONTROL_TEMPLATES = 12
# the shapes this session built a template of
BUILT = set()
# the one path an rm behind the pool may name, below the job vault's place on a disk: a name in staging used once (rv.once_only_name()), a
# whole uuid, which a prune's carries '-' and its version folder's name after (round 0.56.2, spec section 4: V<n>-- and the timestamp)
ONCE_ONLY = re.compile(re.escape(rv.STAGING_NAME) + '/[0-9a-f]{32}(-V[0-9]+--[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}_[+-][0-9]{4})?')
# the file a run's retry makes in the run's work folder where its scan logged the placement's WARNING of a change list (one_run(); a placement
# that then failed counts too), which run_all() records
PLACED_MARK = 'placed'


# --- the steps of a batch ---

class CutPoints(KillPoints):
	'''
	The steps of a run on pool: each mutating call under the job vault (KillPoints), each rm naming a path on one of the pool's disks (an
	'rm' step, its paths in the trace as the pool shows them), each flush of every disk (real_flushes()), and the end of the work (finished()), so
	a cut can come after the last of them. After step c of cuts {c: [disks]} those disks are synced, by themselves. After step kill every
	disk stops and the child dies. What each step did goes in trace: [kind, its paths]. With no kill it only counts, as a retry's.
	An rm behind the pool names a name used once in the job vault's staging on its disk (ONCE_ONLY), and nothing else: any other path it
	names is a line in the pool's strays file (Pool.broken()), written before the step, as mergerfs keeps a node for a folder removed behind
	it, and a rename through the pool onto that name can abort mergerfs (2.42.0, docs/deps.md). The abort is thread order inside mergerfs,
	which no test can force, so this pins its precondition as unreached for what leaves staging by rm, in every shape and run. The scan's
	repairs of a cut's tree and skeleton also rename behind the pool, each on its disk, and nothing here sees them; no rename through the
	pool lands on a name they vacated, and the cut at the tree rename with an outside look aborted nothing in the test VM
	(test_a_cut_at_the_tree_rename_with_an_outside_look_aborts_nothing; docs/deps.md).
	'''
	def __init__(self, job_vault: str, pool: 'Pool', kill: int = None, cuts: dict = None):
		super().__init__(job_vault)
		self.disks = pool.branches
		# the job vault's place on each disk, as given and as its real path: each disk's tree shows at the pool's mount point
		tail = self.prefix[len(pool.vault):]
		self.places = {spelled: spelled + tail for disk in pool.branches for spelled in (disk, os.path.realpath(disk))}
		self.strays = pool.strays
		self.kill = kill
		self.cuts = cuts or {}
		self.trace = []
		self.call = threading.local()

	def hook(self, event: str, args: tuple) -> None:
		self.call.args = args
		if event == 'subprocess.Popen' and os.path.basename(os.fsdecode(args[0])) == 'rm':
			shown = self.behind_the_pool(args[1])
			if shown:
				# an rm on the disks names no path under the job vault, which KillPoints counts by
				self.call.args = shown
				self.step('rm')
				return
		super().hook(event, args)

	def behind_the_pool(self, argv) -> tuple:
		'''The paths argv names on the pool's disks, each as the pool shows it (or as it is, past the job vault's place); one that is no name used once in staging goes in the strays file.'''
		shown = []
		for arg in argv[1:]:
			if not isinstance(arg, (str, bytes)):
				continue
			path = os.path.abspath(os.fsdecode(arg))
			on = next((spelled for spelled in self.places if path.startswith(spelled + '/')), None)
			if on is None:
				continue
			place = self.places[on]
			rel = path[len(place):] if path.startswith(place) else None
			shown.append(path if rel is None else self.prefix + rel)
			if rel is None or not ONCE_ONLY.fullmatch(rel):
				with open(self.strays, 'a') as f:
					f.write(f'an rm behind the pool named {path}, no name used once in the job vault\'s staging\n')
		return tuple(shown)

	def step(self, kind: str) -> None:
		with self.lock:
			# the steps done, this one not yet
			done = next(self.steps) - 1
			for disk in self.cuts.get(done, ()):
				flush_scratch(disk)
			if done == self.kill:
				for disk in self.disks:
					shut_down_scratch(disk)
				kill_own_group()
			self.counts[kind] += 1
			args = getattr(self.call, 'args', ())
			self.trace.append([kind] + [os.fsdecode(arg)[len(self.prefix):] for arg in args[:2] if isinstance(arg, (str, bytes)) and os.fsdecode(arg).startswith(self.prefix)])

	def finished(self) -> None:
		self.step('end')


def real_flushes(points: CutPoints = None):
	"""
	A crash child's fault: a flush of the vault is the real helper (sync_vault_filesystems(): the handles the step's unit opened, one per filesystem of
	the pool, a thread for each), with the system call under it, at the binding, a syncfs of the image its fd is open on (flush_scratch(), by the fd's
	path), and one step of points for the whole flush. The step is taken outside the helper's threads. What the helper takes as arguments is its own:
	nothing here repeats its signature.
	"""
	def fault(module):
		def syncfs(fd):
			flush_scratch(os.readlink(f'/proc/self/fd/{fd}'))
			return 0
		def sync(*args, **kwargs):
			if points is not None:
				points.step('flush')
			return REAL_SYNC_VAULT_FILESYSTEMS(*args, **kwargs)
		module.LIBC_SYNCFS = syncfs
		module.sync_vault_filesystems = sync
	return fault


def flushes_of(trace: list) -> list:
	'''The positions a flush left every disk at: the start, then after each flush step.'''
	return [0] + [number for number, step in enumerate(trace, 1) if step[0] == 'flush']


def at_the_top(path: str) -> bool:
	return '/' not in path.removeprefix(rv.STAGING_NAME + '/')


def boundaries(trace: list) -> set:
	'''
	The positions at a phase's edge: both sides of every flush, which are also the first and last step of each apply phase; both sides of each rename
	of a whole version (a hand-over's, the prune's); and every step of the commit, from its change list on.
	'''
	wanted = {0, len(trace) - 1}
	for number, step in enumerate(trace, 1):
		if step[0] == 'flush':
			wanted |= {number - 1, number}
		elif step[0] == 'rename' and len(step) == 3 and all(map(at_the_top, step[1:])) and any(version_number(os.path.basename(path).removeprefix(rv.SKELETON_PREFIX)) is not None for path in step[1:]):
			wanted |= {number - 1, number}
	listed = next((number for number, step in enumerate(trace, 1) if step[0] == 'mkdir' and step[1].startswith(rv.CHANGE_LIST_FOLDER_PREFIX)), None)
	if listed is not None:
		wanted |= set(range(listed - 1, len(trace)))
	return {position for position in wanted if position < len(trace)}


def planned_runs(trace: list, disks: int) -> list:
	'''
	Every (K, c_1..c_d) the spec names, for a batch of these steps. In each flush interval [f, g], K being g: every pair with at least one at a
	boundary; every triple with one at a boundary and the others at the interval's ends. Then the sampled ones, K anywhere, seeded.
	'''
	edges = boundaries(trace)
	flushes = flushes_of(trace)
	last = len(trace) - 1
	runs = set()
	# a flush that is step g has not run at g - 1, and g starts the next interval
	for f, end in zip(flushes, [flush - 1 for flush in flushes[1:]] + [last]):
		for edge in sorted(position for position in edges if f <= position <= end):
			if disks == 2:
				for other in range(f, end + 1):
					runs |= {(end, edge, other), (end, other, edge)}
			else:
				for first in (f, end):
					for second in (f, end):
						runs |= {(end, edge, first, second), (end, first, edge, second), (end, first, second, edge)}
	sampler = random.Random(SEED + disks)
	sampled = []
	for _ in range(SAMPLED[disks]):
		kill = sampler.randrange(1, last + 1)
		f = max(position for position in flushes if position <= kill)
		sampled.append((kill, *(sampler.randint(f, kill) for _ in range(disks))))
	# one run may repeat another: the pool places each new entry on a disk at random, so it is another run
	return sorted(runs) + sampled


def listed_before_its_commit(trace: list) -> int:
	'''
	The position of a batch's change list's rename to its own name in its private folder of the write's mark (prepare_change_list()), its last
	step before the commit point: the commit's step (VaultManifest.commit(), counted before it runs: crash_child.in_child()) comes next, as an
	uncut batch's trace showed in the container off a pool (Task 1 of round 0.56.2, 2026-12-17), which this asserts, so a run killed there (K)
	is cut before its commit.
	'''
	[number] = [number for number, step in enumerate(trace, 1) if step[0] == 'rename' and len(step) == 3 and step[2].startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
		and os.path.basename(step[2]) != rv.CHANGE_LIST_TEMP_NAME]
	assert trace[number][0] == 'commit', trace[number - 2:number + 2]
	return number


def window_runs(trace: list, disks: int) -> list:
	'''
	The runs killed between a batch's change list's rename to its name and its commit point (listed_before_its_commit()), each disk put back at
	the interval's last flush or at the kill: planned_runs()'s deterministic runs kill only at an interval's end (before a flush, or at the
	batch's last step), so none of them is cut there, and its seeded sample is about once in as many runs as the batch has steps. There the list is whole at
	its name and the vault database names the version before: round 0.56.2's scan places it whatever the database names (spec section 1, the
	user's answer of 2026-12-17, Q113 (a)), where 0.56.1 rolled the tree forward over a database kept. The last run puts every disk back at the kill.
	'''
	kill = listed_before_its_commit(trace)
	flushed = max(position for position in flushes_of(trace) if position <= kill)
	return [(kill, *cuts) for cuts in itertools.product((flushed, kill), repeat=disks)]


# the kinds of step whose paths are the call's own, an audit event's: a flush, the end, a commit and an exchange carry the last event's
CALL_KINDS = {kind for kind, _ in MUTATING_EVENTS.values()} | {'open'}


def skeleton_renamed(trace: list) -> tuple:
	'''(the number of the hand-over's step that renames the skeleton to the version before, the version before's name).'''
	[(number, previous)] = [(number, step[2]) for number, step in enumerate(trace, 1) if step[0] == 'rename' and len(step) == 3 and step[1].startswith(f'{rv.STAGING_NAME}/{rv.SKELETON_PREFIX}')]
	return number, previous


def changes_before_the_list(trace: list) -> list:
	'''
	The numbers of a batch's steps before its change list that change the version before or staging, a link changing its target (its last
	path), the version before being the name the hand-over renames the skeleton to: the prune's and the hand-over's, then the records (spec
	section 5: on two renames a phase's records, then every disk flushed). A flush, a commit, an exchange and the end carry the last call's
	paths, so their steps are no change of their own (no pool batch exchanges in the version before or staging: a pool takes two renames).
	'''
	listed = next(number for number, step in enumerate(trace, 1) if step[0] == 'mkdir' and step[1].startswith(rv.CHANGE_LIST_FOLDER_PREFIX))
	_, previous = skeleton_renamed(trace)
	def changes(step):
		changed = step[-1:] if step[0] == 'link' else step[1:]
		return step[0] in CALL_KINDS and any(path in (previous, rv.STAGING_NAME) or path.startswith((previous + '/', rv.STAGING_NAME + '/')) for path in changed)
	return [number for number, step in enumerate(trace[:listed - 1], 1) if changes(step)]


def records_begun(trace: list) -> int:
	'''
	The position before a batch's first record: its first step past the hand-over's flush (the first after the skeleton's rename) that changes
	the version before or staging (changes_before_the_list()), less one. Up to there no disk holds a record, whatever point it is put back at.
	'''
	renamed, _ = skeleton_renamed(trace)
	flushed = next(position for position in flushes_of(trace) if position > renamed)
	return min(number for number in changes_before_the_list(trace) if number > flushed) - 1


def records_flushed(trace: list) -> int:
	'''
	The position after the flush that follows a batch's last record: its last step before the change list that changes the version before or
	staging (changes_before_the_list()). From there every disk holds the prune, the hand-over and every record, whatever point it is put back
	at: what the batch changes past it is the tree's and the change lists'.
	'''
	last = max(changes_before_the_list(trace))
	return next(position for position in flushes_of(trace) if position > last)


# --- the repairs, by hand ---

V1, V2 = 'V1--2026-01-01_00-00-00_-0800', 'V2--2026-01-02_00-00-00_-0800'


def a_vault(root: str, entries: dict) -> tuple:
	"""(job vault, the newest version's folder) of tests/test_tree_writer.py, under a version name the rules of a link go by."""
	job_vault, newest = a_vault_of_two_names(root, entries)
	named = os.path.join(job_vault, V1)
	os.rename(newest, named)
	return job_vault, named


@pytest.fixture
def split_vault(tmp_path, fake_pool):
	"""A vault shown at job_vault over two disks, as the repairs read them: (job_vault, the version, disk a's job vault, disk b's)."""
	job_vault, newest = a_vault(str(tmp_path), {'d/f': 'x', 'g': 'y'})
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	return job_vault, newest, a, b


def on_disk(disk: str, rel: str, text: str = 'held') -> str:
	path = os.path.join(disk, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)
	return path


def link_on_disk(disk: str, rel: str) -> str:
	"""The forward link at rel of version V1, on disk."""
	path = os.path.join(disk, V1, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	os.symlink(rv.forward_text(rel, V2), path)
	return path


@pytest.mark.unit
def test_a_name_both_link_and_real_loses_its_link(split_vault):
	job_vault, newest, a, b = split_vault
	file_link, folder_link, deep_link, alone = (link_on_disk(a, rel) for rel in ('g', 'd', 'e/f', 'h'))
	on_disk(b, f'{V1}/g')
	on_disk(b, f'{V1}/d/held')
	on_disk(b, f'{V1}/e/f')
	rv.remove_shadowed_links(newest)
	assert not os.path.lexists(file_link) and not os.path.lexists(folder_link) and not os.path.lexists(deep_link)
	assert os.path.isfile(os.path.join(b, V1, 'g')) and os.path.isfile(os.path.join(b, V1, 'd/held'))
	# a link with nothing against it stands
	assert os.path.islink(alone)


@pytest.mark.unit
def test_a_vault_off_a_pool_has_no_links_to_look_for(tmp_path, monkeypatch):
	job_vault, newest = a_vault(str(tmp_path), {'g': 'y'})
	monkeypatch.setattr(rv, 'entries_on_disks', lambda disks, folder: pytest.fail('a walk off a pool'))
	rv.remove_shadowed_links(newest)
	rv.remove_mixed_names(newest, newest, rv.PoolGuard([job_vault]))


@pytest.mark.unit
def test_a_missing_row_under_a_real_folder_gets_its_link_back(tmp_path, fake_pool):
	job = create_job(str(tmp_path))
	write_rule(job)
	seed_monitor(job, {'d/f': 'x', 'd/e/g': 'y', 'h': 'z'})
	run_backup(job)
	newest = max(rv.list_versions(job.job_vault), key=lambda version: version.number)
	fake_pool.add(job.vault, ['a', 'b'])
	manifest = rv.VaultManifest(job.job_vault)
	try:
		tree = os.path.join(job.job_vault, newest.name.replace('V0--', 'V1--'))
		writer = rv.hand_over(job.job_vault, newest.path, tree, manifest)
		assert writer.ensure_real('d')
		before = read_view(job.job_vault, newest.name)
		# the record of d/e and the link of h, cut between their two renames: nothing stands there, and the tree holds the entries
		os.unlink(os.path.join(newest.path, 'd/e'))
		os.unlink(os.path.join(newest.path, 'h'))
		# no row of this version, and no entry of the tree: nothing to put back
		with open(os.path.join(tree, 'new'), 'w') as f:
			f.write('new')
		rv.put_back_forward_links(newest.path, tree, manifest, rv.PoolGuard([job.job_vault]))
		rv.give_back_folder_times(newest.path, manifest)
	finally:
		manifest.close()
	name = os.path.basename(tree)
	assert os.readlink(os.path.join(newest.path, 'd/e')) == rv.forward_text('d/e', name)
	assert os.readlink(os.path.join(newest.path, 'h')) == rv.forward_text('h', name)
	assert not os.path.lexists(os.path.join(newest.path, 'new'))
	assert read_view(job.job_vault, newest.name) == before


@pytest.mark.unit
def test_a_name_the_previous_version_forwards_to_is_left_alone(tmp_path, fake_pool):
	# it never changed in this batch, so what it holds is the only copy of it: whatever a disk shows, nothing goes on inference
	job_vault, newest = a_vault(str(tmp_path), {'d/f': 'x'})
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	tree = os.path.join(job_vault, V2)
	shutil.rmtree(os.path.join(newest, 'd'))
	os.symlink(rv.forward_text('d', V2), os.path.join(newest, 'd'))
	on_disk(a, f'{V2}/d')
	on_disk(b, f'{V2}/d/in')
	rv.remove_mixed_names(newest, tree, rv.PoolGuard([job_vault]))
	assert os.path.isfile(os.path.join(a, V2, 'd')) and os.path.isfile(os.path.join(b, V2, 'd/in'))


@pytest.fixture
def flushes(monkeypatch):
	seen = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: seen.append(1) or [])
	return seen


@pytest.mark.unit
def test_a_skeleton_in_staging_is_finished(split_vault, flushes):
	# a hand-over cut between its two renames: the tree under V2's name on each disk, V1's name free on both, and each disk's part of the
	# skeleton still in that disk's own staging (a's of 'g', b's of 'd'), as a real pool keeps each part on the disk it was made on (FakePool's
	# writes land in the pool's view alone, so the parts are put on the disks by hand; the view shows V2 and the skeleton). Each part is
	# renamed in on its own disk, never through the pool, with its times
	job_vault, newest, a, b = split_vault
	os.rename(newest, os.path.join(job_vault, V2))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(a, f'{V2}/g', 'y')
	on_disk(b, f'{V2}/d/f', 'x')
	skeleton_part(a, 'g')
	skeleton_part(b, 'd')
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
		assert os.readlink(os.path.join(a, V1, 'g')) == rv.forward_text('g', V2)
		assert os.readlink(os.path.join(b, V1, 'd')) == rv.forward_text('d', V2)
		assert os.lstat(os.path.join(a, V1)).st_mtime_ns == os.lstat(os.path.join(b, V1)).st_mtime_ns == SKELETON_MTIME
		assert not os.path.lexists(os.path.join(a, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
		assert not os.path.lexists(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
		assert os.path.isfile(os.path.join(a, V2, 'g')) and os.path.isfile(os.path.join(b, V2, 'd/f'))
		assert flushes == [1]
		# run again it changes nothing
		disks = snapshot_tree(a), snapshot_tree(b)
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
		assert (snapshot_tree(a), snapshot_tree(b)) == disks
		assert flushes == [1]
	finally:
		manifest.close()


# an old time a rename's moved mtime cannot equal
SKELETON_MTIME = 1_000_000_000_000_000_000


def skeleton_part(disk: str, rel: str) -> str:
	"""The hand-over's skeleton link of V1's top-level name rel, held by disk's part of the skeleton in staging, which keeps an old time."""
	staged = os.path.join(disk, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1)
	os.makedirs(staged, exist_ok=True)
	os.symlink(rv.forward_text(rel, V2), os.path.join(staged, rel))
	os.utime(staged, ns=(SKELETON_MTIME, SKELETON_MTIME), follow_symlinks=False)
	return staged


def a_skeleton_cut_between_disks(split_vault) -> tuple:
	"""
	The pool as a hand-over leaves it when its rename of the skeleton into V1 (spec section 5's step 5) reached disk a and not disk b: the
	tree's rename was flushed on both before, so each disk holds its part of the tree under V2's name; disk a holds its part of the skeleton
	under V1's, and disk b's part is still in staging. Through the pool V1 shows (from a), and so does the skeleton (from b). V2 has no change
	list. Returns (job_vault, disk a, disk b).
	"""
	job_vault, newest, a, b = split_vault
	os.rename(newest, os.path.join(job_vault, V2))
	os.mkdir(os.path.join(job_vault, V1))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(a, f'{V2}/g', 'y')
	on_disk(b, f'{V2}/d/f', 'x')
	link_on_disk(a, 'g')
	skeleton_part(b, 'd')
	return job_vault, a, b


def moving_a_skeletons_time(monkeypatch) -> list:
	"""
	A rename of a skeleton's folder moves its mtime, as f2fs does to a folder moved into another parent (hand_over() sets it back). The
	destinations it moved, which a test that reads the time compares with the folders it expects renamed in: a repair that renamed one by
	another call would pass with that one's time unmoved.
	"""
	real, moved = os.rename, []
	def rename(source, dest, **kwargs):
		real(source, dest, **kwargs)
		if os.path.basename(source).startswith(rv.SKELETON_PREFIX):
			os.utime(dest)
			moved.append(dest)
	monkeypatch.setattr(os, 'rename', rename)
	return moved


@pytest.mark.unit
@pytest.mark.parametrize('layout', ['r', None], ids=['layout r', 'no layout'])
def test_a_skeleton_renamed_in_on_one_disk_only_goes_in_on_the_other(split_vault, flushes, monkeypatch, layout):
	# fails on dd7e0df at the readlink of b's V1/d (FileNotFoundError): the pool cut sweep's kills at the skeleton's rename and the utime
	# after it, before the hand-over's last flush. V1 stood through the pool, from disk a, so the repair renamed nothing in, and disk b's
	# part of the skeleton stayed in staging, for the scan to remove with it every top-level entry of V1 that b held ('d' here), which
	# over a lost manifest nothing put back. The repair reads nothing of the manifest (since round 0.56: it read the layout for 0.54's
	# conversion, whose renames it finished): a manifest kept says 'r', one lost (a fresh one) says nothing, and both repair alike. Neither
	# case writes entries rows ('layout r' writes only the layout's meta row), as they put links back later, in the roll-forward
	job_vault, a, b = a_skeleton_cut_between_disks(split_vault)
	moved = moving_a_skeletons_time(monkeypatch)
	manifest = rv.VaultManifest(job_vault)
	try:
		if layout is not None:
			manifest.begin()
			manifest.set_layout(layout)
			manifest.commit()
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
		assert os.readlink(os.path.join(a, V1, 'g')) == rv.forward_text('g', V2)
		assert os.readlink(os.path.join(b, V1, 'd')) == rv.forward_text('d', V2)
		assert list(map(os.path.realpath, moved)) == [os.path.join(b, V1)] and os.lstat(os.path.join(b, V1)).st_mtime_ns == SKELETON_MTIME
		assert not os.path.lexists(os.path.join(a, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
		assert not os.path.lexists(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
		assert os.path.isfile(os.path.join(a, V2, 'g')) and os.path.isfile(os.path.join(b, V2, 'd/f'))
		assert flushes == [1]
		# run again it changes nothing
		disks = snapshot_tree(a), snapshot_tree(b)
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
		assert (snapshot_tree(a), snapshot_tree(b)) == disks
		assert flushes == [1]
	finally:
		manifest.close()


@pytest.mark.unit
def test_a_disk_gone_before_a_skeletons_rename_fails_the_repair_and_renames_nothing(split_vault, fake_pool, flushes):
	# fails on dd7e0df (no PoolNotReady, nothing renamed): that V2 has no change list is an absence through the pool, which a disk that is
	# gone makes true of the list it holds, and the skeleton's rename is done on each disk directly: the scan's guard is checked before
	# each rename. Disk a goes after the guard is made: PoolNotReady, and b's part is still in staging. Fails when the check comes after
	# the rename (b's part is in V1)
	job_vault, a, b = a_skeleton_cut_between_disks(split_vault)
	disk_a = snapshot_tree(a)
	manifest = rv.VaultManifest(job_vault)
	try:
		guard = rv.PoolGuard([job_vault])
		fake_pool.drop(a)
		with pytest.raises(rv.PoolNotReady):
			rv.repair_pool_vault(job_vault, guard)
	finally:
		manifest.close()
	assert os.path.islink(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1, 'd')) and not os.path.lexists(os.path.join(b, V1))
	assert os.readlink(os.path.join(a, V1, 'g')) == rv.forward_text('g', V2) and snapshot_tree(a) == disk_a
	assert not flushes


def an_empty_part_of_the_tree_beside_the_skeleton(split_vault) -> tuple:
	"""
	The pool as a hand-over leaves it when its rename of the tree (spec section 5's step 3) reached disk b and not disk a, whose part of the
	tree under V1 is an empty folder (the entries it held all went in the batch before): b holds the tree under V2's name, and each disk
	still holds its part of the skeleton in staging, a's of 'g' and b's of 'd'. Through the pool V1 shows (from a), and so do V2 and the
	skeleton. V2 has no change list. Returns (job_vault, disk a, disk b).
	"""
	job_vault, newest, a, b = split_vault
	os.rename(newest, os.path.join(job_vault, V2))
	os.mkdir(os.path.join(job_vault, V1))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	os.mkdir(os.path.join(a, V1))
	on_disk(b, f'{V2}/d/f', 'x')
	on_disk(b, f'{V2}/g', 'y')
	skeleton_part(a, 'g')
	skeleton_part(b, 'd')
	return job_vault, a, b


@pytest.mark.unit
def test_an_empty_part_of_the_tree_beside_a_part_of_the_skeleton_gives_way_to_it(split_vault, flushes, monkeypatch):
	# fails on dd7e0df at the readlink of a's V1/g (FileNotFoundError): the tree's rename (step 3) reached disk b and not disk a, whose part
	# of the tree under V1 is an empty folder (the entries it held all went in the batch before), and each disk holds a part of the
	# skeleton in staging. finish_tree_rename() leaves an empty folder alone, as it cannot tell an empty part of the tree from an empty part
	# of a skeleton renamed in; V1 stood through the pool, so nothing went in, and the skeleton stayed in staging, for the scan to remove: V1
	# then read empty. A part of the skeleton still in staging on the same disk says the folder is the tree's, and the skeleton's part takes its
	# place, so V2 keeps no folder on disk a, which held none of its entries
	job_vault, a, b = an_empty_part_of_the_tree_beside_the_skeleton(split_vault)
	moved = moving_a_skeletons_time(monkeypatch)
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert os.readlink(os.path.join(a, V1, 'g')) == rv.forward_text('g', V2)
	assert os.readlink(os.path.join(b, V1, 'd')) == rv.forward_text('d', V2)
	assert sorted(map(os.path.realpath, moved)) == [os.path.join(a, V1), os.path.join(b, V1)]
	assert os.lstat(os.path.join(a, V1)).st_mtime_ns == os.lstat(os.path.join(b, V1)).st_mtime_ns == SKELETON_MTIME
	assert not os.path.lexists(os.path.join(a, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	assert not os.path.lexists(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	assert not os.path.lexists(os.path.join(a, V2)) and os.path.isfile(os.path.join(b, V2, 'd/f')) and os.path.isfile(os.path.join(b, V2, 'g'))
	assert flushes == [1]


@pytest.mark.unit
def test_a_disk_gone_between_two_skeleton_renames_stops_the_repair_before_the_second(split_vault, fake_pool, flushes, monkeypatch):
	# pin: the scan's guard is checked before the second disk's rename of its part of the skeleton, not only once before the first (passes on
	# 587ca8f too; the look before the first rename is test_a_disk_gone_before_a_skeletons_rename_fails_the_repair_and_renames_nothing's). The
	# disks go in the order the pool lists them, a then b (split_vault adds them so, and FakePool lists them so): disk a, whose part goes in
	# first, goes right after that rename: PoolNotReady before b's, a's part in V1 (a cut's state, which the next scan finishes), b's still
	# in staging, and no flush. Fails when the guard is checked once, before the renames (b's part is in V1, and nothing is raised)
	job_vault, a, b = an_empty_part_of_the_tree_beside_the_skeleton(split_vault)
	real, dropped = os.rename, []
	def rename(source, dest, **kwargs):
		real(source, dest, **kwargs)
		if os.path.realpath(dest) == os.path.join(a, V1):
			dropped.append(dest)
			fake_pool.drop(a)
	monkeypatch.setattr(os, 'rename', rename)
	manifest = rv.VaultManifest(job_vault)
	try:
		with pytest.raises(rv.PoolNotReady):
			rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert dropped
	assert os.readlink(os.path.join(a, V1, 'g')) == rv.forward_text('g', V2) and not os.path.lexists(os.path.join(a, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	assert os.path.islink(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1, 'd')) and not os.path.lexists(os.path.join(b, V1))
	assert not flushes


@pytest.mark.unit
@pytest.mark.parametrize('new', ['none', 'committed'])
def test_a_skeleton_with_no_uncommitted_new_version_is_left_to_go_with_staging(split_vault, flushes, new):
	# pin: disk b holds a part of a skeleton in staging and nothing under V1's name, and the repair leaves that part to go with staging
	# (passes on dd7e0df too): with no V2, a hand-over cut before its tree's rename began (V1 is the tree, all of it on disk a, b holding
	# none); with V2 committed, a stale skeleton whose removal failed (V1's records are on disk a). Renamed in, its links would stand
	# beside V1's real entries
	job_vault, newest, a, b = split_vault
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(a, f'{V1}/g', 'y')
	skeleton_part(b, 'g')
	if new == 'committed':
		on_disk(a, f'{V2}/g', 'y2')
		os.mkdir(os.path.join(job_vault, V2))
		with open(rv.change_list_path(os.path.join(job_vault, V2), 1024, 1), 'w'):
			pass
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert os.path.isfile(os.path.join(a, V1, 'g')) and not os.path.lexists(os.path.join(b, V1))
	assert os.path.islink(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1, 'g'))
	assert flushes == []


@pytest.mark.unit
def test_a_tree_renamed_on_one_disk_only_gets_its_name_on_the_other(split_vault, flushes):
	job_vault, newest, a, b = split_vault
	os.mkdir(os.path.join(job_vault, V2))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(a, f'{V2}/here')
	on_disk(b, f'{V1}/there/x')
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert os.path.isfile(os.path.join(a, V2, 'here')) and os.path.isfile(os.path.join(b, V2, 'there/x'))
	assert not os.path.lexists(os.path.join(b, V1))
	assert flushes


@pytest.mark.unit
def test_a_disk_gone_before_a_tree_is_renamed_fails_the_repair_and_renames_nothing(split_vault, fake_pool, flushes):
	# the repair judges by a listing through the pool (a new version with no change list, which a disk that is gone makes true of the list it
	# holds) and renames on each disk directly: the scan's guard is checked before each rename. Disk a goes after the guard is made and before the
	# rename on b: PoolNotReady, and b's folder still has the old name. Fails when the check comes after the rename (b's tree is under its new name)
	job_vault, newest, a, b = split_vault
	os.mkdir(os.path.join(job_vault, V2))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(a, f'{V2}/here')
	on_disk(b, f'{V1}/there/x')
	manifest = rv.VaultManifest(job_vault)
	try:
		guard = rv.PoolGuard([job_vault])
		fake_pool.drop(a)
		with pytest.raises(rv.PoolNotReady):
			rv.repair_pool_vault(job_vault, guard)
	finally:
		manifest.close()
	assert os.path.isfile(os.path.join(b, V1, 'there/x')) and not os.path.lexists(os.path.join(b, V2))
	assert not flushes


@pytest.mark.unit
def test_a_skeleton_on_its_way_in_is_no_tree(split_vault, flushes):
	# past the flush between the renames every disk has the tree under its new name: a disk's folder under the old one is the skeleton's
	job_vault, newest, a, b = split_vault
	os.mkdir(os.path.join(job_vault, V2))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	link = link_on_disk(a, 'g')
	assert rv.finish_tree_rename(job_vault, V1, rv.PoolGuard([job_vault])) is False
	assert os.path.islink(link)


@pytest.mark.unit
def test_no_new_folder_means_no_tree_to_rename(split_vault):
	job_vault, newest, a, b = split_vault
	on_disk(b, f'{V1}/there/x')
	assert rv.finish_tree_rename(job_vault, V1, rv.PoolGuard([job_vault])) is False
	assert os.path.isfile(os.path.join(b, V1, 'there/x'))


@pytest.mark.unit
@pytest.mark.parametrize('second', ['full', 'empty', 'none'])
def test_a_skeleton_left_beside_a_committed_version_is_no_tree_to_rename(tmp_path, fake_pool, flushes, second):
	# the rm of a hand-over's skeleton failed, and V2 committed since: its list is there. disk b's folder of V1 holds the only copy of what V1
	# changed, and is not the tree of a hand-over, whatever V2 holds on that disk
	job_vault, newest = a_vault(str(tmp_path), {'g': 'y'})
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	os.mkdir(os.path.join(job_vault, V2))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(b, f'{V1}/old-record', 'the only copy')
	on_disk(a, f'{V2}/tree-a')
	if second == 'full':
		on_disk(b, f'{V2}/tree-b')
	elif second == 'empty':
		os.makedirs(os.path.join(b, V2))
	with open(rv.change_list_path(os.path.join(job_vault, V2), 1024, 1), 'w'):
		pass
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert os.path.isfile(os.path.join(b, V1, 'old-record'))
	assert not os.path.lexists(os.path.join(b, V2, 'old-record'))
	assert flushes == []


@pytest.mark.unit
def test_a_walk_does_not_read_a_folder_an_rm_is_removing(tmp_path, fake_pool, monkeypatch):
	# through mergerfs a lstat of a folder an rm -rf is at can answer EBADF, and the attempt would fail on it
	job_vault, newest = a_vault(str(tmp_path), {'d/e/f': 'x', 'd/g': 'y'})
	fake_pool.add(job_vault, ['a', 'b'])
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	writer.record('d/e', False)
	writer.removing.add('d/e')
	busy = writer.path('d/e')
	real = rv.kind_at
	monkeypatch.setattr(rv, 'kind_at', lambda path: pytest.fail(f'{path} read during its removal') if path == busy else real(path))
	writer.record('d', False)


@pytest.mark.unit
def test_a_folder_queued_for_removal_is_known_to_the_writer(tmp_path, fake_pool):
	job_vault, newest = a_vault(str(tmp_path), {'d/e/f': 'x', 'g': 'y'})
	fake_pool.add(job_vault, ['a', 'b'])
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	class Queue:
		def run_command(self, command):
			return command
	removals = []
	writer.remove_queued('d/e/', True, Queue(), removals)
	writer.remove_queued('g', False, Queue(), removals)
	assert writer.removing == {'d/e'}
	assert len(removals) == 2


@pytest.mark.unit
def test_the_plan_of_a_batch():
	# flushes at 2 and 5, the change list at 4: an interval is cut before its next flush
	trace = [['mkdir', 'x'], ['flush'], ['rename', 'V1--a', 'V2--a'], ['mkdir', f'{rv.CHANGE_LIST_FOLDER_PREFIX}x'], ['flush'], ['commit'], ['end']]
	assert flushes_of(trace) == [0, 2, 5]
	assert boundaries(trace) == {0, 1, 2, 3, 4, 5, 6}
	runs = planned_runs(trace, 2)[:-SAMPLED[2]]
	assert (1, 0, 1) in runs and (4, 2, 4) in runs and (6, 5, 6) in runs
	for kill, *cuts in planned_runs(trace, 2) + planned_runs(trace, 3):
		f = max(position for position in flushes_of(trace) if position <= kill)
		assert all(f <= cut <= kill for cut in cuts)


@pytest.mark.unit
def test_the_flush_after_the_last_record_of_a_batch():
	# FAILS: the parent has no records_begun(), and with any rule of records_flushed()'s or records_begun()'s broken it fails, as run on copies.
	# The prune, the hand-over (its skeleton, a flush after each rename, the version before's own times given back before the last), a record by a
	# hard link through staging, the folder's times, then the copy step (a link from the version before into the tree) and the change list: the
	# first record is step 11, the first change past the hand-over's flush (10; past its rename alone it would be 9), and the last 13, so its
	# flush is 14. A flush, a commit and the end carry the last call's paths, which no record is, nor a link's source: either read as a record's,
	# the answer is 18
	trace = [['rename', 'V0--a', f'{rv.STAGING_NAME}/V0--a'], ['flush'], ['mkdir', f'{rv.STAGING_NAME}/{rv.SKELETON_PREFIX}V2--a'],
		['symlink', f'{rv.STAGING_NAME}/{rv.SKELETON_PREFIX}V2--a/d'], ['flush'], ['rename', 'V2--a', 'V3--a'], ['flush'],
		['rename', f'{rv.STAGING_NAME}/{rv.SKELETON_PREFIX}V2--a', 'V2--a'], ['utime', 'V2--a'], ['flush', 'V2--a'], ['link', 'V3--a/d/x', f'{rv.STAGING_NAME}/1'],
		['rename', f'{rv.STAGING_NAME}/1', 'V2--a/d/x'], ['utime', 'V2--a/d'], ['flush', 'V2--a/d'], ['Popen'], ['link', 'V2--a/kept', 'V3--a/n/.p'],
		['rename', 'V3--a/n/.p', 'V3--a/n/kept'], ['flush'], ['mkdir', f'{rv.CHANGE_LIST_FOLDER_PREFIX}x'], ['commit', 'V2--a/d'], ['end', 'V2--a/d']]
	assert records_begun(trace) == 10
	assert records_flushed(trace) == 14
	# each rule of what a record changes, alone among the records: the version before's own folder (its times), a path in it, staging itself (made
	# before the first record) and a path in it (a record's hard link). With that rule broken, the last change is the hand-over's: 10, not 12
	head, tail = trace[:10], [['flush'], ['Popen'], ['link', 'V2--a/kept', 'V3--a/n/.p'], ['flush'], ['mkdir', f'{rv.CHANGE_LIST_FOLDER_PREFIX}x'], ['commit'], ['end']]
	for record in (['utime', 'V2--a'], ['utime', 'V2--a/d'], ['mkdir', rv.STAGING_NAME], ['link', 'V3--a/d/x', f'{rv.STAGING_NAME}/1']):
		assert records_flushed(head + [record] + tail) == 12, record
	# a step past the change list is the commit's, whatever it names (a removal in staging here), never a record
	assert records_flushed(head + [['utime', 'V2--a/d']] + tail[:5] + [['remove', f'{rv.STAGING_NAME}/1']] + tail[5:]) == 12


# --- a pool of images ---

def private_mounts() -> None:
	'''This process's mounts are its own from here on: none reaches the host's table, or another worker's, and all go when it ends.'''
	os.unshare(os.CLONE_NEWNS)
	subprocess.run(['mount', '--make-rprivate', '/'], check=True)


class Pool:
	'''
	A mergerfs at root/vault over one image per disk, mounted at root/d<i>: new ones, or copies of those in template. Every path is the same in
	each worker. mergerfs's stderr goes to work/mergerfs.err, a new one at each start; broken() says what went wrong under the pool that no
	oracle reads.
	'''
	# the seconds mergerfs has to end after its lazy unmount, and again after its kill (end_mergerfs()), each of the two waits recorded before its
	# outcome (note_wait_seconds())
	STOP_SECONDS = HANG_SECONDS

	def __init__(self, root: str, work: str, disks: int, template: str = None, options: str = MERGERFS_OPTIONS):
		self.options = options
		self.root = root
		self.work = work
		self.vault = os.path.join(root, 'vault')
		self.branches = [os.path.join(root, f'd{disk}') for disk in range(disks)]
		self.template = template
		self.images = []
		self.mergerfs = None
		self.errors = os.path.join(work, 'mergerfs.err')
		# a line for each rm behind the pool of another name than one used once in staging (CutPoints), from the run's children
		self.strays = os.path.join(work, 'strays')
		# a line for each mergerfs that exited before its umount
		self.exits = []
		# whether the mergerfs of the last start() is stopped: its exit is then either in exits or the umount's own
		self.stopped = True

	def start(self) -> None:
		with open(self.errors, 'wb') as errors:
			self.mergerfs = subprocess.Popen(['mergerfs', '-f', ':'.join(self.branches), self.vault, '-o', self.options], stdout=subprocess.DEVNULL, stderr=errors)
		self.stopped = False
		# the wait for the mount, recorded before any failure. A mergerfs that did not start by then is ended here, killed and reaped: nothing else
		# holds its Popen (__enter__() closes the images and raises)
		waited = time.monotonic()
		deadline = waited + HANG_SECONDS
		while not os.path.ismount(self.vault):
			if self.mergerfs.poll() is not None or time.monotonic() >= deadline:
				note_wait_seconds(time.monotonic() - waited, 'test_pool_cut:Pool.start', HANG_SECONDS)
				self.end_mergerfs()
				raise AssertionError('mergerfs did not start')
			time.sleep(0.002)
		note_wait_seconds(time.monotonic() - waited, 'test_pool_cut:Pool.start', HANG_SECONDS)

	def exited(self) -> str:
		'''The line of a mergerfs that exited: its status (-6, SIGABRT, for an assertion of its node table) and its stderr's end.'''
		try:
			with open(self.errors, errors='replace') as f:
				said = ' '.join(f.read().split())[-1000:]
		except OSError as e:
			said = f'its stderr cannot be read: {e}'
		return f'mergerfs exited with {self.mergerfs.returncode} before its umount, the pool gone for every program on it: {said or "it said nothing"}'

	def stop(self) -> None:
		if self.stopped:
			# stopped already: a stop that timed out (below) has left the mount detached, and a second one, by the exit of a pool whose power_back()
			# raised it, would run umount -l on a path that is no mount and replace the timeout in flight with its failure
			return
		gone = self.mergerfs.poll() is not None
		subprocess.run(['umount', '-l', self.vault], check=True)
		waited = time.monotonic()
		try:
			self.mergerfs.wait(self.STOP_SECONDS)
		except subprocess.TimeoutExpired:
			note_wait_seconds(time.monotonic() - waited, 'STOP_SECONDS', self.STOP_SECONDS)
			# the lazy unmount ends mergerfs only once nothing holds the mount, and a program stuck in a request mergerfs has taken holds it for
			# good (a kill does not end such a program: crash_child.in_child()). mergerfs's own end closes /dev/fuse, which aborts the connection
			# and ends every request it held, the program with it. Still reported: the raise is the stop's own
			self.end_mergerfs()
			raise
		note_wait_seconds(time.monotonic() - waited, 'STOP_SECONDS', self.STOP_SECONDS)
		self.stopped = True
		if gone:
			self.exits.append(self.exited())

	def end_mergerfs(self) -> None:
		'''
		The mergerfs of the last start() killed and reaped, for a mergerfs a lazy unmount did not end (stop()) and one that did not start
		(start()): the pool counts as stopped. Its wait is bounded by STOP_SECONDS and recorded before its outcome; one that outlasts it, a
		mergerfs the kernel holds past its SIGKILL, raises TimeoutExpired, and is reaped by subprocess's own clean-up once it ends.
		'''
		self.stopped = True
		self.mergerfs.kill()
		waited = time.monotonic()
		try:
			self.mergerfs.wait(self.STOP_SECONDS)
		finally:
			note_wait_seconds(time.monotonic() - waited, 'STOP_SECONDS', self.STOP_SECONDS)

	def broken(self) -> list:
		'''What went wrong under the pool that the oracle does not read, as lines: each mergerfs that exited before its umount, the one now among them, once, and each stray rm (CutPoints). A run with any is wrong.'''
		lines = self.exits + ([self.exited()] if not self.stopped and self.mergerfs.poll() is not None else [])
		try:
			with open(self.strays) as f:
				lines += f.read().splitlines()
		except FileNotFoundError:
			pass
		return lines

	def power_back(self) -> None:
		'''After the shutdown of every disk: the pool lazily unmounted, each image mounted again, which recovers it, and the pool mounted.'''
		self.stop()
		for image in self.images:
			image.remount()
		self.start()

	def keep_images(self, folder: str) -> None:
		os.makedirs(folder, exist_ok=True)
		for number, image in enumerate(self.images):
			image.keep = os.path.join(folder, f'd{number}.image')

	def __enter__(self) -> 'Pool':
		self.stack = contextlib.ExitStack()
		# a worker's runs share its work folder: the strays are this pool's
		with contextlib.suppress(FileNotFoundError):
			os.remove(self.strays)
		try:
			os.makedirs(self.vault, exist_ok=True)
			for number, branch in enumerate(self.branches):
				source = None if self.template is None else os.path.join(self.template, f'd{number}.image')
				self.images.append(self.stack.enter_context(LoopImage(os.path.join(self.work, f'd{number}'), IMAGE_MIB, source, branch)))
			self.start()
		except BaseException:
			self.stack.close()
			raise
		return self

	def __exit__(self, *_) -> None:
		try:
			self.stop()
		finally:
			self.stack.close()


# --- the two batches ---

class Shape:
	'''A batch on a pool of so many disks: its template, built once, what a run does and what it must find. Its paths are the same in each worker.'''
	# how the pool places a new entry; a shape may force it
	mergerfs_options = MERGERFS_OPTIONS
	# the vault database the retry meets, for the sweep's count of placements: 'kept' as the cut left it, 'lost' where again() empties it
	database = 'kept'

	def __init__(self, disks: int, options: dict = None):
		self.disks = disks
		self.options = options or {}
		self.name = f'{self.batch}-{disks}' + ('-only-sync-attributes' if self.options else '')
		self.base = os.path.join(SCRATCH, 'pool-cut')
		self.root = os.path.join(self.base, self.name)
		self.template = os.path.join(self.root, 'template')
		self.wanted = None

	def job_paths(self):
		return create_job(self.root)

	def planned(self, trace: list) -> list:
		'''The runs the sweep takes of a batch of these steps: planned_runs()'s and window_runs()'s.'''
		return planned_runs(trace, self.disks) + window_runs(trace, self.disks)

	def keep_failed(self) -> bool:
		'''True once: one failed run's images are kept.'''
		try:
			os.mkdir(os.path.join(self.base, 'failed'))
			return True
		except FileExistsError:
			return False

	def load(self) -> None:
		with open(os.path.join(self.template, 'wanted.pickle'), 'rb') as f:
			self.wanted = pickle.load(f)

	def build_template(self, fixture) -> None:
		'''Build it, in a mount namespace of its own, unless this session did: a template of older code proves nothing.'''
		if self.name not in BUILT:
			if not BUILT:
				shutil.rmtree(os.path.join(self.base, 'failed'), ignore_errors=True)
			BUILT.add(self.name)
			shutil.rmtree(self.root, ignore_errors=True)
			os.makedirs(self.template)
			def build():
				job = self.job_paths()
				write_rule(job)
				with Pool(self.root, os.path.join(self.root, 'building'), self.disks, options=self.mergerfs_options) as pool:
					wanted = self.build(job, fixture)
					pool.keep_images(self.template)
				with open(os.path.join(self.template, 'wanted.pickle'), 'wb') as f:
					pickle.dump(wanted, f)
			[failure] = in_workers([build])
			assert failure is None, failure
		self.load()

	def read_through_the_commands(self, job, wanted: dict, work: str, rng) -> list:
		'''One file of each kept version, restored by the command: what came out wrong, as lines.'''
		lines = []
		out = os.path.join(work, 'restored')
		def read():
			for number, view in sorted(wanted.items()):
				files = sorted(rel for rel, entry in view.items() if entry.kind == 'f' and not rel.endswith(UNREADABLE))
				if not files:
					continue
				rel = rng.choice(files)
				shutil.rmtree(out, ignore_errors=True)
				os.makedirs(out)
				code = rv.run_command(['restore', os.path.join(job.monitor, rel), out, '--version', str(number), '--rule', job.rule_path])
				restored = os.path.join(out, os.path.basename(rel))
				if code != 0 or not os.path.exists(restored):
					lines.append(f'V{number}:{rel!r}: the restore answered {code}')
				elif sha256_of(restored) != view[rel].data:
					lines.append(f'V{number}:{rel!r}: the restore gave other contents')
			with open(os.path.join(work, 'read.json'), 'w') as f:
				json.dump(lines, f, ensure_ascii=True)
			return True
		outcome = in_child(job, None, read, deadline=CHILD_ANSWER_SECONDS)
		if outcome.error is not None:
			return [f'the read through the commands: {outcome.error}']
		with open(os.path.join(work, 'read.json')) as f:
			return json.load(f)


class MixedBatch(Shape):
	'''The mixed batch of spec section 9, with its prune.'''
	batch = 'mixed'
	# whether the oracle reads folder times
	folder_times = True

	def build(self, job, fixture) -> dict:
		base = build_base(job, **self.options)
		apply_batch3(job)
		return {1: base[1], 2: base[2], 3: expected_of(snapshot_tree(job.monitor), base[2])}

	def work(self, job, points: CutPoints) -> bool:
		entries, touched = batch3_of(job)
		committed = run_do_backup(job, entries, self.options, touched=touched, matched_since=time.time_ns())
		points.finished()
		return committed

	def again(self, job, fault, points=None):
		return retry(job, fault=fault, options=self.options, points=points)

	def wrong(self, job) -> tuple:
		'''(what is wrong, as lines; {version number: view} of the versions kept.) The lists, their names and their rows, and the shape of the links (link_shape_wrong()), too.'''
		from tests.crash_batches import link_shape_wrong
		job_vault = job.job_vault
		wanted = after_retries(job_vault, self.wanted)
		lines = (check_vault(job_vault, wanted, set(), folder_times=self.folder_times, free_file_meta=bool(self.options.get('only_sync_attributes')))
			+ view_truth.wrong_lists(job_vault) + unlisted_changes(job_vault, job.monitor, wanted) + link_shape_wrong(job_vault))
		return lines, wanted


class MixedBatchManifestLost(MixedBatch):
	'''
	# pin: the runs a lost manifest leaves exact on a pool, those outside the batch's records; in the VM only (root, mergerfs). The mixed batch,
	its links among it, cut with each disk put back at its own point, over a lost manifest (spec section 1, item 6): the start after the cut
	finds an empty file where the vault database was, as tests/test_crash_harness.py's lose_the_manifest() and then the refusal's way out
	leave it (from round 0.56 a vault on a pool with versions and no database is refused, as a disk out of the pool's list can hide it; the
	empty file reads as a database recording nothing, as the one the start's open made over a lost database before). Its runs are those killed before the batch's first
	record (records_begun()), every disk put back in the prune or the hand-over, whose states the limitation below does not name; and those
	whose every disk is put back past the flush after its last record (records_flushed()): the copy step, where the links are made, their
	placement, and the commit. A run killed among the records, one disk put back before a record and another after it, is the approved
	limitation "A manifest lost after a cut, on a pool": an older version can lose an entry, with no error, as it did in the test VM
	(2026-12-06), on 0.55.7's daemon as on this one, with links or none. Past the last record the version before is whole on every disk and
	the cut tree is rolled forward: over a lost manifest on a pool the start copies again what the batch made (new_in_tree()), a placed link
	among it, and the rows rebuilt from the tree name a partial copy the cut left, which the comparison removes, as the monitored tree holds no
	such name. Folder times are left out of the oracle's read, as test_every_kill_point_on_r() leaves them out over a lost manifest: no row
	records the time to give back (the approved limitation "After a crash, a folder whose row holds no record can keep the backup's time").
	Round 0.56.1 (spec 1.1 step 3) [Q106] (a), [Q105] (a): the empty file is a database naming no version. By what each run left, not by its
	kill point: where the cut left one change list at its name in a private folder of the write's mark (from the list's rename there on, before
	the commit point as after it: the write gives the list its name only once it is whole and fsynced, after the copies' flush on every disk, and
	flushes its folder right after the rename), the retry's scan places it, the version as the batch made it, and the retry commits; a cut
	before that rename leaves only the temporary name, or the folder empty, which is never placed. Otherwise current_version, read on each
	disk, decides as off a pool: a cut before the link's swap (in the prune or the hand-over, or past the last record's flush) leaves it
	naming the version before, so a skeleton is removed and the tree rolled forward, as above. One run's cut leaves one list of the folder
	at most, so the sweep never reaches several whole lists of one folder in private folders of the write's mark, of which the scan places
	one (round 0.56.2, spec section 1; 0.56.1 refused them with T-C (i)), which tests/test_r_scan.py pins
	(test_of_several_whole_lists_one_is_placed). A refusal of the retry fails the run, as for every shape.
	'''
	batch = 'mixed-manifest-lost'
	folder_times = False
	database = 'lost'
	# the folders whose missing row wrong() passes over: again() names them (folders_made())
	untold = frozenset()

	def planned(self, trace: list) -> list:
		# each disk lies between the last flush and the kill: a kill before the first record has every disk put back before it, and one past the
		# last record's flush every disk there or later
		begun, start = records_begun(trace), records_flushed(trace)
		# the copy step's links (a link that changes neither the version before nor staging) lie past the last record, or the shape cuts none of
		# them; 0.55.7's daemon, which the VM runs it on too, makes none
		changes = set(changes_before_the_list(trace))
		assert all(number > start for number, step in enumerate(trace, 1) if step[0] == 'link' and number not in changes), 'a link of the copy step lies before the flush of the last record'
		return [run for run in super().planned(trace) if run[0] <= begun or run[0] >= start]

	def again(self, job, fault, points=None):
		lose_the_manifest(job)
		open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()
		self.untold = self.folders_made(job, points.disks)
		return super().again(job, fault, points)

	def folders_made(self, job, disks: list) -> set:
		'''
		The folders that the cut batch made in version 3's tree and version 2 lacks, as the retry finds them on a disk of the pool: the retry keeps them, over the lost database,
		and its list names none of them (docs/limitations.md, "After a cut on a pool with the vault database lost, a version's change list leaves out its new folders"). None where a list of
		version 3 is there, at its name or whole in a private folder: the batch's own, which names each. Read on each disk, as a look through the pool before the scan's repairs is a
		state of its own (looked_into()).
		'''
		vaults = [glob.escape(os.path.join(disk, job.job_name)) for disk in disks]
		if any(not os.path.isdir(path) for vault in vaults for folder in ('', rv.WHOLE_LIST_FOLDER_PREFIX + '*') for path in glob.glob(os.path.join(vault, folder, 'V3--*'))):
			return set()
		made = {os.path.relpath(os.path.join(folder, name), tree) for vault in vaults for tree in glob.glob(os.path.join(vault, 'V3--*')) for folder, names, _ in os.walk(tree) for name in names}
		return made - set(self.wanted[2])

	def wrong(self, job) -> tuple:
		lines, wanted = super().wrong(job)
		untold = tuple(f"V3:{rel!r}: no row of its change list names it: V2 holds None, V3 EntryView(kind='d'," for rel in self.untold)
		return [line for line in lines if not line.startswith(untold)], wanted


# what the changed file holds at the retry of MixedBatchManifestLostChanged
CHANGED_BEFORE_THE_RETRY = 'changed between the cut and the retry'


class MixedBatchManifestLostChanged(MixedBatchManifestLost):
	'''
	Round 0.56.1's F2 state, which no shape of the sweep reached (round 0.56.2 spec section 15 item 3): batch 3 cut at each kill point from the
	step that gives its change list its own name in its private folder to its commit point, every disk put back at the kill, so each disk holds
	that list whole at its name and the vault database names the version before; then the database lost as the parent's again() loses it, and
	a file of the monitored tree changed before the retry. The retry's scan places the list (round 0.56.1 [Q105] (a); from round 0.56.2 whatever
	the database names, the user's answer of 2026-12-17, Q113 (a)): V3 is batch 3's as it was made, and the retry's comparison makes a newer
	version holding the changed file. 0.56 removed such a private folder and rolled the tree forward, as the tree was at the retry: V3 held the
	changed file. The window is found by what each step does, with no name 0.56 lacks, so the same shape runs on 0.56's code: on this branch the
	rename of the list from its temporary name, its last step before the commit; on 0.56 the open that wrote the list at its own name, then the
	steps up to the commit. Every worker of the sweep shares the monitored tree (off the pool, only read), so its runs go through
	with_its_own_monitored_tree().
	'''
	batch = 'mixed-manifest-lost-changed'

	def __init__(self, disks: int, options: dict = None):
		super().__init__(disks, options)
		# the view of the monitored tree again() changed, a version made from it holds
		self.changed = None

	def planned(self, trace: list) -> list:
		# None where the trace holds no such step, so the test's own assert on an empty plan names what is missing
		named = next((number for number, step in enumerate(trace, 1) if step[0] in ('rename', 'open') and len(step) > 1
			and os.path.dirname(step[-1]).startswith(rv.CHANGE_LIST_FOLDER_PREFIX) and rv.parse_change_list_name(os.path.basename(step[-1])) is not None), None)
		committed = None if named is None else next((number for number, step in enumerate(trace, 1) if number > named and step[0] == 'commit'), None)
		if committed is None:
			return []
		# killed with named to committed - 1 steps done: the list at its name, the commit not run; each disk synced at the kill
		return [(kill, *[kill] * self.disks) for kill in range(named, committed)]

	def changed_rel(self) -> str:
		'''The file again() changes: the first, by name, of batch 3's readable files with a plain name.'''
		return min(rel for rel, entry in self.wanted[3].items() if entry.kind == 'f' and not rel.endswith(UNREADABLE) and rel.isascii() and rel.isprintable())

	def again(self, job, fault, points=None):
		# MixedBatch's retry, re-implemented here as the parent's runs it at once: the file's change goes between the database's loss and the retry
		lose_the_manifest(job)
		open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()
		put_text(job.monitor, self.changed_rel(), CHANGED_BEFORE_THE_RETRY)
		self.changed = expected_of(snapshot_tree(job.monitor), self.wanted[3])
		return retry(job, fault=fault, options=self.options, points=points)

	def wrong(self, job) -> tuple:
		'''
		As MixedBatch.wrong(), with a wanted of its own: V1 to V3 as built, and each version above 3 (the retry's, and any further one of the
		comparison's) holding the changed tree's view, the kept ones the newest KEEP. after_retries() would map those to batch 3's view, which
		would call the version the retry makes wrong.
		'''
		from tests.crash_batches import KEEP, link_shape_wrong
		job_vault = job.job_vault
		newest = max((number for number in map(version_number, os.listdir(job_vault)) if number is not None), default=3)
		views = {**self.wanted, **{number: self.changed for number in range(4, newest + 1)}}
		wanted = {number: views[number] for number in range(max(1, newest - KEEP + 1), newest + 1)}
		lines = (check_vault(job_vault, wanted, set(), folder_times=self.folder_times, free_file_meta=bool(self.options.get('only_sync_attributes')))
			+ view_truth.wrong_lists(job_vault) + unlisted_changes(job_vault, job.monitor, wanted) + link_shape_wrong(job_vault))
		if self.changed is not None and newest <= 3:
			# a retry that never saw the changed tree makes no version above 3, and V1 to V3 alone would read right: the state is not reached.
			# self.changed is set by again() alone: run_uncut() asks this method for a batch with no retry, whose newest is 3 and which holds
			# no changed tree to look for
			lines.append(f'no version above 3 (the newest {newest}): the retry made none from the tree changed before it')
		return lines, wanted


def run_uncut(shape: Shape, work: str, cut_fault=None) -> tuple:
	'''(the steps of the batch with nothing cut, the bytes its images hold at the end).'''
	job = shape.job_paths()
	with Pool(shape.root, work, shape.disks, shape.template, shape.mergerfs_options) as pool:
		points = CutPoints(job.job_vault, pool)
		def batch():
			done = shape.work(job, points)
			with open(os.path.join(work, 'trace.json'), 'w') as f:
				json.dump(points.trace, f)
			return done
		def fault(module):
			real_flushes(points)(module)
			if cut_fault is not None:
				cut_fault(module)
		outcome = in_child(job, None, batch, fault, points=points, deadline=CHILD_ANSWER_SECONDS)
		assert outcome.error is None and outcome.committed is True, outcome.error
		assert pool.broken() == [], pool.broken()[:4]
		held = sum(os.stat(image.image).st_blocks * 512 for image in pool.images)
		lines, _ = shape.wrong(job)
		assert lines == [], lines[:8]
	with open(os.path.join(work, 'trace.json')) as f:
		return json.load(f), held


def on_two_disks(folders: list) -> list:
	'''
	What stands in more than one of folders (the job vault's part on each disk of the pool) and is not a folder in each, as lines. The pool shows the
	first disk's part alone, so another disk's older one is read by no oracle, and is what a version holds once the disks are listed in another
	order. Under these pools' create policy (pfrd) a name is made on one disk, and mergerfs's rename and unlink take every disk's part.
	'''
	held = {}
	for disk in folders:
		for folder, names, files in os.walk(disk):
			for name in names + files:
				path = os.path.join(folder, name)
				held.setdefault(os.path.relpath(path, disk), []).append(stat.S_ISDIR(os.lstat(path).st_mode))
	return [f'{rel!r}: on {len(found)} disks of the pool' for rel, found in sorted(held.items()) if len(found) > 1 and not all(found)]


def judged(shape: Shape, job, work: str, seed: str, branches: list) -> list:
	'''
	What is wrong in the vault after a run, as lines: the oracle's, the row oracle's (judged_rows()), the names two disks hold (on_two_disks()), and,
	with none of these, a file of each version read through the commands. Reading the vault is the run's result: a vault wrong enough that a read
	of it fails (a link that shows a file and opens none) is a wrong run, never a failure of the rig.
	'''
	try:
		wrong, wanted = shape.wrong(job)
		wrong = wrong + judged_rows(job) + on_two_disks([os.path.join(branch, job.job_name) for branch in branches])
		return wrong or shape.read_through_the_commands(job, wanted, work, random.Random(seed))
	except OSError as e:
		return [f'the vault cannot be read: {type(e).__name__}: {e}']


def judged_rows(job) -> list:
	'''What the manifest's checked rows say that the entries they describe do not (the row oracle), as lines: a vault whose rows cannot be read is a wrong run, as in judged().'''
	try:
		return [f'row: {line}' for line in rows_match_vault(job.job_vault)]
	except (OSError, sqlite3.Error) as e:
		return [f'the rows cannot be read: {type(e).__name__}: {e}']


def looked_into(folder: str) -> None:
	'''An outside look into folder through the pool, as ls -lR makes one: each folder below it listed and each entry's lstat, which makes the kernel look up every name. An entry that fails is passed over, as ls goes on past it.'''
	# os.walk() yields nothing for a folder it cannot list, so a wrong path would make the look a silent no-op (final review, t17-1)
	assert os.path.isdir(folder), folder
	for root, folders, files in os.walk(folder):
		for name in folders + files:
			with contextlib.suppress(OSError):
				os.lstat(os.path.join(root, name))


def one_run(shape: Shape, work: str, kill: int, cuts: tuple, cut_fault=None, retry_fault=None, look: str = None) -> list:
	'''
	What is wrong after the run (kill, cuts), as lines (judged()). Empty means it passed. With look, a
	folder name in the job vault, that folder is looked into through the pool once the pool is back, before the retry's scan (looked_into()).
	'''
	job = shape.job_paths()
	lines = []
	with Pool(shape.root, work, shape.disks, shape.template, shape.mergerfs_options) as pool:
		at = {}
		for disk, position in zip(pool.branches, cuts):
			at.setdefault(position, []).append(disk)
		points = CutPoints(job.job_vault, pool, kill, at)
		def fault(module):
			real_flushes(points)(module)
			if cut_fault is not None:
				cut_fault(module)
		cut = in_child(job, None, lambda: shape.work(job, points), fault, points=points, deadline=CHILD_ANSWER_SECONDS)
		if not cut.killed:
			lines.append(f'the cut run: {cut.error or "it was not cut"}')
		pool.power_back()
		if look is not None:
			looked_into(os.path.join(job.job_vault, look))
		flushing = real_flushes()
		def fault_after(module):
			flushing(module)
			# a retry whose scan logs the placement's WARNING (before the placement's steps, so a placement that then failed counts too) makes
			# PLACED_MARK in the work folder, which run_all() records
			logged = module.backuperTeeLogToTl
			def log(path, message, *args, **kwargs):
				if str(message).startswith('Placing the change list of '):
					open(os.path.join(work, PLACED_MARK), 'a').close()
				return logged(path, message, *args, **kwargs)
			module.backuperTeeLogToTl = log
			if retry_fault is not None:
				retry_fault(module)
		again = shape.again(job, fault_after, CutPoints(job.job_vault, pool))
		if again.error is not None or again.committed is not True:
			lines += [f'the retry: {again.error or again}']
		else:
			lines += judged(shape, job, work, f'{kill} {cuts}', pool.branches)
		lines += pool.broken()
		if lines and shape.keep_failed():
			pool.keep_images(os.path.join(shape.base, 'failed', f'{shape.name}-{kill}-{"-".join(map(str, cuts))}'))
	return lines


# --- side by side ---

# the seconds a worker may give no sign of life before in_workers() takes it for stalled. Five hang stops: a case whose crash child hangs can spend
# that many (the child's answer, its exit, its group's end, two on its mergerfs's stop), and has to fail by them first, as they name the child.
# And 40 s for the case itself, twice the slowest so far (18.198 s of 20,770, in the test VM's sweep on 2026-12-22 beside other work on the host,
# 49% of the VM's CPU time stolen)
CASE_SECONDS = 5 * HANG_SECONDS + 40


def has_ended(exited: int, seconds: float) -> bool:
	'''Whether the process of the pidfd exited has ended, waited for seconds at most.'''
	waiting = select.poll()
	waiting.register(exited, select.POLLIN)
	return bool(waiting.poll(max(seconds, 0) * 1000))


def end_worker(pid: int, exited: int) -> bool:
	'''
	The worker pid and its children killed, its mergerfs among them, whose end frees a FUSE call the worker hangs in. Whether the worker ended within
	HANG_SECONDS (exited is its pidfd), and was then reaped: one the kernel holds past its kill is left, as a waitpid() for it would stall for good.
	'''
	children = []
	for listed in glob.glob(f'/proc/{pid}/task/*/children'):
		with contextlib.suppress(OSError), open(listed) as f:
			children += map(int, f.read().split())
	for process in [pid, *children]:
		with contextlib.suppress(ProcessLookupError):
			os.kill(process, signal.SIGKILL)
	gone = has_ended(exited, HANG_SECONDS)
	if gone:
		os.waitpid(pid, 0)
	return gone


def in_workers(jobs: list, rows=()) -> list:
	'''
	Each of jobs in a forked process with mounts of its own, side by side; what each failed with, None for one that ended well.
	A worker that fails writes its failure text to a file of its own, in a folder this call makes and removes, and exits with status 1; the call
	waits for each worker to exit and then reads the file. A file, not a pipe: a pipe's write end is inherited by every crash child the worker
	forks (crash_child.in_child()), and one stuck in a FUSE request mergerfs has taken, which a kill does not end, holds it for good, so a read to
	its end stalls the call, silently, and a read that stops at the worker's exit has to guess where the worker's last write is. A file has no
	such end to wait for: the worker itself exits, unless it is stalled in a FUSE call of its own (below), and what a stuck crash child it forked
	holds is no longer anything the call reads.
	A worker stalled in a FUSE call of its own is bounded by its silence, not by its whole run, which grows with the cases it is given: rows[n] is
	the file job n adds a line to after each case. One whose file has not grown for CASE_SECONDS, from its fork on (all a job with no rows
	has), is ended with its children, and its failure names the kernel function it waited in; the others are still waited for. Each worker's
	longest silence is recorded (note_wait_seconds(), 'CASE_SECONDS') as the looks find it: the files are looked at once a second, so up to a
	second over or under, and where a look was held by the wait for another worker's kill (HANG_SECONDS at most for each), off by that wait too.
	The workers stay in this process's group, so what ends the call from outside reaches them too: `timeout`'s SIGTERM ends it and them at once.
	After a Ctrl-C, or where the call fails on its own, those still running have HANG_SECONDS in all to end before they are killed.
	'''
	sys.stdout.flush()
	sys.stderr.flush()
	with tempfile.TemporaryDirectory(prefix='pool-cut-workers-') as folder:
		waiting = select.poll()
		# each worker still waited for, by its pidfd. heard: when it last gave a sign of life, its fork or the look that found its file grown
		workers = {}
		failures = [None] * len(jobs)
		try:
			for number, job in enumerate(jobs):
				path = os.path.join(folder, str(number))
				pid = os.fork()
				if pid == 0:
					# every path of the forked worker ends in os._exit(): one that returned would run on as a second pytest session. Status 1 unless the
					# job returned: a failure whose text could not be written (a full disk) still reads as a failure
					status = 1
					try:
						try:
							private_mounts()
							# the plugin reads every version before the batch, through the pool, which no daemon does before its scan: what it finds is not reported from a child
							rv.do_backup = REAL_DO_BACKUP
							job()
							status = 0
						except BaseException:
							# backslashreplace: a text naming a path of bytes that are no UTF-8 (BAD_NAME) holds a lone surrogate, which a strict encode() raises on
							with open(path, 'wb') as f:
								f.write(traceback.format_exc().encode(errors='backslashreplace'))
					finally:
						os._exit(status)
				exited = os.pidfd_open(pid)
				workers[exited] = SimpleNamespace(number=number, pid=pid, path=path, size=0, heard=time.monotonic(), longest=0)
				waiting.register(exited, select.POLLIN)
			while workers:
				# a second between looks, cut short by a worker's end
				waiting.poll(1000)
				for exited, worker in list(workers.items()):
					now = time.monotonic()
					worker.longest = max(worker.longest, now - worker.heard)
					size = os.path.getsize(rows[worker.number]) if rows and os.path.exists(rows[worker.number]) else 0
					if size != worker.size:
						worker.size, worker.heard = size, now
					# asked for each worker as it is judged: the kill of one before it may have taken HANG_SECONDS, and this one ended meanwhile
					if has_ended(exited, 0):
						_, status = os.waitpid(worker.pid, 0)
						failure = f'worker ended with status {status:#x}' if status else None
					elif now - worker.heard >= CASE_SECONDS:
						failure = f'worker {worker.pid} gave no sign of life for {CASE_SECONDS} s, in the kernel at {kernel_wait_of(worker.pid)}: killed'
						if not end_worker(worker.pid, exited):
							failure += f', and still there {HANG_SECONDS} s later'
					else:
						continue
					del workers[exited]
					waiting.unregister(exited)
					os.close(exited)
					note_wait_seconds(worker.longest, 'CASE_SECONDS', CASE_SECONDS)
					with contextlib.suppress(FileNotFoundError), open(worker.path, 'rb') as f:
						failure = f.read().decode(errors='replace') or failure
					failures[worker.number] = failure
		finally:
			# workers are left only where the call raises, and have HANG_SECONDS in all to end by themselves before they are killed with their
			# children. After a Ctrl-C, which reached them too, they undo their own mounts and images; after a failure of the call's own nobody told
			# them to stop, and what one killed here held stays until the machine is cleaned
			until = time.monotonic() + HANG_SECONDS
			for exited, worker in workers.items():
				has_ended(exited, until - time.monotonic())
				end_worker(worker.pid, exited)
				os.close(exited)
		return failures


def in_worker_result(call):
	'''call() in a worker: what it returned, which the worker pickles into a file of a folder this call makes and removes (a pipe would be held by the crash children the call forks, as in_workers() says).'''
	with tempfile.TemporaryDirectory(prefix='pool-cut-result-') as folder:
		path = os.path.join(folder, 'result')
		def job():
			answer = call()
			with open(path, 'wb') as f:
				pickle.dump(answer, f)
		failures = in_workers([job])
		assert failures == [None], failures
		with open(path, 'rb') as f:
			return pickle.load(f)


def worker_count(bytes_each: int) -> int:
	'''One per core, as far as the scratch folder's limit goes, and fewer while memory is under pressure.'''
	count = max(1, min(os.cpu_count(), SCRATCH_BYTES // max(1, bytes_each)))
	with open('/proc/pressure/memory') as f:
		full = next(line for line in f if line.startswith('full'))
	if float(full.split()[2].partition('=')[2]) > 5:
		count = max(1, count // 2)
	return count


def run_all(shape: Shape, runs: list, held: int, tag: str = '', cut_fault=None, retry_fault=None, runner=None) -> list:
	'''runs side by side, each by runner (one_run()); the JSONL lines of those that failed. Every line goes in <base>/<shape><tag>.jsonl.'''
	runner = runner or one_run
	count = min(len(runs), worker_count(2 * held))
	results = os.path.join(shape.base, f'{shape.name}{tag}.jsonl')
	if tag:
		with contextlib.suppress(FileNotFoundError):
			os.remove(results)
	def worker(number):
		def job():
			work = os.path.join(shape.base, 'work', f'{shape.name}-{number}')
			os.environ['REVERB_STATE_DIR'] = os.path.join(work, 'state')
			with open(f'{results}.{number}', 'w') as f:
				for kill, *cuts in runs[number::count]:
					started = time.monotonic()
					rig = None
					placed = os.path.join(work, PLACED_MARK)
					with contextlib.suppress(FileNotFoundError):
						os.remove(placed)
					try:
						lines = runner(shape, work, kill, tuple(cuts), cut_fault, retry_fault)
					except Exception:
						# the rig failed (a mount, an image, or a crash child that gave no answer, did not end after its answer, outlived its kill or was
						# killed from outside at no kill point, which in_child() raises for; a child that ends with no result by another route, killed
						# by a signal other than SIGKILL or exiting with no write, is the run's own wrong row, 'the cut run: ...', not this), which is
						# the test's own and no run gone wrong: kept apart from the wrong ones
						lines, rig = [], traceback.format_exc()
					f.write(json.dumps({'shape': shape.name, 'kill': kill, 'cuts': cuts, 'wrong': lines[:8], 'rig': rig, 'seconds': round(time.monotonic() - started, 3),
						'placed': os.path.exists(placed)}) + '\n')
					f.flush()
		return job
	rows = [f'{results}.{number}' for number in range(count)]
	# a run that failed left its workers' files: one would pass for this run's sign of life, or name a case this run never ran
	for path in rows:
		with contextlib.suppress(FileNotFoundError):
			os.remove(path)
	told = []
	for number, failure in enumerate(in_workers([worker(number) for number in range(count)], rows=rows)):
		if failure:
			# a case's row is written once it ends, so the case the worker was at is the one after its rows
			done = 0
			with contextlib.suppress(FileNotFoundError), open(f'{results}.{number}') as f:
				done = len(f.readlines())
			told.append(f'worker {number}, at {[*runs[number::count][done:], "its end"][0]}: {failure}')
	assert not told, told[:2]
	wrong = []
	rigs = []
	with open(results, 'a') as whole:
		for number in range(count):
			with open(f'{results}.{number}') as f:
				for text in f:
					whole.write(text)
					row = json.loads(text)
					if row['wrong']:
						wrong.append(row)
					if row['rig']:
						rigs.append(row)
			os.remove(f'{results}.{number}')
	shutil.rmtree(os.path.join(shape.base, 'work'), ignore_errors=True)
	assert not rigs, (f'the rig failed (a mount or an image, before any reading of the vault; or a crash child that gave no answer by its deadline, did not end after its answer, was still there after its kill '
		f'or was killed from outside at no kill point) '
		f'in {len(rigs)} of {len(runs)} runs; the first, run {rigs[0]["kill"]} {rigs[0]["cuts"]}, ended with {rigs[0]["rig"].strip().splitlines()[-1]}:\n{rigs[0]["rig"]}')
	return wrong


# the two batches on two and on three disks; the live jobs run with Only Sync Attributes, section 9's batch without
SHAPES = {'mixed-2': (MixedBatch, 2), 'mixed-3': (MixedBatch, 3), 'mixed-2-only-sync-attributes': (MixedBatch, 2, {'only_sync_attributes': True}),
	'mixed-3-only-sync-attributes': (MixedBatch, 3, {'only_sync_attributes': True}), 'mixed-manifest-lost-2': (MixedBatchManifestLost, 2)}


def refuse_under_xdist(environ=os.environ) -> None:
	'''
	The gate's workers share <scratch>/pool-cut and <scratch>/pool-cut/work/<shape>-<n>, and every run_all() ends in an rmtree of the latter, so two pytest
	workers delete each other's images and fail a correct tree. It also fills the machine and the scratch folder's limit by itself. Never skipped: a skipped gate reads as a passed one.
	'''
	if environ.get('PYTEST_XDIST_WORKER'):
		pytest.fail('the pool cut gate must run without -n: its own workers fill the machine, and two pytest workers would share (and delete) its scratch folders. '
			'Run it alone: pytest -p no:cacheprovider tests/test_pool_cut.py', pytrace=False)


@pytest.mark.unit
def test_the_gate_fails_under_xdist_and_runs_alone_otherwise(monkeypatch):
	monkeypatch.setenv('PYTEST_XDIST_WORKER', 'gw0')
	with pytest.raises(pytest.fail.Exception, match='must run without -n'):
		refuse_under_xdist()
	monkeypatch.delenv('PYTEST_XDIST_WORKER')
	assert refuse_under_xdist() is None


def built_shape(name: str, request) -> Shape:
	refuse_under_xdist()
	kind, *arguments = SHAPES[name]
	made = kind(*arguments)
	os.makedirs(made.base, exist_ok=True)
	made.build_template(None)
	return made


def steps_of(shape: Shape, cut_fault=None) -> tuple:
	return in_worker_result(lambda: run_uncut(shape, os.path.join(shape.base, 'work', f'{shape.name}-uncut'), cut_fault))


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('name', list(SHAPES))
def test_a_cut_at_any_step_of_each_disk_leaves_every_version_exact(name, request):
	shape = built_shape(name, request)
	started = time.monotonic()
	trace, held = steps_of(shape)
	# what the batch removes behind the pool, each rm a step: a name used once in staging (CutPoints, which run_uncut() asks through the pool)
	removed = [step for step in trace if step[0] == 'rm']
	assert removed and all(len(step) > 1 and ONCE_ONLY.fullmatch(path) for step in removed for path in step[1:]), removed[:4]
	runs = shape.planned(trace)
	total = len(runs)
	if not FULL:
		# with the window's run that puts every disk back at its kill, so at least that one run of the gate is cut between the change list's
		# rename and the commit point (window_runs(); round 0.56.2, spec 1)
		runs = random.Random(SEED).sample(runs, -(-SAMPLE_RUNS // len(SHAPES))) + window_runs(trace, shape.disks)[-1:]
	with open(os.path.join(shape.base, f'{shape.name}.jsonl'), 'w') as f:
		f.write(json.dumps({'shape': shape.name, 'seed': SEED, 'steps': len(trace), 'flushes': flushes_of(trace), 'boundaries': sorted(boundaries(trace)), 'planned': total, 'running': len(runs)}) + '\n')
	wrong = run_all(shape, runs, held)
	print(f'{shape.name}: {len(runs)} of {total} runs on {len(trace)} steps in {time.monotonic() - started:.0f} s; {len(wrong)} wrong')
	# the runs whose retry's scan logged the placement's WARNING (PLACED_MARK; one whose placement then failed counts too): above 0 with the
	# database kept from round 0.56.2 on (the window's runs; 0 on 0.56.1, which rolls those states forward), and over a lost database on both
	with open(os.path.join(shape.base, f'{shape.name}.jsonl')) as f:
		placed = sum(1 for line in f if json.loads(line).get('placed'))
	print(f'{shape.name}, database {shape.database}: placed in {placed} of {len(runs)} runs')
	assert not wrong, f'{len(wrong)} of {len(runs)} runs wrong: {wrong[:3]}'
	# the window's run is cut between the change list's rename and the commit point, whichever database the retry meets, so a gate in which the
	# window is never reached (the kill beyond it, or the trace's shape changed) fails here instead of passing every run it did make
	assert placed > 0, f'{shape.name}, database {shape.database}: no retry of its {len(runs)} runs logged a placement, though the window run is cut before the commit'


def with_its_own_monitored_tree(shape: Shape, work: str, kill: int, cuts: tuple, cut_fault=None, retry_fault=None) -> list:
	'''
	one_run() over the worker's own copy of the monitored tree (cp -a of root/monitor, off the pool and outside the template, as the build left
	it, owners, modes, times and extended attributes with it), bind-mounted at the job's monitored folder in the worker's mount namespace (private_mounts()) and taken off at the run's end: every
	worker shares that tree, which the sweep's other shapes only read, and a shape that changes it before its retry would change it under the
	other workers' runs.
	'''
	monitor = shape.job_paths().monitor
	copy = os.path.join(work, 'monitored')
	os.makedirs(work, exist_ok=True)
	shutil.rmtree(copy, ignore_errors=True)
	subprocess.run(['cp', '-a', monitor, copy], check=True)
	subprocess.run(['mount', '--bind', copy, monitor], check=True)
	try:
		return one_run(shape, work, kill, cuts, cut_fault, retry_fault)
	finally:
		subprocess.run(['umount', monitor], check=True)


@pytest.mark.privileged
@needs_mergerfs
def test_a_commit_cut_once_its_list_has_its_name_over_a_lost_database_and_a_changed_tree_keeps_the_batch_as_made():
	# FAILS: on 0.56 (bd36835's code), which removes a private folder whose list no database names and rolls the cut tree forward from the tree
	# as it is at the retry: V3 holds the changed file where it must hold batch 3's (the runs' wrong lines), and no version above 3 is made.
	# Passes on 0.56.1 and on this branch, whose retry's scan places the list (each run logs the placement), and so 0 wrong. Run in the test VM,
	# 2026-12-20, with 905d96e's tests: on 0.56 2 runs, both wrong, as above; on 0.56.1 and on the branch (c94a676's code, which 345fe8f then
	# reverted) 1 run each, 0 wrong, the list placed; and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (runs 1b and 3: the file's
	# 57 tests passed, this one among them). Round 0.56.2 spec section 15 item 3: round 0.56.1's F2 state, which no shape of the sweep reached
	# (MixedBatchManifestLostChanged: batch 3 cut at each kill point from its change list's own name to its commit point, every disk put back at
	# the kill, the vault database then lost, a monitored file changed before the retry). Every run of the window, which on this branch is one;
	# on 0.56 the window is the list's write at its own name and the steps after it, up to the commit. Not run in the build: the test VM ran it,
	# on 0.56 with bd36835's reverberator.py beside this tree's tests (Task 19 step 7)
	refuse_under_xdist()
	shape = MixedBatchManifestLostChanged(2)
	os.makedirs(shape.base, exist_ok=True)
	shape.build_template(None)
	trace, held = steps_of(shape)
	runs = shape.planned(trace)
	assert runs, 'no step of the batch lies between its change list taking its own name and its commit point'
	with open(os.path.join(shape.base, f'{shape.name}.jsonl'), 'w') as f:
		f.write(json.dumps({'shape': shape.name, 'seed': SEED, 'steps': len(trace), 'running': len(runs)}) + '\n')
	wrong = run_all(shape, runs, held, runner=with_its_own_monitored_tree)
	assert not wrong, f'{len(wrong)} of {len(runs)} runs wrong: {wrong[:3]}'
	with open(os.path.join(shape.base, f'{shape.name}.jsonl')) as f:
		placed = sum(1 for line in f if json.loads(line).get('placed'))
	assert placed == len(runs), f'{shape.name}: the retry placed the list in {placed} of {len(runs)} runs'


# --- the controls: the test must see what it claims to ---

def control_runs(trace: list, disks: int) -> list:
	"""Every planned run of the short intervals, the renames of a whole version among them, and a seeded share of the others."""
	flushes = flushes_of(trace)
	short = {kill for f, g in zip(flushes, flushes[1:]) if g - f <= 5 for kill in range(f, g)}
	runs = planned_runs(trace, disks)
	near = sorted({run for run in runs if run[0] in short})
	return near + random.Random(SEED).sample(runs, 256)


def apply_runs(trace: list, disks: int) -> list:
	'''Every planned run from the last pass of records on: a name left of two kinds needs a change of kind cut half way.'''
	return sorted({run for run in planned_runs(trace, disks) if run[0] >= flushes_of(trace)[-3]})


def no_pre_record_flush(module):
	real = module.TreeWriter.pre_record
	def pre_record(self, ops, poll=None):
		self.flush_if_needed = lambda: None
		real(self, ops, poll)
		del self.flush_if_needed
		# what flush() does besides the sync: the fault takes the flush away and nothing else
		for folder, times in self.saved.items():
			os.utime(self.kept_path(folder), ns=times, follow_symlinks=False)
		self.needs_flush = False
	module.TreeWriter.pre_record = pre_record


def wrong_runs(name: str, request, plan, tag: str, cut_fault=None, retry_fault=None) -> list:
	"""
	The runs of plan(trace, disks) that go wrong with these faults, on the first template where any do, or on every one of CONTROL_TEMPLATES: where a pool
	put a file decides whether some windows show at all, as the comparison copies again all but a file that cannot be read. [] when none does.
	"""
	for attempt in range(CONTROL_TEMPLATES):
		BUILT.discard(name)
		shape = built_shape(name, request)
		trace, held = steps_of(shape, cut_fault)
		runs = plan(trace, shape.disks)
		wrong = run_all(shape, runs, held, tag, cut_fault, retry_fault)
		print(f'{tag}, template {attempt + 1}: {len(wrong)} of {len(runs)} runs wrong')
		if wrong:
			return wrong
	return []


def caught(name: str, request, plan, tag: str, cut_fault=None, retry_fault=None) -> bool:
	"""Whether a run of plan(trace, disks) goes wrong with these faults, on a template or a later one (wrong_runs())."""
	return bool(wrong_runs(name, request, plan, tag, cut_fault, retry_fault))


@pytest.mark.unit
def test_the_pre_record_fault_takes_away_the_flush_and_nothing_else(tmp_path, fake_pool, monkeypatch):
	# flush() also gives a real folder its times back: without that, a folder a pool made on a disk keeps the time of the record in a run with no cut at all (Review 3b's N6)
	writer, job_vault, newest = pool_writer(tmp_path, fake_pool, {'d/f': 'x', 'd/e/g': 'y'})
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	monkeypatch.setattr(rv.TreeWriter, 'pre_record', rv.TreeWriter.pre_record)
	real_ensure_real = rv.TreeWriter.ensure_real
	def ensure_real(self, *args, **kwargs):
		made = real_ensure_real(self, *args, **kwargs)
		# as a pool does on a disk that had no such folder: the next one made there moves this one's time
		for folder in self.saved:
			os.utime(self.kept_path(folder))
		return made
	monkeypatch.setattr(rv.TreeWriter, 'ensure_real', ensure_real)
	no_pre_record_flush(rv)
	wanted = os.lstat(os.path.join(writer.tree, 'd')).st_mtime_ns
	writer.pre_record([(rv.FOLDER_OP, 'd')])
	assert flushes == [] and not writer.needs_flush
	assert not os.path.islink(os.path.join(newest, 'd'))
	assert os.lstat(os.path.join(newest, 'd')).st_mtime_ns == wanted


@pytest.mark.privileged
@needs_mergerfs
def test_a_skipped_pre_record_flush_is_caught(request):
	assert caught('mixed-2', request, control_runs, '-control-pre-record', cut_fault=no_pre_record_flush)


def last_disk_unsynced(trace: list, disks: int) -> list:
	"""control_runs() with the last disk coming back from its template, which a flush that skipped it leaves it at: its own sync is the first step."""
	return sorted({(kill, *cuts[:-1], 0) for kill, *cuts in control_runs(trace, disks)})


@pytest.mark.privileged
@needs_mergerfs
def test_the_flush_reaches_every_disk(request):
	# the real helper, no fault: in runs where the last disk comes back from its template, a flush that skipped it leaves a version wrong (the plan puts a disk's own sync
	# at or after the last flush, as a flush takes every disk, so only these runs show it)
	shape = built_shape('mixed-2', request)
	trace, held = steps_of(shape)
	runs = last_disk_unsynced(trace, shape.disks)
	wrong = run_all(shape, runs, held, '-every-disk')
	print(f'-every-disk: {len(wrong)} of {len(runs)} runs wrong')
	assert not wrong, f'{len(wrong)} of {len(runs)} runs wrong: {wrong[:3]}'


@pytest.mark.unit
def test_a_name_on_two_disks_is_a_line_and_a_folder_on_both_is_none(tmp_path):
	# the oracle reads the pool's path, which shows the first disk's part: an older copy on the second gave no line
	first, second = (str(tmp_path / disk) for disk in ('d0', 'd1'))
	write_tree(first, {'V1/f': 'new', 'V1/kind/': None, 'V1/own': 'a'})
	write_tree(second, {'V1/f': 'old', 'V1/other': 'b'})
	os.symlink('../V2/kind', os.path.join(second, 'V1/kind'))
	assert on_two_disks([first, second]) == ["'V1/f': on 2 disks of the pool", "'V1/kind': on 2 disks of the pool"]


def skipping(name: str):
	def fault(module):
		setattr(module, name, lambda *args: False)
	return fault


# finish_tree_rename() is not skipped here, as a skipped one is no damage while the manifest stands: a hand-over's tree renamed on one disk only
# leaves the previous version's real entries under the old name on the other, and the scan's put-back makes the tree version n's again, linking each of
# them into the tree, as it gives each forward link the cut lost back first (put_back_forward_links(), below). In the sweep's two runs that reach the
# state (the cut at the rename, one disk checkpointed before it and one after), the one file whose last copy is on the disk with the old name, the one
# that cannot be read and keeps its last copy, is still in the new version, where 0.55.4 lost it, and every version reads exact (the oracle, the
# rows, the commands); 0 of 275 runs wrong in 12 templates. The repair itself is pinned by the tests of it above, which fail with it taken out, and the
# test after this one pins what is left to the scan without it.
@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('name, repair', [('mixed-2', 'remove_shadowed_links'), ('mixed-2', 'put_back_forward_links'), ('mixed-2', 'remove_mixed_names')])
def test_a_skipped_repair_is_caught(name, repair, request):
	assert caught(name, request, apply_runs if repair == 'remove_mixed_names' else control_runs, f'-control-{repair}', retry_fault=skipping(repair))


def skipping_the_tree_rename_and_noting_it(folder: str):
	"""
	A retry fault: finish_tree_rename() skipped, run with os.rename stubbed so that it says whether it would have renamed a tree on a disk. Each call
	that would have puts a line in folder/<pid>, a file of the retry's own process: the run is in the state the repair is for.
	"""
	def fault(module):
		real = module.finish_tree_rename
		def skipped(*args):
			would = []
			real_rename = module.os.rename
			module.os.rename = lambda source, dest, *more, **options: would.append(os.fspath(source))
			try:
				real(*args)
			finally:
				module.os.rename = real_rename
			if would:
				with open(os.path.join(folder, str(os.getpid())), 'a') as f:
					f.write(json.dumps(would) + '\n')
			return False
		module.finish_tree_rename = skipped
	return fault


@pytest.mark.privileged
@needs_mergerfs
def test_a_skipped_tree_rename_repair_leaves_every_version_exact(request):
	# the opposite of the controls above, on the state finish_tree_rename() is for: a hand-over's tree renamed on one disk only, the other disk still
	# holding the previous version's real entries under the old name. With the manifest standing the scan's put-back makes the tree version n's again,
	# linking each real entry of the previous version into it after giving the lost forward links back, so every version reads exact without the repair:
	# the oracle, the row oracle (rows_match_vault()) and a restored file of each version, in every run of the controls on 12 templates. The count
	# says the runs did reach the state (the repair would have renamed a tree), which the cut at the rename does with one disk checkpointed before it and
	# one after; a change that makes the repair needed again fails this test, and the case goes back to the controls above. Root and mergerfs only
	reached_in = os.path.join(SCRATCH, 'pool-cut', 'tree-rename-reached')
	shutil.rmtree(reached_in, ignore_errors=True)
	os.makedirs(reached_in)
	try:
		wrong = wrong_runs('mixed-2', request, control_runs, '-control-finish_tree_rename-exact', retry_fault=skipping_the_tree_rename_and_noting_it(reached_in))
		reached = 0
		for name in os.listdir(reached_in):
			with open(os.path.join(reached_in, name)) as f:
				reached += len(f.readlines())
	finally:
		shutil.rmtree(reached_in, ignore_errors=True)
	print(f'the repair would have renamed a tree in {reached} calls of the retry')
	assert not wrong, f'{len(wrong)} runs wrong with the repair skipped: {wrong[:3]}'
	assert reached, 'no run reached the state the repair is for: this test pins nothing'


def tree_renamed(trace: list) -> tuple:
	'''(the number of the hand-over's step that renames the tree to the new version's name, the version before's name): the rename of that name at the top before the skeleton's rename onto it.'''
	skeleton, previous = skeleton_renamed(trace)
	[number] = [number for number, step in enumerate(trace[:skeleton - 1], 1) if step[0] == 'rename' and len(step) == 3 and step[1] == previous and '/' not in step[2] and version_number(step[2]) is not None]
	return number, previous


def noting_the_tree_rename(folder: str):
	'''A retry fault: finish_tree_rename() as it is, each call that renamed a tree on a disk putting a line in folder/<pid>, a file of the retry's own process: the run reached the state the repair is for.'''
	def fault(module):
		real = module.finish_tree_rename
		def noted(*args):
			renamed = real(*args)
			if renamed:
				with open(os.path.join(folder, str(os.getpid())), 'a') as f:
					f.write('renamed\n')
			return renamed
		module.finish_tree_rename = noted
	return fault


# the runs of the one cut at the tree's rename with an outside look: mergerfs's abort is thread order inside it, which no test can force, so the
# same run is made this many times (the figure of the probe d60pool-tree the design named for it, spec section 10)
TREE_RENAME_RUNS = 400


def holds_part_of_the_tree(shape: Shape, tree: str) -> bool:
	'''
	Whether shape's template has part of the version folder tree (its name) on disk b, the pool's second: a real folder of that name at the job
	vault's place on that disk, looked at on a copy of its image, in a worker. A template with none leaves that disk nothing for the retry's repair to
	rename, which the cut at the tree's rename needs.
	'''
	job = shape.job_paths()
	def look():
		with LoopImage(os.path.join(shape.root, 'looking'), IMAGE_MIB, os.path.join(shape.template, 'd1.image')) as image:
			path = os.path.join(image.mount_point, job.job_name, tree)
			return os.path.isdir(path) and not os.path.islink(path)
	return in_worker_result(look)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('name', ['mixed-2', 'mixed-2-only-sync-attributes'])
def test_a_cut_at_the_tree_rename_with_an_outside_look_aborts_nothing(name, request):
	# pin: [mixed-2] passes on 0.55.9 too: the read (the abort, spec section 10) did not show in the test VM (round 0.56's Task 24 step 12: 400
	# runs on each, no abort, no wrong line), so Q73 is not needed and the section's deferred entry closed. [mixed-2-only-sync-attributes]
	# the live jobs' setting, run 400 times by hand in that step, not by this test before round 0.56.1 (its spec section 14, t19 P1; each
	# case TREE_RENAME_RUNS, which doubles the test's VM time). The sweep's own run of the mixed
	# batch on two disks (CutPoints), cut at the hand-over's rename of the tree with only disk b, the second, losing it: the kill right after
	# that rename, before the flush after it, disk a put back after the rename and b at the flush before it, so b's part of the version before
	# stays under its old name and a's is under the new one. Once the pool is mounted again, the version before is looked into through the
	# pool (looked_into(), what ls -lR does), and then the retry's scan runs. Its repair renames b's part to the new name directly on b (finish_tree_rename()), which leaves mergerfs a
	# node for the old name the kernel looked into; 0.55.9 then renamed the skeleton onto that name through the pool, which can abort 2.42.0
	# (docs/deps.md), where round 0.56 renames each disk's part of the skeleton on its own disk. Any exit of mergerfs before its umount is a
	# wrong run (Pool.broken()), and so is any line of the oracle or the commands, or a stray rm. Every retry must reach the state: the
	# repair renamed a tree on a disk. A template that puts no part of the tree on disk b (the pool places each entry) is built again, up to
	# CONTROL_TEMPLATES times as wrong_runs() does, else the test fails at once (round 0.56.1 spec section 14, t19 P2), not at the count of the
	# retries that reached the state after all the runs. The rename between two flushes is asserted on each case's own trace. Root and mergerfs
	# only: the VM gate runs it
	for attempt in range(CONTROL_TEMPLATES):
		if attempt:
			BUILT.discard(name)
		shape = built_shape(name, request)
		trace, held = steps_of(shape)
		renamed, previous = tree_renamed(trace)
		if holds_part_of_the_tree(shape, previous):
			break
		print(f'{name}-tree-rename-looked-into, template {attempt + 1}: no part of {previous} on disk b')
	else:
		pytest.fail(f'none of {CONTROL_TEMPLATES} templates of {name} put part of the tree on disk b, the disk the cut loses: no run could reach the state', pytrace=False)
	assert trace[renamed - 2][0] == 'flush' and trace[renamed][0] == 'flush', f'the tree\'s rename, step {renamed}, is not between two flushes: {trace[renamed - 2:renamed + 1]}'
	runs = [(renamed, renamed, renamed - 1)] * TREE_RENAME_RUNS
	reached_in = os.path.join(SCRATCH, 'pool-cut', 'tree-rename-looked-into')
	shutil.rmtree(reached_in, ignore_errors=True)
	os.makedirs(reached_in)
	try:
		wrong = run_all(shape, runs, held, '-tree-rename-looked-into', retry_fault=noting_the_tree_rename(reached_in), runner=functools.partial(one_run, look=previous))
		reached = 0
		# not `name`: the case's name is the result line's label below
		for pid_file in os.listdir(reached_in):
			with open(os.path.join(reached_in, pid_file)) as f:
				reached += len(f.readlines())
	finally:
		shutil.rmtree(reached_in, ignore_errors=True)
	# the first 8 lines of each wrong run are kept (run_all()), the exit's line among them unless the oracle said more
	aborted = [row for row in wrong if any('mergerfs exited' in line for line in row['wrong'])]
	print(f'{name}-tree-rename-looked-into: {len(wrong)} of {len(runs)} runs wrong, {len(aborted)} of them with mergerfs exited; the repair renamed a tree in {reached} retries')
	assert not wrong, f'{len(wrong)} of {len(runs)} runs wrong, {len(aborted)} of them with mergerfs exited: {wrong[:3]}'
	assert reached == len(runs), f'the repair renamed a tree in {reached} of {len(runs)} retries: a run that did not reach the state pins nothing'


# --- a disk lost during the start's repair ---

def a_start_losing_a_disk(shape: Shape, work: str, kill: int, when: str) -> dict:
	"""
	The batch cut at step kill with every disk checkpointed there (the power cut loses nothing; what is left is the cut batch's tree), the pool back, and
	the daemon's start: its scan alone in a child (get_vault_info(), which the first batch reuses), that moves the second disk's mount away, with mount
	--move, as the tree's repair begins (when 'begins': before remove_shadowed_links(), its first act) or as it ends (when 'ends': after put_back_recorded(),
	its last). The pool then shows nothing of what that disk holds, and the guard sees nothing mounted at its place. The mount is put back, the pool
	started again and the retry run as the daemon's restart runs it. Gives: whether the cut happened, whether the repair ran and lost the disk, how the
	start ended (its traceback, None when it returned), how the retry ended, and what is wrong in the vault after it (the oracles' lines).
	"""
	job = shape.job_paths()
	found = {}
	with Pool(shape.root, work, shape.disks, shape.template, shape.mergerfs_options) as pool:
		gone = pool.branches[1]
		away = os.path.join(work, 'away')
		lost = os.path.join(work, 'lost')
		os.makedirs(away, exist_ok=True)
		points = CutPoints(job.job_vault, pool, kill, {kill: pool.branches})
		cut = in_child(job, None, lambda: shape.work(job, points), real_flushes(points), points=points, deadline=CHILD_ANSWER_SECONDS)
		found['cut'] = cut.killed
		pool.power_back()
		def lose():
			subprocess.run(['mount', '--move', gone, away], check=True)
			open(lost, 'w').close()
		def fault(module):
			real_flushes()(module)
			name = 'remove_shadowed_links' if when == 'begins' else 'put_back_recorded'
			real = getattr(module, name)
			def wrapper(*args, **kwargs):
				if when == 'begins':
					lose()
				result = real(*args, **kwargs)
				if when == 'ends':
					lose()
				return result
			setattr(module, name, wrapper)
		def start():
			rv.get_vault_info(job.job_vault)
			return True
		try:
			scan = in_child(job, None, start, fault, points=CutPoints(job.job_vault, pool), deadline=CHILD_ANSWER_SECONDS)
		finally:
			if os.path.ismount(away):
				subprocess.run(['mount', '--move', away, gone], check=True)
		found['lost'] = os.path.exists(lost)
		found['start'] = scan.error
		# mergerfs holds what it saw while the disk was out for a moment: it starts again, as it does after a power cut
		pool.stop()
		pool.start()
		again = shape.again(job, real_flushes(), CutPoints(job.job_vault, pool))
		found['retry'] = (again.committed, again.error)
		found['wrong'] = judged(shape, job, work, f'start {kill} {when}', pool.branches) + pool.broken()
		if found['wrong'] and shape.keep_failed():
			pool.keep_images(os.path.join(shape.base, 'failed', f'{shape.name}-start-{when}'))
	return found


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('when', ['begins', 'ends'])
def test_a_disk_lost_during_the_starts_repair_fails_the_start_and_leaves_every_version_exact(when, request):
	# a disk lost during the start's repair, on a real pool, which the fake pool of tests/test_vault_units.py only stands for: a disk that goes
	# after the scan read the vault hides what it holds from every listing through the pool, and the scan checks the pool before each act of the
	# repair that trusts a listing and as the repair ends, before a first batch that reuses the scan (and makes its own guard once the disk is back)
	# can get its result. The start must fail, with the tree as the repair left it, and the retry with the disk back must find every version exact
	# (the oracle, the row oracle, a file of each version through the commands). 'ends' is the end check alone: nothing runs after the disk goes, so
	# the start fails with PoolNotReady, and on 065fa15 it returns (RR-C2-1's end). 'begins' loses the disk before the repair's first act: whatever
	# the pool shows of that disk's part, the start fails (with PoolNotReady at the first check, or with the error of an operation on an entry only
	# that disk holds), never with a result, and the retry finds every version exact. It does not pin RR-C2-1's state, a forward link put back
	# beside the real entry the lost disk holds: the pool's category.create=pfrd probably places a link written while the disk is away in the bare
	# mount point, which is hidden when the disk is mounted again (not checked), so no link need stand beside a real entry here, and the test asks
	# nothing of one. That state is pinned on a fake pool, where the put-back is made to look at the entry as the disk goes
	# (tests/test_vault_units.py, the put-back looking for a link to write)
	shape = built_shape('mixed-2', request)
	trace, _ = steps_of(shape)
	# the cut right before the change list is made: the batch's tree holds everything, and nothing commits it
	listed = next(number for number, step in enumerate(trace, 1) if step[0] == 'mkdir' and step[1].startswith(rv.CHANGE_LIST_FOLDER_PREFIX))
	work = os.path.join(shape.base, 'work', f'{shape.name}-start-{when}')
	try:
		found = in_worker_result(lambda: a_start_losing_a_disk(shape, work, listed - 1, when))
	finally:
		shutil.rmtree(os.path.join(shape.base, 'work'), ignore_errors=True)
	print(f'a disk lost as the start\'s repair {when}: {found}')
	assert found['cut'] is True
	assert found['lost'], 'the start\'s repair did not run: no tree was left, and this test pins nothing'
	assert found['start'] is not None, 'the start returned a result with a disk of the pool gone'
	if when == 'ends':
		assert 'PoolNotReady' in found['start'], found['start']
	assert found['retry'] == (True, None), found['retry']
	assert not found['wrong'], found['wrong'][:3]


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('name, runner, plan', [('mixed-2', one_run, planned_runs)], ids=['single'])
def test_a_vault_the_oracle_cannot_read_is_a_wrong_run_and_no_failure_of_the_rig(name, runner, plan, request):
	# a link that shows a file and opens none, as a cut can leave, makes the oracle's read raise: that is what a run looks for (Review 3b's N7)
	shape = built_shape(name, request)
	trace, held = steps_of(shape)
	def unreadable(job):
		raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.path.join(job.job_vault, 'V2', 'b', 'y.txt'))
	shape.wrong = unreadable
	wrong = run_all(shape, plan(trace, shape.disks)[:2], held, '-unreadable', runner=runner)
	assert len(wrong) == 2 and all('FileNotFoundError' in row['wrong'][0] and 'y.txt' in row['wrong'][0] for row in wrong), wrong


@pytest.mark.privileged
@needs_mergerfs
def test_a_mergerfs_that_aborts_is_a_wrong_run_once_and_still_after_the_pool_is_mounted_again(request):
	# The control of Pool's exit line, the one check that reports the abort of 2.42.0 the sweep exists for (docs/deps.md): a live pool whose
	# mergerfs is sent SIGABRT, as its assertion does, gives one line at once (status -6), and the same one line after power_back(), which
	# stops the dead pool, starts another and truncates the stderr file. Not run yet: the VM gate runs it. On 886f027 Pool had no broken(),
	# so it would fail as a rig row at its first call (reasoned, not run)
	shape = built_shape('mixed-2', request)
	def aborted(shape, work, kill, cuts, cut_fault, retry_fault):
		with Pool(shape.root, work, shape.disks, shape.template, shape.mergerfs_options) as pool:
			assert pool.broken() == [], pool.broken()
			os.kill(pool.mergerfs.pid, signal.SIGABRT)
			pool.mergerfs.wait(30)
			at_once = pool.broken()
			pool.power_back()
			return [f'at once: {line}' for line in at_once] + [f'after: {line}' for line in pool.broken()]
	wrong = run_all(shape, [(0, 0, 0)], 1 << 20, '-abort', runner=aborted)
	assert len(wrong) == 1, wrong
	lines = wrong[0]['wrong']
	assert len(lines) == 2 and all(': mergerfs exited with -6 before its umount' in line for line in lines), lines
	assert lines[0].startswith('at once: ') and lines[1].startswith('after: '), lines


@pytest.mark.privileged
@needs_mergerfs
def test_a_failure_to_mount_or_make_an_image_stays_a_rig_row_that_says_what_failed(request):
	shape = built_shape('mixed-2', request)
	def no_mount(shape, work, kill, cuts, cut_fault, retry_fault):
		raise OSError(errno.EBUSY, 'the mount point is busy', work)
	with pytest.raises(AssertionError, match=r'the rig failed \(a mount or an image.*in 1 of 1 runs.*OSError: \[Errno 16\] the mount point is busy'):
		run_all(shape, [(1, 0, 0)], 1 << 20, '-rig', runner=no_mount)


# --- the disks a pool mount listed, kept across a restart (round 0.55.7, spec 3.1, Task 9) ---

try:
	UNIQUE_IDS = rv.statx_mount('/') is not None
except OSError:
	UNIQUE_IDS = False


def daemon_file(state: str, name: str) -> dict:
	"""The JSON a file of the daemon's state folder holds, {} while it holds none."""
	try:
		with open(os.path.join(state, name), encoding='utf-8') as f:
			return json.load(f)
	except (OSError, ValueError):
		return {}


def stopped(proc) -> None:
	"""The daemon proc stopped as systemd stops it, with SIGTERM, and gone."""
	proc.send_signal(signal.SIGTERM)
	proc.wait(30)


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.skipif(not UNIQUE_IDS, reason='needs unique mount ids (a kernel of 6.8 on): without them the record stays in memory, and a restart lets the disk go')
def test_a_daemon_restarted_while_a_disk_is_out_of_its_pool_waits_until_the_pool_is_mounted_again(run_reverberator, tmp_path):
	# Task 9 (spec 3.1; 0.55.6's restart entry), the daemon as a process on a real mergerfs pool (real_pool()'s, the job vault on it). A third
	# disk, a tmpfs, joins the pool through mergerfs's control file between batches, and the daemon's record lists it (its monitor's pass,
	# within a minute: no batch runs while it is listed, so nothing lands on it); it is taken out the same way and the daemon is restarted
	# as a process. The new daemon loads the record from pool-disks.json and waits for the disk: no version and no prune of the change made
	# while it was down, the job's status naming the disk. The pool mounted again without it lets it go: the job goes on, its next version
	# commits and the oldest is pruned (Keep N Versions 2), and every version reads whole after (the oracle). The mount again is made while
	# the daemon is stopped, and the daemon started after it, so the restarted daemon's first look finds the pool with another mount id than
	# the file's (a loaded entry replaced, across a real restart). Not under a running daemon: write_rule()'s Vault File System Signature is
	# N/A and the pool is in no fstab line, so while the pool is unmounted a waiting job sees the bare mount point (on no pool, on the
	# filesystem holding REVERB_SCRATCH), goes on into it at its next 50 ms poll, and backs up under the pool, where the mount hides it (the
	# approved entry "Vault disks mounted outside fstab"; the README says to stop reverberator first there). The INFO line of the replaced entry ("Pool
	# <pool> was mounted again: reverberator no longer waits for disk <disk>") goes to the log file, which the fixture's --no_log turns
	# off, so it is the unit tests' (tests/test_pool_record.py); here the job going on and the file's new list show the entry replaced.
	# On 0.55.6 the restarted daemon forgot the disk and went on at once. The other way out, the disk listed again, is the unit tests' (tests/test_pool_record.py)
	state = str(tmp_path / 'state')
	with real_pool() as root, ScratchTmpfs(os.path.join(root, 'c')) as extra:
		job = create_job(root)
		pool = os.path.realpath(job.vault)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		disks = sorted(os.path.realpath(branch) for branch in rv.read_pool_branches(job.vault))
		seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
		write_rule(job, keep_n_versions='2')
		expected = {0: snapshot_tree(job.monitor)}
		proc = run_reverberator(job.rule_path)
		try:
			wait_until(lambda: len(committed_versions(job)) == 1, timeout=30, message='no first version')
			put_text(job.monitor, 'b.txt', 'b')
			expected[1] = snapshot_tree(job.monitor)
			wait_until(lambda: len(committed_versions(job)) == 2, timeout=30, message='no second version')
			wait_until(lambda: daemon_file(state, rv.POOL_DISKS_FILE_NAME).get('pools', {}).get(pool, {}).get('disks') == disks, timeout=30,
				message='the record does not list the pool\'s disks')
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + extra.folder))
			# the monitor's pass, at least every FS_RECHECK_SECONDS (60), feeds the record with the list that holds it
			wait_until(lambda: daemon_file(state, rv.POOL_DISKS_FILE_NAME)['pools'][pool]['disks'] == sorted(disks + [extra.folder]), timeout=90,
				message='the record never listed the disk that joined')
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + extra.folder))
			assert sorted(os.path.realpath(branch) for branch in rv.read_pool_branches(job.vault)) == disks
			stopped(proc)
			put_text(job.monitor, 'c.txt', 'c')
			expected[2] = snapshot_tree(job.monitor)
			before = committed_versions(job)
			proc = run_reverberator(job.rule_path)
			reason = (f'disk {extra.folder} left pool {pool}: waiting for it to be listed again (mount the pool again if it was taken out '
				'for good)')
			waiting = lambda: daemon_file(state, 'job-job.json').get('state') == 'waiting' and daemon_file(state, 'job-job.json')['detail'].endswith(f': {reason}')
			wait_until(waiting, timeout=30, message='the restarted daemon does not wait for the disk')
			time.sleep(5)
			assert committed_versions(job) == before and waiting()
			assert os.listdir(extra.folder) == [], 'something landed on the disk while it was listed: the versions cannot read whole without it'
			# the way out for a disk taken out for good: the pool mounted again without it, with reverberator stopped, and started again
			stopped(proc)
			subprocess.run(['fusermount3', '-u', job.vault], check=True)
			subprocess.run(['mergerfs', ':'.join(disks), job.vault, '-o', MERGERFS_OPTIONS], check=True)
			proc = run_reverberator(job.rule_path)
			wait_until(lambda: [version_number(os.path.basename(v)) for v in committed_versions(job)] == [1, 2], timeout=120,
				message=f'the job did not go on once the pool was mounted again: {committed_versions(job)}')
			wait_until(lambda: daemon_file(state, rv.POOL_DISKS_FILE_NAME)['pools'][pool]['disks'] == disks, timeout=10,
				message='the record did not start again from the list of the pool mounted again')
		finally:
			if proc.poll() is None:
				stopped(proc)
		assert check_vault(job.job_vault, {1: expected[1], 2: expected[2]}, set()) == []


# --- a disk the monitored folder's pool lists again (round 0.55.9, spec 4, Task 11, C-h) ---

@pytest.mark.privileged
@needs_mergerfs
def test_a_disk_listed_again_in_a_monitored_pool_is_backed_up_with_no_restart(run_reverberator, record_property):
	# FAILS: (the VM gate's: it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build) the daemon as a process, the monitored
	# folder on a real mergerfs pool (real_pool()'s, with category.create=epmfs, the vault off it), disk b holding data/x.txt and
	# data/only_b/y.txt, written on the disk itself, and b taken out of the pool's list through mergerfs's control file before the daemon's
	# first look (the fixture's fresh state folder, as after a reboot: no record holds b, so nothing waits for it): the first version lacks
	# both. b listed again ('+>'): its files and folders show in the pool with no event, and a version holds both within the README's figure
	# for a disk listed again (a minute and the job's minimum snapshot delay): the monitor's next pass (at least every FS_RECHECK_SECONDS, 60,
	# noticed within its 3 s poll) and the snapshot delay (1 s), from the same daemon. Then a file
	# written through the pool into only_b/, a folder only b holds (epmfs keeps paths, so the write goes to the one disk holding only_b/;
	# pfrd, real_pool()'s own, would put it on either disk, and only_b/ with it), and x.txt moved into it through the pool are in a version,
	# with no x.txt left at the top (a copy of x.txt, then its delete, would give the same tree: what the vault stores of the move, a link or
	# a copy, is not asserted). On 0.55.8 nothing starts a full comparison: x.txt is in no version after three minutes
	# (the timeout, the spec's figure: about three times what the branch takes); on 1e49e2d (the comparison, with no walk for watches before
	# it) only_b/ has no watch, so the new file is in no version and x.txt's move is recorded as its delete
	with real_pool(options=EPMFS_OPTIONS) as root:
		pool = os.path.join(root, 'vault')
		job = create_job(os.path.join(root, 'job'))._replace(monitor=os.path.join(pool, 'data'))
		control = os.path.join(pool, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(pool)
		# written on the disks themselves: through the pool, a create can land on another disk
		put_text(a, 'data/a.txt', 'a')
		put_text(b, 'data/x.txt', 'x')
		put_text(b, 'data/only_b/y.txt', 'y')
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(pool) == [a] and os.listdir(job.monitor) == ['a.txt']
		write_rule(job)
		proc = run_reverberator(job.rule_path)
		def newest(*rel):
			return os.path.join(committed_versions(job)[-1], *rel)
		def text(path):
			with open(path) as f:
				return f.read()
		try:
			wait_until(lambda: len(committed_versions(job)) == 1, timeout=30, message='no first version')
			first = committed_versions(job)[0]
			assert os.path.lexists(os.path.join(first, 'a.txt')) and not os.path.lexists(os.path.join(first, 'x.txt'))
			assert not os.path.lexists(os.path.join(first, 'only_b'))
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
			listed_at = time.monotonic()
			assert sorted(os.listdir(job.monitor)) == ['a.txt', 'only_b', 'x.txt']
			wait_until(lambda: os.path.lexists(newest('x.txt')), timeout=180, interval=1,
				message='x.txt is in no version three minutes after its disk was listed again')
			took = time.monotonic() - listed_at
			# kept on a pass too (a passing test's print is hidden): in the run's JUnit XML, and in the assertion's message below on a failure
			record_property('x_txt_seconds_after_listed_again', round(took, 1))
			print(f'x.txt reached a version {took:.1f} s after its disk was listed again')
			assert text(newest('x.txt')) == 'x' and text(newest('only_b', 'y.txt')) == 'y'
			# the README's figure for a disk listed again ("within a minute and the job's minimum snapshot delay"): the monitor's pass
			# (FS_RECHECK_SECONDS) and the rule's 1 s snapshot delay; then the 30 s this test gives the first version (a start, a comparison
			# and a commit of these few files) for the watcher's walk, the comparison and the commit, which also cover the monitor's poll
			# wait (up to 3 s more, which the README's "a minute" does not count)
			assert took <= rv.FS_RECHECK_SECONDS + 1 + 30, f'x.txt took {took:.1f} s to reach a version after its disk was listed again'
			# through the pool, after the comparison: only_b/'s watch, set by the watcher's walk, raises the create and the move-in
			put_text(job.monitor, 'only_b/new.txt', 'new')
			os.rename(os.path.join(job.monitor, 'x.txt'), os.path.join(job.monitor, 'only_b', 'x.txt'))
			assert not os.path.lexists(os.path.join(a, 'data', 'only_b')), 'a write through the pool made only_b/ on a too'
			# their batch: the 1 s snapshot delay and a commit, within the same 30 s
			wait_until(lambda: os.path.lexists(newest('only_b', 'new.txt')) and os.path.lexists(newest('only_b', 'x.txt')), timeout=30, interval=1,
				message='a file written or moved into a folder only the disk listed again holds is in no version: the folder has no watch')
			assert text(newest('only_b', 'new.txt')) == 'new' and text(newest('only_b', 'x.txt')) == 'x'
			assert not os.path.lexists(newest('x.txt'))
			assert proc.poll() is None, 'the daemon stopped'
		finally:
			if proc.poll() is None:
				stopped(proc)


# --- a disk listed again in a mergerfs pool mounted inside the monitored folder (round 0.56, spec 9, Task 7) ---

@pytest.mark.privileged
@needs_mergerfs
def test_a_real_inner_pools_disk_listed_again_reaches_the_next_version(run_reverberator, record_property):
	# FAILS: (the VM gate's: it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build) the daemon as a process, the monitored
	# folder on no pool (create_job()'s, under REVERB_SCRATCH), with a real mergerfs pool over two f2fs images mounted at <monitored>/inner
	# (category.create=epmfs, as the monitored pool's test above); disk b holding x.txt and only_b/y.txt, written on the disk itself, and
	# taken out of the pool's list through mergerfs's control file ('-') before the daemon's first look (the fixture's fresh state folder:
	# no record holds b, so nothing waits for it): the first version holds inner/a.txt and lacks both. b listed again ('+>'): its files and
	# folders show in the pool with no event, and a version holds both within the README's figure (a minute and the job's minimum snapshot
	# delay), from the same daemon, with no restart. Then a file written through the pool into only_b/, a folder only b holds (epmfs puts it
	# on b), is in a version too: only_b/'s watch was set by the watcher's walk of the pool's folder. On 0.55.9 the watcher reads no inner
	# pool's list: x.txt is in no version after three minutes (the timeout, as the monitored pool's test above). The daemon runs with
	# --verbose, as the watcher's INFO lines print at that level only: its log holds 'Pool <inner> lists disk <b> now, watching <inner>
	# again and comparing it with the vault', and no 'Inner mount <inner> replaced' line. A list change at runtime leaves the inner mount's
	# mountinfo fingerprint alone, or the replaced route would take it (still scanned, but with no pool line). Task 24's step 5, run in the VM
	# with the daemon's --verbose (its report, difference 7, probe p5-inner-log), found the 'Pool ... lists disk ... now' line in the daemon's
	# log, 2.0 s after the list change, and no 'Inner mount ... replaced' line
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='inner-pool-', dir=SCRATCH)
	try:
		job = create_job(root)
		inner = os.path.join(job.monitor, 'inner')
		os.mkdir(inner)
		put_text(job.monitor, 'top.txt', 'top')
		with LoopImage(os.path.join(root, 'a'), IMAGE_MIB) as first, LoopImage(os.path.join(root, 'b'), IMAGE_MIB) as second:
			# written on the disks themselves: through the pool, a create can land on another disk
			put_text(first.mount_point, 'a.txt', 'a')
			put_text(second.mount_point, 'x.txt', 'x')
			put_text(second.mount_point, 'only_b/y.txt', 'y')
			subprocess.run(['mergerfs', f'{first.mount_point}:{second.mount_point}', inner, '-o', EPMFS_OPTIONS], check=True)
			try:
				control = os.path.join(inner, rv.MERGERFS_CONTROL_FILE)
				a, b = rv.read_pool_branches(inner)
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
				assert rv.read_pool_branches(inner) == [a] and 'x.txt' not in os.listdir(inner)
				write_rule(job)
				proc = run_reverberator(job.rule_path, ['--verbose'])
				def newest(*rel):
					return os.path.join(committed_versions(job)[-1], 'inner', *rel)
				def text(path):
					with open(path) as f:
						return f.read()
				try:
					wait_until(lambda: len(committed_versions(job)) == 1, timeout=30, message='no first version')
					assert text(newest('a.txt')) == 'a' and not os.path.lexists(newest('x.txt')) and not os.path.lexists(newest('only_b'))
					os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
					listed_at = time.monotonic()
					assert {'x.txt', 'only_b'} <= set(os.listdir(inner))
					wait_until(lambda: os.path.lexists(newest('x.txt')), timeout=180, interval=1,
						message='inner/x.txt is in no version three minutes after its disk was listed again')
					took = time.monotonic() - listed_at
					record_property('inner_x_txt_seconds_after_listed_again', round(took, 1))
					print(f'inner/x.txt reached a version {took:.1f} s after its disk was listed again')
					assert text(newest('x.txt')) == 'x' and text(newest('only_b', 'y.txt')) == 'y'
					# the route taken, from the daemon's own log: the line comes before the version it queued, and the pipe is drained by a thread
					mounted = os.path.realpath(inner)
					pool_line = f'lists disk {b} now, watching {mounted} again and comparing it with the vault'
					wait_until(lambda: pool_line in ''.join(proc._out_buf + proc._err_buf), timeout=10, message="no 'Pool ... lists disk ... now' line in the daemon's log")
					assert f'Inner mount {mounted} replaced' not in ''.join(proc._out_buf + proc._err_buf)
					# the README's figure, with the same margins as the monitored pool's test above
					assert took <= rv.FS_RECHECK_SECONDS + 1 + 30, f'inner/x.txt took {took:.1f} s to reach a version after its disk was listed again'
					put_text(inner, 'only_b/new.txt', 'new')
					assert not os.path.lexists(os.path.join(first.mount_point, 'only_b')), 'a write through the pool made only_b/ on a too'
					wait_until(lambda: os.path.lexists(newest('only_b', 'new.txt')), timeout=30, interval=1,
						message='a file written into a folder only the disk listed again holds is in no version: the folder has no watch')
					assert text(newest('only_b', 'new.txt')) == 'new'
					assert proc.poll() is None, 'the daemon stopped'
				finally:
					if proc.poll() is None:
						stopped(proc)
			finally:
				# no check: a failed unmount must not replace the test's own error (the rmtree below fails on a mount still there)
				subprocess.run(['fusermount3', '-u', '-z', inner])
	finally:
		shutil.rmtree(root)


# --- a disk out of the list of a mergerfs pool mounted inside the monitored folder (round 0.56, spec 13, Task 8, Q72 (a)) ---

@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.skipif(not UNIQUE_IDS, reason='needs unique mount ids (a kernel of 6.8 on): without them the record stays in memory, and the restart lets the disk go')
def test_a_real_inner_pools_disk_out_holds_the_job_and_records_no_delete(run_reverberator, tmp_path, monkeypatch, capsys):
	# FAILS: (the VM gate's: it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build) the daemon as a process, the monitored
	# folder on no pool (create_job()'s, under REVERB_SCRATCH), a real mergerfs pool over two f2fs images mounted at <monitored>/inner
	# (EPMFS_OPTIONS, as the test above), a.txt on a and x.txt on b, written on the disks themselves. The first version holds both, and the
	# daemon's record (pool-disks.json) lists both disks of the inner pool: the first batch's wait looked at it. The daemon stopped, b taken
	# out of the pool's list through mergerfs's control file ('-'), and the daemon started again (it keeps the record across a restart within
	# a boot): its first batch, a whole-tree comparison, waits, the job's status naming the inner pool and b, and makes no version. b listed
	# again ('+>'): the wait ends, the comparison finds nothing to back up, and history of inner/x.txt shows no delete. On 0.55.9, whose
	# batches never look at an inner pool (its record never lists it, which this test waits for without asserting, so it goes on), the
	# restarted daemon's comparison records x.txt deleted in a second version
	os.makedirs(SCRATCH, exist_ok=True)
	root = tempfile.mkdtemp(prefix='inner-pool-out-', dir=SCRATCH)
	state = str(tmp_path / 'state')
	try:
		job = create_job(root)
		inner = os.path.join(job.monitor, 'inner')
		os.mkdir(inner)
		put_text(job.monitor, 'top.txt', 'top')
		with LoopImage(os.path.join(root, 'a'), IMAGE_MIB) as first, LoopImage(os.path.join(root, 'b'), IMAGE_MIB) as second:
			# written on the disks themselves: through the pool, a create can land on another disk
			put_text(first.mount_point, 'a.txt', 'a')
			put_text(second.mount_point, 'x.txt', 'x')
			subprocess.run(['mergerfs', f'{first.mount_point}:{second.mount_point}', inner, '-o', EPMFS_OPTIONS], check=True)
			proc = None
			try:
				pool = os.path.realpath(inner)
				control = os.path.join(inner, rv.MERGERFS_CONTROL_FILE)
				# the names as mergerfs lists them, for its control file and the list check; the daemon's record and its reason hold real paths
				a, b = rv.read_pool_branches(inner)
				write_rule(job)
				proc = run_reverberator(job.rule_path)
				# the first commit, and below the record the daemon's thread writes, each wait recorded before its outcome
				waited = time.monotonic()
				try:
					wait_until(lambda: len(committed_versions(job)) == 1, timeout=HANG_SECONDS, message='no first version')
				finally:
					note_wait_seconds(time.monotonic() - waited, 'test_pool_cut:test_a_real_inner_pools_disk_out_holds_the_job_and_records_no_delete:first_version', HANG_SECONDS)
				v0 = committed_versions(job)[0]
				assert os.path.isfile(os.path.join(v0, 'inner', 'x.txt')) and os.path.isfile(os.path.join(v0, 'inner', 'a.txt'))
				# the record the restarted daemon reads, written by the daemon's own thread once a batch's wait looked at the inner pool
				waited = time.monotonic()
				deadline = waited + HANG_SECONDS
				recorded = sorted([os.path.realpath(a), os.path.realpath(b)])
				while daemon_file(state, rv.POOL_DISKS_FILE_NAME).get('pools', {}).get(pool, {}).get('disks') != recorded and time.monotonic() < deadline:
					time.sleep(0.5)
				note_wait_seconds(time.monotonic() - waited, 'test_pool_cut:test_a_real_inner_pools_disk_out_holds_the_job_and_records_no_delete:record', HANG_SECONDS)
				if getattr(rv, 'batch_inner_pools', None) is not None:
					# silent for the 0.55.9 run, which records no inner pool; on the branch a record that never lists both disks would fail
					# later as 'backed up with b out ... x.txt recorded deleted', the wrong reason (final review, t19-3)
					assert daemon_file(state, rv.POOL_DISKS_FILE_NAME).get('pools', {}).get(pool, {}).get('disks') == recorded, f'the daemon recorded no list of both disks of the inner pool in {HANG_SECONDS} s'
				stopped(proc)
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
				assert rv.read_pool_branches(inner) == [a]
				# a lookup the kernel cached (mergerfs's cache.entry) may still find it for a moment
				wait_until(lambda: not os.path.lexists(os.path.join(inner, 'x.txt')), timeout=10, message='the pool still shows what b holds')
				started = time.time()
				proc = run_reverberator(job.rule_path)
				reason = f'disk {os.path.realpath(b)} left pool {pool}: waiting for it to be listed again (mount the pool again if it was taken out for good)'
				status = lambda: daemon_file(state, 'job-job.json')
				waiting = lambda: status().get('state') == 'waiting' and status().get('detail') == f'{pool}: {reason}'
				wait_until(lambda: waiting() or len(committed_versions(job)) > 1, timeout=60, message='the restarted daemon neither waited nor backed up')
				assert committed_versions(job) == [v0], 'the restarted daemon backed up with b out of the inner pool: x.txt recorded deleted'
				time.sleep(5)
				assert committed_versions(job) == [v0] and waiting(), status()
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
				wait_until(lambda: not waiting() and (status().get('last_success') or 0) >= started, timeout=60,
					message=f'the job did not go on once b was listed again: {status()}')
				assert committed_versions(job) == [v0] and proc.poll() is None
				stopped(proc)
				# as a command's process has it: only the daemon sets the record
				monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
				capsys.readouterr()
				code = rv.run_command(['history', os.path.join(inner, 'x.txt'), '--rule', job.rule_path, '--state_dir', state])
				out = capsys.readouterr().out
				assert code == 0 and 'V0' in out and 'deleted' not in out, out
			finally:
				# the unmount runs whatever stopped() does (a daemon stuck on a hung pool does not exit within its 30 s, a failure of its own
				# beside the one this test exists for, the restarted daemon's x.txt recorded deleted); no check, as the test above
				try:
					if proc is not None and proc.poll() is None:
						stopped(proc)
				finally:
					subprocess.run(['fusermount3', '-u', '-z', inner])
	finally:
		shutil.rmtree(root)


# --- history and restore with a disk out of a real pool's list (round 0.55.9, spec 4, Tasks 17 and 18) ---

@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.skipif(not UNIQUE_IDS, reason='needs unique mount ids (a kernel of 6.8 on): before them the daemon writes no pool-disks.json, so no command sees a disk out of the list')
def test_commands_with_a_disk_out_of_a_real_pools_list(run_reverberator, tmp_path, monkeypatch, capsys):
	# FAILS: (the VM gate's: it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build) the daemon as a process backs up d/
	# (twenty files), then n.txt, into a job vault on a real mergerfs pool (real_pool()'s, created on its first disk: category.create=ff),
	# and its pool-disks.json lists both disks; then it is stopped, so the commands run alone. Everything it wrote is on a, and the newest
	# version's copies of d/f10.txt to d/f19.txt are moved to b on the disks themselves, as mergerfs's balance tool moves files: the pool
	# shows the same tree, the vault's own records stay on a, and b holds exactly those ten. b taken out of the pool's list through its
	# control file ('-'): history of d/f15.txt, whose only copy is on b, says it was never backed up, with the warning, exit 1; of
	# d/f00.txt, on a, its rows and the warning, exit 1. A folder restore of d from the newest version, given --version and its number
	# (with no terminal choose_version() refuses a run that names none), copies what a holds and keeps its marker, the target private,
	# exit 1, its last line the held line; b listed again ('+>'), the same restore run again copies the other ten, exit 0, the marker
	# gone. On 0.55.8 history exits 0 with no warning, and the restore exits 0 with no warning, the marker gone and b's ten files missing
	# (on c23c9c6 both warn and exit 1, and the restore still hands its target over)
	state = str(tmp_path / 'state')
	options = MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff')
	assert options != MERGERFS_OPTIONS
	files = {f'd/f{i:02}.txt': f'f{i:02}' for i in range(20)}
	on_b = [f'd/f{i:02}.txt' for i in range(10, 20)]
	with real_pool(options=options) as root:
		job = create_job(root)
		pool = os.path.realpath(job.vault)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		disks = sorted(os.path.realpath(branch) for branch in (a, b))
		seed_monitor(job, files)
		write_rule(job)
		proc = run_reverberator(job.rule_path)
		try:
			wait_until(lambda: len(committed_versions(job)) == 1, timeout=30, message='no first version')
			put_text(job.monitor, 'n.txt', 'n')
			wait_until(lambda: len(committed_versions(job)) == 2, timeout=30, message='no second version')
			# the monitor's pass, at least every FS_RECHECK_SECONDS (60), feeds the record if no wait or step has
			wait_until(lambda: daemon_file(state, rv.POOL_DISKS_FILE_NAME).get('pools', {}).get(pool, {}).get('disks') == disks, timeout=90,
				message="the daemon's record does not list the pool's disks")
		finally:
			if proc.poll() is None:
				stopped(proc)
		newest = committed_versions(job)[-1]
		number = version_number(os.path.basename(newest))
		for rel in on_b:
			held = os.path.relpath(os.path.join(newest, rel), job.vault)
			assert os.path.isfile(os.path.join(a, held)) and not os.path.lexists(os.path.join(b, held)), held
			os.makedirs(os.path.dirname(os.path.join(b, held)), exist_ok=True)
			shutil.move(os.path.join(a, held), os.path.join(b, held))
		assert sorted(os.listdir(os.path.join(newest, 'd'))) == sorted(os.path.basename(rel) for rel in files)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a]
		# a lookup the kernel cached (mergerfs's cache.entry) may still find it for a moment
		wait_until(lambda: not os.path.lexists(os.path.join(newest, on_b[5])), timeout=10, message='the pool still shows what b holds')
		# as a command's process has it: only the daemon sets the record
		monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
		problem = f'disk {os.path.realpath(b)} left pool {pool}, which no longer lists it (list it again, or mount the pool again if it left for good)'
		warning = f'Warning: {problem}: {job.job_vault} may be incomplete\n'

		def command(*argv):
			capsys.readouterr()
			code = rv.run_command([*argv, '--rule', job.rule_path, '--state_dir', state])
			captured = capsys.readouterr()
			return code, captured.out, captured.err
		code, out, err = command('history', os.path.join(job.monitor, on_b[5]))
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning), out
		assert f'{on_b[5]} was never backed up' in out
		code, out, err = command('history', os.path.join(job.monitor, 'd', 'f00.txt'))
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning), out
		assert 'V0' in out and 'never backed up' not in out
		dest = tmp_path / 'out'
		dest.mkdir()
		# as restore_target() builds it, on the folder with its symlinks resolved, which the held line's note names
		target = os.path.join(os.path.realpath(dest), 'd')
		marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
		restore = lambda: command('restore', os.path.join(job.monitor, 'd'), str(dest), '--version', str(number))
		code, out, err = restore()
		assert code == rv.EXIT_COMMAND_FAILED and err.count(warning) == 1, (out, err)
		assert os.path.isfile(marker) and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
		assert sorted(name for name in os.listdir(target) if name != rv.RESTORE_MARKER_NAME) == [f'f{i:02}.txt' for i in range(10)]
		assert out.splitlines()[-1] == (f'The vault may be incomplete: {problem}. So entries this run did not meet may be missing: run the same '
			f'restore again once that is fixed, which goes on from here, or again with --accept to keep the result as it is. '
			f'{rv.unfinished_note(target)}. {rv.held_way_out(target, True, number)}')
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		assert sorted(rv.read_pool_branches(job.vault)) == sorted([a, b])
		wait_until(lambda: os.path.lexists(os.path.join(newest, on_b[5])), timeout=10, message='the pool does not show what b holds again')
		code, out, err = restore()
		assert (code, err) == (0, ''), out
		assert not os.path.lexists(marker)
		for rel, text in files.items():
			with open(os.path.join(str(dest), rel)) as f:
				assert f.read() == text, rel


# --- a disk hiding the vault database at the daemon's first look (round 0.56, spec 1.4, Q51 (ii)) ---

@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('staging_on', ['b', 'a'], ids=['staging on the disk out', 'staging on the listed disk'])
def test_a_disk_hiding_the_database_at_the_first_start_is_refused_until_it_is_listed(run_reverberator, tmp_path, staging_on):
	# FAILS: 68ffb80 converts (its 'Converting job vault: V<n>' lines, each version rebuilt and swapped in): with no database in sight it reads
	# the vault as one to convert, by its staging folder or, with that hidden too, by the 0.54 rules; 7aa645e refuses the staging-on-b case
	# with the fifth text keyed on the staging folder and backs up over a second database on a in the staging-on-a case. Runs at the VM gate on
	# the branch after P2's removal, which takes the backuper's conversion at the start away. Spec 1.4: the daemon as a process on a real
	# mergerfs pool (real_pool()'s, pfrd), two disks, V0 and V1 written with b out of the pool's list so every entry of the job vault is on a;
	# then the database and its journal moved to b, and staging to b (staging on the disk out) or left on a; the pool mounted again and b
	# taken out of its list before the daemon's first look (the fixture's fresh state folder, as after a reboot: no record holds b, the
	# approved first-look case). In both cases the daemon refuses the vault with the fifth text (round 0.56's design check, spec 1.1 step 6: a
	# vault of versions on a pool with no vault database) and writes nothing: no version, no staging made, no database on a, so no second
	# database. The way out's first step, b listed again: the daemon reads the vault on its database's 'r' and backs up over it, no conversion
	# line, no version folder rebuilt (V0's inode on a as before: V1's folder is the new version's hand-over's skeleton by then, so its inode
	# says nothing), the commit's rename of V1's change list made, one database. Then
	# the database really lost (removed through the pool with its journal, the daemon stopped): refused again, nothing written; the way out's
	# second step with every disk listed, an empty file at the database's path: the job goes on, the WARNING never printed (staging shows by then:
	# on a throughout, or, where it was on b, with b listed again), and every version reads right (the oracle)
	with real_pool() as root:
		job = create_job(root)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
		expected = {0: snapshot_tree(job.monitor)}
		run_backup(job)
		put_text(job.monitor, 'a.txt', 'a1')
		expected[1] = snapshot_tree(job.monitor)
		run_backup(job)
		on_a, on_b = os.path.join(a, job.job_name), os.path.join(b, job.job_name)
		assert not os.path.lexists(on_b)
		os.mkdir(on_b)
		shutil.copystat(on_a, on_b)
		st = os.lstat(on_a)
		os.chown(on_b, st.st_uid, st.st_gid)
		moved = [rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'] + ([rv.STAGING_NAME] if staging_on == 'b' else [])
		for name in moved:
			if os.path.isdir(os.path.join(on_a, name)):
				shutil.copytree(os.path.join(on_a, name), os.path.join(on_b, name), symlinks=True)
				shutil.rmtree(os.path.join(on_a, name))
			else:
				shutil.copy2(os.path.join(on_a, name), os.path.join(on_b, name))
				os.remove(os.path.join(on_a, name))
		# mounted again over both disks, so nothing the pool cached of the moves shows, and b out before the daemon looks
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a]
		assert not os.path.lexists(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
		assert os.path.lexists(rv.staging_path(job.job_vault)) == (staging_on == 'a')
		versions = [os.path.basename(path) for path in committed_versions(job)]
		# V0's folder only: the new version's hand-over makes V1's folder the skeleton's (another inode, and with every link of the skeleton
		# on b none on a at all), the VM gate's run of Task 24, step 1. V0's folder is the one that stays where it was
		inodes = {versions[0]: os.lstat(os.path.join(on_a, versions[0])).st_ino}
		v1_list = next(name for name in os.listdir(on_a) if name.startswith(versions[1] + '--'))
		put_text(job.monitor, 'new.txt', 'new')
		expected[2] = snapshot_tree(job.monitor)
		write_rule(job)
		refusal = no_database_on_a_pool(job.job_vault)
		databases = lambda: [disk for disk in (on_a, on_b) if os.path.lexists(os.path.join(disk, rv.MANIFEST_FILE_NAME))]
		def refused(count):
			# the daemon started and stopped once it has logged the refusal: nothing written, no version, no database made
			proc = run_reverberator(job.rule_path)
			try:
				wait_until(lambda: refusal in ''.join(proc._out_buf + proc._err_buf), timeout=60, message='no refusal of a vault with no database on a pool')
			finally:
				stopped(proc)
			assert len(committed_versions(job)) == count
			assert not os.path.lexists(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
		refused(2)
		assert os.path.lexists(rv.staging_path(job.job_vault)) == (staging_on == 'a')
		if staging_on == 'b':
			assert not os.path.lexists(os.path.join(on_a, rv.STAGING_NAME))
		assert databases() == [on_b]
		# the way out's first step: b listed again, so the database it holds shows, and the job goes on over it
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		assert sorted(rv.read_pool_branches(job.vault)) == sorted([a, b])
		wait_until(lambda: os.path.lexists(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)), timeout=10, message='the pool does not show the database b holds')
		proc = run_reverberator(job.rule_path)
		try:
			wait_until(lambda: len(committed_versions(job)) == 3, timeout=60, message='no version once b is listed again')
		finally:
			stopped(proc)
		output = ''.join(proc._out_buf + proc._err_buf)
		assert f'Converting {job.job_name} vault' not in output, output
		assert {name: os.lstat(os.path.join(on_a, name)).st_ino for name in inodes} == inodes
		assert [name for name in os.listdir(rv.staging_path(job.job_vault)) if name in ('old', 'm', 'n')] == []
		assert v1_list not in os.listdir(on_a) and [name for name in os.listdir(on_a) if name.startswith(versions[1] + '--')]
		assert 'staging made again' not in output, output
		assert databases() == [on_b]
		assert check_vault(job.job_vault, expected, set()) == []
		# the database really lost, every disk listed: refused again, nothing written
		for name in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
			os.remove(os.path.join(job.job_vault, name))
		put_text(job.monitor, 'later.txt', 'later')
		expected[3] = snapshot_tree(job.monitor)
		refused(3)
		assert databases() == []
		# the way out's second step: an empty file at the database's path, and the job goes on
		open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()
		proc = run_reverberator(job.rule_path)
		try:
			wait_until(lambda: len(committed_versions(job)) == 4, timeout=60, message='no version over the empty database')
		finally:
			stopped(proc)
		output = ''.join(proc._out_buf + proc._err_buf)
		assert refusal not in output and 'staging made again' not in output, output
		assert len(databases()) == 1
		assert check_vault(job.job_vault, expected, set()) == []


# --- the first attempt after a disk with the newest change list went out of the list (round 0.56, spec 2) ---

@pytest.mark.privileged
@needs_mergerfs
def test_the_first_attempt_after_the_list_disk_went_out_logs_the_opens_line(run_reverberator):
	# FAILS: 68ffb80 logs a traceback, a FileNotFoundError on the database's .reverberator_manifest.sqlite-journal, before its FAILED line
	# (the entry's run in the test VM, 2026-12-08). Spec 2: the daemon as a process on a real mergerfs pool (real_pool()'s, pfrd), two disks,
	# V0 and V1 written with b out of the pool's list so every entry of the job vault is on a; then V1's change list and the journal moved to
	# b, the database left on a; the pool mounted again over both disks, the journal's name looked up through it, and b taken out of its list
	# before the daemon's first look (the fixture's fresh state folder, as after a reboot: no record holds b). The entry reasons that the
	# open met the journal's name the kernel still kept for the pool (cache.entry and cache.attr, 1 s by default): mounted with 60 s here,
	# so the daemon's first open meets it at every run, not by the start's timing (a run on 68ffb80 that logs no traceback says that reason is
	# wrong). The first attempt fails with the open's line naming the journal, no traceback, nothing written; with b listed again the job
	# goes on and every version reads right (the oracle)
	with real_pool() as root:
		job = create_job(root)
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
		expected = {0: snapshot_tree(job.monitor)}
		run_backup(job)
		put_text(job.monitor, 'a.txt', 'a1')
		expected[1] = snapshot_tree(job.monitor)
		run_backup(job)
		on_a, on_b = os.path.join(a, job.job_name), os.path.join(b, job.job_name)
		assert not os.path.lexists(on_b)
		os.mkdir(on_b)
		shutil.copystat(on_a, on_b)
		st = os.lstat(on_a)
		os.chown(on_b, st.st_uid, st.st_gid)
		versions = [os.path.basename(path) for path in committed_versions(job)]
		v1_list = next(name for name in os.listdir(on_a) if name.startswith(versions[1] + '--'))
		database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
		journal = database + '-journal'
		for name in (v1_list, os.path.basename(journal)):
			shutil.copy2(os.path.join(on_a, name), os.path.join(on_b, name))
			os.remove(os.path.join(on_a, name))
		# mounted again over both disks, so nothing the pool cached of the moves shows; the journal's name looked up while b is listed, then b
		# out before the daemon looks
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS + ',cache.entry=60,cache.attr=60'], check=True)
		os.lstat(journal)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a]
		assert os.path.lexists(database) and v1_list not in os.listdir(job.job_vault)
		put_text(job.monitor, 'new.txt', 'new')
		expected[2] = snapshot_tree(job.monitor)
		write_rule(job)
		failed = f'reverberator job {job.job_name} FAILED: '
		proc = run_reverberator(job.rule_path)
		try:
			wait_until(lambda: failed in ''.join(proc._out_buf + proc._err_buf), timeout=60, message='no FAILED line with the journal on the disk out')
		finally:
			stopped(proc)
		output = ''.join(proc._out_buf + proc._err_buf)
		line = next(line for line in output.splitlines() if failed in line)
		assert f"No such file or directory: '{journal}': cannot open the vault database {database}; the next attempt opens it again" in line, output
		assert 'Traceback' not in output and 'remove' not in line, output
		assert sorted(name for name in os.listdir(on_a) if rv.is_version_folder_name(name)) == sorted(versions)
		# b listed again: the job goes on over the vault as it was
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		assert sorted(rv.read_pool_branches(job.vault)) == sorted([a, b])
		proc = run_reverberator(job.rule_path)
		try:
			wait_until(lambda: len(committed_versions(job)) == 3, timeout=60, message='no version once b is listed again')
		finally:
			stopped(proc)
		output = ''.join(proc._out_buf + proc._err_buf)
		assert 'Traceback' not in output, output
		assert check_vault(job.job_vault, expected, set()) == []


# --- T-A's empty file made while the disk holding the real list is out (round 0.56.1, spec 1, VM test 3) ---

@pytest.mark.privileged
@needs_mergerfs
def test_t_as_empty_file_made_while_the_lists_disk_is_out_shadows_it_once_listed(tmp_path, monkeypatch, capsys):
	# FAILS: 0.56 refuses with its own text (the database moved aside, P1), so the first assertion, T-A's text with the pool's clause, fails
	# there; what follows (the empty file, one list showing, every version exact, no line) is a pin of Q90's residue, met when "List every
	# disk" is not done first. Spec 1, VM test 3: a real mergerfs pool (real_pool()'s, pfrd), two disks; V0 to V2 written, and V3's commit
	# cut before its placement, with b out of the pool's list, so every entry of the job vault is on a; V3's list then put where the commit's
	# own placement leaves it when its private folder is on b (mergerfs renames on the disk holding the source): at its name in the job vault
	# on b, its private folder gone; the pool mounted again over both disks, so nothing it cached shows, and b taken out of its list (a
	# daemon's first look: no record holds b). The scan refuses with T-A and the pool's clause, nothing written; the empty file made at the
	# path the text gives, through the pool, lands on a. b listed again: one entry of that name shows (mergerfs lists one per name), the
	# copy its search policy reads (ff: a's, the empty one, a being first in the list), b's kept whole behind it; the scan reads versions 0
	# to 3; history of a/x.txt, which V3 changed, shows of V3 only what its folders tell ('changed', not its row's 'modified'), with no line
	# and exit 0; every version exact, and a later backup's too
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		expected, name = cut_third_batch(job)
		on_a, on_b = os.path.join(a, job.job_name), os.path.join(b, job.job_name)
		[private] = [entry for entry in os.listdir(on_a) if entry.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
		[named] = [entry for entry in os.listdir(on_a) if entry.startswith('V3--') and os.path.isdir(os.path.join(on_a, entry))]
		assert not os.path.lexists(on_b)
		os.mkdir(on_b)
		shutil.copystat(on_a, on_b)
		st = os.lstat(on_a)
		os.chown(on_b, st.st_uid, st.st_gid)
		shutil.copy2(os.path.join(on_a, private, name), os.path.join(on_b, name))
		shutil.rmtree(os.path.join(on_a, private))
		real_size = os.path.getsize(os.path.join(on_b, name))
		assert real_size > 0
		# the cut attempt's handles closed, so the pool unmounts
		gc.collect()
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a]
		assert name not in os.listdir(vault) and not [entry for entry in os.listdir(vault) if entry.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
		rv.VAULTS_WITH_VERSIONS.clear()
		# nothing written: every entry of each disk's folder as it was (mode, inode, links, size, times, a link's text, a file's bytes), the
		# vault database among those on a
		before = (untouched(on_a), untouched(on_b))
		assert rv.MANIFEST_FILE_NAME in before[0]
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		assert refused.value.reason == not_at_its_name(vault, named, name, True) and not refused.value.permanent
		assert (untouched(on_a), untouched(on_b)) == before
		open(os.path.join(vault, name), 'x').close()
		assert os.path.getsize(os.path.join(on_a, name)) == 0 and os.path.getsize(os.path.join(on_b, name)) == real_size
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		assert rv.read_pool_branches(job.vault) == [a, b]
		assert [entry for entry in os.listdir(vault) if entry == name] == [name]
		assert os.path.getsize(os.path.join(vault, name)) == 0
		info = rv.get_vault_info(vault)
		assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
		assert os.path.getsize(os.path.join(on_b, name)) == real_size
		# as a command's process has it: only the daemon sets the record
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'POOL_BRANCHES', None)
			write_rule(job)
			capsys.readouterr()
			code = rv.run_command(['history', os.path.join(job.monitor, 'a/x.txt'), '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')])
			out = capsys.readouterr()
		assert (code, out.err) == (0, ''), out.out
		assert [re.sub(r'  [^ ].*?  ', '  <time>  ', line, count=1) for line in out.out.split('\n')[1:]] == [f'V3  <time>  changed  {rv.show_size(12)}',
			f'V1  <time>  modified  {rv.show_size(12)}', f'V0  <time>  oldest kept copy  {rv.show_size(2)}', ''], out.out
		assert check_vault(vault, expected, set()) == []
		put_text(job.monitor, 'c.txt', 'changed in 4')
		expected[4] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')]))
		assert check_vault(vault, expected, set()) == []


# --- F2 on a real pool: the vault database, the newest change list and current_version on a disk lost for good (round 0.56.1, spec 1, VM
# test 2) ---

@pytest.mark.privileged
@needs_mergerfs
def test_a_database_lost_with_the_newest_list_and_the_link_on_a_real_pool_meets_t_c():
	# FAILS: 0.56 rolls V1 forward from the tree as it is now, wrong at its root, a/x.txt and new1.txt (d61dc2-base's state, here on the real
	# pool): after the fifth text's empty file no refusal ('DID NOT RAISE'). Spec 1, VM test 2: a real mergerfs pool (real_pool()'s, pfrd), two
	# disks; V0, then V1 changing a/x.txt and making new1.txt, written with b out of the pool's list, so every entry of the job vault is on a;
	# then the vault database (its journal with it), V1's change list and current_version moved to b, the disk lost for good, and the tree
	# changed since (a/x.txt changed again, new1.txt deleted). The pool mounted again over both disks, so nothing it cached shows, and b taken
	# out of its list (a daemon's first look: no record holds b). The scan refuses with the fifth text, nothing written on either disk; its step
	# taken with b still out (gone for good), an empty file at the database's path, which lands on a; then T-C (iv), as current_version, read on
	# each listed disk [Q106] (a), is on none (b holds it), at both of two scans, nothing changed on a but the database the first open makes,
	# nothing on b, and V0 and V1 read as they were
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(job.monitor)}
		run_backup(job)
		put_text(job.monitor, 'a/x.txt', 'changed in 1')
		put_text(job.monitor, 'new1.txt', 'new in 1')
		expected[1] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'a/x.txt', 'modify'), event_entry(job, 'new1.txt', 'create')]))
		on_a, on_b = os.path.join(a, job.job_name), os.path.join(b, job.job_name)
		assert not os.path.lexists(on_b)
		os.mkdir(on_b)
		shutil.copystat(on_a, on_b)
		st = os.lstat(on_a)
		os.chown(on_b, st.st_uid, st.st_gid)
		[named] = [name for name in os.listdir(on_a) if name.startswith('V1--') and os.path.isdir(os.path.join(on_a, name))]
		[listed] = [name for name in os.listdir(on_a) if name.startswith(named + '--')]
		for name in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal', listed, 'current_version'):
			if os.path.lexists(os.path.join(on_a, name)):
				shutil.copy2(os.path.join(on_a, name), os.path.join(on_b, name), follow_symlinks=False)
				os.remove(os.path.join(on_a, name))
		assert os.path.islink(os.path.join(on_b, 'current_version')) and os.path.isfile(os.path.join(on_b, rv.MANIFEST_FILE_NAME))
		put_text(job.monitor, 'a/x.txt', 'changed in 2')
		os.remove(os.path.join(job.monitor, 'new1.txt'))
		# the backups' handles closed, so the pool unmounts
		gc.collect()
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a]
		rv.VAULTS_WITH_VERSIONS.clear()
		before = (untouched(on_a), untouched(on_b))
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		assert refused.value.reason == no_database_on_a_pool(vault) and not refused.value.permanent
		assert (untouched(on_a), untouched(on_b)) == before
		open(os.path.join(vault, rv.MANIFEST_FILE_NAME), 'x').close()
		assert os.path.isfile(os.path.join(on_a, rv.MANIFEST_FILE_NAME))
		def but_the_database():
			return {rel: seen for rel, seen in untouched(on_a).items() if rel and not rel.startswith(rv.MANIFEST_FILE_NAME)}
		before = (but_the_database(), untouched(on_b))
		for attempt in range(2):
			with pytest.raises(rv.VaultScanError) as refused:
				rv.get_vault_info(vault)
			assert refused.value.reason == not_vouched(vault, named, True, tree=True) and not refused.value.permanent
			assert (but_the_database(), untouched(on_b)) == before
		assert kept_versions_wrong(job, expected) == []


# --- current_version on a real pool, read on each disk, the highest number taken (round 0.56.1, spec 1, VM test 1; Q106 (a)) ---

@pytest.mark.privileged
@needs_mergerfs
def test_current_version_on_a_real_pool_is_read_on_each_disk(monkeypatch):
	# FAILS: 0.56 reads no link and rolls V2 forward from the tree as it is now, wrong at a/x.txt (here no refusal, 'DID NOT RAISE'); on the
	# commit before round 0.56.1's per-disk read, Q106 (c), T-C (iv) with the pool's opening. Spec 1, VM test 1, vmprobe2's shape: a real
	# mergerfs pool (real_pool()'s: two f2fs disks, pfrd); V0 and V1 written with both disks listed, so current_version is on one disk, held;
	# V2's commit made with held out of the pool's list at the link's swap (a stand-in around swap_current_version() takes it out through the
	# control file, then lists it again first, '+<'), so the new link lands on the other disk and held keeps V1's; the pool mounted again with
	# held first, so nothing it cached shows: through the pool current_version names V1, a stale copy. Then the vault database emptied, V2's
	# change list removed and the tree changed since (a/x.txt changed again). Read on each disk, the highest number is V2's: T-C (ii) naming V2,
	# at both of two scans, nothing changed on either disk but the database the first open makes; its step, the empty file at V2's zero name,
	# made through the pool: versions 0 to 2 read, each exact. Each scan reads current_version on each disk once; those readlinks are timed and
	# printed (Q106's cost, measured at the VM step)
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		disks = rv.read_pool_branches(job.vault)
		expected = two_versions(job)
		[held] = [disk for disk in disks if os.path.islink(os.path.join(disk, job.job_name, 'current_version'))]
		[other] = [disk for disk in disks if disk != held]
		real_swap, swaps = rv.swap_current_version, []
		def swap_with_held_out(job_vault, text):
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + held))
			try:
				real_swap(job_vault, text)
			finally:
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+<' + held))
			swaps.append(text)
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'swap_current_version', swap_with_held_out)
			a_change_backed_up(job, expected, 2)
		v1, v2 = (os.path.basename(folder_of(job, number)) for number in (1, 2))
		links = [os.path.join(disk, job.job_name, 'current_version') for disk in (held, other)]
		assert swaps == [v2] and [os.readlink(link) for link in links] == [v1, v2]
		# the backups' handles closed, so the pool unmounts
		gc.collect()
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{held}:{other}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		assert rv.read_pool_branches(job.vault) == [held, other]
		assert os.readlink(os.path.join(vault, 'current_version')) == v1
		empty_manifest(job)
		os.remove(os.path.join(vault, list_of(job, 2)))
		put_text(job.monitor, 'a/x.txt', 'changed since')
		rv.VAULTS_WITH_VERSIONS.clear()
		def but_the_database(disk):
			return {rel: seen for rel, seen in untouched(os.path.join(disk, job.job_name)).items() if rel and not rel.startswith(rv.MANIFEST_FILE_NAME)}
		before = [but_the_database(disk) for disk in (held, other)]
		real_readlink, timed = os.readlink, []
		def readlink(path, *args, **kwargs):
			started = time.perf_counter_ns()
			try:
				return real_readlink(path, *args, **kwargs)
			finally:
				if os.fspath(path) in links:
					timed.append((os.fspath(path), time.perf_counter_ns() - started))
		for attempt in range(2):
			with monkeypatch.context() as patched:
				patched.setattr(os, 'readlink', readlink)
				with pytest.raises(rv.VaultScanError) as refused:
					rv.get_vault_info(vault)
			assert refused.value.reason == not_vouched(vault, v2, True, link_names_it=True) and not refused.value.permanent
			assert [but_the_database(disk) for disk in (held, other)] == before
		assert sorted(path for path, _ in timed) == sorted(links * 2)
		print('current_version read on each disk, two scans: ' + ', '.join(f'{path} {ns / 1000:.1f} us' for path, ns in timed))
		open(os.path.join(vault, zero_list(v2)), 'x').close()
		info = rv.get_vault_info(vault)
		assert list(info.vault_info_dict) == [0, 1, 2] and info.tree is None
		assert kept_versions_wrong(job, expected) == []


# --- Q117 (ii) on a real pool: a whole list whose version folder is on a disk out at the first look (round 0.56.2, Task 1b; VM probe V-S1-c) ---

@pytest.mark.privileged
@needs_mergerfs
def test_a_whole_list_whose_folder_is_on_a_disk_out_at_the_first_look_is_kept_and_placed_once_the_disk_is_listed():
	# FAILS: Task 1's code, as 0.56.1, removes the private folder as an unfinished attempt's at the first look and the scan goes on (here 'DID
	# NOT RAISE'); V-S1-c then saw the next batch make a second folder numbered 3, and every start refused once the disk was listed again.
	# Round 0.56.2's Task 1b (Q117 (ii) (c), chief's decision of 2026-12-17), V-S1-c's state on a real mergerfs pool (real_pool()'s: two f2fs
	# disks, pfrd): V0 to V2 written and V3 cut once its list had its name (cut_once_its_list_has_its_name(): the database naming V2), with b
	# out of the pool's list, so every entry of the job vault is on a; then V3's folder copied to b by cp -a and removed from a (its private
	# folder left on a), as V-S1-c moved it, the pool mounted again over both disks, so nothing it cached shows, and b taken out of its list (a
	# daemon's first look: no record holds b). The scan refuses at both doors (get_vault_info(), run_backup()) with the pool's step, list every
	# disk of the pool, nothing written on either disk; b listed again: the next scan places V3 at its walk's name, no private folder left,
	# V0 to V3 exact (V3 as the cut backup made it), and V4 exact
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		expected, path = cut_once_its_list_has_its_name(job)
		private = os.path.basename(os.path.dirname(path))
		on_a, on_b = os.path.join(a, job.job_name), os.path.join(b, job.job_name)
		[named] = [entry for entry in os.listdir(on_a) if entry.startswith('V3--') and os.path.isdir(os.path.join(on_a, entry))]
		assert os.path.isfile(os.path.join(on_a, private, os.path.basename(path))) and not os.path.lexists(on_b)
		os.mkdir(on_b)
		shutil.copystat(on_a, on_b)
		st = os.lstat(on_a)
		os.chown(on_b, st.st_uid, st.st_gid)
		subprocess.run(['cp', '-a', os.path.join(on_a, named), on_b], check=True)
		shutil.rmtree(os.path.join(on_a, named))
		# the cut attempt's handles closed, so the pool unmounts
		gc.collect()
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a]
		assert named not in os.listdir(vault) and private in os.listdir(vault)
		rv.VAULTS_WITH_VERSIONS.clear()
		# nothing written: every entry of each disk's folder as it was (untouched()), the vault database among those on a
		before = (untouched(on_a), untouched(on_b))
		for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(job)):
			with pytest.raises(rv.VaultScanError) as refused:
				door()
			assert refused.value.reason == folder_of_its_list_not_shown(vault, private, named) and not refused.value.permanent
			assert (untouched(on_a), untouched(on_b)) == before
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		assert rv.read_pool_branches(job.vault) == [a, b]
		info = rv.get_vault_info(vault)
		assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
		assert list_of(job, 3) == walked_name(os.path.join(vault, named))
		assert not [entry for entry in os.listdir(vault) if entry.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
		assert check_vault(vault, expected, set()) == []
		put_text(job.monitor, 'c.txt', 'changed in 4')
		expected[4] = snapshot_tree(job.monitor)
		# a whole-tree batch, as a daemon's attempt makes first (a batch of named entries alone would name V4's list from the database's
		# rows, which still describe V2)
		run_backup(job)
		assert check_vault(vault, expected, set()) == []


# --- the newest version's folder, with a part on each disk of a real pool, as each comparison of the whole tree looks at it (round 0.56.4) ---

@pytest.mark.privileged
@needs_mergerfs
def test_a_whole_newest_version_with_a_part_on_each_disk_of_a_pool_is_no_loss(monkeypatch, capsys):
	# pin: a healthy vault on a pool says nothing and copies nothing at any start. What the container's stand-in cannot show: the look goes through a real mergerfs pool, which lists a
	# folder of two disks as one, with the disks in either order. V0 and V1 with b out of the pool's list, so all is on a; V2 with a set to take no new
	# entry (NC), so what that backup writes, its new part of V2's folder among it, is on b. Then V3 cut before its list is written: the next start rolls it forward, with no line of a loss
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = (os.path.realpath(branch) for branch in rv.read_pool_branches(job.vault))
		def parts(folder):
			places = {disk: os.path.join(disk, job.job_name, os.path.basename(folder)) for disk in (a, b)}
			return [disk for disk, place in places.items() if os.path.lexists(place)]
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode(f'{a}=RW'))
		assert rv.read_pool_branches(job.vault) == [a]
		expected = two_versions(job)
		assert parts(folder_of(job, 1)) == [a]
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode(f'{a}=NC:{b}=RW'))
		a_change_backed_up(job, expected, 2)
		newest = folder_of(job, 2)
		assert parts(newest) == [a, b]
		walks = walks_counted(monkeypatch)
		assert a_daemons_start(job, capsys) == [] and walks == [newest]
		gc.collect()
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{b}:{a}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		assert a_daemons_start(job, capsys) == [] and walks == [newest] * 2 and folder_of(job, 2) == newest
		put_text(job.monitor, 'a/x.txt', 'changed in 3')
		expected[3] = snapshot_tree(job.monitor)
		def cut(*args, **kwargs):
			raise Cut()
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'prepare_change_list', cut)
			with pytest.raises(Cut):
				run_backup(job)
		tree = folder_of(job, 3)
		assert parts(tree) == [a, b]
		# (its private folder, where the cut left one, goes with a line)
		assert not [line for line in a_daemons_start(job, capsys) if ' gone from ' in line] and walks == [newest] * 3 + [tree]
		assert check_vault(vault, expected, set()) == [] and a_daemons_start(job, capsys) == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_cut_backups_folder_on_a_disk_out_at_the_first_look_is_copied_again(monkeypatch, capsys):
	# FAILS on the base: no line tells the loss, and V3 and V4 lack b/, b/y.txt and c.txt. The state of
	# tests/test_r_scan.py::test_of_two_folders_a_cut_backups_hidden_on_a_pool_with_its_database_shown on a real mergerfs pool of two f2fs disks: V0 to V2,
	# and V3 cut as its list is written, with b out of the pool's list, so all is on a; V3's folder copied to b and removed from a, the pool mounted again
	# over both, and b taken out of its list (a daemon's first look: no record holds b). One WARNING, and V3 and V4, made meanwhile, are the tree; b listed
	# again: the two folders numbered 3 are refused with the step that keeps the cut one, which done leaves V0 to V2 whole, and the next backup is the tree
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = rv.read_pool_branches(job.vault)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		expected = cut_in_its_lists_write(job)
		del expected[3]
		newest, cut_one = (os.path.basename(folder_of(job, number)) for number in (2, 3))
		[private] = privates(job)
		on_a, on_b = os.path.join(a, job.job_name), os.path.join(b, job.job_name)
		os.mkdir(on_b)
		shutil.copystat(on_a, on_b)
		subprocess.run(['cp', '-a', os.path.join(on_a, cut_one), on_b], check=True)
		shutil.rmtree(os.path.join(on_a, cut_one))
		gc.collect()
		subprocess.run(['fusermount3', '-u', job.vault], check=True)
		subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert rv.read_pool_branches(job.vault) == [a] and cut_one not in os.listdir(vault)
		rv.VAULTS_WITH_VERSIONS.clear()
		the_next_second()
		capsys.readouterr()
		for number in (3, 4):
			put_text(job.monitor, f'new {number}.txt', 'new')
			expected[number] = snapshot_tree(job.monitor)
			run_backup(job)
		assert told(capsys.readouterr().out) == [f'Removing unfinished change list: {os.path.join(vault, private)}', gone_from(vault, newest, 3, 'b/', cut_one, pooled=True)]
		assert kept_versions_wrong(job, {number: expected[number] for number in (3, 4)}) == []
		later, its_list = os.path.basename(folder_of(job, 3)), list_of(job, 3)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		wait_until(lambda: cut_one in os.listdir(vault), timeout=10, message='the pool does not show what b holds')
		rv.VAULTS_WITH_VERSIONS.clear()
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		assert refused.value.reason == two_folders_of(vault, '3', [(cut_one, later)], [later, its_list], empty=cut_one, pooled=True)
		done_as_printed(job, refused.value.reason)
		assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3, 4]
		del expected[3]
		assert kept_versions_wrong(job, expected) == []
		put_text(job.monitor, 'c.txt', 'changed in 5')
		expected = {5: snapshot_tree(job.monitor)}
		run_backup(job)
		# the ground truth's line of that backup: the cut V3 has the empty list the step gave it, which counts nothing it holds
		assert all(line.startswith(f'{cut_one}: its list should be ') for line in view_truth.WRONG), view_truth.WRONG
		view_truth.WRONG.clear()
		assert kept_versions_wrong(job, expected) == []


@pytest.mark.privileged
@needs_mergerfs
def test_files_of_a_sound_version_on_a_disk_out_at_the_first_look_are_copied_again(monkeypatch, capsys):
	# FAILS on the base: no line, and V3 and V4 lack big/1, big/2 and c/. The state of tests/test_r_scan.py::test_files_of_a_whole_version_on_a_disk_out_are_copied_again
	# on a real mergerfs pool of two f2fs disks: V0 to V2 made with b out of the pool's list, so all is on a; a part of V2's folder, with big/1, big/2 and c/ in
	# it, moved to b by hand; the pool mounted again over both, and a start, which finds V2 whole; then mounted again and b taken out
	# of its list (a daemon's first look: no record holds b). One WARNING, and V3 and V4, made meanwhile, are the tree; b listed again: V0 to V2 read
	# what they held, and the next backup is the tree
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with real_pool() as root:
		job = create_job(root)
		vault = job.job_vault
		control = os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE)
		a, b = map(os.path.realpath, rv.read_pool_branches(job.vault))
		def mounted_again():
			gc.collect()
			subprocess.run(['fusermount3', '-u', job.vault], check=True)
			subprocess.run(['mergerfs', f'{a}:{b}', job.vault, '-o', MERGERFS_OPTIONS], check=True)
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		seed_monitor(job, {f'big/{number}': f'big {number}' for number in range(5)} | {'c/1': 'c1', 'top.txt': 'top'})
		the_next_second()
		expected = {}
		for number in range(3):
			put_text(job.monitor, 'top.txt', f'top {number}')
			expected[number] = snapshot_tree(job.monitor)
			run_backup(job)
		newest = os.path.basename(folder_of(job, 2))
		on_a, on_b = (os.path.join(disk, job.job_name, newest) for disk in (a, b))
		os.makedirs(os.path.join(on_b, 'big'))
		for rel in ('big/1', 'big/2', 'c'):
			subprocess.run(['cp', '-a', os.path.join(on_a, rel), os.path.join(on_b, rel)], check=True)
		for rel in ('big', '', '..'):
			shutil.copystat(os.path.join(on_a, rel), os.path.join(on_b, rel))
		for rel in ('big/1', 'big/2', 'c/1'):
			os.remove(os.path.join(on_a, rel))
		os.rmdir(os.path.join(on_a, 'c'))
		for rel in ('big', ''):
			shutil.copystat(os.path.join(on_b, rel), os.path.join(on_a, rel))
		mounted_again()
		assert a_daemons_start(job, capsys) == [] and os.path.basename(folder_of(job, 2)) == newest
		mounted_again()
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + b))
		assert [os.path.realpath(branch) for branch in rv.read_pool_branches(job.vault)] == [a] and not os.path.lexists(os.path.join(vault, newest, 'c'))
		the_next_second()
		for number in (3, 4):
			put_text(job.monitor, f'new {number}.txt', 'new')
			expected[number] = snapshot_tree(job.monitor)
			assert a_daemons_start(job, capsys) == ([gone_from(vault, newest, 4, 'big/1', pooled=True)] if number == 3 else [])
		assert kept_versions_wrong(job, {number: expected[number] for number in (3, 4)}) == []
		os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + b))
		wait_until(lambda: os.path.lexists(os.path.join(vault, newest, 'c')), timeout=10, message='the pool does not show what b holds')
		assert kept_versions_wrong(job, expected) == []
		put_text(job.monitor, 'top.txt', 'top 5')
		expected[5] = snapshot_tree(job.monitor)
		assert a_daemons_start(job, capsys) == [] and kept_versions_wrong(job, expected) == []
		# the ground truth's line of that start: V2's list was named again as V3 was made, without what was out of sight then
		assert all(line.startswith(f'{newest}: its list should be ') for line in view_truth.WRONG), view_truth.WRONG
		view_truth.WRONG.clear()


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('how', ['the_pool_mounted_again_without_it', 'a_copy_in_its_place'])
def test_a_running_job_on_a_real_pool_looks_again_once_a_disk_went_or_is_another_one(monkeypatch, capsys, poll_fast, how):
	# FAILS where a running job asks which disks show a part of V0 alone, or the folders' numbers, which a copy on a fresh disk can have too [a_copy_in_its_place], as its twins in the
	# container do: no line, and V1 lacks b/y.txt, as each version after it. What the container's stand-in cannot show, which gives its own mount ids: the kernel's, over a
	# mount of a real mergerfs pool that a running job's open database keeps busy (so the old mount goes lazily), and over another disk mounted at a branch. V0 made with b out of the
	# pool's list, b/y.txt of it then moved to b by hand; the job started, and once its first comparison is committed the pool mounted again without b, or b unmounted and a copy of
	# it, which lacks b/y.txt, mounted at its place. The next batch, one of events, tells the loss and V1 is the tree, read while the copy is mounted, as the pool puts what
	# that batch writes on either disk
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	with exdev_pool() as pool, LoopImage(os.path.join(pool.root, 'c'), 256) as third:
		job = create_job(pool.root)
		vault, (a, b) = job.job_vault, map(os.path.realpath, pool.branches)
		os.setxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches', os.fsencode('-' + b))
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		run_backup(job)
		newest = os.path.basename(folder_of(job, 0))
		on_a, on_b = (os.path.join(disk, job.job_name, newest) for disk in (a, b))
		os.makedirs(os.path.join(on_b, 'b'))
		subprocess.run(['cp', '-a', os.path.join(on_a, 'b/y.txt'), os.path.join(on_b, 'b/y.txt')], check=True)
		for rel in ('b', '', '..'):
			shutil.copystat(os.path.join(on_a, rel), os.path.join(on_b, rel))
		os.remove(os.path.join(on_a, 'b/y.txt'))
		for rel in ('b', ''):
			shutil.copystat(os.path.join(on_b, rel), os.path.join(on_a, rel))
		gc.collect()
		pool.unmount()
		pool.mount(MERGERFS_OPTIONS)
		ended = batches_ended(monkeypatch)
		try:
			run = backuper_on(job)
			try:
				wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
				time.sleep(1)
				capsys.readouterr()
				if how == 'the_pool_mounted_again_without_it':
					pool.unmount()
					pool.mount(MERGERFS_OPTIONS, [pool.branches[0]])
				else:
					subprocess.run(['cp', '-a', os.path.join(b, '.'), third.mount_point], check=True)
					os.remove(os.path.join(third.mount_point, job.job_name, newest, 'b/y.txt'))
					subprocess.run(['umount', third.mount_point], check=True)
					subprocess.run(['umount', '-l', b], check=True)
					subprocess.run(['mount', '-t', 'f2fs', '-o', MOUNT_OPTIONS['f2fs'], third.device, b], check=True)
				wait_until(lambda: not os.path.lexists(os.path.join(vault, newest, 'b/y.txt')), timeout=10, message='the pool still shows what b held')
				put_text(job.monitor, 'c.txt', 'changed in 1')
				run.queue((False, 'modify', 'c.txt', None))
				wait_for_committed_count(job, 2, timeout=60)
				time.sleep(1)
			finally:
				run.stop()
			assert [line for line in told(capsys.readouterr().out) if ' gone from ' in line] == [gone_from(vault, newest, 1, 'b/y.txt', pooled=True)]
			assert kept_versions_wrong(job, {1: snapshot_tree(job.monitor)}) == []
		finally:
			if how == 'a_copy_in_its_place' and os.path.ismount(b):
				# the copy's image goes before the pool's disks do
				gc.collect()
				subprocess.run(['umount', '-l', b], check=True)
