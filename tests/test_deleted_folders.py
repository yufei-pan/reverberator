'''
A folder deleted whole (rm -r d) goes into the version before by one exchange, not entry by entry. The watcher and a comparison both give a delete for the
folder and one for every entry in it; those below it go with it (prune_entries_covered_by_dir_creates(), left_out), and the change list still names each.
What an operator sees is what it was: the suite's ground truth plugin (tests/version_view_ground_truth.py) checks around every batch here that no older
version reads differently, and that each change list is named for what its version holds.
'''
import collections
import contextlib
import errno
import itertools
import os
import shutil
import subprocess

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import raw_events
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child
from tests.harness import change_list_of, committed_versions, on_folder_open, run_backup, seed_monitor
from tests.test_long_paths import not_backed_up
from tests.vault_oracle import read_view, snapshot_tree

pytestmark = pytest.mark.unit

TREE = {'d/a': 'da', 'd/b': 'db', 'd/s/k': 'dsk', 'd/s/l': 'dsl', 'd/s/t/m': 'dstm', 'x': 'x', 'keep/k': 'k'}
# the watcher's events of rm -r d, and what the change list then names, in its order
RM_D = [(False, 'delete', rel, None) for rel in ('d/a', 'd/b', 'd/s/k', 'd/s/l', 'd/s/t/m')] + [(True, 'delete', rel, None) for rel in ('d/s/t', 'd/s', 'd')]
GONE = {'d/', 'd/a', 'd/b', 'd/s/', 'd/s/k', 'd/s/l', 'd/s/t/', 'd/s/t/m'}


class Cut(BaseException):
	'''A kill at this point of a batch: nothing after it runs.'''


def batch(job, events, verified=True, **options):
	'''One batch of the watcher's events, collapsed as the backuper does, and verified at the places they touched or, for what the replay does alone, not at all.'''
	raw = raw_events(job.monitor, events)
	touched = rv.touched_scopes(raw, job.monitor) if verified else rv.TouchedScopes([], [])
	return run_backup(job, rv.change_events_to_backup_entries(collections.deque(raw), job.monitor), touched=touched, **options)


def listed(job, version):
	'''The rows of the version's change list, as {rel: event}, each path once.'''
	rows = [(os.path.relpath(row.path, job.monitor) + ('/' if row.path.endswith('/') else ''), row.event) for row in rv.iter_change_list(change_list_of(version))]
	assert len(rows) == len(dict(rows)), rows
	return dict(rows)


def deleted(job, version):
	return {rel for rel, event in listed(job, version).items() if event == 'delete'}


def tracked(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return set(manifest.files) | set(manifest.folders)
	finally:
		manifest.close()


def held(job, version):
	'''What the version reads as, by the oracle: {rel: (kind, data)}.'''
	return {rel: (view.kind, view.data) for rel, view in read_view(job.job_vault, os.path.basename(version)).items() if rel}


def monitored(job):
	return {rel: (view.kind, view.data) for rel, view in snapshot_tree(job.monitor).items() if rel}


@pytest.fixture
def calls(monkeypatch):
	'''What the next batches do to entries below d: the links written, the files renamed or hard linked, the folders swapped or renamed in, and the rm processes.'''
	seen = collections.defaultdict(list)
	real = {name: getattr(os, name) for name in ('symlink', 'rename', 'link')}
	def below(path):
		return '/d/' in path + '/'
	def symlink(text, path, *args, **kwargs):
		if below(text):
			seen['symlink'].append(text)
		return real['symlink'](text, path, *args, **kwargs)
	def rename(source, dest, *args, **kwargs):
		if below(dest):
			seen['rename'].append(dest)
		return real['rename'](source, dest, *args, **kwargs)
	def link(source, dest, *args, **kwargs):
		if below(source):
			seen['link'].append(source)
		return real['link'](source, dest, *args, **kwargs)
	real_exchanged, real_run = rv.exchanged, rv.multiCMD.AsyncExecutor.run_command
	def exchanged(a, b):
		if below(b):
			seen['exchange'].append(b)
		return real_exchanged(a, b)
	def run_command(self, command, *args, **kwargs):
		if command[0] == 'rm':
			seen['rm'].append(command[-1])
		return real_run(self, command, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	monkeypatch.setattr(os, 'rename', rename)
	monkeypatch.setattr(os, 'link', link)
	monkeypatch.setattr(rv, 'exchanged', exchanged)
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'run_command', run_command)
	return seen


def rm_d(m):
	shutil.rmtree(f'{m}/d')
	return RM_D


# how the deletes reach the replay: the watcher's batch, a full comparison, or the verification's own fixes of a batch whose events named only the place
def by_the_watcher(job):
	return batch(job, rm_d(job.monitor))


def by_a_comparison(job):
	rm_d(job.monitor)
	return run_backup(job)


def by_the_verification(job):
	rm_d(job.monitor)
	with open(os.path.join(job.monitor, 'keep', 'new'), 'w') as f:
		f.write('n')
	raw = raw_events(job.monitor, [(False, 'create', 'keep/new', None)])
	return run_backup(job, rv.change_events_to_backup_entries(collections.deque(raw), job.monitor), touched=rv.TouchedScopes([''], []))


@pytest.mark.parametrize('how', [by_the_watcher, by_a_comparison, by_the_verification])
def test_a_folder_deleted_whole_is_recorded_by_one_exchange(job, calls, how):
	# fails on 0.56.4: d/s/t/m, d/s/k and d/s/l each make a folder of links in the version before (six links here, one an entry) and take a link's place by a
	# rename, and three rm processes each remove an empty folder
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	folder, before = os.lstat(os.path.join(first, 'd')).st_ino, held(job, first)
	calls.clear()
	versions = how(job)
	# the one link is the hand-over's, which the folder then takes the place of
	assert calls == {'symlink': [f'../{os.path.basename(versions[1])}/d'], 'exchange': [os.path.join(first, 'd')]}
	assert len(versions) == 2 and held(job, versions[1]) == monitored(job)
	assert os.lstat(os.path.join(first, 'd')).st_ino == folder and held(job, first) == before
	# the list names every entry that went, and no row of them is left
	assert deleted(job, versions[1]) == GONE and not GONE & tracked(job)


@pytest.mark.parametrize('how', [by_the_watcher, by_a_comparison, by_the_verification])
def test_on_a_pool_a_folder_deleted_whole_is_hard_linked_once_and_removed_by_one_rm(job, fake_pool, calls, how):
	# fails on 0.56.4: an rm process for each of the eight entries, and a link written for each before the hard link of it takes its place
	fake_pool.add(job.vault, ['one', 'two'])
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	before = held(job, first)
	calls.clear()
	versions = how(job)
	assert calls['rm'] == [os.path.join(versions[1], 'd')]
	assert len(calls['link']) == 5 and calls['symlink'] == [f'../{os.path.basename(versions[1])}/d']
	assert held(job, versions[1]) == monitored(job) and held(job, first) == before
	assert deleted(job, versions[1]) == GONE and not GONE & tracked(job)


def moved_to_e(m):
	os.rename(f'{m}/d/s', f'{m}/e')
	return [(True, 'move', 'e', 'd/s')]


@pytest.mark.parametrize('change,folder', [(rm_d, 'd'), (moved_to_e, 'd/s')], ids=['deleted', 'moved'])
@pytest.mark.parametrize('place', ['on a pool', 'two renames'])
def test_a_folder_recorded_whole_is_not_walked_again(job, fake_pool, monkeypatch, place, change, folder):
	# fails on 0.56.5 and on: on two renames the folder is recorded ahead of the replay, and its delete, or the move's own record of it, then
	# listed it again and asked every entry below it what was left to record
	if place == 'on a pool':
		fake_pool.add(job.vault, ['one', 'two'])
	else:
		monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	before = held(job, first)
	asked, forwards = [], rv.TreeWriter.forwards
	monkeypatch.setattr(rv.TreeWriter, 'forwards', lambda writer, rel: asked.append(rel) or forwards(writer, rel))
	versions = batch(job, change(job.monitor), verified=False)
	assert folder in asked and not [rel for rel in asked if rel.startswith(folder + '/')], asked
	assert held(job, versions[1]) == monitored(job) and held(job, first) == before


# --- moves, and entries made anew, in the same batch: what the replay does alone, with no verification to mend it ---

def move_out(m):
	os.rename(f'{m}/d/a', f'{m}/y')
	shutil.rmtree(f'{m}/d')
	return [(False, 'move', 'y', 'd/a')] + RM_D[1:]


def delete_below_a_folder_moved_out(m):
	os.remove(f'{m}/d/s/k')
	os.rename(f'{m}/d/s', f'{m}/e')
	shutil.rmtree(f'{m}/d')
	return [(False, 'delete', 'd/s/k', None), (True, 'move', 'e', 'd/s'), *RM_D[:2], RM_D[-1]]


def delete_below_a_folder_moved_out_of_a_deleted_one(m):
	os.remove(f'{m}/d/s/t/m')
	os.rename(f'{m}/d/s/t', f'{m}/e')
	shutil.rmtree(f'{m}/d')
	return [(False, 'delete', 'd/s/t/m', None), (True, 'move', 'e', 'd/s/t'), *RM_D[:4], *RM_D[-2:]]


def move_in(m):
	os.rename(f'{m}/x', f'{m}/d/s/x')
	shutil.rmtree(f'{m}/d')
	return [(False, 'move', 'd/s/x', 'x'), (False, 'delete', 'd/s/x', None)] + RM_D


def made_again(m):
	shutil.rmtree(f'{m}/d')
	os.mkdir(f'{m}/d')
	with open(f'{m}/d/a', 'w') as f:
		f.write('new')
	return RM_D + [(True, 'create', 'd', None), (False, 'create', 'd/a', None)]


def made_again_as_a_file(m):
	shutil.rmtree(f'{m}/d')
	with open(f'{m}/d', 'w') as f:
		f.write('file')
	return RM_D + [(False, 'create', 'd', None)]


def one_file_made_again(m):
	os.remove(f'{m}/d/a')
	shutil.rmtree(f'{m}/d/s')
	with open(f'{m}/d/a', 'w') as f:
		f.write('new')
	return [(False, 'delete', 'd/a', None), *RM_D[2:-1], (False, 'create', 'd/a', None)]


SEQUENCES = [move_out, delete_below_a_folder_moved_out, delete_below_a_folder_moved_out_of_a_deleted_one, move_in, made_again, made_again_as_a_file,
	one_file_made_again]


@pytest.mark.parametrize('place', ['off a pool', 'on a pool'])
@pytest.mark.parametrize('change', SEQUENCES)
def test_a_folder_deleted_beside_moves_and_new_entries_leaves_the_tree(job, fake_pool, change, place):
	# pin: passes on 0.56.4. The replay alone leaves what the tree holds: the two that delete a file in a folder and then move that folder out fail where every
	# delete under a deleted folder is left to it, as the move then takes the file along (e/k, e/m)
	if place == 'on a pool':
		fake_pool.add(job.vault, ['one', 'two'])
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	before = held(job, first)
	events = change(job.monitor)
	versions = batch(job, events, verified=False)
	assert len(versions) == 2 and held(job, versions[1]) == monitored(job)
	assert held(job, first) == before
	assert {rel.rstrip('/') for rel in tracked(job)} == set(monitored(job))


def test_a_file_moved_out_of_a_deleted_folder_is_renamed_not_copied(job):
	# pin: passes on 0.56.4. The folder's delete waits behind the move, and the version before keeps the file by a hard link
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	inode = os.lstat(os.path.join(first, 'd', 'a')).st_ino
	versions = batch(job, move_out(job.monitor))
	assert os.lstat(os.path.join(versions[1], 'y')).st_ino == inode == os.lstat(os.path.join(first, 'd', 'a')).st_ino
	assert listed(job, versions[1]) == {'y': 'move', **dict.fromkeys(GONE - {'d/a'}, 'delete')}


# --- what a rule keeps out of the replay ---

def test_a_row_past_the_path_limit_under_a_deleted_folder_goes_with_it_and_has_no_line(job, monkeypatch, capsys):
	# pin of what 0.56.4 does, the one exchange aside, which it fails: a row whose path in the vault Linux refuses, as a vault moved to a longer path leaves it, is
	# not replayed by itself, so the list does not name it, and goes with its folder
	long = 'd/s/' + 'n' * 200
	seed_monitor(job, {**TREE, long: 'long'})
	first = run_backup(job)[0]
	monkeypatch.setattr(rv, 'PATH_LIMIT', len(os.fsencode(first)) + 100)
	capsys.readouterr()
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	versions = batch(job, [(False, 'delete', long, None)] + RM_D)
	assert not_backed_up(capsys) == {}
	assert held(job, versions[1]) == monitored(job) and held(job, first)[long][0] == 'f'
	assert listed(job, versions[1]) == dict.fromkeys(GONE, 'delete')
	assert not {long, *GONE} & tracked(job)


def test_a_deleted_folder_past_the_path_limit_stays_with_all_under_it_and_the_list_names_none(job, monkeypatch, capsys):
	# pin: passes on 0.56.4, and fails where the deletes under the folder are left to it whatever a rule says of it: the list then names each as gone
	folder = 'n' * 200
	seed_monitor(job, {**TREE, f'{folder}/a': 'a', f'{folder}/s/b': 'b'})
	first = run_backup(job)[0]
	monkeypatch.setattr(rv, 'PATH_LIMIT', len(os.fsencode(first)) + 100)
	capsys.readouterr()
	shutil.rmtree(os.path.join(job.monitor, folder))
	os.remove(os.path.join(job.monitor, 'x'))
	versions = batch(job, [(False, 'delete', f'{folder}/a', None), (False, 'delete', f'{folder}/s/b', None), (True, 'delete', f'{folder}/s', None),
		(True, 'delete', folder, None), (False, 'delete', 'x', None)])
	assert list(not_backed_up(capsys)) == [os.path.join(job.monitor, folder)]
	assert listed(job, versions[1]) == {'x': 'delete'}
	assert held(job, versions[1])[f'{folder}/s/b'][0] == 'f' and {f'{folder}/', f'{folder}/a', f'{folder}/s/', f'{folder}/s/b'} <= tracked(job)


def test_a_folder_a_new_skip_pattern_leaves_out_goes_by_one_exchange_and_the_folder_above_it_stays(job, calls):
	# fails on 0.56.4 at the calls: a skip list the vault has not met leaves d/s out, which is still in the tree: the comparison deletes it and all under it, and
	# not d, which then becomes a folder of links in the version before
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	calls.clear()
	versions = run_backup(job, skip_list=rv.SkipList(job.monitor, ['/d/s/']))
	assert calls['exchange'] == [os.path.join(first, 'd'), os.path.join(first, 'd', 's')] and not calls['rm']
	assert sorted(held(job, versions[1])) == ['d', 'd/a', 'd/b', 'keep', 'keep/k', 'x']
	assert listed(job, versions[1]) == dict.fromkeys(GONE - {'d/', 'd/a', 'd/b'}, 'delete')


def test_a_folder_that_cannot_be_read_is_not_gone_while_what_went_beside_it_goes(job, monkeypatch, calls):
	# fails on 0.56.4 at the calls. d/a went, d/g was deleted whole and d/s cannot be listed: the comparison deletes d/a and d/g, the folder with all in it by one
	# exchange, and the version keeps d/s with its rows
	seed_monitor(job, {**TREE, 'd/g/h': 'h', 'd/g/i/j': 'j'})
	first = run_backup(job)[0]
	os.remove(os.path.join(job.monitor, 'd', 'a'))
	shutil.rmtree(os.path.join(job.monitor, 'd', 'g'))
	shut = os.path.join(job.monitor, 'd', 's')
	def fail():
		raise OSError(errno.EIO, os.strerror(errno.EIO), shut)
	on_folder_open(monkeypatch, shut, fail)
	calls.clear()
	versions = run_backup(job)
	gone = {'d/g/', 'd/g/h', 'd/g/i/', 'd/g/i/j'}
	# d's own exchange is its unfold, which the delete of d/a needs; d/g's is the folder going whole
	assert calls['exchange'] == [os.path.join(first, 'd'), os.path.join(first, 'd', 'g')] and deleted(job, versions[1]) == {'d/a', *gone}
	assert {'d/s/', 'd/s/k', 'd/s/t/m'} <= tracked(job) and not gone & tracked(job)


def test_a_folder_with_a_paused_inner_disk_is_not_gone_and_one_gone_with_its_mount_point_goes_whole(job, monkeypatch, calls):
	# fails on 0.56.4 at the calls. d/s was a disk's mount point: unmounted, its empty folder is paused, so a comparison deletes what went beside it alone and
	# keeps the disk's rows; with d deleted whole, mount point and all, nothing is paused, and all of it goes at once
	def mounted(*rels):
		table = [('/', ('1',))] + [(os.path.join(job.monitor, rel), (rel,)) for rel in rels]
		monkeypatch.setattr(rv, 'current_mount_table', lambda: table)
	mounted('d/s')
	seed_monitor(job, TREE)
	run_backup(job)
	mounted()
	shutil.rmtree(os.path.join(job.monitor, 'd', 's'))
	os.mkdir(os.path.join(job.monitor, 'd', 's'))
	os.remove(os.path.join(job.monitor, 'd', 'a'))
	versions = run_backup(job)
	assert deleted(job, versions[1]) == {'d/a'} and held(job, versions[1])['d/s/t/m'][0] == 'f'
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	calls.clear()
	versions = run_backup(job)
	assert calls['exchange'] == [os.path.join(versions[1], 'd')] and not calls['rm']
	assert deleted(job, versions[2]) == GONE - {'d/a'} and held(job, versions[2]) == monitored(job)


# --- a cut batch ---

@pytest.mark.parametrize('names', ['swapped', 'two renames'])
@pytest.mark.parametrize('change', [rm_d, move_out, delete_below_a_folder_moved_out])
def test_a_cut_at_each_step_of_a_batch_that_deletes_a_folder_loses_nothing(job, monkeypatch, change, names):
	# pin: passes on 0.56.4. The batch is killed before each of its steps, on a vault with an exchange of two names and on one without; the next start's comparison ends
	# it, and both versions hold what they must, times and modes too, each list named for what its version holds
	if names == 'two renames':
		monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	seed_monitor(job, TREE)
	run_backup(job)
	views = lambda version: {rel: view for rel, view in read_view(job.job_vault, os.path.basename(version)).items() if rel}
	before = views(committed_versions(job)[0])
	template = os.path.join(job.root, 'template')
	subprocess.run(['cp', '-a', job.vault, template], check=True)
	events = change(job.monitor)
	after = {rel: view for rel, view in snapshot_tree(job.monitor).items() if rel}
	wrong = []
	for point in itertools.count(1):
		shutil.rmtree(job.vault)
		subprocess.run(['cp', '-a', template, job.vault], check=True)
		cut = in_child(job, point, lambda: len(batch(job, events)), kind='kill_run', deadline=CHILD_ANSWER_SECONDS)
		assert cut.error is None, cut.error
		if not cut.killed:
			break
		again = in_child(job, None, lambda: len(run_backup(job)), kind='retry', deadline=CHILD_ANSWER_SECONDS)
		assert again.error is None, (point, again.error)
		held_now = [views(version) for version in committed_versions(job)]
		if held_now != [before, after] or view_truth.wrong_lists(job.job_vault):
			wrong.append((point, held_now, view_truth.wrong_lists(job.job_vault)))
	assert point > 20 and not wrong, (point, wrong[:2])

@pytest.mark.parametrize('place', ['off a pool', 'on a pool'])
def test_a_folder_the_version_before_holds_in_part_is_deleted_whole_by_the_next_start(job, fake_pool, monkeypatch, place):
	# pin: passes on 0.56.4. A batch that changed d/s/k was cut with d and d/s real folders of links in the version before; then rm -r d. The next start's
	# comparison deletes d on the cut tree, and the version before keeps what it held, the old d/s/k too
	if place == 'on a pool':
		fake_pool.add(job.vault, ['one', 'two'])
	seed_monitor(job, TREE)
	first = run_backup(job)[0]
	before = held(job, first)
	with open(os.path.join(job.monitor, 'd', 's', 'k'), 'w') as f:
		f.write('changed')
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as stand_in, contextlib.suppress(Cut):
		stand_in.setattr(rv, 'record_dirty_entries', cut)
		batch(job, [(False, 'modify', 'd/s/k', None)])
	assert committed_versions(job) == [first] and not os.path.islink(os.path.join(first, 'd', 's')) and os.path.islink(os.path.join(first, 'd', 's', 'l'))
	rm_d(job.monitor)
	versions = run_backup(job)
	assert len(versions) == 2 and held(job, versions[1]) == monitored(job) and held(job, first) == before
	assert not GONE & tracked(job)
