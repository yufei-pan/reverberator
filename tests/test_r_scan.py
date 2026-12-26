'''
Round 20: the scan of a vault on design R and the rule for which layout a vault gets (plan S1, S2, S3, spec section 3). On R a
version folder with no change list can be the only real tree of a cut batch, so the scan never deletes on inference, and a
lost manifest must never bring the 0.54 rules down on it.
'''
import contextlib
import errno
import fcntl
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from collections import OrderedDict

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import backup_events, build_base, OPTIONS, put_text
from tests.harness import committed_versions, create_job, event_entry, list_named_by_lengths, put_long, recording_renames, run_backup, seed_monitor, wait_for_committed_count, wait_until, write_committed_version, write_incomplete_version, write_rule
from tests.test_names import contents
from tests.test_r_readers import needs_root
from tests.vault_oracle import check_vault, compared, landing, read_view, sha256_of, snapshot_tree, version_number
from tests.vaults import FORWARD, Link, put_list, version_name, write_version

pytestmark = pytest.mark.unit

STAMP = '2030-01-01_00-00-00_+0000'
MANIFEST = rv.MANIFEST_FILE_NAME
KEPT = {'keep_n_versions': 0}


class Cut(BaseException):
	'''
	The end of a batch at this point, standing in for a kill, which it is not: the except and finally clauses above it run, so the copies are stopped and
	their partial files removed (in a first backup they stay, until the next scan), an empty private folder goes and the database is closed. What a kill
	leaves besides (a copy half written, a journal of the database) is tests/crash_child.py's to make.
	'''


@pytest.fixture
def r_job(tmp_path):
	return create_job(str(tmp_path))


def folder_of(job, number):
	'''The path of the version folder numbered number.'''
	names = [name for name in os.listdir(job.job_vault) if version_number(name) == number and os.path.isdir(os.path.join(job.job_vault, name))]
	assert len(names) == 1, names
	return os.path.join(job.job_vault, names[0])


def list_of(job, number):
	'''The name of the change list of the version numbered number, None with none.'''
	folder = os.path.basename(folder_of(job, number))
	names = [name for name in os.listdir(job.job_vault) if name.startswith(folder + '--')]
	assert len(names) < 2, names
	return names[0] if names else None


def kept_versions_wrong(job, expected):
	'''What differs from expected in the committed versions read with the oracle, with a cut batch's tree still unnamed beside them.'''
	wrong = []
	for number, want in expected.items():
		view = read_view(job.job_vault, os.path.basename(folder_of(job, number)))
		wrong += [(number, rel) for rel in set(view) | set(want) if compared(view.get(rel), True, False) != compared(want.get(rel), True, False)]
	return wrong


def privates(job):
	return [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]


def lose_manifest(job, how='removed'):
	path = os.path.join(job.job_vault, MANIFEST)
	if how == 'removed':
		os.remove(path)
		if os.path.exists(path + '-journal'):
			os.remove(path + '-journal')
	else:
		with open(path, 'wb') as f:
			f.write(b'this is no database' * 200)


def empty_manifest(job):
	'''
	The vault database removed, then an empty file made at its name, as test_an_empty_database_over_the_only_version_removes_it does: it reads as
	a database recording nothing. Its journal is left, empty (TRUNCATE mode), as a hot one would roll the old database back into the new file.
	'''
	path = os.path.join(job.job_vault, MANIFEST)
	assert not os.path.lexists(path + '-journal') or os.path.getsize(path + '-journal') == 0
	os.remove(path)
	open(path, 'x').close()


def opened_manifest(job):
	return rv.VaultManifest(job.job_vault)


def new_folder(job, number=3):
	return os.path.join(job.job_vault, f'V{number}--{STAMP}')


def handed_over(job):
	'''The newest version handed over to V3, a batch's first step, and the writer of that batch, whose manifest is open.'''
	manifest = opened_manifest(job)
	return rv.hand_over(job.job_vault, folder_of(job, 2), new_folder(job), manifest), manifest


def cut_batch(job):
	'''A batch cut with its tree handed over and one file recorded and replaced: the only real tree is an orphan.'''
	writer, manifest = handed_over(job)
	writer.record('a/x.txt', True)
	os.remove(os.path.join(writer.tree, 'a/x.txt'))
	with open(os.path.join(writer.tree, 'a/x.txt'), 'w') as f:
		f.write('being written')
	manifest.close()
	return writer.tree


def commit_cut_at(job, monkeypatch, name):
	'''The version after the base committed by the manifest, then a kill as rv.<name> is called. What it must hold.'''
	put_text(job.monitor, 'a/x.txt', 'the new contents')
	expected = snapshot_tree(job.monitor)
	real = getattr(rv, name)
	def cut(*args, **kwargs):
		raise Cut()
	monkeypatch.setattr(rv, name, cut)
	with pytest.raises(Cut):
		backup_events(job, [(False, 'modify', 'a/x.txt', None)], **KEPT)
	monkeypatch.setattr(rv, name, real)
	return expected


# ---- S3: a commit cut after the manifest

@pytest.mark.parametrize('cut_at', ['swap_current_version', 'place_change_list'], ids=['old name', 'new name'])
def test_a_commit_cut_after_the_manifest_is_finished(r_job, monkeypatch, cut_at):
	expected = build_base(r_job, **KEPT)
	old_list = list_of(r_job, 2)
	expected[3] = commit_cut_at(r_job, monkeypatch, cut_at)
	assert privates(r_job)
	assert (list_of(r_job, 2) == old_list) == (cut_at == 'swap_current_version')
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
	assert not privates(r_job)
	assert os.readlink(os.path.join(r_job.job_vault, 'current_version')) == os.path.basename(folder_of(r_job, 3))
	assert list_of(r_job, 2) != old_list
	manifest = opened_manifest(r_job)
	assert manifest.previous_list() == {'from': old_list, 'to': list_of(r_job, 2)}
	manifest.close()
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_placed_list_over_the_previous_list_under_its_old_name_is_finished(r_job):
	# a power loss can keep the placement and lose the rename, as the commit syncs nothing between them
	expected = build_base(r_job, **KEPT)
	old_list = list_of(r_job, 2)
	put_text(r_job.monitor, 'a/x.txt', 'the new contents')
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'modify', 'a/x.txt', None)], **KEPT)
	new_list = list_of(r_job, 2)
	assert new_list != old_list
	os.rename(os.path.join(r_job.job_vault, new_list), os.path.join(r_job.job_vault, old_list))
	info = rv.get_vault_info(r_job.job_vault)
	assert list_of(r_job, 2) == new_list
	size, inodes = rv.change_list_record(new_list[len(os.path.basename(folder_of(r_job, 2))) + 2:])
	assert (info.vault_info_dict[2].size, info.vault_info_dict[2].inode) == (size, inodes)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_the_scan_leaves_a_finished_rename_alone(r_job):
	build_base(r_job, **KEPT)
	names = sorted(os.listdir(r_job.job_vault))
	rv.get_vault_info(r_job.job_vault)
	assert sorted(os.listdir(r_job.job_vault)) == names


def test_a_named_version_with_no_list_is_refused(r_job, monkeypatch):
	expected = build_base(r_job, **KEPT)
	commit_cut_at(r_job, monkeypatch, 'place_change_list')
	for private in privates(r_job):
		shutil.rmtree(os.path.join(r_job.job_vault, private))
	tree = folder_of(r_job, 3)
	with pytest.raises(rv.JobFailure, match='records .*as committed'):
		rv.get_vault_info(r_job.job_vault)
	assert os.path.isdir(os.path.join(tree, 'a'))
	assert kept_versions_wrong(r_job, expected) == []


def test_a_named_version_whose_folder_is_gone_is_refused(r_job, monkeypatch):
	build_base(r_job, **KEPT)
	commit_cut_at(r_job, monkeypatch, 'place_change_list')
	moved = str(folder_of(r_job, 3)) + '.moved'
	os.rename(folder_of(r_job, 3), moved)
	names = sorted(os.listdir(r_job.job_vault))
	with pytest.raises(rv.JobFailure, match='records .*as committed'):
		rv.get_vault_info(r_job.job_vault)
	assert sorted(os.listdir(r_job.job_vault)) == names


@needs_root
def test_a_lost_manifest_over_a_committed_version_with_no_list_meets_t_c(r_job, monkeypatch):
	# Round 0.56.1 (spec 1.1 step 3), rewritten from test_the_refusal_says_a_lost_manifest_finishes_it, whose step, the manifest lost, had the
	# next scan read V3, committed, as a cut batch's tree and roll it forward from the tree as it was then. V3's commit cut at place_change_list
	# (past current_version's swap), its private folder removed: T-A; then the manifest lost: current_version names V3, so T-C (ii), nothing
	# changed but the database the first open makes; its step, an empty file at the zero name, keeps V3 as committed: versions 0 to 3, exact.
	# On build_base(), which chowns a file: in the test VM only
	vault = r_job.job_vault
	expected = build_base(r_job, **KEPT)
	expected[3] = commit_cut_at(r_job, monkeypatch, 'place_change_list')
	for private in privates(r_job):
		shutil.rmtree(os.path.join(vault, private))
	named = os.path.basename(folder_of(r_job, 3))
	with pytest.raises(rv.JobFailure, match='records .*as committed'):
		rv.get_vault_info(vault)
	lose_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	refused_once_over_its_open(r_job, not_vouched(vault, named, False, link_names_it=True))
	open(os.path.join(vault, zero_list(named)), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('version', ['a_first_backup', 'a_later_version'])
def test_a_commit_removes_nothing_in_its_private_folder_but_the_folder(r_job, root_records, monkeypatch, version):
	# FAILS: 0.56.1's place_change_list() (and 3edd201's, this task's parent) calls discard_change_list() after its rename: two os.remove() of
	# names already gone (the list moved, the temporary name renamed before it), each failing with ENOENT, then the folder's rmdir (the first
	# failure is the assert on the calls). Spec 13: [a_first_backup] seed_monitor() then run_backup() (V0); [a_later_version] two_versions(),
	# then a third batch changing a/x.txt (V2). Stand-ins of os.remove and os.rmdir, each wrapping the function current here, record each call
	# on a path in a folder of CHANGE_LIST_FOLDER_PREFIX, or on such a folder, during that batch: one rmdir, of the batch's private folder (of
	# WHOLE_LIST_FOLDER_PREFIX, in the job vault), and nothing else; the private folder gone, every version exact
	if version == 'a_first_backup':
		seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0'})
		expected, entries = {0: snapshot_tree(r_job.monitor)}, None
	else:
		expected = two_versions(r_job)
		put_text(r_job.monitor, 'a/x.txt', 'changed in 2')
		expected[2] = snapshot_tree(r_job.monitor)
		entries = OrderedDict([event_entry(r_job, 'a/x.txt', 'modify')])
	calls = []
	def private(path):
		return os.path.basename(os.fspath(path)).startswith(rv.CHANGE_LIST_FOLDER_PREFIX)
	def recording(name, real):
		def call(path, *args, **kwargs):
			if private(path) or private(os.path.dirname(os.fspath(path))):
				calls.append((name, os.fspath(path)))
			return real(path, *args, **kwargs)
		return call
	with monkeypatch.context() as stand_in:
		stand_in.setattr(os, 'remove', recording('remove', os.remove))
		stand_in.setattr(os, 'rmdir', recording('rmdir', os.rmdir))
		run_backup(r_job, entries)
	assert [name for name, _ in calls] == ['rmdir'], calls
	folder = calls[0][1]
	assert os.path.dirname(folder) == r_job.job_vault and os.path.basename(folder).startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	assert not os.path.lexists(folder) and not [name for name in os.listdir(r_job.job_vault) if private(name)]
	assert check_vault(r_job.job_vault, expected, set()) == []


# ---- S3: the orphan at the number after the newest

@pytest.mark.parametrize('links', [False, True], ids=['empty', 'links naming themselves'])
def test_a_skeleton_is_removed(r_job, monkeypatch, links):
	expected = build_base(r_job, **KEPT)
	if links:
		def cut(*args):
			raise Cut()
		monkeypatch.setattr(rv, 'rename_exchange', cut)
		with pytest.raises(Cut):
			handed_over(r_job)
		monkeypatch.undo()
		assert os.listdir(new_folder(r_job))
	else:
		os.mkdir(new_folder(r_job))
	info = rv.get_vault_info(r_job.job_vault)
	assert not os.path.lexists(new_folder(r_job))
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2]
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_tree_is_kept_for_the_next_attempt(r_job):
	expected = build_base(r_job, **KEPT)
	tree = cut_batch(r_job)
	info = rv.get_vault_info(r_job.job_vault)
	assert info.tree == tree
	assert list(info.vault_info_dict) == [0, 1, 2]
	assert os.path.isdir(os.path.join(tree, 'a'))
	# the scan made the tree version 2's again at the name the batch recorded (F1's put-back): the copy being written is gone and the
	# tree holds version 2's own file there, the same inode, which the cut batch's record put in version 2
	with open(os.path.join(tree, 'a/x.txt')) as f:
		assert f.read() == 'ax2'
	assert os.lstat(os.path.join(tree, 'a/x.txt')).st_ino == os.lstat(os.path.join(folder_of(r_job, 2), 'a/x.txt')).st_ino
	assert kept_versions_wrong(r_job, expected) == []


def test_a_tree_holding_a_self_named_link_beside_real_entries_is_kept(r_job):
	# what exchange_in() leaves in the tree when cut: the rest of the tree is still real
	build_base(r_job, **KEPT)
	writer, manifest = handed_over(r_job)
	manifest.close()
	shutil.rmtree(os.path.join(writer.tree, 'd'))
	os.symlink(rv.forward_text('d', os.path.basename(writer.tree)), os.path.join(writer.tree, 'd'))
	assert rv.get_vault_info(r_job.job_vault).tree == writer.tree


@pytest.mark.parametrize('leave', ['empty', 'self named'])
def test_a_cut_after_emptying_the_tree_keeps_version_n_exact(r_job, leave):
	expected = build_base(r_job, **KEPT)
	writer, manifest = handed_over(r_job)
	tree_name = os.path.basename(writer.tree)
	for name in sorted(os.listdir(writer.tree)):
		writer.record(name, False)
	assert os.listdir(writer.tree) == []
	if leave == 'self named':
		for name in ('a', 'b'):
			os.symlink(rv.forward_text(name, tree_name), os.path.join(writer.tree, name))
	manifest.close()
	# the cut fell in the one call between a change in that folder and giving its times back
	touched = os.path.join(folder_of(r_job, 2), 'a')
	st = os.lstat(touched)
	os.utime(touched, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000), follow_symlinks=False)
	assert kept_versions_wrong(r_job, expected) != []
	info = rv.get_vault_info(r_job.job_vault)
	assert info.tree is None and not os.path.lexists(writer.tree)
	assert check_vault(r_job.job_vault, expected, set()) == []
	# and the job goes on from it
	put_text(r_job.monitor, 'after.txt', 'after')
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'create', 'after.txt', None)], **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_cut_while_giving_times_back_leaves_the_skeleton_for_the_next_scan(r_job, monkeypatch):
	# the times go first: with the skeleton gone first, nothing would tell the next scan to give them back
	expected = build_base(r_job, **KEPT)
	writer, manifest = handed_over(r_job)
	for name in sorted(os.listdir(writer.tree)):
		writer.record(name, False)
	manifest.close()
	touched = os.path.join(folder_of(r_job, 2), 'a')
	st = os.lstat(touched)
	os.utime(touched, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000), follow_symlinks=False)
	def cut(*args):
		raise Cut()
	monkeypatch.setattr(rv, 'give_back_folder_times', cut)
	with pytest.raises(Cut):
		rv.get_vault_info(r_job.job_vault)
	monkeypatch.undo()
	assert os.path.isdir(writer.tree)
	rv.get_vault_info(r_job.job_vault)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_lone_v0_orphan_is_removed(r_job):
	# a first backup's cut as it leaves the vault: the database its open made (recording no version), then staging and V0's folder, made in
	# that order (round 0.56: with no database there the check refuses a lone V0 with no change list, as nothing vouches for the cut)
	os.makedirs(r_job.job_vault)
	rv.VaultManifest(r_job.job_vault).close()
	os.mkdir(os.path.join(r_job.job_vault, rv.STAGING_NAME))
	v0 = os.path.join(r_job.job_vault, f'V0--{STAMP}')
	os.mkdir(v0)
	with open(os.path.join(v0, 'file'), 'w') as f:
		f.write('a first copy cut short')
	info = rv.get_vault_info(r_job.job_vault)
	assert info.vault_info_dict == {} and info.tree is None
	assert not os.path.lexists(v0)


@pytest.mark.parametrize('numbers', [[5], [4], [3, 4]], ids=['far ahead', 'one too far', 'two orphans'])
def test_any_other_orphan_is_an_error(r_job, numbers):
	expected = build_base(r_job, **KEPT)
	folders = [new_folder(r_job, number) for number in numbers]
	for folder in folders:
		os.mkdir(folder)
	staged = os.path.join(r_job.job_vault, rv.STAGING_NAME, 'left')
	open(staged, 'w').close()
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(r_job.job_vault)
	assert all(os.path.isdir(folder) for folder in folders)
	# before anything is removed
	assert os.path.exists(staged)
	os.remove(staged)
	for folder in folders:
		os.rmdir(folder)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_an_orphan_below_the_newest_is_an_error(r_job):
	build_base(r_job, **KEPT)
	os.remove(os.path.join(r_job.job_vault, list_of(r_job, 1)))
	folder = folder_of(r_job, 1)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(r_job.job_vault)
	assert os.path.isdir(folder)


# ---- the rest of the scan

def test_staging_is_emptied(r_job):
	expected = build_base(r_job, **KEPT)
	staging = os.path.join(r_job.job_vault, rv.STAGING_NAME)
	os.makedirs(os.path.join(staging, 'V0--old', 'deep', 'er'))
	open(os.path.join(staging, 'V0--old', 'deep', 'er', 'file'), 'w').close()
	open(os.path.join(staging, 'file'), 'w').close()
	os.symlink('../../V9--x/gone', os.path.join(staging, 'link'))
	info = rv.get_vault_info(r_job.job_vault)
	assert os.listdir(staging) == [] and info.tree is None
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_stale_list_below_the_oldest_is_removed(r_job):
	# a prune cut between its rename into staging and the removal of the list
	expected = build_base(r_job, **KEPT)
	stale = list_of(r_job, 0)
	folder = folder_of(r_job, 0)
	os.rename(folder, os.path.join(r_job.job_vault, rv.STAGING_NAME, os.path.basename(folder)))
	del expected[0]
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2]
	assert not os.path.lexists(os.path.join(r_job.job_vault, stale))
	assert os.listdir(os.path.join(r_job.job_vault, rv.STAGING_NAME)) == []
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_the_scan_of_a_single_filesystem_flushes_nothing_for_a_stale_list(r_job, monkeypatch):
	# pin: passes on 984b831 and on 3321280 (design R's port of 0.54's test_prune_power_loss.py::test_the_scan_of_a_single_filesystem_flushes_nothing:
	# removing a stale list off a pool flushes no disk, as only a vault on a pool's disks has more than one; the pool's flush is test_vault_units.py's)
	three_versions(r_job)
	stale = list_of(r_job, 0)
	folder = folder_of(r_job, 0)
	os.rename(folder, os.path.join(rv.staging_path(r_job.job_vault), os.path.basename(folder)))
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda *args: flushes.append(args) or [])
	assert list(rv.get_vault_info(r_job.job_vault).vault_info_dict) == [1, 2]
	assert flushes == [] and not os.path.lexists(os.path.join(r_job.job_vault, stale))


# ---- a pruned version's staged name (spec 7)

def is_once_only_name(path, staging, suffix=False):
	'''
	Whether path is a name once_only_name() gives in staging: a whole uuid, 32 hex characters, then nothing (the leftovers' and the mixed
	names' renames), or, with suffix, '-' and a version folder's name (the prune's, prune_version(), from round 0.56.2, spec section 4).
	'''
	name = os.path.basename(path)
	if os.path.dirname(path) != staging or re.fullmatch('[0-9a-f]{32}', name[:32]) is None:
		return False
	return name[32:33] == '-' and rv.is_version_folder_name(name[33:]) if suffix else len(name) == 32


def three_versions(job):
	'''V0 to V2, committed, with no chown (build_base()'s needs root): {version number: what it must hold}.'''
	seed_monitor(job, {'a.txt': 'a', 'D/x.txt': 'x'})
	run_backup(job)
	expected = {0: snapshot_tree(job.monitor)}
	for number, rel in ((1, 'b.txt'), (2, 'D/c.txt')):
		seed_monitor(job, {rel: rel})
		run_backup(job, OrderedDict([event_entry(job, rel, 'create')]))
		expected[number] = snapshot_tree(job.monitor)
	return expected


def tree_to_length(top, length):
	'''Folders made under top, through folder handles, down to a file whose whole path is length bytes; that file's path below top.'''
	names = []
	left = length - len(top) - 1
	fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
	try:
		while left > 201:
			os.mkdir('d' * 200, dir_fd=fd)
			inner = os.open('d' * 200, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
			os.close(fd)
			fd = inner
			names.append('d' * 200)
			left -= 201
		os.close(os.open('f' * left, os.O_WRONLY | os.O_CREAT, dir_fd=fd))
	finally:
		os.close(fd)
	return '/'.join(names + ['f' * left])


def left_by_an_older_prune(job):
	'''V0 as 0.55.8's prune left it when cut off during its rm: renamed into staging under its own name, its list still there. Its path in staging.'''
	v0 = folder_of(job, 0)
	leftover = os.path.join(rv.staging_path(job.job_vault), os.path.basename(v0))
	os.rename(v0, leftover)
	return leftover


def rm_arguments(monkeypatch):
	'''The paths of each rm -rf, a list each, as the daemon runs it; the rm runs.'''
	seen = []
	real_run = rv.multiCMD.run_command
	def run(command, *args, **kwargs):
		if list(command[:2]) == ['rm', '-rf']:
			seen.append(list(command[2:]))
		return real_run(command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD, 'run_command', run)
	return seen


def on_each_disk(job, path):
	'''path, below the job's vault, at its place on each disk of the (fake) pool there, as the daemon names it (vault_disks()), sorted.'''
	vault = os.path.realpath(job.vault)
	rel = os.path.relpath(os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)), vault)
	return sorted(os.path.join(branch, rel) for branch in rv.read_pool_branches(vault))


def logged_lines(monkeypatch):
	lines = []
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: lines.append(message))
	return lines


@pytest.fixture
def root_records(monkeypatch):
	'''Without root, each version's record of the monitored root (a trusted.* attribute) kept in a dict (root_meta_store()), so the oracle reads it.'''
	if os.geteuid() != 0:
		from tests.test_restore_in_place import root_meta_store
		root_meta_store(monkeypatch)


def test_a_pruned_versions_staged_name_is_a_name_used_once(r_job, root_records, monkeypatch):
	# FAILS on 886f027: the staged name is staged_name()'s 6 hex, looked at first (kind_at()'s lstat), and on a pool a name drawn again after
	# its removal on the disks behind the pool (0.55.8: V0's own name in staging). V0's rm -rf failing once (a stand-in for
	# multiCMD.run_command's rm): the 'Cannot remove ...' line names a staged path whose name is a whole uuid (once_only_name()), then, from
	# round 0.56.2 (spec section 4), '-' and V0's folder name (the bare uuid this test pinned before this round is no longer the name a prune
	# gives; the scan still removes one in staging as a leftover), with no look in staging
	# before the rename; the next scan removes it (V0 is gone, so the name is a leftover), the oracle reads every version. Its length does
	# not matter: rm reaches any depth through folder handles
	expected = three_versions(r_job)
	info = rv.get_vault_info(r_job.job_vault).vault_info_dict
	v0 = info[0]
	staging = rv.staging_path(r_job.job_vault)
	class Failed:
		returncode = 1
		stderr = ['rm: cannot remove: I/O error']
		stdout = []
	removed = []
	real_run = rv.multiCMD.run_command
	def run(command, *args, **kwargs):
		if command[:2] == ['rm', '-rf'] and not removed:
			removed.append(command[2])
			return Failed()
		return real_run(command, *args, **kwargs)
	looked = []
	real_lstat = rv.os.lstat
	def lstat(path, *args, **kwargs):
		if os.path.dirname(os.fsdecode(path)) == staging:
			looked.append(os.fsdecode(path))
		return real_lstat(path, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv.multiCMD, 'run_command', run)
		m.setattr(rv.os, 'lstat', lstat)
		lines = logged_lines(m)
		assert rv.prune_tree_version(info, r_job.job_name) == (v0.size, v0.inode)
	assert len(removed) == 1 and looked == []
	staged = removed[0]
	assert is_once_only_name(staged, staging, suffix=True) and os.path.basename(staged)[33:] == os.path.basename(v0.path)
	assert lines == [f'Cannot remove {staged}, what is left of {v0.path}, for now: rm: cannot remove: I/O error']
	assert os.path.isdir(staged) and not os.path.lexists(v0.path)
	del expected[0]
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2] and os.listdir(staging) == []
	assert check_vault(r_job.job_vault, expected, set()) == []


@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_a_pool'])
def test_an_older_releases_leftover_version_is_removed_by_its_own_name_off_a_pool_and_by_a_name_used_once_on_one(r_job, root_records, monkeypatch, request, pooled):
	# [on_a_pool] FAILS on 886f027: the leftover V0--<timestamp> is removed on each disk by its own name, with no rename, so mergerfs keeps a
	# node under a name a rename through the pool can meet again (2.42.0). Here on a pool the scan renames it through the pool to a name
	# used once (32 hex, once_only_name()) and runs its rm on each disk under that name (remove_staged()), none through the pool. [off_a_pool]
	# pin, as on 0.55.8 and 886f027: the one rm of its own name, with no rename. Staging ends empty with no line. Its deepest entry is within
	# 10 bytes of the 4,095-byte limit by its path in V0 and past it in staging, under either name, which rm reaches through folder handles.
	# V0's list, which the cut prune left, is deleted off a pool and kept on one (Q79 (a), 2026-12-14: a disk out of the pool's list could
	# hide its folder), a change list (its version's rows) the oracle would call a list with no version folder, so the test removes it before
	# the oracle reads. FAILS [on_a_pool] on ad102d6 also at that assertion (V0's list kept): the scan there deleted it
	expected = three_versions(r_job)
	v0 = folder_of(r_job, 0)
	v0_list = list_of(r_job, 0)
	leftover = left_by_an_older_prune(r_job)
	os.mkdir(os.path.join(leftover, 'deep'))
	deepest = 'deep/' + tree_to_length(os.path.join(leftover, 'deep'), 4095 - 5 + len(leftover) - len(v0))
	assert len(os.path.join(v0, deepest)) == 4090 and len(os.path.join(leftover, deepest)) > 4095
	if pooled:
		request.getfixturevalue('fake_pool').add(r_job.vault, ['a', 'b'])
	staging = rv.staging_path(r_job.job_vault)
	renamed = []
	real_rename = rv.os.rename
	def rename(src, dst, *args, **kwargs):
		if src == leftover:
			renamed.append(dst)
		return real_rename(src, dst, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv.os, 'rename', rename)
		rms = rm_arguments(m)
		lines = logged_lines(m)
		info = rv.get_vault_info(r_job.job_vault)
	in_staging = sorted(paths for paths in rms if any(os.path.basename(os.path.dirname(path)) == rv.STAGING_NAME for path in paths))
	if pooled:
		assert len(renamed) == 1 and is_once_only_name(renamed[0], staging), renamed
		assert in_staging == [[path] for path in on_each_disk(r_job, renamed[0])], in_staging
	else:
		assert renamed == [] and in_staging == [[leftover]], (renamed, in_staging)
	assert [line for line in lines if staging in line] == []
	del expected[0]
	assert list(info.vault_info_dict) == [1, 2] and os.listdir(staging) == []
	assert os.path.lexists(os.path.join(r_job.job_vault, v0_list)) == pooled
	if pooled:
		os.remove(os.path.join(r_job.job_vault, v0_list))
	assert check_vault(r_job.job_vault, expected, set()) == []


def pruned_on_a_fake_pool(job, fake_pool, monkeypatch, spread=False):
	'''
	Three versions on a fake pool of disks a and b at the job's vault, its flush a stand-in that flushes nothing: (the version info, V0's
	entry, the staged path the prune renames V0 to, recorded then: a list). With spread, V0's folder is also made on each disk under that
	staged name, D/x.txt in it, as mergerfs leaves a folder's parts on the disks holding them.
	'''
	expected = three_versions(job)
	fake_pool.add(job.vault, ['a', 'b'])
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: [])
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	v0 = info[0]
	staged = []
	real_rename = rv.os.rename
	def rename(src, dst, *args, **kwargs):
		real_rename(src, dst, *args, **kwargs)
		if src == v0.path:
			staged.append(dst)
			for part in on_each_disk(job, dst) if spread else ():
				os.makedirs(os.path.join(part, 'D'))
				with open(os.path.join(part, 'D', 'x.txt'), 'w') as f:
					f.write('x')
	monkeypatch.setattr(rv.os, 'rename', rename)
	return expected, info, v0, staged


def test_a_prune_on_a_pool_removes_its_staged_folder_on_each_disk(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: the prune drops the pool's cache (the forget command written through os.setxattr) and runs one rm through the pool, on the
	# staged path there (round 0.55.9 before the per-disk removal). Here it runs one rm -rf per disk, of the staged name under that disk's
	# staging (remove_staged()), none on the pool's path, and writes no forget; the version is counted removed and its list goes. On 886f027
	# (run in the container, 2026-12-09) it fails at the assert on the staged name, is_once_only_name(): the prune's rename took a 6-hex name,
	# and the rm and forget asserts after it were not reached. From round 0.56.2 (spec section 4) the name is the uuid, '-' and V0's folder
	# name (is_once_only_name()'s suffix)
	expected, info, v0, staged = pruned_on_a_fake_pool(r_job, fake_pool, monkeypatch)
	stale = list_of(r_job, 0)
	forgets = []
	real_setxattr = rv.os.setxattr
	def setxattr(path, attribute, *args, **kwargs):
		if os.fsdecode(attribute) == rv.MERGERFS_FORGET_XATTR:
			forgets.append(path)
		return real_setxattr(path, attribute, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv.os, 'setxattr', setxattr)
		rms = rm_arguments(m)
		lines = logged_lines(m)
		assert rv.prune_tree_version(info, r_job.job_name) == (v0.size, v0.inode)
	assert len(staged) == 1 and is_once_only_name(staged[0], rv.staging_path(r_job.job_vault), suffix=True)
	assert os.path.basename(staged[0])[33:] == os.path.basename(v0.path)
	assert sorted(rms) == [[path] for path in on_each_disk(r_job, staged[0])], rms
	assert forgets == [] and lines == []
	assert list(info) == [1, 2] and not os.path.lexists(staged[0]) and not os.path.lexists(os.path.join(r_job.job_vault, stale))
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_the_recorder_of_the_pool_writer_tests_sees_a_forget_when_one_is_written(tmp_path, fake_pool, monkeypatch):
	# pin (the wave's re-review, t13 F3): tests/test_pool_writer.py's forgets_written() is what shows, in the root-only tests there, that the
	# prune's and the leftover's removals write no forget ("forgets == []"); with nothing in the file writing one, an empty list could only
	# mean a recorder that sees none. Here the one door that does write it, forget_pool_cache(), is called on a fake pool: the recorder
	# lists the write, whose target (the fake's control file is no file) fails as it does where mergerfs answers no such command, with no
	# error to the caller. A path off a pool writes none
	from tests.test_pool_writer import forgets_written
	pool = os.path.realpath(tmp_path / 'pool')
	fake_pool.add(pool, ['a', 'b'])
	forgets = forgets_written(monkeypatch)
	rv.forget_pool_cache(str(tmp_path / 'elsewhere'))
	assert forgets == []
	rv.forget_pool_cache(os.path.join(pool, 'vault', 'job'))
	assert forgets == [os.path.join(pool, rv.MERGERFS_CONTROL_FILE)]


def test_a_prune_whose_rm_fails_on_one_disk_names_it_and_removes_the_other_disks_part(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: the stand-in, failing the rm on disk a, is never reached: round 0.55.9 before the per-disk removal runs its one rm through the
	# pool. Here the prune's one line gives disk a's rm line, disk b's part of the staged folder is gone, and the version is still counted
	# removed, its list gone (past the rename it is no version, whatever else fails; the next scan with the pool's view of disk a removes
	# the rest)
	_, info, v0, staged = pruned_on_a_fake_pool(r_job, fake_pool, monkeypatch, spread=True)
	stale = list_of(r_job, 0)
	disk_a = rv.read_pool_branches(os.path.realpath(r_job.vault))[0]
	reached = []
	class Failed:
		returncode = 1
		stdout = []
	real_run = rv.multiCMD.run_command
	def run(command, *args, **kwargs):
		if list(command[:2]) == ['rm', '-rf'] and command[2].startswith(disk_a + '/'):
			reached.append(command[2])
			failed = Failed()
			failed.stderr = [f"rm: cannot remove '{command[2]}/D/x.txt': Read-only file system"]
			return failed
		return real_run(command, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv.multiCMD, 'run_command', run)
		lines = logged_lines(m)
		assert rv.prune_tree_version(info, r_job.job_name) == (v0.size, v0.inode)
	part_a, part_b = on_each_disk(r_job, staged[0])
	assert reached == [part_a]
	assert lines == [f"Cannot remove {staged[0]}, what is left of {v0.path}, for now: rm: cannot remove '{part_a}/D/x.txt': Read-only file system"]
	assert os.path.isfile(os.path.join(part_a, 'D', 'x.txt')) and not os.path.lexists(part_b)
	assert list(info) == [1, 2] and not os.path.lexists(os.path.join(r_job.job_vault, stale))
	# the pool still shows disk a's part until the next scan (the fake pool's rm carrier takes the place from the pool's view only once no
	# disk holds a part of it), which renames it through the pool to a name used once and removes it on each disk under that name. A rename
	# through a real pool moves the name on each disk holding it; the fake pool's view is a folder of its own, so the stand-in moves disk
	# a's part with it
	assert os.path.isdir(staged[0])
	real_rename = rv.os.rename
	staging = rv.staging_path(r_job.job_vault)
	def through_the_pool(src, dst, *args, **kwargs):
		real_rename(src, dst, *args, **kwargs)
		for part, moved in zip(on_each_disk(r_job, src), on_each_disk(r_job, dst)) if os.path.dirname(src) == staging else ():
			if os.path.lexists(part):
				real_rename(part, moved)
	with monkeypatch.context() as m:
		m.setattr(rv.os, 'rename', through_the_pool)
		rv.get_vault_info(r_job.job_vault)
	assert not os.path.lexists(part_a) and os.listdir(staging) == []


def test_a_pools_list_unreadable_at_the_prunes_removal_is_its_line_and_no_oserror(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: round 0.55.9 before the per-disk removal reads no list for its rm, which goes through the pool: the staged folder goes, and no
	# line comes. Here the list, unreadable from the flush on (the flush's stand-in), is the removal's cause: the prune's line gives it,
	# nothing is removed, and the step fails on the pool's problem at the guard's second look (PoolNotReady), no OSError, with V0's list
	# kept; once the list reads again, the next scan removes the staged folder and keeps the list (Q79 (a), 2026-12-14: on a pool a list
	# whose folder does not show is kept, as a disk out of the pool's list could hide the folder), which the test then removes, a change list (its
	# version's rows) the oracle would call a list with no version folder. FAILS also on ad102d6 at the assertion that V0's list is still
	# there: the scan then removed it
	expected, info, v0, staged = pruned_on_a_fake_pool(r_job, fake_pool, monkeypatch)
	stale = list_of(r_job, 0)
	vault = os.path.realpath(r_job.vault)
	with monkeypatch.context() as m:
		m.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: fake_pool.unreadable(vault) or [])
		lines = logged_lines(m)
		with pytest.raises(rv.PoolNotReady):
			rv.prune_tree_version(info, r_job.job_name)
	cause = OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), os.path.join(vault, rv.MERGERFS_CONTROL_FILE))
	assert lines == [f'Cannot remove {staged[0]}, what is left of {v0.path}, for now: {cause}']
	assert os.path.isdir(staged[0]) and os.path.lexists(os.path.join(r_job.job_vault, stale))
	del fake_pool.unreadable_pools[vault]
	fake_pool.write()
	info = rv.get_vault_info(r_job.job_vault)
	del expected[0]
	assert list(info.vault_info_dict) == [1, 2] and os.listdir(rv.staging_path(r_job.job_vault)) == []
	assert os.path.lexists(os.path.join(r_job.job_vault, stale))
	os.remove(os.path.join(r_job.job_vault, stale))
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_prune_off_a_pool_removes_its_staged_folder_by_one_rm_and_reads_no_mount_table(r_job, root_records, monkeypatch):
	# pin: off a pool the prune's removal is the one rm -rf of the staged path, as on 0.55.8, and it reads no mount table (remove_staged()
	# asked with pooled False: the guard holds no pool)
	expected = three_versions(r_job)
	info = rv.get_vault_info(r_job.job_vault).vault_info_dict
	v0 = info[0]
	guard = rv.PoolGuard([r_job.job_vault])
	with monkeypatch.context() as m:
		m.setattr(rv, 'read_mount_table', lambda *args, **kwargs: pytest.fail('a mount table read off a pool'))
		rms = rm_arguments(m)
		assert rv.prune_tree_version(info, r_job.job_name, guard) == (v0.size, v0.inode)
	assert len(rms) == 1 and len(rms[0]) == 1 and os.path.dirname(rms[0][0]) == rv.staging_path(r_job.job_vault), rms
	assert not os.path.lexists(rms[0][0]) and list(info) == [1, 2]
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_scan_off_a_pool_removes_a_leftover_by_one_rm_and_reads_no_mount_table_for_it(r_job, root_records, monkeypatch):
	# FAILS on 7f0fcca: empty_staging() asks remove_staged() with its default, pooled True, so each leftover it removes off a pool goes through
	# vault_disks(), which reads the mount table (and an unreadable one would keep the leftover with a line). Here the scan passes its guard's
	# answer (pooled False): a leftover of an older release's prune is removed by the one rm of its own name, and remove_staged() never asks
	# vault_disks()
	expected = three_versions(r_job)
	leftover = left_by_an_older_prune(r_job)
	asked = []
	real_vault_disks = rv.vault_disks
	removing = rv.remove_staged.__code__
	def vault_disks(*args, **kwargs):
		if sys._getframe(1).f_code is removing:
			asked.append(args)
		return real_vault_disks(*args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv, 'vault_disks', vault_disks)
		rms = rm_arguments(m)
		lines = logged_lines(m)
		info = rv.get_vault_info(r_job.job_vault)
	assert asked == [] and [paths for paths in rms if any(os.path.dirname(path) == rv.staging_path(r_job.job_vault) for path in paths)] == [[leftover]]
	assert [line for line in lines if rv.STAGING_NAME in line] == []
	del expected[0]
	assert list(info.vault_info_dict) == [1, 2] and os.listdir(rv.staging_path(r_job.job_vault)) == []
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_prune_whose_rename_fails_is_the_oldest_versions_line_and_counts_nothing(r_job, root_records, monkeypatch):
	# pin: the rename of V0's folder into staging failing (EIO): prune_tree_version() logs the one line naming V0 and returns (0, 0), as for a
	# version it could not remove; nothing is changed: the version is still in the dictionary, its folder and its list stay, every version reads
	expected = three_versions(r_job)
	info = rv.get_vault_info(r_job.job_vault).vault_info_dict
	v0, stale = info[0], list_of(r_job, 0)
	real_rename, refused = os.rename, []
	def rename(source, target, *args, **kwargs):
		if os.path.abspath(os.fsdecode(source)) == os.path.abspath(v0.path):
			refused.append(source)
			raise OSError(errno.EIO, 'disk says no')
		return real_rename(source, target, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(os, 'rename', rename)
		lines = logged_lines(m)
		assert rv.prune_tree_version(info, r_job.job_name) == (0, 0)
	assert refused and lines == [f'Cannot remove the oldest version {v0.path}: [Errno {errno.EIO}] disk says no']
	assert list(info) == [0, 1, 2] and os.path.isdir(v0.path) and os.path.lexists(os.path.join(r_job.job_vault, stale))
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_prune_whose_change_list_cannot_be_removed_has_pruned_the_version(r_job, root_records, monkeypatch):
	# pin: past the rename the version is gone whatever else fails (prune_version()): the removal of its change list failing (EIO) is one error
	# line, the version counts as pruned (its bytes and inodes freed, out of the dictionary, its folder and staging empty), and its list stays,
	# which no version folder shows any more, for the next scan
	three_versions(r_job)
	info = rv.get_vault_info(r_job.job_vault).vault_info_dict
	v0, stale = info[0], os.path.join(r_job.job_vault, list_of(r_job, 0))
	real_remove, refused = os.remove, []
	def remove(path, *args, **kwargs):
		if os.path.abspath(os.fsdecode(path)) == stale:
			refused.append(path)
			raise OSError(errno.EIO, 'disk says no')
		return real_remove(path, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(os, 'remove', remove)
		lines = logged_lines(m)
		assert rv.prune_tree_version(info, r_job.job_name) == (v0.size, v0.inode)
	assert refused and lines == [f'Cannot remove the change list of {v0.path}, which is gone: [Errno {errno.EIO}] disk says no']
	assert list(info) == [1, 2] and not os.path.lexists(v0.path) and os.path.lexists(stale)
	assert os.listdir(rv.staging_path(r_job.job_vault)) == []


def test_a_removal_whose_rm_cannot_run_is_the_prunes_line_on_that_disk_and_no_exception(r_job, root_records, fake_pool, monkeypatch):
	# FAILS on 7f0fcca (the stand-in's OSError reaches prune_tree_version()'s own handler: it counts (0, 0), as a failed rename, with the line
	# Cannot remove the oldest version, though V0's folder was renamed into staging already; any other exception fails the attempt): run_command
	# raising (an rm that cannot be started: no file descriptors or memory left) is not caught by remove_staged(), which says it never raises:
	# it leaves through the thread of sync_each_disk(), and prune_version() with it after its rename, so the line naming what is left is never
	# logged. Here disk a's rm raising is that disk's cause, naming what it was to remove, in the prune's one line; disk b's part of the staged
	# folder is removed; the version is still counted removed, its list gone
	_, info, v0, staged = pruned_on_a_fake_pool(r_job, fake_pool, monkeypatch, spread=True)
	stale = list_of(r_job, 0)
	disk_a = rv.read_pool_branches(os.path.realpath(r_job.vault))[0]
	real_run = rv.multiCMD.run_command
	def run(command, *args, **kwargs):
		if list(command[:2]) == ['rm', '-rf'] and command[2].startswith(disk_a + '/'):
			raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
		return real_run(command, *args, **kwargs)
	with monkeypatch.context() as m:
		m.setattr(rv.multiCMD, 'run_command', run)
		lines = logged_lines(m)
		assert rv.prune_tree_version(info, r_job.job_name) == (v0.size, v0.inode)
	part_a, part_b = on_each_disk(r_job, staged[0])
	assert lines == [f'Cannot remove {staged[0]}, what is left of {v0.path}, for now: rm of {part_a} could not run: OSError: [Errno {errno.EMFILE}] {os.strerror(errno.EMFILE)}']
	assert os.path.isfile(os.path.join(part_a, 'D', 'x.txt')) and not os.path.lexists(part_b)
	assert list(info) == [1, 2] and not os.path.lexists(os.path.join(r_job.job_vault, stale))


# ---- round 0.56.2, spec section 4: a prune cut after its rename is finished by the next scan, whatever the limits, or carried to the batches
# where it is put off or the version is the only one kept, never left short

def three_versions_each_rewriting_every_file(job):
	'''
	V0 to V2, committed, with no chown, each batch after V0 rewriting both files (a.txt and D/x.txt), so each older version holds its own
	copies, no link into a newer one (a version removed by hand then leaves no link leading nowhere): {version number: what it must hold}.
	'''
	put_text(job.monitor, 'a.txt', 'a0')
	put_text(job.monitor, 'D/x.txt', 'x0')
	run_backup(job)
	expected = {0: snapshot_tree(job.monitor)}
	for number in (1, 2):
		for rel in ('a.txt', 'D/x.txt'):
			put_text(job.monitor, rel, f'{rel} {number}')
		run_backup(job, OrderedDict([event_entry(job, rel, 'modify') for rel in ('a.txt', 'D/x.txt')]))
		expected[number] = snapshot_tree(job.monitor)
	return expected


def a_prune_cut_after_its_rename(job, fake_pool, monkeypatch):
	'''
	Spec section 4's cut, on the stand-in pool: V0 to V2 backed up (three_versions_each_rewriting_every_file()); the stand-in pool of disks a
	and b at the job's vault, each with the job's folder, and V0's top entries put on the disks too, a.txt on a and D on b
	(tree_on_the_disks(), as a real pool keeps each part on the disk it was made on); then a batch of a changed a.txt under Keep N Versions
	3, whose prune of V0 has its rename into staging split as a rename policy that picks one disk splits it (recording_renames()'s 'one
	disk', for that rename alone, asserted made): a's part moves, b's stays under V0's name, and the prune's look fails the attempt
	(JobFailure) with V0's list kept, V0 reading short, its moved part in staging under one name. The version view ground truth's lines of
	V0 (its a.txt, read as nothing after the batch) are taken out, having been looked at. (the disks' real paths, what each version holds,
	V0's folder name, that name in staging)
	'''
	from tests.test_vault_units import tree_on_the_disks
	expected = three_versions_each_rewriting_every_file(job)
	branches = fake_pool.add(job.vault, ['a', 'b'])
	a, b = (os.path.join(branch, job.job_name) for branch in branches)
	v0 = folder_of(job, 0)
	name = os.path.basename(v0)
	assert sorted(os.listdir(v0)) == ['D', 'a.txt'] and not any(os.path.islink(os.path.join(v0, rel)) for rel in ('a.txt', 'D', 'D/x.txt'))
	tree_on_the_disks(v0, job.vault, {branches[0]: ['a.txt'], branches[1]: ['D']})
	real = os.path.realpath(job.job_vault)
	staging = rv.staging_path(job.job_vault)
	put_text(job.monitor, 'a.txt', 'a.txt cut')
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.vault, branches, through='one disk',
			only=lambda at, to: at == os.path.join(real, name) and os.path.dirname(to) == os.path.join(real, rv.STAGING_NAME))
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]), keep_n_versions=3)
	assert failed.value.reason == f'a disk of the pool left part of {v0} behind when it was renamed into staging; its change list stays, and the next attempt goes on, or names what is next'
	[staged] = os.listdir(staging)
	assert (os.path.join(real, name), os.path.join(real, rv.STAGING_NAME, staged)) in through
	assert os.listdir(v0) == ['D'] and list_of(job, 0) is not None and os.path.isdir(folder_of(job, 2))
	assert os.listdir(os.path.join(a, rv.STAGING_NAME, staged)) == ['a.txt'] and os.listdir(os.path.join(b, name)) == ['D']
	lost = [line for line in view_truth.WRONG if line.startswith(f'{name}:')]
	assert not view_truth.ENABLED or {line.split(': read ', 1)[0] for line in lost} == {f'{name}:{"a.txt"!r}'}, lost
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]
	return branches, expected, name, staged


def left_on_the_disks(job, branches, name):
	'''What each disk's job folder holds of the version folder named name at its top, and what each disk's staging folder holds: paths.'''
	left = []
	for branch in branches:
		folder = os.path.join(branch, job.job_name)
		if os.path.lexists(os.path.join(folder, name)):
			left.append(os.path.join(folder, name))
		staging = os.path.join(folder, rv.STAGING_NAME)
		left += [os.path.join(staging, entry) for entry in (os.listdir(staging) if os.path.isdir(staging) else ())]
	return left


def short_list_line_taken_out(name):
	'''
	The version view ground truth's line of the version folder named name, kept short by a cut prune's put-off finish through a batch that
	committed: its list check (the list's name counts what the version held before the cut), taken out, having been looked at (one line).
	'''
	lost = [line for line in view_truth.WRONG if line.startswith(f'{name}:')]
	assert not view_truth.ENABLED or (len(lost) == 1 and lost[0].startswith(f'{name}: its list should be ')), lost
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]


def held_history_lock(job):
	'''The job's history lock held shared from an open file of its own, as history and a restore hold it while they read: its descriptor, to close.'''
	os.makedirs(rv.state_dir_path(), exist_ok=True)
	fd = os.open(rv.job_lock_path(job.job_name, 'history'), os.O_RDWR | os.O_CREAT, 0o600)
	fcntl.flock(fd, fcntl.LOCK_SH)
	return fd


def next_batch(job, info):
	'''The daemon's next batch after info, a VaultInfo (no scan first): a whole-tree comparison (no entries), Keep N Versions 0 (no limit), which commits. Its VaultInfo.'''
	info, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	return info


def finishing_line(job, name):
	'''
	The line logged before a cut prune's finish of the version folder named name, the scan's and a batch's (from Task 6's leftovers, its
	review's M1: the limits' reasons say why a version goes, and this one goes whatever they now say).
	'''
	return (f'A prune of the oldest version {os.path.join(job.job_vault, name)} was cut after its rename, part of it in {rv.staging_path(job.job_vault)}: '
		'it goes whatever the limits now say')


def test_a_prune_cut_after_its_rename_is_finished_by_the_next_scan_whatever_the_limits(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: 0.56.1 (and bbb48ff, Task 6's parent) removes the staged name at the next scan as any leftover, and V0 stays listed, short (the first
	# failure is the assert on the versions listed, [0, 1, 2]), until a batch's limits call for a prune, which Keep N raised never does. Spec
	# 4 step 2: the cut of a_prune_cut_after_its_rename(); then, the disks' renames carried as a rename that keeps no path makes them
	# (recording_renames()'s 'disks'), the next scan (get_vault_info(), which takes no limits: the prune was decided) finishes the prune: the
	# versions from V1, V0's list gone, staging empty through the pool and on each disk (neither the cut prune's name nor the finish's left),
	# no part of V0 on any disk's place, every version kept reading right. From Task 6's leftovers (its review's M1) the scan says the finish
	# first, once (finishing_line()): on d567ab8 the first failure is the assert on that line's count, 0
	branches, expected, name, staged = a_prune_cut_after_its_rename(r_job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, r_job.vault, branches, through='disks')
	lines = logged_lines(monkeypatch)
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2]
	assert lines.count(finishing_line(r_job, name)) == 1, lines
	assert not any(entry.startswith(name) for entry in os.listdir(r_job.job_vault))
	assert os.listdir(rv.staging_path(r_job.job_vault)) == [] and left_on_the_disks(r_job, branches, name) == []
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_cut_prunes_finish_put_off_by_the_history_lock_is_carried_to_the_batches(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: 0.56.1 (and bbb48ff, Task 6's parent) removes the staged name at the next scan as any leftover, with no line (the first failure is the
	# assert on staging's listing, [] against the staged name), and V0 stays short. Spec 4 step 2: the cut of a_prune_cut_after_its_rename(),
	# the disks' renames then carried (recording_renames()'s 'disks'). The history lock held shared, as a history or restore command holds it
	# (held_history_lock()): the next scan keeps the name in staging and V0 listed, logs the batch's own 'Postponing removal of the oldest
	# version: history or a restore is reading the vault' once, and carries V0's folder name (VaultInfo.cut_prune); the daemon's next batch
	# given that VaultInfo (next_batch(): no scan, Keep N raised past the versions kept, 0, no limit), the lock still held: the line again,
	# V0 still listed, the name kept, V0 carried on; the lock let go, the next batch prunes V0 whatever the limits and carries nothing; the
	# next scan finds nothing more: staging empty through the pool and on each disk, no part of V0 on any disk's place, every version kept
	# reading right. Each batch changes a monitored file, so each commits (a batch with nothing to commit never reaches the retention step).
	# From Task 6's leftovers (its review's M1 and M2): each finish asked for, the scan's and each batch's, is said first, once
	# (finishing_line(), right before the Postponing line where one follows), and the batch that finishes the prune removes the part the cut
	# moved itself, staging then empty through the pool and on each disk, where d567ab8 left the cut prune's name for the next scan. On
	# d567ab8 the first failure is the assert on the finishing line's count after the scan, 0
	branches, expected, name, staged = a_prune_cut_after_its_rename(r_job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, r_job.vault, branches, through='disks')
	staging = rv.staging_path(r_job.job_vault)
	lines = logged_lines(monkeypatch)
	postponing = 'Postponing removal of the oldest version: history or a restore is reading the vault'
	finishing = finishing_line(r_job, name)
	fd = held_history_lock(r_job)
	try:
		info = rv.get_vault_info(r_job.job_vault)
		assert os.listdir(staging) == [staged]
		assert lines.count(postponing) == 1 and list(info.vault_info_dict) == [0, 1, 2] and info.cut_prune == name
		assert lines.count(finishing) == 1, lines
		put_text(r_job.monitor, 'c.txt', 'c3')
		expected[3] = snapshot_tree(r_job.monitor)
		info = next_batch(r_job, info)
		assert lines.count(postponing) == 2 and list(info.vault_info_dict) == [0, 1, 2, 3] and info.cut_prune == name
		assert os.listdir(staging) == [staged] and os.listdir(folder_of(r_job, 0)) == ['D']
		assert lines.count(finishing) == 2
		short_list_line_taken_out(name)
	finally:
		os.close(fd)
	put_text(r_job.monitor, 'c.txt', 'c4')
	expected[4] = snapshot_tree(r_job.monitor)
	info = next_batch(r_job, info)
	assert lines.count(postponing) == 2 and list(info.vault_info_dict) == [1, 2, 3, 4] and info.cut_prune is None
	assert [line for line in lines if line in (finishing, postponing)] == [finishing, postponing, finishing, postponing, finishing]
	assert os.listdir(staging) == [] and left_on_the_disks(r_job, branches, name) == []
	assert not any(entry.startswith(name) for entry in os.listdir(r_job.job_vault))
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2, 3, 4] and info.cut_prune is None
	assert os.listdir(staging) == [] and left_on_the_disks(r_job, branches, name) == []
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_cut_prune_of_the_only_version_kept_is_finished_by_the_batch_after_the_one_that_makes_a_newer(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: 0.56.1 (and bbb48ff, Task 6's parent) removes the staged name at the next scan as any leftover (the first failure is the assert on
	# staging's listing, [] against the staged name), and V0 stays short. Spec 4 step 2, the only version: the cut of
	# a_prune_cut_after_its_rename(), the disks' renames then carried (recording_renames()'s 'disks'); V1 and V2 removed by hand, folders and
	# lists (a person's act; V0 holds its own copies, no link into them), and the vault database's record of V2 forgotten
	# (VaultManifest.forget_version() between begin() and commit(), as the scan forgets a version off a pool: with V2 named, the scan refuses
	# with T-B before the finish, named_folder_not_shown()). The history lock held at the next scan: no 'Postponing' line (prune_tree_version()
	# never prunes the only version, so the prune is not asked for), V0 the only version listed, the name kept, V0's folder name carried
	# (VaultInfo.cut_prune); the lock let go, the batch that makes a newer version (V1 again, next_batch()) keeps V0 and carries it on; the
	# batch after it (V2) prunes V0 and carries nothing; the next scan finds nothing more: staging empty through the pool and on each disk, no
	# part of V0 on any disk's place, the versions made since reading right. From Task 6's leftovers (its review's M1 and M2): no finishing
	# line where no finish is asked for (the scan, the batch that makes V1), one at the batch after it (finishing_line()), and that batch
	# removes the part the cut moved itself, staging then empty through the pool and on each disk, where d567ab8 left the cut prune's name for
	# the next scan. On d567ab8 the first failure is the assert on staging's listing after that batch, the staged name against []
	branches, expected, name, staged = a_prune_cut_after_its_rename(r_job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, r_job.vault, branches, through='disks')
	vault = r_job.job_vault
	staging = rv.staging_path(vault)
	for number in (1, 2):
		os.remove(os.path.join(vault, list_of(r_job, number)))
		shutil.rmtree(folder_of(r_job, number))
	manifest = opened_manifest(r_job)
	try:
		manifest.begin()
		manifest.forget_version()
		manifest.commit()
	finally:
		manifest.close()
	lines = logged_lines(monkeypatch)
	fd = held_history_lock(r_job)
	try:
		info = rv.get_vault_info(vault)
		assert os.listdir(staging) == [staged]
		assert [line for line in lines if line.startswith('Postponing')] == [] and list(info.vault_info_dict) == [0] and info.cut_prune == name
	finally:
		os.close(fd)
	expected = {}
	finishing = finishing_line(r_job, name)
	put_text(r_job.monitor, 'c.txt', 'c1')
	expected[1] = snapshot_tree(r_job.monitor)
	info = next_batch(r_job, info)
	assert list(info.vault_info_dict) == [0, 1] and info.cut_prune == name and os.listdir(staging) == [staged]
	assert finishing not in lines
	put_text(r_job.monitor, 'c.txt', 'c2')
	expected[2] = snapshot_tree(r_job.monitor)
	info = next_batch(r_job, info)
	assert list(info.vault_info_dict) == [1, 2] and info.cut_prune is None
	assert os.listdir(staging) == [] and left_on_the_disks(r_job, branches, name) == []
	assert lines.count(finishing) == 1, lines
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [1, 2] and os.listdir(staging) == [] and left_on_the_disks(r_job, branches, name) == []
	assert check_vault(vault, expected, set()) == []


def test_a_carried_prune_a_limits_loop_finishes_removes_the_part_the_cut_moved(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: e09f4d0 (Task 7's last commit, 608c052's code) removes the part the cut moved only where the carried step's own prune removed the
	# version: a limits loop of the same batch that removes it leaves the part in staging until the next scan, its space counted freed (the
	# first failure is the assert on staging's listing after the batch, the staged name against []). Task 7's leftovers, V1 (ruling R-T7-1):
	# the cut of a_prune_cut_after_its_rename(), the disks' renames then carried (recording_renames()'s 'disks'); the history lock held at the
	# next scan (held_history_lock()), which puts the finish off and carries V0's folder name (VaultInfo.cut_prune); the lock let go, the
	# daemon's next batch given that VaultInfo under Keep N Versions 3 (a new monitored file, so it commits), whose first prune, the
	# carried step's, is made with the history lock held again (a stand-in of rv.prune_oldest, wrapping the function current here, holds it
	# around its first call alone: asserted reached twice, the batch's own Postponing line once), so the finish is put off again, and the Keep
	# N loop's prune removes V0: the batch removes the part the cut moved, staging then empty through the pool and on each disk, nothing
	# carried, the next scan finding nothing more, every version kept reading right
	branches, expected, name, staged = a_prune_cut_after_its_rename(r_job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, r_job.vault, branches, through='disks')
	staging = rv.staging_path(r_job.job_vault)
	lines = logged_lines(monkeypatch)
	postponing = 'Postponing removal of the oldest version: history or a restore is reading the vault'
	finishing = finishing_line(r_job, name)
	fd = held_history_lock(r_job)
	try:
		info = rv.get_vault_info(r_job.job_vault)
	finally:
		os.close(fd)
	assert list(info.vault_info_dict) == [0, 1, 2] and info.cut_prune == name and os.listdir(staging) == [staged]
	assert lines.count(finishing) == 1 and lines.count(postponing) == 1, lines
	calls, real = [], rv.prune_oldest
	def prune_oldest(vault_info_dict, *args, **kwargs):
		calls.append(list(vault_info_dict))
		if len(calls) > 1:
			return real(vault_info_dict, *args, **kwargs)
		held = held_history_lock(r_job)
		try:
			return real(vault_info_dict, *args, **kwargs)
		finally:
			os.close(held)
	monkeypatch.setattr(rv, 'prune_oldest', prune_oldest)
	put_text(r_job.monitor, 'c.txt', 'c3')
	expected[3] = snapshot_tree(r_job.monitor)
	info, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, 'keep_n_versions': 3})
	manifest.close()
	assert committed is True and list(info.vault_info_dict) == [1, 2, 3] and info.cut_prune is None
	assert calls == [[0, 1, 2], [0, 1, 2]] and lines.count(postponing) == 2 and lines.count(finishing) == 2
	assert os.listdir(staging) == [] and left_on_the_disks(r_job, branches, name) == []
	assert not any(entry.startswith(name) for entry in os.listdir(r_job.job_vault))
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2, 3] and info.cut_prune is None
	assert os.listdir(staging) == [] and left_on_the_disks(r_job, branches, name) == []
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_batch_that_carries_no_cut_prune_looks_at_no_staging_when_it_prunes(r_job, root_records, monkeypatch):
	# pin: ruling R-T7-1's "still no look on a batch that carries nothing" (Task 8's leftovers, W7), as on 92b71b7. V0 to V2 (three_versions()),
	# no prune cut, so the scan carries nothing (VaultInfo.cut_prune None); the daemon's next batch given that VaultInfo under Keep N Versions 3
	# (a new monitored file, so it commits) prunes V0 in its limits loop (a stand-in of rv.prune_oldest, wrapping the function current here,
	# asserted reached), with no call of remove_cut_prunes_part() (a stand-in recording each) and no listing of staging (an os.listdir
	# stand-in, wrapping the function current here, recording each path) from the batch's start to its return; V0 gone, nothing carried,
	# every version kept reading right. The os.listdir stand-in is shown live by a listing the test makes through it before the batch
	# (Task 9's leftovers, X1): the batch on this path makes no os.listdir of its own, and the version view ground truth's listings, which
	# REVERB_VIEW_GROUND_TRUTH=0 turns off, are no proof of it
	expected = three_versions(r_job)
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [0, 1, 2] and info.cut_prune is None
	staging = rv.staging_path(r_job.job_vault)
	pruned, parts, listed = [], [], []
	real_prune, real_listdir = rv.prune_oldest, os.listdir
	def prune_oldest(vault_info_dict, *args, **kwargs):
		pruned.append(list(vault_info_dict))
		return real_prune(vault_info_dict, *args, **kwargs)
	def listdir(path='.'):
		listed.append(path)
		return real_listdir(path)
	put_text(r_job.monitor, 'c.txt', 'c3')
	expected[3] = snapshot_tree(r_job.monitor)
	with monkeypatch.context() as stand_in:
		stand_in.setattr(rv, 'prune_oldest', prune_oldest)
		stand_in.setattr(rv, 'remove_cut_prunes_part', lambda *args, **kwargs: parts.append(args))
		stand_in.setattr(os, 'listdir', listdir)
		os.listdir(r_job.monitor)
		assert listed == [r_job.monitor]
		info, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault,
			vaultInfo=info, matched_since=time.time_ns(), **{**OPTIONS, 'keep_n_versions': 3})
	manifest.close()
	assert committed is True and list(info.vault_info_dict) == [1, 2, 3] and info.cut_prune is None
	assert pruned == [[0, 1, 2]] and parts == []
	at_staging = [path for path in listed if isinstance(path, (str, os.PathLike)) and os.path.realpath(path) == os.path.realpath(staging)]
	assert at_staging == [], listed
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


CUT_V0 = 'V0--2021-01-01_00-00-00_-0800'


def staged_vault(tmp_path, *names):
	'''A job vault under tmp_path whose staging folder holds each of names, a folder holding a file: (the job vault, its staging folder).'''
	job_vault = tmp_path / 'vault' / 'job'
	staging = job_vault / rv.STAGING_NAME
	staging.mkdir(parents=True)
	for name in names:
		(staging / name).mkdir()
		(staging / name / 'x').write_text('x')
	return str(job_vault), str(staging)


def test_the_batchs_removal_of_a_cut_prunes_part_takes_only_its_versions_names(tmp_path, monkeypatch):
	# pin: Task 7's leftovers, V4 (its review's probe of the builder's calls 2 and 3), as on 608c052. remove_cut_prunes_part() of V0's folder:
	# at staging's top, the name a prune of V0 staged goes; one of another version and a bare uuid stay; nothing is logged
	ours, other, bare = '0' * 32 + '-' + CUT_V0, '1' * 32 + '-V1--2021-01-01_00-00-00_-0800', '2' * 32
	job_vault, staging = staged_vault(tmp_path, ours, other, bare)
	lines = logged_lines(monkeypatch)
	rv.remove_cut_prunes_part(os.path.join(job_vault, CUT_V0), False)
	assert sorted(os.listdir(staging)) == sorted([other, bare]) and lines == []


def test_the_batchs_removal_of_a_cut_prunes_part_that_fails_is_logged_and_left(tmp_path, monkeypatch):
	# pin: Task 7's leftovers, V4, as on 608c052. remove_staged() stood in to fail ('rm: boom', with the pool's flag as given): one line in
	# the prune's own form (Cannot remove <staged>, what is left of <V0's folder>, for now: <cause>), the name kept for the next scan, no raise
	ours = '0' * 32 + '-' + CUT_V0
	job_vault, staging = staged_vault(tmp_path, ours)
	lines = logged_lines(monkeypatch)
	flags = []
	monkeypatch.setattr(rv, 'remove_staged', lambda path, pooled: flags.append(pooled) or 'rm: boom')
	rv.remove_cut_prunes_part(os.path.join(job_vault, CUT_V0), True)
	assert flags == [True]
	assert lines == [f'Cannot remove {os.path.join(staging, ours)}, what is left of {os.path.join(job_vault, CUT_V0)}, for now: rm: boom']
	assert os.listdir(staging) == [ours]


def test_the_batchs_listing_of_staging_that_fails_is_logged(tmp_path, monkeypatch):
	# pin: Task 7's leftovers, V4, as on 608c052. An os.listdir stand-in (wrapping the function current here) answering EIO for staging alone
	# (asserted reached): one line, Cannot remove what is left of <V0's folder> in <staging> for now: <error>, the name kept, no raise
	ours = '0' * 32 + '-' + CUT_V0
	job_vault, staging = staged_vault(tmp_path, ours)
	lines = logged_lines(monkeypatch)
	reached, real = [], os.listdir
	def listdir(path='.'):
		if os.fspath(path) == staging:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(os, 'listdir', listdir)
	rv.remove_cut_prunes_part(os.path.join(job_vault, CUT_V0), False)
	monkeypatch.setattr(os, 'listdir', real)
	assert reached and len(lines) == 1 and lines[0].startswith(f'Cannot remove what is left of {os.path.join(job_vault, CUT_V0)} in {staging} for now: ')
	assert os.listdir(staging) == [ours]


def test_the_batchs_removal_of_a_cut_prunes_part_with_no_staging_says_nothing(tmp_path, monkeypatch):
	# pin: Task 7's leftovers, V4, as on 608c052. No staging folder holds nothing: no line, no raise
	job_vault = tmp_path / 'vault' / 'job'
	job_vault.mkdir(parents=True)
	lines = logged_lines(monkeypatch)
	rv.remove_cut_prunes_part(os.path.join(str(job_vault), CUT_V0), False)
	assert lines == []


def counted_prunes(monkeypatch):
	'''Each call of rv.prune_oldest, wrapping the function current here, appended to a list (its first argument's keys), which is returned.'''
	calls = []
	real = rv.prune_oldest
	def prune_oldest(vault_info_dict, *args, **kwargs):
		calls.append(list(vault_info_dict))
		return real(vault_info_dict, *args, **kwargs)
	monkeypatch.setattr(rv, 'prune_oldest', prune_oldest)
	return calls


def test_a_started_over_vaults_new_version_beside_an_old_staged_prune_name_is_kept(r_job, root_records, monkeypatch):
	# pin: 0.56.1 (and bbb48ff, Task 6's parent) removes the name too, as any leftover. Spec 4 step 1: the staged name is keyed by the version
	# folder's whole name, so a vault started over by hand, whose numbers begin again, never has its new V<k> taken for the cut one. V0 to V2
	# backed up (three_versions()), then a batch under Keep N Versions 3 prunes V0 and makes V3, so V1 is the oldest (a counter of
	# rv.prune_oldest, counted_prunes(), reached there once); a staged prune's name of an older vault's V1, '<32 hex>-V1--<another
	# timestamp>' (a folder holding a file), planted in staging, as a prune cut in the vault before it was started over leaves it: the next
	# scan keeps V1 and calls no prune (the counter still at the batch's one), removes the name, staging empty, every version kept reading right
	expected = three_versions(r_job)
	prunes = counted_prunes(monkeypatch)
	put_text(r_job.monitor, 'c.txt', 'c3')
	expected[3] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'create')]), keep_n_versions=3)
	assert len(prunes) == 1 and not [entry for entry in os.listdir(r_job.job_vault) if entry.startswith('V0--')]
	del expected[0]
	staging = rv.staging_path(r_job.job_vault)
	planted = os.path.join(staging, f'{"0123456789abcdef" * 2}-V1--{STAMP}')
	assert os.path.basename(folder_of(r_job, 1)) != f'V1--{STAMP}' and os.listdir(staging) == []
	os.makedirs(planted)
	put_text(planted, 'x.txt', 'an older V1')
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2, 3] and len(prunes) == 1
	assert os.listdir(staging) == []
	assert check_vault(r_job.job_vault, expected, set()) == []


@pytest.mark.parametrize('where', ['off_a_pool', 'pool'])
def test_a_staged_prune_name_whose_version_is_gone_is_a_leftover(r_job, root_records, fake_pool, monkeypatch, where):  # Review Focus 5
	# pin: 0.56.1 (and bbb48ff, Task 6's parent) leaves its bare name and removes it alike. The plan's Review Focus 5: a prune whose removal of the
	# staged folder fails part way (rm's EACCES or EIO on a folder below) leaves the staged name while the version is gone, which is no cut
	# prune: no finish is tried, and the next scan removes the name as a leftover. V0 to V2 backed up (three_versions()); [pool] then the
	# stand-in pool of disks a and b at the job's vault ([off_a_pool]: none, asserted); a batch of a changed b.txt under Keep N Versions 3
	# prunes V0 with a stand-in for rv.remove_staged, wrapping the function current at its setup, answering a cause once, at that prune
	# (asserted reached, with a path in staging): the prune's line names that path, which stays, V0 gone, V3 made; the stand-in undone before
	# the next scan (else its empty_staging() would pass the call through and remove the name itself). That scan calls no prune (a counter of
	# rv.prune_oldest, counted_prunes(), from before the batch: the batch's one, and no more) and removes the name: staging empty, the
	# versions from V1, every version kept reading right
	expected = three_versions(r_job)
	if where == 'pool':
		for branch in fake_pool.add(r_job.vault, ['a', 'b']):
			os.makedirs(os.path.join(branch, r_job.job_name), exist_ok=True)
	assert rv.PoolGuard([r_job.job_vault]).covers(r_job.job_vault) == (where == 'pool')
	v0 = folder_of(r_job, 0)
	staging = rv.staging_path(r_job.job_vault)
	prunes = counted_prunes(monkeypatch)
	put_text(r_job.monitor, 'b.txt', 'b changed')
	expected[3] = snapshot_tree(r_job.monitor)
	cause = f'rm: cannot remove: {os.strerror(errno.EIO)}'
	reached = []
	real = rv.remove_staged
	def remove_staged(path, *args, **kwargs):
		if not reached:
			reached.append(path)
			return cause
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'remove_staged', remove_staged)
		lines = logged_lines(patched)
		run_backup(r_job, OrderedDict([event_entry(r_job, 'b.txt', 'modify')]), keep_n_versions=3)
	assert len(reached) == 1 and os.path.dirname(reached[0]) == staging and len(prunes) == 1
	assert f'Cannot remove {reached[0]}, what is left of {v0}, for now: {cause}' in lines
	assert os.listdir(staging) == [os.path.basename(reached[0])] and not os.path.lexists(v0)
	info = rv.get_vault_info(r_job.job_vault)
	assert list(info.vault_info_dict) == [1, 2, 3] and len(prunes) == 1
	assert os.listdir(staging) == []
	del expected[0]
	assert check_vault(r_job.job_vault, expected, set()) == []


# ---- what leaves staging on a pool leaves through the pool (the pool cut gate's regression, round 0.55.9's last pass)

# a leftover of each kind a scan finds in staging: 0.55.9's conversion's three trees (its names, old, m and n, which an older release
# left and round 0.56 no longer makes), a skeleton, an older release's prune, a writer's staged name; each a folder holding a file
LEFTOVERS = ['old', 'm', 'n', rv.SKELETON_PREFIX + 'V3--2021-01-01_00-00-00_-0800', 'V0--2021-01-01_00-00-00_-0800', 'a1b2c3']


def staging_on_a_fake_pool(job, fake_pool, names, loose=()):
	'''The job vault's staging, on a fake pool of disks a and b at the job's vault, holding each of names as a folder with a file x in it, and each of loose as a file: its path.'''
	fake_pool.add(job.vault, ['a', 'b'])
	staging = rv.staging_path(job.job_vault)
	for name in names:
		os.makedirs(os.path.join(staging, name))
		with open(os.path.join(staging, name, 'x'), 'w') as f:
			f.write('x')
	os.makedirs(staging, exist_ok=True)
	for name in loose:
		with open(os.path.join(staging, name), 'w') as f:
			f.write('x')
	return staging


def renames_and_rms(monkeypatch, failing=()):
	'''Each rename and each rm -rf the daemon makes, in order, in one list: ('rename', source, target), ('rm', [paths]); each goes through, but a rename of a name in failing, which raises EIO.'''
	events = []
	real_rename = rv.os.rename
	def rename(src, dst, *args, **kwargs):
		events.append(('rename', os.fsdecode(src), os.fsdecode(dst)))
		if os.path.basename(os.fsdecode(src)) in failing:
			raise OSError(errno.EIO, os.strerror(errno.EIO), src, None, dst)
		return real_rename(src, dst, *args, **kwargs)
	real_run = rv.multiCMD.run_command
	def run(command, *args, **kwargs):
		if list(command[:2]) == ['rm', '-rf']:
			events.append(('rm', list(command[2:])))
		return real_run(command, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', rename)
	monkeypatch.setattr(rv.multiCMD, 'run_command', run)
	return events


def test_each_leftover_on_a_pool_leaves_through_the_pool_under_a_name_used_once_before_its_rm_on_each_disk(r_job, fake_pool, monkeypatch):
	# FAILS on 886f027: each leftover's rm runs on each disk under its own name, with no rename, so mergerfs keeps a node for a folder the
	# kernel looked into under a name the daemon names again at once (the conversion's old, m and n), and a rename through the pool onto it
	# can abort mergerfs (2.42.0: the pool cut gate's conversion shapes, run 3 of the release gate). Here each leftover of each kind, and a
	# file, is renamed through the pool to its own name used once in staging (32 hex), and only then removed, one rm per disk on that name
	# alone (remove_staged()), none through the pool and none naming a leftover's own name; a link into a folder numbered above the newest version is neither
	# renamed nor removed; staging ends holding it alone, with no line
	staging = staging_on_a_fake_pool(r_job, fake_pool, LEFTOVERS, loose=['loose'])
	tree_name = 'V3--2021-01-01_00-00-00_-0800'
	os.symlink(rv.forward_text('d', tree_name), os.path.join(staging, 'kept'))
	with monkeypatch.context() as m:
		events = renames_and_rms(m)
		lines = logged_lines(m)
		rv.empty_staging(r_job.job_vault, 2, True)
	renames = [event for event in events if event[0] == 'rename']
	assert sorted(os.path.basename(src) for _, src, _ in renames) == sorted(LEFTOVERS + ['loose']), renames
	assert all(os.path.dirname(src) == staging and is_once_only_name(dst, staging) for _, src, dst in renames), renames
	assert len({dst for _, _, dst in renames}) == len(renames)
	rms = [(number, paths) for number, (kind, *rest) in enumerate(events) if kind == 'rm' for paths in rest]
	assert sorted(paths for _, paths in rms) == sorted([path] for _, _, dst in renames for path in on_each_disk(r_job, dst)), rms
	# each rm after the rename of the name it removes
	for number, paths in rms:
		renamed = [os.path.basename(dst) for kind, *rest in events[:number] if kind == 'rename' for dst in rest[1:]]
		assert os.path.basename(paths[0]) in renamed, (paths, events)
	assert lines == [] and os.listdir(staging) == ['kept'], (lines, os.listdir(staging))


def test_a_leftover_whose_rename_through_the_pool_fails_is_its_line_and_no_rm(r_job, fake_pool, monkeypatch):
	# FAILS on 886f027: the rename's stand-in is never reached (each leftover goes by its own name, with no rename). A rename through the pool
	# that fails (EIO here) gives the existing line, Cannot remove <path> for now: <error>, and no rm of that leftover, on any disk or under
	# any name: an rm on the disks under a name the pool may still show is the state the rename is for. The others go as ever
	staging = staging_on_a_fake_pool(r_job, fake_pool, [LEFTOVERS[0], 'a1b2c3'])
	old = os.path.join(staging, LEFTOVERS[0])
	with monkeypatch.context() as m:
		events = renames_and_rms(m, failing=[LEFTOVERS[0]])
		lines = logged_lines(m)
		rv.empty_staging(r_job.job_vault, None, True)
	tried = [event for event in events if event[0] == 'rename' and event[1] == old]
	assert len(tried) == 1, events
	error = OSError(errno.EIO, os.strerror(errno.EIO), old, None, tried[0][2])
	assert lines == [f'Cannot remove {old} for now: {error}']
	rms = [paths for kind, *rest in events if kind == 'rm' for paths in rest]
	assert len(rms) == 2 and all(os.path.basename(paths[0]) not in (LEFTOVERS[0], os.path.basename(tried[0][2])) for paths in rms), rms
	assert os.listdir(staging) == [LEFTOVERS[0]] and os.path.isfile(os.path.join(old, 'x'))


def test_current_version_moves_forward(r_job):
	build_base(r_job, **KEPT)
	rv.swap_current_version(r_job.job_vault, os.path.basename(folder_of(r_job, 1)))
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(r_job.job_vault, 'current_version')) == os.path.basename(folder_of(r_job, 2))


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_current_version_that_is_no_link_fails_the_scan_and_is_left_as_it_is(r_job, kind):
	# something there that is no link, which the move forward would replace (a file) or fail on (a folder)
	build_base(r_job, **KEPT)
	link = os.path.join(r_job.job_vault, 'current_version')
	os.remove(link)
	if kind == 'file':
		with open(link, 'w') as f:
			f.write('mine')
	else:
		os.mkdir(link)
		open(os.path.join(link, 'inside'), 'w').close()
	# a skeleton the scan would remove, and a stale list: nothing is touched before the refusal
	os.mkdir(new_folder(r_job))
	before = sorted(os.listdir(r_job.job_vault))
	with pytest.raises(rv.VaultScanError, match='current_version is no link'):
		rv.get_vault_info(r_job.job_vault)
	assert sorted(os.listdir(r_job.job_vault)) == before
	if kind == 'file':
		assert open(link).read() == 'mine'
	else:
		assert os.listdir(link) == ['inside']


def test_the_private_list_of_an_uncommitted_attempt_goes(r_job):
	# round 0.56.2 changed this test's state (Q113 (a): a whole list is always placed, whatever the database names): a list at its name in a
	# marked private folder beside a tree cut in the middle of its batch is no uncommitted attempt's state (the daemon writes the list once the
	# tree is complete, and the scan now places it); what an uncommitted attempt leaves is its list at the temporary name, which the scan
	# removes with its private folder. Root-only (build_base() chowns): the test VM runs it
	build_base(r_job, **KEPT)
	tree = cut_batch(r_job)
	private = os.path.join(tempfile.mkdtemp(prefix=rv.WHOLE_LIST_FOLDER_PREFIX, dir=r_job.job_vault), rv.CHANGE_LIST_TEMP_NAME)
	with open(private, 'w') as f:
		f.write('\0'.join(['path'] + rv.BACKUP_ENTRY_VALUES_HEADER) + '\n')
	assert rv.get_vault_info(r_job.job_vault).tree == tree
	assert not os.path.lexists(os.path.dirname(private))


def test_the_sizes_are_the_lists(r_job):
	build_base(r_job, **KEPT)
	info = rv.get_vault_info(r_job.job_vault)
	assert info.vault_size == sum(entry.size for entry in info.vault_info_dict.values())
	assert info.vault_inodes == sum(entry.inode for entry in info.vault_info_dict.values())


# ---- S1: which rules a vault gets

@pytest.mark.parametrize('how', ['removed', 'unreadable'])
def test_an_r_vault_with_a_lost_manifest_keeps_its_tree(r_job, how):
	expected = build_base(r_job, **KEPT)
	tree = cut_batch(r_job)
	# what a cut inside the list's write leaves in its private folder: the temporary name alone (a whole list at its name beside a tree cut
	# in the middle of its batch is a state the daemon cannot make, as it writes the list once the tree is complete, and the scan would place it)
	private = os.path.join(tempfile.mkdtemp(prefix=rv.WHOLE_LIST_FOLDER_PREFIX, dir=r_job.job_vault), rv.CHANGE_LIST_TEMP_NAME)
	with open(private, 'w') as f:
		f.write('\0'.join(['path'] + rv.BACKUP_ENTRY_VALUES_HEADER) + '\n')
	lose_manifest(r_job, how)
	info = rv.get_vault_info(r_job.job_vault)
	assert info.tree == tree
	assert os.path.isdir(os.path.join(tree, 'a'))
	assert not os.path.lexists(os.path.dirname(private))
	assert kept_versions_wrong(r_job, expected) == []


def test_a_lost_manifest_with_a_skeleton_removes_it(r_job):
	expected = build_base(r_job, **KEPT)
	os.mkdir(new_folder(r_job))
	lose_manifest(r_job)
	assert rv.get_vault_info(r_job.job_vault).tree is None
	assert not os.path.lexists(new_folder(r_job))
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_recorded_layout_with_staging_gone_keeps_its_tree(r_job):
	# the manifest alone says it: the 0.54 rules must not see this tree
	build_base(r_job, **KEPT)
	tree = cut_batch(r_job)
	os.rmdir(os.path.join(r_job.job_vault, rv.STAGING_NAME))
	assert rv.get_vault_info(r_job.job_vault).tree == tree


@pytest.mark.parametrize('database', ['none', 'unreadable'])
def test_a_vault_with_no_staging_and_no_layout_is_read_as_r_by_its_links(job, capsys, database):
	# round 0.56 (spec 1.1), from 0.55.9's two tests that gave such a vault the 0.54 rules, which removed the orphan: with no database, or one
	# that is no database, and no staging, a vault whose versions hold no link reads alike on both designs, so as R: staging made again with
	# its WARNING and the R scan, which keeps the orphan after the newest version, holding a real entry, as a cut batch's tree
	write_committed_version(job, 0, {'f': 'x'})
	orphan = write_incomplete_version(job, 1, {'f': 'y'})
	if database == 'unreadable':
		with open(os.path.join(job.job_vault, MANIFEST), 'wb') as f:
			f.write(b'this is no database' * 200)
	capsys.readouterr()
	info = rv.get_vault_info(job.job_vault)
	assert list(info.vault_info_dict) == [0] and info.tree == orphan
	assert os.path.isdir(orphan)
	assert os.path.isdir(os.path.join(job.job_vault, rv.STAGING_NAME))
	out = capsys.readouterr()
	assert (out.out + out.err).count(read_by_links(job.job_vault, database == 'unreadable')) == 1


def test_a_manifest_that_cannot_be_asked_removes_nothing(job):
	# no answer is not "no layout"
	write_committed_version(job, 0, {'f': 'x'})
	orphan = write_incomplete_version(job, 1, {'f': 'y'})
	conn = sqlite3.connect(os.path.join(job.job_vault, MANIFEST), isolation_level=None)
	try:
		conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)')
		conn.execute('BEGIN EXCLUSIVE')
		with pytest.raises(rv.VaultScanError):
			rv.get_vault_info(job.job_vault)
	finally:
		conn.close()
	assert os.path.isdir(orphan)


def test_a_look_at_staging_that_fails_removes_nothing(job, monkeypatch):
	write_committed_version(job, 0, {'f': 'x'})
	orphan = write_incomplete_version(job, 1, {'f': 'y'})
	real_lstat = os.lstat
	def failing(path, *args, **kwargs):
		if os.fspath(path).endswith(rv.STAGING_NAME):
			raise PermissionError(13, 'no', path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', failing)
	with pytest.raises(rv.VaultScanError):
		rv.get_vault_info(job.job_vault)
	monkeypatch.undo()
	assert os.path.isdir(orphan)


def test_a_job_vault_that_is_not_there_is_an_empty_one(r_job):
	info = rv.get_vault_info(r_job.job_vault)
	assert info.vault_info_dict == {} and info.tree is None
	assert not os.path.lexists(r_job.job_vault)


def test_a_new_vault_scan_on_r_finds_nothing(r_job):
	os.makedirs(r_job.job_vault)
	info = rv.get_vault_info(r_job.job_vault)
	assert info.vault_info_dict == {}


def test_a_shown_empty_r_vault_is_no_new_vault(r_job):
	build_base(r_job, **KEPT)
	rv.get_vault_info(r_job.job_vault)
	for number in (0, 1, 2):
		name = list_of(r_job, number)
		folder = folder_of(r_job, number)
		os.remove(os.path.join(r_job.job_vault, name))
		shutil.rmtree(folder)
	with pytest.raises(rv.VaultScanError):
		rv.get_vault_info(r_job.job_vault)


def start_over(job, link=False):
	"""
	Every version and list removed by hand, and the current_version link with them unless link (True keeps it, as a person who removes the
	versions alone leaves it), the hidden files kept, the daemon stopped and started again.
	"""
	for name in os.listdir(job.job_vault):
		path = os.path.join(job.job_vault, name)
		if name.startswith('V') or (name == 'current_version' and not link):
			shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)
	rv.VAULTS_WITH_VERSIONS.clear()


def recorded_version_of(job):
	manifest = opened_manifest(job)
	try:
		return manifest.recorded_version()
	finally:
		manifest.close()


def test_a_vault_started_over_by_hand_goes_on_as_new(r_job):
	# the manifest names a version no folder has: with nothing in the vault, it is a vault started over, not one with a lost list
	build_base(r_job, **KEPT)
	assert recorded_version_of(r_job) is not None
	start_over(r_job)
	assert dict(rv.get_vault_info(r_job.job_vault).vault_info_dict) == {}
	assert recorded_version_of(r_job) is None
	run_backup(r_job)
	assert os.path.isdir(folder_of(r_job, 0)) and recorded_version_of(r_job) == os.path.basename(folder_of(r_job, 0))


def test_a_vault_shown_empty_by_a_missing_disk_is_still_refused(r_job, fake_pool, monkeypatch):
	build_base(r_job, **KEPT)
	start_over(r_job)
	disk, _ = fake_pool.add(r_job.vault, ['a', 'b'])
	real = rv.read_job_vault
	def reading(*args, **kwargs):
		listing = real(*args, **kwargs)
		fake_pool.drop(disk)
		return listing
	monkeypatch.setattr(rv, 'read_job_vault', reading)
	with pytest.raises(rv.PoolNotReady):
		rv.get_vault_info(r_job.job_vault)
	# the manifest's open flushes the job vault's folder through the pool's own check, which a disk still out fails: it is back
	fake_pool.mount(disk)
	assert recorded_version_of(r_job) is not None


# ---- round 0.56 (spec section 1.1): a vault 0.55.9 would convert is refused before any write, and a vault that lost its database
# and its staging folder is read as design R by its links when a change list shows and it is off a pool (the daemon refuses a vault of
# version folders with no list showing whose database or staging folder is not there, and one on a pool with no database: the fourth
# and fifth texts, below)

# the way out the first and third refusals end with, verbatim from the spec's texts (the second text has its own below, and the fourth and
# fifth theirs, no run of 0.55.9: they say what the vault's own records leave untold, which a 0.54 vault whose lists are hidden can meet too)
WAY_OUT = ('Nothing in the vault is changed. Run reverberator 0.55.9 (with every disk of the pool listed, on a mergerfs pool) until the job '
	'backs up, then this release')
# the second text's own: with no database, 0.55.9 cannot finish the conversion, so the database comes first
WAY_OUT_DATABASE = ('Nothing in the vault is changed. Put the vault database back, so that it records the conversion (with every disk of the '
	'pool listed, on a mergerfs pool), then run reverberator 0.55.9 until the job backs up, then this release')
OLDER, NEWER, NEWEST = '2021-01-01_00-00-00_-0800', '2021-01-02_00-00-00_-0800', '2021-01-03_00-00-00_-0800'


def not_ended(job_vault):
	'''The refusal of a vault whose database records a conversion from 0.54 begun and not ended (the spec's first text).'''
	return (f'conversion from 0.54 not ended: the vault database of {job_vault} records a conversion from 0.54 begun and not ended, which '
		f'this release no longer does. {WAY_OUT}')


def leftover_in_staging(job_vault, name):
	'''The refusal of a vault whose staging holds name, which a cut conversion leaves, and whose database gives no layout (the second text).'''
	return (f'conversion from 0.54 not ended: the staging folder of {job_vault} holds {name}, which a conversion from 0.54 leaves, and the '
		f'vault database gives no layout; this release no longer finishes a conversion. {WAY_OUT_DATABASE}')


def not_on_r(job_vault, rel, version):
	'''The refusal of a vault whose versions link as 0.54 links them, rel in version leading to the version before (the third text).'''
	return (f'not on design R: {job_vault} holds versions linked as 0.54 links them ({rel} in {version} leads to the version before), its '
		f'vault database gives no layout and it has no .reverberator_staging folder: this release does not read or convert 0.54 vaults. {WAY_OUT}')


def no_change_list(job_vault, privates=()):
	'''
	The refusal of a vault of version folders with no change list showing, no layout recorded, and no database or no staging folder (the
	fourth text); privates, the names of the private folders that show in the job vault (either prefix), sorted: round 0.56.2's step names
	them to move out with the version folders, first (a scan between the two moves finds the version folders still there, and refuses as
	before, where, off a pool, with the version folders gone first it would remove the private folders and a whole list in one; on a pool
	such a whole list is refused there instead, nothing removed: with no database, by the text opening `change lists with no version folder
	on a pool:`).
	'''
	moved = f'its private folder{"" if len(privates) == 1 else "s"} ({", ".join(privates)}) and its version folders' if privates else 'its version folders'
	return (f'no change list: {job_vault} holds version folders but no change list, and its vault database is not there or gives no layout, '
		'so which versions were committed cannot be told. Nothing in the vault is changed. If it is still refused once every disk of the vault '
		f'is there, move {moved} out of the job vault, keeping them, and restart reverberator if it has been running since it last '
		'listed them, and the next attempt goes on, or names what is next')


def read_by_links(job_vault, database):
	'''
	The WARNING of a vault with no staging folder read as design R by its links, its staging folder made again (on a pool, only with its
	database there): database whether the vault database's file is there, which then records no layout; else the vault has none.
	'''
	held = 'its vault database records no layout' if database else 'it has no vault database'
	return f'{job_vault} holds versions, but {held} and it has no staging folder there: read as design R by its links, staging made again'


def no_database_on_a_pool(job_vault):
	'''
	The refusal, on a mergerfs pool, of a vault of versions with a change list showing and no vault database (a file that is no database
	counts as none there), and, where the versions are walked (only with no staging folder), no chain link (the fifth text).
	'''
	return (f"no vault database on a pool: {job_vault} is on a mergerfs pool and holds versions but no vault database, which a disk out of the "
		"pool's list can hide with the newest version's change list. Nothing in the vault is changed. List every disk of the pool; if it is "
		f'still refused with every disk listed, make an empty file {os.path.join(job_vault, MANIFEST)} (a file there that is no database: move it '
		'aside first, keeping it), and the next attempt goes on, or names what is next')


def chain_text(rel, number):
	'''The text of 0.54's chain link at rel of the version numbered number, to the same rel in the version before (tests/vaults.py's names).'''
	return '../' * (rel.count('/') + 1) + f'{version_name(number - 1)}/{rel}'


def hand_made_054(job, schema=None):
	'''
	A vault of 0.54 of two versions, made by hand as 0.54.1 leaves one: V0 holds the copies; V1 its changed b.txt and, for its unchanged
	a/x.txt, a chain link back to V0's; their change lists and current_version; no staging folder; no vault database, or one of the given
	schema ('2': the entries table with its copy_version column) written by SQL as 0.54.1 has it (its meta table, no layout and no
	conversion begun). (rel, version folder name) of V1's chain link.
	'''
	v0 = write_committed_version(job, 0, {'a/x.txt': 'x', 'b.txt': 'b0'}, timestamp=OLDER, current=False)
	v1 = write_committed_version(job, 1, {'a/': None, 'b.txt': 'b1'}, timestamp=NEWER)
	os.symlink(f'../../{os.path.basename(v0)}/a/x.txt', os.path.join(v1, 'a/x.txt'))
	if schema is not None:
		from tests.test_manifest import ENTRIES_0_56_2
		conn = sqlite3.connect(os.path.join(job.job_vault, MANIFEST))
		try:
			conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID')
			conn.execute(f'CREATE TABLE entries({ENTRIES_0_56_2}, copy_version INTEGER) WITHOUT ROWID')
			conn.execute("INSERT INTO meta VALUES ('schema', ?)", (schema,))
			conn.commit()
		finally:
			conn.close()
	return 'a/x.txt', os.path.basename(v1)


def untouched(top):
	'''
	{rel: (mode, inode, links, size, mtime, ctime, a link's text or a file's bytes)} of top ('') and everything under it: what a door that
	writes nothing leaves as it was (the access time aside, which a read moves).
	'''
	found = {}
	pending = ['']
	while pending:
		rel = pending.pop()
		path = os.path.join(top, rel) if rel else top
		st = os.lstat(path)
		content = None
		if stat.S_ISLNK(st.st_mode):
			content = os.readlink(path)
		elif stat.S_ISREG(st.st_mode):
			with open(path, 'rb') as f:
				content = f.read()
		found[rel] = (st.st_mode, st.st_ino, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns, content)
		if stat.S_ISDIR(st.st_mode):
			pending.extend(os.path.join(rel, name) for name in os.listdir(path))
	return found


def conversion_begun_by_sql(job_vault, migrated):
	'''A vault database recording a conversion from 0.54 begun (its migrated key, migrated as JSON) and no layout, written by SQL.'''
	conn = sqlite3.connect(os.path.join(job_vault, MANIFEST))
	try:
		conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID')
		conn.execute("INSERT INTO meta VALUES ('schema', '3')")
		conn.execute("INSERT INTO meta VALUES ('migrated', ?)", (json.dumps(migrated),))
		conn.commit()
	finally:
		conn.close()


@pytest.mark.parametrize('schema', [None, '2'], ids=['no database', 'schema 2'])
def test_a_054_vault_is_refused_with_its_text_and_nothing_changes(job, capsys, schema):
	# FAILS: on 68ffb80 get_vault_info() answers the listing (its backuper then converts: 'Converting') and do_backup() raises 'is on 0.54: no
	# backup runs until it is converted', neither the third text. T1: both doors refuse with it before anything is made or opened (a
	# VaultScanError, its FAILED line's reason, not permanent: the next attempt reads the vault again), every entry and the database's bytes
	# as before, no staging made
	rel, version = hand_made_054(job, schema)
	seed_monitor(job, {'a/x.txt': 'x', 'b.txt': 'b2'})
	before = untouched(job.job_vault)
	text = not_on_r(job.job_vault, rel, version)
	capsys.readouterr()
	with pytest.raises(rv.VaultScanError) as scanned:
		rv.get_vault_info(job.job_vault)
	assert scanned.value.reason == text and not scanned.value.permanent
	out = capsys.readouterr()
	assert f'Cannot read the vault, nothing in it is removed: {text}' in out.out + out.err
	with pytest.raises(rv.VaultScanError) as backed_up:
		run_backup(job)
	assert backed_up.value.reason == text and not backed_up.value.permanent
	assert untouched(job.job_vault) == before
	assert not os.path.lexists(rv.staging_path(job.job_vault))


T2_REFUSED = ('migrated, staging there', 'migrated, no staging', 'migrated []', 'cut in materialize_version', 'old', 'm', 'n')


@pytest.mark.parametrize('case', [*T2_REFUSED, 'staging, no migrated', 'staging, no version folder'])
def test_a_conversion_not_ended_is_refused(job, capsys, case):
	# FAILS: (each refused case) 68ffb80 goes on with the conversion: its scan reads a vault with staging as one 'converting', by the R rules,
	# whose empty_staging() removes a cut conversion's old, m or n and remove_stale_change_lists() the cut version's list (here, the oldest of
	# several cut), and a vault with no staging by the 0.54 rules; the two pins (staging, nothing else) pass on both. T2: the migrated key
	# (written by SQL, as begin_migration() goes with P2), even holding [], refuses before staging or the versions are looked at, the cut in
	# materialize_version() with its one version moved into staging as old (no version folder) among them; with no migrated and no layout,
	# staging alone reads as R, but a leftover of a cut conversion in it (old, m or n) refuses with the second text naming it
	vault = job.job_vault
	staging = rv.staging_path(vault)
	if case == 'staging, no version folder':
		os.makedirs(vault)
	else:
		v0 = write_committed_version(job, 0, {'a/x.txt': 'x0', 'b.txt': 'b'}, timestamp=OLDER)
	if case in ('old', 'm', 'n'):
		write_committed_version(job, 1, {'a/x.txt': 'x1', 'b.txt': 'b'}, timestamp=NEWER)
		write_committed_version(job, 2, {'a/x.txt': 'x2', 'b.txt': 'b'}, timestamp=NEWEST)
	if case != 'migrated, no staging':
		os.mkdir(staging)
	if case.startswith('migrated'):
		conversion_begun_by_sql(vault, [] if case == 'migrated []' else [os.path.basename(v0)])
	elif case == 'cut in materialize_version':
		# its one version moved out of the version folder's place into staging, the converted tree not yet built: no version folder
		conversion_begun_by_sql(vault, [])
		os.rename(v0, os.path.join(staging, 'old'))
	elif case in ('old', 'n'):
		# the oldest of three cut: its tree moved out of the version, the converted one not yet in (or ready, n)
		os.rename(v0, os.path.join(staging, case))
	elif case == 'm':
		shutil.copytree(v0, os.path.join(staging, 'm'), symlinks=True)
	if case not in T2_REFUSED:
		info = rv.get_vault_info(vault)
		assert list(info.vault_info_dict) == ([] if case == 'staging, no version folder' else [0])
		return
	before = untouched(vault)
	text = not_ended(vault) if case.startswith('migrated') or case == 'cut in materialize_version' else leftover_in_staging(vault, case)
	capsys.readouterr()
	with pytest.raises(rv.VaultScanError) as scanned:
		rv.get_vault_info(vault)
	assert scanned.value.reason == text and not scanned.value.permanent
	out = capsys.readouterr()
	assert f'Cannot read the vault, nothing in it is removed: {text}' in out.out + out.err
	with pytest.raises(rv.VaultScanError) as backed_up:
		run_backup(job)
	assert backed_up.value.reason == text
	assert untouched(vault) == before


def test_a_lost_database_and_staging_with_a_cut_tree_is_read_as_r_and_rolled_forward(job, capsys, root_records):
	# FAILS: 68ffb80 reads a vault with no layout and no staging by the 0.54 rules, which remove the cut batch's tree, the newest version's only
	# real copy, as an orphan (4 entries read wrong, d60p2-probe). T4: the cut made by hand, the hand-over run and then the database and staging
	# removed (no kill): read as R by the versions' forward links, staging made again with one WARNING, the tree kept and rolled forward, every
	# version reading right. Through get_vault_info() and do_backup(), as the backuper's start converted until P2's removal (T3 drives it). Three
	# versions of its own, as build_base() chowns a file, which the container's uid cannot
	seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	for number, rel in ((1, 'a/x.txt'), (2, 'b/y.txt')):
		put_text(job.monitor, rel, f'changed in {number}')
		expected[number] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, rel, 'modify')]))
	writer, manifest = handed_over(job)
	manifest.close()
	lose_manifest(job)
	shutil.rmtree(rv.staging_path(job.job_vault))
	capsys.readouterr()
	info = rv.get_vault_info(job.job_vault)
	assert info.tree == writer.tree and list(info.vault_info_dict) == [0, 1, 2]
	assert os.path.isdir(rv.staging_path(job.job_vault))
	out = capsys.readouterr()
	assert (out.out + out.err).count(read_by_links(job.job_vault, False)) == 1
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	assert check_vault(job.job_vault, {**expected, 3: expected[2]}, set()) == []


def test_a_lost_database_on_r_gets_its_layout_at_the_next_commit(job, capsys, poll_fast, root_records):
	# FAILS: on Task 1's commit the backuper's start converts a vault it reads as R by its staging over a lost database ('Converting' lines,
	# the conversion's migrated key, no layout until its end). T3, replacing test_first_start.py's test_a_lost_manifest_on_r_gets_its_layout_
	# before_any_batch: two committed versions, the vault database removed and staging kept, a user's link in the monitored folder whose text
	# is a version's chain text. Driven through the backuper, on a thread as tests/test_pool_pause.py runs it, as do_backup() alone never
	# converted: no 'Converting' line, the layout written at the next commit (spec 1.2), the link kept as a link in the version
	from tests.test_pool_pause import _control, _run_backuper, _stop
	seed_monitor(job, {'a.txt': 'a'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	put_text(job.monitor, 'a.txt', 'b')
	expected[1] = snapshot_tree(job.monitor)
	run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	lose_manifest(job)
	assert os.path.isdir(rv.staging_path(job.job_vault))
	text = f'../{os.path.basename(folder_of(job, 0))}/user.lnk'
	os.symlink(text, os.path.join(job.monitor, 'user.lnk'))
	expected[2] = snapshot_tree(job.monitor)
	capsys.readouterr()
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 3)
	finally:
		# a regression must not leave a backuper thread running behind the failed test
		_stop(control, thread)
	out = capsys.readouterr()
	assert 'Converting' not in out.out + out.err
	assert rv.recorded_layout(job.job_vault) == ('r', False, True)
	manifest = opened_manifest(job)
	try:
		row = manifest.lookup('user.lnk')
	finally:
		manifest.close()
	assert (row.kind, row.link) == ('l', text)
	assert os.readlink(os.path.join(folder_of(job, 2), 'user.lnk')) == text
	assert check_vault(job.job_vault, expected, set()) == []


class Listed:
	'''What os.scandir() gives, holding entries in the order given: an iterator and a context manager.'''
	def __init__(self, entries):
		self.entries = iter(entries)

	def __iter__(self):
		return self.entries

	def __next__(self):
		return next(self.entries)

	def __enter__(self):
		return self

	def __exit__(self, *args):
		return False

	def close(self):
		pass


def listed_backward(monkeypatch, calls):
	'''os.scandir giving each folder's entries in reverse order of their names, wrapping the scandir current here; each path in calls.'''
	real = os.scandir
	def scandir(path='.'):
		calls.append(os.fspath(path))
		with real(path) as entries:
			return Listed(sorted(entries, key=lambda entry: entry.name, reverse=True))
	monkeypatch.setattr(rv.os, 'scandir', scandir)


def failing_at(monkeypatch, name, path, err=errno.EIO, calls=None):
	'''os.<name> raising err for path, wrapping the function current here; each such call in calls.'''
	real = getattr(os, name)
	def failing(target, *args, **kwargs):
		if os.fspath(target) == path:
			if calls is not None:
				calls.append(path)
			raise OSError(err, os.strerror(err), path)
		return real(target, *args, **kwargs)
	monkeypatch.setattr(rv.os, name, failing)


T10_CASES = ('one version', 'a newer version first', 'own, two away, then chain', 'R first beside chain', 'chain first beside R',
	'oldest first meets chain', 'three folders down', 'scandir EIO', 'lstat EIO', 'readlink EIO', 'pool, a forward link', 'pool, refused',
	'pool, a look fails as the disk leaves', 'command writes nothing', 'no version folder')


@pytest.mark.parametrize('case', T10_CASES)
def test_the_walk_reads_links_in_sorted_order_and_the_first_link_decides(tmp_path, case, monkeypatch, capsys, request):
	# FAILS: no layout_refusal() on 68ffb80 (read as rv.<name>). T10, layout_refusal() asked directly of hand-written vaults (tests/vaults.py):
	# a vault of one version and no link, or whose first link names the version after, reads as R; links naming their own folder or a version
	# two away are passed over; each folder's entries are read in sorted order, whatever order the listing gives, and the first link of either
	# form decides, the oldest-first walk meeting a kept chain-form link first refusing (the spec's Not an issue ruling, pinned); the walk goes
	# into every folder, depth-first; a listing, lstat or readlink that fails raises VaultScanError, never a read as R; on a pool a disk
	# leaving during the walk is PoolNotReady from check_vault_layout() on either answer (a forward link, which with no disk leaving is the
	# fifth text, the vault having no database: T12 below; or a chain link, the third), or when the walk's look fails as it leaves (the
	# pool's line, not 'cannot read ... to tell the layout': a look that fails there is the disk's), with nothing made; a command's call writes nothing,
	# and the daemon's check makes staging again only on make_staging. Each version has a change list showing (put_list()): with none the
	# daemon's check refuses before the walk, whatever the links (the test below)
	vault = str(tmp_path / 'job')
	os.mkdir(vault)
	def write_listed(number, entries):
		# a version with a change list showing, as every version of a vault is: with none the daemon's check refuses before the walk
		write_version(vault, number, entries)
		put_list(vault, number)
	if case.startswith('pool'):
		fake_pool = request.getfixturevalue('fake_pool')
		pool = str(tmp_path / 'pool')
		_, b = fake_pool.add(pool, ['a', 'b'])
		vault = os.path.join(pool, 'job')
		os.mkdir(vault)
	if case == 'one version':
		write_listed(3, {'a/x': 'x', 'b': 'b'})
		assert rv.layout_refusal(vault, None, False) == (None, True)
		capsys.readouterr()
		rv.check_vault_layout(vault)
		assert os.path.isdir(rv.staging_path(vault))
		out = capsys.readouterr()
		assert (out.out + out.err).count(read_by_links(vault, False)) == 1
	elif case in ('a newer version first', 'command writes nothing'):
		write_listed(1, {'a/': None, 'a/x': FORWARD, 'b': 'kept'})
		write_listed(2, {'a/x': 'x'})
		before = untouched(vault)
		assert rv.layout_refusal(vault, None, False, command=case == 'command writes nothing') == (None, True)
		assert untouched(vault) == before
		if case == 'a newer version first':
			capsys.readouterr()
			rv.check_vault_layout(vault)
			assert os.path.isdir(rv.staging_path(vault))
			out = capsys.readouterr()
			assert (out.out + out.err).count(read_by_links(vault, False)) == 1 and 'staging made again' in out.out + out.err
	elif case == 'own, two away, then chain':
		write_listed(2, {'a': Link(f'../{version_name(2)}/a'), 'b': Link(f'../{version_name(4)}/b'), 'c': Link(f'../{version_name(0)}/c'),
			'd': Link(chain_text('d', 2)), 'e': FORWARD})
		write_listed(3, {'e': 'e'})
		assert rv.layout_refusal(vault, None, False) == (not_on_r(vault, 'd', version_name(2)), False)
	elif case in ('R first beside chain', 'chain first beside R'):
		forward, chain = ('a', 'b') if case == 'R first beside chain' else ('b', 'a')
		write_listed(1, {forward: FORWARD, chain: Link(chain_text(chain, 1))})
		write_listed(2, {forward: 'x'})
		wanted = (None, True) if forward == 'a' else (not_on_r(vault, chain, version_name(1)), False)
		assert rv.layout_refusal(vault, None, False) == wanted
		calls = []
		listed_backward(monkeypatch, calls)
		assert rv.layout_refusal(vault, None, False) == wanted
		assert os.path.join(vault, version_name(1)) in calls
	elif case == 'oldest first meets chain':
		# a vault converted from 0.54 that lost its database and staging, its oldest kept version holding a chain-form link the conversion kept
		write_listed(1, {'a/': None, 'a/u': Link(chain_text('a/u', 1)), 'b': FORWARD})
		write_listed(2, {'b': 'b'})
		assert rv.layout_refusal(vault, None, False) == (not_on_r(vault, 'a/u', version_name(1)), False)
	elif case == 'three folders down':
		# the top level holds folders only, in every version: no link shows there
		write_listed(1, {'a/b/c/x': Link(chain_text('a/b/c/x', 1)), 'z/': None})
		write_listed(2, {'a/b/c/x': 'x', 'z/': None})
		assert rv.layout_refusal(vault, None, False) == (not_on_r(vault, 'a/b/c/x', version_name(1)), False)
	elif case.endswith('EIO'):
		write_listed(1, {'d/': None, 'd/x': FORWARD})
		write_listed(2, {'d/x': 'x'})
		path = {'scandir EIO': os.path.join(vault, version_name(1), 'd'), 'lstat EIO': rv.staging_path(vault),
			'readlink EIO': os.path.join(vault, version_name(1), 'd/x')}[case]
		calls = []
		failing_at(monkeypatch, case.partition(' ')[0], path, calls=calls)
		for command in (False, True):
			with pytest.raises(rv.VaultScanError) as failed:
				rv.layout_refusal(vault, None, False, command=command)
			assert failed.value.reason == f'cannot read {path} to tell the layout of {vault}: {os.strerror(errno.EIO)}'
		assert calls
		# not lexists: it asks os.lstat, which the stand-in fails, and an error there reads as not there
		assert not os.path.isdir(rv.staging_path(vault))
	elif case.startswith('pool'):
		if case == 'pool, refused':
			write_listed(1, {'a': Link(chain_text('a', 1))})
		else:
			write_listed(1, {'a': FORWARD})
			write_listed(2, {'a': 'x'})
		real, left = os.readlink, []
		def readlink(path, *args, **kwargs):
			if not left:
				# noted first: leaving the pool asks os.path.realpath(), which reads a link of each component of the path that is one (a temp
				# root under a link) with this very stand-in, so the order keeps it from leaving a second time
				left.append(path)
				fake_pool.leave(pool, b)
				if case == 'pool, a look fails as the disk leaves':
					# a disk that leaves answers a name of it ENOENT: the look fails, which is the pool's problem, not the vault's
					raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			return real(path, *args, **kwargs)
		monkeypatch.setattr(rv.os, 'readlink', readlink)
		guard = rv.PoolGuard([vault])
		assert guard.covers(vault)
		capsys.readouterr()
		with pytest.raises(rv.PoolNotReady) as failed:
			rv.check_vault_layout(vault, None, guard)
		assert left
		assert not os.path.lexists(rv.staging_path(vault))
		out = capsys.readouterr()
		assert f'Cannot scan the vault, nothing in it is removed: {failed.value.reason}' in out.out + out.err
		assert 'to tell the layout' not in out.out + out.err
	elif case == 'no version folder':
		os.mkdir(os.path.join(vault, 'other'))
		assert rv.layout_refusal(vault, None, False) == (None, False)
		rv.check_vault_layout(vault)
		assert not os.path.lexists(rv.staging_path(vault))


def test_a_link_that_is_no_link_any_more_is_passed_over_by_a_command_and_fails_the_daemons_walk(tmp_path, monkeypatch):
	# FAILS: on 3321280 a command's walk takes the readlink's EINVAL (the entry was a link at the listing, and a batch has turned it real
	# since) for a failed look: VaultScanError, so history and restore refuse a vault on design R with 'cannot be read' (the first failure is
	# the stand-in's OSError 22, and the VaultScanError chained to it). walk_folder() reads it as the entry walked again, so a command passes it
	# over like an entry gone (ENOENT, ENOTDIR); the daemon holds the job's locks, no batch runs, and any failed look fails its attempt
	vault = str(tmp_path / 'job')
	os.mkdir(vault)
	write_version(vault, 1, {'d/': None, 'd/x': FORWARD})
	write_version(vault, 2, {'d/x': 'x'})
	put_list(vault, 1)
	put_list(vault, 2)
	path = os.path.join(vault, version_name(1), 'd/x')
	failing_at(monkeypatch, 'readlink', path, errno.EINVAL)
	assert rv.layout_refusal(vault, None, False, command=True) == (None, True)
	rv.vault_reading(vault)
	with pytest.raises(rv.VaultScanError) as failed:
		rv.layout_refusal(vault, None, False)
	assert failed.value.reason == f'cannot read {path} to tell the layout of {vault}: {os.strerror(errno.EINVAL)}'


NO_LIST_CASES = ('lone V0', 'lone V0, a database recording nothing', 'forward links', 'chain links', 'lone V0, staging showing',
	'forward links, staging showing', 'lone V0, on a pool', 'lone V0, staging showing, on a pool')


@pytest.mark.parametrize('case', NO_LIST_CASES)
def test_version_folders_with_no_change_list_showing_are_refused_and_nothing_is_written(job, capsys, case, request):
	# FAILS: on 3321280 'lone V0' and 'lone V0, a database recording nothing' (what a disk that hides the lists, the database and staging
	# leaves of a committed V0: the VM run's vault held V0 alone) read as design R by their links (none), staging is made again, and the R
	# scan removes V0 as a first backup's cut: no refusal ('DID NOT RAISE VaultScanError'); 'forward links' fails at the scan's own error
	# for two folders with no list, and 'chain links' is refused with the third text, not the fourth. On 7aa645e the three 'staging showing'
	# cases (what a disk out of a pool's list that hides the lists and the database leaves where staging is on a listed disk, or a vault whose
	# lists and database are gone) are read as design R by their staging folder: the R scan removes the lone V0 as a first backup's cut ('DID
	# NOT RAISE VaultScanError'), and fails the forward links at its own error for two folders with no list ('lone V0, on a pool' is refused
	# there as here, with the fourth text's earlier wording). The daemon's check refuses a vault
	# of version folders none of whose change lists shows, with no layout recorded, and no database or no staging (a first backup makes both
	# before V0's folder, so nothing vouches for a cut), with the fourth text whatever the versions link, at both doors, on every attempt, and
	# writes nothing: no staging, no database. A command skips the check (it writes nothing): it reads a vault of forward links or none as R
	# (with staging there, by staging alone), and refuses a chain link with the third text
	vault = job.job_vault
	staged = 'staging showing' in case
	if case.endswith('on a pool'):
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a/x.txt': 'x', 'b.txt': 'b'})
	if case == 'lone V0, a database recording nothing':
		os.makedirs(vault)
		rv.VaultManifest(vault).close()
	if case.startswith('lone V0'):
		write_version(vault, 0, {'a/x.txt': 'x', 'b.txt': 'b'})
	elif case.startswith('forward links'):
		write_version(vault, 0, {'a/x.txt': FORWARD, 'b.txt': 'b'})
		write_version(vault, 1, {'a/x.txt': 'x'})
	else:
		write_version(vault, 0, {'a/x.txt': 'x', 'b.txt': 'b'})
		write_version(vault, 1, {'a/x.txt': Link(chain_text('a/x.txt', 1))})
	if staged:
		os.mkdir(rv.staging_path(vault))
	assert rv.PoolGuard([vault]).covers(vault) == case.endswith('on a pool')
	text = no_change_list(vault)
	before = untouched(vault)
	for attempt in range(2):
		capsys.readouterr()
		with pytest.raises(rv.VaultScanError) as scanned:
			rv.get_vault_info(vault)
		assert scanned.value.reason == text and not scanned.value.permanent
		out = capsys.readouterr()
		assert f'Cannot read the vault, nothing in it is removed: {text}' in out.out + out.err
		with pytest.raises(rv.VaultScanError) as backed_up:
			run_backup(job)
		assert backed_up.value.reason == text and not backed_up.value.permanent
		assert untouched(vault) == before
		assert os.path.lexists(rv.staging_path(vault)) == staged
	assert os.path.lexists(os.path.join(vault, MANIFEST)) == (case == 'lone V0, a database recording nothing')
	# a command reads such a vault as before: by its staging folder, or by its links
	if case == 'chain links':
		with pytest.raises(rv.CommandError) as refused:
			rv.vault_reading(vault)
		assert refused.value.message == f'The vault {vault} is not read by this release: {not_on_r(vault, "a/x.txt", version_name(1))}'
	else:
		assert rv.layout_refusal(vault, None, False, command=True) == (None, not staged)
		rv.vault_reading(vault)
	assert untouched(vault) == before


def test_the_fourth_texts_step_names_the_private_folders_and_keeps_the_list_they_hold(job, root_records, fake_pool):
	# FAILS: 0.56.1's text names no private folder (as on 4e40d92, Task 4's parent: the assertion on the exact text), so the step followed
	# (the version folders moved out) leaves V0's whole list to the next start, whose scan removes the private folders by their name. Spec 2,
	# the fourth text's step, at the shape of the test above: a first backup's lone V0 cut once its list had its name, its vault database then
	# removed outright (staging showing), and an empty private folder of 0.56's prefix beside the marked one (either prefix, by name): refused at
	# both doors with the fourth text naming both private folders, sorted, first, then the version folders (round 0.56.2's fix round 1, from
	# Astra's third point: the job's next attempt comes on a timer, and one between the two moves, with V0 gone and a private folder still
	# there, would remove that folder by its name and the list with it, off a pool, where with the private folders first it still finds V0 and
	# is refused as before). The step followed in the text's order, a scan (both doors) between its two moves: the private folders moved out,
	# refused with 0.56.1's clauses and this round's ending (the text with no private folder named), nothing changed; V0 moved out: the next backup makes V0 of the tree, exact. The kept list is the step's own
	# move of it: no scan reaches the kept folder, so no byte compare of it here (it could not fail). On the stand-in pool (asserted) from
	# round 0.56.2's Task 1c: off a pool this lone V0 is no longer refused (Q124 (b), chief's decision of 2026-12-20: the layout check lets it
	# pass, and the scan places its whole list, test_off_a_pool_a_first_backups_v0_cut_once_its_list_was_whole_is_placed_over_a_database_removed),
	# while on a pool it is refused as before; the step's text and its two moves are the same there (a retry between them, with V0 gone and
	# a marked whole list still there, would be refused on a pool, nothing removed: by the code's reading, the test does not run it)
	vault = job.job_vault
	branches = fake_pool.add(job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(job, first=True)
	lose_manifest(job)
	old = rv.CHANGE_LIST_FOLDER_PREFIX + 'old0'
	os.mkdir(os.path.join(vault, old))
	marked = os.path.basename(os.path.dirname(path))
	assert sorted(privates(job)) == [old, marked] and os.path.isdir(rv.staging_path(vault))
	rv.VAULTS_WITH_VERSIONS.clear()
	text = no_change_list(vault, [old, marked])
	assert text.index(f'({old}, {marked})') < text.index('its version folders')
	refused_at_both_doors(job, text, branches)
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	for entry in (old, marked):
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	refused_at_both_doors(job, no_change_list(vault), branches)
	shutil.move(folder_of(job, 0), os.path.join(kept, os.path.basename(folder_of(job, 0))))
	run_backup(job)
	assert check_vault(vault, {0: expected[0]}, set()) == []


POOL_CASES = ('cut tree, database and staging lost', 'cut tree, database lost', 'cut tree, database lost, no link on any disk', 'newest list hidden',
	'newest list and the link hidden', 'newest list hidden, staging showing', 'database alone hidden', 'chain links')


@pytest.mark.parametrize('case', POOL_CASES)
def test_a_vault_on_a_pool_with_no_database_is_refused_and_its_way_out_works(job, fake_pool, root_records, capsys, case):
	# FAILS: on 7aa645e 'cut tree, database and staging lost', 'newest list hidden' and 'newest list and the link hidden' are refused with the
	# fifth text keyed on the staging folder ('no staging on a pool: ...', its way out the folder made by hand), not this one; the three with
	# staging showing are read as design R by it, no refusal ('DID NOT RAISE VaultScanError'), a new database made: 'cut tree, database lost'
	# (a real loss), 'newest list hidden, staging showing' (round 2's state: the R scan takes V1's folder, whose list the disk out hides, for a
	# cut batch's tree and rolls it forward over what V1 committed) and 'database alone hidden' (a second database). 'chain links' passes on
	# both, a pin (the third text comes first). T12, spec 1.1 step 6: on a mergerfs pool (the fake pool's mount table) the daemon refuses a
	# vault of versions with a change list showing and no vault database (a file that is no database counts as none: the test of that name
	# below), staging showing or not, with the fifth text, unless the walk finds a chain link (it is made only with no staging folder: with
	# staging showing the fifth text is given whatever the links, which no test here covers), at
	# get_vault_info() and do_backup(), twice, nothing written (no staging made, no database or journal: untouched()), because a disk out of
	# the pool's list can hide the database with the newest version's list, and the database is what records the commit point; a command
	# reads it by its staging folder or its links as before. The way out, run in the container before the text was committed: every disk
	# listed again (what the disk out hid shows: the job backs up on the vault as it was, one database), and where nothing was hidden, the
	# database really lost (T4's cut tree), an empty file at the database's path (staging made again with its WARNING where it was lost too;
	# the tree then rolled forward, every version reading right, as current_version, read on each disk from round 0.56.1 [Q106] (a), names
	# the version before it); a chain link on a pool gets the third text, as off one. 'cut tree, database lost, no link on any disk' (Task 3's
	# review, spec 1.1 test 5: T-C under its (b) and (c)) is the same cut tree over the same empty file with no current_version on any
	# listed disk (the stand-in's commits write the pool's view alone): no record vouches, so T-C (iv) with the tree clause (FAILS on 14c1c28 by its opening alone, the pool's, and on 7aa645e as
	# 'cut tree, database lost', by reading), and its move-out followed: the tree kept outside, whole, V0 to V2 short exactly where their
	# links led into it (V2 a folder of forward links into it, as the hand-over left it), and the next backup makes V3 again, exact
	vault = job.job_vault
	staging = rv.staging_path(vault)
	database = os.path.join(vault, MANIFEST)
	branches = fake_pool.add(job.vault, ['a', 'b'])
	hidden = os.path.join(job.root, 'on the disk out')
	if case == 'chain links':
		rel, version = hand_made_054(job)
		wanted = not_on_r(vault, rel, version)
	else:
		wanted = no_database_on_a_pool(vault)
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(job.monitor)}
		run_backup(job)
		for number, rel in ((1, 'a/x.txt'), (2, 'b/y.txt')) if case.startswith('cut tree') else ((1, 'a/x.txt'),):
			put_text(job.monitor, rel, f'changed in {number}')
			expected[number] = snapshot_tree(job.monitor)
			run_backup(job, OrderedDict([event_entry(job, rel, 'modify')]))
		if case.startswith('cut tree'):
			writer, manifest = handed_over(job)
			manifest.close()
			lose_manifest(job)
			if case == 'cut tree, database and staging lost':
				shutil.rmtree(staging)
		else:
			# what a disk out of the pool's list hides: the database and its journal in every case; the newest version's list in every case
			# but 'database alone hidden'; staging in 'newest list hidden' and 'newest list and the link hidden' only (it shows in the other
			# two); current_version in 'newest list and the link hidden' only. An older list shows
			os.mkdir(hidden)
			newest = os.path.basename(folder_of(job, 1))
			out_with_it = [MANIFEST]
			if case != 'database alone hidden':
				out_with_it.append(newest + '--')
			if case in ('newest list hidden', 'newest list and the link hidden'):
				out_with_it.append(rv.STAGING_NAME)
			for name in sorted(os.listdir(vault)):
				if name.startswith(tuple(out_with_it)) or (name == 'current_version' and case == 'newest list and the link hidden'):
					shutil.move(os.path.join(vault, name), os.path.join(hidden, name))
		rv.VAULTS_WITH_VERSIONS.clear()
	staged = os.path.lexists(staging)
	assert rv.PoolGuard([vault]).covers(vault)
	before = untouched(vault)
	for attempt in range(2):
		capsys.readouterr()
		with pytest.raises(rv.VaultScanError) as scanned:
			rv.get_vault_info(vault)
		assert scanned.value.reason == wanted and not scanned.value.permanent
		out = capsys.readouterr()
		assert f'Cannot read the vault, nothing in it is removed: {wanted}' in out.out + out.err
		with pytest.raises(rv.VaultScanError) as backed_up:
			run_backup(job)
		assert backed_up.value.reason == wanted and not backed_up.value.permanent
		assert untouched(vault) == before
		assert os.path.lexists(staging) == staged
		assert not [name for name in os.listdir(vault) if name.startswith(MANIFEST)]
	# a command writes nothing and reads such a vault by its staging folder or its links, but for a chain link
	if case == 'chain links':
		with pytest.raises(rv.CommandError) as refused:
			rv.vault_reading(vault)
		assert refused.value.message == f'The vault {vault} is not read by this release: {wanted}'
		return
	assert rv.layout_refusal(vault, None, False, command=True) == (None, not staged)
	rv.vault_reading(vault)
	assert untouched(vault) == before
	if case.startswith('cut tree'):
		# the way out where every disk is listed and it is still refused (nothing here is hidden): an empty file at the database's path, which
		# reads as a database recording nothing, so the vault reads by its staging folder, or by its links with staging made again. That
		# database names no version, and current_version, read on each disk (round 0.56.1, spec 1.1 step 3) [Q106] (a), on disk a as a real
		# pool keeps it (link_on_a_disk()), names V2, the version before the cut tree: the tree is rolled forward, as off a pool, every version
		# exact; with no link on any disk, T-C (iv) with the tree clause and its move-out
		open(database, 'x').close()
		capsys.readouterr()
		if case.endswith('no link on any disk'):
			refused_once_over_its_open(job, not_vouched(vault, os.path.basename(writer.tree), True, tree=True))
			out = capsys.readouterr()
			assert (out.out + out.err).count(read_by_links(vault, True)) == (0 if staged else 1)
			moved_out_reads_as_said(job, os.path.basename(writer.tree), [0, 1, 2], expected)
			return
		link_on_a_disk(job, branches[0])
		info = rv.get_vault_info(vault)
		assert info.tree == writer.tree and list(info.vault_info_dict) == [0, 1, 2]
		_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
			matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
		manifest.close()
		assert committed is True
		out = capsys.readouterr()
		assert (out.out + out.err).count(read_by_links(vault, True)) == (0 if staged else 1)
		assert check_vault(vault, {**expected, 3: expected[2]}, set()) == []
	else:
		# the way out's first step: every disk listed, so what the disk out hid shows again, the one database among it
		for name in os.listdir(hidden):
			shutil.move(os.path.join(hidden, name), os.path.join(vault, name))
		put_text(job.monitor, 'c.txt', 'changed in 2')
		expected[2] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')]))
		assert check_vault(vault, expected, set()) == []
		assert sorted(name for name in os.listdir(vault) if name.startswith(MANIFEST)) == [MANIFEST, MANIFEST + '-journal']


def move_out(job, wanted):
	"""What a disk out of a pool's list hides: every entry of the job vault whose name wanted() takes goes to a folder beside the vault (its path)."""
	hidden = os.path.join(job.root, 'on the disk out')
	os.makedirs(hidden, exist_ok=True)
	for name in sorted(os.listdir(job.job_vault)):
		if wanted(name):
			shutil.move(os.path.join(job.job_vault, name), os.path.join(hidden, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	return hidden


def move_back(job, hidden):
	"""The disk listed again: what move_out() hid shows."""
	for name in os.listdir(hidden):
		shutil.move(os.path.join(hidden, name), os.path.join(job.job_vault, name))


def done_as_printed(job, reason):
	"""
	The step that reason, a refusal of the scan's listing (read_job_vault()), prints, done as printed: what it moves out goes to a folder beside
	the vault (its path), the empty file it asks for is made, a list or an entry gets the name it prints. "it" is the entry reason begins with, "both"
	are the list and the entry it records; of several lists the one that holds rows stays. Of "if ...; if not, move" the second is done. A private folder it
	names is followed by what it holds, in parentheses.
	"""
	vault, out = job.job_vault, os.path.join(job.root, 'moved out')
	os.makedirs(out, exist_ok=True)
	entry, step = reason.partition(f' in {vault} ')[0], reason.partition('; ')[2]
	name_back = re.search(r'give it its name back, (\S+), and the next attempt', step)
	if name_back:
		os.rename(os.path.join(vault, entry), os.path.join(vault, name_back[1]))
		return out
	what = re.sub(r' \([^)]*\)', '', re.search(r'\bmove ([^;]+?) out of the job vault', step)[1])
	if what == 'both':
		moved = re.match(r'(\S+) records (\S+), which', reason).groups()
	elif what in ('the other', 'the others'):
		names = re.search(r'change lists: ([^;]+);', reason)[1].split(', ')
		rows = [name for name in names if os.path.getsize(os.path.join(vault, name))]
		assert len(rows) == 1, names
		moved = [name for name in names if name != rows[0]]
	else:
		moved = [entry] if what == 'it' else what.split(', ')
	for name in moved:
		shutil.move(os.path.join(vault, name), os.path.join(out, name))
	for path in re.findall(r'make an empty file (/\S+), as ', step) + ([os.path.join(vault, entry)] if 'make an empty file of that name' in step else []):
		open(path, 'x').close()
	for path, to in re.findall(r'and move (/\S+), the change list of \S+, to (/\S+), and', step):
		os.rename(path, to)
	return out


def refused_at_both_doors(job, text, branches=()):
	"""
	Twice, get_vault_info() and run_backup() fail with text, not permanent, and the vault is as it was (untouched()), and so is the job's folder
	on each disk of a stand-in pool (branches: the disks' real paths, FakePool.add()'s answer). The stand-in pool is a plain folder, so a
	database made through the pool's path lands in the vault folder (the vault check catches it), so the branch check sees only a write made
	straight into a disk's folder. Only the tests that pass branches have it (Task 1b's); the older pool tests keep their vault-only check.
	"""
	vault = job.job_vault
	before = untouched(vault)
	disks = [untouched(os.path.join(branch, job.job_name)) for branch in branches]
	for attempt in range(2):
		for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(job)):
			with pytest.raises(rv.VaultScanError) as refused:
				door()
			assert refused.value.reason == text and not refused.value.permanent
		assert untouched(vault) == before
		assert [untouched(os.path.join(branch, job.job_name)) for branch in branches] == disks


def two_versions(job):
	"""Two versions backed up (V0 and V1, V1 changing a/x.txt): what each holds."""
	seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	put_text(job.monitor, 'a/x.txt', 'changed in 1')
	expected[1] = snapshot_tree(job.monitor)
	run_backup(job, OrderedDict([event_entry(job, 'a/x.txt', 'modify')]))
	return expected


def a_change_backed_up(job, expected, number):
	"""c.txt changed and backed up as the version numbered number, which expected then holds."""
	put_text(job.monitor, 'c.txt', f'changed in {number}')
	expected[number] = snapshot_tree(job.monitor)
	run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')]))


def no_version_folder_on_a_pool(job_vault, named, privates=(), of_named=()):
	"""
	The refusal, on a mergerfs pool, of a vault whose database records a committed version and no version folder shows; privates, the names
	of the marked private folders that hold a whole change list (of any version, as the scan's later refusal asks), which the step moves out
	first (round 0.56.2, fix round 1), keeping them: with none, no clause. of_named (the final review's fix wave), the names of the private
	folders of either prefix that hold a change list of the named version and no whole one of any version (a folder of 0.56's prefix, say),
	named after those, as T-B names the folders holding that version's list.
	"""
	moved = ''
	if privates or of_named:
		holding = []
		if privates:
			holding.append(f'{", ".join(privates)}, which {"holds a whole change list" if len(privates) == 1 else "hold whole change lists"}')
		if of_named:
			holding.append(f'{", ".join(of_named)}, which {"holds" if len(of_named) == 1 else "hold"} a change list of {named}')
		moved = f'{", and ".join(holding)}, out of the job vault, keeping {"it" if len(privates) + len(of_named) == 1 else "them"}, and move '
	return (f"no version folder on a pool: the vault database of {job_vault} records {named} as committed, but no version folder shows, which a "
		"disk out of the pool's list can hide. Nothing in the vault is removed. List every disk of the pool; if it is still refused with every "
		f'disk listed and the versions and their change lists were removed by hand, or the disk holding them is lost for good, move {moved}{MANIFEST} '
		'in the job vault aside, keeping it, and make an empty file in its place, and the next attempt goes on, or names what is next')


SIXTH_CASES = ('the versions hidden', 'the versions removed by hand', 'the versions removed by hand after they showed again', 'the folders removed, their change lists left')


@pytest.mark.parametrize('case', SIXTH_CASES)
def test_a_pool_vault_whose_database_records_a_version_that_no_folder_shows_is_refused(job, fake_pool, root_records, case):
	# FAILS: on 93dd30f the scan forgets the version the database records and the next backup starts V0 beside the versions a disk out of
	# the pool's list hides: no refusal ('DID NOT RAISE VaultScanError'), as the premise of the forgetting, that read_vault_whole() has shown
	# no disk hides them, holds only for what this process listed (VAULTS_WITH_VERSIONS), which at the daemon's first look is nothing; once
	# the disk is listed again two folders have the number 0 and every attempt fails on them until a person moves one. Spec 1.1, after step 7:
	# on a mergerfs pool the scan refuses it with the new text, at both doors, twice, nothing written, the version not forgotten. The way out,
	# run in the container before the text was committed: the disk listed again (the job reads and backs up V1 on the vault as it was), or,
	# with the versions really removed and every disk there, the database moved aside and an empty file in its place (the job starts at V0;
	# the text said "an empty file in place of the database" before this round's wording). Off a pool the version is forgotten as before
	# (test_a_vault_started_over_by_hand_goes_on_as_new).
	# [the versions removed by hand after they showed again] also FAILS on f1e2200, first at the sixth-text comparison (f1e2200's sixth text
	# is worded otherwise throughout: no "move ... aside, keeping it", no "and their change lists", "an empty file in place of") and at read_vault_whole()'s line, which gave no way out: in a
	# daemon that has listed the versions since (VAULTS_WITH_VERSIONS, per process), a vault emptied by hand, its database moved aside and
	# an empty file made in its place, is refused with that line (which says to restart reverberator) until reverberator restarts, and
	# then a new V0 is backed up. The sixth text has no restart clause (final review, t1-parked 4): it shows only to a daemon that has
	# listed no version in the vault, as the refusal of that line comes first for one that has
	# pin: [the folders removed, their change lists left] is refused on f1e2200 and here alike, but for the pool sentence the scan's refusal
	# has since (its text asserted below; f1e2200's ends at 'not below the oldest committed version'), and is why the sixth text says 'and their
	# change lists': a list whose folder is gone is refused by the scan's listing ('names no folder there'), before the sixth text can be reached
	vault = job.job_vault
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	named = os.path.basename(folder_of(job, 0))
	hidden = move_out(job, lambda name: name.startswith(named) or name == 'current_version')
	assert rv.PoolGuard([vault]).covers(vault) and recorded_version_of(job) == named
	if case == 'the folders removed, their change lists left':
		listed = [name for name in os.listdir(hidden) if name.startswith(named + '--')]
		assert len(listed) == 1
		shutil.move(os.path.join(hidden, listed[0]), os.path.join(vault, listed[0]))
		before = untouched(vault)
		for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(job)):
			with pytest.raises(rv.VaultScanError) as refused:
				door()
			assert refused.value.reason == (f'{listed[0]} in {vault} names no folder there, and is not below the oldest committed version. A disk out of '
				"the pool's list can hide its folder: list every disk of the pool; if it is still refused with every disk listed, move that list out of "
				'the job vault, keeping it')
		assert untouched(vault) == before
		return
	if case == 'the versions removed by hand':
		shutil.rmtree(hidden)
	refused_at_both_doors(job, no_version_folder_on_a_pool(vault, named))
	assert recorded_version_of(job) == named
	assert sorted(name for name in os.listdir(vault) if name.startswith(MANIFEST)) == [MANIFEST, MANIFEST + '-journal']
	if case != 'the versions removed by hand':
		move_back(job, hidden)
		a_change_backed_up(job, expected, 1)
		if case == 'the versions hidden':
			assert check_vault(vault, expected, set()) == []
			assert sorted(name for name in os.listdir(vault) if name.startswith(MANIFEST)) == [MANIFEST, MANIFEST + '-journal']
			return
		# the disk listed again, this daemon backed up over the versions, and they are removed by hand: version folders, their lists, the link
		for name in os.listdir(vault):
			if name.startswith('V') or name == 'current_version':
				path = os.path.join(vault, name)
				os.remove(path) if os.path.islink(path) or os.path.isfile(path) else shutil.rmtree(path)
	# the way out the text gives: the database moved aside, keeping it, and an empty file in its place
	aside = os.path.join(job.root, 'kept database')
	shutil.move(os.path.join(vault, MANIFEST), aside)
	open(os.path.join(vault, MANIFEST), 'x').close()
	put_text(job.monitor, 'c.txt', 'changed in 1')
	want = snapshot_tree(job.monitor)
	if case != 'the versions removed by hand':
		with pytest.raises(rv.VaultScanError) as refused:
			run_backup(job)
		assert refused.value.reason == (f'the vault {vault} shows no committed version, though this daemon found versions in it: not starting it again. '
			'If the versions were removed on purpose, restart reverberator once every disk of the vault is there')
		rv.VAULTS_WITH_VERSIONS.clear()
	run_backup(job)
	assert os.path.isdir(folder_of(job, 0)) and check_vault(vault, {0: want}, set()) == [] and os.path.isfile(aside)


@pytest.mark.parametrize('hidden', ['every_version', 'the_newest_two_of_three', 'the_newest_and_the_named_versions_list'])
def test_a_listing_anew_that_did_not_commit_keeps_a_pools_refusal_of_hidden_versions(job, fake_pool, root_records, monkeypatch, hidden):
	# FAILS on a draft of round 0.56.4: a listing anew forgot the version the database named in its first commit, so a disk out of the pool's list at the next
	# daemon's first look was not refused: current_version went and a second V0 was committed, or a second V1 over V0 (round 0.56.4, spec E3).
	# The database of the version before the newest put back, as a commit that a full disk refused leaves it; the listing anew stopped twice by a
	# disk that leaves the pool; then a new daemon with that disk out at its first look, which hides every version, the two newest of three, or the
	# newest of three and the list of the version the database names: refused as before the listing, nothing written; the disk listed again, the
	# job goes on and every version reads as it did. [the_newest_and_the_named_versions_list] also FAILS with the refusal's list name summed from
	# the emptied rows (0 bytes, 0 inodes): the walk gives the name of the list that is out
	vault = job.job_vault
	disk, _ = fake_pool.add(job.vault, ['a', 'b'])
	newest = 1 if hidden == 'every_version' else 2
	seed_monitor(job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	database = os.path.join(vault, MANIFEST)
	for number in range(1, newest + 1):
		with open(database, 'rb') as f:
			before = f.read()
		a_change_backed_up(job, expected, number)
	with open(database, 'wb') as f:
		f.write(before)
	named = os.path.basename(folder_of(job, newest - 1))
	real_rebuild = rv.VaultManifest.rebuild
	def rebuild(self, *args, **kwargs):
		real_rebuild(self, *args, **kwargs)
		fake_pool.drop(disk)
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'rebuild', rebuild)
		for _ in range(2):
			with pytest.raises(rv.PoolNotReady):
				run_backup(job)
			fake_pool.mount(disk)
	rows, meta = contents(job)
	# one mark after two listings stopped, and no row
	assert rows == [] and dict(meta)['version'] == f'{named} (being listed anew)'
	if hidden == 'every_version':
		gone = (os.path.basename(folder_of(job, 0)), os.path.basename(folder_of(job, 1)))
		text = no_version_folder_on_a_pool(vault, named)
	elif hidden == 'the_newest_two_of_three':
		gone = (os.path.basename(folder_of(job, 1)), os.path.basename(folder_of(job, 2)))
		text = folder_not_shown(vault, named, True)
	else:
		listed = list_of(job, 1)
		gone = (os.path.basename(folder_of(job, 2)), listed)
		text = not_at_its_name(vault, named, listed, True)
	away = move_out(job, lambda name: name.startswith(gone) or name == 'current_version')
	refused_at_both_doors(job, text)
	move_back(job, away)
	# the next attempt's first batch is a full comparison, which lists the database anew: a batch with entries comes after it
	put_text(job.monitor, 'c.txt', f'changed in {newest + 1}')
	expected[newest + 1] = snapshot_tree(job.monitor)
	run_backup(job)
	assert check_vault(vault, expected, set()) == []


OLDER_FOLDER_CASES = ('on a pool', 'on a pool, a prune meanwhile', 'off a pool')


@pytest.mark.parametrize('case', OLDER_FOLDER_CASES)
def test_on_a_pool_the_scan_keeps_a_list_below_the_oldest_whose_folder_does_not_show(job, request, root_records, case):
	# FAILS: on ad102d6 [on a pool] the scan deletes V0's change list, whose number is below the oldest committed version that shows, as what
	# a cut prune leaves, while a disk out of the pool's list hides V0's folder (a folder wholly on one disk, as a create policy that keeps
	# paths places it), so once the disk is listed again V0's folder has no list and every attempt is refused ('... has no change list, and
	# only one, at the number after the newest version, can be a backup cut off') until a person moves it out. Q79 (a), the user's answer,
	# 2026-12-14: on a mergerfs pool the scan keeps such a list, listed as nothing, and the attempt goes on (V3 committed meanwhile); with the
	# folder shown again the scan lists V0 to V3 and every version reads whole (the oracle)
	# the two other cases are pins (this test's FAILS is the first case's; the plan's rule asks them named): [on a pool, a prune meanwhile] and
	# [off a pool] pass on ad102d6 as they do here, in what they do and refuse (the way-out texts asserted below, in the pool case, are the wave's, which ad102d6 lacks)
	# pin: [on a pool, a prune meanwhile] passes on ad102d6 and here, the state the first-look entry says stays: a prune meanwhile (Keep N
	# Versions at 2) removes V1, the oldest version that shows, into which V0's links lead, so with V0's folder shown again the scan refuses
	# the vault (here for the gap between V0 and V2, on ad102d6 for V0's deleted list), nothing in it removed, until a person moves V0's folder
	# and its list out of the job vault, keeping them; the job then goes on
	# pin: [off a pool] passes on ad102d6 and here: nothing hides entries off a pool, so such a list is what a cut prune leaves, and the scan
	# deletes it, as before
	vault = job.job_vault
	pooled = case != 'off a pool'
	if pooled:
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
	expected = two_versions(job)
	a_change_backed_up(job, expected, 2)
	v0 = os.path.basename(folder_of(job, 0))
	listed = list_of(job, 0)
	hidden = move_out(job, lambda name: name == v0)
	assert rv.PoolGuard([vault]).covers(vault) == pooled and os.path.isfile(os.path.join(vault, listed))
	assert list(rv.get_vault_info(vault).vault_info_dict) == [1, 2]
	if case != 'on a pool, a prune meanwhile':
		assert os.path.isfile(os.path.join(vault, listed)) == pooled
	put_text(job.monitor, 'c.txt', 'changed in 3')
	expected[3] = snapshot_tree(job.monitor)
	committed = run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')]), keep_n_versions=2 if case == 'on a pool, a prune meanwhile' else 0)
	assert [version_number(os.path.basename(path)) for path in committed] == ([2, 3] if case == 'on a pool, a prune meanwhile' else [1, 2, 3])
	if case == 'off a pool':
		assert list(rv.get_vault_info(vault).vault_info_dict) == [1, 2, 3]
		assert check_vault(vault, {number: expected[number] for number in (1, 2, 3)}, set()) == []
		return
	move_back(job, hidden)
	if case == 'on a pool':
		assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3]
		assert check_vault(vault, expected, set()) == []
		return
	before = sorted(os.listdir(vault))
	kept_v0 = untouched(folder_of(job, 0))
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert not refused.value.permanent
	# the text gives the way out the test takes below (final review, Task 26's item 2): the versions below the gap, kept
	assert refused.value.reason == (f'versions are missing in {vault} between the committed versions 0 and 3, of which 3 are there. List every disk of '
		'the pool first, as one out of its list can hide a version; if it is still refused, move the versions numbered below 1 (their folders and '
		'change lists) out of the job vault, keeping them, and the next attempt goes on, or names what is next')
	assert sorted(os.listdir(vault)) == before and untouched(folder_of(job, 0)) == kept_v0
	# the way out: V0's folder and, where it shows, its list moved out of the job vault, keeping them
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	for name in os.listdir(vault):
		if name == v0 or name == listed:
			shutil.move(os.path.join(vault, name), os.path.join(kept, name))
	a_change_backed_up(job, expected, 4)
	assert os.path.isdir(os.path.join(kept, v0)) and check_vault(vault, {number: expected[number] for number in (2, 3, 4)}, set()) == []


def no_version_folder_with_lists_on_a_pool(job_vault, privates=(), one=False):
	"""
	The refusal, on a mergerfs pool, of a vault whose listing shows change lists and no version folder, with no vault database (Q79 (a), the
	user's answer, 2026-12-14). privates, the names of the marked private folders that hold a whole list (round 0.56.2, Task 1b: the same
	text, one parenthesis naming them, as a person listing the job vault would not see a folder whose name begins with a dot); none for Q79's
	own state, whose words do not change but for the order of the way out's pair and the words joining it (Task 1b's last re-read, in Task 3's
	first commit): a file at the database's path that is no database first, then the change lists, since with the lists out first the next
	attempt's open would discard that file; and its closing clause, 'and the next attempt goes on, or names what is next' from round 0.56.2,
	where 0.56.1's said 'which lets the job start at V0'. one: the vault shows exactly one list in all (round 0.56.2: a count, a plural and
	"it" or "them" follow the number of lists shown): "holds a change list", "(in the private folder X)" where it is private, "its change
	list" and "keeping it"; else (as 0.56.1 for any number) "holds change lists", "(one in the private folder X)" and "keeping them".
	"""
	where = ''
	if privates:
		where = (f' ({"" if one else "one "}in the private folder {privates[0]})' if len(privates) == 1
			else f' (one in each of the private folders {", ".join(privates)})')
	return (f'change lists with no version folder on a pool: {job_vault} is on a mergerfs pool and holds {"a change list" if one else "change lists"}{where} but no version folder '
		"and no vault database, which a disk out of the pool's list can hide. Nothing in the vault is changed. List every disk of the pool; if "
		f'it is still refused with every disk listed, move a file at {os.path.join(job_vault, MANIFEST)} that is no database first, then its '
		f'change list{"" if one else "s"}, out of the job vault, keeping {"it" if one else "them"} (restart reverberator too, if it has made or listed versions in this vault since it '
		'started), and the next attempt goes on, or names what is next')


LISTS_ONLY_CASES = ('staging hidden', 'staging showing', 'the versions gone for good')


@pytest.mark.parametrize('case', LISTS_ONLY_CASES)
def test_a_pool_vault_showing_change_lists_and_no_version_folder_or_database_is_refused_before_any_open(job, fake_pool, root_records, case):
	# FAILS: on ad102d6 the layout check reads such a vault (no version folder), so the open of the vault database makes an empty one on a
	# listed disk where none showed, and only then does the scan refuse the lists ('<list> in <job vault> names no folder there, and is not
	# below the oldest committed version'), at both doors: two databases once the disk that hid the version folders and the database is listed
	# again (Task 1's last round, run in the container). Q79 (a), the user's answer, 2026-12-14: on a mergerfs pool with no vault database, a
	# vault whose listing shows a change list and no version folder is refused before any open with a line of its own, twice at both doors,
	# nothing written (no database or journal made on any disk, no staging made: untouched()), with staging hidden (every version folder,
	# the database, staging and the link on the disk out, the lists showing) or showing. The way out, run before the line was written: every
	# disk listed again, the job backs up on the vault as it was, with one database; [the versions gone for good] still refused with every
	# disk listed, the change lists moved out of the job vault, keeping them, and the job starts at V0
	vault = job.job_vault
	fake_pool.add(job.vault, ['a', 'b'])
	expected = two_versions(job)
	staging_out = case != 'staging showing'
	hidden = move_out(job, lambda name: rv.is_version_folder_name(name) or name.startswith(MANIFEST) or name == 'current_version'
		or (name == rv.STAGING_NAME and staging_out))
	lists = sorted(name for name in os.listdir(vault) if name.startswith('V'))
	assert len(lists) == 2 and rv.PoolGuard([vault]).covers(vault)
	assert os.path.lexists(rv.staging_path(vault)) != staging_out
	if case == 'the versions gone for good':
		shutil.rmtree(hidden)
	refused_at_both_doors(job, no_version_folder_with_lists_on_a_pool(vault))
	assert not [name for name in os.listdir(vault) if name.startswith(MANIFEST)]
	if case != 'the versions gone for good':
		assert sorted(name for name in os.listdir(hidden) if name.startswith(MANIFEST)) == [MANIFEST, MANIFEST + '-journal']
		move_back(job, hidden)
		a_change_backed_up(job, expected, 2)
		assert check_vault(vault, expected, set()) == []
		assert sorted(name for name in os.listdir(vault) if name.startswith(MANIFEST)) == [MANIFEST, MANIFEST + '-journal']
		return
	# the way out the line gives, every disk listed and the versions gone for good: the change lists moved out, keeping them
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	for name in lists:
		shutil.move(os.path.join(vault, name), os.path.join(kept, name))
	put_text(job.monitor, 'c.txt', 'changed')
	want = snapshot_tree(job.monitor)
	run_backup(job)
	assert os.path.isdir(folder_of(job, 0)) and check_vault(vault, {0: want}, set()) == [] and sorted(os.listdir(kept)) == lists


def test_a_pool_vault_showing_only_a_change_list_whose_name_does_not_parse_is_refused_too(job, fake_pool, root_records):
	# FAILS (Task 26's review, c1 F2): layout_refusal() judged a list by the whole of its name, which change_list_record() reads, while
	# read_job_vault() owns a list by its start before it reads the rest (and keeps one it cannot read): a list named
	# V0--<stamp>--<not a record> escaped the refusal, so the open made a database on a listed disk beside the lists a disk out hides. Now the
	# name's start decides, as the scan's does: the same refusal, nothing written
	vault = job.job_vault
	fake_pool.add(job.vault, ['a', 'b'])
	os.makedirs(vault)
	open(os.path.join(vault, 'V0--2021-01-01_00-00-00_-0800--not a record'), 'x').close()
	assert rv.PoolGuard([vault]).covers(vault)
	refused_at_both_doors(job, no_version_folder_with_lists_on_a_pool(vault, one=True))
	assert not [name for name in os.listdir(vault) if name.startswith(MANIFEST)]


@pytest.mark.parametrize('kind, refused', [('a file', True), ('a folder whose record parses', True), ('a folder whose record does not parse', False)])
def test_a_pool_vault_with_an_entry_named_like_a_change_list_is_refused_unless_it_is_a_folder_the_scan_leaves_alone(tmp_path, kind, refused):
	# FAILS [a folder whose record does not parse] (the wave's re-review, c3 F2): layout_refusal() took any entry named V<n>--<stamp>--... for a
	# change list by its name's start, a folder included, while read_job_vault() leaves a folder alone where the record after the stamp does not
	# read (a user's folder named V...--..., which claims nothing: 'elif is_dir: continue'), so a job vault on a pool holding only such a folder
	# (no database, no version folder) was refused at every attempt, with a text that tells the operator to move out change lists there are
	# none of. A file counts by its name's start, as read_job_vault() keeps a list whose name does not read, and so does a folder whose record
	# reads, which the scan refuses as no regular file. Asked as the daemon asks on a pool with no database; nothing is written
	vault = str(tmp_path)
	record = '1_B-1_ino' + rv.CONTENT_FILE_EXTENSION_NAME if kind == 'a folder whose record parses' else 'not a record'
	name = os.path.join(vault, f'V0--2021-01-01_00-00-00_-0800--{record}')
	if kind == 'a file':
		open(name, 'x').close()
	else:
		os.mkdir(name)
	answer = rv.layout_refusal(vault, None, False, pool=True)
	assert answer == ((no_version_folder_with_lists_on_a_pool(vault, one=True), False) if refused else (None, False))
	assert os.listdir(vault) == [os.path.basename(name)]


@pytest.mark.parametrize('pooled', [True, False], ids=['on a pool', 'off a pool'])
def test_a_file_that_is_no_database_is_no_database_on_a_pool(job, request, root_records, pooled):
	# FAILS: on 93dd30f [on a pool] the file counts as the database ((None, False, True)), so with the newest version's list on a disk out of
	# the pool's list the daemon reads the vault: the open discards the file and makes an empty database, and the scan takes the newest
	# version's folder, whose list shows nowhere, for a cut batch's tree and rolls it forward over what it committed (no refusal, 'DID NOT
	# RAISE VaultScanError'). Spec 1.1 step 6 and recorded_layout(): on a pool a file that is no database (or malformed) counts as none, so the
	# fifth text is given, twice, at both doors, the file kept, nothing written; with every disk listed it is still refused, the way out being
	# the fifth text's own: the file moved aside, keeping it, and an empty file in its place (an empty file answers that it records nothing,
	# and counts as the database). The text said only 'make an empty file <path>' before this round's wording, and a touch of the damaged
	# file leaves its bytes: still refused
	# pin: [off a pool] passes on 93dd30f and here: nothing hides entries there, so the file counts as there, as before, and the layout check
	# lets the vault through, nothing written (the scan after it is not run: its open of the database discards a file that is no database)
	vault = job.job_vault
	database = os.path.join(vault, MANIFEST)
	junk = b'this is no database' * 200
	if pooled:
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
	expected = two_versions(job)
	newest = os.path.basename(folder_of(job, 1))
	hidden = move_out(job, lambda name: name.startswith(newest + '--'))
	with open(database, 'wb') as f:
		f.write(junk)
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	assert rv.recorded_layout(vault) == (None, False, True)
	if not pooled:
		before = untouched(vault)
		assert rv.check_vault_layout(vault, None, rv.PoolGuard([vault])) is None
		assert untouched(vault) == before
		return
	refused_at_both_doors(job, no_database_on_a_pool(vault))
	with open(database, 'rb') as f:
		assert f.read() == junk
	assert rv.recorded_layout(vault, True) == (None, False, False)
	move_back(job, hidden)
	refused_at_both_doors(job, no_database_on_a_pool(vault))
	# the way out the text gives: the file moved aside, keeping it, and an empty file in its place
	aside = os.path.join(job.root, 'kept file')
	shutil.move(database, aside)
	open(database, 'x').close()
	assert rv.recorded_layout(vault, True) == (None, False, True)
	# the attempt over an emptied database starts with the full comparison, as every attempt does
	put_text(job.monitor, 'c.txt', 'changed in 2')
	expected[2] = snapshot_tree(job.monitor)
	run_backup(job)
	assert check_vault(vault, expected, set()) == []
	with open(aside, 'rb') as f:
		assert f.read() == junk


def cut_first_backup_after_its_commit(job, monkeypatch, name='swap_current_version'):
	"""The first backup committed by the manifest, then a kill as rv.<name> is called: V0 is the vault's only version, its list in a private folder."""
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, name, cut)
		with pytest.raises(Cut):
			run_backup(job)


@pytest.mark.parametrize('pooled, one_version', [(True, False), (False, False), (True, True), (False, True)],
	ids=['on a pool', 'off a pool', 'on a pool, one version', 'off a pool, one version'])
def test_a_commit_whose_change_list_is_gone_for_good_is_refused_with_the_advice_for_where_it_is(job, request, root_records, monkeypatch, pooled, one_version):
	# The database names the version, whose folder shows, and no private folder holds its list (each removed): T-A (round 0.56.1, spec 1.1
	# step 1), on a pool and off one [Q89 (a): the daemon makes no list]. On a mergerfs pool the text names the pool's list first, as a disk
	# out of it since before the daemon's first look does not come back by itself; off one it says 'If it is gone for good'. Its step, an
	# empty file at the list's own name (the name the version's rows give, tree_totals()'s, which the commit gave it: the text prints the
	# path), keeps the version as it was committed, with 0 rows, a lone V0 too: the next attempt reads it, the link moved forward and the
	# previous list renamed by the scan where the cut came before them, and the next backup commits after it, every version exact.
	# Rewritten from round 0.56's text ('is not there, nor in a private folder', the database aside and an empty file in its place), whose
	# step rolled the version forward from the tree as it was then (P1), or moved a lone V0 out of the job vault
	vault = job.job_vault
	if pooled:
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
	if one_version:
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(job.monitor)}
		cut_first_backup_after_its_commit(job, monkeypatch, 'place_change_list')
		number = 0
	else:
		expected = two_versions(job)
		put_text(job.monitor, 'b/y.txt', 'changed in 2')
		expected[2] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'b/y.txt', 'modify')]))
		expected[3] = commit_cut_at(job, monkeypatch, 'swap_current_version')
		number = 3
	[name] = [listed for private in privates(job) for listed in os.listdir(os.path.join(vault, private))]
	for private in privates(job):
		shutil.rmtree(os.path.join(vault, private))
	rv.VAULTS_WITH_VERSIONS.clear()
	named = os.path.basename(folder_of(job, number))
	assert list_of(job, number) is None
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason == not_at_its_name(vault, named, name, pooled) and not refused.value.permanent
	open(os.path.join(vault, name), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == list(range(number + 1)) and info.tree is None
	assert os.readlink(os.path.join(vault, 'current_version')) == named
	assert check_vault(vault, expected, set()) == []
	put_text(job.monitor, 'c.txt', 'changed after')
	expected[number + 1] = snapshot_tree(job.monitor)
	run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')]))
	assert check_vault(vault, expected, set()) == []


V0_FOLDER, V1_FOLDER, V3_FOLDER = 'V0--2021-01-01_00-00-00_-0800', 'V1--2021-01-02_00-00-00_-0800', 'V3--2021-01-03_00-00-00_-0800'


@pytest.mark.parametrize('pooled', [False, True], ids=['off a pool', 'on a pool'])
@pytest.mark.parametrize('orphans', [[V0_FOLDER], [V0_FOLDER, V1_FOLDER], []], ids=['a lone V0', 'two folders', 'none'])
def test_the_advice_where_the_named_version_does_not_show_gives_every_folder_the_next_scan_would_refuse_out(tmp_path, pooled, orphans):
	# The database names V3, whose folder does not show: T-B (round 0.56.1, spec 1.1 step 2). With no committed version showing, each folder
	# with no list that shows is named '(no change list)' and moved out with the database, keeping them (on a pool an empty file is made at
	# the database's path), and the job starts at V0: an empty database would have the next scan take a lone V0 for a first backup's cut and
	# remove it (test_an_empty_database_over_the_only_version_removes_it), and refuse two. With V2 showing, the folders with no list that the
	# next scan's count rule would refuse (all of two or more, or the one that is not V3) are named first, with the count rule's reason
	# (moved_strays()), and moved out, keeping them (as 0.56 did), and the job goes on from V2, which reads short wherever it
	# led into V3. Rewritten from round 0.56's text, 'the only version there' moved out with the database aside; its rows with the named
	# folder among those that show are T-A's states now, tested by round 0.56.1's tests 1 and 2 on real vaults. A stand-in manifest and a
	# listing: the text is all this checks
	named = V3_FOLDER
	class Manifest:
		def recorded_version(self):
			return named
	vault = str(tmp_path)
	shown = rv.VaultListing([], {}, [os.path.join(vault, name) for name in orphans], [], [], [])
	with pytest.raises(rv.VaultScanError) as refused:
		rv.finish_r_commit(vault, Manifest(), shown, pooled)
	assert refused.value.reason == folder_not_shown(vault, named, pooled, listless=orphans), refused.value.reason
	assert refused.value.reason.endswith(', and the next attempt goes on, or names what is next')
	# V2 shows with its list, so the one after the newest is V3
	with_versions = rv.VaultListing([2], {}, [os.path.join(vault, name) for name in orphans], [], [], [])
	with pytest.raises(rv.VaultScanError) as refused:
		rv.finish_r_commit(vault, Manifest(), with_versions, pooled)
	assert refused.value.reason == folder_not_shown(vault, named, pooled, strays=orphans), refused.value.reason


@pytest.mark.parametrize('pooled', [False, True], ids=['off a pool', 'on a pool'])
def test_t_b_does_not_name_the_one_folder_with_no_list_that_a_cut_backup_can_be(tmp_path, pooled):
	# The database names V4, whose folder does not show; V2 shows, and V3, the one after it, has no list: the scan's count rule takes it
	# for a backup cut off (read_job_vault_r()), so T-B does not name it. A second folder with no list beside it is another matter: both
	# are then refused, and both named, V3 among them, whose number is the one after V2: the reason the step gives for several is the count
	# rule's, which holds for V3 too, not that none of them is the number after the newest (the final review's second look).
	# FAILS: 6e68a72 names neither, so the second row fails there (its text has no 'move V0 ... out of the job vault'); on 93e5b1f the second row
	# fails first at the loop's equality (2197: the helper has the new clause; 93e5b1f's, 'none is the number after the newest version once this step is done', is untrue of V3), and the last two assertions pin it literally.
	# pin: the first row, which 6e68a72 also gives (the count rule's one exception stays unnamed)
	class Manifest:
		def recorded_version(self):
			return 'V4--2021-01-04_00-00-00_-0800'
	vault = str(tmp_path)
	cut = 'V3--2021-01-03_00-00-00_-0800'
	for orphans, strays in (([cut], []), ([V0_FOLDER, cut], [V0_FOLDER, cut])):
		with pytest.raises(rv.VaultScanError) as refused:
			rv.finish_r_commit(vault, Manifest(), rv.VaultListing([2], {}, [os.path.join(vault, name) for name in orphans], [], [], []), pooled)
		assert refused.value.reason == folder_not_shown(vault, 'V4--2021-01-04_00-00-00_-0800', pooled, strays=strays), refused.value.reason
	# the second row's text, literally (the helper mirrors the code): V3 is moved out for the count, and the text does not say it is not the
	# number after the newest
	assert f'move {V0_FOLDER}, {cut} (none has a change list, and of two or more such folders the scan takes none for a backup cut off) out' in refused.value.reason
	assert 'none is the number after' not in refused.value.reason


# ---- round 0.56.1, spec 1.1 steps 1 and 2: the named version's list placed by its name, T-A and T-B

def cut_third_batch(job, events=(('a/x.txt', 'changed in 3'),), at='place_change_list', after=False, database_aside=None, aside_after=1):
	"""
	V0 to V2 (two_versions(), then b/y.txt changed in V2), then V3, which writes each (rel, text) of events (a modify, or a create where rel
	is new), committed by the vault database and cut as rv.<at> is called (place_change_list(), past current_version's swap and V2's list's
	rename; swap_current_version(), before both): its list is in its private folder. With after, the cut comes as rv.<at> returns instead
	(prepare_change_list(): the list at its name in its private folder, before the commit point, the database naming V2). With
	database_aside, the vault database is copied to that path once the version numbered aside_after (1 or 2) is committed (it names that
	version there: an older database to put back). What each version holds, and that list's name, the one its rows give (change_list_path()
	of tree_totals(), as the commit names it).
	"""
	expected = two_versions(job)
	if database_aside is not None and aside_after == 1:
		shutil.copyfile(os.path.join(job.job_vault, MANIFEST), database_aside)
	put_text(job.monitor, 'b/y.txt', 'changed in 2')
	expected[2] = snapshot_tree(job.monitor)
	run_backup(job, OrderedDict([event_entry(job, 'b/y.txt', 'modify')]))
	if database_aside is not None and aside_after == 2:
		shutil.copyfile(os.path.join(job.job_vault, MANIFEST), database_aside)
	raw = []
	for rel, text in events:
		raw.append((False, 'modify' if os.path.lexists(os.path.join(job.monitor, rel)) else 'create', rel, None))
		put_text(job.monitor, rel, text)
	expected[3] = snapshot_tree(job.monitor)
	real = getattr(rv, at)
	def cut(*args, **kwargs):
		if after:
			real(*args, **kwargs)
		raise Cut()
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv, at, cut)
		with pytest.raises(Cut):
			backup_events(job, raw, **KEPT)
	[private] = privates(job)
	[name] = os.listdir(os.path.join(job.job_vault, private))
	return expected, name


def moved_privates(privates):
	"""
	The entries of a step's list of what to move out that name the private folders (round 0.56.2, fix round 1: first, before the folders they
	hold a list of); privates, {the private folder's name: the names of the folders with no change list whose list it holds}.
	"""
	return ''.join(f'{name} ({"a change list" if len(folders) == 1 else "change lists"} of {", ".join(folders)}), ' for name, folders in (privates or {}).items())


def moved_strays(strays, privates=None):
	"""
	The clause of T-A's and T-B's step that moves the folders with no change list the next scan would refuse (strays, their names) out first;
	privates, the private folders holding a change list of one of them (moved_privates()), moved out with them, named first (round 0.56.2).
	"""
	if not strays:
		return ''
	one = len(strays) == 1
	clause = ('it has no change list, and it is not the number after the newest version once this step is done' if one
		else 'none has a change list, and of two or more such folders the scan takes none for a backup cut off')
	return f' move {moved_privates(privates)}{", ".join(strays)} ({clause}) out of the job vault, keeping {"it" if one and not privates else "them"}, and'


def not_at_its_name(vault, named, name, pooled, earlier=(), strays=(), stray_privates=None):
	"""
	T-A: the refusal of a version the database names whose folder shows and whose list is at its name nowhere; earlier, the private folders
	holding a list of it under another name, moved out before the empty file (Task 4's leftovers, Q2: once it is made T-A no longer stands,
	and the next scan removes the private folders by their name, on a pool too: the version is listed then, so what they hold is another
	attempt's list beside it, not a list whose folder does not show, which a pool's scan keeps and refuses); strays, the names of the other folders with no change list that the next
	scan's count rule would refuse once the empty file is made; stray_privates, the private folders holding a change list of a stray, each
	with the strays whose list it holds (moved_privates()).
	"""
	step = ("A disk out of the pool's list can hide it: list every disk of the pool; if it is still refused with every disk listed," if pooled
		else 'If it is gone for good,')
	others = ''
	if len(earlier) == 1:
		others = f" move {earlier[0]} (a list of {named} under another name, an earlier attempt's) out of the job vault, keeping it, and"
	elif earlier:
		others = f" move {', '.join(earlier)} (lists of {named} under other names, earlier attempts') out of the job vault, keeping them, and"
	return (f'the manifest of {vault} records {named} as committed, but its change list is not at its name, {name}, in the job vault or in a '
		f'private folder. {step}{moved_strays(strays, stray_privates)}{others} make an empty file {os.path.join(vault, name)} (history then shows '
		f'of {named} only what the version folders tell), and the next attempt goes on, or names what is next')


def test_the_named_list_is_placed_by_its_name_whatever_the_number(r_job, root_records, capsys):
	# FAILS: 0.56 looks in the private folders only at newest+1 and refuses 'not there, nor in a private folder' (P2), here where V2 was
	# removed by hand so the named V3 is not the one after the newest listed version (V1). V0..V2, V3's commit cut at place_change_list,
	# V2 removed by hand (its folder and its list): get_vault_info() places V3's list at its name, by the commit's own steps (current_version,
	# the previous list's rename, which finds V2's list gone, the placement), so no private folder is left and none is removed as garbage;
	# the listing read again then raises the gap line ('versions are missing in ... between the committed versions 0 and 3'). Its way out
	# followed (V0 and V1 moved out, keeping them): V3 exact (check_vault), the next backup commits V4, exact
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	os.remove(os.path.join(vault, list_of(r_job, 2)))
	shutil.rmtree(folder_of(r_job, 2))
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason.startswith(f'versions are missing in {vault} between the committed versions 0 and 3'), refused.value.reason
	assert list_of(r_job, 3) == name and not privates(r_job)
	assert os.readlink(os.path.join(vault, 'current_version')) == os.path.basename(folder_of(r_job, 3))
	assert 'Removing unfinished change list' not in capsys.readouterr().out
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	for number in (0, 1):
		for entry in (list_of(r_job, number), os.path.basename(folder_of(r_job, number))):
			shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	assert list(rv.get_vault_info(vault).vault_info_dict) == [3]
	assert check_vault(vault, {3: expected[3]}, set()) == []
	put_text(r_job.monitor, 'c.txt', 'changed in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
	assert check_vault(vault, {3: expected[3], 4: expected[4]}, set()) == []


@pytest.mark.parametrize('order', ['own_first', 'other_first'])
def test_of_two_private_lists_the_one_at_the_named_versions_name_is_placed(r_job, root_records, monkeypatch, capsys, order):
	# FAILS: [other_first] 0.56 places the list under the other record, the first in scandir's order (reasoned: unplaced_change_list() takes
	# the first name in the first private folder that reads as one of V3's lists), so V3's list gets the other's name and size.
	# pin: [own_first] 0.56 takes the first too, which is V3's own here.
	# V3's commit cut at place_change_list; a second private folder holds a list of V3 under another record (an earlier attempt's, its
	# bytes V3's). A scandir stand-in on the job vault forces the two private folders' order (mkdtemp's names are random). The list at
	# change_list_path(V3, *tree_totals()), the name the commit gave it, placed; the other folder removed ('Removing unfinished change
	# list'); V3 exact
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[own] = privates(r_job)
	other = rv.CHANGE_LIST_FOLDER_PREFIX + 'earlier'
	other_name = os.path.basename(rv.change_list_path(folder_of(r_job, 3), 1, 1))
	assert other_name != name
	os.mkdir(os.path.join(vault, other))
	shutil.copyfile(os.path.join(vault, own, name), os.path.join(vault, other, other_name))
	first = own if order == 'own_first' else other
	real_scandir = os.scandir
	calls = []

	class Listed(list):
		"""What os.scandir() gives, its entries in the order given, read as an iterator and as a context manager."""
		def __enter__(self):
			return self

		def __exit__(self, *exc):
			return False

		def close(self):
			pass

	def scandir(path='.'):
		if not isinstance(path, int) and os.path.abspath(os.fspath(path)) == os.path.abspath(vault):
			calls.append(path)
			with real_scandir(path) as listed:
				entries = list(listed)
			return Listed(sorted(entries, key=lambda entry: entry.name != first))
		return real_scandir(path)
	monkeypatch.setattr(rv.os, 'scandir', scandir)
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	monkeypatch.setattr(rv.os, 'scandir', real_scandir)
	assert calls
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
	assert list_of(r_job, 3) == name and not privates(r_job)
	assert f'Removing unfinished change list: {os.path.join(vault, other)}' in capsys.readouterr().out
	assert check_vault(vault, expected, set()) == []


def test_a_private_list_of_the_named_version_under_another_record_is_named_and_kept(r_job, root_records, capsys):
	# FAILS: 0.56 places it under its own record (read: unplaced_change_list() takes any name that reads as one of V3's lists), so V3's list
	# gets that record's size and inodes, and no refusal is raised. V3's commit cut at place_change_list, its private list then renamed
	# to another record: VaultScanError, T-A naming the exact list name and that private folder as an earlier attempt's; the folder still
	# there; renamed by the test to the exact name: placed, V3 exact
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	named = os.path.basename(folder_of(r_job, 3))
	other = os.path.basename(rv.change_list_path(folder_of(r_job, 3), 1, 1))
	os.rename(os.path.join(vault, private, name), os.path.join(vault, private, other))
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason == not_at_its_name(vault, named, name, False, [private]) and not refused.value.permanent
	assert privates(r_job) == [private] and os.listdir(os.path.join(vault, private)) == [other]
	assert list_of(r_job, 3) is None and 'Removing' not in capsys.readouterr().out
	os.rename(os.path.join(vault, private, other), os.path.join(vault, private, name))
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and list_of(r_job, 3) == name and not privates(r_job)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('name', ['by_the_rows', 'by_lengths', 'neither'])
def test_a_commit_cut_before_its_list_is_placed_is_finished_by_either_name(r_job, root_records, monkeypatch, name):
	# FAILS: no version is kept but the newest, as the limit counts the sparse file's 64 MiB; with the column and without the second name
	# [by_lengths] is refused with T-A. Round 0.56.3 (spec D9): V3's batch, at a limit of 40 MiB, looks at a sparse file's copy and stores its
	# room, and its commit is cut at place_change_list. Its list is found by the name its rows give; at the name the files' lengths give,
	# as 0.56.2 names a list whose rows keep the rooms this release stored, it is placed at that name; at neither, T-A names the rows' name
	vault = r_job.job_vault
	with open(os.path.join(r_job.monitor, 'never.img'), 'wb') as f:
		f.truncate(64 << 20)
		f.seek(32 << 20)
		f.write(os.urandom(1 << 20))
	monkeypatch.setitem(KEPT, 'backup_size_limit', str(40 << 20))
	expected, by_the_rows = cut_third_batch(r_job)
	[private] = privates(r_job)
	named = folder_of(r_job, 3)
	assert sorted(number for entry in os.listdir(vault) if (number := version_number(entry)) is not None) == [0, 1, 2, 3]
	by_lengths = os.path.basename(list_named_by_lengths(r_job, named))
	assert by_lengths != by_the_rows
	held = {'by_the_rows': by_the_rows, 'by_lengths': by_lengths, 'neither': os.path.basename(rv.change_list_path(named, 1, 1))}[name]
	os.rename(os.path.join(vault, private, by_the_rows), os.path.join(vault, private, held))
	rv.VAULTS_WITH_VERSIONS.clear()
	if name == 'neither':
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		assert refused.value.reason == not_at_its_name(vault, os.path.basename(named), by_the_rows, False, [private])
		return
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and list_of(r_job, 3) == held and not privates(r_job)
	assert check_vault(vault, expected, set()) == []


def test_t_as_step_followed_in_its_order_keeps_the_earlier_attempts_list_through_a_scan_between(r_job, root_records, capsys):
	# FAILS: on d541b84 at the first refusal's text, whose step moved the earlier attempts' lists out only after its empty file ("make an
	# empty file <list>, and move <private folder> (...) out of the job vault"): once the empty file is made the version is listed, T-A no
	# longer stands, and an attempt before that move reaches the scan's removal of the private folders by their name, taking the list the
	# step says to keep (Task 4's re-review, O-1; the next attempt comes on a timer). The state of the test above (V3's commit cut at
	# place_change_list, its private list renamed to another record, off a pool): T-A names that folder before the empty file; the step
	# followed in the text's order with a scan between its two acts: the folder moved out, keeping it, then both doors refused, twice, with T-A
	# naming no other list, nothing changed; then the empty file made: V0 to V3 listed and exact, V3 with no rows, the kept folder still
	# holding its list, and the next backup's V4 exact
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	named = os.path.basename(folder_of(r_job, 3))
	other = os.path.basename(rv.change_list_path(folder_of(r_job, 3), 1, 1))
	os.rename(os.path.join(vault, private, name), os.path.join(vault, private, other))
	rv.VAULTS_WITH_VERSIONS.clear()
	text = not_at_its_name(vault, named, name, False, [private])
	assert text.endswith(f"move {private} (a list of {named} under another name, an earlier attempt's) out of the job vault, keeping it, and make "
		f'an empty file {os.path.join(vault, name)} (history then shows of {named} only what the version folders tell), and the next attempt goes on, '
		'or names what is next')
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason == text and not refused.value.permanent
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, private), os.path.join(kept, private))
	capsys.readouterr()
	refused_at_both_doors(r_job, not_at_its_name(vault, named, name, False))
	assert 'Removing' not in capsys.readouterr().out
	open(os.path.join(vault, name), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None and list_of(r_job, 3) == name
	assert os.path.getsize(os.path.join(vault, name)) == 0 and check_vault(vault, expected, set()) == []
	assert os.listdir(os.path.join(kept, private)) == [other]
	put_text(r_job.monitor, 'c.txt', 'changed in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('where', ['off_a_pool', 'stand_in_pool'])
def test_a_named_version_whose_list_is_lost_is_refused_and_its_empty_file_keeps_it(r_job, root_records, fake_pool, capsys, where):
	# FAILS: run on 0.56 (d61dc2-base2, P1, P6): its text advises the database aside, and the roll-forward then leaves V3 wrong at its
	# root, a/x.txt and new.txt. V3 changed a/x.txt and made new.txt, cut at place_change_list, its private folder removed; then a/x.txt
	# changed again and new.txt deleted. Refused at get_vault_info() and do_backup(), twice, with T-A's text exactly (the pool's clause by
	# where), nothing changed (untouched(): every entry's lstat and bytes, the database's among them) and nothing removed; an empty file at
	# the path the text names (tree_totals()'s name): versions 0 to 3 listed, V3 exact with 0 rows and the size its name records, V4 exact
	vault = r_job.job_vault
	pooled = where == 'stand_in_pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected, name = cut_third_batch(r_job, (('a/x.txt', 'changed in 3'), ('new.txt', 'new in 3')))
	[private] = privates(r_job)
	shutil.rmtree(os.path.join(vault, private))
	put_text(r_job.monitor, 'a/x.txt', 'changed in 4')
	os.remove(os.path.join(r_job.monitor, 'new.txt'))
	expected[4] = snapshot_tree(r_job.monitor)
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	named = os.path.basename(folder_of(r_job, 3))
	capsys.readouterr()
	refused_at_both_doors(r_job, not_at_its_name(vault, named, name, pooled))
	assert 'Removing' not in capsys.readouterr().out
	open(os.path.join(vault, name), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
	size, inodes = rv.change_list_record(name[len(named) + 2:])
	assert size > 0 and (info.vault_info_dict[3].size, info.vault_info_dict[3].inode) == (size, inodes)
	assert os.path.getsize(os.path.join(vault, name)) == 0
	assert check_vault(vault, {number: expected[number] for number in range(4)}, set()) == []
	# what the text says history then shows: of V3 only what its folders tell (a change, not the row's 'modified'), no line, exit 0
	write_rule(r_job)
	for rel, lines in (('a/x.txt', [f'V3  <time>  changed  {rv.show_size(12)}', f'V1  <time>  modified  {rv.show_size(12)}', f'V0  <time>  oldest kept copy  {rv.show_size(2)}']),
			('new.txt', [f'V3  <time>  created  {rv.show_size(8)}'])):
		capsys.readouterr()
		code = rv.run_command(['history', os.path.join(r_job.monitor, rel), '--rule', r_job.rule_path, '--state_dir', os.path.join(r_job.root, 'state')])
		out = capsys.readouterr()
		assert (code, out.err) == (0, ''), out.out
		assert [re.sub(r'  [^ ].*?  ', '  <time>  ', line, count=1) for line in out.out.split('\n')[1:]] == lines + [''], out.out
	run_backup(r_job, OrderedDict([event_entry(r_job, 'a/x.txt', 'modify'), event_entry(r_job, 'new.txt', 'delete')]))
	assert check_vault(vault, expected, set()) == []


def folder_not_shown(vault, named, pooled, private=(), listless=None, strays=(), stray_privates=None, listless_privates=None):
	"""
	T-B: the refusal of a version the database names whose folder does not show; private, the private folders holding a list of it;
	listless, where no version shows, the folders with no change list that show; listless_privates, the private folders holding a change list
	of one of them, each with those it holds a list of (moved_privates()), named before the folders (round 0.56.2, fix round 1); strays, where
	versions show, the names of the folders with no change list that the next scan's count rule would refuse; stray_privates, the private
	folders holding a change list of a stray, each with the strays whose list it holds.
	"""
	database = os.path.join(vault, MANIFEST)
	if pooled:
		text = (f"the manifest of {vault} records {named} as committed, but its folder does not show, which a disk out of the pool's list can "
			'hide. List every disk of the pool; if it is still refused with every disk listed,')
	else:
		text = (f'the manifest of {vault} records {named} as committed, but its folder does not show. Put it back if it was moved away; if it is '
			'gone for good,')
	moved = [f'{name} (its change list), ' for name in private] + [moved_privates(listless_privates)] + [f'{name} (no change list), ' for name in listless or ()]
	text += moved_strays(strays, stray_privates) + ' move ' + ''.join(moved) + f'{database} out of the job vault, keeping {"them" if any(moved) else "it"}'
	if pooled:
		text += f', and make an empty file at {database}'
	if listless is None:
		return text + f' (the versions that show read short wherever they led into {named}), and the next attempt goes on, or names what is next'
	return text + ', and the next attempt goes on, or names what is next'


@pytest.mark.parametrize('where', ['off_a_pool', 'stand_in_pool'])
@pytest.mark.parametrize('case', ['moved_away', 'gone_for_good', 'no_version_shows'])
def test_a_named_version_whose_folder_does_not_show_is_refused_with_t_b(r_job, root_records, fake_pool, capsys, case, where):
	# FAILS: 0.56's text says 'nor in a private folder' with the list there (P8), and where no version shows it moves the folder with no list
	# out as 'the only version there'. fake_pool.add(job.vault, ['a', 'b']) before the first backup where 'stand_in_pool', and the stand-in
	# reached asserted (rv.PoolGuard([vault]).covers(vault) == pooled, as test_a_file_that_is_no_database_is_no_database_on_a_pool does). Each case refused twice at both doors, nothing changed
	# (refused_at_both_doors()). moved_away: V3's commit cut at place_change_list, its folder moved out of the job vault: T-B naming the
	# private list, the list kept; the folder put back: placed, V3 exact. gone_for_good: the same, then its step followed (the private list
	# and the database moved out; on the pool an empty file at the database's path): versions 0 to 2 read, the next backup commits, its
	# version exact. no_version_shows (V0 with no list, the database naming V1, gone): T-B names V0 '(no change list)' and the database;
	# followed: V0 made again, exact
	vault = r_job.job_vault
	database = os.path.join(vault, MANIFEST)
	pooled = where == 'stand_in_pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	if case == 'no_version_shows':
		two_versions(r_job)
		named = os.path.basename(folder_of(r_job, 1))
		v0 = os.path.basename(folder_of(r_job, 0))
		for number in (0, 1):
			os.remove(os.path.join(vault, list_of(r_job, number)))
		shutil.rmtree(folder_of(r_job, 1))
		rv.VAULTS_WITH_VERSIONS.clear()
		assert rv.PoolGuard([vault]).covers(vault) == pooled
		refused_at_both_doors(r_job, folder_not_shown(vault, named, pooled, listless=[v0]))
		for entry in (v0, MANIFEST):
			shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
		if pooled:
			open(database, 'x').close()
		assert rv.get_vault_info(vault).vault_info_dict == {}
		put_text(r_job.monitor, 'c.txt', 'changed after')
		want = snapshot_tree(r_job.monitor)
		run_backup(r_job)
		assert check_vault(vault, {0: want}, set()) == []
		return
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	named = os.path.basename(folder_of(r_job, 3))
	shutil.move(folder_of(r_job, 3), os.path.join(kept, named))
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	refused_at_both_doors(r_job, folder_not_shown(vault, named, pooled, private=[private]))
	assert os.listdir(os.path.join(vault, private)) == [name]
	if case == 'moved_away':
		shutil.move(os.path.join(kept, named), os.path.join(vault, named))
		info = rv.get_vault_info(vault)
		assert list(info.vault_info_dict) == [0, 1, 2, 3] and list_of(r_job, 3) == name and not privates(r_job)
		assert check_vault(vault, expected, set()) == []
		return
	for entry in (private, MANIFEST):
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	if pooled:
		open(database, 'x').close()
	assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2]
	put_text(r_job.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(r_job.monitor)
	# the next V3's folder name is a later second's than the one gone, whose name V2's forward links hold, as it always is outside a test
	wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) != named.partition('--')[2], timeout=2)
	run_backup(r_job)
	assert len([name for name in os.listdir(vault) if rv.is_version_folder_name(name)]) == 4
	assert kept_versions_wrong(r_job, {3: want}) == []
	assert os.listdir(os.path.join(kept, private)) == [name]


@pytest.mark.parametrize('where', ['off_a_pool', 'stand_in_pool'])
def test_t_a_names_the_folder_with_no_list_the_next_scan_would_refuse_and_the_scan_then_goes_on(r_job, root_records, fake_pool, where):
	# FAILS: 6e68a72's T-A drops the folder, which 0.56's step named: the text has no 'move V0 (no change list, and not the version after the
	# newest one) out of the job vault' (the assertion on its exact text), and an operator who makes the empty file meets the count rule's
	# refusal of V0 next. V0 to V2, V3's commit cut at place_change_list and its private folder removed (T-A's state), V0's list then
	# removed by hand: V0 is a folder with no list, and not the one after V3 (the empty file lists V3, so the count rule's one is V4).
	# Refused at both doors, T-A naming V0 first, nothing changed (refused_at_both_doors()); the step followed (V0 moved out, kept, and the
	# empty file made): versions 1 to 3 read, V3 and the others exact, and the next backup commits V4
	vault = r_job.job_vault
	pooled = where == 'stand_in_pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	shutil.rmtree(os.path.join(vault, private))
	v0 = os.path.basename(folder_of(r_job, 0))
	os.remove(os.path.join(vault, list_of(r_job, 0)))
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	named = os.path.basename(folder_of(r_job, 3))
	refused_at_both_doors(r_job, not_at_its_name(vault, named, name, pooled, strays=[v0]))
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, v0), os.path.join(kept, v0))
	open(os.path.join(vault, name), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [1, 2, 3] and info.tree is None
	assert check_vault(vault, {number: expected[number] for number in (1, 2, 3)}, set()) == []
	put_text(r_job.monitor, 'c.txt', 'changed in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
	assert check_vault(vault, {number: expected[number] for number in (1, 2, 3, 4)}, set()) == []


@pytest.mark.parametrize('where', ['off_a_pool', 'stand_in_pool'])
def test_t_b_names_the_folder_with_no_list_the_next_scan_would_refuse_and_the_scan_then_goes_on(r_job, root_records, fake_pool, where):
	# FAILS: 6e68a72's T-B drops the folder where versions show (the assertion on its exact text lacks 'move V0 (no change list, and not the
	# version after the newest one) out of the job vault'), and an operator who follows the step meets the count rule's refusal of V0 next.
	# V0 to V2, V3's commit cut at place_change_list and its folder moved out of the job vault for good, V0's list removed by hand: V0 is a
	# folder with no list, and the one after V2 is V3. Refused at both doors, T-B naming V0 first, nothing changed; the step followed (V0, the
	# private list and the database moved out, kept; on the pool an empty file at the database's path): versions 1 and 2 listed (by number
	# only: V2 reads short where it led into the V3 gone, as T-B's text says), and the next backup commits a new V3, which is read
	vault = r_job.job_vault
	database = os.path.join(vault, MANIFEST)
	pooled = where == 'stand_in_pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	v0 = os.path.basename(folder_of(r_job, 0))
	os.remove(os.path.join(vault, list_of(r_job, 0)))
	named = os.path.basename(folder_of(r_job, 3))
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(folder_of(r_job, 3), os.path.join(kept, named))
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	refused_at_both_doors(r_job, folder_not_shown(vault, named, pooled, private=[private], strays=[v0]))
	for entry in (v0, private, MANIFEST):
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	if pooled:
		open(database, 'x').close()
	assert list(rv.get_vault_info(vault).vault_info_dict) == [1, 2]
	put_text(r_job.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(r_job.monitor)
	# the next V3's folder name is a later second's than the one gone, whose name V2's forward links hold, as it always is outside a test
	wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) != named.partition('--')[2], timeout=2)
	run_backup(r_job)
	assert sorted(version_number(entry) for entry in os.listdir(vault) if rv.is_version_folder_name(entry)) == [1, 2, 3]
	assert kept_versions_wrong(r_job, {3: want}) == []


@pytest.mark.parametrize('where', ['off_a_pool', 'stand_in_pool'])
def test_t_bs_listless_folders_name_the_private_folders_holding_a_list_of_each(r_job, root_records, fake_pool, where):
	# FAILS on 0c5003c at the exact text, first at refused_at_both_doors(): T-B's step moved each folder with no list out with no word of the
	# private folder holding its whole list (Task 4's review, M2; fix round 1), so following it (the folders and the database moved out) left
	# the list to the next scan's removal of the private folders, by their name: lost off a pool (the cut version came back with no rows), and
	# on a pool a second refusal followed, of the folder that does not show, where T-B said the job starts at V0 (both reasoned from the code
	# by the review, not run: the run on 0c5003c fails at the text). V0 to V2 committed, V0's and
	# V1's lists each moved into a private folder of the write's mark (WHOLE_LIST_FOLDER_PREFIX + 'v0', 'v1'), V2's folder and list removed
	# (the database names V2, whose folder does not show; no version shows, V0 and V1 are folders with no list: the shape of the 'no_version_shows'
	# case, with the lists waiting). [stand_in_pool] the vault on the stand-in pool (asserted reached). Refused at both doors, twice, nothing
	# changed, the text naming each private folder with the folder whose list it holds, before the folders and the database (the plural forms
	# pinned literally below); the step followed in the text's order, a scan (both doors) between the private folders' move and the rest (the
	# folders still show, so T-B stands, naming no private folder: nothing removed); the folders and the database moved out (on the pool, an empty
	# file at the database's path): the job starts at V0, exact. The kept lists are the step's own moves of them: no scan reaches the kept
	# folders, so no byte compare of them here
	vault = r_job.job_vault
	database = os.path.join(vault, MANIFEST)
	pooled = where == 'stand_in_pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	named = os.path.basename(folder_of(r_job, 2))
	listless = [os.path.basename(folder_of(r_job, number)) for number in (0, 1)]
	held = {}
	for number, folder in enumerate(listless):
		private = rv.WHOLE_LIST_FOLDER_PREFIX + f'v{number}'
		os.mkdir(os.path.join(vault, private))
		listed = list_of(r_job, number)
		os.rename(os.path.join(vault, listed), os.path.join(vault, private, listed))
		held[private] = [folder]
	os.remove(os.path.join(vault, list_of(r_job, 2)))
	shutil.rmtree(folder_of(r_job, 2))
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	text = folder_not_shown(vault, named, pooled, listless=listless, listless_privates=held)
	first, second = held
	assert f' move {first} (a change list of {listless[0]}), {second} (a change list of {listless[1]}), {listless[0]} (no change list), {listless[1]} (no change list), {database} out of the job vault, keeping them' in text
	refused_at_both_doors(r_job, text)
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	for entry in held:
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	refused_at_both_doors(r_job, folder_not_shown(vault, named, pooled, listless=listless))
	for entry in (*listless, MANIFEST):
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	if pooled:
		open(database, 'x').close()
	assert rv.get_vault_info(vault).vault_info_dict == {}
	put_text(r_job.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert check_vault(vault, {0: want}, set()) == []


@pytest.mark.parametrize('strays', ['one_stray', 'two_strays'])
@pytest.mark.parametrize('refusal', ['t_a', 't_b'])
def test_t_a_and_t_bs_stray_clause_names_the_private_folders_holding_a_list_of_each_stray(r_job, root_records, refusal, strays):
	# FAILS: 0.56.1's clause names no private folder, so the step followed leaves V0's list to the next scan's removal (as on 4e40d92,
	# Task 4's parent: the assertion on the exact text); on 0c5003c it names them after the folders ("keeping it, and with it <folder>,
	# which holds a change list of it"), so a retry between the step's two moves, with the folder gone and the private folder there, would
	# be refused by the refusal's own text still (T-A's and T-B's own refusal stands until the empty file is made or the database moved: it
	# removes nothing), where the same order in the fourth text's and the count rule's steps lets that retry remove the folder by its name
	# and the list with it (Astra's third point; fix round 1: the private folders first, each with the stray it holds a list of; the
	# 'FAILS on 0c5003c' holds through the text). Spec 2, T-A's and T-B's stray clause: the states of
	# test_t_a_names_the_folder_with_no_list_the_next_scan_would_refuse_and_the_scan_then_goes_on and its T-B twin, off a pool, V0's list moved into a new private folder of the write's mark (WHOLE_LIST_FOLDER_PREFIX + 'v0') in
	# place of removed by hand, so V0 is a folder with no list whose whole list waits; [two_strays] V1's too (WHOLE_LIST_FOLDER_PREFIX + 'v1'):
	# of two or more folders with no list every one is refused, and the text's plural forms are pinned. [t_a] V3's commit cut at
	# place_change_list and its private folder removed; [t_b] V3's folder moved out of the job vault for good. Refused at both doors, nothing
	# changed, the stray clause naming that private folder (those, in the order of the strays) before V0 (and V1); the step followed in the text's
	# order (the private folders and V0 (V1) moved out, kept, and [t_a] the empty file made, [t_b] V3's private folder and the database moved out
	# too): the next scan goes on ([t_a] versions 1 to 3, exact, [two_strays] 2 and 3; [t_b] 1 and 2, [two_strays] 2 alone, and the next backup's
	# V3 exact). The kept lists are the step's own moves of them: no scan reaches the kept folders, so no byte compare of them here
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	numbers = [0, 1] if strays == 'two_strays' else [0]
	folders = {number: os.path.basename(folder_of(r_job, number)) for number in numbers}
	held = {}
	for number in numbers:
		held[rv.WHOLE_LIST_FOLDER_PREFIX + f'v{number}'] = folders[number]
		os.mkdir(os.path.join(vault, rv.WHOLE_LIST_FOLDER_PREFIX + f'v{number}'))
		listed = list_of(r_job, number)
		os.rename(os.path.join(vault, listed), os.path.join(vault, rv.WHOLE_LIST_FOLDER_PREFIX + f'v{number}', listed))
	named = os.path.basename(folder_of(r_job, 3))
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	stray_privates = {private_name: [folder] for private_name, folder in held.items()}
	if refusal == 't_a':
		shutil.rmtree(os.path.join(vault, private))
		text = not_at_its_name(vault, named, name, False, strays=list(folders.values()), stray_privates=stray_privates)
	else:
		shutil.move(folder_of(r_job, 3), os.path.join(kept, named))
		text = folder_not_shown(vault, named, False, private=[private], strays=list(folders.values()), stray_privates=stray_privates)
	rv.VAULTS_WITH_VERSIONS.clear()
	refused_at_both_doors(r_job, text)
	for entry in [*held, *folders.values()]:
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	if refusal == 't_a':
		open(os.path.join(vault, name), 'x').close()
		wanted = [number for number in (1, 2, 3) if number not in numbers]
	else:
		for entry in (private, MANIFEST):
			shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
		wanted = [number for number in (1, 2) if number not in numbers]
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == wanted and info.tree is None
	if refusal == 't_a':
		assert check_vault(vault, {number: expected[number] for number in wanted}, set()) == []
	else:
		# the versions that show read short where they led into V3, gone, as T-B's text says: the next backup's version is compared, as the
		# T-B test above does, its folder a later second's than the one gone
		put_text(r_job.monitor, 'c.txt', 'changed after')
		want = snapshot_tree(r_job.monitor)
		wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) != named.partition('--')[2], timeout=2)
		run_backup(r_job)
		assert kept_versions_wrong(r_job, {3: want}) == []


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads a folder of mode 000: this runs unprivileged (the container)')
def test_a_failed_look_at_a_private_folder_is_no_absence_of_the_list(r_job, root_records, capsys):
	# FAILS on 0.56 (43c401c): its unplaced_change_list() caught every OSError, so a private folder that could not be looked into read as one
	# with no list, and the scan refused with 'its change list is not there, nor in a private folder' (round 0.56.1's T-A would say the same
	# with an empty file as the step, which would leave a version whose list is there with 0 rows); run on 43c401c, the text asserted
	# against is 0.56's ('... its change list is not there, nor in a private folder ... move .reverberator_manifest.sqlite in the job vault
	# aside'); 6e68a72 already raises, so it guards that change and passes there. Round 0.56.1 (spec 1.1 step 1): a failed look is no absence. V3's commit cut at place_change_list, its private folder (holding V3's list) made unreadable (mode 000, as uid
	# 65534 gets EACCES at the lstat of the list in it): the scan raises 'cannot finish the last commit of <job vault>: [Errno 13] ...' and
	# neither T-A nor T-B, with the folder and its list kept and nothing removed or placed; the mode restored, the next scan places the
	# list and V3 is exact
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	folder = os.path.join(vault, private)
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	os.chmod(folder, 0)
	try:
		for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(r_job)):
			with pytest.raises(rv.VaultScanError) as refused:
				door()
			assert refused.value.reason.startswith(f'cannot finish the last commit of {vault}: [Errno {errno.EACCES}]'), refused.value.reason
			# V3's folder stands with no list in place, so the line says to keep it (FAILS on a draft of round 0.56.4)
			assert refused.value.reason.endswith(rv.KEEP_CUT_FOLDER), refused.value.reason
		assert 'Removing' not in capsys.readouterr().out
	finally:
		os.chmod(folder, 0o700)
	assert privates(r_job) == [private] and os.listdir(folder) == [name] and list_of(r_job, 3) is None
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and list_of(r_job, 3) == name and not privates(r_job)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('whose', ['a_stray', 'the_named_versions'])
def test_a_list_that_names_no_folder_there_gives_its_way_out_off_a_pool(r_job, root_records, whose):
	# FAILS: 0.56's refusal off a pool ends at 'and is not below the oldest committed version', with no way out (only the pool's text gave
	# one). Round 0.56.1 (spec 1.2): off a pool it says to put the list's folder back if it was moved away and, if it is gone for good, to
	# move that list out of the job vault, keeping it, with no 'and the job goes on' (what follows depends on the list: for the named
	# version's, T-B below, and where no other version shows the scan's no-version branch); refused twice at both doors, nothing changed.
	# a_stray: a list named for V5, which no folder carries, put in the job vault by hand: moved out, the next
	# scan reads versions 0 to 2 and the next backup commits V3, every version exact. the_named_versions: V2's folder removed by hand, its
	# list left: moved out, the next attempt meets T-B, as the vault database names V2, whose folder does not show; its step followed (the
	# database moved out), versions 0 and 1 read, and the next backup commits a new V2, exact
	vault = r_job.job_vault
	expected = two_versions(r_job)
	put_text(r_job.monitor, 'b/y.txt', 'changed in 2')
	expected[2] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'b/y.txt', 'modify')]))
	named = os.path.basename(folder_of(r_job, 2))
	if whose == 'a_stray':
		listed = os.path.basename(rv.change_list_path(os.path.join(vault, f'V5--{STAMP}'), 1, 1))
		open(os.path.join(vault, listed), 'x').close()
	else:
		listed = list_of(r_job, 2)
		shutil.rmtree(folder_of(r_job, 2))
	rv.VAULTS_WITH_VERSIONS.clear()
	folder = f'V5--{STAMP}' if whose == 'a_stray' else named
	refused_at_both_doors(r_job, f'{listed} in {vault} names no folder there, and is not below the oldest committed version. Put {folder} back if '
		'it was moved away; if it is gone for good, move that list out of the job vault, keeping it')
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, listed), os.path.join(kept, listed))
	put_text(r_job.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(r_job.monitor)
	if whose == 'a_stray':
		assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2]
		run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
		assert check_vault(vault, {**expected, 3: want}, set()) == []
		return
	refused_at_both_doors(r_job, folder_not_shown(vault, named, False))
	shutil.move(os.path.join(vault, MANIFEST), os.path.join(kept, MANIFEST))
	assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1]
	# the new V2's folder name is a later second's than the one gone, whose name V1's forward links hold, as it always is outside a test
	wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) != named.partition('--')[2], timeout=2)
	run_backup(r_job)
	assert kept_versions_wrong(r_job, {2: want}) == []


# ---- round 0.56.1, spec 1.1 steps 3 and 4: a folder with no change list is finished or removed as a cut only where the records say so, and
# refused with T-C otherwise; a vault started over off a pool drops its current_version

def zero_list(folder):
	"""The name of the empty change list T-C's step asks a person to make for the version folder named folder (T-C makes none): the one change_list_path() writes for 0 bytes and 0 inodes, which T-C prints at its path in the job vault (not_vouched() joins it)."""
	return f'{folder}--0.00_B-0.00_ino.modified_contents.nsv'


def not_vouched(vault, folder, pooled, private=(), link_names_it=False, skeleton=False, tree=False):
	"""
	T-C: the refusal of the version folder named folder in vault, which has no change list and which neither the vault database nor
	current_version vouches for as a backup cut off; on a pool (pooled) current_version is read on each listed disk [Q106] (a), and the steps
	begin with listing every disk. Its variant, by the first that holds: (i) private, the paths of the lists of it in private folders, holds
	one (several: each named, and their folders moved out by the step of the variant below); (ii) link_names_it; (iii) skeleton; (iv)
	otherwise, its versions-before clause where tree (versions show).
	"""
	text = f'{folder} in {vault} has no change list, and neither the vault database nor current_version says it is a backup cut off'
	first = 'list every disk of the pool; if it is still refused with every disk listed, ' if pooled else ''
	if len(private) == 1:
		return text + f'; its change list is in a private folder: {first}move {private[0]} to {os.path.join(vault, os.path.basename(private[0]))}, and the next attempt goes on, or names what is next'
	if private:
		folders = list(dict.fromkeys(os.path.basename(os.path.dirname(path)) for path in private))
		text += f'; private folders hold {len(private)} lists of it, {", ".join(private)}, and which is its own cannot be told'
		first += f'move {", ".join(folders)} out of the job vault, keeping {"them" if len(folders) > 1 else "it"}; then '
	# the opening says its change list "is lost" only where no list shows; with lists named it "is not at its name"
	lost = 'is not at its name' if private else 'is lost'
	if link_names_it:
		text += f', but current_version names it, so it was committed and its change list {lost}.'
		step = (f'make an empty file {os.path.join(vault, zero_list(folder))}, which keeps it as the version it is (history then shows of {folder} only '
			'what the version folders tell), and the next attempt goes on, or names what is next')
	elif skeleton:
		# what the folder holds and no cause, whatever the folder (a lone V0 or not, on a pool or off it): each round of reviews found one more
		# way to leave it, so the text names none (round 0.56.2, Task 13's second fix round)
		text += '; it holds nothing a version needs: nothing, or only links to its own place or with no text.'
		step = 'move it out of the job vault, keeping it, and the next attempt goes on, or names what is next'
	else:
		# (iv)'s proof names both lines, each for what it proves (round 0.56.2, spec 1): a commit, or the scan's placement of its list
		text += f': it is a version whose change list {lost}, or a backup cut off, and nothing in the vault tells which.'
		step = (f'unless you know it was committed or its change list found whole and its placement begun (the log holds Created new backup at {os.path.join(vault, folder)}, or '
			f'Placing the change list of {folder}), move it out of the job vault, keeping it'
			+ (' (the versions before read short wherever they led into it)' if tree else '')
			+ f', and the next attempt goes on, or names what is next; where it was committed or its placement begun, make an empty file {os.path.join(vault, zero_list(folder))} '
			'instead, which keeps it as the version it is, and the next attempt goes on, or names what is next')
	step = first + step
	return f'{text} {step[0].upper()}{step[1:]}'


def link_on_a_disk(job, branch, text=None):
	"""
	current_version on the stand-in pool's disk branch (its job vault's folder made where missing): a link of text, by default the text the
	pool's view shows, as a real pool keeps the link on the one disk its swap wrote (vmprobe2: one disk held it in 45 of 45 looks); the
	stand-in's commits write the pool's view alone, which the scan's read on each disk [Q106] (a) does not see. Its path.
	"""
	folder = os.path.join(branch, job.job_name)
	os.makedirs(folder, exist_ok=True)
	path = os.path.join(folder, 'current_version')
	os.symlink(os.readlink(os.path.join(job.job_vault, 'current_version')) if text is None else text, path)
	return path


def refused_once_over_its_open(job, text):
	"""
	The first scan refuses with text, every entry of the job vault as it was but the vault database, which its open makes where it was lost or
	emptied (as any scan off a pool does, and one on a pool after the fifth text's empty file), and the staging folder the layout check makes
	again where it was lost; then refused_at_both_doors(): twice more at both doors, nothing changed at all.
	"""
	vault = job.job_vault
	def but_the_database():
		return {rel: seen for rel, seen in untouched(vault).items() if rel and not rel.startswith(MANIFEST)}
	before = but_the_database()
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason == text and not refused.value.permanent, refused.value.reason
	after = but_the_database()
	if rv.STAGING_NAME not in before:
		after = {rel: seen for rel, seen in after.items() if rel != rv.STAGING_NAME}
	assert after == before
	refused_at_both_doors(job, text)


def led_into(job, numbers, folder):
	"""{number: the rels of that version, read through its daemon links (read_view()), whose place (landing()) is in the version folder named folder}."""
	into = {}
	for number in numbers:
		name = os.path.basename(folder_of(job, number))
		into[number] = {rel for rel in read_view(job.job_vault, name) if rel and (landing(job.job_vault, name, rel) or (None,))[0] == folder}
	return into


def moved_out_short(job, expected, into):
	"""What differs from expected ({number: view}) in the versions of into, but at the rels that led into the folder moved out, which read as a dangling link or not at all."""
	wrong = []
	for number, rels in into.items():
		view = read_view(job.job_vault, os.path.basename(folder_of(job, number)))
		for rel in sorted(set(view) | set(expected[number])):
			if rel in rels:
				if rel in view and view[rel].kind != 'dangling':
					wrong.append((number, rel, view[rel]))
			elif compared(view.get(rel), True, False) != compared(expected[number].get(rel), True, False):
				wrong.append((number, rel))
	return wrong


def moved_out_reads_as_said(job, folder, numbers, expected):
	"""
	T-C (iv)'s move-out followed: the version folder named folder moved out of the job vault, kept whole; the scan reads the versions numbered
	numbers (those that show), as expected ({number: view}) but short exactly where their daemon links led into folder; and the next backup
	makes that version again, exact, the versions before reading as they did (short at the same places).
	"""
	vault = job.job_vault
	into = led_into(job, numbers, folder)
	assert all(into.values()), into
	tree = snapshot_tree(os.path.join(vault, folder))
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, folder), os.path.join(kept, folder))
	assert snapshot_tree(os.path.join(kept, folder)) == tree
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == numbers and info.tree is None
	assert moved_out_short(job, expected, into) == []
	want = snapshot_tree(job.monitor)
	# the version made again has a later second's name than the one moved out, whose name the links of the versions before hold, as it always
	# has outside a test
	wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) != folder.partition('--')[2], timeout=2)
	run_backup(job)
	assert kept_versions_wrong(job, {version_number(folder): want}) == []
	# the versions before read as they did, short exactly where their links led into the folder moved out (their links name its old name,
	# which the version made again does not carry; run: the next backup leaves them so)
	assert moved_out_short(job, expected, into) == []


def f2_state(job, pooled, link):
	"""
	F2's state (spec 1, test 4): V0, then V1 changing a/x.txt and making new1.txt; then the vault database and V1's change list lost together,
	current_version shown or gone (link), and the tree changed since (a/x.txt changed again, new1.txt deleted). On the stand-in pool (pooled) the
	fifth text refuses first, twice at both doors, nothing written, and its step is made: an empty file at the database's path. What V0 and V1
	hold, and V1's folder name.
	"""
	vault = job.job_vault
	seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	put_text(job.monitor, 'a/x.txt', 'changed in 1')
	put_text(job.monitor, 'new1.txt', 'new in 1')
	expected[1] = snapshot_tree(job.monitor)
	run_backup(job, OrderedDict([event_entry(job, 'a/x.txt', 'modify'), event_entry(job, 'new1.txt', 'create')]))
	named = os.path.basename(folder_of(job, 1))
	lose_manifest(job)
	os.remove(os.path.join(vault, list_of(job, 1)))
	if link == 'gone':
		os.remove(os.path.join(vault, 'current_version'))
	put_text(job.monitor, 'a/x.txt', 'changed in 2')
	os.remove(os.path.join(job.monitor, 'new1.txt'))
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	if pooled:
		refused_at_both_doors(job, no_database_on_a_pool(vault))
		open(os.path.join(vault, MANIFEST), 'x').close()
	return expected, named


@pytest.mark.parametrize('where', ['off_a_pool', 'stand_in_pool'])
@pytest.mark.parametrize('link', ['shown', 'gone'])
def test_a_database_lost_with_the_newest_list_meets_t_c(r_job, root_records, fake_pool, capsys, where, link):
	# FAILS: run on 0.56 (d61dc2-base), all four: V1 rolled forward from the tree as it is now, wrong at its root, a/x.txt and new1.txt (here
	# no refusal: 'DID NOT RAISE'); and, by reading, on 14c1c28 both stand_in_pool cases, whose T-C opens with the pool's text (Q106 (c): the
	# link not taken as a record on a pool), 'shown' with (iv) where (ii) is asked, while the two off_a_pool cases pass there. Spec 1, test 4 (F2),
	# f2_state(): the vault database and V1's change list lost together, the tree changed since; off a pool the database removed, on the
	# stand-in pool after the fifth text and its empty file. T-C five times (the first open, then twice at both doors), nothing changed but the database the first open makes (refused_once_over_its_open()).
	# shown: (ii), as current_version names V1, on the stand-in pool as off one, read on each disk [Q106] (a) (the link on disk a, as a real
	# pool keeps it on one disk: link_on_a_disk()); gone: (iv). The empty file at the zero name the text prints, (ii)'s step and (iv)'s for a
	# version committed: V0 and V1 exact, V1 with no rows and a size of 0, then the next backup's V2 exact. (iv)'s move-out, from the same state
	# made again in a second job: V1 kept outside, whole, V0 short exactly where its forward links led into V1, and the next backup a new V1, exact
	vault = r_job.job_vault
	pooled = where == 'stand_in_pool'
	if pooled:
		branches = fake_pool.add(r_job.vault, ['a', 'b'])
	expected, named = f2_state(r_job, pooled, link)
	ii = link == 'shown'
	if pooled and ii:
		link_on_a_disk(r_job, branches[0])
	refused_once_over_its_open(r_job, not_vouched(vault, named, pooled, link_names_it=ii, tree=not ii))
	assert os.path.isdir(os.path.join(vault, named))
	open(os.path.join(vault, zero_list(named)), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1] and info.tree is None
	assert (info.vault_info_dict[1].size, info.vault_info_dict[1].inode) == (0, 0)
	assert kept_versions_wrong(r_job, expected) == []
	expected[2] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []
	if ii:
		return
	second = create_job(os.path.join(r_job.root, 'second'))
	if pooled:
		fake_pool.add(second.vault, ['c', 'd'])
	expected, named = f2_state(second, pooled, link)
	refused_once_over_its_open(second, not_vouched(second.job_vault, named, pooled, tree=True))
	moved_out_reads_as_said(second, named, [0], {0: expected[0]})


def cut_tree_over_a_lost_database(job):
	"""V0 to V2 of their own (build_base() chowns a file), then a batch cut right after its hand-over, and the vault database removed: what each version holds, and the tree's path."""
	seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	for number, rel in ((1, 'a/x.txt'), (2, 'b/y.txt')):
		put_text(job.monitor, rel, f'changed in {number}')
		expected[number] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, rel, 'modify')]))
	writer, manifest = handed_over(job)
	manifest.close()
	lose_manifest(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	return expected, writer.tree


def rolled_forward_exact(job, expected, tree):
	"""The scan returns tree for its roll-forward, versions 0 to 2 listed, and the next attempt commits it: every version exact, version 3 what the tree holds (unchanged since the cut)."""
	info = rv.get_vault_info(job.job_vault)
	assert info.tree == tree and list(info.vault_info_dict) == [0, 1, 2]
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	assert check_vault(job.job_vault, {**expected, 3: expected[2]}, set()) == []


@pytest.mark.parametrize('link', ['names_the_version_before', 'removed', 'made_again'])
def test_a_cut_tree_over_a_lost_database_rolls_forward_only_where_the_link_vouches(r_job, root_records, capsys, link):
	# FAILS: [removed] 0.56 rolls the tree forward (run: d61dc2-rule's 'T4 with the link removed too'; here no refusal, 'DID NOT RAISE'): T-C (iv)
	# with its versions-before clause, nothing changed but the database the first open makes.
	# pin: [names_the_version_before] rolled forward, exact, on 0.56 and here: current_version, swapped only after V2's commit point, names the
	# newest listed version. pin: [made_again] current_version removed, then made again by hand naming V2 (os.symlink, as README line 91's ln -sfn
	# for a tree known cut): rolled forward, exact (the build's; on 0.56, which reads no link, too). Spec 1, test 5, off a pool: V0 to V2, a batch
	# cut right after its hand-over, the vault database removed (cut_tree_over_a_lost_database())
	vault = r_job.job_vault
	expected, tree = cut_tree_over_a_lost_database(r_job)
	current = os.path.join(vault, 'current_version')
	v2 = os.path.basename(folder_of(r_job, 2))
	assert os.readlink(current) == v2
	if link != 'names_the_version_before':
		os.remove(current)
	if link == 'removed':
		refused_once_over_its_open(r_job, not_vouched(vault, os.path.basename(tree), False, tree=True))
		assert os.path.isdir(os.path.join(tree, 'a'))
		return
	if link == 'made_again':
		os.symlink(v2, current)
	rolled_forward_exact(r_job, expected, tree)


@pytest.mark.parametrize('case', ['committed_link_names_it', 'first_backup_cut', 'first_backup_cut_on_the_stand_in_pool', 'beside_a_named_v1_gone',
	'private_list_link_removed', 'skeleton_link_removed', 'skeleton_link_removed_on_the_stand_in_pool', 'after_t_b_the_named_v4_gone',
	'an_empty_lone_v0_link_names_a_gone_version'])
def test_a_folder_with_no_list_and_no_record_that_vouches(r_job, root_records, fake_pool, monkeypatch, capsys, case):
	# FAILS: [committed_link_names_it] a lone V0, committed, its list lost, the database emptied, current_version naming it: 0.56 removes V0
	# (run): T-C (ii), V0 kept; its empty file keeps it, exact. [beside_a_named_v1_gone] V0 and V1, both lists and V1's folder removed by hand,
	# the database emptied, current_version naming V1: 0.56 removes V0 (run): T-C (iv), no versions-before clause (none shows); its move-out
	# followed: the scan then removes current_version, which names V1, with its WARNING (step 4), and the next backup makes V0 again, exact.
	# [private_list_link_removed] V3's commit cut after the link's swap (at place_change_list), the database emptied, current_version removed:
	# 0.56 rolls V3 forward, and Task 4's commit refuses with T-C (i) naming the private list: since Task 5 (spec Q105 (a)) the scan
	# places that list instead, its one list in a private folder of the write's mark, with one placement line and current_version made to
	# name V3: versions 0 to 3 read, V3 exact with its rows, no private folder left, and the next backup exact. [skeleton_link_removed] a skeleton after V2 (a link naming its own place), the database emptied
	# and current_version removed: 0.56 removes it (here no refusal): T-C (iii); its move-out alone: versions 0 to 2 exact, the next backup
	# exact. [after_t_b_the_named_v4_gone] V0 to V4, V4's folder and list then removed by hand and V3's list too: the database names V4, so T-B, which
	# does not name V3, the one folder at the number after the newest a cut backup can be; its step followed (the database moved out): 0.56
	# rolls V3, committed, forward as a cut tree (here no refusal), where T-C (iv) now refuses it, nothing changed, as current_version names V4,
	# neither the newest version nor V3 (Task 1's re-review, observation 2).
	# FAILS on 14c1c28, not on 0.56: [first_backup_cut_on_the_stand_in_pool] a first backup cut before its commit on the stand-in pool, where no
	# disk holds current_version, read on each [Q106] (a): there T-C (iv) (Q106 (c): no record vouches on a pool, so get_vault_info() raises
	# for the lone V0), here the V0 removed and backed up again, as off a pool and on 0.56. Spec 1, test 6
	# pin: [first_backup_cut] a first backup cut before its commit, with no current_version: removed and backed up again, as
	# test_a_lone_v0_orphan_is_removed
	vault = r_job.job_vault
	current = os.path.join(vault, 'current_version')
	if case == 'after_t_b_the_named_v4_gone':
		two_versions(r_job)
		for number, rel in ((2, 'b/y.txt'), (3, 'c.txt'), (4, 'a/x.txt')):
			put_text(r_job.monitor, rel, f'changed in {number}')
			run_backup(r_job, OrderedDict([event_entry(r_job, rel, 'modify')]))
		v3, v4 = (os.path.basename(folder_of(r_job, number)) for number in (3, 4))
		for number in (4, 3):
			os.remove(os.path.join(vault, list_of(r_job, number)))
		shutil.rmtree(os.path.join(vault, v4))
		assert os.readlink(current) == v4
		rv.VAULTS_WITH_VERSIONS.clear()
		refused_at_both_doors(r_job, folder_not_shown(vault, v4, False))
		kept = os.path.join(r_job.root, 'kept')
		os.makedirs(kept)
		shutil.move(os.path.join(vault, MANIFEST), os.path.join(kept, MANIFEST))
		refused_once_over_its_open(r_job, not_vouched(vault, v3, False, tree=True))
		assert os.path.isdir(os.path.join(vault, v3))
		return
	if case.startswith('first_backup_cut'):
		pooled = case.endswith('stand_in_pool')
		if pooled:
			fake_pool.add(r_job.vault, ['a', 'b'])
		seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		want = snapshot_tree(r_job.monitor)
		def cut(*args, **kwargs):
			raise Cut()
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'prepare_change_list', cut)
			with pytest.raises(Cut):
				run_backup(r_job)
		v0 = os.path.basename(folder_of(r_job, 0))
		assert list_of(r_job, 0) is None and not os.path.lexists(current) and recorded_version_of(r_job) is None
		rv.VAULTS_WITH_VERSIONS.clear()
		assert rv.PoolGuard([vault]).covers(vault) == pooled
		info = rv.get_vault_info(vault)
		assert info.vault_info_dict == {} and info.tree is None and not os.path.lexists(os.path.join(vault, v0))
		run_backup(r_job)
		assert check_vault(vault, {0: want}, set()) == []
		return
	if case == 'committed_link_names_it':
		seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(r_job.monitor)}
		run_backup(r_job)
		v0 = os.path.basename(folder_of(r_job, 0))
		os.remove(os.path.join(vault, list_of(r_job, 0)))
		empty_manifest(r_job)
		assert os.readlink(current) == v0
		rv.VAULTS_WITH_VERSIONS.clear()
		refused_once_over_its_open(r_job, not_vouched(vault, v0, False, link_names_it=True))
		assert os.path.isdir(os.path.join(vault, v0))
		open(os.path.join(vault, zero_list(v0)), 'x').close()
		assert list(rv.get_vault_info(vault).vault_info_dict) == [0]
		assert check_vault(vault, expected, set()) == []
		return
	if case == 'beside_a_named_v1_gone':
		two_versions(r_job)
		v0, v1 = (os.path.basename(folder_of(r_job, number)) for number in (0, 1))
		for number in (0, 1):
			os.remove(os.path.join(vault, list_of(r_job, number)))
		shutil.rmtree(folder_of(r_job, 1))
		empty_manifest(r_job)
		assert os.readlink(current) == v1
		rv.VAULTS_WITH_VERSIONS.clear()
		refused_once_over_its_open(r_job, not_vouched(vault, v0, False))
		capsys.readouterr()
		moved_out_reads_as_said(r_job, v0, [], {})
		out = capsys.readouterr()
		assert (out.out + out.err).count(f'Removing {current}: it names {v1}, and {vault} holds no version') == 1
		return
	if case == 'an_empty_lone_v0_link_names_a_gone_version':
		# T-C (iii)'s text for a lone V0 says what the folder holds and names no cause, as for any folder (round 0.56.2, Task 13's second fix
		# round): on cbc816e it named a hand-over cut before its exchange and a backup cut after it recorded the deletion of the whole tree, which
		# no V0 can be left by (no version before it), and on 9e8215c a backup cut off before it began alone, which an empty first backup cut
		# before its list was whole is not. FAILS on 9e8215c at the text. V0 and V1, both lists and V1's folder removed by hand, V0's entries too,
		# the database emptied, current_version naming V1: not vouched for, and a skeleton (empty), so the scan refuses it with T-C (iii)
		# (asserted reached: the text is the refusal's)
		two_versions(r_job)
		v0, v1 = (os.path.basename(folder_of(r_job, number)) for number in (0, 1))
		for number in (0, 1):
			os.remove(os.path.join(vault, list_of(r_job, number)))
		shutil.rmtree(folder_of(r_job, 1))
		for name in os.listdir(os.path.join(vault, v0)):
			path = os.path.join(vault, v0, name)
			shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.unlink(path)
		empty_manifest(r_job)
		assert os.readlink(current) == v1 and os.listdir(os.path.join(vault, v0)) == []
		rv.VAULTS_WITH_VERSIONS.clear()
		refused_once_over_its_open(r_job, not_vouched(vault, v0, False, skeleton=True))
		return
	if case == 'private_list_link_removed':
		expected, name = cut_third_batch(r_job)
		[private] = privates(r_job)
		v3 = os.path.basename(folder_of(r_job, 3))
		assert os.readlink(current) == v3
		empty_manifest(r_job)
		os.remove(current)
		rv.VAULTS_WITH_VERSIONS.clear()
		capsys.readouterr()
		info = rv.get_vault_info(vault)
		assert placing_lines(capsys.readouterr().out) == 1
		assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None and list_of(r_job, 3) == name
		assert privates(r_job) == [] and os.readlink(current) == v3
		assert os.path.getsize(os.path.join(vault, name)) > 0
		assert kept_versions_wrong(r_job, expected) == []
		put_text(r_job.monitor, 'c.txt', 'changed in 4')
		expected[4] = snapshot_tree(r_job.monitor)
		# a whole comparison, as the daemon's start makes over a database that does not describe the newest version
		run_backup(r_job)
		assert check_vault(vault, expected, set()) == []
		return
	# skeleton_link_removed, and on the stand-in pool (FAILS on 20c61b5 there: T-C (iii)'s cause named a hand-over cut before its exchange, which
	# on a pool builds its skeleton in staging and leaves none at a version's name, hand_over()). From round 0.56.2's Task 13 the text names no
	# cause, on a pool or off it, which not_vouched() expects
	pooled = case.endswith('stand_in_pool')
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected = two_versions(r_job)
	put_text(r_job.monitor, 'b/y.txt', 'changed in 2')
	expected[2] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'b/y.txt', 'modify')]))
	skeleton = new_folder(r_job)
	os.mkdir(skeleton)
	os.symlink(rv.forward_text('a', os.path.basename(skeleton)), os.path.join(skeleton, 'a'))
	empty_manifest(r_job)
	os.remove(current)
	rv.VAULTS_WITH_VERSIONS.clear()
	refused_once_over_its_open(r_job, not_vouched(vault, os.path.basename(skeleton), pooled, skeleton=True))
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(skeleton, os.path.join(kept, os.path.basename(skeleton)))
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2] and info.tree is None
	assert kept_versions_wrong(r_job, expected) == []
	put_text(r_job.monitor, 'c.txt', 'changed in 3')
	expected[3] = snapshot_tree(r_job.monitor)
	# a whole comparison, as the daemon's start makes over a database that does not describe the newest version
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []


# the sweep's nine shapes (round 0.56.1's second design check, d61dc2-sweeprule2), each with the vault database kept, removed or emptied and
# current_version kept or removed: 54 states
SWEEP_SHAPES = ('list lost', 'list private', 'list private, cut before the link', 'lone V0, list private, cut before the link', 'lone V0, list lost',
	'V0 with no list, the named V1 gone', 'cut batch', 'placed', 'lone V0, first backup cut')
SWEEP_STATES = [(shape, database, link) for shape in SWEEP_SHAPES for database in ('kept', 'removed', 'emptied') for link in ('kept', 'removed')]
# What each state reads as, written by hand from spec 1.1 step 3 before the first run, which confirms it: 'right' (read, the tree a scan
# returns rolled forward, no committed version wrong and no version folder gone); a refusal by its text: 'T-A', 'T-B', 'T-C (ii)' to '(iv)',
# or 'fourth' (no change list:, the layout check's, with the database removed and no change list showing); or 'residual', the two states What
# stays names, read as 0.56 reads them. Task 5's placement of a lone private list (spec Q105 (a)) turned Q105's four residual states and the six
# T-C (i) states of shapes 2 and 3 'right' (Task 2's table, a placement then not built, had the six as T-C (i) and the four as residual). Shapes 4 and 9 have no current_version
# (a first backup cut before its swap), so their two link states are one state run twice.
SWEEP_OUTCOMES = {
	# 1: the database names V3, its list lost: T-A; over a database lost or emptied current_version names V3 itself, so (ii), or nothing does, (iv)
	('list lost', 'kept', 'kept'): 'T-A', ('list lost', 'kept', 'removed'): 'T-A',
	('list lost', 'removed', 'kept'): 'T-C (ii)', ('list lost', 'removed', 'removed'): 'T-C (iv)',
	('list lost', 'emptied', 'kept'): 'T-C (ii)', ('list lost', 'emptied', 'removed'): 'T-C (iv)',
	# 2: cut after the swap, the list private: placed by the database; over a database lost or emptied, its one private list placed [Q105] (a)
	**{('list private', database, link): 'right' for database in ('kept', 'removed', 'emptied') for link in ('kept', 'removed')},
	# 3: cut before the swap: placed by the database; over a database lost or emptied, its one private list placed [Q105] (a), where
	# current_version, naming V2, would have had V3 rolled forward from the tree as a cut
	**{('list private, cut before the link', database, link): 'right' for database in ('kept', 'removed', 'emptied') for link in ('kept', 'removed')},
	# 4: a first commit cut before its swap: placed by the database; removed, its one private list placed too (round 0.56.2's Task 1c, Q124
	# (b), chief's decision of 2026-12-20: off a pool the layout check lets a lone V0 whose whole list waits pass; it was the fourth text
	# before); emptied, its one private list placed [Q105] (a), where V0, with no link, would have been removed as a first backup's cut
	('lone V0, list private, cut before the link', 'kept', 'kept'): 'right', ('lone V0, list private, cut before the link', 'kept', 'removed'): 'right',
	('lone V0, list private, cut before the link', 'removed', 'kept'): 'right', ('lone V0, list private, cut before the link', 'removed', 'removed'): 'right',
	('lone V0, list private, cut before the link', 'emptied', 'kept'): 'right', ('lone V0, list private, cut before the link', 'emptied', 'removed'): 'right',
	# 5: a committed lone V0, its list lost: T-A; the fourth text; emptied, current_version naming V0 (ii), or none (residual, Not an issue)
	('lone V0, list lost', 'kept', 'kept'): 'T-A', ('lone V0, list lost', 'kept', 'removed'): 'T-A',
	('lone V0, list lost', 'removed', 'kept'): 'fourth', ('lone V0, list lost', 'removed', 'removed'): 'fourth',
	('lone V0, list lost', 'emptied', 'kept'): 'T-C (ii)', ('lone V0, list lost', 'emptied', 'removed'): 'residual',
	# 6: V0 with no list, the database naming V1, gone: T-B; the fourth text; emptied, current_version naming V1 (iv), or none (residual, Not
	# an issue)
	('V0 with no list, the named V1 gone', 'kept', 'kept'): 'T-B', ('V0 with no list, the named V1 gone', 'kept', 'removed'): 'T-B',
	('V0 with no list, the named V1 gone', 'removed', 'kept'): 'fourth', ('V0 with no list, the named V1 gone', 'removed', 'removed'): 'fourth',
	('V0 with no list, the named V1 gone', 'emptied', 'kept'): 'T-C (iv)', ('V0 with no list, the named V1 gone', 'emptied', 'removed'): 'residual',
	# 7: a cut batch's tree after V2: the database or current_version names V2, the newest; neither does: (iv)
	('cut batch', 'kept', 'kept'): 'right', ('cut batch', 'kept', 'removed'): 'right',
	('cut batch', 'removed', 'kept'): 'right', ('cut batch', 'removed', 'removed'): 'T-C (iv)',
	('cut batch', 'emptied', 'kept'): 'right', ('cut batch', 'emptied', 'removed'): 'T-C (iv)',
	# 8: the control
	**{('placed', database, link): 'right' for database in ('kept', 'removed', 'emptied') for link in ('kept', 'removed')},
	# 9: a first backup cut before its commit, no current_version: removed as its cut; with the database removed, the fourth text
	('lone V0, first backup cut', 'kept', 'kept'): 'right', ('lone V0, first backup cut', 'kept', 'removed'): 'right',
	('lone V0, first backup cut', 'removed', 'kept'): 'fourth', ('lone V0, first backup cut', 'removed', 'removed'): 'fourth',
	('lone V0, first backup cut', 'emptied', 'kept'): 'right', ('lone V0, first backup cut', 'emptied', 'removed'): 'right',
}


def sweep_shape(job, shape, monkeypatch):
	"""
	One of the sweep's nine shapes built in job, then the monitored tree changed (a/x.txt changed again, new3.txt deleted where V3 made it). A dict:
	committed, the folder names of the versions it committed that show; views, {each of those names: the monitored tree as it was when that
	version was committed (snapshot_tree()), taken right after the commit, before any cut or scan can change what it reads; for 'V0 with no
	list, the named V1 gone' V0 as read once V1 was removed by hand, which is the state}; orphan, the name
	of its version folder with no change list (None for 'placed'); named, the version the database names where its folder is gone; listed, the
	name of the list it removed by hand; private, the path of the list a cut left in a private folder; stamps, the timestamps of every version
	folder it made.
	"""
	vault = job.job_vault
	made = {'named': None, 'listed': None, 'private': None, 'views': {}}
	def cut(*args, **kwargs):
		raise Cut()
	if shape.startswith('lone V0'):
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		if shape == 'lone V0, list lost':
			run_backup(job)
			made['listed'] = list_of(job, 0)
			os.remove(os.path.join(vault, made['listed']))
		elif shape == 'lone V0, list private, cut before the link':
			cut_first_backup_after_its_commit(job, monkeypatch, 'swap_current_version')
		else:
			with monkeypatch.context() as patched:
				patched.setattr(rv, 'prepare_change_list', cut)
				with pytest.raises(Cut):
					run_backup(job)
		made['orphan'] = os.path.basename(folder_of(job, 0))
		made['committed'] = [] if shape == 'lone V0, first backup cut' else [made['orphan']]
		# the monitored tree has not changed since the backup or its cut
		made['views'] = {name: snapshot_tree(job.monitor) for name in made['committed']}
	elif shape == 'V0 with no list, the named V1 gone':
		two_versions(job)
		made['orphan'], made['named'] = (os.path.basename(folder_of(job, number)) for number in (0, 1))
		made['committed'] = [made['orphan']]
		for number in (0, 1):
			os.remove(os.path.join(vault, list_of(job, number)))
		shutil.rmtree(folder_of(job, 1))
		# V1 is removed by hand, which is the state: V0 reads short where its links led into V1 (the view is read after the removal)
		made['views'] = {made['orphan']: read_view(vault, made['orphan'])}
	else:
		expected = two_versions(job)
		put_text(job.monitor, 'b/y.txt', 'changed in 2')
		run_backup(job, OrderedDict([event_entry(job, 'b/y.txt', 'modify')]))
		made['committed'] = [os.path.basename(folder_of(job, number)) for number in (0, 1, 2)]
		made['views'] = dict(zip(made['committed'], (expected[0], expected[1], snapshot_tree(job.monitor))))
		if shape == 'cut batch':
			made['orphan'] = os.path.basename(cut_batch(job))
		else:
			raw = [(False, 'modify', 'a/x.txt', None), (False, 'create', 'new3.txt', None)]
			put_text(job.monitor, 'a/x.txt', 'changed in 3')
			put_text(job.monitor, 'new3.txt', 'new in 3')
			at = {'list private': 'place_change_list', 'list private, cut before the link': 'swap_current_version'}.get(shape)
			with monkeypatch.context() as patched:
				if at is not None:
					patched.setattr(rv, at, cut)
				with pytest.raises(Cut) if at is not None else contextlib.nullcontext():
					backup_events(job, raw, **KEPT)
			v3 = os.path.basename(folder_of(job, 3))
			made['committed'].append(v3)
			made['views'][v3] = snapshot_tree(job.monitor)
			made['orphan'] = None if shape == 'placed' else v3
			if shape == 'list lost':
				made['listed'] = list_of(job, 3)
				os.remove(os.path.join(vault, made['listed']))
	if 'list private' in shape:
		[private] = privates(job)
		[name] = os.listdir(os.path.join(vault, private))
		made['private'] = os.path.join(vault, private, name)
	made['stamps'] = {name.partition('--')[2] for name in made['committed'] + [made['orphan'], made['named']] if name is not None}
	put_text(job.monitor, 'a/x.txt', 'changed after the cut')
	if os.path.lexists(os.path.join(job.monitor, 'new3.txt')):
		os.remove(os.path.join(job.monitor, 'new3.txt'))
	return made


def sweep_state(job, state, monkeypatch):
	"""The sweep's state (shape, database, link) built in job (sweep_shape()), a fresh daemon's (VAULTS_WITH_VERSIONS cleared): what sweep_shape() made, and the views of the versions it committed as each was committed, before any cut or scan (but for the shape 'V0 with no list, the named V1 gone', whose V0 view sweep_shape() takes once V1 is removed by hand)."""
	shape, database, link = state
	made = sweep_shape(job, shape, monkeypatch)
	before = made['views']
	if database == 'removed':
		lose_manifest(job)
	elif database == 'emptied':
		empty_manifest(job)
	current = os.path.join(job.job_vault, 'current_version')
	if link == 'removed' and os.path.lexists(current):
		os.remove(current)
	rv.VAULTS_WITH_VERSIONS.clear()
	return made, before


def reads_changed(job, before):
	"""Each (version folder name, rel) of before ({name: view}) that reads otherwise now; (name, 'gone') for a folder no longer there."""
	wrong = []
	for name, view in before.items():
		if not os.path.isdir(os.path.join(job.job_vault, name)):
			wrong.append((name, 'gone'))
			continue
		now = read_view(job.job_vault, name)
		wrong += [(name, rel) for rel in sorted(set(now) | set(view)) if compared(now.get(rel), True, False) != compared(view.get(rel), True, False)]
	return wrong


def sweep_refusal(job, state, made):
	"""The text the sweep's state must be refused with, by SWEEP_OUTCOMES (a refusal's; no T-C (i) is left: a lone private list is placed)."""
	vault = job.job_vault
	shape = state[0]
	outcome = SWEEP_OUTCOMES[state]
	if outcome == 'T-A':
		return not_at_its_name(vault, made['orphan'], made['listed'], False)
	if outcome == 'T-B':
		return folder_not_shown(vault, made['named'], False, listless=[made['orphan']])
	if outcome == 'fourth':
		return no_change_list(vault, sorted(privates(job)))
	variant = outcome[len('T-C '):]
	return not_vouched(vault, made['orphan'], False, link_names_it=variant == '(ii)', tree=variant == '(iv)' and not shape.startswith(('lone V0', 'V0 with')))


def goes_on_as_said(job, made, before, numbers):
	"""After a step of T-C's that keeps the version: the scan reads versions numbered numbers, every committed one as before, and the next backup's version is exact."""
	info = rv.get_vault_info(job.job_vault)
	assert list(info.vault_info_dict) == numbers and info.tree is None
	assert reads_changed(job, before) == []
	want = snapshot_tree(job.monitor)
	# a later second's than any version folder the shape made, whose names links may hold
	wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) not in made['stamps'], timeout=2)
	run_backup(job)
	assert kept_versions_wrong(job, {numbers[-1] + 1: want}) == [] and reads_changed(job, before) == []


@pytest.mark.parametrize('state', SWEEP_STATES, ids=['-'.join((shape, f'database_{database}', f'link_{link}')).replace(', ', '_').replace(' ', '_')
	for shape, database, link in SWEEP_STATES])
def test_the_sweep_reads_no_committed_version_wrong_and_removes_no_version_folder(r_job, root_records, monkeypatch, capsys, state):
	# FAILS: the 14 T-C states (the base, Task 1's commit, reads them as 0.56 does: run on 0.56, d61dc2-sweepbase2, where 18 of the 54 read a
	# committed version wrong or lose a version folder, the six residual ones and the T-C ones of shapes 1 to 3 among them): no refusal there
	# ('DID NOT RAISE'); and, from Task 5 (spec Q105 (a)), on Task 4's commit the ten states its placement turned 'right' (shapes 2 and 3 over a
	# database lost or emptied, and shape 4 over an emptied one): the six T-C (i) ones refused there, Q105's four residual ones read as 0.56
	# reads them. pin: the other 44 states, outside those ten: 22 'right', 4 T-A, 2 T-B, 6 fourth, 8 T-C (ii) and (iv) (of the 14 above), and
	# 2 residual (shapes 5 and 6, emptied, link removed), as SWEEP_OUTCOMES reads them from Task 1c on (below); on Task 4's commit 20 'right'
	# and 8 fourth, the rest the same; the 36 that are not T-C read alike on Task 1's commit and on Task 4's. Spec 1,
	# test 7, off a pool: each state (sweep_state()), the monitored tree changed after
	# the cut, then get_vault_info() and do_backup() of a tree it returns: the outcome is SWEEP_OUTCOMES's. 'right': every version the shape
	# committed, and no other, shows and reads as it did when committed (made['views'], taken right after each commit but in 'V0 with no list, the named V1 gone', whose V0 view follows V1's removal; reads_changed(), through
	# the oracle's read_view()), every list naming what the oracle counts its version holding (view_truth.wrong_lists()), no private folder
	# left, the cut batch's tree returned, a lone V0 cut before its commit gone, and a list a private folder held placed at its name. A refusal:
	# its text, nothing changed but the database the first open makes (refused_once_over_its_open()), no committed version reading otherwise than
	# when committed. Each T-C state's steps followed, reading as its text says: (ii) and (iv)'s for a version the shape committed the empty
	# file at the zero name: the version listed and every committed one as before, then the next backup's version exact; (iv)'s move-out (from
	# the same state made again in a second job where the shape committed the version): kept whole outside, the versions before short exactly
	# where they led into it, and the next backup making that version again, exact. 'residual': no refusal, and 0.56's reading, V0 removed
	# (shapes 5 and 6). From round 0.56.2's Task 4 (spec 2) a 'fourth' state whose job vault shows a private folder (the lone V0 whose list
	# waits in one, over a database removed) expects the fourth text naming it (sweep_refusal()). Round 0.56.2's Task 1c (Q124 (b), chief's
	# decision of 2026-12-20): that lone V0 is now placed, off a pool, its two states ('lone V0, list private, cut before the link' with the
	# database removed, link kept or removed) 'right' where they were 'fourth', so 22 'right' and 6 fourth of the 44 above; those two FAIL on
	# 350a0c7 (Task 1c's parent): its scan raises the fourth text's VaultScanError where 'right' expects none. Of all 54 states now (SWEEP_OUTCOMES):
	# 32 'right', 4 T-A, 2 T-B, 8 T-C, 6 'fourth' and 2 residual
	shape, database, link = state
	outcome = SWEEP_OUTCOMES[state]
	vault = r_job.job_vault
	made, before = sweep_state(r_job, state, monkeypatch)
	orphan = made['orphan']
	if outcome in ('right', 'residual'):
		info = rv.get_vault_info(vault)
		tree, listed = info.tree, list(info.vault_info_dict)
		if tree is not None:
			_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault,
				vaultInfo=info, matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
			manifest.close()
			assert committed is True
		wrong = reads_changed(r_job, before)
		if outcome == 'right':
			# reads_changed() is empty whatever the scan removed where nothing was committed or the tree is no committed version, so the scan
			# lists the versions the shape committed, no other, and a cut batch's tree is returned to be rolled forward (not removed), where
			# a lone V0 cut before its commit is gone
			assert wrong == []
			assert listed == sorted(version_number(name) for name in made['committed']), (listed, made['committed'])
			assert tree == (os.path.join(vault, orphan) if shape == 'cut batch' else None)
			assert view_truth.wrong_lists(vault) == [] and privates(r_job) == []
			if shape == 'lone V0, first backup cut':
				assert not os.path.lexists(os.path.join(vault, orphan))
			if made['private'] is not None:
				assert list_of(r_job, version_number(orphan)) == os.path.basename(made['private'])
		else:
			assert listed == [] and tree is None and wrong == [(orphan, 'gone')]
		return
	refused_once_over_its_open(r_job, sweep_refusal(r_job, state, made))
	assert reads_changed(r_job, before) == []
	if not outcome.startswith('T-C'):
		return
	variant = outcome[len('T-C '):]
	numbers = sorted(version_number(name) for name in made['committed'])
	shown = [number for number in numbers if number != version_number(orphan)]
	if orphan in made['committed']:
		open(os.path.join(vault, zero_list(orphan)), 'x').close()
		goes_on_as_said(r_job, made, before, numbers)
		if variant == '(ii)':
			return
		job = create_job(os.path.join(r_job.root, 'again'))
		made, before = sweep_state(job, state, monkeypatch)
		refused_once_over_its_open(job, sweep_refusal(job, state, made))
	else:
		job = r_job
	moved_out_reads_as_said(job, made['orphan'], shown, {version_number(name): view for name, view in before.items() if name != made['orphan']})


@pytest.mark.parametrize('database', ['kept', 'emptied'])
def test_a_vault_started_over_off_a_pool_drops_its_link(r_job, root_records, monkeypatch, capsys, database):
	# FAILS: [kept] on 0.56.1 (run: e4b2801's reverberator.py with this file) at the second vault's T-B text, whose ending there is "and the
	# job starts at V0" (this round's: "the next attempt goes on, or names what is next"); [emptied] passes there, a pin: 0.56.1 already
	# removes the link off a pool, with the WARNING. On 0.56 (round 0.56.1's base) the link stays and nothing is said: the link's and the
	# WARNING's assertions fail there (the rest passes: reasoned). Spec 1, test 8 (step 4), off a pool: V0 and V1, then every version and list removed by hand with
	# current_version kept (start_over(job, link=True); its default removes it too, which would pass on 0.56), a fresh daemon
	# (VAULTS_WITH_VERSIONS cleared), the database kept or emptied: the scan forgets V1 where the database names it, and removes
	# current_version, which names V1, with one WARNING. Then a first backup cut before its commit leaves V0 with no list and no link: the scan
	# removes it as a first backup's cut, and the next backup makes V0, exact. Where the database is kept, a second vault: V3's commit cut
	# before its placement, then every version and list removed by hand, its private list left: T-B, twice at both doors, nothing changed, the
	# list kept; its step followed (the private folder and the database moved out, keeping them), the job starts at V0, exact
	vault = r_job.job_vault
	two_versions(r_job)
	named = os.path.basename(folder_of(r_job, 1))
	start_over(r_job, link=True)
	if database == 'emptied':
		empty_manifest(r_job)
	current = os.path.join(vault, 'current_version')
	assert os.readlink(current) == named
	capsys.readouterr()
	assert rv.get_vault_info(vault).vault_info_dict == {}
	out = capsys.readouterr()
	assert not os.path.lexists(current)
	assert (out.out + out.err).count(f'Removing {current}: it names {named}, and {vault} holds no version') == 1
	assert recorded_version_of(r_job) is None
	put_text(r_job.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(r_job.monitor)
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(Cut):
			run_backup(r_job)
	v0 = os.path.basename(folder_of(r_job, 0))
	assert list_of(r_job, 0) is None and not os.path.lexists(current)
	info = rv.get_vault_info(vault)
	assert info.vault_info_dict == {} and info.tree is None and not os.path.lexists(os.path.join(vault, v0))
	run_backup(r_job)
	assert check_vault(vault, {0: want}, set()) == []
	if database == 'emptied':
		return
	second = create_job(os.path.join(r_job.root, 'second'))
	_, name = cut_third_batch(second)
	[private] = privates(second)
	named = os.path.basename(folder_of(second, 3))
	start_over(second, link=True)
	refused_at_both_doors(second, folder_not_shown(second.job_vault, named, False, private=[private], listless=[]))
	assert os.listdir(os.path.join(second.job_vault, private)) == [name]
	kept = os.path.join(second.root, 'kept')
	os.makedirs(kept)
	for entry in (private, MANIFEST):
		shutil.move(os.path.join(second.job_vault, entry), os.path.join(kept, entry))
	put_text(second.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(second.monitor)
	run_backup(second)
	assert check_vault(second.job_vault, {0: want}, set()) == [] and os.listdir(os.path.join(kept, private)) == [name]


def started_over_on_the_stand_in_pool(job, fake_pool, texts=(None,)):
	"""
	The stand-in pool of two disks, each with the job's folder; V0 and V1 backed up; current_version on each disk's place that texts gives
	(one a disk, in order: None the text the pool's view shows, as a real pool keeps the link on the one disk its swap wrote; a string, a
	link of it; False, nothing) by link_on_a_disk(); then every version folder, list and the view's current_version removed by hand
	(start_over()), a fresh daemon. The stand-in's view is a folder of its own, not the disks' union, so its copy of the link goes with the
	versions: what a removal on each disk takes on a real pool. The disks' real paths, the name of V1 (which the database and the links name)
	and each disk's place of current_version.
	"""
	branches = fake_pool.add(job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name))
	assert rv.PoolGuard([job.job_vault]).covers(job.job_vault)
	two_versions(job)
	named = os.path.basename(folder_of(job, 1))
	places = [os.path.join(branch, job.job_name, 'current_version') for branch in branches]
	for branch, text in zip(branches, texts):
		if text is not False:
			link_on_a_disk(job, branch, text)
	start_over(job)
	return branches, named, places


def the_way_out_of_the_sixth_text(job):
	"""The sixth text's way out: the vault database moved aside, keeping it, and an empty file made in its place. The kept copy's path."""
	aside = os.path.join(job.root, 'kept database')
	shutil.move(os.path.join(job.job_vault, MANIFEST), aside)
	open(os.path.join(job.job_vault, MANIFEST), 'x').close()
	return aside


def a_place(path):
	"""path with its folder's symlinks resolved and its last part kept (a link's own place, not where it leads)."""
	return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


@pytest.mark.parametrize('where', ['pool', 'off_a_pool'])
def test_a_vault_started_over_by_hand_loses_current_version_and_backs_up_a_cut_v0_again(r_job, root_records, fake_pool, capsys, where):
	# FAILS: [pool] 0.56.1 (and 23525d9, Task 5's parent) leaves the link on the disk's place, with no line (on both the first failure is
	# the first refusal's text compare: the sixth text of both ends "which lets the job start at V0", where the one expected ends "and the
	# next attempt goes on, or names what is next", and 0.56.1's also says "Nothing in the vault is changed"); the first backup, cut before its list, then leaves V0 that the next scan refuses with T-C (iv), the job stopped until a
	# person moves V0 out (run: P2). pin: [off_a_pool] P3's shape, 0.56.1's WARNING. Spec 3: V0 and V1 made, every version folder and list
	# removed by hand. [pool] on the stand-in pool (asserted), current_version left on the first disk's place by link_on_a_disk()
	# (started_over_on_the_stand_in_pool()); the scan refuses with the sixth text at both doors, twice, nothing changed (the disks' job
	# folders, the link among them, too); its way out taken (the database moved aside, an empty file in its place). [off_a_pool] current_version
	# left in the job vault, and the same way out taken, which off a pool no refusal asks for (the scan would forget the version itself), so
	# both read one state. The scan after the way out: no version, no tree, the WARNING once in its form (on a pool what shows: "no version of
	# <job vault> shows, which a disk out of the pool's list can hide"; off a pool 0.56.1's "<job vault> holds no version"), and no
	# current_version on any disk's place nor in the job vault; V0 cut by a kill as prepare_change_list() starts (a stand-in raising Cut at its
	# entry, asserted reached, as sweep_shape()'s 'lone V0, first backup cut' makes it: commit_hooks() has no kill point there), so V0 shows
	# with no list and no link anywhere; a fresh daemon's scan removes V0 as a first backup's cut; the next backup makes V0, exact
	vault = r_job.job_vault
	current = os.path.join(vault, 'current_version')
	pooled = where == 'pool'
	if pooled:
		branches, named, places = started_over_on_the_stand_in_pool(r_job, fake_pool)
		assert [os.path.islink(place) for place in places] == [True, False] and os.readlink(places[0]) == named
		refused_at_both_doors(r_job, no_version_folder_on_a_pool(vault, named), branches)
		warning = f"Removing {current}: it names {named}, and no version of {vault} shows, which a disk out of the pool's list can hide"
	else:
		branches, places = [], []
		two_versions(r_job)
		named = os.path.basename(folder_of(r_job, 1))
		start_over(r_job, link=True)
		assert not rv.PoolGuard([vault]).covers(vault) and os.readlink(current) == named
		warning = f'Removing {current}: it names {named}, and {vault} holds no version'
	aside = the_way_out_of_the_sixth_text(r_job)
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr()
	assert (out.out + out.err).count(warning) == 1, out.out + out.err
	assert info.vault_info_dict == {} and info.tree is None
	assert not any(os.path.lexists(place) for place in places + [current])
	assert recorded_version_of(r_job) is None and os.path.isfile(aside)
	put_text(r_job.monitor, 'c.txt', 'changed after')
	want = snapshot_tree(r_job.monitor)
	reached = []
	def cut(*args, **kwargs):
		reached.append(args)
		raise Cut()
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(Cut):
			run_backup(r_job)
	assert len(reached) == 1
	v0 = os.path.basename(folder_of(r_job, 0))
	assert list_of(r_job, 0) is None and not any(os.path.lexists(place) for place in places + [current])
	rv.VAULTS_WITH_VERSIONS.clear()
	info = rv.get_vault_info(vault)
	assert info.vault_info_dict == {} and info.tree is None and not os.path.lexists(os.path.join(vault, v0))
	run_backup(r_job)
	assert check_vault(vault, {0: want}, set()) == []


def test_a_started_over_links_removal_that_fails_on_one_disk_names_that_path(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: 0.56.1 (and 23525d9, Task 5's parent) makes no removal on a pool, so no line ('DID NOT RAISE'). Spec 3: the stand-in pool,
	# current_version on both disks' places (started_over_on_the_stand_in_pool()), the sixth text's way out taken and the empty file opened
	# once (its schema written, so the scan's own open writes nothing more). An os.remove stand-in, wrapping the one current at its setup,
	# raises OSError(EROFS, os.strerror(EROFS), <the path it was given>) for the first disk's link (asserted reached, at that place): the scan
	# raises VaultScanError 'cannot remove <that path>: Read-only file system', not permanent (the WARNING before it is checked by
	# test_a_started_over_pool_links_removal_is_followed_by_the_pools_forget[failed_on_one_disk]); the second disk's link is
	# gone, and nothing else changed (the job vault, and each disk's job folder but that link and the second folder's own times and size,
	# which its removal moves, as they were)
	vault = r_job.job_vault
	branches, named, places = started_over_on_the_stand_in_pool(r_job, fake_pool, (None, None))
	the_way_out_of_the_sixth_text(r_job)
	assert recorded_version_of(r_job) is None
	before = untouched(vault)
	disks = [untouched(os.path.join(branch, r_job.job_name)) for branch in branches]
	real = os.remove
	reached = []
	def remove(path, *args, **kwargs):
		if a_place(os.fsdecode(path)) == a_place(places[0]):
			reached.append(os.fsdecode(path))
			raise OSError(errno.EROFS, os.strerror(errno.EROFS), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'remove', remove)
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	monkeypatch.setattr(os, 'remove', real)
	assert len(reached) == 1
	assert refused.value.reason == f'cannot remove {reached[0]}: Read-only file system' and not refused.value.permanent
	assert os.path.islink(places[0]) and not os.path.lexists(places[1])
	assert untouched(vault) == before
	after = [untouched(os.path.join(branch, r_job.job_name)) for branch in branches]
	assert after[0] == disks[0]
	assert {rel: seen for rel, seen in after[1].items() if rel} == {rel: seen for rel, seen in disks[1].items() if rel not in ('', 'current_version')}


def test_a_started_over_disks_current_version_that_is_a_regular_file_is_refused_naming_it(r_job, root_records, fake_pool):
	# FAILS: 0.56.1 (and 23525d9, Task 5's parent) reads no link there, so no refusal ('DID NOT RAISE'). Spec 3: the stand-in pool, a
	# regular file named current_version on the second disk's place and none on the first (started_over_on_the_stand_in_pool()), the sixth
	# text's way out taken and the empty file opened once: at both doors, twice, no_link_error()'s line naming that disk's path, nothing
	# changed (the job vault and each disk's job folder as they were). A stand-in case only: on a real pool the scan's first read refuses a
	# regular file the pool shows, naming the job vault's path, on 0.56.1 too; the VM test (tests/test_pool_writer.py) covers the disk's own
	# path, with a link on the first disk and a regular file on the second, which the pool does not show
	vault = r_job.job_vault
	branches, named, places = started_over_on_the_stand_in_pool(r_job, fake_pool, (False, False))
	with open(places[1], 'x') as f:
		f.write(named)
	the_way_out_of_the_sixth_text(r_job)
	assert recorded_version_of(r_job) is None
	refused_at_both_doors(r_job, f"{places[1]} is no link, which the daemon's own never is: it is left as it is (move it away, and the next attempt goes on, or names what is next)", branches)
	assert os.path.isfile(places[1]) and not os.path.lexists(places[0])


def test_a_started_over_pool_vault_whose_database_names_a_version_gets_the_sixth_text(r_job, root_records, fake_pool):
	# pin: the refusal and nothing written, as on 0.56.1 and on 23525d9 (Task 5's parent); the text expected is this round's wording, which
	# the sixth text of both lacks (each ends "which lets the job start at V0"), so on both the first failure is the text compare, not the
	# refusal or what is written. Spec 3: the stand-in pool, current_version left on
	# the first disk's place (started_over_on_the_stand_in_pool()), the vault database naming V1: at both doors, twice, the sixth text, the
	# job vault and each disk's job folder (the link among them) as they were, the version not forgotten
	vault = r_job.job_vault
	branches, named, places = started_over_on_the_stand_in_pool(r_job, fake_pool)
	refused_at_both_doors(r_job, no_version_folder_on_a_pool(vault, named), branches)
	assert os.readlink(places[0]) == named and recorded_version_of(r_job) == named


@pytest.mark.parametrize('case', ['removed', 'failed_on_one_disk', 'no_link_to_remove'])
def test_a_started_over_pool_links_removal_is_followed_by_the_pools_forget(r_job, root_records, fake_pool, monkeypatch, case):  # Task 5, fix round 1 (R1)
	# FAILS: [removed] and [failed_on_one_disk] on 13c37c0 (and the first commit of Task 5's builder), which removes the link on each disk
	# behind the pool and tells it to nobody (the forget command, forget_pool_cache(), which the scan's repairs made directly on a disk are
	# followed by, as the next commit's swap renames onto the same name): the list of writes of the forget is empty where one is due
	# (forgets_written(): the first failure line is the assert on it, [] against the pool's control file). pin: [no_link_to_remove]. Spec 3
	# (round 0.56.2, Task 5's review: the forget a removal on a disk needs): the stand-in pool (started_over_on_the_stand_in_pool()), the sixth text's way out taken and the
	# empty file opened once; [removed] a link on each disk's place: the scan removes both, its WARNING logged once, one forget written, to
	# the pool's control file; [failed_on_one_disk] the first disk's removal an os.remove stand-in raising EROFS (asserted reached): the scan
	# raises VaultScanError after its WARNING, its text 'cannot remove <that disk's link>: Read-only file system' (from Task 6's leftovers, as
	# spec 3's fix words it), the second disk's link is gone, and one forget is written all the same (what the other disk's
	# removal changed behind the pool is to be dropped); [no_link_to_remove] no link on either disk: no removal, no WARNING (no line opening
	# 'Removing <job vault>/current_version'), no forget
	from tests.test_pool_writer import forgets_written
	vault = r_job.job_vault
	branches, named, places = started_over_on_the_stand_in_pool(r_job, fake_pool, (False, False) if case == 'no_link_to_remove' else (None, None))
	the_way_out_of_the_sixth_text(r_job)
	assert recorded_version_of(r_job) is None
	pool = os.path.join(os.path.realpath(r_job.vault), rv.MERGERFS_CONTROL_FILE)
	forgets = forgets_written(monkeypatch)
	lines = logged_lines(monkeypatch)
	current = os.path.join(vault, 'current_version')
	warning = f"Removing {current}: it names {named}, and no version of {vault} shows, which a disk out of the pool's list can hide"
	if case == 'failed_on_one_disk':
		real = os.remove
		reached = []
		def remove(path, *args, **kwargs):
			if a_place(os.fsdecode(path)) == a_place(places[0]):
				reached.append(os.fsdecode(path))
				raise OSError(errno.EROFS, os.strerror(errno.EROFS), path)
			return real(path, *args, **kwargs)
		with monkeypatch.context() as patched:
			patched.setattr(os, 'remove', remove)
			with pytest.raises(rv.VaultScanError) as failed:
				rv.get_vault_info(vault)
		assert len(reached) == 1 and os.path.islink(places[0]) and not os.path.lexists(places[1])
		assert failed.value.reason == f'cannot remove {reached[0]}: {os.strerror(errno.EROFS)}'
	else:
		rv.get_vault_info(vault)
		assert not any(os.path.lexists(place) for place in places)
	assert [line for line in lines if line.startswith(f'Removing {current}')] == ([] if case == 'no_link_to_remove' else [warning]), lines
	assert forgets == ([] if case == 'no_link_to_remove' else [pool])


def test_a_pool_that_loses_a_disk_during_a_started_over_links_removal_fails_the_attempt(r_job, root_records, fake_pool, monkeypatch):  # Task 5, fix round 1 (R3)
	# FAILS: on 13c37c0 the scan checks the pool after its read of the link on each disk alone: a disk that leaves the pool's list during the
	# removal goes unseen ('DID NOT RAISE PoolNotReady'), and the scan goes on. Spec 3's sentence "and the pool checked right after" (the plan
	# moved it to after the read; this adds the one after the removal). The stand-in pool (started_over_on_the_stand_in_pool()), a link on
	# each disk, the sixth text's way out taken and the empty file opened once; an os.remove stand-in, wrapping the one current at its setup,
	# takes the second disk out of the pool's list right after the first disk's link is removed (asserted reached). on_vault_branches() lists
	# the disks once, at its start, so the second disk's link is removed all the same (on 13c37c0 too): what this shows is the check after
	# the removal, which fails the attempt for any change of the pool's list during it. The scan raises PoolNotReady (not permanent), both
	# links gone; the disk listed again, the next scan goes on with no version and no link. A disk that leaves before that listing keeps its
	# link, the same check failing the attempt, which this test does not make. Only the stand-in pool shows this: a real pool's loss of a
	# disk is the VM's (Task 19)
	vault = r_job.job_vault
	branches, named, places = started_over_on_the_stand_in_pool(r_job, fake_pool, (None, None))
	the_way_out_of_the_sixth_text(r_job)
	assert recorded_version_of(r_job) is None
	real = os.remove
	reached = []
	def remove(path, *args, **kwargs):
		real(path, *args, **kwargs)
		if a_place(os.fsdecode(path)) == a_place(places[0]):
			reached.append(os.fsdecode(path))
			fake_pool.leave(r_job.vault, branches[1])
	with monkeypatch.context() as patched:
		patched.setattr(os, 'remove', remove)
		with pytest.raises(rv.PoolNotReady) as refused:
			rv.get_vault_info(vault)
	assert len(reached) == 1 and not refused.value.permanent
	assert not any(os.path.lexists(place) for place in places)
	fake_pool.come_back(r_job.vault, branches[1])
	info = rv.get_vault_info(vault)
	assert info.vault_info_dict == {} and info.tree is None and not any(os.path.lexists(place) for place in places)


@pytest.mark.parametrize('refusal', ['a_list_whose_folder_does_not_show', 'a_private_folder_that_cannot_be_read'])
def test_a_started_over_pool_vault_keeps_its_link_through_a_refusal_of_the_same_scan(r_job, root_records, fake_pool, monkeypatch, refusal):  # Task 5, fix round 1 (R2)
	# FAILS: both on 13c37c0, at the assert that the link is still on the disk's place (the refusal's text and the vault as it was are the
	# same there): the started-over step removed current_version on a listed disk, with its WARNING, and only then did the scan's later
	# refusal come (the hidden-list check, or its failed look), against "a refusal removes nothing" (the docstrings, README 82, the lessons
	# entry), and a first backup's cut then read as no cut once the hidden versions were back. Spec 3 (Task 5's review, an alternative it gave;
	# Neon 1): the removal comes after every refusal of the scan. The stand-in pool (asserted), V3 cut once its list had its name, every
	# entry of the job vault moved out but the private folders of the write's mark, the database and staging (move_out(): every version
	# folder and list, and the view's current_version, as a disk out of the pool's list hides them), a link naming V2 on the first disk's
	# place (link_on_a_disk()), the private folder holding V3's whole list showing, the database moved aside and an empty file made (the
	# sixth text's way out, the database now naming none). [a_list_whose_folder_does_not_show] at both doors, twice, the V0 ending of the
	# refusal of a list whose folder does not show (folder_of_its_list_not_shown()); [a_private_folder_that_cannot_be_read] that folder made
	# unreadable (mode 000, as uid 65534 gets EACCES at its listing), 'cannot read a private folder of <job vault>, nothing in the vault is
	# removed: <error>': in both, after each door, no WARNING, nothing in the job vault changed (untouched(), the database's entries and the
	# vault's own times aside, which the first door's open of the empty file moves as it writes its schema, as refused_once_over_its_open()
	# has it; the unreadable folder by its own lstat) and each disk's job folder as it was, the link on it among them. The refusal's step
	# followed (the private folder moved out, keeping it; the mode back), the scan goes on: the WARNING once, in the pool's form, and no
	# link on the disk
	if refusal == 'a_private_folder_that_cannot_be_read' and os.geteuid() == 0:
		pytest.skip('root reads a folder of mode 000: this runs unprivileged (the container)')
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	name = os.path.basename(path)
	named = os.path.basename(folder_of(r_job, 3))
	recorded = os.path.basename(folder_of(r_job, 2))
	move_out(r_job, lambda entry: not entry.startswith(rv.WHOLE_LIST_FOLDER_PREFIX) and not entry.startswith(MANIFEST) and entry != rv.STAGING_NAME)
	place = link_on_a_disk(r_job, branches[0], recorded)
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, MANIFEST), os.path.join(kept, MANIFEST))
	open(os.path.join(vault, MANIFEST), 'x').close()
	lines = logged_lines(monkeypatch)
	warning = f"Removing {os.path.join(vault, 'current_version')}: it names {recorded}, and no version of {vault} shows, which a disk out of the pool's list can hide"
	disks = [untouched(os.path.join(branch, r_job.job_name)) for branch in branches]
	folder = os.path.join(vault, private)
	unreadable = refusal == 'a_private_folder_that_cannot_be_read'
	def vault_but_the_database():
		found = {}
		for entry in sorted(os.listdir(vault)):
			if entry.startswith(MANIFEST):
				continue
			top = os.path.join(vault, entry)
			if unreadable and entry == private:
				st = os.lstat(top)
				found[entry] = (st.st_mode, st.st_ino, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
				continue
			found.update((os.path.join(entry, rel) if rel else entry, seen) for rel, seen in untouched(top).items())
		return found
	if unreadable:
		os.chmod(folder, 0)
	try:
		before = vault_but_the_database()
		for attempt in range(2):
			for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(r_job)):
				with pytest.raises(rv.VaultScanError) as refused:
					door()
				if unreadable:
					assert refused.value.reason.startswith(f'cannot read a private folder of {vault}, nothing in the vault is removed: [Errno {errno.EACCES}]'), refused.value.reason
				else:
					assert refused.value.reason == folder_of_its_list_not_shown(vault, private, named, listed=False)
				assert not refused.value.permanent
				assert os.path.islink(place) and os.readlink(place) == recorded, 'the link is gone'
				assert warning not in lines and [untouched(os.path.join(branch, r_job.job_name)) for branch in branches] == disks
				assert vault_but_the_database() == before
	finally:
		if unreadable:
			os.chmod(folder, 0o700)
	assert os.listdir(folder) == [name]
	shutil.move(folder, os.path.join(kept, private))
	info = rv.get_vault_info(vault)
	assert info.vault_info_dict == {} and info.tree is None
	assert lines.count(warning) == 1, lines
	assert not os.path.lexists(place)


@pytest.mark.parametrize('text', ['V2--<ts>', 'V2--<ts>/', './V2--<ts>', '<job vault>/V2--<ts>/', 'no_such_folder'])
def test_a_current_version_made_by_hand_vouches_by_its_folder_name(r_job, root_records, capsys, text):
	# FAILS: [no_such_folder] on 0.56.1 (run: e4b2801's reverberator.py with this file) at the refusal's step text alone (its ending there is
	# "... and the job goes on", this round's "... and the next attempt goes on, or names what is next"): the refusal itself is the same, as
	# 0.56.1 reads the link and refuses a link that names no version folder through T-C (iv); 0.56 (round 0.56.1's base) reads no link and
	# rolls the tree forward ('DID NOT RAISE'). A link that names no version folder vouches for nothing. # pin: the four forms, which roll the
	# tree forward on 0.56 and 0.56.1 alike (0.56 whatever the link says), and fail here if the link's text is compared whole. Review Focus 1: a cut tree at V3 over a removed database (cut_tree_over_a_lost_database()), current_version
	# made by hand (os.symlink) in that form, as README line 91 tells an operator to point it: each names V2 by its last part, so the tree
	# is rolled forward, exact
	vault = r_job.job_vault
	expected, tree = cut_tree_over_a_lost_database(r_job)
	v2 = os.path.basename(folder_of(r_job, 2))
	current = os.path.join(vault, 'current_version')
	os.remove(current)
	os.symlink(text.replace('<job vault>', vault).replace('V2--<ts>', v2), current)
	if text == 'no_such_folder':
		refused_once_over_its_open(r_job, not_vouched(vault, os.path.basename(tree), False, tree=True))
		return
	rolled_forward_exact(r_job, expected, tree)


def test_t_cs_empty_file_under_0_56s_zero_name_keeps_the_version(r_job, root_records, capsys):
	# FAILS: 0.56 has no T-C (here the first assertion, T-C (ii)'s refusal, fails: 'DID NOT RAISE'): it rolls V1 forward from the tree, which the
	# test changes after the commit (a/x.txt changed again, new1.txt deleted), so V1 reads wrong there. Review Focus 5: F2's state off a pool,
	# current_version naming V1 (T-C (ii)); an operator who follows 0.56's README line 91 makes <V1>--0_B-0_ino.modified_contents.nsv rather than
	# the printed 0.00 form: V1 kept as committed, exact, its size read as 0; the next commit renames that list as any previous list
	# (manifest.previous_list()), and every version reads exact
	vault = r_job.job_vault
	expected, named = f2_state(r_job, False, 'shown')
	refused_once_over_its_open(r_job, not_vouched(vault, named, False, link_names_it=True))
	old = f'{named}--0_B-0_ino.modified_contents.nsv'
	open(os.path.join(vault, old), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1] and info.tree is None
	assert (info.vault_info_dict[1].size, info.vault_info_dict[1].inode) == (0, 0)
	assert check_vault(vault, expected, set()) == []
	expected[2] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	manifest = opened_manifest(r_job)
	try:
		assert manifest.previous_list() == {'from': old, 'to': list_of(r_job, 1)}
	finally:
		manifest.close()
	assert list_of(r_job, 1) != old
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('link', ['names_it', 'removed'])
def test_a_list_in_a_private_folder_of_0_56s_prefix_counts_in_t_c_only_where_current_version_names_its_folder(r_job, root_records, link):
	# FAILS: [removed] the base (079009b) names that list in T-C (i) ('its change list is in a private folder: move ...'), as Task 2 counted the
	# lists of every private folder; [names_it] the first build of this task (9dc2a48) gives T-C (ii) there ('but current_version names it, so
	# it was committed and its change list is lost'), the list not named, which the person's step then loses (the next scan's removal takes the
	# private folder with the version's whole rows). 0.56 wrote a list at its own name in its private folder, so a folder it left from a kill
	# inside that write (0.56's prefix alone, with no mark) can hold part of a list there: such a list is named by T-C only where current_version
	# names the folder, as the commit's own swap of the link comes after its commit point, which every release from 0.44 on fsynced its list before (but for
	# 0.56 or an older release rolling the folder forward with the link already naming it and cut inside that list's write: part of one, a
	# known limitation, Q108 (a)); anywhere else the folder reads by (iii) or (iv) as if no list showed (spec 1.1, T-C (i); the main session's
	# call of 2026-12-15, with ruling T4-1 of 2026-12-16).
	# V3's commit cut at place_change_list(), its private folder renamed to a name 0.56's mkdtemp() could give, the database emptied:
	# [names_it] current_version names V3: T-C (i) names the list; the step then places it, and V3 reads with its rows. [removed] no link: T-C
	# (iv) with its versions-before clause, the list not named; nothing changed, the list left where it is
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	old = rv.CHANGE_LIST_FOLDER_PREFIX + 'k2p_9x7q'
	os.rename(os.path.join(vault, private), os.path.join(vault, old))
	v3 = os.path.basename(folder_of(r_job, 3))
	empty_manifest(r_job)
	if link == 'removed':
		os.remove(os.path.join(vault, 'current_version'))
	rv.VAULTS_WITH_VERSIONS.clear()
	listed = os.path.join(vault, old, name)
	refused_once_over_its_open(r_job, not_vouched(vault, v3, False, private=[listed] if link == 'names_it' else (), tree=True))
	assert os.listdir(os.path.join(vault, old)) == [name]
	if link == 'names_it':
		# the printed step: the list moved to its name, and the next scan reads V3 as committed, with its rows
		os.rename(listed, os.path.join(vault, name))
		info = rv.get_vault_info(vault)
		assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None and privates(r_job) == []
		assert check_vault(vault, expected, set()) == []


def test_t_c_names_each_of_two_lists_of_0_56s_prefix_of_the_folder_the_link_names(r_job, root_records, tmp_path):
	# pin: T-C (i)'s several-lists text ('private folders hold N lists of it, ...') is unchanged this round, but the step it ends with is not:
	# on 0.56.1 (run there: e4b2801's reverberator.py with this file) the case fails at the step's ending ("... which keeps it as the version it
	# is, and the job goes on (history then shows ...)", this round's: "... (history then shows ...), and the next attempt goes on, or names
	# what is next"). It has no other test since round 0.56.2 removed
	# test_two_private_lists_of_a_folder_with_no_list_are_each_named, which reached it with lists of the write's mark (now placed, one of
	# several, by place_lone_private_list()); it is still reachable off a pool where current_version names the folder and two lists of
	# 0.56's prefix wait (a list of an older release's folder is placed by no scan: it may be part of one, Q108 (a)). V3's commit cut at
	# place_change_list() (the link naming V3), its private folder renamed to a name 0.56's mkdtemp() could give and its list copied
	# whole into a second such folder, the database emptied: T-C (i) names both lists, sorted, nothing changed but the database the open
	# rewrites (refused_once_over_its_open() leaves it out of its comparison), each folder still holding
	# its list; the printed step (move both folders out of the job vault, keeping them; make the empty file) then keeps V3 as the version
	# it is, listed with no rows, V0 to V2 exact
	vault = r_job.job_vault
	expected, name = cut_third_batch(r_job)
	[private] = privates(r_job)
	first, second = (rv.CHANGE_LIST_FOLDER_PREFIX + tag for tag in ('k2p_9x7q', 'm3r_4y8t'))
	os.rename(os.path.join(vault, private), os.path.join(vault, first))
	os.mkdir(os.path.join(vault, second))
	shutil.copyfile(os.path.join(vault, first, name), os.path.join(vault, second, name))
	v3 = os.path.basename(folder_of(r_job, 3))
	assert os.readlink(os.path.join(vault, 'current_version')) == v3
	empty_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	refused_once_over_its_open(r_job, not_vouched(vault, v3, False, private=[os.path.join(vault, folder, name) for folder in (first, second)],
		link_names_it=True, tree=True))
	assert sorted(privates(r_job)) == [first, second]
	assert all(os.listdir(os.path.join(vault, folder)) == [name] for folder in (first, second))
	kept = tmp_path / 'kept'
	kept.mkdir()
	for folder in (first, second):
		os.rename(os.path.join(vault, folder), kept / folder)
	open(os.path.join(vault, zero_list(v3)), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None and privates(r_job) == []
	assert (info.vault_info_dict[3].size, info.vault_info_dict[3].inode) == (0, 0)
	assert kept_versions_wrong(r_job, {number: expected[number] for number in (0, 1, 2)}) == []


def cut_in_its_lists_write(job, first=False):
	"""
	A backup killed inside its change list's write (commit_hooks(kill_at='writing'): a header and the first row written, under the name the
	write gives; a first backup's list holds no row), with the private folder left (discard_change_list() stubbed out): a first backup (first),
	else V3 after V0 to V2 (cut_third_batch()'s versions, V3 changing a/x.txt). What each version holds, the cut one's too (the monitored
	tree, unchanged since). What a SIGKILL would not run still does: do_backup()'s handler closes the manifest, which rolls back its open
	transaction, and its finally releases the locks, so no hot journal is left, as a real kill can leave one; the outcomes asserted from this
	state do not rest on the journal.
	"""
	from tests.test_vault_scan import Killed, commit_hooks
	if first:
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(job.monitor)}
	else:
		expected = two_versions(job)
		put_text(job.monitor, 'b/y.txt', 'changed in 2')
		expected[2] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'b/y.txt', 'modify')]))
		put_text(job.monitor, 'a/x.txt', 'changed in 3')
		expected[3] = snapshot_tree(job.monitor)
	with pytest.MonkeyPatch.context() as patched:
		commit_hooks(patched, kill_at='writing')
		patched.setattr(rv, 'discard_change_list', lambda list_path: None)
		with pytest.raises(Killed):
			if first:
				run_backup(job)
			else:
				backup_events(job, [(False, 'modify', 'a/x.txt', None)], **KEPT)
	return expected


@pytest.mark.parametrize('database', ['names_the_version', 'names_the_newest_listed', 'removed', 'emptied', 'first_backup'])
def test_a_private_folder_holding_only_the_temporary_name_is_never_read_as_a_list(r_job, root_records, capsys, database):
	# pin: [each] passes on the base (run there with CHANGE_LIST_TEMP_NAME's value written out, as the name is this task's): no look takes the
	# temporary name for a list (change_list_names() asks for a version folder's name, then --); it guards Task 5's placement, which runs it
	# again (spec 1, test 10 (iv)). [names_the_version] V3 committed by the database and cut at place_change_list(), its folder showing, its
	# rows whole under the temporary name alone in its private folder (a filesystem that cannot fsync, after a power cut: the rename lost):
	# T-A (Task 1's text), naming no private list, nothing changed. [names_the_newest_listed] V3's batch killed inside its list's write
	# (cut_in_its_lists_write(): a header and its first row, under the temporary name from this task on, pin 1), the database naming V2: the private
	# folder removed by the scan, the tree rolled forward, exact. [removed], [emptied] the same over a lost or emptied database
	# (empty_manifest()), current_version naming V2, the version before. [first_backup] a first backup so killed: V0 removed, the private
	# folder too, and V0 backed up again, exact
	vault = r_job.job_vault
	if database == 'names_the_version':
		_, name = cut_third_batch(r_job)
		[private] = privates(r_job)
		os.rename(os.path.join(vault, private, name), os.path.join(vault, private, rv.CHANGE_LIST_TEMP_NAME))
		rv.VAULTS_WITH_VERSIONS.clear()
		refused_once_over_its_open(r_job, not_at_its_name(vault, os.path.basename(folder_of(r_job, 3)), name, False))
		assert os.listdir(os.path.join(vault, private)) == [rv.CHANGE_LIST_TEMP_NAME]
		return
	read_after_a_cut_in_its_lists_write(r_job, capsys, database)


def read_after_a_cut_in_its_lists_write(r_job, capsys, database, empty=False):
	"""
	The states of test_a_private_folder_holding_only_the_temporary_name_is_never_read_as_a_list() but [names_the_version]: a backup cut inside
	its list's write (cut_in_its_lists_write()), the database then as database says, and the scan read: its private folder removed, and the
	vault read as if no list showed there. With empty, the private folder holds nothing (the temporary name removed) before the scan.
	"""
	vault = r_job.job_vault
	first = database == 'first_backup'
	expected = cut_in_its_lists_write(r_job, first)
	[private] = privates(r_job)
	[written] = os.listdir(os.path.join(vault, private))
	# a header and the first row (a first backup's list holds none)
	assert len(list(rv.iter_change_list(os.path.join(vault, private, written)))) == (0 if first else 1)
	if empty:
		os.remove(os.path.join(vault, private, written))
		assert os.listdir(os.path.join(vault, private)) == []
	if not first:
		v2 = os.path.basename(folder_of(r_job, 2))
		assert os.readlink(os.path.join(vault, 'current_version')) == v2 and recorded_version_of(r_job) == v2
	if database == 'removed':
		lose_manifest(r_job)
	elif database == 'emptied':
		empty_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	assert privates(r_job) == [] and f'Removing unfinished change list: {os.path.join(vault, private)}' in capsys.readouterr().out
	if first:
		assert info.vault_info_dict == {} and info.tree is None and not [entry for entry in os.listdir(vault) if rv.is_version_folder_name(entry)]
		run_backup(r_job)
		assert check_vault(vault, expected, set()) == []
		return
	assert info.tree == folder_of(r_job, 3) and list(info.vault_info_dict) == [0, 1, 2]
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('database', ['names_the_version', 'names_the_newest_listed', 'removed', 'emptied', 'first_backup'])
def test_an_empty_private_folder_of_the_write_is_read_as_no_list_and_removed_by_the_scan(r_job, root_records, capsys, database):
	# pin: [each] passes on a107c6b too: no look takes an empty folder for a list, so it reads as the folder of the pin above holding only the
	# temporary name, or as none. do_backup() makes the change list's private folder before the copies' flush (chief's decision of 2026-12-16),
	# so a kill or a power cut before the list's write (the flush, the pool check, the file of inner mount points) leaves it empty, and no
	# scan state is added for it: the cut states of that pin with the folder emptied before the scan, and its outcomes. [names_the_version] is
	# no such state: the database names V3 only once its list was whole in the folder, so a cut before the list's write never leaves a folder
	# that a database naming V3 meets empty. It stays to pin T-A's reading of an empty marked folder as it reads one holding only the temporary
	# name (a list lost after the commit point): T-A, naming no private list, nothing changed, the folder kept. [names_the_newest_listed],
	# [removed], [emptied] the folder removed by the scan, with its line, and the tree rolled forward, exact; [first_backup] V0 removed, the
	# folder too, and V0 backed up again
	vault = r_job.job_vault
	if database == 'names_the_version':
		_, name = cut_third_batch(r_job)
		[private] = privates(r_job)
		os.remove(os.path.join(vault, private, name))
		rv.VAULTS_WITH_VERSIONS.clear()
		refused_once_over_its_open(r_job, not_at_its_name(vault, os.path.basename(folder_of(r_job, 3)), name, False))
		assert os.listdir(os.path.join(vault, private)) == []
		return
	read_after_a_cut_in_its_lists_write(r_job, capsys, database, empty=True)


# ---- round 0.56.1, spec Q105 (a): a lone change list in a private folder placed over a database that names no version or an older one

def placing_lines(out):
	"""How many lines of out tell a placement of a lone private list by the scan: counted by their text, not by their level."""
	return out.count('Placing the change list of ')


def placing(vault, folder, private):
	"""
	The text of the WARNING that tells the placement of the change list of the version folder named folder from the private folder private,
	the one whole list of it waiting (round 0.56.2, spec 1: 0.56.1's ended "and that folder holds its only list").
	"""
	return f'Placing the change list of {folder} from {private}: the vault database does not name {folder}, and that folder holds a whole list of it'


def placing_several(vault, folder, private, count):
	"""The text of the WARNING that tells the placement of the change list of the version folder named folder from private, where count whole lists of it waited (round 0.56.2, spec 1)."""
	return (f'Placing the change list of {folder} from {private}: the vault database does not name {folder}, and private folders hold {count} whole '
		"lists of it, which a disk out of the pool's list at an earlier start leaves (or a copy made by hand): one is placed, and "
		f'{folder} may read as a mix of the backups that wrote them')


def placed_warnings(out):
	"""The texts (after the job vault's path) of the lines of out, capsys's, that tell a placement by the scan at the WARNING level."""
	return [line.partition(' | ')[2] for line in out.splitlines() if line.startswith('[WARNING] ') and 'Placing the change list of ' in line]


def cut_once_its_list_has_its_name(job, first=False, database_aside=None, aside_after=1, deleting=False):
	"""
	A backup cut once its change list has its name in its private folder, whole and flushed, and before its commit point (the kill as
	prepare_change_list() returns): the vault database names the version before, or none for a first backup (first), and current_version the
	version before, or nothing. With first, a first backup of a/x.txt, b/y.txt and c.txt; else V3 changing a/x.txt after V0 to V2
	(cut_in_its_lists_write()'s versions), or, with deleting, V3 deleting a/x.txt, b/y.txt and c.txt with their folders, which empties the
	monitored folder, so V3's folder is empty (a skeleton's shape). With database_aside, the vault database is copied to that path once the
	version numbered aside_after (1 or 2) is committed (it names that version there: an older database to put back). What each version holds,
	the cut one's too (the monitored tree, unchanged since), and the list's path.
	"""
	if first:
		seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(job.monitor)}
	else:
		expected = two_versions(job)
		if database_aside is not None and aside_after == 1:
			shutil.copyfile(os.path.join(job.job_vault, MANIFEST), database_aside)
		put_text(job.monitor, 'b/y.txt', 'changed in 2')
		expected[2] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'b/y.txt', 'modify')]))
		if database_aside is not None and aside_after == 2:
			shutil.copyfile(os.path.join(job.job_vault, MANIFEST), database_aside)
		if deleting:
			for rel in ('a', 'b'):
				shutil.rmtree(os.path.join(job.monitor, rel))
			os.remove(os.path.join(job.monitor, 'c.txt'))
			events = [(False, 'delete', 'a/x.txt', None), (True, 'delete', 'a', None), (False, 'delete', 'b/y.txt', None), (True, 'delete', 'b', None),
				(False, 'delete', 'c.txt', None)]
		else:
			put_text(job.monitor, 'a/x.txt', 'changed in 3')
			events = [(False, 'modify', 'a/x.txt', None)]
		expected[3] = snapshot_tree(job.monitor)
	path = cut_as_prepare_change_list_returns(job, (lambda: run_backup(job)) if first else (lambda: backup_events(job, events, **KEPT)))
	return expected, path


def cut_as_prepare_change_list_returns(job, batch):
	"""
	batch() (a callable running a backup of job) cut once its change list has its name in its private folder, whole and flushed, and before
	its commit point: a stand-in of rv.prepare_change_list() lets the write finish, then raises Cut (asserted reached: the one list it wrote,
	at its name in a private folder of the write's mark). The list's path.
	"""
	real, written = rv.prepare_change_list, []
	def prepared(*args, **kwargs):
		written.append(real(*args, **kwargs))
		raise Cut()
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', prepared)
		with pytest.raises(Cut):
			batch()
	[path] = written
	assert os.path.isfile(path) and os.path.basename(os.path.dirname(path)).startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	return path


def v4_cut_beside_v3_removed(job):
	"""
	V0 to V3 committed (two_versions(), then c.txt changed and backed up as V2 and V3), V4 (c.txt changed again) cut once its list had its name
	(cut_as_prepare_change_list_returns()), then V3's folder and list removed by hand and the vault database emptied (empty_manifest()): it names
	no version, so the scan meets neither T-B nor the finish of a commit, and its count rule refuses V4, not the one after the newest listed
	version (V2), and history meets neither T-B's state nor T-C's (round 0.56.2, spec 2). What V0 to V3 held, and V4's list's path.
	"""
	expected = two_versions(job)
	a_change_backed_up(job, expected, 2)
	a_change_backed_up(job, expected, 3)
	put_text(job.monitor, 'c.txt', 'changed in 4')
	path = cut_as_prepare_change_list_returns(job, lambda: run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')])))
	v3_list = list_of(job, 3)
	shutil.rmtree(folder_of(job, 3))
	os.remove(os.path.join(job.job_vault, v3_list))
	empty_manifest(job)
	return expected, path


def rolls_forward_exact(job, expected, tree, info=None):
	"""The scan returns tree, a cut batch's, for its roll-forward, every version of expected but the newest listed, and the next attempt commits it: every version of expected exact. info: the scan's answer, already made (by the test), else made here."""
	info = rv.get_vault_info(job.job_vault) if info is None else info
	assert info.tree == tree and list(info.vault_info_dict) == sorted(expected)[:-1], (info.tree, list(info.vault_info_dict))
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	assert check_vault(job.job_vault, expected, set()) == []


@pytest.mark.parametrize('cut', ['before_the_commit_point', 'before_the_link', 'after_the_link'])
@pytest.mark.parametrize('database', ['removed', 'emptied', 'older'])
def test_a_lone_private_list_is_placed_where_the_database_names_no_version(r_job, root_records, capsys, tmp_path, cut, database):
	# FAILS on the base (Task 4): [before_the_commit_point] and [before_the_link] V3 returned as a cut batch's tree, to be rolled forward from
	# the monitored tree as it is now (V3 then wrong at a/x.txt and new3.txt, as on 0.56: the committed version wrong where the cut came after
	# the commit point), so its list is not at its name after the scan; [after_the_link] T-C (i), naming the list (here a VaultScanError).
	# [older] (the gate's third branch, a database naming a version below the newest listed) fails on that base alike; it passes on 9d41a0d,
	# whose gate was built for it, and it is the only case that holds it: a gate that opened for a database naming no version alone
	# (`if number is not None: return False`) passed every other case of Task 5 and would roll V3 forward over an older database
	# ([older-before_the_commit_point] and [older-before_the_link]), or refuse [older-after_the_link] with T-C (i), the link naming V3 then.
	# Spec Q105 (a), section 1.1 step 3's bracket: V3 changing a/x.txt and making new3.txt, its commit cut once its list had its name in its
	# private folder and before the commit point (before_the_commit_point: the database naming V2; the version whole as the batch made it, Q105's
	# design-check bullet, cost 2), at current_version's swap (before_the_link: the link names V2, and V2's list keeps the name it had as the
	# newest in both) or at its list's placement (after_the_link: the link names V3, V2's list renamed), the vault database then removed,
	# emptied (empty_manifest()) or, [older], put back from the copy made once V1 was committed (it names V1, below the newest listed
	# version, V2: the gate's third branch), and the monitored tree changed since. Placed:
	# versions 0 to 3, V3 exact with the rows its private list held, V2's list at the name measure_previous() gives (every list naming what the
	# oracle counts its version holding), no private folder left, current_version naming V3 (the placement makes it so for the first two cuts,
	# the third's link naming it already; the scan's own move of the link forward then finds nothing to do: no 'moving it forward' line), and
	# exactly one line that tells the placement, counted by its text. From round 0.56.2 (spec 1, Q113 (a)) the gate is gone: it pins the
	# placement over each of these databases as one state among all (test 1 of that round runs the database naming V2 too), at the name its
	# batch gave the list, which the placement's walk gives (list_of(3) == name), and the WARNING's ending is that round's (placing())
	vault = r_job.job_vault
	at = {'before_the_commit_point': 'prepare_change_list', 'before_the_link': 'swap_current_version', 'after_the_link': 'place_change_list'}[cut]
	aside = str(tmp_path / 'database.aside') if database == 'older' else None
	expected, name = cut_third_batch(r_job, (('a/x.txt', 'changed in 3'), ('new3.txt', 'new in 3')), at=at, after=cut == 'before_the_commit_point',
		database_aside=aside)
	[private] = privates(r_job)
	v2, v3 = (folder_of(r_job, number) for number in (2, 3))
	current = os.path.join(vault, 'current_version')
	assert os.readlink(current) == os.path.basename(v3 if cut == 'after_the_link' else v2)
	assert recorded_version_of(r_job) == os.path.basename(v2 if cut == 'before_the_commit_point' else v3)
	rows = list(rv.iter_change_list(os.path.join(vault, private, name)))
	assert sorted(os.path.relpath(row.path, r_job.monitor) for row in rows) == ['a/x.txt', 'new3.txt']
	if database == 'emptied':
		empty_manifest(r_job)
	else:
		lose_manifest(r_job)
		if database == 'older':
			shutil.copyfile(aside, os.path.join(vault, MANIFEST))
			assert recorded_version_of(r_job) == os.path.basename(folder_of(r_job, 1))
	put_text(r_job.monitor, 'a/x.txt', 'changed after the cut')
	os.remove(os.path.join(r_job.monitor, 'new3.txt'))
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None, (list(info.vault_info_dict), info.tree)
	assert list_of(r_job, 3) == name and privates(r_job) == []
	assert list(rv.iter_change_list(os.path.join(vault, name))) == rows
	assert os.readlink(current) == os.path.basename(v3) and 'moving it forward' not in out
	assert list_of(r_job, 2) == os.path.basename(rv.change_list_path(v2, *rv.measure_previous(v2, v3)))
	assert placing_lines(out) == 1 and placing(vault, os.path.basename(v3), os.path.join(vault, private)) in out
	assert check_vault(vault, expected, set()) == [] and view_truth.wrong_lists(vault) == []


def test_an_empty_database_over_the_only_version_cut_at_its_swap_keeps_it(job, root_records, monkeypatch):
	# FAILS on the base and on 0.56: V0 removed and made again (with no current_version and a database naming no version, the scan takes V0
	# for a first backup's cut). Spec Q105 (a), §1 test 6: test_an_empty_database_over_the_only_version_removes_it's state with its private
	# list kept: a first backup committed by the vault database and cut at current_version's swap (cut_first_backup_after_its_commit()), then
	# the database emptied (an empty file at its name), no private folder removed: V0 placed, its list at its name, current_version naming it,
	# no private folder left, V0 exact; then the next backup V1, exact
	vault = job.job_vault
	seed_monitor(job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	cut_first_backup_after_its_commit(job, monkeypatch)
	[private] = privates(job)
	[name] = os.listdir(os.path.join(vault, private))
	v0 = os.path.basename(folder_of(job, 0))
	rv.VAULTS_WITH_VERSIONS.clear()
	os.remove(os.path.join(vault, MANIFEST))
	open(os.path.join(vault, MANIFEST), 'x').close()
	# staging stays, as in the state that test pins
	assert os.path.isdir(rv.staging_path(vault))
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0] and info.tree is None
	assert list_of(job, 0) == name and privates(job) == [] and os.readlink(os.path.join(vault, 'current_version')) == v0
	assert check_vault(vault, expected, set()) == []
	put_text(job.monitor, 'c.txt', 'changed in 1')
	expected[1] = snapshot_tree(job.monitor)
	run_backup(job)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('folder_holds', ['only_the_temporary_name', 'a_list_of_0_56s_prefix'])
def test_a_private_folder_the_scan_cannot_remove_is_logged_and_its_tree_rolled_forward(r_job, root_records, monkeypatch, capsys, folder_holds):
	# pin: [only_the_temporary_name] passes on 30da3ad and on 0.56.1: the removal's failure is logged and the scan goes on, as 0.56 had it.
	# [a_list_of_0_56s_prefix] passes on 0.56.1 too (it fails on 9d41a0d, whose stop took a folder of 0.56's prefix too). Renamed from
	# test_a_private_list_of_the_tree_that_cannot_be_removed_stops_its_roll_forward, whose cases [its_list] and [its_look_fails] went with
	# the stop (round 0.56.2, spec 1, What goes 3 and 5: the user's answer of 2026-12-17, Q113 (a), "Finish, never undo"): a whole list of
	# the tree in a marked folder is placed now (where several wait, one is placed and the others' folders are the removal's, test 7), so no
	# removal can fail on the one list the tree is read from before a roll-forward. The removal is its loop
	# alone, each failure logged and left (remove_unfinished_change_lists()). [only_the_temporary_name] V3's batch killed inside its list's
	# write (cut_in_its_lists_write(): its private folder holds only the temporary name, the database naming V2), a shutil.rmtree stand-in
	# raising EACCES for that private folder (asserted reached; a stand-in, not a mode, so it holds as root too): 'Failed to remove
	# unfinished change list' logged, and the scan goes on and returns the tree, which the next attempt rolls forward, exact; the scan after
	# it removes the folder. [a_list_of_0_56s_prefix] V3's batch cut once its list has its name in its private folder and before its commit
	# point (cut_once_its_list_has_its_name()), its private folder renamed to a name of CHANGE_LIST_FOLDER_PREFIX alone, as 0.56's mkdtemp()
	# made one, the list at its name whole there: nothing places such a list (place_lone_private_list() takes the write's marked folders
	# alone), so the same stand-in gives the same outcome as with only the temporary name
	vault = r_job.job_vault
	if folder_holds == 'only_the_temporary_name':
		expected = cut_in_its_lists_write(r_job)
	else:
		expected, _ = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	if folder_holds == 'a_list_of_0_56s_prefix':
		os.rename(os.path.join(vault, private), os.path.join(vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'k2p_9x7q'))
		[private] = privates(r_job)
		assert not private.startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	folder = os.path.join(vault, private)
	held = os.listdir(folder)
	tree = folder_of(r_job, 3)
	rv.VAULTS_WITH_VERSIONS.clear()
	reached = []
	real_rmtree = shutil.rmtree
	def rmtree(path, *args, **kwargs):
		if os.fspath(path) == folder:
			reached.append(path)
			raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
		return real_rmtree(path, *args, **kwargs)
	capsys.readouterr()
	with monkeypatch.context() as patched:
		patched.setattr(rv.shutil, 'rmtree', rmtree)
		info = rv.get_vault_info(vault)
	assert reached
	assert f'Failed to remove unfinished change list {folder}: ' in capsys.readouterr().out
	assert info.tree == tree and list(info.vault_info_dict) == [0, 1, 2] and os.listdir(folder) == held
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault,
		vaultInfo=info, matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3] and privates(r_job) == []
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('placed', ['a_first_backup', 'a_later_version'])
def test_the_version_a_scan_placed_is_kept_by_that_scan_and_has_its_link(r_job, root_records, monkeypatch, capsys, placed):
	# FAILS on the base (Task 4): nothing is placed there: [a_first_backup] V0 removed as a first backup's cut (no current_version);
	# [a_later_version] V3 returned as a cut batch's tree (current_version names V2), its list not at its name after the scan. Spec Q105 (a),
	# §1 test 11: a commit cut at current_version's swap (past its list's rename and its commit point; the link absent for a first backup,
	# naming V2 for V3), the vault database then lost (emptied for a first backup, kept as this test was written: a removed one there, with no
	# change list showing, met the layout check's fourth text first, until round 0.56.2's Task 1c (Q124 (b)) let a lone V0 whose whole list
	# waits pass off a pool, which test_off_a_pool_a_first_backups_v0_cut_once_its_list_was_whole_is_placed_over_a_database_removed runs, so the
	# emptied database stays the state of a database lost by an empty file; removed for V3): the scan places the list, reads the listing again
	# and runs the orphan step from it,
	# so after that same scan the version's folder and its list are there (a newest of None carried over from the first pass would take the
	# placed V0 for a skeleton and remove it, its list left behind), current_version names it, with one placement line; then a next batch cut
	# before its own commit (at prepare_change_list()) is rolled forward, exact, as current_version names the newest version (with no link the
	# rule would meet no record at all: T-C (iv))
	vault = r_job.job_vault
	current = os.path.join(vault, 'current_version')
	if placed == 'a_first_backup':
		seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
		expected = {0: snapshot_tree(r_job.monitor)}
		cut_first_backup_after_its_commit(r_job, monkeypatch)
		assert not os.path.lexists(current)
		empty_manifest(r_job)
	else:
		expected, _ = cut_third_batch(r_job, at='swap_current_version')
		lose_manifest(r_job)
	number = max(expected)
	[private] = privates(r_job)
	[name] = os.listdir(os.path.join(vault, private))
	folder = os.path.basename(folder_of(r_job, number))
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == list(range(number + 1)) and info.tree is None, (list(info.vault_info_dict), info.tree)
	assert list_of(r_job, number) == name and os.readlink(current) == folder and privates(r_job) == []
	assert placing_lines(capsys.readouterr().out) == 1
	assert kept_versions_wrong(r_job, expected) == []
	put_text(r_job.monitor, 'c.txt', f'changed in {number + 1}')
	expected[number + 1] = snapshot_tree(r_job.monitor)
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(Cut):
			run_backup(r_job)
	tree = folder_of(r_job, number + 1)
	assert list_of(r_job, number + 1) is None
	rv.VAULTS_WITH_VERSIONS.clear()
	rolls_forward_exact(r_job, expected, tree)


def test_a_private_list_in_a_folder_of_0_56s_prefix_is_never_placed(r_job, root_records, capsys):
	# pin: passes on the base, which places nothing, and must keep passing with the placement. Spec Q105 (a): a list a private folder of
	# 0.56's prefix alone holds may be part of one (0.56 wrote it at its name: a kill inside that write), so it is never placed. A first
	# backup cut once its list has its name in its private folder and before its commit point (cut_once_its_list_has_its_name(): the
	# database names no version, no current_version), that folder then renamed to a name of CHANGE_LIST_FOLDER_PREFIX alone, as 0.56's
	# mkdtemp() made one, the list at its name whole there: the scan removes V0 and the folder as 0.56 does, with no placement line, and the
	# next backup makes V0 again, exact
	vault = r_job.job_vault
	expected, path = cut_once_its_list_has_its_name(r_job, first=True)
	os.rename(os.path.dirname(path), os.path.join(vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'k2p_9x7q'))
	v0 = folder_of(r_job, 0)
	assert recorded_version_of(r_job) is None and not os.path.lexists(os.path.join(vault, 'current_version'))
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	assert info.vault_info_dict == {} and info.tree is None and not os.path.lexists(v0) and privates(r_job) == []
	assert placing_lines(capsys.readouterr().out) == 0
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []


def pool_v2_over_an_emptied_database(job, fake_pool, disks=('a', 'b')):
	"""
	V0 to V2 on the stand-in pool over disks (their job vault's folders made, empty), then the vault database emptied, V2's placed change list
	removed and the tree changed since (a/x.txt changed again): V2 is the one folder with no list, after the newest listed version, V1, and
	the pool's view shows current_version naming V2. (what V0 to V2 hold, the disks' real paths, V1's and V2's folder names.)
	"""
	branches = fake_pool.add(job.vault, list(disks))
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name))
	expected = two_versions(job)
	a_change_backed_up(job, expected, 2)
	v1, v2 = (os.path.basename(folder_of(job, number)) for number in (1, 2))
	assert os.readlink(os.path.join(job.job_vault, 'current_version')) == v2
	empty_manifest(job)
	os.remove(os.path.join(job.job_vault, list_of(job, 2)))
	put_text(job.monitor, 'a/x.txt', 'changed since')
	rv.VAULTS_WITH_VERSIONS.clear()
	return expected, branches, v1, v2


def test_on_a_pool_current_version_is_read_on_each_disk_the_highest_number_taken(r_job, root_records, fake_pool, capsys):
	# FAILS on the base (Task 2, Q106 (c)): T-C (iv) with the pool's opening, as current_version was not taken as a record on a pool. Spec 1.1
	# step 3 and Q106 (a), VM test 1's state on the stand-in pool (pool_v2_over_an_emptied_database(), disks a, b, c and d): disk a's
	# current_version names V1, stale (a disk out of the pool's list at V2's swap and listed again ahead of the disk that took the new link:
	# vmprobe2), disk b's names V2, disk c's names V0, an older stale copy on a disk listed after the newest one, and disk d's is a text naming
	# no version folder, which counts only where no other does; the pool shows a's. Read through the pool, V1 is the newest listed version, so
	# V2 would be rolled forward from the changed tree (Q106 (d)); read on each disk, the highest number is V2's, wherever it stands in the
	# list (the first link read names V1, which rolls V2 forward; the last one with a number names V0, which gives T-C (iv) with the tree
	# clause): T-C (ii) naming V2, five times (the first open, then twice at both doors), nothing changed but the database the first open
	# makes. Its step, the empty file at V2's zero name: V0 to V2 exact, V2 as committed
	vault = r_job.job_vault
	expected, branches, v1, v2 = pool_v2_over_an_emptied_database(r_job, fake_pool, ('a', 'b', 'c', 'd'))
	v0 = os.path.basename(folder_of(r_job, 0))
	for branch, text in zip(branches, (v1, v2, v0, 'no_such_folder')):
		link_on_a_disk(r_job, branch, text)
	current = os.path.join(vault, 'current_version')
	os.remove(current)
	os.symlink(v1, current)
	refused_once_over_its_open(r_job, not_vouched(vault, v2, True, link_names_it=True))
	open(os.path.join(vault, zero_list(v2)), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2] and info.tree is None
	assert kept_versions_wrong(r_job, expected) == []


@pytest.mark.parametrize('trouble', ['a_file_on_one_disk', 'eio_on_one_disk', 'a_link_to_no_version'])
def test_a_disks_current_version_that_cannot_vouch(r_job, root_records, fake_pool, monkeypatch, capsys, trouble):
	# FAILS: [a_file_on_one_disk] and [eio_on_one_disk] on the base (Task 2, Q106 (c)) give T-C (iv) with the pool's opening, as no disk is read.
	# [a_link_to_no_version] fails there by T-C's opening alone, the pool's under Q106 (c): its variant, (iv), is the base's too. Spec Q106 (a)
	# (the plan's Calls to confirm 10), pool_v2_over_an_emptied_database()'s state on disks a and b. [a_file_on_one_disk]: the pool's view shows
	# disk b's link naming V2 while disk a holds a file at current_version: the no-link refusal naming a's path. [eio_on_one_disk]: disk a's
	# link names V1, disk b's V2, the pool showing b's, and a readlink stand-in answers EIO on disk a (asserted reached, and b read too: every
	# disk is tried before the failure is raised): 'cannot read' naming a's path. [a_link_to_no_version]: the only link, on disk a and shown by
	# the pool, names no version folder, so it vouches for nothing, as off a pool: T-C (iv). Each five times, nothing changed but the database
	# the first open makes, and nothing on either disk
	vault = r_job.job_vault
	expected, branches, v1, v2 = pool_v2_over_an_emptied_database(r_job, fake_pool)
	on_a, on_b = (os.path.join(branch, r_job.job_name, 'current_version') for branch in branches)
	if trouble == 'a_file_on_one_disk':
		with open(on_a, 'w') as f:
			f.write('no link')
		link_on_a_disk(r_job, branches[1])
		text = f"{on_a} is no link, which the daemon's own never is: it is left as it is (move it away, and the next attempt goes on, or names what is next)"
	elif trouble == 'eio_on_one_disk':
		link_on_a_disk(r_job, branches[0], v1)
		link_on_a_disk(r_job, branches[1])
		text = f'cannot read {on_a}: {os.strerror(errno.EIO)}'
	else:
		current = os.path.join(vault, 'current_version')
		os.remove(current)
		os.symlink('no_such_folder', current)
		link_on_a_disk(r_job, branches[0])
		text = not_vouched(vault, v2, True, tree=True)
	disks = [untouched(os.path.join(branch, r_job.job_name)) for branch in branches]
	read, failed = [], []
	with monkeypatch.context() as patched:
		if trouble == 'eio_on_one_disk':
			real = os.readlink
			def readlink(path, *args, **kwargs):
				if os.fspath(path) in (on_a, on_b):
					read.append(os.fspath(path))
				if os.fspath(path) == on_a:
					failed.append(path)
					raise OSError(errno.EIO, os.strerror(errno.EIO), path)
				return real(path, *args, **kwargs)
			patched.setattr(os, 'readlink', readlink)
		refused_once_over_its_open(r_job, text)
	assert [untouched(os.path.join(branch, r_job.job_name)) for branch in branches] == disks
	if trouble == 'eio_on_one_disk':
		assert failed and set(read) == {on_a, on_b}
	assert kept_versions_wrong(r_job, expected) == []


@pytest.mark.parametrize('folder', ['of_0_56s_prefix', 'of_the_writes_mark'])
def test_a_disk_out_of_the_pools_list_after_the_whole_read_stops_the_orphan_rule_before_it_judges(r_job, root_records, fake_pool, monkeypatch, folder):
	# FAILS: [of_0_56s_prefix] with the guard.require() that read_job_vault_r() makes right after the orphan rule's per-disk read of
	# current_version [Q106] (a) taken out (a guard's pin: run so in round 0.56.1's Task 3 fix round, the line commented out and restored
	# (t3-fix-report.md), and on a scratch copy in its Task 5 (task-5-report.md), both in that round's git-ignored build folder; no run of
	# this round's takes it out): V3's commit
	# cut after the link's swap and before its list's placement (at place_change_list, so V3's list, its only one, waits in a private folder,
	# renamed here to a name of 0.56's prefix alone, which the placement of a lone list never takes [Q105] (a), so the orphan rule meets it),
	# the database emptied; disk b holds V3's link, disk a a stale link naming V2 (the stand-in's own view, the job vault's link, names
	# V3; the per-disk read is what reads the two), and b leaves the
	# pool's list (FakePool.leave(): still mounted, which the guard's own list comparison tells) once the scan's whole read is done, before the
	# orphan rule reads the disks. The read then sees disk a alone: V2, the newest listed version, so V3 is judged a cut batch's and the removal
	# of the private folders, which no check comes before, takes V3's list. With the check after the read the scan raises PoolNotReady, the
	# private folder and V3 left as they were (what the asserts read); once b is listed again the read sees V3's link: T-C (i), naming that list (one
	# of 0.56's prefix, named as current_version names V3), as at the scan's first look (nothing changed but the database the open makes).
	# [of_the_writes_mark] the same state, the private folder of the write's mark as the commit made it, so the scan places V3's list (spec
	# Q105 (a)); the placement must not take the private folder away while b is out of the pool's list. With the check the scan raises
	# PoolNotReady, nothing placed or removed; once b is listed again the list is placed: versions 0 to 3, every one exact, no private folder
	# left. What this pins at this round's head is place_lone_private_list()'s check before its WARNING: b is already out of the pool's list
	# when the placement runs, so that check fires first (the private folder is removed inside the placement, after its list's rename), and
	# the check after the placement's walks, before the list's rename, is not reached here; the test that pins that one is
	# test_a_disk_out_of_the_pools_list_during_the_previous_lists_measure_stops_the_placement_before_its_rename. Round 0.56.1's Task 5 ran a
	# scratch copy without the guard the placement makes before it acts and this test failed there (task-5-report.md of that round's
	# git-ignored build folder); at this round's head that check is what stops this state, by reading, not run without it
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	v2 = os.path.basename(folder_of(r_job, 2))
	expected[3] = commit_cut_at(r_job, monkeypatch, 'place_change_list')
	v3 = os.path.basename(folder_of(r_job, 3))
	assert os.readlink(os.path.join(vault, 'current_version')) == v3 and list_of(r_job, 3) is None
	if folder == 'of_0_56s_prefix':
		[private] = privates(r_job)
		os.rename(os.path.join(vault, private), os.path.join(vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'k2p_9x7q'))
	empty_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	link_on_a_disk(r_job, branches[0], v2)
	link_on_a_disk(r_job, branches[1])
	private = [os.path.join(vault, name) for name in privates(r_job)]
	lists = [os.path.join(folder, name) for folder in private for name in os.listdir(folder) if name.startswith(v3 + '--')]
	assert len(lists) == 1, private
	held = {folder: untouched(folder) for folder in private}
	real, left = rv.read_vault_whole, []
	def goes(*args, **kwargs):
		result = real(*args, **kwargs)
		if not left:
			left.append(True)
			fake_pool.leave(r_job.vault, branches[1])
		return result
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'read_vault_whole', goes)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(vault)
	assert left
	assert [os.path.join(vault, name) for name in privates(r_job)] == private
	assert {folder: untouched(folder) for folder in private} == held, "V3's only list is gone or changed"
	assert os.path.isdir(os.path.join(vault, v3)) and list_of(r_job, 3) is None
	fake_pool.come_back(r_job.vault, branches[1])
	if folder == 'of_0_56s_prefix':
		refused_once_over_its_open(r_job, not_vouched(vault, v3, True, private=lists))
		return
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None and privates(r_job) == []
	assert list_of(r_job, 3) == os.path.basename(lists[0])
	assert kept_versions_wrong(r_job, expected) == []


def test_a_disk_out_of_the_pools_list_during_the_previous_lists_measure_stops_the_placement_before_its_rename(r_job, root_records, fake_pool, monkeypatch):
	# FAILS on 9d41a0d: V2's list is renamed to the size measure_previous() gave and V3's list placed, with disk b out of the pool's list
	# (the guard is asked only after, by the scan's next read), where a walk that missed what disk b holds would put a short size into the name
	# (place_change_list()'s flush only warns on a pool problem). Spec Q105 (a), the placement's walk on a pool, as the scan's other walks that
	# decide an act are checked right after (the skeleton's, read_job_vault_r()): V3's commit cut at current_version's swap (cut_third_batch()
	# at 'swap_current_version': the link names V2, and V2's list keeps the name it had as the newest) on the stand-in pool, the database
	# emptied, so the placement takes V3's one list; a measure_previous() stand-in does the real walk, then takes disk b out of the pool's list
	# (asserted reached, with a name for V2's list that differs from the one it has). The scan raises PoolNotReady, V2's list keeps its name
	# and V3's stays in its private folder; once disk b is listed again the next scan places it, V2's list at the measured name, every
	# version exact
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	expected, name = cut_third_batch(r_job, at='swap_current_version')
	empty_manifest(r_job)
	[private] = privates(r_job)
	v2, v3 = (folder_of(r_job, number) for number in (2, 3))
	old = list_of(r_job, 2)
	measured = os.path.basename(rv.change_list_path(v2, *rv.measure_previous(v2, v3)))
	assert measured != old
	rv.VAULTS_WITH_VERSIONS.clear()
	real, reached = rv.measure_previous, []
	def measure_previous(*args, **kwargs):
		result = real(*args, **kwargs)
		reached.append(result)
		fake_pool.leave(r_job.vault, branches[1])
		return result
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'measure_previous', measure_previous)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(vault)
	assert reached
	assert list_of(r_job, 2) == old and list_of(r_job, 3) is None
	assert privates(r_job) == [private] and os.listdir(os.path.join(vault, private)) == [name]
	fake_pool.come_back(r_job.vault, branches[1])
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None and privates(r_job) == []
	assert list_of(r_job, 2) == measured and list_of(r_job, 3) == name
	assert kept_versions_wrong(r_job, expected) == []


# ---- round 0.56.2, spec 1 (Q113 (a), Q114 (a), "Finish, never undo"): a whole change list of the one folder with no list placed whatever the
# vault database names, its name from one walk of that folder; no whole list of that folder removed but the others of several, one being placed

def walked_name(folder):
	"""The name the placement gives the change list of the version folder at folder: change_list_path() of one walk of it (measure_version())."""
	return os.path.basename(rv.change_list_path(folder, *rv.measure_version(folder, set())))


def measured_name(previous, tree):
	"""The name the placement gives the list of the version before, previous, beside the placed folder tree (measure_previous())."""
	return os.path.basename(rv.change_list_path(previous, *rv.measure_previous(previous, tree)))


@pytest.mark.parametrize('where', ['no_pool', 'pool'])
@pytest.mark.parametrize('database', ['names_the_version_before', 'names_an_older_version', 'emptied'])
def test_a_batch_cut_once_its_list_has_its_name_is_placed_whatever_the_database_names(r_job, root_records, fake_pool, capsys, where, database):  # test 1
	# FAILS: [names_the_version_before] 0.56.1's gate is shut: V3 returned as a tree (info.tree), its private folder removed, the next
	# batch rolling it forward from the tree as it is then (a/x.txt's first change lost).
	# pin: [names_an_older_version] (cut_once_its_list_has_its_name(r_job, database_aside=<path>), the copy taken right after V1's commit put
	# back over the database after the cut) [emptied] (empty_manifest(r_job) after the cut) 0.56.1 places it too, at its own name, which the
	# walk's must equal; but for the WARNING's ending, this round's text, asserted last (0.56.1's ends "and that folder holds its only list").
	# Spec 1, test 1 (the user's answer of 2026-12-17, Q113 (a)): V0 to V2, V3 changing a/x.txt cut as prepare_change_list() returns (its list
	# whole at its name in its private folder, before the commit point), the database then as database says, the monitored a/x.txt changed
	# again before the scan; on the stand-in pool where says so. get_vault_info(): one WARNING, no tree, versions 0 to 3, no private folder
	# left, current_version naming V3, V3's list at its walk's name and V2's at its measured name, V0 to V3 exact (check_vault()); then V4
	# (a whole comparison, the database lagging) and V5 by two batches, every version exact
	vault = r_job.job_vault
	pooled = where == 'pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	aside = os.path.join(r_job.root, 'database.aside') if database == 'names_an_older_version' else None
	expected, path = cut_once_its_list_has_its_name(r_job, database_aside=aside)
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	v2, v3 = (folder_of(r_job, number) for number in (2, 3))
	assert recorded_version_of(r_job) == os.path.basename(v2) and list_of(r_job, 3) is None
	if database == 'names_an_older_version':
		lose_manifest(r_job)
		shutil.copyfile(aside, os.path.join(vault, MANIFEST))
		assert recorded_version_of(r_job) == os.path.basename(folder_of(r_job, 1))
	elif database == 'emptied':
		empty_manifest(r_job)
	put_text(r_job.monitor, 'a/x.txt', 'changed again before the scan')
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert privates(r_job) == [] and os.readlink(os.path.join(vault, 'current_version')) == os.path.basename(v3)
	assert list_of(r_job, 3) == walked_name(v3) and list_of(r_job, 2) == measured_name(v2, v3)
	assert check_vault(vault, expected, set()) == []
	warnings = placed_warnings(out)
	assert len(warnings) == 1, out
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	put_text(r_job.monitor, 'c.txt', 'changed in 5')
	expected[5] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
	assert check_vault(vault, expected, set()) == [] and view_truth.wrong_lists(vault) == []
	assert warnings == [placing(vault, os.path.basename(v3), os.path.dirname(path))]


def test_a_list_of_the_folder_the_link_names_is_placed_under_an_older_copy_of_the_database(r_job, root_records, capsys, tmp_path):  # test 1's last case
	# FAILS: 0.56.1 refuses with T-C (i), naming the list (the link names V3, and the database, naming V2, the newest listed, shuts its gate).
	# Spec 1, What the operator sees: a marked list of a folder that current_version names, under a database naming the newest version (an
	# older copy put back), is placed. V3 cut at place_change_list() (cut_third_batch(..., database_aside=<path>, aside_after=2): the link
	# naming V3, V2's list already renamed), the database put back as it was after V2's commit: the next scan places V3, one WARNING, no
	# 'moving it forward' line, the link as it was, V3's list at its walk's name, V2's at its measured name, no private folder left; V3 and V4 exact
	vault = r_job.job_vault
	aside = str(tmp_path / 'database.aside')
	expected, name = cut_third_batch(r_job, database_aside=aside, aside_after=2)
	[private] = privates(r_job)
	v2, v3 = (folder_of(r_job, number) for number in (2, 3))
	current = os.path.join(vault, 'current_version')
	assert os.readlink(current) == os.path.basename(v3) and recorded_version_of(r_job) == os.path.basename(v3)
	lose_manifest(r_job)
	shutil.copyfile(aside, os.path.join(vault, MANIFEST))
	assert recorded_version_of(r_job) == os.path.basename(v2)
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert placed_warnings(out) == [placing(vault, os.path.basename(v3), os.path.join(vault, private))] and 'moving it forward' not in out
	assert os.readlink(current) == os.path.basename(v3) and privates(r_job) == []
	assert list_of(r_job, 3) == walked_name(v3) and list_of(r_job, 2) == measured_name(v2, v3)
	assert check_vault(vault, expected, set()) == []
	put_text(r_job.monitor, 'c.txt', 'changed in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
	assert check_vault(vault, expected, set()) == []


def two_whole_lists(job, pool=None, database='names_the_version_before'):
	"""
	Probe T1's real sequence (spec 1, test 7): V3 changing a/x.txt cut once its list had its name (cut_once_its_list_has_its_name()); its
	private folder hidden, moved out of the job vault, as a disk out of the pool's list at the daemon's first look hides it; the monitored tree
	changed (a/x.txt again, new3.txt made); a scan, which shows no list of V3 and returns its tree for the roll-forward; the roll-forward's
	attempt cut once its own list had its name; the first folder put back; a/x.txt changed once more; then the database naming V2
	(names_the_version_before) or emptied (empty_manifest()). pool: the fake_pool fixture, the vault on its stand-in pool (disks a and b),
	or None. The stand-in hides no part of the tree, so V3 holds the roll-forward's tree whichever list is placed. What each version holds
	(V3's that tree), and the paths of the earlier attempt's list and the later one's.
	"""
	vault = job.job_vault
	if pool is not None:
		for branch in pool.add(job.vault, ['a', 'b']):
			os.makedirs(os.path.join(branch, job.job_name))
	expected, _ = cut_once_its_list_has_its_name(job)
	hidden = os.path.join(job.root, 'the disk out of the list')
	os.makedirs(hidden)
	[first] = privates(job)
	shutil.move(os.path.join(vault, first), os.path.join(hidden, first))
	put_text(job.monitor, 'a/x.txt', 'changed after the first cut')
	put_text(job.monitor, 'new3.txt', 'made after the first cut')
	expected[3] = snapshot_tree(job.monitor)
	rv.VAULTS_WITH_VERSIONS.clear()
	info = rv.get_vault_info(vault)
	assert info.tree is not None and list(info.vault_info_dict) == [0, 1, 2]
	real = rv.prepare_change_list
	def prepared(*args, **kwargs):
		real(*args, **kwargs)
		raise Cut()
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', prepared)
		with pytest.raises(Cut):
			rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
				matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	[second] = privates(job)
	shutil.move(os.path.join(hidden, first), os.path.join(vault, first))
	put_text(job.monitor, 'a/x.txt', 'changed after the second cut')
	if database == 'emptied':
		empty_manifest(job)
	[earlier], [later] = ([os.path.join(vault, folder, name) for name in os.listdir(os.path.join(vault, folder))] for folder in (first, second))
	return expected, earlier, later


def ordered_privates(job, first, second):
	"""The private folders of the lists first and second renamed so that first's sorts first by path (never mkdtemp()'s draw): the lists' new paths."""
	paths = []
	for path, tag in ((first, 'aaaaaaaa'), (second, 'zzzzzzzz')):
		folder = os.path.join(job.job_vault, rv.WHOLE_LIST_FOLDER_PREFIX + tag)
		os.rename(os.path.dirname(path), folder)
		paths.append(os.path.join(folder, os.path.basename(path)))
	return paths


def rows_of(job, number):
	"""The rows of the change list of the version numbered number."""
	return list(rv.iter_change_list(os.path.join(job.job_vault, list_of(job, number))))


# the sweep's states and three of this round's: the window (cut_once_its_list_has_its_name(): the database and the link naming V2, V3's whole
# list in its marked private folder), and two whole lists of V3 (test 7's state, two_whole_lists()) under a database naming V2 or emptied
REMOVAL_STATES = SWEEP_STATES + [('the window', 'kept', 'kept'), ('two lists', 'kept', 'kept'), ('two lists', 'emptied', 'kept')]


@pytest.mark.parametrize('state', REMOVAL_STATES, ids=['-'.join((shape, f'database_{database}', f'link_{link}')).replace(', ', '_').replace(' ', '_')
	for shape, database, link in REMOVAL_STATES])
def test_the_scan_removes_no_whole_list_of_a_folder_that_has_no_list(r_job, root_records, monkeypatch, state):  # test 3
	# FAILS: [the window] [two lists, kept] 0.56.1 removes a whole list of V3 with its folder; [two lists, emptied] 0.56.1 refuses it with T-C
	# (i) before any removal (the assertion that the scan did not refuse). pin: SWEEP_STATES, read alike.
	# Spec 1, test 3 (Q113 (a): the scan never removes a whole change list of the one folder with no list that the count rule lets stand,
	# but the others of several, one being placed). Each state built (sweep_state() for the sweep's), then a scan (get_vault_info(), a refusal
	# let through): a shutil.rmtree stand-in records each private folder it removes, with its listing and the job vault's version folders
	# with no list at that moment (version_folders_without_list()); no recorded name '<F>--<record>' (CHANGE_LIST_RECORD reads <record>)
	# whose <F> is one of them. A list whose folder does not show counts for none here (these states are off a pool, where the removal takes it
	# by design; on a pool the scan refuses it before the removal: round 0.56.2's Task 1b, Q117 (ii) (c)). The
	# three states of this round's own are placed on the branch, so the scan is asserted not to refuse there (a refusal removes nothing and
	# would pass for nothing); the stand-in is asserted reached where the scan must remove a private folder whatever it places, the two-list
	# states
	shape, database, _ = state
	vault = r_job.job_vault
	if shape == 'the window':
		cut_once_its_list_has_its_name(r_job)
		rv.VAULTS_WITH_VERSIONS.clear()
	elif shape == 'two lists':
		two_whole_lists(r_job, None, 'emptied' if database == 'emptied' else 'names_the_version_before')
		rv.VAULTS_WITH_VERSIONS.clear()
	else:
		sweep_state(r_job, state, monkeypatch)
	removed = []
	real_rmtree = shutil.rmtree
	def rmtree(path, *args, **kwargs):
		if os.path.basename(os.fspath(path)).startswith(rv.CHANGE_LIST_FOLDER_PREFIX):
			removed.append((os.fspath(path), os.listdir(path), rv.version_folders_without_list(os.listdir(vault))))
		return real_rmtree(path, *args, **kwargs)
	refused = None
	with monkeypatch.context() as patched:
		patched.setattr(rv.shutil, 'rmtree', rmtree)
		try:
			rv.get_vault_info(vault)
		except rv.VaultScanError as e:
			refused = e.reason
	if shape in ('the window', 'two lists'):
		# the branch places these ('the window': its one list, and the scan's removal takes no private folder; 'two lists': one of the two, the other's folder removed): a
		# scan that refused would leave `whole` empty for nothing
		assert refused is None, refused
	if shape == 'two lists':
		assert removed
	whole = [(path, name) for path, held, without in removed for name in held
		if name.rpartition('--')[0] in without and rv.CHANGE_LIST_RECORD.fullmatch(name.rpartition('--')[2])]
	assert whole == [], (whole, refused)


def test_on_a_pool_the_removal_is_followed_by_the_pools_check_and_no_folder_flush_before_the_repair(r_job, root_records, fake_pool, monkeypatch):  # test 4
	# FAILS: 0.56.1 flushes the job vault's folder between (fsync_vault_folder() called). Spec 1, test 4 (What goes 3, the flush; What stays,
	# the pool check after the removal): V3 cut inside its list's write (cut_in_its_lists_write(): its private folder holds only the
	# temporary name, the database naming V2) on the stand-in pool; stand-ins record, in order, shutil.rmtree of its private folder,
	# PoolGuard.require(), fsync_vault_folder() and prepare_roll_forward()'s entry: from the removal on, the pool's check comes first, then
	# the repair's entry, and no fsync_vault_folder() call between the removal and that entry; the tree rolls forward exact
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	expected = cut_in_its_lists_write(r_job)
	[private] = privates(r_job)
	folder = os.path.join(vault, private)
	tree = folder_of(r_job, 3)
	assert rv.PoolGuard([vault]).covers(vault)
	rv.VAULTS_WITH_VERSIONS.clear()
	events = []
	real_rmtree, real_require, real_flush, real_prepare = shutil.rmtree, rv.PoolGuard.require, rv.fsync_vault_folder, rv.prepare_roll_forward
	def rmtree(path, *args, **kwargs):
		if os.fspath(path) == folder:
			events.append('removal')
		return real_rmtree(path, *args, **kwargs)
	def require(self, *args, **kwargs):
		events.append('pool check')
		return real_require(self, *args, **kwargs)
	def flush(*args, **kwargs):
		events.append('flush')
		return real_flush(*args, **kwargs)
	def prepare(*args, **kwargs):
		events.append('repair')
		return real_prepare(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv.shutil, 'rmtree', rmtree)
		patched.setattr(rv.PoolGuard, 'require', require)
		patched.setattr(rv, 'fsync_vault_folder', flush)
		patched.setattr(rv, 'prepare_roll_forward', prepare)
		info = rv.get_vault_info(vault)
	assert 'removal' in events and 'repair' in events, events
	after = events[events.index('removal'):events.index('repair') + 1]
	assert after[1] == 'pool check' and 'flush' not in after, events
	assert privates(r_job) == []
	rolls_forward_exact(r_job, expected, tree, info)


def test_a_skeleton_whose_whole_list_waits_is_placed_with_its_deletion_rows(r_job, root_records):  # test 6
	# FAILS: 0.56.1 removes V3 as a skeleton and the next batch makes it again, where the database names V2 (the gate is shut there; over
	# an emptied database 0.56.1 places it). Spec 1, test 6: cut_once_its_list_has_its_name(deleting=True) (V3's batch deletes a/x.txt,
	# b/y.txt and c.txt with their folders, so its folder is empty), the database left naming V2. Placed: V3 listed, its folder empty, its
	# list's rows the batch's (the deletions), no private folder left, V0 to V3 exact; V4 exact
	vault = r_job.job_vault
	expected, path = cut_once_its_list_has_its_name(r_job, deleting=True)
	v3 = folder_of(r_job, 3)
	assert os.listdir(v3) == [] and recorded_version_of(r_job) == os.path.basename(folder_of(r_job, 2))
	rows = list(rv.iter_change_list(path))
	assert {os.path.relpath(row.path, r_job.monitor) for row in rows if row.event == 'delete'} >= {'a/x.txt', 'b/y.txt', 'c.txt'}, rows
	rv.VAULTS_WITH_VERSIONS.clear()
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert os.listdir(v3) == [] and privates(r_job) == [] and rows_of(r_job, 3) == rows
	assert check_vault(vault, expected, set()) == []
	put_text(r_job.monitor, 'c.txt', 'made in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('where', ['no_pool', 'pool'])
@pytest.mark.parametrize('database', ['names_the_version_before', 'emptied'])
@pytest.mark.parametrize('first', ['the_earlier_list', 'the_later_list'])
def test_of_several_whole_lists_one_is_placed(r_job, root_records, fake_pool, capsys, where, database, first):  # test 7, replaces e4b2801's test_two_private_lists_of_a_folder_with_no_list_are_each_named
	# FAILS: 0.56.1 refuses with T-C (i) [emptied], or returns the tree [names_the_version_before]. Spec 1, test 7 (Q113 (a): one placed,
	# the first by path, no several-lists branch). Probe T1's real sequence (two_whole_lists()): V3 cut once its list had its name; its
	# private folder hidden (moved out of the job vault); the roll-forward attempt cut once its own list had its name; the first folder put
	# back. The order forced by renaming the two private folders (ordered_privates(), never mkdtemp()'s draw): the first by path placed at its
	# walk's name, the WARNING naming 2, one 'Removing unfinished change list:' line (the other folder's), privates() == []; no tree, no list
	# name wrong; each version's rows read against what its batch changed (V0 to V2's as their batches wrote them, V3's the placed list's: the
	# oracle's wrong_lists() compares names only); V4 and V5 exact; a last scan with nothing to do
	vault = r_job.job_vault
	expected, earlier, later = two_whole_lists(r_job, fake_pool if where == 'pool' else None, database)
	assert rv.PoolGuard([vault]).covers(vault) == (where == 'pool')
	placed, other = ordered_privates(r_job, *((earlier, later) if first == 'the_earlier_list' else (later, earlier)))
	rows = {path: list(rv.iter_change_list(path)) for path in (placed, other)}
	before = {number: rows_of(r_job, number) for number in (0, 1, 2)}
	v3 = folder_of(r_job, 3)
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert placed_warnings(out) == [placing_several(vault, os.path.basename(v3), os.path.dirname(placed), 2)]
	assert [line.partition('Removing unfinished change list: ')[2] for line in out.splitlines() if 'Removing unfinished change list: ' in line] == [os.path.dirname(other)]
	assert privates(r_job) == [] and list_of(r_job, 3) == walked_name(v3) and view_truth.wrong_lists(vault) == []
	assert {number: rows_of(r_job, number) for number in (0, 1, 2, 3)} == {**before, 3: rows[placed]}
	assert check_vault(vault, expected, set()) == []
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	put_text(r_job.monitor, 'b/y.txt', 'changed in 5')
	expected[5] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'b/y.txt', 'modify')]))
	assert check_vault(vault, expected, set()) == [] and view_truth.wrong_lists(vault) == []
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert list(info.vault_info_dict) == [0, 1, 2, 3, 4, 5] and info.tree is None and privates(r_job) == []
	assert placing_lines(out) == 0 and 'Removing unfinished' not in out


def test_a_private_folder_that_cannot_be_removed_beside_the_placed_list_is_left_and_removed_later(r_job, root_records):  # test 8
	# FAILS: 0.56.1's stop raises VaultScanError ('cannot remove <folder>, which holds a change list of V3'), no tree returned. Spec 1, test 8 (What goes
	# 3: the removal's loop alone, each failure logged and left, as 0.56 had it). Test 7's state (two_whole_lists()), the database naming V2,
	# the two private folders renamed so that the one to be left sorts second (the first by path is the one placed, as test 7 forces it, never
	# mkdtemp()'s draw); that folder's removal failing by a shutil.rmtree stand-in raising EACCES for it (asserted reached; probe S6 used mode
	# 0555, which root ignores, so a mode would fail at the gates' whole suite): V3 placed (its rows the first by path's, read before the scan),
	# its 'Failed to remove unfinished change list' line,
	# the folder left, the next backup exact; the stand-in gone, the next scan removes the folder
	vault = r_job.job_vault
	expected, earlier, later = two_whole_lists(r_job)
	placed, left = ordered_privates(r_job, earlier, later)
	folder = os.path.dirname(left)
	v3 = folder_of(r_job, 3)
	# the rows of the first by path, read before the scan: the placed list's, which V3 then reads
	placed_rows = list(rv.iter_change_list(placed))
	assert placed_rows and placed_rows != list(rv.iter_change_list(left))
	reached, lines = [], []
	real_rmtree, real_log = shutil.rmtree, rv.backuperTeeLogToTl
	def rmtree(path, *args, **kwargs):
		if os.fspath(path) == folder:
			reached.append(path)
			raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
		return real_rmtree(path, *args, **kwargs)
	def logged(path, message, *args, **kwargs):
		lines.append(message)
		return real_log(path, message, *args, **kwargs)
	rv.VAULTS_WITH_VERSIONS.clear()
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv.shutil, 'rmtree', rmtree)
		patched.setattr(rv, 'backuperTeeLogToTl', logged)
		info = rv.get_vault_info(vault)
		assert reached
		assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
		assert list_of(r_job, 3) == walked_name(v3) and rows_of(r_job, 3) == placed_rows
		assert f'Failed to remove unfinished change list {folder}: {OSError(errno.EACCES, os.strerror(errno.EACCES), folder)}' in lines
		assert privates(r_job) == [os.path.basename(folder)] and os.listdir(folder) == [os.path.basename(left)]
		# the versions read through the oracle's view (check_vault() names the folder left over in the job vault, which is this state)
		assert kept_versions_wrong(r_job, expected) == []
		expected[4] = snapshot_tree(r_job.monitor)
		run_backup(r_job)
		assert kept_versions_wrong(r_job, expected) == []
	assert privates(r_job) == [os.path.basename(folder)]
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3, 4] and info.tree is None and privates(r_job) == []
	assert check_vault(vault, expected, set()) == [] and view_truth.wrong_lists(vault) == []


@pytest.mark.parametrize('where', ['no_pool', 'pool'])
@pytest.mark.parametrize('order', ['as_listed', 'reversed'])
def test_two_lists_at_one_name_under_a_database_naming_the_version(r_job, root_records, fake_pool, monkeypatch, where, order):  # test 9
	# pin: §14's Astra 6, finish_r_commit()'s pick (probe T2): 0.56.1 places the first list at the rows' name in the listing's order, as the
	# branch does. Spec 1, test 9: V3 committed by the database and cut at its swap (cut_third_batch(at='swap_current_version'), V3 changing
	# a/x.txt and making new3.txt), a second private folder holding a list at the same name whose rows are another attempt's (the first's but
	# its last row); a stand-in of unplaced_change_list() passing its unfinished as listed or reversed (asserted reached): the first in that
	# order placed, no tree or list name wrong, V3's rows that list's, no private folder left
	vault = r_job.job_vault
	pooled = where == 'pool'
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected, name = cut_third_batch(r_job, (('a/x.txt', 'changed in 3'), ('new3.txt', 'new in 3')), at='swap_current_version')
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	[own] = privates(r_job)
	v3 = folder_of(r_job, 3)
	assert recorded_version_of(r_job) == os.path.basename(v3)
	second = tempfile.mkdtemp(prefix=rv.WHOLE_LIST_FOLDER_PREFIX, dir=vault)
	with open(os.path.join(vault, own, name), 'rb') as f:
		data = f.read()
	with open(os.path.join(second, name), 'wb') as f:
		f.write(data[:data.rstrip(b'\n').rfind(b'\n') + 1])
	rows = {path: list(rv.iter_change_list(path)) for path in (os.path.join(vault, own, name), os.path.join(second, name))}
	assert all(rows.values()) and len({len(listed) for listed in rows.values()}) == 2, rows
	real, given, first = rv.unplaced_change_list, [], []
	def unplaced(unfinished, list_name):
		ordered = list(unfinished) if order == 'as_listed' else list(reversed(unfinished))
		# the first list at that name in the order given, read before the placement removes its folder
		holders = [os.path.join(path, list_name) for path in ordered if os.path.isfile(os.path.join(path, list_name))]
		found = real(ordered, list_name)
		first.append(holders[0] if holders else None)
		given.append(found)
		return found
	rv.VAULTS_WITH_VERSIONS.clear()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'unplaced_change_list', unplaced)
		info = rv.get_vault_info(vault)
	assert given and given[0] in rows and given[0] == first[0], (given, first)
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3] and privates(r_job) == []
	assert list_of(r_job, 3) == name and view_truth.wrong_lists(vault) == [] and rows_of(r_job, 3) == rows[given[0]]
	assert kept_versions_wrong(r_job, expected) == []


def test_a_list_on_a_disk_out_at_the_first_look_is_placed_over_the_tree_a_roll_forward_began(r_job, root_records, fake_pool, monkeypatch, capsys):  # test 10, Q114's
	# FAILS: 0.56.1 rolls the tree forward again (its gate shut). It pins the price the user approved (Q114 (a), 2026-12-17): after a cut once
	# its list had its name, the disk holding the list out of the pool's list when the daemon starts and listed again while the roll-forward
	# runs, the next start places the list over the half-reverted tree. V3 cut once its list had its name (cut_once_its_list_has_its_name(),
	# the database naming V2) on the stand-in pool; its private folder moved onto disk b's place only and out of the pool's view, b out of the
	# pool's list (fake_pool.leave(): still mounted, as test_a_disk_out_of_the_pools_list_during_the_previous_lists_measure_stops_the_placement_before_its_rename uses it), a fresh daemon's record of the pool's disks (it never saw b); a scan (no
	# list shows) returns the tree, and the batch's roll-forward is cut after prepare_roll_forward() reverted it (a replay_ops() stand-in
	# raising Cut at its first replay, asserted reached); b listed again (fake_pool.come_back()) and the folder shown in the view again (as a
	# union shows it): the next scan places V3 at its walk's name, one WARNING, no tree, no private folder left; V4 exact (V3 reads as the mix
	# the price names, which this does not assert)
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	on_b = os.path.join(branches[1], r_job.job_name, private)
	shutil.move(os.path.join(vault, private), on_b)
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	rv.VAULTS_WITH_VERSIONS.clear()
	tree = folder_of(r_job, 3)
	info = rv.get_vault_info(vault)
	assert info.tree == tree and list(info.vault_info_dict) == [0, 1, 2], (info.tree, list(info.vault_info_dict))
	replays = []
	def replay(*args, **kwargs):
		replays.append(args)
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'replay_ops', replay)
		with pytest.raises(Cut):
			rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, vaultInfo=info,
				matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	assert replays
	fake_pool.come_back(r_job.vault, branches[1])
	shutil.move(on_b, os.path.join(vault, private))
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert placed_warnings(out) == [placing(vault, os.path.basename(tree), os.path.join(vault, private))]
	assert list_of(r_job, 3) == walked_name(tree) and privates(r_job) == []
	assert kept_versions_wrong(r_job, {number: expected[number] for number in (0, 1, 2)}) == []
	want = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert kept_versions_wrong(r_job, {4: want}) == []


@pytest.mark.parametrize('version', ['a_first_backups_v0', 'v3'])
def test_a_disk_out_of_the_pools_list_during_the_placed_folders_walk_fails_the_attempt_before_the_renames(r_job, root_records, fake_pool, monkeypatch, version):  # test 10b
	# FAILS: [both] 0.56.1 never calls measure_version() on the placed folder's own path, so the stand-in below is never reached and
	# `reached` fails ([v3]: its measure_previous() walks the placed folder with a scandir of its own, calls measure_version() for V2 alone,
	# and checks the pool before V2's rename; [a_first_backups_v0]: no walk of the folder and no guard). Spec 1, What
	# changes: one walk of the placed folder, then guard.require() in every case, a first backup's V0 too (a disk leaving during a walk would
	# put a short size into a name). Extends test_a_disk_out_of_the_pools_list_during_the_previous_lists_measure_stops_the_placement_before_its_rename's shape, the database emptied in both cases (empty_manifest(), so 0.56.1 places too): [v3]
	# V3's list private (cut_third_batch(), at='swap_current_version'), [a_first_backups_v0] a first backup's V0
	# (cut_once_its_list_has_its_name(first=True)). A stand-in of rv.measure_version(), acting for the placed folder's own path alone (0.56.1's
	# measure_previous() calls measure_version() for V2 alone, where the stand-in does not act), does the real walk of it, then takes a disk out of
	# the pool's list (fake_pool.leave(); asserted reached): PoolNotReady; the link's swap comes before the walk, so current_version already
	# names V3 (V0); nothing renamed ([v3] V2's list keeps its name; [a_first_backups_v0] there is no earlier list), the private list still in
	# its folder; the disk listed again (come_back), the next scan places at the walk's name ([v3] V2's list at its measured name), every
	# version exact
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	if version == 'v3':
		expected, name = cut_third_batch(r_job, at='swap_current_version')
		number = 3
	else:
		expected, path = cut_once_its_list_has_its_name(r_job, first=True)
		name, number = os.path.basename(path), 0
	empty_manifest(r_job)
	[private] = privates(r_job)
	folder = folder_of(r_job, number)
	old = list_of(r_job, 2) if number else None
	rv.VAULTS_WITH_VERSIONS.clear()
	real, reached = rv.measure_version, []
	def measure_version(walked, seen, *args):
		result = real(walked, seen, *args)
		if os.path.abspath(walked) == os.path.abspath(folder):
			reached.append(result)
			fake_pool.leave(r_job.vault, branches[1])
		return result
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'measure_version', measure_version)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(vault)
	assert reached
	assert os.readlink(os.path.join(vault, 'current_version')) == os.path.basename(folder)
	assert list_of(r_job, number) is None and privates(r_job) == [private] and os.listdir(os.path.join(vault, private)) == [name]
	if number:
		assert list_of(r_job, 2) == old
	fake_pool.come_back(r_job.vault, branches[1])
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == list(range(number + 1)) and privates(r_job) == []
	assert list_of(r_job, number) == walked_name(folder)
	if number:
		assert list_of(r_job, 2) == measured_name(folder_of(r_job, 2), folder)
	assert kept_versions_wrong(r_job, expected) == []


def folder_of_its_list_not_shown(vault, private, folder, listed=True):
	"""
	The scan's refusal on a mergerfs pool (round 0.56.2, Task 1b: Q117 (ii) (c), chief's decision of 2026-12-17) of the private folder named
	private, which holds a whole change list of the version folder named folder, which does not show; listed, whether a version shows (where
	none does, a first backup's V0 hidden, the database naming none, the text says nothing of versions that read short). The step moves that folder out
	alone (from round 0.56.4: until then the vault database first, as the next backup trusted its rows). Where no version folder and no database show either, the layout
	check refuses before any open with Q79 (a)'s text, no_version_folder_with_lists_on_a_pool(), and not with this one.
	"""
	text = (f"{private} in {vault} holds a whole change list of {folder}, whose folder does not show. A disk out of the pool's list can hide its "
		'folder: list every disk of the pool; if it is still refused with every disk listed, move')
	if not listed:
		return text + ' that private folder out of the job vault, keeping it, and the next attempt goes on, or names what is next'
	return text + (' that private folder out of the job vault, keeping it (the versions that show read short wherever they led into it), and the next attempt '
		'goes on, or names what is next')


def folders_of_their_lists_not_shown(vault, privates, versions, listed=True):
	"""
	The same refusal where two private folders (privates, their names, the first by path first) hold whole lists of version folders that do
	not show (versions, their names, each once, in the order of the lists): its plural forms, written out, listed as above.
	"""
	one = len(versions) == 1
	text = (f'{", ".join(privates)} in {vault} hold whole change lists of {", ".join(versions)}, whose folder{"" if one else "s"} '
		f"{'does' if one else 'do'} not show. A disk out of the pool's list can hide {'its folder' if one else 'their folders'}: list every disk "
		'of the pool; if it is still refused with every disk listed, move')
	if not listed:
		return text + ' those private folders out of the job vault, keeping them, and the next attempt goes on, or names what is next'
	return text + (f' those private folders out of the job vault, keeping them (the versions that show read short wherever they led into {"it" if one else "them"}), and the next attempt goes on, or names what is next')


def cut_with_its_folder_hidden(job, hidden, temporary=False, first=False):
	"""
	The state of VM probe V-S1-c (which ran a whole list of a V3; the temporary-name and first-backup states are reasoned from it, not run in
	the VM), as a disk out of the pool's list at the daemon's first look leaves it: V3 changing a/x.txt cut once its list had its
	name (cut_once_its_list_has_its_name(): the database and current_version naming V2), or, with first, a first backup's V0 cut so (the
	database naming none, no current_version), or, with temporary, V3 (with first, a first backup's V0) cut inside its list's write
	(cut_in_its_lists_write(): its private folder holds only the temporary name); that version's folder then moved into hidden, out of the job
	vault, its private folder left showing. What each version holds (the cut one's too), the private folder's name, the cut version's folder
	name and the path it had.
	"""
	expected = cut_in_its_lists_write(job, first=first) if temporary else cut_once_its_list_has_its_name(job, first=first)[0]
	[private] = privates(job)
	tree = folder_of(job, 0 if first else 3)
	shutil.move(tree, os.path.join(hidden, os.path.basename(tree)))
	rv.VAULTS_WITH_VERSIONS.clear()
	return expected, private, os.path.basename(tree), tree


@pytest.mark.parametrize('then', ['the_disk_listed_again', 'the_folder_gone_for_good'])
@pytest.mark.parametrize('version', ['v3', 'a_first_backups_v0'])
def test_on_a_pool_a_whole_list_whose_folder_does_not_show_is_kept_and_the_job_refused(r_job, root_records, fake_pool, capsys, version, then):  # Task 1b
	# FAILS: [each] on Task 1's code (6bb2975, the parent of 6d1728f; 0.56.1 does the same) the scan removes the private folder as an
	# unfinished attempt's and goes on ([v3] with V0 to V2, [a_first_backups_v0] with no version): 'DID NOT RAISE' at
	# refused_at_both_doors()'s first door (the build's own run on it). On 6d1728f the [a_first_backups_v0] cases passed, as pins of the text
	# for no version showing it then had (the private folder alone and the job starts at V0, with no clause), and the [v3] cases failed on the
	# way out's order (fix round 1). On c0749e9 (fix round 2's three clauses on the V0 ending, the journal on the other) every case fails
	# at refused_at_both_doors()'s first door on the text alone; round 3 (the step back's design) takes the clauses and the journal out:
	# [v3] one move, the private folder's, since round 0.56.4 (below),
	# [a_first_backups_v0] the V0 ending with nothing after it. Round 0.56.2's Task 1b (Q117 (ii)
	# (c), chief's decision of 2026-12-17): on the stand-in pool (asserted reached), VM probe V-S1-c's state (cut_with_its_folder_hidden(): a
	# whole list of the cut version in its marked private folder, no folder of that number listed; [v3] V3, the database naming V2, which is
	# the state the probe ran; [a_first_backups_v0] the same for a first backup's V0, the database naming none: reasoned from it, not run in
	# the VM). Refused twice at both doors (get_vault_info(), run_backup()) with the
	# step, list every disk of the pool, nothing changed: the private folder still holds the list, and no folder of that number is made.
	# [the_disk_listed_again] the folder put back, as the disk listed again shows it: the next scan places the version at its walk's name with
	# the placement's WARNING, no private folder left, the list's bytes those the cut backup wrote, every version exact (the cut one as its
	# backup made it), and the next one too (a whole-tree batch).
	# [the_folder_gone_for_good] the step followed: the private folder moved out of the job vault, kept. [v3] the scan goes on with V0 to V2 and no
	# tree, and the next backup makes a V3 again from the tree, exact: the database, which stays, names V2, and the comparison holds its rows against
	# V2 first, so what V2 reached only through its links into the folder gone (b, b/y.txt and c.txt) is told in one WARNING and copied. Until round
	# 0.56.4 the step moved the database out first, as the next backup trusted its rows and lacked those entries, c.txt with no line.
	# [a_first_backups_v0] (the database names none and has no rows) the scan goes on with no version, and the next backup makes V0 again, exact,
	# with no line. After either, the disk listed again shows the folder it held beside the one the next backup made: every attempt is refused on
	# two version folders of one number until the step its line prints is done, and the scan then reads V0 to that number
	first = version == 'a_first_backups_v0'
	number = 0 if first else 3
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	hidden = os.path.join(r_job.root, 'the disk out of the list')
	os.makedirs(hidden)
	expected, private, named, tree = cut_with_its_folder_hidden(r_job, hidden, first=first)
	[name] = os.listdir(os.path.join(vault, private))
	with open(os.path.join(vault, private, name), 'rb') as f:
		cut_list = f.read()
	refused_at_both_doors(r_job, folder_of_its_list_not_shown(vault, private, named, listed=not first), branches)
	assert os.listdir(os.path.join(vault, private)) == [name]
	assert [entry for entry in os.listdir(vault) if version_number(entry) == number] == []
	if then == 'the_disk_listed_again':
		shutil.move(os.path.join(hidden, named), tree)
		capsys.readouterr()
		info = rv.get_vault_info(vault)
		out = capsys.readouterr().out
		assert info.tree is None and list(info.vault_info_dict) == list(range(number + 1)), (info.tree, list(info.vault_info_dict))
		assert placed_warnings(out) == [placing(vault, named, os.path.join(vault, private))]
		assert list_of(r_job, number) == walked_name(tree) and privates(r_job) == []
		with open(os.path.join(vault, list_of(r_job, number)), 'rb') as f:
			assert f.read() == cut_list
		assert check_vault(vault, expected, set()) == []
		put_text(r_job.monitor, 'c.txt', 'changed after')
		expected[number + 1] = snapshot_tree(r_job.monitor)
		# a whole-tree batch, as a daemon's start compares first: after a first backup's V0 placed over a database with no rows, a batch of
		# named entries alone names the next version's list from the database's rows (Task 1's placement, met in this task and reported apart)
		run_backup(r_job)
		assert check_vault(vault, expected, set()) == []
		return
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, private), os.path.join(kept, private))
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == list(range(number)), (info.tree, list(info.vault_info_dict))
	# the next folder's name is a later second's than the one gone, whose name V2's forward links hold, as it always is outside a test
	wait_until(lambda: rv.datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT) != named.partition('--')[2], timeout=2)
	capsys.readouterr()
	run_backup(r_job)
	# the comparison holds the rows of the database, which stayed, against V2: what it led to in V3 is told and copied
	assert [line for line in told(capsys.readouterr().out) if ' gone from ' in line] == ([] if first else [gone_from(vault, os.path.basename(folder_of(r_job, 2)), 3, 'b/', named, pooled=True)])
	assert [version_number(entry) for entry in sorted(os.listdir(vault)) if rv.is_version_folder_name(entry)] == list(range(number + 1))
	assert os.path.basename(folder_of(r_job, number)) != named
	assert kept_versions_wrong(r_job, {number: expected[number]}) == []
	assert os.listdir(os.path.join(kept, private)) == [name]
	# the disk listed again after the way out: the folder it held shows beside the one the next backup made, and every attempt is refused on two
	# folders of one number until the step is done as the line prints it. V2 leads into the folder the disk held, so the later one goes with its
	# list, and the other, whose list went out with its private folder, gets an empty file; of a first backup's two V0 the one with a list stays
	# (turned in round 0.56.4: the line had no step, and the older one was moved out, though V2 leads into it)
	made, its_list = os.path.basename(folder_of(r_job, number)), list_of(r_job, number)
	shutil.move(os.path.join(hidden, named), tree)
	text = two_folders_of(vault, str(number), [(named, made)], [named] if first else [made, its_list], empty=None if first else named, pooled=True)
	for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(r_job)):
		with pytest.raises(rv.VaultScanError) as refused:
			door()
		assert refused.value.reason == text
	done_as_printed(r_job, text)
	assert list(rv.get_vault_info(vault).vault_info_dict) == list(range(number + 1))
	assert os.path.basename(folder_of(r_job, number)) == (made if first else named) and kept_versions_wrong(r_job, expected) == []


def two_folders_of(vault, numbers, pairs, moved, empty=None, whole=None, pooled=False):
	"""
	The scan's refusal of the job vault vault whose doubled numbers are numbers (its text), with pairs, the folders' names of each, and moved,
	what its step moves out in its order, all names as they are printed. empty is the folder that stays with no change list, if any, and whole
	the path of that folder's whole list in a private folder, where it has one.
	"""
	many = 'two or more' if any(len(names) > 2 for names in pairs) else 'two'
	text = f'{many} version folders in {vault} are numbered {numbers}: {", ".join(" and ".join(names) for names in pairs)}; '
	if pooled:
		text += 'list every disk of the pool; if it is still refused with every disk listed, '
	text += f'move {", ".join(moved)} out of the job vault, ' + ('keeping it' if len(moved) == 1 else 'all at once, keeping them')
	if whole is not None:
		text += f', and move {whole}, the change list of {empty}, to {os.path.join(vault, os.path.basename(whole))}'
	elif empty is not None:
		text += f', and make an empty file {os.path.join(vault, zero_list(empty))}, as {empty} has no change list'
	text += ', and the next attempt goes on, or names what is next'
	# said where a version is before a doubled number (no test here has a gap below it): every case but two folders numbered 0 alone
	if numbers != '0':
		text += '; older versions can then read short where they led into what goes out'
	return text


def the_next_second():
	"""Waits until a version folder made from now on has a later name than any made before, as it always has outside a test."""
	time.sleep(1 - time.time() % 1)


@pytest.mark.parametrize('pooled, database', [(False, 'the first'), (True, 'the later'), (True, 'the first')],
	ids=['off_a_pool', 'on_the_stand_in_pool', 'on_the_stand_in_pool_with_the_first_database'])
def test_every_doubled_number_is_named_in_one_line(r_job, root_records, fake_pool, pooled, database):
	# FAILS (each): the line names one number alone, by the listing's order ('two version folders in <vault> are numbered 0: ...'), and no step.
	# V0 to V3 with the vault database and staging away, as on a disk out of a pool's list at the daemon's first look, V0 to V3 made anew
	# meanwhile, then the first ones back beside them (the vault shows one of the two databases): one line names every number, and one step, done once,
	# leaves the first four, each leading into the next: the next backup commits V4, and every version reads as before
	vault = r_job.job_vault
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	def four_versions():
		seen = two_versions(r_job)
		for number in (2, 3):
			a_change_backed_up(r_job, seen, number)
		return seen, {number: (os.path.basename(folder_of(r_job, number)), list_of(r_job, number)) for number in seen}
	expected, first = four_versions()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	hidden = move_out(r_job, lambda name: True)
	the_next_second()
	_, later = four_versions()
	for name in os.listdir(hidden):
		if name.startswith('V') or database == 'the first' and name.startswith(MANIFEST):
			os.replace(os.path.join(hidden, name), os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	text = two_folders_of(vault, '0, 1, 2 and 3', [(first[number][0], later[number][0]) for number in range(4)],
		[name for number in range(4) for name in later[number]], pooled=pooled)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	put_text(r_job.monitor, 'b/y.txt', 'changed in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []


def test_three_folders_of_a_number_get_one_step(r_job, root_records):
	# FAILS: the line names two of the three and no step. V0 to V2, and two more folders numbered 1 made by hand, one with a change list: V0 leads
	# into V1's own, so both others go, that list with its folder; every version then reads as before and the next backup commits V3
	vault = r_job.job_vault
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	own = os.path.basename(folder_of(r_job, 1))
	others = [f'V1--{year}-01-01_00-00-00_-0800' for year in ('2020', '2021')]
	for name in others:
		os.makedirs(os.path.join(vault, name, 'x'))
	open(os.path.join(vault, zero_list(others[1])), 'x').close()
	rv.VAULTS_WITH_VERSIONS.clear()
	text = two_folders_of(vault, '1', [(*others, own)], [*others, zero_list(others[1])])
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	put_text(r_job.monitor, 'b/y.txt', 'changed in 3')
	expected[3] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('cut', ['cut_before_the_hand_over', 'cut_as_its_list_is_written', 'cut_once_its_list_had_its_name', 'a_first_backup_cut'])
def test_of_two_folders_the_one_the_version_before_leads_into_stays(r_job, root_records, monkeypatch, cut):
	# FAILS (each): the line has no step. V0 to V2, V3 cut before the exchange that hands V2's files to it, as its list is written, or once its list
	# had its name; its folder, its private folder and the vault database away, as on a disk out of a pool's list, V3 made anew meanwhile, all back
	# beside it (the database is the first one). V2 leads into the later folder in the first case, so the cut one goes, and into the cut one in the
	# next two, so the later one goes with its list, and the cut one gets an empty file, or its whole list, which waits in the private folder
	# (with the empty file the next scan would remove it). [a_first_backup_cut] V0 cut so, V0 made anew: no version leads into either, and the one
	# with a change list stays (the cut one kept in its place would leave V0 short). The step done, the next backup commits, and every version before
	# reads as it did
	vault = r_job.job_vault
	first = cut == 'a_first_backup_cut'
	number = 0 if first else 3
	if cut == 'cut_before_the_hand_over':
		expected = two_versions(r_job)
		a_change_backed_up(r_job, expected, 2)
		put_text(r_job.monitor, 'a/x.txt', 'changed in 3')
		def cut_here(*args):
			raise Cut()
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'rename_exchange', cut_here)
			with pytest.raises(Cut):
				run_backup(r_job)
	elif cut == 'cut_once_its_list_had_its_name':
		expected, whole = cut_once_its_list_has_its_name(r_job)
		with open(whole, 'rb') as f:
			cut_list = f.read()
	else:
		expected = cut_in_its_lists_write(r_job, first=first)
	cut_one = os.path.basename(folder_of(r_job, number))
	away = [cut_one, *privates(r_job)]
	hidden = move_out(r_job, lambda name: name in away or name.startswith(MANIFEST))
	the_next_second()
	put_text(r_job.monitor, 'b/y.txt', 'changed meanwhile')
	run_backup(r_job)
	later, its_list = os.path.basename(folder_of(r_job, number)), list_of(r_job, number)
	for name in os.listdir(hidden):
		os.replace(os.path.join(hidden, name), os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	stays, moved = (later, [cut_one]) if cut == 'cut_before_the_hand_over' or first else (cut_one, [later, its_list])
	if not first:
		assert leads_to(folder_of(r_job, 2)) == {stays}
	text = two_folders_of(vault, str(number), [(cut_one, later)], moved, empty=stays if stays == cut_one else None,
		whole=whole if cut == 'cut_once_its_list_had_its_name' else None)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	# current_version named the folder that went where the later one did: the next scan makes it name the one that stays, no version later
	assert list(rv.get_vault_info(vault).vault_info_dict) == list(range(number + 1))
	assert os.path.realpath(os.path.join(vault, 'current_version')) == os.path.realpath(folder_of(r_job, number))
	if cut == 'cut_once_its_list_had_its_name':
		with open(os.path.join(vault, list_of(r_job, 3)), 'rb') as f:
			assert f.read() == cut_list
	if stays == later:
		expected[number] = snapshot_tree(r_job.monitor)
	put_text(r_job.monitor, 'c.txt', 'changed after')
	expected[number + 1] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert [entry.number for entry in rv.list_versions(vault)] == list(range(number + 2))
	assert kept_versions_wrong(r_job, expected) == [] and os.path.basename(folder_of(r_job, number)) == stays
	if cut == 'cut_once_its_list_had_its_name':
		assert check_vault(vault, expected, set()) == []


@pytest.fixture
def time_zone():
	"""Sets the machine's time zone, given as TZ gives it, until the test ends."""
	before = os.environ.get('TZ')
	def set_to(name):
		os.environ['TZ'] = name
		time.tzset()
	yield set_to
	if before is None:
		os.environ.pop('TZ', None)
	else:
		os.environ['TZ'] = before
	time.tzset()


@pytest.mark.parametrize('pooled, zone_moved', [(False, False), (True, False), (False, True)], ids=['off_a_pool', 'on_the_stand_in_pool', 'the_time_zone_moved_west'])
def test_of_two_folders_the_version_before_leads_into_both_the_earliest_stays(r_job, root_records, fake_pool, time_zone, pooled, zone_moved):
	# FAILS on 0.56.3 (each): its line names no folder to move out. V0 to V2; todo.txt moved away, V3; V3, its list and the database away (an empty file in the database's place on the pool), todo.txt back
	# with its old content and time, V3 made anew; the first V3 and its list back. V2 leads into the later V3 for todo.txt alone, at the top, and
	# into the first for the rest, one folder down: the earlier stays, and of V0 to V2 todo.txt alone reads short, as the line says it can
	# [the_time_zone_moved_west]: the later V3's name is the earlier one by its text, as a name holds the local time, and the first V3 still stays
	vault = r_job.job_vault
	monitor = r_job.monitor
	if zone_moved:
		time_zone('UTC')
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	seed_monitor(r_job, {**{f'{folder}/{n}.txt': f'{folder} {n}' for folder in ('docs', 'photos') for n in range(20)}, 'todo.txt': 'todo'})
	expected = {0: snapshot_tree(monitor)}
	run_backup(r_job)
	for number in (1, 2):
		put_text(monitor, 'docs/0.txt', f'changed in {number}')
		expected[number] = snapshot_tree(monitor)
		run_backup(r_job)
	aside = os.path.join(r_job.root, 'todo.txt')
	os.rename(os.path.join(monitor, 'todo.txt'), aside)
	put_text(monitor, 'docs/1.txt', 'changed in 3')
	put_text(monitor, 'photos/1.txt', 'changed in 3')
	run_backup(r_job)
	first, its_list = os.path.basename(folder_of(r_job, 3)), list_of(r_job, 3)
	hidden = move_out(r_job, lambda name: name in (first, its_list) or name.startswith(MANIFEST))
	if pooled:
		open(os.path.join(vault, MANIFEST), 'x').close()
	the_next_second()
	if zone_moved:
		time_zone('Etc/GMT+8')
	os.rename(aside, os.path.join(monitor, 'todo.txt'))
	put_text(monitor, 'docs/2.txt', 'changed meanwhile')
	run_backup(r_job)
	later, later_list = os.path.basename(folder_of(r_job, 3)), list_of(r_job, 3)
	for name in (first, its_list):
		os.rename(os.path.join(hidden, name), os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	text = two_folders_of(vault, '3', [sorted((first, later))], [later, later_list], pooled=pooled)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3]
	assert sorted(kept_versions_wrong(r_job, expected)) == [(0, 'todo.txt'), (1, 'todo.txt'), (2, 'todo.txt')]
	put_text(monitor, 'photos/2.txt', 'changed after')
	tree = snapshot_tree(monitor)
	run_backup(r_job)
	assert kept_versions_wrong(r_job, {4: tree}) == []


def leads_to(folder):
	"""The names of the folders that the links of the version folder at folder lead into, told by their text alone, each a forward link of its place."""
	names = set()
	for top, folders, files in os.walk(folder):
		for path in (os.path.join(top, name) for name in folders + files):
			if os.path.islink(path):
				rel = os.path.relpath(path, folder)
				name = os.readlink(path).removeprefix('../' * (rel.count('/') + 1)).removesuffix('/' + rel)
				if rv.is_version_folder_name(name):
					names.add(name)
	return names


@pytest.mark.parametrize('made', [1, 2], ids=['one_made_meanwhile', 'two_made_meanwhile'])
@pytest.mark.parametrize('change', ['a_new_file', 'the_file_put_back'])
def test_of_two_folders_a_cut_backups_hidden_on_a_pool_with_its_database_shown(r_job, root_records, fake_pool, monkeypatch, capsys, change, made):
	# FAILS (each): no line tells the loss, and V3 (V3 and V4) lack b/, b/y.txt and c.txt, which did not change, as the database says they are there;
	# with [two_made_meanwhile] so does every backup after the step, whichever folder it keeps. On the stand-in pool, the files not touched for longer
	# than a comparison looks back: V0 to V2, V3 cut as its list is written (it changes a/x.txt), its folder alone away (the database and the private
	# folder show), a new file, or a/x.txt put back as V2 has it, and V3 (and V4) made. The first start tells the loss, once, and each version made is the tree.
	# Then the folder is back: the line keeps the cut one, which V2 leads into for b and c.txt, and what it takes out is nothing that a version before
	# reads through, but for the file put back
	fake_pool.add(r_job.vault, ['a', 'b'])
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	vault = r_job.job_vault
	expected = cut_in_its_lists_write(r_job)
	del expected[3]
	newest, cut_one = (os.path.basename(folder_of(r_job, number)) for number in (2, 3))
	[private] = privates(r_job)
	hidden = move_out(r_job, lambda name: name == cut_one)
	the_next_second()
	capsys.readouterr()
	if change == 'the_file_put_back':
		shutil.copy2(os.path.join(vault, newest, 'a/x.txt'), os.path.join(r_job.monitor, 'a/x.txt'))
	for number in range(3, 3 + made):
		put_text(r_job.monitor, f'new {number}.txt', 'new')
		expected[number] = snapshot_tree(r_job.monitor)
		run_backup(r_job)
	assert told(capsys.readouterr().out) == [f'Removing unfinished change list: {os.path.join(vault, private)}', gone_from(vault, newest, 3, 'b/', cut_one, pooled=True)]
	assert kept_versions_wrong(r_job, {number: expected[number] for number in range(3, 3 + made)}) == []
	later, its_list = os.path.basename(folder_of(r_job, 3)), list_of(r_job, 3)
	del expected[3]
	move_back(r_job, hidden)
	rv.VAULTS_WITH_VERSIONS.clear()
	assert leads_to(os.path.join(vault, newest)) == ({cut_one} if change == 'a_new_file' else {cut_one, later})
	text = two_folders_of(vault, '3', [(cut_one, later)], [later, its_list], empty=cut_one, pooled=True)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	assert list(rv.get_vault_info(vault).vault_info_dict) == list(range(3 + made))
	assert sorted(kept_versions_wrong(r_job, expected)) == ([] if change == 'a_new_file' else [(1, 'a'), (1, 'a/x.txt'), (2, 'a'), (2, 'a/x.txt')])
	put_text(r_job.monitor, 'c.txt', 'changed after')
	expected = {3 + made: snapshot_tree(r_job.monitor)}
	run_backup(r_job)
	# the ground truth's line, with two versions made meanwhile: the cut V3 has the empty list the step gave it, which counts nothing it holds
	assert not view_truth.ENABLED or [line.startswith(f'{cut_one}: its list should be ') for line in view_truth.WRONG] == [True] * (made - 1), view_truth.WRONG
	view_truth.WRONG.clear()
	assert kept_versions_wrong(r_job, expected) == []


def test_of_two_folders_the_version_before_leads_into_neither_one_with_a_list_stays(r_job, root_records):
	# pin: V0 to V2, which hold everything themselves or lead to V2, and two folders numbered 3 made by hand, the later with a change list: nothing rests
	# on either, so the one with the list stays, the last words of the line stand all the same, and every version reads as before
	vault = r_job.job_vault
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	names = [f'V3--{year}-01-01_00-00-00_-0800' for year in ('2020', '2021')]
	for name in names:
		os.makedirs(os.path.join(vault, name, 'x'))
	open(os.path.join(vault, zero_list(names[1])), 'x').close()
	rv.VAULTS_WITH_VERSIONS.clear()
	assert leads_to(folder_of(r_job, 2)) == set()
	text = two_folders_of(vault, '3', [names], [names[0]])
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3] and kept_versions_wrong(r_job, expected) == []


def test_of_three_folders_the_first_a_cut_backups_stays(r_job, root_records, fake_pool):
	# pin: V0 to V2; V3 cut as its list is written, then another V3 whole, then a third, each made with the ones before it and the vault database out with
	# their disk (an empty file made in the database's place, as the pool asks): V2 leads into the first for what none of the three changed. The two
	# others go with their lists, all at once, and the first gets an empty list; V0 to V2 read as before, and the next backup is the tree
	fake_pool.add(r_job.vault, ['a', 'b'])
	vault = r_job.job_vault
	expected = cut_in_its_lists_write(r_job)
	del expected[3]
	names, lists = [os.path.basename(folder_of(r_job, 3))], []
	for turn in ('second', 'third'):
		hidden = move_out(r_job, lambda name: name.startswith(names[-1]) or name.startswith(MANIFEST) or name in privates(r_job))
		open(os.path.join(vault, MANIFEST), 'x').close()
		the_next_second()
		put_text(r_job.monitor, 'new.txt', turn)
		run_backup(r_job)
		names.append(os.path.basename(folder_of(r_job, 3)))
		lists.append(list_of(r_job, 3))
	for name in os.listdir(hidden):
		if not name.startswith(MANIFEST):
			shutil.move(os.path.join(hidden, name), os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	assert names[0] in leads_to(folder_of(r_job, 2))
	text = two_folders_of(vault, '3', [names], [names[1], lists[0], names[2], lists[1]], empty=names[0], pooled=True)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	assert kept_versions_wrong(r_job, expected) == []
	put_text(r_job.monitor, 'c.txt', 'changed after')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert kept_versions_wrong(r_job, expected) == []


@pytest.mark.parametrize('way', ['as_printed', 'the_job_vault_renamed'])
def test_two_folders_the_later_cut_right_after_its_hand_over(r_job, root_records, fake_pool, monkeypatch, way):
	# pin: the state in which no choice keeps the versions before: V3 cut as its list is written, its folder on a disk out, and a second V3 cut right after
	# its hand-over, before it could copy what is out of sight. [as_printed] what the line keeps, what reads short after its step, and that the next
	# backup is the tree. [the_job_vault_renamed] the way that keeps everything (docs/limitations.md): both folders left where they are and the whole job
	# vault renamed: V0 to V2 read by plain opens, and the job starts a new vault with a whole copy
	fake_pool.add(r_job.vault, ['a', 'b'])
	vault = r_job.job_vault
	expected = cut_in_its_lists_write(r_job)
	del expected[3]
	cut_one = os.path.basename(folder_of(r_job, 3))
	hidden = move_out(r_job, lambda name: name == cut_one)
	the_next_second()
	put_text(r_job.monitor, 'new.txt', 'new')
	real = rv.hand_over
	def hand_over(*args, **kwargs):
		real(*args, **kwargs)
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'hand_over', hand_over)
		with pytest.raises(Cut):
			run_backup(r_job)
	# the ground truth's lines of that backup: what V0 to V2 led to in the folder out of sight they now lead to through the second V3
	assert not view_truth.ENABLED or sorted((line.partition('--')[0], line.split("'")[1]) for line in view_truth.WRONG) == [
		('V0', 'c.txt'), ('V1', 'c.txt'), ('V2', 'b'), ('V2', 'c.txt')], view_truth.WRONG
	view_truth.WRONG.clear()
	later = os.path.basename(folder_of(r_job, 3))
	move_back(r_job, hidden)
	rv.VAULTS_WITH_VERSIONS.clear()
	if way == 'the_job_vault_renamed':
		aside = vault + ' set aside'
		os.rename(vault, aside)
		for number, tree in expected.items():
			[version] = [name for name in os.listdir(aside) if version_number(name) == number and os.path.isdir(os.path.join(aside, name))]
			assert [rel for rel, entry in tree.items() if entry.kind == 'f' and sha256_of(os.path.join(aside, version, rel)) != entry.data] == [], number
		run_backup(r_job)
		assert kept_versions_wrong(r_job, {0: snapshot_tree(r_job.monitor)}) == []
		return
	assert leads_to(folder_of(r_job, 2)) == {later}
	text = two_folders_of(vault, '3', [(cut_one, later)], [cut_one], empty=later, pooled=True)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	assert sorted(kept_versions_wrong(r_job, expected)) == [(0, 'c.txt'), (1, 'c.txt'), (2, 'b'), (2, 'b/y.txt'), (2, 'c.txt')]
	put_text(r_job.monitor, 'c.txt', 'changed after')
	expected = {4: snapshot_tree(r_job.monitor)}
	run_backup(r_job)
	# the ground truth's line of that backup: V2's list counts what V2 no longer leads to
	assert not view_truth.ENABLED or [line.startswith('V2--') and ': its list should be ' in line for line in view_truth.WRONG] == [True], view_truth.WRONG
	view_truth.WRONG.clear()
	assert kept_versions_wrong(r_job, expected) == []


@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_the_stand_in_pool'])
def test_of_two_folders_the_private_folder_of_one_that_goes_is_named_first(r_job, root_records, fake_pool, capsys, pooled):
	# FAILS on 0.56.3 (each): its line names no folder to move out. A first backup cut once its list had its name, its folder and private folder away, V0 made anew, both back: neither V0 is led
	# into, so the one with a list stays; the cut one goes, its private folder named before it, and both keep what they held
	vault = r_job.job_vault
	if pooled:
		fake_pool.add(r_job.vault, ['a', 'b'])
	expected, whole = cut_once_its_list_has_its_name(r_job, first=True)
	cut_one = os.path.basename(folder_of(r_job, 0))
	[private] = privates(r_job)
	with open(whole, 'rb') as f:
		cut_list = f.read()
	hidden = move_out(r_job, lambda name: name in (cut_one, private))
	the_next_second()
	put_text(r_job.monitor, 'b/y.txt', 'changed meanwhile')
	expected = {0: snapshot_tree(r_job.monitor)}
	run_backup(r_job)
	later = os.path.basename(folder_of(r_job, 0))
	move_back(r_job, hidden)
	rv.VAULTS_WITH_VERSIONS.clear()
	text = two_folders_of(vault, '0', [(cut_one, later)], [f'{private} (a change list of {cut_one})', cut_one], pooled=pooled)
	refused_at_both_doors(r_job, text)
	out = done_as_printed(r_job, text)
	capsys.readouterr()
	put_text(r_job.monitor, 'c.txt', 'changed after')
	expected[1] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert not [line for line in told(capsys.readouterr().out) if 'Removing unfinished change list' in line]
	with open(os.path.join(out, private, os.path.basename(whole)), 'rb') as f:
		assert f.read() == cut_list
	assert kept_versions_wrong(r_job, expected) == []


def test_of_two_folders_a_list_an_older_release_left_is_not_moved_to_its_name(r_job, root_records):
	# pin: a list in a private folder of 0.56's prefix may be part of one (a kill inside that release's write), so the look for the staying folder's
	# list takes the whole ones alone [Q105]: with it looking at both kinds, the line has the part moved to its name as whole. The cut as its list is
	# written (V2 leads into the cut V3, which stays), with such a folder beside the private one the write left
	vault = r_job.job_vault
	expected = cut_in_its_lists_write(r_job)
	cut_one = os.path.basename(folder_of(r_job, 3))
	old = os.path.join(vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'older')
	os.mkdir(old)
	with open(os.path.join(old, os.path.basename(rv.change_list_path(folder_of(r_job, 3), 0, 0))), 'w') as f:
		f.write('part of a list\n')
	away = [cut_one, *privates(r_job)]
	hidden = move_out(r_job, lambda name: name in away or name.startswith(MANIFEST))
	the_next_second()
	put_text(r_job.monitor, 'b/y.txt', 'changed meanwhile')
	run_backup(r_job)
	later, its_list = os.path.basename(folder_of(r_job, 3)), list_of(r_job, 3)
	for name in os.listdir(hidden):
		os.replace(os.path.join(hidden, name), os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	text = two_folders_of(vault, '3', [(cut_one, later)], [later, its_list], empty=cut_one)
	refused_at_both_doors(r_job, text)
	done_as_printed(r_job, text)
	put_text(r_job.monitor, 'c.txt', 'changed after')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert not os.path.lexists(old) and kept_versions_wrong(r_job, expected) == []


def test_off_a_pool_a_whole_list_whose_folder_does_not_show_is_removed_and_the_scan_goes_on(r_job, root_records, capsys):  # Task 1b
	# off a pool the list is removed (no disk there can hide a folder, so its list is an unfinished attempt's, removed as on 0.56.1), and the folder it
	# was of held V2's files: the scan asks nothing of those (from round 0.56.4), and the next backup, whose comparison would trust the database's rows, tells once
	# that they are gone and copies them (round 0.56.3, spec D1). FAILS on 0.56.3, whose scan says a line of its own. The state of
	# test_on_a_pool_a_whole_list_whose_folder_does_not_show_is_kept_and_the_job_refused off a pool (asserted): the scan logs the removal (Removing
	# unfinished change list: <private folder>), refuses nothing, and returns V0 to V2 and no tree, no private folder left
	vault = r_job.job_vault
	assert not rv.PoolGuard([vault]).covers(vault)
	hidden = os.path.join(r_job.root, 'moved away')
	os.makedirs(hidden)
	_, private, named, _ = cut_with_its_folder_hidden(r_job, hidden)
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2], (info.tree, list(info.vault_info_dict))
	assert f'Removing unfinished change list: {os.path.join(vault, private)}' in out and privates(r_job) == []
	assert told(out) == [f'Removing unfinished change list: {os.path.join(vault, private)}']
	the_next_second()
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(vault, os.path.basename(folder_of(r_job, 2)), 3, 'b/', named)]


def test_on_a_pool_a_temporary_name_whose_folder_does_not_show_is_removed(r_job, root_records, fake_pool, capsys):  # Task 1b
	# pin: passes on Task 1's code and on this one (a temporary name is no list: the write gives a list its name only once whole, so the
	# refusal of a whole list whose folder does not show leaves it to the removal, as on 0.56.1: the approved first-look entry's clause, a
	# backup cut inside its list's write whose version folder a disk out of the pool's list hides: the list goes with its private folder;
	# reasoned from VM probe V-S1-c, which ran a whole list); FAILS on 2e1079b, where that refusal had been widened to it ('reverberator.
	# VaultScanError: <private folder> in <job vault> holds a change list a backup was writing when it was cut, and no folder of V3 shows.
	# A disk out of the pool's list can hide its folder: ...'). On the stand-in pool (asserted), V3 cut inside its list's write
	# (cut_with_its_folder_hidden(temporary=True): its private folder holds only CHANGE_LIST_TEMP_NAME), its folder moved out of the
	# job vault: the scan logs the private folder's removal, refuses nothing, and returns V0 to V2 and no tree, no private folder left
	vault = r_job.job_vault
	for branch in fake_pool.add(r_job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	hidden = os.path.join(r_job.root, 'the disk out of the list')
	os.makedirs(hidden)
	_, private, _, _ = cut_with_its_folder_hidden(r_job, hidden, temporary=True)
	assert os.listdir(os.path.join(vault, private)) == [rv.CHANGE_LIST_TEMP_NAME]
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2], (info.tree, list(info.vault_info_dict))
	assert f'Removing unfinished change list: {os.path.join(vault, private)}' in out and privates(r_job) == []


def test_on_a_pool_a_whole_list_of_a_version_since_pruned_is_removed_not_refused(r_job, root_records, fake_pool, capsys):  # Task 1b, final review's fix wave
	# FAILS on 2e1079b at the scan after the prune ('reverberator.VaultScanError: <private folder> in <job vault> holds a whole change list of
	# <V0>, whose folder does not show. A disk out of the pool's list can hide its folder: ...'): the refusal took every whole list whose
	# version folder does not show, with no look at the newest version listed, so a list of a version committed and since pruned, whose
	# private folder a removal could not remove (logged, left), stopped every attempt until a person moved the vault database out (a full
	# read-back at the next comparison, for nothing). A cut whose folder a disk out of the pool's list hides is always above the newest
	# listed version (the scan refuses it before any later version is made), so a list at or below it is no such cut, and its removal is
	# 0.56.1's. V0 and V1 backed up, V0's change list kept aside, then a third version made with two kept (V0 pruned, V1 and V2 listed), and
	# V0's list put back into a private folder of the write's mark (the second of two lists of V0, or a T-A attempt's, whose removal failed
	# once: made after the prune, as a scan with V0 listed removes such a folder), the stand-in pool's mount table over the vault (asserted):
	# the scan refuses nothing, logs the folder's removal, and lists V1 and V2, exact. pin (the same file's
	# test_on_a_pool_a_whole_list_whose_folder_does_not_show_is_kept_and_the_job_refused): a list above the newest listed is still refused
	vault = r_job.job_vault
	expected = two_versions(r_job)
	name = list_of(r_job, 0)
	saved = os.path.join(r_job.root, 'the list of V0')
	shutil.copyfile(os.path.join(vault, name), saved)
	put_text(r_job.monitor, 'c.txt', 'changed in 2')
	expected[2] = snapshot_tree(r_job.monitor)
	run_backup(r_job, keep_n_versions=2)
	assert [version_number(entry) for entry in sorted(os.listdir(vault)) if rv.is_version_folder_name(entry)] == [1, 2]
	private = f'{rv.WHOLE_LIST_FOLDER_PREFIX}abcdefgh'
	os.mkdir(os.path.join(vault, private))
	shutil.copyfile(saved, os.path.join(vault, private, name))
	assert os.listdir(os.path.join(vault, private)) == [name]
	for branch in fake_pool.add(r_job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	assert f'Removing unfinished change list: {os.path.join(vault, private)}' in capsys.readouterr().out and privates(r_job) == []
	assert info.tree is None and list(info.vault_info_dict) == [1, 2], (info.tree, list(info.vault_info_dict))
	assert kept_versions_wrong(r_job, {1: expected[1], 2: expected[2]}) == []


def a_version_the_scan_removes_with_a_private_folder_beside_it(r_job, fake_pool, version) -> tuple:
	'''
	The states of the two tests below, on the stand-in pool of two disks (asserted): (what each version holds, the version's number, its private
	folder's name and path, the version's folder). version 'a_first_backups_v0': a first backup killed inside its list's write
	(cut_in_its_lists_write()), its private folder holding the temporary name, the lone V0 a first backup's cut; 'a_skeleton': V0 to V2 (V2
	changing b/y.txt), then an empty V3 (a skeleton) and a private folder holding the temporary name, made by hand (a batch cut inside its
	list's write after it recorded a whole deleted tree).
	'''
	vault = r_job.job_vault
	for branch in fake_pool.add(r_job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	if version == 'a_first_backups_v0':
		expected, number = cut_in_its_lists_write(r_job, first=True), 0
		[private] = privates(r_job)
	else:
		expected, number = two_versions(r_job), 3
		put_text(r_job.monitor, 'b/y.txt', 'changed in 2')
		expected[2] = snapshot_tree(r_job.monitor)
		run_backup(r_job)
		os.mkdir(new_folder(r_job, 3))
		private = f'{rv.WHOLE_LIST_FOLDER_PREFIX}abcdefgh'
		os.mkdir(os.path.join(vault, private))
		open(os.path.join(vault, private, rv.CHANGE_LIST_TEMP_NAME), 'w').close()
	assert os.listdir(os.path.join(vault, private)) == [rv.CHANGE_LIST_TEMP_NAME]
	rv.VAULTS_WITH_VERSIONS.clear()
	return expected, number, private, os.path.join(vault, private), folder_of(r_job, number)


@pytest.mark.parametrize('version', ['a_first_backups_v0', 'a_skeleton'])
def test_on_a_pool_a_disk_that_leaves_during_the_private_folders_removal_is_waited_for_before_the_version_is_removed(r_job, root_records,
		fake_pool, monkeypatch, version):  # Task 14b's device part's leftovers
	# pin: [each] passes with the scan's check of the pool before the skeleton's or the lone V0's removal (guard.require() in
	# read_job_vault_r()): a disk that leaves the pool's list while the scan removes the private folders makes the scan fail with the pool's
	# wait (PoolNotReady, which names the disk and is no refusal of the vault, as the daemon keeps a refusal for history and restore to
	# repeat), the version left where it is. The states of a_version_the_scan_removes_with_a_private_folder_beside_it() on the stand-in pool
	# (asserted); the scan's removal of the private folder takes the second disk out of the pool's list (fake_pool.leave()) and fails (a
	# shutil.rmtree stand-in raising FileNotFoundError, as Python's rmtree does where the folder's disk is gone; asserted reached). The scan
	# raises PoolNotReady (not permanent), the version and the private folder kept; the disk listed again, the next scan removes both, lists
	# the versions before it and no tree
	vault = r_job.job_vault
	_, number, private, folder, cut = a_version_the_scan_removes_with_a_private_folder_beside_it(r_job, fake_pool, version)
	branches = fake_pool.pools[os.path.realpath(r_job.vault)][:]
	reached = []
	real_rmtree = shutil.rmtree
	def rmtree(path, *args, **kwargs):
		if os.fspath(path) == folder:
			reached.append(path)
			fake_pool.leave(r_job.vault, branches[1])
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_rmtree(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv.shutil, 'rmtree', rmtree)
		with pytest.raises(rv.PoolNotReady) as waited:
			rv.get_vault_info(vault)
	assert reached and not waited.value.permanent
	assert os.path.isdir(cut) and os.listdir(folder) == [rv.CHANGE_LIST_TEMP_NAME]
	fake_pool.come_back(r_job.vault, branches[1])
	info = rv.get_vault_info(vault)
	assert privates(r_job) == [] and not os.path.lexists(cut)
	assert info.tree is None and list(info.vault_info_dict) == list(range(number)), (info.tree, list(info.vault_info_dict))


@pytest.mark.parametrize('disk', ['leaves_during_the_scan', 'was_out_at_the_first_look'])
def test_on_a_pool_a_scan_refusal_that_a_disk_leaving_during_the_scan_causes_is_the_pools_wait_and_one_with_no_such_disk_stays_a_refusal(r_job,
		root_records, fake_pool, monkeypatch, disk):  # Task 19c, fix round 1
	# FAILS: [leaves_during_the_scan] on af63f2e ('reverberator.VaultScanError: cannot give back the folder times of <V2>: [Errno 5] cannot read
	# ... in <V2>' instead of PoolNotReady): the scan checks the pool before it removes a skeleton, but after the walk that gives the
	# version before's folder times back, and where that version's folder is held by the disk that left, the walk raises first and the disk's
	# departure is kept as the daemon's refusal of the vault, which history and restore repeat. get_vault_info() asks its guard for the pool's
	# problem where the scan raises a refusal, as read_vault_whole() does for its read, so every refusal a departing disk causes is the pool's
	# wait. pin: [was_out_at_the_first_look] on af63f2e and after: the same walk fails with the second disk out of the pool's list from before
	# the scan began, which the daemon never saw in the pool (its guard has no problem), so the refusal stays.
	# The a_skeleton state of a_version_the_scan_removes_with_a_private_folder_beside_it() on the stand-in pool (asserted): V0 to V2, an empty V3 and a
	# private folder. The stand-in pool's leave() hides no files, so the scan's removal of the private folder (a shutil.rmtree
	# stand-in, asserted reached) does what a real disk's departure does to V2's folder, held by that disk alone: it moves the folder out of
	# the vault, then fails as the removal does, FileNotFoundError, which the scan logs and goes on past; the walk that gives V2 its folder
	# times back then finds V2's folder gone (its root, which the vault's listing no longer shows: a FolderGone) and fails, OSError(EIO),
	# the refusal's cause. [leaves_during_the_scan] takes the second disk out of the pool's list there too. The folder back, and for
	# [leaves_during_the_scan] the disk too, the next scan removes both and lists V0 to V2
	vault = r_job.job_vault
	_, number, private, folder, cut = a_version_the_scan_removes_with_a_private_folder_beside_it(r_job, fake_pool, 'a_skeleton')
	branches = fake_pool.pools[os.path.realpath(r_job.vault)][:]
	before = folder_of(r_job, 2)
	hidden = os.path.join(r_job.root, 'the disk out of the list')
	os.makedirs(hidden)
	if disk == 'was_out_at_the_first_look':
		# out of the pool's list, and a fresh daemon's record of the pool's disks (it never saw the disk), as test_a_list_on_a_disk_out_at_the_first_look_is_placed_over_the_tree_a_roll_forward_began() has it
		fake_pool.leave(r_job.vault, branches[1])
		monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	reached = []
	real_rmtree = shutil.rmtree
	def rmtree(path, *args, **kwargs):
		if os.fspath(path) == folder:
			reached.append(path)
			os.rename(before, os.path.join(hidden, os.path.basename(before)))
			if disk == 'leaves_during_the_scan':
				fake_pool.leave(r_job.vault, branches[1])
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_rmtree(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv.shutil, 'rmtree', rmtree)
		if disk == 'leaves_during_the_scan':
			with pytest.raises(rv.PoolNotReady) as waited:
				rv.get_vault_info(vault)
			assert not waited.value.permanent and branches[1] in waited.value.reason, waited.value.reason
			# the wait came from the folder-times walk's refusal, so a change that met the departure elsewhere first would show here
			cause = waited.value.__cause__
			assert isinstance(cause, rv.VaultScanError) and cause.reason.startswith(f'cannot give back the folder times of {before}: '), cause
		else:
			with pytest.raises(rv.VaultScanError) as refused:
				rv.get_vault_info(vault)
			assert refused.value.reason.startswith(f'cannot give back the folder times of {before}: '), refused.value.reason
	assert reached and os.path.isdir(cut) and os.listdir(folder) == [rv.CHANGE_LIST_TEMP_NAME]
	os.rename(os.path.join(hidden, os.path.basename(before)), before)
	if disk == 'leaves_during_the_scan':
		fake_pool.come_back(r_job.vault, branches[1])
	info = rv.get_vault_info(vault)
	assert privates(r_job) == [] and not os.path.lexists(cut)
	assert info.tree is None and list(info.vault_info_dict) == list(range(number)), (info.tree, list(info.vault_info_dict))


def test_off_a_pool_a_first_backups_v0_cut_once_its_list_was_whole_is_placed_over_a_database_removed(r_job, tmp_path, root_records, capsys):  # Task 1c, Q124
	# FAILS on 350a0c7 (Task 1c's parent) at the layout check, before any open: the scan refuses with the fourth text ('no change list:',
	# naming the private folder), as a lone V0 with no change list showing and no vault database could be a committed V0 whose list a disk
	# hides. Round 0.56.2's Task 1c (Q124 (b), chief's decision of 2026-12-20: the user's answer of 2026-12-17, "a whole change list is always
	# placed, whatever the database names"): off a pool (asserted) the layout check lets a lone V0 pass where a private folder of the write's
	# mark holds a whole list of it, so the open makes a database and the scan places that list, as it places any later version's. A first
	# backup of a/x.txt, b/y.txt and c.txt cut once its list had its name (cut_once_its_list_has_its_name(first=True)), the vault database then
	# removed by hand, a fresh daemon. Before the scan, history of a/x.txt warns with the fourth rule (V0 and its private folder), exit 1, as
	# before (the rule is unchanged: true until the scan places the list), the history rows of V0 not yet shown. The scan: no refusal, the placement's WARNING naming V0 and its private
	# folder, V0's list at its walk's name holding the bytes the cut backup wrote, current_version naming V0, no private folder left, V0 exact; history of a/x.txt then shows V0, no
	# warning, exit 0; and a backup of a/x.txt changed makes V1, every version exact
	from tests.test_history import fourth_rule, cut_warning, history
	vault = r_job.job_vault
	assert not rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(r_job, first=True)
	private = os.path.dirname(path)
	with open(path, 'rb') as f:
		cut_list = f.read()
	lose_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	write_rule(r_job)
	named = os.path.basename(folder_of(r_job, 0))
	code, out, err = history(tmp_path, capsys, f'{r_job.monitor}/a/x.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(r_job, fourth_rule(0, [private]))), (code, out, err)
	# the state before the scan shows no row of V0, as on the stand-in pool's twin of this case (test_history.py): V0's list is not at its name yet
	assert out.split('\n')[1:] == [f'{r_job.monitor}/a/x.txt was never backed up', ''], out
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0], (info.tree, list(info.vault_info_dict))
	assert placed_warnings(out) == [placing(vault, named, private)]
	assert list_of(r_job, 0) == walked_name(folder_of(r_job, 0)) and privates(r_job) == []
	with open(os.path.join(vault, list_of(r_job, 0)), 'rb') as f:
		assert f.read() == cut_list
	assert os.readlink(os.path.join(vault, 'current_version')) == named
	assert check_vault(vault, expected, set()) == []
	code, out, err = history(tmp_path, capsys, f'{r_job.monitor}/a/x.txt')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V0 '), (code, out, err)
	put_text(r_job.monitor, 'a/x.txt', 'changed after')
	expected[1] = snapshot_tree(r_job.monitor)
	run_backup(r_job)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('case', ['only_a_temporary_name_off_a_pool', 'a_whole_list_on_a_pool'])
def test_a_lone_v0_over_a_database_removed_is_refused_as_before_with_no_whole_list_or_on_a_pool(r_job, root_records, request, case):  # Task 1c, Q124
	# pin: [each] passes on 350a0c7 (Task 1c's parent) and after. Q124 (b), chief's decision of 2026-12-20: a lone V0 with no whole list of it
	# is refused as before, and on a pool nothing changes (the user's Q79 (a)). [only_a_temporary_name_off_a_pool] off a pool, a first backup
	# cut inside its list's write (cut_in_its_lists_write(first=True): its marked private folder holds only CHANGE_LIST_TEMP_NAME, no list);
	# [a_whole_list_on_a_pool] on the stand-in pool, a first backup cut once its list had its name (Q124's own state, its whole list waiting).
	# The vault database then removed by hand, a fresh daemon: refused twice at both doors with the fourth text ('no change list:'), naming the
	# private folder, before any open: nothing written (on the pool, each disk's job folder untouched)
	vault = r_job.job_vault
	branches = []
	if case == 'a_whole_list_on_a_pool':
		branches = request.getfixturevalue('fake_pool').add(r_job.vault, ['a', 'b'])
		for branch in branches:
			os.makedirs(os.path.join(branch, r_job.job_name))
		cut_once_its_list_has_its_name(r_job, first=True)
	else:
		cut_in_its_lists_write(r_job, first=True)
	assert rv.PoolGuard([vault]).covers(vault) == (case == 'a_whole_list_on_a_pool')
	[private] = privates(r_job)
	assert private.startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	assert (os.listdir(os.path.join(vault, private)) == [rv.CHANGE_LIST_TEMP_NAME]) == (case == 'only_a_temporary_name_off_a_pool')
	lose_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	refused_at_both_doors(r_job, no_change_list(vault, [private]), branches)


@pytest.mark.parametrize('then', ['the_disk_listed_again', 'the_folder_moved', 'the_list_moved'])
@pytest.mark.parametrize('staging', ['staging_shown', 'staging_out'])
@pytest.mark.parametrize('version', ['v3', 'a_first_backups_v0'])
def test_on_a_pool_a_whole_list_is_refused_before_any_open_where_the_database_and_every_version_are_out_too(r_job, root_records, fake_pool, capsys, version, staging, then):  # Task 1b, fix rounds 1 and 3
	# FAILS: [each] 6d1728f's layout check (layout_refusal()) reads this vault as a new one (no version folder, no database, and no change list
	# named for a version folder, as a private folder's name begins with none), so both doors open the vault database: a new one, empty, and
	# its journal are made on a listed disk, and only then the scan refuses (the same text, 'nothing changed' untrue), and once the disk is
	# listed again the pool holds two databases, the empty one shadowing the real one where its disk comes first (here refused_at_both_doors()'s
	# assertion that the vault is as it was, untouched(vault) == before: 'Left contains 2 more items', the database and its journal, the
	# text itself being right). On c0bd11c (fix round 1) the same cases fail at refused_at_both_doors()'s first door on the text alone: it
	# lacks the three clauses fix round 2 gave it; and on c0749e9 (fix round 2) on the text again: round 3 (the step back's design, the
	# user's Q79 (a)) refuses this state at the layout check with Q79 (a)'s text, no_version_folder_with_lists_on_a_pool(), one parenthesis
	# naming the private folder, in place of the scan's text, two of whose three clauses (the file that is no database; the restart) it carries. Round 0.56.2's Task 1b, fix round 1
	# (Neon, Astra 2): on the stand-in pool (asserted reached), the disk that is out of the pool's list holds the vault database and every
	# version folder (and, [staging_out], the staging folder), a listed disk holds the marked private folder with a whole list of the cut
	# version ([v3] V3, the database naming V2; [a_first_backups_v0] a first backup's V0, the database naming none) and, [staging_shown], the
	# staging folder. Refused twice at both doors (get_vault_info(), run_backup()) with Q79 (a)'s text, before any open: no database and
	# no journal made in the job vault or on any disk, each disk's job folder untouched, the private folder still holding its list.
	# [the_disk_listed_again] what the disk out held shown again: the next scan places the version, every version exact, and the next one
	# too (a whole-tree batch). [the_folder_moved] the text's step followed, the private folder moved out, kept: the scan goes on with no
	# version, and the next backup makes V0 again from the tree. [the_list_moved] the step read as "move its change lists": the list alone
	# moved out, the private folder left empty, which the scan then removes (the design check's probe, made a test): the same V0, exact,
	# with its list and link
	first = version == 'a_first_backups_v0'
	number = 0 if first else 3
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(r_job, first=first)
	[private] = privates(r_job)
	name = os.path.basename(path)
	named = os.path.basename(folder_of(r_job, number))
	staged = staging == 'staging_shown'
	assert os.path.isdir(rv.staging_path(vault)) and os.path.lexists(os.path.join(vault, MANIFEST))
	hidden = move_out(r_job, lambda entry: not entry.startswith(rv.WHOLE_LIST_FOLDER_PREFIX) and not (staged and entry == rv.STAGING_NAME))
	shown = sorted([private] + ([rv.STAGING_NAME] if staged else []))
	assert sorted(os.listdir(vault)) == shown
	assert MANIFEST in os.listdir(hidden) and named in os.listdir(hidden)
	with open(os.path.join(vault, private, name), 'rb') as f:
		cut_list = f.read()
	refused_at_both_doors(r_job, no_version_folder_with_lists_on_a_pool(vault, [private], one=True), branches)
	assert sorted(os.listdir(vault)) == shown and os.listdir(os.path.join(vault, private)) == [name]
	assert not [entry for folder in [vault] + [os.path.join(branch, r_job.job_name) for branch in branches] for entry in os.listdir(folder) if entry.startswith(MANIFEST)]
	if then == 'the_disk_listed_again':
		move_back(r_job, hidden)
		capsys.readouterr()
		info = rv.get_vault_info(vault)
		out = capsys.readouterr().out
		assert info.tree is None and list(info.vault_info_dict) == list(range(number + 1)), (info.tree, list(info.vault_info_dict))
		assert placed_warnings(out) == [placing(vault, named, os.path.join(vault, private))]
		assert list_of(r_job, number) == walked_name(folder_of(r_job, number)) and privates(r_job) == []
		with open(os.path.join(vault, list_of(r_job, number)), 'rb') as f:
			assert f.read() == cut_list
		assert check_vault(vault, expected, set()) == []
		put_text(r_job.monitor, 'c.txt', 'changed after')
		expected[number + 1] = snapshot_tree(r_job.monitor)
		run_backup(r_job)
		assert check_vault(vault, expected, set()) == []
		return
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	if then == 'the_folder_moved':
		shutil.move(os.path.join(vault, private), os.path.join(kept, private))
	else:
		shutil.move(os.path.join(vault, private, name), os.path.join(kept, name))
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == [], (info.tree, list(info.vault_info_dict))
	run_backup(r_job)
	assert [version_number(entry) for entry in sorted(os.listdir(vault)) if rv.is_version_folder_name(entry)] == [0]
	assert kept_versions_wrong(r_job, {0: expected[number]}) == []
	assert privates(r_job) == []
	assert (os.listdir(os.path.join(kept, private)) if then == 'the_folder_moved' else os.listdir(kept)) == [name]
	# the new V0 is discoverable: its change list at its name (named from one walk of its folder) and current_version naming it, as a first
	# backup's commit makes both (the folder alone, with no list or no link, would pass the checks above)
	assert list_of(r_job, 0) == walked_name(folder_of(r_job, 0))
	assert os.readlink(os.path.join(vault, 'current_version')) == os.path.basename(folder_of(r_job, 0))


def test_on_a_pool_lists_at_the_top_and_in_a_private_folder_are_one_refusal(r_job, root_records, fake_pool):  # Task 1b, fix round 3
	# FAILS on c0749e9 at refused_at_both_doors()'s first door, on the text alone: the layout check refuses with Q79 (a)'s text for the
	# older lists at the top, which names no folder (the design check's probe, s3-mixed: with those lists moved out, a second refusal, Task
	# 1b's own text, followed for the private folder). Round 3 (the step back's design, the user's Q79 (a)): one text, Q79 (a)'s, naming
	# the private folder in one parenthesis, until the lists and the folder are both out. The stand-in pool (asserted reached): V3 cut once
	# its list had its name, so that its list waits whole in its private folder; every version folder, the database, the link and staging on
	# the disk out, the older versions' lists (V0 to V2) and the private folder showing. Refused twice at both doors with that text, the
	# vault and each disk's job folder as they were; the older lists moved out: refused with the same text in its form for one list, the folder still there; the
	# folder moved out too: the job starts at V0, exact, with its list and link
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	name = os.path.basename(path)
	move_out(r_job, lambda entry: not entry.startswith(rv.WHOLE_LIST_FOLDER_PREFIX) and not (entry.startswith('V') and os.path.isfile(os.path.join(vault, entry))))
	lists = sorted(entry for entry in os.listdir(vault) if entry.startswith('V'))
	assert len(lists) == 3 and sorted(os.listdir(vault)) == sorted(lists + [private])
	text = no_version_folder_with_lists_on_a_pool(vault, [private])
	refused_at_both_doors(r_job, text, branches)
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	for entry in lists:
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	# the private folder's list alone is shown now: the same text in its form for one list ("holds a change list (in the private folder ...")
	refused_at_both_doors(r_job, no_version_folder_with_lists_on_a_pool(vault, [private], one=True), branches)
	shutil.move(os.path.join(vault, private), os.path.join(kept, private))
	assert os.listdir(vault) == []
	run_backup(r_job)
	assert [version_number(entry) for entry in sorted(os.listdir(vault)) if rv.is_version_folder_name(entry)] == [0]
	assert kept_versions_wrong(r_job, {0: expected[3]}) == []
	assert list_of(r_job, 0) == walked_name(folder_of(r_job, 0)) and privates(r_job) == []
	assert os.readlink(os.path.join(vault, 'current_version')) == os.path.basename(folder_of(r_job, 0))
	assert os.listdir(os.path.join(kept, private)) == [name]


@pytest.mark.parametrize('order', ['as_written', 'database_first'])
def test_on_a_pool_the_sixth_texts_step_names_the_private_folder_and_the_job_then_starts_at_v0(r_job, root_records, fake_pool, order):  # Task 1b, fix round 3; Task 4, fix round 1
	# FAILS on 0c5003c [both] at the first refusal's text: the sixth text's second step read "where a whole change list of that version waits
	# in a private folder, that folder moved out too, keeping it", false in this state (V3's list waits and the database names V2) and naming
	# no folder, a dot folder that no plain listing shows, so a person met the next refusal first (Task 4's review, M1; Astra's eighth point);
	# the first run's first failure line is in the fix round's report. Round 3's test, which is this one's [database_first]: on c0749e9 it
	# failed at the second refusal's text alone (the V0 ending then carried three clauses, which round 3 takes out), the path that round 2's
	# re-review (N2) found described wrong in the docs, and its last step was not reached. The stand-in pool (asserted reached): V3 cut once
	# its list had its name, every version folder, the older lists and the link on the disk out, the database (naming V2), staging and the
	# private folder (holding V3's whole list) showing. The first refusal is the sixth text ("no version folder on a pool:", the database
	# naming a version no folder shows), and it names that private folder, first among its moves, as the marked folders holding a whole list
	# of any version that show, by the look the later refusal uses. [as_written] its step followed in its order, a scan (both doors) between
	# its two acts: the private folder moved out, refused with the sixth text with no clause; the database moved aside and an empty file in
	# its place, no second refusal: the job starts at V0, exact. [database_first] the order the text no longer gives: the database moved aside
	# and the empty file made first, the next refusal is the V0 ending of the scan's refusal of a list whose folder does not show (the
	# database now naming none): at both doors, the private folder still holding its list; its step followed, the job starts at V0, exact
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected, path = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	name = os.path.basename(path)
	named = os.path.basename(folder_of(r_job, 3))
	recorded = os.path.basename(folder_of(r_job, 2))
	move_out(r_job, lambda entry: not entry.startswith(rv.WHOLE_LIST_FOLDER_PREFIX) and not entry.startswith(MANIFEST) and entry != rv.STAGING_NAME)
	assert sorted(entry for entry in os.listdir(vault) if not entry.startswith(MANIFEST)) == sorted([private, rv.STAGING_NAME])
	assert recorded_version_of(r_job) == recorded
	refused_at_both_doors(r_job, no_version_folder_on_a_pool(vault, recorded, [private]), branches)
	assert os.listdir(os.path.join(vault, private)) == [name]
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	if order == 'as_written':
		# the step's own order, a scan between its two acts: the private folder first, then the database
		shutil.move(os.path.join(vault, private), os.path.join(kept, private))
		refused_at_both_doors(r_job, no_version_folder_on_a_pool(vault, recorded), branches)
	shutil.move(os.path.join(vault, MANIFEST), os.path.join(kept, MANIFEST))
	open(os.path.join(vault, MANIFEST), 'x').close()
	if order == 'database_first':
		# each disk's job folder as it was, as at the first refusal (the vault itself is not compared: the first door's open fills the empty
		# file with its schema)
		disks = [untouched(os.path.join(branch, r_job.job_name)) for branch in branches]
		for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(r_job)):
			with pytest.raises(rv.VaultScanError) as refused:
				door()
			assert refused.value.reason == folder_of_its_list_not_shown(vault, private, named, listed=False) and not refused.value.permanent
			assert os.listdir(os.path.join(vault, private)) == [name]
			assert [entry for entry in os.listdir(vault) if rv.is_version_folder_name(entry)] == []
			assert [untouched(os.path.join(branch, r_job.job_name)) for branch in branches] == disks
		shutil.move(os.path.join(vault, private), os.path.join(kept, private))
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == [], (info.tree, list(info.vault_info_dict))
	run_backup(r_job)
	assert [version_number(entry) for entry in sorted(os.listdir(vault)) if rv.is_version_folder_name(entry)] == [0]
	assert kept_versions_wrong(r_job, {0: expected[3]}) == []
	assert list_of(r_job, 0) == walked_name(folder_of(r_job, 0)) and privates(r_job) == []


@pytest.mark.parametrize('prefix', ['0.56s_prefix', 'the_mark'])
def test_on_a_pool_the_sixth_texts_step_names_the_private_folder_holding_the_named_versions_list_of_either_prefix(r_job, root_records, fake_pool, prefix):
	# FAILS: [0.56s_prefix] on 2e1079b at the first refusal's text (refused_at_both_doors()'s comparison: the text due names the folder, '...
	# which holds a change list of <V2>, out of the job vault, keeping it, and move <the database> in the job vault aside ...', and the text
	# given goes straight to 'move <the database> in the job vault aside'): the sixth text named only the private folders of the write's
	# mark, those that hold a whole list and (in words of their own) those that hold a list at its temporary name, so a folder of 0.56's
	# prefix (a release before 0.56.1 wrote its list at its name there, a kill inside the
	# write leaving part of one) holding the version the database names was neither named nor kept: a person who followed the way out (the
	# database moved aside, an empty file made) had the next attempt's scan, which then reads a vault started over, remove that folder by its
	# name, with the only copy of V2's list this scan can see (a first backup cut under 0.56 and a pre-0.56.1 crash between the database's
	# commit and the list's rename leave it so). T-B names the folders holding the named version's list of either prefix; the sixth text now
	# does too. pin: [the_mark] a marked folder holding V2's list is named as before, as the whole list it is (the text of the test above).
	# The stand-in pool (asserted): V0 to V2 backed up, V2's change list copied into a private folder (of 0.56's prefix alone, or of the
	# mark), every version folder, list and the link then on the disk out, the database (naming V2), staging and that folder showing. Refused at
	# both doors with the sixth text naming the folder; the step followed in its order (the folder moved out, a scan between the two acts
	# refused with the sixth text with no clause; then the database aside and an empty file in its place): no second refusal, the job starts at
	# V0, exact, and the folder kept whole outside
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	named = os.path.basename(folder_of(r_job, 2))
	name = list_of(r_job, 2)
	private = (rv.CHANGE_LIST_FOLDER_PREFIX if prefix == '0.56s_prefix' else rv.WHOLE_LIST_FOLDER_PREFIX) + 'abcdefgh'
	os.mkdir(os.path.join(vault, private))
	shutil.copyfile(os.path.join(vault, name), os.path.join(vault, private, name))
	move_out(r_job, lambda entry: not entry.startswith(rv.CHANGE_LIST_FOLDER_PREFIX) and not entry.startswith(MANIFEST) and entry != rv.STAGING_NAME)
	assert sorted(entry for entry in os.listdir(vault) if not entry.startswith(MANIFEST)) == sorted([private, rv.STAGING_NAME])
	assert recorded_version_of(r_job) == named
	text = no_version_folder_on_a_pool(vault, named, [private]) if prefix == 'the_mark' else no_version_folder_on_a_pool(vault, named, of_named=[private])
	refused_at_both_doors(r_job, text, branches)
	assert os.listdir(os.path.join(vault, private)) == [name]
	kept = os.path.join(r_job.root, 'kept')
	os.makedirs(kept)
	shutil.move(os.path.join(vault, private), os.path.join(kept, private))
	refused_at_both_doors(r_job, no_version_folder_on_a_pool(vault, named), branches)
	shutil.move(os.path.join(vault, MANIFEST), os.path.join(kept, MANIFEST))
	open(os.path.join(vault, MANIFEST), 'x').close()
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == [], (info.tree, list(info.vault_info_dict))
	run_backup(r_job)
	assert [version_number(entry) for entry in sorted(os.listdir(vault)) if rv.is_version_folder_name(entry)] == [0]
	assert kept_versions_wrong(r_job, {0: expected[2]}) == []
	assert privates(r_job) == [] and os.listdir(os.path.join(kept, private)) == [name]


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads a folder of mode 000: this runs unprivileged (the container)')
def test_on_a_pool_the_sixth_texts_look_at_a_private_folder_that_fails_is_no_absence_of_its_list(r_job, root_records, fake_pool):  # Task 4, fix round 1
	# FAILS on 0c5003c at the first assertion: the sixth text made no look at the private folders, so the refusal stands with its own text
	# (naming no folder) where this one's look fails. The state of the test above (the stand-in pool, V3 cut once its list had its name, every
	# version folder on the disk out, the database naming V2, staging and the private folder showing), the private folder made unreadable
	# (mode 000, as uid 65534 gets EACCES at its listing): at both doors, twice, the scan raises 'cannot read a private folder of <job vault>,
	# nothing in the vault is removed: <the error>', not permanent, as the later refusal's look does (a look that fails is no absence of the
	# list), and it is neither the sixth text without the folder nor T-B; the folder and its list kept, and every name under the job vault
	# as it was (a listing made before the mode change and after it is undone: untouched() would compare the mode and the change time the
	# test itself changes; Task 4's leftovers, Q4: this pins "nothing in the vault is removed"); the mode restored, the sixth text names the
	# folder again
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	_, path = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	recorded = os.path.basename(folder_of(r_job, 2))
	move_out(r_job, lambda entry: not entry.startswith(rv.WHOLE_LIST_FOLDER_PREFIX) and not entry.startswith(MANIFEST) and entry != rv.STAGING_NAME)
	def names():
		return sorted(os.path.relpath(os.path.join(folder, name), vault) for folder, folders, files in os.walk(vault) for name in folders + files)
	listed = names()
	assert os.path.relpath(path, vault) in listed
	folder = os.path.join(vault, private)
	os.chmod(folder, 0)
	try:
		for attempt in range(2):
			for door in (lambda: rv.get_vault_info(vault), lambda: run_backup(r_job)):
				with pytest.raises(rv.VaultScanError) as refused:
					door()
				assert refused.value.reason.startswith(f'cannot read a private folder of {vault}, nothing in the vault is removed: [Errno {errno.EACCES}]'), refused.value.reason
				assert not refused.value.permanent
	finally:
		os.chmod(folder, 0o700)
	assert names() == listed
	assert os.listdir(folder) == [os.path.basename(path)] and recorded_version_of(r_job) == recorded
	refused_at_both_doors(r_job, no_version_folder_on_a_pool(vault, recorded, [private]), branches)


@pytest.mark.parametrize('shows', ['a_version_shows', 'a_first_backups_v0_hidden', 'no_database_or_version_shows'])
@pytest.mark.parametrize('versions', ['one_version', 'two_versions'])
def test_on_a_pool_two_private_folders_whose_versions_do_not_show_are_refused_naming_each(r_job, root_records, fake_pool, versions, shows):  # Task 1b, fix rounds 1 to 3
	# FAILS: [each] on 6d1728f, which wrote the plural forms untested (list_whose_folder_does_not_show()): [a_version_shows] at
	# refused_at_both_doors()'s first door, on the text alone (the order of the way out's steps, fix round 1's change), and
	# [no_database_or_version_shows] there too (6d1728f's layout check does not refuse that state, the database being opened first); on
	# c0bd11c [a_version_shows] passes (a pin) and [no_database_or_version_shows] fails at the same assertion, on the three clauses fix
	# round 2 gave the text for no version showing; on c0749e9 [a_version_shows] fails on the journal its text names and
	# [no_database_or_version_shows] on the scan's text where Q79 (a)'s text is due (round 3, the step back's design: the layout check
	# refuses that state with Q79 (a)'s text, one parenthesis naming each private folder), [a_first_backups_v0_hidden] (new in round 3, the
	# scan's own V0 ending with two folders) on the three clauses. Two marked private folders hold whole lists of versions that do not
	# show: Q114's state of one hidden version ([one_version], the second folder a copy of the first, as a list left by an earlier attempt)
	# and, [two_versions], the second list named for a V4 that does not show either. On the stand-in pool (asserted), [a_version_shows]
	# V3's folder moved out (cut_with_its_folder_hidden()), the database naming V2 and V0 to V2 showing; [a_first_backups_v0_hidden] a first
	# backup's V0 cut so and its folder moved out, the database naming none and nothing showing but the private folders and the database,
	# so the scan refuses with the V0 ending; [no_database_or_version_shows] the database and every version folder out too, as the layout
	# check's test makes them (nothing shows in the job vault but the private folders, which the layout check refuses before any open, with
	# Q79 (a)'s text). The two folders named so that the first by path is known: both named, "those private folders", the versions each
	# once, "their folders" with two. Refused at both doors, nothing changed (the vault and each disk's job folder as they were), both
	# folders still holding their list
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	if shows != 'no_database_or_version_shows':
		hidden = os.path.join(r_job.root, 'the disk out of the list')
		os.makedirs(hidden)
		_, private, named, _ = cut_with_its_folder_hidden(r_job, hidden, first=shows == 'a_first_backups_v0_hidden')
	else:
		cut_once_its_list_has_its_name(r_job)
		[private] = privates(r_job)
		named = os.path.basename(folder_of(r_job, 3))
		move_out(r_job, lambda entry: not entry.startswith(rv.WHOLE_LIST_FOLDER_PREFIX))
		assert os.listdir(vault) == [private]
	[name] = os.listdir(os.path.join(vault, private))
	first, second = (rv.WHOLE_LIST_FOLDER_PREFIX + letter for letter in 'ab')
	os.rename(os.path.join(vault, private), os.path.join(vault, first))
	shutil.copytree(os.path.join(vault, first), os.path.join(vault, second))
	other = named
	if versions == 'two_versions':
		other = 'V4' + named[len('V3'):]
		os.rename(os.path.join(vault, second, name), os.path.join(vault, second, other + name[len(named):]))
	if shows == 'no_database_or_version_shows':
		refused_at_both_doors(r_job, no_version_folder_with_lists_on_a_pool(vault, [first, second]), branches)
	else:
		refused_at_both_doors(r_job, folders_of_their_lists_not_shown(vault, [first, second], list(dict.fromkeys([named, other])),
			listed=shows == 'a_version_shows'), branches)
	assert [os.listdir(os.path.join(vault, folder)) for folder in (first, second)] == [[name], [other + name[len(named):]]]


def test_on_a_pool_a_whole_list_of_0_56s_prefix_whose_folder_does_not_show_is_removed(r_job, root_records, fake_pool, capsys):  # Task 1b, fix round 1
	# pin: passes on 6d1728f and after: a list an older release wrote (0.56's mark, the prefix alone, which may be part of one) whose folder
	# does not show is no whole list of the write's mark, so the refusal leaves it to the removal, as on 0.56.1. On the stand-in pool
	# (asserted), V3 cut once its list had its name, its folder moved out, its private folder renamed to 0.56's prefix plus a suffix that is
	# not the write's mark ('older'): the scan logs the removal, refuses nothing, and returns V0 to V2 and no tree, no private folder left
	vault = r_job.job_vault
	for branch in fake_pool.add(r_job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	hidden = os.path.join(r_job.root, 'the disk out of the list')
	os.makedirs(hidden)
	_, private, named, _ = cut_with_its_folder_hidden(r_job, hidden)
	older = rv.CHANGE_LIST_FOLDER_PREFIX + 'older'
	assert not older.startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	os.rename(os.path.join(vault, private), os.path.join(vault, older))
	assert [name for name in os.listdir(os.path.join(vault, older)) if name.startswith(named)]
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	out = capsys.readouterr().out
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2], (info.tree, list(info.vault_info_dict))
	assert f'Removing unfinished change list: {os.path.join(vault, older)}' in out and privates(r_job) == []


def database_inner_mounts(job_vault):
	"""The inner mount points the vault database holds (None where never recorded), read through a read-only connection of its own."""
	conn = sqlite3.connect(f'file:{os.path.join(job_vault, MANIFEST)}?mode=ro', uri=True)
	try:
		row = conn.execute("SELECT value FROM meta WHERE key = 'inner_mounts'").fetchone()
	finally:
		conn.close()
	return None if row is None else json.loads(row[0])


@pytest.mark.parametrize('cut_before', ['the_links_swap', 'the_walk', 'the_previous_lists_rename', 'the_lists_placement'])
def test_a_placement_cut_at_each_step_is_finished_by_the_next_scan(r_job, root_records, monkeypatch, cut_before):  # Review Focus 2
	# FAILS: 0.56.1 rolls V3 forward (the database names V2): none of these steps is reached (DID NOT RAISE). The plan's Review Focus 2: a
	# placement cut part way, by a second kill or power cut during the recovery scan. V3 cut once its list had its name
	# (cut_once_its_list_has_its_name(), the database and the link naming V2); a stand-in raising Cut at the step (rv.swap_current_version,
	# rv.measure_version for V3's folder, os.rename of V2's list, rv.place_change_list), once (asserted reached), nothing of that step done: the
	# next scan places V3 at its walk's name, V2's list at its measured name, the link naming V3 (swapped once: by the first scan, or
	# [the_links_swap] by the next), privates() == [], V0 to V3 exact, V4 exact.
	# pin: [the_links_swap] on Task 1's commit, where the cut comes before the placement's first act, so the next scan places as it always
	# does; Task 3 (spec 1, the companion) puts the commit's record of inner mount points before it, written and committed: the job vault's
	# file here names an inner mount the database does not (d/, no folder of the tree), so in every case the companion writes before the cut,
	# which Task 1's code never reads (the database's set comes first), and a cut right after that commit is finished like the others. The
	# database's set is read after the cut and after the next scan (database_inner_mounts()): ['d/'] at both, so the companion moved after
	# the link's swap fails [the_links_swap] at the first read, and dropped fails every case (Astra's point 6 on Task 3's last fix, P22)
	vault = r_job.job_vault
	expected, path = cut_once_its_list_has_its_name(r_job)
	rv.keep_inner_mounts_file(vault, ['d/'])
	v2, v3 = (folder_of(r_job, number) for number in (2, 3))
	old = os.path.join(vault, list_of(r_job, 2))
	current = os.path.join(vault, 'current_version')
	assert os.readlink(current) == os.path.basename(v2)
	real_swap, swaps = rv.swap_current_version, []
	def swap(*args, **kwargs):
		swaps.append(args)
		return real_swap(*args, **kwargs)
	monkeypatch.setattr(rv, 'swap_current_version', swap)
	reached = []
	def cutting(real, hit):
		def call(*args, **kwargs):
			if not reached and hit(*args):
				reached.append(args)
				raise Cut()
			return real(*args, **kwargs)
		return call
	rv.VAULTS_WITH_VERSIONS.clear()
	with monkeypatch.context() as patched:
		if cut_before == 'the_walk':
			patched.setattr(rv, 'measure_version', cutting(rv.measure_version, lambda walked, *rest: os.path.abspath(walked) == os.path.abspath(v3)))
		elif cut_before == 'the_previous_lists_rename':
			patched.setattr(rv.os, 'rename', cutting(os.rename, lambda source, *rest: os.fspath(source) == old))
		elif cut_before == 'the_links_swap':
			patched.setattr(rv, 'swap_current_version', cutting(rv.swap_current_version, lambda *args: True))
		else:
			patched.setattr(rv, 'place_change_list', cutting(rv.place_change_list, lambda *args: True))
		with pytest.raises(Cut):
			rv.get_vault_info(vault)
	assert reached
	linked = v2 if cut_before == 'the_links_swap' else v3
	assert os.readlink(current) == os.path.basename(linked) and list_of(r_job, 3) is None and len(privates(r_job)) == 1
	assert database_inner_mounts(vault) == ['d/']
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert os.readlink(current) == os.path.basename(v3) and len(swaps) == 1 and privates(r_job) == []
	assert database_inner_mounts(vault) == ['d/']
	assert list_of(r_job, 3) == walked_name(v3) and list_of(r_job, 2) == measured_name(v2, v3)
	assert check_vault(vault, expected, set()) == []
	put_text(r_job.monitor, 'c.txt', 'changed in 4')
	expected[4] = snapshot_tree(r_job.monitor)
	run_backup(r_job, OrderedDict([event_entry(r_job, 'c.txt', 'modify')]))
	assert check_vault(vault, expected, set()) == []


def test_a_placed_lists_walk_name_is_the_name_its_batch_gave_it(r_job, root_records):  # Review Focus 3
	# pin: 0.56.1 places the list at its own name over an emptied database; the branch names it from one walk, which must give that name
	# (the spec's "as the rows count it", reasoned: Review Focus 3). V3's batch makes a symlink, an empty folder, an empty file and a FIFO,
	# and moves b/y.txt to b/z.txt (the no-copy move); cut once its list has its name (as prepare_change_list() returns), the database emptied:
	# list_of(3) == the basename of the list the batch wrote in its private folder. A mismatch is reported in the handback with both names,
	# not "fixed"
	vault = r_job.job_vault
	monitor = r_job.monitor
	two_versions(r_job)
	put_text(monitor, 'b/y.txt', 'changed in 2')
	run_backup(r_job, OrderedDict([event_entry(r_job, 'b/y.txt', 'modify')]))
	os.symlink('a/x.txt', os.path.join(monitor, 'link'))
	os.mkdir(os.path.join(monitor, 'empty'))
	open(os.path.join(monitor, 'empty.txt'), 'x').close()
	os.mkfifo(os.path.join(monitor, 'fifo'))
	os.rename(os.path.join(monitor, 'b/y.txt'), os.path.join(monitor, 'b/z.txt'))
	raw = [(False, 'create', 'link', None), (True, 'create', 'empty', None), (False, 'create', 'empty.txt', None), (False, 'create', 'fifo', None),
		(False, 'move', 'b/z.txt', 'b/y.txt')]
	real, written = rv.prepare_change_list, []
	def prepared(*args, **kwargs):
		written.append(real(*args, **kwargs))
		raise Cut()
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', prepared)
		with pytest.raises(Cut):
			backup_events(r_job, raw, **KEPT)
	[path] = written
	v3 = folder_of(r_job, 3)
	assert {os.path.relpath(row.path, monitor) for row in rv.iter_change_list(path)} >= {'link', 'empty', 'empty.txt', 'fifo', 'b/z.txt'}
	empty_manifest(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	info = rv.get_vault_info(vault)
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert (list_of(r_job, 3), walked_name(v3)) == (os.path.basename(path), os.path.basename(path))


def test_an_empty_database_over_the_only_version_removes_it(job, root_records, monkeypatch):
	# pin: passes on f1e2200 and here: the manifest named V0 as committed, V0's list is gone, and with the database emptied the scan takes V0's
	# folder, the one version there, for a first backup's cut and removes it. It is the state with the database emptied: the text for a commit
	# whose change list is gone for good (test_a_commit_whose_change_list_is_gone_for_good_is_refused_with_the_advice_for_where_it_is,
	# [one version]) gives, from round 0.56.1, the empty file at the list's name for a lone V0 too, which keeps V0 as committed while the
	# database is there (0.56's step moved a lone V0 out instead). If the scan comes to keep V0 here, the advice for a lost database has to
	# change with it
	vault = job.job_vault
	seed_monitor(job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	cut_first_backup_after_its_commit(job, monkeypatch)
	for name in privates(job):
		shutil.rmtree(os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	named = os.path.basename(folder_of(job, 0))
	os.remove(os.path.join(vault, MANIFEST))
	open(os.path.join(vault, MANIFEST), 'x').close()
	# staging stays: without it the layout check refuses first, with the fourth text (step 4a), and the scan never reaches the removal pinned here
	assert os.path.isdir(rv.staging_path(vault))
	assert rv.get_vault_info(vault).vault_info_dict == {}
	assert not [name for name in os.listdir(vault) if name.startswith(named)]


def test_the_fourth_texts_way_out_needs_a_restart_where_the_daemon_listed_the_versions(job, root_records):
	# FAILS: on 93dd30f at the fourth text alone, which ended '... keeping them, and the job goes on', where the way out fails in a daemon that
	# has listed the vault's versions (the rest passes there, a pin): the version folders moved out of the job vault leave a vault that shows
	# no committed version, which read_vault_whole() refuses ('shows no committed version, though this daemon found versions in it: not
	# starting it again') while this process has listed the vault's versions (VAULTS_WITH_VERSIONS, per process); the job goes on once
	# reverberator is restarted. Run in the container (round 0.56) before the text was written: same daemon refused, restarted backs up
	vault = job.job_vault
	two_versions(job)
	# what a disk out of the pool's list hides here: the database, the link and every change list, the folders showing
	move_out(job, lambda name: name.startswith(MANIFEST) or name == 'current_version' or (name.startswith('V') and os.path.isfile(os.path.join(vault, name))))
	# the daemon lists the versions before they are hidden: move_out() cleared that, as a daemon at its first look has listed none
	rv.VAULTS_WITH_VERSIONS.add(os.path.abspath(vault))
	versions = [name for name in os.listdir(vault) if rv.is_version_folder_name(name)]
	assert len(versions) == 2 and not [name for name in os.listdir(vault) if name.startswith(MANIFEST)]
	refused_at_both_doors(job, no_change_list(vault))
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	for name in versions:
		shutil.move(os.path.join(vault, name), os.path.join(kept, name))
	put_text(job.monitor, 'c.txt', 'changed')
	want = snapshot_tree(job.monitor)
	with pytest.raises(rv.VaultScanError) as refused:
		run_backup(job)
	assert 'shows no committed version, though this daemon found versions in it: not starting it again' in refused.value.reason
	# reverberator restarted
	rv.VAULTS_WITH_VERSIONS.clear()
	run_backup(job)
	assert os.path.isdir(folder_of(job, 0)) and check_vault(vault, {0: want}, set()) == []


def test_the_starts_open_of_the_database_is_checked_after_the_wait_for_the_monitored_path(job, fake_pool, root_records, monkeypatch):
	# FAILS: on 93dd30f the attempt's start scans the vault, waits for the monitored path (the wait has no bound) and opens the vault database
	# with no check between: a disk of the pool holding the database that leaves the pool's list during the wait lets the open make a second
	# database over the one it hides, and the attempt goes on over it (the second opinion's finding, reasoned; this run is the stand-in of
	# the wait that moves the database away). Spec 1.1, "The daemon": the open is checked right before, as the scan's and do_backup()'s are,
	# so the attempt fails with the fifth text and nothing is made
	vault = job.job_vault
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	run_backup(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	real_wait, hidden = rv.wait_for_path, []
	def waits(control, flag, path, *args, **kwargs):
		if path == job.monitor and not hidden:
			hidden.append(move_out(job, lambda name: name.startswith(MANIFEST)))
		return real_wait(control, flag, path, *args, **kwargs)
	monkeypatch.setattr(rv, 'wait_for_path', waits)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	startup = rv.JobStartup(job.job_name, job.monitor)
	startup.watching.set()
	ready = threading.Event()
	ready.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, job.vault,
		'N/A', threading.Event(), ready), kwargs=dict(startup=startup, job=control, keep_n_versions=0), daemon=True)
	thread.start()
	try:
		wait_until(lambda: hidden and (control.failure is not None or os.path.lexists(os.path.join(vault, MANIFEST))), timeout=30,
			message='the attempt neither failed nor made a database after the wait')
	finally:
		control.fail('stop')
		thread.join(timeout=30)
	assert not thread.is_alive() and hidden
	assert control.failure is not None and control.failure.reason == no_database_on_a_pool(vault)
	assert not [name for name in os.listdir(vault) if name.startswith(MANIFEST)]


def test_the_starts_check_refuses_a_whole_list_whose_folder_is_out_with_the_database_and_every_version(r_job, fake_pool, root_records, monkeypatch):  # Task 1b, fix rounds 2 and 3
	# FAILS on c0bd11c at the failure reason's assertion alone (its text lacks the three clauses fix round 2 gave the scan's text for no
	# version showing): the door itself refuses there too; and on c0749e9 at the same assertion (round 3: the layout check refuses this
	# state with Q79 (a)'s text, one parenthesis naming the private folder). The attempt's start (backuper()) checks the layout right before it opens the vault
	# database, after the wait for the monitored path (check_vault_layout() beside get_vault_info()'s and do_backup()'s: the third door of the
	# refusal that Task 1b's fix round 1 gave a vault whose database and every version are on a disk out of the pool's list). The stand-in
	# pool (asserted reached): V3 cut once its list had its name (cut_once_its_list_has_its_name()), its folder and its private folder moved
	# aside before the job starts, so the start's scan reads V0 to V2 as they are; during the wait for the monitored path (which has no bound)
	# the disk goes out: every entry of the job vault moves out and the private folder comes in, nothing else showing. The attempt fails with
	# the layout check's refusal (Q79 (a)'s text, naming the private folder), before the open: no database and no journal in the job vault or on any disk, the
	# private folder still holding its list
	vault = r_job.job_vault
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	assert rv.PoolGuard([vault]).covers(vault)
	_, path = cut_once_its_list_has_its_name(r_job)
	[private] = privates(r_job)
	name = os.path.basename(path)
	named = os.path.basename(folder_of(r_job, 3))
	stash = os.path.join(r_job.root, 'stash')
	os.makedirs(stash)
	for entry in (private, named):
		shutil.move(os.path.join(vault, entry), os.path.join(stash, entry))
	real_wait, hidden = rv.wait_for_path, []
	def waits(control, flag, waited, *args, **kwargs):
		if waited == r_job.monitor and not hidden:
			hidden.append(move_out(r_job, lambda entry: True))
			shutil.move(os.path.join(stash, private), os.path.join(vault, private))
		return real_wait(control, flag, waited, *args, **kwargs)
	monkeypatch.setattr(rv, 'wait_for_path', waits)
	control = rv.JobControl(r_job.job_name)
	control.start_attempt()
	startup = rv.JobStartup(r_job.job_name, r_job.monitor)
	startup.watching.set()
	ready = threading.Event()
	ready.set()
	thread = threading.Thread(target=rv.backuper, args=(r_job.job_name, rv.ChangeEventQueue(r_job.monitor), threading.Lock(), r_job.monitor,
		r_job.vault, 'N/A', threading.Event(), ready), kwargs=dict(startup=startup, job=control, keep_n_versions=0), daemon=True)
	thread.start()
	try:
		wait_until(lambda: hidden and (control.failure is not None or os.path.lexists(os.path.join(vault, MANIFEST))), timeout=30,
			message='the attempt neither failed nor made a database after the wait')
	finally:
		control.fail('stop')
		thread.join(timeout=30)
	assert not thread.is_alive() and hidden
	assert control.failure is not None and control.failure.reason == no_version_folder_with_lists_on_a_pool(vault, [private], one=True)
	assert os.listdir(vault) == [private] and os.listdir(os.path.join(vault, private)) == [name]
	assert not [entry for folder in [vault] + [os.path.join(branch, r_job.job_name) for branch in branches] for entry in os.listdir(folder) if entry.startswith(MANIFEST)]


NO_OPERATOR_CASES = ('first backup cut, on a pool', 'first backup cut, off a pool', 'batch cut, on a pool', 'batch cut, database lost, staging kept')


@pytest.mark.parametrize('case', NO_OPERATOR_CASES)
def test_a_cut_its_database_vouches_for_is_finished_with_no_operator(job, root_records, monkeypatch, request, case):
	# pin: passes here (this test first ran at 859f443; its states passed on 7aa645e in test_a_lone_v0_orphan_is_removed and
	# test_a_lost_database_and_staging_with_a_cut_tree_is_read_as_r_and_rolled_forward), but for [first backup cut, on a pool], which FAILS on 14c1c28 (Q106 (c): no record vouches on a pool, so
	# T-C (iv) refuses the lone V0 there). The design check of Task 1 (spec 1.1 steps 3a and 7): what a cut leaves with the vault database there
	# reads as before, on a pool too, with no operator: a first backup cut before its commit (the database its open made, recording no
	# layout and no version, then staging and V0's folder with no change list) is read and V0 removed, the next attempt backing up one V0
	# (from round 0.56.1 the lone V0 is a cut where no current_version shows, as a first backup cut before its commit's swap leaves it: on a pool, none on any listed disk,
	# read on each [Q106] (a)); a batch cut on a pool, its database there, has its tree rolled forward; and off a pool a batch's cut tree over a lost database, staging
	# kept, is read by staging and rolled forward (T4 is the same with staging lost too). Through get_vault_info() and do_backup(), as T4
	# is: until Task 2 removed it, the backuper's start ran convert_at_start() after its scan, which would convert a vault read over a lost
	# database (no layout recorded), so no run of the backuper is pinned here (T3 runs one)
	vault = job.job_vault
	if case.endswith('on a pool'):
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
	assert rv.PoolGuard([vault]).covers(vault) == case.endswith('on a pool')
	seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	expected = {0: snapshot_tree(job.monitor)}
	if case.startswith('first backup'):
		def cut(*args, **kwargs):
			raise Cut()
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'prepare_change_list', cut)
			with pytest.raises(Cut):
				run_backup(job)
		folders = [name for name in os.listdir(vault) if rv.is_version_folder_name(name)]
		assert len(folders) == 1 and list_of(job, 0) is None and os.path.isdir(rv.staging_path(vault))
		assert rv.recorded_layout(vault)[0] is None and os.path.isfile(os.path.join(vault, MANIFEST))
		rv.VAULTS_WITH_VERSIONS.clear()
		run_backup(job)
		assert len([name for name in os.listdir(vault) if rv.is_version_folder_name(name)]) == 1 and list_of(job, 0) is not None
		assert check_vault(vault, expected, set()) == []
		return
	run_backup(job)
	for number, rel in ((1, 'a/x.txt'), (2, 'b/y.txt')):
		put_text(job.monitor, rel, f'changed in {number}')
		expected[number] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, rel, 'modify')]))
	writer, manifest = handed_over(job)
	manifest.close()
	if case == 'batch cut, database lost, staging kept':
		lose_manifest(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	info = rv.get_vault_info(vault)
	assert info.tree == writer.tree and list(info.vault_info_dict) == [0, 1, 2]
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
		matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	assert check_vault(vault, {**expected, 3: expected[2]}, set()) == []


@pytest.mark.parametrize('case', ['a disk leaves', 'every disk there'])
def test_a_database_read_that_fails_on_a_pool_is_the_pools_problem_when_a_disk_left(tmp_path, monkeypatch, fake_pool, capsys, case):
	# FAILS: on 4acb790 'a disk leaves': a read of the vault database that fails with EIO (a dying disk, or one that left) while the guard
	# finds a disk of the pool gone is a VaultScanError ('cannot tell the layout'), an alerting failure, where the walk's failed look asks the
	# pool first (PoolNotReady, its wait); 'every disk there' passes on both, a pin: with the pool whole the same read is the vault's own
	# failure, VaultScanError, with the error first and no advice to remove the database. Spec 1.1 (a look or a read that fails on a pool
	# asks guard.problem() first, and logs 'Cannot scan the vault, nothing in it is removed: <problem>'), nothing made
	pool = str(tmp_path / 'pool')
	_, b = fake_pool.add(pool, ['a', 'b'])
	vault = os.path.join(pool, 'job')
	os.mkdir(vault)
	write_version(vault, 1, {'a': FORWARD})
	put_list(vault, 1)
	write_version(vault, 2, {'a': 'x'})
	put_list(vault, 2)
	database = os.path.join(vault, MANIFEST)
	real, failed = os.lstat, []
	def lstat(path, *args, **kwargs):
		if os.fspath(path) == database:
			failed.append(path)
			if len(failed) == 1 and case == 'a disk leaves':
				fake_pool.leave(pool, b)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	guard = rv.PoolGuard([vault])
	assert guard.covers(vault)
	capsys.readouterr()
	if case == 'a disk leaves':
		with pytest.raises(rv.PoolNotReady) as failed_at:
			rv.check_vault_layout(vault, None, guard)
		out = capsys.readouterr()
		assert f'Cannot scan the vault, nothing in it is removed: {failed_at.value.reason}' in out.out + out.err
		assert 'cannot tell the layout' not in out.out + out.err
	else:
		with pytest.raises(rv.VaultScanError) as failed_at:
			rv.check_vault_layout(vault, None, guard)
		wanted = f'{OSError(errno.EIO, os.strerror(errno.EIO), database)}: cannot tell the layout of {vault}; the next attempt reads it again'
		assert failed_at.value.reason == wanted and not failed_at.value.permanent
		out = capsys.readouterr()
		assert f'Cannot read the vault, nothing in it is removed: {wanted}' in out.out + out.err
	assert failed
	assert not os.path.lexists(rv.staging_path(vault))


# ---- the first comparison of the whole tree over an open database, on a pool each, and each roll-forward, holds the rows against the newest version's folder before it trusts them
# (VaultManifest.hold_to_folder(), round 0.56.4), whatever is known of that folder: what is gone from the version, by hand, with a cut backup's folder, with a
# disk of a pool or between two renames, is told and copied again

CUTS = ['its_list_whole', 'in_the_replay']


def gone_from(vault, name, count, first, into=None, pooled=False):
	"""
	The comparison's WARNING that count entries of the version folder name, first the first, are gone from vault: into, the folder a cut backup had moved
	files of it into, where links into it show that; on a pool (pooled) a disk out of its list is named as a cause too.
	"""
	moved = '' if into is None else f' (a backup cut part way had moved files of it into {into})'
	out = ", or on a disk out of the pool's list" if pooled else ''
	return (f'{count} entr{"y" if count == 1 else "ies"} of {name}, {first} the first, {"is" if count == 1 else "are"} gone from {vault}{moved}{out}: {name} and the '
		'versions before it read short wherever they led there, and the next backup copies what is missing')


def cannot_be_told(path, error, name):
	"""The comparison's WARNING that its look at the version folder name failed at path, with error."""
	return (f'{path} cannot be read ({error}), so whether {name} still holds its files cannot be told; if it does not, backups leave files out until it can: the next '
		'comparison of the whole tree, as each start of reverberator makes one, looks again')


def told(out):
	"""
	The texts (after the job's or job vault's path) of every line of out, capsys's, at the WARNING or ERROR level, but the one a start by root gives of a link on the way to the vault: the stand-in
	pool's disk a has one (on_two_disks()), where a real pool's disk has the job's folder.
	"""
	return [line.partition(' | ')[2] for line in out.splitlines() if line.startswith(('[WARNING] ', '[ERROR] ')) and ' is a symlink, not a folder, on the way to ' not in line]


def meta_rows(job):
	"""The vault database's meta rows, {key: value}, read through a read-only connection of its own."""
	with contextlib.closing(sqlite3.connect(f'file:{os.path.join(job.job_vault, MANIFEST)}?mode=ro', uri=True)) as conn:
		return dict(conn.execute('SELECT key, value FROM meta'))


def entry_rows(job):
	"""Every row of the vault database's entries, read so too."""
	with contextlib.closing(sqlite3.connect(f'file:{os.path.join(job.job_vault, MANIFEST)}?mode=ro', uri=True)) as conn:
		return conn.execute('SELECT path, kind, size, mtime_ns, hash, link FROM entries ORDER BY path').fetchall()


def as_0_56_3_leaves_it(job, number=None):
	"""
	The vault database with the number 0.56.3 writes at each commit, the newest version's folder's inode number (the meta key tree), or number. It answers for that folder even where the
	files in it are gone, and this release reads it nowhere.
	"""
	manifest = opened_manifest(job)
	manifest.begin()
	manifest.conn.execute("INSERT OR REPLACE INTO meta VALUES ('tree', ?)", (str(number or os.lstat(committed_versions(job)[-1]).st_ino),))
	manifest.commit()
	manifest.close()


def cut_off(job, cut):
	"""
	V0 to V2 committed, then V3 cut off a hand-over that gave it V2's files, by cut: its_list_whole, once its change list had its name in its
	private folder (cut_once_its_list_has_its_name(): V3 changes a/x.txt), or in_the_replay, with a/x.txt recorded in V2 (cut_batch(): the
	monitored tree is as V2 has it). V2 then holds a/x.txt and leads into V3 for b/ and c.txt (three rows: b/, b/y.txt, c.txt). What each version holds, and
	V3's folder.
	"""
	if cut == 'its_list_whole':
		expected, _ = cut_once_its_list_has_its_name(job)
		# a version is named by its second: into the next one, so the V3 made after this one is gone never has its name, which V2's links hold
		time.sleep(1 - time.time() % 1)
	else:
		expected = two_versions(job)
		a_change_backed_up(job, expected, 2)
		cut_batch(job)
	return expected, folder_of(job, 3)


def cut_with_its_only_link_deep(job):
	"""
	V0 to V2 of a tree with one top folder (a/b/x.txt and a/b/y.txt), then V3 cut in its replay with a/b/x.txt recorded in V2: V2's top and its
	a/ hold real folders alone, and its one forward link is a/b/y.txt (asserted). V3's folder.
	"""
	seed_monitor(job, {'a/b/x.txt': 'x0', 'a/b/y.txt': 'y0'})
	run_backup(job)
	for number in (1, 2):
		put_text(job.monitor, 'a/b/x.txt', f'x{number}')
		run_backup(job, OrderedDict([event_entry(job, 'a/b/x.txt', 'modify')]))
	writer, manifest = handed_over(job)
	writer.record('a/b/x.txt', True)
	manifest.close()
	v2 = folder_of(job, 2)
	links = [os.path.relpath(os.path.join(top, name), v2) for top, folders, files in os.walk(v2) for name in folders + files if os.path.islink(os.path.join(top, name))]
	assert links == ['a/b/y.txt'] and os.readlink(os.path.join(v2, links[0])) == rv.forward_text('a/b/y.txt', os.path.basename(writer.tree))
	return writer.tree


def scanned(job, capsys):
	"""A scan as the daemon's first look makes it (no version found in the vault by this process yet): its answer, and what it told (told())."""
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	info = rv.get_vault_info(job.job_vault)
	return info, told(capsys.readouterr().out)


def the_next_backup_is_exact(job, capsys, number):
	"""
	new.txt made in the monitored folder, then a backup as a daemon's start makes it (its own scan, a comparison of the whole tree): V<number>,
	read with the oracle, is the monitored tree, and the database names it. What that start told (told()).
	"""
	put_text(job.monitor, 'new.txt', 'new')
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	run_backup(job)
	said = told(capsys.readouterr().out)
	assert kept_versions_wrong(job, {number: snapshot_tree(job.monitor)}) == []
	assert meta_rows(job)['version'] == os.path.basename(folder_of(job, number))
	return said


def a_start_ends_before_its_version(job, monkeypatch, capsys):
	"""A daemon's start that ends (a kill) once its comparison is committed, as the version it asks for would begin (hand_over()). What it told (told())."""
	def cut(*args, **kwargs):
		raise Cut()
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'hand_over', cut)
		with pytest.raises(Cut):
			run_backup(job)
	return told(capsys.readouterr().out)


@pytest.mark.parametrize('cut', CUTS)
def test_the_folder_a_cut_backup_left_removed_by_hand_is_told_and_copied_again(r_job, root_records, capsys, cut):
	# FAILS on 0.56.3: [each] its scan says a line of its own. V3 cut (cut_off()), its folder removed by hand: the scan lists V0 to V2,
	# no tree, no private folder left, and asks nothing of V2's files; the comparison after it tells what is gone in one WARNING, and the next version is exact
	_, gone = cut_off(r_job, cut)
	newest = os.path.basename(folder_of(r_job, 2))
	# [its_list_whole] V3's private folder, left with no folder to show, goes at the scan
	removed = [f'Removing unfinished change list: {os.path.join(r_job.job_vault, name)}' for name in privates(r_job)]
	shutil.rmtree(gone)
	before = meta_rows(r_job)
	info, said = scanned(r_job, capsys)
	assert said == removed and info.tree is None and list(info.vault_info_dict) == [0, 1, 2] and privates(r_job) == []
	assert meta_rows(r_job) == before and before['version'] == newest
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(r_job.job_vault, newest, 3, 'b/', os.path.basename(gone))]


@pytest.mark.parametrize('state', ['emptied', 'removed_and_an_empty_folder_made'])
def test_the_folder_a_cut_backup_left_emptied_by_hand_is_told_too(r_job, root_records, capsys, state):
	# FAILS on 0.56.3: [each] its scan says a line of its own. V3 cut in its replay, then everything in it removed by hand
	# ([removed_and_an_empty_folder_made]: the folder removed and an empty one made at its name): the emptied folder goes at the scan, the comparison tells the loss in one WARNING,
	# and the next version is exact
	_, gone = cut_off(r_job, 'in_the_replay')
	newest = os.path.basename(folder_of(r_job, 2))
	if state == 'removed_and_an_empty_folder_made':
		shutil.rmtree(gone)
		os.mkdir(gone)
	else:
		for name in os.listdir(gone):
			path = os.path.join(gone, name)
			shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
	assert os.listdir(gone) == []
	info, said = scanned(r_job, capsys)
	assert said == [f'Removing incomplete orphan version (no content file): {gone}']
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2] and not os.path.lexists(gone)
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(r_job.job_vault, newest, 3, 'b/', os.path.basename(gone))]


@pytest.mark.parametrize('cut', CUTS)
def test_the_count_rules_step_followed_for_every_name_loses_nothing(r_job, root_records, capsys, cut):
	# FAILS: [each] as the test above, by the scan's own advice: a V7 folder with no list beside the cut V3 meets the count rule's refusal, which
	# names both, and [its_list_whole] the private folder holding V3's list, to be moved out. All of them are: the next attempt, a backup, tells
	# the loss (its comparison's WARNING) and its version is exact
	vault = r_job.job_vault
	_, gone = cut_off(r_job, cut)
	newest = os.path.basename(folder_of(r_job, 2))
	os.mkdir(new_folder(r_job, 7))
	named = [os.path.basename(gone), os.path.basename(new_folder(r_job, 7))] + privates(r_job)
	assert len(named) == (3 if cut == 'its_list_whole' else 2)
	rv.VAULTS_WITH_VERSIONS.clear()
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert 'what is wrong out of the job vault' in refused.value.reason and all(name in refused.value.reason for name in named), refused.value.reason
	move_out(r_job, lambda name: name in named)
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(vault, newest, 3, 'b/', os.path.basename(gone))]


@pytest.mark.parametrize('state', ['a_copy_put_back_after_a_scan', 'a_copied_vault_whose_cut_tree_is_removed', 'a_link_only_deep_in_the_tree', 'the_number_0_56_3_wrote'])
def test_the_loss_is_told_whatever_folder_holds_the_version(r_job, root_records, capsys, state):
	# FAILS (each) on 0.56.3, run on its code: the scan there asks and tells the loss itself, in a line of its own, of [a_copy_put_back_after_a_scan] too, though the copy is back before the backup;
	# [the_number_0_56_3_wrote] tells no loss there, and its V3 lacks b/ and c.txt. [a_copy_put_back_after_a_scan] V3, cut in its replay, removed, and a scan
	# made; then a copy of it, another folder, stands at its name before the comparison: that backup rolls it forward, V0 to V3 exact, with no line, as nothing is gone.
	# [a_copied_vault_whose_cut_tree_is_removed] the job vault copied and the copy put in its place, then V3 removed: told. [a_link_only_deep_in_the_tree] the one forward link of V2 is in
	# a folder of a folder: told. [the_number_0_56_3_wrote] V3 removed, and the database holding, as 0.56.3 left it, the number of V2's very folder: told, and that
	# number stays as it was
	vault = r_job.job_vault
	if state == 'a_link_only_deep_in_the_tree':
		gone = cut_with_its_only_link_deep(r_job)
	else:
		expected, gone = cut_off(r_job, 'in_the_replay')
	loss = [gone_from(vault, os.path.basename(folder_of(r_job, 2)), *((1, 'a/b/y.txt') if state == 'a_link_only_deep_in_the_tree' else (3, 'b/')), os.path.basename(gone))]
	aside = os.path.join(r_job.root, 'aside')
	if state == 'a_copied_vault_whose_cut_tree_is_removed':
		shutil.copytree(vault, aside, symlinks=True)
		shutil.rmtree(vault)
		os.rename(aside, vault)
	elif state == 'a_copy_put_back_after_a_scan':
		shutil.copytree(gone, aside, symlinks=True)
	shutil.rmtree(gone)
	if state == 'the_number_0_56_3_wrote':
		as_0_56_3_leaves_it(r_job)
	number = meta_rows(r_job).get('tree')
	assert (number is None) == (state != 'the_number_0_56_3_wrote')
	assert scanned(r_job, capsys)[1] == []
	if state == 'a_copy_put_back_after_a_scan':
		os.rename(aside, gone)
		loss = []
	assert the_next_backup_is_exact(r_job, capsys, 3) == loss and meta_rows(r_job).get('tree') == number
	if state == 'a_copy_put_back_after_a_scan':
		expected[3] = snapshot_tree(r_job.monitor)
		assert folder_of(r_job, 3) == gone and check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('state', ['put_back_before_a_scan', 'a_copy_put_back_before_a_scan', 'no_cut', 'beside_a_folder_the_count_rule_refuses'])
def test_what_the_scan_leaves_as_it_was(r_job, root_records, capsys, state):
	# pin: [put_back_before_a_scan], [a_copy_put_back_before_a_scan] (V3's own folder, or a copy, at its name again before any
	# scan: its tree is rolled forward) and [no_cut]: no line, and the database as it was.
	# FAILS on 0.56.3: [beside_a_folder_the_count_rule_refuses] its scan says a line of its own at the end. V3 removed while a V7 with no list meets the count rule's refusal: the
	# refusal says nothing of V3 and leaves the database as it was; with V7 moved out the next backup tells the loss, and its version is exact
	vault = r_job.job_vault
	if state == 'no_cut':
		expected, gone = two_versions(r_job), None
		a_change_backed_up(r_job, expected, 2)
	else:
		expected, gone = cut_off(r_job, 'in_the_replay')
	aside = os.path.join(r_job.root, 'aside')
	if state == 'put_back_before_a_scan':
		os.rename(gone, aside)
		os.rename(aside, gone)
	elif state == 'a_copy_put_back_before_a_scan':
		shutil.copytree(gone, aside, symlinks=True)
		shutil.rmtree(gone)
		os.rename(aside, gone)
	elif gone is not None:
		shutil.rmtree(gone)
	before, newest = meta_rows(r_job), os.path.basename(folder_of(r_job, 2))
	assert before['version'] == newest
	if state == 'beside_a_folder_the_count_rule_refuses':
		os.mkdir(new_folder(r_job, 7))
		rv.VAULTS_WITH_VERSIONS.clear()
		capsys.readouterr()
		with pytest.raises(rv.VaultScanError, match='has no change list, and only one, at the number after the newest version'):
			rv.get_vault_info(vault)
		assert told(capsys.readouterr().out) == [] and meta_rows(r_job) == before
		os.rmdir(new_folder(r_job, 7))
		assert scanned(r_job, capsys)[1] == []
		assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(vault, newest, 3, 'b/', os.path.basename(gone))]
		return
	info, said = scanned(r_job, capsys)
	assert said == [] and list(info.vault_info_dict) == [0, 1, 2] and meta_rows(r_job) == before
	assert info.tree == (gone if 'put_back' in state else None)
	assert the_next_backup_is_exact(r_job, capsys, 3) == []
	expected[3] = snapshot_tree(r_job.monitor)
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('state', ['a_cut_that_deleted_everything', 'the_newest_folder_replaced_by_a_copy', 'the_number_0_56_3_wrote', 'as_the_backup_left_it'])
def test_a_whole_version_is_looked_at_with_no_line_no_copy_and_nothing_read(r_job, root_records, monkeypatch, capsys, state):
	# FAILS (each) on 0.56.3 by what is new alone, the walk each start makes and the number no longer written; without those asserts all four pass on its code (run). A healthy vault says nothing
	# and copies nothing at any start, and no file of it is opened for the look. V2 holds every entry its rows name: each start walks it once
	# (walks_counted()), with no line and no new version, its rows stay as they are, and the next backup reads no file of V2 back (hash_file(), a stand-in that passes every call on: the
	# one file of the vault it reads is the new version's new copy). [a_cut_that_deleted_everything] a batch that recorded the whole tree in V2, cut: V3, empty, is removed by the scan
	# as an incomplete version. [the_newest_folder_replaced_by_a_copy] V2's folder a copy. [the_number_0_56_3_wrote] a database of that release, whose number stays as it is
	vault = r_job.job_vault
	os.symlink('c.txt', os.path.join(r_job.monitor, 'link'))
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	newest = folder_of(r_job, 2)
	removed = []
	if state == 'a_cut_that_deleted_everything':
		writer, manifest = handed_over(r_job)
		for name in sorted(os.listdir(writer.tree)):
			writer.record(name, False)
		manifest.close()
		assert os.listdir(writer.tree) == []
		removed = [f'Removing incomplete orphan version (no content file): {writer.tree}']
	elif state == 'the_number_0_56_3_wrote':
		as_0_56_3_leaves_it(r_job)
	elif state == 'the_newest_folder_replaced_by_a_copy':
		aside = os.path.join(r_job.root, 'aside')
		shutil.copytree(newest, aside, symlinks=True)
		shutil.rmtree(newest)
		os.rename(aside, newest)
	rows, number, walks = entry_rows(r_job), meta_rows(r_job).get('tree'), walks_counted(monkeypatch)
	assert (number is None) == (state != 'the_number_0_56_3_wrote')
	assert a_daemons_start(r_job, capsys) == removed and a_daemons_start(r_job, capsys) == [] and walks == [newest] * 2
	assert entry_rows(r_job) == rows and meta_rows(r_job)['version'] == os.path.basename(newest) and committed_versions(r_job)[-1] == newest
	read, real_hash = [], rv.hash_file
	def hash_file(path, *args, **kwargs):
		if os.fspath(path).startswith(vault + '/'):
			read.append(os.path.relpath(path, vault).partition('/')[2])
		return real_hash(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'hash_file', hash_file)
	assert the_next_backup_is_exact(r_job, capsys, 3) == [] and walks == [newest] * 3
	assert read == ['new.txt'] and meta_rows(r_job).get('tree') == number


def test_a_users_link_of_the_forward_form_is_an_entry_like_any_other(r_job, root_records, capsys):
	# pin: passes on 0.56.3 (run on its code). The monitored folder is itself named as a version
	# folder, of the number after V2's, and holds a symlink whose text is exactly the forward link of its place: the comparison finds that link, by its text, to be
	# the entry its row holds: no line, nothing read back, and V3 and V2 are exact, the link in them. Before V3 is there V2 reads that link as a forward link that leads nowhere, before this change too (walk_folder()):
	# the ground truth's one line, on that link alone, is asserted and taken out
	name = f'V3--{STAMP}'
	job = r_job._replace(monitor=os.path.join(r_job.root, name))
	two_versions(job)
	os.symlink(f'../{name}/link', os.path.join(job.monitor, 'link'))
	run_backup(job)
	newest, held, rows = folder_of(job, 2), snapshot_tree(job.monitor), entry_rows(job)
	assert a_daemons_start(job, capsys) == [] and entry_rows(job) == rows
	real_log, lines = rv.backuperTeeLogToTl, []
	with pytest.MonkeyPatch.context() as patched:
		patched.setattr(rv, 'backuperTeeLogToTl', lambda path, message, *args, **kwargs: (lines.append(message), real_log(path, message, *args, **kwargs)))
		assert the_next_backup_is_exact(job, capsys, 3) == []
	assert all(' 0 read from the vault, ' in line for line in lines if line.startswith(('Compared ', 'Manifest does not describe')))
	assert os.readlink(os.path.join(folder_of(job, 3), 'link')) == f'../{name}/link'
	assert kept_versions_wrong(job, {2: held}) == []
	lost = view_truth.WRONG
	assert not view_truth.ENABLED or (len(lost) == 1 and lost[0].startswith(f"{os.path.basename(newest)}:'link': read EntryView(kind='dangling'")), lost
	view_truth.WRONG.clear()


def test_a_link_of_the_newest_version_with_no_text_is_copied_again(r_job, root_records, monkeypatch, capsys):
	# FAILS on the base: no line, and V3 keeps the link with no text for good. A symlink of the user's in V2 whose text is lost (os.readlink() answers ENOENT for
	# it, a stand-in for f2fs, which can keep one after a power cut, until a link is written there; asserted reached):
	# such a link stands for whatever was there, so it is told, and V3 holds the link with its text. V0 to V2 read what they held
	os.symlink('c.txt', os.path.join(r_job.monitor, 'link'))
	expected = two_versions(r_job)
	a_change_backed_up(r_job, expected, 2)
	newest = folder_of(r_job, 2)
	reached, real_readlink = [], os.readlink
	lost = os.lstat(os.path.join(newest, 'link')).st_ino
	def readlink(path, *args, **kwargs):
		if os.path.lexists(path) and os.lstat(path).st_ino == lost:
			reached.append(path)
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_readlink(path, *args, **kwargs)
	put_text(r_job.monitor, 'new.txt', 'new')
	with monkeypatch.context() as patched:
		patched.setattr(os, 'readlink', readlink)
		said = a_daemons_start(r_job, capsys)
	# the ground truth's lines: V0 to V2 lead to the link with no text, which the stand-in's two reads answer with two errors, never equal
	assert not view_truth.ENABLED or (view_truth.WRONG and all(":'link': read " in line for line in view_truth.WRONG)), view_truth.WRONG
	view_truth.WRONG.clear()
	assert reached and said == [f'Cannot read {os.path.join(newest, "link")} from the vault, treating as create', gone_from(r_job.job_vault, os.path.basename(newest), 1, 'link')]
	assert os.readlink(os.path.join(folder_of(r_job, 3), 'link')) == 'c.txt' and kept_versions_wrong(r_job, expected | {3: snapshot_tree(r_job.monitor)}) == []


def failing_look(real, failing, reached, due = lambda: True):
	"""real, os.scandir or os.lstat, failing with EIO for the path failing where due(); each such call in reached."""
	def look(path='.', *args, **kwargs):
		if path == failing and due():
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	return look


def test_a_folder_that_cannot_be_listed_keeps_its_rows_and_hides_no_other_loss(r_job, root_records, monkeypatch, capsys):
	# FAILS on 0.56.3: its scan says a line of its own. V3, cut in its replay, removed, and V2's a/, which holds what its rows name, cannot be listed as the comparison looks (os.scandir() fails
	# with EIO, a stand-in, reached): what V2 led to in V3 is told and copied, the rows of a/ are trusted, one WARNING says that the look at it failed, and
	# V3 is exact, a/x.txt the file it was
	vault = r_job.job_vault
	_, gone = cut_off(r_job, 'in_the_replay')
	newest = folder_of(r_job, 2)
	failing, kept = os.path.join(newest, 'a'), os.stat(os.path.join(newest, 'a/x.txt')).st_ino
	shutil.rmtree(gone)
	reached = []
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', failing_look(os.scandir, failing, reached, lambda: not reached))
		said = the_next_backup_is_exact(r_job, capsys, 3)
	assert said == [gone_from(vault, os.path.basename(newest), 3, 'b/', os.path.basename(gone)), cannot_be_told(failing, os.strerror(errno.EIO), os.path.basename(newest))]
	assert reached == [failing] and os.stat(os.path.join(folder_of(r_job, 3), 'a/x.txt')).st_ino == kept


@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_a_pool'])
@pytest.mark.parametrize('fails', ['the_folder_with_the_link', 'the_versions_own_folder'])
def test_after_a_look_that_failed_the_next_start_looks_again(r_job, root_records, fake_pool, monkeypatch, capsys, fails, pooled):
	# FAILS where a look that failed is not made again: the second start says nothing and V4 lacks a/b/y.txt too, and only the vault
	# database moved out by hand mended it. V3 cut in its replay and removed, then a backup as a daemon's start makes it
	# while the look at V2 fails with EIO (a stand-in, reached): at its a/b/, which holds the one forward link, or at V2's own folder. The
	# WARNING, and V3, made from rows that say every file is there, lacks a/b/y.txt. The next start, with everything readable, tells the loss, V4 is exact, and a third start has nothing to tell
	if pooled:
		on_two_disks(r_job, fake_pool)
	vault = r_job.job_vault
	gone = cut_with_its_only_link_deep(r_job)
	newest = folder_of(r_job, 2)
	failing = os.path.join(newest, 'a/b') if fails == 'the_folder_with_the_link' else newest
	shutil.rmtree(gone)
	info = scanned(r_job, capsys)[0]
	put_text(r_job.monitor, 'new.txt', 'new')
	reached = []
	with monkeypatch.context() as patched:
		walks = walks_counted(patched)
		patched.setattr(os, 'scandir', failing_look(os.scandir, failing, reached, lambda: walks and not reached))
		run_backup(r_job, vaultInfo=info, manifest=opened_manifest(r_job))
	made = os.path.basename(folder_of(r_job, 3))
	# the ground truth's lines of that backup: a/b/y.txt, gone with its folder from every version, and the size V3's list counts it in
	assert not view_truth.ENABLED or (view_truth.WRONG and all("'a/b/y.txt'" in line or line.startswith(f'{made}: its list should be') for line in view_truth.WRONG)), view_truth.WRONG
	view_truth.WRONG.clear()
	assert told(capsys.readouterr().out) == [cannot_be_told(failing, os.strerror(errno.EIO), os.path.basename(newest))] and reached == [failing]
	assert kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)}) == [(3, 'a/b/y.txt')]
	assert the_next_backup_is_exact(r_job, capsys, 4) == [gone_from(vault, made, 1, 'a/b/y.txt', os.path.basename(gone), pooled=pooled)]
	assert a_daemons_start(r_job, capsys) == []


@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_a_pool'])
def test_a_roll_forward_whose_look_failed_is_exact_all_the_same(r_job, root_records, fake_pool, monkeypatch, capsys, pooled):
	# pin: V3 cut in its replay; its roll-forward looks at the tree, which fails (EIO, a stand-in, reached): the WARNING, and V3 is exact. (It is exact too with the roll-forward's own
	# look at each row's entry, read_rows_from_tree(), taken out: run.) The next start looks at V3, with no line
	if pooled:
		on_two_disks(r_job, fake_pool)
	_, tree = cut_off(r_job, 'in_the_replay')
	reached = []
	def version_entries(version, *args):
		reached.append(version)
		raise OSError(errno.EIO, os.strerror(errno.EIO), version)
		yield
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'version_entries', version_entries)
		assert a_daemons_start(r_job, capsys) == [cannot_be_told(tree, os.strerror(errno.EIO), os.path.basename(tree))] and reached == [tree]
	assert kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)}) == []
	walks = walks_counted(monkeypatch)
	assert a_daemons_start(r_job, capsys) == [] and walks == [tree]


def links_listed_as(what, monkeypatch, vault, failing = None):
	"""
	From here on os.scandir() lists each link of the vault as what: 'files', as an SMB client does with the links it keeps in files (mfsymlinks), which it corrects at a stat alone, or 'links',
	as any filesystem of Linux does. {'links': the links listed, 'stats': the entries asked by stat()}, lists that grow. The stat of the path failing fails with EIO.
	"""
	seen, real = {'links': [], 'stats': []}, os.scandir
	class Entry:
		def __init__(self, entry):
			self.entry, self.name, self.path, self.inode, self.is_dir = entry, entry.name, entry.path, entry.inode, entry.is_dir
		def is_symlink(self):
			if self.entry.is_symlink():
				seen['links'].append(self.path)
			return what == 'links' and self.entry.is_symlink()
		def is_file(self, follow_symlinks=True):
			return what == 'files' and self.entry.is_symlink() or self.entry.is_file(follow_symlinks=follow_symlinks)
		def stat(self, follow_symlinks=True):
			seen['stats'].append(self.path)
			if self.path == failing:
				raise OSError(errno.EIO, os.strerror(errno.EIO), self.path)
			return self.entry.stat(follow_symlinks=follow_symlinks)
	class Listing(contextlib.closing):
		def __enter__(self):
			return self
		def __iter__(self):
			return map(Entry, self.thing)
	monkeypatch.setattr(os, 'scandir', lambda path='.': Listing(real(path)) if str(path).startswith(vault) else real(path))
	return seen


@pytest.mark.parametrize('pointer', ['current_version_there', 'current_version_gone'])
@pytest.mark.parametrize('what', ['files', 'links'])
def test_a_vault_that_lists_links_as_files_tells_what_a_cut_backup_took(r_job, root_records, monkeypatch, capsys, what, pointer):
	# FAILS on 0.56.4 [files]: the WARNING counts two entries of three, b/ and b/y.txt, and V3 lacks c.txt with no line, as the link to it passes for the file. V3, cut in its replay, removed by hand, on a
	# vault that is a CIFS share (links_listed_as(), reached): V2's links into it are told apart, all three entries are told and copied again. The vault's own current_version, which every commit makes,
	# says how the vault lists links: where it is not listed as one, or is not there, each entry listed as a file is asked by a stat; where it is, none
	_, gone = cut_off(r_job, 'in_the_replay')
	shutil.rmtree(gone)
	newest = folder_of(r_job, 2)
	info, said = scanned(r_job, capsys)
	assert said == [] and list(info.vault_info_dict) == [0, 1, 2]
	if pointer == 'current_version_gone':
		os.remove(os.path.join(r_job.job_vault, 'current_version'))
	put_text(r_job.monitor, 'new.txt', 'new')
	manifest = opened_manifest(r_job)
	with monkeypatch.context() as patched:
		seen = links_listed_as(what, patched, r_job.job_vault)
		manifest.begin()
		told_gone = manifest.hold_to_folder(newest)
	manifest.commit()
	assert told_gone == [gone_from(r_job.job_vault, os.path.basename(newest), 3, 'b/', os.path.basename(gone))]
	assert os.path.join(newest, 'c.txt') in seen['links']
	assert sorted(seen['stats']) == ([] if (what, pointer) == ('links', 'current_version_there') else [os.path.join(newest, rel) for rel in (['a/x.txt', 'b', 'c.txt'] if what == 'files' else ['a/x.txt'])])
	run_backup(r_job, vaultInfo=info, manifest=manifest)
	assert kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)}) == []


def test_of_two_folders_on_a_vault_that_lists_links_as_files_the_one_led_into_stays(r_job, root_records, monkeypatch):
	# FAILS on 0.56.4: the line has the first V3, which V2 leads into, moved out, and V0 to V2 then read short. V3 cut as its list is written, then V3 made anew with the first and the database
	# away; both there, on a vault that lists links as files (links_listed_as(), reached): the later one goes, and every version reads as it was
	vault = r_job.job_vault
	expected = cut_in_its_lists_write(r_job)
	cut_one = os.path.basename(folder_of(r_job, 3))
	away = [cut_one, *privates(r_job)]
	hidden = move_out(r_job, lambda name: name in away or name.startswith(MANIFEST))
	the_next_second()
	put_text(r_job.monitor, 'b/y.txt', 'changed meanwhile')
	run_backup(r_job)
	later, its_list = os.path.basename(folder_of(r_job, 3)), list_of(r_job, 3)
	for name in os.listdir(hidden):
		os.replace(os.path.join(hidden, name), os.path.join(vault, name))
	rv.VAULTS_WITH_VERSIONS.clear()
	text = two_folders_of(vault, '3', [(cut_one, later)], [later, its_list], empty=cut_one)
	with monkeypatch.context() as patched:
		seen = links_listed_as('files', patched, vault)
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
	assert refused.value.reason == text and any(path.startswith(folder_of(r_job, 2) + '/') for path in seen['links'])
	done_as_printed(r_job, text)
	assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3] and kept_versions_wrong(r_job, expected) == []


def test_a_file_whose_stat_fails_on_a_vault_that_lists_links_as_files_is_told_and_looked_at_again(r_job, root_records, monkeypatch, capsys):
	# FAILS where a file that cannot be asked passes for one that is no link: no line, and the look counts as made. On a vault that lists links as files (links_listed_as()), the stat of V2's a/x.txt
	# fails with EIO (a stand-in, reached): the WARNING names it, its row stays, and the next comparison looks again; the one after it looks no more
	a_change_backed_up(r_job, two_versions(r_job), 2)
	newest = folder_of(r_job, 2)
	failing = os.path.join(newest, 'a/x.txt')
	compared, manifest = compared_over_one_database(r_job, capsys)
	walks = walks_counted(monkeypatch)
	# (the stand-in is for the comparison alone: the test's own reading of the vault asks each file's stat too)
	with monkeypatch.context() as patched:
		seen = links_listed_as('files', patched, r_job.job_vault, failing)
		listed_as_files = os.scandir
	with monkeypatch.context() as patched:
		only_while_comparing(patched, scandir=listed_as_files)
		assert compared() == [cannot_be_told(failing, os.strerror(errno.EIO), os.path.basename(newest))] and failing in seen['stats'] and walks == [newest]
	assert compared() == [] and compared() == [] and walks == [newest] * 2
	manifest.close()
	assert kept_versions_wrong(r_job, {2: snapshot_tree(r_job.monitor)}) == []


def compared_over_one_database(job, capsys):
	"""
	(compared, manifest): compared() compares the whole tree over the open database manifest and backs up what differs, as a running job does at its full comparison
	interval, and returns what that told (told()). The caller closes manifest.
	"""
	info, manifest = rv.get_vault_info(job.job_vault), opened_manifest(job)
	def compared():
		nonlocal info
		capsys.readouterr()
		info = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0,
			backup_size_limit='0', vaultInfo=info, manifest=manifest)[0]
		return told(capsys.readouterr().out)
	return compared, manifest


@pytest.mark.parametrize('when', ['at_the_next_start', 'at_the_next_comparison_of_the_same_attempt'])
@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_a_pool'])
def test_files_gone_from_inside_the_newest_version_are_told_and_copied_again(r_job, root_records, fake_pool, monkeypatch, capsys, pooled, when):
	# FAILS where the folder's own number says that nothing went: no line, and V1 lacks b/ and c.txt, as each version after it. The newest version's folder stands, with the number it had, and
	# files in it are gone: removed by hand, or lost by the disk's file check, or left out of a copy (dd of the disk, rsync, cp -a) that took the disk's place and whose folder has the very number.
	# The daemon down meanwhile, or running on: it compares the whole tree again at its interval, over the connection it has. The loss is told once, V1 is the tree, and nothing is told after it. Off a
	# pool a running daemon says nothing of it and makes no version for it: its next start tells it (docs/limitations.md, "Files taken out of the newest version by hand while the daemon runs are told at its next start")
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	if pooled:
		on_two_disks(r_job, fake_pool)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	# (files older than a comparison looks back: one that is not is looked at in the vault, and found missing, on any release)
	the_next_second()
	run_backup(r_job)
	newest = folder_of(r_job, 0)
	number = os.lstat(newest).st_ino
	assert a_daemons_start(r_job, capsys) == []
	compared, manifest = compared_over_one_database(r_job, capsys)
	assert compared() == []
	shutil.rmtree(os.path.join(newest, 'b'))
	os.remove(os.path.join(newest, 'c.txt'))
	assert os.lstat(newest).st_ino == number
	loss = [gone_from(r_job.job_vault, os.path.basename(newest), 3, 'b/', pooled=pooled)]
	if when != 'at_the_next_start':
		assert compared() == (loss if pooled else []) and compared() == []
		# the ground truth's lines off a pool: V0's change list counts what was removed by hand
		assert not view_truth.ENABLED or pooled or (view_truth.WRONG and all(line.startswith(f'{os.path.basename(newest)}: its list should be ') for line in view_truth.WRONG)), view_truth.WRONG
		if not pooled:
			view_truth.WRONG.clear()
	manifest.close()
	if when == 'at_the_next_start' or not pooled:
		assert committed_versions(r_job) == [newest] and the_next_backup_is_exact(r_job, capsys, 1) == loss
	assert kept_versions_wrong(r_job, {1: snapshot_tree(r_job.monitor)}) == [] and a_daemons_start(r_job, capsys) == []
	assert len(committed_versions(r_job)) == 2


def only_while_comparing(monkeypatch, **stand_ins):
	"""From here on each of stand_ins, a function of os by its name, is there while a comparison runs (delta_generate_backup_entries()) and not as the test itself reads the vault."""
	real = rv.delta_generate_backup_entries
	def delta_generate_backup_entries(*args, **kwargs):
		with pytest.MonkeyPatch.context() as patched:
			for name, stand_in in stand_ins.items():
				patched.setattr(os, name, stand_in)
			return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', delta_generate_backup_entries)


@pytest.mark.parametrize('state', ['off_a_pool', 'on_a_pool', 'after_a_roll_forward'])
def test_over_one_open_database_the_newest_version_is_looked_at_once_off_a_pool(r_job, root_records, fake_pool, monkeypatch, capsys, state):
	# FAILS on 0.56.4 [off_a_pool, after_a_roll_forward]: each comparison at the interval lists every folder of the newest version. The first look, a comparison's or a roll-forward's,
	# stands for the comparisons after it over the same database, which list no folder of the version (os.scandir() and os.listdir(), stand-ins that pass every call on); on a pool
	# each looks, as a disk mounted again there can look as it did
	if state == 'on_a_pool':
		on_two_disks(r_job, fake_pool)
	a_change_backed_up(r_job, two_versions(r_job), 2)
	newest = cut_batch(r_job) if state == 'after_a_roll_forward' else folder_of(r_job, 2)
	compared, manifest = compared_over_one_database(r_job, capsys)
	walks, listed = walks_counted(monkeypatch), []
	def lists(real):
		return lambda path='.': (str(path).startswith(newest) and listed.append(path)) or real(path)
	only_while_comparing(monkeypatch, scandir=lists(os.scandir), listdir=lists(os.listdir))
	assert compared() == [] and walks == [newest] and (newest in listed or state == 'after_a_roll_forward')
	listed.clear()
	assert compared() == [] and compared() == []
	manifest.close()
	assert (walks, bool(listed)) == (([newest] * 3, True) if state == 'on_a_pool' else ([newest], False))
	assert committed_versions(r_job)[-1] == newest and a_daemons_start(r_job, capsys) == [] and walks[-2:] == [newest] * 2


@pytest.mark.parametrize('fails', ['a_folder_of_it', 'its_own_folder', 'the_jobs_folder', 'its_own_folder_after_a_whole_look'])
def test_after_a_look_that_failed_the_next_comparison_of_the_attempt_looks_again(r_job, root_records, monkeypatch, capsys, fails):
	# FAILS where the look counts as made though it could not read a folder: files gone from there are never told while the daemon runs, though the line says that the next comparison looks
	# again. The look fails with EIO (a stand-in, reached) as it lists a/, the version's folder or the job's, which tells how the vault lists links, or, after a look that read everything, as it asks which filesystem that folder is on; then
	# b/ and c.txt are removed by hand: the next comparison tells them, and the one after it looks no more
	a_change_backed_up(r_job, two_versions(r_job), 2)
	newest, reached = folder_of(r_job, 2), []
	compared, manifest = compared_over_one_database(r_job, capsys)
	walks = walks_counted(monkeypatch)
	failing = {'a_folder_of_it': os.path.join(newest, 'a'), 'the_jobs_folder': r_job.job_vault}.get(fails, newest)
	if fails == 'its_own_folder_after_a_whole_look':
		assert compared() == [] and compared() == [] and walks == [newest]
	with monkeypatch.context() as patched:
		name = 'lstat' if fails == 'its_own_folder_after_a_whole_look' else 'scandir'
		only_while_comparing(patched, **{name: failing_look(getattr(os, name), failing, reached, lambda: not reached)})
		assert compared() == [cannot_be_told(failing, os.strerror(errno.EIO), os.path.basename(newest))] and reached == [failing] and walks == [newest]
	shutil.rmtree(os.path.join(newest, 'b'))
	os.remove(os.path.join(newest, 'c.txt'))
	assert compared() == [gone_from(r_job.job_vault, os.path.basename(newest), 3, 'b/')] and walks == [newest] * 2
	assert compared() == [] and walks == [newest] * 2
	manifest.close()
	assert kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)}) == []


def test_a_name_the_look_could_not_ask_is_asked_again_at_the_next_comparison(r_job, root_records, monkeypatch, capsys):
	# FAILS where the look counts as made though it told nothing of one name: that row stays with no line, nothing asks it again while the job runs, and each later version lacks the file. b/ and c.txt
	# removed from V0, and c.txt answers EIO once to the lstat that asks it by name (a stand-in, reached): b/ is told and copied into V1, whose c.txt is not there either; the next comparison looks
	# again and tells it, and the one after it looks no more
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	# (files older than a comparison looks back: one that is not is looked at in the vault, and found missing, look or none)
	the_next_second()
	run_backup(r_job)
	newest, reached = folder_of(r_job, 0), []
	compared, manifest = compared_over_one_database(r_job, capsys)
	walks = walks_counted(monkeypatch)
	shutil.rmtree(os.path.join(newest, 'b'))
	os.remove(os.path.join(newest, 'c.txt'))
	failing = os.path.join(newest, 'c.txt')
	with monkeypatch.context() as patched:
		only_while_comparing(patched, lstat=failing_look(os.lstat, failing, reached, lambda: not reached))
		assert compared() == [gone_from(r_job.job_vault, os.path.basename(newest), 2, 'b/')] and reached == [failing]
	made = folder_of(r_job, 1)
	assert compared() == [gone_from(r_job.job_vault, os.path.basename(made), 1, 'c.txt')] and walks == [newest, made]
	assert compared() == [] and walks == [newest, made]
	# the ground truth's lines: V1's list counts c.txt, whose row the look could not judge stayed
	assert not view_truth.ENABLED or (view_truth.WRONG and all(line.startswith(f'{os.path.basename(made)}: its list should be ') for line in view_truth.WRONG)), view_truth.WRONG
	view_truth.WRONG.clear()
	manifest.close()
	assert kept_versions_wrong(r_job, {2: snapshot_tree(r_job.monitor)}) == []


def test_another_filesystem_in_the_place_of_the_one_looked_at_is_looked_at(r_job, root_records, monkeypatch, capsys):
	# FAILS where a flag, and not the filesystem's number, says that the look was made: the vault's disk, off a pool, went and another is in its place, itself found again or a copy with files missing,
	# while the job runs on over the database it has open. The version's folders on a filesystem of another number (a stand-in: os.lstat()'s st_dev): what is missing there is told, once,
	# and the next version is whole. FAILS where another filesystem is looked at once: the database, open on the first, keeps that one alive alone, so the second's number can come back with a third
	# that took its place. So each comparison looks while the folders are on another; back on the first number they are looked at once more
	class OnAnother:
		def __init__(self, st):
			self.st, self.st_dev = st, st.st_dev + 1
		def __getattr__(self, name):
			return getattr(self.st, name)
	def lstat(path, *args, real=os.lstat, **kwargs):
		st = real(path, *args, **kwargs)
		return OnAnother(st) if os.path.dirname(os.fspath(path)) == r_job.job_vault and rv.is_version_folder_name(os.path.basename(path)) else st
	a_change_backed_up(r_job, two_versions(r_job), 2)
	newest = folder_of(r_job, 2)
	compared, manifest = compared_over_one_database(r_job, capsys)
	walks = walks_counted(monkeypatch)
	assert compared() == [] and walks == [newest]
	shutil.rmtree(os.path.join(newest, 'b'))
	os.remove(os.path.join(newest, 'c.txt'))
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', lstat)
		assert compared() == [gone_from(r_job.job_vault, os.path.basename(newest), 3, 'b/')] and walks == [newest] * 2
		made = folder_of(r_job, 3)
		assert compared() == [] and compared() == [] and walks == [newest] * 2 + [made] * 2
	assert compared() == [] and compared() == [] and walks == [newest] * 2 + [made] * 3
	manifest.close()
	assert kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)}) == []


def on_two_disks(job, fake_pool):
	"""
	The job vault on a stand-in pool of two disks, a and b, the first of which holds all the vault holds, as the disks of a real pool do between them: its
	folder of the job leads to the vault's (a link, as the stand-in shows nothing of its disks). So a version's folder has a part on a, and one on
	b where a test makes it. The disks' real paths.
	"""
	branches = fake_pool.add(job.vault, ['a', 'b'])
	os.makedirs(job.job_vault)
	os.symlink(job.job_vault, os.path.join(branches[0], job.job_name))
	os.mkdir(os.path.join(branches[1], job.job_name))
	return branches


def walks_counted(monkeypatch):
	"""The version folders a comparison walks to hold the rows against them (version_entries()), a list that grows with each."""
	walks, real = [], rv.version_entries
	def version_entries(version, *args):
		walks.append(version)
		return real(version, *args)
	monkeypatch.setattr(rv, 'version_entries', version_entries)
	return walks


def batches_ended(monkeypatch):
	"""The batches of a running job that ended (do_backup() returned), a list that grows with each: from the first on, its first comparison of the whole tree is done with the vault."""
	ended, real = [], rv.do_backup
	def do_backup(*args, **kwargs):
		result = real(*args, **kwargs)
		ended.append(result[2])
		return result
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	return ended


def a_daemons_start(job, capsys):
	"""
	A start of the daemon up to its first batch, as backuper() makes it: the scan over a connection of its own, closed after it, then the whole tree
	compared, and what differs backed up, over another. What the start told (told()).
	"""
	info, said = scanned(job, capsys)
	run_backup(job, vaultInfo=info, manifest=opened_manifest(job))
	return said + told(capsys.readouterr().out)


@pytest.mark.parametrize('state', ['removed', 'emptied', 'removed_from_the_one_disk_that_held_it'])
def test_on_a_pool_a_cut_backups_folder_gone_is_told_too(r_job, root_records, fake_pool, capsys, state):
	# FAILS (each): no line, and the next version lacks b/, b/y.txt and c.txt, which did not change (this was the pin of a known limitation of round
	# 0.56.3). V3, cut in its replay, removed or emptied by hand through the stand-in pool, whose disks hold nothing or, in the last, all the vault
	# holds: the WARNING off a pool, which here names a disk out of the pool's list too, and the next version is exact
	if state == 'removed_from_the_one_disk_that_held_it':
		on_two_disks(r_job, fake_pool)
	else:
		fake_pool.add(r_job.vault, ['a', 'b'])
	_, gone = cut_off(r_job, 'in_the_replay')
	newest = os.path.basename(folder_of(r_job, 2))
	shutil.rmtree(gone)
	if state == 'emptied':
		os.mkdir(gone)
	info, said = scanned(r_job, capsys)
	assert said == ([f'Removing incomplete orphan version (no content file): {gone}'] if state == 'emptied' else [])
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2]
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(r_job.job_vault, newest, 3, 'b/', os.path.basename(gone), pooled=True)]


@pytest.mark.parametrize('hidden', ['every version', 'the newest'])
def test_on_a_pool_the_version_whose_files_are_gone_is_still_named(r_job, root_records, fake_pool, monkeypatch, capsys, hidden):
	# FAILS (each): no line; and with its name gone from the database, as off a pool where rows of a version were once dropped, the scan would begin
	# V0 anew [every version], or make V2's number anew [the newest], beside the hidden folders. V3, cut, removed: the loss told; then, before
	# the next version was made, a start with the disk that holds the versions named out of the pool's list, the database on another one: refused,
	# as where nothing was gone
	fake_pool.add(r_job.vault, ['a', 'b'])
	vault = r_job.job_vault
	_, gone = cut_off(r_job, 'in_the_replay')
	shutil.rmtree(gone)
	newest = os.path.basename(folder_of(r_job, 2))
	assert a_start_ends_before_its_version(r_job, monkeypatch, capsys) == [gone_from(vault, newest, 3, 'b/', os.path.basename(gone), pooled=True)]
	manifest = opened_manifest(r_job)
	assert manifest.describes(folder_of(r_job, 2))
	manifest.close()
	move_out(r_job, lambda name: rv.vault_version_number(name) is not None if hidden == 'every version' else name.startswith(newest))
	rv.VAULTS_WITH_VERSIONS.clear()
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason.startswith(f'no version folder on a pool: the vault database of {vault} records {newest} as committed' if hidden == 'every version'
		else f'the manifest of {vault} records {newest} as committed, but its folder does not show')


@pytest.mark.parametrize('state', ['nothing', 'its_disks_listed_in_another_order', 'a_disk_with_no_part_added', 'a_disk_with_no_part_gone', 'a_disk_listed_twice', 'a_part_on_a_second_disk',
	'a_disk_with_an_empty_part_gone', 'the_number_0_56_3_wrote'])
def test_on_a_pool_a_whole_version_is_no_loss_whatever_its_disks_do(r_job, root_records, fake_pool, monkeypatch, capsys, state):
	# pin: a healthy vault on a pool says nothing and copies nothing at any start. V0 to V2 on a pool of two disks, the first of which holds them (with an empty part of V2 on the second for
	# [a_disk_with_an_empty_part_gone]), then the change named: each start looks at the newest version once, with no line and no version, its rows as they were, and the next backup is exact
	branches = on_two_disks(r_job, fake_pool)
	part_on_b_goes_along(monkeypatch, r_job, branches)
	a_change_backed_up(r_job, two_versions(r_job), 2)
	newest = folder_of(r_job, 2)
	on_b = os.path.join(branches[1], r_job.job_name, os.path.basename(newest))
	listed = fake_pool.pools[os.path.realpath(r_job.vault)]
	if state == 'its_disks_listed_in_another_order':
		listed.reverse()
	elif state == 'a_disk_with_no_part_added':
		listed.append(fake_pool.add_mount(os.path.join(r_job.root, 'another disk')))
	elif state in ('a_disk_with_no_part_gone', 'a_disk_with_an_empty_part_gone'):
		if state == 'a_disk_with_an_empty_part_gone':
			os.mkdir(on_b)
			assert a_daemons_start(r_job, capsys) == []
		fake_pool.leave(r_job.vault, branches[1])
	elif state == 'a_disk_listed_twice':
		listed.append(listed[0])
	elif state == 'a_part_on_a_second_disk':
		os.mkdir(on_b)
	elif state == 'the_number_0_56_3_wrote':
		as_0_56_3_leaves_it(r_job)
	# a daemon's first look: its record of the disks it has seen on the pool's list is empty
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	rows, walks = entry_rows(r_job), walks_counted(monkeypatch)
	assert a_daemons_start(r_job, capsys) == [] and a_daemons_start(r_job, capsys) == [] and walks == [newest] * 2
	assert entry_rows(r_job) == rows and committed_versions(r_job)[-1] == newest
	put_text(r_job.monitor, 'c.txt', 'changed in 3')
	assert a_daemons_start(r_job, capsys) == [] and a_daemons_start(r_job, capsys) == []
	assert kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)}) == []


@pytest.mark.parametrize('state', ['a_link_met', 'no_link_left', 'a_folder_that_cannot_be_read'])
def test_a_disk_gone_during_the_walk_fails_the_attempt_with_nothing_said_or_written(r_job, root_records, fake_pool, monkeypatch, capsys, state):
	# FAILS (each): DID NOT RAISE, as nothing walks on a pool. V3, cut in its replay, removed; disk b goes as the comparison walks V2, and is back at
	# the next start. What the walk then answers is a view without b: a link into a folder that b may hold [a_link_met], nothing at all, as what V2 holds was
	# on b (taken away for the walk) [no_link_left], or an error of that disk's. In each the attempt fails with the pool's wait, no line said of the
	# version, and the database is as it was, its rows too; the start after it tells the loss, and the next version is exact
	branches = on_two_disks(r_job, fake_pool)
	_, gone = cut_off(r_job, 'in_the_replay')
	newest = folder_of(r_job, 2)
	shutil.rmtree(gone)
	put_text(r_job.monitor, 'new.txt', 'new')
	before, rows, real, away = meta_rows(r_job), entry_rows(r_job), rv.version_entries, os.path.join(r_job.root, 'on b')
	def version_entries(version, *args):
		assert version == newest
		fake_pool.drop(branches[1])
		if state == 'a_folder_that_cannot_be_read':
			raise OSError(errno.EIO, os.strerror(errno.EIO), version)
		if state == 'no_link_left':
			os.rename(version, away)
			os.mkdir(version)
		yield from real(version, *args)
	info = scanned(r_job, capsys)[0]
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'version_entries', version_entries)
		manifest = opened_manifest(r_job)
		with pytest.raises(rv.PoolNotReady, match=re.escape(f'disk {branches[1]} of pool')):
			run_backup(r_job, vaultInfo=info, manifest=manifest)
		manifest.close()
		if state == 'no_link_left':
			# the ground truth's lines of that attempt: what V2 held, a/, was away as it ended, and as root the folder's own record, which the empty one in its place has not
			assert not view_truth.ENABLED or (view_truth.WRONG and all(line.split(': read ')[0].endswith((":''", ":'a'", ":'a/x.txt'")) for line in view_truth.WRONG)), view_truth.WRONG
			view_truth.WRONG.clear()
		# (what the comparison said of each file it could not read is no word of the version)
		assert [line for line in told(capsys.readouterr().out) if not line.startswith('Error comparing ')] == []
		assert meta_rows(r_job) == before and entry_rows(r_job) == rows
	fake_pool.mount(branches[1])
	if state == 'no_link_left':
		os.rmdir(newest)
		os.rename(away, newest)
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(r_job.job_vault, os.path.basename(newest), 3, 'b/', os.path.basename(gone), pooled=True)]


@pytest.mark.parametrize('batch', ['of_a_changed_file', 'after_lost_events', 'the_first', 'the_first_as_its_scan_ends'])
@pytest.mark.parametrize('gone', ['its_folder', 'its_folder_and_list', 'its_list_and_a_part'])
def test_a_running_job_whose_newest_version_went_with_a_disk_is_refused_with_a_step(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast, gone, batch):
	# FAILS where that batch does not scan the vault first: a traceback (the batch's estimate asks a folder that is not there), or, [its_list_and_a_part], a V3 left cut by
	# the batch, which finds the list gone only as it commits; and [the_first_as_its_scan_ends] where the attempt first looks at the pool's disks after its scan. A running job's pool is mounted
	# again without b, which held V2's whole folder, its folder and its change list, or its list and a part of the folder: the next batch, whatever it is (one of events, a whole
	# comparison, or the attempt's first, whose monitored folder was away since its scan, or whose scan b outlived by a moment), scans the vault first, as an attempt's start does, and is
	# refused with that scan's step, nothing written
	from tests.test_pool_writer import backuper_on
	vault, branches = r_job.job_vault, fake_pool.add(r_job.vault, ['a', 'b'])
	a_change_backed_up(r_job, two_versions(r_job), 2)
	newest, its_list = os.path.basename(folder_of(r_job, 2)), list_of(r_job, 2)
	on_b = {'its_folder': [newest], 'its_folder_and_list': [newest, its_list], 'its_list_and_a_part': [its_list]}[gone]
	# what each disk shows of the versions' folders: a each one but what is wholly on b
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name))
	for name in filter(rv.is_version_folder_name, os.listdir(vault)):
		if name not in on_b:
			os.symlink(os.path.join(vault, name), os.path.join(branches[0], r_job.job_name, name))
	os.symlink(os.path.join(vault, newest), os.path.join(branches[1], r_job.job_name, newest))
	scans, real, away, before = [], rv.get_vault_info, r_job.monitor + ' away', []
	def b_let_go():
		if gone == 'its_list_and_a_part':
			os.remove(os.path.join(vault, newest, 'b/y.txt'))
		move_out(r_job, lambda name: name in on_b)
		rv.VAULTS_WITH_VERSIONS.add(vault)
		fake_pool.leave(r_job.vault, branches[1])
		fake_pool.mount(r_job.vault)
		before.extend(sorted(os.listdir(vault)))
	def get_vault_info(*args, **kwargs):
		info = real(*args, **kwargs)
		if batch == 'the_first_as_its_scan_ends' and not scans:
			b_let_go()
		scans.append(info)
		return info
	monkeypatch.setattr(rv, 'get_vault_info', get_vault_info)
	ended = batches_ended(monkeypatch)
	if batch == 'the_first':
		os.rename(r_job.monitor, away)
	capsys.readouterr()
	run, said = backuper_on(r_job), []
	try:
		if batch != 'the_first_as_its_scan_ends':
			wait_until(lambda: scans if batch == 'the_first' else ended, timeout=60, message='no scan, or no first comparison')
			time.sleep(4 * rv.POLL_WAIT_SECONDS)
			b_let_go()
			put_text(away if batch == 'the_first' else r_job.monitor, 'c.txt', 'changed late')
			if batch == 'the_first':
				os.rename(away, r_job.monitor)
			else:
				run.queue((False, 'modify', 'c.txt', None) if batch == 'of_a_changed_file' else (False, 'full_scan', '', None))
		wait_until(lambda: said.append(capsys.readouterr().out) or 'Job failed: ' in ''.join(said) or 'Traceback' in ''.join(said), timeout=60, message='the batch did not end')
	finally:
		run.stop()
	out = ''.join(said)
	due = {'its_folder': f'{its_list} in {vault} names no folder there, and is not below the oldest committed version',
		'its_folder_and_list': f'the manifest of {vault} records {newest} as committed, but its folder does not show',
		'its_list_and_a_part': f'the manifest of {vault} records {newest} as committed, but its change list is not at its name'}[gone]
	assert 'Traceback' not in out and any(line.startswith(f'Job failed: {due}') for line in told(out)), out
	assert sorted(os.listdir(vault)) == before


def test_a_comparison_of_scanned_folders_asks_nothing_of_the_versions_folder(r_job, root_records, monkeypatch, capsys):
	# FAILS where a comparison of a scope holds the rows against V0, a walk for each folder scanned. An attempt's first batch, which compares the whole tree, holds the rows against V0
	# once; a batch of a scanned folder after it, and one whose events cancel out, compare what they name alone
	from tests.test_pool_writer import backuper_on
	seed_monitor(r_job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	run_backup(r_job)
	walks, compared_scopes, real = walks_counted(monkeypatch), [], rv.compare_scopes
	def compare_scopes(found, manifest, version_path, monitor_path, scopes, *args, **kwargs):
		compared_scopes.append('' in scopes.subtrees)
		return real(found, manifest, version_path, monitor_path, scopes, *args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', compare_scopes)
	monkeypatch.setattr(rv, 'POLL_WAIT_SECONDS', 0.05)
	run = backuper_on(r_job)
	try:
		wait_until(lambda: compared_scopes == [True], timeout=60, message='no first comparison')
		time.sleep(0.5)
		run.queue((True, 'scan', 'a', None))
		wait_until(lambda: compared_scopes == [True, False], timeout=60, message='no comparison of a')
		time.sleep(0.5)
		run.queue((False, 'create', 'a/tmp', None), (False, 'delete', 'a/tmp', None))
		wait_until(lambda: compared_scopes == [True, False, False], timeout=60, message='no comparison of what the events touched')
		time.sleep(0.5)
	finally:
		run.stop()
	assert walks == [folder_of(r_job, 0)]


def test_a_version_an_older_release_left_short_on_a_pool_is_mended(r_job, root_records, fake_pool, monkeypatch, capsys):
	# FAILS on 0.56.3 (run on its code, the stand-in's own assert left out): no line at the second start, and V4 lacks c.txt too. The state that 0.56.3 leaves, which does not ask on a pool: V3 cut as its list is written,
	# its folder on a disk out, and a second V3 committed with V2's links into it in place of what did not change (a stand-in takes the question out; the
	# number that release records is the pool's own, of that V3). The first start of this release walks that V3, whose links name a folder of its own number, tells
	# the loss, and V4 is exact, with the disk still out. FAILS too where that number is taken for the folder's
	on_two_disks(r_job, fake_pool)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	cut_in_its_lists_write(r_job)
	cut_one = os.path.basename(folder_of(r_job, 3))
	move_out(r_job, lambda name: name == cut_one)
	the_next_second()
	put_text(r_job.monitor, 'other.txt', 'other')
	asked = []
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'hold_to_folder', lambda *args: asked.append(args) or [], raising=False)
		run_backup(r_job)
	assert asked
	made = folder_of(r_job, 3)
	assert sorted(kept_versions_wrong(r_job, {3: snapshot_tree(r_job.monitor)})) == [(3, 'b'), (3, 'b/y.txt'), (3, 'c.txt')] and leads_to(made) == {cut_one}
	# the ground truth's lines of that backup: V0 to V2 lead into the second V3 for what did not change, where they led into the folder out of sight, and V3's
	# list is one inode short, for the link at b, whose row went
	assert not view_truth.ENABLED or sorted((line.partition('--')[0], line.split("'")[1] if ': read ' in line else 'its list') for line in view_truth.WRONG) == [
		('V0', 'c.txt'), ('V1', 'c.txt'), ('V2', 'b'), ('V2', 'c.txt'), ('V3', 'its list')], view_truth.WRONG
	view_truth.WRONG.clear()
	as_0_56_3_leaves_it(r_job)
	# (b/y.txt is new since V1, so that backup looked at its attributes, met no file and dropped its row and b/'s: they are found new, with no loss to tell)
	assert the_next_backup_is_exact(r_job, capsys, 4) == [gone_from(r_job.job_vault, os.path.basename(made), 1, 'c.txt', cut_one, pooled=True)]


@pytest.mark.parametrize('ends', ['a_kill_before_the_version', 'a_stop_as_it_compares', 'a_stop_as_it_looks'])
def test_a_restart_after_the_warning_loses_nothing(r_job, root_records, monkeypatch, capsys, ends):
	# FAILS: no line. (Review Focus 5) The daemon ends between the comparison's WARNING and the next version, by a kill, or by a stop met as the tree is
	# compared, which commits what was compared until then: the next start says nothing a second time, as the rows say what V2 holds, and its version is exact.
	# [a_stop_as_it_looks] FAILS where the walk of V2 goes on through a stop, which a cold disk can make last for minutes: it ends at V2's next entry (the walk's, asserted), nothing
	# is said, the rows are as they were, and the next start tells the loss
	_, gone = cut_off(r_job, 'in_the_replay')
	shutil.rmtree(gone)
	loss = [gone_from(r_job.job_vault, os.path.basename(folder_of(r_job, 2)), 3, 'b/', os.path.basename(gone))]
	put_text(r_job.monitor, 'other.txt', 'other')
	if ends == 'a_kill_before_the_version':
		assert a_start_ends_before_its_version(r_job, monkeypatch, capsys) == loss
	else:
		info, rows, met = scanned(r_job, capsys)[0], entry_rows(r_job), []
		def compare_scopes(*args, **kwargs):
			rv.GREEN_LIGHT.clear()
			return real(*args, **kwargs)
		def version_entries(*args):
			for entry in walk(*args):
				rv.GREEN_LIGHT.clear()
				met.append(entry)
				yield entry
		real, walk = rv.compare_scopes, rv.version_entries
		with monkeypatch.context() as patched:
			if ends == 'a_stop_as_it_looks':
				patched.setattr(rv, 'version_entries', version_entries)
			else:
				patched.setattr(rv, 'compare_scopes', compare_scopes)
			_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, only_sync_attributes=True,
				keep_n_versions=0, backup_size_limit='0', vaultInfo=info)
		manifest.close()
		rv.GREEN_LIGHT.set()
		assert committed is False and [line for line in told(capsys.readouterr().out) if 'interrupted' not in line] == ([] if ends == 'a_stop_as_it_looks' else loss)
		assert ends != 'a_stop_as_it_looks' or (len(met) == 1 and entry_rows(r_job) == rows)
	assert os.path.basename(folder_of(r_job, 2)) == meta_rows(r_job)['version'] and max(map(version_number, filter(rv.is_version_folder_name, os.listdir(r_job.job_vault)))) == 2
	assert the_next_backup_is_exact(r_job, capsys, 3) == (loss if ends == 'a_stop_as_it_looks' else [])


def test_a_database_that_cannot_be_written_stops_the_comparison_and_no_scan(r_job, root_records, capsys):
	# FAILS on 0.56.3 (run on its code): the scan is refused (`cannot write the vault database of ...: database is locked`), as it writes the database once it finds files of V2 gone. Another connection holds the write lock of
	# the vault database while a start runs over a manifest that does not wait for it ('database is locked', the real error). V3, cut, removed: the scan asks nothing of V2's files, so the vault is read, with no line; the
	# comparison, which writes what it found, fails as any would, nothing said and the database as it was; and the next one finds what there is to find
	vault = r_job.job_vault
	_, gone = cut_off(r_job, 'in_the_replay')
	shutil.rmtree(gone)
	loss = [gone_from(vault, os.path.basename(folder_of(r_job, 2)), 3, 'b/', os.path.basename(gone))]
	before, rows = meta_rows(r_job), entry_rows(r_job)
	rv.VAULTS_WITH_VERSIONS.clear()
	manifest = opened_manifest(r_job)
	manifest.conn.execute('PRAGMA busy_timeout = 0')
	with contextlib.closing(sqlite3.connect(os.path.join(vault, MANIFEST), isolation_level=None)) as other:
		other.execute('BEGIN IMMEDIATE')
		capsys.readouterr()
		info = rv.get_vault_info(vault, manifest)
		assert list(info.vault_info_dict) == [0, 1, 2] and not manifest.in_transaction
		with pytest.raises(sqlite3.OperationalError, match='database is locked'):
			run_backup(r_job, vaultInfo=info, manifest=manifest)
		assert told(capsys.readouterr().out) == []
	manifest.close()
	assert meta_rows(r_job) == before and entry_rows(r_job) == rows
	assert the_next_backup_is_exact(r_job, capsys, 3) == loss


# ---- the rows held against the folder, round 0.56.4: what no cut backup is behind, and what the walk answers for a name

@pytest.mark.parametrize('change', ['nothing_else', 'a_file_of_it_changed'])
def test_files_of_a_whole_version_on_a_disk_out_are_copied_again(r_job, root_records, fake_pool, monkeypatch, capsys, change):
	# FAILS on the base (each): no line, V3 and V4 lack big/1, big/2 and c/ for good, and V0 to V2 lack them too once the disk is back. No crash is needed: V2 is
	# whole, a part of its folder on b, with big/1, big/2 and c/ in it, and b is out of the pool's list at the daemon's first look (the stand-in pool shows one folder, so
	# what b holds is moved away from it and back). One WARNING, which counts what is gone; V3 and V4 are the tree; with b listed again V0 to V2 read
	# what they held
	branches = on_two_disks(r_job, fake_pool)
	listed = list(fake_pool.pools[os.path.realpath(r_job.vault)])
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	expected = {}
	seed_monitor(r_job, {f'big/{number}': f'big {number}' for number in range(5)} | {'c/1': 'c1', 'top.txt': 'top'})
	# (files older than a comparison looks back: one that is not is looked at in the vault, and found missing, on any release)
	the_next_second()
	for number in range(3):
		put_text(r_job.monitor, 'top.txt', f'top {number}')
		expected[number] = snapshot_tree(r_job.monitor)
		run_backup(r_job)
	newest = folder_of(r_job, 2)
	os.mkdir(os.path.join(branches[1], r_job.job_name, os.path.basename(newest)))
	assert a_daemons_start(r_job, capsys) == []
	the_next_second()
	parts, on_b = ('big/1', 'big/2', 'c'), os.path.join(r_job.root, 'what b holds')
	times = os.stat(os.path.join(newest, 'big'))
	def times_as_they_were():
		# the moves here changed them, as no disk that goes or comes does
		os.utime(os.path.join(newest, 'big'), ns=(times.st_atime_ns, times.st_mtime_ns))
	for rel in parts:
		os.makedirs(os.path.dirname(os.path.join(on_b, rel)), exist_ok=True)
		os.rename(os.path.join(newest, rel), os.path.join(on_b, rel))
	times_as_they_were()
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	if change == 'a_file_of_it_changed':
		put_text(r_job.monitor, 'big/1', 'changed while b was out')
	loss = gone_from(r_job.job_vault, os.path.basename(newest), 4, 'big/1', pooled=True)
	assert the_next_backup_is_exact(r_job, capsys, 3) == [loss]
	put_text(r_job.monitor, 'later.txt', 'later')
	assert a_daemons_start(r_job, capsys) == []
	assert kept_versions_wrong(r_job, {4: snapshot_tree(r_job.monitor)}) == []
	for rel in parts:
		assert not os.path.lexists(os.path.join(newest, rel)) and not os.path.islink(os.path.dirname(os.path.join(newest, rel)))
		os.rename(os.path.join(on_b, rel), os.path.join(newest, rel))
	times_as_they_were()
	fake_pool.pools[os.path.realpath(r_job.vault)][:] = listed
	assert kept_versions_wrong(r_job, expected) == []
	assert a_daemons_start(r_job, capsys) == [] and kept_versions_wrong(r_job, expected) == []
	# the ground truth's line of that start: V2's list was named again as V3 was made, without what was out of sight then
	assert not view_truth.ENABLED or [line.startswith(f'{os.path.basename(newest)}: its list should be ') for line in view_truth.WRONG] == [True], view_truth.WRONG
	view_truth.WRONG.clear()


@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_a_pool'])
def test_a_tree_of_one_folder_cut_between_two_renames_and_removed_is_copied_again(r_job, root_records, fake_pool, monkeypatch, capsys, pooled):
	# FAILS on the base (each): no line, and V1 lacks d/y.txt, which did not change (the deferred entry "A backup killed between two renames, its new folder
	# then removed by hand, can leave files out", which goes). A tree with one top folder: V1 cut between the two renames that record it, on a pool or on a filesystem with no
	# exchange (a stand-in), leaves V0 empty, its one link in staging, and V1's folder is removed by hand
	from tests.test_vault_units import cut_between_the_renames, staged_link_texts
	if pooled:
		on_two_disks(r_job, fake_pool)
	else:
		monkeypatch.setattr(rv, 'exchanged', lambda *args, **kwargs: False)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(r_job, {'d/x.txt': 'x0', 'd/y.txt': 'y0'})
	the_next_second()
	run_backup(r_job)
	os.remove(os.path.join(r_job.monitor, 'd', 'x.txt'))
	cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd/x.txt', None)])
	newest, gone = folder_of(r_job, 0), os.path.basename(folder_of(r_job, 1))
	shutil.rmtree(folder_of(r_job, 1))
	assert os.listdir(newest) == [] and staged_link_texts(r_job) == [rv.forward_text('d', gone)]
	the_next_second()
	assert the_next_backup_is_exact(r_job, capsys, 1) == [gone_from(r_job.job_vault, os.path.basename(newest), 3, 'd/', pooled=pooled)]
	rv.get_vault_info(r_job.job_vault)
	assert staged_link_texts(r_job) == []


def test_a_cut_backup_back_after_its_files_were_told_gone_is_finished_with_no_copy(r_job, root_records, fake_pool, monkeypatch, capsys):
	# FAILS on the base: no line tells the loss; and where a roll-forward trusts the rows, no file of b/ is the one V3 held, each copied once more.
	# V3 cut in its replay, its folder on a disk out of the pool's list at a daemon's
	# first look; that start tells the loss, its rows now say what V2 holds without V3, and ends before a version is made; the disk is listed again: the
	# next start rolls V3 forward, and the rows are held against its folder: no line, V0 to V3 exact, and what V3 held
	# is the file it was
	on_two_disks(r_job, fake_pool)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	expected, cut_one = cut_off(r_job, 'in_the_replay')
	files = {rel: os.lstat(os.path.join(cut_one, rel)).st_ino for rel in ('b/y.txt', 'c.txt')}
	hidden = move_out(r_job, lambda name: name == os.path.basename(cut_one))
	put_text(r_job.monitor, 'other.txt', 'other')
	assert a_start_ends_before_its_version(r_job, monkeypatch, capsys) == [
		gone_from(r_job.job_vault, os.path.basename(folder_of(r_job, 2)), 3, 'b/', os.path.basename(cut_one), pooled=True)]
	move_back(r_job, hidden)
	assert the_next_backup_is_exact(r_job, capsys, 3) == []
	assert folder_of(r_job, 3) == cut_one and {rel: os.lstat(os.path.join(cut_one, rel)).st_ino for rel in files} == files
	expected[3] = snapshot_tree(r_job.monitor)
	assert kept_versions_wrong(r_job, expected) == []


def test_a_part_of_a_cut_backup_on_a_disk_out_is_told_and_copied_by_its_roll_forward(r_job, root_records, fake_pool, monkeypatch, capsys):
	# FAILS on the base: an ERROR line a file, and none that says what is out. V3 cut in its replay, its folder on a and on b, which holds b/y.txt and is out of the
	# pool's list as the daemon starts: the roll-forward tells what the tree lacks in one WARNING, and V3 is the tree
	branches = on_two_disks(r_job, fake_pool)
	a_change_backed_up(r_job, two_versions(r_job), 2)
	on_b = os.path.join(branches[1], r_job.job_name, os.path.basename(folder_of(r_job, 2)))
	os.mkdir(on_b)
	assert a_daemons_start(r_job, capsys) == []
	tree = cut_batch(r_job)
	os.rename(on_b, os.path.join(branches[1], r_job.job_name, os.path.basename(tree)))
	os.remove(os.path.join(tree, 'b/y.txt'))
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	assert the_next_backup_is_exact(r_job, capsys, 3) == [gone_from(r_job.job_vault, os.path.basename(tree), 1, 'b/y.txt', pooled=True)]
	assert folder_of(r_job, 3) == tree


@pytest.mark.parametrize('ends, meanwhile', [('killed_after_the_comparison', 'nothing_changed'), ('killed_after_the_comparison', 'the_file_deleted'), ('the_disk_listed_again_in_the_batch', 'nothing_changed')])
def test_a_version_listed_anew_with_a_disk_out_is_whole_once_the_disk_is_back(r_job, root_records, fake_pool, monkeypatch, capsys, ends, meanwhile):
	# FAILS (each, run on such a mutant) where a number recorded with the disk there answers for rows listed without it: V4 and each version after it keep b/y.txt, deleted from the monitored folder, with no line, or copy it
	# again. (No case of the file deleted after a batch that had handed V3 over: V4 is exact there without the look too, run.) V3 cut once its change list had its name, so the database names V2; at the next start disk b, which holds b/y.txt of it, is out of the pool's list: the scan places V3's list, and its rows are
	# listed anew without b/y.txt. That backup ends early, by a kill, or as b is listed again in the middle of it. The next start finds the file, gives it a row, and says nothing: V4 is the tree, and a file
	# that did not change is the one V3 held
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	branches = on_two_disks(r_job, fake_pool)
	_, tree = cut_off(r_job, 'its_list_whole')
	part_on_b_goes_along(monkeypatch, r_job, branches)
	part, aside = os.path.join(branches[1], r_job.job_name, os.path.basename(tree)), os.path.join(r_job.root, 'aside')
	os.mkdir(part)
	times, held = os.lstat(os.path.join(tree, 'b')), os.lstat(os.path.join(tree, 'b/y.txt')).st_ino
	def b_moves(source, target):
		os.rename(source, target)
		# as no disk that goes or comes changes them
		os.utime(os.path.join(tree, 'b'), ns=(times.st_atime_ns, times.st_mtime_ns))
	b_moves(os.path.join(tree, 'b/y.txt'), aside)
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	real, back = rv.VaultManifest.commit, []
	def commit(self, version_path=None):
		real(self, version_path)
		if version_path is not None and not back:
			back.append(os.path.basename(version_path))
			b_moves(aside, os.path.join(tree, 'b/y.txt'))
			fake_pool.come_back(r_job.vault, branches[1])
			if ends.startswith('killed'):
				raise Cut()
	info = scanned(r_job, capsys)[0]
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3]
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'commit', commit)
		manifest = opened_manifest(r_job)
		with pytest.raises(Cut if ends.startswith('killed') else rv.JobFailure):
			run_backup(r_job, vaultInfo=info, manifest=manifest)
		manifest.close()
	view_truth.WRONG.clear()
	assert back == [os.path.basename(tree)] and committed_versions(r_job)[-1] == tree and 'b/y.txt' not in {row[0] for row in entry_rows(r_job)}
	# (the number of the folder the next start looks at, which a release that kept one would find right: V3's, or V4's where the batch had handed it over)
	newest = max(filter(rv.is_version_folder_name, os.listdir(r_job.job_vault)), key=version_number)
	as_0_56_3_leaves_it(r_job, os.lstat(os.path.join(r_job.job_vault, newest)).st_ino)
	if meanwhile == 'the_file_deleted':
		os.remove(os.path.join(r_job.monitor, 'b/y.txt'))
	assert the_next_backup_is_exact(r_job, capsys, 4) == []
	assert meanwhile == 'the_file_deleted' or os.lstat(os.path.join(folder_of(r_job, 4), 'b/y.txt')).st_ino == held
	assert a_daemons_start(r_job, capsys) == []


def test_a_running_job_whose_pool_was_mounted_again_without_a_disk_compares_the_whole_tree(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast):
	# FAILS on the base: a running job that asks nothing makes a V1 that lacks b/y.txt, with no line.
	# The way the README gives to let a dead disk go while reverberator runs: the pool mounted again without b, which
	# held b/y.txt of V0 in its part of the folder. The job goes on in the same attempt, and its next batch is one of events, which compares nothing but what they
	# touched: the job finds b gone from the pool's disks since it last looked, says so in one line that names it, scans the vault again and compares the whole tree, which tells the loss, and
	# V1 is the tree. A batch after it, with nothing changed on the pool, compares only what its events touched
	from tests.test_pool_writer import backuper_on
	branches = on_two_disks(r_job, fake_pool)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	run_backup(r_job)
	newest = folder_of(r_job, 0)
	os.mkdir(os.path.join(branches[1], r_job.job_name, os.path.basename(newest)))
	compared_whole, ended, looked = whole_comparisons_counted(monkeypatch), batches_ended(monkeypatch), looks_said(monkeypatch)
	said = []
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
		os.remove(os.path.join(newest, 'b/y.txt'))
		fake_pool.leave(r_job.vault, branches[1])
		fake_pool.mount(r_job.vault)
		put_text(r_job.monitor, 'c.txt', 'changed in 1')
		capsys.readouterr()
		run.queue((False, 'modify', 'c.txt', None))
		wait_for_committed_count(r_job, 2, timeout=60)
		wait_until(lambda: said.append(capsys.readouterr().out) or 'Created new backup' in ''.join(said), timeout=60, message='V1 was not told')
		expected = {1: snapshot_tree(r_job.monitor)}
		put_text(r_job.monitor, 'a/x.txt', 'changed in 2')
		run.queue((False, 'modify', 'a/x.txt', None))
		wait_for_committed_count(r_job, 3, timeout=60)
	finally:
		run.stop()
	assert [line for line in told(''.join(said)) if ' gone from ' in line] == [
		gone_from(r_job.job_vault, os.path.basename(newest), 1, 'b/y.txt', pooled=True)]
	assert looked == [joined_or_left(r_job, branches[1])]
	assert compared_whole == [os.path.basename(newest)] * 2
	assert kept_versions_wrong(r_job, expected | {2: snapshot_tree(r_job.monitor)}) == []


def looks_said(monkeypatch):
	"""The lines a running job logs of the disks of its vault's pool not being those of its last look, a list that grows with each (INFO lines, which are not printed)."""
	said, real = [], rv.backuperTeeLogToTl
	def log(path, message, *args, **kwargs):
		if 'since the job last looked' in message:
			said.append(message)
		return real(path, message, *args, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', log)
	return said


def joined_or_left(job, disk):
	"""The line a running job says once disk left or joined its vault's pool, or was mounted again."""
	return f'{disk} left or joined the pool of {job.job_vault}, or was mounted again, since the job last looked: scanning the vault again, and comparing the whole tree'


def whole_comparisons_counted(monkeypatch):
	"""The names of the versions a comparison of the whole tree compares with (compare_scopes()), a list that grows with each."""
	compared_whole, real = [], rv.compare_scopes
	def compare_scopes(found, manifest, version_path, monitor_path, scopes, *args, **kwargs):
		if '' in scopes.subtrees:
			compared_whole.append(os.path.basename(version_path))
		return real(found, manifest, version_path, monitor_path, scopes, *args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', compare_scopes)
	return compared_whole


def part_on_b_goes_along(monkeypatch, job, branches, made = False):
	"""From here on a hand-over renames the newest version's part on b too, as a real pool's rename does (the stand-in renames a's alone), or, made, the batch makes one there."""
	real = rv.hand_over
	def hand_over(job_vault, newest_path, new_path, *args, **kwargs):
		writer = real(job_vault, newest_path, new_path, *args, **kwargs)
		old, new = (os.path.join(branches[1], job.job_name, os.path.basename(path)) for path in (newest_path, new_path))
		if made:
			os.mkdir(new)
		elif os.path.isdir(old):
			os.rename(old, new)
		return writer
	monkeypatch.setattr(rv, 'hand_over', hand_over)


@pytest.mark.parametrize('how', ['let_go_after_a_look_that_failed', 'a_copy_in_its_place', 'a_copy_with_the_same_number_in_its_place', 'a_copy_in_its_place_the_vault_database_on_it',
	'mounted_again'])
def test_a_running_job_looks_again_once_a_disk_of_its_pool_went_or_was_mounted_again(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast, how):
	# FAILS where a running job asks which disks held a part of V0 and show none: [let_go_after_a_look_that_failed] and [a_copy_in_its_place] V1 lacks b/y.txt,
	# with no line, as nothing is known of b, or b shows a part; [a_copy_with_the_same_number_in_its_place] where the comparison asks the folders' numbers before it looks: the same; with
	# the database on that disk a traceback, as sqlite writes to no file that another one replaced; [mounted_again] no second comparison of the whole tree. What b held is b/y.txt of V0: its pool mounted
	# again without it, after a look at V0 that failed (EIO, a stand-in, reached), or b out, waited for, and mounted again, itself or a copy that lacks b/y.txt, whose folders have other numbers or, filled in the same order, the very ones.
	# The next batch, one of events, scans the vault, compares the whole tree, over the database opened anew, and tells what is gone; V1 is the tree, and the batch after it compares what its events touched
	from tests.test_pool_writer import backuper_on
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	branches = on_two_disks(r_job, fake_pool)
	part_on_b_goes_along(monkeypatch, r_job, branches)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	run_backup(r_job)
	newest, failed, expected = folder_of(r_job, 0), [], {}
	name, part, database = os.path.basename(newest), os.path.join(branches[1], r_job.job_name, os.path.basename(newest)), os.path.join(r_job.job_vault, MANIFEST)
	os.mkdir(part)
	if how == 'let_go_after_a_look_that_failed':
		real = rv.version_entries
		def version_entries(version, *args):
			if not failed:
				failed.append(version)
				raise OSError(errno.EIO, os.strerror(errno.EIO), version)
			yield from real(version, *args)
		monkeypatch.setattr(rv, 'version_entries', version_entries)
	compared_whole, walks, ended = whole_comparisons_counted(monkeypatch), walks_counted(monkeypatch), batches_ended(monkeypatch)
	capsys.readouterr()
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
		time.sleep(4 * rv.POLL_WAIT_SECONDS)
		first = told(capsys.readouterr().out)
		if how != 'mounted_again':
			os.remove(os.path.join(newest, 'b/y.txt'))
		if failed:
			fake_pool.leave(r_job.vault, branches[1])
			fake_pool.mount(r_job.vault)
		else:
			fake_pool.drop(branches[1])
			if how not in ('mounted_again', 'a_copy_with_the_same_number_in_its_place'):
				# (both there as the copy is made, so no number comes again)
				os.rename(part, os.path.join(r_job.root, 'the disk before'))
				os.mkdir(part)
			if how == 'a_copy_in_its_place_the_vault_database_on_it':
				shutil.copy2(database, database + '.copy')
				os.replace(database + '.copy', database)
			fake_pool.mount(branches[1])
		for number, rel in enumerate(('c.txt', 'a/x.txt'), 1):
			put_text(r_job.monitor, rel, f'changed in {number}')
			run.queue((False, 'modify', rel, None))
			wait_for_committed_count(r_job, number + 1, timeout=60)
			expected[number] = snapshot_tree(r_job.monitor)
			# (the commit goes on once the version is there)
			time.sleep(0.5)
	finally:
		run.stop()
	assert first == [cannot_be_told(newest, os.strerror(errno.EIO), name) for _ in failed] and failed == [newest] * (how == 'let_go_after_a_look_that_failed')
	assert told(capsys.readouterr().out) == ([] if how == 'mounted_again' else [gone_from(r_job.job_vault, name, 1, 'b/y.txt', pooled=True)])
	assert compared_whole == [name] * 2 and walks == [newest] * 2
	assert kept_versions_wrong(r_job, expected) == []


def test_a_pool_mounted_again_as_the_running_job_scans_its_vault_is_asked_again(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast):
	# FAILS where a disk mounted again makes the job scan nothing; and where the batch goes on over the pool it looked at before its scan, the attempt fails (`... was mounted again during
	# this step`). The scan of a running job can wait for hours, for a restore of the job: b, mounted again, makes the job scan, and is mounted once more by the scan's end. The job waits
	# and looks again after it, as after an attempt's scan, and V1 is made
	from tests.test_pool_writer import backuper_on
	branches = on_two_disks(r_job, fake_pool)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	run_backup(r_job)
	scans, real, ended = [], rv.get_vault_info, batches_ended(monkeypatch)
	def get_vault_info(*args, **kwargs):
		info = real(*args, **kwargs)
		scans.append(info)
		if len(scans) == 2:
			fake_pool.mount(branches[1])
		return info
	monkeypatch.setattr(rv, 'get_vault_info', get_vault_info)
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
		time.sleep(4 * rv.POLL_WAIT_SECONDS)
		fake_pool.mount(branches[1])
		put_text(r_job.monitor, 'c.txt', 'changed in 1')
		capsys.readouterr()
		run.queue((False, 'modify', 'c.txt', None))
		wait_for_committed_count(r_job, 2, timeout=60)
		time.sleep(0.5)
	finally:
		run.stop()
	assert len(scans) == 3 and told(capsys.readouterr().out) == []
	assert kept_versions_wrong(r_job, {1: snapshot_tree(r_job.monitor)}) == []


def test_a_disk_listed_again_between_a_jobs_scan_and_its_first_batch_is_scanned_for(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast):
	# FAILS where the job asks about disks that went alone: a second V3 beside the cut one, and the next start refused (two version folders numbered 3). V3, cut in its replay, has its folder on disk b, out of the pool's
	# list as the job starts, whose scan finds V2 the newest; b is listed again as that scan ends, before the first batch (between the two the job waits for the monitored folder and its watches). The job finds a disk
	# that joined, says so in one line, scans again, which finds the cut V3, and finishes it: every version is exact, and the next start has nothing to tell
	from tests.test_pool_writer import backuper_on
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	branches = on_two_disks(r_job, fake_pool)
	expected, cut_one = cut_off(r_job, 'in_the_replay')
	hidden = move_out(r_job, lambda name: name == os.path.basename(cut_one))
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	scans, real, ended, looked = [], rv.get_vault_info, batches_ended(monkeypatch), looks_said(monkeypatch)
	def get_vault_info(*args, **kwargs):
		info = real(*args, **kwargs)
		scans.append(info)
		if len(scans) == 1:
			move_back(r_job, hidden)
			fake_pool.come_back(r_job.vault, branches[1])
		return info
	monkeypatch.setattr(rv, 'get_vault_info', get_vault_info)
	capsys.readouterr()
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
		time.sleep(4 * rv.POLL_WAIT_SECONDS)
		expected[3] = snapshot_tree(r_job.monitor)
		put_text(r_job.monitor, 'c.txt', 'changed in 4')
		run.queue((False, 'modify', 'c.txt', None))
		wait_for_committed_count(r_job, 5, timeout=60)
		time.sleep(0.5)
	finally:
		run.stop()
	assert told(capsys.readouterr().out) == [] and looked == [joined_or_left(r_job, branches[1])]
	assert len(scans) == 2 and folder_of(r_job, 3) == cut_one
	assert kept_versions_wrong(r_job, expected | {4: snapshot_tree(r_job.monitor)}) == []
	assert a_daemons_start(r_job, capsys) == []


@pytest.mark.parametrize('besides', ['nothing', 'the_other_disk_mounted_again'])
def test_a_cut_backups_list_shown_between_a_jobs_scan_and_its_first_batch_is_not_placed_over_its_tree(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast, besides):
	# FAILS where a job whose scan found a cut backup's tree scans again as its pool shows more: V3 lacks what that backup changed, for good. V3, cut once its change list had its name, shows on disk a; its private
	# folder, with the list, is on b, out of the pool's list as the job starts, so the scan puts V3's tree back for a roll-forward; b is listed again as that scan ends, alone or with a mounted again. A second scan would
	# place the list over that tree. The job finishes V3 from the monitored folder instead: every version is exact, and the next start removes the list that stayed, with its one line
	from tests.test_pool_writer import backuper_on
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	branches = on_two_disks(r_job, fake_pool)
	expected, _ = cut_once_its_list_has_its_name(r_job)
	tree, [private] = folder_of(r_job, 3), privates(r_job)
	hidden = move_out(r_job, lambda name: name == private)
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	scans, real, ended, looked = [], rv.get_vault_info, batches_ended(monkeypatch), looks_said(monkeypatch)
	def get_vault_info(*args, **kwargs):
		scans.append(real(*args, **kwargs))
		if len(scans) == 1:
			move_back(r_job, hidden)
			fake_pool.come_back(r_job.vault, branches[1])
			if besides == 'the_other_disk_mounted_again':
				fake_pool.mount(branches[0])
		return scans[-1]
	monkeypatch.setattr(rv, 'get_vault_info', get_vault_info)
	capsys.readouterr()
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the roll-forward did not end')
		time.sleep(0.5)
	finally:
		run.stop()
	assert [info.tree for info in scans] == [tree] and looked == [] and told(capsys.readouterr().out) == []
	assert folder_of(r_job, 3) == tree and kept_versions_wrong(r_job, expected) == []
	assert a_daemons_start(r_job, capsys) == [f'Removing unfinished change list: {os.path.join(r_job.job_vault, private)}'] and privates(r_job) == []
	assert kept_versions_wrong(r_job, expected) == []


def test_a_copy_mounted_under_an_id_the_kernel_gave_again_is_told_by_the_next_start(r_job, root_records, fake_pool, monkeypatch, capsys, poll_fast):
	# FAILS where a start trusts what a batch of events recorded: it says nothing, and V2 lacks b/y.txt too, as every version after it. A kernel
	# before 6.8 gives an unmounted disk's id to the next mount, so a running job cannot tell a copy in b's place from b: V1 lacks b/y.txt, with no word. The next start looks at the
	# folder and tells it, V2 is the tree, and the start after that has nothing to tell
	from tests.test_pool_writer import backuper_on
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	branches = on_two_disks(r_job, fake_pool)
	part_on_b_goes_along(monkeypatch, r_job, branches)
	monkeypatch.setattr(rv, 'statx_mount', lambda path: None)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	run_backup(r_job)
	newest = folder_of(r_job, 0)
	part = os.path.join(branches[1], r_job.job_name, os.path.basename(newest))
	os.mkdir(part)
	ended = batches_ended(monkeypatch)
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
		time.sleep(4 * rv.POLL_WAIT_SECONDS)
		os.remove(os.path.join(newest, 'b/y.txt'))
		os.rename(part, os.path.join(r_job.root, 'the disk before'))
		os.mkdir(part)
		fake_pool.mount(branches[1], same_id=True)
		put_text(r_job.monitor, 'c.txt', 'changed in 1')
		run.queue((False, 'modify', 'c.txt', None))
		wait_for_committed_count(r_job, 2, timeout=60)
		time.sleep(0.5)
	finally:
		run.stop()
	made = os.path.basename(folder_of(r_job, 1))
	# the ground truth's line of that backup: V1's list counts b/y.txt, which it does not hold
	assert not view_truth.ENABLED or [line.startswith(f'{made}: its list should be ') for line in view_truth.WRONG] == [True], view_truth.WRONG
	view_truth.WRONG.clear()
	assert sorted(kept_versions_wrong(r_job, {1: snapshot_tree(r_job.monitor)})) == [(1, 'b'), (1, 'b/y.txt')]
	assert the_next_backup_is_exact(r_job, capsys, 2) == [gone_from(r_job.job_vault, made, 1, 'b/y.txt', pooled=True)]
	assert a_daemons_start(r_job, capsys) == []


def test_a_part_a_backup_made_on_another_disk_is_missed_once_that_disk_is_out(r_job, root_records, fake_pool, monkeypatch, capsys):
	# FAILS where a start asks alone whether the parts it knows of are there: with b out of the pool's list a's is, and V2 lacks b/new.txt, with no line. V1's batch makes b/new.txt on b, in a part of the folder that no comparison of the whole tree has seen; then the
	# daemon stops, and b is out as it starts again
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	branches = on_two_disks(r_job, fake_pool)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'})
	run_backup(r_job)
	part_on_b_goes_along(monkeypatch, r_job, branches, made=True)
	put_text(r_job.monitor, 'b/new.txt', 'new in 1')
	run_backup(r_job, entries=OrderedDict([event_entry(r_job, 'b/new.txt', 'create')]))
	newest = folder_of(r_job, 1)
	os.remove(os.path.join(newest, 'b/new.txt'))
	fake_pool.leave(r_job.vault, branches[1])
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches())
	assert the_next_backup_is_exact(r_job, capsys, 2) == [gone_from(r_job.job_vault, os.path.basename(newest), 1, 'b/new.txt', pooled=True)]


@pytest.mark.parametrize('gained', ['a_part', 'a_disk'])
def test_a_running_job_looks_again_for_a_disk_that_joined_its_pool_and_not_for_a_new_part(r_job, root_records, fake_pool, monkeypatch, poll_fast, gained):
	# [a_disk] FAILS where the job asks about disks that went alone: the batch of a changed file compares no whole tree, and what the disk shows, a cut backup's folder, say, is not scanned for. [a_part], a pin: V0's folder has a
	# part on a, then on b too, and that batch compares what its events touched, as a tool that balances the disks would otherwise make each compare the whole tree
	from tests.test_pool_writer import backuper_on
	branches = on_two_disks(r_job, fake_pool)
	seed_monitor(r_job, {'a/x.txt': 'x0', 'c.txt': 'c0'})
	run_backup(r_job)
	newest = os.path.basename(folder_of(r_job, 0))
	compared_whole, ended = whole_comparisons_counted(monkeypatch), batches_ended(monkeypatch)
	run = backuper_on(r_job)
	try:
		wait_until(lambda: ended, timeout=60, message='the first comparison did not end')
		time.sleep(4 * rv.POLL_WAIT_SECONDS)
		if gained == 'a_part':
			os.mkdir(os.path.join(branches[1], r_job.job_name, newest))
		else:
			fake_pool.pools[os.path.realpath(r_job.vault)].append(fake_pool.add_mount(os.path.join(r_job.root, 'another disk')))
		put_text(r_job.monitor, 'c.txt', 'changed in 1')
		run.queue((False, 'modify', 'c.txt', None))
		wait_for_committed_count(r_job, 2, timeout=60)
	finally:
		run.stop()
	assert compared_whole == [newest] * (2 if gained == 'a_disk' else 1)
	assert kept_versions_wrong(r_job, {1: snapshot_tree(r_job.monitor)}) == []


def held_by_hand(tmp_path, entries, rows, records=None, deep=None):
	"""
	A version folder V1 under tmp_path holding entries ({rel: None for a folder, a str for a file's contents, Link for a symlink's text}, every folder above one made), and
	a database that describes it with a row for each of rows, each with a record (kind f, or d for a folder) or the one of records. deep is one more file, at a path too long to name at once. The rows held against the folder: (what hold_to_folder() returned, {rel: record} after it, {rel: record}
	before it). A look that finds the rows right writes nothing, to a temporary table neither (asserted).
	"""
	version = os.path.join(tmp_path, f'V1--{STAMP}')
	for rel, what in entries.items():
		path = os.path.join(version, rel.rstrip('/'))
		os.makedirs(path if what is None else os.path.dirname(path), exist_ok=True)
		if isinstance(what, Link):
			os.symlink(what.text, path)
		elif what is not None:
			with open(path, 'w', encoding='utf-8') as f:
				f.write(what)
	if deep is not None:
		put_long(version, deep, 'deep')
	manifest = rv.VaultManifest(str(tmp_path))
	manifest.begin()
	for rel in rows:
		manifest.add(rel)
	found = {rel: rv.ManifestRecord('d' if rel.endswith('/') else 'f', 1, 2, 3, 4, 5, None if rel.endswith('/') else 'hash', None, None) for rel in rows}
	found.update(records or {})
	manifest.set_records(found.items())
	manifest.commit(version)
	manifest.begin()
	changes = manifest.conn.total_changes
	said = manifest.hold_to_folder(version)
	changed = manifest.conn.total_changes != changes
	after = {rel: manifest.lookup(rel) for rel in manifest.folders + manifest.files}
	assert changed == (after != found)
	manifest.rollback()
	manifest.close()
	return said, after, found


def test_the_rows_that_stay_go_and_come_by_what_the_folder_holds(tmp_path):
	# what the walk answers for a name, against its row: a name that is not UTF-8 and one that holds the escape stay where they are there and go where they are
	# not; a folder where a file's row is, and a file where a folder's is, is another entry, so the row goes, all below a folder's too; an entry with no
	# row gets one with no record; a forward link takes its row's record, and all rows below it, though what it leads to is there and answers for them; a link of the user's of that
	# form stays by its text; and a row with no record goes with no word
	there = 'V2--2031-01-01_00-00-00_+0000'
	odd, escaped = 'd\udcff/', 'd\udcff/n' + rv.NAME_ESCAPE
	own = rv.forward_text('own', there)
	entries = {odd: None, odd + 'x\udcfe': 'x', escaped: 'e', 'now a folder': None, 'now a file': 'f', 'a file': 'a', 'came': 'c', 'led/': None,
		'led/f': Link(rv.forward_text('led/f', there)), 'led/g': Link(rv.forward_text('led/g', there)), 'own': Link(own), 'elsewhere': Link('../else')}
	os.makedirs(os.path.join(tmp_path, there, 'led/g/in'))
	for rel in ('led/g/in/x', 'led/g/y'):
		with open(os.path.join(tmp_path, there, rel), 'w', encoding='utf-8') as f:
			f.write(rel)
	rows = [odd, odd + 'x\udcfe', odd + 'gone\udcfe', escaped, 'now a folder', 'now a file/', 'now a file/below', 'a file', 'led/', 'led/f', 'led/g/', 'led/g/in/', 'led/g/in/x', 'led/g/y', 'own', 'elsewhere',
		'no record']
	records = {rel: rv.ManifestRecord('l', 0, 2, 3, 4, 5, None, text, None) for rel, text in (('own', own), ('elsewhere', '../else'))}
	records['no record'] = None
	said, after, found = held_by_hand(tmp_path, entries, rows, records)
	unread = rv.ManifestRecord(*[None] * 9)
	stay = [odd, odd + 'x\udcfe', escaped, 'a file', 'led/', 'own', 'elsewhere']
	assert after == {rel: found[rel] for rel in stay} | dict.fromkeys(['now a folder/', 'now a file', 'came', 'led/f', 'led/g'], unread)
	# gone: d\xff/gone\xfe, 'now a folder', 'now a file/' and what was below it, led/f, led/g/ and what was below it
	first = min(rv.storable_name(rel) for rel in rows if rel not in stay and rel != 'no record')
	assert said == [gone_from(str(tmp_path), f'V1--{STAMP}', 9, rv.stored_name(first), there)]


def test_the_walk_of_a_version_goes_in_the_order_of_its_rows(tmp_path):
	# FAILS where a folder is listed in the order of its names alone, or of the names as Linux gives them: the rows, which the database sorts by their stored paths, and the walk part ways, and
	# whole entries are told gone. A folder sorts by its name and the / after it (a-b, a.txt, a/, a0), a name that is not UTF-8 by its escape, after every other
	names = ['a', 'a-b', 'a.txt', 'a0', 'a b', 'A', 'é', 'e\u0301', '\ufffd', '\U0001f600', '\udcff', '\udc80x', rv.NAME_ESCAPE, '~', '!', '\n', '%', 'z' * 200]
	entries = {}
	for number, name in enumerate(names):
		# each name once as a folder and once as a file, in another folder
		for top in ('p', 'q'):
			entries[f'{top}/{name}' + ('/x' if (number % 2 == 0) == (top == 'p') else '')] = name.encode('utf-8', 'surrogateescape').hex()
	rows = sorted({rel[:end + 1] for rel in entries for end, char in enumerate(rel) if char == '/'} | set(entries))
	said, after, found = held_by_hand(tmp_path, entries, rows)
	assert said == [] and after == found and len(rows) == 2 + 3 * len(names)
	walked = [rel for rel, _ in rv.version_entries(os.path.join(tmp_path, f'V1--{STAMP}'))]
	assert set(walked) == set(rows) and walked == sorted(walked, key=lambda rel: rv.storable_name(rel).encode())


def test_a_stop_while_the_names_not_listed_are_asked_keeps_every_row(tmp_path, monkeypatch):
	# FAILS on a draft of round 0.56.4: every name the listing lacked was still asked and its row dropped, through a stop, and a pool's looks can take longer than a stop is given.
	# Three rows whose entries are gone, and a stop given as the first is asked
	asked, real = [], os.lstat
	def lstat(path, *args, **kwargs):
		if os.path.basename(str(path)).startswith('gone'):
			asked.append(path)
			rv.GREEN_LIGHT.clear()
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	try:
		said, after, found = held_by_hand(tmp_path, {'kept': 'k'}, ['gone-1', 'gone-2', 'gone-3', 'kept'])
	finally:
		rv.GREEN_LIGHT.set()
	assert len(asked) == 1 and said == [] and after == found


def test_a_name_the_pool_shows_a_while_after_its_disk_went_is_gone(tmp_path, monkeypatch):
	# FAILS where the kernel's own answer is taken: the kernel keeps a FUSE filesystem's names for the time that gives (mergerfs's cache.entry, 1 s by default), so an lstat can show one whose disk
	# went, though the pool lists it no more, and the row would stay (a stand-in: an os.lstat() that finds it still)
	real, name = os.lstat, os.path.join(str(tmp_path), f'V1--{STAMP}', 'gone')
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: real(os.path.dirname(path) + '/kept' if path == name else path, *args, **kwargs))
	said, after, found = held_by_hand(tmp_path, {'kept': 'k'}, ['kept', 'gone'])
	assert after == {'kept': found['kept']} and said == [gone_from(str(tmp_path), f'V1--{STAMP}', 1, 'gone')]


def test_a_row_past_the_path_limit_stays_and_one_at_it_is_looked_at(tmp_path):
	# no walk and no look reaches a path past PATH_LIMIT, so its row stays, a folder's and all below it, unless a folder above it is gone; one of exactly the limit is looked
	# at, a folder's too, whose row is a byte longer, and so is one whose stored name is longer than its own (a name that is not UTF-8). A folder that is there past
	# the limit is no folder that cannot be read: no line
	room = rv.PATH_LIMIT - len(os.fsencode(os.path.join(str(tmp_path), f'V1--{STAMP}'))) - 1
	def named(length, last='z'):
		parts, left = [], length
		while left > 200:
			parts.append('p' * 199)
			left -= 200
		return '/'.join(parts + [last * left])
	at, past, odd = named(room), named(room + 1), named(room, '\udcff')
	assert len(os.fsencode(odd)) == room < len(rv.storable_name(odd).encode())
	def folders(rel):
		return [rel[:end + 1] for end, char in enumerate(rel) if char == '/']
	above, deep = folders(at), 'k' + past[1:] + '/below'
	there = ['kept', *folders(deep), deep]
	# every folder above the rows at and past the limit is there, so those are asked by their names; one more past it lies below a folder that is gone, and goes with it
	said, after, found = held_by_hand(tmp_path, {'kept': 'k'} | dict.fromkeys(above), [*there, *above, at, at[:-1] + 'y/', past, past + '/', past + '/below', odd, 'gone/', 'gone/' + past], deep=deep)
	assert set(after) == {*there, *above, past, past + '/', past + '/below'} and all(after[rel] == found[rel] for rel in after)
	assert said == [gone_from(str(tmp_path), f'V1--{STAMP}', 5, 'gone/')]


def test_a_row_below_a_folder_whose_place_on_a_disk_is_past_the_limit_stays(tmp_path, monkeypatch):
	# FAILS where there_now() is asked before the lstat: deep/f is told gone and its row goes. A folder of a pool whose place on a disk mounted at a longer path is past PATH_LIMIT, while its path in the pool is not: the pool lists it
	# by its name, and nothing reads it (a stand-in: os.scandir() of it and below, and os.lstat() below it, fail with ENAMETOOLONG; no statx, so that there_now() asks os.lstat() too). One WARNING for the folder, and the rows stay
	deep, reached = os.path.join(str(tmp_path), f'V1--{STAMP}', 'deep'), []
	def past(real, below):
		def look(path='.', *args, **kwargs):
			if str(path).startswith(deep + '/') or not below and path == deep:
				reached.append(path)
				raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), path)
			return real(path, *args, **kwargs)
		return look
	monkeypatch.setattr(os, 'scandir', past(os.scandir, False))
	monkeypatch.setattr(os, 'lstat', past(os.lstat, True))
	monkeypatch.setattr(rv, 'LIBC_STATX', None)
	said, after, found = held_by_hand(tmp_path, {'kept': 'k', 'deep/f': 'f'}, ['kept', 'deep/', 'deep/f'])
	assert said == [cannot_be_told(deep, os.strerror(errno.ENAMETOOLONG), f'V1--{STAMP}')] and after == found
	assert os.path.join(deep, 'f') in reached


@pytest.mark.parametrize('code', [errno.EINVAL, errno.EILSEQ], ids=['EINVAL', 'EILSEQ'])
def test_a_row_whose_name_the_vaults_filesystem_cannot_hold_is_gone(code, tmp_path, monkeypatch):
	# FAILS where such a look tells nothing: the row stays with no line, and each version made from then on lacks the file. A vault copied to a filesystem that refuses some names (NTFS: one that is not
	# UTF-8): the copy left the file out, and each look at its name is refused (a stand-in; not run on NTFS). It is told gone, and the next backup, which looks at each new entry, names it
	refused, reached = os.path.join(str(tmp_path), f'V1--{STAMP}', 'caf\udce9'), []
	def lstat(path, *args, call=os.lstat, **kwargs):
		if path == refused:
			reached.append(path)
			raise OSError(code, os.strerror(code), path)
		return call(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	monkeypatch.setattr(rv, 'LIBC_STATX', None)
	said, after, _ = held_by_hand(tmp_path, {'kept': 'k'}, ['kept', 'caf\udce9'])
	assert reached and len(said) == 1 and '1 entry of' in said[0] and ' is gone from ' in said[0] and list(after) == ['kept']


def test_rows_that_come_back_are_written_in_the_order_of_the_walk(tmp_path):
	# FAILS where they are gathered in a set: the inserts come in the order of the paths' hashes, each on another page of the table (808,000 rows of them: 23.7 s and 3.8 GB written; in the walk's order 3.5 s and 56 MB,
	# as the review measured). A version of 60 files in three folders, and a database that describes it with no row (a disk that was out at a start, back before its files were copied)
	version = os.path.join(tmp_path, f'V1--{STAMP}')
	files = [f'{folder}/{number:02d}' for folder in 'abc' for number in range(20)]
	for rel in files:
		os.makedirs(os.path.dirname(os.path.join(version, rel)), exist_ok=True)
		open(os.path.join(version, rel), 'w').close()
	manifest = rv.VaultManifest(str(tmp_path))
	manifest.begin()
	manifest.commit(version)
	manifest.begin()
	written = []
	manifest.conn.create_function('written', 1, written.append)
	manifest.conn.execute('CREATE TEMP TRIGGER written AFTER INSERT ON entries BEGIN SELECT written(new.path); END')
	assert manifest.hold_to_folder(version) == []
	manifest.rollback()
	manifest.close()
	assert written == sorted([*files, 'a/', 'b/', 'c/'])


@pytest.mark.parametrize('beside', ['nothing', 'a_loss'])
def test_a_name_the_filesystem_lists_otherwise_than_it_was_written_is_no_loss(tmp_path, monkeypatch, beside):
	# FAILS where a row is matched by the listing alone: a line and a copy at each start, and a row of the other spelling, whose file the next backup deletes. A filesystem that does not
	# tell upper case from lower (a Samba share, an ext4 or f2fs folder with casefold; a stand-in: an os.lstat() that finds a name whatever its case, reached) lists one file for Makefile
	# and makefile; readme for README, and dir/x for Dir/x, stand for one that lists another spelling than it was given (HFS+ composes accents). The rows stay as they are, and no
	# other comes; what is gone beside them, or has no row, is found as ever. Of the pair that differs in case alone, which an older release gave a row each, the one that is not listed goes with
	# no line, and the other one's record with it, as the file can hold either's contents
	reached, real = [], os.lstat
	def lstat(path, *args, **kwargs):
		try:
			return real(path, *args, **kwargs)
		except FileNotFoundError:
			place = str(tmp_path)
			for name in os.path.relpath(path, place).split('/'):
				place = next((os.path.join(place, other) for other in os.listdir(place) if other.casefold() == name.casefold()), None)
				if place is None:
					raise
			reached.append(os.path.basename(path))
			return real(place, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	# (there_now() then asks by os.lstat() too)
	monkeypatch.setattr(rv, 'LIBC_STATX', None)
	loss = beside == 'a_loss'
	entries = {'readme': 'r', 'dir/x': 'x', 'Makefile': 'M', 'a file': 'a'} | ({'came': 'c'} if loss else {})
	rows = ['README', 'Dir/', 'Dir/x', 'Makefile', 'makefile', 'a file'] + (['gone'] if loss else [])
	said, after, found = held_by_hand(tmp_path, entries, rows)
	assert {'README', 'Dir', 'x', 'makefile'} <= set(reached)
	unread = rv.ManifestRecord(*[None] * 9)
	assert after == {rel: found[rel] for rel in rows if rel not in ('gone', 'makefile')} | {'Makefile': unread} | ({'came': unread} if loss else {})
	assert said == ([gone_from(str(tmp_path), f'V1--{STAMP}', 1, 'gone')] if loss else [])


def test_an_ordinary_vault_tells_what_a_name_finds_under_another_spelling_by_its_ids(tmp_path, monkeypatch):
	# FAILS where size and time tell it on every vault: an entry with no row that had the same two as the one found got none, so no comparison saw it
	version = tmp_path / f'V1--{STAMP}'
	version.mkdir()
	for name in ('readme', 'other'):
		(version / name).write_text('r')
		os.utime(version / name, ns=(10**18, 10**18))
	real = os.lstat
	# (a stand-in for a filesystem that lists another spelling than it was given)
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: real(str(path).replace('README', 'readme'), *args, **kwargs))
	monkeypatch.setattr(rv, 'LIBC_STATX', None)
	manifest = rv.VaultManifest(str(tmp_path))
	manifest.begin()
	manifest.add('README')
	manifest.commit(str(version))
	manifest.begin()
	manifest.hold_to_folder(str(version))
	assert not manifest.folds and sorted(manifest.files) == ['README', 'other']
	manifest.rollback()
	manifest.close()


def test_folders_that_cannot_be_read_keep_their_rows_and_are_one_line(tmp_path, monkeypatch):
	# two folders of the version fail with EIO as they are listed (a stand-in, reached), as a dying disk's do: the rows under each stay, but for one whose name answers that nothing is
	# there; what is gone elsewhere is told, and one line names the first of the two
	failing, reached, real = {os.path.join(str(tmp_path), f'V1--{STAMP}', name) for name in ('p', 'q')}, [], os.scandir
	def scandir(path='.'):
		if path in failing:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(os, 'scandir', scandir)
	rows = ['a', 'gone', 'p/', 'p/1', 'p/gone', 'q/', 'q/2']
	said, after, found = held_by_hand(tmp_path, {'a': 'a', 'p/1': '1', 'q/2': '2'}, rows)
	assert set(reached) == failing and after == {rel: found[rel] for rel in rows if 'gone' not in rel}
	assert said == [gone_from(str(tmp_path), f'V1--{STAMP}', 2, 'gone'), cannot_be_told(reached[0], os.strerror(errno.EIO), f'V1--{STAMP}')]


# ---- round 0.56 (spec section 20): do_backup()'s first-version line is an error only where the job vault's staging folder was there before
# V0's start made it, as versions were there (removed by hand) or a first backup was begun (and cut); a new job, and a vault removed whole,
# log it at the default level (the log file only), as nothing failed. Its text is unchanged

class Levels(list):
	'''first_version_levels()'s answer: the levels, and, from info(), the first-version lines the logger's info() got (kept in .logger).'''
	logger = None

	def info(self) -> list:
		return [line for line in self.logger.lines if 'Failed to get any version for ' in line]


def first_version_levels(monkeypatch, job) -> list:
	'''
	The level of each first-version line of job's vault the backuper logs from now on, its text as spec 20 keeps it: 'error', or 'default' for
	a line logged with no level flag (the log file only), or the flag given. Through a stand-in of backuperTeeLogToTl(), which passes every
	line on to the function current here. The list returned also gives info(): each first-version line the logger's info() got, which is where
	the default level goes (the flag alone is no proof the line was logged there; test_pool_pause.py's _InfoLines keeps every call and passes it on).
	'''
	from tests.test_pool_pause import _InfoLines
	text = f'Failed to get any version for {job.job_vault}, treating the vault as new.'
	levels, real = Levels(), rv.backuperTeeLogToTl
	levels.logger = _InfoLines(rv.tl)
	monkeypatch.setattr(rv, 'tl', levels.logger)
	def logged(path, message, *args, **flags):
		if message == text:
			levels.append(next((flag for flag in ('error', 'ok', 'warning', 'debug') if flags.get(flag)), 'default'))
		return real(path, message, *args, **flags)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', logged)
	return levels


def printed_first_version_lines(capsys) -> list:
	'''The printed lines (what the journal gets) that hold the first-version line's text, since the last read.'''
	out = capsys.readouterr()
	return [line for line in (out.out + out.err).splitlines() if 'Failed to get any version for ' in line]


@pytest.mark.parametrize('case', ['a new job', 'a vault removed whole, then a restart'])
def test_a_new_jobs_first_version_line_is_at_the_default_level(job, capsys, monkeypatch, case):
	# FAILS (probed): on 0.55.9 (spec 20's probe) and on Task 18's base the first-version line is logged at error level in both cases, so it is
	# printed, as an [ERROR] line, which the journal keeps, though nothing failed (run on 0fc82a6, Task 18's base: both cases fail at the
	# levels, ['error'] == ['default'], the premise holding). A first version of a new job, and one after the job vault
	# was removed whole and the daemon restarted (a running daemon's scan refuses a vault it found versions in, VAULTS_WITH_VERSIONS): the
	# staging folder is not there before it (the premise, asserted), the line is logged once, at the default level, and nothing of it is
	# printed; V0 is committed, and its start made the staging folder
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	if case == 'a vault removed whole, then a restart':
		run_backup(job)
		shutil.rmtree(job.job_vault)
		rv.VAULTS_WITH_VERSIONS.clear()
	assert not os.path.lexists(rv.staging_path(job.job_vault))
	levels = first_version_levels(monkeypatch, job)
	capsys.readouterr()
	versions = run_backup(job)
	assert levels == ['default'] and printed_first_version_lines(capsys) == []
	# the default branch got it: the logger's info(), the log file, and not its error or tee branches
	assert len(levels.info()) == 1
	assert len(versions) == 1 and os.path.isdir(rv.staging_path(job.job_vault))


@pytest.mark.parametrize('case', ['versions removed by hand, then a restart', 'versions and the database removed by hand, then a restart',
	'a cut first backup'])
def test_versions_removed_by_hand_or_a_cut_first_backup_log_error(job, capsys, monkeypatch, case):
	# pin: 0.55.9 logs the first-version line at error level there too, and the new rule keeps it where staging was there. Two versions
	# whose folders, change lists and current_version link are removed by hand (the vault database too, in the second case), the staging
	# folder kept, and the daemon restarted; or a first backup cut before its commit (its V0 folder, staging and the database left, the
	# next attempt in the same daemon): the staging folder is there before the next first version (the premise, asserted), whose line is
	# logged once, at error level, printed once as an [ERROR] line, and V0 is committed. Run on 0fc82a6, Task 18's base: all three pass
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	if case == 'a cut first backup':
		def cut(*args, **kwargs):
			raise Cut()
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'prepare_change_list', cut)
			with pytest.raises(Cut):
				run_backup(job)
		assert [name for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)] != [] and list_of(job, 0) is None
	else:
		run_backup(job)
		put_text(job.monitor, 'a.txt', 'a2')
		assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))) == 2
		start_over(job)
		if 'database' in case:
			lose_manifest(job)
	assert os.path.isdir(rv.staging_path(job.job_vault))
	levels = first_version_levels(monkeypatch, job)
	capsys.readouterr()
	versions = run_backup(job)
	printed = printed_first_version_lines(capsys)
	assert levels == ['error'] and len(printed) == 1 and '[ERROR]' in printed[0] and levels.info() == []
	assert len(versions) == 1 and list_of(job, 0) is not None


# ---- the pieces

def test_is_skeleton(tmp_path):
	path = tmp_path / f'V3--{STAMP}'
	path.mkdir()
	assert rv.is_skeleton(str(path))
	os.symlink(rv.forward_text('a', path.name), path / 'a')
	assert rv.is_skeleton(str(path)) and rv.is_skeleton(f'{path}/')
	os.symlink(rv.forward_text('b', 'V4--other'), path / 'b')
	assert not rv.is_skeleton(str(path))
	os.remove(path / 'b')
	(path / 'real').mkdir()
	assert not rv.is_skeleton(str(path))
	(path / 'real').rmdir()
	(path / 'file').write_text('x')
	assert not rv.is_skeleton(str(path))


def test_is_skeleton_knows_one_on_a_vault_that_lists_links_as_files(tmp_path, monkeypatch):
	# FAILS on 0.56.4: a hand-over cut while its links were written is taken for a tree there and finished, so the new version is a second copy of everything, with no line
	path = tmp_path / f'V3--{STAMP}'
	path.mkdir()
	os.symlink(rv.forward_text('a', path.name), path / 'a')
	links_listed_as('files', monkeypatch, str(tmp_path))
	assert rv.is_skeleton(str(path))
	(path / 'file').write_text('x')
	assert not rv.is_skeleton(str(path))

def test_is_skeleton_passes_a_link_with_no_text(tmp_path, monkeypatch):
	# no system call makes one: f2fs keeps it when a checkpoint falls inside symlink(2), and lstat works where readlink says ENOENT
	path = tmp_path / f'V3--{STAMP}'
	path.mkdir()
	os.symlink(rv.forward_text('a', path.name), path / 'a')
	os.symlink('text lost', path / 'b')
	os.symlink(rv.forward_text('c', path.name), path / 'c')
	real = os.readlink
	raised = [FileNotFoundError(errno.ENOENT, 'no text')]
	def readlink(link, *args, **kwargs):
		if os.path.basename(link) == 'b':
			raise raised[0]
		return real(link, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'readlink', readlink)
	assert rv.is_skeleton(str(path))
	# any real entry beside it is still a tree, whichever comes first in the listing
	(path / 'file').write_text('x')
	assert not rv.is_skeleton(str(path))
	os.remove(path / 'file')
	os.symlink('elsewhere', path / 'd')
	assert not rv.is_skeleton(str(path))
	os.remove(path / 'd')
	# any other error says nothing of the link, and refuses
	raised[0] = OSError(errno.EIO, 'input/output error')
	with pytest.raises(OSError) as refused:
		rv.is_skeleton(str(path))
	assert refused.value.errno == errno.EIO


def test_a_tree_whose_entries_cannot_be_found_for_a_moment_is_no_skeleton(tmp_path, monkeypatch):
	# a share's server that is just coming back answers ENOENT for what is there. A skeleton is removed, and with a tree taken for one goes what no older version holds
	path = tmp_path / f'V3--{STAMP}'
	(path / 'sub').mkdir(parents=True)
	def readlink(link, *args, **kwargs):
		raise FileNotFoundError(errno.ENOENT, 'not for now')
	monkeypatch.setattr(rv.os, 'readlink', readlink)
	assert not rv.is_skeleton(str(path))


def test_give_back_folder_times_returns_the_recorded_paths_and_writes_only_what_differs(r_job, monkeypatch):
	build_base(r_job, **KEPT)
	writer, manifest = handed_over(r_job)
	writer.record('a/x.txt', True)
	previous = folder_of(r_job, 2)
	st = os.lstat(os.path.join(previous, 'a'))
	row_mtime = manifest.lookup('a/').mtime_ns
	assert row_mtime is not None
	os.utime(os.path.join(previous, 'a'), ns=(st.st_atime_ns, row_mtime + 5_000_000_000), follow_symlinks=False)
	before = os.lstat(os.path.join(previous, 'a'))
	calls = []
	real_utime = os.utime
	def utime(path, *args, **kwargs):
		calls.append(path)
		# a rename never moves the atime
		assert kwargs['ns'] == (before.st_atime_ns, row_mtime)
		return real_utime(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'utime', utime)
	recorded = rv.give_back_folder_times(previous, manifest)
	again = rv.give_back_folder_times(previous, manifest)
	monkeypatch.undo()
	manifest.close()
	assert recorded == again
	assert 'a/' in recorded and 'a/x.txt' in recorded
	# forward links are no records
	assert 'b' not in recorded and 'a/sub' not in recorded and 'top.txt' not in recorded
	assert [path.rstrip('/') for path in calls] == [os.path.join(previous, 'a')]
	assert os.lstat(os.path.join(previous, 'a')).st_mtime_ns == row_mtime


def test_give_back_folder_times_leaves_a_folder_with_no_row(r_job):
	build_base(r_job, **KEPT)
	writer, manifest = handed_over(r_job)
	writer.record('a/x.txt', True)
	manifest.close()
	lose_manifest(r_job)
	manifest = opened_manifest(r_job)
	previous = folder_of(r_job, 2)
	before = os.lstat(os.path.join(previous, 'a')).st_mtime_ns
	assert 'a/' in rv.give_back_folder_times(previous, manifest)
	manifest.close()
	assert os.lstat(os.path.join(previous, 'a')).st_mtime_ns == before


# ---- S2: the locks

def lock_free(job, kind):
	'''Whether the job's lock of kind can be taken exclusive right now.'''
	fd = os.open(rv.job_lock_path(job.job_name, kind), os.O_RDWR | os.O_CREAT, 0o600)
	try:
		fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		return True
	except BlockingIOError:
		return False
	finally:
		os.close(fd)


@pytest.fixture
def scans(monkeypatch):
	'''What each R scan found the locks as: (backup free, restore free, writing free; the writing lock from round 0.56.2, spec section 11).'''
	found = []
	real = rv.read_job_vault_r
	def scan(job_vault, manifest, job_name):
		job = scan.job
		found.append((lock_free(job, 'backup'), lock_free(job, 'restore'), lock_free(job, 'writing')))
		return real(job_vault, manifest, job_name)
	monkeypatch.setattr(rv, 'read_job_vault_r', scan)
	os.makedirs(rv.state_dir_path(), exist_ok=True)
	found_with = lambda job: (setattr(scan, 'job', job), found)[1]
	return found_with


def test_every_scan_that_can_write_holds_the_locks(r_job, scans, monkeypatch):
	# each of the three scan sites holds all three locks a batch takes, the writing lock among them from round 0.56.2 (spec 11; Task 8's
	# leftovers, W8), and lets each go
	found = scans(r_job)
	build_base(r_job, **KEPT)
	# do_backup's own: one for each of the base's three versions, V0's first backup's too since the 0.54 rules went
	assert len(found) == 3 and set(found) == {(False, False, False)}
	assert lock_free(r_job, 'backup') and lock_free(r_job, 'restore') and lock_free(r_job, 'writing')
	# compare_scanned_folders' own
	found.clear()
	entries = OrderedDict()
	info, manifest, full = rv.compare_scanned_folders(entries, [os.path.join(r_job.monitor, 'a')], r_job.job_name, r_job.monitor, r_job.vault)
	if manifest is not None:
		manifest.close()
	assert list(info.vault_info_dict) == [0, 1, 2] and full is False
	assert found == [(False, False, False)]
	assert lock_free(r_job, 'backup') and lock_free(r_job, 'restore') and lock_free(r_job, 'writing')
	# the job start's
	found.clear()
	monitor_fs_flag = threading.Event()
	monitor_fs_flag.set()
	real_compare = rv.delta_generate_backup_entries
	def comparing(*args, **kwargs):
		rv.GREEN_LIGHT.clear()
		return real_compare(*args, **kwargs)
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', comparing)
	to_process = rv.ChangeEventQueue(r_job.monitor)
	to_process.append(rv.ChangeEvent(time.monotonic(), False, 'full_scan', r_job.monitor, None))
	try:
		rv.backuper(r_job.job_name, to_process, threading.Lock(), r_job.monitor, r_job.vault, 'N/A', threading.Event(), monitor_fs_flag)
	finally:
		rv.GREEN_LIGHT.set()
	assert found == [(False, False, False)]
	assert lock_free(r_job, 'backup') and lock_free(r_job, 'restore') and lock_free(r_job, 'writing')


def test_a_stop_while_a_comparison_waits_for_the_locks_scans_nothing(r_job, scans):
	found = scans(r_job)
	build_base(r_job, **KEPT)
	found.clear()
	fd = os.open(rv.job_lock_path(r_job.job_name, 'restore'), os.O_RDWR | os.O_CREAT, 0o600)
	fcntl.flock(fd, fcntl.LOCK_SH)
	rv.GREEN_LIGHT.clear()
	try:
		info, manifest, full = rv.compare_scanned_folders(OrderedDict(), [os.path.join(r_job.monitor, 'a')], r_job.job_name, r_job.monitor, r_job.vault)
	finally:
		rv.GREEN_LIGHT.set()
		os.close(fd)
	assert (info, manifest, full) == (None, None, False)
	assert found == []
