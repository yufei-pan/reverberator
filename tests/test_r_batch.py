'''
Round 20: a real backup batch on design R, end to end through do_backup: every item of spec section 9's batch run alone, and
the batch whole, each version read by the independent oracle (tests/vault_oracle.py) afterwards.
'''
import contextlib
import errno
import os
import resource
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections import deque, OrderedDict
from types import SimpleNamespace
import pytest

import reverberator as rv
from tests import crash_child, version_view_ground_truth as view_truth
from tests.crash_batches import (BAD_NAME, NEWLINE_NAME, OPTIONS, UNREADABLE, apply_batch3, attempt_events, backup_events, batch3_of, build_base, expected_of, put_text, raw_events)
from tests.crash_child import CHILD_ANSWER_SECONDS, failing_copy_command, in_child, retry
from tests.harness import a_mode_other_than, create_job, event_entry, long_rel, put_long, run_backup, wait_until
from tests.test_r_scan import hand_made_054, not_on_r, root_records  # noqa: F401
from tests.vault_oracle import check_vault, forward_text, linked_place, read_view, rows_match_vault, snapshot_tree, unlisted_changes, version_number

pytestmark = pytest.mark.unit

# every version stays to be read; tests/test_r_sizes.py runs each item through a real keep-N
KEPT = dict(keep_n_versions=0)


def at(monitor, rel):
	return os.path.join(monitor, rel)


# each item takes the monitored path, changes it as spec section 9's batch does, and gives the raw events
def item_create(m):
	put_text(m, 'n1.txt', 'n1')
	put_text(m, 'newf/a.txt', 'na')
	put_text(m, 'newf/sub/b.txt', 'nb')
	return [(False, 'create', 'n1.txt', None), (True, 'create', 'newf', None)]

def item_modify(m):
	put_text(m, 'a/x.txt', 'ax3')
	return [(False, 'modify', 'a/x.txt', None)]

def item_modify_twice(m):
	put_text(m, 'b/y.txt', 'y3a')
	put_text(m, 'b/y.txt', 'y3b')
	return [(False, 'modify', 'b/y.txt', None), (False, 'modify', 'b/y.txt', None)]

def item_three_levels_deep(m):
	put_text(m, 'g/h/i/j.txt', 'j3')
	os.remove(at(m, 'g/h/i/gone.txt'))
	put_text(m, 'g/h/i/new.txt', 'gn')
	return [(False, 'modify', 'g/h/i/j.txt', None), (False, 'delete', 'g/h/i/gone.txt', None), (False, 'create', 'g/h/i/new.txt', None)]

def item_delete(m):
	os.remove(at(m, 'c/z.txt'))
	return [(False, 'delete', 'c/z.txt', None)]

def item_folder_delete(m):
	shutil.rmtree(at(m, 'big'))
	return [(True, 'delete', 'big', None)]

def item_move_out_then_delete(m):
	os.rename(at(m, 'd/g'), at(m, 'y'))
	shutil.rmtree(at(m, 'd'))
	return [(False, 'move', 'y', 'd/g'), (True, 'delete', 'd', None)]

def item_move_then_changes(m):
	os.rename(at(m, 'a/sub'), at(m, 'e'))
	put_text(m, 'e/m.txt', 'new')
	put_text(m, 'e/new.txt', 'n')
	put_text(m, 'e/deep/k.txt', 'k3')
	return [(True, 'move', 'e', 'a/sub'), (False, 'modify', 'e/m.txt', None), (False, 'create', 'e/new.txt', None), (False, 'modify', 'e/deep/k.txt', None)]

def item_folder_swap(m):
	os.rename(at(m, 's1'), at(m, 'tmp'))
	os.rename(at(m, 's2'), at(m, 's1'))
	os.rename(at(m, 'tmp'), at(m, 's2'))
	return [(True, 'move', 'tmp', 's1'), (True, 'move', 's1', 's2'), (True, 'move', 's2', 'tmp')]

def item_file_swap(m):
	os.rename(at(m, 'f1.txt'), at(m, 't'))
	os.rename(at(m, 'f2.txt'), at(m, 'f1.txt'))
	os.rename(at(m, 't'), at(m, 'f2.txt'))
	return [(False, 'move', 't', 'f1.txt'), (False, 'move', 'f1.txt', 'f2.txt'), (False, 'move', 'f2.txt', 't')]

def item_chained_moves(m):
	os.rename(at(m, 'chain1.txt'), at(m, 'chain2.txt'))
	os.rename(at(m, 'chain2.txt'), at(m, 'chain3.txt'))
	return [(False, 'move', 'chain2.txt', 'chain1.txt'), (False, 'move', 'chain3.txt', 'chain2.txt')]

def item_modify_then_delete(m):
	put_text(m, 'q.txt', 'q3')
	os.remove(at(m, 'q.txt'))
	return [(False, 'modify', 'q.txt', None), (False, 'delete', 'q.txt', None)]

def item_folder_chmod(m):
	os.chmod(at(m, 'b'), 0o700)
	return [(True, 'attrib', 'b', None)]

def item_file_to_folder(m):
	os.remove(at(m, 'r.txt'))
	os.mkdir(at(m, 'r.txt'))
	put_text(m, 'r.txt/in.txt', 'rin')
	return [(False, 'delete', 'r.txt', None), (True, 'create', 'r.txt', None)]

def item_folder_to_file(m):
	shutil.rmtree(at(m, 'rr'))
	put_text(m, 'rr', 'rr is a file')
	return [(True, 'delete', 'rr', None), (False, 'create', 'rr', None)]

def item_link_retarget(m):
	os.remove(at(m, 'lnk'))
	os.symlink('b/y.txt', at(m, 'lnk'))
	return [(False, 'delete', 'lnk', None), (False, 'create', 'lnk', None)]

def item_attrib(m):
	os.chmod(at(m, 'top.txt'), 0o600)
	return [(False, 'attrib', 'top.txt', None)]

def item_folder_over_folder(m):
	os.remove(at(m, 'w/old.txt'))
	put_text(m, f'w/x{UNREADABLE}', 'b3')
	put_text(m, f'w/fresh{UNREADABLE}', 'f3')
	put_text(m, 'w/sub/s.txt', 's3')
	put_text(m, 'w/new.txt', 'wn')
	return [(True, 'create', 'w', None)]

def item_odd_names(m):
	put_text(m, BAD_NAME, 'bad name')
	put_text(m, NEWLINE_NAME, 'newline name')
	return [(False, 'create', BAD_NAME, None), (False, 'create', NEWLINE_NAME, None)]


ITEMS = {function.__name__[len('item_'):]: function for function in (item_create, item_modify, item_modify_twice, item_three_levels_deep, item_delete,
	item_folder_delete, item_move_out_then_delete, item_move_then_changes, item_folder_swap, item_file_swap, item_chained_moves, item_modify_then_delete,
	item_folder_chmod, item_file_to_folder, item_folder_to_file, item_link_retarget, item_attrib, item_folder_over_folder, item_odd_names)}
each_item = pytest.mark.parametrize('item', ITEMS)


@pytest.fixture
def r_job(tmp_path):
	return create_job(str(tmp_path))


@pytest.fixture
def copies_fail(monkeypatch):
	'''Call it once the base is built: a copy of a name ending UNREADABLE fails from then on, as cp fails on a file it may not read (root reads any file).'''
	return lambda: monkeypatch.setattr(rv, 'copy_command', failing_copy_command(rv.copy_command))


@pytest.fixture
def run_item(r_job, copies_fail):
	def run(item, **options):
		'''The vault's three versions, then the item alone as version 3; {version number: what it must hold}.'''
		expected = build_base(r_job, **KEPT, **options)
		copies_fail()
		events = ITEMS[item](r_job.monitor)
		expected[3] = expected_of(snapshot_tree(r_job.monitor), expected[2])
		backup_events(r_job, events, **KEPT, **options)
		return expected
	return run


def folder_of(job, number):
	return next(name for name in os.listdir(job.job_vault) if version_number(name) == number)


def take_wrong():
	'''What the view plugin found, taken out, for a test that broke a version on purpose.'''
	wrong = list(view_truth.WRONG)
	view_truth.WRONG.clear()
	return wrong


# --- the layout ---

def test_a_batch_on_one_disk_does_none_of_the_pools_work(r_job, copies_fail, monkeypatch):
	# the ops a pool records first, and the exact link counts it needs, are not made where an lstat does: a live job pays for them on every batch.
	# the batch keeps a file about to be copied over by a hard link, which counts its inode from the link count
	build_base(r_job, **KEPT)
	copies_fail()
	events = ITEMS['modify'](r_job.monitor) + ITEMS['move_then_changes'](r_job.monitor)
	def never(name):
		def fail(*args, **kwargs):
			pytest.fail(f'{name} was called in a batch on one disk')
		monkeypatch.setattr(rv, name, fail)
	for name in ('replay_ops', 'settle_ops', 'links_now'):
		never(name)
	# as the daemon runs it: the scan was done at the start
	manifest = rv.VaultManifest(r_job.job_vault)
	info = rv.get_vault_info(r_job.job_vault, manifest=manifest)
	asked = []
	real = rv.pool_state
	monkeypatch.setattr(rv, 'pool_state', lambda *args, **kwargs: asked.append(args) or real(*args, **kwargs))
	raw = raw_events(r_job.monitor, events)
	_, manifest, committed = rv.do_backup(rv.change_events_to_backup_entries(deque(raw), r_job.monitor), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault,
		vaultInfo=info, manifest=manifest, touched=rv.touched_scopes(raw, r_job.monitor), matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True
	# the guard's two paths, and no more: the writer takes the guard's answer
	assert len(asked) <= 2, asked


def test_a_writer_given_whether_the_vault_is_on_a_pool_does_not_ask(tmp_path, monkeypatch):
	job_vault, newest = a_vault_in(tmp_path)
	monkeypatch.setattr(rv, 'pool_state', lambda *args, **kwargs: pytest.fail('asked whether the vault is on a pool'))
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, 'V2--2021-01-02_00-00-00_-0800'), pooled=False)
	assert writer.two_renames is False
	other = rv.TreeWriter(writer.tree, previous=writer.previous, job_vault=job_vault, pooled=True)
	assert other.two_renames is True


def a_vault_in(tmp_path):
	job_vault = tmp_path / 'vault'
	newest = job_vault / 'V1--2021-01-01_00-00-00_-0800'
	newest.mkdir(parents=True)
	(newest / 'f').write_text('x')
	return str(job_vault), str(newest)


def test_a_new_vault_is_r(tmp_path):
	job = create_job(str(tmp_path))
	put_text(job.monitor, 'a', 'a')
	run_backup(job)
	put_text(job.monitor, 'a', 'b')
	run_backup(job)
	assert os.path.isdir(os.path.join(job.job_vault, rv.STAGING_NAME))
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.layout() == 'r'
	manifest.close()
	assert os.path.islink(os.path.join(job.job_vault, folder_of(job, 1), 'a')) is False
	assert view_truth.TOTALS is not None


def test_v0_makes_staging_and_records_the_layout_in_its_commit(r_job):
	put_text(r_job.monitor, 'a/b', 'x')
	run_backup(r_job)
	assert os.path.isdir(os.path.join(r_job.job_vault, rv.STAGING_NAME))
	manifest = rv.VaultManifest(r_job.job_vault)
	assert manifest.layout() == 'r'
	manifest.close()
	assert check_vault(r_job.job_vault, {0: snapshot_tree(r_job.monitor)}, set()) == []


def test_v0_on_r_is_a_complete_copy(r_job):
	put_text(r_job.monitor, 'a/b', 'x')
	run_backup(r_job)
	assert check_vault(r_job.job_vault, {0: snapshot_tree(r_job.monitor)}, set()) == []
	assert not os.path.islink(os.path.join(r_job.job_vault, folder_of(r_job, 0), 'a', 'b'))


def test_a_lost_manifest_on_r_lists_the_tree_before_the_hand_over(r_job):
	# the loss is followed by the full comparison every attempt starts with, which lists the tree into the manifest while it still has the
	# newest version's name, finds the change and hands the tree over (a batch with entries never comes first over a lost manifest)
	expected = build_base(r_job, **KEPT)
	os.remove(os.path.join(r_job.job_vault, '.reverberator_manifest.sqlite'))
	item_modify(r_job.monitor)
	expected[3] = snapshot_tree(r_job.monitor)
	run_backup(r_job, **{**OPTIONS, **KEPT})
	assert check_vault(r_job.job_vault, expected, set()) == []
	manifest = rv.VaultManifest(r_job.job_vault)
	# the layout a lost database lacks is written by the batch's commit since round 0.56 (spec 1.2), as no conversion sets it
	assert manifest.layout() == 'r' and manifest.lookup('b/y.txt') is not None
	manifest.close()


def test_an_attempt_in_the_same_second_changes_nothing(r_job, monkeypatch):
	expected = build_base(r_job, **KEPT)
	item_modify(r_job.monitor)
	taken = []
	real = rv.hand_over
	def taken_folder(job_vault, newest, new, *rest):
		os.mkdir(new)
		taken.append(new)
		return real(job_vault, newest, new, *rest)
	monkeypatch.setattr(rv, 'hand_over', taken_folder)
	_, manifest, committed = rv.do_backup(rv.OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, **{**OPTIONS, **KEPT})
	assert committed is False and taken
	assert not manifest.in_transaction
	manifest.close()
	os.rmdir(taken[0])
	assert check_vault(r_job.job_vault, expected, set()) == []


# --- every item alone ---

@each_item
def test_an_item_leaves_every_version_exact(r_job, run_item, item):
	expected = run_item(item)
	assert check_vault(r_job.job_vault, expected, set()) == []


@each_item
def test_the_newest_version_holds_no_daemon_link(r_job, run_item, item):
	run_item(item)
	name = folder_of(r_job, 3)
	top = os.path.join(r_job.job_vault, name)
	found = []
	for folder, folders, files in os.walk(top):
		for entry in folders + files:
			path = os.path.join(folder, entry)
			if os.path.islink(path) and linked_place(name, os.path.relpath(path, top), os.readlink(path)) is not None:
				found.append(path)
	assert found == []


@each_item
def test_an_older_version_holds_forward_links_where_nothing_changed(r_job, run_item, item):
	expected = run_item(item)
	older, newer = folder_of(r_job, 2), folder_of(r_job, 3)
	for name in sorted(n for n in os.listdir(os.path.join(r_job.job_vault, older))):
		entries = lambda view: sorted((rel, entry) for rel, entry in view.items() if rel == name or rel.startswith(name + '/'))
		if entries(expected[2]) == entries(expected[3]):
			path = os.path.join(r_job.job_vault, older, name)
			assert os.readlink(path) == forward_text(name, newer), name


def test_a_folder_changed_deep_is_unfolded_only_on_the_way_there(r_job, run_item):
	run_item('three_levels_deep')
	older, newer = folder_of(r_job, 2), folder_of(r_job, 3)
	top = os.path.join(r_job.job_vault, older)
	for rel in ('g', 'g/h', 'g/h/i'):
		assert not os.path.islink(os.path.join(top, rel)) and os.path.isdir(os.path.join(top, rel))
	for rel in ('g/top.txt', 'g/up', 'g/h/other.txt'):
		assert os.readlink(os.path.join(top, rel)) == forward_text(rel, newer), rel
	with open(os.path.join(top, 'g/h/i/j.txt')) as f:
		assert f.read() == 'j0'
	with open(os.path.join(top, 'g/h/i/gone.txt')) as f:
		assert f.read() == 'gone0'


def test_a_failed_copy_keeps_the_last_copy_in_both_versions(r_job, run_item):
	expected = run_item('folder_over_folder')
	assert check_vault(r_job.job_vault, expected, set()) == []
	rel = f'w/x{UNREADABLE}'
	older = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), rel))
	newer = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), rel))
	assert (older.st_dev, older.st_ino) == (newer.st_dev, newer.st_ino) and not os.path.islink(os.path.join(r_job.job_vault, folder_of(r_job, 2), rel))
	with open(os.path.join(r_job.job_vault, folder_of(r_job, 3), rel)) as f:
		assert f.read() == 'b0'
	# one never copied is in no version
	assert not os.path.lexists(os.path.join(r_job.job_vault, folder_of(r_job, 3), f'w/fresh{UNREADABLE}'))


def test_a_non_osa_attrib_records_then_copies(r_job, run_item):
	expected = run_item('attrib')
	assert check_vault(r_job.job_vault, expected, set()) == []
	older = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'top.txt'))
	newer = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'top.txt'))
	assert older.st_ino != newer.st_ino
	assert (older.st_mode & 0o777, newer.st_mode & 0o777) == (expected[2]['top.txt'].mode, 0o600)


def test_an_osa_attrib_changes_the_shared_inode_in_place(r_job):
	build_base(r_job, **KEPT, only_sync_attributes=True)
	inode = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'top.txt')).st_ino
	events = item_attrib(r_job.monitor)
	backup_events(r_job, events, **KEPT, only_sync_attributes=True)
	older, newer = folder_of(r_job, 2), folder_of(r_job, 3)
	assert os.lstat(os.path.join(r_job.job_vault, newer, 'top.txt')).st_ino == inode
	assert os.readlink(os.path.join(r_job.job_vault, older, 'top.txt')) == forward_text('top.txt', newer)
	assert read_view(r_job.job_vault, older)['top.txt'].mode == 0o600


def test_a_folder_attrib_makes_the_folder_real(r_job, run_item):
	expected = run_item('folder_chmod')
	older, newer = folder_of(r_job, 2), folder_of(r_job, 3)
	path = os.path.join(r_job.job_vault, older, 'b')
	assert not os.path.islink(path) and os.lstat(path).st_mode & 0o777 == expected[2]['b'].mode != 0o700
	assert os.lstat(os.path.join(r_job.job_vault, newer, 'b')).st_mode & 0o777 == 0o700
	assert os.readlink(os.path.join(path, 'y.txt')) == forward_text('b/y.txt', newer)


@pytest.mark.parametrize('only_sync_attributes', [True, False], ids=['osa', 'no_osa'])
def test_the_whole_mixed_batch_is_exact(r_job, copies_fail, only_sync_attributes):
	options = dict(KEPT, only_sync_attributes=only_sync_attributes)
	expected = build_base(r_job, **options)
	copies_fail()
	apply_batch3(r_job)
	expected[3] = expected_of(snapshot_tree(r_job.monitor), expected[2])
	entries, touched = batch3_of(r_job)
	_, manifest, committed = rv.do_backup(entries, job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, touched=touched,
		matched_since=rv.time.time_ns(), **{**OPTIONS, **options})
	manifest.close()
	assert committed is True
	# spec section 2.4: under Only Sync Attributes the versions sharing a file show its new attributes
	assert check_vault(r_job.job_vault, expected, set(), free_file_meta=only_sync_attributes) == []
	# the newest version is the monitored tree, whatever else
	view = read_view(r_job.job_vault, folder_of(r_job, 3))
	assert sorted(rel for rel in view if view[rel] != expected[3].get(rel)) == []


# --- the two rules the prototype left open ---

def test_a_file_removed_by_hand_then_copied_again_reads_missing_in_the_older_versions(r_job):
	build_base(r_job, **KEPT)
	newest = os.path.join(r_job.job_vault, folder_of(r_job, 2))
	# one at the top, whose forward link stands in an older version, and one in a folder an older version forwards
	os.remove(os.path.join(newest, 'top.txt'))
	os.remove(os.path.join(newest, 'c/z.txt'))
	before = {number: read_view(r_job.job_vault, folder_of(r_job, number)) for number in (0, 1, 2)}
	put_text(r_job.monitor, 'top.txt', 'again')
	put_text(r_job.monitor, 'c/z.txt', 'again')
	backup_events(r_job, [(False, 'modify', 'top.txt', None), (False, 'modify', 'c/z.txt', None)], **KEPT)
	for number in (1, 2):
		view = read_view(r_job.job_vault, folder_of(r_job, number))
		for rel in ('top.txt', 'c/z.txt'):
			assert rel not in view or view[rel].kind == 'dangling', (number, rel)
		assert {rel: entry for rel, entry in view.items() if entry.kind != 'dangling'} == {rel: entry for rel, entry in before[number].items() if entry.kind != 'dangling'}
	assert read_view(r_job.job_vault, folder_of(r_job, 0))['top.txt'].kind == 'f'
	with open(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'top.txt')) as f:
		assert f.read() == 'again'


def removed_after_the_hand_over(monkeypatch, *rels):
	'''A hand removes rels from the tree just after the hand-over, so the previous version's links to them lead nowhere.'''
	real = rv.hand_over
	def removing(job_vault, newest, new, *rest):
		writer = real(job_vault, newest, new, *rest)
		for rel in rels:
			path = os.path.join(new, rel)
			shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
		return writer
	monkeypatch.setattr(rv, 'hand_over', removing)


def test_a_forward_link_whose_entry_is_gone_goes_with_a_warning_and_the_job_goes_on(r_job, monkeypatch, capsys):
	build_base(r_job, **KEPT)
	removed_after_the_hand_over(monkeypatch, 'top.txt', 'c')
	put_text(r_job.monitor, 'top.txt', 'again')
	put_text(r_job.monitor, 'c/z.txt', 'again')
	backup_events(r_job, [(False, 'modify', 'top.txt', None), (True, 'create', 'c', None)], **KEPT)
	# the plugin sees the hand's removal as what it is: version 2 lost those paths, and only those
	wrong = take_wrong()
	assert wrong and all("'top.txt'" in line or "'c" in line for line in wrong)
	view = read_view(r_job.job_vault, folder_of(r_job, 2))
	assert 'top.txt' not in view and 'c' not in view
	# never the new copy, in any older version
	for number in (0, 1):
		older = read_view(r_job.job_vault, folder_of(r_job, number))
		assert older.get('top.txt') is None or older['top.txt'].data != snapshot_tree(r_job.monitor)['top.txt'].data
		assert older.get('c/z.txt') is None or older['c/z.txt'].data != snapshot_tree(r_job.monitor)['c/z.txt'].data
	newest = read_view(r_job.job_vault, folder_of(r_job, 3))
	assert sorted(rel for rel, entry in snapshot_tree(r_job.monitor).items() if rel and newest.get(rel) != entry) == []
	assert os.path.join(folder_of(r_job, 2), 'top.txt') in capsys.readouterr().out


def test_a_forward_link_whose_entry_is_gone_fails_the_attempt_on_a_pool(r_job, monkeypatch):
	build_base(r_job, **KEPT)
	real = rv.hand_over
	def removing(job_vault, newest, new, *rest):
		writer = real(job_vault, newest, new, *rest)
		os.remove(os.path.join(new, 'top.txt'))
		monkeypatch.setattr(rv, 'pool_state', lambda *args, **kwargs: object())
		return writer
	monkeypatch.setattr(rv, 'hand_over', removing)
	put_text(r_job.monitor, 'top.txt', 'again')
	with pytest.raises(rv.JobFailure, match='top.txt'):
		backup_events(r_job, [(False, 'modify', 'top.txt', None)], **KEPT)
	take_wrong()


def test_a_moved_file_with_new_attributes_keeps_version_n_without_osa(r_job):
	expected = build_base(r_job, **KEPT)
	os.rename(at(r_job.monitor, 'q.txt'), at(r_job.monitor, 'b/q.txt'))
	os.chmod(at(r_job.monitor, 'b/q.txt'), 0o600)
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'move', 'b/q.txt', 'q.txt'), (False, 'attrib', 'b/q.txt', None)], **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []
	older = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'q.txt'))
	newer = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'b/q.txt'))
	assert older.st_mode & 0o777 == expected[2]['q.txt'].mode != 0o600
	assert older.st_ino != newer.st_ino and newer.st_mode & 0o777 == 0o600


@pytest.mark.parametrize('only_sync_attributes', [True, False], ids=['osa', 'no_osa'])
def test_a_move_takes_its_attributes_with_no_verification_to_find_them(r_job, only_sync_attributes):
	# a do_backup with no touched scopes: the replay's own step is all there is
	options = dict(KEPT, only_sync_attributes=only_sync_attributes)
	expected = build_base(r_job, **options)
	os.rename(at(r_job.monitor, 'q.txt'), at(r_job.monitor, 'b/q.txt'))
	os.chmod(at(r_job.monitor, 'b/q.txt'), 0o600)
	expected[3] = snapshot_tree(r_job.monitor)
	entries = rv.OrderedDict([event_entry(r_job, 'b/q.txt', 'move', 'q.txt')])
	run_backup(r_job, entries, **{**OPTIONS, **options})
	assert check_vault(r_job.job_vault, expected, set(), free_file_meta=only_sync_attributes) == []
	older = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'q.txt'))
	newer = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'b/q.txt'))
	assert newer.st_mode & 0o777 == 0o600 and (older.st_ino == newer.st_ino) == only_sync_attributes


def test_a_moved_file_with_a_new_xattr_keeps_version_n_without_osa(r_job):
	expected = build_base(r_job, **KEPT)
	os.rename(at(r_job.monitor, 'q.txt'), at(r_job.monitor, 'b/q.txt'))
	os.setxattr(at(r_job.monitor, 'b/q.txt'), 'user.tag', b'new')
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'move', 'b/q.txt', 'q.txt')], **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_moved_file_with_new_attributes_stays_shared_under_osa(r_job):
	options = dict(KEPT, only_sync_attributes=True)
	expected = build_base(r_job, **options)
	os.rename(at(r_job.monitor, 'q.txt'), at(r_job.monitor, 'b/q.txt'))
	os.chmod(at(r_job.monitor, 'b/q.txt'), 0o600)
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'move', 'b/q.txt', 'q.txt'), (False, 'attrib', 'b/q.txt', None)], **options)
	assert check_vault(r_job.job_vault, expected, set(), free_file_meta=True) == []
	older = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'q.txt'))
	newer = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'b/q.txt'))
	assert older.st_ino == newer.st_ino and newer.st_mode & 0o777 == 0o600


def test_a_moved_file_with_the_same_attributes_stays_shared_without_osa(r_job):
	expected = build_base(r_job, **KEPT)
	os.rename(at(r_job.monitor, 'q.txt'), at(r_job.monitor, 'b/q.txt'))
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'move', 'b/q.txt', 'q.txt')], **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []
	older = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'q.txt'))
	newer = os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'b/q.txt'))
	# no second copy of the bytes for a move
	assert older.st_ino == newer.st_ino


@pytest.mark.parametrize('with_attrib_event', [True, False], ids=['event', 'found_by_verification'])
def test_a_moved_folders_file_with_new_attributes_keeps_version_n_without_osa(r_job, with_attrib_event):
	expected = build_base(r_job, **KEPT)
	os.rename(at(r_job.monitor, 'd'), at(r_job.monitor, 'e'))
	os.chmod(at(r_job.monitor, 'e/g'), 0o600)
	expected[3] = snapshot_tree(r_job.monitor)
	events = [(True, 'move', 'e', 'd')] + ([(False, 'attrib', 'e/g', None)] if with_attrib_event else [])
	backup_events(r_job, events, **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []
	assert expected[2]['d/g'].mode != 0o600
	assert os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'd/g')).st_mode & 0o777 == expected[2]['d/g'].mode


def test_a_moved_folders_xattr_change_keeps_version_n_without_osa(r_job):
	expected = build_base(r_job, **KEPT)
	os.rename(at(r_job.monitor, 'd'), at(r_job.monitor, 'e'))
	os.setxattr(at(r_job.monitor, 'e/g'), 'user.tag', b'new')
	os.setxattr(at(r_job.monitor, 'e'), 'user.folder', b'new')
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(True, 'move', 'e', 'd')], **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_moved_user_link_with_a_new_owner_keeps_version_n_without_osa(r_job):
	expected = build_base(r_job, **KEPT)
	os.rename(at(r_job.monitor, 'lnk'), at(r_job.monitor, 'b/lnk'))
	os.lchown(at(r_job.monitor, 'b/lnk'), 1234, 1235)
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'move', 'b/lnk', 'lnk')], **KEPT)
	assert check_vault(r_job.job_vault, expected, set()) == []


def test_a_moved_user_link_with_a_new_owner_stays_shared_under_osa(r_job):
	options = dict(KEPT, only_sync_attributes=True)
	expected = build_base(r_job, **options)
	os.rename(at(r_job.monitor, 'lnk'), at(r_job.monitor, 'b/lnk'))
	os.lchown(at(r_job.monitor, 'b/lnk'), 1234, 1235)
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'move', 'b/lnk', 'lnk')], **options)
	assert check_vault(r_job.job_vault, expected, set(), free_file_meta=True) == []
	assert os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'b/lnk')).st_uid == 1234


def test_an_osa_attrib_on_a_user_link_changes_it_in_place(r_job):
	options = dict(KEPT, only_sync_attributes=True)
	expected = build_base(r_job, **options)
	os.lchown(at(r_job.monitor, 'lnk'), 1234, 1235)
	expected[3] = snapshot_tree(r_job.monitor)
	backup_events(r_job, [(False, 'attrib', 'lnk', None)], **options)
	assert check_vault(r_job.job_vault, expected, set(), free_file_meta=True) == []
	assert os.lstat(os.path.join(r_job.job_vault, folder_of(r_job, 3), 'lnk')).st_uid == 1234
	assert os.path.islink(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'lnk'))


def test_a_users_link_in_the_tree_is_read_as_a_link_whatever_its_text_says(tmp_path):
	# the same shape as a 0.54 chain link, whose version is there: on R nothing in the tree is the daemon's
	stamp = '2021-01-01_00-00-00_-0800'
	job_vault = tmp_path / 'job'
	tree = job_vault / f'V2--{stamp}'
	(job_vault / f'V1--{stamp}').mkdir(parents=True)
	tree.mkdir()
	(job_vault / f'V1--{stamp}' / 'a').write_text('old')
	os.symlink(f'../V1--{stamp}/a', tree / 'a')
	record = rv.read_vault_record(str(tree), 'a')
	assert (record.kind, record.link) == ('l', f'../V1--{stamp}/a')


def test_a_verification_reads_the_tree_with_no_daemon_link(r_job):
	# compare_scopes() and record_dirty_entries() take the layout from the manifest, in the batch's own transaction
	build_base(r_job, **KEPT)
	put_text(r_job.monitor, 'top.txt', 't3')
	backup_events(r_job, [(False, 'modify', 'top.txt', None)], **KEPT)
	manifest = rv.VaultManifest(r_job.job_vault)
	record = manifest.lookup('top.txt')
	link = manifest.lookup('lnk')
	manifest.close()
	assert record.kind == 'f' and (link.kind, link.link) == ('l', 'a/x.txt')


# --- the oracle catches what it must ---

def test_the_old_whole_folder_swap_fails_the_oracle(r_job, run_item, monkeypatch):
	# spec section 2.2's old rule: a folder created over a folder swapped the whole folder into the previous version
	def whole_swap(self, rel, errors=None):
		if self.previous is not None:
			self.record(rel, False)
		return rv.make_real_folder(self.path(rel))
	monkeypatch.setattr(rv.TreeWriter, 'make_folder', whole_swap)
	expected = run_item('folder_over_folder')
	assert check_vault(r_job.job_vault, expected, set()) != []


def test_a_missing_deep_unfold_fails_the_oracle(r_job, run_item, monkeypatch):
	real = rv.TreeWriter.ensure_real
	# only the first level is unfolded, so a record two levels down finds nothing to do
	monkeypatch.setattr(rv.TreeWriter, 'ensure_real', lambda self, folder: real(self, folder) if folder.count('/') < 1 else False)
	expected = run_item('three_levels_deep')
	assert check_vault(r_job.job_vault, expected, set()) != []
	# and the plugin reads the same version as broken, in the same batch
	assert any('g/h/i/j.txt' in line for line in take_wrong())


# --- the entries a backup leaves alone, and the attributes of a user's link ---

def without(view, *prefixes):
	'''view without the entries at or under the rels (folders without their /).'''
	return {rel: entry for rel, entry in view.items() if not any(rel == prefix or rel.startswith(prefix + '/') for prefix in prefixes)}


def test_a_skip_list_leaves_its_entries_out_of_the_newest_version_and_in_the_older(r_job):
	for rel, text in (('a.txt', 'a0'), ('cache/x.bin', 'x'), ('cache/deep/y.bin', 'y'), ('noise.log', 'n'), ('sub/b.txt', 'b0'), ('sub/keep.log', 'k')):
		put_text(r_job.monitor, rel, text)
	first = snapshot_tree(r_job.monitor)
	run_backup(r_job, only_sync_attributes=False, **KEPT)
	# a list the vault has not met: a full comparison finds what it holds of the list's paths, and the next version leaves them out
	put_text(r_job.monitor, 'a.txt', 'a1')
	put_text(r_job.monitor, 'noise2.log', 'n2')
	skip_list = rv.SkipList(r_job.monitor, ['cache/', '*.log', '!sub/keep.log'])
	run_backup(r_job, only_sync_attributes=False, skip_list=skip_list, **KEPT)
	second = without(snapshot_tree(r_job.monitor), 'cache', 'noise.log', 'noise2.log')
	assert 'cache' not in second and 'sub/keep.log' in second
	assert check_vault(r_job.job_vault, {0: first, 1: second}, set()) == []
	# and the list holds from then on: a file it skips is not copied, the others are
	put_text(r_job.monitor, 'cache/more.bin', 'm')
	put_text(r_job.monitor, 'sub/b.txt', 'b1')
	run_backup(r_job, only_sync_attributes=False, skip_list=skip_list, **KEPT)
	third = without(snapshot_tree(r_job.monitor), 'cache', 'noise.log', 'noise2.log')
	assert check_vault(r_job.job_vault, {0: first, 1: second, 2: third}, set()) == []


def test_a_paused_inner_mount_keeps_its_last_backed_up_contents_in_the_newest_version(r_job, monkeypatch):
	for rel, text in (('a.txt', 'a0'), ('disk/f.txt', 'f'), ('disk/sub/g.txt', 'g')):
		put_text(r_job.monitor, rel, text)
	def mounted(*rels):
		table = [('/', ('1',))] + [(os.path.join(r_job.monitor, rel.rstrip('/')), (rel,)) for rel in rels]
		monkeypatch.setattr(rv, 'current_mount_table', lambda: table)
	mounted('disk/')
	before = snapshot_tree(r_job.monitor)
	run_backup(r_job, only_sync_attributes=False, **KEPT)
	# the disk goes: its mount point looks like an empty folder, and the vault keeps what it held of it
	shutil.rmtree(at(r_job.monitor, 'disk'))
	os.mkdir(at(r_job.monitor, 'disk'))
	mounted()
	put_text(r_job.monitor, 'a.txt', 'a1')
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault,
		only_sync_attributes=False, keep_n_versions=0, backup_size_limit='0')
	try:
		assert committed is True and manifest.inner_mounts == ['disk/']
	finally:
		manifest.close()
	paused = {rel: entry for rel, entry in before.items() if rel == 'disk' or rel.startswith('disk/')}
	after = {**without(snapshot_tree(r_job.monitor), 'disk'), **paused}
	assert check_vault(r_job.job_vault, {0: before, 1: after}, set()) == []
	# the disk is back, with another file: the next version holds what it holds
	put_text(r_job.monitor, 'disk/h.txt', 'h')
	mounted('disk/')
	run_backup(r_job, only_sync_attributes=False, **KEPT)
	third = snapshot_tree(r_job.monitor)
	assert check_vault(r_job.job_vault, {0: before, 1: after, 2: third}, set(), folder_times=False) == []


def test_the_attributes_of_a_users_link_go_on_the_link_itself_in_the_tree(r_job, monkeypatch):
	# Only Sync Attributes: a file's attributes go on the end of its chain, and in the tree of design R there is no chain: a link is a user's,
	# also one whose text has the form of 0.54's chain link to the version before the one being made (../<that version>/<its own path>), held with ./ before it. To have
	# the name of a version before it is made, every version folder gets the same time in its name; the vault is looked at by hand
	monkeypatch.setattr(rv, 'VAULT_TIMESTAMP_FORMAT', '2030-01-01_00-00-00_-0800')
	rv.is_version_folder_name.cache_clear()
	try:
		build_base(r_job, only_sync_attributes=True, **KEPT)
		link = at(r_job.monitor, 'ulink')
		text = '../V3--2030-01-01_00-00-00_-0800/ulink'
		os.symlink(text, link)
		backup_events(r_job, [(False, 'create', 'ulink', None)], only_sync_attributes=True, **KEPT)
		os.chown(link, 1234, 1235, follow_symlinks=False)
		os.utime(link, ns=(5 * 10 ** 18, 5 * 10 ** 18), follow_symlinks=False)
		backup_events(r_job, [(False, 'attrib', 'ulink', None)], only_sync_attributes=True, **KEPT)
		path = os.path.join(r_job.job_vault, folder_of(r_job, 4), 'ulink')
		st = os.lstat(path)
		assert (stat.S_ISLNK(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns, os.readlink(path)) == (True, 1234, 1235, 5 * 10 ** 18, './' + text)
	finally:
		take_wrong()
		rv.is_version_folder_name.cache_clear()


def test_a_users_link_with_the_text_of_a_daemon_link_is_no_daemon_link_in_the_newest_version(r_job):
	# the newest version holds it with ./ before it, which the oracle reads as the link the monitored tree holds. One held with the text alone is what the oracle flags
	put_text(r_job.monitor, 'a', 'a')
	text = '../V1--2030-01-01_00-00-00_-0800/ulink'
	os.symlink(text, at(r_job.monitor, 'ulink'))
	expected = {0: snapshot_tree(r_job.monitor)}
	run_backup(r_job, only_sync_attributes=False, **KEPT)
	def said():
		return [line.partition(': ') for line in check_vault(r_job.job_vault, expected, set()) if "'ulink'" in line]
	held = os.path.join(r_job.job_vault, folder_of(r_job, 0), 'ulink')
	assert said() == [] and os.readlink(held) == './' + text
	os.unlink(held)
	os.symlink(text, held)
	assert ("V0:'ulink'", ': ', 'a daemon link in the newest version of a design R vault') in said()


# --- the plugin ---

def test_a_tree_of_the_users_own_vault_is_backed_up_as_it_is(r_job, capsys):
	# a vault the user keeps in the monitored tree: V1's a/x has the form of a 0.54 chain link, and on R it is only a user's link
	stamp = '2020-01-01_00-00-00_-0800'
	text = f'../../V0--{stamp}/a/x'
	put_text(r_job.monitor, f'inner/job/V0--{stamp}/a/x', 'x')
	os.makedirs(f'{r_job.monitor}/inner/job/V1--{stamp}/a')
	os.symlink(text, f'{r_job.monitor}/inner/job/V1--{stamp}/a/x')
	assert len(run_backup(r_job)) == 1
	# nothing changed, so the comparisons read the user's link back as a link and commit nothing
	assert len(run_backup(r_job)) == 1
	assert 'Cannot read' not in capsys.readouterr().out
	assert os.readlink(os.path.join(rv.list_versions(r_job.job_vault)[-1].path, f'inner/job/V1--{stamp}/a/x')) == './' + text


def test_a_054_vault_gets_no_batch(tmp_path):
	# one that showed only after the attempt's scan: since round 0.56 do_backup()'s own open of the database refuses it first, with the
	# refusal's text (spec 1.1). Two versions of 0.54.1, made by hand (tests/test_r_scan.py), so V1 holds a chain link back to V0's a/x.
	# (It also claimed the version-view plugin read nothing of it: that held by the staging gate of checking_do_backup() alone, which
	# returns before any read when the vault has no staging folder, as a hand-made 0.54 vault has none, whatever the refusal: final review, t32-1)
	job = create_job(str(tmp_path))
	rel, v1 = hand_made_054(job)
	put_text(job.monitor, 'a', 'c')
	before = sorted(os.listdir(job.job_vault))
	with pytest.raises(rv.VaultScanError) as refused:
		run_backup(job)
	assert refused.value.reason == not_on_r(job.job_vault, rel, v1)
	assert sorted(os.listdir(job.job_vault)) == before


def test_the_plugin_reads_the_versions_of_an_r_vault(r_job, monkeypatch):
	build_base(r_job, **KEPT)
	read = []
	real = view_truth.read_view
	monkeypatch.setattr(view_truth, 'read_view', lambda job_vault, name, **kwargs: read.append(name) or real(job_vault, name, **kwargs))
	backup_events(r_job, item_modify(r_job.monitor), **KEPT)
	# each of the three, before the batch and after it
	assert sorted(read) == sorted(2 * [folder_of(r_job, number) for number in (0, 1, 2)])


def test_the_plugin_lets_a_dangling_link_go_and_nothing_else(tmp_path):
	job_vault = tmp_path / 'job'
	job_vault.mkdir()
	name = 'V0--x'
	(job_vault / name).mkdir()
	(job_vault / name / 'kept').write_text('a')
	os.symlink('../V1--y/gone', job_vault / name / 'gone')
	held = {}
	before = {name: (read_view(str(job_vault), name, ntfs=held), held)}
	assert before[name][0]['gone'].kind == 'dangling'
	os.remove(job_vault / name / 'gone')
	assert view_truth.differences(str(job_vault), before, False) == []
	(job_vault / name / 'kept').write_text('b')
	assert view_truth.differences(str(job_vault), before, False) != []


@pytest.mark.parametrize('spare', [1, 12, 22])
def test_a_folder_holding_a_path_near_the_limit_moves_as_one_row(r_job, spare):
	# the moved folder's subtree is built in staging, whose own names must be shorter than a version's: a path of 4073 to 4094 bytes
	# fits in a version, and its staging name must not make it too long
	name = 'V0--2026-11-06_04-58-06_-0800'
	rel = 'd/' + long_rel(4095 - len(os.path.join(r_job.job_vault, name, 'd', '')) - spare)
	put_long(r_job.monitor, rel, 'long')
	put_text(r_job.monitor, 'z', 'z')
	run_backup(r_job)
	assert 4073 <= len(os.path.join(r_job.job_vault, name, rel)) <= 4094
	os.rename(at(r_job.monitor, 'd'), at(r_job.monitor, 'e'))
	backup_events(r_job, [(True, 'move', 'e', 'd')], **KEPT)
	versions = rv.list_versions(r_job.job_vault)
	assert [version.number for version in versions] == [0, 1]
	assert [(row.event, row.path) for row in rv.iter_change_list(versions[1].change_list)] == [
		('move', at(r_job.monitor, 'e') + '/')]
	reading = rv.vault_reading(r_job.job_vault)
	for version, long_path in zip(versions, (rel, 'e' + rel[1:])):
		walked = rv.read_walked(r_job.job_vault, version.name, long_path, reading)
		assert (walked.kind, walked.st.st_size) == ('file', 4)


# ---- a commit says its copies are on the disk (spec section 2.6)

@pytest.fixture
def commit_steps(monkeypatch):
	'''
	What a batch does about the disk from its start to its commit point, in order: 'flush' for the sync of flush_copies(), 'sync' for any
	other sync_vault_filesystems() (a comparison no longer syncs), 'list' for the change list and 'commit'.
	'''
	steps = []
	flushing = []
	real_do_backup, real_prepare, real_commit, real_flush = rv.do_backup, rv.prepare_change_list, rv.VaultManifest.commit, rv.flush_copies
	def do_backup(*args, **kwargs):
		steps.clear()
		return real_do_backup(*args, **kwargs)
	def prepare(*args, **kwargs):
		steps.append('list')
		return real_prepare(*args, **kwargs)
	def commit(self, version_path=None):
		if version_path is not None:
			steps.append('commit')
		return real_commit(self, version_path)
	def flush(*args, **kwargs):
		flushing.append(True)
		try:
			return real_flush(*args, **kwargs)
		finally:
			flushing.pop()
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	monkeypatch.setattr(rv, 'prepare_change_list', prepare)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	monkeypatch.setattr(rv, 'flush_copies', flush)
	monkeypatch.setattr(rv, 'sync_vault_filesystems', lambda job_vault, job_name: steps.append('flush' if flushing else 'sync') or {})
	return steps


def chmod_file(m):
	# a mode that differs from the file's own now, whatever the umask made it: a fixed 0o640 is what a new file has under umask 027, and the
	# chmod then changes nothing (the last small pass, a3 t4's outside note)
	os.chmod(at(m, 'top.txt'), a_mode_other_than(at(m, 'top.txt')))
	return [(False, 'attrib', 'top.txt', None)]

def move_file(m):
	os.rename(at(m, 'd/g'), at(m, 'y'))
	return [(False, 'move', 'y', 'd/g')]

def move_folder(m):
	os.rename(at(m, 'a/sub'), at(m, 'e'))
	return [(True, 'move', 'e', 'a/sub')]

def delete_file(m):
	os.remove(at(m, 'c/z.txt'))
	return [(False, 'delete', 'c/z.txt', None)]

def delete_folder(m):
	shutil.rmtree(at(m, 'big'))
	return [(True, 'delete', 'big', None)]

def new_folder(m):
	os.mkdir(at(m, 'empty'))
	return [(True, 'create', 'empty', None)]

def chmod_folder(m):
	os.chmod(at(m, 'b'), 0o700)
	return [(True, 'attrib', 'b', None)]

def create_file(m):
	put_text(m, 'n1.txt', 'n1')
	return [(False, 'create', 'n1.txt', None)]

def create_folder_of_files(m):
	put_text(m, 'newf/a.txt', 'na')
	return [(True, 'create', 'newf', None)]

def modify_file(m):
	put_text(m, 'a/x.txt', 'ax3')
	return [(False, 'modify', 'a/x.txt', None)]

def move_and_modify(m):
	os.rename(at(m, 'a/sub'), at(m, 'e'))
	put_text(m, 'e/m.txt', 'new')
	return [(True, 'move', 'e', 'a/sub'), (False, 'modify', 'e/m.txt', None)]


@pytest.mark.parametrize('item, options', [(create_file, {}), (create_folder_of_files, {}), (modify_file, {}), (chmod_file, {'only_sync_attributes': False})],
	ids=['create', 'folder_of_files', 'modify', 'attrib_copied'])
def test_a_batch_that_copied_flushes_before_its_change_list_and_commit_point(r_job, commit_steps, item, options):
	build_base(r_job, **KEPT)
	backup_events(r_job, item(r_job.monitor), **KEPT, **options)
	assert commit_steps == ['flush', 'list', 'commit']


def test_a_read_back_after_the_last_copy_leaves_the_flush(r_job, commit_steps):
	build_base(r_job, **KEPT)
	# the moved rows carry their records, and the comparison after every copy of the batch is in place syncs nothing: the commit's
	# flush, through the batch's own handles, is what puts its copies on the disk
	backup_events(r_job, move_and_modify(r_job.monitor), **KEPT)
	assert commit_steps == ['flush', 'list', 'commit']
	assert open(at(newest_version(r_job), 'e/m.txt')).read() == 'new'


def test_a_verification_fix_is_a_copy_too(r_job, commit_steps):
	build_base(r_job, **KEPT)
	# the event a batch has is a delete, and what the verification finds beside it is copied
	events = delete_file(r_job.monitor)
	put_text(r_job.monitor, 'a/x.txt', 'not told')
	_, manifest, committed = rv.do_backup(rv.change_events_to_backup_entries(raw_events(r_job.monitor, events), r_job.monitor), job_name=r_job.job_name, monitor_path=r_job.monitor,
		vault_path=r_job.vault, touched=rv.TouchedScopes(['a/'], []), matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	assert committed is True and commit_steps == ['flush', 'list', 'commit']
	assert open(at(newest_version(r_job), 'a/x.txt')).read() == 'not told'


def test_a_first_version_flushes_before_its_commit_point(r_job, commit_steps):
	put_text(r_job.monitor, 'a.txt', 'a')
	run_backup(r_job, OrderedDict(), **KEPT)
	assert commit_steps == ['flush', 'list', 'commit']


def test_a_first_version_of_folders_alone_does_not_flush(r_job, commit_steps):
	os.mkdir(at(r_job.monitor, 'empty'))
	run_backup(r_job, OrderedDict(), **KEPT)
	assert commit_steps == ['list', 'commit']


@pytest.mark.parametrize('item, options', [(move_file, {}), (move_folder, {}), (delete_file, {}), (delete_folder, {}), (new_folder, {}),
	(chmod_folder, {}), (chmod_file, {'only_sync_attributes': True})], ids=['move', 'folder_move', 'delete', 'folder_delete', 'new_folder', 'folder_attrib', 'attrib_in_place'])
def test_a_batch_that_copied_nothing_does_not_flush(r_job, commit_steps, item, options):
	build_base(r_job, **KEPT)
	# a moved row carries its record, which the verification compares, and syncs nothing
	backup_events(r_job, item(r_job.monitor), **KEPT, **options)
	assert commit_steps == ['list', 'commit']


def test_a_copy_that_failed_is_no_copy_to_flush(r_job, commit_steps, monkeypatch):
	build_base(r_job, **KEPT)
	monkeypatch.setattr(rv, 'copy_command', failing_copy_command(rv.copy_command))
	put_text(r_job.monitor, f'never{UNREADABLE}', 'n')
	backup_events(r_job, delete_file(r_job.monitor) + [(False, 'create', f'never{UNREADABLE}', None)], **KEPT)
	assert commit_steps == ['list', 'commit']


def newest_version(job):
	return max((os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name))),
		key=lambda path: version_number(os.path.basename(path)))


def failing_flush(failure):
	'''A sync_vault_filesystems that fails as failure says: an OSError raised, or {disk: its OSError}.'''
	def sync(job_vault, job_name):
		if isinstance(failure, OSError):
			raise failure
		return failure
	return sync


@pytest.mark.parametrize('failure, named', [({'/dev/fake': OSError(errno.EIO, 'input/output error')}, '/dev/fake'), (OSError(errno.EIO, 'input/output error'), 'input/output error')],
	ids=['a_disk_failed', 'the_sync_raised'])
def test_a_failed_flush_commits_nothing(r_job, monkeypatch, failure, named):
	expected = build_base(r_job, **KEPT)
	events = item_create(r_job.monitor) + item_modify(r_job.monitor)
	wanted = snapshot_tree(r_job.monitor)
	lists_before = sorted(name for name in os.listdir(r_job.job_vault) if '--' in name and not os.path.isdir(at(r_job.job_vault, name)))
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'sync_vault_filesystems', failing_flush(failure))
		with pytest.raises(rv.JobFailure) as failed:
			backup_events(r_job, events, **KEPT)
	# the disk first, as a status card cuts a reason short, then what it means for the job and what to do
	reason = failed.value.reason
	assert 0 <= reason.index(named) < reason.index('no version of this job') < reason.index('look at')
	# nothing names the new version: no record, no link, no list, placed or private
	assert sorted(name for name in os.listdir(r_job.job_vault) if '--' in name and not os.path.isdir(at(r_job.job_vault, name))) == lists_before
	assert not [name for name in os.listdir(r_job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	assert version_number(os.readlink(at(r_job.job_vault, 'current_version'))) == 2
	# the tree stays and the next attempt rolls it forward, every version reading right
	assert version_number(os.path.basename(newest_version(r_job))) == 3
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(job_vault) or [])
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	manifest.close()
	# the cut batch's copies were all there, and it flushes them all the same: nothing tells they are on the disk
	assert committed is True and flushes == [r_job.job_vault]
	assert check_vault(r_job.job_vault, {**expected, 3: wanted}, set()) == []


def test_a_roll_forward_copies_the_cut_batchs_copy_again_and_flushes_before_its_commit_point(r_job, commit_steps, monkeypatch):
	# an attribute change with Only Sync Attributes off copies a file whose content is as its row says, recording the file first. the
	# batch's flush fails, and nothing says its copy is on the disk: the roll-forward copies it again, never reading it back, and its
	# commit's flush puts that copy on the disk
	options = {'only_sync_attributes': False}
	expected = build_base(r_job, **KEPT)
	events = chmod_file(r_job.monitor)
	wanted = snapshot_tree(r_job.monitor)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'sync_vault_filesystems', failing_flush({'/dev/fake': OSError(errno.EIO, 'input/output error')}))
		with pytest.raises(rv.JobFailure):
			backup_events(r_job, events, **KEPT, **options)
	assert version_number(os.path.basename(newest_version(r_job))) == 3
	copies = []
	real_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: copies.append(source) or real_command(source, dest))
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=r_job.job_name, monitor_path=r_job.monitor, vault_path=r_job.vault, matched_since=time.time_ns(), **{**OPTIONS, **KEPT, **options})
	manifest.close()
	assert committed is True and commit_steps == ['flush', 'list', 'commit'] and at(r_job.monitor, 'top.txt') in copies
	assert check_vault(r_job.job_vault, {**expected, 3: wanted}, set()) == []


def test_a_failed_flush_of_a_first_version_commits_nothing(r_job, root_records, monkeypatch):
	put_text(r_job.monitor, 'a.txt', 'a')
	wanted = snapshot_tree(r_job.monitor)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'sync_vault_filesystems', failing_flush({'/dev/fake': OSError(errno.EIO, 'input/output error')}))
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(r_job, OrderedDict(), **KEPT)
	assert 0 <= failed.value.reason.index('/dev/fake') < failed.value.reason.index('no version of this job') < failed.value.reason.index('look at')
	# FAILS on a draft of round 0.56.4: no version is before a first one, whose folder the next scan removes, so the line does not say to keep it
	assert rv.KEEP_CUT_FOLDER not in failed.value.reason
	run_backup(r_job, OrderedDict(), **KEPT)
	assert check_vault(r_job.job_vault, {version_number(os.path.basename(newest_version(r_job))): wanted}, set()) == []
	# from the second version on the line says to keep the folder: the version before can lead into it
	put_text(r_job.monitor, 'b.txt', 'b')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'sync_vault_filesystems', failing_flush({'/dev/fake': OSError(errno.EIO, 'input/output error')}))
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(r_job, OrderedDict(), **KEPT)
	assert failed.value.reason.endswith(rv.KEEP_CUT_FOLDER), failed.value.reason


# ---- a record made by a copy, where hard links are refused, is a copy not yet flushed

@pytest.fixture
def no_hard_links(monkeypatch):
	'''os.link refused with EMLINK, as a filesystem that cannot link answers it; the vault is on one filesystem and not a pool.'''
	def refuse(*args, **kwargs):
		raise OSError(errno.EMLINK, os.strerror(errno.EMLINK))
	monkeypatch.setattr(os, 'link', refuse)


@pytest.fixture
def new_copies_fail(monkeypatch):
	'''A copy written under a partial name fails as cp fails on a file it may not read, so a replaced file's old content is all the batch kept.'''
	real = rv.copy_command
	def command(source_path, dest_path):
		if dest_path.endswith(rv.PARTIAL_COPY_SUFFIX):
			return ['sh', '-c', 'printf "%s\\n" "$1" >&2; exit 1', 'sh', f"cp: cannot open '{source_path}' for reading: Permission denied"]
		return real(source_path, dest_path)
	return lambda: monkeypatch.setattr(rv, 'copy_command', command)


def test_a_record_made_by_a_copy_is_flushed_before_the_change_list(r_job, commit_steps, no_hard_links, new_copies_fail):
	build_base(r_job, **KEPT)
	new_copies_fail()
	# the old file is kept in the previous version by a copy, as os.link is refused, and the new content never lands: that copy is all the
	# batch wrote, and nothing else would put it on the disk before the commit
	backup_events(r_job, modify_file(r_job.monitor), **KEPT)
	assert commit_steps == ['flush', 'list', 'commit']
	assert not os.path.islink(os.path.join(r_job.job_vault, folder_of(r_job, 2), 'a/x.txt'))


def test_a_record_made_by_a_link_adds_no_flush(r_job, commit_steps, new_copies_fail):
	build_base(r_job, **KEPT)
	new_copies_fail()
	backup_events(r_job, modify_file(r_job.monitor), **KEPT)
	assert commit_steps == ['list', 'commit']


@pytest.mark.parametrize('item', [move_file, move_folder], ids=['move', 'folder_move'])
def test_a_record_made_by_a_copy_in_a_move_is_flushed(r_job, commit_steps, no_hard_links, item):
	build_base(r_job, **KEPT)
	# the record of what the move replaces is a copy where hard links are refused, and the comparison syncs nothing: that copy is the
	# commit flush's
	backup_events(r_job, item(r_job.monitor), **KEPT)
	assert commit_steps == ['flush', 'list', 'commit']


# --- the crash child's answer, read with a deadline (round 0.56.1 spec section 14, t19 P3)

def test_a_child_that_never_answers_is_killed_and_named_within_its_deadline(r_job, tmp_path):
	# FAILS: on 0.56 in_child() takes no deadline (TypeError), and called without one it would wait on such a child for good
	started = str(tmp_path / 'started')
	def work():
		# a stand-in child that never answers, with a process of its own in its group, as a batch's cp is
		sleeper = subprocess.Popen(['sleep', '3600'])
		with open(started, 'w') as f:
			f.write(f'{os.getpid()} {os.getpgid(sleeper.pid)}')
		threading.Event().wait()
	begun = time.monotonic()
	# 2 s: long past the stand-in's start (its fork, its sleep and its file take milliseconds), and short for a unit test
	with pytest.raises(AssertionError) as failed:
		in_child(r_job, None, work, deadline=2)
	took = time.monotonic() - begun
	# the stand-in was reached (a child that never got as far as writing its file leaves the call's own verdict to the assert, which names it:
	# no answer in 2 s on a busy host), and the call names its child
	child = group = None
	with contextlib.suppress(FileNotFoundError, ValueError):
		with open(started) as f:
			child, group = map(int, f.read().split())
	assert child is not None, f'the stand-in never wrote its file: {failed.value}'
	assert f'the crash child {child} (direct, ' in str(failed.value), failed.value
	# it waited out its deadline and no longer than twice it: the kill and its group's end take milliseconds, the rest is a busy host's margin
	assert 2 <= took < 4, took
	# the child and every process of its group are gone, the sleep among them (it was in the group)
	assert group == child, (group, child)
	with pytest.raises(ProcessLookupError):
		os.killpg(child, 0)


def test_a_command_of_a_child_killed_at_a_kill_point_is_gone_with_it(r_job, tmp_path):
	# FAILS: on 0.56.4 the sleep below runs on after the call returned: multiCMD starts each command in a process group of its own, which the kill of
	# the child's group did not reach, so the cp of a killed batch went on to its end and no sweep met a copy half written.
	# A command as the daemon runs its cp and rm, on a thread of the child's; the child's next change of the vault is its kill point
	started = str(tmp_path / 'started')
	def work():
		threading.Thread(target=rv.multiCMD.run_command, args=(['sh', '-c', 'echo $$ > "$0"; exec sleep 600', started],), kwargs=dict(quiet=True), daemon=True).start()
		wait_until(lambda: os.path.exists(started) and os.path.getsize(started))
		os.makedirs(os.path.join(r_job.job_vault, 'changed'))
	outcome = in_child(r_job, 1, work, deadline=CHILD_ANSWER_SECONDS)
	assert outcome.killed, outcome
	with open(started) as f:
		command = int(f.read())
	try:
		# a process killed and not reaped yet still answers: the call waits for that too
		os.kill(command, 0)
	except ProcessLookupError:
		return
	os.kill(command, signal.SIGKILL)
	pytest.fail(f'the command {command} of the killed child ran on')


# under Only Sync Attributes a file's chmod or chown goes onto the file that the version before shares, so nothing of the old mode or owner is left in
# that version: the list of the newer version is all that tells the change (path_history())
OSA_KEPT = dict(KEPT, only_sync_attributes=True)


def killed_at_the_list(module):
	'''A batch killed once all of its work is done, as its change list is to be written.'''
	module.prepare_change_list = lambda *args, **kwargs: crash_child.kill_own_group()


def osa_batch_cut_at_its_list(job, events):
	batch = in_child(job, None, lambda: attempt_events(job, events, **OSA_KEPT), killed_at_the_list, deadline=CHILD_ANSWER_SECONDS)
	assert batch.killed and batch.error is None, batch


def next_start(job):
	again = retry(job, options=OSA_KEPT)
	assert again.error is None and again.committed is True, again


def rows_whole_and_the_next_start_quiet(job):
	'''
	No row keeps what the roll-forward set on it to have its entry compared (an owner of -1, which no entry has): each row describes its entry
	in the vault, and one more start finds nothing to make a version of.
	'''
	assert rows_match_vault(job.job_vault) == []
	listed = sorted(name for name in os.listdir(job.job_vault) if name.startswith('V'))
	quiet = retry(job, options=OSA_KEPT)
	assert quiet.error is None, quiet
	assert sorted(name for name in os.listdir(job.job_vault) if name.startswith('V')) == listed


def rows_of_version(job, number):
	'''(event, rel) of each row of version number's change list, but the monitored root's own, whose time moves with a file removed from it.'''
	name = next(name for name in os.listdir(job.job_vault) if name.startswith(f'V{number}--') and name.endswith(rv.CONTENT_FILE_EXTENSION_NAME))
	rows = ((row.event, os.path.relpath(row.path, job.monitor)) for row in rv.iter_change_list(os.path.join(job.job_vault, name)))
	return sorted((event, rel) for event, rel in rows if rel != '.')


@pytest.mark.parametrize('ending', ['finished', 'killed'])
def test_a_chmod_under_osa_is_in_the_change_list_whether_its_batch_was_killed_or_not(r_job, root_records, ending):
	# the roll-forward of a killed batch reads each row's mode from the tree, which holds the new one of f already. It finds f's by the row, which
	# holds the mode of before the batch: an attrib, as the uncut batch lists. A folder's mode is in the version before, which the scan puts back
	put_text(r_job.monitor, 'f', 'f0')
	put_text(r_job.monitor, 'd/h', 'h0')
	put_text(r_job.monitor, 'g', 'g0')
	expected = {0: snapshot_tree(r_job.monitor)}
	backup_events(r_job, [], **OSA_KEPT)
	os.chmod(at(r_job.monitor, 'f'), 0o600)
	os.chmod(at(r_job.monitor, 'd'), 0o700)
	put_text(r_job.monitor, 'g', 'g1')
	expected[1] = snapshot_tree(r_job.monitor)
	events = [(False, 'attrib', 'f', None), (True, 'attrib', 'd', None), (False, 'modify', 'g', None)]
	if ending == 'killed':
		osa_batch_cut_at_its_list(r_job, events)
		next_start(r_job)
		rows_whole_and_the_next_start_quiet(r_job)
	else:
		backup_events(r_job, events, **OSA_KEPT)
	# without root the records of the monitored root are the fixture's, in this process, which the child's do not reach
	assert [line for line in check_vault(r_job.job_vault, expected, set(), free_file_meta=True) if not line.startswith("V1:'': ")] == []
	assert unlisted_changes(r_job.job_vault, r_job.monitor, expected) == []
	assert rows_of_version(r_job, 1) == [('attrib', 'd'), ('attrib', 'f'), ('modify', 'g')]


@pytest.mark.parametrize('after, listed', [('changed_back', 'attrib'), ('removed', 'delete')])
def test_a_chmod_under_osa_cut_and_then_changed_back_or_removed_is_listed(r_job, root_records, after, listed):
	# pin: the roll-forward lists what it does to the version. A mode changed back while the daemon was down goes back onto the file both
	# versions share, which read the cut batch's mode meanwhile, so f is an attrib, as a batch of a chmod and its undoing is one. A file
	# removed meanwhile is a delete
	put_text(r_job.monitor, 'f', 'f0')
	expected = {0: snapshot_tree(r_job.monitor)}
	backup_events(r_job, [], **OSA_KEPT)
	mode = os.stat(at(r_job.monitor, 'f')).st_mode
	os.chmod(at(r_job.monitor, 'f'), 0o600)
	osa_batch_cut_at_its_list(r_job, [(False, 'attrib', 'f', None)])
	if after == 'changed_back':
		os.chmod(at(r_job.monitor, 'f'), mode)
	else:
		os.remove(at(r_job.monitor, 'f'))
	expected[1] = snapshot_tree(r_job.monitor)
	next_start(r_job)
	rows_whole_and_the_next_start_quiet(r_job)
	if after == 'removed':
		# the cut batch had synced the new mode onto the file both versions read; with f gone, V0 alone reads it, with that mode
		expected[0]['f'] = expected[0]['f']._replace(mode=0o600)
	assert [line for line in check_vault(r_job.job_vault, expected, set(), free_file_meta=True) if not line.startswith("V1:'': ")] == []
	assert rows_of_version(r_job, 1) == [(listed, 'f')]
	newest = next(name for name in os.listdir(r_job.job_vault) if name.startswith('V1--') and os.path.isdir(os.path.join(r_job.job_vault, name)))
	assert read_view(r_job.job_vault, newest).get('f') == snapshot_tree(r_job.monitor).get('f')


def killed_at_the_sync(module):
	'''A batch killed as it is to sync a file's attributes onto the vault's file, before it writes any.'''
	module.TreeWriter.file_meta = lambda *args, **kwargs: crash_child.kill_own_group()


@pytest.mark.parametrize('state, listed', [('folder_mode', [('attrib', 'd')]), ('third_value', [('attrib', 'f')]), ('back_before_the_sync', [])])
def test_the_rows_of_a_chmod_under_osa_cut_are_exact(r_job, root_records, state, listed):
	# a folder's mode, which the version before holds; a file's changed once more while the daemon was down, after the cut batch synced the
	# second mode onto the file both versions share; and one changed back after a cut that came before that sync, where nothing changed
	put_text(r_job.monitor, 'f', 'f0')
	put_text(r_job.monitor, 'd/h', 'h0')
	rel = 'd' if state == 'folder_mode' else 'f'
	expected = {0: snapshot_tree(r_job.monitor)}
	backup_events(r_job, [], **OSA_KEPT)
	mode = os.stat(at(r_job.monitor, rel)).st_mode
	os.chmod(at(r_job.monitor, rel), 0o700 if rel == 'd' else 0o600)
	events = [(rel == 'd', 'attrib', rel, None)]
	if state == 'back_before_the_sync':
		batch = in_child(r_job, None, lambda: attempt_events(r_job, events, **OSA_KEPT), killed_at_the_sync, deadline=CHILD_ANSWER_SECONDS)
		assert batch.killed and batch.error is None, batch
		os.chmod(at(r_job.monitor, rel), mode)
	else:
		osa_batch_cut_at_its_list(r_job, events)
	if state == 'third_value':
		os.chmod(at(r_job.monitor, rel), 0o640)
	again = retry(r_job, options=OSA_KEPT)
	assert again.error is None, again
	rows_whole_and_the_next_start_quiet(r_job)
	numbers = sorted(number for number in map(version_number, os.listdir(r_job.job_vault)) if number is not None)
	rows = rows_of_version(r_job, 1) if numbers[-1] == 1 else []
	assert rows == listed, (numbers, rows)
	expected[1] = snapshot_tree(r_job.monitor)
	assert [line for line in check_vault(r_job.job_vault, {number: expected[number] for number in set(numbers)}, set(), free_file_meta=True)
		if not line.startswith("V1:'': ")] == []
	assert unlisted_changes(r_job.job_vault, r_job.monitor, expected) == []
	newest = next(name for name in os.listdir(r_job.job_vault) if name.startswith(f'V{numbers[-1]}--') and os.path.isdir(os.path.join(r_job.job_vault, name)))
	assert read_view(r_job.job_vault, newest).get(rel)[:3] == snapshot_tree(r_job.monitor).get(rel)[:3]


# a group to give a file that is not its own: as root any, else one of the process's others
OTHER_GROUP = 1234 if os.geteuid() == 0 else next((group for group in os.getgroups() if group != os.getegid()), None)


@pytest.mark.skipif(OTHER_GROUP is None, reason='a chown needs root, or a second group')
def test_an_owner_changed_under_osa_in_a_killed_batch_is_in_the_change_list(r_job, root_records):
	# a file's and a link's, whose row is compared by its owner and group alone
	put_text(r_job.monitor, 'f', 'f0')
	os.symlink('f', at(r_job.monitor, 'l'))
	expected = {0: snapshot_tree(r_job.monitor)}
	backup_events(r_job, [], **OSA_KEPT)
	for rel in ('f', 'l'):
		os.chown(at(r_job.monitor, rel), -1, OTHER_GROUP, follow_symlinks=False)
	expected[1] = snapshot_tree(r_job.monitor)
	osa_batch_cut_at_its_list(r_job, [(False, 'attrib', 'f', None), (False, 'attrib', 'l', None)])
	next_start(r_job)
	rows_whole_and_the_next_start_quiet(r_job)
	assert [line for line in check_vault(r_job.job_vault, expected, set(), free_file_meta=True) if not line.startswith("V1:'': ")] == []
	assert unlisted_changes(r_job.job_vault, r_job.monitor, expected) == []
	assert rows_of_version(r_job, 1) == [('attrib', 'f'), ('attrib', 'l')]


def test_a_child_whose_own_setpgid_stalls_past_the_deadline_is_killed(r_job, tmp_path, monkeypatch):
	# FAILS: on 0.56.1 the parent makes no process group for the child: the child's own os.setpgid(0, 0), stalled past the deadline, has not run,
	# so no group of its number is there, and the deadline's killpg raises ProcessLookupError with the child running on.
	# Round 0.56.2 spec section 15 item 10. os.setpgid is stood in for before the fork, which the child inherits: a call of the child's form
	# (0, 0) writes the child's pid to a file and sleeps 20 s first, the parent's (pid, pid) passes through. With a deadline of 2 s (the test
	# above's: long past the stand-in's start, its fork and its file taking milliseconds, and short for a unit test) the kill ends the
	# child before its own call: no ProcessLookupError, the call names the child, and no child is left
	started = str(tmp_path / 'started')
	real_setpgid = os.setpgid
	parents = []
	def setpgid(pid, pgrp):
		if (pid, pgrp) == (0, 0):
			with open(started, 'w') as f:
				f.write(str(os.getpid()))
			# 20 s: ten times the deadline, so a call that waited for the child is told from one that did not
			time.sleep(20)
		else:
			parents.append((pid, pgrp))
		return real_setpgid(pid, pgrp)
	begun = time.monotonic()
	with monkeypatch.context() as patch:
		patch.setattr(os, 'setpgid', setpgid)
		with pytest.raises(AssertionError) as failed:
			in_child(r_job, None, lambda: True, deadline=2)
	took = time.monotonic() - begun
	# both stand-ins were reached: the child's call stalled (its file, written before its sleep), and the parent made the group itself
	child = None
	with contextlib.suppress(FileNotFoundError, ValueError):
		with open(started) as f:
			child = int(f.read())
	assert child is not None, f'the child never reached its own setpgid(): {failed.value}'
	assert parents == [(child, child)], parents
	assert f'the crash child {child} (direct, ' in str(failed.value) and 'gave no answer within 2 s' in str(failed.value), failed.value
	# the kill, not the child's 20 s: the deadline and the reap take well under it (a busy host's margin included)
	assert took < 10, took
	# the child and its group are gone, and the child was reaped
	with pytest.raises(ProcessLookupError):
		os.killpg(child, 0)
	with pytest.raises(ChildProcessError):
		os.waitpid(child, os.WNOHANG)


def test_a_child_killed_from_outside_before_any_kill_point_is_named_so(r_job, tmp_path):
	# FAILS: on 0.56.1 in_child() counts every SIGKILL as a kill point reached: a child killed from outside before any kill point (the kernel's
	# OOM killer, a memory cap, a person) returns Outcome(killed=True), and a sweep takes it for a cut it planned (DID NOT RAISE).
	# Round 0.56.2 spec section 15 item 11: the child's fault sends SIGKILL to its own pid before any kill point, a file written first shows it
	# was reached; the call fails naming a kill from outside
	killing = str(tmp_path / 'killing')
	def fault(module):
		with open(killing, 'w') as f:
			f.write(str(os.getpid()))
		os.kill(os.getpid(), signal.SIGKILL)
	with pytest.raises(AssertionError) as failed:
		in_child(r_job, None, lambda: True, fault, deadline=10)
	with open(killing) as f:
		child = int(f.read())
	assert f'the crash child {child} (direct, ' in str(failed.value) and 'was killed by a SIGKILL from outside it, at no kill point' in str(failed.value), failed.value
	with pytest.raises(ChildProcessError):
		os.waitpid(child, os.WNOHANG)


def test_a_child_that_answered_and_cannot_finish_exiting_is_killed_and_named_within_its_deadline(r_job, tmp_path):
	# FAILS: on 9cc0c01 the deadline bounds the child's first byte, and the read that follows waits for the pipe's end, which the process below
	# holds for 6 s: the call returns its outcome at 6 s and raises nothing (DID NOT RAISE).
	# A process a crash child forked may hold the pipe's write end after the child's answer and exit: one stuck in a FUSE request mergerfs has taken,
	# which a kill does not end (crash_child.in_child()), would hold it for good. The stand-in is a process the child forks and leaves running, in a
	# session of its own, so the kill of the child's group does not reach it
	started = str(tmp_path / 'started')
	def work():
		sleeper = os.fork()
		if sleeper == 0:
			try:
				os.setsid()
				# 6 s: past twice the deadline, so a call that waited for it is told from one that did not
				time.sleep(6)
			finally:
				os._exit(0)
		with open(started, 'w') as f:
			f.write(f'{os.getpid()} {sleeper}')
		return True
	begun = time.monotonic()
	child = None
	try:
		with pytest.raises(AssertionError) as failed:
			in_child(r_job, None, work, deadline=2)
		took = time.monotonic() - begun
	finally:
		# a child that never got as far as writing it (a busy host: no answer in 2 s) leaves the call's own verdict to the assert below, which names it
		with contextlib.suppress(FileNotFoundError, ValueError):
			with open(started) as f:
				child, sleeper = map(int, f.read().split())
			with contextlib.suppress(ProcessLookupError):
				os.kill(sleeper, signal.SIGKILL)
	# the call names the child and says that it answered
	assert f'the crash child {child} (direct, ' in str(failed.value) and 'answered, but' in str(failed.value), failed.value
	# the deadline, and no more than twice it (the kill takes milliseconds, the rest is a busy host's margin), not the stand-in's 6 s
	assert 2 <= took < 4, took
	# the child is gone and reaped
	with pytest.raises(ProcessLookupError):
		os.killpg(child, 0)


def test_a_child_that_outlives_its_kill_is_named_and_not_waited_for(r_job, tmp_path, monkeypatch):
	# FAILS: on 9aabd8b in_child() reaps the child with waitpid(WNOHANG) polls and no pidfd, and the first of them fails at the stand-in below (on
	# fc3b9d6 it waited with a blocking os.waitpid(pid, 0), which on a child its kill does not end would stall the call for good, silently).
	# A child SIGKILL does not end is one waiting in the kernel for a FUSE request its filesystem has taken: the kernel waits such a request out
	# whatever the signal (fs/fuse/dev.c request_wait_answer(), from the kernel's source, not run). A container cannot make one, so the child's
	# pidfd is stood in for by the read end of a pipe nothing writes to, which never turns ready as that child's never does; any waitpid() fails
	# the test (in_child() has no business reaping a child its pidfd has not shown ended), and the child, really killed, is reaped here at the end
	real_waitpid = os.waitpid
	def waitpid(pid, flags):
		pytest.fail('in_child() waited for the child with waitpid(), which stalls for good on a child its kill does not end')
	monkeypatch.setattr(os, 'waitpid', waitpid)
	never_ready, held_open = os.pipe()
	# in_child() closes the descriptor it is given
	monkeypatch.setattr(os, 'pidfd_open', lambda pid: never_ready)
	# 1 s for the child's end after its kill, as for the deadline: a unit test's, in place of the harness's 30 s (raising=False: fc3b9d6 has no such
	# name, and the test is to fail there at the blocking wait)
	monkeypatch.setattr(crash_child, 'KILLED_GONE_SECONDS', 1, raising=False)
	started = str(tmp_path / 'started')
	def work():
		with open(started, 'w') as f:
			f.write(str(os.getpid()))
		threading.Event().wait()
	begun = time.monotonic()
	try:
		with pytest.raises(AssertionError) as failed:
			in_child(r_job, None, work, deadline=1)
	finally:
		os.close(held_open)
	took = time.monotonic() - begun
	# a child that never got as far as writing its file leaves the call's own verdict to the assert, which names it (no answer in 1 s on a busy host)
	child = None
	with contextlib.suppress(FileNotFoundError, ValueError):
		with open(started) as f:
			child = int(f.read())
	assert child is not None, f'the stand-in never wrote its file: {failed.value}'
	# the call names the child and says it is still there, not that it gave no answer alone
	assert f'the crash child {child} (direct, ' in str(failed.value) and 'is still there 1 s later' in str(failed.value), failed.value
	# the deadline, then the bound: 2 s, and no more than twice that (the kill takes milliseconds, the rest is a busy host's margin)
	assert 2 <= took < 4, took
	# the kill was sent: the child ended by SIGKILL, which in_child() never reaped
	_, status = real_waitpid(child, 0)
	assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL


def test_a_child_whose_end_is_already_there_when_the_deadline_passes_is_not_taken_for_a_held_pipe(r_job, monkeypatch):
	# FAILS: on 4573973 the read loop breaks on a deadline gone before it polls, and the child below, whose answer and end are both in the pipe, is
	# killed and named "gave no answer within 0 s".
	# The parent's fork waits for the child to end (not reaping it), so the answer and the pipe's end are there whatever the host's speed, and the
	# deadline, 0 s, is gone at the first look: what the call has to tell is a pipe with its end there from one still held
	real_fork = os.fork
	def fork_and_wait_for_the_end():
		pid = real_fork()
		if pid:
			# polled, not blocked on: a child that never ended (its answer is True, which ends it in milliseconds) would hold the test for good; 30 s
			# is the harness's own bound for a child's end (KILLED_GONE_SECONDS), far past a busy host's margin
			limit = time.monotonic() + crash_child.KILLED_GONE_SECONDS
			while os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is None:
				if time.monotonic() > limit:
					pytest.fail(f'the stand-in child {pid} did not end in {crash_child.KILLED_GONE_SECONDS} s')
				time.sleep(0.01)
		return pid
	monkeypatch.setattr(os, 'fork', fork_and_wait_for_the_end)
	outcome = in_child(r_job, None, lambda: True, deadline=0)
	assert outcome.committed is True and not outcome.killed and outcome.error is None, outcome


def test_a_member_of_the_group_of_a_child_that_ended_is_named_with_the_child(r_job, tmp_path, monkeypatch):
	# FAILS: on 4573973 the group wait's message names the group alone ("the process group of the crash child N is still there"): not the child's
	# kind and work, nor whether it ended or was killed, which a stuck sweep's reader has to be told.
	# The stand-in is a process the child forks and leaves in its group, as a batch's cp is: it closes the pipe's write end, so the child's end
	# comes, and sleeps on
	monkeypatch.setattr(crash_child, 'KILLED_GONE_SECONDS', 1)
	started = str(tmp_path / 'started')
	def work():
		sleeper = os.fork()
		if sleeper == 0:
			try:
				os.closerange(3, 1 << 16)
				time.sleep(4)
			finally:
				os._exit(0)
		with open(started, 'w') as f:
			f.write(str(os.getpid()))
		return True
	begun = time.monotonic()
	child = None
	try:
		with pytest.raises(AssertionError) as failed:
			in_child(r_job, None, work, deadline=10)
		took = time.monotonic() - begun
	finally:
		# the child was its group's leader, and the sleeper's group is still there; the file is not written when the child never got so far
		with contextlib.suppress(FileNotFoundError, ValueError, ProcessLookupError):
			with open(started) as f:
				child = int(f.read())
			os.killpg(child, signal.SIGKILL)
	assert f'the crash child {child} (direct, ' in str(failed.value) and ' ended, and a member of its process group is still there 1 s later' in str(failed.value), failed.value
	# the bound, and no more than three times it (the busy host's margin), not the stand-in's 4 s
	assert 1 <= took < 3, took


def test_a_crash_child_whose_failure_text_cannot_be_made_is_ended_and_no_second_session_runs_on(r_job):
	# FAILS: on 4573973 the child's body has an except clause and a try and finally of the write after it, so an exception raised inside the except
	# clause (traceback.format_exc() under memory pressure, stood in for below) leaves the child outside its os._exit(): it returns into the test
	# session and runs on as a second pytest (here it is ended at the call, with status 3, which the parent reports in place of 0).
	# The guard below is the test's own: a child that comes back here is ended, and never runs the rest of the session
	parent = os.getpid()
	def no_text():
		raise MemoryError('no failure text')
	def fault(module):
		# in the child only: the patched name is its copy
		crash_child.traceback.format_exc = no_text
	def work():
		raise RuntimeError('the batch failed')
	try:
		outcome = in_child(r_job, None, work, fault, deadline=10)
	finally:
		if os.getpid() != parent:
			os._exit(3)
	assert not outcome.killed and outcome.committed is None, outcome
	assert outcome.error == 'the crash child ended with no result, status 0x0', outcome


def test_a_crash_child_is_read_with_its_pipe_past_descriptor_1023(r_job):
	# FAILS: on fc3b9d6 select.select() raises ValueError (filedescriptor out of range in select()) for a descriptor of 1024 or more, which a
	# process holding many images and files open can reach, and in_child() left the call with its child running.
	# The lowest descriptors are held, so the call's pipe lands above 1023
	soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
	resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, min(hard, 2048)), hard))
	held = []
	try:
		while not held or held[-1] < 1030:
			held.append(os.open(os.devnull, os.O_RDONLY))
		outcome = in_child(r_job, None, lambda: True, deadline=10)
	finally:
		for fd in held:
			os.close(fd)
		resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
	assert outcome.committed is True and not outcome.killed, outcome


# tests/test_pool_cut.py (its in_workers() and Pool), imported when a test runs and not at the top: it imports tests/test_pool_writer.py, which
# imports this module through tests/test_r_sizes.py. A worker is a forked process that needs root for its mount namespace (private_mounts()),
# stood in for here, as it is not what these tests read
@pytest.fixture
def pool_cut(monkeypatch):
	from tests import test_pool_cut
	monkeypatch.setattr(test_pool_cut, 'private_mounts', lambda: None)
	return test_pool_cut


def test_a_worker_is_reaped_and_its_failure_read_whole_though_a_process_it_forked_runs_on(pool_cut, tmp_path):
	# pin (passes on 9cc0c01; on fc3b9d6, which reads the worker's pipe to its end, it fails: the call returns when the process below ends, at 4 s).
	# A crash child forked inside a worker may be stuck in a FUSE request mergerfs has taken, which a kill does not end (crash_child.in_child()), and it
	# runs on after the worker has gone. The stand-in is a process the worker forks and leaves running, in a session of its own, so no kill of the
	# worker's group reaches it. The failure text is far past a pipe's 64 KiB, which a file has no such limit for
	started = str(tmp_path / 'started')
	def job():
		sleeper = os.fork()
		if sleeper == 0:
			try:
				os.setsid()
				time.sleep(4)
			finally:
				os._exit(0)
		with open(started, 'w') as f:
			f.write(f'{os.getpid()} {sleeper}')
		raise AssertionError('x' * 300_000)
	begun = time.monotonic()
	[failure] = pool_cut.in_workers([job])
	took = time.monotonic() - begun
	if not os.path.exists(started):
		# the job failed before it forked its stand-in: what it failed with is the failure to show
		pytest.fail(f'the job did not get as far as its start: {failure}')
	with open(started) as f:
		worker, sleeper = map(int, f.read().split())
	try:
		# the worker's fork and exit take milliseconds: 2 s is a busy host's margin, half of the stand-in's 4 s
		assert took < 2, took
		assert 'x' * 300_000 in failure
		# reaped: this process has no child of that number, not even one ended and not waited for (which waitpid() would give)
		with pytest.raises(ChildProcessError):
			os.waitpid(worker, os.WNOHANG)
	finally:
		with contextlib.suppress(ProcessLookupError):
			os.kill(sleeper, signal.SIGKILL)


@pytest.mark.parametrize('how, status', [('exit', '0x100'), ('kill', '0x9')])
def test_a_worker_that_left_no_text_and_did_not_end_well_reads_as_failed(pool_cut, how, status):
	# pin (passes on 9cc0c01): a worker that wrote no failure text (its write failed, or it was ended from outside) is never taken for one that ended
	# well, the file or the pipe being empty either way: its status says it did not
	def job():
		if how == 'exit':
			os._exit(1)
		os.kill(os.getpid(), signal.SIGKILL)
	assert pool_cut.in_workers([job]) == [f'worker ended with status {status}']


def test_a_call_of_a_worker_that_fails_is_reported_at_once_though_a_process_it_forked_runs_on(pool_cut):
	# FAILS: on 9cc0c01 in_worker_result() has the worker answer on a pipe whose write end the process below holds for 4 s (it inherited it when the
	# call forked it, as a crash child does): the reader of the answer waits for the pipe's end, and the call fails at 4 s, not at once. The stand-in
	# is a process the call forks and leaves running, in a session of its own
	def call():
		if os.fork() == 0:
			try:
				os.setsid()
				time.sleep(4)
			finally:
				os._exit(0)
		raise AssertionError('the call failed')
	begun = time.monotonic()
	with pytest.raises(AssertionError) as failed:
		pool_cut.in_worker_result(call)
	# the worker's fork and exit take milliseconds: 2 s is a busy host's margin, half of the stand-in's 4 s
	assert time.monotonic() - begun < 2
	assert 'AssertionError: the call failed' in str(failed.value), failed.value


def test_a_result_of_a_worker_is_read_whole_though_a_process_its_call_forked_runs_on(pool_cut):
	# pin (passes on 9cc0c01): the answer comes back through the file, whatever the call forked and left running (as above)
	answer = {'steps': [(1, 'rm', 'a'), (2, 'flush')], 'held': 1 << 20, 'text': 'y' * 300_000}
	def call():
		if os.fork() == 0:
			try:
				os.setsid()
				time.sleep(4)
			finally:
				os._exit(0)
		return answer
	begun = time.monotonic()
	assert pool_cut.in_worker_result(call) == answer
	assert time.monotonic() - begun < 2


def test_a_worker_failure_that_names_bytes_that_are_no_utf8_is_given_back_and_no_second_session_runs_on(pool_cut):
	# FAILS: on 9aabd8b the worker encodes its failure text outside its try and finally: a lone surrogate (what a path of bytes that are no UTF-8
	# becomes as a name, BAD_NAME's b'bad\xff.txt' among them) makes encode() raise UnicodeEncodeError, the forked worker returns into the test
	# session and runs on as a second pytest, and the parent has no text (here the worker is ended at the call, with status 3, which the parent
	# reports in place of the text).
	# The guard below is the test's own: a worker that comes back here is ended, and never runs the rest of the session
	parent = os.getpid()
	def job():
		# what os.fsdecode(b'bad\xff.txt') gives under UTF-8, spelt out so the test holds under any file system encoding
		raise AssertionError('bad\udcff.txt')
	try:
		[failure] = pool_cut.in_workers([job])
	finally:
		if os.getpid() != parent:
			os._exit(3)
	assert 'AssertionError: bad\\udcff.txt' in failure, failure


def runs_on(pid):
	'''Whether the process pid still runs: not gone, and not ended with its reaping still to come.'''
	try:
		with open(f'/proc/{pid}/stat') as f:
			return f.read().rpartition(')')[2].split()[0] != 'Z'
	except (FileNotFoundError, ProcessLookupError):
		return False


def test_a_silent_worker_is_ended_at_the_bound_and_the_others_are_waited_for(pool_cut, tmp_path, monkeypatch):
	# FAILS: the parent waits for each worker to exit, however long it gives no sign of life: the call returns at 60 s, job 0 taken for one that
	# ended well. Job 0 starts a process, as a worker starts its mergerfs, and gives no sign: ended at the bound with that process, and named. Job
	# 1 runs half as long again as the bound and adds a row to its file meanwhile: waited for. Job 2 ends at once. The bound is twice the slowest
	# step of a forked worker seen beside a load (3.8 s), as is the grace of test_a_call_that_raises_leaves_no_worker
	monkeypatch.setattr(pool_cut, 'CASE_SECONDS', 8)
	started = tmp_path / 'started'
	rows = [str(tmp_path / f'rows{number}') for number in range(3)]
	def silent():
		child = subprocess.Popen(['sleep', '60'])
		started.write_text(f'{os.getpid()} {child.pid}')
		time.sleep(60)
	def steady():
		for _ in range(24):
			time.sleep(0.5)
			with open(rows[1], 'a') as f:
				f.write('a row\n')
	begun = time.monotonic()
	failures = pool_cut.in_workers([silent, steady, lambda: None], rows=rows)
	took = time.monotonic() - begun
	worker, child = map(int, started.read_text().split())
	try:
		assert took < 30 and failures[1:] == [None, None] and f'worker {worker} gave no sign of life for 8 s' in failures[0], (took, failures)
		# the worker is reaped, and its process ends by the kill, reaped by init in its own time
		with pytest.raises(ChildProcessError):
			os.waitpid(worker, os.WNOHANG)
		wait_until(lambda: not runs_on(child), message='the process the worker started runs on')
	finally:
		with contextlib.suppress(ProcessLookupError):
			os.kill(child, signal.SIGKILL)


def test_a_worker_its_kill_does_not_end_is_named_and_not_waited_for(pool_cut, monkeypatch):
	# FAILS: the parent waits for the worker with a blocking waitpid(), which fails the test here and stalls for good on a worker the kernel holds
	# past its kill, in a FUSE request whose filesystem does not end. Stood in for as in test_a_child_that_outlives_its_kill_is_named_and_not_waited_for:
	# the worker's pidfd is the read end of a pipe nothing writes to, and the worker, really killed, is reaped here
	real_waitpid = os.waitpid
	monkeypatch.setattr(os, 'waitpid', lambda *args: pytest.fail('in_workers() waited for the worker with waitpid(), which stalls for good on one its kill does not end'))
	never_ready, held_open = os.pipe()
	opened = []
	monkeypatch.setattr(os, 'pidfd_open', lambda pid: opened.append(pid) or never_ready)
	monkeypatch.setattr(pool_cut, 'CASE_SECONDS', 1)
	monkeypatch.setattr(pool_cut, 'HANG_SECONDS', 1)
	try:
		[failure] = pool_cut.in_workers([lambda: time.sleep(60)])
	finally:
		os.close(held_open)
	[worker] = opened
	assert failure.startswith(f'worker {worker} gave no sign of life for 1 s') and failure.endswith(': killed, and still there 1 s later'), failure
	assert real_waitpid(worker, 0) == (worker, signal.SIGKILL)


def test_a_call_that_raises_leaves_no_worker(pool_cut, tmp_path, monkeypatch):
	# FAILS: the parent's call leaves both workers behind, and the first sleeps on. A Ctrl-C reaches the workers too, and they undo their own mounts
	# and images: the second, which cleans up for half a second from the interrupt on, is let do so, and the first is ended HANG_SECONDS after it,
	# not waited for to its own end. The call raises the interrupt itself, at its first look at a worker's rows, both forks behind it
	monkeypatch.setattr(pool_cut, 'HANG_SECONDS', 8)
	started, interrupted, cleaned = tmp_path / 'started', tmp_path / 'interrupted', tmp_path / 'cleaned'
	def sleeps_on():
		started.write_text(str(os.getpid()))
		time.sleep(60)
	def cleans_up():
		wait_until(interrupted.exists, timeout=60, interval=0.01)
		time.sleep(0.5)
		cleaned.write_text('cleaned')
	class Rows:
		def __getitem__(self, number):
			wait_until(lambda: started.exists() and started.read_text(), timeout=60, message='the first worker did not start')
			interrupted.touch()
			raise KeyboardInterrupt
	begun = time.monotonic()
	with pytest.raises(KeyboardInterrupt):
		pool_cut.in_workers([sleeps_on, cleans_up], rows=Rows())
	took = time.monotonic() - begun
	worker = int(started.read_text())
	try:
		assert took < 30, took
		with pytest.raises(ChildProcessError):
			os.waitpid(worker, os.WNOHANG)
		assert cleaned.read_text() == 'cleaned'
	finally:
		with contextlib.suppress(ProcessLookupError):
			os.kill(worker, signal.SIGKILL)


def test_a_worker_that_ends_while_another_is_killed_is_judged_as_it_ended(pool_cut, tmp_path, monkeypatch):
	# FAILS: whether a worker has ended is asked once, before the look at them all: one that ends while another's kill is waited for is told as
	# silent past the bound, and killed. Both are past it at the first look, a second after their forks, and the first one's kill is held here until
	# the second has ended
	monkeypatch.setattr(pool_cut, 'CASE_SECONDS', 1)
	killing, second = tmp_path / 'killing', tmp_path / 'second'
	real_end_worker = pool_cut.end_worker
	def end_worker(pid, exited):
		killing.touch()
		wait_until(lambda: second.exists() and second.read_text() and not runs_on(int(second.read_text())), message='the second worker runs on')
		return real_end_worker(pid, exited)
	monkeypatch.setattr(pool_cut, 'end_worker', end_worker)
	def ends_meanwhile():
		second.write_text(str(os.getpid()))
		wait_until(killing.exists, interval=0.01)
	failures = pool_cut.in_workers([lambda: time.sleep(60), ends_meanwhile])
	assert 'gave no sign of life' in failures[0] and failures[1] is None, failures


def test_a_signal_to_the_runners_group_ends_its_workers(pool_cut, tmp_path):
	# pin: what `timeout` and a Ctrl-C do. A runner in a session of its own, its group sent SIGTERM: the worker is in that group, and goes with the
	# runner. Fails where a worker gets a group of its own
	started = tmp_path / 'started'
	def job():
		started.write_text(str(os.getpid()))
		time.sleep(60)
	runner = os.fork()
	if runner == 0:
		try:
			os.setsid()
			# the folder of the call, which the signal leaves behind, goes with the test's
			tempfile.tempdir = str(tmp_path)
			pool_cut.in_workers([job])
		finally:
			os._exit(1)
	processes = [runner]
	try:
		wait_until(lambda: started.exists() and started.read_text(), message='the runner started no worker')
		processes.append(int(started.read_text()))
		os.killpg(runner, signal.SIGTERM)
		assert os.waitpid(runner, 0) == (runner, signal.SIGTERM)
		wait_until(lambda: not runs_on(processes[1]), message='the worker runs on')
	finally:
		for process in processes:
			with contextlib.suppress(ProcessLookupError):
				os.kill(process, signal.SIGKILL)


def test_a_failed_worker_is_told_with_the_case_it_was_at(pool_cut, tmp_path, monkeypatch):
	# FAILS: the parent tells the worker's own text alone, which names no case. One worker, two cases ended (a row each) and the third at its end
	monkeypatch.setattr(pool_cut, 'worker_count', lambda bytes_each: 1)
	def runner(shape, work, kill, cuts, cut_fault, retry_fault):
		if kill == 2:
			os._exit(7)
		return []
	with pytest.raises(AssertionError) as failed:
		pool_cut.run_all(SimpleNamespace(name='shape', base=str(tmp_path)), [(0,), (1,), (2,)], 0, runner=runner)
	assert 'worker 0, at (2,)' in str(failed.value) and 'worker ended with status 0x700' in str(failed.value), failed.value


def test_a_failed_worker_is_told_with_no_case_of_an_earlier_run(pool_cut, tmp_path, monkeypatch):
	# FAILS: a run that failed leaves its workers' rows files: a worker of a later run that fails before it opens its own is told at the case after
	# those rows, which it never ran
	monkeypatch.setattr(pool_cut, 'worker_count', lambda bytes_each: 1)
	(tmp_path / 'shape.jsonl.0').write_text('a row\n' * 2)
	def no_mounts():
		raise OSError('no mount namespace')
	monkeypatch.setattr(pool_cut, 'private_mounts', no_mounts)
	with pytest.raises(AssertionError) as failed:
		pool_cut.run_all(SimpleNamespace(name='shape', base=str(tmp_path)), [(0,), (1,), (2,)], 0)
	assert 'worker 0, at (0,)' in str(failed.value) and 'no mount namespace' in str(failed.value), failed.value


def test_a_mergerfs_that_outlives_its_lazy_unmount_is_killed_and_reported(tmp_path, monkeypatch, pool_cut):
	# FAILS: on fc3b9d6 Pool.stop() waits 30 s, raises TimeoutExpired and leaves mergerfs running (its poll() is None); STOP_SECONDS does not
	# exist there, so the wait below is the 30 s.
	# A mergerfs that outlives its lazy unmount is one a program stuck in a request it took still holds the mount of (a kill does not end that
	# program: crash_child.in_child()). Its own end closes /dev/fuse, which ends every request it held. A sleep stands in for it, and the umount
	# for nothing: a container has neither
	monkeypatch.setattr(subprocess, 'run', lambda *args, **kwargs: None)
	monkeypatch.setattr(pool_cut.Pool, 'STOP_SECONDS', 1, raising=False)
	pool = pool_cut.Pool(str(tmp_path), str(tmp_path), 2)
	pool.mergerfs = subprocess.Popen(['sleep', '3600'])
	pool.stopped = False
	try:
		# the stop still reports it, and mergerfs is gone by its kill
		with pytest.raises(subprocess.TimeoutExpired):
			pool.stop()
		assert pool.mergerfs.poll() == -signal.SIGKILL and pool.stopped
	finally:
		if pool.mergerfs.poll() is None:
			pool.mergerfs.kill()
			pool.mergerfs.wait()


def test_a_second_stop_of_a_pool_whose_first_stop_timed_out_unmounts_nothing(tmp_path, monkeypatch, pool_cut):
	# FAILS: on 9aabd8b the second stop() runs umount -l again on the path the first has detached, which fails (the stand-in answers as umount
	# does for a path that is no mount, 32), and its CalledProcessError is what comes out, in place of the timeout in flight.
	# What Pool.__exit__() does when power_back() raised that timeout: it stops the pool once more. A sleep stands in for the mergerfs that outlives
	# its lazy unmount (as above), and the umount is a stand-in that counts its calls
	calls = []
	def umount(command, **kwargs):
		calls.append(command)
		if len(calls) > 1:
			raise subprocess.CalledProcessError(32, command)
	monkeypatch.setattr(subprocess, 'run', umount)
	monkeypatch.setattr(pool_cut.Pool, 'STOP_SECONDS', 1, raising=False)
	pool = pool_cut.Pool(str(tmp_path), str(tmp_path), 2)
	pool.mergerfs = subprocess.Popen(['sleep', '3600'])
	pool.stopped = False
	try:
		with pytest.raises(subprocess.TimeoutExpired):
			pool.stop()
		pool.stop()
		assert len(calls) == 1, calls
	finally:
		if pool.mergerfs.poll() is None:
			pool.mergerfs.kill()
			pool.mergerfs.wait()
