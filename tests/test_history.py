import contextlib
import errno
import fcntl
import json
import os
import shutil
import sqlite3
import sys
import threading
import time
from collections import OrderedDict, deque
import pytest
import TSVZ
import reverberator as rv
from tests.crash_batches import backup_events
from tests.harness import a_mode_other_than, as_an_older_release_wrote, reads_the_file_before, recording_renames, seed_monitor, run_backup, event_entry, write_rule, rule_row, write_committed_version, wait_until
from tests import version_view_ground_truth as view_truth
from tests.test_long_paths import deep_folder, rel_of, spelled_longer
from tests.test_r_scan import (a_prune_cut_after_its_rename, cut_in_its_lists_write, cut_once_its_list_has_its_name, cut_third_batch, empty_manifest,  # noqa: F401 (root_records: a fixture)
	folder_of, held_history_lock, list_of, root_records, three_versions, v4_cut_beside_v3_removed)

pytestmark = pytest.mark.unit

T0 = '2021-01-01_00-00-00_-0800'
T1 = '2021-01-02_00-00-00_-0800'
T2 = '2021-01-03_00-00-00_-0800'


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def write(job, rel, content):
	path = os.path.join(job.monitor, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w', encoding='utf-8') as f:
		f.write(content)


def backup(job, *entries, **kwargs):
	'''One backup of the entries, each (rel, event) or (rel, 'move', source rel).'''
	return run_backup(job, OrderedDict(event_entry(job, *entry) for entry in entries), **kwargs)


def versions(job):
	return rv.list_versions(job.job_vault)


def hist(job, rel):
	return rv.file_history(job.job_vault, versions(job), job.monitor, rel)


def folder_hist(job, rel, **kwargs):
	return rv.folder_history(job.job_vault, versions(job), job.monitor, rel, **kwargs)


def events(rows):
	return [(row.version.number, row.event) for row in rows]


def moves(rows):
	return [(row.version.number, row.event, row.source) for row in rows]


def state_dir(tmp_path):
	return str(tmp_path / 'state')


def history(tmp_path, capsys, path, *extra):
	# what building the vault logged is not the command's output
	capsys.readouterr()
	code = rv.run_command(['history', path, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', state_dir(tmp_path), *extra])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def at(job, number):
	return rv.show_time({v.number: v for v in versions(job)}[number].timestamp)


def a_txt_lifetime(job):
	'''V0 seed keep.txt (and the folder b); V1 create a.txt; V2 modify a.txt; V3 move a.txt -> b/a.txt; V4 delete b/a.txt.'''
	seed_monitor(job, {'keep.txt': 'k', 'b/': None})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	backup(job, ('a.txt', 'create'))
	write(job, 'a.txt', 'a22')
	backup(job, ('a.txt', 'modify'))
	os.rename(f'{job.monitor}/a.txt', f'{job.monitor}/b/a.txt')
	backup(job, ('b/a.txt', 'move', 'a.txt'))
	os.remove(f'{job.monitor}/b/a.txt')
	backup(job, ('b/a.txt', 'delete'))


def test_file_history_create_modify_move_delete(job):
	a_txt_lifetime(job)
	assert [(r.version.number, r.event) for r in hist(job, 'a.txt')] == [(3, 'moved_away'), (2, 'modify'), (1, 'create')]
	assert [(r.version.number, r.event) for r in hist(job, 'b/a.txt')] == [(4, 'delete'), (3, 'move')]
	away, modified, created = hist(job, 'a.txt')
	assert (away.source, away.size) == (f'{job.monitor}/b/a.txt', None)
	assert (modified.size, created.size, modified.source, created.source) == (3, 2, None, None)
	deleted, moved = hist(job, 'b/a.txt')
	assert (moved.source, moved.size) == (f'{job.monitor}/a.txt', 3)
	assert (deleted.source, deleted.size) == (None, None)
	assert all(row.counts is None and row.files is None for row in hist(job, 'a.txt') + hist(job, 'b/a.txt'))
	assert rv.path_kind(job.job_vault, versions(job), 'a.txt') == 'file'
	assert rv.path_kind(job.job_vault, versions(job), 'b') == 'folder'
	assert rv.path_kind(job.job_vault, versions(job), 'nothing') is None


def test_attribute_change_is_listed(job):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	os.chmod(f'{job.monitor}/a.txt', 0o600)
	v1 = backup(job, ('a.txt', 'attrib'))[-1]
	# with Only Sync Attributes the versions share the one copy: only the change list shows the change
	assert reads_the_file_before(v1, 'a.txt')
	rows = hist(job, 'a.txt')
	assert events(rows) == [(1, 'attrib'), (0, 'oldest')]
	assert rows[0].size == 1


def e_moved_to_d(job, tree):
	'''V0 of tree (e/f among it, mode 0644, and e mode 0755), then in the monitored tree rm -rf d (where tree has it) and mv e d.'''
	seed_monitor(job, tree)
	os.chmod(os.path.join(job.monitor, 'e', 'f'), 0o644)
	os.chmod(os.path.join(job.monitor, 'e'), 0o755)
	run_backup(job)
	d = os.path.join(job.monitor, 'd')
	if os.path.lexists(d):
		shutil.rmtree(d)
	os.rename(os.path.join(job.monitor, 'e'), d)


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_an_attrib_after_a_folder_replaced_by_a_move_reads_as_the_move(job, only_sync_attributes):
	# FAILS: p3b (rm -rf d; mv e d; chmod d/f as raw events through the real backup): 0.55.8 reads 'attrib'. The collapse drops the deletes
	# the move replaced, so the list holds the move of d/ from e/ and the attrib of d/f, and history took the row's attrib over the move that
	# brought e/f there, though d/f holds e/f's contents
	e_moved_to_d(job, {'d/f': 'old', 'e/f': 'new'})
	os.chmod(os.path.join(job.monitor, 'd', 'f'), 0o600)
	backup_events(job, [(False, 'delete', 'd/f', None), (True, 'delete', 'd', None), (True, 'move', 'd', 'e'), (False, 'attrib', 'd/f', None)],
		only_sync_attributes=only_sync_attributes)
	assert ('attrib', f'{job.monitor}/d/f') in listed_rows(job)
	assert moves(hist(job, 'd/f')) == [(1, 'move', f'{job.monitor}/e/f'), (0, 'oldest', None)]
	v0, v1 = versions(job)
	held = os.path.join(v1.path, 'd', 'f')
	assert open(held).read() == 'new' and os.stat(held).st_mode & 0o7777 == 0o600
	assert open(os.path.join(v0.path, 'd', 'f')).read() == 'old'


def test_an_attrib_after_a_move_reads_as_the_move(job):
	# FAILS: p3c (mv e d; chmod d/f as raw events through the real backup): 0.55.8 reads 'attrib', the row's, over the move that brought e/f
	# to d/f in the same version
	e_moved_to_d(job, {'e/f': 'f', 'keep': 'k'})
	os.chmod(os.path.join(job.monitor, 'd', 'f'), 0o600)
	backup_events(job, [(True, 'move', 'd', 'e'), (False, 'attrib', 'd/f', None)])
	assert ('attrib', f'{job.monitor}/d/f') in listed_rows(job)
	assert moves(hist(job, 'd/f')) == [(1, 'move', f'{job.monitor}/e/f')]


def test_a_folders_attrib_beside_its_move_reads_as_the_move(job):
	# pin: mv e d; chmod d in one batch (the parent's named event): the collapse folds the folder's attrib into its move, so the list holds
	# the move of d/ alone, and the folder d reads 'move' from e on 0.55.8 too
	e_moved_to_d(job, {'e/f': 'f', 'keep': 'k'})
	os.chmod(os.path.join(job.monitor, 'd'), 0o700)
	backup_events(job, [(True, 'move', 'd', 'e'), (True, 'attrib', 'd', None)])
	assert listed_rows(job) == [('move', f'{job.monitor}/d/')]
	assert moves(folder_hist(job, 'd')) == [(1, 'move', f'{job.monitor}/e')]


def test_an_attrib_of_a_folder_its_parents_move_brought_reads_as_the_move(job):
	# FAILS: mv e d; chmod d/s (s a folder) as raw events through the real backup: the list holds the move of d/ from e/ and the attrib of
	# d/s/, and 0.55.8's history of the folder d/s read the row's 'attrib' over the move that brought e/s there
	e_moved_to_d(job, {'e/f': 'f', 'e/s/g': 'g', 'keep': 'k'})
	os.chmod(os.path.join(job.monitor, 'd', 's'), 0o700)
	backup_events(job, [(True, 'move', 'd', 'e'), (True, 'attrib', 'd/s', None)])
	assert ('attrib', f'{job.monitor}/d/s/') in listed_rows(job)
	assert moves(folder_hist(job, 'd/s')) == [(1, 'move', f'{job.monitor}/e/s')]


def test_an_append_after_a_move_stays_a_modify(job):
	# pin: mv e d, then an append to d/f, in one batch: the list's modify of d/f is what history reads, though a move brought the file there
	e_moved_to_d(job, {'e/f': 'f', 'keep': 'k'})
	with open(os.path.join(job.monitor, 'd', 'f'), 'a') as f:
		f.write('+')
	backup_events(job, [(True, 'move', 'd', 'e'), (False, 'modify', 'd/f', None)])
	assert ('modify', f'{job.monitor}/d/f') in listed_rows(job)
	assert moves(hist(job, 'd/f')) == [(1, 'modify', None)]


def test_a_moved_in_files_attrib_is_listed_as_its_row(job, tmp_path, capsys):
	# pin: the design check's e5 (spec section 18, Not an issue): mv e d; chmod d/f as raw events through the real backup. history --files
	# of the folder d lists f's row as the change list holds it, its attrib, which is true (f's attributes changed after it arrived), under
	# the folder's line, which says d moved from e and counts that one change; f's own history reads the move
	e_moved_to_d(job, {'e/f': 'f', 'keep': 'k'})
	os.chmod(os.path.join(job.monitor, 'd', 'f'), 0o600)
	backup_events(job, [(True, 'move', 'd', 'e'), (False, 'attrib', 'd/f', None)])
	assert listed_rows(job) == [('move', f'{job.monitor}/d/'), ('attrib', f'{job.monitor}/d/f')]
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/d', '--files')
	assert (code, err) == (0, '')
	assert out.split('\n')[1:] == [
		f'V1  {at(job, 1)}  moved from {job.monitor}/e; 0 created, 0 modified, 0 deleted, 1 attributes changed',
		'    attrib f',
		'',
	]
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/d/f')
	assert (code, err) == (0, '')
	assert out.split('\n')[1:] == [f'V1  {at(job, 1)}  moved from {job.monitor}/e/f  {rv.show_size(1)}', '']


def test_oldest_kept_copy(job):
	seed_monitor(job, {'a.txt': 'a', 'keep.txt': 'k'})
	run_backup(job)
	write(job, 'keep.txt', 'k1')
	backup(job, ('keep.txt', 'modify'))
	rows = hist(job, 'a.txt')
	assert events(rows) == [(0, 'oldest')] and rows[-1].size == 1
	write(job, 'a.txt', 'a22')
	backup(job, ('a.txt', 'modify'))
	# V0 is pruned: the oldest kept version now holds the real copy
	write(job, 'keep.txt', 'k3')
	backup(job, ('keep.txt', 'modify'), keep_n_versions=3)
	assert [v.number for v in versions(job)] == [1, 2, 3]
	rows = hist(job, 'a.txt')
	assert events(rows) == [(2, 'modify'), (1, 'oldest')]
	assert (rows[0].size, rows[1].size) == (3, 1)


def test_folder_history_counts_and_files(job):
	seed_monitor(job, {'proj/a.py': 'a', 'proj/b.py': 'b', 'other.txt': 'o'})
	run_backup(job)
	write(job, 'proj/a.py', 'a1')
	write(job, 'proj/c.py', 'c')
	os.remove(f'{job.monitor}/proj/b.py')
	write(job, 'other.txt', 'o1')
	backup(job, ('proj/a.py', 'modify'), ('proj/c.py', 'create'), ('proj/b.py', 'delete'), ('other.txt', 'modify'))
	write(job, 'other.txt', 'o2')
	backup(job, ('other.txt', 'modify'))
	write(job, 'proj/sub/d.py', 'd')
	os.chmod(f'{job.monitor}/proj/a.py', 0o600)
	backup(job, ('proj/sub/', 'create'), ('proj/a.py', 'attrib'))
	rows = folder_hist(job, 'proj')
	assert events(rows) == [(3, 'changed'), (1, 'changed'), (0, 'oldest')]
	assert rows[0].counts == {'create': 1, 'modify': 0, 'attrib': 1, 'move': 0, 'delete': 0}
	assert rows[0].files == [('create', 'sub/'), ('attrib', 'a.py')]
	assert rows[1].counts == {'create': 1, 'modify': 1, 'attrib': 0, 'move': 0, 'delete': 1}
	assert rows[1].files == [('modify', 'a.py'), ('create', 'c.py'), ('delete', 'b.py')]
	assert (rows[2].counts, rows[2].files) == ({'create': 0, 'modify': 0, 'attrib': 0, 'move': 0, 'delete': 0}, [])
	assert all(row.size is None and row.source is None for row in rows)
	root = folder_hist(job, '')
	assert events(root) == [(3, 'changed'), (2, 'changed'), (1, 'changed'), (0, 'oldest')]
	assert root[1].files == [('modify', 'other.txt')]
	assert root[0].files == [('create', 'proj/sub/'), ('attrib', 'proj/a.py')]
	assert [row.files for row in folder_hist(job, 'proj', list_files=False)] == [None, None, None]
	rule = rv.ReverbRule(*rule_row(job))
	assert list(rv.history_lines(rule, job.job_vault, rows, 'folder', True)) == [
		f'job {job.job_name}, vault {job.job_vault}',
		f'V3  {at(job, 3)}  1 created, 0 modified, 0 deleted, 1 attributes changed',
		'    create sub/',
		'    attrib a.py',
		f'V1  {at(job, 1)}  1 created, 1 modified, 1 deleted',
		'    modify a.py',
		'    create c.py',
		'    delete b.py',
		f'V0  {at(job, 0)}  oldest kept copy',
	]
	assert list(rv.history_lines(rule, job.job_vault, rows, 'folder', False))[1:] == [
		f'V3  {at(job, 3)}  1 created, 0 modified, 0 deleted, 1 attributes changed',
		f'V1  {at(job, 1)}  1 created, 1 modified, 1 deleted',
		f'V0  {at(job, 0)}  oldest kept copy',
	]


def test_folder_history_boundary(job):
	seed_monitor(job, {'proj/a': 'a', 'project/b': 'b'})
	run_backup(job)
	write(job, 'project/b', 'b1')
	backup(job, ('project/b', 'modify'))
	assert events(folder_hist(job, 'proj')) == [(0, 'oldest')]
	assert events(folder_hist(job, 'project')) == [(1, 'changed'), (0, 'oldest')]


@pytest.mark.parametrize('way', ['swapped', 'moved_over', 'copied_again'])
def test_a_folder_has_a_row_where_only_a_folder_above_it_was_swapped_or_made_anew(job, tmp_path, capsys, way):
	# FAILS, swapped and copied_again: V0 alone, as neither the folder's own row nor its counts tell of it, so a restore at a terminal took that older copy without asking. moved_over was listed for the delete below it
	m = job.monitor
	seed_monitor(job, {'p/sub/x': 'A', 'keep': 'k', **({} if way == 'copied_again' else {'p.new/sub/x': 'B'})})
	run_backup(job)
	if way == 'swapped':
		os.rename(f'{m}/p', f'{m}/p.old')
		os.rename(f'{m}/p.new', f'{m}/p')
		entries = [(True, 'move', 'p.old', 'p'), (True, 'move', 'p', 'p.new')]
	elif way == 'moved_over':
		shutil.rmtree(f'{m}/p')
		os.rename(f'{m}/p.new', f'{m}/p')
		entries = [(False, 'delete', 'p/sub/x', None), (True, 'delete', 'p/sub', None), (True, 'delete', 'p', None), (True, 'move', 'p', 'p.new')]
	else:
		os.rename(f'{m}/p', f'{m}/p.broken')
		write(job, 'p/sub/x', 'B')
		entries = [(True, 'move', 'p.broken', 'p'), (True, 'create', 'p', None)]
	backup_events(job, entries)
	row, said = ((1, 'changed', None), 'changed') if way == 'copied_again' else ((1, 'move', f'{m}/p.new/sub'), f'moved from {m}/p.new/sub')
	if way == 'moved_over':
		said += '; 0 created, 0 modified, 1 deleted'
	assert moves(folder_hist(job, 'p/sub')) == [row, (0, 'oldest', None)]
	# the picker offers both, so none is taken without asking
	assert [found.version.number for found in rv.restore_candidates(job.job_vault, versions(job), m, 'p/sub', 'folder')] == [1, 0]
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{m}/p/sub')
	assert (code, err, out.split('\n')[1:]) == (0, '', [f'V1  {at(job, 1)}  {said}', f'V0  {at(job, 0)}  oldest kept copy', ''])


def test_a_folder_that_nothing_touched_has_no_row(job):
	# pins that the row above comes of what the change list says of the folders above: a version holds a folder of its own wherever something below was recorded, and that is no change of the folder beside it
	seed_monitor(job, {'p/sub/x': 'A', 'p/other/y': 'y', 'q/z': 'z', 'keep': 'k'})
	run_backup(job)
	write(job, 'keep', 'k1')
	backup(job, ('keep', 'modify'))
	write(job, 'p/sub/x', 'A2')
	backup(job, ('p/sub/x', 'modify'))
	assert events(folder_hist(job, 'p/sub')) == [(2, 'changed'), (0, 'oldest')]
	assert events(folder_hist(job, 'p/other')) == events(folder_hist(job, 'q')) == [(0, 'oldest')]


def test_a_folder_that_each_version_holds_anew_has_no_row_for_that(job):
	# pins it for a vault that 0.54 wrote, converted: every version there is a plain tree, its folders real ones of its own
	for number, (timestamp, text) in enumerate(((T0, 'v0'), (T1, 'v1'))):
		write_committed_version(job, number, {'keep': text, 'p/sub/x': 'A'}, timestamp, rows=[('keep', 'modify', None)])
	assert events(folder_hist(job, 'p/sub')) == events(folder_hist(job, 'p')) == [(0, 'oldest')]


def test_a_version_whose_list_names_files_outside_the_jobs_path_is_shown(job):
	# FAILS: left out of the folder's history, as no row of its list lies below the folder. The lists are an older release's, which name no path, and the job's is now a folder of the one it had, so
	# they hold names of both kinds
	seed_monitor(job, {'sub/a': 'a', 'gone/g': 'g', 'b/z': 'z'})
	run_backup(job)
	write(job, 'sub/a', 'a1')
	write(job, 'b/z', 'z1')
	backup(job, ('sub/a', 'modify'), ('b/z', 'modify'))
	write(job, 'new/n', 'n')
	shutil.rmtree(f'{job.monitor}/gone')
	backup(job, ('new/', 'create'), ('gone/', 'delete'))
	as_an_older_release_wrote(*versions(job))
	now = job._replace(monitor=f'{job.monitor}/b')
	untold = 'what changed, if anything, cannot be told: its change list names the files under another path'
	rule = rv.ReverbRule(*rule_row(now))
	every = [f'V2  {at(job, 2)}  {untold}', f'V1  {at(job, 1)}  {untold}', f'V0  {at(job, 0)}  oldest kept copy']
	for rel, lines in (('sub', every), ('', every), ('new', [f'V2  {at(job, 2)}  created; {untold}']),
			('gone', [f'V2  {at(job, 2)}  deleted; {untold}', f'V1  {at(job, 1)}  {untold}', f'V0  {at(job, 0)}  oldest kept copy'])):
		# with --files no paths are listed under such a version either: V1 changed b/z, which lies under the job's path
		assert list(rv.history_lines(rule, job.job_vault, folder_hist(now, rel), 'folder', True))[1:] == lines, rel
	# a file is told by its copies
	assert events(hist(now, 'sub/a')) == [(1, 'changed'), (0, 'oldest')]


def test_a_job_on_the_root_folder_has_every_name_under_its_path(job):
	# pin: the job's path is `/`, the one path that ends in a slash
	job = job._replace(monitor='/')
	for number, (timestamp, text) in enumerate(((T0, 'v0'), (T1, 'v1'))):
		write_committed_version(job, number, {'etc/hosts': text, 'usr/f': 'f'}, timestamp, rows=[('etc/hosts', 'modify', None), ('', 'attrib', None)])
	assert [events(folder_hist(job, rel)) for rel in ('', 'etc', 'usr')] == [[(1, 'attrib'), (0, 'oldest')], [(1, 'changed'), (0, 'oldest')], [(0, 'oldest')]]
	assert folder_hist(job, '')[0].counts == folder_hist(job, 'etc')[0].counts == {'create': 0, 'modify': 1, 'attrib': 0, 'move': 0, 'delete': 0}


def test_folder_created_moved_and_deleted_whole(job):
	# a folder created, moved or deleted as a whole has one change list row, for the folder itself
	seed_monitor(job, {'keep': 'k'})
	run_backup(job)
	write(job, 'proj/f', 'f')
	write(job, 'proj/sub/g', 'g')
	backup(job, ('proj/', 'create'))
	os.rename(f'{job.monitor}/proj', f'{job.monitor}/moved')
	backup(job, ('moved/', 'move', 'proj/'))
	os.chmod(f'{job.monitor}/moved', 0o700)
	backup(job, ('moved/', 'attrib'))
	shutil.rmtree(f'{job.monitor}/moved')
	backup(job, ('moved/', 'delete'))
	m = job.monitor
	assert moves(folder_hist(job, 'proj')) == [(2, 'moved_away', f'{m}/moved'), (1, 'create', None)]
	moved = folder_hist(job, 'moved')
	assert moves(moved) == [(4, 'delete', None), (3, 'attrib', None), (2, 'move', f'{m}/proj')]
	# the folder's own row is not counted under it
	assert all(not any(row.counts.values()) and row.files == [] for row in moved)
	assert moves(folder_hist(job, 'moved/sub')) == [(4, 'delete', None), (2, 'move', f'{m}/proj/sub')]
	# the files went along with their folder
	assert moves(hist(job, 'moved/sub/g')) == [(4, 'delete', None), (2, 'move', f'{m}/proj/sub/g')]
	assert moves(hist(job, 'proj/sub/g')) == [(2, 'moved_away', f'{m}/moved/sub/g'), (1, 'create', None)]
	rule = rv.ReverbRule(*rule_row(job))
	assert list(rv.history_lines(rule, job.job_vault, moved, 'folder', True))[1:] == [
		f'V4  {at(job, 4)}  deleted',
		f'V3  {at(job, 3)}  attributes changed',
		f'V2  {at(job, 2)}  moved from {m}/proj',
	]


def test_a_move_then_a_folder_move_names_the_source_the_version_below_held(job):
	# mv b/b h/x; mv h b/f: the list holds the two moves in the order they happened, and no version held h/x
	m = job.monitor
	write(job, 'b/b', 'payload')
	os.makedirs(f'{m}/h')
	run_backup(job)
	os.rename(f'{m}/b/b', f'{m}/h/x')
	os.rename(f'{m}/h', f'{m}/b/f')
	backup_events(job, [(False, 'move', 'h/x', 'b/b'), (True, 'move', 'b/f', 'h')], keep_n_versions=0)
	assert moves(hist(job, 'b/f/x')) == [(1, 'move', f'{m}/b/b')]
	assert moves(hist(job, 'b/b')) == [(1, 'moved_away', f'{m}/b/f/x'), (0, 'oldest', None)]


def test_a_swap_of_two_names_through_a_third_names_each_others(job):
	m = job.monitor
	write(job, 'p', 'P')
	write(job, 'q', 'Q')
	run_backup(job)
	os.rename(f'{m}/p', f'{m}/t')
	os.rename(f'{m}/q', f'{m}/p')
	os.rename(f'{m}/t', f'{m}/q')
	backup_events(job, [(False, 'move', 't', 'p'), (False, 'move', 'p', 'q'), (False, 'move', 'q', 't')], keep_n_versions=0)
	# the collapse follows the third name, so the list holds the two moves side by side
	changes = {name: rv.path_changes(versions(job)[1].change_list, f'{m}/{name}') for name in ('p', 'q')}
	assert (changes['p'].moved_from, changes['p'].moved_to) == (f'{m}/q', f'{m}/q')
	assert (changes['q'].moved_from, changes['q'].moved_to) == (f'{m}/p', f'{m}/p')


def test_a_file_deleted_before_its_folder_moves_reads_as_deleted(job):
	m = job.monitor
	write(job, 'e/sub', 'S')
	write(job, 'e/kept', 'K')
	run_backup(job)
	os.remove(f'{m}/e/sub')
	os.rename(f'{m}/e', f'{m}/g')
	backup_events(job, [(False, 'delete', 'e/sub', None), (True, 'move', 'g', 'e')], keep_n_versions=0)
	assert moves(hist(job, 'e/sub'))[0][:2] == (1, 'delete')
	assert moves(hist(job, 'e/kept'))[0] == (1, 'moved_away', f'{m}/g/kept')


def test_a_folder_rotated_into_an_archive_names_the_folder_it_was(job):
	# mv site site.old; mv site.new site; mv site.old archive/site-1: the collapse keeps `site <- site.new` and `archive/site-1 <- site`
	m = job.monitor
	seed_monitor(job, {'site/index': 'old', 'site.new/index': 'new', 'archive/keep': 'k'})
	run_backup(job)
	os.rename(f'{m}/site', f'{m}/site.old')
	os.rename(f'{m}/site.new', f'{m}/site')
	os.rename(f'{m}/site.old', f'{m}/archive/site-1')
	backup_events(job, [(True, 'move', 'site.old', 'site'), (True, 'move', 'site', 'site.new'), (True, 'move', 'archive/site-1', 'site.old')], keep_n_versions=0)
	assert moves(folder_hist(job, 'archive/site-1'))[0] == (1, 'move', f'{m}/site')
	assert moves(folder_hist(job, 'site.new'))[0] == (1, 'moved_away', f'{m}/site')


def test_a_file_rotated_into_an_archive_names_the_file_it_was(job):
	m = job.monitor
	seed_monitor(job, {'app.conf': 'old', 'app.conf.new': 'new', 'old/keep': 'k'})
	run_backup(job)
	os.rename(f'{m}/app.conf', f'{m}/app.conf.bak')
	os.rename(f'{m}/app.conf.new', f'{m}/app.conf')
	os.rename(f'{m}/app.conf.bak', f'{m}/old/app.conf.1')
	backup_events(job, [(False, 'move', 'app.conf.bak', 'app.conf'), (False, 'move', 'app.conf', 'app.conf.new'), (False, 'move', 'old/app.conf.1', 'app.conf.bak')], keep_n_versions=0)
	assert moves(hist(job, 'app.conf.new'))[0] == (1, 'moved_away', f'{m}/app.conf')
	changes = rv.path_changes(versions(job)[1].change_list, f'{m}/old/app.conf.1')
	assert changes.moved_from == f'{m}/app.conf'


def test_a_file_moved_out_of_a_folder_that_then_moves_is_not_said_to_move_with_it(job):
	# mv d/x t; mv d e; mv t e/y: the rows are `e <- d` and `e/y <- d/x`, and no version held e/x
	m = job.monitor
	seed_monitor(job, {'d/x': 'X', 'd/k': 'K'})
	run_backup(job)
	os.rename(f'{m}/d/x', f'{m}/t')
	os.rename(f'{m}/d', f'{m}/e')
	os.rename(f'{m}/t', f'{m}/e/y')
	backup_events(job, [(False, 'move', 't', 'd/x'), (True, 'move', 'e', 'd'), (False, 'move', 'e/y', 't')], keep_n_versions=0)
	assert moves(hist(job, 'e/y'))[0] == (1, 'move', f'{m}/d/x')
	assert moves(hist(job, 'd/x'))[0] == (1, 'moved_away', f'{m}/e/y')
	assert moves(hist(job, 'd/k'))[0] == (1, 'moved_away', f'{m}/e/k')
	assert moves(hist(job, 'e/k'))[0] == (1, 'move', f'{m}/d/k')


def test_a_rotation_of_three_names_each_file_the_name_it_came_from(job):
	m = job.monitor
	seed_monitor(job, {'a': 'A', 'b': 'B', 'c': 'C'})
	run_backup(job)
	os.rename(f'{m}/a', f'{m}/t')
	os.rename(f'{m}/c', f'{m}/a')
	os.rename(f'{m}/b', f'{m}/c')
	os.rename(f'{m}/t', f'{m}/b')
	backup_events(job, [(False, 'move', 't', 'a'), (False, 'move', 'a', 'c'), (False, 'move', 'c', 'b'), (False, 'move', 'b', 't')], keep_n_versions=0)
	changes = {name: rv.path_changes(versions(job)[1].change_list, f'{m}/{name}') for name in 'abc'}
	assert {name: (change.moved_from, change.moved_to) for name, change in changes.items()} == {
		'a': (f'{m}/c', f'{m}/b'), 'b': (f'{m}/a', f'{m}/c'), 'c': (f'{m}/b', f'{m}/a')}


def test_a_folder_moved_out_of_the_tree_before_its_parent_moves_reads_as_deleted(job, tmp_path):
	# mv e/sub /outside; mv e g: one delete row for the folder, none for the file in it, and the file did not go to g
	m = job.monitor
	write(job, 'e/sub/f', 'F')
	write(job, 'e/kept', 'K')
	run_backup(job)
	shutil.move(f'{m}/e/sub', str(tmp_path / 'outside'))
	os.rename(f'{m}/e', f'{m}/g')
	backup_events(job, [(True, 'delete', 'e/sub', None), (True, 'move', 'g', 'e')], keep_n_versions=0)
	assert moves(hist(job, 'e/sub/f'))[0][:2] == (1, 'delete')
	assert moves(folder_hist(job, 'e/sub'))[0][:2] == (1, 'delete')
	assert moves(hist(job, 'e/kept'))[0] == (1, 'moved_away', f'{m}/g/kept')


def test_a_file_moved_out_of_a_folder_that_is_then_deleted_is_followed_to_where_it_went(job):
	# mv d/a c/b; rm -r d; mv c b/c: the delete of d does not end what the file did after it left
	m = job.monitor
	write(job, 'd/a', 'A')
	write(job, 'd/b', 'B')
	os.makedirs(f'{m}/c')
	run_backup(job)
	os.rename(f'{m}/d/a', f'{m}/c/b')
	shutil.rmtree(f'{m}/d')
	os.makedirs(f'{m}/b')
	os.rename(f'{m}/c', f'{m}/b/c')
	backup_events(job, [(False, 'move', 'c/b', 'd/a'), (False, 'delete', 'd/b', None), (True, 'delete', 'd', None), (True, 'create', 'b', None), (True, 'move', 'b/c', 'c')], keep_n_versions=0)
	assert moves(hist(job, 'd/a'))[0] == (1, 'moved_away', f'{m}/b/c/b')
	assert moves(hist(job, 'd/b'))[0][:2] == (1, 'delete')


def test_a_folder_moved_out_of_a_folder_that_is_then_deleted_takes_its_files_to_where_it_went(job):
	# mv d/s t; rm -r d; mv t u: the rows are the deletes of d/b and d/, and `u <- d/s`, whose source is the folder and not the file
	m = job.monitor
	write(job, 'd/s/f', 'F')
	write(job, 'd/b', 'B')
	run_backup(job)
	os.rename(f'{m}/d/s', f'{m}/t')
	shutil.rmtree(f'{m}/d')
	os.rename(f'{m}/t', f'{m}/u')
	backup_events(job, [(False, 'delete', 'd/b', None), (True, 'delete', 'd', None), (True, 'move', 'u', 'd/s')], keep_n_versions=0)
	assert moves(hist(job, 'd/s/f'))[0] == (1, 'moved_away', f'{m}/u/f')
	assert moves(hist(job, 'u/f'))[0] == (1, 'move', f'{m}/d/s/f')
	assert moves(hist(job, 'd/b'))[0][:2] == (1, 'delete')


def test_a_file_moved_into_a_folder_that_then_moves_is_followed_forward(job):
	m = job.monitor
	write(job, 'k', 'K')
	os.makedirs(f'{m}/g')
	run_backup(job)
	os.rename(f'{m}/k', f'{m}/g/k')
	os.rename(f'{m}/g', f'{m}/h')
	backup_events(job, [(False, 'move', 'g/k', 'k'), (True, 'move', 'h', 'g')], keep_n_versions=0)
	assert moves(hist(job, 'h/k')) == [(1, 'move', f'{m}/k')]
	assert moves(hist(job, 'k'))[0] == (1, 'moved_away', f'{m}/h/k')


def test_history_root_and_trailing_slash(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a': 'a', 'keep': 'k'})
	run_backup(job)
	write(job, 'proj/a', 'a1')
	backup(job, ('proj/a', 'modify'))
	write_rule(job)
	assert rv.path_kind(job.job_vault, versions(job), '') == 'folder'
	for path in (job.monitor, job.monitor + '/', job.monitor + '/proj/', job.monitor + '/proj'):
		code, out, err = history(tmp_path, capsys, path, '--files')
		assert (code, err) == (0, '')
		lines = out.split('\n')
		assert lines[1] == f'V1  {at(job, 1)}  0 created, 1 modified, 0 deleted'
		assert lines[2] == ('    modify proj/a' if path.rstrip('/') == job.monitor else '    modify a')
		assert lines[3] == f'V0  {at(job, 0)}  oldest kept copy'


def test_history_never_backed_up(job, tmp_path, capsys):
	skip_file = tmp_path / 'skip.txt'
	skip_file.write_text('build/\n')
	seed_monitor(job, {'keep': 'k', 'build/x': 'x'})
	run_backup(job, skip_list=rv.SkipList(job.monitor, ['build/']))
	write_rule(job, skip_list_file=str(skip_file))
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/build/x')
	assert (code, err) == (0, '')
	assert out.split('\n')[:2] == [f'job {job.job_name}, vault {job.job_vault}',
		f'{job.monitor}/build/x was never backed up; it matches the skip pattern build/']
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/nothing.txt')
	assert (code, err) == (0, '')
	assert out.split('\n')[1] == f'{job.monitor}/nothing.txt was never backed up'
	# a skip list that cannot be read only leaves the pattern out
	write_rule(job, skip_list_file=str(tmp_path / 'missing.txt'))
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/build/x')
	assert code == 0 and out.split('\n')[1] == f'{job.monitor}/build/x was never backed up'


def test_skip_list_deciding_pattern():
	skip = rv.SkipList('/m', ['build/', '*.tmp', '!keep.tmp', 'cache/', '!cache/keep'])
	assert skip.deciding_pattern('build/x/y', False) == 'build/'
	# the walk never goes into a skipped folder, so a pattern taking a path back below it does not count
	assert skip.deciding_pattern('cache/keep', False) == 'cache/'
	assert skip.deciding_pattern('a/b.tmp', False) == '*.tmp'
	assert skip.deciding_pattern('a/keep.tmp', False) is None
	assert (skip.deciding_pattern('build', True), skip.deciding_pattern('build', False)) == ('build/', None)
	assert skip.deciding_pattern('', True) is None
	assert rv.SkipList('/m').deciding_pattern('a', False) is None


def test_history_streams_change_lists(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)
	for name in ('readTabularFile', 'readTSV'):
		reader = getattr(TSVZ, name)

		def no_change_lists(path, *args, reader=reader, **kwargs):
			if rv.CONTENT_FILE_EXTENSION_NAME in str(path):
				raise RuntimeError(f'a change list was loaded whole: {path}')
			return reader(path, *args, **kwargs)
		monkeypatch.setattr(TSVZ, name, no_change_lists)
	read = []
	iter_change_list = rv.iter_change_list
	monkeypatch.setattr(rv, 'iter_change_list', lambda path: read.append(path) or iter_change_list(path))
	newer = sorted(version.change_list for version in versions(job)[1:])
	# a.txt is in V1 to V3 only (V4 and the oldest version lack it, and V4's list would say nothing of it)
	of_a = sorted(version.change_list for version in versions(job)[1:4])
	for path, extra, expected in ((f'{job.monitor}/a.txt', (), of_a), (job.monitor, ('--files',), newer)):
		read.clear()
		code, out, err = history(tmp_path, capsys, path, *extra)
		assert (code, err) == (0, '')
		# each change list once, and the oldest version's not at all: it is shown as the oldest copy, not as a change
		assert sorted(read) == expected
	assert f'V3  {at(job, 3)}  0 created, 0 modified, 0 deleted, 1 moved' in out


def test_history_command_output(job, tmp_path, capsys):
	a_txt_lifetime(job)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (0, '')
	assert out.split('\n') == [
		f'job {job.job_name}, vault {job.job_vault}',
		f'V3  {at(job, 3)}  moved to {job.monitor}/b/a.txt',
		f'V2  {at(job, 2)}  modified  {rv.show_size(3)}',
		f'V1  {at(job, 1)}  created  {rv.show_size(2)}',
		'',
	]
	code, out, err = history(tmp_path, capsys, 'b/a.txt', '--job', job.job_name)
	assert (code, err) == (0, '')
	assert out.split('\n')[1:] == [
		f'V4  {at(job, 4)}  deleted',
		f'V3  {at(job, 3)}  moved from {job.monitor}/a.txt  {rv.show_size(3)}',
		'',
	]


def test_history_labels():
	version = rv.KeptVersion(7, '/v/V7', 'V7', 0.0, 0, 0, '/v/V7.nsv', 0.0)
	labels = [rv.history_label(rv.HistoryRow(version, event, None, source, None, None)) for event, source in (
		('create', None), ('modify', None), ('attrib', None), ('move', '/m/old'), ('moved_away', '/m/new'),
		('delete', None), ('changed', None), ('oldest', None))]
	assert labels == ['created', 'modified', 'attributes changed', 'moved from /m/old', 'moved to /m/new', 'deleted',
		'changed', 'oldest kept copy']


def snapshot(top):
	found = {}
	for folder, names, files in os.walk(top):
		for name in names + files:
			path = os.path.join(folder, name)
			st = os.lstat(path)
			found[path] = (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_uid, st.st_gid, os.readlink(path) if os.path.islink(path) else None)
	return found


def test_history_writes_nothing(job, tmp_path, capsys):
	a_txt_lifetime(job)
	write_rule(job)
	before = snapshot(job.vault), snapshot(job.monitor), open(job.rule_path, 'rb').read()
	for path, extra in ((f'{job.monitor}/a.txt', ()), (job.monitor, ('--files',)), (f'{job.monitor}/b', ()), (f'{job.monitor}/none', ())):
		assert history(tmp_path, capsys, path, *extra)[0] == 0
	# no manifest opened (sqlite would leave files beside it), nothing in the vault or the rule file touched
	assert (snapshot(job.vault), snapshot(job.monitor), open(job.rule_path, 'rb').read()) == before
	assert os.listdir(state_dir(tmp_path)) == [f'job-{job.job_name}.history.lock']


def test_history_holds_the_history_lock_while_reading(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)
	held = []
	list_versions = rv.list_versions

	def checking(job_vault):
		fd = os.open(rv.job_lock_path(job.job_name, 'history', state_dir(tmp_path)), os.O_RDWR)
		try:
			fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
			held.append(False)
		except BlockingIOError:
			held.append(True)
		finally:
			os.close(fd)
		return list_versions(job_vault)
	monkeypatch.setattr(rv, 'list_versions', checking)
	assert history(tmp_path, capsys, f'{job.monitor}/a.txt')[0] == 0
	assert held == [True]


def test_history_lock_it_cannot_take_is_an_error(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)

	def refuse(self):
		raise PermissionError(13, 'Permission denied', rv.job_lock_path(self.job_name, self.kind, self.state_dir))
	monkeypatch.setattr(rv.JobLock, '__enter__', refuse)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert 'history lock' in err and 'Permission denied' in err and 'Traceback' not in err


def test_history_vault_it_cannot_read_is_an_error(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)

	def unreadable(job_vault):
		raise OSError(107, 'Transport endpoint is not connected', job_vault)
	monkeypatch.setattr(rv, 'list_versions', unreadable)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert f'The vault {job.job_vault} cannot be read: ' in err and 'not connected' in err


def test_history_of_a_stale_vault_mount_is_an_error(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)
	real_stat = os.stat

	def stale(path, *args, **kwargs):
		if str(path) == job.job_vault:
			raise OSError(107, 'Transport endpoint is not connected', path)
		return real_stat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', stale)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert f'The vault {job.job_vault} cannot be read: ' in err and 'not connected' in err


def test_history_says_when_the_vault_is_not_there(job, tmp_path, capsys):
	a_txt_lifetime(job)
	write_rule(job)
	# the vault's disk not mounted: its mount point is an empty folder
	shutil.rmtree(job.vault)
	os.makedirs(job.vault)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert err == f'The vault {job.job_vault} is not there (is its disk mounted?)\n'
	# a vault that is there with no versions yet, or shows none
	os.makedirs(job.job_vault)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (0, '')
	assert out.split('\n')[1] == f'no kept version holds {job.monitor}/a.txt: there is none in {job.job_vault}'


def test_folder_history_counts_what_moved_out_as_deleted(job):
	seed_monitor(job, {'proj/a': 'a', 'proj/sub/b': 'b', 'proj/keep': 'k', 'other/': None})
	run_backup(job)
	os.rename(f'{job.monitor}/proj/a', f'{job.monitor}/other/a')
	backup(job, ('other/a', 'move', 'proj/a'))
	os.rename(f'{job.monitor}/proj/sub', f'{job.monitor}/other/sub')
	backup(job, ('other/sub/', 'move', 'proj/sub/'))
	rows = folder_hist(job, 'proj')
	assert events(rows) == [(2, 'changed'), (1, 'changed'), (0, 'oldest')]
	assert [(row.counts['delete'], row.files) for row in rows[:2]] == [(1, [('moved_away', 'sub/')]), (1, [('moved_away', 'a')])]
	assert [(row.counts['move'], row.files) for row in folder_hist(job, 'other')[:2]] == [(1, [('move', 'sub/')]), (1, [('move', 'a')])]
	rule = rv.ReverbRule(*rule_row(job))
	assert list(rv.history_lines(rule, job.job_vault, rows, 'folder', True))[1:5] == [
		f'V2  {at(job, 2)}  0 created, 0 modified, 1 deleted',
		'    moved_away sub/',
		f'V1  {at(job, 1)}  0 created, 0 modified, 1 deleted',
		'    moved_away a',
	]


def test_history_shows_odd_names_escaped(job, tmp_path, capsys):
	# monitored names are anyone's to choose: a name must not drive the terminal or pass for another line
	seed_monitor(job, {'keep': 'k'})
	run_backup(job)
	write(job, 'evil\x1b[31m.txt', 'e')
	backup(job, ('evil\x1b[31m.txt', 'create'))
	os.rename(f'{job.monitor}/evil\x1b[31m.txt', f'{job.monitor}/two\nlines.txt')
	backup(job, ('two\nlines.txt', 'move', 'evil\x1b[31m.txt'))
	write_rule(job)
	code, out, err = history(tmp_path, capsys, job.monitor, '--files')
	assert (code, err) == (0, '')
	assert out.split('\n')[1:5] == [
		f'V2  {at(job, 2)}  0 created, 0 modified, 0 deleted, 1 moved',
		'    move two\\x0alines.txt',
		f'V1  {at(job, 1)}  1 created, 0 modified, 0 deleted',
		'    create evil\\x1b[31m.txt',
	]
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/two\nlines.txt')
	assert (code, err) == (0, '')
	assert out.split('\n')[1] == f'V2  {at(job, 2)}  moved from {job.monitor}/evil\\x1b[31m.txt  {rv.show_size(1)}'
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/never\x1b]0;title\x07')
	assert code == 0 and out.split('\n')[1] == f'{job.monitor}/never\\x1b]0;title\\x07 was never backed up'
	# and what a command refuses with
	code, out, err = history(tmp_path, capsys, '/elsewhere/\x1b[2J')
	assert code == rv.EXIT_USAGE and err.startswith('/elsewhere/\\x1b[2J is not under')
	assert '\x1b' not in out + err


def test_history_prints_a_name_that_is_not_utf8(job, tmp_path, capsys):
	name = os.fsdecode(b'bad\xff.txt')
	write_committed_version(job, 0, {'keep': 'k'}, timestamp=T0, current=False)
	v1 = write_committed_version(job, 1, {'keep': 'k'}, timestamp=T1)
	with open(os.path.join(os.fsencode(v1), b'bad\xff.txt'), 'w') as f:
		f.write('x')
	change_list = versions(job)[1].change_list
	with open(change_list, 'ab') as f:
		f.write(os.fsencode(job.monitor) + b'/bad\xff.txt\x002021-01-02T00:00:00\x00create\x00None\n')
	write_rule(job)
	code, out, err = history(tmp_path, capsys, job.monitor, '--files')
	assert (code, err) == (0, '')
	assert '    create bad\\xff.txt' in out.split('\n')
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/{name}')
	assert (code, err) == (0, '')
	assert out.split('\n')[1] == f'V1  {at(job, 1)}  created  {rv.show_size(1)}'
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/other{name}')
	assert code == 0 and out.split('\n')[1] == f'{job.monitor}/otherbad\\xff.txt was never backed up'


def test_history_reads_only_change_lists_next_to_the_path_and_resolves_each_version_once(job, monkeypatch):
	seed_monitor(job, {'keep.txt': 'k'})
	run_backup(job)
	for number in range(1, 7):
		write(job, 'keep.txt', f'k{number}')
		entries = [('keep.txt', 'modify')]
		if number == 2:
			write(job, 'x.txt', 'x')
			entries.append(('x.txt', 'create'))
		if number == 5:
			os.remove(f'{job.monitor}/x.txt')
			entries.append(('x.txt', 'delete'))
		backup(job, *entries)
	read, walked = [], []
	real_changes, real_walk = rv.path_changes, rv.read_walked
	monkeypatch.setattr(rv, 'path_changes', lambda change_list, *args, **kwargs: read.append(change_list) or real_changes(change_list, *args, **kwargs))
	monkeypatch.setattr(rv, 'read_walked', lambda job_vault, name, *args: walked.append(name) or real_walk(job_vault, name, *args))
	rows = hist(job, 'x.txt')
	assert events(rows) == [(5, 'delete'), (2, 'create')]
	# V2 to V5 hold the file or lost it; V0, V1 and V6 never meet it
	assert sorted(read) == sorted(v.change_list for v in versions(job) if 2 <= v.number <= 5)
	assert sorted(walked) == sorted(v.name for v in versions(job))


def test_history_files_prints_each_row_as_it_is_produced(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	for number in range(1, 4):
		write(job, 'a.txt', 'a' * (number + 1))
		backup(job, ('a.txt', 'modify'))
	write_rule(job)
	seen = []
	real = rv.path_changes
	def watch(change_list, *args, **kwargs):
		seen.append(capsys.readouterr().out)
		return real(change_list, *args, **kwargs)
	monkeypatch.setattr(rv, 'path_changes', watch)
	code, out, err = history(tmp_path, capsys, job.monitor, '--files')
	assert code == 0
	# what each read finds already printed since the last: V3 is produced first, and is out (with its files) when V2's list is read
	assert len(seen) == 3 and seen[0] == f'job {job.job_name}, vault {job.job_vault}\n'
	assert seen[1].split('\n')[:2] == [f'V3  {at(job, 3)}  0 created, 1 modified, 0 deleted', '    modify a.txt']
	assert seen[2].startswith(f'V2  {at(job, 2)}')
	assert out.endswith(f'V0  {at(job, 0)}  oldest kept copy\n')


def test_a_move_row_without_a_source_shows_no_source(job):
	# moves come from the rows alone: which way a link points means nothing on design R
	a_txt_lifetime(job)
	moved_list = versions(job)[3].change_list
	with open(moved_list, encoding='utf-8', newline='\n') as f:
		lines = f.read().split('\n')
	rows = [line.split('\0') for line in lines]
	for fields in rows[1:]:
		if len(fields) == 4 and fields[2] == 'move':
			fields[3] = ''
	with open(moved_list, 'w', encoding='utf-8', newline='\n') as f:
		f.write('\n'.join('\0'.join(fields) for fields in rows))
	moved = hist(job, 'b/a.txt')[1]
	assert (moved.version.number, moved.event, moved.source) == (3, 'move', None)


def test_never_backed_up_knows_a_folder_from_its_trailing_slash(job, tmp_path, capsys):
	skip_file = tmp_path / 'skip.txt'
	skip_file.write_text('cache/\n')
	seed_monitor(job, {'keep': 'k'})
	run_backup(job)
	write_rule(job, skip_list_file=str(skip_file))
	pattern = 'it matches the skip pattern cache/'
	# a skipped folder that is gone, and no live tree to ask: only the slash says it is one
	assert pattern not in history(tmp_path, capsys, f'{job.monitor}/cache')[1]
	assert pattern in history(tmp_path, capsys, f'{job.monitor}/cache/')[1]
	os.makedirs(f'{job.monitor}/cache')
	assert pattern in history(tmp_path, capsys, f'{job.monitor}/cache')[1]


class ClosedAfter:
	'''A stdout whose reader went away after the first line.'''
	def __init__(self):
		self.written = []

	def write(self, text):
		if self.written:
			raise BrokenPipeError(32, 'Broken pipe')
		self.written.append(text)
		return len(text)

	def flush(self):
		pass


def test_history_on_a_closed_output_stops_quietly(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)
	capsys.readouterr()
	out = ClosedAfter()
	monkeypatch.setattr('sys.stdout', out)
	code = rv.run_command(['history', f'{job.monitor}/a.txt', '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', state_dir(tmp_path)])
	assert code == rv.EXIT_COMMAND_FAILED and out.written
	assert capsys.readouterr().err == ''


def test_history_vault_error_part_way_is_still_the_vault(job, tmp_path, capsys, monkeypatch):
	a_txt_lifetime(job)
	write_rule(job)
	# the first version's, asked once the others are printed
	real = rv.read_walked
	def failing(job_vault, name, *args):
		if name == versions(job)[1].name:
			raise OSError(5, 'Input/output error')
		return real(job_vault, name, *args)
	monkeypatch.setattr(rv, 'read_walked', failing)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert code == rv.EXIT_COMMAND_FAILED and f'The vault {job.job_vault} cannot be read' in err


def test_history_of_a_name_with_a_carriage_return(job, tmp_path, capsys):
	# a \r is a line break to some readers, and a name holding one must stay one row, one path, and print escaped
	seed_monitor(job, {'keep': 'k'})
	run_backup(job)
	write(job, 'a\rb.txt', 'x')
	backup(job, ('a\rb.txt', 'create'))
	write(job, 'a\rb.txt', 'xy')
	backup(job, ('a\rb.txt', 'modify'))
	write_rule(job)
	assert events(hist(job, 'a\rb.txt')) == [(2, 'modify'), (1, 'create')]
	code, out, err = history(tmp_path, capsys, job.monitor, '--files')
	assert (code, err) == (0, '')
	assert '\r' not in out and out.split('\n').count('    create a\\x0db.txt') == 1 and '    modify a\\x0db.txt' in out.split('\n')
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a\rb.txt')
	assert (code, err) == (0, '') and '\r' not in out
	assert out.split('\n')[1] == f'V2  {at(job, 2)}  modified  {rv.show_size(2)}'


def test_a_file_moved_to_another_depth_and_back_has_each_move_in_its_history(job):
	seed_monitor(job, {'keep.txt': 'k', 'deep/er/': None})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	backup(job, ('a.txt', 'create'))
	os.rename(f'{job.monitor}/a.txt', f'{job.monitor}/deep/er/a.txt')
	backup(job, ('deep/er/a.txt', 'move', 'a.txt'))
	os.rename(f'{job.monitor}/deep/er/a.txt', f'{job.monitor}/a.txt')
	backup(job, ('a.txt', 'move', 'deep/er/a.txt'))
	# V3 moved it back: at a.txt it is a move from deep, then what V2 took away, then its creation
	assert moves(hist(job, 'a.txt')) == [(3, 'move', f'{job.monitor}/deep/er/a.txt'), (2, 'moved_away', f'{job.monitor}/deep/er/a.txt'), (1, 'create', None)]
	assert moves(hist(job, 'deep/er/a.txt')) == [(3, 'moved_away', f'{job.monitor}/a.txt'), (2, 'move', f'{job.monitor}/a.txt')]
	# the tree holds the one copy, which both moves carried
	assert rv.read_vault_record(versions(job)[3].path, 'a.txt').size == 2


def test_a_file_deleted_and_made_again_shows_both_lives(job):
	seed_monitor(job, {'keep.txt': 'k'})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	backup(job, ('a.txt', 'create'))
	os.remove(f'{job.monitor}/a.txt')
	backup(job, ('a.txt', 'delete'))
	write(job, 'a.txt', 'a333')
	backup(job, ('a.txt', 'create'))
	rows = hist(job, 'a.txt')
	assert events(rows) == [(3, 'create'), (2, 'delete'), (1, 'create')]
	assert [row.size for row in rows] == [4, None, 2]
	assert rv.path_kind(job.job_vault, versions(job), 'a.txt') == 'file'


# ---- round 0.55.7 Task 7 (spec section 9): a version's change list names only what its replay applied


needs_unreadable = pytest.mark.skipif(os.geteuid() == 0, reason='as root a mode-000 file reads: Docker runs this as uid 65534')


def labels(rows):
	'''Each row's version number and what history says happened in it.'''
	return [(row.version.number, rv.history_label(row)) for row in rows]


def listed_changes(job, rel):
	'''rv.path_changes() of the newest version's change list for the monitored path at rel, as history reads it.'''
	return rv.path_changes(versions(job)[-1].change_list, os.path.join(job.monitor, rel))


def moved_into_a_folder_at_4041_bytes(job):
	'''
	V0 of a and x, then V1, which renames x into a folder whose path in the version is 4,041 bytes (a rename writes no temporary name, so
	its own path, which fits, is all the length rule measures): the monitored path of the file there, whose copy's temporary path passes
	the limit, so a later copy of it is left out.
	'''
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4041)
	run_backup(job)
	target = os.path.join(folder, 'r' * 20)
	os.rename(os.path.join(job.monitor, 'x'), target)
	assert len(backup(job, (rel_of(job, target), 'move', 'x'))) == 2
	return target


def test_a_modify_the_length_rule_leaves_out_reads_as_no_change(job):
	# fails on 2eb0edd: the list is written from every entry of the batch, so V2's names the modify of a file whose copy the length rule
	# left out (the replay's flag says so): V2 keeps V1's copy, and history said "modified". The list names only what the replay applied
	target = moved_into_a_folder_at_4041_bytes(job)
	rel = rel_of(job, target)
	write(job, rel, 'x2')
	write(job, 'a', 'a2')
	assert len(backup(job, ('a', 'modify'), (rel, 'modify'))) == 3
	assert labels(hist(job, rel)) == [(1, 'moved from ' + os.path.join(job.monitor, 'x'))]
	assert listed_changes(job, rel).row is None and listed_changes(job, 'a').row.event == 'modify'


@needs_unreadable
def test_a_modify_whose_source_is_unreadable_reads_as_no_change(job):
	# fails on 2eb0edd: the copy of a file that cannot be read (mode 000) fails, which keeps V0's copy with its UNREADABLE line, and V1's
	# list said "modified". The replay queued it (its flag says applied): its own copy, never put in place, says it was not
	seed_monitor(job, {'a': 'a', 'u': 'u'})
	run_backup(job)
	write(job, 'u', 'u2')
	os.chmod(os.path.join(job.monitor, 'u'), 0)
	write(job, 'a', 'a2')
	assert len(backup(job, ('a', 'modify'), ('u', 'modify'))) == 2
	assert labels(hist(job, 'u')) == [(0, 'oldest kept copy')]
	assert listed_changes(job, 'u').row is None and listed_changes(job, 'a').row.event == 'modify'


def test_a_move_whose_target_the_rule_leaves_out_reads_as_the_delete_of_its_source(job):
	# fails on 2eb0edd: a move one of whose paths passes the limit is the delete of its source and the copy to its target, which the
	# rule leaves out; V1's list said x moved to a place V1 lacks. A move not applied whose copy fallback removed a row at its source is the
	# delete of its source: history says deleted, and names no "moved to"
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	target = os.path.join(folder, 'm' * 95)
	os.rename(os.path.join(job.monitor, 'x'), target)
	assert len(backup(job, (rel_of(job, target), 'move', 'x'))) == 2
	assert labels(hist(job, 'x')) == [(1, 'deleted'), (0, 'oldest kept copy')]
	source = listed_changes(job, 'x')
	assert (source.row.event, source.row.source_path, source.moved_to) == ('delete', None, None)
	assert listed_changes(job, rel_of(job, target)) == (None, None, None, None, None, False)


def test_a_batch_of_only_left_out_entries_makes_no_version(job):
	# pin: a modify the length rule leaves out, beside a create it leaves out in the same folder, changes nothing, so the check before the
	# replay drops the batch and no version is made (no list to write)
	target = moved_into_a_folder_at_4041_bytes(job)
	write(job, rel_of(job, target), 'x2')
	write(job, rel_of(job, target) + 'n', 'n')
	before = versions(job)
	assert len(backup(job, (rel_of(job, target), 'modify'), (rel_of(job, target) + 'n', 'create'))) == 2
	assert versions(job) == before


def test_a_file_made_in_a_folder_the_batch_created_keeps_its_row(job):
	# pin, Review Focus 3: the replay leaves d/f to the create of d ( prepare_backup_entries_for_replay() prunes it ), so it has no flag and
	# no copy of its own: the walk of d copied it, and its create row stays, judged over the entries as the batch gave them
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(job, 'd/f', 'f')
	backup_events(job, [(True, 'create', 'd', None), (False, 'create', 'd/f', None)])
	assert len(versions(job)) == 2
	assert labels(hist(job, 'd/f')) == [(1, 'created')]
	assert listed_changes(job, 'd/f').row.event == 'create' and listed_changes(job, 'd').row.event == 'create'


def listed_rows(job):
	'''The newest version's change list, each row as (event, monitored path).'''
	return [(row.event, row.path) for row in rv.iter_change_list(versions(job)[-1].change_list)]


def the_daemons_batch(job, events):
	'''The entries and the touched places of one batch of raw (event, rel, is_dir) events, in order, collapsed as the watcher's are.'''
	raw = [rv.ChangeEvent(float(i), is_dir, event, os.path.join(job.monitor, rel), None) for i, (event, rel, is_dir) in enumerate(events)]
	return rv.change_events_to_backup_entries(deque(raw), job.monitor), rv.touched_scopes(raw, job.monitor)


def backup_as_the_daemon(job, *events):
	'''One batch of raw (event, rel, is_dir) events, in order, collapsed as the watcher's are and verified at the places they touched.'''
	entries, touched = the_daemons_batch(job, events)
	return run_backup(job, entries, touched=touched)


@needs_unreadable
@pytest.mark.parametrize('event', ['create', 'modify'])
def test_an_unreadable_file_under_a_folder_no_row_tracks_reads_as_no_change(job, event):
	# fails on 2172c36: the entry is replayed through copy_untracked_folder(), whose True is the folder's, and its rel was never queued as
	# an own copy, so the list said "create"/"modify" of a file whose copy failed ( the walk of s/ copied g, and left f out with its
	# UNREADABLE line ). The entry's own copy is queued first, so the walk's copy answers: it never landed
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(job, 's/t/g', 'g')
	write(job, 's/t/f', 'f')
	os.chmod(os.path.join(job.monitor, 's/t/f'), 0)
	assert len(backup(job, ('s/t/f', event))) == 2
	assert listed_changes(job, 's/t/f').row is None
	assert hist(job, 's/t/f') == []


def test_a_file_that_vanishes_before_the_walk_of_the_folder_no_row_tracks_reaches_it_reads_as_no_change(job, monkeypatch):
	# fails on 2172c36: the same route, the file removed after copy_path()'s own look at it and before the walk lists it ( the walk copies
	# g and never copies f ): its rel is queued as the entry's own copy, never put in place
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(job, 's/t/g', 'g')
	write(job, 's/t/f', 'f')
	path = os.path.join(job.monitor, 's/t/f')
	real = rv.monitored_stat
	def removed_after_the_look(look):
		there = real(look)
		if look == path and os.path.lexists(path):
			os.remove(path)
		return there
	monkeypatch.setattr(rv, 'monitored_stat', removed_after_the_look)
	assert len(backup(job, ('s/t/f', 'create'))) == 2
	assert listed_changes(job, 's/t/f').row is None


@needs_unreadable
def test_a_delete_fix_after_a_modify_whose_copy_failed_is_listed(job, monkeypatch):
	# fails on 2172c36: the batch's modify of u fails to copy ( mode 000: V0's copy stays, the entry is not applied ), and u is gone when
	# the verification compares: its delete fix was judged against the batch's own queued copy, which never landed, so the deletion was
	# listed nowhere. The set of own copies in flight is cleared before the verification: its fixes are judged by their own copies
	seed_monitor(job, {'a': 'a', 'u': 'u'})
	run_backup(job)
	write(job, 'u', 'u2')
	os.chmod(os.path.join(job.monitor, 'u'), 0)
	write(job, 'a', 'a2')
	path = os.path.join(job.monitor, 'u')
	real = rv.compare_scopes
	def gone_before_the_comparison(*args, **kwargs):
		if os.path.lexists(path):
			os.remove(path)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', gone_before_the_comparison)
	assert len(backup_as_the_daemon(job, ('modify', 'a', False), ('modify', 'u', False))) == 2
	assert ('delete', path) in listed_rows(job) and ('modify', path) not in listed_rows(job)
	assert labels(hist(job, 'u')) == [(1, 'deleted'), (0, 'oldest kept copy')]


def failing_rename_of_x_after_it_moved_to_y(job, monkeypatch):
	'''V0 of a and x, then x renamed to y in the tree, whose rename in the version fails (the copy fallback runs). Returns y's path.'''
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	run_backup(job)
	source, target = os.path.join(job.monitor, 'x'), os.path.join(job.monitor, 'y')
	os.rename(source, target)
	real_rename = rv.TreeWriter.rename
	def failing(self, s, t):
		if s.rstrip('/') == 'x':
			raise OSError(5, 'rename fails')
		return real_rename(self, s, t)
	monkeypatch.setattr(rv.TreeWriter, 'rename', failing)
	return target


def test_a_move_whose_copy_fallback_copy_failed_reads_as_the_delete_of_its_source(job, monkeypatch):
	# fails on 3df0f66: a file move the version cannot rename (the rename raises: delete and copy instead), whose copy is queued and then
	# fails (y gone before cp opens it, as a filesystem that keeps no removed file for who holds it answers): x's row was removed by the fallback, the move is not applied (its own copy never landed), and
	# the delete of x was listed nowhere ( 2172c36 listed it ). Whether the fallback's delete removed a row at the source is asked at the move:
	# it did, so the delete of the source is listed, however the move's own copy ended
	target = failing_rename_of_x_after_it_moved_to_y(job, monkeypatch)
	source = os.path.join(job.monitor, 'x')
	real_command = rv.copy_command
	def gone_before_the_cp(source_path, temp_path, *args, **kwargs):
		if source_path != target:
			return real_command(source_path, temp_path, *args, **kwargs)
		os.remove(target)
		return ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', f"cp: cannot open '{source_path}' for reading: No such file or directory"]
	monkeypatch.setattr(rv, 'copy_command', gone_before_the_cp)
	assert len(backup(job, ('y', 'move', 'x'))) == 2
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'x')) and not os.path.lexists(os.path.join(versions(job)[-1].path, 'y'))
	assert listed_rows(job) == [('delete', source)]
	assert labels(hist(job, 'x')) == [(1, 'deleted'), (0, 'oldest kept copy')]


def row_there(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel) is not None
	finally:
		manifest.close()


def test_a_copy_that_was_never_queued_leaves_no_row(job, monkeypatch):
	# fails on 88228ae: copy_path() added y's row and ignored writer.copy()'s answer, which was False (y gone after copy_path()'s own look, at
	# copy_entry()'s): nothing was queued, finish_copies() never saw it, and the row stayed for an entry the version lacks (the version's
	# name counted one inode too many: the version view oracle's error). The row goes with the copy that never came
	target = failing_rename_of_x_after_it_moved_to_y(job, monkeypatch)
	source = os.path.join(job.monitor, 'x')
	real = rv.monitored_stat
	def removed_after_the_look(look):
		there = real(look)
		if look == target and os.path.lexists(target):
			os.remove(target)
		return there
	monkeypatch.setattr(rv, 'monitored_stat', removed_after_the_look)
	assert len(backup(job, ('y', 'move', 'x'))) == 2
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'x')) and not os.path.lexists(os.path.join(versions(job)[-1].path, 'y'))
	assert not row_there(job, 'y') and not row_there(job, 'x')
	assert listed_rows(job) == [('delete', source)]
	assert labels(hist(job, 'x')) == [(1, 'deleted'), (0, 'oldest kept copy')]


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_an_attrib_whose_copy_was_never_queued_leaves_no_row(job, only_sync_attributes):
	# fails on 16deada: z has no row in the version, so nothing vouches for it and the attrib branch copies the file as it is: it ignored
	# writer.copy()'s answer, which was False ( z gone by the replay: nothing was queued, finish_copies() never saw it ), and still added z's
	# row, for a file the version lacks ( the version view oracle's error: "its list should be ...", the version's name counting one inode
	# too many ). A copy that was never queued adds no row, and the entry is not applied
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(job, 'a', 'a2')
	assert len(backup(job, ('a', 'modify'), ('z', 'attrib'), only_sync_attributes=only_sync_attributes)) == 2
	assert not row_there(job, 'z') and not os.path.lexists(os.path.join(versions(job)[-1].path, 'z'))
	assert listed_rows(job) == [('modify', os.path.join(job.monitor, 'a'))]


def dirty_rows_the_commit_records(monkeypatch):
	'''The set of the rows each commit recorded ( record_dirty_entries(): wiped of their record by add(), and read again from the version ), collected as a list.'''
	seen = []
	real = rv.record_dirty_entries
	def spy(manifest, version_path):
		seen.append(manifest.dirty_rels())
		return real(manifest, version_path)
	monkeypatch.setattr(rv, 'record_dirty_entries', spy)
	return seen


def folder_create_whose_file_is_gone_by_its_copy(job, monkeypatch):
	'''V0 of a and d/f, d/f removed from the tree after the walk of d's create looks at it ( monitored_stat() ), before its own copy does.'''
	seed_monitor(job, {'a': 'a', 'd/f': 'f'})
	run_backup(job)
	write(job, 'a', 'a2')
	path = os.path.join(job.monitor, 'd/f')
	real = rv.monitored_stat
	def removed_after_the_look(look):
		there = real(look)
		if look == path and os.path.lexists(path):
			os.remove(path)
		return there
	monkeypatch.setattr(rv, 'monitored_stat', removed_after_the_look)


def test_a_file_the_walk_of_a_folder_create_finds_gone_at_its_copy_keeps_the_row_the_version_held(job, monkeypatch):
	# fails on 16deada: d/ is made over the folder the version holds, whose f is gone from the tree at its own copy ( nothing queued ): the
	# walk discarded the row it had just added, which was the version's own row of f ( INSERT OR REPLACE ), and the version kept f's last
	# copy with no row. The file branch keeps such a row, and so does the walk: the row is made only for a copy that was queued
	folder_create_whose_file_is_gone_by_its_copy(job, monkeypatch)
	record = held_row_with_its_record(job, 'd/f')
	recorded = dirty_rows_the_commit_records(monkeypatch)
	assert len(backup(job, ('a', 'modify'), ('d/', 'create'))) == 2
	assert os.path.lexists(os.path.join(versions(job)[-1].path, 'd/f')) and row_there(job, 'd/f')
	# the row is the version's own, with its record: not made again ( dirty: its record wiped, the commit reading the copy once more )
	assert recorded and all('d/f' not in dirty for dirty in recorded)
	assert held_row_with_its_record(job, 'd/f') == record


def test_a_file_the_walk_of_a_folder_create_finds_gone_at_its_copy_is_removed_by_the_verification(job, monkeypatch):
	# pin: the daemon's batch ends the same with the row kept or discarded ( the verification's comparison lists the delete of f for the row, its sweep for
	# the file with none ): f is gone from the version, with its delete listed, and no row
	folder_create_whose_file_is_gone_by_its_copy(job, monkeypatch)
	assert len(backup_as_the_daemon(job, ('modify', 'a', False), ('create', 'd', True))) == 2
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'd/f')) and not row_there(job, 'd/f')
	assert ('delete', os.path.join(job.monitor, 'd/f')) in listed_rows(job)


def test_a_move_not_applied_from_a_source_the_version_never_held_lists_no_delete(job):
	# fails on 3df0f66: the move's target is left out by the length rule, so the move is not applied, and its source x has no row in V0 (a
	# file made and moved away before any version saw it): the delete of x was listed ( Call 2: asked after the fallback, its source had no row ).
	# The fallback removed no row, so nothing is listed for it, and history of x says nothing
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	target = os.path.join(folder, 'm' * 95)
	write(job, rel_of(job, target), 'x')
	write(job, 'a', 'a2')
	assert len(backup(job, ('a', 'modify'), (rel_of(job, target), 'move', 'x'))) == 2
	assert listed_rows(job) == [('modify', os.path.join(job.monitor, 'a'))]
	assert hist(job, 'x') == [] and listed_changes(job, 'x').row is None


def test_a_move_applied_by_the_fallback_from_a_source_the_rule_keeps_reads_as_a_create(job, monkeypatch):
	# fails on 88228ae: x ( a file the version holds at 4,095 bytes, put there by a rename: a copy's temporary name would pass the limit ) is
	# moved to y in a version whose path is 2 bytes longer, so its row is past the limit at the version written: renamed_in_place() refuses
	# it and the fallback's delete keeps its row and file. y's copy lands, so the move was judged applied and listed as x -> y, while the
	# version still holds x. The fallback removed no row at the source, so the list names the create of y: history of y says created
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4093)
	run_backup(job)
	held = os.path.join(folder, 'x')
	os.rename(os.path.join(job.monitor, 'x'), held)
	assert len(backup(job, (rel_of(job, held), 'move', 'x'))) == 2
	assert row_there(job, rel_of(job, held))
	longer = spelled_longer(job, 2)
	target = os.path.join(job.monitor, 'y')
	os.rename(held, target)
	# the version view oracle reads the longer version's paths, past what the system takes: it stands aside for this batch
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	assert len(backup(longer, ('y', 'move', rel_of(job, held)))) == 3
	# x is where it was, in the version's real folder ( 4,095 bytes ), which the link's spelling cannot name
	assert os.path.lexists(os.path.join(versions(job)[-1].path, rel_of(job, held))) and os.path.lexists(os.path.join(versions(job)[-1].path, 'y'))
	assert row_there(longer, rel_of(job, held)) and row_there(longer, 'y')
	assert listed_rows(longer) == [('create', target)]
	assert labels(hist(longer, 'y')) == [(2, 'created')]


def test_a_move_not_applied_whose_folder_source_the_rule_keeps_lists_no_delete_of_it(job, monkeypatch):
	# pin, probe D of the re-read of 88228ae: m ( a folder the version holds at 4,095 bytes ) is moved to q, which is removed before the batch,
	# in a version whose path is 2 bytes longer: the fallback's delete keeps m ( past the limit ), the move is not applied ( q is gone ), and
	# the list names the modify of a only: the fallback removed no row at m, asked at the move. It fails when the lookup after the delete is removed (the
	# row asked only before it, as held): the delete of m would be listed
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4093)
	m = os.path.join(folder, 'm')
	os.mkdir(m)
	run_backup(job)
	longer = spelled_longer(job, 2)
	q = os.path.join(job.monitor, 'q')
	os.rename(m, q)
	os.rmdir(q)
	write(job, 'a', 'a2')
	# the version view oracle reads the longer version's paths, past what the system takes: it stands aside for this batch
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	now = time.monotonic()
	raw = [rv.ChangeEvent(now, False, 'modify', os.path.join(job.monitor, 'a'), None), rv.ChangeEvent(now + 0.001, True, 'move', q, m)]
	entries = rv.change_events_to_backup_entries(deque(raw), job.monitor)
	assert len(run_backup(longer, entries, touched=rv.touched_scopes(raw, job.monitor))) == 2
	assert row_there(longer, rel_of(job, m) + '/')
	assert listed_rows(longer) == [('modify', os.path.join(job.monitor, 'a'))]


@needs_unreadable
def test_a_move_not_applied_into_a_folder_no_row_tracks_reads_as_the_delete_of_its_source(job, monkeypatch):
	# fails on 3df0f66: the rename of x fails, so the fallback deletes x's row and copies y, which lies under a folder no row tracks: the
	# copy is the walk of that folder's, and y ( mode 000 ) is never copied, though copy_path() answers the folder's True. y's own copy is in
	# queued, so the move is not applied, and the delete of x ( the fallback removed its row ) is listed, as for any move not applied
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	run_backup(job)
	write(job, 's/t/g', 'g')
	source, target = os.path.join(job.monitor, 'x'), os.path.join(job.monitor, 's/t/y')
	os.rename(source, target)
	os.chmod(target, 0)
	real_rename = rv.TreeWriter.rename
	def failing(self, s, t):
		if s.rstrip('/') == 'x':
			raise OSError(5, 'rename fails')
		return real_rename(self, s, t)
	monkeypatch.setattr(rv.TreeWriter, 'rename', failing)
	assert len(backup(job, ('s/t/y', 'move', 'x'))) == 2
	assert listed_rows(job) == [('delete', source)]
	assert listed_changes(job, 's/t/y').row is None


def folder_made_again_over_a_held_one(job):
	'''
	V0 of a and d/f, then d removed and made again with a new f, and a modified: the raw events the daemon's batch holds for it. The batch
	collapses to the create of d/, the create of d/f and the modify of a, and the replay leaves d/f to the create of d/ ( the prune ), whose
	walk copies it over the folder the version holds ( its rows kept ).
	'''
	seed_monitor(job, {'a': 'a', 'd/f': 'f'})
	run_backup(job)
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	write(job, 'd/f', 'f2')
	write(job, 'a', 'a2')
	return [('delete', 'd/f', False), ('delete', 'd', True), ('create', 'd', True), ('create', 'd/f', False), ('modify', 'd/f', False), ('modify', 'a', False)]


def gone_at_its_copy(monkeypatch, job, rel):
	'''The file at rel removed from the tree as the replay's copy of it begins ( TreeWriter.copy(), after every look the replay made at it ): nothing is queued.'''
	path = os.path.join(job.monitor, rel)
	real = rv.TreeWriter.copy
	def removed_first(self, source, copy_rel, mcae, pending):
		if copy_rel == rel and os.path.lexists(path):
			os.remove(path)
		return real(self, source, copy_rel, mcae, pending)
	monkeypatch.setattr(rv.TreeWriter, 'copy', removed_first)


def lists_no_create_of(job, path):
	'''V1's list names the create of the folder d/ and the modify of a, and neither for path ( d/f ).'''
	rows = listed_rows(job)
	assert ('create', path) not in rows and ('modify', path) not in rows
	assert ('create', os.path.join(job.monitor, 'd/')) in rows and ('modify', os.path.join(job.monitor, 'a')) in rows


def test_a_file_the_walk_of_a_folder_made_again_never_queues_a_copy_of_reads_as_no_create(job, monkeypatch):
	# fails on d24d79c: d/f ( made again in d, which the version holds ) is gone from the tree at the walk's own copy of it, between its look
	# and cp's, so nothing is queued and the walk leaves the version's row of d/f; the entry the prune left to d/'s create was judged by that row,
	# so V1's list said "create d/f" beside its delete ( history: d's folder counted a file created and a file deleted for a file the version
	# never held anew ). A file the prune left to a folder create is judged by its own copy ( queued ), which never came
	events = folder_made_again_over_a_held_one(job)
	gone_at_its_copy(monkeypatch, job, 'd/f')
	assert len(backup_as_the_daemon(job, *events)) == 2
	path = os.path.join(job.monitor, 'd/f')
	lists_no_create_of(job, path)
	assert ('delete', path) in listed_rows(job)
	assert labels(hist(job, 'd/f')) == [(1, 'deleted'), (0, 'oldest kept copy')]


def test_a_file_made_again_in_a_folder_made_again_that_is_gone_before_the_walk_reads_as_no_create(job):
	# fails on d24d79c: d/f is removed after the batch was taken and before the replay, so the walk of d/ never lists it and queues no copy of it:
	# the version's row of d/f stayed, the entry the prune left to d/'s create was judged by it, and V1's list said "create d/f" beside its delete
	events = folder_made_again_over_a_held_one(job)
	raw = [rv.ChangeEvent(float(i), is_dir, event, os.path.join(job.monitor, rel), None) for i, (event, rel, is_dir) in enumerate(events)]
	entries = rv.change_events_to_backup_entries(deque(raw), job.monitor)
	path = os.path.join(job.monitor, 'd/f')
	os.remove(path)
	assert len(run_backup(job, entries, touched=rv.touched_scopes(raw, job.monitor))) == 2
	lists_no_create_of(job, path)
	assert ('delete', path) in listed_rows(job)
	assert labels(hist(job, 'd/f')) == [(1, 'deleted'), (0, 'oldest kept copy')]


@needs_unreadable
def test_a_file_made_again_in_a_folder_made_again_whose_copy_fails_reads_as_no_create(job):
	# fails on d24d79c: d/f is unreadable ( mode 000 ): the walk of d/ queues its copy and it fails, so V1 keeps V0's d/f ( contents f ) with its
	# row, and the entry the prune left to d/'s create, judged by that row, said "create d/f": history said "created" in V1 over V0's own copy
	# ( a modify whose copy failed reading as "modified", the defect section 9 is for, by the pruned route ). Judged by its own copy, it is no change
	events = folder_made_again_over_a_held_one(job)
	path = os.path.join(job.monitor, 'd/f')
	os.chmod(path, 0)
	assert len(backup_as_the_daemon(job, *events)) == 2
	lists_no_create_of(job, path)
	assert labels(hist(job, 'd/f')) == [(0, 'oldest kept copy')]
	with open(os.path.join(versions(job)[-1].path, 'd/f'), encoding='utf-8') as f:
		assert f.read() == 'f'


def test_a_file_the_walk_of_a_folder_made_again_copies_reads_as_a_modify(job):
	# pin: d/f is made again and readable, so the walk's copy lands and the entry the prune left to d/'s create is applied: V1 lists the modify of d/f, which V0 held,
	# and the version holds the new contents ( the rule that makes the three above read as no change must not make a landed copy read as one )
	events = folder_made_again_over_a_held_one(job)
	assert len(backup_as_the_daemon(job, *events)) == 2
	path = os.path.join(job.monitor, 'd/f')
	assert ('modify', path) in listed_rows(job) and ('create', os.path.join(job.monitor, 'd/')) in listed_rows(job)
	with open(os.path.join(versions(job)[-1].path, 'd/f'), encoding='utf-8') as f:
		assert f.read() == 'f2'


def test_a_file_the_verification_copies_with_its_folder_whose_copy_is_never_queued_reads_as_no_create(job, monkeypatch):
	# fails on d24d79c: V0's folder d is damaged out of the vault ( its rows stay ), and a batch touching d finds d/ and d/f tracked and missing from the
	# version: the sweep's create of d/, with d/f left to it ( the prune ), copies them whole. d/f is gone at the walk's copy of it, nothing is
	# queued, and its row stayed ( the tracked one ), by which the fix was judged: the verification listed "create d/f" for a file the version lacks.
	# The fixes of the verification are judged by their own copies too
	seed_monitor(job, {'a': 'a', 'd/f': 'f'})
	run_backup(job)
	shutil.rmtree(os.path.join(versions(job)[-1].path, 'd'))
	write(job, 'a', 'a2')
	gone_at_its_copy(monkeypatch, job, 'd/f')
	# the version view oracle reads the version the damage left, whose row of d/f it cannot square: it stands aside for this batch
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	assert len(backup(job, ('a', 'modify'), touched=rv.TouchedScopes(['d/'], []))) == 2
	assert ('create', os.path.join(job.monitor, 'd/f')) not in listed_rows(job)
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'd/f'))


def test_a_file_gone_when_the_first_version_copies_it_leaves_no_row(job, monkeypatch):
	# fails on d24d79c: the first version's walk added z's row before copy_entry() and ignored its answer, which was False ( z gone between the
	# walk's look and cp's: a short lived file ): the row stayed, dirty, for a file the version lacks, and the commit kept it as UNVERIFIED. The
	# row of a file is made only once its copy is queued, as the replay's three sites do; a folder keeps its add
	seed_monitor(job, {'a': 'a', 'z': 'z', 'd/': None})
	path = os.path.join(job.monitor, 'z')
	real = rv.copy_entry
	def gone_at_the_copy(source_path, *args, **kwargs):
		if source_path == path and os.path.lexists(path):
			os.remove(path)
		return real(source_path, *args, **kwargs)
	monkeypatch.setattr(rv, 'copy_entry', gone_at_the_copy)
	assert len(run_backup(job)) == 1
	assert row_there(job, 'a') and row_there(job, 'd/')
	assert not row_there(job, 'z') and not os.path.lexists(os.path.join(versions(job)[-1].path, 'z'))


def held_row_with_its_record(job, rel):
	'''The manifest's record of the row at rel ( None when it has none ), as the version holds it now.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel)
	finally:
		manifest.close()


@pytest.mark.parametrize('event', ['modify', 'attrib'])
@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_held_file_whose_copy_was_never_queued_keeps_its_row_and_its_record(job, monkeypatch, event, only_sync_attributes):
	# pin: z, which V0 holds, has other contents in the tree ( so its attrib is copied as it is ), and is gone at its own copy ( between the
	# replay's look at it and cp's: nothing is queued ). Its row is left as it was: not made again ( INSERT OR REPLACE would wipe its record, and the
	# commit would read the version's copy of it once more ), and the entry is not applied
	seed_monitor(job, {'a': 'a', 'z': 'z'})
	run_backup(job)
	write(job, 'a', 'a2')
	write(job, 'z', 'z2')
	record = held_row_with_its_record(job, 'z')
	assert record is not None and record.hash is not None
	gone_at_its_copy(monkeypatch, job, 'z')
	recorded = dirty_rows_the_commit_records(monkeypatch)
	assert len(backup(job, ('a', 'modify'), ('z', event), only_sync_attributes=only_sync_attributes)) == 2
	assert recorded and all('z' not in dirty for dirty in recorded)
	assert held_row_with_its_record(job, 'z') == record
	assert listed_rows(job) == [('modify', os.path.join(job.monitor, 'a'))]


def folder_made_again_in_a_folder_made_again(job):
	'''
	V0 of a and d/e/f, then d removed and made again with the folders e ( and g in e ) and h in it, and a modified: the raw events the daemon's batch
	holds for it. The batch collapses to the delete of d/e/f, the create of d/, the creates of d/e/, d/e/g/ and d/h/ and the modify of a, and the
	replay leaves the three folders to the create of d/ ( the prune ), whose walk makes them, e over the folder the version holds ( its rows kept ).
	'''
	seed_monitor(job, {'a': 'a', 'd/e/f': 'f'})
	run_backup(job)
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	os.makedirs(os.path.join(job.monitor, 'd/e/g'))
	os.makedirs(os.path.join(job.monitor, 'd/h'))
	write(job, 'a', 'a2')
	return [('delete', 'd/e/f', False), ('delete', 'd/e', True), ('delete', 'd', True), ('create', 'd', True), ('create', 'd/e', True),
		('create', 'd/e/g', True), ('create', 'd/h', True), ('modify', 'a', False)]


def lists_no_create_of_the_folders_in_d(job):
	'''V1's list names the create of d/, of d/h/ ( which the walk made ) and the modify of a, no create of d/e/ or d/e/g/, and the delete of d/e/f.'''
	rows = listed_rows(job)
	for rel in ('d/e/', 'd/e/g/'):
		assert ('create', os.path.join(job.monitor, rel)) not in rows
	assert ('create', os.path.join(job.monitor, 'd/')) in rows and ('create', os.path.join(job.monitor, 'd/h/')) in rows
	assert ('modify', os.path.join(job.monitor, 'a')) in rows and ('delete', os.path.join(job.monitor, 'd/e/f')) in rows


def test_a_folder_made_again_in_a_folder_made_again_that_is_gone_before_the_walk_reads_as_no_create(job):
	# fails on db92add: d/e/ ( with d/e/g/ ) is removed after the batch was taken and before the replay, so the walk of d/ never lists them and
	# makes neither: the version's row of d/e/ stayed ( V0 held the folder ), the entry the prune left to d/'s create was judged by that row, and
	# V1's list said "create d/e/" beside the verification's delete of it ( history: d's folder counted a folder created and one deleted for a folder
	# the version never held anew ). A folder the prune left to a folder create is judged by its own making, as a file is by its copy
	entries, touched = the_daemons_batch(job, folder_made_again_in_a_folder_made_again(job))
	shutil.rmtree(os.path.join(job.monitor, 'd/e'))
	assert len(run_backup(job, entries, touched=touched)) == 2
	lists_no_create_of_the_folders_in_d(job)
	assert ('delete', os.path.join(job.monitor, 'd/e/')) in listed_rows(job)
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'd/e'))


@needs_unreadable
def test_a_folder_made_again_under_an_unreadable_folder_made_again_reads_as_no_create(job, monkeypatch):
	# fails on db92add: d/x/ is unreadable ( mode 000 ): the walk of d/ makes it and cannot list it, so d/x/y/ is never reached, and the version keeps
	# V0's d/x/y/ with its row ( now empty: the delete of d/x/y/z ). The entry the prune left to d/'s create for d/x/y/ was judged by that row, and V1's
	# list said "create d/x/y/" over V0's own folder, which the walk never gave the monitored folder's metadata. Judged by its own making, it is no create
	seed_monitor(job, {'a': 'a', 'd/x/y/z': 'z'})
	run_backup(job)
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	os.makedirs(os.path.join(job.monitor, 'd/x/y'))
	write(job, 'a', 'a2')
	folder = os.path.join(job.monitor, 'd/x')
	os.chmod(folder, 0)
	# the version view oracle cannot read the version's d/x either ( the walk gives it the folder's mode 000 ): it stands aside for this batch
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	try:
		assert len(backup_as_the_daemon(job, ('delete', 'd/x/y/z', False), ('delete', 'd/x/y', True), ('delete', 'd/x', True), ('delete', 'd', True),
			('create', 'd', True), ('create', 'd/x', True), ('create', 'd/x/y', True), ('modify', 'a', False))) == 2
	finally:
		os.chmod(folder, 0o755)
	# d/x, made by the walk, has the monitored folder's mode 000 in the version: readable again, so the test and its cleanup reach under it
	made = os.path.join(versions(job)[-1].path, 'd/x')
	os.chmod(made, 0o755)
	rows = listed_rows(job)
	assert ('create', os.path.join(job.monitor, 'd/x/')) in rows
	assert ('create', os.path.join(job.monitor, 'd/x/y/')) not in rows
	assert ('delete', os.path.join(job.monitor, 'd/x/y/z')) in rows
	# the version's own d/x/y: the walk never reached it, so the version kept V0's folder
	assert os.path.isdir(os.path.join(made, 'y'))


def test_a_folder_made_again_in_a_folder_made_again_that_the_walk_makes_reads_as_a_create(job):
	# pin: the folders are in the tree when the walk of d/ lists them, so it makes them and the entries the prune left to d/'s create are applied:
	# V1 lists the creates of d/e/, d/e/g/ and d/h/ ( the rule that makes the two above read as no create must not make a made folder read as one )
	events = folder_made_again_in_a_folder_made_again(job)
	assert len(backup_as_the_daemon(job, *events)) == 2
	rows = listed_rows(job)
	for rel in ('d/', 'd/e/', 'd/e/g/', 'd/h/'):
		assert ('create', os.path.join(job.monitor, rel)) in rows
	assert ('delete', os.path.join(job.monitor, 'd/e/')) not in rows and os.path.isdir(os.path.join(versions(job)[-1].path, 'd/e/g'))


def versions_with_a_folder_no_row_tracks(job, monkeypatch, tree):
	'''
	V0 of tree ( which holds a ), then V1, which makes X/Y/Z with X/Y unreadable ( mode 000 ): the walk of X makes X/Y and cannot list it, so
	X/Y/Z is in no version and has no row ( a folder no row tracks ). X/Y is readable again in the tree. The version view oracle cannot read
	what the walk gives a version's X/Y, the folder's mode 000: it stands aside from here on, and the versions' own folders are readable for
	the test's reads and its cleanup by make_readable().
	'''
	seed_monitor(job, tree)
	run_backup(job)
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	os.makedirs(os.path.join(job.monitor, 'X/Y/Z'))
	folder = os.path.join(job.monitor, 'X/Y')
	os.chmod(folder, 0)
	write(job, 'a', 'a2')
	try:
		assert len(backup_as_the_daemon(job, ('create', 'X', True), ('create', 'X/Y', True), ('create', 'X/Y/Z', True), ('modify', 'a', False))) == 2
	finally:
		os.chmod(folder, 0o755)
	make_readable(job)
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'X/Y/Z'))


def make_readable(job):
	'''The folders X/Y and X/Y/Z of the newest version readable, as far as it holds them: the walk gave them the monitored folders' mode 000.'''
	for rel in ('X/Y', 'X/Y/Z'):
		path = os.path.join(versions(job)[-1].path, rel)
		if os.path.isdir(path):
			os.chmod(path, 0o755)


@needs_unreadable
@pytest.mark.parametrize('event', ['create', 'attrib'])
def test_a_folder_under_a_folder_no_row_tracks_that_the_walk_cannot_list_reads_as_no_change(job, monkeypatch, event):
	# fails on ab92c78: X/Y/Z has no row, so the entry for the new X/Y/Z/W/ is replayed through copy_untracked_folder(), whose True is the walk of
	# X/Y/Z/'s, and only a file's rel was queued as the entry's own: the walk makes Z and cannot list it ( mode 000 ), so W is never made, and V2's
	# list said "create"/"attrib" of a folder V2 does not hold. A folder entry is queued with its trailing /, as a file's rel is, and judged by its
	# own making, as a pruned folder is ( the walk's make_folder() removes it )
	versions_with_a_folder_no_row_tracks(job, monkeypatch, {'a': 'a'})
	os.makedirs(os.path.join(job.monitor, 'X/Y/Z/W'))
	folder = os.path.join(job.monitor, 'X/Y/Z')
	os.chmod(folder, 0)
	write(job, 'a', 'a3')
	try:
		assert len(backup_as_the_daemon(job, (event, 'X/Y/Z/W', True), ('modify', 'a', False))) == 3
	finally:
		os.chmod(folder, 0o755)
	make_readable(job)
	assert listed_rows(job) == [('modify', os.path.join(job.monitor, 'a'))]
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'X/Y/Z/W'))


@needs_unreadable
def test_a_folder_move_not_applied_into_a_folder_no_row_tracks_reads_as_the_delete_of_its_source(job, monkeypatch):
	# fails on ab92c78: the rename of m/ fails, so the fallback deletes m's rows and copies X/Y/Z/W/, which lies under a folder no row tracks: the
	# copy is the walk of X/Y/Z/'s, which makes Z and cannot list it ( mode 000 ), and copy_path() answered the folder's True, so V2's list said m/
	# moved to a place V2 lacks. W's own rel is in queued, which the walk never removes, so the move is not applied and the delete of m/ ( the
	# fallback removed its rows ) is listed, as for any move not applied
	versions_with_a_folder_no_row_tracks(job, monkeypatch, {'a': 'a', 'm/f': 'f'})
	source, target = os.path.join(job.monitor, 'm/'), os.path.join(job.monitor, 'X/Y/Z/W')
	os.rename(source, target)
	folder = os.path.join(job.monitor, 'X/Y/Z')
	os.chmod(folder, 0)
	real_rename = rv.TreeWriter.rename
	def failing(self, s, t):
		if s.rstrip('/') == 'm':
			raise OSError(5, 'rename fails')
		return real_rename(self, s, t)
	monkeypatch.setattr(rv.TreeWriter, 'rename', failing)
	try:
		assert len(backup(job, ('X/Y/Z/W/', 'move', 'm/'))) == 3
	finally:
		os.chmod(folder, 0o755)
	make_readable(job)
	assert listed_rows(job) == [('delete', source)]
	assert not os.path.lexists(os.path.join(versions(job)[-1].path, 'm')) and not os.path.lexists(os.path.join(versions(job)[-1].path, 'X/Y/Z/W'))


def test_a_folder_under_a_folder_no_row_tracks_that_the_walk_makes_reads_as_a_create(job):
	# pin: the walk of the folder no row tracks lists W ( no folder is unreadable ) and makes it, which removes its own rel from queued, so the
	# entry is applied: V1's list names the create of X/Y/Z/W/ ( the rule that makes the unreached one read as no create must not make a made folder read as none )
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(job, 'X/Y/Z/W/f', 'f')
	assert not row_there(job, 'X/')
	write(job, 'a', 'a2')
	assert len(backup_as_the_daemon(job, ('create', 'X/Y/Z/W', True), ('modify', 'a', False))) == 2
	rows = listed_rows(job)
	assert ('create', os.path.join(job.monitor, 'X/Y/Z/W/')) in rows and ('modify', os.path.join(job.monitor, 'a')) in rows
	assert os.path.isfile(os.path.join(versions(job)[-1].path, 'X/Y/Z/W/f'))


def test_a_root_chmod_reads_as_attributes_changed_in_the_top_folders_history(job, monkeypatch, tmp_path, capsys):
	# fails on 68cdc43: a batch of the root's own attrib alone made no version, so the top folder's history had no line for the chmod. Now the
	# version it makes lists one 'attrib' row for the monitored path ending with /, which history takes as the top folder's own row (spec 8,
	# section 9), with nothing counted below it
	from tests.test_restore_in_place import root_meta_store
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	assert len(backup_as_the_daemon(job, ('attrib', '', True))) == 2
	assert listed_rows(job) == [('attrib', job.monitor + '/')]
	assert labels(folder_hist(job, '')) == [(1, 'attributes changed'), (0, 'oldest kept copy')]
	assert labels(hist(job, 'a.txt')) == [(0, 'oldest kept copy')]
	write_rule(job)
	for path in (job.monitor, job.monitor + '/'):
		code, out, err = history(tmp_path, capsys, path)
		assert (code, err) == (0, '')
		assert out.split('\n')[1:3] == [f'V1  {at(job, 1)}  attributes changed', f'V0  {at(job, 0)}  oldest kept copy']


# ---- round 0.56.1 (spec section 7): history and restore warn of a backup cut part way that the daemon's next scan finishes. The states
# are made by hand, off a pool (the d61pool probe's way), with the daemon's own hand_over() where it can make them

# a time after every version a test's batches make
NEXT = '2090-01-01_00-00-00_-0800'


def cut_shape(job, *more):
	'''
	V0 of a.txt, b.txt and q/f (and of more, {rel: text}), then V1 of b.txt changed and q/f deleted, the rule written: V0 leads into V1 for
	a.txt, and holds b.txt (b0) and the folder q, with f, itself. The versions.
	'''
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b0', 'q/f': 'f', **dict(more)})
	run_backup(job)
	write(job, 'b.txt', 'b1')
	os.remove(os.path.join(job.monitor, 'q', 'f'))
	backup(job, ('b.txt', 'modify'), ('q/f', 'delete'))
	write_rule(job)
	return versions(job)


def hand_over_by_hand(job, monkeypatch, cut=None):
	'''
	hand_over() of the newest version off a pool on its two renames (as on a filesystem with no RENAME_EXCHANGE), whole, or cut as a
	kill cuts it: at 'tree', right after the tree's rename (the newest version's name not there, the next version holding its tree with no
	change list, skel-<V> in staging); at 'before', right before it (skel-<V> in staging, the newest version whole, no next version). The
	next version's path.
	'''
	newest = versions(job)[-1]
	new_path = os.path.join(job.job_vault, f'V{newest.number + 1}--{NEXT}')
	real_rename = os.rename
	def rename(source, target, *args, **kwargs):
		name = os.path.basename(os.fsdecode(source))
		if (cut == 'before' and name == newest.name) or (cut == 'tree' and name.startswith(rv.SKELETON_PREFIX)):
			raise RuntimeError('cut')
		return real_rename(source, target, *args, **kwargs)
	with monkeypatch.context() as stand_in:
		stand_in.setattr(rv, 'exchanged', lambda a, b: False)
		stand_in.setattr(os, 'rename', rename)
		if cut is None:
			rv.hand_over(job.job_vault, newest.path, new_path, pooled=False)
		else:
			with pytest.raises(RuntimeError):
				rv.hand_over(job.job_vault, newest.path, new_path, pooled=False)
	skeleton = os.path.join(rv.staging_path(job.job_vault), rv.SKELETON_PREFIX + newest.name)
	assert os.path.isdir(skeleton) == (cut is not None)
	assert (os.path.isdir(newest.path), os.path.isdir(new_path)) == {None: (True, True), 'before': (True, False), 'tree': (False, True)}[cut]
	return new_path


def recorded_version(job):
	'''The version the vault database names, read as a reader reads it.'''
	conn = sqlite3.connect(f'file:{os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True)
	try:
		return conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()[0]
	finally:
		conn.close()


def a_commit_cut_before_its_placement(job, monkeypatch, *entries):
	'''
	A batch of entries cut right after its commit point, as a kill there leaves it (current_version's swap raises): the vault database names
	the new version, whose folder stands, its change list in a private folder, not placed. The new version's folder name.
	'''
	before = versions(job)
	def cut(*args, **kwargs):
		raise RuntimeError('cut')
	with monkeypatch.context() as stand_in:
		stand_in.setattr(rv, 'swap_current_version', cut)
		with pytest.raises(RuntimeError):
			backup(job, *entries)
	named = recorded_version(job)
	assert versions(job) == before and rv.vault_version_number(named) == before[-1].number + 1
	assert os.path.isdir(os.path.join(job.job_vault, named))
	return named


def cut_warning(job, *problems):
	'''The command's warning line of problems.'''
	return f'Warning: {"; ".join(problems)}: {job.job_vault} may be incomplete\n'


def handed_over(number):
	return f"a backup was cut while it handed over V{number}, which shows short or not at all, as do older versions where they lead into it, until the daemon's next scan finishes the hand-over, or says how"


def recorded_in(rel, number):
	return f"a backup was cut while it recorded {rel} in V{number}, which shows nothing there, nor do older versions that lead into it, until the daemon's next scan puts it back, or says how"


def committed_unplaced(number, pool=False):
	'''Rule (3)'s line of V<number>: its pool's cause only where the vault is on a pool (round 0.56.2, spec section 17).'''
	cause = "a backup cut after its commit, or a disk of the vault's pool, out of its list, that holds it" if pool else 'a backup cut after its commit'
	return f"the vault database names V{number}, whose change list is not in place ({cause}): it does not show until the daemon's next scan places one, or says how"


def a_version_folder_with_no_change_list(job, above=1):
	'''
	An empty folder, with no change list, numbered above (1: the next version) over the newest kept one, beside the kept ones: the state the
	rules of the check that look at a version folder with no list need (the tree a cut hand-over or record leaves, or the folder of a commit
	whose list was not placed), made bare, so that a state which says nothing of a cut by itself (a staging folder that cannot be read, a
	database that cannot be read) is looked at beside one. The check reads the database only beside such a folder; since round 0.56.2 it
	lists staging whatever stands (its fifth rule needs no unlisted folder). Its path.
	'''
	path = os.path.join(job.job_vault, f'V{versions(job)[-1].number + above}--{NEXT}')
	os.mkdir(path)
	return path


def test_history_after_a_hand_over_cut_past_its_tree_rename_warns_and_exits_1(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56 exits 0 with stderr empty. A hand-over cut past its tree's rename: V1's name is not there, so no version shows a.txt (V0
	# leads into V1 for it), which history says was never backed up, with no word of the cut. Rule (1)'s problem alone: the next version, V2,
	# stands with no change list (rule (3) is silent, as the folder of the version the database names, V1, is not there)
	cut_shape(job)
	hand_over_by_hand(job, monkeypatch, cut='tree')
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert code == rv.EXIT_COMMAND_FAILED
	assert out.split('\n')[1:] == [f'{job.monitor}/a.txt was never backed up', '']
	assert err == cut_warning(job, handed_over(1))


@pytest.mark.parametrize('split', ['tree', 'skeleton'])
def test_a_split_hand_over_warns(job, tmp_path, capsys, monkeypatch, split):
	# FAILS: 0.56 exits 0 with no warning. What a pool's disks leave when each comes back from the cut at its own checkpoint, made by hand: [tree]
	# the tree's rename reached one disk alone, so V1's name holds b.txt and q there and V2 the rest (a.txt), skel-V1 in staging: a.txt reads
	# never backed up; [skeleton] the skeleton's rename reached one disk alone, so V1 holds its link of a.txt and staging the rest: b.txt reads
	# deleted in V1. V2 stands with no change list in each: rule (1)'s problem, exit 1
	_, v1 = cut_shape(job)
	new_path = hand_over_by_hand(job, monkeypatch, cut='tree')
	skeleton = os.path.join(rv.staging_path(job.job_vault), rv.SKELETON_PREFIX + v1.name)
	os.mkdir(v1.path)
	if split == 'tree':
		for name in ('b.txt', 'q'):
			os.rename(os.path.join(new_path, name), os.path.join(v1.path, name))
		rel = 'a.txt'
	else:
		os.rename(os.path.join(skeleton, 'a.txt'), os.path.join(v1.path, 'a.txt'))
		rel = 'b.txt'
	assert [version.number for version in versions(job)] == [0, 1]
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/{rel}')
	assert code == rv.EXIT_COMMAND_FAILED and err == cut_warning(job, handed_over(1))
	# what reads short
	if split == 'tree':
		assert out.split('\n')[1:] == [f'{job.monitor}/a.txt was never backed up', '']
	else:
		assert [line for line in out.split('\n') if line.startswith('V1 ')] == [f'V1  {at(job, 1)}  deleted']


def reads_counted(monkeypatch):
	'''
	[(what, the path it read, whether cut_backup_problems() read it)] of every os.listdir(), os.scandir() and sqlite3.connect() from here on, in
	order, what being 'listdir', 'scandir' or 'connect': the stand-ins wrap the functions current here. 0.56, which has no such function,
	reads nothing in it. Round 0.56.1's check reads the job vault's listing first and, where no version folder stands with no change list,
	nothing else; from round 0.56.2 (spec section 4, the fifth rule) it lists staging's top right after it, there too, for a prune cut after
	its rename and for a staging folder that cannot be listed (said whatever stands), and nothing more (no_folder_with_no_list_reads()):
	checked() gives what it read.
	'''
	reads = []
	def inside_the_check():
		frame = sys._getframe(2)
		while frame is not None:
			if frame.f_code.co_name == 'cut_backup_problems':
				return True
			frame = frame.f_back
		return False
	for owner, name in ((os, 'listdir'), (os, 'scandir'), (sqlite3, 'connect')):
		def counting(*args, real=getattr(owner, name), what=name, **kwargs):
			# the path is the first argument, given by position or by its keyword (listdir and scandir: path, connect: database)
			path = args[0] if args else kwargs.get('database', kwargs.get('path', '.'))
			shown_path = path if what == 'connect' else os.path.abspath(os.fsdecode(path)) if isinstance(path, (str, bytes, os.PathLike)) else path
			reads.append((what, shown_path, inside_the_check()))
			return real(*args, **kwargs)
		monkeypatch.setattr(owner, name, counting)
	return reads


def checked(reads):
	'''What the check read, [(what, path)], of reads_counted()'s.'''
	return [(what, path) for what, path, inside in reads if inside]


def no_folder_with_no_list_reads(job):
	'''
	What the check reads where no version folder stands with no change list, as checked() gives it: the job vault's listing, then, from
	round 0.56.2 (spec section 4), staging's, for the fifth rule and for a staging folder that cannot be listed, said whatever stands
	(counted whether it answers or not); 0.56.1 read the job vault's alone.
	'''
	return [('listdir', os.path.abspath(job.job_vault)), ('listdir', os.path.abspath(rv.staging_path(job.job_vault)))]


BESIDE = '_beside_an_unrelated_version_folder_with_no_change_list'


@pytest.mark.parametrize('case', ['skeleton_next_not_standing', 'stale_skeleton_beside_committed', 'swapped_out_link_folder_held',
	'staging_absent', 'staging_empty', 'after_the_scan', 'named_version_folder_and_list_gone',
	'skeleton_next_not_standing' + BESIDE, 'stale_skeleton_beside_committed' + BESIDE, 'named_version_folder_and_list_gone' + BESIDE])
def test_no_warning_where_no_cut_stands(job, tmp_path, capsys, monkeypatch, case):
	# pin: no warning and exit 0 where nothing reads short, as on 0.56, which never warns of a cut. [skeleton_next_not_standing] a hand-over cut
	# before its tree's rename: skel-V1 in staging, V1 whole, no V2 (the probe's pin). [stale_skeleton_beside_committed] skel-V1 beside the
	# committed V2, V1 whole. [swapped_out_link_folder_held] after a whole hand-over, the record of d into V1 cut after exchange_in()'s second
	# rename: V1 holds the folder d, and the forward link it swapped out is in staging. [staging_absent] and [staging_empty]: no version folder
	# stands with no change list, so the check lists the job vault once and, from round 0.56.2 (spec section 4, the fifth rule), staging's top
	# once, gone or empty, and reads nothing else (no_folder_with_no_list_reads(); a counter of os.listdir, os.scandir and sqlite3.connect, by
	# whether cut_backup_problems() read it, which 0.56 lacks: none there; 0.56.1 read the job vault's listing alone). [after_the_scan] a hand-over cut past its tree's rename, then get_vault_info(), which renames the skeleton in.
	# [named_version_folder_and_list_gone] the database names V2, whose folder and list were removed: the scan's refusal (T-B), no read short
	# for a cut, rule (3) silent. The three that need no such folder are also run beside an unrelated one (an empty folder numbered two above the
	# newest kept version, so it is neither a hand-over's next version nor the version the database names), which lets the check go on to staging and
	# the database: each rule's own pass-over then holds the silence the gate would otherwise hold for it (rule (1) a skeleton whose next version does
	# not stand or has its list, rule (3) a named version whose folder is gone)
	case, beside, _ = case.partition(BESIDE)
	cut_shape(job, ('d/x', 'x'))
	staging = rv.staging_path(job.job_vault)
	reads = None
	if case == 'skeleton_next_not_standing':
		hand_over_by_hand(job, monkeypatch, cut='before')
	elif case == 'stale_skeleton_beside_committed':
		write(job, 'a.txt', 'a2')
		_, v1, v2 = backup(job, ('a.txt', 'modify'))
		os.makedirs(os.path.join(staging, rv.SKELETON_PREFIX + os.path.basename(v1)))
		os.symlink(rv.forward_text('a.txt', os.path.basename(v2)), os.path.join(staging, rv.SKELETON_PREFIX + os.path.basename(v1), 'a.txt'))
	elif case == 'swapped_out_link_folder_held':
		new_path = hand_over_by_hand(job, monkeypatch)
		v1 = versions(job)[-1]
		built = os.path.join(staging, 'b1c2d3')
		os.mkdir(built)
		os.symlink(rv.forward_text('d/x', os.path.basename(new_path)), os.path.join(built, 'x'))
		os.rename(os.path.join(v1.path, 'd'), os.path.join(staging, 'a1b2c3'))
		os.rename(built, os.path.join(v1.path, 'd'))
		assert os.readlink(os.path.join(staging, 'a1b2c3')) == rv.forward_text('d', os.path.basename(new_path))
	elif case in ('staging_absent', 'staging_empty'):
		if case == 'staging_absent':
			shutil.rmtree(staging)
		else:
			assert os.listdir(staging) == []
		reads = reads_counted(monkeypatch)
	elif case == 'after_the_scan':
		hand_over_by_hand(job, monkeypatch, cut='tree')
		rv.get_vault_info(job.job_vault)
		assert not [name for name in os.listdir(staging) if name.startswith(rv.SKELETON_PREFIX)]
	else:
		write(job, 'a.txt', 'a2')
		backup(job, ('a.txt', 'modify'))
		v2 = versions(job)[-1]
		shutil.rmtree(v2.path)
		os.remove(v2.change_list)
		assert recorded_version(job) == v2.name and versions(job)[-1].number == 1
	if beside:
		assert not rv.version_folders_without_list(os.listdir(job.job_vault))
		a_version_folder_with_no_change_list(job, above=2)
		assert len(rv.version_folders_without_list(os.listdir(job.job_vault))) == 1
	rel = 'd/x' if case == 'swapped_out_link_folder_held' else 'a.txt'
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/{rel}')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V')
	if reads is not None:
		# the stand-ins were reached (the command's own reads), and the check read the job vault's listing, once, then staging's top, once
		# (the fifth rule's), and nothing else: no database
		assert reads and checked(reads) == no_folder_with_no_list_reads(job)


@pytest.mark.parametrize('lock', ['held', 'taken_between_the_asks'])
def test_history_while_a_batch_holds_the_backup_lock_does_not_warn(job, tmp_path, capsys, monkeypatch, lock):
	# pin: a commit cut before its change list was placed (which warns with no batch: tests/test_restore.py's
	# test_a_commit_cut_before_its_placement_warns), and a batch that writes, holding the job's backup lock and, from round 0.56.2 (spec 11),
	# its writing lock, exclusive, as a batch does: [held] all the while (history reads, waits for nothing, as no version shows a list with no
	# folder and no read ends missing);
	# [taken_between_the_asks] taken right after the ask before the check (a stand-in of backup_is_running(), reached by the reads' asks too,
	# takes them when asked from cut_backup_warning(), which 0.56 has not), so the ask after the check sees the batch (the stand-in's hold
	# fired: asserted). No warning, exit 0, as on 0.56, which never asks from the warning. No read of history's waits for the batch (a
	# stand-in of wait_for_backup() fails the test, where a read that ended missing would hang in it)
	cut_shape(job)
	write(job, 'a.txt', 'a2')
	a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'))
	monkeypatch.setattr(rv, 'wait_for_backup', lambda *args, **kwargs: pytest.fail('history waited for the batch'))
	paths = [rv.job_lock_path(job.job_name, kind, state_dir(tmp_path)) for kind in ('backup', 'writing')]
	holder = []
	def hold():
		os.makedirs(state_dir(tmp_path), exist_ok=True)
		for path in paths:
			fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
			holder.append(fd)
			fcntl.flock(fd, fcntl.LOCK_EX)
	if lock == 'held':
		hold()
	else:
		real_running = rv.backup_is_running
		def running(job_name, state_dir=None):
			answer = real_running(job_name, state_dir)
			if not holder and sys._getframe(1).f_code.co_name == 'cut_backup_warning':
				hold()
			return answer
		monkeypatch.setattr(rv, 'backup_is_running', running)
	try:
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	finally:
		for fd in holder:
			os.close(fd)
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V0 ')
	assert lock == 'held' or holder


@pytest.mark.skipif(os.geteuid() == 0, reason='no file is closed to root')
def test_a_database_closed_to_this_user_beside_a_batchs_tree_is_no_warning(job, tmp_path, capsys):
	# FAILS on 0.56.7 as built: a user other than the daemon's, in a vault open to them, was told while a batch copied that the database, its owner's alone, cannot be read: history exit 1, and a
	# folder's restore held. 0.56.6 says nothing of it
	from tests.test_restore import destination, restore  # (test_restore imports this file)
	three_versions(job)
	write_rule(job)
	# the folder a batch is making: no change list yet
	os.mkdir(os.path.join(job.job_vault, 'V3--2021-01-04_00-00-00_-0800'))
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	os.chmod(database, 0)
	try:
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
		assert (code, err) == (0, ''), (out, err)
		into = destination(tmp_path)
		code, out, err = restore(tmp_path, capsys, f'{job.monitor}/D', into, '--version', '0')
		assert (code, err) == (0, ''), (out, err)
	finally:
		os.chmod(database, 0o600)


# ---- round 0.56.2, spec section 11: history looks at the batch's writing lock, which a batch that only waits for a restore does not hold

def a_commit_cut_beside_three_versions(job, monkeypatch):
	'''Rule (3)'s state: V0 to V2 kept (three_versions()), then a commit of V3, a.txt changed, cut after its commit point (the vault database naming V3, its change list in a marked private folder: a_commit_cut_before_its_placement()), the rule written.'''
	three_versions(job)
	write(job, 'a.txt', 'a3')
	assert rv.vault_version_number(a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'))) == 3
	write_rule(job)


def lock_held(path):
	'''Whether the lock file at path is held exclusive by another open file right now (a shared try, let go at once, fails).'''
	fd = os.open(path, os.O_RDONLY)
	try:
		fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
		return False
	except BlockingIOError:
		return True
	finally:
		os.close(fd)


def test_history_warns_of_a_cut_beside_a_batch_that_only_waits_for_a_restore(job, tmp_path, capsys, monkeypatch, root_records):
	# FAILS: 0.56.1 (and 020e336, Task 8's parent) is silent, exit 0: the batch that waits for the restore holds the backup lock, which history
	# asked (the first failure is the assert that (code, err) is (rv.EXIT_COMMAND_FAILED, cut_warning(...)): it is (0, '')). Spec 11: rule
	# (3)'s state (a_commit_cut_beside_three_versions()); a stand-in restore holding the job's restore lock shared, as a restore holds it
	# while it copies; a batch's rv.BackupLocks(<the job's name>, job=<a JobControl stand-in recording its wait reasons,
	# tests/test_restore_lock.py's WaitReasons>).take(running=<until stop>) in a thread, which holds the backup lock and polls for the restore
	# lock (asserted: the backup lock held, the reason 'a restore of <job> is copying' recorded): history of a.txt warns with rule (3)'s line,
	# exit 1. No read of history's waits for the batch (a stand-in of wait_for_backup() fails the test); stop set while the restore lock is
	# still held, so the batch ends holding neither, the thread joined
	from tests.test_restore_lock import WaitReasons
	a_commit_cut_beside_three_versions(job, monkeypatch)
	monkeypatch.setattr(rv, 'wait_for_backup', lambda *args, **kwargs: pytest.fail('history waited for the batch'))
	state = state_dir(tmp_path)
	assert rv.state_dir_path() == state
	os.makedirs(state, exist_ok=True)
	restore = os.open(rv.job_lock_path(job.job_name, 'restore', state), os.O_RDWR | os.O_CREAT, 0o600)
	fcntl.flock(restore, fcntl.LOCK_SH)
	control = WaitReasons()
	stop = threading.Event()
	taken = []
	batch = threading.Thread(target=lambda: taken.append(rv.BackupLocks(job.job_name, job=control).take(running=lambda: not stop.is_set())), daemon=True)
	try:
		batch.start()
		wait_until(lambda: control.reasons, message='the batch never waited')
		assert control.reasons[0] == f'a restore of {job.job_name} is copying' and lock_held(rv.job_lock_path(job.job_name, 'backup', state))
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	finally:
		stop.set()
		batch.join(30)
		os.close(restore)
	assert not batch.is_alive() and taken == [False]
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, committed_unplaced(3))), (code, out, err)
	assert out.split('\n')[1].startswith('V0 ')


def test_history_is_silent_while_a_batch_holds_all_three_locks(job, tmp_path, capsys, monkeypatch, root_records):
	# pin: as 0.56.1, whose batch holds the backup and restore locks: rule (3)'s state (a_commit_cut_beside_three_versions()), and every
	# lock a batch takes held by its own rv.BackupLocks(<the job's name>).take() (from round 0.56.2, spec 11, the writing lock too: asserted
	# held): history of a.txt says nothing of the cut, exit 0, as a batch that writes passes through the states a cut leaves. No read of
	# history's waits for the batch (a stand-in of wait_for_backup() fails the test)
	a_commit_cut_beside_three_versions(job, monkeypatch)
	monkeypatch.setattr(rv, 'wait_for_backup', lambda *args, **kwargs: pytest.fail('history waited for the batch'))
	state = state_dir(tmp_path)
	assert rv.state_dir_path() == state
	os.makedirs(state, exist_ok=True)
	locks = rv.BackupLocks(job.job_name)
	assert locks.take()
	try:
		assert lock_held(rv.job_lock_path(job.job_name, 'backup', state)) and lock_held(rv.job_lock_path(job.job_name, 'restore', state))
		assert len(locks.fds) < 3 or lock_held(rv.job_lock_path(job.job_name, 'writing', state))
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	finally:
		locks.release()
	assert (code, err) == (0, ''), (code, out, err)
	assert out.split('\n')[1].startswith('V0 ')


def test_a_look_at_the_writing_lock_that_fails_is_historys_cannot_be_read_line(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56.1 (and 020e336, Task 8's parent) never opens the writing lock (the first failure is the assert on the stand-in's reach, []):
	# history exits 0. Spec 11 carries 0.56.1's rule for the backup lock to the writing lock: a look that fails otherwise than as no file is
	# no answer. The state folder made first, so the batches of cut_shape() (V0, V1) make the job's lock files, the writing lock's among
	# them from round 0.56.2; an os.open stand-in (wrapping the function current here) answering EIO for the writing lock's path: history of
	# b.txt says 'The vault <job vault> cannot be read: <the error>', exit 1, nothing on stdout
	state = state_dir(tmp_path)
	assert rv.state_dir_path() == state
	os.makedirs(state, exist_ok=True)
	cut_shape(job)
	path = rv.job_lock_path(job.job_name, 'writing', state)
	error = OSError(errno.EIO, os.strerror(errno.EIO), path)
	reached, real = [], os.open
	def failing(file, *args, **kwargs):
		if os.fspath(file) == path:
			reached.append(file)
			raise error
		return real(file, *args, **kwargs)
	monkeypatch.setattr(os, 'open', failing)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert reached
	assert (code, out, err) == (rv.EXIT_COMMAND_FAILED, '', f'The vault {job.job_vault} cannot be read: {error}\n')


@needs_unreadable
@pytest.mark.parametrize('beside', ['a_version_folder_with_no_change_list', 'none'])
def test_staging_that_cannot_be_read_warns_whatever_stands_and_a_database_only_beside_a_version_folder_with_no_change_list(job, tmp_path, capsys, monkeypatch, beside):
	# [a_version_folder_with_no_change_list] FAILS: 0.56 exits 0, as it reads no staging folder where the database records layout 'r' (without
	# it, vault_reading() reads staging and refuses, exit 1). Staging chmod 000 by its owner: the warning says it cannot be read, so a backup
	# cut part way cannot be told, exit 1, the history still shown. Then staging readable, and the database a file that is no database, the
	# layout then read as R by staging: the database's read for rule (3) fails, its own line, exit 1, the history shown. [none] the same two
	# states with no version folder standing with no change list. Until round 0.56.2 (0.56.1, and 585bce5, Task 7's parent) nothing was said
	# in either, exit 0, the check reading the job vault's listing alone, as the test's old name (..._warn_only_beside_a_version_folder_with_no_
	# change_list) had it. From round 0.56.2 (spec section 4) staging is listed whatever stands, for the fifth rule, so one that cannot be read
	# warns as beside such a folder, exit 1 (a check that could not look says so); the database that is no database, no cut it tells able to
	# stand, is not read, exit 0; in each the check reads the job vault's listing and staging's, nothing else (no database: a count of the
	# reads, reads_counted(), no_folder_with_no_list_reads())
	cut_shape(job)
	if beside != 'none':
		a_version_folder_with_no_change_list(job)
	reads = reads_counted(monkeypatch)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	staging = rv.staging_path(job.job_vault)
	mode = os.stat(staging).st_mode
	os.chmod(staging, 0)
	try:
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	finally:
		os.chmod(staging, mode)
	assert out.split('\n')[1].startswith('V1 ')
	assert code == rv.EXIT_COMMAND_FAILED
	assert err == cut_warning(job, f'{staging} cannot be read: Permission denied, so a backup cut part way cannot be told')
	if beside == 'none':
		assert checked(reads) == no_folder_with_no_list_reads(job)
	reads.clear()
	with open(database, 'wb') as f:
		f.write(b'this is no database\n' * 64)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert out.split('\n')[1].startswith('V1 ')
	if beside == 'none':
		assert (code, err) == (0, '') and checked(reads) == no_folder_with_no_list_reads(job)
	else:
		assert code == rv.EXIT_COMMAND_FAILED
		assert err == cut_warning(job, f'{database} cannot be read: file is not a database, so a backup cut after its commit cannot be told')


@needs_unreadable
def test_staging_that_cannot_be_listed_does_not_end_the_look(job, tmp_path, capsys, monkeypatch):
	# FAILS: 38e520e returns the staging text at once, so rule (3) is never asked, against the check's own "each problem is found whatever the
	# others are". A commit cut before its change list was placed (V2 named, its folder standing, its list in a private folder), and staging
	# chmod 000 by its owner: one warning with both problems, the staging's first (rule (3)'s is told after the entries' own), exit 1
	cut_shape(job)
	write(job, 'a.txt', 'a2')
	a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'))
	staging = rv.staging_path(job.job_vault)
	mode = os.stat(staging).st_mode
	os.chmod(staging, 0)
	try:
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	finally:
		os.chmod(staging, mode)
	assert code == rv.EXIT_COMMAND_FAILED and out.split('\n')[1].startswith('V1 ')
	assert err == cut_warning(job, f'{staging} cannot be read: Permission denied, so a backup cut part way cannot be told', committed_unplaced(2))


@pytest.mark.parametrize('beside', ['a_version_folder_with_no_change_list', 'none'])
def test_a_version_read_that_fails_with_no_sqlite_error_code_is_told_not_a_traceback(job, tmp_path, capsys, monkeypatch, beside):
	# [a_version_folder_with_no_change_list] FAILS: 38e520e reads e.sqlite_errorcode on any sqlite3.Error, which the module raises itself for some
	# errors (a value that does not decode: "Could not decode to UTF-8 column ...") with no such attribute: history ends in an AttributeError. A
	# stand-in of read_command_version() raises such an error beside a version folder with no change list: the warning says the database cannot
	# be read, with no way out (it is no hot journal), exit 1. [none] the same error with no such folder: the database is not read at all (the
	# stand-in is never called, and the check reads the job vault's listing and, from round 0.56.2, staging's for the fifth rule, nothing
	# else: no_folder_with_no_list_reads()), so no warning, exit 0, as 0.56
	cut_shape(job)
	if beside != 'none':
		a_version_folder_with_no_change_list(job)
	reads = reads_counted(monkeypatch)
	error = sqlite3.OperationalError("Could not decode to UTF-8 column 'value' with text 'V2'")
	assert not hasattr(error, 'sqlite_errorcode')
	called = []
	def read(job_vault):
		called.append(job_vault)
		raise error
	monkeypatch.setattr(rv, 'read_command_version', read)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert out.split('\n')[1].startswith('V1 ')
	if beside == 'none':
		assert (code, err) == (0, '') and called == [] and checked(reads) == no_folder_with_no_list_reads(job)
	else:
		assert code == rv.EXIT_COMMAND_FAILED and called == [job.job_vault]
		assert err == cut_warning(job, f'{database} cannot be read: {error}, so a backup cut after its commit cannot be told')


def test_a_database_that_no_look_can_tell_of_is_warned_of(job, tmp_path, capsys, monkeypatch):
	# FAILS: every look at the database fails (EIO), for which os.access() answers no as it does for a file this user may not read, so history said nothing and exited 0
	cut_shape(job)
	a_version_folder_with_no_change_list(job)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	real_lstat, real_stat, real_access = os.lstat, os.stat, os.access
	def failing(real):
		def look(path, *args, **kwargs):
			if path == database:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(path, *args, **kwargs)
		return look
	monkeypatch.setattr(os, 'lstat', failing(real_lstat))
	monkeypatch.setattr(os, 'stat', failing(real_stat))
	monkeypatch.setattr(os, 'access', lambda path, *args, **kwargs: path != database and real_access(path, *args, **kwargs))
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert out.split('\n')[1].startswith('V1 ')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, f'{database} cannot be read: {os.strerror(errno.EIO)}, so a backup cut after its commit cannot be told'))


def test_a_version_key_that_is_not_text_names_no_version(job, tmp_path, capsys):
	# FAILS: 5af96ce returns a BLOB's bytes from read_command_version(), and is_version_folder_name() raises a TypeError on them: history ends in
	# a traceback. The column is TEXT, so only a damaged or hand-made database holds one. A NULL key reads as no version on both sides
	# (recorded_version() returns None); the daemon does not read a BLOB as naming no version: where a version folder shows, as here, its scan
	# raises TypeError on bytes where it reads the version's number (finish_r_commit()'s vault_version_number()), failing each attempt (off a
	# pool with no version folder, no folder with no list and no entry in a private folder, the scan forgets the key and the vault starts at V0:
	# read_command_version()'s docstring), so the command's None leaves out no backup cut after its commit whose list or tree the daemon would
	# place (rule (3)); a cut rename the scan's first step, repair_pool_vault(), can finish is none the key tells. Beside a version folder with no change list (the state in which the check
	# reads the database), the version key a BLOB holding the name of that very folder (as text it would be rule (3)'s problem, the folder standing
	# with no list): read_command_version() answers None, and history says nothing, exit 0, as for a key that is not there
	cut_shape(job)
	named = os.path.basename(a_version_folder_with_no_change_list(job))
	assert rv.read_command_version(job.job_vault) == recorded_version(job) and named != recorded_version(job)
	conn = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), isolation_level=None)
	try:
		conn.execute("UPDATE meta SET value = ? WHERE key = 'version'", (named.encode(),))
		assert isinstance(conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()[0], bytes)
	finally:
		conn.close()
	assert rv.read_command_version(job.job_vault) is None
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V1 ')


@pytest.mark.parametrize('pooled', [False, True], ids=['no_pool', 'pool'])
def test_a_change_list_not_in_place_names_the_pools_cause_only_on_a_pool(job, tmp_path, capsys, request, pooled):
	# FAILS: [no_pool] on this change's parent (1d7a2ac), whose text names a disk of the vault's pool, out of its list, as a cause off a pool,
	# where no disk can be out of a list. pin: [pool] both causes, as since fe3ed0e (before it, 5af96ce said "a backup was cut after it committed V1
	# ...", though no backup was cut). Renamed from test_a_change_list_that_a_disk_out_of_the_pools_list_holds_is_told_with_both_causes (round 0.56.2,
	# spec section 17). The state a disk of the vault's pool, out of the pool's list since the daemon's first look, leaves (the approved entry
	# "A disk already out of a pool's list when the daemon first looks is not seen", its first case), made by hand: the vault database, on a
	# listed disk, names the newest version, V1; V1's folder shows from a listed disk; its change list, on the disk that is out, is not in the
	# job vault's listing (moved out of it here). [pool] the stand-in pool is then put at the job's Vault Path (no batch runs on it), whose every
	# disk is listed. The scan refuses this with "list every disk of the pool", and the version shows once the disk is listed, so on a pool the
	# text names both causes and what the scan does ("places one, or says how"); off a pool the first alone, a commit cut before its placement,
	# with the same ending: exit 1, V0 alone shown
	cut_shape(job)
	v1 = versions(job)[-1]
	hidden = tmp_path / 'the_disk_out_of_the_pools_list'
	hidden.mkdir()
	os.rename(v1.change_list, hidden / os.path.basename(v1.change_list))
	assert [kept.number for kept in versions(job)] == [0] and recorded_version(job) == v1.name and os.path.isdir(v1.path)
	if pooled:
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
		assert rv.mergerfs_mount(rv.current_mount_table(), job.job_vault) is not None
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert code == rv.EXIT_COMMAND_FAILED and out.split('\n')[1].startswith('V0 ')
	assert err == cut_warning(job, committed_unplaced(1, pooled))
	assert 'a backup cut after its commit' in err and ("a disk of the vault's pool, out of its list, that holds it" in err) == pooled and 'or says how' in err


def test_history_and_restore_read_a_placed_version_before_the_next_batch(job, tmp_path, capsys, root_records):  # Review Focus 1
	# FAILS: on 0.56.1 V3 is a tree, not a version: the scan lists versions 0 to 2 (history's newest change of a/x.txt is then V1, and a
	# restore of V3 exits 2). The plan's Review
	# Focus 1 (round 0.56.2, spec 1): a person checking a backup after a power cut, before any batch has rebuilt the database. V3 changing
	# a/x.txt cut once its list had its name (cut_once_its_list_has_its_name()), the database naming V2; rv.get_vault_info() places V3 (the
	# daemon's scan); write_rule(); history of <monitor>/a/x.txt lists V3 first, no 'Warning:' on stderr, exit 0; restore of it with
	# --version 3 to a new path exits 0 and the restored file's bytes, read back from it, are V3's ('changed in 3', not V1's)
	cut_once_its_list_has_its_name(job)
	v3 = next(name for name in os.listdir(job.job_vault) if rv.vault_version_number(name) == 3 and os.path.isdir(os.path.join(job.job_vault, name)))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert rv.vault_version_number(manifest.recorded_version()) == 2
	finally:
		manifest.close()
	rv.VAULTS_WITH_VERSIONS.clear()
	info = rv.get_vault_info(job.job_vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a/x.txt')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V3 '), (code, out, err)
	restored = tmp_path / 'restored'
	restored.mkdir()
	capsys.readouterr()
	code = rv.run_command(['restore', f'{job.monitor}/a/x.txt', str(restored), '--version', '3', '--rule', str(tmp_path / 'rule.tsv'),
		'--state_dir', state_dir(tmp_path)])
	err = capsys.readouterr().err
	assert (code, err) == (0, ''), err
	with open(restored / 'x.txt', 'rb') as f:
		assert f.read() == b'changed in 3'
	assert v3 in os.listdir(job.job_vault)


def fourth_rule(number, privates):
	'''The fourth rule's line (round 0.56.2, spec 2): V<number>'s whole change list waits in privates (their paths, sorted).'''
	return (f'a backup of V{number} was cut once its change list was whole, which waits in {", ".join(privates)}: V{number} does not show until '
		"the daemon's next scan places it, or the daemon's refusal says how")


def private_folders(job):
	'''The paths of the private folders in the job vault (either prefix), sorted.'''
	return sorted(os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX))


WAITING_STATES = ['names_v2', 'emptied', 'removed', 'pool_empty_file', 'names_v3', 'after_the_scan']


def a_whole_list_waits(job, fake_pool, database):
	'''
	V0 to V2, then V3 changing a/x.txt and making new3.txt, cut once its list had its name (cut_third_batch() as prepare_change_list() returns:
	the database and the link naming V2), the database then [names_v2] as it is, [emptied] emptied (empty_manifest()), [removed] removed
	outright, off a pool, [pool_empty_file] emptied on the stand-in pool (the fifth text's way out, an empty file at its path; the stand-in
	asserted reached), [after_the_scan] as it is, the daemon's scan then run (it places V3); [names_v3] V3 cut at place_change_list instead,
	the database and the link naming V3 (rule (3)'s state, its whole list waiting too). The rule written. The private folder's path.
	'''
	vault = job.job_vault
	if database == 'pool_empty_file':
		fake_pool.add(job.vault, ['a', 'b'])
	events = (('a/x.txt', 'changed in 3'), ('new3.txt', 'new in 3'))
	if database == 'names_v3':
		cut_third_batch(job, events)
	else:
		cut_third_batch(job, events, at='prepare_change_list', after=True)
	assert rv.PoolGuard([vault]).covers(vault) == (database == 'pool_empty_file')
	[private] = private_folders(job)
	assert os.path.basename(private).startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	assert rv.vault_version_number(recorded_version(job)) == (3 if database == 'names_v3' else 2)
	if database in ('emptied', 'pool_empty_file'):
		empty_manifest(job)
	elif database == 'removed':
		for suffix in ('', '-journal'):
			if os.path.lexists(os.path.join(vault, rv.MANIFEST_FILE_NAME + suffix)):
				os.remove(os.path.join(vault, rv.MANIFEST_FILE_NAME + suffix))
	elif database == 'after_the_scan':
		rv.VAULTS_WITH_VERSIONS.clear()
		assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3]
	write_rule(job)
	return private


@pytest.mark.parametrize('database', WAITING_STATES)
def test_history_and_restore_warn_of_a_whole_list_that_waits(job, tmp_path, capsys, root_records, fake_pool, database):
	# FAILS: [names_v2] [emptied] [removed] [pool_empty_file] 0.56.1 is silent (as on 4e40d92, this task's parent): history of new3.txt says never
	# backed up, exit 0; restore of it exit 2 with no warning (the restore half: tests/test_restore.py's test of this name). [names_v3] and
	# [after_the_scan] are 0.56.2's cases that fail on 0.56.1 too (neither is a pin there): 0.56.1 prints rule (3)'s pool clause off a pool too,
	# which [names_v3] expects without (rule (3)'s one warning, committed_unplaced(3); the fourth rule's line of V3 is dropped beside it), and
	# its placement gate leaves V3 a tree where the database names V2, the newest listed, so the scan [after_the_scan] runs first does not
	# place V3's list as 0.56.2's does, and that case, which expects no warning, exit 0 and V3 shown after the scan, fails there.
	# Spec 2, the fourth rule (a_whole_list_waits()'s states): history of new3.txt, which V3 alone holds, says never backed up, with the fourth
	# rule's line naming V3 and its private folder, then ': <job vault> may be incomplete', exit 1
	private = a_whole_list_waits(job, fake_pool, database)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/new3.txt')
	if database == 'after_the_scan':
		assert (code, err) == (0, '') and out.split('\n')[1].startswith('V3 '), (code, out, err)
		return
	assert code == rv.EXIT_COMMAND_FAILED and out.split('\n')[1:] == [f'{job.monitor}/new3.txt was never backed up', ''], (code, out, err)
	assert err == cut_warning(job, committed_unplaced(3) if database == 'names_v3' else fourth_rule(3, [private]))


@pytest.mark.parametrize('case', ['pool_lone_v0_database_removed', 'pool_database_removed_another_list_showing'])
def test_a_whole_list_the_daemon_refuses_before_any_scan_is_warned_of(job, tmp_path, capsys, root_records, fake_pool, case):
	# FAILS: 0.56.1 is silent, exit 0 (as on 4e40d92, this task's parent). Spec 2: the fourth rule holds where the daemon's own refusal, before
	# any scan, stands in front of the placement, as its text's end ("or the daemon's refusal says how") says. [pool_lone_v0_database_removed]
	# on the stand-in pool, a first backup's lone V0 cut once its list had its name (cut_once_its_list_has_its_name(first=True)), its vault
	# database then removed outright: the daemon refuses with the fourth text (asserted: 'no change list:'); history of a/x.txt, which V0 alone
	# holds, says never backed up and warns naming V0 and its private folder, exit 1 (round 0.56.2's Task 1c moved this case onto the stand-in
	# pool, as [lone_v0_database_removed] ran it off a pool: on 350a0c7 (Task 1c's parent) this case is a pin, passing there, as the fourth
	# rule is older and the daemon's refusal on a pool is the same; it fails on 4e40d92 and 0.56.1. Off a pool the daemon no longer refuses
	# it, Q124 (b), chief's decision of 2026-12-20,
	# but places the list, and tests/test_r_scan.py's
	# test_off_a_pool_a_first_backups_v0_cut_once_its_list_was_whole_is_placed_over_a_database_removed has history's warning before that scan).
	# [pool_database_removed_another_list_showing] on the stand-in pool, a_whole_list_waits()'s V3, the database removed outright with V0 to
	# V2's lists showing: the daemon refuses with the fifth text (asserted: 'no vault database on a pool:'); history of new3.txt warns naming
	# V3, exit 1
	vault = job.job_vault
	if case == 'pool_lone_v0_database_removed':
		fake_pool.add(job.vault, ['a', 'b'])
		assert rv.PoolGuard([vault]).covers(vault)
		_, path = cut_once_its_list_has_its_name(job, first=True)
		private, number, rel, refusal = os.path.dirname(path), 0, 'a/x.txt', 'no change list:'
		write_rule(job)
	else:
		private = a_whole_list_waits(job, fake_pool, 'pool_empty_file')
		number, rel, refusal = 3, 'new3.txt', 'no vault database on a pool:'
	os.remove(os.path.join(vault, rv.MANIFEST_FILE_NAME))
	rv.VAULTS_WITH_VERSIONS.clear()
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason.startswith(refusal), refused.value.reason
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/{rel}')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, fourth_rule(number, [private]))), (code, out, err)
	assert out.split('\n')[1:] == [f'{job.monitor}/{rel} was never backed up' if case != 'pool_lone_v0_database_removed' else f'no kept version holds {job.monitor}/{rel}: there is none in {vault}', '']


def test_the_fourth_rule_beside_a_database_that_is_no_database_gives_both_lines(job, tmp_path, capsys, root_records):
	# FAILS: 0.56.1 gives rule (3)'s 'cannot be read' line alone (as on 4e40d92, this task's parent). Spec 2: where the database read fails,
	# the fourth rule's lines stand beside its line, first. a_whole_list_waits()'s V3 (names_v2), the database then a file that is no database:
	# history of new3.txt warns with the fourth rule's line naming V3, then '<database> cannot be read: file is not a database, so a backup cut
	# after its commit cannot be told', exit 1
	private = a_whole_list_waits(job, None, 'names_v2')
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	with open(database, 'wb') as f:
		f.write(b'this is no database\n' * 64)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/new3.txt')
	assert code == rv.EXIT_COMMAND_FAILED and out.split('\n')[1:] == [f'{job.monitor}/new3.txt was never backed up', '']
	assert err == cut_warning(job, fourth_rule(3, [private]), f'{database} cannot be read: file is not a database, so a backup cut after its commit cannot be told')


def test_two_marked_lists_of_one_folder_give_one_warning_naming_both(job, tmp_path, capsys, root_records):
	# FAILS: 0.56.1 is silent (as on 4e40d92, this task's parent). Spec 2: one line a folder, naming each private folder. a_whole_list_waits()'s
	# V3 (names_v2), its private folder copied to a second marked one (as a disk out of the pool's list at an earlier start leaves two, or a copy
	# made by hand): history of new3.txt gives one fourth-rule line naming V3 and both private folders, sorted, exit 1
	private = a_whole_list_waits(job, None, 'names_v2')
	shutil.copytree(private, os.path.join(job.job_vault, rv.WHOLE_LIST_FOLDER_PREFIX + 'copy'))
	both = private_folders(job)
	assert len(both) == 2
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/new3.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, fourth_rule(3, both))), (code, out, err)


def test_a_marked_folder_that_cannot_be_listed_beside_another_holding_the_list(job, tmp_path, capsys, root_records, monkeypatch):
	# FAILS: 0.56.1 is silent (as on 4e40d92, this task's parent). Spec 2: a look that fails is a problem of its own, naming its path, the others
	# still looked at, and it comes before the fourth rule's lines (the looks that failed, then the fourth rule's). a_whole_list_waits()'s V3
	# (names_v2) and a second, empty marked private folder, which an os.listdir stand-in answers with EIO (asserted reached; every other path
	# passed to the function current at its setup): history of new3.txt warns with '<that folder> cannot be read: Input/output error, so a
	# backup cut part way cannot be told', then the fourth rule's line naming V3 and its own private folder, exit 1
	private = a_whole_list_waits(job, None, 'names_v2')
	failing = os.path.join(job.job_vault, rv.WHOLE_LIST_FOLDER_PREFIX + 'eio')
	os.mkdir(failing)
	reached, real = [], os.listdir
	def listdir(path='.'):
		if os.fspath(path) == failing:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(os, 'listdir', listdir)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/new3.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, f'{failing} cannot be read: {os.strerror(errno.EIO)}, so a backup cut part way cannot be told',
		fourth_rule(3, [private]))), (code, out, err)
	assert reached


def test_v4s_whole_list_beside_v3_removed_is_warned_of_naming_v4(job, tmp_path, capsys, root_records):
	# FAILS: 0.56.1 is silent (as on 4e40d92, this task's parent). Spec 2: the fourth rule takes any version folder with no list, not only the
	# one the count rule lets stand, as the daemon's refusal (the count rule's, here) is what its text's end covers. v4_cut_beside_v3_removed():
	# history of c.txt shows V2 newest, and warns naming V4 and its private folder, exit 1
	_, path = v4_cut_beside_v3_removed(job)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/c.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, fourth_rule(4, [os.path.dirname(path)]))), (code, out, err)
	assert out.split('\n')[1].startswith('V2 ')


@pytest.mark.parametrize('folder_holds', ['the_temporary_name', 'a_list_of_0_56s_prefix'])
def test_no_fourth_rule_warning_beside_a_temporary_name_or_a_list_of_0_56s_prefix(job, tmp_path, capsys, root_records, folder_holds):  # Review Focus 4
	# pin: 0.56.1 says nothing either. The plan's Review Focus 4: the fourth rule counts a whole list of the write's mark only.
	# [the_temporary_name] V3 cut inside its list's write (cut_in_its_lists_write(): its private folder holds the temporary name alone);
	# [a_list_of_0_56s_prefix] V3 cut once its list had its name (cut_once_its_list_has_its_name()), its private folder then renamed to a name
	# of CHANGE_LIST_FOLDER_PREFIX alone, its list at its name: history of a/x.txt exit 0, no warning, V1 its newest change
	if folder_holds == 'the_temporary_name':
		cut_in_its_lists_write(job)
		[private] = private_folders(job)
		assert os.listdir(private) == [rv.CHANGE_LIST_TEMP_NAME]
	else:
		_, path = cut_once_its_list_has_its_name(job)
		os.rename(os.path.dirname(path), os.path.join(job.job_vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'old0'))
		[private] = private_folders(job)
		assert not os.path.basename(private).startswith(rv.WHOLE_LIST_FOLDER_PREFIX) and os.listdir(private) == [os.path.basename(path)]
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a/x.txt')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V1 '), (code, out, err)


# ---- round 0.56.2, spec section 4 (the fifth rule): history and restore warn of a prune cut after its rename while its version stands, and of a
# staging folder they cannot list, whatever stands

def cut_prune(number, only=False):
	'''The fifth rule's line (round 0.56.2, spec 4): a prune of V<number> cut after its rename; with only, V<number> the only version kept.'''
	if only:
		return (f'a prune of V{number} was cut after its rename: V{number} shows short, part of it in the staging folder; it is the only version '
			"kept, which the daemon never prunes, so that prune is finished once a newer version is kept, or the daemon's refusal says how")
	return (f'a prune of V{number} was cut after its rename: V{number} shows short, part of it in the staging folder, until the '
		"daemon's next scan or backup finishes that prune, or the daemon's refusal says how")


def restore_file(tmp_path, capsys, path, version, into):
	'''A restore of path from V<version> into a new folder named into under tmp_path, with history()'s rule and state folder: (exit code, stderr, that folder).'''
	folder = tmp_path / into
	folder.mkdir()
	capsys.readouterr()
	code = rv.run_command(['restore', path, str(folder), '--version', str(version), '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', state_dir(tmp_path)])
	return code, capsys.readouterr().err, folder


def plant_staged_prune_names(job, folder, *uuids):
	'''Each name '<uuid>-<folder>' at staging's top, a folder holding a file, as a prune of the version folder named folder staged it.'''
	for hexes in uuids:
		planted = os.path.join(rv.staging_path(job.job_vault), f'{hexes}-{folder}')
		os.makedirs(planted)
		with open(os.path.join(planted, 'x.txt'), 'w', encoding='utf-8') as f:
			f.write('what a prune moved')


def test_history_and_restore_warn_of_a_prune_cut_after_its_rename(job, tmp_path, capsys, fake_pool, monkeypatch, root_records):
	# FAILS: 0.56.1 is silent, exit 0 (as on 585bce5, this task's parent). Spec 4, the fifth rule: tests/test_r_scan.py's
	# a_prune_cut_after_its_rename() on the stand-in pool (V0's prune under Keep N Versions 3 split as a rename policy that picks one disk
	# splits it, the prune's look failing the attempt: V0 listed, short, its a.txt in staging under a name holding V0's folder name, its D
	# kept), the disks' renames then carried as a rename that keeps no path makes them (recording_renames()'s 'disks'). History of D/x.txt,
	# which V0 still shows, lists V0 and warns with the fifth rule's line, then ': <job vault> may be incomplete', exit 1; a restore of it
	# from V0 gives V0's bytes with the same warning, exit 1. The next scan (get_vault_info(), which takes no limits: Keep N raised past the
	# versions kept changes nothing there) prunes V0: history of D/x.txt and a restore of it from V1 then say nothing, exit 0
	branches, expected, name, staged = a_prune_cut_after_its_rename(job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, job.vault, branches, through='disks')
	write_rule(job)
	warning = cut_warning(job, cut_prune(0))
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/D/x.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning), (code, out, err)
	assert any(line.startswith('V0 ') for line in out.split('\n')), out
	code, err, restored = restore_file(tmp_path, capsys, f'{job.monitor}/D/x.txt', 0, 'from_v0')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning)
	with open(restored / 'x.txt', encoding='utf-8') as f:
		assert f.read() == 'x0'
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2]
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/D/x.txt')
	assert (code, err) == (0, '') and not any(line.startswith('V0 ') for line in out.split('\n')), (code, out, err)
	code, err, restored = restore_file(tmp_path, capsys, f'{job.monitor}/D/x.txt', 1, 'from_v1')
	assert (code, err) == (0, '')
	with open(restored / 'x.txt', encoding='utf-8') as f:
		assert f.read() == 'D/x.txt 1'


def test_the_only_version_kept_with_a_cut_prune_gets_the_second_form(job, tmp_path, capsys, fake_pool, monkeypatch, root_records):
	# FAILS: 0.56.1 is silent, exit 0 (as on 585bce5, this task's parent). Spec 4, the fifth rule's second form: the cut of
	# a_prune_cut_after_its_rename(), then V1 and V2 removed by hand, folders and lists (a person's act; V0 holds its own copies, no link into
	# them), so V0 is the only version kept, which the daemon never prunes: history of D/x.txt lists V0 and warns with the second form, exit 1
	a_prune_cut_after_its_rename(job, fake_pool, monkeypatch)
	for number in (1, 2):
		os.remove(os.path.join(job.job_vault, list_of(job, number)))
		shutil.rmtree(folder_of(job, number))
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/D/x.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, cut_prune(0, only=True))), (code, out, err)
	assert out.split('\n')[1].startswith('V0 ')


def test_a_cut_prune_put_off_by_the_history_lock_is_still_warned_of(job, tmp_path, capsys, fake_pool, monkeypatch, root_records):
	# FAILS: 0.56.1 is silent, its scan removing the name as any leftover, and so is 585bce5, this task's parent, whose scan keeps it (the
	# finish put off and carried): exit 0. Spec 4: the cut of a_prune_cut_after_its_rename(), the disks' renames then carried
	# (recording_renames()'s 'disks'); the history lock held at the next scan (tests/test_r_scan.py's held_history_lock()), which puts the
	# finish off: V0 still listed, the name kept, V0 carried (VaultInfo.cut_prune); the lock let go, history of D/x.txt warns with the fifth
	# rule's line, exit 1
	branches, expected, name, staged = a_prune_cut_after_its_rename(job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, job.vault, branches, through='disks')
	fd = held_history_lock(job)
	try:
		info = rv.get_vault_info(job.job_vault)
	finally:
		os.close(fd)
	assert list(info.vault_info_dict) == [0, 1, 2] and info.cut_prune == name and os.listdir(rv.staging_path(job.job_vault)) == [staged]
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/D/x.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, cut_prune(0))), (code, out, err)


def test_two_cut_prunes_of_one_version_give_one_warning(job, tmp_path, capsys, root_records):
	# FAILS: 0.56.1 is silent, exit 0 (as on 585bce5, this task's parent). Spec 4: one line a version, whatever the number of names holding
	# it. V0 to V2 (tests/test_r_scan.py's three_versions()), off a pool, then two names holding V0's folder name planted at staging's top
	# (plant_staged_prune_names()), as two cut prunes of V0 leave them (the first one's finish cut too): history of a.txt warns once, with the
	# fifth rule's line of V0, exit 1
	three_versions(job)
	plant_staged_prune_names(job, os.path.basename(folder_of(job, 0)), '0123456789abcdef' * 2, 'fedcba9876543210' * 2)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, cut_prune(0))), (code, out, err)


def test_a_staging_folder_that_cannot_be_listed_is_said_whatever_stands(job, tmp_path, capsys, monkeypatch, root_records):
	# FAILS: 0.56.1 is silent, exit 0, with no version folder standing with no change list (as on 585bce5, this task's parent, whose check
	# lists the job vault alone there). Spec 4: staging is listed whatever stands, for the fifth rule, and a listing that fails is a problem of
	# its own, as a check that could not look says so. V0 to V2 (three_versions()), every version committed; an os.listdir stand-in answering
	# EIO for staging (asserted reached; every other path passed to the function current at its setup): history of a.txt still lists V0, and
	# warns '<staging> cannot be read: Input/output error, so a backup cut part way cannot be told', exit 1
	three_versions(job)
	staging = rv.staging_path(job.job_vault)
	reached, real = [], os.listdir
	def listdir(path='.'):
		if os.fspath(path) == staging:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(os, 'listdir', listdir)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, f'{staging} cannot be read: {os.strerror(errno.EIO)}, so a backup cut part way cannot be told')), (code, out, err)
	assert reached and out.split('\n')[1].startswith('V0 ')


def test_a_staged_prune_name_whose_version_is_gone_gives_no_warning(job, tmp_path, capsys, root_records):  # Review Focus 5, history
	# pin: 0.56.1 is silent too. The plan's Review Focus 5, its history half (the daemon's: tests/test_r_scan.py's
	# test_a_staged_prune_name_whose_version_is_gone_is_a_leftover): a prune whose removal of the staged folder failed part way leaves a name
	# holding V0's folder name while V0 is gone, which is no cut prune. V0 to V2 (three_versions()), a batch of a changed b.txt under Keep N
	# Versions 3 prunes V0 and makes V3, then '<32 hex>-<V0's folder name>' planted at staging's top (plant_staged_prune_names()): history of
	# b.txt lists V3, exit 0, no warning
	three_versions(job)
	v0 = os.path.basename(folder_of(job, 0))
	write(job, 'b.txt', 'b changed')
	backup(job, ('b.txt', 'modify'), keep_n_versions=3)
	assert [kept.number for kept in versions(job)] == [1, 2, 3]
	plant_staged_prune_names(job, v0, '0123456789abcdef' * 2)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V3 '), (code, out, err)


def test_a_started_overs_new_version_beside_an_old_staged_prune_name_gives_no_warning(job, tmp_path, capsys, root_records):
	# pin: 0.56.1 is silent too. Spec 4 step 1: the fifth rule matches the whole folder name, never its number, so a vault started over by
	# hand, whose numbers begin again, never has its new V<k> taken for the cut one. V0 to V2 (three_versions()), a batch of a new c.txt under
	# Keep N Versions 3 prunes V0 (V1 the oldest), then '<32 hex>-V1--<another timestamp>' planted at staging's top
	# (plant_staged_prune_names()), as a prune cut in the vault before it was started over leaves it: history of b.txt, which V1 made, and a
	# restore of it from V1 exit 0, no warning
	three_versions(job)
	write(job, 'c.txt', 'c3')
	backup(job, ('c.txt', 'create'), keep_n_versions=3)
	assert [kept.number for kept in versions(job)] == [1, 2, 3]
	older = f'V1--{T0}'
	assert os.path.basename(folder_of(job, 1)) != older
	plant_staged_prune_names(job, older, '0123456789abcdef' * 2)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (0, '') and out.split('\n')[1].startswith('V1 '), (code, out, err)
	code, err, restored = restore_file(tmp_path, capsys, f'{job.monitor}/b.txt', 1, 'from_v1')
	assert (code, err) == (0, '')
	with open(restored / 'b.txt', encoding='utf-8') as f:
		assert f.read() == 'b.txt'


# ---- Task 7's leftovers (round 0.56.2): a restore of a version a cut prune moved the path out of warns first; the fifth rule's form is
# chosen from the check's own listing; its lines come first beside a version folder with no change list too

def test_a_restore_of_a_version_a_cut_prune_moved_the_path_out_of_warns_before_its_refusal(job, tmp_path, capsys, fake_pool, monkeypatch, root_records):
	# FAILS: e09f4d0 (608c052's code) refuses with no warning, exit 2 (the first failure is the assert on stderr: the refusal alone). Task 7's
	# leftovers, V2 (ruling R-T7-2; its review's probe, M1): the cut of tests/test_r_scan.py's a_prune_cut_after_its_rename() (V0's a.txt
	# moved into staging, its D kept), the disks' renames then carried (recording_renames()'s 'disks'); a restore of a.txt with --version 0:
	# the fifth rule's warning first, then the refusal in its own text and exit code, 2, nothing restored
	branches, expected, name, staged = a_prune_cut_after_its_rename(job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, job.vault, branches, through='disks')
	write_rule(job)
	code, err, folder = restore_file(tmp_path, capsys, f'{job.monitor}/a.txt', 0, 'out')
	assert (code, err) == (rv.EXIT_USAGE, cut_warning(job, cut_prune(0)) + 'V0 does not hold that path; the kept versions holding it are V1-V2\n'), (code, err)
	assert os.listdir(folder) == []


def test_a_restore_at_a_time_only_a_version_a_cut_prune_moved_the_path_out_of_is_from_warns_before_its_refusal(job, tmp_path, capsys):
	# FAILS: e09f4d0 (608c052's code) refuses with no warning, exit 2 (the first failure is the assert on stderr: the refusal alone). Task 7's
	# leftovers, V2 (ruling R-T7-2), its --at half: V0 to V2 a day apart, each holding its own a.txt and b.txt (write_committed_version()),
	# then the state a prune of V0 cut after its rename leaves, made by hand: V0's a.txt moved into staging under a name holding V0's folder
	# name (as a rename the pool's disks split moves it), its b.txt kept. On the stand-in pool's state the versions share a second, so no time
	# names V0 alone: hence this one. A restore of a.txt with --at V0's time, which no kept version holding a.txt is from or before: the
	# fifth rule's warning first, then the refusal in its own text and exit code, 2, nothing restored
	v0 = write_committed_version(job, 0, {'a.txt': 'a0', 'b.txt': 'b0'}, timestamp=T0, current=False)
	write_committed_version(job, 1, {'a.txt': 'a1', 'b.txt': 'b1'}, timestamp=T1, current=False)
	write_committed_version(job, 2, {'a.txt': 'a2', 'b.txt': 'b2'}, timestamp=T2)
	staged = os.path.join(rv.staging_path(job.job_vault), '0123456789abcdef' * 2 + '-' + os.path.basename(v0))
	os.makedirs(staged)
	os.rename(os.path.join(v0, 'a.txt'), os.path.join(staged, 'a.txt'))
	write_rule(job)
	folder = tmp_path / 'out'
	folder.mkdir()
	capsys.readouterr()
	code = rv.run_command(['restore', f'{job.monitor}/a.txt', str(folder), '--at', T0, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', state_dir(tmp_path)])
	err = capsys.readouterr().err
	assert (code, err) == (rv.EXIT_USAGE, cut_warning(job, cut_prune(0)) + f'No kept version holding that path is from {T0} or before; the kept versions holding it are V1-V2\n'), (code, err)
	assert os.listdir(folder) == []


def test_a_restore_of_a_path_no_version_shows_beside_a_cut_prune_warns_then_says_never_backed_up(job, tmp_path, capsys, fake_pool, monkeypatch, root_records):
	# pin: Task 7's leftovers, V2 (B-readme 1's case, which the reference's line on mergerfs pools gives as run), as on 608c052: the cut of
	# a_prune_cut_after_its_rename(), the disks' renames then carried; a restore of a path no version shows (nothing.txt): the fifth rule's
	# warning, then '<path> was never backed up', exit 2, nothing restored
	branches, expected, name, staged = a_prune_cut_after_its_rename(job, fake_pool, monkeypatch)
	recording_renames(monkeypatch, job.vault, branches, through='disks')
	write_rule(job)
	folder = tmp_path / 'out'
	folder.mkdir()
	capsys.readouterr()
	code = rv.run_command(['restore', f'{job.monitor}/nothing.txt', str(folder), '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', state_dir(tmp_path)])
	err = capsys.readouterr().err
	assert (code, err) == (rv.EXIT_USAGE, cut_warning(job, cut_prune(0)) + f'{job.monitor}/nothing.txt was never backed up\n'), (code, err)
	assert os.listdir(folder) == []


def test_the_fifth_rules_only_version_form_is_told_by_the_checks_own_listing(job, tmp_path, capsys, monkeypatch, root_records):
	# FAILS: e09f4d0 (608c052's code) chooses the form by history's own list, taken before its output, so a backup that commits V1 between
	# that list and the check's listing makes the warning say V0 is the only version kept (the first failure is the assert on stderr: the
	# second form). Task 7's leftovers, V3 (ruling R-T7-3): V0 alone backed up, a name holding V0's folder name planted at staging's top
	# (plant_staged_prune_names()), as a cut prune of the only version leaves it; a stand-in of rv.cut_backup_problems (wrapping the function
	# current here; asserted reached once) has a batch commit V1 (a.txt changed; its scan keeps the name, as the daemon never prunes the only
	# version) right before the check lists the job vault: history of b.txt, which V0 holds, lists V0 and warns with the fifth rule's first
	# form, as the listing shows V1 too, exit 1
	seed_monitor(job, {'a.txt': 'a0', 'b.txt': 'b0'})
	run_backup(job)
	plant_staged_prune_names(job, os.path.basename(folder_of(job, 0)), '0123456789abcdef' * 2)
	write_rule(job)
	reached, real = [], rv.cut_backup_problems
	def problems(job_vault, listed_versions):
		if not reached:
			reached.append([kept.number for kept in listed_versions])
			write(job, 'a.txt', 'a1')
			backup(job, ('a.txt', 'modify'))
		return real(job_vault, listed_versions)
	monkeypatch.setattr(rv, 'cut_backup_problems', problems)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert reached == [[0]] and [kept.number for kept in versions(job)] == [0, 1]
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, cut_prune(0))), (code, out, err)
	assert out.split('\n')[1].startswith('V0 ')


def test_the_fifth_rules_line_comes_first_beside_a_version_folder_with_no_change_list(job, tmp_path, capsys, monkeypatch, root_records):
	# pin: Task 7's leftovers, V6, as on 608c052: the order cut_backup_problems()'s docstring gives, on the path where a version folder stands
	# with no change list. cut_shape() (V0, V1), a commit of V2 cut before its change list was placed (a_commit_cut_before_its_placement():
	# rule (3)'s state), then a name holding V0's folder name planted at staging's top (plant_staged_prune_names(); after the batch, whose
	# scan would finish that prune): history of b.txt warns with the fifth rule's line first, then rule (3)'s, exit 1
	cut_shape(job)
	write(job, 'a.txt', 'a2')
	a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'))
	plant_staged_prune_names(job, versions(job)[0].name, '0123456789abcdef' * 2)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, cut_prune(0), committed_unplaced(2))), (code, out, err)
	assert out.split('\n')[1].startswith('V1 ')


# ---- round 0.56.2, spec section 12 (Q129 (1), chief's decision of 2026-12-20): the daemon keeps its vault scan's last refusal in the job's
# status record (vault_refusal) until a scan reads the vault, and history and restore repeat it; they judge no refusal state themselves

def v3_and_its_list_moved_out(job, tmp_path):
	'''
	T-B's state as the daemon refuses it (its folder and its change list both gone: with the list left, the scan refuses with
	read_job_vault()'s own line for a list that names no folder, the design check's probe of 2026-12-20): cut_shape()'s V0 and V1, then V2
	of a new c.txt and V3 of b.txt changed, committed; V3's folder and its change list then moved out of the job vault into tmp_path. The
	vault database names V3, V0 to V2 are kept, the rule written (by cut_shape()). V3 as it was listed, and the places its folder and its
	list were moved to.
	'''
	cut_shape(job)
	write(job, 'c.txt', 'c2')
	backup(job, ('c.txt', 'create'))
	write(job, 'b.txt', 'b3')
	backup(job, ('b.txt', 'modify'))
	v3 = versions(job)[-1]
	assert v3.number == 3 and recorded_version(job) == v3.name
	folder, listed = str(tmp_path / 'v3_moved_out'), str(tmp_path / 'v3_list_moved_out')
	os.rename(v3.path, folder)
	os.rename(v3.change_list, listed)
	assert [kept.number for kept in versions(job)] == [0, 1, 2]
	return v3, folder, listed


def t_b_opening(job, v3):
	'''How the daemon's T-B refusal of V3 begins off a pool (named_folder_not_shown()).'''
	return f'the manifest of {job.job_vault} records {v3.name} as committed, but its folder does not show. Put it back if it was moved away'


def v3_with_no_list(job, at='place_change_list'):
	'''
	T-C's state: cut_third_batch()'s V0 to V2, then V3 changing a/x.txt and making new3.txt, its commit cut as rv.<at> is called
	(place_change_list(): the vault database and current_version naming V3), its private folder then removed (its change list lost) and the
	database emptied (empty_manifest()): V3 stands with no change list, the one after the newest kept version, V2, current_version naming it,
	and the database names no version. The rule written. V3's folder name.
	'''
	cut_third_batch(job, (('a/x.txt', 'changed in 3'), ('new3.txt', 'new in 3')), at=at)
	[private] = private_folders(job)
	shutil.rmtree(private)
	empty_manifest(job)
	write_rule(job)
	[v3] = rv.version_folders_without_list(os.listdir(job.job_vault))
	assert rv.vault_version_number(v3) == 3 and [kept.number for kept in versions(job)] == [0, 1, 2]
	assert rv.read_command_version(job.job_vault) is None and rv.current_version_name(job.job_vault) == v3
	return v3


def t_c_opening(job, name):
	'''How the daemon's T-C refusal (ii) of the version folder name begins, current_version naming it (folder_not_vouched()).'''
	return (f'{name} in {job.job_vault} has no change list, and neither the vault database nor current_version says it is a backup cut off, '
		'but current_version names it')


@contextlib.contextmanager
def the_daemons_job(job):
	'''
	The daemon's own path for job, in this process: run_job() of a JobControl whose attempts each run the real backuper() alone (where
	job_attempt_starter() starts a watcher beside it; no skip list either), its status records written by rv.STATUS_BOARD, which the caller
	sets. Yields the records
	written, in the order written (each as its JSON reads back, appended once its write was made: a write that fails is logged only where it is the board's first write error, and the record
	is listed all the same, as StatusBoard.write_file() never raises);
	at the end the job is stopped as a daemon's stop stops it (GREEN_LIGHT).
	'''
	board = rv.STATUS_BOARD
	records, write_job = [], board.write_job
	def kept(name, record):
		write_job(name, record)
		records.append(json.loads(json.dumps(record)))
	board.write_job = kept
	queue, lock, flag, ready = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), threading.Event()
	ready.set()
	def start_attempt(control, attempt):
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, ready),
			kwargs=dict(job=control), name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	runner = threading.Thread(target=rv.run_job, args=(rv.JobControl(job.job_name), start_attempt), name=f'{job.job_name} supervisor', daemon=True)
	runner.start()
	try:
		yield records
	finally:
		rv.GREEN_LIGHT.clear()
		runner.join(30)
		rv.GREEN_LIGHT.set()
		board.write_job = write_job
	assert not runner.is_alive(), 'the job did not stop'


def daemon_refusal(reason, scanned, retry_at=None, alive=True):
	'''
	The problem history and restore give for a refusal the job's status record keeps (round 0.56.2, spec section 12): reason, the daemon's
	text, at scanned, the refusal's time; with alive, a restart, or its next attempt at retry_at where given (a live record's retry time: none
	where an attempt is under way, or the record is older than the running daemon), else its start.
	'''
	if alive and retry_at is not None:
		again = f'once that is put right, restart reverberator, or wait for its next attempt, at {rv.show_time(retry_at, True)}, to have it scan the vault again'
	elif alive:
		again = 'once that is put right, restart reverberator to have it scan the vault again'
	else:
		again = 'once that is put right, start reverberator, which is not running, to have it scan the vault again'
	return f"the daemon's last refusal of the vault, at {rv.show_time(scanned)}: {reason} ({again})"


REFUSED = ("the manifest of <job vault> records V3--<time> as committed, but its folder does not show. Put it back if it was moved away; if "
	'it is gone for good, move <database> out of the job vault, keeping it, and the next attempt goes on, or names what is next')


def a_kept_refusal(tmp_path, job, state='retrying', alive=True, older=False, **fields):
	'''
	The job's status record as the daemon writes it while it keeps a refusal of the vault (StatusBoard's own writer, its daemon.json then
	rewritten naming this process, started two hours ago, before the record: alive as status judges it, and the record a live one; with
	older, started now, after the record, which holds another run's start_ticks (a record older than the running daemon, which status reads as last known: its job not in that
	daemon's rules, or the moment before its first write); with alive False with another start time, the record a stopped daemon's pid,
	taken by another process, leaves): [retrying] the refused attempt's, its next one an hour on; [starting] the next attempt's start (no
	retry_at, detail emptied); fields over them. Its scan's time ten minutes ago, REFUSED as its text. The record.
	'''
	board = rv.StatusBoard(state_dir(tmp_path), job.rule_path)
	ticks = rv.process_start_ticks(os.getpid())
	now = time.time()
	board.write_file('daemon.json', {'pid': os.getpid(), 'start_ticks': ticks if alive else ticks + 1, 'version': rv.__version__,
		'started_at': now if older else now - 7200, 'rule_path': job.rule_path})
	assert rv.read_status(state_dir(tmp_path)).alive == alive
	if older:
		board.daemon['start_ticks'] = ticks - 1
	scanned = now - 600
	record = {'job': job.job_name, 'state': state, 'detail': REFUSED if state == 'retrying' else '', 'since': scanned,
		'retry_at': now + 3600 if state == 'retrying' else None, 'failures': 1 if state == 'retrying' else 0, 'last_success': None,
		'updated': scanned, 'vault_refusal': {'reason': REFUSED, 'time': scanned}}
	record.update(fields)
	board.write_job(job.job_name, record)
	return record


@pytest.mark.parametrize('daemon', ['retrying', 'its_next_attempt_started', 'not_running', 'during_a_retrys_scan', 'a_record_older_than_the_daemon'])
def test_history_repeats_the_refusal_the_jobs_status_record_keeps(job, tmp_path, capsys, monkeypatch, root_records, daemon):
	# FAILS: 0.56.1 (and 6934c1f, the parent of Task 18's rebuilt build; 175bd39, the reverted build's parent) reads no vault_refusal: history of b.txt shows its rows, silent, exit 0. On 5a022c2 (Task
	# 18's code): [its_next_attempt_started] [during_a_retrys_scan] the line offers "or wait for its next attempt" with no time, where spec 12
	# names the next attempt only at a live record's retry time; [a_record_older_than_the_daemon] it offers the old daemon's retry time as
	# the next attempt (alive judged by read_status() alone, not by status's job_record_last_known()); [retrying] and [not_running] pin that
	# code's behaviour, but fail on 5a022c2 too, by the line's words alone (350a0c7 gave its opening and the not-running form their present
	# words: "the daemon's last refusal of the vault, at <time>: ...", "start reverberator, which is not running"). Spec
	# 12: the command repeats what the daemon's record keeps and judges no vault state, so the vault here is cut_shape()'s, healthy (V0, V1);
	# the job's record as the daemon writes it while it keeps a refusal (a_kept_refusal()): [retrying] the daemon alive, its next attempt an
	# hour on; [its_next_attempt_started] alive, its next attempt begun (state starting, no retry_at); [not_running] the record left by a
	# daemon that is not alive as status judges it (its pid's start time another's); [during_a_retrys_scan] as [its_next_attempt_started],
	# with the job's backup and writing locks held, as that attempt's scan holds them (it holds the restore lock too, which history does not
	# ask; the refusal is a dated report, said whether or not a batch writes); [a_record_older_than_the_daemon] a retrying record whose retry time has passed, the daemon alive and started after it
	# (status calls it last known). History shows its rows, then warns with the daemon's text, the refusal's local time and how to have the
	# daemon look again (a restart, or its next attempt at the record's retry time where the record is live and gives one; where it is not
	# alive, its start): ': <job vault> may be incomplete', exit 1
	cut_shape(job)
	older = daemon == 'a_record_older_than_the_daemon'
	fields = {'retry_at': time.time() - 300} if older else {}
	record = a_kept_refusal(tmp_path, job, 'retrying' if daemon in ('retrying', 'a_record_older_than_the_daemon') else 'starting',
		alive=daemon != 'not_running', older=older, **fields)
	expected = cut_warning(job, daemon_refusal(REFUSED, record['vault_refusal']['time'], None if older else record['retry_at'], alive=daemon != 'not_running'))
	holder = []
	try:
		if daemon == 'during_a_retrys_scan':
			monkeypatch.setattr(rv, 'wait_for_backup', lambda *args, **kwargs: pytest.fail('history waited for the scan'))
			for kind in ('backup', 'writing'):
				fd = os.open(rv.job_lock_path(job.job_name, kind, state_dir(tmp_path)), os.O_RDWR | os.O_CREAT, 0o600)
				holder.append(fd)
				fcntl.flock(fd, fcntl.LOCK_EX)
			assert rv.backup_is_running(job.job_name, state_dir(tmp_path))
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	finally:
		for fd in holder:
			os.close(fd)
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, expected), (code, out, err)
	assert out.split('\n')[1].startswith('V1 ') and out.split('\n')[2].startswith('V0 '), out


@pytest.mark.parametrize('record', ['none', 'not_json', 'no_key', 'another_shape'])
def test_history_and_restore_say_nothing_of_a_record_with_no_refusal(job, tmp_path, capsys, root_records, record):
	# pin: 0.56.1 reads no such key: silent, exit 0. Spec 12: cut_shape()'s V0 and V1, the daemon alive, and the job's record [none] missing,
	# [not_json] a file that does not parse, [no_key] one with no vault_refusal (a_kept_refusal()'s retrying record with that key taken out, its
	# refusal left in detail, as 0.56.1's record of a refused attempt holds it), [another_shape] one whose vault_refusal is a string:
	# nothing, as status reads them. History of b.txt shows its rows, stderr empty, exit 0; a folder restore of q from V0 completes, no
	# marker, exit 0
	cut_shape(job)
	if record == 'none':
		rv.StatusBoard(state_dir(tmp_path), job.rule_path)
	elif record == 'not_json':
		rv.StatusBoard(state_dir(tmp_path), job.rule_path)
		with open(os.path.join(state_dir(tmp_path), f'job-{job.job_name}.json'), 'w', encoding='utf-8') as f:
			f.write('{"job": "job", "state": "retrying", "vault_refusal": {"reason": ')
	else:
		written = a_kept_refusal(tmp_path, job)
		if record == 'no_key':
			del written['vault_refusal']
		else:
			written['vault_refusal'] = REFUSED
		rv.StatusBoard(state_dir(tmp_path), job.rule_path).write_job(job.job_name, written)
	assert rv.read_status(state_dir(tmp_path)).alive
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (0, ''), (code, out, err)
	assert out.split('\n')[1].startswith('V1 ') and out.split('\n')[2].startswith('V0 '), out
	code, err, restored = restore_file(tmp_path, capsys, f'{job.monitor}/q', 0, 'q_from_v0')
	assert (code, err) == (0, ''), (code, err)
	assert os.listdir(restored / 'q') == ['f']


def test_after_the_daemons_attempt_on_a_refused_vault_history_of_a_path_repeats_its_refusal(job, tmp_path, capsys, monkeypatch, root_records):
	# FAILS: 0.56.1 (and 6934c1f, the parent of Task 18's rebuilt build; 175bd39, the reverted build's parent): the daemon's record holds its refusal only as the retrying state's detail, which history
	# does not read: history of b.txt shows its rows, silent, exit 0. Spec 12, end to end: T-B's state as the daemon refuses it
	# (v3_and_its_list_moved_out()), then the daemon's own path (the_daemons_job(): run_job() with the real backuper() alone, no watcher, its
	# status board in history's state folder, its first retry an hour on) until its record says retrying; then history of b.txt, which V0 to V2
	# show: its rows, then the warning with the daemon's T-B text (the record's detail, which its FAILED line logs), its scan's time and its
	# next attempt's, exit 1
	v3, _, _ = v3_and_its_list_moved_out(job, tmp_path)
	monkeypatch.setattr(rv, 'STATUS_BOARD', rv.StatusBoard(state_dir(tmp_path), job.rule_path))
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 3600)
	with the_daemons_job(job) as records:
		wait_until(lambda: any(record['state'] == 'retrying' for record in records), timeout=30, message='the job did not fail')
		record = rv.read_status(state_dir(tmp_path)).jobs[job.job_name]
		code, out, err = history(tmp_path, capsys, f'{job.monitor}/b.txt')
	reason = record['detail']
	assert reason.startswith(t_b_opening(job, v3)), reason
	# the scan's time where the record keeps one; on 0.56.1 none, where the first assertion below fails all the same
	scanned = record.get('vault_refusal', {}).get('time', record['since'])
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, daemon_refusal(reason, scanned, record['retry_at']))), (code, out, err)
	assert out.split('\n')[1].startswith('V1 ') and out.split('\n')[2].startswith('V0 '), out
