import errno
import mmap
import threading
import os
import shutil
import stat
import struct
import time
from collections import deque, OrderedDict

import pytest
import reverberator as rv
from tests.harness import charge, event_entry, mark_unchecked_by_hand, seed_monitor, run_backup, wait_for_committed_count, latest_version, committed_versions, reads_the_file_before, opened_path
from tests.version_view_ground_truth import WRONG
from tests import version_view_ground_truth as view_truth
from tests.vault_oracle import rows_match_vault

pytestmark = pytest.mark.unit

root_only = pytest.mark.skipif(os.geteuid() != 0, reason='chown needs root')
# a copy that found nothing is a warning line ( Not tracking ... ), still one these batches must not log
BAD_LINES = ('IsADirectoryError', 'Failed to move', 'Doing delete & copy instead', ': source no longer exists')


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture
def logged(monkeypatch):
	'''Every line the backuper logs from now on, an error line starting with "ERROR ".'''
	lines = []
	real = rv.backuperTeeLogToTl
	def record(path, message, **kwargs):
		lines.append(('ERROR ' if kwargs.get('error') else '') + str(message))
		return real(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', record)
	return lines


def raw(job, *events):
	'''The watcher's ChangeEvents of events (is_dir, event, rel, moved_from rel or None), in this order.'''
	m = job.monitor
	return deque(rv.ChangeEvent(float(i), is_dir, event, f'{m}/{rel}', None if source is None else f'{m}/{source}')
		for i, (is_dir, event, rel, source) in enumerate(events, 1))


def batch(job, *events):
	'''The backup entries of events (is_dir, event, rel, moved_from rel or None), as the watcher queues them in one batch.'''
	return rv.change_events_to_backup_entries(raw(job, *events), job.monitor)


def verified(job, *events, **kwargs):
	'''A backup of events in one batch with its verification, as the daemon runs one; returns the new version.'''
	evs = raw(job, *events)
	return run_backup(job, rv.change_events_to_backup_entries(deque(evs), job.monitor), touched=rv.touched_scopes(evs, job.monitor), **kwargs)[-1]


def resolved(job, version, rel):
	got = rv.resolve_version_entry(job.job_vault, version, rel, job.monitor)
	assert got.kind in ('file', 'symlink'), got
	return got.path


def assert_moved_cleanly(lines):
	# a fresh vault's first-version line is at the default level (round 0.56, spec section 20), so no error line is excused
	bad = [line for line in lines if line.startswith('ERROR ') or any(word in line for word in BAD_LINES)]
	assert not bad, bad


def mode(path):
	return os.lstat(path).st_mode & 0o7777


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_mv_then_chmod_of_the_moved_file(job, logged, only_sync_attributes):
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	v0 = run_backup(job, only_sync_attributes=only_sync_attributes)[0]
	shared = os.path.join(v0, 'x')
	before = mode(shared)
	m = job.monitor
	os.rename(f'{m}/x', f'{m}/d/x')
	os.chmod(f'{m}/d/x', 0o600)
	v1 = run_backup(job, batch(job, (False, 'move', 'd/x', 'x'), (False, 'attrib', 'd/x', None)), only_sync_attributes=only_sync_attributes)[-1]
	end = resolved(job, v1, 'd/x')
	assert mode(end) == 0o600 and open(end).read() == 'x'
	if only_sync_attributes:
		# the one shared copy carries the newest metadata
		assert os.path.samefile(end, shared)
	else:
		assert end == os.path.join(v1, 'd/x') and not os.path.islink(end)
		assert mode(shared) == before
	assert_moved_cleanly(logged)


@root_only
def test_mv_then_chown_of_the_moved_file(job, logged):
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/x', f'{m}/d/x')
	os.chown(f'{m}/d/x', 1234, 1234)
	v1 = run_backup(job, batch(job, (False, 'move', 'd/x', 'x'), (False, 'attrib', 'd/x', None)))[-1]
	st = os.lstat(resolved(job, v1, 'd/x'))
	assert (st.st_uid, st.st_gid) == (1234, 1234)
	assert_moved_cleanly(logged)


def test_mv_then_an_xattr_of_the_moved_file(job, logged):
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	try:
		os.setxattr(f'{job.monitor}/d/keep', 'user.probe', b'1')
	except OSError as e:
		if e.errno in (errno.ENOTSUP, errno.EPERM):
			pytest.skip('user xattrs are unsupported here')
		raise
	os.removexattr(f'{job.monitor}/d/keep', 'user.probe')
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/x', f'{m}/d/x')
	os.setxattr(f'{m}/d/x', 'user.k', b'v')
	v1 = run_backup(job, batch(job, (False, 'move', 'd/x', 'x'), (False, 'attrib', 'd/x', None)))[-1]
	assert os.getxattr(resolved(job, v1, 'd/x'), 'user.k') == b'v'
	assert_moved_cleanly(logged)


@root_only
def test_a_moved_user_link_then_lchown(job, logged):
	seed_monitor(job, {'target': 't', 'd/keep': 'k'})
	m = job.monitor
	os.symlink('../target', f'{m}/u')
	run_backup(job)
	os.rename(f'{m}/u', f'{m}/d/u')
	os.lchown(f'{m}/d/u', 1234, 1234)
	v1 = run_backup(job, batch(job, (False, 'move', 'd/u', 'u'), (False, 'attrib', 'd/u', None)))[-1]
	got = rv.resolve_version_entry(job.job_vault, v1, 'd/u', job.monitor)
	assert got.kind == 'symlink'
	st = os.lstat(got.path)
	assert (st.st_uid, st.st_gid) == (1234, 1234)
	assert os.readlink(got.path) == '../target'
	assert_moved_cleanly(logged)


def assert_left_alone(v1, rel, was=None):
	# a file of the moved folder nothing changed is the file the version before read at was: real in the newest version, not copied again
	assert not os.path.islink(os.path.join(v1, rel)) and reads_the_file_before(v1, rel, was), rel


def test_mv_folder_deep_then_chmod_inside(job, logged):
	seed_monitor(job, {'F/y': 'y', 'F/z': 'z', 'p/q/keep': 'k'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/F', f'{m}/p/q/F')
	os.chmod(f'{m}/p/q/F/y', 0o600)
	v1 = run_backup(job, batch(job, (True, 'move', 'p/q/F', 'F'), (False, 'attrib', 'p/q/F/y', None)))[-1]
	end = resolved(job, v1, 'p/q/F/y')
	assert mode(end) == 0o600 and open(end).read() == 'y'
	assert_left_alone(v1, 'p/q/F/z', 'F/z')
	assert not os.path.lexists(os.path.join(v1, 'F'))
	assert_moved_cleanly(logged)


@root_only
def test_mv_folder_then_chown_inside(job, logged):
	seed_monitor(job, {'d/y': 'y', 'd/z': 'z'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/e')
	os.chown(f'{m}/e/y', 1234, 1234)
	v1 = run_backup(job, batch(job, (True, 'move', 'e', 'd'), (False, 'attrib', 'e/y', None)))[-1]
	st = os.lstat(resolved(job, v1, 'e/y'))
	assert (st.st_uid, st.st_gid) == (1234, 1234)
	assert_left_alone(v1, 'e/z', 'd/z')
	assert_moved_cleanly(logged)


def test_mv_folder_then_create_inside(job, logged):
	seed_monitor(job, {'d/old': 'old', 'd/old2': 'old2'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/e')
	with open(f'{m}/e/new', 'w') as f:
		f.write('new')
	v1 = run_backup(job, batch(job, (True, 'move', 'e', 'd'), (False, 'create', 'e/new', None), (False, 'modify', 'e/new', None)))[-1]
	assert open(resolved(job, v1, 'e/new')).read() == 'new'
	assert open(resolved(job, v1, 'e/old')).read() == 'old'
	assert_left_alone(v1, 'e/old', 'd/old')
	assert_left_alone(v1, 'e/old2', 'd/old2')
	assert not os.path.lexists(os.path.join(v1, 'd'))
	assert_moved_cleanly(logged)


def test_mv_folder_then_modify_inside(job, logged):
	seed_monitor(job, {'d/old': 'old', 'd/old2': 'old2'})
	v0 = run_backup(job)[0]
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/e')
	with open(f'{m}/e/old', 'w') as f:
		f.write('changed')
	v1 = run_backup(job, batch(job, (True, 'move', 'e', 'd'), (False, 'modify', 'e/old', None)))[-1]
	assert open(resolved(job, v1, 'e/old')).read() == 'changed'
	assert open(os.path.join(v0, 'd/old')).read() == 'old'
	assert_left_alone(v1, 'e/old2', 'd/old2')
	assert_moved_cleanly(logged)


def test_a_plain_move_leaves_the_shared_copy_alone(job, logged, monkeypatch):
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	v0 = run_backup(job)[0]
	shared = os.path.join(v0, 'x')
	before = rv.entry_metadata(shared)
	calls = []
	real = rv.copy_file_meta
	def spy(source_file, backup_file_path, *args):
		calls.append(os.path.abspath(backup_file_path))
		return real(source_file, backup_file_path, *args)
	monkeypatch.setattr(rv, 'copy_file_meta', spy)
	m = job.monitor
	os.rename(f'{m}/x', f'{m}/d/x')
	v1 = run_backup(job, batch(job, (False, 'move', 'd/x', 'x')))[-1]
	assert_left_alone(v1, 'd/x', 'x')
	assert rv.entry_metadata(shared) == before
	assert os.path.abspath(shared) not in calls and os.path.join(v1, 'd/x') not in calls
	assert_moved_cleanly(logged)


def test_a_swap_gives_no_older_version_another_files_metadata(job, logged):
	# mv a a.tmp; mv b a; mv a.tmp b collapses to moves the replay cannot apply as made: a moved link can end at the
	# other file's copy, which must not take its mode, even with the same size and times
	seed_monitor(job, {'a': 'A', 'b': 'B'})
	m = job.monitor
	os.chmod(f'{m}/a', 0o600)
	os.utime(f'{m}/a', ns=(10 ** 18, 10 ** 18))
	os.utime(f'{m}/b', ns=(10 ** 18, 10 ** 18))
	v0 = run_backup(job)[0]
	before = {name: rv.entry_metadata(os.path.join(v0, name)) for name in ('a', 'b')}
	os.rename(f'{m}/a', f'{m}/a.tmp')
	os.rename(f'{m}/b', f'{m}/a')
	os.rename(f'{m}/a.tmp', f'{m}/b')
	events = deque(rv.ChangeEvent(float(i), False, 'move', f'{m}/{rel}', f'{m}/{source}')
		for i, (rel, source) in enumerate([('a.tmp', 'a'), ('a', 'b'), ('b', 'a.tmp')], 1))
	v1 = run_backup(job, rv.change_events_to_backup_entries(deque(events), m), touched=rv.touched_scopes(events, m))[-1]
	assert {name: rv.entry_metadata(os.path.join(v0, name)) for name in ('a', 'b')} == before
	for name, content, want in (('a', 'B', 0o644), ('b', 'A', 0o600)):
		end = resolved(job, v1, name)
		assert open(end).read() == content and mode(end) == want


# ---- changes carried by a later move in the same batch ------------------------------------------------------------

def test_the_collapse_carries_a_change_through_a_later_folder_move(job):
	m = job.monitor
	entries = batch(job, (False, 'move', 'd/x', 'x'), (False, 'attrib', 'd/x', None), (True, 'move', 'e', 'd'))
	assert [(path[len(m):], values.event, values.source_path and values.source_path[len(m):]) for path, values in entries.items()] == [
		('/d/x', 'move', '/x'), ('/e/', 'move', '/d/'), ('/e/x', 'attrib', None)]


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_mv_into_a_folder_chmod_then_mv_the_folder(job, logged, only_sync_attributes):
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	run_backup(job, only_sync_attributes=only_sync_attributes)
	m = job.monitor
	os.rename(f'{m}/x', f'{m}/d/x')
	os.chmod(f'{m}/d/x', 0o600)
	os.rename(f'{m}/d', f'{m}/e')
	v1 = run_backup(job, batch(job, (False, 'move', 'd/x', 'x'), (False, 'attrib', 'd/x', None), (True, 'move', 'e', 'd')),
		only_sync_attributes=only_sync_attributes)[-1]
	end = resolved(job, v1, 'e/x')
	assert mode(end) == 0o600 and open(end).read() == 'x'
	assert_left_alone(v1, 'e/keep', 'd/keep')
	assert not os.path.lexists(os.path.join(v1, 'd')) and not os.path.lexists(os.path.join(v1, 'x'))
	assert_moved_cleanly(logged)


def test_mv_a_folder_chmod_inside_then_mv_it_again(job, logged):
	seed_monitor(job, {'d/y': 'y', 'd/z': 'z'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/e')
	os.chmod(f'{m}/e/y', 0o600)
	os.rename(f'{m}/e', f'{m}/f')
	v1 = run_backup(job, batch(job, (True, 'move', 'e', 'd'), (False, 'attrib', 'e/y', None), (True, 'move', 'f', 'e')))[-1]
	assert mode(resolved(job, v1, 'f/y')) == 0o600
	assert_left_alone(v1, 'f/z', 'd/z')
	assert sorted(os.listdir(v1)) == ['f']
	assert_moved_cleanly(logged)


def tracked(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel) is not None
	finally:
		manifest.close()


def test_mv_a_folder_mkdir_inside_then_mv_it_again(job, logged):
	seed_monitor(job, {'d/y': 'y'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/e')
	os.mkdir(f'{m}/e/x')
	os.rename(f'{m}/e', f'{m}/f')
	v1 = run_backup(job, batch(job, (True, 'move', 'e', 'd'), (True, 'create', 'e/x', None), (True, 'move', 'f', 'e')))[-1]
	assert os.path.isdir(os.path.join(v1, 'f/x')) and not os.path.islink(os.path.join(v1, 'f/x'))
	assert tracked(job, 'f/x/')
	assert_left_alone(v1, 'f/y', 'd/y')
	assert sorted(os.listdir(v1)) == ['f']
	assert_moved_cleanly(logged)


def test_changes_before_a_folder_move_reach_its_new_place(job, logged):
	# fuzz seed 40: mkdir d/sub; modify d/c; mv d m1
	seed_monitor(job, {'d/c': 'c', 'd/z': 'z'})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/d/sub')
	with open(f'{m}/d/c', 'w') as f:
		f.write('changed')
	os.rename(f'{m}/d', f'{m}/m1')
	v1 = run_backup(job, batch(job, (True, 'create', 'd/sub', None), (False, 'modify', 'd/c', None), (True, 'move', 'm1', 'd')))[-1]
	assert os.path.isdir(os.path.join(v1, 'm1/sub')) and tracked(job, 'm1/sub/')
	assert open(resolved(job, v1, 'm1/c')).read() == 'changed'
	assert_left_alone(v1, 'm1/z', 'd/z')
	assert_moved_cleanly(logged)


def test_a_folder_made_before_its_parent_moved_is_kept_for_the_next_backups(job, logged):
	# fuzz seed 147: the folder lost, a later create under it, then the next referenced copy failed
	seed_monitor(job, {'a/d992/keep': 'k', 'a/n': 'n'})
	run_backup(job)
	m = job.monitor
	os.makedirs(f'{m}/a/d992/d247')
	for name in ('c0', 'c1'):
		with open(f'{m}/a/d992/d247/{name}', 'w') as f:
			f.write(name)
	os.rename(f'{m}/a/d992', f'{m}/a/y')
	with open(f'{m}/a/y/n407', 'w') as f:
		f.write('n407')
	run_backup(job, batch(job, (True, 'create', 'a/d992/d247', None), (False, 'create', 'a/d992/d247/c0', None),
		(False, 'modify', 'a/d992/d247/c0', None), (False, 'create', 'a/d992/d247/c1', None), (False, 'modify', 'a/d992/d247/c1', None),
		(True, 'move', 'a/y', 'a/d992'), (False, 'create', 'a/y/n407', None), (False, 'modify', 'a/y/n407', None)))
	with open(f'{m}/a/y/d247/n247', 'w') as f:
		f.write('n247')
	run_backup(job, batch(job, (False, 'create', 'a/y/d247/n247', None), (False, 'modify', 'a/y/d247/n247', None)))
	with open(f'{m}/a/n', 'w') as f:
		f.write('n2')
	v3 = run_backup(job, batch(job, (False, 'modify', 'a/n', None)))[-1]
	for rel, content in (('a/y/d247/c0', 'c0'), ('a/y/d247/c1', 'c1'), ('a/y/d247/n247', 'n247'), ('a/y/n407', 'n407'), ('a/y/keep', 'k')):
		assert open(resolved(job, v3, rel)).read() == content, rel
	assert_moved_cleanly(logged)


@root_only
def test_a_user_link_chowned_then_its_folder_moved(job, logged):
	# fuzz seed 17: chown -h d/l; mv d m2
	seed_monitor(job, {'d/t': 't'})
	m = job.monitor
	os.symlink('t', f'{m}/d/l')
	run_backup(job)
	os.lchown(f'{m}/d/l', 1000, 1000)
	os.rename(f'{m}/d', f'{m}/m2')
	v1 = run_backup(job, batch(job, (False, 'attrib', 'd/l', None), (True, 'move', 'm2', 'd')))[-1]
	got = rv.resolve_version_entry(job.job_vault, v1, 'm2/l', job.monitor)
	assert got.kind == 'symlink' and os.readlink(got.path) == 't'
	st = os.lstat(got.path)
	assert (st.st_uid, st.st_gid) == (1000, 1000)
	assert_moved_cleanly(logged)


def test_a_delete_inside_a_moved_folder_is_fixed_by_the_verification(job, logged):
	# fuzz seed 150: mv d15 z; rm z/d612/l652; create z/d612/n19. The delete replays before the move, and the
	# verification removes what the move carried
	seed_monitor(job, {'d15/d612/n822': 'n'})
	m = job.monitor
	os.symlink('t1', f'{m}/d15/d612/l652')
	run_backup(job)
	os.rename(f'{m}/d15', f'{m}/z')
	os.remove(f'{m}/z/d612/l652')
	with open(f'{m}/z/d612/n19', 'w') as f:
		f.write('n19')
	v1 = verified(job, (True, 'move', 'z', 'd15'), (False, 'delete', 'z/d612/l652', None), (False, 'create', 'z/d612/n19', None),
		(False, 'modify', 'z/d612/n19', None))
	assert not os.path.lexists(os.path.join(v1, 'z/d612/l652')) and not tracked(job, 'z/d612/l652')
	assert open(resolved(job, v1, 'z/d612/n19')).read() == 'n19'
	assert_left_alone(v1, 'z/d612/n822', 'd15/d612/n822')
	assert_moved_cleanly(logged)


def test_a_file_renamed_then_its_folder_moved_logs_no_error(job, logged):
	seed_monitor(job, {'d/a': 'a', 'd/z': 'z'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/d/a', f'{m}/d/b')
	os.rename(f'{m}/d', f'{m}/e')
	v1 = run_backup(job, batch(job, (False, 'move', 'd/b', 'd/a'), (True, 'move', 'e', 'd')))[-1]
	assert open(resolved(job, v1, 'e/b')).read() == 'a'
	assert_left_alone(v1, 'e/b', 'd/a')
	assert_left_alone(v1, 'e/z', 'd/z')
	assert_moved_cleanly(logged)


def copies_made(monkeypatch):
	'''The destination of each copy the backuper queues from now on.'''
	copies = []
	real = rv.copy_entry
	def spy(source_path, rel, mcae, pending, writer):
		copies.append(writer.path(rel))
		return real(source_path, rel, mcae, pending, writer)
	monkeypatch.setattr(rv, 'copy_entry', spy)
	return copies


def test_a_save_through_a_backup_name_copies_the_new_file_once(job, logged, monkeypatch):
	# an editor's save: mv f f~; echo new > f
	seed_monitor(job, {'f': 'old', 'k': 'k'})
	v0 = run_backup(job)[0]
	m = job.monitor
	os.rename(f'{m}/f', f'{m}/f~')
	with open(f'{m}/f', 'w') as fh:
		fh.write('new')
	copies = copies_made(monkeypatch)
	v1 = run_backup(job, batch(job, (False, 'move', 'f~', 'f'), (False, 'create', 'f', None), (False, 'modify', 'f', None)))[-1]
	assert open(resolved(job, v1, 'f')).read() == 'new'
	assert_left_alone(v1, 'f~', 'f')
	assert open(os.path.join(v0, 'f')).read() == 'old'
	assert copies == [os.path.join(v1, 'f')]
	assert_moved_cleanly(logged)


def plant_rows(job, discard=(), add=()):
	'''Change the rows of the latest version, as an earlier daemon or a swap the collapse could not order left them.'''
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	for rel in discard:
		manifest.discard(rel)
	for rel in add:
		manifest.add(rel)
	manifest.commit()
	manifest.close()


def take_lists_counting_planted_rows():
	'''A list's name counts the rows it was given, and rows that lie count until the version after a full comparison that mends them: the plugin's lines of that, looked at and taken out.'''
	assert WRONG and all('its list should be' in line for line in WRONG), WRONG
	WRONG.clear()


def mended_by_a_full_comparison(job, logged, version, planted):
	'''
	A full comparison of a tree that did not change, over rows of version that name planted, an entry it does not hold: the row goes (VaultManifest.hold_to_folder()), with no line of a loss,
	as it has no record of an entry, and no version is made. Then the version of a change of the file keep, whose commit names version's list by the rows again (the plugin has no line of it).
	'''
	assert run_backup(job)[-1] == version and not tracked(job, planted)
	assert not [line for line in logged if ' gone from ' in line]
	assert all('its list should be' in line for line in WRONG), WRONG
	WRONG.clear()
	with open(f'{job.monitor}/keep', 'w') as f:
		f.write('kept on')
	return run_backup(job, batch(job, (False, 'modify', 'keep', None)))[-1]


@pytest.mark.parametrize('emptied', ['deleted', 'empty'])
def test_a_folder_moved_onto_a_removed_or_empty_folder_is_renamed(job, logged, emptied):
	seed_monitor(job, {'d/y': 'y', 'd/z': 'z', 'e/': None} if emptied == 'empty' else {'d/y': 'y', 'd/z': 'z', 'e/q': 'q'})
	run_backup(job)
	m = job.monitor
	if emptied == 'deleted':
		os.remove(f'{m}/e/q')
	os.rmdir(f'{m}/e')
	os.rename(f'{m}/d', f'{m}/e')
	events = [(False, 'delete', 'e/q', None)] if emptied == 'deleted' else []
	v1 = run_backup(job, batch(job, *events, (True, 'delete', 'e', None), (True, 'move', 'e', 'd')))[-1]
	assert_left_alone(v1, 'e/y', 'd/y')
	assert_left_alone(v1, 'e/z', 'd/z')
	assert sorted(os.listdir(os.path.join(v1, 'e'))) == ['y', 'z']
	assert not os.path.lexists(os.path.join(v1, 'd'))
	assert_moved_cleanly(logged)


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_chmod_then_mv_links_the_moved_file(job, logged, monkeypatch, only_sync_attributes):
	seed_monitor(job, {'x': 'x', 'k': 'k'})
	v0 = run_backup(job, only_sync_attributes=only_sync_attributes)[0]
	m = job.monitor
	os.chmod(f'{m}/x', 0o600)
	os.rename(f'{m}/x', f'{m}/y')
	copies = copies_made(monkeypatch)
	v1 = run_backup(job, batch(job, (False, 'attrib', 'x', None), (False, 'move', 'y', 'x')), only_sync_attributes=only_sync_attributes)[-1]
	end = resolved(job, v1, 'y')
	assert mode(end) == 0o600 and open(end).read() == 'x'
	if only_sync_attributes:
		# the shared copy takes the newest metadata, and nothing is copied
		assert os.path.samefile(end, os.path.join(v0, 'x')) and copies == []
	else:
		assert copies == [os.path.join(v1, 'y')]
	assert_moved_cleanly(logged)


def test_the_estimate_leaves_out_a_moved_file_the_replay_copies(job, monkeypatch):
	# pin (passes on main; R38): without Only Sync Attributes the replay copies a moved file whose mode changed, and the estimate
	# counts nothing for it, as for every move. telling a copied move by its source row looks the row up at the move's path in
	# the batch, before the replay moves any row, and counts a copy the replay never makes when a folder above moved earlier or
	# the batch refilled the path, which prunes versions for good; left out, the vault passes its limit until the next prune
	seed_monitor(job, {'f': 'f' * 10000, 'k': 'k'})
	run_backup(job, only_sync_attributes=False)
	m = job.monitor
	os.chmod(f'{m}/f', 0o600)
	os.rename(f'{m}/f', f'{m}/g')
	estimates = estimates_made(monkeypatch)
	copies = copies_made(monkeypatch)
	v1 = run_backup(job, batch(job, (False, 'attrib', 'f', None), (False, 'move', 'g', 'f')), only_sync_attributes=False)[-1]
	assert copies == [os.path.join(v1, 'g')]
	assert estimates == [(0, 0)]


def test_a_moved_file_whose_source_goes_before_its_copy_keeps_its_row_and_record(job, monkeypatch):
	# fails on 8746d84 (Haiku s-19 2: the move's copy made its row dirty whatever writer.copy() returned, so the commit read the version's
	# copy of the moved file back and hashed it, as for a copy it wrote): without Only Sync Attributes a moved file whose mode changed is
	# copied at its new place; its source goes in the moment between the replay's look at it and its copy, so no copy is queued. The moved
	# entry keeps the row and record the move carried, and the commit reads nothing of it
	seed_monitor(job, {'f': 'f' * 10000, 'k': 'k'})
	run_backup(job, only_sync_attributes=False)
	m = job.monitor
	os.chmod(f'{m}/f', 0o600)
	os.rename(f'{m}/f', f'{m}/g')
	real_same = rv.same_contents
	def same_contents(source, path, unit=1, record=None):
		# the replay's look at the moved file (only_attributes_differ()), then the source gone before its copy
		same = real_same(source, path, unit)
		if getattr(source, 'name', source) == f'{m}/g' and os.path.lexists(f'{m}/g'):
			os.remove(f'{m}/g')
		return same
	monkeypatch.setattr(rv, 'same_contents', same_contents)
	read, real_read = [], rv.read_vault_record
	monkeypatch.setattr(rv, 'read_vault_record', lambda version_path, rel, known=None: read.append(rel) or real_read(version_path, rel, known))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		before = manifest.lookup('f')
	finally:
		manifest.close()
	copies = copies_made(monkeypatch)
	v1 = run_backup(job, batch(job, (False, 'attrib', 'f', None), (False, 'move', 'g', 'f')), only_sync_attributes=False)[-1]
	assert copies == [os.path.join(v1, 'g')] and not os.path.lexists(f'{m}/g')
	assert read == []
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.lookup('g') == before and manifest.lookup('f') is None
	finally:
		manifest.close()
	assert open(os.path.join(v1, 'g')).read() == 'f' * 10000


def estimates_made(monkeypatch):
	'''The (bytes, inodes) of each size estimate the backuper makes from now on.'''
	estimates = []
	real = rv.get_backup_size_inode
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda *args, **kwargs: estimates.append(real(*args, **kwargs)) or estimates[-1])
	return estimates


def test_a_file_moved_out_of_a_folder_renamed_in_the_same_batch_estimates_no_copy(job, monkeypatch):
	# pin (passes on main; fails with a move whose source row has no record counted as a copy): mv d x; mv x/m a, Only Sync
	# Attributes off. m's row is still at d/m when the batch is estimated, as rows move once the replay renames, so x/m has no
	# record; the replay renames twice and copies nothing
	seed_monitor(job, {'d/m': 'm' * (2 << 20), 'k': 'k'})
	run_backup(job, only_sync_attributes=False)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/x')
	os.rename(f'{m}/x/m', f'{m}/a')
	entries = batch(job, (True, 'move', 'x', 'd'), (False, 'move', 'a', 'x/m'))
	estimates = estimates_made(monkeypatch)
	copies = copies_made(monkeypatch)
	run_backup(job, entries, only_sync_attributes=False)
	assert copies == []
	assert estimates == [(0, 0)]


def test_a_size_limit_prunes_no_version_for_a_file_moved_out_of_a_folder_renamed_in_the_same_batch(job):
	# pin (passes on main; fails with the same count): a vault 500 KiB under its size limit holds its versions, as the batch
	# writes nothing. counted as a copy of 2 MiB, the estimate would prune them all for it
	seed_monitor(job, {'d/m': 'm' * (2 << 20), 'k': 'k'})
	run_backup(job, only_sync_attributes=False)
	for i in range(5):
		with open(os.path.join(job.monitor, 'k'), 'w') as f:
			f.write(str(i) * 100000)
		run_backup(job, batch(job, (False, 'modify', 'k', None)), only_sync_attributes=False)
	limit = rv.get_vault_info(job.job_vault).vault_size + (500 << 10)
	before = committed_versions(job)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/x')
	os.rename(f'{m}/x/m', f'{m}/a')
	after = run_backup(job, batch(job, (True, 'move', 'x', 'd'), (False, 'move', 'a', 'x/m')), only_sync_attributes=False, backup_size_limit=str(limit))
	assert len(after) == len(before) + 1


def seed_a_folder_moved_onto_the_place_of_one_holding_an_m_of_other_metadata(job):
	# x/m is small, mode 0600 and old; d/m is 2 MiB, mode 0644 and new: two files named m with nothing in common. the first
	# backup puts both in the vault, so each has a row
	seed_monitor(job, {'x/m': 'o' * 100, 'd/m': 'm' * (2 << 20), 'k': 'k'})
	old = os.path.join(job.monitor, 'x/m')
	os.chmod(old, 0o600)
	os.utime(old, ns=(10 ** 18, 10 ** 18))
	run_backup(job, only_sync_attributes=False)


def refill_x_and_take_m_out(job):
	# mv x y; mv d x; mv x/m a: the replay renames three times and copies nothing. x/m is where the old x's m row is until the
	# replay renames, and the file now at x/m is the old d/m
	m = job.monitor
	os.rename(f'{m}/x', f'{m}/y')
	os.rename(f'{m}/d', f'{m}/x')
	os.rename(f'{m}/x/m', f'{m}/a')
	return batch(job, (True, 'move', 'y', 'x'), (True, 'move', 'x', 'd'), (False, 'move', 'a', 'x/m'))


def test_a_file_moved_out_of_a_folder_that_took_the_place_of_another_estimates_no_copy(job, monkeypatch):
	# fails at c73d6a2 (R38: the estimate looked the move's source row up at x/m, found the old x's m, whose mode and mtime
	# differ from a's, and counted a copy of a's 2 MiB that the replay never makes) and passes on main. the estimate infers no
	# copy from a move: what the replay copies of one (Only Sync Attributes off, its metadata changed) is left out, as on main
	seed_a_folder_moved_onto_the_place_of_one_holding_an_m_of_other_metadata(job)
	entries = refill_x_and_take_m_out(job)
	estimates = estimates_made(monkeypatch)
	copies = copies_made(monkeypatch)
	run_backup(job, entries, only_sync_attributes=False)
	assert copies == []
	assert estimates == [(0, 0)]


def test_a_size_limit_prunes_no_version_for_a_file_moved_out_of_a_folder_that_took_the_place_of_another(job):
	# fails at c73d6a2 (the same count): a vault 500 KiB under its size limit holds its versions, as the batch writes nothing.
	# counted as a copy of 2 MiB, the estimate would prune them all for it
	seed_a_folder_moved_onto_the_place_of_one_holding_an_m_of_other_metadata(job)
	for i in range(5):
		with open(os.path.join(job.monitor, 'k'), 'w') as f:
			f.write(str(i) * 100000)
		run_backup(job, batch(job, (False, 'modify', 'k', None)), only_sync_attributes=False)
	limit = rv.get_vault_info(job.job_vault).vault_size + (500 << 10)
	before = committed_versions(job)
	after = run_backup(job, refill_x_and_take_m_out(job), only_sync_attributes=False, backup_size_limit=str(limit))
	assert len(after) == len(before) + 1


def tree_entries(job):
	'''{inode: path} of every entry of the newest version, the tree, links left out.'''
	top = rv.list_versions(job.job_vault)[-1].path
	found = {os.lstat(top).st_ino: top}
	for folder, dirs, files in os.walk(top):
		for name in dirs + files:
			path = os.path.join(folder, name)
			if not os.path.islink(path):
				found[os.lstat(path).st_ino] = path
	return found


def held_open(entries):
	'''A read-only fd on each path of entries, {inode: path}: the inodes stay allocated while the fds are open, so the number of an entry a batch removes is not given to one it makes (ext4 gives it to the next one made, and that one would count as old). Close them with os.close().'''
	return [os.open(path, os.O_RDONLY) for path in entries.values()]


def test_a_folder_moved_into_its_own_old_place_is_estimated_as_the_copy_the_replay_makes(job, monkeypatch):
	# fails on the carried-in subtraction ( the estimate took the move out as a rename into the created folder, which the
	# replay copies whole ): mv D x; mkdir D; mv x D/D, one batch. what the batch writes in bytes and in inodes is at most
	# its estimate
	seed_monitor(job, {'D/a': 'a' * 100000, 'D/s/b': 'b' * 100000, 'k': 'k'})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/D', f'{m}/x')
	os.mkdir(f'{m}/D')
	os.rename(f'{m}/x', f'{m}/D/D')
	entries = batch(job, (True, 'move', 'x', 'D'), (True, 'create', 'D', None), (True, 'move', 'D/D', 'x'))
	before = tree_entries(job)
	estimates = estimates_made(monkeypatch)
	# the replay removes the old D and makes the new one after it: with the old one's inode freed, ext4 numbers the new D as it, and by number it is not new
	held = held_open(before)
	try:
		run_backup(job, entries)
	finally:
		for fd in held:
			os.close(fd)
	assert len(estimates) == 1
	new = {inode: path for inode, path in tree_entries(job).items() if inode not in before}
	written = sum(charge(path, job.job_vault) for path in new.values())
	# the new D, the copy D/D, its file a and its folder s with b in it are what the vault grows by
	assert len(new) >= 5 and written >= 200000
	assert written <= estimates[0][0] and len(new) <= estimates[0][1], (written, len(new), estimates)


def test_the_row_oracle_finds_a_row_that_does_not_match(job):
	# a committed vault whose rows are all checked (a full comparison read V0's copies back), then a vault file's mode changed
	# behind the manifest
	seed_monitor(job, {'d/f.txt': 'f', 'g.txt': 'g'})
	run_backup(job)
	newest = run_backup(job)[-1]
	assert rows_match_vault(job.job_vault) == []
	os.chmod(os.path.join(newest, 'd', 'f.txt'), 0o640)
	found = rows_match_vault(job.job_vault)
	assert len(found) == 1 and found[0].startswith("'d/f.txt'"), found


def test_a_rename_falling_back_to_a_copy_keeps_the_targets_rows_until_then(job):
	# fails on main (the version before's list is short by T's entries), from fuzz seed 254: one batch moves a folder made in
	# it onto the place of a tracked folder T of three files (mkdir A/S; rm -r A/T; mv A/S A/T), so the rename falls back to a
	# copy, its source not being in the version, and then removes A, the folder above T. The removal records A in the version
	# before, sized from its rows: T's rows must still be there
	seed_monitor(job, {'A/T/t1': '1' * 5000, 'A/T/t2': '2' * 6000, 'A/T/t3': '3' * 7000, 'A/k.txt': 'k', 'keep.txt': 'k'})
	run_backup(job)
	shutil.rmtree(os.path.join(job.monitor, 'A'))
	entries = OrderedDict([event_entry(job, 'A/T/', 'move', 'A/S/'), event_entry(job, 'A/', 'delete')])
	run_backup(job, entries)
	assert view_truth.wrong_lists(job.job_vault) == []


def manifest_rows(job, folder):
	'''{rel below folder: (record, unchecked, dirty)} of the manifest's rows strictly under folder (ending with /).'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		end = rv.folder_range_end(folder)
		return {rv.stored_name(path)[len(folder):]: (tuple(record), unchecked, dirty) for path, *record, unchecked, dirty in manifest.conn.execute(
			'SELECT path, kind, size, mtime_ns, mode, uid, gid, hash, link, unchecked, dirty FROM entries WHERE path > ? AND path < ?', (folder, end))}
	finally:
		manifest.close()


def test_a_renamed_folder_keeps_its_rows_records_and_reads_nothing_back(job, monkeypatch):
	# fails on main: a rename of a folder of 2,000 files; its rows keep their records, unchecked flags and dirty marks, and
	# neither the batch's verification nor the next full comparison reads any of them back from the vault (main's verification
	# read each back, lstat and 64 KiB)
	seed_monitor(job, {f'D/f{i:04}': str(i) for i in range(2000)})
	run_backup(job)
	run_backup(job)
	before = manifest_rows(job, 'D/')
	assert len(before) == 2000 and all(record[0] == 'f' and unchecked == 0 for record, unchecked, _ in before.values())
	read_back = []
	real = rv.read_vault_record
	monkeypatch.setattr(rv, 'read_vault_record', lambda version_path, rel, *args, **kwargs: read_back.append(rel) or real(version_path, rel, *args, **kwargs))
	os.rename(os.path.join(job.monitor, 'D'), os.path.join(job.monitor, 'E'))
	verified(job, (True, 'move', 'E', 'D'))
	assert manifest_rows(job, 'E/') == before
	run_backup(job)
	assert [rel for rel in read_back if rel.startswith('E/') and rel != 'E/'] == []


def test_a_swap_in_one_batch_matches_the_tree_and_the_oracle(job):
	# pin: mv a t; mv b a; mv t b
	seed_monitor(job, {'a': 'a' * 100, 'b': 'b' * 200, 'k': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/a', f'{m}/t')
	os.rename(f'{m}/b', f'{m}/a')
	os.rename(f'{m}/t', f'{m}/b')
	v1 = verified(job, (False, 'move', 't', 'a'), (False, 'move', 'a', 'b'), (False, 'move', 'b', 't'))
	assert_version_is_the_tree(job, v1)
	assert rows_match_vault(job.job_vault) == []


def test_an_attrib_after_a_move_under_only_sync_attributes_is_right(job):
	# pin: mv f g; chmod g, one batch: the version and its row
	seed_monitor(job, {'f': 'f' * 100, 'k': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/f', f'{m}/g')
	os.chmod(f'{m}/g', 0o600)
	v1 = verified(job, (False, 'move', 'g', 'f'), (False, 'attrib', 'g', None))
	assert mode(resolved(job, v1, 'g')) == 0o600
	assert_version_is_the_tree(job, v1)
	assert rows_match_vault(job.job_vault) == []


def test_a_vouched_chmod_then_a_move_keeps_the_new_mode(job):
	# pin of the move branch's attribute sync, not of a vouched row moving ( the collapse orders no attrib before its move: it
	# folds the chmod into the move, so the row is clean when it moves, and the branch marks it vouched at its new place ):
	# chmod f, then mv f g, one batch under Only Sync Attributes: the version and its row hold the new mode
	seed_monitor(job, {'f': 'f' * 100, 'k': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.chmod(f'{m}/f', 0o600)
	os.rename(f'{m}/f', f'{m}/g')
	v1 = verified(job, (False, 'attrib', 'f', None), (False, 'move', 'g', 'f'))
	assert mode(resolved(job, v1, 'g')) == 0o600
	assert rows_match_vault(job.job_vault) == []


def test_a_move_synced_with_no_verification_records_its_new_mode(job):
	# pin of the move branch's mark_vouched(): mv f g; chmod g, one batch under Only Sync Attributes with no touched scopes, so no
	# verification finds the attribute change: without the mark the row keeps the old mode while the version holds the new one
	seed_monitor(job, {'f': 'f' * 100, 'k': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/f', f'{m}/g')
	os.chmod(f'{m}/g', 0o600)
	v1 = run_backup(job, OrderedDict([event_entry(job, 'g', 'move', 'f')]))[-1]
	assert mode(resolved(job, v1, 'g')) == 0o600
	assert rows_match_vault(job.job_vault) == []


def test_a_row_written_by_the_batch_is_read_back_where_a_move_puts_it(job):
	# fails on a move that keeps the dirty mark of a row with a record: the replay vouches for P's attribute change, and the
	# commit would trust that vouch at Q, where the monitored file is another one of the same size and mtime. [attrib P,
	# move Q <- P] is given to the replay as it is ( the collapse never orders them so ): the version holds the bytes the
	# monitored Q holds
	seed_monitor(job, {'P': 'A' * 100, 'k': 'k'})
	m = job.monitor
	os.utime(f'{m}/P', ns=(10 ** 18, 10 ** 18))
	run_backup(job)
	run_backup(job)
	# P is now a copy with another mode, and Q another file of the same size and mtime
	shutil.copy2(f'{m}/P', f'{m}/P.copy')
	os.rename(f'{m}/P', f'{m}/Q')
	with open(f'{m}/Q', 'w') as f:
		f.write('X' * 100)
	os.utime(f'{m}/Q', ns=(10 ** 18, 10 ** 18))
	os.rename(f'{m}/P.copy', f'{m}/P')
	os.chmod(f'{m}/P', 0o600)
	events = raw(job, (False, 'attrib', 'P', None), (False, 'move', 'Q', 'P'))
	entries = OrderedDict([event_entry(job, 'P', 'attrib'), event_entry(job, 'Q', 'move', 'P')])
	v1 = run_backup(job, entries, touched=rv.touched_scopes(events, m))[-1]
	assert open(resolved(job, v1, 'Q')).read() == 'X' * 100
	assert_version_is_the_tree(job, v1)
	assert rows_match_vault(job.job_vault) == []


def test_a_file_moved_onto_an_empty_folder_whose_rename_falls_back_keeps_its_rows_until_then(job):
	# pin: n, which the version never held (a copy a live move outran), moved onto the empty folder e (rmdir e; mv n e): the
	# rename falls back to a copy, and e's rows stay until the copy replaces it
	seed_monitor(job, {'e/': None, 'k': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.rmdir(f'{m}/e')
	with open(f'{m}/e', 'w') as f:
		f.write('n')
	v1 = verified(job, (False, 'move', 'e', 'n'))
	assert_version_is_the_tree(job, v1)
	assert rows_match_vault(job.job_vault) == []


# ---- fix round 2 --------------------------------------------------------------------------------------------------

def test_many_atomic_saves_in_one_batch_collapse_quickly(job, monkeypatch):
	# write state.tmp, rename it over state.json, 20k times: each path's later events are looked up, not scanned
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda *args, **kwargs: None)
	m = job.monitor
	events = deque()
	for k in range(20000):
		events.extend((rv.ChangeEvent(3.0 * k, False, 'create', f'{m}/app/state.tmp', None),
			rv.ChangeEvent(3.0 * k + 1, False, 'modify', f'{m}/app/state.tmp', None),
			rv.ChangeEvent(3.0 * k + 2, False, 'move', f'{m}/app/state.json', f'{m}/app/state.tmp')))
	import time
	# its own CPU time: a busy machine stretches the wall clock, and a scan per event takes minutes either way
	started = time.process_time()
	entries = rv.change_events_to_backup_entries(events, m)
	assert time.process_time() - started < 3
	assert f'{m}/app/state.json' in entries


def test_a_file_changed_moved_into_a_folder_then_the_folder_moved(job, logged):
	# echo new > a; mv a d/a; mv d e: the modify the move became lands where the live file is
	seed_monitor(job, {'a': 'a', 'd/keep': 'k'})
	run_backup(job)
	m = job.monitor
	with open(f'{m}/a', 'w') as f:
		f.write('new')
	os.rename(f'{m}/a', f'{m}/d/a')
	os.rename(f'{m}/d', f'{m}/e')
	v1 = run_backup(job, batch(job, (False, 'modify', 'a', None), (False, 'move', 'd/a', 'a'), (True, 'move', 'e', 'd')))[-1]
	assert open(resolved(job, v1, 'e/a')).read() == 'new'
	assert_left_alone(v1, 'e/keep', 'd/keep')
	assert sorted(os.listdir(v1)) == ['e']
	assert_moved_cleanly(logged)


def test_a_new_folder_moved_into_a_folder_then_the_folder_moved(job, logged):
	# mkdir n; mv n d/n; echo x > d/n/x; mv d e
	seed_monitor(job, {'d/keep': 'k'})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	os.rename(f'{m}/n', f'{m}/d/n')
	with open(f'{m}/d/n/x', 'w') as f:
		f.write('x')
	os.rename(f'{m}/d', f'{m}/e')
	v1 = run_backup(job, batch(job, (True, 'create', 'n', None), (True, 'move', 'd/n', 'n'), (False, 'create', 'd/n/x', None),
		(False, 'modify', 'd/n/x', None), (True, 'move', 'e', 'd')))[-1]
	assert open(resolved(job, v1, 'e/n/x')).read() == 'x' and tracked(job, 'e/n/')
	assert sorted(os.listdir(v1)) == ['e']
	with open(f'{m}/keep2', 'w') as f:
		f.write('k2')
	v2 = run_backup(job, batch(job, (False, 'create', 'keep2', None)))[-1]
	assert open(resolved(job, v2, 'e/n/x')).read() == 'x'
	assert_moved_cleanly(logged)


def test_a_folder_made_then_a_folder_moved_into_it_copies_nothing(job, logged, monkeypatch):
	# mkdir n; mv d n/d: d arrives by its move, so the new n is copied without it, and not counted for it
	seed_monitor(job, {f'd/f{i}': str(i) * 100000 for i in range(5)})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	os.rename(f'{m}/d', f'{m}/n/d')
	entries = batch(job, (True, 'create', 'n', None), (True, 'move', 'n/d', 'd'))
	size, inodes = rv.get_backup_size_inode(entries, True, rv.list_versions(job.job_vault)[-1].path, m, version_bytes=0, vault_names=None)
	assert size < 100000 and inodes == 1
	copies = copies_made(monkeypatch)
	v1 = run_backup(job, entries)[-1]
	assert copies == []
	for i in range(5):
		assert_left_alone(v1, f'n/d/f{i}', f'd/f{i}')
	assert tracked(job, 'n/') and tracked(job, 'n/d/')
	assert_moved_cleanly(logged)


def test_a_folder_left_without_a_row_is_copied_by_the_next_change_under_it(job, logged, monkeypatch):
	# the version could not make n ( ENOSPC, say ): the attempt fails, as a batch must not commit a version short of a folder,
	# the next one finishes the tree, n with its rows, and the backups after it run
	seed_monitor(job, {'keep': 'k'})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	with open(f'{m}/n/a', 'w') as f:
		f.write('a')
	real = rv.make_real_folder
	def failing(path, errors=None):
		if path.rstrip('/').endswith('/n'):
			return False
		return real(path, errors)
	monkeypatch.setattr(rv, 'make_real_folder', failing)
	with pytest.raises(rv.JobFailure, match='/n in the version failed'):
		run_backup(job, batch(job, (True, 'create', 'n', None), (False, 'create', 'n/a', None)))
	monkeypatch.setattr(rv, 'make_real_folder', real)
	assert not tracked(job, 'n/')
	run_backup(job)
	assert tracked(job, 'n/') and tracked(job, 'n/a')
	with open(f'{m}/n/b', 'w') as f:
		f.write('b')
	run_backup(job, batch(job, (False, 'create', 'n/b', None), (False, 'modify', 'n/b', None)))
	assert tracked(job, 'n/') and tracked(job, 'n/a') and tracked(job, 'n/b')
	for attempt in range(2):
		with open(f'{m}/keep', 'w') as f:
			f.write(f'k{attempt}')
		version = run_backup(job, batch(job, (False, 'modify', 'keep', None)))[-1]
	assert open(resolved(job, version, 'n/a')).read() == 'a' and open(resolved(job, version, 'n/b')).read() == 'b'


def test_a_vault_with_a_file_row_under_a_folder_without_one_heals(job, logged):
	# a vault left so by an earlier daemon: the version holds the folder, the backup runs, and a create under it gives the row back
	seed_monitor(job, {'keep': 'k', 'n/a': 'a'})
	run_backup(job)
	plant_rows(job, discard=['n/'])
	m = job.monitor
	with open(f'{m}/keep', 'w') as f:
		f.write('k2')
	version = run_backup(job, batch(job, (False, 'modify', 'keep', None)))[-1]
	assert open(resolved(job, version, 'n/a')).read() == 'a'
	take_lists_counting_planted_rows()
	with open(f'{m}/n/b', 'w') as f:
		f.write('b')
	version = run_backup(job, batch(job, (False, 'create', 'n/b', None), (False, 'modify', 'n/b', None)))[-1]
	assert tracked(job, 'n/') and open(resolved(job, version, 'n/b')).read() == 'b'


def test_an_attrib_on_a_link_left_at_another_files_copy_copies_the_file(job, logged):
	# a swap the replay cannot apply as made leaves b linked to V0's copy of b while the live b is the old a: a chmod
	# of b then copies it, and V0's b keeps its own metadata
	seed_monitor(job, {'a': 'aaa', 'b': 'bbbb'})
	m = job.monitor
	os.utime(f'{m}/a', ns=(10 ** 18, 10 ** 18))
	os.utime(f'{m}/b', ns=(2 * 10 ** 18, 2 * 10 ** 18))
	v0 = run_backup(job)[0]
	os.rename(f'{m}/a', f'{m}/t')
	os.rename(f'{m}/b', f'{m}/a')
	os.rename(f'{m}/t', f'{m}/b')
	run_backup(job, batch(job, (False, 'move', 't', 'a'), (False, 'move', 'a', 'b'), (False, 'move', 'b', 't')))
	before = rv.entry_metadata(os.path.join(v0, 'b'))
	os.chmod(f'{m}/b', 0o600)
	v2 = run_backup(job, batch(job, (False, 'attrib', 'b', None)))[-1]
	assert rv.entry_metadata(os.path.join(v0, 'b')) == before
	end = resolved(job, v2, 'b')
	assert open(end).read() == 'aaa' and mode(end) == 0o600


# ---- fix round 3 --------------------------------------------------------------------------------------------------

def assert_version_is_the_tree(job, version):
	'''Every entry of the monitored tree is in version, of its kind and with its bytes or link text, and nothing else.'''
	def walk(root):
		found = set()
		for folder, dirs, files in os.walk(root):
			rel_folder = os.path.relpath(folder, root)
			for name in dirs + files:
				rel = name if rel_folder == '.' else f'{rel_folder}/{name}'
				if not rel.startswith('.'):
					found.add(rel)
		return found
	live = walk(job.monitor)
	for rel in sorted(live):
		path = os.path.join(job.monitor, rel)
		got = rv.resolve_version_entry(job.job_vault, version, rel, job.monitor)
		if os.path.islink(path):
			assert got.kind == 'symlink' and os.readlink(got.path) == os.readlink(path), (rel, got)
		elif os.path.isdir(path):
			assert got.kind == 'folder', (rel, got)
		else:
			assert got.kind == 'file' and open(got.path, 'rb').read() == open(path, 'rb').read(), (rel, got)
	extra = walk(version) - live
	assert not extra, extra


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_file_moved_in_a_folder_swapped_in_the_batch_reaches_the_version(job, logged, only_sync_attributes):
	# fuzz seed 614: swap the folder d459 and the file b ( via t136 ), then rotate b/c1 to b/c1.1 and write a new b/c1
	seed_monitor(job, {'d459/c1': 'c1', 'd459/x/c0': 'c0', 'b': 'b', 'keep': 'k'})
	run_backup(job, only_sync_attributes=only_sync_attributes)
	m = job.monitor
	os.chmod(f'{m}/d459/x/c0', 0o600)
	os.rename(f'{m}/d459', f'{m}/t136')
	os.rename(f'{m}/b', f'{m}/d459')
	os.rename(f'{m}/t136', f'{m}/b')
	os.rename(f'{m}/b/c1', f'{m}/b/c1.1')
	with open(f'{m}/b/c1', 'w') as f:
		f.write('new')
	v1 = verified(job, (False, 'attrib', 'd459/x/c0', None), (True, 'move', 't136', 'd459'), (False, 'move', 'd459', 'b'),
		(True, 'move', 'b', 't136'), (False, 'move', 'b/c1.1', 'b/c1'), (False, 'create', 'b/c1', None), (False, 'modify', 'b/c1', None),
		only_sync_attributes=only_sync_attributes)
	assert_version_is_the_tree(job, v1)
	# b/c1 → b/c1.1 renames what the fallback copy of b put at b/c1; the verification compares the moved row in full
	assert not [line for line in logged if 'Failed to move' in line]


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_link_swapped_into_a_folder_swapped_in_the_batch_reaches_the_version(job, logged, only_sync_attributes):
	# fuzz seed 483: swap the folder z/d609 and the file n929 ( via z/t188 ), then swap d41/d922/n499 with n929/l741
	seed_monitor(job, {'z/d609/k': 'k', 'n929': 'n', 'd41/d922/n499': 'nn', 'n28/': None})
	m = job.monitor
	os.symlink('nowhere', f'{m}/z/d609/l741')
	run_backup(job, only_sync_attributes=only_sync_attributes)
	os.chmod(f'{m}/d41/d922/n499', 0o600)
	os.chmod(f'{m}/n28', 0o700)
	os.rename(f'{m}/z/d609', f'{m}/z/t188')
	os.rename(f'{m}/n929', f'{m}/z/d609')
	os.rename(f'{m}/z/t188', f'{m}/n929')
	os.rename(f'{m}/d41/d922/n499', f'{m}/d41/d922/t281')
	os.rename(f'{m}/n929/l741', f'{m}/d41/d922/n499')
	os.rename(f'{m}/d41/d922/t281', f'{m}/n929/l741')
	v1 = verified(job, (False, 'attrib', 'd41/d922/n499', None), (True, 'attrib', 'n28', None), (True, 'move', 'z/t188', 'z/d609'),
		(False, 'move', 'z/d609', 'n929'), (True, 'move', 'n929', 'z/t188'), (False, 'move', 'd41/d922/t281', 'd41/d922/n499'),
		(False, 'move', 'd41/d922/n499', 'n929/l741'), (False, 'move', 'n929/l741', 'd41/d922/t281'), only_sync_attributes=only_sync_attributes)
	assert_version_is_the_tree(job, v1)


@pytest.mark.parametrize('verify', [False, True])
def test_a_folder_moved_into_a_new_folder_where_one_moved_away(job, logged, verify):
	# mv n n.old; mkdir n; mv d n/d: the move falls back to a copy, which must not leave n/d out as a move target
	seed_monitor(job, {'n/x': 'x', **{f'd/f{i}': str(i) for i in range(3)}})
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/n', f'{m}/n.old')
	os.mkdir(f'{m}/n')
	os.rename(f'{m}/d', f'{m}/n/d')
	events = ((True, 'move', 'n.old', 'n'), (True, 'create', 'n', None), (True, 'move', 'n/d', 'd'))
	v1 = verified(job, *events) if verify else run_backup(job, batch(job, *events))[-1]
	assert_version_is_the_tree(job, v1)
	assert not [line for line in logged if 'treating as create' in line]


@pytest.mark.parametrize('verify', [False, True])
def test_a_changed_file_moved_into_a_folder_moved_then_removed(job, logged, verify):
	# echo new > a; mv a d/a; mv d e; rm -r e: the modify the move became is carried to e/a, which is gone
	seed_monitor(job, {'a': 'a', 'd/keep': 'k', 'z': 'z'})
	run_backup(job)
	m = job.monitor
	with open(f'{m}/a', 'w') as f:
		f.write('new')
	os.rename(f'{m}/a', f'{m}/d/a')
	os.rename(f'{m}/d', f'{m}/e')
	os.remove(f'{m}/e/a')
	os.remove(f'{m}/e/keep')
	os.rmdir(f'{m}/e')
	events = ((False, 'modify', 'a', None), (False, 'move', 'd/a', 'a'), (True, 'move', 'e', 'd'),
		(False, 'delete', 'e/a', None), (False, 'delete', 'e/keep', None), (True, 'delete', 'e', None))
	v1 = verified(job, *events) if verify else run_backup(job, batch(job, *events))[-1]
	assert_version_is_the_tree(job, v1)
	assert_moved_cleanly(logged)


class NothingSkipped:
	'''A skip list with a pattern that skips nothing, so the size estimate walks folders instead of running du.'''
	def __init__(self, monitor):
		self.monitor = monitor
	def __bool__(self):
		return True
	def skips(self, rel):
		return False
	def folder_rel(self, path):
		rel = os.path.relpath(path, self.monitor)
		return '' if rel == '.' else rel.rstrip('/') + '/'


def test_the_estimate_leaves_a_move_inside_another_out_once(job):
	# mkdir n; echo > n/own; mv d n/d; mv y n/d/y: both moves land in the new n, the second inside the first
	seed_monitor(job, {'d/f': 'd' * 200000, 'y': 'y' * 300000, 'keep': 'k'})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	with open(f'{m}/n/own', 'w') as f:
		f.write('o' * 100000)
	os.rename(f'{m}/d', f'{m}/n/d')
	os.rename(f'{m}/y', f'{m}/n/d/y')
	entries = batch(job, (True, 'create', 'n', None), (False, 'create', 'n/own', None), (True, 'move', 'n/d', 'd'), (False, 'move', 'n/d/y', 'y'))
	size, inodes = rv.get_backup_size_inode(entries, True, rv.list_versions(job.job_vault)[-1].path, m, NothingSkipped(m), version_bytes=0, vault_names=None)
	assert (size, inodes) == (charge(f'{m}/n/own', job.job_vault) + charge(f'{m}/n', job.job_vault), 2)


@pytest.mark.parametrize('skip', ['no_skip_list', 'skip_list'])
def test_the_estimate_puts_back_what_is_written_under_a_folder_it_took_out(job, skip):
	# mkdir n; mv d n/d; then a file created and one appended under n/d/s, which is modified itself: n and n/d/s are all of it that
	# the version does not hold already, and the two files are counted once, not once under n/d/s and again by themselves. Each
	# copy counts its inodes as it counts its bytes: n, and n/d/s with its two files
	seed_monitor(job, {'d/s/old': 'o' * 100000, 'd/keep': 'k' * 100000})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	os.rename(f'{m}/d', f'{m}/n/d')
	with open(f'{m}/n/d/s/z', 'w') as f:
		f.write('z' * 200000)
	with open(f'{m}/n/d/s/old', 'a') as f:
		f.write('m' * 50000)
	entries = batch(job, (True, 'create', 'n', None), (True, 'move', 'n/d', 'd'), (True, 'modify', 'n/d/s', None), (False, 'create', 'n/d/s/z', None), (False, 'modify', 'n/d/s/old', None))
	size, inodes = rv.get_backup_size_inode(entries, True, rv.list_versions(job.job_vault)[-1].path, m, NothingSkipped(m) if skip == 'skip_list' else None, version_bytes=0, vault_names=None)
	assert (size, inodes) == (sum(charge(f'{m}/{rel}', job.job_vault) for rel in ('n', 'n/d/s', 'n/d/s/z', 'n/d/s/old')), 4)


@pytest.mark.parametrize('skip', ['no_skip_list', 'skip_list'])
@pytest.mark.parametrize('carried', [True, False], ids=['carried', 'no_move'])
def test_the_estimate_counts_a_file_made_in_a_made_folder_once(job, skip, carried):
	# mkdir n; mv d n/d; mkdir n/d/s; echo > n/d/s/f, or a full comparison's creates of a new tree (mkdir n; mkdir n/s; echo > n/s/f):
	# the folder's walk counts what is in it, so the file's own create adds no inode again
	seed_monitor(job, {'d/old': 'o' * 100000, 'keep': 'k'})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	base = 'n/d' if carried else 'n'
	if carried:
		os.rename(f'{m}/d', f'{m}/n/d')
	os.mkdir(f'{m}/{base}/s')
	with open(f'{m}/{base}/s/f', 'w') as f:
		f.write('f' * 200000)
	events = [(True, 'create', 'n', None)] + ([(True, 'move', 'n/d', 'd')] if carried else []) + [(True, 'create', f'{base}/s', None), (False, 'create', f'{base}/s/f', None)]
	size, inodes = rv.get_backup_size_inode(batch(job, *events), True, rv.list_versions(job.job_vault)[-1].path, m, NothingSkipped(m) if skip == 'skip_list' else None, version_bytes=0, vault_names=None)
	assert (size, inodes) == (sum(charge(f'{m}/{rel}', job.job_vault) for rel in ('n', f'{base}/s', f'{base}/s/f')), 3)


@pytest.mark.parametrize('skip', ['no_skip_list', 'skip_list'])
@pytest.mark.parametrize('only_sync_attributes,copied', [(False, False), (True, True), (True, False)], ids=['copies', 'copies_by_its_record', 'vouched'])
def test_the_estimate_counts_an_attribute_copy_under_a_folder_moved_into_a_new_one(job, skip, only_sync_attributes, copied):
	# mkdir n; mv d n/d; chmod n/d/h: the attrib copies the file unless Only Sync Attributes vouches for the vault's copy, and
	# the copy is a new inode
	seed_monitor(job, {'d/h': 'h' * 300000, 'd/k': 'k'})
	run_backup(job)
	m = job.monitor
	os.mkdir(f'{m}/n')
	os.rename(f'{m}/d', f'{m}/n/d')
	os.chmod(f'{m}/n/d/h', 0o600)
	entries = batch(job, (True, 'create', 'n', None), (True, 'move', 'n/d', 'd'), (False, 'attrib', 'n/d/h', None))
	size, inodes = rv.get_backup_size_inode(entries, only_sync_attributes, rv.list_versions(job.job_vault)[-1].path, m, NothingSkipped(m) if skip == 'skip_list' else None,
		copied={f'{m}/n/d/h'} if copied else frozenset(), version_bytes=0, vault_names=None)
	copies = copied or not only_sync_attributes
	assert (size, inodes) == (charge(f'{m}/n', job.job_vault) + (charge(f'{m}/n/d/h', job.job_vault) if copies else 0), 1 + copies)


def test_touching_a_file_copies_it(job, logged, monkeypatch):
	# touch -m, three times: the mtime moved, as an mmap write moves it, so the file is copied each time, and the older
	# versions keep their copy's mtime
	seed_monitor(job, {'big': 'x' * 300000, 'keep': 'k'})
	v0 = run_backup(job)[0]
	run_backup(job)
	m = job.monitor
	kept = os.lstat(os.path.join(v0, 'big')).st_mtime_ns
	copies = copies_made(monkeypatch)
	for n in range(1, 4):
		os.utime(f'{m}/big', ns=(n * 10 ** 18, n * 10 ** 18))
		version = verified(job, (False, 'attrib', 'big', None))
		entry = os.path.join(version, 'big')
		assert len(copies) == n and not os.path.islink(entry) and os.lstat(entry).st_mtime_ns == n * 10 ** 18
	assert os.lstat(os.path.join(v0, 'big')).st_mtime_ns == kept
	assert_moved_cleanly(logged)


def test_bytes_written_through_mmap_then_a_chmod_reach_the_version(job, logged):
	seed_monitor(job, {'mm': 'a' * 200000, 'keep': 'k'})          # bigger than the hashed tail, so the head's bytes are unseen by it
	m = job.monitor
	os.utime(f'{m}/mm', ns=(10 ** 18, 10 ** 18))
	run_backup(job)
	run_backup(job)
	with open(f'{m}/mm', 'r+b') as f, mmap.mmap(f.fileno(), 0) as mapped:
		mapped[:4] = b'MMAP'
		mapped.flush()
	assert os.lstat(f'{m}/mm').st_mtime_ns != 10 ** 18          # an mmap store moves the mtime, and raises no event
	os.chmod(f'{m}/mm', 0o600)
	version = verified(job, (False, 'attrib', 'mm', None))
	end = resolved(job, version, 'mm')
	assert open(end).read(4) == 'MMAP' and mode(end) == 0o600
	count = len(committed_versions(job))
	assert len(run_backup(job)) == count                          # the next full comparison finds nothing more


def test_a_file_written_through_mmap_then_moved_reaches_the_version(job, logged):
	# the newest version's mm is a real file holding the old bytes and mtime: the move step must not put the moved mtime on
	# them, as the verification would then find them matching from then on
	seed_monitor(job, {'mm': 'a' * 200000, 'keep': 'k'})
	m = job.monitor
	os.utime(f'{m}/mm', ns=(10 ** 18, 10 ** 18))
	v0 = run_backup(job)[0]
	run_backup(job)
	with open(f'{m}/keep', 'w') as f:
		f.write('k2')
	verified(job, (False, 'modify', 'keep', None))
	with open(f'{m}/mm', 'r+b') as f, mmap.mmap(f.fileno(), 0) as mapped:
		mapped[:4] = b'MMAP'
		mapped.flush()
	os.rename(f'{m}/mm', f'{m}/mm2')
	version = verified(job, (False, 'move', 'mm2', 'mm'))
	assert open(resolved(job, version, 'mm2')).read(4) == 'MMAP'
	count = len(committed_versions(job))
	run_backup(job)
	assert len(committed_versions(job)) == count                  # a full comparison finds nothing more
	assert open(resolved(job, committed_versions(job)[-1], 'mm2')).read(4) == 'MMAP'
	assert open(os.path.join(v0, 'mm')).read(4) == 'aaaa'


def test_a_record_vouches_only_while_the_mtime_is_the_recorded_one(job):
	seed_monitor(job, {'x': 'x' * 1000})
	v0 = run_backup(job)[0]
	run_backup(job)
	m = job.monitor
	manifest = rv.VaultManifest(job.job_vault)
	try:
		record = manifest.lookup('x')
		os.chmod(f'{m}/x', 0o600)
		assert rv.record_vouches(record, f'{m}/x') and rv.record_vouches(record, f'{m}/x', os.path.join(v0, 'x'))
		os.utime(f'{m}/x', ns=(10 ** 18, 10 ** 18))
		assert not rv.record_vouches(record, f'{m}/x') and not rv.record_vouches(record, f'{m}/x', os.path.join(v0, 'x'))
	finally:
		manifest.close()


def test_a_touch_is_counted_by_the_estimate(job):
	seed_monitor(job, {'big': 'b' * 300000, 'keep': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.utime(f'{m}/big', ns=(10 ** 18, 10 ** 18))
	entries = batch(job, (False, 'attrib', 'big', None))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		latest = rv.list_versions(job.job_vault)[-1].path
		copied = rv.attribs_to_copy(entries, manifest, m, latest)
		size, _ = rv.get_backup_size_inode(entries, True, latest, m, copied=copied, version_bytes=0, vault_names=None)
	finally:
		manifest.close()
	assert copied == {f'{m}/big'} and size >= 300000


def test_an_attrib_that_copies_is_counted_by_the_estimate(job, logged):
	# the swap left E's other contents at b: the chmod of b copies it, and the estimate counts that copy
	seed_monitor(job, {'a': 'a' * 200000, 'b': 'b' * 300000})
	m = job.monitor
	os.utime(f'{m}/a', ns=(10 ** 18, 10 ** 18))
	os.utime(f'{m}/b', ns=(2 * 10 ** 18, 2 * 10 ** 18))
	run_backup(job)
	os.rename(f'{m}/a', f'{m}/t')
	os.rename(f'{m}/b', f'{m}/a')
	os.rename(f'{m}/t', f'{m}/b')
	run_backup(job, batch(job, (False, 'move', 't', 'a'), (False, 'move', 'a', 'b'), (False, 'move', 'b', 't')))
	os.chmod(f'{m}/b', 0o600)
	entries = batch(job, (False, 'attrib', 'b', None))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		latest = rv.list_versions(job.job_vault)[-1].path
		copied = rv.attribs_to_copy(entries, manifest, m, latest)
		size, _ = rv.get_backup_size_inode(entries, True, latest, m, copied=copied, version_bytes=0, vault_names=None)
		assert copied == {f'{m}/b'} and size >= 200000
	finally:
		manifest.close()


# ---- fix round 4 --------------------------------------------------------------------------------------------------

def test_an_attrib_after_chained_moves_is_counted_by_the_estimate(job):
	# mv d x; mv x/m a; touch -m a/big: the latest version has a/big at d/m/big, two moves back, and it holds another
	# mtime there, so the attribute change copies it
	seed_monitor(job, {'d/m/big': 'b' * 300000, 'd/keep': 'k', 'keep': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.rename(f'{m}/d', f'{m}/x')
	os.rename(f'{m}/x/m', f'{m}/a')
	os.utime(f'{m}/a/big', ns=(10 ** 18, 10 ** 18))
	entries = batch(job, (True, 'move', 'x', 'd'), (True, 'move', 'a', 'x/m'), (False, 'attrib', 'a/big', None))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		latest = rv.list_versions(job.job_vault)[-1].path
		copied = rv.attribs_to_copy(entries, manifest, m, latest)
		size, _ = rv.get_backup_size_inode(entries, True, latest, m, copied=copied, version_bytes=0, vault_names=None)
	finally:
		manifest.close()
	assert copied == {f'{m}/a/big'} and size >= 300000


def user_xattrs_or_skip(path):
	try:
		os.setxattr(path, 'user.probe', b'1')
	except OSError as e:
		if e.errno in (errno.ENOTSUP, errno.EPERM):
			pytest.skip('user xattrs are unsupported here')
		raise
	os.removexattr(path, 'user.probe')


@pytest.mark.parametrize('rel', ['x', 'd/'])
def test_a_removed_xattr_is_gone_from_the_newest_version(job, logged, rel):
	# setfattr -x user.k: the sync leaves the copy, or the version's folder, with the monitored entry's xattrs only
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	m = job.monitor
	path = os.path.join(m, rel.rstrip('/'))
	user_xattrs_or_skip(path)
	os.setxattr(path, 'user.k', b'v')
	os.setxattr(path, 'user.stays', b's')
	run_backup(job)
	os.removexattr(path, 'user.k')
	version = verified(job, (rel.endswith('/'), 'attrib', rel.rstrip('/'), None))
	got = rv.resolve_version_entry(job.job_vault, version, rel.rstrip('/'), m)
	assert got.kind in ('file', 'folder') and os.listxattr(got.path) == ['user.stays']
	assert_moved_cleanly(logged)


def test_a_removed_xattr_then_a_move_is_gone_from_the_newest_version(job, logged):
	# setfattr -x user.k x; mv x d/x ( fuzz seed 10 ): the move step syncs the moved file's metadata, the removal too
	seed_monitor(job, {'x': 'x', 'd/keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/x')
	os.setxattr(f'{m}/x', 'user.k', b'v')
	run_backup(job)
	os.removexattr(f'{m}/x', 'user.k')
	os.rename(f'{m}/x', f'{m}/d/x')
	version = verified(job, (False, 'attrib', 'x', None), (False, 'move', 'd/x', 'x'))
	assert os.listxattr(resolved(job, version, 'd/x')) == []
	assert_moved_cleanly(logged)


def access_acl(uid):
	# a POSIX access ACL as the kernel stores it in system.posix_acl_access: version 2, then (tag, perm, id) entries for
	# the owner, a named user, the group, the mask and others
	undefined = 0xffffffff
	entries = ((0x01, 6, undefined), (0x02, 6, uid), (0x04, 4, undefined), (0x10, 6, undefined), (0x20, 4, undefined))
	return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def test_a_removed_acl_is_gone_from_the_newest_version(job, logged):
	# setfacl -b x: an ACL is an extended attribute, which the sync removes from the shared copy too, so a restore does
	# not give the ACL back
	seed_monitor(job, {'x': 'x', 'keep': 'k'})
	m = job.monitor
	try:
		os.setxattr(f'{m}/x', 'system.posix_acl_access', access_acl(1234))
	except OSError as e:
		if e.errno in (errno.ENOTSUP, errno.EPERM):
			pytest.skip('POSIX ACLs are unsupported here')
		raise
	v0 = run_backup(job)[0]
	assert 'system.posix_acl_access' in os.listxattr(os.path.join(v0, 'x'))
	os.removexattr(f'{m}/x', 'system.posix_acl_access')
	version = verified(job, (False, 'attrib', 'x', None))
	assert 'system.posix_acl_access' not in os.listxattr(resolved(job, version, 'x'))
	assert_moved_cleanly(logged)


def test_a_file_row_where_a_folder_row_was_made_is_dropped(job, logged):
	# a vault whose rows hold both a file and a folder of one name ( fuzz seed 858 at 36b48f6 ): a batch leaves the folder
	# alone, and the next full comparison drops the file's row, and makes no version for it
	seed_monitor(job, {'keep': 'k', 'n/a': 'a'})
	run_backup(job)
	plant_rows(job, add=['n'])
	m = job.monitor
	with open(f'{m}/keep', 'w') as f:
		f.write('k2')
	version = run_backup(job, batch(job, (False, 'modify', 'keep', None)))[-1]
	assert open(resolved(job, version, 'n/a')).read() == 'a'
	take_lists_counting_planted_rows()
	version = mended_by_a_full_comparison(job, logged, version, 'n')
	assert open(resolved(job, version, 'n/a')).read() == 'a'
	assert tracked(job, 'n/') and not tracked(job, 'n')


# ---- fix round 5 --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('change', ['xattr', 'chmod'])
def test_a_change_carried_into_a_folder_made_in_the_batch_reaches_the_version(job, logged, change):
	# setfattr -n user.k0 d890/n356; mkdir n460; mv d890 n460/d890 ( fuzz seed 726 ), replayed alone: the create of n460
	# leaves n460/d890 to its move, so the carried change is replayed there
	seed_monitor(job, {'d890/n356': 'n', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/d890/n356')
	run_backup(job)
	if change == 'xattr':
		os.setxattr(f'{m}/d890/n356', 'user.k0', b'v')
	else:
		os.chmod(f'{m}/d890/n356', 0o600)
	os.mkdir(f'{m}/n460')
	os.rename(f'{m}/d890', f'{m}/n460/d890')
	v1 = run_backup(job, batch(job, (False, 'attrib', 'd890/n356', None), (True, 'create', 'n460', None), (True, 'move', 'n460/d890', 'd890')))[-1]
	end = resolved(job, v1, 'n460/d890/n356')
	if change == 'xattr':
		assert os.listxattr(end) == ['user.k0']
	else:
		assert mode(end) == 0o600
	assert_left_alone(v1, 'n460/d890/n356', 'd890/n356')
	assert_moved_cleanly(logged)


def test_a_change_after_a_move_into_a_folder_made_in_the_batch_reaches_the_version(job, logged):
	# mkdir n308; mv d433 n308/d433; setfattr -n user.k2 n308/d433/d902/c0 ( fuzz seed 991, batch 2 )
	seed_monitor(job, {'d433/d902/c0': 'c', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/d433/d902/c0')
	run_backup(job)
	os.mkdir(f'{m}/n308')
	os.rename(f'{m}/d433', f'{m}/n308/d433')
	os.setxattr(f'{m}/n308/d433/d902/c0', 'user.k2', b'v')
	v1 = run_backup(job, batch(job, (True, 'create', 'n308', None), (True, 'move', 'n308/d433', 'd433'), (False, 'attrib', 'n308/d433/d902/c0', None)))[-1]
	assert os.listxattr(resolved(job, v1, 'n308/d433/d902/c0')) == ['user.k2']
	assert_left_alone(v1, 'n308/d433/d902/c0', 'd433/d902/c0')
	assert_moved_cleanly(logged)


def test_a_folder_made_inside_a_folder_moved_into_a_new_one_is_copied_once(job, logged, monkeypatch):
	# mkdir n; mv d n/d; mkdir n/d/s; echo f > n/d/s/f: the create of n/d/s copies n/d/s/f, and its own entry goes
	seed_monitor(job, {'d/keep': 'k', 'top': 't'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/d/keep')
	run_backup(job)
	os.setxattr(f'{m}/d/keep', 'user.k', b'v')
	os.mkdir(f'{m}/n')
	os.rename(f'{m}/d', f'{m}/n/d')
	os.mkdir(f'{m}/n/d/s')
	with open(f'{m}/n/d/s/f', 'w') as fh:
		fh.write('f')
	copies = copies_made(monkeypatch)
	v1 = run_backup(job, batch(job, (False, 'attrib', 'd/keep', None), (True, 'create', 'n', None), (True, 'move', 'n/d', 'd'),
		(True, 'create', 'n/d/s', None), (False, 'create', 'n/d/s/f', None), (False, 'modify', 'n/d/s/f', None)))[-1]
	assert open(resolved(job, v1, 'n/d/s/f')).read() == 'f'
	assert os.listxattr(resolved(job, v1, 'n/d/keep')) == ['user.k']
	assert copies == [os.path.join(v1, 'n/d/s/f')]
	assert_left_alone(v1, 'n/d/keep', 'd/keep')
	assert_moved_cleanly(logged)


def test_a_file_row_over_a_folder_of_the_previous_version_is_dropped(job, logged):
	# rows hold the file n and the file n/a, and no folder n/, while V0 holds the folder n: nothing is removed through n, and
	# the next full comparison gives the rows back
	seed_monitor(job, {'keep': 'k', 'n/a': 'a'})
	v0 = run_backup(job)[0]
	plant_rows(job, discard=['n/'], add=['n'])
	before = os.lstat(os.path.join(v0, 'n/a'))
	with open(f'{job.monitor}/keep', 'w') as f:
		f.write('k2')
	version = run_backup(job, batch(job, (False, 'modify', 'keep', None)))[-1]
	after = os.lstat(os.path.join(v0, 'n/a'))
	# the file row n is recorded with the folder's st_size, where the oracle counts 4 KiB for a folder: on ext4 a folder's st_size is 4096, so the list
	# agrees with the oracle, and where it is not (XFS: 15 for a small one) the list of the version holding the folder is the one line that differs
	# until the full comparison mends it
	if os.lstat(os.path.join(version, 'n')).st_size == 4096:
		assert not WRONG, WRONG
	else:
		assert len(WRONG) == 1 and WRONG[0].startswith(f'{os.path.basename(version)}: its list should be'), WRONG
		WRONG.clear()
	assert stat.S_ISREG(after.st_mode) and after.st_ino == before.st_ino
	assert open(os.path.join(v0, 'n/a')).read() == 'a'
	assert open(resolved(job, version, 'n/a')).read() == 'a'
	assert not os.path.islink(os.path.join(version, 'n'))
	version = mended_by_a_full_comparison(job, logged, version, 'n')
	assert open(resolved(job, version, 'n/a')).read() == 'a' and open(os.path.join(v0, 'n/a')).read() == 'a'
	assert not tracked(job, 'n') and tracked(job, 'n/') and tracked(job, 'n/a')


def test_a_folder_row_over_a_users_link_to_a_folder_is_dropped(job, logged):
	# a stale row of the folder L, where the version holds the user's link L to a folder: the link stays, as the tree has it
	seed_monitor(job, {'keep': 'k', 'sub/a': 'a'})
	m = job.monitor
	os.symlink('sub', f'{m}/L')
	run_backup(job)
	plant_rows(job, add=['L/'])
	with open(f'{m}/keep', 'w') as f:
		f.write('k2')
	version = run_backup(job, batch(job, (False, 'modify', 'keep', None)))[-1]
	got = rv.resolve_version_entry(job.job_vault, version, 'L', m)
	assert got.kind == 'symlink' and os.readlink(got.path) == 'sub'
	take_lists_counting_planted_rows()
	version = mended_by_a_full_comparison(job, logged, version, 'L/')
	got = rv.resolve_version_entry(job.job_vault, version, 'L', m)
	assert got.kind == 'symlink' and os.readlink(got.path) == 'sub'
	assert tracked(job, 'L') and not tracked(job, 'L/')


def test_a_monitored_filesystem_without_xattrs_strips_none_from_the_vault(job, logged, monkeypatch):
	# listxattr answers ENOTSUP for the monitored tree ( a mergerfs pool switched to xattr=nosys ): the vault's copy,
	# V0's too, keeps its xattrs ( Samba's user.DOSATTRIB, say ), as copystat leaves them
	seed_monitor(job, {'x': 'x', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/x')
	os.setxattr(f'{m}/x', 'user.k', b'v')
	v0 = run_backup(job)[0]
	real = os.listxattr
	def unsupported(path, *args, **kwargs):
		if opened_path(path).startswith(m):
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'listxattr', unsupported)
	os.chmod(f'{m}/x', 0o600)
	version = verified(job, (False, 'attrib', 'x', None))
	assert real(os.path.join(v0, 'x')) == ['user.k']
	assert mode(resolved(job, version, 'x')) == 0o600
	assert_moved_cleanly(logged)


def test_an_xattr_set_before_its_folder_moved_onto_an_emptied_folder_reaches_the_version(job, logged):
	# setfattr -n user.k1 d816/d399/c0; rm d781/d324/*; mv d816/d399 d781/d324 ( fuzz seed 996 ), replayed alone: the
	# deletes came before the move, so they end nothing it carried to d781/d324/c0
	seed_monitor(job, {'d816/d399/c0': 'new', 'd781/d324/c0': 'old', 'd781/d324/c1': 'c1', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/d816/d399/c0')
	run_backup(job)
	os.setxattr(f'{m}/d816/d399/c0', 'user.k1', b'v')
	os.remove(f'{m}/d781/d324/c0')
	os.remove(f'{m}/d781/d324/c1')
	os.rename(f'{m}/d816/d399', f'{m}/d781/d324')
	entries = batch(job, (False, 'attrib', 'd816/d399/c0', None), (False, 'delete', 'd781/d324/c0', None),
		(False, 'delete', 'd781/d324/c1', None), (True, 'move', 'd781/d324', 'd816/d399'))
	assert entries[f'{m}/d781/d324/c0'].event == 'attrib'
	v1 = run_backup(job, entries)[-1]
	end = resolved(job, v1, 'd781/d324/c0')
	assert open(end).read() == 'new' and os.listxattr(end) == ['user.k1']
	assert sorted(os.listdir(os.path.join(v1, 'd781/d324'))) == ['c0']
	assert_left_alone(v1, 'd781/d324/c0', 'd816/d399/c0')
	assert_moved_cleanly(logged)


def test_a_change_carried_where_a_move_before_it_landed_is_fixed_by_the_verification(job, logged):
	# chmod D/c0; mv q F/c0; mv F G; mv D F: the move into F/c0 came before the move that carried the chmod there, and
	# the replay still needs it ( G/c0 is q ), so the carried attrib yields to it, and the verification syncs the mode
	seed_monitor(job, {'D/c0': 'd', 'q': 'q', 'F/': None, 'keep': 'k'})
	m = job.monitor
	run_backup(job)
	os.chmod(f'{m}/D/c0', 0o600)
	os.rename(f'{m}/q', f'{m}/F/c0')
	os.rename(f'{m}/F', f'{m}/G')
	os.rename(f'{m}/D', f'{m}/F')
	version = verified(job, (False, 'attrib', 'D/c0', None), (False, 'move', 'F/c0', 'q'), (True, 'move', 'G', 'F'), (True, 'move', 'F', 'D'))
	assert_version_is_the_tree(job, version)
	assert mode(resolved(job, version, 'F/c0')) == 0o600
	assert open(resolved(job, version, 'G/c0')).read() == 'q'


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_the_verification_syncs_xattrs_the_replay_missed(job, logged, only_sync_attributes):
	# the batch lost the setfattr events ( a race ): the verification compares the xattrs of what the batch changed, and
	# syncs them as an attrib's replay does, a removed one too
	seed_monitor(job, {'D/a': 'a', 'D/b': 'b', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/D/a')
	os.setxattr(f'{m}/D/a', 'user.gone', b'g')
	run_backup(job, only_sync_attributes=only_sync_attributes)
	os.rename(f'{m}/D', f'{m}/D2')
	os.setxattr(f'{m}/D2/a', 'user.new', b'n')
	os.removexattr(f'{m}/D2/a', 'user.gone')
	version = verified(job, (True, 'move', 'D2', 'D'), only_sync_attributes=only_sync_attributes)
	end = resolved(job, version, 'D2/a')
	assert os.listxattr(end) == ['user.new'] and open(end).read() == 'a'
	assert reads_the_file_before(version, 'D2/a', 'D/a') == only_sync_attributes
	assert_left_alone(version, 'D2/b', 'D/b')
	assert_moved_cleanly(logged)


def test_the_verification_reads_the_xattrs_of_entries_the_batch_changed_only(job, logged, monkeypatch):
	# a folder moved: its files keep their ctimes, so only the folder's own xattrs are compared, not one pair per file
	seed_monitor(job, {f'D/f{i}': str(i) for i in range(20)})
	m = job.monitor
	run_backup(job)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0.25)
	time.sleep(0.5)
	taken = time.monotonic()
	os.rename(f'{m}/D', f'{m}/E')
	compared = []
	real = rv.xattrs_differ
	def spy(monitor_entry, vault_entry):
		compared.append(monitor_entry)
		return real(monitor_entry, vault_entry)
	monkeypatch.setattr(rv, 'xattrs_differ', spy)
	events = deque([rv.ChangeEvent(taken, True, 'move', f'{m}/E', f'{m}/D')])
	run_backup(job, rv.change_events_to_backup_entries(deque(events), m), touched=rv.touched_scopes(events, m))
	assert compared == [f'{m}/E/']
	assert_moved_cleanly(logged)


# --- the final fix wave of round 9 ---

def listing_enodata(monkeypatch, root, name='security.capability'):
	'''os.listxattr also lists name for every entry under root, whose os.getxattr answers ENODATA, as mergerfs with
	security_capability=false does for security.capability.'''
	real_list, real_get = os.listxattr, os.getxattr
	def under(path):
		path = opened_path(path)
		return path == root or path.startswith(root + '/')
	def listing(path, *args, **kwargs):
		names = real_list(path, *args, **kwargs)
		return names + [name] if under(path) else names
	def getting(path, attribute, *args, **kwargs):
		if attribute == name and under(path):
			raise OSError(errno.ENODATA, os.strerror(errno.ENODATA), path)
		return real_get(path, attribute, *args, **kwargs)
	monkeypatch.setattr(os, 'listxattr', listing)
	monkeypatch.setattr(os, 'getxattr', getting)


def test_xattrs_differ_skips_a_listed_name_that_has_no_value(job, monkeypatch):
	seed_monitor(job, {'x': 'x'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/x')
	os.setxattr(f'{m}/x', 'user.k', b'v')
	v0 = run_backup(job)[0]
	listing_enodata(monkeypatch, m)
	assert rv.xattrs_differ(f'{m}/x', os.path.join(v0, 'x')) is False
	os.setxattr(f'{m}/x', 'user.k', b'w')
	assert rv.xattrs_differ(f'{m}/x', os.path.join(v0, 'x')) is True


def test_a_listed_xattr_without_a_value_copies_no_moved_folder(job, logged, monkeypatch):
	# a folder moved on a mergerfs pool that lists security.capability and answers ENODATA for it: its xattrs compare
	# equal, so its tree is not copied again
	seed_monitor(job, {'D/a': 'a', 'D/b': 'b', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/D/a')
	run_backup(job)
	listing_enodata(monkeypatch, m)
	copies = copies_made(monkeypatch)
	os.rename(f'{m}/D', f'{m}/E')
	version = verified(job, (True, 'move', 'E', 'D'))
	assert copies == []
	assert not [line for line in logged if 'treating as modify' in line]
	assert_left_alone(version, 'E/a', 'D/a')
	assert_left_alone(version, 'E/b', 'D/b')


class SteppedClock:
	'''The time module, with a wall clock step seconds ahead of the real one.'''
	def __init__(self, step):
		self.step = step
	def __getattr__(self, name):
		return getattr(time, name)
	def time_ns(self):
		return time.time_ns() + int(self.step * 10 ** 9)
	def time(self):
		return time.time() + self.step


def test_an_xattr_changed_5_s_before_its_batchs_first_event_is_compared(job, logged):
	# chrony steps the clock forward by a second or two right after boot: an entry the batch changed can have a ctime up
	# to VERIFY_CTIME_MARGIN_SECONDS (10 s) before its batch's first event, and its xattrs are still compared
	seed_monitor(job, {'D/a': 'a', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/D/a')
	run_backup(job)
	os.rename(f'{m}/D', f'{m}/D2')
	os.setxattr(f'{m}/D2/a', 'user.new', b'n')
	events = deque([rv.ChangeEvent(time.monotonic() + 5, True, 'move', f'{m}/D2', f'{m}/D')])
	version = run_backup(job, rv.change_events_to_backup_entries(deque(events), m), touched=rv.touched_scopes(events, m))[-1]
	assert os.listxattr(resolved(job, version, 'D2/a')) == ['user.new']
	assert_moved_cleanly(logged)


def test_the_queue_stamps_the_wall_clock_time_of_a_batchs_first_event():
	queue = rv.ChangeEventQueue('/m')
	assert queue.first_wall_ns is None
	before = time.time_ns()
	queue.append(rv.ChangeEvent(1.0, False, 'modify', '/m/a', None))
	stamp = queue.first_wall_ns
	assert before <= stamp <= time.time_ns()
	queue.append(rv.ChangeEvent(2.0, False, 'modify', '/m/b', None))
	assert queue.first_wall_ns == stamp
	taken = queue.take()
	assert taken.first_wall_ns == stamp and queue.first_wall_ns is None
	assert rv.touched_scopes(taken, '/m').changed_since_wall == stamp


def test_the_ctime_bound_is_the_earlier_of_the_two_clocks(monkeypatch):
	margin = rv.VERIFY_CTIME_MARGIN_SECONDS * 10 ** 9
	now = time.time_ns()
	# a wall clock that stepped forward a minute after the first event: the first event's wall time is the earlier
	monkeypatch.setattr(rv, 'time', SteppedClock(60))
	assert abs(rv.ctime_bound(time.monotonic(), now) - (now - margin)) < 10 ** 8
	# one that stepped back a minute: now less the time since the first event is the earlier
	monkeypatch.setattr(rv, 'time', SteppedClock(-60))
	assert abs(rv.ctime_bound(time.monotonic(), now) - (now - 60 * 10 ** 9 - margin)) < 10 ** 8
	# a full comparison's bound is a wall time alone
	assert rv.ctime_bound(None, now) == now - margin
	assert rv.ctime_bound(None) is None


def test_an_xattr_changed_before_a_forward_clock_step_is_compared(job, logged, monkeypatch):
	# the wall clock steps forward a minute between the batch's first event and its verification: the bound is the first
	# event's wall time, so the xattr the batch lost is still synced
	seed_monitor(job, {'D/a': 'a', 'keep': 'k'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/D/a')
	run_backup(job)
	os.rename(f'{m}/D', f'{m}/D2')
	os.setxattr(f'{m}/D2/a', 'user.new', b'n')
	queue = rv.ChangeEventQueue(m)
	queue.append(rv.ChangeEvent(time.monotonic(), True, 'move', f'{m}/D2', f'{m}/D'))
	taken = queue.take()
	monkeypatch.setattr(rv, 'time', SteppedClock(60))
	version = run_backup(job, rv.change_events_to_backup_entries(taken, m), touched=rv.touched_scopes(taken, m))[-1]
	assert os.listxattr(resolved(job, version, 'D2/a')) == ['user.new']
	assert_moved_cleanly(logged)


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_full_comparison_syncs_an_xattr_set_while_nothing_watched(job, logged, only_sync_attributes):
	# setfattr right after the daemon starts, before its watches are in place ( race_xattr.py ): the comparison at the
	# start reads the xattrs of the entries changed since the version before the latest, by their ctime
	seed_monitor(job, {'x': 'x', 'y': 'y'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/x')
	run_backup(job, only_sync_attributes=only_sync_attributes)
	os.setxattr(f'{m}/x', 'user.race', b'r')
	versions = run_backup(job, only_sync_attributes=only_sync_attributes)
	assert len(versions) == 2
	end = resolved(job, versions[-1], 'x')
	assert os.listxattr(end) == ['user.race'] and open(end).read() == 'x'
	assert_left_alone(versions[-1], 'y')
	assert_moved_cleanly(logged)


class Killed(BaseException):
	pass


def test_a_killed_commit_then_a_restart_drops_an_xattr_the_user_removed(job, logged, monkeypatch):
	# setfattr -x user.gone x; the backup of its attrib is killed before its replay; at the restart the whole tree is
	# compared ( extra_xattr.py ): the xattr is gone from the new version
	seed_monitor(job, {'x': 'x', 'y': 'y'})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/x')
	os.setxattr(f'{m}/x', 'user.gone', b'g')
	run_backup(job)
	os.removexattr(f'{m}/x', 'user.gone')
	def killed(*args, **kwargs):
		raise Killed()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'do_reverb_backup', killed)
		with pytest.raises(Killed):
			rv.do_backup(batch(job, (False, 'attrib', 'x', None)), job_name=job.job_name, monitor_path=m, vault_path=job.vault,
				only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	versions = run_backup(job)
	assert len(versions) == 2
	assert os.listxattr(resolved(job, versions[-1], 'x')) == []


def test_a_full_comparison_reads_the_xattrs_of_recently_changed_entries_only(job, monkeypatch):
	# entries whose ctime is before the bound cost one compare of numbers each, and no xattr read
	seed_monitor(job, {f'f{i}': str(i) for i in range(20)})
	m = job.monitor
	user_xattrs_or_skip(f'{m}/f0')
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0.25)
	time.sleep(1.5)
	run_backup(job)
	os.setxattr(f'{m}/f3', 'user.k', b'v')
	compared = []
	real = rv.xattrs_differ
	def spy(monitor_entry, vault_entry):
		compared.append(monitor_entry)
		return real(monitor_entry, vault_entry)
	monkeypatch.setattr(rv, 'xattrs_differ', spy)
	versions = run_backup(job)
	# f3's are read twice: by the comparison, and by the check before the hand-over, which compares a finding's attrib again (spec 9, p2e:
	# its row first, then its extended attributes, its first change ending the check)
	assert compared == [f'{m}/f3', f'{m}/f3']
	assert os.listxattr(resolved(job, versions[-1], 'f3')) == ['user.k']


def nested_swap(job):
	'''
	Fuzz seed 1358, batch 4: two folders swapped, P and x/Q, then a file inside the one now at x/Q swapped with the one now
	at P ( P/s/f is a file, and it ends at P; what was x/Q ends at x/Q/s/f ). Returns the watcher's events.
	'''
	m = job.monitor
	os.rename(f'{m}/P', f'{m}/t')
	os.rename(f'{m}/x/Q', f'{m}/P')
	os.rename(f'{m}/t', f'{m}/x/Q')
	os.rename(f'{m}/x/Q/s/f', f'{m}/x/Q/s/t2')
	os.rename(f'{m}/P', f'{m}/x/Q/s/f')
	os.rename(f'{m}/x/Q/s/t2', f'{m}/P')
	return ((True, 'move', 't', 'P'), (True, 'move', 'P', 'x/Q'), (True, 'move', 'x/Q', 't'),
		(False, 'move', 'x/Q/s/t2', 'x/Q/s/f'), (True, 'move', 'x/Q/s/f', 'P'), (False, 'move', 'P', 'x/Q/s/t2'))


NESTED_TREE = {'P/s/f': 'F', 'P/pk': 'pk', 'x/Q/qk': 'qk', 'keep': 'k'}


@pytest.mark.parametrize('verify', [False, True])
def test_a_folder_moved_into_a_folder_moved_onto_its_place_commits_its_batch(job, logged, verify):
	# the collapse moves P onto x/Q first, so the move of what was x/Q to x/Q/s/f finds a folder to be moved into itself,
	# and falls back to delete & copy: the delete of x/Q goes first, then the copy, which is not removed under it
	seed_monitor(job, NESTED_TREE)
	run_backup(job)
	events = nested_swap(job)
	if verify:
		version = verified(job, *events)
		assert_version_is_the_tree(job, version)
	else:
		version = run_backup(job, batch(job, *events))[-1]
	assert open(resolved(job, version, 'P')).read() == 'F'
	assert open(resolved(job, version, 'x/Q/s/f/qk')).read() == 'qk'


def test_a_failed_batch_is_followed_by_a_full_comparison_in_the_job_loop(job, monkeypatch, capsys):
	# fuzz seed 1358 in the daemon's own retry loop: the batch's attempt fails ( a copy into the vault failing once, as
	# the delete & copy of its nested move did at c4b0e30 ), the job is retried, and its next attempt compares the
	# whole tree instead of replaying the batch it handed back, which commits a version that is the tree
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	seed_monitor(job, NESTED_TREE)
	run_backup(job)
	m = job.monitor
	attempts = []
	def watcher(monitor_fs_flag, monitor_path, to_process, to_process_lock, to_process_flag, irm, low, high, startup, control, signature):
		# the watcher's part of a start: its watches are in place once the skip list is loaded; on the first attempt the
		# batch comes once the comparison at the start has committed
		attempts.append(control)
		while control.should_run() and not startup.loaded.is_set():
			time.sleep(0.01)
		startup.watching.set()
		if len(attempts) == 1:
			while control.should_run() and not control.committed.is_set():
				time.sleep(0.01)
			events = nested_swap(job)
			with to_process_lock:
				for is_dir, event, rel, source in events:
					to_process.append(rv.ChangeEvent(time.monotonic(), is_dir, event, f'{m}/{rel}', None if source is None else f'{m}/{source}'))
			to_process_flag.set()
		while control.should_run():
			time.sleep(0.01)
	monkeypatch.setattr(rv, 'watcher', watcher)
	backups = []
	real_backup = rv.do_backup
	def backup(entries, **kwargs):
		# a whole comparison is a backup of no entries for no touched places
		backups.append('batch' if entries or kwargs.get('touched') is not None else 'whole')
		return real_backup(entries, **kwargs)
	monkeypatch.setattr(rv, 'do_backup', backup)
	real_replay = rv.do_reverb_backup
	def replay(*args, **kwargs):
		if backups.count('batch') == 1 and not replay.failed:
			replay.failed = True
			raise rv.JobFailure(f'copying {m}/P into the vault failed: cp: No such file or directory')
		return real_replay(*args, **kwargs)
	replay.failed = False
	monkeypatch.setattr(rv, 'do_reverb_backup', replay)
	to_process, lock, flag, ready = rv.ChangeEventQueue(m), threading.Lock(), threading.Event(), threading.Event()
	ready.set()
	start_attempt = rv.job_attempt_starter(job.job_name, (job.job_name, m), (ready, m, to_process, lock, flag, None, 1, 1),
		(job.job_name, to_process, lock, m, job.vault, 'N/A', flag, ready, True, 0, '0', False))
	control = rv.JobControl(job.job_name)
	supervisor = threading.Thread(target=lambda: rv.run_job(control, start_attempt), daemon=True)
	supervisor.start()
	try:
		wait_for_committed_count(job, 2, timeout=30)
	finally:
		rv.GREEN_LIGHT.clear()
		supervisor.join(timeout=10)
		rv.GREEN_LIGHT.set()
	assert not supervisor.is_alive()
	text = capsys.readouterr().out
	assert f'reverberator job {job.job_name} FAILED: ' in text and 'RECOVERED after 1 failed attempts' in text
	# each start compares the whole tree: the batch handed back is not replayed again
	assert backups == ['whole', 'batch', 'whole']
	assert len(attempts) == 2 and len(committed_versions(job)) == 2
	assert_version_is_the_tree(job, latest_version(job).path)


def test_an_attrib_whose_record_vouches_reads_no_vault_copy(job, logged, monkeypatch):
	# chown -R over many files: each file's record vouches for its copy, so only the live file is read, never the
	# vault copy's tail
	seed_monitor(job, {'x': 'x' * 100000, 'keep': 'k'})
	m = job.monitor
	run_backup(job)
	os.chmod(f'{m}/x', 0o600)
	read = []
	real = rv.same_contents
	def spy(source_path, path, unit=1):
		read.append(path)
		return real(source_path, path, unit)
	monkeypatch.setattr(rv, 'same_contents', spy)
	version = run_backup(job, batch(job, (False, 'attrib', 'x', None)))[-1]
	assert read == []
	assert mode(resolved(job, version, 'x')) == 0o600
	assert_left_alone(version, 'x')
	assert_moved_cleanly(logged)


def vault_hashes(job, monkeypatch):
	'''The vault paths hash_file() reads from now on.'''
	hashed = []
	real = rv.hash_file
	def spy(path, *args, **kwargs):
		if os.path.abspath(path).startswith(job.vault + '/'):
			hashed.append(path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'hash_file', spy)
	return hashed


def record_of(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel)
	finally:
		manifest.close()


def test_a_vouched_chmod_reads_no_vault_data_and_keeps_its_hash_and_unchecked_flag(job, logged, monkeypatch):
	seed_monitor(job, {'x': 'x' * 100000, 'keep': 'k'})
	run_backup(job)
	run_backup(job)                            # the copy read back: checked
	before = record_of(job, 'x')
	assert before.unchecked == 0
	os.chmod(f'{job.monitor}/x', 0o600)
	hashed = vault_hashes(job, monkeypatch)
	verified(job, (False, 'attrib', 'x', None))
	after = record_of(job, 'x')
	assert hashed == []
	assert (after.kind, after.size, after.mtime_ns, after.hash, after.unchecked) == ('f', before.size, before.mtime_ns, before.hash, 0)
	assert stat.S_IMODE(after.mode) == 0o600
	assert_moved_cleanly(logged)


def test_a_vouched_chmod_of_an_unchecked_copy_keeps_it_unchecked(job, monkeypatch):
	# a copy an older release marked unchecked, not read back yet
	seed_monitor(job, {'x': 'x' * 100000, 'keep': 'k'})
	run_backup(job)
	mark_unchecked_by_hand(job, ['x'])
	assert record_of(job, 'x').unchecked == 1
	os.chmod(f'{job.monitor}/x', 0o600)
	hashed = vault_hashes(job, monkeypatch)
	verified(job, (False, 'attrib', 'x', None))
	assert hashed == [] and record_of(job, 'x').unchecked == 1


def test_a_vouched_row_whose_chain_end_changed_before_the_commit_is_hashed(job, monkeypatch):
	seed_monitor(job, {'x': 'x' * 100000, 'keep': 'k'})
	run_backup(job)
	run_backup(job)
	os.chmod(f'{job.monitor}/x', 0o600)
	real = rv.copy_file_meta
	def and_then_touched(source, path, *args, **kwargs):
		done = real(source, path, *args, **kwargs)
		# x's chain end only, after the replay synced onto it: the referenced copy's folders are left alone
		if path.startswith(job.vault + '/') and os.path.basename(path) == 'x' and stat.S_ISREG(os.lstat(path).st_mode):
			os.utime(path, ns=(10 ** 18, 10 ** 18))
		return done
	monkeypatch.setattr(rv, 'copy_file_meta', and_then_touched)
	hashed = vault_hashes(job, monkeypatch)
	verified(job, (False, 'attrib', 'x', None))
	after = record_of(job, 'x')
	# hashed from the copy, which the commit flushed: recorded checked
	assert hashed and after.mtime_ns == 10 ** 18 and after.unchecked == 0
	# the stand-in moved the mtime of the copy that both versions read, as no batch does: the plugin's one line
	assert len(WRONG) == 1 and ":'x': read " in WRONG[0], WRONG
	WRONG.clear()


def test_a_touch_then_a_chmod_in_one_batch_is_recorded_from_the_new_copy(job, monkeypatch):
	seed_monitor(job, {'x': 'x' * 100000, 'keep': 'k'})
	run_backup(job)
	run_backup(job)
	m = job.monitor
	os.utime(f'{m}/x', ns=(10 ** 18, 10 ** 18))
	os.chmod(f'{m}/x', 0o600)
	hashed = vault_hashes(job, monkeypatch)
	version = verified(job, (False, 'attrib', 'x', None), (False, 'attrib', 'x', None))
	after = record_of(job, 'x')
	assert not os.path.islink(os.path.join(version, 'x')) and hashed
	assert (after.mtime_ns, stat.S_IMODE(after.mode), after.unchecked) == (10 ** 18, 0o600, 0)
	assert after.hash == rv.hash_file(f'{m}/x', os.lstat(f'{m}/x').st_size)


def test_a_batch_of_deletes_the_vault_does_not_track_makes_no_version(job, logged):
	# the carried move-out: its delete names a path no version holds
	seed_monitor(job, {'a.txt': 'a'})
	count = len(run_backup(job))
	verified(job, (False, 'delete', 'gone.txt', None), (True, 'delete', 'never', None))
	assert len(committed_versions(job)) == count
	assert any('Dropped 2 delete entries' in line for line in logged) and any('No differences' in line for line in logged)


def test_untracked_deletes_beside_a_change_leave_only_the_change(job, logged):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'a.txt': 'a2'})
	version = verified(job, (False, 'delete', 'gone.txt', None), (False, 'modify', 'a.txt', None))
	rows = [(os.path.relpath(row.path, job.monitor), row.event) for row in rv.iter_change_list(rv.list_versions(job.job_vault)[-1].change_list)]
	assert rows == [('a.txt', 'modify')] and open(os.path.join(version, 'a.txt')).read() == 'a2'


def test_a_delete_of_a_folder_tracked_only_by_its_children_is_kept(job, logged):
	seed_monitor(job, {'d/x': 'x', 'keep': 'k'})
	run_backup(job)
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	manifest.discard('d/')
	manifest.commit()
	manifest.close()
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	version = verified(job, (True, 'delete', 'd', None))
	assert not os.path.lexists(os.path.join(version, 'd/x'))
	assert not any('Dropped' in line for line in logged)


def test_a_delete_of_a_tracked_symlink_is_kept(job, logged):
	seed_monitor(job, {'a.txt': 'a'})
	os.symlink('a.txt', os.path.join(job.monitor, 'ln'))
	run_backup(job)
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.lookup('ln').kind == 'l'
	manifest.close()
	os.unlink(os.path.join(job.monitor, 'ln'))
	version = verified(job, (False, 'delete', 'ln', None))
	assert not os.path.lexists(os.path.join(version, 'ln')) and not any('Dropped' in line for line in logged)


def test_a_folder_in_a_file_rows_place_drops_the_row_and_commits(job, logged, monkeypatch):
	seed_monitor(job, {'x': 'x', 'keep': 'k'})
	v0 = run_backup(job)[0]
	os.remove(f'{job.monitor}/x')
	# a row of the file x where the newest version holds a folder
	os.remove(os.path.join(v0, 'x'))
	os.mkdir(os.path.join(v0, 'x'))
	verified(job, (False, 'delete', 'x', None))                 # commits: run_backup asserts it
	assert any("a folder, another row's entry, is in its place in the version" in line for line in logged)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.lookup('x') is None and manifest.lookup('x/') is None
	finally:
		manifest.close()
	# the version and the verification agree: nothing of x is left in the committed version
	assert not os.path.lexists(os.path.join(latest_version(job).path, 'x'))


def test_a_deleted_files_chain_link_is_never_followed_by_the_folder_check(job, logged, monkeypatch):
	seed_monitor(job, {'x': 'x', 'keep': 'k'})
	run_backup(job)
	os.remove(f'{job.monitor}/x')
	followed = []
	real_isdir = os.path.isdir
	def isdir(path):
		if str(path).endswith('/x') and os.path.islink(path):
			followed.append(path)
		return real_isdir(path)
	monkeypatch.setattr(os.path, 'isdir', isdir)
	verified(job, (False, 'delete', 'x', None))
	assert followed == []


@pytest.mark.parametrize('skip', ['no_skip_list', 'skip_list'])
def test_the_estimate_of_a_batch_with_nothing_carried_in_and_no_folder_made_asks_no_folder_question_for_the_put_back(job, skip, monkeypatch):
	# the put-back and the inode of a file create look at each entry's parents only where a folder was carried in or made: a batch of file
	# creates and modifies pays for neither. the walk asks in its first loop, as it did on 0.55, with a skip list or without one (0.55.2
	# has no du route): once for each entry, whose inodes count where its bytes do
	seed_monitor(job, {f'd/f{i}': 'o' * 1000 for i in range(20)})
	run_backup(job)
	m = job.monitor
	for i in range(20):
		with open(f'{m}/d/f{i}', 'a') as f:
			f.write('m')
	for i in range(20):
		with open(f'{m}/d/new{i}', 'w') as f:
			f.write('n')
	events = [(False, 'modify', f'd/f{i}', None) for i in range(20)] + [(False, 'create', f'd/new{i}', None) for i in range(20)]
	asked = []
	real = rv.inside_folders
	monkeypatch.setattr(rv, 'inside_folders', lambda *args: asked.append(args[0]) or real(*args))
	rv.get_backup_size_inode(batch(job, *events), True, rv.list_versions(job.job_vault)[-1].path, m, NothingSkipped(m) if skip == 'skip_list' else None, version_bytes=0, vault_names=None)
	assert len(asked) == len(events)
