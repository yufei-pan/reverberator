'''
A file that cannot be read keeps its last copy, wherever it went. A copy that fails looks for the last one by what the file is (its size and time), in the version before, where a batch puts what it removes, replaces or
moves: so a folder that is copied anew, for a move that the version cannot make or that no event told, brings along the files in it that cannot be read. A folder that cannot be listed brings nothing along. What a disk of a monitored
pool could not tell of is looked for everywhere once it can, and an entry is gone only where its path, and on a pool each disk, says so.
'''
import errno
import os
import shutil
import sys
import threading
import time
import tracemalloc
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests.folding import Folding
from tests.harness import committed_versions, long_rel, on_folder_open, run_backup, write_tree
from tests.test_history import listed_rows
from tests.test_io_errors import _Batches, needs_unreadable
from tests.test_moves_into_new_folders import session  # noqa: F401 (a fixture)
from tests.test_opened_copies import cp_that_says
from tests.test_pool_folder_taken import held, lines, pool, tree_of  # noqa: F401 (pool is a fixture)
from tests.test_pool_pause import _told
from tests.vault_oracle import rows_match_vault, sizes_by_newest_holder

BAD = 'the one that cannot be read ' * 20
OTHER = 'the other one, of the same name ' * 9


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture
def shut(job, monkeypatch):
	'''shut(rel, ...): from here on the file at rel of the monitored folder cannot be read, or the folder there cannot be listed, whatever its name is by then. A file by its mode, so a test that shuts one is skipped as root.'''
	numbers, real_open, real_scandir = set(), os.open, os.scandir
	def opening(name, flags, *args, **kwargs):
		fd = real_open(name, flags, *args, **kwargs)
		if numbers and flags & os.O_DIRECTORY and not flags & os.O_PATH and os.fstat(fd).st_ino in numbers:
			os.close(fd)
			raise OSError(errno.EIO, os.strerror(errno.EIO), str(name))
		return fd
	def scandir(name='.'):
		if numbers and not isinstance(name, int) and os.stat(name).st_ino in numbers:
			raise OSError(errno.EIO, os.strerror(errno.EIO), str(name))
		return real_scandir(name)
	monkeypatch.setattr(os, 'open', opening)
	monkeypatch.setattr(os, 'scandir', scandir)
	def shut(*rels):
		for rel in rels:
			path = os.path.join(job.monitor, rel)
			if os.path.isdir(path):
				numbers.add(os.lstat(path).st_ino)
			else:
				if os.geteuid() == 0:
					pytest.skip('as root a mode-000 file reads: Docker runs this as uid 65534')
				os.chmod(path, 0)
	return shut


def newest(job) -> dict:
	return {rel: text for rel, text in tree_of(committed_versions(job)[-1]).items() if not rel.startswith('.probe_')}


def refuse_hard_links(monkeypatch) -> None:
	'''As a vault on exFAT, say, or on a share.'''
	def refused(*args, **kwargs):
		raise OSError(errno.EPERM, os.strerror(errno.EPERM))
	monkeypatch.setattr(os, 'link', refused)


def once_a_second_turned() -> None:
	'''A version's name tells its time to the second, and a file's birth is up to 10 ms early.'''
	time.sleep(1.02 - time.time() % 1)


A = {'bad': BAD, 'same': BAD + '2', 'deep/er': BAD + '3', 'fine': 'fine' * 99}
MOVES = {
	'an_exchange': ([('exchange', 'a', 'b')], 'b'),
	'three_moves': ([('mv', 'a', 't'), ('mv', 'b', 'a'), ('mv', 't', 'b')], 'b'),
	'a_rotation': ([('mv', 'a', 't'), ('mv', 'c', 'a'), ('mv', 'b', 'c'), ('mv', 't', 'b')], 'b'),
	'into_its_own_old_place': ([('mv', 'a', 't'), ('mkdir', 'a'), ('mv', 't', 'a/b2')], 'a/b2'),
	'into_a_new_folder': ([('mkdir', 'n'), ('mv', 'a', 'n/a')], 'n/a'),
	'into_a_new_folder_by_another_name': ([('mkdir', 'n'), ('mv', 'a', 'n/z')], 'n/z'),
}


@pytest.mark.inotify
@pytest.mark.parametrize('timing', ['apart', 'unread'])
@pytest.mark.parametrize('moves', MOVES)
def test_a_folder_that_is_copied_anew_brings_along_what_cannot_be_read_in_it(job, session, shut, moves, timing):
	# FAILS: bad and deep/er are in no new version, and where the other folder has a same of its own that one's text is under the name
	steps, new = MOVES[moves]
	one = session({**{f'a/{rel}': text for rel, text in A.items()}, 'b/same': OTHER, 'b/plain': 'plain', 'c/x': 'x'})
	one.back_up_next()
	shut('a/bad', 'a/same', 'a/deep/er')
	one.back_up_next()
	one.run(steps, timing)
	one.back_up_next()
	assert {f'{new}/{rel}': text for rel, text in A.items()}.items() <= newest(job).items()


@pytest.mark.inotify
@pytest.mark.parametrize('steps', [[('mv', 'fa', 't'), ('mv', 'fb', 'fa'), ('mv', 't', 'fb')], [('exchange', 'fa', 'fb')]], ids=['three_moves', 'an_exchange'])
@pytest.mark.parametrize('bad, links', [(['fa'], True), (['fa', 'fb'], True), (['fa', 'fb'], False)], ids=['one_is_bad', 'both_are', 'both_are_and_the_vault_takes_no_hard_links'])
def test_two_files_that_change_places_have_each_its_own_text(job, session, shut, monkeypatch, steps, bad, links):
	# FAILS: fb has its old text, with the line that this is its last copy
	one = session({'fa': BAD, 'fb': OTHER})
	if not links:
		refuse_hard_links(monkeypatch)
	one.back_up_next()
	shut(*bad)
	one.run(steps, 'apart')
	one.back_up_next()
	assert newest(job) == {'fa': OTHER, 'fb': BAD} and rows_match_vault(job.job_vault) == []
	assert ('modify', 'fb') in [(event, os.path.relpath(path, job.monitor)) for event, path in listed_rows(job)]


@pytest.mark.inotify
def test_two_files_that_change_places_after_one_was_renamed_have_each_its_own_text(job, session, shut):
	# pin: the rename is made in the version, so the one's copy stands at the other's new name, where no version before had it
	one = session({'f': BAD, 'd/g': OTHER, 'c/x': 'x'})
	one.back_up_next()
	shut('f', 'd/g')
	one.run([('mv', 'f', 'c/f'), ('exchange', 'c/f', 'd/g')], 'apart')
	one.back_up_next()
	assert newest(job) == {'c/f': OTHER, 'd/g': BAD, 'c/x': 'x'} and rows_match_vault(job.job_vault) == []


@pytest.mark.inotify
def test_a_file_that_moved_gets_its_copy_where_another_one_that_cannot_be_read_has_its_old_name(job, session, shut):
	# FAILS: the copy at f was taken from that name for the one that moved, so the new f, which has none of its own, was left out
	one = session({'f': BAD, 'c/x': 'x'})
	one.back_up_next()
	shut('f')
	for step in (('mkdir', 'n'), ('mv', 'f', 'n/f'), ('write', 'f', 'another one, that no version ever held')):
		one.apply(step)
	shut('f')
	versions = one.back_up_next()
	assert newest(job) == {'f': BAD, 'n/f': BAD, 'c/x': 'x'} and rows_match_vault(job.job_vault) == [], versions[-1]
	assert os.lstat(os.path.join(versions[-1], 'f')).st_ino != os.lstat(os.path.join(versions[-1], 'n/f')).st_ino


# {which: (the file that never moved, the one that cannot be read either and fits its copy, whether that one is made since the last backup)}
TWINS = {
	'a_copy_made_since': ('app/VERSION', 'app-old/VERSION', True),
	'one_that_no_version_held': ('d/VERSION', 'e/VERSION', False),
}


@pytest.mark.unit
@pytest.mark.parametrize('links', ['hard_links', 'no_hard_links'])
@pytest.mark.parametrize('twin', TWINS)
def test_a_file_that_never_moved_keeps_its_last_copy_where_another_one_fits_it(job, shut, monkeypatch, twin, links):
	# FAILS: the other one fit the copy at the name of the first, which went there, and the first was in no new version
	rel, other, made_since = TWINS[twin]
	if links == 'no_hard_links':
		refuse_hard_links(monkeypatch)
	def put(name, text):
		write_tree(job.monitor, {name: text})
		os.utime(os.path.join(job.monitor, name), ns=(SECOND, SECOND))
	put(rel, 'PPPP')
	if not made_since:
		put(other, 'QQQQ')
		shut(other)
	batches = _Batches(job)
	try:
		if made_since:
			# as cp -a by root, say, of a file that the daemon cannot read
			os.makedirs(os.path.join(job.monitor, os.path.dirname(other)))
			shutil.copy2(os.path.join(job.monitor, rel), os.path.join(job.monitor, other))
			shut(rel, other)
			batches.batch((False, 'attrib', rel), (True, 'create', os.path.dirname(other)))
			once_a_second_turned()
			os.chmod(os.path.join(job.monitor, rel), 0o600)
		put(rel, 'PPPP, written to')
		shut(rel)
		put('k', 'k')
		batches.batch(*((False, 'modify', name) for name in (rel, other, 'k')))
	finally:
		batches.stop()
	assert newest(job) == {rel: 'PPPP', other: 'PPPP', 'k': 'k'} and rows_match_vault(job.job_vault) == []
	# two names of one file in a version would change together, and count their room twice
	at = committed_versions(job)[-1]
	assert os.lstat(os.path.join(at, rel)).st_ino != os.lstat(os.path.join(at, other)).st_ino
	sizes = sizes_by_newest_holder(job.job_vault)
	assert all(os.path.exists(rv.change_list_path(version, *sizes[number])) for number, version in enumerate(committed_versions(job)))


RENAMED = {'the_folder': ('up/a', 'up/other', 'up/other'), 'the_folder_above': ('up', 'down', 'down/a')}


@pytest.mark.unit
@pytest.mark.parametrize('others', [False, True])
@pytest.mark.parametrize('what', RENAMED)
def test_a_folder_renamed_while_reverberator_was_down(job, shut, what, others):
	# FAILS: as a move that no event told is found as a removal and a new folder
	old, new, at = RENAMED[what]
	write_tree(job.monitor, {**{f'up/a/{rel}': text for rel, text in A.items()}, 'gone/x': 'x', 'k': 'k'})
	_Batches(job).stop()
	shut('up/a/bad', 'up/a/deep/er')
	os.rename(os.path.join(job.monitor, old), os.path.join(job.monitor, new))
	if others:
		shutil.rmtree(os.path.join(job.monitor, 'gone'))
	_Batches(job).stop()
	assert {f'{at}/{rel}': text for rel, text in A.items()}.items() <= newest(job).items()


@pytest.mark.unit
@pytest.mark.parametrize('scan', ['a', 'a/deep', 'b'])
def test_a_folder_compared_in_the_batch_of_its_rename(job, shut, scan):
	# FAILS: the comparison of the old place takes the place of the move, or finds a part of the folder gone before it
	write_tree(job.monitor, {**{f'a/{rel}': text for rel, text in A.items()}, 'b/x': 'x'})
	batches = _Batches(job)
	try:
		shut('a/bad', 'a/deep/er')
		os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'b/a'))
		batches.batch((True, 'scan', scan), (True, 'move', 'b/a', 'a'))
	finally:
		batches.stop()
	assert {f'b/a/{rel}': text for rel, text in A.items()}.items() <= newest(job).items()


def queued_while_compared(job, monkeypatch, batches, folder, action) -> None:
	'''action() is done as the next comparison opens folder, and the events that it gives, as _Batches.batch() takes them, wait in the queue.'''
	done = []
	def opened():
		if not done:
			done.append(True)
			events = action()
			with batches.lock:
				for is_dir, event, rel, *source in events:
					batches.queue.append(rv.ChangeEvent(time.monotonic(), is_dir, event, os.path.join(job.monitor, rel), os.path.join(job.monitor, source[0]) if source else None))
			batches.flag.set()
	on_folder_open(monkeypatch, os.path.join(job.monitor, folder), opened)


@pytest.mark.unit
def test_a_file_that_takes_the_place_of_a_folder_above_what_went_leaves_no_row(job, monkeypatch):
	# FAILS: rows with no entry, which count in the version's size: its change list's name kept a wrong size for good
	write_tree(job.monitor, {'k': 'k', 'p/f': 'f', 'p/x/g': 'g'})
	batches = _Batches(job)
	try:
		def replaced():
			shutil.rmtree(os.path.join(job.monitor, 'p'))
			write_tree(job.monitor, {'p': 'a file now'})
			return (False, 'delete', 'p/f'), (False, 'delete', 'p/x/g'), (True, 'delete', 'p/x'), (True, 'delete', 'p'), (False, 'create', 'p')
		queued_while_compared(job, monkeypatch, batches, '', replaced)
		batches.batch((False, 'full_scan', None))
		assert rows_match_vault(job.job_vault) == [] and newest(job) == {'k': 'k', 'p': 'a file now'}
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('compared', [None, 'd'], ids=['the_whole_tree', 'the_folder'])
@pytest.mark.parametrize('how', ['removed', 'moved_away'])
def test_a_folder_made_again_with_a_file_where_a_folder_was_leaves_no_row(job, monkeypatch, how, compared):
	# pin: rows with no entry, where a comparison left what went from there to the backup of a move that waits
	write_tree(job.monitor, {'k': 'k', 'd/p/q/f': 'f'})
	batches = _Batches(job)
	try:
		def again():
			if how == 'removed':
				shutil.rmtree(os.path.join(job.monitor, 'd/p'))
			else:
				os.rename(os.path.join(job.monitor, 'd/p'), os.path.join(job.monitor, 'd/old'))
			write_tree(job.monitor, {'d/p/q': 'a file now'})
			return [(True, 'delete', 'd/p') if how == 'removed' else (True, 'move', 'd/old', 'd/p'), (True, 'create', 'd/p'), (False, 'create', 'd/p/q')]
		queued_while_compared(job, monkeypatch, batches, compared or '', again)
		batches.batch((False, 'full_scan', None) if compared is None else (True, 'scan', compared))
		assert rows_match_vault(job.job_vault) == []
		batches.batch((False, 'attrib', 'k'))
		assert rows_match_vault(job.job_vault) == [] and newest(job) == {'k': 'k', 'd/p/q': 'a file now', **({'d/old/q/f': 'f'} if how == 'moved_away' else {})}
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_file_moved_on_while_another_one_takes_its_name_has_its_own_text(job, shut, monkeypatch):
	# pin: p/f, which cannot be read, went over q/f, and q/f goes on to z/ while that is backed up: z/f got the text of the q/f before
	write_tree(job.monitor, {'k': 'k', 'p/f': BAD, 'p/g': 'g', 'q/f': 'the other', 'z/o': 'o'})
	batches = _Batches(job)
	try:
		shut('p/f')
		os.rename(os.path.join(job.monitor, 'p/f'), os.path.join(job.monitor, 'q/f'))
		def on():
			os.rename(os.path.join(job.monitor, 'q/f'), os.path.join(job.monitor, 'z/f'))
			return [(False, 'move', 'z/f', 'q/f')]
		queued_while_compared(job, monkeypatch, batches, 'p', on)
		batches.batch((False, 'move', 'q/f', 'p/f'), (True, 'scan', 'p'))
		batches.batch((False, 'attrib', 'k'))
	finally:
		batches.stop()
	assert newest(job).get('z/f') in (None, BAD) and rows_match_vault(job.job_vault) == []


@pytest.mark.inotify
def test_a_folder_that_a_file_takes_the_place_of_while_a_backup_runs_leaves_no_row(job, session):
	# pin: a row with no entry counts in the version's size
	one = session({'p/x/fine': 'fine', 'k': 'k'}, carried=True)
	one.take()
	for step in (('mv', 'p/x', 'y'), ('write', 'p/x', 'a file')):
		one.apply(step)
	one.settle()
	# a comparison of the whole tree, as a start's
	one.back_up([])
	assert list(one.given['manifest'].iter_under('p/')) == ['p/x'] and newest(job)['p/x'] == 'a file'


SECOND = 1700000000 * 10 ** 9
# what is no last copy of it: (the tree, with the times of its files; what goes; what is new and cannot be read; what the newest version is to hold)
NOT_ITS_OWN = {
	'as_long_and_of_the_same_whole_second_with_another_name': ({'p/one': 'text 1'}, ['p/one'], {'q/two': 'text 2'}, {}),
	'its_name_alone': ({'p/lock': 'text 1'}, ['p/lock'], {'q/lock': 'text 22'}, {}),
	'one_of_two': ({'p/readme': 'text 1', 'q/readme': 'text 2'}, ['p/readme', 'q/readme'], {'n/readme': 'text 3'}, {}),
	'one_made_since_of_the_same_name_size_and_time': ({'app-1.0/VERSION': '1.0'}, ['app-1.0/VERSION'], {'app-1.1/VERSION': '1.1'}, {}),
	'one_that_is_still_there': ({'p/f': 'text 1'}, [], {'q/f': 'text 1'}, {'p/f': 'text 1'}),
}


@pytest.mark.unit
@pytest.mark.parametrize('which, there', [(which, there) for which in NOT_ITS_OWN for there in ('since', 'before') if there == 'since' or 'since' not in which])
def test_a_file_that_no_version_held_gets_no_copy_of_another_one(job, shut, monkeypatch, which, there):
	# pin: left out, with its line, where it was made since the last backup, and where it was there before and could never be read
	tree, gone, new, stays = NOT_ITS_OWN[which]
	def put(files):
		write_tree(job.monitor, files)
		for rel in files:
			os.utime(os.path.join(job.monitor, rel), ns=(SECOND, SECOND))
	put({'k': 'k', **tree})
	if there == 'before':
		put(new)
		shut(*new)
	else:
		# the version's name tells the second, in which the new one is made too
		once_a_second_turned()
	batches = _Batches(job)
	said = _told(monkeypatch)
	try:
		for rel in gone:
			os.unlink(os.path.join(job.monitor, rel))
		if there == 'since':
			put(new)
			shut(*new)
		batches.batch(*((False, 'delete', rel) for rel in gone), *((False, 'create', rel) for rel in new), (False, 'attrib', 'k'))
	finally:
		batches.stop()
	assert newest(job) == {'k': 'k', **stays} and [line.rsplit('; ', 1)[1] for line in lines(said, 'UNREADABLE')] == ['left out of this version'] * len(new)


@pytest.mark.unit
@pytest.mark.parametrize('what', ['replaced', 'changed'])
def test_a_file_whose_new_contents_cannot_be_read_keeps_the_copy_at_its_name(job, shut, what):
	# pin
	write_tree(job.monitor, {'f': 'text 1', 'k': 'k'})
	batches = _Batches(job)
	try:
		write_tree(job.monitor, {'tmp' if what == 'replaced' else 'f': 'text 22'})
		if what == 'replaced':
			os.replace(os.path.join(job.monitor, 'tmp'), os.path.join(job.monitor, 'f'))
		shut('f')
		write_tree(job.monitor, {'k': 'k2'})
		batches.batch((False, 'modify', 'f'), (False, 'modify', 'k'))
	finally:
		batches.stop()
	assert newest(job) == {'f': 'text 1', 'k': 'k2'}


@pytest.mark.unit
def test_a_file_that_its_batch_named_already_is_named_once(job, shut, monkeypatch):
	# pin: its copy fails, and the verification of the batch then cannot look at it, which names it: its line at the batch's end would be a second one
	write_tree(job.monitor, {'k': 'k', 'd/f': 'text 1'})
	batches = _Batches(job)
	said = _told(monkeypatch)
	real, path = os.lstat, os.path.join(job.monitor, 'd/f')
	def look(at, *args, **kwargs):
		if at == path and sys._getframe(1).f_code.co_name == 'iter_scope_entries':
			raise OSError(errno.EIO, os.strerror(errno.EIO), at)
		return real(at, *args, **kwargs)
	try:
		write_tree(job.monitor, {'d/f': 'text 22', 'k': 'k2'})
		shut('d/f')
		monkeypatch.setattr(os, 'lstat', look)
		batches.batch((False, 'modify', 'd/f'), (False, 'modify', 'k'))
	finally:
		batches.stop()
	assert newest(job) == {'k': 'k2', 'd/f': 'text 1'} and len(lines(said, 'UNREADABLE')) == 1


# its file is shut from the backuper's thread, where shut() cannot skip the test
@needs_unreadable
@pytest.mark.unit
def test_a_file_made_while_the_last_backup_ran_gets_no_copy_of_another_one(job, shut, monkeypatch):
	# FAILS: the last backup's end alone was asked, so app-1.1/VERSION holds 1.0
	def app(version):
		write_tree(job.monitor, {f'app-{version}/VERSION': version})
		os.utime(os.path.join(job.monitor, f'app-{version}/VERSION'), ns=(SECOND, SECOND))
	app('1.0')
	real, done = rv.do_reverb_backup, []
	def running(*args, **kwargs):
		if not done:
			done.append(once_a_second_turned())
			app('1.1')
			shut('app-1.1/VERSION')
		return real(*args, **kwargs)
	batches = _Batches(job)
	try:
		monkeypatch.setattr(rv, 'do_reverb_backup', running)
		write_tree(job.monitor, {'k': 'k'})
		batches.batch((False, 'create', 'k'))
		shutil.rmtree(os.path.join(job.monitor, 'app-1.0'))
		batches.batch((True, 'delete', 'app-1.0'), (True, 'create', 'app-1.1'))
	finally:
		batches.stop()
	assert done and newest(job) == {'k': 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('what', ['moved', 'beside_one_of_its_time_that_went', 'listed_in_part'])
def test_a_folder_that_cannot_be_listed_gets_nothing_of_the_version_before(job, shut, monkeypatch, what):
	# pin: its time alone could tell it, which another folder can have. The versions before keep what it held, and its line says that it cannot be read
	write_tree(job.monitor, {'k': 'k', 'a/s/f1': '1', 'a/s/f2': '2', 'b/x': 'x'})
	for rel in ('a/s', 'b'):
		os.utime(os.path.join(job.monitor, rel), ns=(SECOND + 1, SECOND + 1))
	if what == 'beside_one_of_its_time_that_went':
		shut('b')
	run_backup(job)
	if what == 'beside_one_of_its_time_that_went':
		shutil.rmtree(os.path.join(job.monitor, 'a'))
	else:
		if what == 'moved':
			shut('a/s')
		else:
			number, real = os.lstat(os.path.join(job.monitor, 'a/s')).st_ino, os.scandir
			monkeypatch.setattr(os, 'scandir', lambda name='.': raising_after(1, real(name)) if os.stat(name).st_ino == number else real(name))
		os.mkdir(os.path.join(job.monitor, 'n'))
		os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'n/a'))
	said = _told(monkeypatch)
	run_backup(job)
	held_now = newest(job)
	in_part = [held_now.pop(rel) for rel in ('n/a/s/f1', 'n/a/s/f2') if what == 'listed_in_part' and rel in held_now]
	assert held_now == {'k': 'k', **({} if what == 'beside_one_of_its_time_that_went' else {'b/x': 'x'})} and len(in_part) == (what == 'listed_in_part')
	assert [line.split(': ', 1)[0] for line in lines(said, 'UNREADABLE')] == [os.path.join(job.monitor, 'b' if what == 'beside_one_of_its_time_that_went' else 'n/a/s')]


class raising_after:
	'''A listing that breaks off after count names.'''
	def __init__(self, count, listing):
		self.count, self.listing = count, listing
	def __enter__(self):
		return self
	def __exit__(self, *_):
		self.close()
	def close(self):
		self.listing.close()
	def __iter__(self):
		return self
	def __next__(self):
		self.count -= 1
		if self.count < 0:
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return next(self.listing)


def moved_into_a_new_folder(job, shut, tree:dict, *closed) -> None:
	'''tree in the folder a, backed up, and then a moved to n/a, where closed cannot be read or listed.'''
	write_tree(job.monitor, {'k': 'k', **{f'a/{rel}': text for rel, text in tree.items()}})
	run_backup(job)
	shut(*(f'a/{rel}' for rel in closed))
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'n/a'))


@pytest.mark.unit
def test_the_lines_say_where_a_last_copy_was(job, shut, monkeypatch):
	# FAILS: it says that the file is left out
	moved_into_a_new_folder(job, shut, {'bad': BAD}, 'bad')
	said = _told(monkeypatch)
	run_backup(job)
	at = os.path.join(job.monitor, 'n/a')
	assert lines(said, 'UNREADABLE') == [f"{at}/bad: cp: cannot open '{at}/bad' for reading: Permission denied; holding the last copy of a/bad, which had its size and time"]


@pytest.mark.unit
@pytest.mark.parametrize('folder', ['a', 'other', 'a/bad'])
def test_what_cannot_be_looked_at_in_the_version_before_is_named_in_the_line(job, shut, monkeypatch, folder):
	# FAILS: a folder's error was passed over, and the file counted as one that the version before does not hold; a file's failed every backup of the job. Where other/ alone, with nothing of the file in it, cannot be listed, it is found
	# all the same
	write_tree(job.monitor, {'other/x': 'x'})
	moved_into_a_new_folder(job, shut, {'bad': BAD}, 'bad')
	shutil.rmtree(os.path.join(job.monitor, 'other'))
	before, real = committed_versions(job)[-1], os.scandir
	def scandir(name='.'):
		if name == os.path.join(before, folder) and sys._getframe(1).f_code.co_name == 'vault_entries':
			raise OSError(errno.EACCES, os.strerror(errno.EACCES), name)
		return real(name)
	look = os.lstat
	def lstat(name, *args, **kwargs):
		if name == os.path.join(before, 'a/bad') and folder == name[len(before) + 1:] and sys._getframe(2).f_code.co_name == 'last_copies':
			raise OSError(errno.EACCES, os.strerror(errno.EACCES), name)
		return look(name, *args, **kwargs)
	said = _told(monkeypatch)
	with monkeypatch.context() as patch:
		patch.setattr(os, 'scandir', scandir)
		patch.setattr(os, 'lstat', lstat)
		run_backup(job)
	line, = lines(said, 'UNREADABLE')
	if folder != 'other':
		at = 'a/' if folder == 'a' else folder
		assert line.endswith(f'; left out of this version; the version before may hold it, as {at} of it cannot be looked at (Permission denied)') and 'n/a/bad' not in newest(job)
	else:
		assert newest(job)['n/a/bad'] == BAD


@pytest.mark.unit
@pytest.mark.parametrize('leads', ['data', 'n/data'])
def test_a_link_left_where_the_folder_was_is_not_followed(job, shut, leads):
	# FAILS: bad is not in the new version. What a link leads to is not what the version holds at the file's old place
	write_tree(job.monitor, {'k': 'k', 'data/bad': BAD})
	run_backup(job)
	shut('data/bad')
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(os.path.join(job.monitor, 'data'), os.path.join(job.monitor, 'n/data'))
	os.symlink(leads if leads == 'data' else os.path.join(job.monitor, leads), os.path.join(job.monitor, 'data'))
	run_backup(job)
	assert newest(job)['n/data/bad'] == BAD and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
def test_a_job_whose_link_to_the_newest_version_is_gone_goes_on(job, shut, monkeypatch):
	# FAILS: every backup with a file that cannot be read failed on it
	write_tree(job.monitor, {'k': 'k'})
	run_backup(job)
	link = os.path.join(job.job_vault, 'current_version')
	os.unlink(link)
	write_tree(job.monitor, {'k': 'k2', 'new': 'new'})
	shut('new')
	run_backup(job)
	assert newest(job) == {'k': 'k2'} and os.path.islink(link)


@pytest.mark.unit
@pytest.mark.parametrize('beside', ['still_there', 'still_there_and_the_vault_takes_no_hard_links', 'moved_along'])
def test_a_copy_that_the_tree_holds_is_no_other_files_last_one(job, shut, monkeypatch, beside):
	# FAILS: a second file of the same name, size and time, which the version still holds, counted as another one that went, and none of two is taken
	if 'no_hard_links' in beside:
		refuse_hard_links(monkeypatch)
	write_tree(job.monitor, {'k': 'k', 'a/f': BAD, 'keep/f': BAD, 'keep/g': 'g'})
	for rel in ('a/f', 'keep/f'):
		os.utime(os.path.join(job.monitor, rel), ns=(SECOND, SECOND))
	batches = _Batches(job)
	try:
		shut('a/f')
		os.mkdir(os.path.join(job.monitor, 'n'))
		os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'n/z'))
		if beside != 'moved_along':
			# that cannot be read either, so its copy is tried, and what the version before has is recorded for that
			shut('keep/f')
			event = False, 'modify', 'keep/f'
		else:
			os.rename(os.path.join(job.monitor, 'keep'), os.path.join(job.monitor, 'kept'))
			event = True, 'move', 'kept', 'keep'
		batches.batch((True, 'create', 'n'), (True, 'delete', 'a'), event)
	finally:
		batches.stop()
	assert sorted(newest(job).values()).count(BAD) == 2 and newest(job)['n/z/f'] == BAD and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
def test_a_file_whose_own_copy_stands_at_its_name_is_let_alone(job, shut):
	# pin: no row of the change list says that it changed
	write_tree(job.monitor, {'k': 'k', 'f': BAD})
	batches = _Batches(job)
	try:
		shut('f')
		write_tree(job.monitor, {'k': 'k2'})
		batches.batch((False, 'modify', 'f'), (False, 'modify', 'k'))
	finally:
		batches.stop()
	assert newest(job) == {'k': 'k2', 'f': BAD} and [os.path.relpath(path, job.monitor) for _, path in listed_rows(job)] == ['k']


@pytest.mark.unit
@pytest.mark.parametrize('two', ['are_one_file', 'went_and_came'])
def test_one_copy_is_put_back_at_one_name(job, shut, two):
	# pin: two names of one file in a version would change together
	write_tree(job.monitor, {'k': 'k', 'a/f': BAD})
	run_backup(job)
	shut('a/f')
	os.makedirs(os.path.join(job.monitor, 'n/m'))
	os.rename(os.path.join(job.monitor, 'a/f'), os.path.join(job.monitor, 'n/f'))
	os.link(os.path.join(job.monitor, 'n/f'), os.path.join(job.monitor, 'n/m/f'))
	if two == 'went_and_came':
		os.unlink(os.path.join(job.monitor, 'n/f'))
		os.link(os.path.join(job.monitor, 'n/m/f'), os.path.join(job.monitor, 'z'))
	run_backup(job)
	assert sorted(newest(job).values()).count(BAD) == 1 and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
def test_of_two_that_ask_for_one_copy_the_one_whose_path_ends_more_like_it_has_it(job, shut, monkeypatch):
	# FAILS: the one asked first had it, however little of its path the two had in common
	def put(rel, text):
		write_tree(job.monitor, {rel: text})
		os.utime(os.path.join(job.monitor, rel), ns=(SECOND, SECOND))
	put('a/f', 'AAAA')
	# one that no version ever held, of the same name, size and time
	put('x/f', 'XXXX')
	shut('x/f')
	run_backup(job)
	shut('a/f')
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'n/a'))
	real = rv.TreeWriter.last_copies
	# the order in which the copies failed, which is not the walk's to promise: the one with less of the path comes first
	monkeypatch.setattr(rv.TreeWriter, 'last_copies', lambda self, asked, *args: real(self, dict(sorted(asked.items(), key=lambda item: item[0] != 'x/f')), *args))
	run_backup(job)
	assert newest(job) == {'n/a/f': 'AAAA'} and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
def test_two_trees_whose_paths_end_alike_past_eight_names_are_told_apart(job, shut):
	# FAILS where the ends of a path are told apart to eight names alone: two copies of one project, then each file is like both of its copies, and gets neither
	rel = 'src/main/java/org/example/app/core/util/A.java'
	def put(top, text):
		write_tree(job.monitor, {f'{top}/{rel}': text})
		os.utime(os.path.join(job.monitor, top, rel), ns=(SECOND, SECOND))
	put('alpha', 'AAAA')
	put('beta', 'BBBB')
	run_backup(job)
	shut(f'alpha/{rel}', f'beta/{rel}')
	os.mkdir(os.path.join(job.monitor, 'n'))
	for top in ('alpha', 'beta'):
		os.rename(os.path.join(job.monitor, top), os.path.join(job.monitor, 'n', top))
	run_backup(job)
	assert newest(job) == {f'n/alpha/{rel}': 'AAAA', f'n/beta/{rel}': 'BBBB'} and rows_match_vault(job.job_vault) == []


@needs_unreadable
@pytest.mark.unit
@pytest.mark.parametrize('top', ['a0', 'zz'], ids=['sorted before both', 'sorted after both'])
def test_two_copies_that_end_equally_like_a_file_are_neither_its_own(job, shut, top):
	# pin: the two stand on one side of the file's own place among the copies sorted by their ends, and both are looked at
	write_tree(job.monitor, {'k': 'k', 'alpha/p/f': 'AAAA', 'beta/p/f': 'BBBB', f'{top}/p/f': 'CCCC'})
	for rel in ('alpha/p/f', 'beta/p/f', f'{top}/p/f'):
		os.utime(os.path.join(job.monitor, rel), ns=(SECOND, SECOND))
	shut(f'{top}/p/f')
	run_backup(job)
	for rel in ('alpha/p/f', 'beta/p/f'):
		os.unlink(os.path.join(job.monitor, rel))
	run_backup(job)
	assert newest(job) == {'k': 'k'}


@needs_unreadable
@pytest.mark.unit
def test_the_ends_of_deep_paths_take_no_room_of_their_own(job, shut, monkeypatch):
	# pin: each path is one string, so 30 paths of 1,900 names cost about their own length, where a table of all their ends would take 100 MiB
	write_tree(job.monitor, {'k': 'k', 'f': '1234567', 'gone/f': '7654321'})
	for rel in ('f', 'gone/f'):
		os.utime(os.path.join(job.monitor, rel), ns=(SECOND, SECOND))
	shut('f')
	batches, real, peaks = _Batches(job), rv.TreeWriter.last_copies, []
	def last_copies(self, asked, *args):
		if 'f' not in asked:
			return real(self, asked, *args)
		# beside the one file, 30 that lie deep, of its size and time
		asked = {**asked, **{f'{"a/" * 1899}b{n}/f': asked['f'] for n in range(30)}}
		tracemalloc.start()
		try:
			return {rel: found for rel, found in real(self, asked, *args).items() if rel == 'f'}
		finally:
			peaks.append(tracemalloc.get_traced_memory()[1])
			tracemalloc.stop()
	monkeypatch.setattr(rv.TreeWriter, 'last_copies', last_copies)
	try:
		os.unlink(os.path.join(job.monitor, 'gone/f'))
		batches.batch((False, 'attrib', 'f'), (False, 'delete', 'gone/f'))
	finally:
		batches.stop()
	assert peaks and max(peaks) < 16 << 20 and newest(job)['f'] == '7654321', peaks


@pytest.mark.unit
def test_many_files_alike_are_told_apart_in_one_pass(job, shut, monkeypatch):
	# FAILS: each was held against each: 4,000 of them took 9 s of CPU
	count, keys, compared, real, prefix = 300, [], [], rv.names_from_the_end, os.path.commonprefix
	files = {f'a/f{n}': 'as long as the others' for n in range(count)}
	write_tree(job.monitor, {'k': 'k', **files})
	for rel in files:
		os.utime(os.path.join(job.monitor, rel), ns=(SECOND, SECOND))
	run_backup(job)
	shut(*files)
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'n/a'))
	monkeypatch.setattr(rv, 'names_from_the_end', lambda rel: keys.append(rel) or real(rel))
	# (of names, as relpath() asks it of lists)
	monkeypatch.setattr(os.path, 'commonprefix', lambda paths: compared.append(isinstance(paths[0], str)) or prefix(paths))
	run_backup(job)
	# each path is taken apart once, and each file held against the few beside where it would stand
	assert newest(job) == {'k': 'k', **{f'n/{rel}': text for rel, text in files.items()}} and len(keys) <= 3 * count and sum(compared) <= 4 * count


def once_the_copies_ended(monkeypatch, action) -> None:
	'''action() is done as the first copies of the next backup have ended.'''
	real, done = rv.finish_copies, []
	def finishing(pending, *args, **options):
		copies, answer = bool(pending), real(pending, *args, **options)
		if copies and not done:
			done.append(True)
			action()
		return answer
	monkeypatch.setattr(rv, 'finish_copies', finishing)


@pytest.mark.unit
@pytest.mark.parametrize('name', ['is_free', 'is_another_files'])
def test_a_file_that_moves_on_while_its_backup_runs_is_found_by_the_next(job, shut, monkeypatch, name):
	# FAILS: that version had it under neither name, so the next one found no last copy
	moved_into_a_new_folder(job, shut, {'bad': BAD, 'fine': 'fine'}, 'bad')
	def moves_on():
		os.rename(os.path.join(job.monitor, 'n/a/bad'), os.path.join(job.monitor, 'bad.on'))
		if name == 'is_another_files':
			write_tree(job.monitor, {'n/a/bad': 'another one'})
	with monkeypatch.context() as patch:
		once_the_copies_ended(patch, moves_on)
		run_backup(job)
	run_backup(job)
	assert newest(job) == {'k': 'k', 'bad.on': BAD, 'n/a/fine': 'fine', **({} if name == 'is_free' else {'n/a/bad': 'another one'})} and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
def test_a_file_that_can_be_read_again_before_its_backup_ends_has_its_new_copy(job, shut, monkeypatch):
	# pin: the verification copies it, and nothing older goes over that, nor is there a line
	write_tree(job.monitor, {'k': 'k', 'a/bad': BAD})
	batches, at = _Batches(job), os.path.join(job.monitor, 'n/a/bad')
	def written():
		os.chmod(at, 0o644)
		write_tree(job.monitor, {'n/a/bad': 'as it is now'})
	try:
		shut('a/bad')
		os.mkdir(os.path.join(job.monitor, 'n'))
		os.rename(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'n/a'))
		once_the_copies_ended(monkeypatch, written)
		said = _told(monkeypatch)
		batches.batch((True, 'delete', 'a'), (True, 'create', 'n'))
	finally:
		batches.stop()
	assert newest(job) == {'k': 'k', 'n/a/bad': 'as it is now'} and lines(said, 'UNREADABLE') == []


@pytest.mark.unit
@pytest.mark.parametrize('now', ['a_folder', 'behind_a_link'])
def test_no_copy_is_put_back_over_a_folder_or_through_a_link(job, shut, monkeypatch, now):
	# pin: a folder made at its name since, or a link in the place of the folder above it
	write_tree(job.monitor, {'k': 'k', 'a/bad': BAD, 'a/fine': 'fine'})
	batches, at = _Batches(job), os.path.join(job.monitor, 'n/a')
	def changes():
		if now == 'a_folder':
			os.unlink(os.path.join(at, 'bad'))
			write_tree(at, {'bad/in': 'in'})
		else:
			shutil.rmtree(at)
			os.symlink(os.path.join(job.monitor, 'elsewhere'), at)
	try:
		shut('a/bad')
		write_tree(job.monitor, {'elsewhere/x': 'x'})
		os.mkdir(os.path.join(job.monitor, 'n'))
		os.rename(os.path.join(job.monitor, 'a'), at)
		once_the_copies_ended(monkeypatch, changes)
		batches.batch((True, 'delete', 'a'), (True, 'create', 'n'), (True, 'create', 'elsewhere'))
	finally:
		batches.stop()
	assert newest(job) == {'k': 'k', 'elsewhere/x': 'x', **({'n/a/bad/in': 'in', 'n/a/fine': 'fine'} if now == 'a_folder' else {'n/a': '-> ' + os.path.join(job.monitor, 'elsewhere')})}
	assert rows_match_vault(job.job_vault) == []


@pytest.mark.unit
@pytest.mark.parametrize('step', ['the_search', 'the_putting_back'])
def test_a_stop_ends_the_search_or_the_putting_back_and_the_next_start_finishes_it(job, shut, monkeypatch, step):
	# pin: as a stop ends the copies
	tree = {f'bad{n}': f'{BAD}{n}' for n in range(9)}
	moved_into_a_new_folder(job, shut, tree, *tree)
	put, real, entries = [], rv.TreeWriter.give_back, rv.version_entries
	def stopped(*args):
		put.append(args)
		rv.GREEN_LIGHT.clear()
		return real(*args)
	def searched(*args):
		for entry in entries(*args):
			if sys._getframe(1).f_code.co_name == 'last_copies':
				put.append(entry)
				rv.GREEN_LIGHT.clear()
			yield entry
	with monkeypatch.context() as patch:
		patch.setattr(*(rv, 'version_entries', searched) if step == 'the_search' else (rv.TreeWriter, 'give_back', stopped))
		rv.do_backup({}, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='')[1].close()
	rv.GREEN_LIGHT.set()
	assert len(put) == 1 and len(committed_versions(job)) == 1
	run_backup(job)
	assert newest(job) == {'k': 'k', **{f'n/a/{rel}': text for rel, text in tree.items()}}


@pytest.mark.unit
def test_a_copy_made_in_place_of_a_link_says_why_where_it_fails(tmp_path):
	# FAILS: it said Too many links, of a link that was never tried
	with pytest.raises(rv.JobFailure, match=r'cannot be hard linked \(\[Errno 31\] this version holds it at another name\)'):
		rv.link_or_copy(str(tmp_path / 'gone'), str(tmp_path / 'at'), False)


def lists_off(job) -> dict:
	'''{version number: what it holds alone} for each version whose change list is not named with that.'''
	sizes = sizes_by_newest_holder(job.job_vault)
	return {number: sizes[number] for number, version in enumerate(committed_versions(job)) if not os.path.exists(rv.change_list_path(version, *sizes[number]))}


@pytest.mark.unit
@pytest.mark.parametrize('exchange', ['exchange', 'no_exchange'])
@pytest.mark.parametrize('cut', ['at_a_copy', 'after_the_copies'])
def test_a_copy_put_back_after_a_backup_that_failed_is_no_second_name_of_one_file(job, shut, monkeypatch, cut, exchange):
	# FAILS: the attempt that goes on knew nothing of what the failed one recorded, so it took a file for the version before's alone, and linked what the new version already held at another name
	if exchange == 'no_exchange':
		def refused(a, b, flag=rv.RENAME_EXCHANGE):
			raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
		monkeypatch.setattr(rv, 'rename_exchange', refused)
	write_tree(job.monitor, {'a/f': BAD, 'k': 'k'})
	batches = _Batches(job, only_sync_attributes=True)
	try:
		# as cp -a by root, say, of a file that the daemon cannot read
		os.makedirs(os.path.join(job.monitor, 'old'))
		shutil.copy2(os.path.join(job.monitor, 'a/f'), os.path.join(job.monitor, 'old/f'))
		shut('a/f', 'old/f')
		batches.batch((True, 'create', 'old'))
	finally:
		batches.stop()
	once_a_second_turned()
	os.chmod(os.path.join(job.monitor, 'a/f'), 0o600)
	write_tree(job.monitor, {'a/f': 'written', 'k': 'k2'})
	shut('a/f')
	with monkeypatch.context() as patch:
		if cut == 'at_a_copy':
			real = rv.copies_command
			full = ['sh', '-c', 'echo "cp: error writing \'x\': No space left on device" >&2; exit 1']
			patch.setattr(rv, 'copies_command', lambda folder, files: full if any(o.name.endswith('/k') for o in files) else real(folder, files))
		else:
			def fails(*args, **kwargs):
				raise rv.JobFailure('cut')
			patch.setattr(rv, 'tree_totals', fails)
		with pytest.raises(AssertionError):
			_Batches(job, only_sync_attributes=True)
	_Batches(job, only_sync_attributes=True).stop()
	version = committed_versions(job)[-1]
	assert newest(job) == {'a/f': BAD, 'old/f': BAD, 'k': 'k2'} and rows_match_vault(job.job_vault) == [] and lists_off(job) == {}
	assert os.lstat(os.path.join(version, 'a/f')).st_ino != os.lstat(os.path.join(version, 'old/f')).st_ino


@pytest.mark.unit
def test_a_link_left_where_the_file_was_is_not_followed_as_its_copy_is_put_back(job, shut):
	# pin: the file moved and a link to it stands at its old name. What the link leads to is no name of the version before's file, and in the new version it can lead nowhere yet
	write_tree(job.monitor, {'k': 'k', 'a/f': BAD})
	run_backup(job)
	shut('a/f')
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(os.path.join(job.monitor, 'a/f'), os.path.join(job.monitor, 'n/f'))
	os.symlink('../n/f', os.path.join(job.monitor, 'a/f'))
	run_backup(job)
	assert newest(job) == {'k': 'k', 'n/f': BAD, 'a/f': '-> ../n/f'} and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
@pytest.mark.parametrize('links', ['hard_links', 'no_hard_links'])
def test_the_version_before_counts_what_it_alone_holds(job, shut, monkeypatch, links):
	# pin: a file put back is held by both again, and its size is not the version before's alone; without hard links it is
	if links == 'no_hard_links':
		refuse_hard_links(monkeypatch)
	moved_into_a_new_folder(job, shut, {'bad': BAD, 'fine': 'fine'}, 'bad')
	run_backup(job)
	sizes = sizes_by_newest_holder(job.job_vault)
	assert newest(job)['n/a/bad'] == BAD and rows_match_vault(job.job_vault) == []
	assert [os.path.exists(rv.change_list_path(version, *sizes[number])) for number, version in enumerate(committed_versions(job))] == [True, True]


@pytest.mark.unit
def test_a_copy_put_back_where_the_tree_let_it_go_takes_no_room_again(job, shut):
	# pin: by a copy it was right, and a moved folder of large files took its room twice
	moved_into_a_new_folder(job, shut, {'bad': BAD}, 'bad')
	run_backup(job)
	before, newer = committed_versions(job)
	assert os.lstat(os.path.join(newer, 'n/a/bad')).st_ino == os.lstat(os.path.join(before, 'a/bad')).st_ino


@pytest.mark.unit
def test_a_link_whose_text_cannot_be_read_is_left_out_where_it_moved(job, shut, monkeypatch):
	# pin: a file alone is asked for, as only a file counts by its size and its names
	write_tree(job.monitor, {'k': 'k', 'a/fine': 'fine'})
	os.symlink('text', os.path.join(job.monitor, 'a/l'))
	moved_into_a_new_folder(job, shut, {})
	readlink, said = os.readlink, _told(monkeypatch)
	def text(at, *args, **options):
		if at == '' and sys._getframe(1).f_code.co_name == 'copy_link':
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return readlink(at, *args, **options)
	monkeypatch.setattr(os, 'readlink', text)
	run_backup(job)
	assert newest(job) == {'k': 'k', 'n/a/fine': 'fine'} and [line.rsplit('; ', 1)[1] for line in lines(said, 'UNREADABLE')] == ['left out of this version']


@needs_unreadable
@pytest.mark.unit
def test_a_file_opened_on_the_disk_of_a_pool_is_asked_for_too(job, shut, monkeypatch, tmp_path):
	# FAILS: as a file with holes is: the number that it has there was held against the one that the pool gives it
	disk = str(tmp_path / 'disk')
	write_tree(job.monitor, {'k': 'k', 'a/bad': BAD})
	shutil.copytree(job.monitor, disk)
	run_backup(job)
	for top in (job.monitor, disk):
		os.chmod(os.path.join(top, 'a/bad'), 0)
		os.mkdir(os.path.join(top, 'n'))
		os.rename(os.path.join(top, 'a'), os.path.join(top, 'n/a'))
	monkeypatch.setattr(rv, 'read_where', lambda path, st, tell: os.path.join(disk, os.path.relpath(path, job.monitor)))
	run_backup(job)
	assert newest(job) == {'k': 'k', 'n/a/bad': BAD}


@pytest.mark.unit
def test_nothing_is_kept_in_memory_of_what_no_unreadable_file_can_be(job, shut, monkeypatch):
	# pin: a batch can have taken any number of files from their places
	moved_into_a_new_folder(job, shut, {'bad': BAD}, 'bad')
	entries, look, grown = rv.version_entries, rv.lstat_in_version, []
	def many(version, *args):
		yield from entries(version, *args)
		if not sys._getframe(1).f_code.co_name.startswith('last_cop'):
			return
		tracemalloc.start()
		for n in range(20000):
			yield f'gone/one of many files {n}', None
		grown.append(tracemalloc.get_traced_memory()[0])
		tracemalloc.stop()
	monkeypatch.setattr(rv, 'version_entries', many)
	monkeypatch.setattr(rv, 'lstat_in_version', lambda path: SimpleNamespace(st_mode=0o100644, st_ino=0, st_mtime_ns=len(path), st_size=int(path.rsplit(' ', 1)[1])) if '/gone/one of many' in path else look(path))
	run_backup(job)
	assert newest(job)['n/a/bad'] == BAD and grown[0] < 100_000


@pytest.mark.unit
def test_a_disk_of_the_vaults_pool_that_cannot_list_the_version_before_ends_the_attempt(job, shut, monkeypatch):
	# pin: a last copy that the pool does not show is not taken for none, as the version after this one would not be asked for it
	moved_into_a_new_folder(job, shut, {'bad': BAD}, 'bad')
	hand_over, before = rv.hand_over, committed_versions(job)[-1]
	def handed_over(*args, **kwargs):
		writer = hand_over(*args, **kwargs)
		writer.tell = lambda folder, name=None: [(None, OSError(errno.EIO, os.strerror(errno.EIO), folder))] if folder == os.path.join(before, 'a') else []
		return writer
	with monkeypatch.context() as patch:
		patch.setattr(rv, 'hand_over', handed_over)
		with pytest.raises(rv.VersionLookError):
			run_backup(job)
	run_backup(job)
	assert newest(job)['n/a/bad'] == BAD


# on a mergerfs pool

@needs_unreadable
@pytest.mark.unit
@pytest.mark.parametrize('after', ['nothing', 'a_comparison', 'a_start'])
@pytest.mark.parametrize('old, rel, text', [('photos', 'photos/HIDDEN.jpg', 'hidden photo'), ('deep/er', 'deep/er/HIDDEN', 'hidden deep')])
def test_a_rename_that_a_disk_did_not_take_part_in_as_its_files_cannot_be_read(job, pool, old, rel, text, after):
	# FAILS: d2 answers each look, from the kernel's memory, so the rename is followed, and the file that is still at the old name cannot be copied: it is in the new versions under neither
	batches = _Batches(job)
	try:
		for folder, _, names in os.walk(pool.at('d2')):
			for name in names:
				os.chmod(os.path.join(folder, name), 0)
		os.rename(pool.at('d1', old), pool.at('d1', 'q'))
		pool.view()
		batches.batch((True, 'move', 'q', old))
		if after == 'a_comparison':
			batches.batch((False, 'full_scan', None))
		elif after == 'a_start':
			batches.stop()
			batches = _Batches(job)
		assert held(job)[rel] == text
	finally:
		batches.stop()


STEPS = {
	'moved': lambda p: p.mv('deep/er', 'other/er'),
	'compared_too': lambda p: p.mv('deep/er', 'other/er') + [(True, 'scan', 'other')],
	'compared_before': lambda p: [(True, 'scan', 'deep')] + p.mv('deep/er', 'other/er'),
	'and_written': lambda p: p.mv('deep/er', 'other/er') + p.write({'other/er/HIDDEN': 'hidden deep, written again'}, 'd2'),
}


@pytest.mark.unit
@pytest.mark.parametrize('between', ['nothing', 'a_comparison', 'a_start', 'moved_on'])
@pytest.mark.parametrize('step', STEPS)
def test_a_move_right_before_a_disk_fails_is_found_once_the_disk_can_tell(job, pool, step, between):
	# FAILS: what d2 holds stays at its old name while d2 fails. Once it can tell, that name goes, and the new one is looked at by nothing before the next start
	batches = _Batches(job)
	try:
		events = STEPS[step](pool)
		pool.d2_fails()
		if between == 'moved_on':
			events += pool.mv('other/er', 'photos/er')
		batches.batch(*events)
		if between == 'a_comparison':
			batches.batch((False, 'full_scan', None))
		elif between == 'a_start':
			batches.stop()
			batches = _Batches(job)
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job)['deep/er/HIDDEN'] == 'hidden deep'
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k3'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('found_by', ['its_events', 'its_events_beside_another_place', 'its_events_in_a_monitored_folder_written_with_dots', 'a_whole_comparison'])
@pytest.mark.parametrize('then', ['h/in', 'h/new', 'h/s/deeper', 'h/t/new'])
def test_a_file_that_a_folder_took_the_name_of_stays_at_the_next_change_in_that_folder(job, pool, then, found_by):
	# FAILS: only the folder's own making asked the disks of the name, and the next change in it made the folder over the file
	batches = _Batches(job, monitor=os.path.join(job.monitor, '..', os.path.basename(job.monitor)) if found_by.endswith('dots') else None)
	try:
		pool.d2_fails()
		events = pool.write({'h/in': 'in', 'h/s/deeper': 'deeper'})
		if found_by == 'its_events_beside_another_place':
			# one that no version holds, of the same folder
			batches.batch((False, 'create', 'a_file_for_a_moment'), *pool.write({'k': 'k1'}))
		batches.batch(*(events if found_by != 'a_whole_comparison' else [(False, 'full_scan', None)]))
		batches.batch(*pool.write({then: 'later'}))
		assert held(job)['h'] == 'hidden file'
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('bad', ['h', 'photos/HIDDEN.jpg'])
def test_one_entry_that_a_disk_cannot_look_at_has_no_folder_compared_at_each_backup(job, pool, monkeypatch, bad):
	# FAILS: d2 lists the folder and cannot look at the file in it, as with a bad inode, and the pool shows another disk's folder at its name: the folder was compared at each backup for as long as the inode was bad (the whole tree where it is
	# the monitored one), as each disk could list it
	compared, real = [], rv.delta_generate_backup_entries
	def noted(*args, **kwargs):
		compared.append(kwargs.get('scope_rel', ''))
		return real(*args, **kwargs)
	batches = _Batches(job)
	try:
		text = held(job)[bad]
		pool.d2_entry_fails(bad, monkeypatch)
		batches.batch(*pool.write({f'{bad}/in': 'in'}))
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		for text_of_k in ('k2', 'k3', 'k4'):
			batches.batch(*pool.write({'k': text_of_k}))
		assert not compared and held(job)[bad] == text and f'{bad}/in' not in held(job)
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k5'}))
		assert compared == [''] and held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_link_shown_where_a_disk_cannot_look_has_no_whole_comparison_at_each_backup(job, pool, monkeypatch):
	# FAILS: the disks were asked of where the link leads, and each could tell
	compared, real = [], rv.delta_generate_backup_entries
	def noted(*args, **kwargs):
		compared.append(kwargs.get('scope_rel', ''))
		return real(*args, **kwargs)
	batches = _Batches(job)
	try:
		pool.d2_entry_fails('far', monkeypatch)
		batches.batch(*pool.link('far', 'nowhere'))
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		for text in ('k2', 'k3', 'k4'):
			batches.batch(*pool.write({'k': text}))
		assert not compared and held(job)['far/er/HIDDEN'] == 'hidden far'
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_monitored_folder_given_through_a_link_that_a_disk_cannot_list_has_no_whole_comparison_at_each_backup(job, pool, monkeypatch, tmp_path):
	# pin: the link itself is no folder, and each disk can tell of it
	link, compared, real = str(tmp_path / 'link'), [], rv.delta_generate_backup_entries
	os.symlink(job.monitor, link)
	def noted(*args, **kwargs):
		compared.append(kwargs.get('scope_rel', ''))
		return real(*args, **kwargs)
	batches = _Batches(job, monitor=link)
	try:
		pool.d2_fails()
		batches.batch((False, 'full_scan', None))
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		for text in ('k2', 'k3', 'k4'):
			batches.batch(*pool.write({'k': text}))
		assert not compared and held(job)['h'] == 'hidden file'
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k5'}))
		assert compared == [''] and held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('meanwhile', ['a_whole_comparison', 'another_place_can_be_told_of'])
def test_a_new_file_that_a_disk_cannot_tell_of_waits_for_that_disk(job, pool, monkeypatch, meanwhile):
	# FAILS: no comparison meets a file that no version holds and the pool does not show, and each one forgot it, as did another place that could be told of: in no version until the next start
	batches = _Batches(job)
	try:
		events = pool.write({'made/in': 'new'}, 'd2')
		if meanwhile == 'another_place_can_be_told_of':
			events += pool.write({'photos/new.jpg': 'new too'}, 'd2')
			pool.d2_fails()
			batches.batch(*events)
			pool.failing.clear()
		pool.d2_entry_fails('made', monkeypatch)
		batches.batch(*(events if meanwhile == 'a_whole_comparison' else pool.write({'k': 'k2'})))
		assert 'made/in' not in held(job) and ('photos/new.jpg' in held(job)) == (meanwhile != 'a_whole_comparison')
		batches.batch((False, 'full_scan', None) if meanwhile == 'a_whole_comparison' else (False, 'attrib', 'k'))
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k3'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('fails', ['the_disk', 'its_entry', 'its_entry_and_its_folder_is_scanned'])
def test_a_file_that_did_not_open_waits_for_its_disk_where_the_pool_shows_nothing_then(job, pool, monkeypatch, fails):
	# FAILS: the pool shows nothing of what a disk cannot look at, so the file counted as gone at the next look: in no version until the next start
	bad, real = [os.path.join(job.monitor, 'photos/new.jpg')], rv.Opened.__init__
	def opening(self, path, root):
		if path in bad:
			self.fd = None
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		real(self, path, root)
	monkeypatch.setattr(rv.Opened, '__init__', opening)
	batches = _Batches(job)
	try:
		batches.batch(*pool.write({'photos/new.jpg': 'new'}, 'd2'))
		if fails == 'the_disk':
			pool.d2_fails()
		else:
			real_view, at = pool.view, os.path.join(pool.top, 'photos/new.jpg')
			pool.view = lambda: (real_view(), os.path.exists(at) and pool.bad and os.unlink(at))
			pool.d2_entry_fails('photos/new.jpg', monkeypatch)
		batches.batch(*pool.write({'k': 'k2'}), *([(True, 'scan', 'photos')] if fails.endswith('scanned') else []))
		pool.d2_is_back()
		bad.clear()
		batches.batch(*pool.write({'k': 'k3'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('kind', ['file', 'file_in_its_copy', 'link'])
def test_a_new_entry_whose_disk_fails_as_its_folder_is_walked_or_as_it_is_copied(job, pool, monkeypatch, kind):
	# FAILS: a file between its listing and its look, or while cp reads it, or a link between its opening and its text: gone, with no line
	said, real_walk, readlink, finish = _told(monkeypatch), rv.iter_tree_entries, os.readlink, rv.finish_copies
	def finishing(pending, *args, **options):
		if any(copy.source_path.endswith('new.jpg') for copy in pending) and kind == 'file_in_its_copy':
			pool.d2_fails()
		return finish(pending, *args, **options)
	def walked(*args, **kwargs):
		for path, rel, is_dir in real_walk(*args, **kwargs):
			if rel == 'n/new.jpg' and kind == 'file':
				pool.d2_fails()
			yield path, rel, is_dir
	def text(at, *args, **options):
		if at == '' and rv.sys._getframe(1).f_code.co_name == 'copy_link':
			pool.d2_fails()
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return readlink(at, *args, **options)
	batches = _Batches(job)
	try:
		events = pool.write({'n/shown': 'shown'})
		if kind != 'link':
			pool.write({'n/new.jpg': 'new'}, 'd2')
		else:
			os.makedirs(pool.at('d2', 'n'))
			os.symlink('new', pool.at('d2', 'n/new.jpg'))
			pool.view()
		with monkeypatch.context() as patch:
			patch.setattr(rv, 'iter_tree_entries', walked)
			patch.setattr(os, 'readlink', text)
			patch.setattr(rv, 'finish_copies', finishing)
			if kind == 'file_in_its_copy':
				cp_that_says(patch, {'new.jpg': f'cp: error reading {{source}}: {os.strerror(errno.EIO)}'})
			batches.batch(*events[:1])
		assert any('n/new.jpg: ' in line for line in lines(said, 'UNREADABLE')) and 'n/new.jpg' not in held(job)
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_that_fails_as_a_first_version_copies_is_told_of_and_backed_up_once_it_can_tell(job, pool, monkeypatch):
	# FAILS: the pool says that nothing is there, so the file counted as one that went: in no version until the next start, with no line that names the disk's error
	said, real, once = _told(monkeypatch), rv.copy_entry, []
	def copying(source, *args, **kwargs):
		if source.endswith('photos/HIDDEN.jpg') and not once:
			once.append(source)
			pool.failing[pool.at('d2')] = errno.EIO, True, False
			os.unlink(source)
		return real(source, *args, **kwargs)
	monkeypatch.setattr(rv, 'copy_entry', copying)
	batches = _Batches(job)
	try:
		assert 'photos/HIDDEN.jpg' not in held(job) and [line.split(': ', 1) for line in lines(said, 'UNREADABLE')] == [[once[0], 'Input/output error; left out of this version']]
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_new_file_whose_disk_fails_before_its_backup_is_backed_up_once_it_can_tell(job, pool, monkeypatch):
	# FAILS: as above, of a later version
	said = _told(monkeypatch)
	batches = _Batches(job)
	try:
		events = pool.write({'photos/new.jpg': 'new'}, 'd2')
		pool.d2_fails()
		batches.batch(*events)
		assert any('photos/new.jpg: ' in line for line in lines(said, 'UNREADABLE'))
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
def test_files_that_live_for_a_moment_are_no_places_to_ask_a_failing_disk_of(job, pool, monkeypatch):
	# pin: with d2 out nothing tells whether it holds them, so each was asked of the disks at every backup from then on, for as long as d2 failed
	asked, real = [], rv.disks_tell
	def telling(folder, *args, **kwargs):
		asked.append(folder)
		return real(folder, *args, **kwargs)
	monkeypatch.setattr(rv, 'disks_tell', telling)
	batches = _Batches(job)
	try:
		pool.d2_fails()
		for n in range(3):
			batches.batch(*pool.write({'k': f'k{n}'}), *((False, 'create', f'photos/tmp{n}.{i}') for i in range(50)))
		asked.clear()
		batches.batch(*pool.write({'k': 'one more'}))
		assert len(asked) == 1
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_file_that_reads_again_is_backed_up_while_another_disk_of_the_pool_is_out(job, pool, monkeypatch):
	# FAILS: no disk could tell of its name, so it was looked at and not compared for as long as the other disk was out
	bad, real = [], rv.Opened.__init__
	def opening(self, path, root):
		if path in bad:
			self.fd = None
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		real(self, path, root)
	monkeypatch.setattr(rv.Opened, '__init__', opening)
	batches = _Batches(job)
	try:
		pool.d2_fails()
		bad.append(os.path.join(job.monitor, 'photos/a.jpg'))
		batches.batch(*pool.write({'photos/a.jpg': 'a, changed, and longer'}))
		assert held(job)['photos/a.jpg'] == 'a'
		bad.clear()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job)['photos/a.jpg'] == 'a, changed, and longer'
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_file_that_the_pool_hides_after_it_could_not_be_read_waits_for_its_disk(job, pool, monkeypatch):
	# pin: kept among what is asked of the pool, it was forgotten once the disk could tell that nothing is there, and what went from that disk meanwhile stayed
	bad, real = [], rv.Opened.__init__
	def opening(self, path, root):
		if path in bad:
			self.fd = None
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		real(self, path, root)
	monkeypatch.setattr(rv.Opened, '__init__', opening)
	batches = _Batches(job)
	try:
		bad.append(os.path.join(job.monitor, 'photos/HIDDEN.jpg'))
		batches.batch(*pool.write({'photos/HIDDEN.jpg': 'hidden photo, written to'}, 'd2'))
		bad.clear()
		pool.d2_fails()
		batches.batch(*pool.write({'k': 'k2'}))
		assert held(job)['photos/HIDDEN.jpg'] == 'hidden photo'
		# removed on the disk itself while it was out, which no event tells
		os.unlink(pool.at('d2', 'photos/HIDDEN.jpg'))
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k3'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


def cannot_list(pool, monkeypatch, folder) -> list:
	'''From here on d2 fails the listing of its folder and answers a look at a name in it, until the list returned is cleared.'''
	real, place, on = os.scandir, pool.at('d2', folder), [True]
	def scandir(path='.'):
		if on and not isinstance(path, int) and os.fspath(path) == place:
			raise OSError(errno.EIO, os.strerror(errno.EIO), place)
		return real(path)
	monkeypatch.setattr(os, 'scandir', scandir)
	return on


@pytest.mark.unit
@pytest.mark.parametrize('via', ['a_start', 'a_whole_comparison'])
def test_a_name_that_changed_its_kind_in_a_folder_that_a_disk_cannot_list_has_no_whole_comparison_at_each_backup(job, pool, monkeypatch, via):
	# FAILS: the name in the folder was asked of the disks by itself, which each answers, and the whole tree was compared at every backup, to keep it again
	pool.write({'d/h/in': 'in', 'd/other': 'o'})
	os.makedirs(pool.at('d2', 'd'))
	pool.view()
	compared, real = [], rv.delta_generate_backup_entries
	def noted(*args, **kwargs):
		compared.append(kwargs.get('scope_rel', ''))
		return real(*args, **kwargs)
	batches = _Batches(job)
	try:
		# as while reverberator is down: the folder d/h is a file now, and no event says so
		shutil.rmtree(pool.at('d1', 'd/h'))
		write_tree(pool.at('d1'), {'d/h': 'a file now'})
		pool.view()
		on = cannot_list(pool, monkeypatch, 'd')
		if via == 'a_start':
			batches.stop()
			batches = _Batches(job)
		else:
			batches.batch((False, 'full_scan', None))
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		for text in ('k2', 'k3', 'k4'):
			batches.batch(*pool.write({'k': text}))
		assert not compared and held(job)['d/h/in'] == 'in'
		on.clear()
		batches.batch(*pool.write({'k': 'k5'}))
		assert compared == [''] and held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_that_is_out_is_asked_of_the_outermost_place_alone(job, pool, monkeypatch):
	# FAILS: each place below one that waits was asked at every backup, and each look can take a failing disk seconds
	pool.write({f'p/f{n}/one': 'one' for n in range(20)})
	pool.write({**{f'p/f{n}/two': 'two' for n in range(20)}, 'only': 'x'}, 'd2')
	asked, real = [], rv.disks_tell
	def telling(folder, *args, **kwargs):
		asked.append(folder)
		return real(folder, *args, **kwargs)
	monkeypatch.setattr(rv, 'disks_tell', telling)
	batches = _Batches(job)
	try:
		pool.d2_fails()
		batches.batch((False, 'full_scan', None))
		asked.clear()
		batches.batch(*pool.write({'k': 'k2'}))
		# of the monitored folder, at whose top something is missing: its listing, and its name in the folder above
		assert len(asked) <= 2
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k3'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@needs_unreadable
@pytest.mark.unit
def test_a_place_that_a_look_is_refused_at_waits(tmp_path):
	# pin: told again, it had the whole tree compared at every backup, and taken out of what reads it was never looked at again
	inside = str(tmp_path / 'closed' / 'in')
	os.makedirs(inside)
	os.chmod(tmp_path / 'closed', 0)
	try:
		assert rv.told_again({'k': inside}, str(tmp_path), lambda folder, name=None: [], set()) == []
		unread = {str(tmp_path / 'closed'): {inside}}
		rv.drop_compared(unread, str(tmp_path), ['closed/'])
		assert unread == {str(tmp_path / 'closed'): {inside}}
	finally:
		os.chmod(tmp_path / 'closed', 0o700)


@pytest.mark.unit
def test_a_place_that_the_pool_cannot_look_at_waits(tmp_path, monkeypatch):
	# pin: told again where each disk can tell and the pool cannot read, it had the whole tree compared at every backup
	place, real = str(tmp_path / 'in'), os.lstat
	def lstat(path, *args, **kwargs):
		if path == place:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	assert rv.told_again({'k': place}, str(tmp_path), lambda folder, name=None: [], set()) == []


@pytest.mark.unit
def test_a_place_that_a_disk_could_not_tell_of_is_not_looked_at_through_a_link(job, pool, tmp_path, monkeypatch):
	# FAILS where such a place is looked at by its path, through a link that stands in the place of a folder above it
	elsewhere = str(tmp_path / 'elsewhere')
	write_tree(elsewhere, {'er/x': 'x'})
	listed, real = [], os.scandir
	def scandir(at='.'):
		path = os.readlink(f'/proc/self/fd/{at}') if isinstance(at, int) else os.path.realpath(at)
		if path.startswith(elsewhere):
			listed.append(path)
		return real(at)
	batches = _Batches(job)
	try:
		pool.d2_entry_fails('deep/er', monkeypatch)
		batches.batch((True, 'scan', 'deep'))
		pool.d2_is_back()
		events = pool.mv('deep', 'x') + pool.link('deep', elsewhere)
		monkeypatch.setattr(os, 'scandir', scandir)
		batches.batch(*events)
		for text in ('k2', 'k3'):
			batches.batch(*pool.write({'k': text}))
	finally:
		batches.stop()
	assert listed == [] and held(job)['x/er/HIDDEN'] == 'hidden deep' and held(job)['deep'] == '-> ' + elsewhere


# whether an entry is gone

@pytest.mark.unit
@pytest.mark.parametrize('held_before', [True, False])
def test_a_link_whose_text_and_path_do_not_answer_is_looked_at_again(job, monkeypatch, held_before):
	# FAILS: told once, and left until the link changes or a start
	path, bad = os.path.join(job.monitor, 'l'), []
	write_tree(job.monitor, {'k': 'k'})
	if held_before:
		os.symlink('old', path)
	batches = _Batches(job)
	readlink, lstat = os.readlink, os.lstat
	def text(at, *rest, **options):
		if bad and at == '' and rv.sys._getframe(1).f_code.co_name == 'copy_link':
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return readlink(at, *rest, **options)
	def look(at, *rest, **options):
		if bad and at == path and {rv.sys._getframe(depth).f_code.co_name for depth in (2, 3)} & {'copy_link', 'finish_copies'}:
			raise OSError(errno.EIO, os.strerror(errno.EIO), at)
		return lstat(at, *rest, **options)
	monkeypatch.setattr(os, 'readlink', text)
	monkeypatch.setattr(os, 'lstat', look)
	try:
		os.symlink('new', path + '.new')
		os.replace(path + '.new', path)
		bad.append(True)
		batches.batch((False, 'create', 'l'), (False, 'modify', 'k'))
		bad.clear()
		write_tree(job.monitor, {'k': 'k2'})
		batches.batch((False, 'modify', 'k'))
		assert held(job)['l'] == '-> new'
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_file_that_another_machine_replaced_as_it_was_copied_is_looked_at_again(job, monkeypatch):
	# FAILS: no event tells of the new one, so the old copy stayed until the next start, with no line
	path = os.path.join(job.monitor, 'f')
	write_tree(job.monitor, {'k': 'k', 'f': 'old'})
	batches, finish, done = _Batches(job), rv.finish_copies, []
	def finishing(pending, *rest, **options):
		if any(copy.source_path == path for copy in pending) and not done:
			done.append(path)
			write_tree(job.monitor, {'f.new': 'of the other machine'})
			os.replace(path + '.new', path)
		return finish(pending, *rest, **options)
	try:
		write_tree(job.monitor, {'f': 'changed'})
		with monkeypatch.context() as patch:
			patch.setattr(rv, 'finish_copies', finishing)
			cp_that_says(patch, {'f': f'cp: cannot stat {{source}}: {os.strerror(errno.ESTALE)}'})
			batches.batch((False, 'modify', 'f'))
		write_tree(job.monitor, {'k': 'k2'})
		batches.batch((False, 'modify', 'k'))
		assert held(job) == {'k': 'k2', 'f': 'of the other machine'}
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('at', ['the_open_of_a_file', 'the_text_of_a_link'])
def test_an_entry_replaced_as_it_is_opened_or_read_has_no_line_and_is_looked_at_again(job, monkeypatch, at):
	# FAILS: as above. Its line would be an alarm at each git or editor that removes and makes a file anew
	path, opened, readlink = os.path.join(job.monitor, 'f'), rv.Opened.__init__, os.readlink
	write_tree(job.monitor, {'k': 'k', 'z': 'z'})
	batches, once = _Batches(job), []
	def opening(self, name, root):
		if name == path and at == 'the_open_of_a_file' and not once:
			once.append(name)
			self.fd = None
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)
		opened(self, name, root)
	def text(name, *args, **options):
		if name == '' and not once and rv.sys._getframe(1).f_code.co_name == 'copy_link':
			os.symlink('anew', path + '.new')
			os.replace(path + '.new', path)
			once.append(name)
			raise OSError(errno.ESTALE, os.strerror(errno.ESTALE))
		return readlink(name, *args, **options)
	try:
		monkeypatch.setattr(rv.Opened, '__init__', opening)
		monkeypatch.setattr(os, 'readlink', text)
		said = _told(monkeypatch)
		os.symlink('new', path) if at == 'the_text_of_a_link' else write_tree(job.monitor, {'f': 'new'})
		# a comparison's, whose copies no other one follows
		batches.batch((False, 'full_scan', None))
		assert once and lines(said, 'UNREADABLE') == [] and 'f' not in held(job)
		batches.batch((False, 'attrib', 'k'))
		assert held(job)['f'] == ('-> anew' if at == 'the_text_of_a_link' else 'new')
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('code', [errno.EBADF, errno.ESTALE], ids=['EBADF', 'ESTALE'])
def test_a_folder_that_an_rm_takes_as_the_walk_opens_it_is_no_error(job, monkeypatch, capsys, code):
	# FAILS: "Error scanning ..." and an UNREADABLE line, as a pool or a share answers the open of a folder that went with another error than ENOENT
	write_tree(job.monitor, {'k': 'k', 'd/e/f': 'f'})
	batches, folder = _Batches(job), os.path.join(job.monitor, 'd/e')
	def gone():
		shutil.rmtree(folder, ignore_errors=True)
		raise OSError(code, os.strerror(code), folder)
	try:
		on_folder_open(monkeypatch, folder, gone)
		capsys.readouterr()
		batches.batch((False, 'full_scan', None))
		out = capsys.readouterr().out
		assert 'Error scanning' not in out and 'UNREADABLE' not in out
	finally:
		batches.stop()


@needs_unreadable
@pytest.mark.unit
@pytest.mark.parametrize('how', ['the_folder', 'the_file'])
def test_a_plain_rename_says_that_the_last_copy_stays(job, monkeypatch, shut, how):
	# FAILS where a copy at a name that the version before had nothing at was taken for a cut backup's: "which may be damaged", at each rename of a file that has been unreadable for long
	write_tree(job.monitor, {'k': 'k', 'box/bad': BAD, 'box/own': 'own'})
	batches = _Batches(job)
	try:
		shut('box/bad')
		batches.batch((False, 'attrib', 'box/bad'))
		said = _told(monkeypatch)
		old, new, at = ('box', 'box2', 'box2/bad') if how == 'the_folder' else ('box/bad', 'box/bad2', 'box/bad2')
		os.rename(os.path.join(job.monitor, old), os.path.join(job.monitor, new))
		batches.batch((how == 'the_folder', 'move', new, old))
	finally:
		batches.stop()
	assert newest(job)[at] == BAD and [line.rsplit('; ', 1)[1] for line in lines(said, 'UNREADABLE')] == ['keeping its last backed-up copy']


@needs_unreadable
@pytest.mark.unit
@pytest.mark.parametrize('bad, good', [('Report', 'report'), ('report', 'Report')])
def test_a_last_copy_is_not_put_over_another_file_whose_name_the_vault_takes_for_its_own(job, shut, monkeypatch, bad, good):
	# FAILS: on a vault that takes upper and lower case for one, the last copy of one name went over the contents of the other one, which reads: they were in no version, with no line
	Folding(monkeypatch, os.path.realpath(job.job_vault), 'casefold')
	write_tree(job.monitor, {f'd/{bad}': BAD, 'k': 'k'})
	_Batches(job).stop()
	shut(f'd/{bad}')
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e'))
	write_tree(job.monitor, {f'e/{good}': OTHER})
	said = _told(monkeypatch)
	for _ in range(2):
		_Batches(job).stop()
		assert newest(job) == {'k': 'k', f'e/{good}': OTHER} and rows_match_vault(job.job_vault) == []
	assert any(f'e/{bad}' in line for line in said), said


@needs_unreadable
@pytest.mark.unit
@pytest.mark.parametrize('leads', ['d', 'nowhere'])
def test_a_last_copy_put_back_in_a_folder_that_was_a_link_before(job, shut, leads):
	# FAILS where what the version before has at that name is asked for through the link
	write_tree(job.monitor, {'x/f': BAD, 'k': 'k'})
	os.symlink(leads, os.path.join(job.monitor, 'd'))
	_Batches(job).stop()
	shut('x/f')
	os.unlink(os.path.join(job.monitor, 'd'))
	os.mkdir(os.path.join(job.monitor, 'd'))
	os.rename(os.path.join(job.monitor, 'x/f'), os.path.join(job.monitor, 'd/f'))
	_Batches(job).stop()
	assert newest(job) == {'k': 'k', 'd/f': BAD} and rows_match_vault(job.job_vault) == []


@needs_unreadable
@pytest.mark.unit
def test_the_name_at_a_files_place_is_asked_for_through_real_folders(job, shut, monkeypatch):
	# FAILS where what stands at a file's place in the version is asked for through a link that has come in the place of a folder above it, on a vault that takes two names for one
	Folding(monkeypatch, os.path.realpath(job.job_vault), 'casefold')
	write_tree(job.monitor, {'d/sub/f': BAD, 'd/own': 'own', 'k': 'k'})
	batches, at, real = _Batches(job), os.path.join(job.monitor, 'd'), rv.compare_scopes
	def turned(*args, **kwargs):
		# the replay's verification alone names the rows that it trusts: d is a link to itself from here on
		if kwargs.get('trusted') and not os.path.islink(at):
			os.rename(at, os.path.join(job.monitor, 'aside'))
			os.symlink('d', at)
		return real(*args, **kwargs)
	try:
		shut('d/sub/f')
		monkeypatch.setattr(rv, 'compare_scopes', turned)
		write_tree(job.monitor, {'d/own': 'own 2', 'k': 'k2'})
		batches.batch((False, 'modify', 'k'), (False, 'modify', 'd/own'), (False, 'attrib', 'd/sub/f'), (True, 'attrib', 'd'))
	finally:
		batches.stop()
	assert newest(job)['k'] == 'k2' and rows_match_vault(job.job_vault) == []


@pytest.mark.unit
def test_a_last_copy_is_of_a_file_of_the_same_owner(monkeypatch, tmp_path):
	# pin: where the daemon is root, whose copies have their owners; another daemon's copies are all its own
	(tmp_path / 'f').write_text('f')
	st = os.lstat(tmp_path / 'f')
	another = os.stat_result([*st[:4], st.st_uid + 1, *st[5:]], {'st_mtime_ns': st.st_mtime_ns})
	told = lambda st: rv.TreeWriter.told_by(SimpleNamespace(manifest=SimpleNamespace(time_unit=1)), st)
	for root in (True, False):
		monkeypatch.setattr(os, 'geteuid', lambda: 0 if root else 1000)
		assert (told(st) != told(another)) == root


@pytest.mark.unit
def test_many_files_that_the_pool_does_not_show_are_one_cause(job, pool, monkeypatch):
	# FAILS where each of them, as the word of the disk that holds it names it, was a cause of its own: 30 alerts at once
	batches = _Batches(job)
	try:
		said = _told(monkeypatch)
		events = pool.write({'k': 'k1'})
		names = [f'new{n}' for n in range(30)]
		# on the disk, and not shown by the pool
		write_tree(pool.at('d1'), {name: name for name in names})
		batches.batch(*events, *((False, 'create', name) for name in names))
	finally:
		batches.stop()
	told = lines(said, 'UNREADABLE')
	assert len(told) == rv.RESTORE_SUMMARY_LINES + 1 and '10 more entries' in told[-1], told
