'''
The watcher's walk on a mergerfs pool. mergerfs lists a folder that one of its disks cannot list by the other disks alone, with no error (tests/test_pool_short_listing.py),
so a walk for watches at that moment does not meet a folder that only that disk holds, and nothing says so: unwatched, its changes raise no event, and a file moved into it is
its delete alone. So the walk asks each disk for the folders it holds, once it ended.

On the stand-in pool, whose view stays whole here: a folder taken out of the view and made again raises its create, which a real pool does not send.
'''
import errno
import os
import shutil
import threading
import time

import pytest

import reverberator as rv
from tests import test_pool_short_listing as short_listing
from tests.harness import committed_versions, on_folder_open, run_backup, seed_monitor, wait_until
from tests.test_inner_mounts import _AnInnerPoolsWatcher, _InnerWatches
from tests.test_inotify import _a_supervised_job, _appended, _consume_batch, _in_one_read, _ready_watch, _refusing, _unwatched, _wait_watch_ready, _walks, _watcher_lines
from tests.test_io_errors import _read

LINE = 'Not watching every folder in '


class Pool(short_listing.Disks):
	'''
	A pool of d1 and d2 whose view is left alone. short: the paths that no walk of the pool gives, nor what is in them, and that a look through the pool finds nothing at;
	with once, until the first walk that passed them by ended.
	'''
	def __init__(self, fake_pool, folder, monkeypatch, *names):
		super().__init__(fake_pool, folder, monkeypatch, *names)
		self.short, self.once = set(), False
		real_walk, real_lexists = rv.iter_tree_entries, os.path.lexists
		def hidden(path):
			return any((path.rstrip('/') + '/').startswith(short + '/') for short in self.short)
		def walk(path, *args, **kwargs):
			passed = False
			for entry in real_walk(path, *args, **kwargs):
				if hidden(entry[0]):
					passed = True
				else:
					yield entry
			if passed and self.once:
				self.short.clear()
		monkeypatch.setattr(rv, 'iter_tree_entries', walk)
		monkeypatch.setattr(os.path, 'lexists', lambda path: real_lexists(path) and not hidden(os.fsdecode(path)))

	def miss(self, disk, rel, folder, once=False):
		'''The pool shows no folder at rel/folder, which disk alone holds: once, as one read of it failed; else as long as it cannot list rel, which well() ends.'''
		self.once = once
		self.short.add(os.path.join(self.top, rel, folder) if rel else os.path.join(self.top, folder))
		if not once:
			self.failing[self.at(disk, rel)] = errno.EIO, False, False

	def well(self):
		self.failing.clear()
		self.short.clear()

	def rename(self, disk, rel, to):
		'''mv rel to through the pool: what it shows and what the disk holds.'''
		for top in (self.at(disk), self.top):
			if os.path.lexists(os.path.join(top, rel)):
				os.makedirs(os.path.dirname(os.path.join(top, to)), exist_ok=True)
				os.rename(os.path.join(top, rel), os.path.join(top, to))


@pytest.fixture
def pool(job, fake_pool, monkeypatch, poll_fast):
	'''The monitored folder on a pool: only_here/deep on d1 alone, other on d2 alone, photos on both.'''
	disks = Pool(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
	disks.put('d1', {'photos/a1': 'the only copy of a1', 'only_here/deep/f': 'f'})
	disks.put('d2', {'photos/b1': 'b1', 'other/keep': 'kept'})
	return disks


def write(job, rel, text):
	with open(os.path.join(job.monitor, rel), 'w') as f:
		f.write(text)


def another_version(job, text):
	'''A change elsewhere, and the version it makes; what the batch's take had the watcher queue is compared by then.'''
	before = committed_versions(job)[-1]
	write(job, 'other/keep', text)
	wait_until(lambda: committed_versions(job)[-1] != before, message='no version of a change elsewhere')
	time.sleep(1)


def reads(job, rel):
	'''What the newest version holds at rel, or None.'''
	newest = committed_versions(job)[-1]
	return _read(newest, rel) if os.path.exists(os.path.join(newest, rel)) else None


@pytest.mark.inotify
@pytest.mark.parametrize('missed', ['once', 'until_a_later_batch'])
def test_a_change_in_a_folder_the_walk_missed_is_in_the_next_version(job, pool, monkeypatch, missed):
	# FAILS: only_here/ has no watch, so the change and the new file raise no event, and no version has them until a restart. Missed once, the
	# walk that sets the watches alone came short (the start's comparison finds nothing amiss, so no line comes on the base, ever); or d1
	# cannot list the monitored folder at the start, and can by the batch before the changes, at whose take the watcher looks again
	run_backup(job)
	pool.miss('d1', '', 'only_here', once=missed == 'once')
	unwatched = _unwatched(monkeypatch)
	with _a_supervised_job(job, monkeypatch) as run:
		if missed != 'once':
			pool.well()
			another_version(job, 'one')
		write(job, 'only_here/deep/f', 'changed')
		write(job, 'only_here/new', 'new')
		wait_until(lambda: (reads(job, 'only_here/deep/f'), reads(job, 'only_here/new')) == ('changed', 'new'), message='the changes in only_here are in no version')
		assert len(run.watcher_said(LINE)) == (missed != 'once')
		wait_until(lambda: not unwatched(), message='a folder is still taken for unwatched')


@pytest.mark.inotify
@pytest.mark.parametrize('missed', ['once', 'until_a_later_batch'])
def test_a_file_moved_into_a_folder_the_walk_missed_keeps_a_copy(job, pool, monkeypatch, missed):
	# FAILS: the move is the delete of photos/a1 alone, and two versions later, with two kept, the vault holds no copy of a1, though the monitored
	# folder has it at only_here/a1
	run_backup(job)
	real = rv.backuper
	monkeypatch.setattr(rv, 'backuper', lambda *args, **kwargs: real(*args[:9], 2, *args[10:], **kwargs))
	pool.miss('d1', '', 'only_here', once=missed == 'once')
	with _a_supervised_job(job, monkeypatch):
		if missed != 'once':
			pool.well()
			another_version(job, 'one')
		pool.rename('d1', 'photos/a1', 'only_here/a1')
		wait_until(lambda: reads(job, 'photos/a1') is None, message='the move out of photos made no version')
		another_version(job, 'two')
		another_version(job, 'three')
	assert len(committed_versions(job)) == 2 and reads(job, 'only_here/a1') == 'the only copy of a1'


@pytest.mark.inotify
def test_while_the_disk_fails_the_folder_is_looked_at_and_not_walked(job, pool, monkeypatch):
	# FAILS: nothing says that only_here has no watch. d1 fails through two batches: one line, the start's;
	# each take asks it for the monitored folder alone, and walks nothing; the folder stays unwatched. Once it lists, the next take walks the
	# folder once and has it compared once; after that a take asks nothing
	run_backup(job)
	pool.miss('d1', '', 'only_here')
	walks = _walks(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _a_supervised_job(job, monkeypatch) as run:
		for text in ('one', 'two'):
			another_version(job, text)
		assert run.watcher_said(LINE) == [f'{LINE}{job.monitor}: [Errno 5] Input/output error: {pool.at("d1")!r}; looked at again at each backup']
		assert walks == [job.monitor] and unwatched() and run.queued('full_scan') == []
		pool.well()
		another_version(job, 'three')
		wait_until(lambda: run.queued('full_scan') == [job.monitor], message='the tree is not walked again once the disk lists')
		assert walks == [job.monitor] * 2
		pool.listed.clear()
		another_version(job, 'four')
		assert walks == [job.monitor] * 2 and run.queued('full_scan') == [job.monitor] and pool.listed == []
		assert len(run.watcher_said(LINE)) == 1 and not unwatched()


@pytest.mark.inotify
@pytest.mark.parametrize('of', ['one_folder', 'one_folder_on_both_disks', 'every_folder'])
def test_a_disk_that_fails_is_asked_no_further_than_where_it_fails(job, pool, monkeypatch, of):
	# FAILS: no line. A disk whose every read fails is one line and one question, not one for each folder of the tree; the other disk is asked for what it holds. A folder has one line, whichever of its disks fail
	failed = '' if of == 'every_folder' else 'photos'
	for disk in ('d1', 'd2') if of == 'one_folder_on_both_disks' else ('d1',):
		pool.failing[pool.at(disk, failed)] = errno.EIO, True, False
	lines = _watcher_lines(monkeypatch)
	pool.listed.clear()
	with _ready_watch(job) as (to_process, _, _):
		pass
	assert [line for line, _ in lines if line.startswith(LINE)] == [f'{LINE}{os.path.join(job.monitor, failed).rstrip("/")}: [Errno 5] Input/output error: {pool.at("d1", failed)!r}; looked at again at each backup']
	assert {place for place in pool.listed if place.startswith(pool.at('d2'))} == {pool.at('d2', rel) for rel in ('', 'other', 'photos')}
	assert not [place for place in pool.listed if of == 'every_folder' and place.startswith(pool.at('d1') + '/')]


@pytest.mark.inotify
def test_what_a_disk_cannot_list_yet_as_it_answers_again_is_said_then(job, pool, monkeypatch):
	# FAILS: no line. d1 cannot list the monitored folder at the start; a take later it can, but not photos: the walk of that take asks as the start's does
	pool.miss('d1', '', 'only_here')
	lines, appended = _watcher_lines(monkeypatch), _appended(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		pool.well()
		pool.failing[pool.at('d1', 'photos')] = errno.EIO, False, False
		write(job, 'other/keep', 'one')
		_consume_batch(to_process, lock, flag)
		wait_until(lambda: ('full_scan', job.monitor) in appended, message='the walk was not made again')
		assert [line for line, _ in lines if line.startswith(LINE)][1:] == [f'{LINE}{job.monitor}/photos: [Errno 5] Input/output error: {pool.at("d1", "photos")!r}; looked at again at each backup']
		assert unwatched()


@pytest.mark.inotify
def test_a_folder_the_pool_lists_and_cannot_open_is_said_once(job, pool, monkeypatch):
	# pin: photos is unwatched by the walk's own error, and is not walked a second time as one it did not give
	def fail():
		raise OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(job.monitor, 'photos'))
	on_folder_open(monkeypatch, os.path.join(job.monitor, 'photos'), fail)
	lines, walks = _watcher_lines(monkeypatch), _walks(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job) as (to_process, _, _):
		assert walks == [job.monitor] and unwatched()
	assert len([line for line, _ in lines if line.startswith('Not watching')]) == 1


@pytest.mark.inotify
def test_what_a_start_asks_of_each_disk(job, pool, monkeypatch):
	# FAILS: nothing is asked. Each disk is asked once for each folder it holds, and for no other; what is made, renamed or removed after it asks nothing; and a folder
	# moved in from outside asks each disk for itself, and for what it holds in it
	pool.listed.clear()
	with _ready_watch(job) as (to_process, lock, flag):
		assert sorted(pool.listed) == sorted([pool.at('d1', rel) for rel in ('', 'only_here', 'only_here/deep', 'photos')] + [pool.at('d2', rel) for rel in ('', 'other', 'photos')])
		pool.listed.clear()
		for made in ('new', 'new/er'):
			os.makedirs(os.path.join(job.monitor, made))
			_wait_watch_ready(job, to_process, lock)
		os.rename(os.path.join(job.monitor, 'other'), os.path.join(job.monitor, 'others'))
		shutil.rmtree(os.path.join(job.monitor, 'new/er'))
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		_wait_watch_ready(job, to_process, lock)
		assert pool.listed == []
		os.makedirs(pool.at('d1', 'came/in'))
		os.makedirs(os.path.join(job.root, 'came/in'))
		os.rename(os.path.join(job.root, 'came'), os.path.join(job.monitor, 'came'))
		_wait_watch_ready(job, to_process, lock)
		assert sorted(pool.listed) == sorted([pool.at('d1', 'came'), pool.at('d1', 'came/in'), pool.at('d2', 'came')])


@pytest.mark.inotify
@pytest.mark.parametrize('where', ['in_a_plain_folder', 'below_a_disk_of_the_pool'])
def test_a_start_asks_the_disks_of_a_pool_inside_the_monitored_folder(job, fake_pool, monkeypatch, poll_fast, where):
	# FAILS: nothing is asked. The inner pool's own disks are asked for what is below its folder, once each, and a folder that one of them cannot list is said by its path there
	if where == 'below_a_disk_of_the_pool':
		outer = Pool(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
		mounted = outer.at('d1', 'inner')
	else:
		mounted = os.path.join(job.monitor, 'inner')
	pool = Pool(fake_pool, mounted, monkeypatch, 'i1', 'i2')
	pool.put('i1', {'x/deep/f': 'f'})
	pool.put('i2', {'x/g': 'g'})
	if where == 'below_a_disk_of_the_pool':
		outer.show('d1')
	pool.failing[pool.at('i1', 'x')] = errno.EIO, False, False
	lines = _watcher_lines(monkeypatch)
	pool.listed.clear()
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job) as (to_process, _, _):
		assert unwatched()
	assert [line for line, _ in lines if line.startswith(LINE)] == [f'{LINE}{job.monitor}/inner/x: [Errno 5] Input/output error: {pool.at("i1", "x")!r}; looked at again at each backup']
	assert {(place, pool.listed.count(place)) for place in pool.listed if place not in (pool.at('i1', 'x'), pool.at('i2', 'x'))} == {(pool.at('i1'), 1), (pool.at('i2'), 1)}


@pytest.mark.inotify
def test_a_monitored_folder_given_through_a_link_asks_the_disks_of_its_pool(job, pool, monkeypatch, tmp_path):
	# pin: the disks are looked up by the resolved path of each folder. d1 cannot list the monitored folder, given through a link: said by the path as given
	link = str(tmp_path / 'link')
	os.symlink(job.monitor, link)
	pool.failing[pool.at('d1')] = errno.EIO, False, False
	lines = _watcher_lines(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job._replace(monitor=link)) as (to_process, _, _):
		assert unwatched()
	assert [line for line, _ in lines if line.startswith(LINE)] == [f'{LINE}{link}: [Errno 5] Input/output error: {pool.at("d1")!r}; looked at again at each backup']


@pytest.mark.inotify
def test_off_a_pool_nothing_is_asked_nor_listed_twice(job, monkeypatch, poll_fast):
	# pin: the watcher's thread lists each folder once at the start, and no disk is looked for
	seed_monitor(job, {'a/b/f': 'f', 'c/g': 'g'})
	monkeypatch.setattr(rv, 'disk_places', lambda *args: pytest.fail('a disk is looked for'))
	listed, real = [], os.scandir
	def scandir(path='.'):
		if threading.current_thread() is not threading.main_thread():
			listed.append(path)
		return real(path)
	monkeypatch.setattr(os, 'scandir', scandir)
	with _ready_watch(job):
		assert len(listed) == 4 and all(isinstance(path, int) for path in listed)


@pytest.mark.inotify
@pytest.mark.parametrize('what', ['another_filesystem_over_the_pool', 'a_file_of_that_name', 'the_skip_list', 'a_link_on_the_other_disk', 'made_as_the_walk_passes'])
def test_what_the_pool_goes_by_is_not_missed(job, pool, fake_pool, monkeypatch, what):
	# pin: a folder that a disk holds and the walk did not give is no miss where the pool shows something else at its name, by its own rule: a
	# disk mounted over it, the file of another disk; nor one the skip list leaves out, nor what a disk's link leads to. A folder made since the walk
	# passed its parent is walked, with no line. A batch later nothing is walked again
	kwargs = {}
	held = os.path.join(pool.at('d1'), 'thing', 'in')
	if what == 'another_filesystem_over_the_pool':
		os.makedirs(held)
		fake_pool.add_mount(os.path.join(job.monitor, 'thing'))
	elif what == 'a_file_of_that_name':
		os.makedirs(held)
		write(job, 'thing', 'the file of d2')
	elif what == 'the_skip_list':
		os.makedirs(held)
		os.makedirs(os.path.join(job.monitor, 'thing', 'in'))
		kwargs['skip_list'] = rv.SkipList(job.monitor, ['thing/'])
	elif what == 'a_link_on_the_other_disk':
		os.makedirs(os.path.join(job.monitor, 'thing'))
		os.makedirs(os.path.join(job.root, 'elsewhere', 'in'))
		os.makedirs(pool.at('d2', 'thing'))
		os.symlink(os.path.join(job.root, 'elsewhere'), pool.at('d1', 'thing'))
	else:
		walk = rv.iter_tree_entries
		def then_made(path, *args, **kwargs):
			yield from walk(path, *args, **kwargs)
			if not os.path.isdir(held):
				for top in (pool.at('d1'), job.monitor):
					os.makedirs(os.path.join(top, 'thing', 'in'))
		monkeypatch.setattr(rv, 'iter_tree_entries', then_made)
	lines, walks, appended = _watcher_lines(monkeypatch), _walks(monkeypatch), _appended(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job, **kwargs) as (to_process, lock, flag):
		wait_until(lambda: not unwatched(), message='a folder is taken for unwatched')
		if what not in ('a_file_of_that_name', 'made_as_the_walk_passes'):
			assert walks == [job.monitor]
		if what == 'made_as_the_walk_passes':
			write(job, 'thing/in/f', 'f')
			wait_until(lambda: ('create', os.path.join(job.monitor, 'thing/in/f')) in appended, message='thing/in is not watched')
		del walks[:]
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		_wait_watch_ready(job, to_process, lock)
		assert walks == []
	assert [line for line, error in lines if line.startswith(LINE) or error] == []


@pytest.mark.inotify
def test_a_folder_the_pool_shows_nothing_of_is_said_and_tried_again(job, pool, monkeypatch):
	# FAILS: no line, and only_here stays unwatched. Each disk lists the monitored folder by the time it is asked, d1 with only_here, and a look
	# through the pool still finds nothing there: the line names it, once, and a take later, the pool showing it, it is watched and compared
	pool.miss('d1', '', 'only_here')
	pool.failing.clear()
	lines, walks, appended = _watcher_lines(monkeypatch), _walks(monkeypatch), _appended(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert walks == [job.monitor] * 2
		assert [line for line, error in lines if line.startswith(LINE) and error] == [f'{LINE}{job.monitor}: the pool did not show {pool.at("d1", "only_here")}; looked at again at each backup']
		pool.well()
		write(job, 'other/keep', 'one')
		_consume_batch(to_process, lock, flag)
		wait_until(lambda: ('full_scan', job.monitor) in appended, message='no comparison queued: the walk was not made again')
		write(job, 'only_here/deep/late', 'late')
		wait_until(lambda: ('create', os.path.join(job.monitor, 'only_here/deep/late')) in appended, message='only_here/deep is not watched')


@pytest.mark.inotify
def test_a_folder_that_both_disks_hold_and_the_walk_missed_is_walked_once(job, pool, monkeypatch):
	# FAILS: it is walked, and the disks asked, once for each disk that holds it
	for top in (pool.at('d1'), pool.at('d2'), job.monitor):
		os.makedirs(os.path.join(top, 'photos', 'deep'))
	pool.miss('d1', 'photos', 'deep', once=True)
	walks = _walks(monkeypatch)
	with _ready_watch(job):
		assert walks == [job.monitor, os.path.join(job.monitor, 'photos', 'deep')]


@pytest.mark.inotify
@pytest.mark.parametrize('stays', ['a_name_no_look_finds', 'a_folder_the_pool_goes_on_not_showing'])
def test_one_folder_the_pool_does_not_show_holds_no_other_unwatched(job, pool, monkeypatch, stays):
	# FAILS where the take's look asks for every folder that a disk names: d1 cannot list the monitored folder at the start, so only_here has no watch; d1 is well
	# again, and one more folder of it stays that no look finds (listed all the same, as a share lists some names, or not shown): only_here is watched at the take
	odd = os.path.join(job.monitor, 'odd')
	pool.put('d1', {'odd/x': 'x'})
	pool.miss('d1', '', 'only_here')
	if stays == 'a_name_no_look_finds':
		real_lexists, real_open = os.path.lexists, os.open
		monkeypatch.setattr(os.path, 'lexists', lambda path: os.fsdecode(path) != odd and real_lexists(path))
		def opening(path, *args, **kwargs):
			if not isinstance(path, int) and os.fsdecode(path) == odd:
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			return real_open(path, *args, **kwargs)
		monkeypatch.setattr(os, 'open', opening)
	else:
		pool.short.add(odd)
	appended = _appended(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		pool.failing.clear()
		pool.short.discard(os.path.join(job.monitor, 'only_here'))
		write(job, 'other/keep', 'one')
		_consume_batch(to_process, lock, flag)
		def heard():
			write(job, f'only_here/deep/{time.monotonic_ns()}', 'late')
			return any(event == 'create' and path.startswith(os.path.join(job.monitor, 'only_here/deep/')) for event, path in appended)
		wait_until(heard, message='only_here/deep is not watched')


@pytest.mark.inotify
def test_a_folder_whose_watch_failed_is_watched_though_the_pool_does_not_show_all_it_holds(job, pool, monkeypatch):
	# FAILS where the take's look asks for every folder that a disk names: the watch of only_here fails at the start (the watch limit), and a folder in it stays that
	# the pool does not show: only_here has no watch for good. It is watched at the take, and a file made in it is heard of
	top = os.path.join(job.monitor, 'only_here')
	refusals = {top: errno.ENOSPC}
	_refusing(monkeypatch, refusals, [])
	pool.short.add(os.path.join(top, 'deep'))
	appended = _appended(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		refusals.clear()
		write(job, 'other/keep', 'one')
		_consume_batch(to_process, lock, flag)
		def heard():
			write(job, f'only_here/{time.monotonic_ns()}', 'late')
			return any(event == 'create' and os.path.dirname(path) == top for event, path in appended)
		wait_until(heard, message='only_here is not watched')
		assert unwatched()


@pytest.mark.inotify
def test_a_folder_the_skip_list_leaves_out_holds_no_folder_unwatched(job, pool, monkeypatch):
	# pin: d1 cannot list the monitored folder at the start; once it can, a folder that it holds there, that the pool does not show and that the job leaves
	# out, keeps nothing from being walked
	pool.miss('d1', '', 'only_here')
	appended = _appended(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job, skip_list=rv.SkipList(job.monitor, ['only_here/'])) as (to_process, lock, flag):
		pool.failing.clear()
		write(job, 'other/keep', 'one')
		_consume_batch(to_process, lock, flag)
		wait_until(lambda: ('full_scan', job.monitor) in appended, message='the tree is not walked again')
		write(job, 'other/keep', 'two')
		wait_until(lambda: not unwatched(), message='a folder is still taken for unwatched')


@pytest.mark.inotify
def test_a_folder_missed_once_is_asked_for_what_it_holds_too(job, pool, monkeypatch):
	# FAILS: no line. only_here shows by the time the disks are asked, so it is walked then, and that walk asks them as well: d1 cannot list it
	pool.miss('d1', '', 'only_here', once=True)
	pool.failing[pool.at('d1', 'only_here')] = errno.EIO, False, False
	lines = _watcher_lines(monkeypatch)
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job) as (to_process, _, _):
		assert [line for line, error in lines if line.startswith(LINE)] == [f'{LINE}{job.monitor}/only_here: [Errno 5] Input/output error: {pool.at("d1", "only_here")!r}; looked at again at each backup']
		assert unwatched()


@pytest.mark.inotify
def test_a_disk_that_the_pool_lists_later_is_asked_at_the_takes(job, pool, fake_pool, monkeypatch):
	# FAILS: no line, and only_here stays unwatched. d1 is out of the pool's list as the watcher starts, and cannot list the monitored folder as it comes back. The takes go by
	# the newest table: while d1 fails they ask it and walk nothing, and once it lists they walk the tree again and have it compared
	fake_pool.leave(job.monitor, 'd1')
	pool.miss('d1', '', 'only_here')
	lines, walks, appended = _watcher_lines(monkeypatch), _walks(monkeypatch), _appended(monkeypatch)
	def compared():
		return appended.count(('full_scan', job.monitor))
	with _ready_watch(job) as (to_process, lock, flag):
		fake_pool.come_back(job.monitor, 'd1')
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: compared() == 1, message='the disk that came back is not walked')
		_consume_batch(to_process, lock, flag)
		for _ in range(2):
			_wait_watch_ready(job, to_process, lock)
			_consume_batch(to_process, lock, flag)
		_wait_watch_ready(job, to_process, lock)
		assert walks == [job.monitor] * 2 and compared() == 1 and len([line for line, _ in lines if line.startswith(LINE)]) == 1
		pool.well()
		_consume_batch(to_process, lock, flag)
		wait_until(lambda: compared() == 2, message='the tree is not compared once the disk lists')
		write(job, 'only_here/deep/late', 'late')
		wait_until(lambda: ('create', os.path.join(job.monitor, 'only_here/deep/late')) in appended, message='only_here is not watched')


@pytest.mark.inotify
@pytest.mark.parametrize('move', ['to_another_name', 'into_a_folder_made_before', 'into_a_folder_made_in_the_same_read', 'out_and_back', 'in_from_outside'])
def test_a_folder_that_moves_while_the_disk_fails_is_still_looked_at(job, pool, monkeypatch, move):
	# FAILS: photos/deep has no watch, before the move or after, and at the new place nothing holds it. A folder that moves in the tree takes along that it was unwatched; each
	# other move walks a folder that was there already, and asks the disks
	to = 'made/photos' if move.startswith('into') else 'photos' if move == 'out_and_back' else 'albums'
	os.makedirs(pool.at('d1', 'photos/deep'))
	os.makedirs(os.path.join(job.monitor, 'photos/deep'))
	appended = _appended(monkeypatch)
	tops = {pool.at('d1'): 'outside-d1', pool.at('d2'): 'outside-d2', job.monitor: 'outside'}
	def moved(at, new):
		for top in tops:
			os.makedirs(os.path.dirname(os.path.join(top, new)), exist_ok=True)
			os.rename(os.path.join(top, at), os.path.join(top, new))
	def out():
		for top, outside in tops.items():
			os.rename(os.path.join(top, 'photos'), os.path.join(job.root, outside))
	def back():
		for top, outside in tops.items():
			os.rename(os.path.join(job.root, outside), os.path.join(top, to))
	if move == 'in_from_outside':
		out()
	else:
		pool.miss('d1', 'photos', 'deep')
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		pool.miss('d1', to, 'deep')
		if move == 'into_a_folder_made_before':
			for top in tops:
				os.mkdir(os.path.join(top, 'made'))
			_wait_watch_ready(job, to_process, lock)
		if move == 'into_a_folder_made_in_the_same_read':
			_in_one_read(monkeypatch, lambda: moved('photos', to))
		elif move == 'out_and_back':
			out()
			_wait_watch_ready(job, to_process, lock)
			_consume_batch(to_process, lock, flag)
			back()
		elif move == 'in_from_outside':
			back()
		else:
			moved('photos', to)
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		_wait_watch_ready(job, to_process, lock)
		pool.well()
		write(job, 'other/keep', 'one')
		_consume_batch(to_process, lock, flag)
		wait_until(lambda: ('scan', os.path.join(job.monitor, to)) in appended, message='the moved folder is not compared')
		write(job, f'{to}/deep/late', 'late')
		wait_until(lambda: ('create', os.path.join(job.monitor, to, 'deep/late')) in appended, message='the folder in the moved one is not watched')


@pytest.mark.inotify
def test_a_folder_moved_in_whose_name_a_disk_cannot_store_is_watched(job, pool, monkeypatch, tmp_path):
	# FAILS: a line names d2, which is well, the folder is taken for unwatched while it is there
	walks, lines = _walks(monkeypatch), _watcher_lines(monkeypatch)
	name = short_listing.NAME
	pool.cannot_store('d2', name)
	outside = tmp_path / 'outside'
	outside.mkdir()
	unwatched = _unwatched(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		os.mkdir(pool.at('d1', name))
		os.rename(outside, os.path.join(job.monitor, name))
		for n in range(2):
			_wait_watch_ready(job, to_process, lock)
			_consume_batch(to_process, lock, flag)
		del walks[:]
		for text in ('one', 'two'):
			write(job, 'other/keep', text)
			_wait_watch_ready(job, to_process, lock)
			_consume_batch(to_process, lock, flag)
		_wait_watch_ready(job, to_process, lock)
		assert walks == [] and not unwatched()
	assert [line for line, _ in lines if line.startswith(LINE)] == []


@pytest.mark.unit
@pytest.mark.parametrize('once', [True, False], ids=['once', 'while_the_disk_fails'])
@pytest.mark.parametrize('walk', ['its_pool_lists_a_disk', 'an_inner_pool_is_mounted', 'an_inner_pool_lists_a_disk', 'an_inner_pool_below_a_disk'])
def test_every_walk_of_what_is_there_already_asks_the_disks(job, fake_pool, monkeypatch, walk, once):
	# FAILS: lost/ is not watched, and nothing holds it. A table at which the watcher walks a folder again: the disk listed again is one more of
	# the monitored folder's pool, or of a pool mounted inside it (in a plain folder, or below a disk of the pool, which shows it); or that pool
	# is mounted then. The walk's own comparison is queued after its watches, so a folder that shows by then needs no other
	outer = Pool(fake_pool, job.monitor, monkeypatch, 'd1', 'd2') if walk in ('its_pool_lists_a_disk', 'an_inner_pool_below_a_disk') else None
	top = job.monitor if walk == 'its_pool_lists_a_disk' else os.path.join(job.monitor, 'inner')
	mounted = outer.at('d1', 'inner') if walk == 'an_inner_pool_below_a_disk' else top
	watcher = _AnInnerPoolsWatcher(job.monitor, monkeypatch) if walk == 'an_inner_pool_is_mounted' else None
	pool = outer if walk == 'its_pool_lists_a_disk' else Pool(fake_pool, mounted, monkeypatch, 'i1', 'i2')
	first, second = pool.disks
	pool.put(first, {'lost/deep/f': 'f'})
	pool.put(second, {'kept/f': 'f'})
	if walk == 'an_inner_pool_below_a_disk':
		outer.show('d1')
	if watcher is None:
		fake_pool.leave(mounted, second)
		watcher = _AnInnerPoolsWatcher(job.monitor, monkeypatch)
		fake_pool.come_back(mounted, second)
	pool.miss(first, '', 'lost', once=once)
	(outer or pool).short.add(os.path.join(top, 'lost'))
	(outer or pool).once = once
	inotify = _InnerWatches(watcher.queue)
	assert watcher.follow(inotify) == 1
	asked = {path for path, queued in inotify.asked if queued == 0}
	assert os.path.join(top, 'kept') in asked
	if once:
		assert {os.path.join(top, 'lost'), os.path.join(top, 'lost/deep')} <= asked and watcher.unwatched == set()
	else:
		assert watcher.unwatched == {top} and [line for line, _ in watcher.lines if line.startswith(LINE)] == [f'{LINE}{top}: [Errno 5] Input/output error: {pool.at(first)!r}; looked at again at each backup']


@pytest.mark.unit
def test_a_folder_a_disk_lists_and_cannot_read_so_is_said_by_the_walk_for_watches(job, pool):
	# pin: d2 lists damaged/ and answers EINVAL for its listing, as ntfs3 does for a damaged record: the folder's parent names it, so it is there, and what d2 holds in it cannot be told
	pool.put('d1', {'damaged/f1': 'f1'})
	pool.put('d2', {'damaged/g1': 'g1'})
	pool.cannot_store('d2', 'damaged')
	table = rv.read_mount_table()
	walked = dict.fromkeys(path.rstrip('/') for path, _, is_dir in rv.iter_tree_entries(pool.top) if is_dir)
	missed = rv.folders_missed(pool.top, walked, table, [rv.watched_pool(job.monitor, table, None)], {})
	assert [(folder, child, error.errno) for folder, child, error in missed] == [(os.path.join(pool.top, 'damaged'), None, errno.EINVAL)]


@pytest.mark.unit
def test_a_disk_mounted_over_a_pool_at_the_same_table_answers_for_itself(job, fake_pool, monkeypatch):
	# pin: a pool and a disk over a folder of it come at one table, so the pool's walk passes a mount that no table before had: what the pool's own disk holds below it is not missed
	os.makedirs(os.path.join(job.monitor, 'inner/usb/shown'))
	watcher = _AnInnerPoolsWatcher(job.monitor, monkeypatch)
	pool = Pool(fake_pool, os.path.join(job.monitor, 'inner'), monkeypatch, 'i1', 'i2')
	os.makedirs(pool.at('i1', 'usb/under'))
	fake_pool.add_mount(os.path.join(job.monitor, 'inner/usb'))
	assert watcher.follow() == 2
	assert watcher.unwatched == set() and not [line for line, _ in watcher.lines if line.startswith(LINE)]


@pytest.mark.unit
@pytest.mark.parametrize('inside', ['', 'inner'], ids=['the_monitored_folders_pool', 'a_pool_inside_it'])
def test_the_walk_for_a_disk_listed_anew_leaves_a_watch_held_elsewhere_to_settle(job, fake_pool, monkeypatch, inside):
	# pin: a rename may still be queued as the walk runs. A watch it meets held at another path stays where the events have it, and the walk's path is noted for settle()
	top = os.path.normpath(os.path.join(os.path.realpath(job.monitor), inside))
	pool = Pool(fake_pool, top, monkeypatch, 'd1', 'd2')
	pool.put('d2', {'new/f': 'f'})
	fake_pool.leave(top, pool.disks['d2'])
	watcher = _AnInnerPoolsWatcher(job.monitor, monkeypatch)
	fake_pool.come_back(top, pool.disks['d2'])
	old, new, found = os.path.join(top, 'old'), os.path.join(top, 'new'), {}
	wd = _InnerWatches.wd(new)
	watcher.watches[wd] = old
	rv.follow_inner_mounts(_InnerWatches(watcher.queue), watcher.monitor, rv.read_mount_table(), watcher.inner, watcher.seen, watcher.watches, rv.inotify_resource_manager(), 0, watcher.queue,
		threading.Lock(), unwatched=watcher.unwatched, found=found, inner_pools=watcher.pools)
	assert ({key: path.rstrip('/') for key, path in found.items()}, watcher.watches[wd]) == ({wd: new}, old)
