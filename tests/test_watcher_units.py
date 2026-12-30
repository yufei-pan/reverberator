'''
The watcher's functions that need no kernel watch, with a stand-in for the inotify instance: in process, so unit, where the modules
that run them through a real watch are inotify.
'''
import errno
import os
import time

import pytest

import reverberator as rv
from tests.harness import reads_the_file_before, run_backup, scripted_watch, seed_monitor
from tests.test_meta_retry import capture_errors

pytestmark = pytest.mark.unit


def test_removing_a_watch_already_gone_does_nothing():
	class FakeINotify:
		def __init__(self):
			self.removed = []
		def rm_watch(self, wd):
			self.removed.append(wd)
	class FakeIrm:
		decreased = 0
		def decreaseUserWatches(self, count=1):
			self.decreased += count
	inotify_obj, irm, wd_dic, forgotten = FakeINotify(), FakeIrm(), {1: '/m/a/', 2: '/m/b/'}, []
	assert rv.remove_watches(inotify_obj, wd_dic, irm, [1, 3, 1], forgotten.append) == 1
	assert inotify_obj.removed == [1] and irm.decreased == 1 and wd_dic == {2: '/m/b/'} and forgotten == [1]


@pytest.mark.parametrize('error, logged_as_error', [(errno.ENOENT, False), (errno.ENOTDIR, False), (errno.EACCES, True)])
def test_a_watch_failing_for_a_folder_that_is_gone_logs_info(tmp_path, monkeypatch, error, logged_as_error):
	# a folder made and removed before its watch is added (pytest-cache-files-* folders) is a normal race that misses
	# nothing: an info line; any other failure stays an error
	monitor = tmp_path / 'm'
	(monitor / 'gone').mkdir(parents=True)
	gone = str(monitor / 'gone')
	class FakeINotify:
		def __init__(self):
			self.next = 1
		def add_watch(self, path, mask):
			if os.path.abspath(path).rstrip('/') == gone:
				raise OSError(error, os.strerror(error))
			self.next += 1
			return self.next
	class FakeIrm:
		def increaseUserWatches(self):
			pass
		def decreaseUserWatches(self):
			pass
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda monitor_path, message, error=False, ok=False: lines.append((message, error)))
	unwatched = set()
	rv.initializeFolderWatchers(FakeINotify(), str(monitor), {}, FakeIrm(), 0, unwatched=unwatched)
	failed = [(message, is_error) for message, is_error in lines if 'Failed to add watch' in message]
	assert failed == [(f'Failed to add watch for {gone}/: [Errno {error}] {os.strerror(error)}', logged_as_error)] or \
		failed == [(f'Failed to add watch for {gone}: [Errno {error}] {os.strerror(error)}', logged_as_error)], lines
	assert unwatched == ({gone} if logged_as_error else set())


def test_the_roots_and_an_inner_disks_top_folders_own_attrib_is_queued_and_no_other_folders(tmp_path, monkeypatch):
	# fails on 68cdc43, which dropped every event with no name. A chmod, chown, touch or setfattr of a watched folder comes to its own watch with
	# no name: the monitored root's and an inner disk's top folder's tell no other watch, so each is queued as an attrib of that folder (spec 8);
	# any other folder's parent has the event with its name, and its own stays dropped. The walk is real, and the kernel's watches are
	# a script's (scripted_watch())
	monitor = str(tmp_path / 'm')
	for rel in ('disk', 'sub'):
		os.makedirs(os.path.join(monitor, rel))
	disk = os.path.join(monitor, 'disk')
	monkeypatch.setattr(rv, 'watched_inner_mounts', lambda mount_table, monitor_path, skip_list=None, *, pool, points=None: {disk: ('7',)})
	watches = {}
	flags = rv.inotify_simple.flags
	def own(rel):
		st = os.stat(os.path.join(monitor, rel))
		return (flags.ATTRIB | flags.ISDIR, '', 0, watches[(st.st_dev, st.st_ino)])
	queue, flag = scripted_watch(monkeypatch, monitor, [lambda queue: [own(''), own('disk'), own('sub')]], watches=watches)
	assert [(event.event, event.path, event.is_dir) for event in queue] == [('attrib', monitor, True), ('attrib', disk, True)]


# ---- the watcher's reads scripted (scripted_watch()): what a batch taken between two of them, or within one, holds of a move and of a new folder

def test_a_scripted_folder_create_does_not_re_root_later_events(job, monkeypatch):
	flags = rv.inotify_simple.flags
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], [(flags.CREATE, 'x', 0)]]
	queue, _ = scripted_watch(monkeypatch, job.monitor, reads, min_snapshot_delay_seconds=3600)
	assert [(e.event, e.path) for e in queue] == [('create', job.monitor + '/d'), ('create', job.monitor + '/x')]


def test_a_move_out_pending_at_a_max_delay_hand_over_still_pairs(job, monkeypatch):
	flags = rv.inotify_simple.flags
	reads = [[(flags.CREATE, 'f', 0)], [(flags.MOVED_FROM, 'a', 7)], [(flags.MOVED_TO, 'b', 7)]]
	queue, flag = scripted_watch(monkeypatch, job.monitor, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	assert flag.is_set()
	m = job.monitor
	assert [(e.event, e.path, e.moved_from) for e in queue] == [('create', f'{m}/f', None), ('move', f'{m}/b', f'{m}/a')]


def test_a_move_out_held_for_a_whole_read_goes_with_a_batch_taken_after_it(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	batches = []
	def take(queue):
		# the backuper takes the batch the max-delay hand-over signalled, before this read's events are handled
		batches.append(queue.take())
		return [(flags.CREATE, 'g', 0)]
	reads = [[(flags.CREATE, 'f', 0)], [(flags.MOVED_FROM, 'a', 7)], [(flags.MOVED_FROM | flags.ISDIR, 'D', 8)], take]
	queue, flag = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	assert [(e.event, e.path) for e in batches[0]] == [('create', f'{m}/f')]
	# a read has passed since a's move-out, so its pair cannot come; D's could still come in the next read
	assert batches[0].pending_move_outs == {f'{m}/a'}
	# still held, and an empty read carries every held one: the queue keeps its own
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/g')]
	assert queue.pending_move_outs == {f'{m}/a', f'{m}/D'}


def take_before_first(monkeypatch, kind, batches):
	'''Take the queue right before the watcher queues its first event of kind: a take landing mid-read.'''
	real = rv.ChangeEventQueue.append
	def wrapped(to_process, event):
		if not batches and event.event == kind:
			batches.append(to_process.take())
		return real(to_process, event)
	monkeypatch.setattr(rv.ChangeEventQueue, 'append', wrapped)


@pytest.mark.parametrize('split', ['mid-read', 'across reads'])
def test_a_rename_split_by_a_take_stays_a_move_in_the_next_batch(job, monkeypatch, split):
	seed_monitor(job, {'D/sub/x': 'x' * 1000, 'D/y': 'y', 'keep.txt': 'k', 'f': 'f'})
	run_backup(job)
	m = job.monitor
	os.rename(os.path.join(m, 'D'), os.path.join(m, 'E'))
	flags = rv.inotify_simple.flags
	batches = []
	moved_from, moved_to = (flags.MOVED_FROM | flags.ISDIR, 'D', 7), (flags.MOVED_TO | flags.ISDIR, 'E', 7)
	if split == 'mid-read':
		take_before_first(monkeypatch, 'move', batches)
		reads = [[(flags.MODIFY, 'f', 0), moved_from, moved_to]]
	else:
		reads = [[(flags.MODIFY, 'f', 0), moved_from], lambda queue: batches.append(queue.take()) or [moved_to]]
	queue, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	first, second = batches[0], queue.take()
	assert [(e.event, e.path) for e in first] == [('modify', f'{m}/f')]
	assert [(e.event, e.path, e.moved_from) for e in second] == [('move', f'{m}/E', f'{m}/D')]
	monkeypatch.undo()
	rv.GREEN_LIGHT.set()
	errors = capture_errors(monkeypatch)
	run_backup(job, rv.change_events_to_backup_entries(first, m), touched=rv.touched_scopes(first, m))
	v2 = run_backup(job, rv.change_events_to_backup_entries(second, m), touched=rv.touched_scopes(second, m))[-1]
	assert errors == []
	assert not os.path.lexists(os.path.join(v2, 'D'))
	# moved in the vault, not copied again
	assert reads_the_file_before(v2, 'E/sub/x', 'D/sub/x') and open(os.path.join(v2, 'E', 'sub', 'x')).read() == 'x' * 1000
	# its pair could still come when the first batch was taken
	assert not first.pending_move_outs


def test_a_move_out_no_longer_held_is_not_carried(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	# popped by a create at its source, and by its pair
	reads = [[(flags.MOVED_FROM, 'a', 7)], [(flags.CREATE, 'a', 0)], [(flags.MOVED_FROM, 'b', 8)], [(flags.MOVED_TO, 'c', 8)]]
	queue, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	assert [(e.event, e.path) for e in queue] == [('delete', f'{m}/a'), ('create', f'{m}/a'), ('move', f'{m}/c')]
	assert queue.pending_move_outs == set()
	assert queue.take().pending_move_outs == set()


def test_a_batch_compares_the_paths_whose_move_out_is_held(job):
	seed_monitor(job, {'a.txt': 'a', 'D/sub/x': 'x', 'b.txt': 'b', 'keep.txt': 'k'})
	run_backup(job)
	m = job.monitor
	os.rename(os.path.join(m, 'a.txt'), os.path.join(job.root, 'a.txt'))
	os.rename(os.path.join(m, 'D'), os.path.join(job.root, 'D'))
	queue = rv.ChangeEventQueue(m)
	open(os.path.join(m, 'b.txt'), 'w').write('bb')
	queue.append(rv.ChangeEvent(time.monotonic(), False, 'modify', f'{m}/b.txt', None))
	queue.pending_move_outs = {f'{m}/a.txt', f'{m}/D'}
	batch = queue.take()
	v1 = run_backup(job, rv.change_events_to_backup_entries(batch, m), touched=rv.touched_scopes(batch, m))[-1]
	assert not os.path.lexists(os.path.join(v1, 'a.txt'))
	assert not os.path.lexists(os.path.join(v1, 'D'))
	assert open(os.path.join(v1, 'b.txt')).read() == 'bb' and open(os.path.join(v1, 'keep.txt')).read() == 'k'


def take_then(events):
	'''A scripted read that takes the queue directly, as the backuper's startup take does (no flag), then returns events.'''
	def read(queue):
		queue.take()
		return events
	return read


def test_an_event_in_a_new_folder_after_an_unsignalled_take_is_queued(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	# d gets wd 2; the take happens before read 1 returns, so its event in d came after the take
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], take_then([(flags.CREATE, 'x', 0, 2)])]
	queue, flag = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	assert not flag.is_set()
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/d/x')]


def test_an_event_in_a_new_folder_before_any_take_is_discarded(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], [(flags.CREATE, 'x', 0, 2)]]
	queue, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	# the batch's recursive copy of d holds x
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/d')]


def test_a_new_folders_event_read_before_the_take_is_discarded_and_one_after_kept(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], [(flags.CREATE, 'x', 0, 2)], take_then([(flags.CREATE, 'y', 0, 2)])]
	queue, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	# d went with the batch taken; x happened before it, y may come after the copy passed d
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/d/y')]


def test_a_folder_renamed_before_its_create_is_handled_is_watched_at_its_new_name(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	def made_and_renamed(queue):
		# mkdir d; mv d e: both done before the watcher reads either, so d is gone when its create is handled
		os.mkdir(os.path.join(m, 'e'))
		return [(flags.CREATE | flags.ISDIR, 'd', 0), (flags.MOVED_FROM | flags.ISDIR, 'd', 7), (flags.MOVED_TO | flags.ISDIR, 'e', 7)]
	reads = [made_and_renamed, take_then([(flags.CREATE, 'x', 0, 2)])]
	queue, _ = scripted_watch(monkeypatch, m, reads, watches={}, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	# e got the next watch, 2, and a change in it reaches the queue
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/e/x')]


def test_a_chain_of_renames_before_the_watcher_catches_up_ends_watched_at_its_last_name(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	def made_and_renamed_twice(queue):
		os.mkdir(os.path.join(m, 'f'))
		return [(flags.CREATE | flags.ISDIR, 'd', 0), (flags.MOVED_FROM | flags.ISDIR, 'd', 7), (flags.MOVED_TO | flags.ISDIR, 'e', 7),
			(flags.MOVED_FROM | flags.ISDIR, 'e', 8), (flags.MOVED_TO | flags.ISDIR, 'f', 8)]
	reads = [made_and_renamed_twice, take_then([(flags.CREATE, 'x', 0, 2)])]
	queue, _ = scripted_watch(monkeypatch, m, reads, watches={}, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/f/x')]


def test_a_moved_folder_keeps_the_watches_it_had(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	os.makedirs(os.path.join(m, 'd', 's'))
	watches, irm, counts = {}, rv.inotify_resource_manager(), []
	def rename(queue):
		os.rename(os.path.join(m, 'd'), os.path.join(m, 'e'))
		return [(flags.MOVED_FROM | flags.ISDIR, 'd', 7), (flags.MOVED_TO | flags.ISDIR, 'e', 7)]
	def count(queue):
		queue.take()
		counts.append((irm.current_user_watches, len(watches)))
		return [(flags.CREATE, 'x', 0, 3)]
	# the walk at the start watched the root (1), d (2) and d/s (3)
	queue, _ = scripted_watch(monkeypatch, m, [rename, count], watches=watches, irm=irm, min_snapshot_delay_seconds=3600,
		max_shapshot_delay_seconds=3600)
	# the walk of e hands back the watches e and e/s had: none is added or counted twice
	assert counts == [(3, 3)]
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/e/s/x')]
