import errno
import os
import threading
import time
from collections import OrderedDict

import pytest
import reverberator as rv
from collections import deque
from tests.harness import (reads_the_file_before, scripted_watch, seed_monitor, run_backup, event_entry, latest_version, wait_until,
	wait_for_committed_count, header_counter, committed_versions, on_folder_open)
from tests.test_inner_mounts import _fake_mounts
from tests.test_moves_then_changes import user_xattrs_or_skip
from tests.test_verify_replay import start_backuper, stop_backuper


@pytest.mark.unit
def test_take_carries_the_read_time_and_keeps_it():
	queue = rv.ChangeEventQueue('/m')
	assert queue.read_wall_ns is None
	queue.read_wall_ns = 5
	queue.append(rv.ChangeEvent(1.0, False, 'modify', '/m/a', None))
	taken = queue.take()
	assert taken.read_wall_ns == 5 and queue.read_wall_ns == 5
	queue.append(rv.ChangeEvent(2.0, False, 'full_scan', '/m', None))
	assert queue.read_wall_ns == 5


class RecordingFlag(threading.Event):
	'''A flag that records the queue's read time at the moment the watcher signals.'''
	def __init__(self):
		super().__init__()
		self.queue, self.seen = None, []
	def set(self):
		self.seen.append(self.queue.read_wall_ns)
		super().set()


@pytest.mark.unit
def test_a_max_delay_hand_over_carries_the_previous_reads_time(job, monkeypatch):
	flags = rv.inotify_simple.flags
	flag = RecordingFlag()
	monitor = job.monitor
	# reads[0]'s events are queued; reads[1] arrives while the tree is busy and the max delay has passed
	reads = [[(flags.CREATE, 'a', 0)], [(flags.CREATE, 'b', 0)]]
	flag.queue = rv.ChangeEventQueue(monitor)
	queue, _, returned = scripted_watch(monkeypatch, monitor, reads, flag=flag, queue=flag.queue,
		min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	# read 0 began before it returned; read 1's events were not all queued when it was handed over
	assert flag.seen and flag.seen[0] is not None and flag.seen[0] <= returned[0]


class RecordingQueue(rv.ChangeEventQueue):
	'''Records the read time a taker would see as each event is queued.'''
	def __init__(self, monitor):
		self.seen = []
		super().__init__(monitor)
	def append(self, event):
		self.seen.append((event.path.rsplit('/', 1)[-1], self.read_wall_ns))
		super().append(event)


@pytest.mark.unit
def test_no_read_time_is_visible_before_all_its_events_are_queued(job, monkeypatch):
	flags = rv.inotify_simple.flags
	reads = [[(flags.CREATE, 'a', 0), (flags.CREATE, 'b', 0)], [(flags.CREATE, 'c', 0), (flags.CREATE, 'd', 0)]]
	queue = RecordingQueue(job.monitor)
	_, _, returned = scripted_watch(monkeypatch, job.monitor, reads, queue=queue, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	seen = dict(queue.seen)
	# while read 0's events are queued no read is published; while read 1's are, only read 0's time, which began before it returned
	assert seen['a'] is None and seen['b'] is None
	assert seen['c'] is not None and seen['c'] <= returned[0] and seen['d'] <= returned[0]


@pytest.mark.unit
def test_a_scripted_folder_create_does_not_re_root_later_events(job, monkeypatch):
	flags = rv.inotify_simple.flags
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], [(flags.CREATE, 'x', 0)]]
	queue, _, _ = scripted_watch(monkeypatch, job.monitor, reads, min_snapshot_delay_seconds=3600)
	assert [(e.event, e.path) for e in queue] == [('create', job.monitor + '/d'), ('create', job.monitor + '/x')]


def matched(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.matched
	finally:
		manifest.close()


def name(path):
	return os.path.basename(path)


def modify(job, rel, text):
	with open(os.path.join(job.monitor, rel), 'w') as f:
		f.write(text)
	return OrderedDict([event_entry(job, rel, 'modify')])


def record_matched_since(monkeypatch):
	'''The matched_since of each do_backup() call.'''
	calls = []
	real = rv.do_backup

	def recording(entries, *args, **kwargs):
		calls.append(kwargs.get('matched_since'))
		return real(entries, *args, **kwargs)
	monkeypatch.setattr(rv, 'do_backup', recording)
	return calls


@pytest.mark.unit
def test_full_comparison_since_uses_a_key_naming_the_newest_version():
	infos = OrderedDict([(4, rv.VaultEntry(4, '/v/V4--a', 100.0, 0, 0)), (5, rv.VaultEntry(5, '/v/V5--b', 200.0, 0, 0))])
	assert rv.full_comparison_since(infos, ('V5--b', 150 * 10 ** 9)) == 150 * 10 ** 9
	assert rv.full_comparison_since(infos, ('V4--a', 150 * 10 ** 9)) == 100 * 10 ** 9
	assert rv.full_comparison_since(infos, None) == 100 * 10 ** 9


@pytest.mark.unit
def test_each_final_commit_advances_or_carries_the_key(job):
	seed_monitor(job, {'a.txt': 'a'})
	v0 = run_backup(job, matched_since=100)[-1]
	assert matched(job) == (name(v0), 100)
	v1 = run_backup(job, modify(job, 'a.txt', 'b'), matched_since=200)[-1]
	assert matched(job) == (name(v1), 200)
	run_backup(job, matched_since=300)                      # "No differences"
	assert matched(job) == (name(v1), 300)
	v2 = run_backup(job, modify(job, 'a.txt', 'c'))[-1]     # round-tripped: carried forward
	assert matched(job) == (name(v2), 300)


@pytest.mark.unit
def test_no_key_is_carried_from_a_vault_without_one(job):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	run_backup(job, modify(job, 'a.txt', 'b'))
	assert matched(job) is None


@pytest.mark.unit
def test_a_paused_inner_mount_carries_the_time_forward(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job, matched_since=100)
	os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
	_fake_mounts(monkeypatch, job, [])
	v1 = run_backup(job, modify(job, 'a.txt', 'b'), matched_since=200)[-1]
	assert matched(job) == (name(v1), 100)


@pytest.mark.unit
def test_an_attempt_that_met_an_unreadable_folder_carries_the_time_forward(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'bad/x': 'x'})
	run_backup(job, matched_since=100)
	bad = os.path.join(job.monitor, 'bad')
	def fail():
		raise OSError(errno.EIO, os.strerror(errno.EIO), bad)
	on_folder_open(monkeypatch, bad, fail)
	v0 = rv.list_versions(job.job_vault)[-1].path
	run_backup(job, matched_since=200)                      # a full comparison that could not read bad/
	assert matched(job) == (name(v0), 100)


@pytest.mark.inotify
def test_a_folder_left_unwatched_stops_the_watcher_publishing_read_times(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'bad/x': 'x'})
	v0 = run_backup(job, matched_since=100)[-1]
	bad = os.path.join(job.monitor, 'bad')
	def fail():
		raise OSError(errno.EIO, os.strerror(errno.EIO), bad)
	on_folder_open(monkeypatch, bad, fail)
	calls = record_matched_since(monkeypatch)
	compared = threading.Event()
	recording = rv.do_backup
	def comparing(*args, **kwargs):
		try:
			return recording(*args, **kwargs)
		finally:
			compared.set()
	monkeypatch.setattr(rv, 'do_backup', comparing)
	queue = rv.ChangeEventQueue(job.monitor)
	thread, lock, flag = start_backuper(job, queue)
	watching = threading.Event()
	watcher = threading.Thread(target=rv.watchFolder, kwargs=dict(monitor_path=job.monitor, to_process=queue, to_process_lock=lock,
		to_process_flag=flag, irm=rv.inotify_resource_manager(), min_snapshot_delay_seconds=0.2, watching=watching), daemon=True)
	watcher.start()
	try:
		wait_until(watching.is_set, message='watches not in place')
		# the comparison at the start takes a change made before its walk ends as its own, and this has to be a batch
		wait_until(compared.is_set, message='the comparison at the start did not end')
		# a fresh batch elsewhere, while bad/ is unwatched: changes in it raise no event, so its read time claims nothing
		with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
			f.write('b')
		v1 = wait_for_committed_count(job, 2)[1]
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		watcher.join(timeout=2)
		rv.GREEN_LIGHT.set()
	# the last call is the fresh batch (a full comparison at the start carried the time too, as it could not read bad/)
	assert calls[-1] is None
	assert matched(job) == (name(v1), 100) and v1 != v0


@pytest.mark.unit
def test_a_failed_metadata_copy_carries_the_time_forward(job, monkeypatch):
	user_xattrs_or_skip(job.monitor)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, matched_since=100)
	a = os.path.join(job.monitor, 'a.txt')
	os.setxattr(a, 'user.x', b'1')
	real = rv.copystat
	def copystat(src, dst, *args, **kwargs):
		if os.fspath(src) == a:
			raise OSError(errno.EIO, os.strerror(errno.EIO), dst)
		return real(src, dst, *args, **kwargs)
	monkeypatch.setattr(rv, 'copystat', copystat)
	# the attrib's copy of a's metadata onto the vault's copy fails, and its verification's again: the batch commits without it
	v1 = run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'attrib')]), matched_since=time.time_ns())[-1]
	assert matched(job) == (name(v1), 100)
	monkeypatch.setattr(rv, 'copystat', real)
	v2 = run_backup(job, matched_since=time.time_ns())[-1]  # a later full comparison still reads a's xattrs
	assert v2 != v1 and os.getxattr(os.path.join(v2, 'a.txt'), 'user.x') == b'1'


@pytest.mark.unit
def test_delta_generation_writes_no_key(job):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	rv.delta_generate_backup_entries(OrderedDict(), latest_version(job), job.monitor, paused=frozenset()).close()
	assert matched(job) is None


@pytest.mark.unit
def test_a_full_comparison_reads_xattrs_only_of_entries_changed_since_the_matched_time(job, monkeypatch):
	from tests.test_restore_in_place import root_meta_store
	# the root's record kept (as root keeps it), so the full comparison's check of the root reads the root's names
	root_meta_store(monkeypatch)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	files = [os.path.join(job.monitor, f'f{i}.txt') for i in range(5)]
	seed_monitor(job, {os.path.basename(path): 'x' for path in files})
	run_backup(job)
	for path in files:                                      # a version that changed every entry
		os.chmod(path, 0o600)
	time.sleep(0.02)
	since = time.time_ns()
	time.sleep(0.02)
	run_backup(job, OrderedDict(event_entry(job, os.path.basename(path), 'attrib') for path in files), matched_since=since)
	os.chmod(files[2], 0o600)                               # a new ctime, nothing else
	calls = []
	real = os.listxattr
	monkeypatch.setattr(os, 'listxattr', lambda path, *a, **kw: calls.append(path) or real(path, *a, **kw))
	run_backup(job)
	# the entries under the root are read for the one whose ctime is new; the root's own names once, by the check before the locks (the run
	# finds no entries, so it never reaches the look under them), compared with the newest version's record (spec 8), and by no comparison
	assert [path for path in calls if path.startswith(job.monitor + '/')] == [files[2]]
	assert calls.count(os.path.realpath(job.monitor)) == 1


@pytest.mark.unit
@pytest.mark.parametrize('void', [True, False], ids=['after a lost root', 'none lost'])
def test_a_roll_forward_after_a_lost_root_reads_every_entrys_extended_attributes(job, monkeypatch, void):
	# C-n at the roll-forward (spec 14, Task 10's fix rounds 1 and 2): a cut batch's tree, rolled forward by the full comparison after a lost
	# root, whose batch stored the void, (V0, 0) as the backuper writes it, has every entry's extended attributes compared; with none lost (V0's
	# own matched time), only those of entries changed since (VERIFY_CTIME_MARGIN_SECONDS stood in at 0), none here. A pin of what the
	# roll-forward reads: it passes on 682ebb3 too (reasoned from its code, not run: its roll-forward reads the stored key the same way). That the backuper writes the void
	# is pinned by test_inotify.py's tests of a lost root (the batch's, the restart's and the overflow's), which fail on 682ebb3
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	v0 = run_backup(job, matched_since=time.time_ns())[-1]
	if void:
		manifest = rv.VaultManifest(job.job_vault)
		try:
			manifest.begin()
			manifest.record_matched(v0, 0)
			manifest.commit()
		finally:
			manifest.close()
	# a batch cut right after its hand-over: the next version's tree in its folder, every link of the newest leading there
	# (tests/test_crash_harness.py's cut_tree_of())
	manifest = rv.VaultManifest(job.job_vault)
	try:
		rv.hand_over(job.job_vault, v0, os.path.join(job.job_vault, 'V1--2030-01-01_00-00-00_+0000'), manifest)
	finally:
		manifest.close()
	cutoffs, read = [], set()
	real_roll, real_differ = rv.roll_forward_entries, rv.xattrs_differ
	def roll_forward_entries(*args, **kwargs):
		cutoffs.append(kwargs['changed_since_wall'])
		return real_roll(*args, **kwargs)
	def xattrs_differ(monitor_entry, vault_entry):
		read.add(monitor_entry.rstrip('/'))
		return real_differ(monitor_entry, vault_entry)
	monkeypatch.setattr(rv, 'roll_forward_entries', roll_forward_entries)
	monkeypatch.setattr(rv, 'xattrs_differ', xattrs_differ)
	run_backup(job, matched_since=time.time_ns())
	entries = {os.path.join(job.monitor, rel) for rel in ('x', 'd', 'd/x.txt')}
	# the backup rolled the tree forward
	assert len(cutoffs) == 1
	if void:
		assert cutoffs == [0] and entries <= read
	else:
		assert cutoffs[0] > max(os.lstat(path).st_ctime_ns for path in entries) and not entries & read


@pytest.mark.unit
def test_the_backuper_passes_each_batch_its_matched_time(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	run_backup(job)
	calls = record_matched_since(monkeypatch)
	queue = rv.ChangeEventQueue(job.monitor)
	started = time.time_ns()
	thread, lock, flag = start_backuper(job, queue)
	try:
		# the start's full comparison, which records its matched time once it ends
		wait_until(lambda: matched(job) is not None, message='no full comparison at the start')
		open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
		with lock:
			queue.append(rv.ChangeEvent(1.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None))
			queue.read_wall_ns = 111
		flag.set()
		wait_for_committed_count(job, 2)
		open(os.path.join(job.monitor, 'b.txt'), 'w').write('changed')
		with lock:
			queue.append(rv.ChangeEvent(2.0, False, 'modify', os.path.join(job.monitor, 'b.txt'), None))
			queue.read_wall_ns = 222
		flag.set()
		wait_until(lambda: len(calls) == 3, message='no third batch')
		# a full comparison's is its own start
		before = time.time_ns()
		with lock:
			queue.append(rv.ChangeEvent(3.0, False, 'full_scan', job.monitor, None))
		flag.set()
		wait_until(lambda: len(calls) == 4, message='no full comparison')
	finally:
		stop_backuper(thread)
	assert started <= calls[0] <= before and calls[1:3] == [111, 222] and before <= calls[3] <= time.time_ns()


@pytest.mark.unit
def test_a_restarts_full_comparison_records_a_key(job, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	v0 = run_backup(job)[-1]
	assert matched(job) is None
	before = time.time_ns()
	startup = rv.JobStartup(job.job_name, job.monitor)
	startup.watching.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(),
		job.monitor, job.vault, 'N/A', threading.Event()), kwargs=dict(startup=startup), daemon=True)
	thread.start()
	try:
		wait_until(lambda: matched(job) is not None, message='the restart wrote no key')
	finally:
		stop_backuper(thread)
	assert matched(job)[0] == name(v0) and before <= matched(job)[1] <= time.time_ns()


@pytest.mark.unit
def test_an_xattr_set_while_down_reaches_the_starts_version(job, poll_fast):
	user_xattrs_or_skip(job.monitor)
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	for path in (job.monitor, os.path.join(job.monitor, 'a.txt'), os.path.join(job.monitor, 'b.txt')):
		os.utime(path, (1000, 1000))
	run_backup(job, matched_since=time.time_ns())
	# while the daemon is down: an xattr of b, and a write to a, its mtime set back
	os.setxattr(os.path.join(job.monitor, 'b.txt'), 'user.down', b'1')
	a = os.path.join(job.monitor, 'a.txt')
	open(a, 'w').write('changed')
	os.utime(a, (1000, 1000))
	# the start's full comparison: one version holding both
	startup = rv.JobStartup(job.job_name, job.monitor)
	startup.watching.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(),
		job.monitor, job.vault, 'N/A', threading.Event()), kwargs=dict(startup=startup), daemon=True)
	thread.start()
	try:
		v1 = wait_for_committed_count(job, 2)[1]
	finally:
		stop_backuper(thread)
	assert os.getxattr(os.path.join(v1, 'b.txt'), 'user.down') == b'1'
	assert open(os.path.join(v1, 'a.txt')).read() == 'changed'


@pytest.mark.unit
def test_a_move_out_pending_at_a_max_delay_hand_over_still_pairs(job, monkeypatch):
	flags = rv.inotify_simple.flags
	reads = [[(flags.CREATE, 'f', 0)], [(flags.MOVED_FROM, 'a', 7)], [(flags.MOVED_TO, 'b', 7)]]
	queue, flag, _ = scripted_watch(monkeypatch, job.monitor, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	assert flag.is_set()
	m = job.monitor
	assert [(e.event, e.path, e.moved_from) for e in queue] == [('create', f'{m}/f', None), ('move', f'{m}/b', f'{m}/a')]


@pytest.mark.unit
def test_a_move_out_held_for_a_whole_read_goes_with_a_batch_taken_after_it(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	batches = []
	def take(queue):
		# the backuper takes the batch the max-delay hand-over signalled, before this read's events are handled
		batches.append(queue.take())
		return [(flags.CREATE, 'g', 0)]
	reads = [[(flags.CREATE, 'f', 0)], [(flags.MOVED_FROM, 'a', 7)], [(flags.MOVED_FROM | flags.ISDIR, 'D', 8)], take]
	queue, flag, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	assert [(e.event, e.path) for e in batches[0]] == [('create', f'{m}/f')]
	# a read has passed since a's move-out, so its pair cannot come; D's could still come in the next read
	assert batches[0].pending_move_outs == {f'{m}/a'}
	# still held, and an empty read carries every held one: the queue keeps its own
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/g')]
	assert queue.pending_move_outs == {f'{m}/a', f'{m}/D'}


def capture_errors(monkeypatch):
	lines = []
	real = rv.backuperTeeLogToTl
	def spy(path, message, error=False, **kwargs):
		if error:
			lines.append(message)
		return real(path, message, error=error, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', spy)
	return lines


def take_before_first(monkeypatch, kind, batches):
	'''Take the queue right before the watcher queues its first event of kind: a take landing mid-read.'''
	real = rv.ChangeEventQueue.append
	def wrapped(to_process, event):
		if not batches and event.event == kind:
			batches.append(to_process.take())
		return real(to_process, event)
	monkeypatch.setattr(rv.ChangeEventQueue, 'append', wrapped)


@pytest.mark.unit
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
	queue, _, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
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


@pytest.mark.unit
def test_a_move_out_no_longer_held_is_not_carried(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	# popped by a create at its source, and by its pair
	reads = [[(flags.MOVED_FROM, 'a', 7)], [(flags.CREATE, 'a', 0)], [(flags.MOVED_FROM, 'b', 8)], [(flags.MOVED_TO, 'c', 8)]]
	queue, _, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	assert [(e.event, e.path) for e in queue] == [('delete', f'{m}/a'), ('create', f'{m}/a'), ('move', f'{m}/c')]
	assert queue.pending_move_outs == set()
	assert queue.take().pending_move_outs == set()


@pytest.mark.unit
def test_a_batch_compares_the_paths_whose_move_out_is_held(job):
	seed_monitor(job, {'a.txt': 'a', 'D/sub/x': 'x', 'b.txt': 'b', 'keep.txt': 'k'})
	run_backup(job, matched_since=100)
	m = job.monitor
	os.rename(os.path.join(m, 'a.txt'), os.path.join(job.root, 'a.txt'))
	os.rename(os.path.join(m, 'D'), os.path.join(job.root, 'D'))
	queue = rv.ChangeEventQueue(m)
	open(os.path.join(m, 'b.txt'), 'w').write('bb')
	queue.append(rv.ChangeEvent(time.monotonic(), False, 'modify', f'{m}/b.txt', None))
	queue.pending_move_outs = {f'{m}/a.txt', f'{m}/D'}
	batch = queue.take()
	v1 = run_backup(job, rv.change_events_to_backup_entries(batch, m), touched=rv.touched_scopes(batch, m), matched_since=200)[-1]
	assert not os.path.lexists(os.path.join(v1, 'a.txt'))
	assert not os.path.lexists(os.path.join(v1, 'D'))
	assert open(os.path.join(v1, 'b.txt')).read() == 'bb' and open(os.path.join(v1, 'keep.txt')).read() == 'k'
	# the stamp the batch carries is recorded as before
	assert matched(job) == (name(v1), 200)


def take_then(events):
	'''A scripted read that takes the queue directly, as the backuper's startup take does (no flag), then returns events.'''
	def read(queue):
		queue.take()
		return events
	return read


@pytest.mark.unit
def test_an_event_in_a_new_folder_after_an_unsignalled_take_is_queued(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	# d gets wd 2; the take happens before read 1 returns, so its event in d came after the take
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], take_then([(flags.CREATE, 'x', 0, 2)])]
	queue, flag, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	assert not flag.is_set()
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/d/x')]


@pytest.mark.unit
def test_an_event_in_a_new_folder_before_any_take_is_discarded(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], [(flags.CREATE, 'x', 0, 2)]]
	queue, _, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	# the batch's recursive copy of d holds x
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/d')]


@pytest.mark.unit
def test_a_new_folders_event_read_before_the_take_is_discarded_and_one_after_kept(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	reads = [[(flags.CREATE | flags.ISDIR, 'd', 0)], [(flags.CREATE, 'x', 0, 2)], take_then([(flags.CREATE, 'y', 0, 2)])]
	queue, _, _ = scripted_watch(monkeypatch, m, reads, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	# d went with the batch taken; x happened before it, y may come after the copy passed d
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/d/y')]


@pytest.mark.unit
def test_a_folder_renamed_before_its_create_is_handled_is_watched_at_its_new_name(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	def made_and_renamed(queue):
		# mkdir d; mv d e: both done before the watcher reads either, so d is gone when its create is handled
		os.mkdir(os.path.join(m, 'e'))
		return [(flags.CREATE | flags.ISDIR, 'd', 0), (flags.MOVED_FROM | flags.ISDIR, 'd', 7), (flags.MOVED_TO | flags.ISDIR, 'e', 7)]
	reads = [made_and_renamed, take_then([(flags.CREATE, 'x', 0, 2)])]
	queue, _, _ = scripted_watch(monkeypatch, m, reads, watches={}, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	# e got the next watch, 2, and a change in it reaches the queue
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/e/x')]


@pytest.mark.unit
def test_a_chain_of_renames_before_the_watcher_catches_up_ends_watched_at_its_last_name(job, monkeypatch):
	flags = rv.inotify_simple.flags
	m = job.monitor
	def made_and_renamed_twice(queue):
		os.mkdir(os.path.join(m, 'f'))
		return [(flags.CREATE | flags.ISDIR, 'd', 0), (flags.MOVED_FROM | flags.ISDIR, 'd', 7), (flags.MOVED_TO | flags.ISDIR, 'e', 7),
			(flags.MOVED_FROM | flags.ISDIR, 'e', 8), (flags.MOVED_TO | flags.ISDIR, 'f', 8)]
	reads = [made_and_renamed_twice, take_then([(flags.CREATE, 'x', 0, 2)])]
	queue, _, _ = scripted_watch(monkeypatch, m, reads, watches={}, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=3600)
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/f/x')]


@pytest.mark.unit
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
	queue, _, _ = scripted_watch(monkeypatch, m, [rename, count], watches=watches, irm=irm, min_snapshot_delay_seconds=3600,
		max_shapshot_delay_seconds=3600)
	# the walk of e hands back the watches e and e/s had: none is added or counted twice
	assert counts == [(3, 3)]
	assert [(e.event, e.path) for e in queue] == [('create', f'{m}/e/s/x')]


def journal_state(job):
	st = os.stat(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME + '-journal'))
	return st.st_size, st.st_mtime_ns


def all_checked(job):
	'''V0 of a.txt and d/b.txt, its rows recorded checked at its commit (nothing reads a copy back, L9), then a full comparison that finds no difference and records its matched time, 200.'''
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	run_backup(job, matched_since=100)
	run_backup(job, matched_since=200)
	assert matched(job)[1] == 200


def collapsed(job, *events, touching=()):
	'''
	A batch of raw events (event, rel) whose entries collapse to none, backed up with its touched scopes, as the backuper runs
	one; touching adds rels to those scopes, as events the collapse took out would.
	'''
	raw = deque(rv.ChangeEvent(float(i), False, event, os.path.join(job.monitor, rel), None) for i, (event, rel) in enumerate(events, 1))
	entries = rv.change_events_to_backup_entries(deque(raw), job.monitor)
	assert not entries
	scopes = rv.touched_scopes(deque(list(raw) + [rv.ChangeEvent(9.0, False, 'attrib', os.path.join(job.monitor, rel), None) for rel in touching]), job.monitor)
	return run_backup(job, entries, touched=scopes, matched_since=time.time_ns())


@pytest.mark.unit
def test_a_collapsed_batch_with_no_difference_commits_nothing(job):
	# fails on main: a file made and removed, its batch backed up with its touched scopes and no entries
	all_checked(job)
	before, before_journal, matched_before, versions_before = header_counter(job.job_vault), journal_state(job), matched(job), len(committed_versions(job))
	time.sleep(0.01)
	tmp = os.path.join(job.monitor, 'tmp.txt')
	open(tmp, 'w').write('t')
	os.remove(tmp)
	collapsed(job, ('create', 'tmp.txt'), ('delete', 'tmp.txt'))
	assert header_counter(job.job_vault) == before
	assert journal_state(job) == before_journal
	assert matched(job) == matched_before and len(committed_versions(job)) == versions_before


@pytest.mark.unit
def test_a_full_comparison_with_no_difference_moves_the_counter_once(job, monkeypatch):
	# fails on main (two): the comparison's commit rewrites the version row, then the no-differences commit writes the rest
	all_checked(job)
	moved = []
	real = rv.VaultManifest.commit
	def commit(self, *args, **kwargs):
		counter = header_counter(job.job_vault)
		real(self, *args, **kwargs)
		moved.append(header_counter(job.job_vault) != counter)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	since = time.time_ns()
	run_backup(job, matched_since=since)
	assert sum(moved) == 1 and matched(job)[1] == since


@pytest.mark.unit
def test_a_collapsed_batch_reading_a_copy_back_commits_its_record(job):
	# pin: a row set unchecked by hand in the touched scope: the comparison reads the copy back, and its record commits
	all_checked(job)
	manifest = rv.VaultManifest(job.job_vault)
	manifest.conn.execute("UPDATE entries SET unchecked = 1 WHERE path = 'a.txt'")
	manifest.close()
	before = header_counter(job.job_vault)
	tmp = os.path.join(job.monitor, 'a.txt.tmp')
	open(tmp, 'w').write('t')
	os.remove(tmp)
	collapsed(job, ('create', 'a.txt.tmp'), ('delete', 'a.txt.tmp'), touching=['a.txt'])
	assert header_counter(job.job_vault) != before
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.lookup('a.txt').unchecked == 0
	finally:
		manifest.close()


@pytest.mark.unit
def test_a_skip_list_change_commits_its_fingerprint_with_no_difference(job):
	# pin
	all_checked(job)
	skip_list = rv.SkipList(job.monitor, ['*.tmp'])
	run_backup(job, skip_list=skip_list)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.skip_fingerprint == skip_list.fingerprint
	finally:
		manifest.close()


@pytest.mark.unit
def test_a_starts_full_comparison_with_no_difference_moves_the_matched_time(job, poll_fast):
	# pin: the start's own full comparison is a full comparison, so its matched time moves though nothing differs
	all_checked(job)
	before = time.time_ns()
	startup = rv.JobStartup(job.job_name, job.monitor)
	startup.watching.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(),
		job.monitor, job.vault, 'N/A', threading.Event()), kwargs=dict(startup=startup), daemon=True)
	thread.start()
	try:
		wait_until(lambda: matched(job)[1] >= before, message='the start moved no matched time')
	finally:
		stop_backuper(thread)
	assert len(committed_versions(job)) == 1 and before <= matched(job)[1] <= time.time_ns()
