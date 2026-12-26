import contextlib
import errno
import os
import shutil
import stat
import threading
import time
import pytest
import reverberator as rv
from tests.harness import a_mode_other_than, change_list_of, committed_versions, deep_tree, listed_folder, on_folder_open, run_backup, seed_monitor, wait_for_committed_count, wait_until, write_rule
from tests.test_history import hist, moves

pytestmark = pytest.mark.inotify

needs_unreadable = pytest.mark.skipif(os.geteuid() == 0, reason='as root a mode-000 file reads: Docker runs this as uid 65534')


def _events(to_process, lock):
	with lock:
		return list(to_process)


def _wait_watch_ready(job, to_process, lock):
	# a name of its own for each wait: an earlier wait's create can still be queued, and says nothing of what came since
	probe = os.path.join(job.monitor, f'.watch_ready_{time.monotonic_ns()}')
	def ready():
		if os.path.exists(probe):
			os.remove(probe)
		open(probe, 'w').write('1')
		return any(e.event == 'create' and e.path == probe for e in _events(to_process, lock))
	wait_until(ready, message='watcher not ready')


def _consume_batch(to_process, lock, to_process_flag):
	'''Drain to_process then clear the flag, same order as backuper.'''
	wait_until(to_process_flag.is_set, message='watcher did not signal process')
	with lock:
		to_process.take()
	to_process_flag.clear()


def _start_watch(job, to_process, to_process_flag, min_snapshot_delay_seconds=0, max_shapshot_delay_seconds=60):
	lock = threading.Lock()
	irm = rv.inotify_resource_manager()
	thread = threading.Thread(
		target=rv.watchFolder,
		kwargs=dict(
			monitor_path=job.monitor,
			to_process=to_process,
			to_process_lock=lock,
			to_process_flag=to_process_flag,
			irm=irm,
			min_snapshot_delay_seconds=min_snapshot_delay_seconds,
			max_shapshot_delay_seconds=max_shapshot_delay_seconds,
		),
		daemon=True,
	)
	thread.start()
	return thread, lock


def test_a_read_time_past_a_change_means_its_event_is_queued(job, poll_fast):
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		path = os.path.join(job.monitor, 'f.txt')
		open(path, 'w').write('a')
		done = time.time_ns()
		def published():
			with lock:
				return (to_process.read_wall_ns or 0) > done, [e for e in to_process if e.path == path and e.event == 'create']
		wait_until(lambda: published()[0], message='no read time past the change')
		assert published()[1]
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_a_log_removed_under_its_writer_holds_no_backup_back(job, poll_fast):
	# a program holds a file open, somebody removes it, and the program goes on writing into it every 0.1 s: no file of the tree changes by that, and a document
	# saved meanwhile is backed up once the tree is quiet for 1 s, not at the maximum of a minute
	if not os.major(os.stat(job.monitor).st_dev):
		pytest.skip('the temp folder is on a filesystem with no disk\'s device number, where every event stays')
	to_process, flag, stop = rv.ChangeEventQueue(job.monitor), threading.Event(), threading.Event()
	log = os.path.join(job.monitor, 'log')
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=1)
	def write(f):
		while not stop.wait(0.1):
			f.write(b'x')
	with open(log, 'wb', buffering=0) as f:
		writer = threading.Thread(target=write, args=(f,), daemon=True)
		try:
			_wait_watch_ready(job, to_process, lock)
			os.remove(log)
			_consume_batch(to_process, lock, flag)
			writer.start()
			open(os.path.join(job.monitor, 'doc'), 'w').write('d')
			assert flag.wait(8), 'no backup signalled within 8 s'
			assert {e.path for e in _events(to_process, lock)} == {os.path.join(job.monitor, 'doc')}
		finally:
			stop.set()
			if writer.is_alive():
				writer.join(2)
			rv.GREEN_LIGHT.clear()
			thread.join(timeout=2)
			rv.GREEN_LIGHT.set()


def test_file_create_modify_delete_attrib(job, poll_fast):
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		path = os.path.join(job.monitor, 'f.txt')
		open(path, 'w').write('a')
		wait_until(lambda: any(e.event == 'create' and e.path.endswith('f.txt') for e in _events(to_process, lock)), message='no create')
		open(path, 'w').write('ab')
		wait_until(lambda: any(e.event == 'modify' and e.path.endswith('f.txt') for e in _events(to_process, lock)), message='no modify')
		os.chmod(path, 0o600)
		wait_until(lambda: any(e.event == 'attrib' and e.path.endswith('f.txt') for e in _events(to_process, lock)), message='no attrib')
		os.remove(path)
		wait_until(lambda: any(e.event == 'delete' and e.path.endswith('f.txt') for e in _events(to_process, lock)), message='no delete')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_file_rename_move_or_equivalent(job, poll_fast):
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('x')
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		os.rename(os.path.join(job.monitor, 'a.txt'), os.path.join(job.monitor, 'b.txt'))
		def ok():
			evs = _events(to_process, lock)
			moves = [e for e in evs if e.event == 'move' and e.path.endswith('b.txt')]
			if moves and moves[0].moved_from and moves[0].moved_from.endswith('a.txt'):
				return True
			creates = [e for e in evs if e.event == 'create' and e.path.endswith('b.txt')]
			return bool(creates)
		wait_until(ok, message='rename produced neither move nor delete+create')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_mkdir_p_watches_child_create(job, poll_fast):
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		dpath = os.path.join(job.monitor, 'd')
		os.mkdir(dpath)
		wait_until(
			lambda: any(e.event == 'create' and e.path.rstrip('/') == dpath for e in _events(to_process, lock)),
			message='mkdir d not seen',
		)
		_consume_batch(to_process, lock, flag)
		epath = os.path.join(dpath, 'e')
		os.mkdir(epath)
		wait_until(
			lambda: any(e.event == 'create' and e.path.rstrip('/') == epath for e in _events(to_process, lock)),
			message='mkdir e not seen',
		)
		_consume_batch(to_process, lock, flag)
		child = os.path.join(epath, 'z.txt')
		open(child, 'w').write('z')
		wait_until(
			lambda: any(e.event == 'create' and e.path.endswith('z.txt') for e in _events(to_process, lock)),
			message='child create not seen under mkdir -p',
		)
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def _has_create(to_process, lock, path):
	return any(e.event == 'create' and e.path.rstrip('/') == path for e in _events(to_process, lock))


def test_new_dir_events_recorded_after_an_unsignalled_take(job, poll_fast):
	# the backuper's startup take sets no flag and clears none
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=86400)
	try:
		_wait_watch_ready(job, to_process, lock)
		dpath = os.path.join(job.monitor, 'd')
		os.mkdir(dpath)
		wait_until(lambda: _has_create(to_process, lock, dpath), message='mkdir d not seen')
		with lock:
			to_process.take()
		child = os.path.join(dpath, 'f.txt')
		open(child, 'w').write('f')
		wait_until(lambda: _has_create(to_process, lock, child), message='file in new dir lost after an unsignalled take')
		assert not flag.is_set()
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_a_watcher_started_with_the_flag_set_records_new_dir_events_after_the_next_take(job, poll_fast):
	# a restarted watcher finds its predecessor's signal still set: the batch is not taken yet
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	flag.set()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=0, max_shapshot_delay_seconds=0)
	try:
		_wait_watch_ready(job, to_process, lock)
		dpath = os.path.join(job.monitor, 'd')
		os.mkdir(dpath)
		wait_until(lambda: _has_create(to_process, lock, dpath), message='mkdir d not seen')
		before = os.path.join(dpath, 'a.txt')
		open(before, 'w').write('a')
		marker = os.path.join(job.monitor, 'marker.txt')
		open(marker, 'w').write('m')
		wait_until(lambda: _has_create(to_process, lock, marker), message='marker not seen')
		# the batch's recursive copy of d holds a.txt
		assert not _has_create(to_process, lock, before)
		with lock:
			to_process.take()
		after = os.path.join(dpath, 'b.txt')
		open(after, 'w').write('b')
		wait_until(lambda: _has_create(to_process, lock, after), message='file in new dir lost after the next take')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_subdir_created_inside_new_dir_before_batch_is_watched(job, poll_fast):
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		dpath = os.path.join(job.monitor, 'd')
		os.mkdir(dpath)
		wait_until(lambda: _has_create(to_process, lock, dpath), message='mkdir d not seen')
		# d's events are now discarded until its batch is taken: d's recursive copy will hold e
		epath = os.path.join(dpath, 'e')
		os.mkdir(epath)
		# events arrive in order, so once the probe shows up the create of e was handled
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		child = os.path.join(epath, 'z.txt')
		open(child, 'w').write('z')
		wait_until(lambda: _has_create(to_process, lock, child), message='file in a subdir made inside a new dir not seen')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_dir_moved_into_new_dir_before_batch_reports_new_paths(job, poll_fast):
	os.makedirs(os.path.join(job.monitor, 'old', 'sub'))
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		dpath = os.path.join(job.monitor, 'd')
		os.mkdir(dpath)
		wait_until(lambda: _has_create(to_process, lock, dpath), message='mkdir d not seen')
		moved = os.path.join(dpath, 'sub')
		os.rename(os.path.join(job.monitor, 'old', 'sub'), moved)
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		child = os.path.join(moved, 'y.txt')
		open(child, 'w').write('y')
		wait_until(
			lambda: any(e.event == 'create' and e.path.endswith('y.txt') for e in _events(to_process, lock)),
			message='file in a dir moved into a new dir not seen',
		)
		assert {e.path for e in _events(to_process, lock) if e.path.endswith('y.txt')} == {child}
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_new_dir_events_recorded_after_batch_taken_when_max_delay_rearms(job, poll_fast):
	# a busy tree never goes quiet for the min delay, so only the max delay signals the backuper
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=3600, max_shapshot_delay_seconds=0)
	try:
		_wait_watch_ready(job, to_process, lock)
		dpath = os.path.join(job.monitor, 'd')
		os.mkdir(dpath)
		wait_until(lambda: _has_create(to_process, lock, dpath), message='mkdir d not seen')
		wait_until(flag.is_set, message='watcher did not signal process')
		# the backuper takes the batch holding d's recursive copy while the watcher is still
		# appending other events, so the watcher's next pass finds work queued and the flag clear
		with lock:
			to_process.take()
		busy = os.path.join(job.monitor, 'busy.txt')
		open(busy, 'w').write('b')
		wait_until(lambda: _has_create(to_process, lock, busy), message='busy create not seen')
		flag.clear()
		child = os.path.join(dpath, 'x.txt')
		open(child, 'w').write('x')
		wait_until(lambda: _has_create(to_process, lock, child), message='file in new dir lost after its batch was taken')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_queue_overflow_full_scan_or_skip(job, poll_fast):
	to_process = rv.ChangeEventQueue()
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag)
	try:
		_wait_watch_ready(job, to_process, lock)
		for i in range(20000):
			open(os.path.join(job.monitor, f'f{i}.txt'), 'w').write('x')
		try:
			wait_until(
				lambda: any(e.event == 'full_scan' for e in _events(to_process, lock)),
				timeout=2.0,
				message='no full_scan',
			)
		except AssertionError:
			pytest.skip('could not fill inotify queue on this kernel')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


def test_long_queue_becomes_one_full_scan_only_when_memory_is_short(job, poll_fast, monkeypatch):
	# on a machine with memory to spare, a busy job keeps every event however long it waits to back up
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 50)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	memory = {'state': (8 << 30, 16 << 30, 0.0)}
	monkeypatch.setattr(rv, 'read_memory_state', lambda: memory['state'])
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=3600)
	try:
		_wait_watch_ready(job, to_process, lock)
		for i in range(200):
			open(os.path.join(job.monitor, f'f{i}.txt'), 'w').write('x')
		wait_until(lambda: sum(e.event == 'create' for e in _events(to_process, lock)) >= 200, message='creates not queued')
		memory['state'] = (8 << 30, 16 << 30, 40.0)
		open(os.path.join(job.monitor, 'stalled.txt'), 'w').write('x')
		wait_until(lambda: [e.event for e in _events(to_process, lock)] == ['full_scan'], message='no lone full_scan')
		open(os.path.join(job.monitor, 'later.txt'), 'w').write('x')
		# nothing to wait for when the event is dropped: give the watcher a few reads to pick it up
		time.sleep(0.5)
		assert [(e.event, e.path) for e in _events(to_process, lock)] == [('full_scan', job.monitor)]
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


def test_recreated_monitored_root_is_compared_with_the_vault(job, poll_fast, monkeypatch):
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.2)
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a')
	to_process = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	flag = rv.FS_SIGNATURE_MONITOR.register(job.monitor, 'N/A')
	watched = []
	real_init = rv.initializeFolderWatchers
	def counting_init(inotify_obj, path, *args, **kwargs):
		result = real_init(inotify_obj, path, *args, **kwargs)
		if path == job.monitor:
			watched.append(result)
		return result
	monkeypatch.setattr(rv, 'initializeFolderWatchers', counting_init)
	thread = threading.Thread(target=rv.watcher, args=(flag, job.monitor, to_process, lock, threading.Event(),
		rv.inotify_resource_manager(), 0, 60), kwargs=dict(job=control, monitor_signature='N/A'), daemon=True)
	thread.start()
	try:
		wait_until(lambda: len(watched) == 1, message='root not watched')
		assert not to_process.full_scan_requested
		# the monitored root moves away and a new one takes its place: nothing tells what changed, so it is compared
		os.rename(job.monitor, job.monitor + '.old')
		os.makedirs(job.monitor)
		open(os.path.join(job.monitor, 'new.txt'), 'w').write('new')
		wait_until(lambda: len(watched) == 2, message='new root not watched')
		wait_until(lambda: to_process.full_scan_requested, timeout=2, message='new root never compared')
	finally:
		control.fail('test done')
		thread.join(timeout=3)
		rv.FS_SIGNATURE_MONITOR.unregister(job.monitor, 'N/A', flag)
	assert not thread.is_alive()


@contextlib.contextmanager
def _quiet_watch(job, max_shapshot_delay_seconds=60):
	'''A real watcher at a 1 s quiet hand-over and the default pair timeout, ready and with its first batch taken.'''
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=1, max_shapshot_delay_seconds=max_shapshot_delay_seconds)
	try:
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		yield to_process, lock, flag
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def taken(to_process, lock, flag):
	'''The batch the watcher signals, taken as the backuper takes it.'''
	wait_until(flag.is_set, timeout=5, message='watcher did not signal process')
	with lock:
		batch = to_process.take()
	flag.clear()
	return batch


def rels(job, events):
	return [(e.event, os.path.relpath(e.path, job.monitor)) for e in events]


def test_a_file_moved_into_a_new_folder_leaves_only_its_new_place(job, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	with _quiet_watch(job) as (to_process, lock, flag):
		os.mkdir(os.path.join(job.monitor, 'd'))
		os.rename(os.path.join(job.monitor, 'a.txt'), os.path.join(job.monitor, 'd', 'a.txt'))
		batch = taken(to_process, lock, flag)
	assert ('delete', 'a.txt') in rels(job, batch)
	version = run_backup(job, rv.change_events_to_backup_entries(batch, job.monitor), touched=rv.touched_scopes(batch, job.monitor))[-1]
	assert not os.path.lexists(os.path.join(version, 'a.txt'))
	assert open(os.path.join(version, 'd', 'a.txt')).read() == 'a'


def test_an_attrib_after_a_move_through_the_real_watcher_reads_as_the_move(job, poll_fast):
	# FAILS: mv e d; chmod d/f in one batch of the real watcher: a move within the tree keeps the folder's own watch (move_watches()), so the
	# chmod of d/f comes on it and reaches the batch beside the move, and 0.55.8's history of d/f read the row's 'attrib' over the move that
	# brought e/f there
	seed_monitor(job, {'e/f': 'f', 'keep.txt': 'k'})
	os.chmod(os.path.join(job.monitor, 'e', 'f'), 0o644)
	run_backup(job)
	with _quiet_watch(job) as (to_process, lock, flag):
		os.rename(os.path.join(job.monitor, 'e'), os.path.join(job.monitor, 'd'))
		os.chmod(os.path.join(job.monitor, 'd', 'f'), 0o600)
		batch = taken(to_process, lock, flag)
	assert ('attrib', 'd/f') in rels(job, batch)
	run_backup(job, rv.change_events_to_backup_entries(batch, job.monitor), touched=rv.touched_scopes(batch, job.monitor))
	assert moves(hist(job, 'd/f')) == [(1, 'move', f'{job.monitor}/e/f')]


def test_a_move_out_that_is_the_last_event_lands_in_its_batch(job, tmp_path, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	with _quiet_watch(job) as (to_process, lock, flag):
		open(os.path.join(job.monitor, 'b.txt'), 'w').write('b')
		os.rename(os.path.join(job.monitor, 'a.txt'), str(tmp_path / 'a.txt'))
		got = rels(job, taken(to_process, lock, flag))
	assert [r for r in got if r[0] in ('create', 'delete')] == [('create', 'b.txt'), ('delete', 'a.txt')]


def test_a_move_out_alone_is_handed_over(job, tmp_path, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	with _quiet_watch(job) as (to_process, lock, flag):
		os.rename(os.path.join(job.monitor, 'a.txt'), str(tmp_path / 'a.txt'))
		assert rels(job, taken(to_process, lock, flag)) == [('delete', 'a.txt')]


def test_a_create_at_a_move_outs_source_keeps_the_order(job, tmp_path, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	with _quiet_watch(job) as (to_process, lock, flag):
		os.rename(os.path.join(job.monitor, 'a.txt'), str(tmp_path / 'a.txt'))
		open(os.path.join(job.monitor, 'a.txt'), 'w').write('new')
		got = rels(job, taken(to_process, lock, flag))
	assert [r for r in got if r[0] in ('create', 'delete')] == [('delete', 'a.txt'), ('create', 'a.txt')]


def test_a_folder_moved_out_before_a_quiet_hand_over_is_gone_and_unwatched(job, tmp_path, poll_fast):
	seed_monitor(job, {'d/sub/x': 'x', 'keep.txt': 'k'})
	run_backup(job)
	with _quiet_watch(job) as (to_process, lock, flag):
		os.rename(os.path.join(job.monitor, 'd'), str(tmp_path / 'd'))
		batch = taken(to_process, lock, flag)
		assert rels(job, batch) == [('delete', 'd')]
		open(str(tmp_path / 'd' / 'sub' / 'y'), 'w').write('y')
		_wait_watch_ready(job, to_process, lock)
		assert not [e for e in _events(to_process, lock) if e.path.startswith(os.path.join(job.monitor, 'd') + '/')]
	version = run_backup(job, rv.change_events_to_backup_entries(batch, job.monitor), touched=rv.touched_scopes(batch, job.monitor))[-1]
	assert not os.path.lexists(os.path.join(version, 'd'))


def test_a_move_out_reaches_a_batch_signalled_before_it(job, tmp_path, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	with _quiet_watch(job) as (to_process, lock, flag):
		open(os.path.join(job.monitor, 'b.txt'), 'w').write('b')
		wait_until(flag.is_set, timeout=5)                 # signalled, not taken: the backuper is busy
		os.rename(os.path.join(job.monitor, 'a.txt'), str(tmp_path / 'a.txt'))
		wait_until(lambda: ('delete', 'a.txt') in rels(job, _events(to_process, lock)), timeout=5)



def busy_takes(job, to_process, lock, flag, after):
	'''
	Write a new file every 0.1 s, so the tree is never quiet, and take each batch the watcher signals, until two more
	after the first batch for which after(rels) holds: a move-out read before that batch's take then has a whole read
	behind it, so the last batch carries it if it is still held.
	'''
	batches = []
	more = None
	deadline = time.monotonic() + 10
	k = 0
	while time.monotonic() < deadline:
		open(os.path.join(job.monitor, f'busy_{k}.txt'), 'w').write('b')
		k += 1
		if flag.is_set():
			batches.append(taken(to_process, lock, flag))
			if more is not None:
				more -= 1
				if not more:
					return batches
			elif after(rels(job, batches[-1])):
				more = 2
		time.sleep(0.1)
	raise AssertionError('the watcher signalled no batch')


def back_up_each(job, batches):
	for batch in batches:
		version = run_backup(job, rv.change_events_to_backup_entries(batch, job.monitor), touched=rv.touched_scopes(batch, job.monitor))[-1]
	return version


def test_a_file_moved_into_a_new_folder_while_the_tree_is_busy_leaves_only_its_new_place(job, poll_fast):
	seed_monitor(job, {'f.txt': 'f', 'keep.txt': 'k'})
	run_backup(job)
	with _quiet_watch(job, max_shapshot_delay_seconds=0) as (to_process, lock, flag):
		os.mkdir(os.path.join(job.monitor, 'd'))
		os.rename(os.path.join(job.monitor, 'f.txt'), os.path.join(job.monitor, 'd', 'f.txt'))
		batches = busy_takes(job, to_process, lock, flag, lambda got: ('create', 'd') in got)
	# taken at max-delay hand-overs while the move-out is still held: none of them has its delete
	assert not [b for b in batches if ('delete', 'f.txt') in rels(job, b)]
	version = back_up_each(job, batches)
	assert not os.path.lexists(os.path.join(version, 'f.txt'))
	assert open(os.path.join(version, 'd', 'f.txt')).read() == 'f'


def test_a_folder_moved_out_while_the_tree_is_busy_is_gone_from_the_version(job, tmp_path, poll_fast):
	seed_monitor(job, {'d/sub/x': 'x', 'keep.txt': 'k'})
	run_backup(job)
	with _quiet_watch(job, max_shapshot_delay_seconds=0) as (to_process, lock, flag):
		os.rename(os.path.join(job.monitor, 'd'), str(tmp_path / 'd'))
		batches = busy_takes(job, to_process, lock, flag, lambda got: True)
	assert not [b for b in batches if ('delete', 'd') in rels(job, b)]
	version = back_up_each(job, batches)
	assert not os.path.lexists(os.path.join(version, 'd'))
	assert open(os.path.join(version, 'keep.txt')).read() == 'k'


def test_a_folder_made_while_the_walk_reads_its_parent_is_watched(job, poll_fast, monkeypatch):
	a = os.path.join(job.monitor, 'd', 'a')
	os.makedirs(a)
	b = os.path.join(a, 'b')
	real = os.scandir
	class Listing:
		# as cp -r or tar x goes on: b is made in a right after the walk has listed a
		def __init__(self, entries):
			self.entries = entries
		def __enter__(self):
			return self
		def __iter__(self):
			return iter(self.entries)
		def __exit__(self, *exc_info):
			self.close()
		def close(self):
			self.entries.close()
			if not os.path.exists(b):
				os.mkdir(b)
	def scandir(path='.'):
		entries = real(path)
		return Listing(entries) if listed_folder(path) == os.path.realpath(a) else entries
	monkeypatch.setattr(os, 'scandir', scandir)
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=0.2)
	try:
		_wait_watch_ready(job, to_process, lock)
		assert os.path.isdir(b)
		_consume_batch(to_process, lock, flag)
		x = os.path.join(b, 'x.txt')
		open(x, 'w').write('a later change in the folder made during the walk')
		wait_until(lambda: _has_create(to_process, lock, x), timeout=3, message='a change in the folder made during the walk is not queued')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def _kernel_watches(inotify_obj):
	with open(f'/proc/self/fdinfo/{inotify_obj.fileno()}', encoding='utf-8') as f:
		return sum(line.startswith('inotify wd:') for line in f)


def _fail_open(monkeypatch, folder, code=errno.EIO, reached=None):
	'''Every open of folder for a listing fails with code (on_folder_open()) until the stop() returned is called. Each failure is appended
	to reached, when given: a test that works through this stand-in asserts that list is not empty.'''
	failing = {'on': True}
	def fail():
		if failing['on']:
			if reached is not None:
				reached.append(folder)
			raise OSError(code, os.strerror(code), folder)
	on_folder_open(monkeypatch, folder, fail)
	return lambda: failing.update(on=False)


WATCH_FLAGS = rv.inotify_simple.flags.CREATE | rv.inotify_simple.flags.MODIFY


def test_an_unreadable_folder_gives_its_watch_back_and_is_left_unwatched(tmp_path, monkeypatch):
	for rel in ('k/s', 'u/v'):
		os.makedirs(tmp_path / rel)
	root, k, u = str(tmp_path), str(tmp_path / 'k'), str(tmp_path / 'u')
	_fail_open(monkeypatch, u)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		assert rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched) != -1
		# nothing can be told about what is in u: neither it nor v is watched
		assert sorted(path.rstrip('/') for path in wdDic.values()) == [root, k, os.path.join(k, 's')]
		assert irm.current_user_watches == len(wdDic) == _kernel_watches(inotify_obj)
	assert unwatched == {u}


def _removed_at_its_listing(monkeypatch, folder):
	'''folder is removed when it is opened for a listing, just before the kernel's open: a folder made and removed while a walk passed.'''
	def remove():
		if os.path.isdir(folder):
			shutil.rmtree(folder)
	on_folder_open(monkeypatch, folder, remove)


def _watcher_lines(monkeypatch):
	'''The watcher's log lines from now on, as (message, whether an error line).'''
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda monitor_path, message, error=False, ok=False: lines.append((message, error)))
	return lines


def test_the_watchers_walk_logs_no_unreadable_line_for_a_subfolder_gone_before_its_turn(tmp_path, monkeypatch):
	# a folder the walk listed and that went before the walk opened it: one info line, its watch given back, nothing left unwatched.
	# Fails on 82732dd: an "Error scanning" ERROR line and a "Not watching unreadable folder" ERROR line
	for rel in ('k/s', 'u/v'):
		os.makedirs(tmp_path / rel)
	root, k, u = str(tmp_path), str(tmp_path / 'k'), str(tmp_path / 'u')
	_removed_at_its_listing(monkeypatch, u)
	lines = _watcher_lines(monkeypatch)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		assert rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched) != -1
		assert sorted(path.rstrip('/') for path in wdDic.values()) == [root, k, os.path.join(k, 's')]
		assert irm.current_user_watches == len(wdDic) == _kernel_watches(inotify_obj)
	assert unwatched == set()
	assert [message for message, error in lines if error] == []
	assert len([message for message, _ in lines if message.startswith(f'{u} was gone when the walk reached it: ')]) == 1


def test_a_new_folder_gone_before_its_walk_opens_it_is_one_info_line(tmp_path, monkeypatch):
	# review focus 1: the watcher walks each new folder as its create comes (a mkdir by git or a build), and one removed before the
	# walk opens it gets one info line: no ERROR line, no "Not watching unreadable folder" line, and it is not left unwatched.
	# Fails on 82732dd: "Error scanning ..." at ERROR
	new = str(tmp_path / 'new')
	os.makedirs(os.path.join(new, 'sub'))
	_removed_at_its_listing(monkeypatch, new)
	lines = _watcher_lines(monkeypatch)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		rv.initializeFolderWatchers(inotify_obj, new, wdDic, irm, WATCH_FLAGS, unwatched=unwatched)
	assert unwatched == set()
	assert [message for message, error in lines if error] == []
	assert len([message for message, _ in lines if message.startswith(f'{new} was gone when the walk reached it: ')]) == 1


def test_a_walk_again_of_a_folder_that_keeps_its_watch_logs_no_second_adding_watch_line(tmp_path, monkeypatch):
	# pin (the retry walks a folder that is no monitored root as its own root): d, watched by a walk that could not list it (a stand-in, EIO),
	# keeps its watch and stays unwatched; walked again by the same call retry_unwatched() makes for a folder (follow_root=False, quiet for d:
	# the call alone, as retry_unwatched() would not reach it here, its quiet look failing at the stand-in's open first), it still fails and
	# finds the watch held: the first walk logged the one 'Adding watch for d' line, the second adds no watch and logs no such line (its
	# 'Watching 0 sub folders' line comes), and no watch is added twice. 0194c36 logged a second 'Adding watch for' line, nothing added
	from tests.test_io_errors import _listing_fails
	d = str(tmp_path / 'm' / 'd')
	os.makedirs(os.path.join(d, 'x'))
	listing = _listing_fails(monkeypatch, d)
	lines = _watcher_lines(monkeypatch)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		for quiet in (frozenset(), frozenset({d})):
			assert rv.initializeFolderWatchers(inotify_obj, d, wdDic, irm, WATCH_FLAGS, unwatched=unwatched, follow_root=False, quiet=quiet) != -1
			assert unwatched == {d} and [path.rstrip('/') for path in wdDic.values()] == [d]
		assert listing['count'] == 2, 'the stand-in was not reached by both walks'
		assert irm.current_user_watches == len(wdDic) == _kernel_watches(inotify_obj)
	assert [message for message, _ in lines if message.startswith('Adding watch for ')] == [f'Adding watch for {d}']


def _outside_and_swap(tmp_path, folder):
	'''
	A folder beside the tree, with a subfolder, and the swap of folder for a link to it, as mv folder folder.old; ln -s /srv/other
	folder does it (once): (outside, its subfolder, the swap).
	'''
	outside = str(tmp_path / 'outside')
	os.makedirs(os.path.join(outside, 'sub'))
	open(os.path.join(outside, 'secret.txt'), 'w').write('not in the tree')
	def swap():
		if not os.path.islink(folder):
			os.rename(folder, str(tmp_path / 'aside'))
			os.symlink(outside, folder)
	return outside, os.path.join(outside, 'sub'), swap


@pytest.mark.parametrize('swap', ['before_its_watch', 'between_its_watch_and_its_open'])
def test_a_folder_replaced_by_a_link_is_never_watched_through_it(tmp_path, monkeypatch, swap):
	# spec section 2, test 5: d, listed by the walk, is replaced by a link to a folder outside the tree before its watch is added,
	# or after its watch and before the walk opens it: no watch on the outside folder or the one in it, nothing watched through
	# the link, and no ERROR line. Fails on ed959e0: add_watch follows the link at d's path (given with its /), and the walk
	# lists the outside folder through it, watching its subfolder
	root = str(tmp_path / 'm')
	d = os.path.join(root, 'd')
	os.makedirs(os.path.join(d, 'x'))
	_, _, swap_d = _outside_and_swap(tmp_path, d)
	real_add = rv.inotify_simple.INotify.add_watch
	if swap == 'before_its_watch':
		def add_watch(self, path, mask):
			if os.path.abspath(path).rstrip('/') == d:
				swap_d()
			return real_add(self, path, mask)
		monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	else:
		on_folder_open(monkeypatch, d, swap_d)
	lines = _watcher_lines(monkeypatch)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		assert rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched) != -1
		assert os.path.islink(d)
		assert sorted(path.rstrip('/') for path in wdDic.values()) == [root]
		# the map holds the root alone, and the kernel holds no watch the map does not: none on the outside folder or its subfolder
		assert irm.current_user_watches == len(wdDic) == _kernel_watches(inotify_obj)
	assert unwatched == set()
	assert [message for message, error in lines if error] == []


@pytest.mark.parametrize('swap', ['before_its_watch', 'between_its_watch_and_its_open'])
def test_a_new_folder_replaced_by_a_link_before_its_walk_is_not_followed(job, tmp_path, poll_fast, monkeypatch, swap):
	# review focus 2 (beyond the spec): the watcher walks a folder made in the tree from that folder, which is not a configured
	# path; n, made, is replaced by a link to a folder outside the tree before its watch is added (the watch is refused, and the walk
	# never starts), or after its watch and before the walk opens it (the walk's own open of its root): nothing of the outside folder
	# is watched (the copy walk's half is in test_io_errors.py). Fails on ed959e0: the walk's root is watched and listed following
	# the link, so the outside folder and the one in it are watched; the second case fails with the walk's root opened following a
	# link (follow_root=True), which the first never reaches
	n = os.path.join(job.monitor, 'n')
	outside, sub, swap_n = _outside_and_swap(tmp_path, n)
	outside_ids = {(st.st_dev, st.st_ino) for st in (os.stat(outside), os.stat(sub))}
	# the folder each watch the watcher was given is on, as the kernel took it
	watched = {}
	# for each walk of n, the paths the watch map held right after it whose watch is on an outside folder: n's move-out, read
	# later, takes away what was watched at n
	after_n = []
	# whether n was still a folder, not yet a link, when each watch at n was added, the first one first
	folder_at_its_watch = []
	real_init = rv.initializeFolderWatchers
	def init(inotify_obj, path, wdDic, *args, **kwargs):
		wd = real_init(inotify_obj, path, wdDic, *args, **kwargs)
		if path.rstrip('/') == n:
			after_n.append([held for held_wd, held in wdDic.items() if watched.get(held_wd) in outside_ids])
		return wd
	monkeypatch.setattr(rv, 'initializeFolderWatchers', init)
	real_add = rv.inotify_simple.INotify.add_watch
	def add_watch(self, path, mask):
		if os.path.abspath(path).rstrip('/') == n:
			if swap == 'before_its_watch':
				swap_n()
			folder_at_its_watch.append(not os.path.islink(n))
		wd = real_add(self, path, mask)
		try:
			st = os.stat(path)
		except OSError:
			return wd
		watched[wd] = (st.st_dev, st.st_ino)
		return wd
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	if swap == 'between_its_watch_and_its_open':
		on_folder_open(monkeypatch, n, swap_n)
	with _ready_watch(job) as (to_process, lock, flag):
		os.mkdir(n)
		# its create, read before a later probe's, is handled with its walk
		_wait_watch_ready(job, to_process, lock)
		assert os.path.islink(n)
		assert after_n and [held for held in after_n if held] == []
		# the swap came where the test says: the first watch at n was added while n was a folder (the walk's open is what met the link),
		# or while it was a link already (the watch was refused); later looks at the link are refused too
		assert folder_at_its_watch and folder_at_its_watch[0] == (swap == 'between_its_watch_and_its_open')


@pytest.mark.parametrize('code, left_unwatched', [(errno.EACCES, True), (errno.ENOSPC, True), (errno.ENOENT, False), (errno.ENOTDIR, False)],
	ids=['EACCES', 'ENOSPC', 'ENOENT', 'ENOTDIR'])
def test_a_folder_whose_watch_fails_is_left_unwatched_unless_it_is_gone(tmp_path, code, left_unwatched):
	for rel in ('k/s', 'f/g'):
		os.makedirs(tmp_path / rel)
	root, f = str(tmp_path), str(tmp_path / 'f')
	class Failing:
		def __init__(self, inner):
			self.inner = inner
		def add_watch(self, path, mask):
			if path.rstrip('/') == f:
				raise OSError(code, os.strerror(code), path)
			return self.inner.add_watch(path, mask)
		def rm_watch(self, wd):
			return self.inner.rm_watch(wd)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		rv.initializeFolderWatchers(Failing(inotify_obj), root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched)
		assert f not in {path.rstrip('/') for path in wdDic.values()}
		assert irm.current_user_watches == len(wdDic) == _kernel_watches(inotify_obj)
	assert unwatched == ({f} if left_unwatched else set())


def test_a_tree_1200_levels_deep_is_watched_to_its_bottom(tmp_path, monkeypatch):
	# past Python's 1,000 frames the walk keeps a stack, not a call a level (spec section 2, P10): every folder is watched, and a
	# file made at the bottom raises its create. Fails on 591296d: the walk stops some 990 levels down at the recursion limit, taken
	# for an unreadable folder ("Error scanning ...: maximum recursion depth exceeded"), and the folders below are left unwatched
	root = str(tmp_path / 'm')
	bottom = deep_tree(root, 1200)
	lines = _watcher_lines(monkeypatch)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		assert rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched) != -1
		assert len(wdDic) == 1201
		assert [message for message, error in lines if error] == []
		assert unwatched == set()
		bottom_wd = next(wd for wd, path in wdDic.items() if path.rstrip('/') == bottom)
		open(os.path.join(bottom, 'new'), 'w').close()
		creates = [(event.wd, event.name) for event in inotify_obj.read(timeout=5000) if event.mask & rv.inotify_simple.flags.CREATE]
		assert creates == [(bottom_wd, 'new')]


def test_a_folder_watched_twice_is_counted_once(tmp_path):
	os.makedirs(tmp_path / 'k' / 's')
	irm = rv.inotify_resource_manager()
	wdDic = {}
	with rv.inotify_simple.INotify() as inotify_obj:
		rv.initializeFolderWatchers(inotify_obj, str(tmp_path), wdDic, irm, WATCH_FLAGS)
		# a folder made while its parent's walk ran is in the walk and raises its create, which watches it again
		rv.initializeFolderWatchers(inotify_obj, str(tmp_path / 'k'), wdDic, irm, WATCH_FLAGS)
		assert irm.current_user_watches == len(wdDic) == _kernel_watches(inotify_obj) == 3


def test_a_walk_tells_again_what_under_its_folder_is_unwatched(tmp_path, monkeypatch):
	for rel in ('u/v', 'u/w', 'k'):
		os.makedirs(tmp_path / rel)
	root, u, k = str(tmp_path), str(tmp_path / 'u'), str(tmp_path / 'k')
	stop = _fail_open(monkeypatch, u)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched)
		assert unwatched == {u}
		# u readable again, w not: a walk of u drops what it had and adds back what still fails; k is not walked
		unwatched.add(k)
		stop()
		stop = _fail_open(monkeypatch, os.path.join(u, 'w'))
		rv.initializeFolderWatchers(inotify_obj, u, wdDic, irm, WATCH_FLAGS, unwatched=unwatched)
		assert unwatched == {os.path.join(u, 'w'), k}
		stop()
		rv.initializeFolderWatchers(inotify_obj, u, wdDic, irm, WATCH_FLAGS, unwatched=unwatched)
		assert unwatched == {k}


def test_read_times_publish_again_once_an_unreadable_folder_is_made_again_and_walked(job, poll_fast, monkeypatch):
	bad = os.path.join(job.monitor, 'bad')
	os.makedirs(os.path.join(bad, 'sub'))
	stop = _fail_open(monkeypatch, bad)
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=0.2)
	try:
		_wait_watch_ready(job, to_process, lock)
		with lock:
			assert to_process.read_wall_ns is None
		stop()
		shutil.rmtree(bad)
		os.makedirs(os.path.join(bad, 'sub'))
		wait_until(lambda: _has_create(to_process, lock, bad), message='no create of bad')
		_consume_batch(to_process, lock, flag)
		x = os.path.join(bad, 'sub', 'x.txt')
		open(x, 'w').write('x')
		wait_until(lambda: _has_create(to_process, lock, x), message='bad/sub not watched after it was made again')
		def published():
			with lock:
				return to_process.read_wall_ns is not None
		wait_until(published, timeout=3, message='no read time though nothing is unwatched')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_a_folder_moved_ahead_of_the_walk_keeps_its_watch_at_its_new_name(job, poll_fast, monkeypatch):
	m = job.monitor
	F = os.path.join(m, 'A', 'F')
	os.makedirs(os.path.join(F, 'sub'))
	for i in range(6):
		os.makedirs(os.path.join(m, f'X{i}'))
	real = rv.inotify_simple.INotify.add_watch
	watched_paths, moved = set(), []
	def add_watch(self, path, mask):
		wd = real(self, path, mask)
		watched_paths.add(os.path.abspath(path).rstrip('/'))
		if not moved and os.path.abspath(path).rstrip('/') == F:
			targets = [os.path.join(m, f'X{i}') for i in range(6) if os.path.join(m, f'X{i}') not in watched_paths]
			if targets:
				# mv A/F X/G after F's watch is added and before F is read, into a folder the walk has not reached: no
				# MOVED_TO comes, reading F fails with ENOENT, and the walk later finds G with F's watch
				G = os.path.join(targets[0], 'G')
				os.rename(F, G)
				moved.append(G)
		return wd
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	to_process = rv.ChangeEventQueue(m)
	flag = threading.Event()
	thread, lock = _start_watch(job, to_process, flag, min_snapshot_delay_seconds=0.2)
	try:
		_wait_watch_ready(job, to_process, lock)
		assert moved, 'the walk reached every X before A'
		_consume_batch(to_process, lock, flag)
		direct = os.path.join(moved[0], 'direct.txt')
		open(direct, 'w').write('d')
		wait_until(lambda: _has_create(to_process, lock, direct), timeout=3, message='the moved folder lost its watch')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def _in_one_read(monkeypatch, step):
	'''Run step while the watcher waits to read, so every change step makes comes in the same read.'''
	real_read = rv.inotify_simple.INotify.read
	waiting, go = threading.Event(), threading.Event()
	def read(self, *args, **kwargs):
		waiting.set()
		go.wait(5)
		return real_read(self, *args, **kwargs)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'read', read)
	try:
		assert waiting.wait(5), 'the watcher did not read'
		step()
	finally:
		monkeypatch.setattr(rv.inotify_simple.INotify, 'read', real_read)
		go.set()


@contextlib.contextmanager
def _ready_watch(job, **watch_kwargs):
	'''A real watcher at a 0.2 s quiet hand-over, ready and with its first batch taken.'''
	to_process = rv.ChangeEventQueue(job.monitor)
	flag = threading.Event()
	lock = threading.Lock()
	thread = threading.Thread(target=rv.watchFolder, kwargs=dict(monitor_path=job.monitor, to_process=to_process, to_process_lock=lock,
		to_process_flag=flag, irm=rv.inotify_resource_manager(), min_snapshot_delay_seconds=0.2, **watch_kwargs), daemon=True)
	thread.start()
	try:
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
		yield to_process, lock, flag
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def _moved_to(to_process, lock, path):
	return any(e.event == 'move' and e.path.rstrip('/') == path for e in _events(to_process, lock))


def test_a_folder_made_and_renamed_at_once_is_watched_at_its_new_name(job, poll_fast, monkeypatch):
	d, e = os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e')
	with _ready_watch(job) as (to_process, lock, flag):
		# mkdir d; mv d e, as a tool that makes a folder under a temporary name does: d is gone when its create is handled
		_in_one_read(monkeypatch, lambda: (os.mkdir(d), os.rename(d, e)))
		wait_until(lambda: _moved_to(to_process, lock, e), message='no move')
		_consume_batch(to_process, lock, flag)
		late = os.path.join(e, 'late.txt')
		open(late, 'w').write('a later change in the renamed folder')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='the renamed folder is not watched')


@pytest.mark.parametrize('made', ['in the same read', 'before'])
def test_a_subfolder_made_as_its_parent_moves_is_watched(job, poll_fast, monkeypatch, made):
	A, C = os.path.join(job.monitor, 'A'), os.path.join(job.monitor, 'C')
	if made == 'before':
		os.mkdir(A)
	with _ready_watch(job) as (to_process, lock, flag):
		# mkdir A; mkdir A/b; mv A C: b's create, if A had a watch to raise one, is handled at A/b, gone by then
		_in_one_read(monkeypatch, lambda: (os.makedirs(os.path.join(A, 'b')), os.rename(A, C)))
		wait_until(lambda: _moved_to(to_process, lock, C), message='no move')
		_consume_batch(to_process, lock, flag)
		late = os.path.join(C, 'b', 'late.txt')
		open(late, 'w').write('a later change in the subfolder')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='the subfolder is not watched')


def test_a_folder_renamed_while_the_walk_is_inside_it_is_watched_in_full(job, poll_fast, monkeypatch):
	F, G = os.path.join(job.monitor, 'F'), os.path.join(job.monitor, 'G')
	for child in ('c1', 'c2', 'c3'):
		os.makedirs(os.path.join(F, child, 'deep'))
	real = os.scandir
	renamed = []
	inside = os.path.realpath(F) + '/'
	def scandir(path='.'):
		entries = real(path)
		if not renamed and listed_folder(path).startswith(inside):
			# mv F G while the walk reads one of F's subfolders: the ones it has not read yet are gone at their old path
			os.rename(F, G)
			renamed.append(path)
		return entries
	monkeypatch.setattr(os, 'scandir', scandir)
	with _ready_watch(job) as (to_process, lock, flag):
		monkeypatch.setattr(os, 'scandir', real)
		# the move went with the first batch, read before the watcher was ready
		assert renamed
		late = [os.path.join(G, child, 'deep', 'late.txt') for child in ('c1', 'c2', 'c3')]
		for path in late:
			open(path, 'w').write('a later change')
		wait_until(lambda: all(_has_create(to_process, lock, path) for path in late), timeout=3,
			message=f'not every subfolder is watched: {[path for path in late if not _has_create(to_process, lock, path)]}')


def _published(to_process, lock):
	with lock:
		return to_process.read_wall_ns is not None


@pytest.mark.parametrize('gone', ['deleted', 'moved out', 'moved to a skipped name', 'its parent moved'])
def test_read_times_publish_again_once_an_unwatched_folder_is_gone(job, tmp_path, poll_fast, monkeypatch, gone):
	P = os.path.join(job.monitor, 'P')
	bad = os.path.join(P, 'bad')
	os.makedirs(os.path.join(bad, 'sub'))
	stop = _fail_open(monkeypatch, bad)
	with _ready_watch(job, skip_list=rv.SkipList(job.monitor, ['old_*/'])) as (to_process, lock, flag):
		assert not _published(to_process, lock)
		stop()
		if gone == 'deleted':
			shutil.rmtree(bad)
		elif gone == 'moved out':
			os.rename(bad, str(tmp_path / 'bad'))
		elif gone == 'moved to a skipped name':
			os.rename(bad, os.path.join(P, 'old_bad'))
		else:
			os.rename(P, os.path.join(job.monitor, 'Q'))
		# nothing is left that the watcher should watch and does not
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')


@pytest.mark.parametrize('gone', ['deleted', 'moved out'])
def test_read_times_publish_again_once_an_unwatched_folder_in_a_new_folder_is_gone(job, tmp_path, poll_fast, monkeypatch, gone):
	N = os.path.join(job.monitor, 'N')
	bad = os.path.join(N, 'bad')
	with _ready_watch(job) as (to_process, lock, flag):
		# N is made after the first take, so its events are not recorded until the next take: bad's delete or move-out too
		stop = _fail_open(monkeypatch, bad)
		os.makedirs(os.path.join(bad, 'sub'))
		wait_until(lambda: _has_create(to_process, lock, N), message='no create of N')
		wait_until(lambda: not _published(to_process, lock), message='bad is not unwatched')
		stop()
		if gone == 'deleted':
			shutil.rmtree(bad)
		else:
			os.rename(bad, str(tmp_path / 'bad'))
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')


def test_a_rewalk_that_cannot_read_a_held_folder_keeps_its_watch(job, poll_fast, monkeypatch):
	P, Q = os.path.join(job.monitor, 'P'), os.path.join(job.monitor, 'Q')
	S = os.path.join(Q, 'S')
	os.makedirs(os.path.join(P, 'S'))
	failed, failing = [], {'on': True}
	def fail():
		if failing['on']:
			# the stand-in fails S's open while Q's listing still holds S, as an open does after a rename of S in Q that came
			# after the re-walk listed Q (no rename is made here): the walk's error on S must leave the watch it holds
			failed.append(S)
			raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), S)
	with _ready_watch(job) as (to_process, lock, flag):
		on_folder_open(monkeypatch, S, fail)
		# mv P Q walks Q again; S's watch is held from before the walk, so the walk's error on S leaves it in place
		os.rename(P, Q)
		wait_until(lambda: failed, message='the re-walk did not reach S')
		wait_until(lambda: _moved_to(to_process, lock, Q), message='no move')
		failing['on'] = False
		_consume_batch(to_process, lock, flag)
		late = os.path.join(S, 'late.txt')
		open(late, 'w').write('a later change in the held folder')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='the re-walk dropped a watch it did not add')


def test_a_folder_its_parent_lists_and_its_open_cannot_find_is_counted_unwatched(job, poll_fast, monkeypatch):
	# spec section 2, test 7 (D13, the watcher's half): d, which its parent lists, cannot be opened, ENOENT every time (name trouble
	# on a FUSE, CIFS or sshfs mount): it gets no watch and no event reports a change in it, so the watcher counts it unwatched and
	# publishes no read time for a batch to claim; and the next full comparison, which cannot read it either, keeps the matched
	# time. Fails on 249ee52: its error is an ENOENT, which the watcher took for a folder gone, so it was not counted unwatched
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	v0 = run_backup(job, matched_since=100)[-1]
	d = os.path.join(job.monitor, 'd')
	_fail_open(monkeypatch, d, errno.ENOENT)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, set()
	with rv.inotify_simple.INotify() as inotify_obj:
		assert rv.initializeFolderWatchers(inotify_obj, job.monitor, wdDic, irm, WATCH_FLAGS, unwatched=unwatched) != -1
		assert sorted(path.rstrip('/') for path in wdDic.values()) == [job.monitor.rstrip('/')]
	assert unwatched == {d}
	with _ready_watch(job) as (to_process, lock, flag):
		assert not _published(to_process, lock)
	# the watcher's probes made a file: a version, which keeps V0's matched time
	newest = run_backup(job, matched_since=200)[-1]
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.matched == (os.path.basename(newest), 100) and newest != v0
	finally:
		manifest.close()


def test_a_watcher_whose_walk_raises_fails_its_job_with_the_traceback(job, poll_fast, monkeypatch, capsys):
	# spec section 2, test 8 (P12), the watcher's half: the job's skip list raises a ValueError at the first folder (a bug in it)
	# while the watcher walks the tree to watch it. The watcher's thread ends with it, its traceback is logged
	# (log_thread_exception()), and run_job() fails the job, so the next attempt starts a watcher again rather than leave the job
	# with none. Fails on 249ee52: the walk swallows the error as an unreadable folder, the one whose listing called the skip (here
	# the monitored folder, which keeps its watch), and the watcher runs on; the job fails only at the backuper's comparison, for
	# "cannot read" the monitored folder
	os.makedirs(os.path.join(job.monitor, 'd'))
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	real = rv.SkipList.skips
	def skips(self, rel):
		if rel == 'd/':
			raise ValueError('a bug in the skip list')
		return real(self, rel)
	monkeypatch.setattr(rv.SkipList, 'skips', skips)
	m = job.monitor
	to_process, lock, flag, ready = rv.ChangeEventQueue(m), threading.Lock(), threading.Event(), threading.Event()
	ready.set()
	# the job's two threads as the daemon starts them (watcher(), backuper()), through run_job()
	starter = rv.job_attempt_starter(job.job_name, (job.job_name, m), (ready, m, to_process, lock, flag, rv.inotify_resource_manager(), 0.2, 60),
		(job.job_name, to_process, lock, m, job.vault, 'N/A', flag, ready, True, 0, '0', False))
	attempts = []
	def start_attempt(control, attempt):
		attempts.append(attempt)
		return starter(control, attempt)
	control = rv.JobControl(job.job_name)
	supervisor = threading.Thread(target=lambda: rv.run_job(control, start_attempt), daemon=True)
	supervisor.start()
	try:
		wait_until(lambda: len(attempts) >= 2, message='no second attempt')
	finally:
		rv.GREEN_LIGHT.clear()
		supervisor.join(timeout=10)
		rv.GREEN_LIGHT.set()
	assert not supervisor.is_alive()
	out = capsys.readouterr()
	text = out.out + out.err
	assert f'reverberator job {job.job_name} FAILED: {job.job_name} watcher exited unexpectedly; retrying in' in text
	# the traceback, whole: from the thread's name to the error, through the walk's call of the skip
	traceback = text[text.index(f'Uncaught exception in thread {job.job_name} watcher:'):]
	assert 'in iter_tree_entries' in traceback and 'ValueError: a bug in the skip list' in traceback


def _lines_after_chmod_of_a_watched_folder(job, monkeypatch):
	'''The watcher's lines once it has read a chmod of d, a folder it watches from its start.'''
	d = os.path.join(job.monitor, 'd')
	os.mkdir(d)
	lines = _watcher_lines(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		os.chmod(d, 0o750)
		wait_until(lambda: any(e.event == 'attrib' and e.path.rstrip('/') == d for e in _events(to_process, lock)), message='no attrib')
		# d's own watch reports the chmod with no name, after its parent's report with the name: a create made since is read after both
		_wait_watch_ready(job, to_process, lock)
	return [message for message, _ in lines]


def test_a_chmod_of_a_watched_folder_logs_no_event_name_line(job, poll_fast, monkeypatch):
	# a chmod or touch of a watched folder also comes to its own watch, with no name: that event is ignored, and says so only
	# under DEBUG, as a chmod -R of 5,000 folders wrote 5,000 INFO lines (spec section 13).
	# Fails on 1982612: the line is logged once
	assert 'Event name not found, ignoring event' not in _lines_after_chmod_of_a_watched_folder(job, monkeypatch)


def test_with_debug_the_event_name_line_is_logged(job, poll_fast, monkeypatch):
	# pin: with DEBUG, the same chmod logs it once
	monkeypatch.setattr(rv, 'DEBUG', True)
	assert _lines_after_chmod_of_a_watched_folder(job, monkeypatch).count('Event name not found, ignoring event') == 1


# ---- round 0.55.7, spec 8: the monitored folder's own metadata makes a version ----------------------------------------------------

@contextlib.contextmanager
def _a_running_job(job, monkeypatch, queue=None):
	'''
	The job's watcher and backuper as the daemon runs them, on one queue (queue when given, so the test can read its read time), at a 0.2 s
	quiet hand-over, on the vault the test made, their threads named as the daemon names them: ready once the watches are in place and the
	start's full comparison has ended. Yields the touched scopes of each do_backup() call that returned, the start's (None) first.
	'''
	queue = rv.ChangeEventQueue(job.monitor) if queue is None else queue
	lock, flag, watching = threading.Lock(), threading.Event(), threading.Event()
	backups = []
	real = rv.do_backup
	def do_backup(*args, **kwargs):
		try:
			return real(*args, **kwargs)
		finally:
			backups.append(kwargs.get('touched'))
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	watcher = threading.Thread(target=rv.watchFolder, kwargs=dict(monitor_path=job.monitor, to_process=queue, to_process_lock=lock,
		to_process_flag=flag, irm=rv.inotify_resource_manager(), min_snapshot_delay_seconds=0.2, watching=watching), name=f'{job.job_name} watcher',
		daemon=True)
	backuper = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag),
		kwargs=dict(job=control), name=f'{job.job_name} backuper', daemon=True)
	watcher.start()
	try:
		wait_until(watching.is_set, message='watches not in place')
		backuper.start()
		wait_until(lambda: len(backups) == 1, message="the start's comparison did not end")
		yield backups
	finally:
		rv.GREEN_LIGHT.clear()
		if backuper.ident is not None:
			backuper.join(timeout=10)
		watcher.join(timeout=5)
		rv.GREEN_LIGHT.set()
	assert not backuper.is_alive() and not watcher.is_alive()


def _the_roots_batch(backups):
	'''Whether a batch whose events named the monitored root (TouchedScopes.root) has been backed up.'''
	return any(getattr(touched, 'root', False) for touched in backups[1:])


def _rows(version):
	return [(row.event, row.path) for row in rv.iter_change_list(change_list_of(version))]


ROOT_CHANGED = "The monitored folder's own metadata changed: making a version of it"


def _record_listed(monkeypatch, store):
	'''os.listxattr giving the record's name too for a folder root_meta_store() keeps one for, as root lists trusted.*, so a restore finds it.'''
	real = os.listxattr
	def listxattr(path, *args, **kwargs):
		names = real(path, *args, **kwargs)
		return names + [rv.ROOT_META_XATTR] if os.path.realpath(path) in store else names
	monkeypatch.setattr(os, 'listxattr', listxattr)


@pytest.mark.parametrize('change', ['chmod', 'touch', 'setfattr'])
def test_a_change_of_the_roots_own_metadata_alone_makes_a_version_holding_it(job, poll_fast, monkeypatch, tmp_path, capsys, change):
	# fails on 68cdc43: the watcher dropped the root's own nameless attrib (no other watch is told of it), so nothing came of the change: no
	# version. Now that batch, with no entry, checks the root against the newest version's record and makes a version with no entries, its
	# record holding the change, one INFO line, and one 'attrib' row for the monitored path ending with /; a whole-job restore of it gives the
	# top folder the new mode
	from tests.test_restore_in_place import root_meta_store
	from tests.test_restore_lock import _logged_lines
	from tests.test_restore import restore, destination
	store, writes = root_meta_store(monkeypatch)
	if change == 'setfattr':
		from tests.test_moves_then_changes import user_xattrs_or_skip
		user_xattrs_or_skip(job.monitor)
	seed_monitor(job, {'a.txt': 'a', 'sub/b.txt': 'b'})
	v0 = run_backup(job)[-1]
	mode = a_mode_other_than(job.monitor)
	lines = _logged_lines(monkeypatch)
	with _a_running_job(job, monkeypatch) as backups:
		if change == 'chmod':
			os.chmod(job.monitor, mode)
		elif change == 'touch':
			os.utime(job.monitor, ns=(10 ** 18, 10 ** 18))
		else:
			os.setxattr(job.monitor, 'user.top', b'1')
		wait_for_committed_count(job, 2)
	# counted, and the batch's scopes read, once the run has stopped: the wrapper that records them does it in a finally, after the commit,
	# and a second version the run was still making is seen
	assert _the_roots_batch(backups)
	versions = committed_versions(job)
	assert len(versions) == 2 and versions[0] == v0
	record = rv.load_root_meta(versions[1])
	assert {'chmod': record.mode == mode, 'touch': record.mtime_ns == 10 ** 18, 'setfattr': record.xattrs.get('user.top') == b'1'}[change]
	assert lines.count(ROOT_CHANGED) == 1
	assert _rows(versions[1]) == [('attrib', job.monitor + '/')]
	assert open(os.path.join(versions[1], 'sub', 'b.txt')).read() == 'b'
	if change != 'chmod':
		return
	write_rule(job)
	out = destination(tmp_path)
	_record_listed(monkeypatch, store)
	code, stdout, err = restore(tmp_path, capsys, job.monitor + '/', out, '--version', '1')
	assert code == 0, err
	top = os.path.join(out, os.path.basename(job.monitor))
	assert stat.S_IMODE(os.lstat(top).st_mode) == mode and os.lstat(top).st_mtime_ns == record.mtime_ns


def test_a_chmod_of_the_root_and_a_file_written_in_one_batch_make_one_version_naming_both(job, poll_fast, monkeypatch):
	# fails on f9a54df: the root was checked only where the batch had no entries, so the version of the file's write held the root's new mode
	# in its record but no line of the change and no root row (the top folder's history read "1 created", not "attributes changed"). Now
	# the batch's reading of the root is compared wherever it makes a version, with entries or not: one version, one INFO line, the file's
	# row, then the root's
	from tests.test_restore_in_place import root_meta_store
	from tests.test_restore_lock import _logged_lines
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	v0 = run_backup(job)[-1]
	mode = a_mode_other_than(job.monitor)
	lines = _logged_lines(monkeypatch)
	with _a_running_job(job, monkeypatch) as backups:
		def both():
			os.chmod(job.monitor, mode)
			with open(os.path.join(job.monitor, 'b.txt'), 'w') as f:
				f.write('b')
		_in_one_read(monkeypatch, both)
		wait_for_committed_count(job, 2)
	# counted, and the batch's scopes read, once the run has stopped: the wrapper that records them does it in a finally, after the commit,
	# and a second version the run was still making is seen
	assert _the_roots_batch(backups)
	versions = committed_versions(job)
	assert len(versions) == 2 and versions[0] == v0
	assert rv.load_root_meta(versions[1]).mode == mode
	assert lines.count(ROOT_CHANGED) == 1
	assert _rows(versions[1]) == [('create', job.monitor + '/b.txt'), ('attrib', job.monitor + '/')]
	assert open(os.path.join(versions[1], 'b.txt')).read() == 'b'


def test_a_chmod_of_the_root_and_its_reversal_in_one_batch_make_no_version(job, poll_fast, monkeypatch):
	# fails on 68cdc43 by its wait: the root's own attrib never reached a batch. Now the batch reaches a backup, which finds the root as its
	# record holds it (a chmod moves no mtime) and makes no version, with no line of a change
	from tests.test_restore_in_place import root_meta_store
	from tests.test_restore_lock import _logged_lines
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	mode = stat.S_IMODE(os.lstat(job.monitor).st_mode)
	other = a_mode_other_than(job.monitor)
	run_backup(job)
	lines = _logged_lines(monkeypatch)
	with _a_running_job(job, monkeypatch) as backups:
		def both():
			os.chmod(job.monitor, other)
			os.chmod(job.monitor, mode)
		_in_one_read(monkeypatch, both)
		wait_until(lambda: _the_roots_batch(backups), message="the root's batch was not backed up")
	assert len(committed_versions(job)) == 1
	assert ROOT_CHANGED not in lines and 'No differences after delta; skipping new version' in lines


def test_a_file_made_and_removed_in_the_root_makes_no_version(job, poll_fast, monkeypatch):
	# pin: a create and a delete in the top folder move its mtime but raise only named events, so the batch is not the root's: its places are
	# compared and nothing differs, and the root's mtime, which the batch's comparison leaves out as it leaves every folder's, makes no version
	from tests.test_restore_in_place import root_meta_store
	from tests.test_restore_lock import _logged_lines
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	before = os.lstat(job.monitor).st_mtime_ns
	lines = _logged_lines(monkeypatch)
	with _a_running_job(job, monkeypatch) as backups:
		def made_and_removed():
			with open(os.path.join(job.monitor, 'brief.txt'), 'w') as f:
				f.write('x')
			os.remove(os.path.join(job.monitor, 'brief.txt'))
		_in_one_read(monkeypatch, made_and_removed)
		wait_until(lambda: len(backups) == 2, message='the batch was not backed up')
	assert backups[1] is not None and not _the_roots_batch(backups)
	assert os.lstat(job.monitor).st_mtime_ns != before
	assert len(committed_versions(job)) == 1 and ROOT_CHANGED not in lines


def _a_pool_vault_whose_disk_is_longer(job, fake_pool, surplus):
	'''
	job's vault on a mergerfs pool of the fake_pool fixture whose one disk's path is surplus bytes longer than the vault's: the length rule
	counts them in every path of the version (pool_surplus()), as mergerfs writes there, while the vault's database keeps its short path.
	'''
	length = len(os.fsencode(os.path.realpath(job.vault))) + surplus
	disk = os.path.join(job.root, 'disks')
	while length - len(os.fsencode(disk)) - 1 > 200:
		disk = os.path.join(disk, 'd' * 200)
	disk = os.path.join(disk, 'd' * (length - len(os.fsencode(disk)) - 1))
	assert fake_pool.add(job.vault, [disk]) == [disk] and len(os.fsencode(disk)) == length


def test_a_file_in_the_root_the_length_rule_leaves_out_makes_no_version(job, poll_fast, monkeypatch, fake_pool):
	# pin: a file of a 150-byte name made in the top folder, on a vault whose pool's disk has a path long enough that the version's paths
	# there are 4,000 bytes before the name (pool_surplus(): a version's own path that long the vault database could not open), passes the
	# length rule's limit (4,095): its create is left out with its NOT BACKED UP line, and the batch, whose root moved its mtime and raised
	# no event of its own, makes no version
	from tests.test_long_paths import version_bytes
	from tests.test_restore_in_place import root_meta_store
	from tests.test_restore_lock import _logged_lines
	root_meta_store(monkeypatch)
	_a_pool_vault_whose_disk_is_longer(job, fake_pool, 4000 - version_bytes(job, 1))
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	name = 'n' * 150
	lines = _logged_lines(monkeypatch)
	told, job_log = [], rv.job_log
	monkeypatch.setattr(rv, 'job_log', lambda job_name, text: (told.append(text), job_log(job_name, text))[1])
	with _a_running_job(job, monkeypatch) as backups:
		with open(os.path.join(job.monitor, name), 'w') as f:
			f.write('n')
		wait_until(lambda: len(backups) == 2, message='the batch was not backed up')
	assert backups[1] is not None and not _the_roots_batch(backups)
	assert [text for text in told if text.startswith('NOT BACKED UP: ')] == [f'NOT BACKED UP: {job.monitor}/{name}: its path in the vault would be longer than Linux takes (4,095 bytes); left out of this version']
	assert len(committed_versions(job)) == 1 and ROOT_CHANGED not in lines


# ---- round 0.55.9, spec 11 (the watcher's half): at each take the watcher looks again, quietly, at the topmost folders it left unwatched,
# walks each that reads and queues its scan ---------------------------------------------------------------------------------------------

def _appended(monkeypatch):
	'''The events queued through rv.append_change_event() from now on (the watcher's), as (event, path).'''
	appended = []
	real = rv.append_change_event
	def append_change_event(to_process, lock, event):
		appended.append((event.event, event.path))
		return real(to_process, lock, event)
	monkeypatch.setattr(rv, 'append_change_event', append_change_event)
	return appended


def _walks(monkeypatch):
	'''The folders rv.initializeFolderWatchers() walks from now on, normalized.'''
	walks = []
	real = rv.initializeFolderWatchers
	def initializeFolderWatchers(inotify_obj, path, *args, **kwargs):
		walks.append(path.rstrip('/') or '/')
		return real(inotify_obj, path, *args, **kwargs)
	monkeypatch.setattr(rv, 'initializeFolderWatchers', initializeFolderWatchers)
	return walks


def _in_a_version(job, rel):
	return lambda: os.path.lexists(os.path.join(committed_versions(job)[-1], rel))


def _takes(job, to_process, lock, flag, count):
	'''count takes of a batch the watcher signals (a probe's create), each followed by a read the watcher made after it (the next probe's
	create), so the watcher has met each take before the next one, and the last before this returns.'''
	for _ in range(count):
		_wait_watch_ready(job, to_process, lock)
		_consume_batch(to_process, lock, flag)
	_wait_watch_ready(job, to_process, lock)


@needs_unreadable
def test_a_folder_unreadable_at_the_start_is_watched_once_a_batch_finds_it_readable(job, poll_fast, monkeypatch):
	# FAILS: p4w, the backuper running: d, made mode 000 by its owner, cannot be read at the watcher's walk or at the start's comparison. A
	# chmod makes it readable: the batch of its attrib compares it (the backup's half), and at that batch's take the watcher looks at d again,
	# walks it and queues its scan; a later write in d raises its create, and the read time publishes. 0.55.8 never looks again: no scan of d,
	# no create of the later write, and the read time stays None
	from tests.test_io_errors import _as_root_finds_the_vault, _searchable_in_the_tree
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	d = os.path.join(job.monitor, 'd')
	seed_monitor(job, {'d/f.txt': 'f', 'd/s/g.txt': 'g'})
	os.chmod(d, 0)
	_as_root_finds_the_vault(monkeypatch)
	appended = _appended(monkeypatch)
	queue = rv.ChangeEventQueue(job.monitor)
	try:
		with _a_running_job(job, monkeypatch, queue=queue):
			assert queue.read_wall_ns is None
			_searchable_in_the_tree(job, 'd')
			os.chmod(d, 0o755)
			wait_until(_in_a_version(job, 'd/s/g.txt'), message="the chmod's batch did not compare d")
			# queued after d's watches: a write from now on raises its create
			wait_until(lambda: ('scan', d) in appended, message='no scan of d queued: the watcher did not walk d again')
			new = os.path.join(d, 'new.txt')
			with open(new, 'w') as f:
				f.write('n')
			wait_until(lambda: ('create', new) in appended, message='no create of a write in d: d is not watched')
			wait_until(lambda: queue.read_wall_ns is not None, message='no read time though nothing is unwatched')
			wait_until(_in_a_version(job, 'd/new.txt'), message='the write in d is in no version')
	finally:
		os.chmod(d, 0o755)
	assert open(os.path.join(committed_versions(job)[-1], 'd', 'f.txt')).read() == 'f'


def test_a_folder_only_the_watchers_walk_could_not_list_is_watched_at_a_later_take(job, poll_fast, monkeypatch):
	# FAILS: d's listing fails in the watcher's thread alone (a stand-in, EIO), at its walk and at its looks, so the backuper reads d and holds
	# nothing of it. new.txt is written in d while d is unwatched (no event); once d lists, a batch from elsewhere has the watcher walk d at its
	# take and queue its scan, and the scan's batch brings new.txt into a version. 0.55.8 never walks d again: new.txt is in no version
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	run_backup(job)
	d = os.path.join(job.monitor, 'd')
	failing = {'on': True, 'count': 0}
	def fail():
		if failing['on'] and threading.current_thread().name == f'{job.job_name} watcher':
			failing['count'] += 1
			raise OSError(errno.EIO, os.strerror(errno.EIO), d)
	on_folder_open(monkeypatch, d, fail)
	appended = _appended(monkeypatch)
	queue = rv.ChangeEventQueue(job.monitor)
	with _a_running_job(job, monkeypatch, queue=queue):
		assert failing['count'], 'the stand-in was never reached'
		assert queue.read_wall_ns is None
		new = os.path.join(d, 'new.txt')
		with open(new, 'w') as f:
			f.write('n')
		failing['on'] = False
		with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
			f.write('a1')
		wait_until(_in_a_version(job, 'd/new.txt'), message='new.txt, written in d while it was unwatched, is in no version')
		assert ('scan', d) in appended
		wait_until(lambda: queue.read_wall_ns is not None, message='no read time though nothing is unwatched')


def test_folders_whose_watch_fails_at_the_limit_cost_one_add_watch_a_take(job, poll_fast, monkeypatch):
	# FAILS: a and b, folders whose add_watch a stand-in fails with ENOSPC (the watch limit), are left unwatched by the start's walk, each with
	# its 'Failed to add watch' line. At each of three takes the watcher tries a alone, sorted first: its look, then one add_watch, refused
	# quietly (no line, no 'Adding watch for' line), and the take's tries end there, so b is never tried. Once the stand-in lets a, the next
	# take watches a and queues its scan, then tries b, still refused, quietly; once it lets b, the take after watches b and queues its scan,
	# and the read time publishes. 0.55.8 never tries either again (no add_watch at a take)
	seed_monitor(job, {'a.txt': 'a', 'a/x.txt': 'x', 'b/y.txt': 'y'})
	a, b = os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'b')
	refused, tries = {a, b}, []
	real_add = rv.inotify_simple.INotify.add_watch
	def add_watch(self, path, mask):
		folder = os.path.abspath(path).rstrip('/')
		if folder in (a, b):
			tries.append(folder)
			if folder in refused:
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		return real_add(self, path, mask)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	lines = _watcher_lines(monkeypatch)
	def said(start, folder):
		# the lines that begin with start and name folder, with or without its trailing /
		return [message for message, _ in lines if message.startswith(start) and message[len(start):].split(': ')[0].rstrip('/') == folder]
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried each once; the ready wait's take (the first) tried a
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:2]) == [a, b] and tries[2:] == [a]
		for take in range(3):
			_takes(job, to_process, lock, flag, 1)
			assert tries[3 + take:] == [a], tries
		assert len(said('Failed to add watch for ', a)) == len(said('Failed to add watch for ', b)) == 1
		assert said('Adding watch for ', a) == said('Adding watch for ', b) == []
		assert not _published(to_process, lock)
		refused.discard(a)
		_takes(job, to_process, lock, flag, 1)
		assert tries[6:] == [a, b], tries
		assert [e.path for e in _events(to_process, lock) if e.event == 'scan'] == [a]
		assert len(said('Adding watch for ', a)) == 1 and said('Adding watch for ', b) == []
		refused.discard(b)
		_takes(job, to_process, lock, flag, 1)
		assert tries[8:] == [b], tries
		assert [e.path for e in _events(to_process, lock) if e.event == 'scan'] == [b]
		assert len(said('Adding watch for ', b)) == 1
		assert len(said('Failed to add watch for ', a)) == len(said('Failed to add watch for ', b)) == 1
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')
		late = [os.path.join(folder, 'late.txt') for folder in (a, b)]
		for path in late:
			with open(path, 'w') as f:
				f.write('a later change')
		wait_until(lambda: all(_has_create(to_process, lock, path) for path in late), timeout=3, message='a or b is not watched')


def test_after_the_watch_limit_lifts_in_part_the_folders_under_a_retried_one_log_nothing_again(job, poll_fast, monkeypatch):
	# FAILS: t and t/b, whose add_watch a stand-in fails with ENOSPC (the watch limit), and t/u and t.x, whose listings fail (a stand-in, EIO),
	# are left unwatched by the start's walk, each with its lines. A take starts at the kept top t and tries it, refused, quietly (t.x, still
	# failing, comes after the wrap). Once the stand-in lets t alone (the limit lifted in part), the next take watches t and walks it: t/b, still refused, and t/u, still failing, stay
	# unwatched with no line again, and the read time stays unpublished; once it lets t/b, a later take watches t/b. On 8296162 t's refused
	# try forgot t/b and t/u from unwatched before its own watch failed, so t's walk logs t/b's 'Failed to add watch' and t/u's 'Error
	# scanning' and 'Not watching unreadable folder' again. t.x sorts between t and t/b in a plain sort: a grouping by sorted() alone, not
	# with a / after each path, makes t/b and t/u tops of their own, out of t's walk's quiet, and t's walk logs their lines again
	seed_monitor(job, {'a.txt': 'a', 't/x.txt': 'x', 't/b/y.txt': 'y', 't/u/z.txt': 'z', 't.x/w.txt': 'w'})
	t, tx = os.path.join(job.monitor, 't'), os.path.join(job.monitor, 't.x')
	b, u = os.path.join(t, 'b'), os.path.join(t, 'u')
	refused, tries = {t, b}, []
	real_add = rv.inotify_simple.INotify.add_watch
	def add_watch(self, path, mask):
		folder = os.path.abspath(path).rstrip('/')
		if folder in (t, b):
			tries.append(folder)
			if folder in refused:
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		return real_add(self, path, mask)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	_fail_open(monkeypatch, u)
	_fail_open(monkeypatch, tx)
	lines = _watcher_lines(monkeypatch)
	def said(start, folder):
		# the lines that begin with start and name folder, with or without its trailing /
		return [message for message, _ in lines if message.startswith(start) and message[len(start):].split(': ')[0].rstrip('/') == folder]
	def each_said_once():
		for start, folder in (('Failed to add watch for ', t), ('Failed to add watch for ', b), ('Error scanning ', u), ('Not watching unreadable folder ', u),
				('Error scanning ', tx), ('Not watching unreadable folder ', tx)):
			assert len(said(start, folder)) == 1, (start, folder, lines)
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried t, then b in it; the ready wait's take tried t alone
		_wait_watch_ready(job, to_process, lock)
		assert tries == [t, b, t], tries
		_takes(job, to_process, lock, flag, 1)
		assert tries[3:] == [t], tries
		each_said_once()
		refused.discard(t)
		_takes(job, to_process, lock, flag, 1)
		assert tries[4:] == [t, b], tries
		assert [e.path for e in _events(to_process, lock) if e.event == 'scan'] == [t]
		assert len(said('Adding watch for ', t)) == 1
		each_said_once()
		assert not _published(to_process, lock)
		refused.discard(b)
		_takes(job, to_process, lock, flag, 1)
		assert tries[6:] == [b], tries
		assert [e.path for e in _events(to_process, lock) if e.event == 'scan'] == [b]
		each_said_once()
		late = os.path.join(b, 'late.txt')
		with open(late, 'w') as f:
			f.write('a later change')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='t/b is not watched')
		# t/u still cannot be listed
		assert not _published(to_process, lock)


# ---- round 0.56, spec §14 (Task 13): a refused folder no longer hides the folders after it. A take goes through the tops of unwatched in sorted
# order from where it starts to the end, wraps to the first, and ends at the first top it meets that stays unwatched after its walk (its own
# watch failed, or its listing after its look); the next take starts at that top when a watch of its walk failed with ENOSPC or ENOMEM (since
# round 0.56.1 not only its own), after it otherwise. A stand-in add_watch refuses folders by path, its tries counted

def _refusing(monkeypatch, refusals, counted):
	'''INotify.add_watch stood in: a folder whose path refusals holds (path -> errno; a test takes a path out to let its watch through) is
	refused with that errno. Each try of a folder in counted, refused or not, is appended to the list returned, in order.'''
	tries = []
	real_add = rv.inotify_simple.INotify.add_watch
	def add_watch(self, path, mask):
		folder = os.path.abspath(path).rstrip('/')
		if folder in counted:
			tries.append(folder)
		code = refusals.get(folder)
		if code is not None:
			raise OSError(code, os.strerror(code), path)
		return real_add(self, path, mask)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	return tries


def _looks(monkeypatch):
	'''The paths rv.quiet_look() looks at from now on (the retry's looks), normalized, and a dict whose 'at' is the path of the look running
	now (None between looks).'''
	looks, looking = [], {'at': None}
	real = rv.quiet_look
	def quiet_look(path, *args, **kwargs):
		looks.append(path.rstrip('/') or '/')
		looking['at'] = looks[-1]
		try:
			return real(path, *args, **kwargs)
		finally:
			looking['at'] = None
	monkeypatch.setattr(rv, 'quiet_look', quiet_look)
	return looks, looking


def _scanned(to_process, lock):
	'''The folders whose scans were queued since the last take.'''
	return [e.path for e in _events(to_process, lock) if e.event == 'scan']


def _one_take(job, to_process, lock, flag, tries):
	'''One take the watcher meets ( _takes() ); returns the tries it added to tries meanwhile (its retry's add_watch calls).'''
	mark = len(tries)
	_takes(job, to_process, lock, flag, 1)
	return tries[mark:]


def test_a_folder_refused_for_good_does_not_hide_the_folders_after_it(job, poll_fast, monkeypatch):
	# FAILS (probed): a refused for good EACCES, b only during the start's walk: take 1 tries a, ends; take 2 starts after a, b
	# watched and scanned and out of the set, wraps to a, ends; take 3 tries a alone; one add_watch of a refused top a take. On the base
	# take 2 tries a alone again, so b is never watched or scanned
	seed_monitor(job, {'a.txt': 'a', 'a/x.txt': 'x', 'b/y.txt': 'y'})
	a, b = os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'b')
	refusals = {a: errno.EACCES, b: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {a, b})
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried each once; the ready wait's take (take 1) tried a and ended there
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:2]) == [a, b] and tries[2:] == [a], tries
		del refusals[b]
		assert _one_take(job, to_process, lock, flag, tries) == [b, a]
		assert _scanned(to_process, lock) == [b]
		assert _one_take(job, to_process, lock, flag, tries) == [a]
		assert _scanned(to_process, lock) == []
		late = os.path.join(b, 'late.txt')
		with open(late, 'w') as f:
			f.write('a later change')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='b is not watched')
		# a is still unwatched
		assert not _published(to_process, lock)


def test_two_tops_refused_for_good_are_each_tried_every_second_take(job, poll_fast, monkeypatch):
	# FAILS: a, c refused, b between: a and c refused for good (EACCES), b only during the start's walk. Take 1 ends at a; take 2 starts
	# after a, watches b and ends at c; take 3 starts after c, wraps and ends at a; take 4 ends at c, take 5 at a: each tried every second
	# take, one add_watch of a refused top a take. On the base every take tries a alone, and b is never watched
	seed_monitor(job, {'a/x.txt': 'x', 'b/y.txt': 'y', 'c/z.txt': 'z'})
	a, b, c = (os.path.join(job.monitor, name) for name in ('a', 'b', 'c'))
	refusals = {a: errno.EACCES, b: errno.EACCES, c: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {a, b, c})
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:3]) == [a, b, c] and tries[3:] == [a], tries
		del refusals[b]
		assert _one_take(job, to_process, lock, flag, tries) == [b, c]
		assert _scanned(to_process, lock) == [b]
		for refused in (a, c, a):
			assert _one_take(job, to_process, lock, flag, tries) == [refused]
			assert _scanned(to_process, lock) == []


def test_enospc_starts_the_next_take_at_the_same_top(job, poll_fast, monkeypatch):
	# pin; wraps like any other once that top reads. a fails its look (its listing, a stand-in, EIO), b's watch fails with ENOSPC (the watch
	# limit), c is refused only during the start's walk: take 1 passes a and ends at b; takes 2 and 3 start at b again and try it alone, so c
	# is not tried while the limit holds (a take starting after b would watch c). Once b's watch works, the take watches b and c and wraps to
	# a, one failing look; once a reads, the next take watches it. Passes on the base, where every take starts at the first top (and looks
	# at a first: its looks are counted only in the take that wraps)
	seed_monitor(job, {'a/w.txt': 'w', 'b/x.txt': 'x', 'c/y.txt': 'y'})
	a, b, c = (os.path.join(job.monitor, name) for name in ('a', 'b', 'c'))
	readable = _fail_open(monkeypatch, a)
	refusals = {b: errno.ENOSPC, c: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {a, b, c})
	looks, _ = _looks(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried each once (a's watch added, then given back as its listing failed); take 1 tried b alone
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:3]) == [a, b, c] and tries[3:] == [b], tries
		assert looks.count(a) == 1, looks
		del refusals[c]
		for _ in range(2):
			assert _one_take(job, to_process, lock, flag, tries) == [b]
			assert _scanned(to_process, lock) == []
		del refusals[b]
		mark = len(looks)
		assert _one_take(job, to_process, lock, flag, tries) == [b, c]
		assert _scanned(to_process, lock) == [b, c]
		assert looks[mark:].count(a) == 1, looks
		readable()
		assert _one_take(job, to_process, lock, flag, tries) == [a]
		assert _scanned(to_process, lock) == [a]
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')


@pytest.mark.parametrize('code', [errno.ENOSPC, errno.ENOMEM], ids=['ENOSPC', 'ENOMEM'])
def test_the_next_take_starts_after_a_top_refused_by_a_limit_that_went_not_at_the_first_top(job, poll_fast, monkeypatch, code):
	# pin (final review, t13 T1 and T2: the kept-top-gone path of the limit's errnos, and a shape where "the first top past its place" is not
	# "the first top"). a fails its listing (a take passes it), b's watch fails with code (the watch limit, or the kernel's memory: a take
	# ends there and keeps it), c is refused for good (EACCES). The start's walk tried each once; take 1 passed a and ended at b. b is
	# removed (its delete event forgets it, read before the next take): the next take starts after b's place, at c, tries c alone and ends
	# there, and does not look at a again. A take that started at the first top whenever the kept top is gone would look at a first
	seed_monitor(job, {'a/w.txt': 'w', 'b/x.txt': 'x', 'c/y.txt': 'y'})
	a, b, c = (os.path.join(job.monitor, name) for name in ('a', 'b', 'c'))
	_fail_open(monkeypatch, a)
	refusals = {b: code, c: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {a, b, c})
	looks, _ = _looks(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:3]) == [a, b, c] and tries[3:] == [b], tries
		shutil.rmtree(b)
		mark = len(looks)
		assert _one_take(job, to_process, lock, flag, tries) == [c]
		assert a not in looks[mark:], looks
		assert _scanned(to_process, lock) == []


def test_a_retried_folder_whose_listing_fails_after_its_look_ends_the_take_and_the_next_starts_after_it(job, poll_fast, monkeypatch):
	# FAILS (reasoned): a's listing fails (a stand-in, EIO) at every open but its looks', so a take's look of a reads and its walk then cannot
	# list it: the walk leaves a unwatched with no errno in failure, as its own watch worked. b is refused only during the start's walk. Take
	# 1 ends at a; take 2 starts after it, watches b and queues its scan, wraps and ends at a; take 3 tries a alone. On the base take 2 starts
	# at a again and ends there, so b is never watched
	seed_monitor(job, {'a/x.txt': 'x', 'b/y.txt': 'y'})
	a, b = os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'b')
	looks, looking = _looks(monkeypatch)
	failed = []
	def fail():
		if looking['at'] is None:
			failed.append(a)
			raise OSError(errno.EIO, os.strerror(errno.EIO), a)
	on_folder_open(monkeypatch, a, fail, by_path=False)
	refusals = {b: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {a, b})
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried each once (a's watch worked, its listing did not); take 1 looked at a, which read, and walked it: its watch
		# worked again and its listing failed
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:2]) == [a, b] and tries[2:] == [a], tries
		assert looks == [a] and len(failed) == 2, (looks, failed)
		del refusals[b]
		assert _one_take(job, to_process, lock, flag, tries) == [b, a]
		assert _scanned(to_process, lock) == [b]
		assert _one_take(job, to_process, lock, flag, tries) == [a]
		assert _scanned(to_process, lock) == []
		late = os.path.join(b, 'late.txt')
		with open(late, 'w') as f:
			f.write('a later change')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='b is not watched')
		# a still cannot be listed
		assert not _published(to_process, lock)


class _FailsAfterAFolder:
	'''os.scandir()'s listing of a folder that gives its entries up to its first folder and then fails (EIO), as a disk failing part way
	through a listing does; each failure is appended to failed.'''
	def __init__(self, listing, failed):
		self.listing, self.failed, self.folder_given = listing, failed, False

	def __enter__(self):
		return self

	def __exit__(self, *exc):
		self.listing.close()

	def __iter__(self):
		return self

	def __next__(self):
		if self.folder_given:
			self.failed.append(self.listing)
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		entry = next(self.listing)
		if entry.is_dir(follow_symlinks=False):
			self.folder_given = True
		return entry

	def close(self):
		self.listing.close()


def test_a_retried_top_whose_listing_failed_beside_an_enospc_starts_the_next_take_there(job, poll_fast, monkeypatch):
	# FAILS (round 0.56.1 spec §16, read): t's own watch works and its listing gives its folder s and then fails (a stand-in, EIO, at every
	# listing of t but its looks'), and s's watch fails with ENOSPC (the watch limit, a stand-in): the walk watches s as it yields it and collects
	# t's listing error after its loop, so each walk of t leaves it unwatched with ENOSPC in failure through s's watch alone. u, sorted after t,
	# fails its look (its listing, a stand-in, EIO), so a take passes it. Take 1 looks at t, walks it and ends there; take 2 starts at t again
	# and looks at t alone. On 0.56 `own` left s's errno out of failure, so take 2 started after t: it looked at u, wrapped, and ended at t
	seed_monitor(job, {'t/s/x.txt': 'x', 'u/y.txt': 'y'})
	t, u = os.path.join(job.monitor, 't'), os.path.join(job.monitor, 'u')
	s = os.path.join(t, 's')
	# u's stand-in is reached by the start's walk alone (no take looks at u on the fix): without that open u is watched, never a top, and the
	# test would pass on 0.56 too
	u_failed = []
	_fail_open(monkeypatch, u, reached=u_failed)
	looks, looking = _looks(monkeypatch)
	failed = []
	listed, t_real = os.scandir, os.path.realpath(t)
	def scandir(name='.'):
		listing = listed(name)
		if isinstance(name, int) and looking['at'] is None and listed_folder(name) == t_real:
			return _FailsAfterAFolder(listing, failed)
		return listing
	monkeypatch.setattr(os, 'scandir', scandir)
	tries = _refusing(monkeypatch, {s: errno.ENOSPC}, {t, s})
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried t, then s in it, and t's listing failed after s; take 1 looked at t, which read, and walked it: its watch worked
		# again, s's was refused, and t's listing failed after s
		_wait_watch_ready(job, to_process, lock)
		assert u_failed, 'the start did not open u: u is no top'
		assert tries == [t, s, t, s], tries
		assert looks == [t] and len(failed) == 2, (looks, failed)
		mark = len(looks)
		assert _one_take(job, to_process, lock, flag, tries) == [t, s]
		assert looks[mark:] == [t], looks
		assert _scanned(to_process, lock) == []


def test_a_top_failing_its_look_costs_one_look_a_take(job, poll_fast, monkeypatch):
	# FAILS: also behind a refused one (counted). a and c fail their looks (their listings, a stand-in, EIO), b between them is refused for
	# good (EACCES): take 1 looks at a, passes it, and ends at b; each take after starts after b, looks at c, wraps, looks at a and ends at
	# b: one failing look of each a take and one add_watch of b. On the base every take ends at b first, and c is never looked at
	seed_monitor(job, {'a/w.txt': 'w', 'b/x.txt': 'x', 'c/y.txt': 'y'})
	a, b, c = (os.path.join(job.monitor, name) for name in ('a', 'b', 'c'))
	_fail_open(monkeypatch, a)
	_fail_open(monkeypatch, c)
	tries = _refusing(monkeypatch, {b: errno.EACCES}, {a, b, c})
	looks, _ = _looks(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		# the start's walk tried each once (a's and c's watches added, then given back as their listings failed)
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:3]) == [a, b, c] and tries[3:] == [b], tries
		assert looks == [a, b], looks
		for _ in range(3):
			mark = len(looks)
			assert _one_take(job, to_process, lock, flag, tries) == [b]
			assert looks[mark:] == [c, a, b], looks
		assert _scanned(to_process, lock) == []


def test_a_watch_refused_for_lack_of_kernel_memory_ends_the_take(job, poll_fast, monkeypatch):
	# pin: ENOMEM, the next take at the same top. a and b, whose add_watch fails with ENOMEM (the kernel failing to allocate what a watch
	# needs: no later watch can be had either), are left unwatched by the start's walk; each take tries a alone and ends there, the next
	# starting at a again (a take starting after a would try b). Once a's watch works the take watches a, tries b and ends there; once b's
	# does, the next take watches b. Passes on the base, where every take starts at the first top
	seed_monitor(job, {'a/x.txt': 'x', 'b/y.txt': 'y'})
	a, b = os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'b')
	refusals = {a: errno.ENOMEM, b: errno.ENOMEM}
	tries = _refusing(monkeypatch, refusals, {a, b})
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:2]) == [a, b] and tries[2:] == [a], tries
		for _ in range(2):
			assert _one_take(job, to_process, lock, flag, tries) == [a]
			assert _scanned(to_process, lock) == []
		del refusals[a]
		assert _one_take(job, to_process, lock, flag, tries) == [a, b]
		assert _scanned(to_process, lock) == [a]
		del refusals[b]
		assert _one_take(job, to_process, lock, flag, tries) == [b]
		assert _scanned(to_process, lock) == [b]
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')


def test_the_next_take_starts_after_a_refused_top_that_went(job, poll_fast, monkeypatch):
	# pin: Review Focus 5
	# a and c refused for good, b only during the start's walk; after take 1 (ends at a), a is removed: take 2 watches b and ends at
	# c, take 3 tries c alone. 0.55.9 reaches the same states (a gone top is forgotten by its look, and every take starts at the
	# first top anyway); the test guards the new code's kept-top-gone case, which a closure keeping a gone top could break. Here a is
	# forgotten by its delete event (its parent is watched), read before take 2, so the top take 1 kept is no top at take 2
	seed_monitor(job, {'a/x.txt': 'x', 'b/y.txt': 'y', 'c/z.txt': 'z'})
	a, b, c = (os.path.join(job.monitor, name) for name in ('a', 'b', 'c'))
	refusals = {a: errno.EACCES, b: errno.EACCES, c: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {a, b, c})
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert sorted(tries[:3]) == [a, b, c] and tries[3:] == [a], tries
		del refusals[b]
		shutil.rmtree(a)
		assert _one_take(job, to_process, lock, flag, tries) == [b, c]
		assert _scanned(to_process, lock) == [b]
		for _ in range(2):
			assert _one_take(job, to_process, lock, flag, tries) == [c]
			assert _scanned(to_process, lock) == []


def test_a_refused_top_that_went_with_no_take_to_retry_does_not_start_the_next_take_after_it(job, poll_fast, monkeypatch):
	# FAILS (final review, t13 B1): m is refused for good, and take 1 ends at it, keeping it. m is removed (its delete event forgets it), and
	# the next take has nothing unwatched, so retry_unwatched() does not run and the kept top stayed: k, which sorts before m, and p, after
	# it, are then made and refused (their watches fail at their creates), and the next take started after m's place, tried p first and ended
	# there, so k waited a take. Now a take with nothing unwatched forgets the kept top, and the next one starts at the first top, k
	seed_monitor(job, {'a.txt': 'a', 'm/x.txt': 'x'})
	k, m, p = (os.path.join(job.monitor, name) for name in ('k', 'm', 'p'))
	refusals = {m: errno.EACCES}
	tries = _refusing(monkeypatch, refusals, {k, m, p})
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert tries == [m, m], tries
		shutil.rmtree(m)
		assert _one_take(job, to_process, lock, flag, tries) == []
		refusals.update({k: errno.EACCES, p: errno.EACCES})
		mark = len(tries)
		os.mkdir(k)
		os.mkdir(p)
		# the creates' own tries come first, and the take's retry then: k first now, p first when the kept top of m stays. The retry's try is
		# waited for, as the take's batch can be consumed before it
		_one_take(job, to_process, lock, flag, tries)
		wait_until(lambda: len(tries) - mark >= 3, message='no retry after the creates')
		assert sorted(tries[mark:mark + 2]) == [k, p] and tries[mark + 2] == k, tries[mark:]


def test_a_walk_logs_no_line_for_a_folder_in_its_quiet_snapshot(tmp_path, monkeypatch):
	# FAILS: rv.initializeFolderWatchers() takes no quiet on 3f5e755. A walk given quiet (what unwatched held under the folder at a retry's
	# take) logs no 'Error scanning' or 'Not watching unreadable folder' line for u, whose listing fails (a stand-in, EIO), and no 'Failed to
	# add watch' line for w, whose add_watch fails (ENOSPC), both in it, and leaves both unwatched; v, unreadable too and not in it, keeps its
	# lines. 8296162 still logged 'Error scanning' for u (iter_tree_entries() took no quiet)
	for rel in ('u/x', 'v/y', 'w/z', 'k'):
		os.makedirs(tmp_path / rel)
	root, u, v, w = str(tmp_path), str(tmp_path / 'u'), str(tmp_path / 'v'), str(tmp_path / 'w')
	_fail_open(monkeypatch, u)
	_fail_open(monkeypatch, v)
	class Refusing:
		def __init__(self, inner):
			self.inner = inner
		def add_watch(self, path, mask):
			if path.rstrip('/') == w:
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
			return self.inner.add_watch(path, mask)
		def rm_watch(self, wd):
			return self.inner.rm_watch(wd)
	lines = _watcher_lines(monkeypatch)
	irm = rv.inotify_resource_manager()
	wdDic, unwatched = {}, {u, w}
	with rv.inotify_simple.INotify() as inotify_obj:
		assert rv.initializeFolderWatchers(Refusing(inotify_obj), root, wdDic, irm, WATCH_FLAGS, unwatched=unwatched, quiet=frozenset(unwatched)) != -1
		# the walk goes on past w's failed watch, as it always has
		assert sorted(path.rstrip('/') for path in wdDic.values()) == [root, os.path.join(root, 'k'), os.path.join(w, 'z')]
	assert unwatched == {u, v, w}
	said = [message.split(': ')[0].rstrip('/') for message, _ in lines if message.startswith(('Not watching unreadable folder ', 'Failed to add watch for ', 'Error scanning '))]
	assert said == [f'Error scanning {v}', f'Not watching unreadable folder {v}']


def test_a_monitored_root_through_a_link_whose_first_walk_failed_is_watched_at_a_later_take(job, tmp_path, poll_fast, monkeypatch):
	# FAILS: the monitored folder, given through a link, whose first walk alone cannot list it (a stand-in, EIO): it keeps its watch, nothing in
	# it is watched, and no read time publishes; a take while it still fails looks at it (following the link) and walks nothing. Once it lists,
	# at a later take it is walked following the link, its folders watched (a write in s raises its create, at s's path through the link), and
	# a full comparison of it is queued; the read time publishes. 0.55.8 never walks it again. The take's walk finds the root's watch held, kept
	# from the first walk, and logs no 'Adding watch for' line: the start's is the only one (0194c36 logged a second, nothing added)
	from tests.test_io_errors import _listing_fails
	seed_monitor(job, {'a.txt': 'a', 's/x.txt': 'x'})
	link = str(tmp_path / 'monitor-link')
	os.symlink(job.monitor, link)
	listing = _listing_fails(monkeypatch, link)
	lines = _watcher_lines(monkeypatch)
	to_process, lock, flag = rv.ChangeEventQueue(link), threading.Lock(), threading.Event()
	thread = threading.Thread(target=rv.watchFolder, kwargs=dict(monitor_path=link, to_process=to_process, to_process_lock=lock,
		to_process_flag=flag, irm=rv.inotify_resource_manager(), min_snapshot_delay_seconds=0.2), daemon=True)
	thread.start()
	try:
		probes = []
		def ready():
			# a new name each time until its create comes: one made before the watch was added raises none
			probes.append(os.path.join(link, f'probe{len(probes)}.txt'))
			with open(probes[-1], 'w') as f:
				f.write('p')
			return _has_create(to_process, lock, probes[-1])
		wait_until(ready, message='the root is not watched')
		probe = probes[-1]
		assert listing['count'] == 1 and not _published(to_process, lock)
		taken(to_process, lock, flag)
		# a read after the take: the watcher has met it
		with open(probe, 'w') as f:
			f.write('p1')
		wait_until(lambda: any(e.event == 'modify' and e.path == probe for e in _events(to_process, lock)), message='no modify of the probe')
		looked = listing['count']
		listing['on'] = False
		batch = taken(to_process, lock, flag)
		assert not batch.full_scan_requested
		wait_until(lambda: to_process.full_scan_requested, timeout=5, message='no full comparison queued: the root was not walked again')
		batch = taken(to_process, lock, flag)
		assert [(e.event, e.path) for e in batch] == [('full_scan', link)]
		# the take while it still failed looked at it once, quietly, and walked nothing
		assert looked == 2
		late = os.path.join(link, 's', 'late.txt')
		with open(late, 'w') as f:
			f.write('a later change')
		wait_until(lambda: _has_create(to_process, lock, late), timeout=3, message='s is not watched')
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')
		assert [message for message, _ in lines if message.startswith('Adding watch for ')] == [f'Adding watch for {link}']
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()


def test_a_folder_whose_entries_types_fail_to_read_logs_nothing_at_a_take(job, poll_fast, monkeypatch):
	# pin: d, whose listing's entries' types fail to read (a stand-in os.scandir() of its handle, each is_dir() raising EACCES, as a DT_UNKNOWN
	# listing of a folder the daemon can list but not search does), is left unwatched by the start's walk with its one 'Error scanning' line;
	# its look at each take reads the types as the walk does and fails too, so no take walks it or logs a line naming it, and it stays
	# unwatched. Passes on 0.55.8, which never looks; fails on a look that lists names alone
	from tests.test_io_errors import _TypelessListing
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f'})
	d = os.path.join(job.monitor, 'd')
	real_scandir, reached = os.scandir, []
	def scandir(name='.'):
		listing = real_scandir(name)
		if isinstance(name, int) and listed_folder(name) == os.path.realpath(d):
			reached.append(name)
			return _TypelessListing(listing, 'is_dir')
		return listing
	monkeypatch.setattr(os, 'scandir', scandir)
	lines = _watcher_lines(monkeypatch)
	walks = _walks(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_takes(job, to_process, lock, flag, 3)
		assert reached, 'the stand-in was never reached'
		assert not _published(to_process, lock)
	assert d not in walks
	# the start's lines alone
	assert [message.split(': ')[0] for message, _ in lines if d in message] == [f'Error scanning {d}', f'Not watching unreadable folder {d}']


def test_an_unwatched_folder_replaced_by_a_file_leaves_unwatched_with_no_walk(job, poll_fast, monkeypatch):
	# pin: d, left unwatched by the start's walk (its listing fails, a stand-in), is replaced by a file in the read in which the watcher meets a
	# take: its look finds a file, and d leaves unwatched with no walk of it; the read time publishes. Passes on 0.55.8, where the delete event
	# of d, in the same read, forgets it; fails on a retry that walks what it does not look at first
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	d = os.path.join(job.monitor, 'd')
	stop = _fail_open(monkeypatch, d)
	walks = _walks(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		assert not _published(to_process, lock)
		def replace_and_take():
			stop()
			shutil.rmtree(d)
			with open(d, 'w') as f:
				f.write('now a file')
			with lock:
				to_process.take()
		_in_one_read(monkeypatch, replace_and_take)
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')
	assert d not in walks


def test_an_unwatched_folder_whose_parent_became_a_link_is_not_walked_through_it(job, tmp_path, poll_fast, monkeypatch):
	# FAILS: d/u, left unwatched by the start's walk (its listing fails, a stand-in), and d, moved out of the tree and replaced by a link to a
	# folder outside it that holds a readable u, in the read in which the watcher meets a take: d/u's look reads through the link, quietly,
	# and the link check after it (through_link()) finds the link, so d/u is forgotten with no walk and no scan, and nothing of the outside
	# folder is watched or compared; the read time publishes. On 8296162 the walk goes through the link too: the outside u is watched at d/u's
	# path, and a scan of d/u queued
	seed_monitor(job, {'a.txt': 'a', 'd/u/x.txt': 'x'})
	d = os.path.join(job.monitor, 'd')
	u = os.path.join(d, 'u')
	outside = str(tmp_path / 'outside')
	os.makedirs(os.path.join(outside, 'u', 'sub'))
	with open(os.path.join(outside, 'u', 'secret.txt'), 'w') as f:
		f.write('not in the tree')
	stop = _fail_open(monkeypatch, u)
	looks = []
	real_look = rv.quiet_look
	def quiet_look(path, *args, **kwargs):
		looks.append(path.rstrip('/'))
		return real_look(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'quiet_look', quiet_look)
	walks = _walks(monkeypatch)
	appended = _appended(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		# the stand-in was reached: d/u is unwatched, and the ready wait's take looked at it
		assert not _published(to_process, lock) and looks == [u]
		def swap_and_take():
			stop()
			os.rename(d, str(tmp_path / 'aside'))
			os.symlink(outside, d)
			with lock:
				to_process.take()
		_in_one_read(monkeypatch, swap_and_take)
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')
	assert u not in walks
	assert [(event, path) for event, path in appended if event in ('scan', 'full_scan')] == []


def test_an_unwatched_folder_whose_parent_becomes_a_link_during_an_earlier_ones_walk_is_not_walked_through_it(job, tmp_path, poll_fast, monkeypatch):
	# FAILS: P/a and P/b, left unwatched by the start's walk (their listings fail, stand-ins), both read at a later take, which tries a first;
	# a stand-in around a's walk, once the walk is done, moves P out of the tree and puts in its place a link to a folder outside it that holds
	# a readable b. b's look reads through the link, and the link check after it, with a realpath of b's own, finds the link: b is forgotten
	# with no walk and no scan, so nothing of the outside folder is watched or compared. On 0194c36 the check came before each look, from one
	# realpath of P for the whole take, read at a's check before a's walk: b passed it, the outside b was walked at P/b's path, and its scan
	# queued
	seed_monitor(job, {'x.txt': 'x', 'P/a/y.txt': 'y', 'P/b/z.txt': 'z'})
	P = os.path.join(job.monitor, 'P')
	a, b = os.path.join(P, 'a'), os.path.join(P, 'b')
	outside = str(tmp_path / 'outside')
	os.makedirs(os.path.join(outside, 'b', 'sub'))
	with open(os.path.join(outside, 'b', 'secret.txt'), 'w') as f:
		f.write('not in the tree')
	stops = [_fail_open(monkeypatch, folder) for folder in (a, b)]
	swapped = []
	real_walk = rv.initializeFolderWatchers
	def initializeFolderWatchers(inotify_obj, path, *args, **kwargs):
		result = real_walk(inotify_obj, path, *args, **kwargs)
		if path.rstrip('/') == a and not swapped:
			os.rename(P, str(tmp_path / 'aside'))
			os.symlink(outside, P)
			swapped.append(path)
		return result
	monkeypatch.setattr(rv, 'initializeFolderWatchers', initializeFolderWatchers)
	walks = _walks(monkeypatch)
	appended = _appended(monkeypatch)
	lines = _watcher_lines(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_wait_watch_ready(job, to_process, lock)
		# the stand-ins were reached: a and b are unwatched, each with one line of the start's walk; b's shows b unwatched, so that b is not
		# walked below is the link check's doing
		assert not _published(to_process, lock)
		unreadable = 'Not watching unreadable folder '
		said = sorted(message.split(': ')[0].rstrip('/') for message, _ in lines if message.startswith(unreadable))
		assert said == [unreadable + a, unreadable + b], lines
		for stop in stops:
			stop()
		_takes(job, to_process, lock, flag, 1)
		assert swapped, 'the take did not walk a'
		wait_until(lambda: _published(to_process, lock), timeout=3, message='no read time though nothing is unwatched')
	assert a in walks and b not in walks
	assert [(event, path) for event, path in appended if event in ('scan', 'full_scan')] == [('scan', a)]


def test_with_nothing_unwatched_a_take_looks_at_nothing(job, poll_fast, monkeypatch):
	# pin: with nothing unwatched, takes look at nothing (no quiet_look() call) and walk nothing. Passes on 0.55.8, which never looks
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	looks = []
	monkeypatch.setattr(rv, 'quiet_look', lambda *args, **kwargs: looks.append(args), raising=False)
	walks = _walks(monkeypatch)
	with _ready_watch(job) as (to_process, lock, flag):
		_takes(job, to_process, lock, flag, 3)
		assert _published(to_process, lock)
	assert looks == [] and walks == [job.monitor.rstrip('/')]


# ---- round 0.55.9, spec section 14 (Task 9): a monitored folder that is itself a mount point. The watcher records the device and inode of
# the folder its root watch is set on, and compares them with the monitored path at each mount table the filesystem monitor hands it; a
# difference takes the lost root's way. The job's two threads run as the daemon starts them, through run_job(); a monitor pass is
# rv.FS_SIGNATURE_MONITOR.wake()

# the line of a difference, with the monitored path and what the look found
DIFFERENCE = 'The monitored folder {} is no longer the folder its watch was set on ({}): watching the folder at that path once it is ready'
# the backuper's line for a batch it takes as a full comparison (none for an attempt's start comparison)
FULL_SCAN_TAKEN = 'Full scan requested, forcing delta generation'


class _Run:
	'''
	What _a_supervised_job() yields: the attempts run_job() started; the (event, path) of each event the watcher queued; the watcher's and the
	backuper's lines, each (message, 'error', 'warning' or 'info'); all from the job's start. queue is the job's (to_process, lock, flag),
	and control its JobControl, which every attempt shares.
	'''
	def __init__(self, appended):
		self.attempts, self.appended, self.watcher_lines, self.backuper_lines = [], appended, [], []
		self.queue = self.control = None

	def watcher_said(self, start):
		return [message for message, _ in self.watcher_lines if message.startswith(start)]

	def queued(self, event):
		return [path for queued, path in self.appended if queued == event]

	def full_comparisons(self):
		return sum(message == FULL_SCAN_TAKEN for message, _ in self.backuper_lines)


@contextlib.contextmanager
def _a_supervised_job(job, monkeypatch, monitor=None, min_snapshot_delay_seconds=0.2, retry_seconds=0.01):
	'''
	The job's two threads as the daemon starts them (watcher(), backuper()), through run_job() with its first retry after retry_seconds, on
	monitor (the job's monitored folder when None), whose flag is registered with the filesystem monitor under an N/A signature that the
	watcher is given too, as the daemon does; a quiet hand-over after min_snapshot_delay_seconds. Ready once the first attempt's start
	comparison has committed. Yields a _Run.
	'''
	m = job.monitor if monitor is None else monitor
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', retry_seconds)
	run = _Run(_appended(monkeypatch))
	def recorder(lines, real):
		def log(path, message, **kwargs):
			lines.append((str(message), 'error' if kwargs.get('error') else 'warning' if kwargs.get('warning') else 'info'))
			return real(path, message, **kwargs)
		return log
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', recorder(run.watcher_lines, rv.watcherTeeLogToTl))
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', recorder(run.backuper_lines, rv.backuperTeeLogToTl))
	to_process, lock, flag = rv.ChangeEventQueue(m), threading.Lock(), threading.Event()
	run.queue = (to_process, lock, flag)
	fs_flag = rv.FS_SIGNATURE_MONITOR.register(m, 'N/A')
	starter = rv.job_attempt_starter(job.job_name, (job.job_name, m), (fs_flag, m, to_process, lock, flag, rv.inotify_resource_manager(), min_snapshot_delay_seconds, 60),
		(job.job_name, to_process, lock, m, job.vault, 'N/A', flag, fs_flag, True, 0, '0', False), None, 'N/A')
	def start_attempt(control, attempt):
		run.attempts.append(attempt)
		return starter(control, attempt)
	control = run.control = rv.JobControl(job.job_name)
	supervisor = threading.Thread(target=lambda: rv.run_job(control, start_attempt), daemon=True)
	supervisor.start()
	try:
		wait_until(control.committed.is_set, message="the start's comparison did not commit")
		yield run
	finally:
		rv.GREEN_LIGHT.clear()
		supervisor.join(timeout=10)
		rv.GREEN_LIGHT.set()
		rv.FS_SIGNATURE_MONITOR.unregister(m, 'N/A', fs_flag)
	assert not supervisor.is_alive()


def _root_looks(job, monkeypatch, monitor=None, answers=None):
	'''
	From now on, in the job's watcher thread, each os.stat() of monitor (the job's monitored folder when None) as 'stat', and each table the
	watcher takes and finds no difference at (its follow_inner_mounts() call, once it returns; a table that finds one returns before it, so it
	gets no 'table') as 'table', in the list returned, in order. answers (a list) stands in for the next stats' answers, in turn: an errno,
	raised as an OSError, or 'another', the folder's own stat with another device and inode; the real stat answers once it is empty.
	The stand-ins go in while the watcher runs, so a table may meet them half in: follow_inner_mounts() is patched first and os.stat() after
	it, so each stat recorded has its table recorded too, and a table is recorded only once a stat is (seen starts with one), so a table
	past its stat when os.stat() was patched is not.
	'''
	m = job.monitor if monitor is None else monitor
	name = f'{job.job_name} watcher'
	seen = []
	real_follow = rv.follow_inner_mounts
	def follow_inner_mounts(*args, **kwargs):
		queued = real_follow(*args, **kwargs)
		if seen and threading.current_thread().name == name:
			# once it returned, so a wait for the mark ( _passes() ) ends only with what the table queued in the queue
			seen.append('table')
		return queued
	monkeypatch.setattr(rv, 'follow_inner_mounts', follow_inner_mounts)
	real_stat = os.stat
	def stat(path, *args, **kwargs):
		if path == m and threading.current_thread().name == name:
			seen.append('stat')
			if answers:
				answer = answers.pop(0)
				if answer != 'another':
					raise OSError(answer, os.strerror(answer), path)
				fields = list(real_stat(path, *args, **kwargs)[:10])
				fields[1] += 1
				fields[2] += 1
				return os.stat_result(fields)
		return real_stat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', stat)
	return seen


def _passes(seen, count):
	'''count monitor passes, each followed by a wait until the watcher has taken a table since (as passes between two of its reads leave it the
	newest table alone)'''
	for _ in range(count):
		tables = seen.count('table')
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: seen.count('table') > tables, timeout=5, message='the watcher took no table after a monitor pass')


def test_a_root_link_pointed_elsewhere_is_watched_afresh_and_compared_whole(job, tmp_path, poll_fast, monkeypatch):
	# FAILS: the monitored path is a link to folder A (the job's folder), pointed at folder B on the same filesystem, then a monitor pass: the
	# watcher logs the difference's warning and no 'Watch root disappeared' line, watches B (its second 'Adding watch for'), and the job's next
	# batch compares the whole tree, with no failed attempt: the version holds B's files and not A's, and one written in B afterwards is in the
	# next. 0.55.8 keeps watching A, as the link's change raises no event on A: no comparison runs, and B's files are in no version
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	link = str(tmp_path / 'monitor-link')
	os.symlink(job.monitor, link)
	b = str(tmp_path / 'b')
	os.makedirs(os.path.join(b, 'd'))
	for rel, text in (('b.txt', 'b'), ('d/x.txt', 'x of b')):
		with open(os.path.join(b, rel), 'w') as f:
			f.write(text)
	with _a_supervised_job(job, monkeypatch, monitor=link) as run:
		assert run.watcher_said('Adding watch for ') == [f'Adding watch for {link}']
		# pointed at B in one step, as ln -sfn does
		os.symlink(b, link + '.new')
		os.rename(link + '.new', link)
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: run.watcher_said('The monitored folder '), message='no difference: the watcher keeps watching A')
		wait_until(_in_a_version(job, 'b.txt'), message="B's files are in no version")
		version = committed_versions(job)[-1]
		assert open(os.path.join(version, 'd', 'x.txt')).read() == 'x of b' and not os.path.lexists(os.path.join(version, 'a.txt'))
		with open(os.path.join(b, 'late.txt'), 'w') as f:
			f.write('written in B afterwards')
		wait_until(_in_a_version(job, 'late.txt'), message='a file written in B afterwards is in no version: B is not watched')
		assert [line for line in run.watcher_lines if line[0].startswith('The monitored folder ')] == [
			(DIFFERENCE.format(link, 'another device and inode'), 'warning')]
		assert run.watcher_said('Watch root disappeared') == []
		assert run.watcher_said('Adding watch for ') == [f'Adding watch for {link}'] * 2
		assert run.queued('self_destruct') == [link] and run.queued('full_scan') == [link] and run.full_comparisons() == 1
		assert run.attempts == [1]


def test_an_idle_job_stats_its_monitored_folder_once_per_table(job, poll_fast, monkeypatch):
	# FAILS: an idle job over three monitor passes: before each table's look at the inner mounts, one os.stat() of the monitored folder (a
	# counting stand-in in the watcher's thread), and no other. 0.55.8 stats nothing after its start: its tables come with no stat
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	with _a_supervised_job(job, monkeypatch):
		seen = _root_looks(job, monkeypatch)
		_passes(seen, 3)
		assert seen.count('table') >= 3 and seen == ['stat', 'table'] * seen.count('table'), seen


@pytest.mark.parametrize('window', ['a', 'b'])
def test_root_looks_records_a_stat_before_its_table_in_both_windows(job, monkeypatch, window):
	# FAILS: [a] [b] (round 0.56.1 spec §13, reasoned) _root_looks() puts its two stand-ins in while the watcher runs, and a watcher round
	# (root_difference()'s os.stat() of the monitored folder, then follow_inner_mounts()) can meet them half in. A stand-in monkeypatch runs one
	# round's parts on a thread named as the job's watcher at the worst point, by the count of the helper's setattr calls: [a] the stat before
	# the first call applies and the follow after the second (the stat before the helper, the follow after both patches); [b] the stat and the
	# follow after the first call applies (both between the two patches); then one whole round. Each window's round ran (its stat and its
	# follow counted: one whole round alone gives ['stat', 'table'] on 0.56 too, so a window that never ran would pass), and seen is
	# ['stat', 'table']. 0.56's helper, which patched os.stat first and recorded every table, gave ['table', 'stat', 'table'] for [a], a table
	# with no stat, and ['stat', 'stat', 'table'] for [b], a stat whose table went to the follow not patched yet
	monkeypatch.setattr(rv, 'follow_inner_mounts', lambda *args, **kwargs: 0)
	ran = {'stat': 0, 'follow': 0}
	def a_round(*parts):
		def run():
			for part in parts:
				if part == 'stat':
					os.stat(job.monitor)
				else:
					rv.follow_inner_mounts()
				ran[part] += 1
		thread = threading.Thread(target=run, name=f'{job.job_name} watcher')
		thread.start()
		thread.join()
	class Patching:
		'''The helper's monkeypatch: each setattr counted, the window's round run around the one it falls at.'''
		calls = 0
		def setattr(self, target, name, value):
			self.calls += 1
			if window == 'a' and self.calls == 1:
				a_round('stat')
			monkeypatch.setattr(target, name, value)
			if (window, self.calls) == ('a', 2):
				a_round('follow')
			elif (window, self.calls) == ('b', 1):
				a_round('stat', 'follow')
	patching = Patching()
	seen = _root_looks(job, patching)
	assert patching.calls == 2 and ran == {'stat': 1, 'follow': 1}, (patching.calls, ran)
	a_round('stat', 'follow')
	assert seen == ['stat', 'table']


def test_a_root_answering_another_device_and_inode_once_is_watched_afresh_and_compared_once(job, poll_fast, monkeypatch):
	# FAILS: one pass's stat of the monitored folder answers another device and inode (a stand-in), the folder unchanged: the watcher logs the
	# difference's warning (no 'Watch root disappeared' line), watches the folder afresh (its second 'Adding watch for') and queues one full
	# comparison, which the next batch runs, with no failed attempt; a later pass changes nothing more, and a file written afterwards is in
	# a version. On 0.55.8 the stand-in is never reached: its watcher stats nothing after its start
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	with _a_supervised_job(job, monkeypatch) as run:
		answers = ['another']
		seen = _root_looks(job, monkeypatch, answers=answers)
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: not answers, message='the stand-in was never reached: no stat of the monitored folder at a table')
		wait_until(lambda: len(run.watcher_said('Adding watch for ')) == 2, message='the folder was not watched afresh')
		wait_until(lambda: run.full_comparisons() == 1, message='no full comparison after the difference')
		_passes(seen, 1)
		late = os.path.join(job.monitor, 'late.txt')
		with open(late, 'w') as f:
			f.write('written afterwards')
		wait_until(_in_a_version(job, 'late.txt'), message='a file written afterwards is in no version: the folder is not watched')
		assert [line for line in run.watcher_lines if line[0].startswith('The monitored folder ')] == [
			(DIFFERENCE.format(job.monitor, 'another device and inode'), 'warning')]
		assert run.watcher_said('Watch root disappeared') == []
		assert len(run.watcher_said('Adding watch for ')) == 2
		assert run.queued('self_destruct') == [job.monitor] and run.queued('full_scan') == [job.monitor] and run.full_comparisons() == 1
		assert run.attempts == [1]


def test_an_idle_jobs_tables_make_no_failed_attempt_and_no_second_watch(job, poll_fast, monkeypatch):
	# pin: an idle job over three monitor passes: no difference, no second 'Adding watch for', nothing queued as a lost root's (no self_destruct,
	# no full_scan), no full comparison and no failed attempt. Passes on 0.55.8, whose watcher stats nothing at a table
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	with _a_supervised_job(job, monkeypatch) as run:
		seen = _root_looks(job, monkeypatch)
		_passes(seen, 3)
		assert run.watcher_said('The monitored folder ') == [] and run.watcher_said('Watch root disappeared') == []
		assert run.watcher_said('Adding watch for ') == [f'Adding watch for {job.monitor}']
		assert run.queued('self_destruct') == run.queued('full_scan') == [] and run.full_comparisons() == 0
		assert run.attempts == [1]


def test_a_root_stat_answering_eio_at_a_pass_changes_nothing(job, poll_fast, monkeypatch):
	# FAILS: one pass's stat of the monitored folder answers EIO (a stand-in, reached): it tells nothing, so no warning, no second watch,
	# nothing queued as a lost root's and no failed attempt; the next pass, whose stat answers, changes nothing either, and a file written
	# afterwards is in a version. On 0.55.8 the stand-in is never reached: its watcher stats nothing after its start
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	with _a_supervised_job(job, monkeypatch) as run:
		answers = [errno.EIO]
		seen = _root_looks(job, monkeypatch, answers=answers)
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: not answers, message='the stand-in was never reached: no stat of the monitored folder at a table')
		_passes(seen, 1)
		late = os.path.join(job.monitor, 'late.txt')
		with open(late, 'w') as f:
			f.write('written afterwards')
		wait_until(_in_a_version(job, 'late.txt'), message='a file written afterwards is in no version')
		assert run.watcher_said('The monitored folder ') == [] and run.watcher_said('Watch root disappeared') == []
		assert run.watcher_said('Adding watch for ') == [f'Adding watch for {job.monitor}']
		assert run.queued('self_destruct') == run.queued('full_scan') == [] and run.full_comparisons() == 0
		assert run.attempts == [1]


@pytest.mark.parametrize('error', ['ENOENT', 'ENOTDIR'])
def test_a_root_stat_answering_gone_at_a_pass_takes_the_lost_roots_way_once(job, poll_fast, monkeypatch, error):
	# FAILS: one pass's stat of the monitored folder answers ENOENT, or ENOTDIR (a stand-in, reached), the folder still there: the path leads
	# to no folder, so the watcher logs the difference's warning ('gone') and 'Watch root disappeared' once each, queues the self_destruct
	# event, watches the folder again once it is there (its second 'Adding watch for') and queues one full comparison, which the next batch
	# runs, with no failed attempt; a file written afterwards is in a version. On 0.55.8 (and 50c7baa) the stand-in is never reached: its
	# watcher stats nothing at a table
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	with _a_supervised_job(job, monkeypatch) as run:
		answers = [getattr(errno, error)]
		seen = _root_looks(job, monkeypatch, answers=answers)
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: not answers, message='the stand-in was never reached: no stat of the monitored folder at a table')
		wait_until(lambda: len(run.watcher_said('Adding watch for ')) == 2, message='the folder was not watched again')
		wait_until(lambda: run.full_comparisons() == 1, message='no full comparison after the difference')
		_passes(seen, 1)
		late = os.path.join(job.monitor, 'late.txt')
		with open(late, 'w') as f:
			f.write('written afterwards')
		wait_until(_in_a_version(job, 'late.txt'), message='a file written afterwards is in no version: the folder is not watched')
		assert [line for line in run.watcher_lines if line[0].startswith(('The monitored folder ', 'Watch root disappeared'))] == [
			(DIFFERENCE.format(job.monitor, 'gone'), 'warning'),
			(f'Watch root disappeared for {job.monitor}; waiting for filesystem recovery', 'error')]
		assert len(run.watcher_said('Adding watch for ')) == 2
		assert run.queued('self_destruct') == [job.monitor] and run.queued('full_scan') == [job.monitor] and run.full_comparisons() == 1
		assert run.attempts == [1]


@pytest.mark.parametrize('first', ['DELETE_SELF', 'the comparison'])
def test_a_root_removed_and_made_again_takes_the_lost_roots_way_once(job, poll_fast, monkeypatch, first):
	# pin: the monitored folder removed and made again (the new one made before the old one goes, so its inode differs) while the watcher waits
	# to read: the read returns the root's DELETE_SELF and, with 'the comparison', a monitor pass has handed the watcher a table first, which
	# it looks at before the read's events. Either way the lost root's way, once: the new folder watched (a second 'Adding watch for'), one full
	# comparison, whose version holds the new folder's files and not the old one's, and no failed attempt; a file written in it afterwards is
	# in a version. Passes on 0.55.8, whose watcher stats nothing at a table and takes the DELETE_SELF both times
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	with _a_supervised_job(job, monkeypatch) as run:
		passes = []
		real_notify = rv.FS_SIGNATURE_MONITOR.notify
		def notify(mount_table):
			real_notify(mount_table)
			passes.append(len(mount_table))
		monkeypatch.setattr(rv.FS_SIGNATURE_MONITOR, 'notify', notify)
		def remove_and_make_again():
			new = job.monitor + '.new'
			os.makedirs(os.path.join(new, 'd'))
			with open(os.path.join(new, 'new.txt'), 'w') as f:
				f.write('n')
			shutil.rmtree(job.monitor)
			os.rename(new, job.monitor)
			if first == 'the comparison':
				count = len(passes)
				rv.FS_SIGNATURE_MONITOR.wake()
				wait_until(lambda: len(passes) > count, timeout=5, message='no monitor pass')
		_in_one_read(monkeypatch, remove_and_make_again)
		wait_until(_in_a_version(job, 'new.txt'), message="the new folder's files are in no version")
		assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'a.txt'))
		late = os.path.join(job.monitor, 'd', 'late.txt')
		with open(late, 'w') as f:
			f.write('written afterwards')
		wait_until(_in_a_version(job, 'd/late.txt'), message='a file written in the new folder afterwards is in no version')
		assert len(run.watcher_said('Adding watch for ')) == 2
		assert run.queued('full_scan') == [job.monitor] and run.full_comparisons() == 1
		assert run.attempts == [1]


# ---- round 0.55.9, spec section 14 (Task 10, C-n and C-q2): after a lost root, the backuper's next batch stores the matched time 0 (the void)
# before it compares anything, so each comparison reads every entry's extended attributes, with no matched-time cutoff, until a full
# comparison with nothing held commits its own time; stored, so a restart keeps it

def _full_comparisons_ended(monkeypatch):
	'''Whether each full comparison's do_backup() call (no entries, no touched scopes) committed, from now on, in the order they returned.'''
	ended = []
	real = rv.do_backup
	def do_backup(entries, *args, **kwargs):
		full = not entries and kwargs.get('touched') is None
		committed = False
		try:
			result = real(entries, *args, **kwargs)
			committed = result[2]
			return result
		finally:
			if full:
				ended.append(committed)
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	return ended


def _xattrs_read(monkeypatch):
	'''The monitored entries, with no trailing /, whose extended attributes a comparison reads from now on (rv.xattrs_differ()'s first argument).'''
	read = set()
	real = rv.xattrs_differ
	def xattrs_differ(monitor_entry, vault_entry):
		read.add(monitor_entry.rstrip('/'))
		return real(monitor_entry, vault_entry)
	monkeypatch.setattr(rv, 'xattrs_differ', xattrs_differ)
	return read


def _a_full_comparison(run, monitor, ended):
	'''Queue a full comparison of monitor, as the Full Comparison Interval does, and wait until it has returned.'''
	to_process, lock, flag = run.queue
	count = len(ended)
	with lock:
		to_process.append(rv.ChangeEvent(time.monotonic(), False, 'full_scan', monitor, None))
	flag.set()
	wait_until(lambda: len(ended) > count, message='the full comparison queued did not end')


def _mount_check_fails_once(monkeypatch):
	'''
	From now on, the first rv.check_monitored_mount() call fails as another disk's fingerprint fails it: the real check, given a fingerprint
	no mount has. Its path goes in the list returned.
	'''
	checks = []
	real = rv.check_monitored_mount
	def check_monitored_mount(monitor_path, mount_table, root_mount):
		if not checks:
			checks.append(monitor_path)
			return real(monitor_path, mount_table, ('another disk',))
		return real(monitor_path, mount_table, root_mount)
	monkeypatch.setattr(rv, 'check_monitored_mount', check_monitored_mount)
	return checks


def _attribute(path, name='user.k'):
	try:
		return os.getxattr(path, name, follow_symlinks=False)
	except OSError as e:
		if e.errno == errno.ENODATA:
			return None
		raise


def _matched(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.matched
	finally:
		manifest.close()


@pytest.mark.parametrize('then', ['plain', 'mount_check_fails_once', pytest.param('matched_time_held', marks=needs_unreadable)])
def test_a_lost_roots_comparison_reads_every_entrys_extended_attributes(job, tmp_path, poll_fast, monkeypatch, then):
	# FAILS: C-n. The monitored path is a link to folder A (the job's folder); B is A's copy but for one user.* attribute of its x, set before
	# the link is pointed at B; a change in A is backed up after that and before the pass (VERIFY_CTIME_MARGIN_SECONDS stood in at 0), so the
	# vault's matched time is past every ctime in B. plain: the comparison after the pass reads every entry's extended attributes, and its
	# version holds B/x's attribute; its commit recorded its own time over the void, so a full comparison after it reads none.
	# mount_check_fails_once (a stand-in check_monitored_mount() failing that comparison once, as another disk's fingerprint fails it): the next
	# attempt's start comparison holds it, and its commit records its own time the same way. matched_time_held (a file in B that cannot be
	# read, so the commit holds the matched time): the void, carried onto its version, stays, and the next full comparison reads every entry's
	# attributes again. 0.55.8 (and 1ef4a0b) reads the extended attributes only of entries whose ctime is past the matched time: the version
	# lacks x's attribute
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	link = str(tmp_path / 'monitor-link')
	os.symlink(job.monitor, link)
	b = str(tmp_path / 'b')
	# copy2 keeps each file's size, mtime and mode, so B's x compares as A's but for its attribute
	shutil.copytree(job.monitor, b)
	entries = {os.path.join(link, 'x'), os.path.join(link, 'd'), os.path.join(link, 'd', 'x.txt')}
	with _a_supervised_job(job, monkeypatch, monitor=link) as run:
		os.setxattr(os.path.join(b, 'x'), 'user.k', b'b')
		if then == 'matched_time_held':
			locked = os.path.join(b, 'locked.txt')
			with open(locked, 'w') as f:
				f.write('cannot be read')
			os.chmod(locked, 0)
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('a change in A')
		wait_until(_in_a_version(job, 'late.txt'), message='the change in A is in no version')
		before = _matched(job)
		# the premise: the matched time is past B's x's ctime, so only C-n's mark has its attribute read
		assert before is not None and before[1] > os.lstat(os.path.join(b, 'x')).st_ctime_ns
		ended = _full_comparisons_ended(monkeypatch)
		read = _xattrs_read(monkeypatch)
		checks = _mount_check_fails_once(monkeypatch) if then == 'mount_check_fails_once' else []
		# pointed at B in one step, as ln -sfn does, then a monitor pass
		os.symlink(b, link + '.new')
		os.rename(link + '.new', link)
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: ended and ended[-1], message='no full comparison of B committed')
		version = committed_versions(job)[-1]
		assert not os.path.lexists(os.path.join(version, 'late.txt'))
		assert _attribute(os.path.join(version, 'x')) == b'b', "the version lacks B's x's attribute: its comparison did not read it"
		assert entries <= read
		if then == 'mount_check_fails_once':
			assert checks == [link] and ended == [False, True] and run.attempts == [1, 2]
		else:
			assert ended == [True] and run.attempts == [1]
		read.clear()
		if then == 'matched_time_held':
			# the commit carried the void onto its version
			assert _matched(job) == (os.path.basename(version), 0)
			_a_full_comparison(run, link, ended)
			assert entries <= read, "a full comparison with the void in force (checked above) did not read every entry's extended attributes"
		else:
			# the commit recorded its own time over the void, and a full comparison after it reads none
			assert _matched(job)[1] > before[1]
			_a_full_comparison(run, link, ended)
			assert not entries & read, 'a comparison after a commit with nothing held still read every entry'


def test_a_folder_the_lost_roots_comparison_could_not_read_has_every_entrys_extended_attributes_read_once_it_reads(job, tmp_path, poll_fast, monkeypatch):
	# FAILS: C-n at a scan (Task 10's fix round 1). The monitored path is a link to folder A (the job's folder), pointed at B, A's copy but for one
	# user.* attribute of its f/y, set before a change in A is backed up (VERIFY_CTIME_MARGIN_SECONDS stood in at 0). B's folder f cannot be
	# listed (its open answers EIO, as a failing disk or a FUSE folder does) when the comparison after the lost root runs: that comparison
	# keeps f's tracked entries and holds the matched time, the void its batch stored. Once f reads, a batch's retry of it (spec 11) compares
	# it with no matched-time cutoff, and the version holds f/y's attribute; that batch is no full comparison, and carries the void on.
	# 26e1b43 carries the time before onto f's commit and stores no void, so it fails at the premise (the stored 0), before the scan (reasoned
	# from 26e1b43's code, not run there: its commit passes None to record_matched() for an unreadable folder): its scan compares a scanned
	# folder's extended attributes only of entries changed since the matched time, which is past f/y's ctime, so no version would get the
	# attribute
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'f/y': 'y'})
	link = str(tmp_path / 'monitor-link')
	os.symlink(job.monitor, link)
	b = str(tmp_path / 'b')
	shutil.copytree(job.monitor, b)
	with _a_supervised_job(job, monkeypatch, monitor=link) as run:
		os.setxattr(os.path.join(b, 'f', 'y'), 'user.k', b'b')
		# a scan's cutoff is the earlier of the matched time and the time of the version before the newest, which the vault names to the
		# second: f/y's ctime goes over a second before the version of the change in A, so the cutoff is past it either way
		time.sleep(1.1)
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('a change in A')
		wait_until(_in_a_version(job, 'late.txt'), message='the change in A is in no version')
		before = _matched(job)
		assert before is not None and before[1] > os.lstat(os.path.join(b, 'f', 'y')).st_ctime_ns
		ended = _full_comparisons_ended(monkeypatch)
		unlistable = {'on': True}
		def eio():
			if unlistable['on']:
				raise OSError(errno.EIO, os.strerror(errno.EIO))
		# the walks open f through the link; a look by its real path fails the same
		for folder in (os.path.join(link, 'f'), os.path.join(b, 'f')):
			on_folder_open(monkeypatch, folder, eio)
		os.symlink(b, link + '.new')
		os.rename(link + '.new', link)
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: ended and ended[-1], message='no full comparison of B committed')
		version = committed_versions(job)[-1]
		# the premise: f could not be listed, so its commit held the matched time and carried the void's 0 onto its version (26e1b43 carried the
		# time before), and f/y is A's still
		assert _matched(job) == (os.path.basename(version), 0)
		assert _attribute(os.path.join(version, 'f', 'y')) is None
		unlistable['on'] = False
		with open(os.path.join(b, 'new.txt'), 'w') as f:
			f.write('a change in B')
		wait_until(_in_a_version(job, 'new.txt'), message='the change in B is in no version')
		assert _attribute(os.path.join(committed_versions(job)[-1], 'f', 'y')) == b'b', "the version lacks B's f/y's attribute: the scan of f cut it off at the matched time"
		assert _matched(job) == (os.path.basename(committed_versions(job)[-1]), 0)


def test_a_mount_change_a_batch_meets_first_has_the_next_attempts_comparison_read_every_entrys_extended_attributes(job, poll_fast, monkeypatch):
	# FAILS: C-n's mark from a batch's mount check (Task 10's fix round 1). A batch's check_monitored_mount() fails the attempt as another disk's
	# fingerprint fails it, with no difference the watcher sees (a disk the batch's check meets before the watcher's look at its table, or a
	# remount whose stat matches the watcher's record): the next attempt's first batch stores the void, so its start comparison reads every
	# entry's extended attributes (VERIFY_CTIME_MARGIN_SECONDS stood in at 0), and its commit records its own time. 26e1b43 counts a lost root
	# only where the watcher meets one: that comparison reads the attributes only of entries changed since the matched time, none of these
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	entries = {os.path.join(job.monitor, rel) for rel in ('x', 'd', 'd/x.txt')}
	with _a_supervised_job(job, monkeypatch) as run:
		before = _matched(job)
		assert before is not None and before[1] > max(os.lstat(path).st_ctime_ns for path in entries)
		ended = _full_comparisons_ended(monkeypatch)
		read = _xattrs_read(monkeypatch)
		checks = _mount_check_fails_once(monkeypatch)
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('the batch whose mount check fails')
		wait_until(lambda: ended and ended[-1], message="the next attempt's start comparison did not commit")
		assert checks == [job.monitor] and run.attempts == [1, 2] and ended == [True]
		assert not [line for line, _ in run.watcher_lines if 'is no longer the folder its watch was set on' in line or line.startswith('Watch root disappeared')]
		assert entries <= read, "the next attempt's comparison cut the extended attributes off at the matched time"
		assert _in_a_version(job, 'late.txt')()
		assert _matched(job)[1] > before[1]


def test_a_batch_while_a_lost_root_is_counted_keeps_the_matched_time(job, poll_fast, monkeypatch):
	# FAILS: C-n at a batch that is no full comparison (Task 10's fix rounds 1 and 2). A lost root noted (as the watcher notes one before the
	# full comparison it queues), a batch of events stores the void before it compares anything and commits its version with the void carried
	# over, not its own read time, so a restart reads every entry's attributes too; the full comparison after it reads every entry's extended
	# attributes and records its own time. 26e1b43 records the batch's read time as the matched time
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	entries = {os.path.join(job.monitor, rel) for rel in ('x', 'd', 'd/x.txt')}
	with _a_supervised_job(job, monkeypatch) as run:
		before = _matched(job)
		ended = _full_comparisons_ended(monkeypatch)
		read = _xattrs_read(monkeypatch)
		run.control.note_lost_root()
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('a batch while a lost root is counted')
		wait_until(_in_a_version(job, 'late.txt'), message='the batch is in no version')
		assert not ended
		assert _matched(job) == (os.path.basename(committed_versions(job)[-1]), 0), 'the batch did not store the 0 (the void) while a lost root was noted'
		_a_full_comparison(run, job.monitor, ended)
		assert ended == [True] and entries <= read
		assert _matched(job)[1] > before[1]


def test_a_restart_after_a_lost_roots_void_reads_every_entrys_extended_attributes_at_its_start(job, poll_fast, monkeypatch):
	# FAILS: C-n across a restart (Task 10's fix round 2, C-q2). A lost root noted, a batch of events stores the void and carries it onto its
	# version; the job stopped there, a fresh supervised job on the same vault (a restart) has its start comparison read every entry's extended
	# attributes (VERIFY_CTIME_MARGIN_SECONDS stood in at 0), and its commit records its own time. 682ebb3 keeps the mark in memory and the
	# batch carries the old matched time, so it fails at the check of the stored 0 between the two jobs (no void is written there), before the
	# restart's read (reasoned from 682ebb3's code, not run there: its record_matched() is given only a time, None or a read time, never 0):
	# that read would take the attributes only of entries changed since, none of these
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	entries = {os.path.join(job.monitor, rel) for rel in ('x', 'd', 'd/x.txt')}
	with _a_supervised_job(job, monkeypatch) as run:
		before = _matched(job)
		assert before is not None and before[1] > max(os.lstat(path).st_ctime_ns for path in entries)
		run.control.note_lost_root()
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('a batch while a lost root is noted')
		wait_until(_in_a_version(job, 'late.txt'), message='the batch is in no version')
	# the 0 is in the vault between the two jobs, whose restart reads it (682ebb3 carries the time before)
	assert _matched(job) == (os.path.basename(committed_versions(job)[-1]), 0)
	read = _xattrs_read(monkeypatch)
	with _a_supervised_job(job, monkeypatch):
		assert entries <= read, "the restart's start comparison cut the extended attributes off at the matched time"
		assert _matched(job)[1] > before[1]


def test_an_overflow_after_a_link_pointed_elsewhere_has_the_next_comparison_read_every_entrys_extended_attributes(job, tmp_path, poll_fast, monkeypatch):
	# FAILS: C-n at an overflow (Task 10's fix round 2). The monitored path is a link to folder A (the job's folder), pointed at B on the same
	# filesystem (so no batch's mount check fails), B A's copy but for one user.* attribute of its x, set before a change in A is backed up
	# (VERIFY_CTIME_MARGIN_SECONDS stood in at 0). The link is pointed at B inside the watcher's read, and that read ends with an overflow,
	# with no monitor pass between: the watch after the overflow records B, another folder than A, which the watch before recorded, so it
	# notes a lost root, and the comparison it queues reads every entry's extended attributes: the version holds B/x's attribute. 682ebb3
	# notes nothing at an overflow: its comparisons cut the attributes off at the matched time, and no version gets it
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	link = str(tmp_path / 'monitor-link')
	os.symlink(job.monitor, link)
	b = str(tmp_path / 'b')
	shutil.copytree(job.monitor, b)
	entries = {os.path.join(link, 'x'), os.path.join(link, 'd'), os.path.join(link, 'd', 'x.txt')}
	with _a_supervised_job(job, monkeypatch, monitor=link) as run:
		os.setxattr(os.path.join(b, 'x'), 'user.k', b'b')
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('a change in A')
		wait_until(_in_a_version(job, 'late.txt'), message='the change in A is in no version')
		before = _matched(job)
		assert before is not None and before[1] > os.lstat(os.path.join(b, 'x')).st_ctime_ns
		ended = _full_comparisons_ended(monkeypatch)
		read = _xattrs_read(monkeypatch)
		watcher_thread = f'{job.job_name} watcher'
		# no monitor pass between, made so: a table the watcher takes after the read that points the link (any mount table change on the
		# machine, as other tests' mounts in a VM running the suite at once) meets B first and takes the lost root's way, not the
		# overflow's. From here no table reaches the watcher, and the link is pointed in its second read from now: its first takes any
		# table handed over before
		monkeypatch.setattr(rv.FS_SIGNATURE_MONITOR, 'notify', lambda mount_table: None)
		real_read = rv.inotify_simple.INotify.read
		reads = []
		armed = [True]
		def read_then_overflow(inotify, *args, **kwargs):
			events = real_read(inotify, *args, **kwargs)
			if not armed[0] or threading.current_thread().name != watcher_thread:
				return events
			reads.append(None)
			if len(reads) < 2:
				return events
			armed[0] = False
			# pointed at B in one step, as ln -sfn does
			os.symlink(b, link + '.new')
			os.rename(link + '.new', link)
			return list(events) + [rv.inotify_simple.Event(-1, rv.inotify_simple.flags.Q_OVERFLOW, 0, '')]
		monkeypatch.setattr(rv.inotify_simple.INotify, 'read', read_then_overflow)
		wait_until(lambda: ended and ended[-1], message='no full comparison after the overflow committed')
		assert not armed[0] and run.watcher_said('Watching the tree again after the overflow')
		# the first comparison to end can be the overflow's own full_scan, taken before the new watch's note, which cuts the attributes off:
		# the one the note brings reads them, so what is waited for is the version that holds B's x's attribute, as the assert below needs
		wait_until(lambda: _attribute(os.path.join(committed_versions(job)[-1], 'x')) == b'b', message="the version lacks B's x's attribute")
		version = committed_versions(job)[-1]
		assert not os.path.lexists(os.path.join(version, 'late.txt'))
		assert _attribute(os.path.join(version, 'x')) == b'b', "the version lacks B's x's attribute: the comparison after the overflow cut it off"
		assert entries <= read and run.attempts == [1]


def _pool_check_fails_once(monkeypatch, job, monitored):
	'''
	From now on, the first rv.PoolGuard.require() call on the job's backuper thread (a poll() of the batch's guard too) fails the step as a
	pool's problem does, and rv.monitored_pool_problem(), the backuper's look at the monitored folder's own pool after it, answers one when
	monitored (the monitored folder on the pool that failed) and none else (the vault's pool alone). The reason raised goes in the list
	returned.
	'''
	raised = []
	real = rv.PoolGuard.require
	backuper_thread = f'{job.job_name} backuper'
	def require(guard):
		if not raised and threading.current_thread().name == backuper_thread:
			raised.append(f'pool {job.monitor} was mounted again during this step')
			raise rv.PoolNotReady(raised[0])
		return real(guard)
	monkeypatch.setattr(rv.PoolGuard, 'require', require)
	# the guard holds the monitored folder's state as the batch began; off a pool here, so the look's answer stands in
	monkeypatch.setattr(rv, 'monitored_pool_problem', lambda guard, monitor_path: raised[0] if monitored and guard is not None else None, raising=False)
	return raised


@pytest.mark.parametrize('pool', ["the monitored folder's", "the vault's"])
def test_a_pool_problem_of_the_monitored_folder_has_the_next_attempts_comparison_read_every_entrys_extended_attributes(job, poll_fast, monkeypatch, pool):
	# FAILS (the monitored folder's variant alone; the vault's passes on 682ebb3 as a control): C-n at the pool guard (Task 10's fix round 2;
	# t10f1-review A 1). A batch fails on a pool's problem its guard meets first (a remount or a lazy unmount of a pool at the monitored folder,
	# met by its poll() before the watcher's look). the monitored folder's: the backuper's look at the monitored folder's own pool finds the
	# problem, so the next attempt's first batch stores the void and its start comparison reads every entry's extended attributes
	# (VERIFY_CTIME_MARGIN_SECONDS stood in at 0). the vault's: the monitored folder's pool has none, and that comparison reads the
	# attributes only of entries changed since the matched time, none of these. Each commit records its own time. 682ebb3 notes no lost root
	# at a pool's problem: the monitored folder's variant's comparison reads none of the attributes
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	entries = {os.path.join(job.monitor, rel) for rel in ('x', 'd', 'd/x.txt')}
	with _a_supervised_job(job, monkeypatch) as run:
		before = _matched(job)
		assert before is not None and before[1] > max(os.lstat(path).st_ctime_ns for path in entries)
		ended = _full_comparisons_ended(monkeypatch)
		read = _xattrs_read(monkeypatch)
		raised = _pool_check_fails_once(monkeypatch, job, pool == "the monitored folder's")
		with open(os.path.join(job.monitor, 'late.txt'), 'w') as f:
			f.write('the batch whose pool check fails')
		wait_until(lambda: ended and ended[-1], message="the next attempt's start comparison did not commit")
		assert len(raised) == 1 and run.attempts == [1, 2] and ended == [True]
		assert _in_a_version(job, 'late.txt')()
		if pool == "the vault's":
			assert not entries & read, "a problem of the vault's pool alone was taken for a lost root"
		else:
			assert entries <= read, "the next attempt's comparison cut the extended attributes off at the matched time"
		assert _matched(job)[1] > before[1]



# ---- round 0.56, spec §9 (Task 7): a disk listed again in a mergerfs pool mounted inside the monitored folder. The job's two threads, as
# test_a_disk_a_monitored_pool_lists_again_makes_a_full_comparison (tests/test_pool_pause.py) runs them for the monitored folder's own pool

def test_an_unreported_change_in_an_inner_pools_relisted_disk_reaches_its_version(job, tmp_path, fake_pool, poll_fast, monkeypatch):
	# FAILS: the job's two threads on its monitored folder <m>, on no pool, with a fake pool at <m>/inner over disks a and b, b out of the
	# pool's list at the start (as at the daemon's first look after a reboot): its watcher reads the pool's list from its start table. Then
	# inner/x.txt's bytes rewritten through a link to it outside the tree (standing in for the files the pool shows again with no event), b
	# listed again and a monitor pass: the watcher logs one line naming the pool and b and queues one 'scan' of inner, the next batch
	# compares that folder, and the change is in its version, with no failed attempt and no full comparison; a later pass queues nothing
	# more. On 33a41db the pass queues nothing, and the change is in no version
	inner = os.path.join(job.monitor, 'inner')
	fake_pool.add(inner, ['a', 'b'])
	seed_monitor(job, {'top.txt': 't', 'inner/x.txt': 'x', 'inner/d/y.txt': 'y'})
	outside = os.path.join(tmp_path, 'outside')
	os.mkdir(outside)
	os.link(os.path.join(inner, 'x.txt'), os.path.join(outside, 'x.txt'))
	fake_pool.leave(inner, 'b')
	def newest_x():
		with open(os.path.join(committed_versions(job)[-1], 'inner', 'x.txt')) as f:
			return f.read()
	with _a_supervised_job(job, monkeypatch) as run:
		seen = _root_looks(job, monkeypatch)
		assert newest_x() == 'x'
		with open(os.path.join(outside, 'x.txt'), 'w') as f:
			f.write('x as the disk listed again holds it')
		fake_pool.come_back(inner, 'b')
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: newest_x() == 'x as the disk listed again holds it', message='the change no event told of is in no version')
		_passes(seen, 1)
		assert run.queued('scan') == [inner] and run.queued('full_scan') == [] and run.full_comparisons() == 0
		assert run.attempts == [1]
		assert run.watcher_said('Pool ') == [f"Pool {os.path.realpath(inner)} lists disk {fake_pool.branch_path('b')} now, watching {inner} again and comparing it with the vault"]
