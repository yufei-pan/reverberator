import errno
import json
import os
import shutil
import subprocess
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import (write_scan_leftover, change_list_of, committed_versions, create_job, latest_version, run_backup, seed_monitor, wait_for_committed_count,
	wait_until, write_fstab, write_incomplete_version)
from tests.test_pool_writer import needs_mergerfs, real_pool


@pytest.fixture
def grace(monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)


@pytest.fixture
def board(tmp_path):
	rv.STATUS_BOARD = rv.StatusBoard(str(tmp_path / 'state'), '/r.tsv')
	return rv.STATUS_BOARD


class Output:
	'''What capsys captured so far, kept across reads.'''
	def __init__(self, capsys):
		self.capsys = capsys
		self.text = ''

	def __call__(self) -> str:
		out = self.capsys.readouterr()
		self.text += out.out + out.err
		return self.text


@pytest.fixture
def output(capsys):
	return Output(capsys)


def _state(tmp_path, name='job'):
	try:
		with open(tmp_path / 'state' / f'job-{name}.json') as f:
			return json.load(f)
	except (OSError, ValueError):
		return {}


def _v0(job):
	_, manifest, _ = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	manifest.close()


def _run_backuper(job, control, to_process=None, to_process_lock=None, to_process_flag=None, monitor_flag=None):
	to_process = rv.ChangeEventQueue(job.monitor) if to_process is None else to_process
	flag = monitor_flag
	if flag is None:
		flag = threading.Event()
		flag.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, to_process,
		threading.Lock() if to_process_lock is None else to_process_lock, job.monitor, job.vault, 'N/A',
		threading.Event() if to_process_flag is None else to_process_flag, flag), kwargs=dict(job=control), daemon=True)
	thread.start()
	return thread


def _control(job):
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	return control


def _stop(control, *threads):
	control.fail('test done')
	for thread in threads:
		thread.join(timeout=5)
		assert not thread.is_alive()


def _marker(path, reason):
	return f'reverberator job job FAILED: waiting 0 min for {path}: {reason}'


def _goes_on(path):
	return f'reverberator job job goes on: {path} is ready again after 0 min'


@pytest.mark.unit
def test_a_missing_vault_disk_pauses_the_job_with_the_waiting_marker(job, fake_pool, grace, board, output, tmp_path):
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	orphan = write_scan_leftover(job)
	# a change since V0, so the comparison once the disk is back commits a version
	seed_monitor(job, {'b.txt': 'b'})
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.drop(a)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		reason = f'disk {a} of pool {job.vault} is not mounted'
		wait_until(lambda: _marker(job.vault, reason) in output(), timeout=5, message='no waiting marker')
		assert os.path.lexists(orphan), 'the vault was scanned while a disk is out'
		assert len(committed_versions(job)) == 1
		assert _state(tmp_path)['state'] == 'waiting' and _state(tmp_path)['detail'] == f'{job.vault}: {reason}'
		fake_pool.mount(a)
		wait_until(lambda: not os.path.lexists(orphan), timeout=5, message='the orphan stayed')
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.vault) in output(), timeout=5, message='no goes on line')
		assert output().count(_goes_on(job.vault)) == 1
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_missing_monitored_disk_pauses_the_backup_but_not_the_vault_scan(job, fake_pool, grace, output):
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	orphan = write_scan_leftover(job)
	# a change since V0, so the comparison once the disk is back commits a version
	seed_monitor(job, {'b.txt': 'b'})
	m, _ = fake_pool.add(job.monitor, ['m1', 'm2'])
	fake_pool.drop(m)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: not os.path.lexists(orphan), timeout=5, message='the vault was not scanned')
		reason = f'disk {m} of pool {job.monitor} is not mounted'
		wait_until(lambda: _marker(job.monitor, reason) in output(), timeout=5, message='no waiting marker')
		assert len(committed_versions(job)) == 1
		fake_pool.mount(m)
		wait_for_committed_count(job, 2)
	finally:
		_stop(control, thread)


@pytest.mark.inotify
def test_the_watcher_keeps_queuing_while_the_vault_pool_is_out(job, fake_pool, grace, output, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.drop(a)
	to_process = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	to_process_flag = threading.Event()
	control = _control(job)
	watched = []
	real_init = rv.initializeFolderWatchers
	def counting_init(inotify_obj, path, *args, **kwargs):
		result = real_init(inotify_obj, path, *args, **kwargs)
		if path == job.monitor:
			watched.append(result)
		return result
	monkeypatch.setattr(rv, 'initializeFolderWatchers', counting_init)
	monitor_flag = threading.Event()
	monitor_flag.set()
	watcher = threading.Thread(target=rv.watcher, args=(monitor_flag, job.monitor, to_process, lock, to_process_flag,
		rv.inotify_resource_manager(), 0, 60), kwargs=dict(job=control), daemon=True)
	watcher.start()
	backuper = _run_backuper(job, control, to_process, lock, to_process_flag)
	try:
		wait_until(lambda: watched, timeout=5, message='root not watched')
		wait_until(lambda: _marker(job.vault, f'disk {a} of pool {job.vault} is not mounted') in output(), timeout=5,
			message='no waiting marker')
		with open(os.path.join(job.monitor, 'new.txt'), 'w') as f:
			f.write('new')
		def queued():
			with lock:
				return any(event.path.endswith('new.txt') for event in list(to_process))
		wait_until(queued, timeout=5, message='the event was not queued')
		assert not committed_versions(job)
		fake_pool.mount(a)
		wait_for_committed_count(job, 1)
		assert os.path.isfile(os.path.join(latest_version(job).path, 'new.txt'))
	finally:
		_stop(control, watcher, backuper)


@pytest.mark.unit
@pytest.mark.parametrize('side', ['vault', 'monitor'])
def test_a_disk_dropped_between_batches_pauses_the_next_one(job, fake_pool, grace, output, side):
	seed_monitor(job, {'a.txt': 'a'})
	pool = job.vault if side == 'vault' else job.monitor
	disk, _ = fake_pool.add(pool, ['d1', 'd2'])
	to_process = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	to_process_flag = threading.Event()
	control = _control(job)
	thread = _run_backuper(job, control, to_process, lock, to_process_flag)
	try:
		wait_for_committed_count(job, 1)
		fake_pool.drop(disk)
		seed_monitor(job, {'b.txt': 'b'})
		with lock:
			to_process.append(rv.ChangeEvent(time.monotonic(), False, 'create', os.path.join(job.monitor, 'b.txt'), None))
		to_process_flag.set()
		wait_until(lambda: _marker(pool, f'disk {disk} of pool {pool} is not mounted') in output(), timeout=5,
			message='no waiting marker')
		assert len(committed_versions(job)) == 1
		fake_pool.mount(disk)
		wait_for_committed_count(job, 2)
		assert os.path.isfile(os.path.join(latest_version(job).path, 'b.txt'))
	finally:
		_stop(control, thread)


@pytest.mark.unit
@pytest.mark.parametrize('side', ['vault', 'monitor'])
def test_an_idle_job_reports_a_missing_pool_disk(job, fake_pool, grace, output, side):
	# a job with nothing to back up waits for its next batch: a disk of its pool that drops meanwhile is reported
	seed_monitor(job, {'a.txt': 'a'})
	pool = job.vault if side == 'vault' else job.monitor
	a, _ = fake_pool.add(pool, ['a', 'b'])
	to_process = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	to_process_flag = threading.Event()
	control = _control(job)
	# the monitor's flag for the monitored path, which clears on a pool problem, as the daemon hands the backuper
	monitor_flag = rv.FS_SIGNATURE_MONITOR.register(job.monitor, 'N/A') if side == 'monitor' else None
	thread = _run_backuper(job, control, to_process, lock, to_process_flag, monitor_flag)
	try:
		wait_for_committed_count(job, 1)
		fake_pool.drop(a)
		wait_until(lambda: _marker(pool, f'disk {a} of pool {pool} is not mounted') in output(), timeout=5,
			message='no waiting marker')
		fake_pool.mount(a)
		wait_until(lambda: _goes_on(pool) in output(), timeout=5, message='no goes on line')
		seed_monitor(job, {'b.txt': 'b'})
		with lock:
			to_process.append(rv.ChangeEvent(time.monotonic(), False, 'create', os.path.join(job.monitor, 'b.txt'), None))
		to_process_flag.set()
		wait_for_committed_count(job, 2)
		assert os.path.isfile(os.path.join(latest_version(job).path, 'b.txt'))
		assert output().count(_goes_on(pool)) == 1
	finally:
		_stop(control, thread)


def _left_reason(pool, branch):
	'''
	The pool's problem while branch, which the pool's mount listed, is out of its list (spec 3.1, PoolBranches.left_text()): the pool by
	its real path, as the code prints it.
	'''
	return (f'disk {branch} left pool {os.path.realpath(pool)}: waiting for it to be listed again '
		'(mount the pool again if it was taken out for good)')


def _attempt_that_loses_a_disk(job, fake_pool, monkeypatch, pool):
	"""
	A job with a change since its V0 and a pool of two disks at pool (the vault's or the monitored path's), whose first attempt has one
	taken out of the pool's list, still mounted, as the first batch's copies are flushed: the JobControl once that attempt failed, and
	the disk. The attempt fails with the pool's own problem, from the record of the disks its mount listed (spec 3.1).
	"""
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	seed_monitor(job, {'b.txt': 'b'})
	_, b = fake_pool.add(pool, ['a', 'b'])
	real, left = rv.flush_copies, []
	def flushing(*args, **kwargs):
		if not left:
			fake_pool.leave(pool, b)
			left.append(True)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'flush_copies', flushing)
	control = _control(job)
	thread = _run_backuper(job, control)
	thread.join(timeout=10)
	try:
		assert left and not thread.is_alive()
		assert control.failure.reason == _left_reason(pool, b)
	except BaseException:
		# a regression must not leave a backuper thread running behind the failed test
		_stop(control, thread)
		raise
	return control, b


@pytest.mark.unit
@pytest.mark.parametrize('side', ['vault', 'monitor'])
def test_the_attempt_after_a_disk_was_taken_out_of_the_pool_waits_for_it_to_be_listed_again(job, fake_pool, grace, board, output, monkeypatch, tmp_path, side):
	# fails on 0392dcc (goes on): the retry of a step that failed for a disk taken out of its pool's list (mergerfs's control file) finds the
	# pool whole as it is then, as no wait sees a disk that is mounted still. Its scan then acts on a view that hides what that disk holds,
	# such as a version's real entry on it, over which the scan writes a forward link to the cut batch's new copy: once the roll-forward
	# commits, version n shows the new bytes. The retry waits for the disk to be listed again instead, before it does anything with the
	# vault (the vault scan, or for the monitored pool's disk the walk of the monitored tree). From round 0.55.7 (spec 3.1) the wait asks the
	# record of the disks the pool's mount listed (POOL_BRANCHES) through vault_disk_problem(), as every job on that pool does
	pool = job.vault if side == 'vault' else job.monitor
	control, b = _attempt_that_loses_a_disk(job, fake_pool, monkeypatch, pool)
	orphan = write_scan_leftover(job)
	control.start_attempt()
	thread = _run_backuper(job, control)
	try:
		reason = _left_reason(pool, b)
		wait_until(lambda: _marker(pool, reason) in output(), timeout=5, message='no waiting marker')
		scanned = 'the vault was scanned while a disk of its pool is out' if side == 'vault' else 'the vault was not scanned, though only the monitored path\'s pool lost a disk'
		assert (os.path.lexists(orphan) if side == 'vault' else not os.path.lexists(orphan)), scanned
		assert len(committed_versions(job)) == 1
		assert _state(tmp_path)['state'] == 'waiting' and _state(tmp_path)['detail'] == f'{pool}: {reason}'
		fake_pool.come_back(pool, b)
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(pool) in output(), timeout=5, message='no goes on line')
		assert not os.path.lexists(orphan) and rv.pool_problem(pool) is None
		assert os.path.isfile(os.path.join(latest_version(job).path, 'b.txt'))
	finally:
		_stop(control, thread)


@pytest.mark.unit
@pytest.mark.parametrize('unreadable', ['the branch list', 'the mount table'])
def test_a_wait_for_a_disk_that_left_the_pool_goes_on_while_the_pool_cannot_be_read(job, tmp_path, fake_pool, monkeypatch, unreadable):
	# review of Task 13 (Haiku c1 (3)), fails on b565fd2 (the wait ends: left_reason() answered None): the pool's branch list, or the mount
	# table, cannot be read at the moment the wait looks for the disk taken out of the pool's list. It is the wait's reason, as the pool's
	# own is (pool_state()), not an end to the wait with the disk possibly still out. From round 0.55.7 (spec 3.1) the wait asks the
	# record of the disks the pool's mount listed (POOL_BRANCHES) through vault_disk_problem(): a look that cannot read the list neither
	# feeds nor asks it, so the record keeps the disk
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	assert rv.vault_disk_problem(job.vault) is None
	fake_pool.leave(job.vault, b)
	assert rv.vault_disk_problem(job.vault) == _left_reason(pool, b)
	if unreadable == 'the branch list':
		fake_pool.unreadable(job.vault, errno.ENOTCONN)
		assert rv.vault_disk_problem(job.vault) == f'the disks of pool {pool} cannot be listed: {os.strerror(errno.ENOTCONN)}'
		fake_pool.unreadable_pools.pop(pool)
	else:
		with monkeypatch.context() as unread:
			unread.setattr(rv, 'MOUNTINFO_PATH', str(tmp_path / 'no-mountinfo'))
			assert rv.vault_disk_problem(job.vault).startswith('the mount table cannot be read: ')
	# nothing is forgotten by it: still out, the wait goes on; listed again, it ends
	assert rv.vault_disk_problem(job.vault) == _left_reason(pool, b)
	fake_pool.come_back(job.vault, b)
	assert rv.vault_disk_problem(job.vault) is None


@pytest.mark.unit
def test_the_attempt_after_a_disk_taken_out_and_listed_again_goes_on_at_once(job, fake_pool, grace, board, output, monkeypatch):
	# pin: the disk is listed again before the retry looks, so nothing waits and the pool has no problem left
	control, b = _attempt_that_loses_a_disk(job, fake_pool, monkeypatch, job.vault)
	fake_pool.come_back(job.vault, b)
	control.start_attempt()
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
		assert 'FAILED: waiting' not in output()
		assert rv.pool_problem(job.vault) is None
	finally:
		_stop(control, thread)


# ---- spec 3.1 (round 0.55.7): the disks each pool mount has listed, one record in the daemon (POOL_BRANCHES), fed and asked by
# every look at the pool, so every job on the pool waits for a disk the pool listed and lists no more

def _waiting_jobs(flag, path, names):
	'''A started JobControl per name, each with a wait_for_path() for path in a thread: (the controls, the threads, results by name).'''
	controls, threads, results = [], [], {}
	for name in names:
		control = rv.JobControl(name)
		control.start_attempt()
		thread = threading.Thread(target=lambda control=control: results.__setitem__(control.job_name,
			rv.wait_for_path(control, flag, path, 'vault filesystem not ready')), daemon=True)
		thread.start()
		controls.append(control)
		threads.append(thread)
	return controls, threads, results


def _waits_with(controls, reason):
	return all(control._waits and control._waits[0][2] == reason for control in controls)


@pytest.mark.unit
def test_a_branch_taken_out_between_batches_makes_every_job_on_the_pool_wait(job, fake_pool, poll_fast):
	# fails on 6cab34b (the waits end at once): the idle entry of 0.55.6. A disk taken out of the vault pool's list through mergerfs's
	# control file between two batches, still mounted, was seen leaving by no step, so no job waited for it (and a disk a step saw leave
	# made only that job wait). The record of the disks the pool's mount listed, fed here by a batch's guard at its start (as by every
	# wait's poll and the monitor's pass), makes it a problem of the pool: two jobs on the pool each wait with its text, the monitor's
	# flag of the path clears at its next pass, and both go on once the pool lists the disk again and the monitor's pass sets the flag
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	flag = rv.FS_SIGNATURE_MONITOR.register(job.vault, 'N/A')
	wait_until(flag.is_set, timeout=5, message='the monitor never found the pool whole')
	assert rv.PoolGuard([job.job_vault]).problem() is None
	fake_pool.leave(job.vault, b)
	controls, threads, results = _waiting_jobs(flag, job.vault, ['one', 'two'])
	try:
		reason = _left_reason(pool, b)
		wait_until(lambda: len(results) == len(controls) or _waits_with(controls, reason), timeout=5, message='the waits neither waited nor ended')
		assert not results and _waits_with(controls, reason), f'not every job on the pool waits with the record\'s text: {results}'
		# a job with no wait learns of it at the monitor's pass: at least every FS_RECHECK_SECONDS, here woken
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: not flag.is_set(), timeout=5, message='the monitor\'s pass left the flag set')
		time.sleep(3 * rv.POLL_WAIT_SECONDS)
		assert not results and _waits_with(controls, reason)
		fake_pool.come_back(job.vault, b)
		rv.FS_SIGNATURE_MONITOR.wake()
		for thread in threads:
			thread.join(timeout=5)
		assert results == {'one': True, 'two': True}
	finally:
		for control, thread in zip(controls, threads):
			_stop(control, thread)


class _InfoLines:
	'''rv.tl with the text of each info() call kept, every call passed on.'''
	def __init__(self, logger):
		self.logger = logger
		self.lines = []

	def info(self, msg, *args, **kwargs):
		self.lines.append(msg)
		return self.logger.info(msg, *args, **kwargs)

	def __getattr__(self, name):
		return getattr(self.logger, name)


@pytest.mark.unit
def test_a_pool_mounted_again_lets_its_disk_go_with_one_info_line(job, fake_pool, poll_fast, monkeypatch):
	# fails on 6cab34b (the wait ends at once: no record): spec 3.1. A disk taken out of the pool's list for good: the way out the wait's text
	# names is to mount the pool again, whose new mount id starts the record from its own list. The wait ends at its next poll, and one
	# INFO line says reverberator no longer waits for that disk; a later look logs nothing, and nor does a mount again whose entry held
	# no disk its list lacks
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	logger = _InfoLines(rv.tl)
	monkeypatch.setattr(rv, 'tl', logger)
	assert rv.vault_disk_problem(job.vault) is None
	fake_pool.leave(job.vault, b)
	flag = threading.Event()
	flag.set()
	controls, threads, results = _waiting_jobs(flag, job.vault, ['job'])
	try:
		wait_until(lambda: results or _waits_with(controls, _left_reason(pool, b)), timeout=5, message='the wait neither waited nor ended')
		assert not results and _waits_with(controls, _left_reason(pool, b)), f'the job does not wait with the record\'s text: {results}'
		fake_pool.mount(job.vault)
		threads[0].join(timeout=5)
		assert results == {'job': True}
	finally:
		_stop(controls[0], threads[0])
	mounted_again = [line for line in logger.lines if line.startswith('Pool ')]
	assert mounted_again == [f'Pool {pool} was mounted again: reverberator no longer waits for disk {b}']
	assert rv.vault_disk_problem(job.vault) is None
	fake_pool.mount(job.vault)
	assert rv.vault_disk_problem(job.vault) is None
	assert [line for line in logger.lines if line.startswith('Pool ')] == mounted_again


@pytest.mark.unit
def test_a_disk_still_out_while_another_joins_the_pool_is_still_waited_for(job, fake_pool, poll_fast, tmp_path):
	# Task 8's test gap (its second opinion's item 3): a disk taken out of the pool's list, and while it is out another disk joins the
	# list (mergerfs's control file). The record adds what a list of the same mount shows (PoolBranches.look(), held | listed), so the
	# look that reads the new list keeps the disk still out: the job's wait goes on until it is listed again, and the disk that joined
	# is held from then on. A record that took each list in place of what it held would forget the disk at that look, and the wait end
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	assert rv.vault_disk_problem(job.vault) is None
	fake_pool.leave(job.vault, b)
	flag = threading.Event()
	flag.set()
	controls, threads, results = _waiting_jobs(flag, job.vault, ['job'])
	try:
		wait_until(lambda: results or _waits_with(controls, _left_reason(pool, b)), timeout=5, message='the wait neither waited nor ended')
		assert not results and _waits_with(controls, _left_reason(pool, b)), f'the job does not wait with the record\'s text: {results}'
		# a new disk, mounted, appended to the pool's list as mergerfs's control file does (come_back() appends any branch)
		c = fake_pool.add_mount(str(tmp_path / 'disk_c'))
		fake_pool.come_back(job.vault, c)
		assert [branch for branch, _ in rv.pool_state(job.vault).ids] == [os.path.realpath(fake_pool.named('a')), c]
		assert rv.vault_disk_problem(job.vault) == _left_reason(pool, b)
		time.sleep(3 * rv.POLL_WAIT_SECONDS)
		assert not results and _waits_with(controls, _left_reason(pool, b))
		fake_pool.come_back(job.vault, b)
		threads[0].join(timeout=5)
		assert results == {'job': True}
	finally:
		_stop(controls[0], threads[0])
	fake_pool.leave(job.vault, c)
	assert rv.vault_disk_problem(job.vault) == _left_reason(pool, c)


@pytest.mark.unit
def test_a_guard_on_two_pools_stops_at_the_first_and_the_second_pools_wait_still_waits(job, fake_pool, poll_fast):
	# Task 8's test gap (its second opinion's item 3), in place of the removed test_the_guard_collects_the_disks_that_left_every_pool_it_holds:
	# the vault and the monitored path on two pools, a disk of each taken out of its list during a step. The guard's check stops at the
	# first problem, the vault pool's, and never looks at the monitored pool again; its start fed the record with both pools' lists, so
	# the next wait for the monitored path, which no check of the step named, waits for its own disk until it is listed again
	_, vault_b = fake_pool.add(job.vault, ['a', 'b'])
	_, monitor_d = fake_pool.add(job.monitor, ['c', 'd'])
	guard = rv.PoolGuard([job.job_vault, job.monitor])
	fake_pool.leave(job.vault, vault_b)
	fake_pool.leave(job.monitor, monitor_d)
	assert guard.problem() == _left_reason(job.vault, vault_b)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	results = []
	thread = _wait_in_thread(control, flag, job.monitor, results)
	try:
		reason = _left_reason(job.monitor, monitor_d)
		wait_until(lambda: results or (control._waits and control._waits[0][2] == reason), timeout=5, message='the wait neither waited nor ended')
		assert not results and control._waits[0][2] == reason, f'the monitored path\'s wait does not wait for its disk: {results}'
		fake_pool.come_back(job.monitor, monitor_d)
		thread.join(timeout=5)
		assert results == [True]
	finally:
		_stop(control, thread)
	assert rv.vault_disk_problem(job.vault) == _left_reason(job.vault, vault_b)


def _wait_in_thread(control, flag, path, results):
	thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, flag, path,
		'monitored filesystem not ready')), daemon=True)
	thread.start()
	return thread


@pytest.mark.unit
@pytest.mark.parametrize('phase', [0, 1 / 3, 2 / 3])
def test_a_lost_root_alerts_once_with_a_batch_pending(tmp_path, grace, output, phase):
	# the watcher's lost-root wait and the batch loop's monitored wait, half a poll apart, both past the grace when the
	# root comes back at phase of a poll period
	path = str(tmp_path / 'root')
	control = rv.JobControl('job')
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	results = []
	first = _wait_in_thread(control, flag, path, results)
	second = None
	try:
		wait_until(lambda: len(control._waits) == 1, timeout=5, message='first wait not begun')
		time.sleep(rv.POLL_WAIT_SECONDS / 2)
		second = _wait_in_thread(control, flag, path, results)
		wait_until(lambda: len(control._waits) == 2, timeout=5, message='second wait not begun')
		first_token, second_token = (wait[0] for wait in control._waits)
		assert control.alerts(first_token) and not control.alerts(second_token)
		marker = _marker(path, 'monitored filesystem not ready')
		wait_until(lambda: marker in output(), timeout=5, message='no waiting marker')
		time.sleep(0.4 + phase * rv.POLL_WAIT_SECONDS)
		assert output().count(marker) == 1
		os.makedirs(path)
		first.join(timeout=5)
		second.join(timeout=5)
		assert results == [True, True]
		assert output().count(marker) == 1 and output().count(_goes_on(path)) == 1
	finally:
		_stop(control, *(thread for thread in (first, second) if thread is not None))


@pytest.mark.unit
def test_a_job_off_the_pool_runs_while_the_pool_is_out(job, tmp_path, fake_pool, grace, output):
	seed_monitor(job, {'a.txt': 'a'})
	other = str(tmp_path / 'other_pool')
	a, _ = fake_pool.add(other, ['a', 'b'])
	fake_pool.drop(a)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 1)
		time.sleep(0.3)
		assert not [line for line in output().splitlines() if 'FAILED: waiting' in line and str(tmp_path) in line]
		assert fake_pool.reads == 0
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_wait_that_never_alerted_ends_silently(job, fake_pool, poll_fast, monkeypatch, output):
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 30)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.drop(a)
	control = rv.JobControl('job')
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	results = []
	thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, flag, job.vault,
		'vault filesystem not ready')), daemon=True)
	thread.start()
	time.sleep(0.3)
	assert thread.is_alive(), 'the wait ended with a disk out'
	fake_pool.mount(a)
	thread.join(timeout=5)
	assert results == [True]
	assert 'FAILED: waiting' not in output() and 'goes on' not in output()


def _not_mounted(mount_point):
	return f'{mount_point} is not mounted ({rv.FSTAB_PATH} names it)'


@pytest.mark.unit
def test_a_vault_wait_waits_for_its_fstab_mount_with_the_marker(job, fake_pool, grace, output):
	write_fstab(job.vault)
	control = _control(job)
	flag = threading.Event()
	flag.set()
	results = []
	thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, flag, job.vault,
		'vault filesystem not ready')), daemon=True)
	thread.start()
	try:
		wait_until(lambda: _marker(job.vault, _not_mounted(job.vault)) in output(), timeout=5, message='no waiting marker')
		assert thread.is_alive()
		fake_pool.add_mount(job.vault)
		thread.join(timeout=5)
		assert results == [True] and _goes_on(job.vault) in output()
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_monitored_path_wait_waits_for_its_fstab_mount_with_the_marker(job, fake_pool, grace, output):
	# 0.47 and the first 0.48 build pinned the opposite: a monitored wait read no fstab
	write_fstab(job.monitor)
	control = _control(job)
	flag = threading.Event()
	flag.set()
	results = []
	thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, flag, job.monitor,
		'monitored filesystem not ready')), daemon=True)
	thread.start()
	try:
		wait_until(lambda: _marker(job.monitor, _not_mounted(job.monitor)) in output(), timeout=5, message='no waiting marker')
		assert thread.is_alive()
		fake_pool.add_mount(job.monitor)
		thread.join(timeout=5)
		assert results == [True] and _goes_on(job.monitor) in output()
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_file_at_the_waited_path_is_named_in_the_marker(job, fake_pool, grace, output):
	path = os.path.join(job.root, 'a_file')
	open(path, 'w').write('x')
	control = _control(job)
	flag = threading.Event()
	flag.set()
	thread = threading.Thread(target=rv.wait_for_path, args=(control, flag, path, 'vault filesystem not ready'), daemon=True)
	thread.start()
	try:
		wait_until(lambda: _marker(path, f'{path} is not a folder') in output(), timeout=5, message='no waiting marker')
	finally:
		_stop(control, thread)
	assert open(path).read() == 'x'


@pytest.mark.unit
def test_a_monitored_path_under_an_unmounted_fstab_mount_commits_nothing_until_mounted(job, fake_pool, grace, output):
	# the unmounted disk's bare folder is empty: backing it up would commit every file deleted
	write_fstab(job.monitor)
	seed_monitor(job, {'a.txt': 'a'})
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.monitor, _not_mounted(job.monitor)) in output(), timeout=5, message='no waiting marker')
		time.sleep(0.3)
		assert committed_versions(job) == []
		fake_pool.add_mount(job.monitor)
		wait_for_committed_count(job, 1)
		assert os.path.exists(os.path.join(latest_version(job).path, 'a.txt'))
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_bare_vault_folder_hidden_by_its_mount_is_replaced_by_one_made_on_the_disk(job, tmp_path, fake_pool, grace, output):
	# a 0.47 leftover (or mkdir -p before mounting) shows the vault path, while the disk mounted over it has no such folder
	vaults = str(tmp_path / 'vaults')
	vault = os.path.join(vaults, 'reverbs')
	os.makedirs(vault)
	job = job._replace(vault=vault, job_vault=os.path.join(vault, job.job_name))
	write_fstab(vaults)
	seed_monitor(job, {'a.txt': 'a'})
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(vault, _not_mounted(vaults)) in output(), timeout=5, message='no waiting marker')
		# the mount hides the bare folder; the disk holds no reverbs
		shutil.rmtree(vault)
		fake_pool.add_mount(vaults)
		wait_for_committed_count(job, 1, timeout=10)
		assert os.path.isdir(vault)
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_the_start_makes_a_missing_vault_path_once_its_fstab_mount_is_mounted(job, tmp_path, fake_pool, grace, output, monkeypatch):
	vaults = str(tmp_path / 'vaults')
	os.makedirs(vaults)
	job = job._replace(vault=os.path.join(vaults, 'reverbs'), job_vault=os.path.join(vaults, 'reverbs', job.job_name))
	write_fstab(vaults)
	seed_monitor(job, {'a.txt': 'a'})
	# the signature passes only on the folder made, and a pair that failed is not checked again for an hour: the
	# backup comes at once only when the monitor learns of the new folder at once
	monkeypatch.setattr(rv, 'check_fs_signature', lambda path, signature: os.path.isdir(path))
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 3600)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.vault, _not_mounted(vaults)) in output(), timeout=5, message='no waiting marker')
		assert not os.path.lexists(job.vault)
		fake_pool.add_mount(vaults)
		wait_for_committed_count(job, 1, timeout=10)
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_bare_vault_folder_under_an_unmounted_fstab_mount_is_never_backed_up_into(job, fake_pool, grace, output):
	# 0.47 left such folders on the root disk
	write_fstab(job.vault)
	seed_monitor(job, {'a.txt': 'a'})
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.vault, _not_mounted(job.vault)) in output(), timeout=5, message='no waiting marker')
		time.sleep(0.3)
		assert committed_versions(job) == [] and not os.path.lexists(job.job_vault)
		fake_pool.add_mount(job.vault)
		wait_for_committed_count(job, 1)
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_vault_disk_unmounted_mid_run_holds_the_next_batch(job, fake_pool, grace, output):
	write_fstab(job.vault)
	fake_pool.add_mount(job.vault)
	seed_monitor(job, {'a.txt': 'a'})
	control = _control(job)
	to_process, lock, to_process_flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	thread = _run_backuper(job, control, to_process, lock, to_process_flag)
	try:
		wait_for_committed_count(job, 1)
		fake_pool.drop(job.vault)
		seed_monitor(job, {'b.txt': 'b'})
		with lock:
			to_process.append(rv.ChangeEvent(time.monotonic(), False, 'create', os.path.join(job.monitor, 'b.txt'), None))
		to_process_flag.set()
		wait_until(lambda: _marker(job.vault, _not_mounted(job.vault)) in output(), timeout=5, message='no waiting marker')
		time.sleep(0.3)
		assert len(committed_versions(job)) == 1
		fake_pool.mount(job.vault)
		wait_for_committed_count(job, 2)
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_vault_path_that_cannot_be_made_fails_the_attempt(job, fake_pool, poll_fast):
	blocker = os.path.join(job.root, 'blocker')
	open(blocker, 'w').write('x')
	job = job._replace(vault=os.path.join(blocker, 'vault'), job_vault=os.path.join(blocker, 'vault', job.job_name))
	control = _control(job)
	thread = _run_backuper(job, control)
	thread.join(timeout=5)
	assert not thread.is_alive() and 'does not exist and cannot be created' in control.failure.reason


@pytest.mark.unit
@pytest.mark.parametrize('spelled', ['//', '/', '/./'])
def test_the_guard_of_a_batch_answers_for_the_job_folder_however_the_vault_path_is_spelled(job, fake_pool, poll_fast, monkeypatch, spelled):
	# the rule's vault path is not normalised: the guard is built on the job's folder as spelled and asked with the normal spelling (the prune), or the other way
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	seed_monitor(job, {'b.txt': 'b'})
	fake_pool.add(job.vault, ['a', 'b'])
	control = _control(job)
	guards = []
	def do_backup(*args, **kwargs):
		guards.append((kwargs['pool_guard'], kwargs['vault_path']))
		control.fail('test done')
		return kwargs['vaultInfo'], kwargs['manifest'], True
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	job = job._replace(vault=job.vault + spelled)
	thread = _run_backuper(job, control)
	thread.join(timeout=5)
	assert not thread.is_alive() and len(guards) == 1
	guard, vault_path = guards[0]
	assert vault_path == job.vault
	plain = os.path.join(os.path.normpath(job.vault), job.job_name)
	for asked in (plain, os.path.join(job.vault, job.job_name), plain + '/'):
		assert guard.covers(asked), asked
	assert not guard.covers(os.path.join(plain, 'other'))


# ---- D10: a disk mounted under a pool's disk at the monitored path's place -------------------------------------------------

def _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool):
	'''
	The pool at <tmp>/pool of one disk, disk1, the monitored path <tmp>/pool/data, and a disk mounted at <disk1>/data/sub, which the
	pool shows at <tmp>/pool/data/sub (the fake pool's folder stands for what the pool shows): (the monitored path, the disk's mount
	point).
	'''
	pool = os.path.realpath(tmp_path / 'pool')
	disk1, = fake_pool.add(pool, ['disk1'])
	monitor = os.path.join(pool, 'data')
	os.makedirs(os.path.join(monitor, 'sub'))
	return monitor, fake_pool.add_mount(os.path.join(disk1, 'data', 'sub'))


@pytest.mark.unit
def test_a_mount_under_a_branch_at_the_paths_place_is_an_inner_mount(tmp_path, fake_pool):
	# fails on main (no pool parameter; the mount table shows the disk under disk1, not under the monitored path): the disk at
	# <disk1>/data/sub is an inner mount of <tmp>/pool/data, as the pool shows it. One at the place itself (<disk1>/data) is the
	# fstab wait's, not an inner mount
	monitor, disk = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	table = rv.read_mount_table()
	state = rv.pool_state(monitor, table)
	assert rv.inner_mount_rels(table, monitor, pool=state) == {'sub/'}
	assert rv.pool_inner_mounts(table, monitor, state) == {os.path.join(monitor, 'sub'): disk}
	fake_pool.add_mount(os.path.dirname(disk))
	table = rv.read_mount_table()
	assert rv.inner_mount_rels(table, monitor, pool=rv.pool_state(monitor, table)) == {'sub/'}


@pytest.mark.unit
def test_a_full_comparison_with_it_unmounted_keeps_its_rows(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# fails on main (its rows deleted): a first version with the disk mounted holds its files; the disk unmounted (out of the table,
	# its folder empty through the pool) and a.txt changed, the full comparison pauses it: "Inner mounts not mounted" logged, the new
	# version keeps the disk's last copies, the matched time is the first version's carried forward, and the mount is remembered
	from tests.test_inner_mounts import _lines, _read, _recorded
	monitor, disk = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	job = job._replace(monitor=monitor)
	seed_monitor(job, {'a.txt': 'a', 'sub/f.txt': 'f', 'sub/g/h.txt': 'h'})
	run_backup(job, matched_since=time.time_ns())
	(_, since), _ = _recorded(job)
	fake_pool.drop(disk)
	shutil.rmtree(os.path.join(monitor, 'sub'))
	os.mkdir(os.path.join(monitor, 'sub'))
	seed_monitor(job, {'a.txt': 'changed'})
	lines = _lines(monkeypatch)
	run_backup(job, matched_since=time.time_ns())
	v1 = committed_versions(job)[1]
	assert _read(os.path.join(v1, 'sub', 'f.txt')) == 'f' and _read(os.path.join(v1, 'sub', 'g', 'h.txt')) == 'h'
	assert _read(os.path.join(v1, 'a.txt')) == 'changed'
	assert 'Inner mounts not mounted, keeping their last backed-up contents: sub/' in lines
	assert os.path.join(monitor, 'sub') not in _read(change_list_of(v1))
	assert _recorded(job) == ((os.path.basename(v1), since), ['sub/'])


@pytest.mark.unit
def test_its_files_deleted_while_it_is_mounted_are_deleted(job, tmp_path, fake_pool, poll_fast):
	# pin: the disk mounted and emptied is not paused, as the batch's pool is passed to every look at it: the backuper's comparison of
	# a scanned folder (the watcher's scan of it) finds its file deleted, and so does a full comparison, whose version lacks it
	monitor, _ = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	job = job._replace(monitor=monitor)
	seed_monitor(job, {'a.txt': 'a', 'sub/f.txt': 'f'})
	run_backup(job)
	os.remove(os.path.join(monitor, 'sub', 'f.txt'))
	table = rv.read_mount_table()
	entries = OrderedDict()
	_, manifest, full = rv.compare_scanned_folders(entries, [os.path.join(monitor, 'sub')], job.job_name, monitor, job.vault,
		vaultInfo=rv.get_vault_info(job.job_vault), pool_guard=rv.PoolGuard([job.job_vault, monitor], mount_table=table), mount_table=table)
	manifest.close()
	assert not full and entries[os.path.join(monitor, 'sub', 'f.txt')].event == 'delete'
	run_backup(job)
	assert not os.path.lexists(os.path.join(committed_versions(job)[1], 'sub', 'f.txt'))


@pytest.mark.unit
def test_its_fingerprint_is_the_disks_own(tmp_path, fake_pool):
	# fails on main (no pool parameter): the watcher's fingerprint of the inner mount at <tmp>/pool/data/sub is the one of the disk
	# mounted at <disk1>/data/sub, not the pool's, which a disk under a branch never changes
	monitor, disk = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	table = rv.read_mount_table()
	watched = rv.watched_inner_mounts(table, monitor, pool=rv.pool_state(monitor, table))
	assert watched == {os.path.join(monitor, 'sub'): rv.mount_fingerprint(table, disk)}
	assert watched[os.path.join(monitor, 'sub')] != rv.mount_fingerprint(table, os.path.join(monitor, 'sub'))


@pytest.mark.unit
def test_the_watcher_compares_it_when_it_is_mounted_again(tmp_path, fake_pool):
	# fails on main (nothing queued): the watcher follows the disk under the branch as an inner mount, each change of it (mounted,
	# unmounted, mounted again) a scan of its folder through the pool
	monitor, disk = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	queue = rv.ChangeEventQueue(monitor)
	class FakeINotify:
		def rm_watch(self, wd):
			pass
		def add_watch(self, path, mask):
			return 1
	inner = {}
	seen = [None]
	def follow():
		return rv.follow_inner_mounts(FakeINotify(), monitor, rv.read_mount_table(), inner, seen, {}, rv.inotify_resource_manager(), 0, queue, threading.Lock())
	assert follow() == 1
	fake_pool.drop(disk)
	assert follow() == 1 and inner == {}
	fake_pool.mount(disk)
	assert follow() == 1 and list(inner) == [os.path.join(monitor, 'sub')]
	assert [(event.event, event.path) for event in queue] == [('scan', os.path.join(monitor, 'sub'))] * 3


@pytest.mark.unit
def test_the_watcher_reads_the_branch_list_alone_and_keeps_the_last_one_when_a_read_fails(tmp_path, fake_pool, monkeypatch):
	# review of Task 12, M2 (fails on 8212548, which read the whole pool_state() at each table: fstab, a statx of the pool and each branch, so its
	# read of the branch list failing gave no disks, the disk under the branch read as unmounted, its watches went and a scan was queued, and
	# the next table mounted it again: a large inner disk compared twice for a read that failed). The watcher takes the pool's mount point and
	# the branch list from the control file alone, and keeps the last list when a read fails
	monitor, disk = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	pool = os.path.dirname(monitor)
	queue = rv.ChangeEventQueue(monitor)
	class FakeINotify:
		def rm_watch(self, wd):
			pass
		def add_watch(self, path, mask):
			return 1
	reads = []
	for name in ('fstab_mount_points', 'statx_mount'):
		real = getattr(rv, name)
		monkeypatch.setattr(rv, name, lambda *args, _real=real, _name=name, **kwargs: reads.append(_name) or _real(*args, **kwargs))
	inner = {}
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	assert [branch for branch, _ in seen[0].ids] == [os.path.realpath(os.path.join(tmp_path, 'disks', 'disk1'))]
	def follow():
		return rv.follow_inner_mounts(FakeINotify(), monitor, rv.read_mount_table(), inner, seen, {}, rv.inotify_resource_manager(), 0, queue, threading.Lock())
	assert follow() == 1 and list(inner) == [os.path.join(monitor, 'sub')]
	assert reads == []
	fake_pool.unreadable(pool, errno.ENOTCONN)
	# the read fails: the last list stays, the disk is still the pool's inner mount, nothing is queued
	assert follow() == 0 and list(inner) == [os.path.join(monitor, 'sub')]
	assert len(list(queue)) == 1 and reads == []


@pytest.mark.unit
def test_a_pool_the_watcher_never_read_has_no_disks_until_a_table_reads_them(tmp_path, fake_pool):
	# a start whose branch list cannot be read has no list to keep: no inner mount under a branch is followed until a read answers
	monitor, disk = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	fake_pool.unreadable(os.path.dirname(monitor), errno.ENOTCONN)
	table = rv.read_mount_table()
	first = rv.watched_pool(monitor, table, None)
	assert first.pool == os.path.dirname(monitor) and first.ids == () and rv.watched_inner_mounts(table, monitor, pool=first) == {}
	fake_pool.unreadable_pools.pop(os.path.dirname(monitor))
	assert list(rv.watched_inner_mounts(table, monitor, pool=rv.watched_pool(monitor, table, first))) == [os.path.join(monitor, 'sub')]


@pytest.mark.unit
def test_off_a_pool_inner_mounts_are_as_today(tmp_path):
	# pin: off a pool, an inner mount is a mount point under the monitored path, and a disk mounted at a folder of the same name
	# elsewhere is none: pool_state() is None there, so no caller passes a pool
	root = os.path.realpath(tmp_path)
	monitor = os.path.join(root, 'm')
	for folder in ('m/disk', 'disk1/m/sub'):
		os.makedirs(os.path.join(root, folder))
	disk = (b'2', b'8:17', b'/', b'/dev/sdb1', b'xfs')
	table = [('/', (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4')), (os.path.join(monitor, 'disk'), disk),
		(os.path.join(root, 'disk1'), (b'3', b'8:33', b'/', b'/dev/sdc1', b'xfs')), (os.path.join(root, 'disk1', 'm', 'sub'), (b'4', b'8:49', b'/', b'/dev/sdd1', b'xfs'))]
	assert rv.pool_state(monitor, table) is None
	assert rv.inner_mount_rels(table, monitor, pool=None) == {'disk/'}
	assert rv.watched_inner_mounts(table, monitor, pool=None) == {os.path.join(monitor, 'disk'): disk}
	assert rv.paused_inner_mounts(monitor, ['disk/', 'gone/'], table, pool=None) == set()


# ---- round 0.55.7, spec 2: a paused inner disk is looked for on each disk of a pool --------------------------------------------

# the tables of these looks: nothing is mounted under the monitored path, so the inner disk under d1 is unmounted
UNMOUNTED = [('/', ('1',))]


def _pool_of_folders(tmp_path, monitor_rel='data'):
	'''
	A made-up pool over plain folders: its disks <tmp>/disks/d1 and <tmp>/disks/d2, in that order; its mount point <tmp>/pool, a plain
	folder each test fills by hand to stand for what the pool shows (the union of the disks' folders); its monitored path, made,
	<tmp>/pool/<monitor_rel>. (the monitored path, its PoolState, [the monitored path's place on d1, on d2], made).
	'''
	root = os.path.realpath(tmp_path)
	pool = os.path.join(root, 'pool')
	disks = [os.path.join(root, 'disks', name) for name in ('d1', 'd2')]
	monitor = os.path.normpath(os.path.join(pool, monitor_rel))
	places = [os.path.normpath(os.path.join(disk, monitor_rel)) for disk in disks]
	for folder in [monitor] + places:
		os.makedirs(folder, exist_ok=True)
	return monitor, rv.PoolState(pool, ((disks[0], 7), (disks[1], 8)), None, 9), places


def _write(folder, rel, text='x'):
	path = os.path.join(folder, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)


def _paused(monitor, pool, remembered=('sub/',), table=UNMOUNTED):
	'''What paused_inner_mounts() pauses for a caller that takes no alerts (a comparison's, a walk's look).'''
	return rv.paused_inner_mounts(monitor, list(remembered), table, pool=pool)


def _at_the_start(monitor, pool, remembered=('sub/',), table=UNMOUNTED):
	'''(paused, alerts) of paused_inner_mounts() as the batch's start asks it (do_backup()).'''
	alerts = {}
	return rv.paused_inner_mounts(monitor, list(remembered), table, pool=pool, alerts=alerts), alerts


def _scandir_failing(monkeypatch, folder, code=errno.EIO):
	'''An os.scandir() stand-in that raises code for folder, and lists every other path as os.scandir() does.'''
	real = os.scandir
	def scandir(path='.'):
		if isinstance(path, (str, bytes)) and os.fsdecode(path) == folder:
			raise OSError(code, os.strerror(code), folder)
		return real(path)
	monkeypatch.setattr(os, 'scandir', scandir)


def _lstat_failing(monkeypatch, folder, code=errno.EIO):
	'''An os.lstat() stand-in that raises code for folder, and answers every other path as os.lstat() does.'''
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if isinstance(path, (str, bytes)) and os.fsdecode(path) == folder:
			raise OSError(code, os.strerror(code), folder)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)


def _told(monkeypatch):
	'''The marker lines job_log() logs from now on, as logged.'''
	said = []
	real = rv.job_log
	def job_log(job_name, text):
		said.append(real(job_name, text))
		return said[-1]
	monkeypatch.setattr(rv, 'job_log', job_log)
	return said


@pytest.mark.unit
def test_an_inner_disk_whose_place_on_its_disk_is_empty_stays_paused_while_another_disk_shows_entries(tmp_path):
	# fails on 7dff53f (not paused: the look through the pool finds d2's file in the folder, and the pause ends): the inner disk
	# mounted at <d1>/data/sub is unmounted, its mount point empty, and d2 holds a file in a folder of that name, which the pool shows
	# at <pool>/data/sub. It stays paused, and the batch's start is told that d1's place paused it. A file written into d1's place
	# retires the inner disk: not paused, nothing to tell
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	os.mkdir(os.path.join(place1, 'sub'))
	_write(place2, 'sub/x.txt')
	_write(monitor, 'sub/x.txt')
	assert _paused(monitor, pool) == {'sub/'}
	assert _at_the_start(monitor, pool) == ({'sub/'}, {'sub/': [(os.path.join(place1, 'sub'), None)]})
	_write(place1, 'sub/f.txt')
	_write(monitor, 'sub/f.txt')
	assert _paused(monitor, pool) == set()
	assert _at_the_start(monitor, pool) == (set(), {})


@pytest.mark.unit
def test_an_empty_copy_on_another_disk_keeps_a_retired_inner_disk_paused_until_it_is_removed(tmp_path):
	# fails on 7dff53f (not paused): d1's place holds files of its own (the inner disk retired that way, or mounted and unmounted),
	# and d2 keeps an empty folder of that name (mergerfs clones a folder's path onto the disk a create lands on): paused, the
	# batch's start told d2's place; that folder removed, the pause ends
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	_write(place1, 'sub/f.txt')
	os.mkdir(os.path.join(place2, 'sub'))
	_write(monitor, 'sub/f.txt')
	assert _paused(monitor, pool) == {'sub/'}
	assert _at_the_start(monitor, pool) == ({'sub/'}, {'sub/': [(os.path.join(place2, 'sub'), None)]})
	os.rmdir(os.path.join(place2, 'sub'))
	assert _at_the_start(monitor, pool) == (set(), {})


@pytest.mark.unit
@pytest.mark.parametrize('failing', [_scandir_failing, _lstat_failing], ids=['its listing', 'its lstat'])
def test_a_place_that_cannot_be_looked_at_pauses_the_folder_with_its_error(tmp_path, monkeypatch, failing):
	# fails on 7dff53f (not paused): d1's place cannot be listed (an os.scandir() stand-in raising EIO), or looked at with lstat (an
	# os.lstat() one), while the pool shows d2's file there: whether the inner disk is back cannot be told, so it stays paused, and the
	# batch's start gets the error
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	os.mkdir(os.path.join(place1, 'sub'))
	_write(place2, 'sub/x.txt')
	_write(monitor, 'sub/x.txt')
	failing(monkeypatch, os.path.join(place1, 'sub'))
	assert _paused(monitor, pool) == {'sub/'}
	paused, alerts = _at_the_start(monitor, pool)
	assert paused == {'sub/'} and list(alerts) == ['sub/']
	(folder, error), = alerts['sub/']
	assert folder == os.path.join(place1, 'sub') and isinstance(error, OSError) and error.errno == errno.EIO


def _folder_with_no_entries_through_the_pool(tmp_path, monkeypatch, through):
	'''
	(the monitored path, its PoolState, whether sub/ is paused) for a folder sub/ whose look through the monitored path finds no entries, as
	through says: 'empty', 'cannot be looked at' (an os.scandir() stand-in raising EIO), 'gone' or 'a file'. Where it is empty or cannot be
	looked at, d1's place holds a file and d2's is an empty copy, which a look at the places would pause it for (a wrong one tells it); where
	it is gone or a file, d1's place is an empty folder, the copy a mount over the pool's path hides, which a look at the places would pause
	it for too.
	'''
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	shown = os.path.join(monitor, 'sub')
	if through == 'a file':
		_write(monitor, 'sub')
	elif through != 'gone':
		os.mkdir(shown)
	if through in ('gone', 'a file'):
		os.mkdir(os.path.join(place1, 'sub'))
	else:
		_write(place1, 'sub/f.txt')
		os.mkdir(os.path.join(place2, 'sub'))
	if through == 'cannot be looked at':
		_scandir_failing(monkeypatch, shown)
	return monitor, pool, through not in ('gone', 'a file')


@pytest.mark.unit
@pytest.mark.parametrize('through', ['empty', 'cannot be looked at', 'gone', 'a file'])
def test_the_look_through_the_pool_alone_decides_where_it_finds_no_entries(tmp_path, monkeypatch, through):
	# pin: the pause is 0.55.6's. Where the look through the monitored path finds no entries, the disks' places are not looked at: a folder
	# empty or that cannot be looked at through the pool is paused (the places holding files or an empty copy say nothing then); one gone or
	# no folder is not, even with an empty copy on d1 (one a mount over the pool's path would hide: a folder retired by its removal through
	# the pool stays retired)
	monitor, pool, expected = _folder_with_no_entries_through_the_pool(tmp_path, monkeypatch, through)
	assert _paused(monitor, pool) == ({'sub/'} if expected else set())


@pytest.mark.unit
@pytest.mark.parametrize('through', ['empty', 'cannot be looked at', 'gone', 'a file'])
def test_the_look_through_the_pool_alone_tells_nothing_where_it_finds_no_entries(tmp_path, monkeypatch, through):
	# fails on 7dff53f only at the batch's start's alerts (no such argument): the pause is the pin's above; the places are not looked at, so
	# no place is told, d2's empty copy (where it is empty or cannot be looked at) and d1's empty folder (where it is gone or a file) included
	monitor, pool, expected = _folder_with_no_entries_through_the_pool(tmp_path, monkeypatch, through)
	assert _at_the_start(monitor, pool) == (({'sub/'} if expected else set()), {})


def _over_the_pools_path(tmp_path):
	'''
	(the monitored path, its PoolState, a made-up mount table, [its places]) for a filesystem mounted over the pool's own path, at
	<pool>/data/over, with a second one inside it at over/inner, which is unmounted: its folder, empty on the first filesystem, has no
	place on any disk.
	'''
	monitor, pool, places = _pool_of_folders(tmp_path)
	os.makedirs(os.path.join(monitor, 'over', 'inner'))
	return monitor, pool, UNMOUNTED + [(os.path.join(monitor, 'over'), ('5',))], places


@pytest.mark.unit
def test_a_disk_mounted_inside_a_filesystem_mounted_over_the_pools_path_is_paused_by_the_look_through_it(tmp_path):
	# pin: the look through the monitored path pauses it; once that filesystem's folder holds files of its own the inner disk is retired,
	# as no disk's place says otherwise
	monitor, pool, table, places = _over_the_pools_path(tmp_path)
	remembered = ('over/', 'over/inner/')
	assert _paused(monitor, pool, remembered, table) == {'over/inner/'}
	_write(monitor, 'over/inner/own.txt')
	assert _paused(monitor, pool, remembered, table) == set()


@pytest.mark.unit
def test_a_disk_inside_a_filesystem_over_the_pools_path_has_no_place_to_tell(tmp_path):
	# fails on 7dff53f only at the batch's start's alerts (no such argument): the pause is the pin's above, with nothing to tell, and no
	# disk has a folder of that name
	monitor, pool, table, places = _over_the_pools_path(tmp_path)
	remembered = ('over/', 'over/inner/')
	assert _at_the_start(monitor, pool, remembered, table) == ({'over/inner/'}, {})
	_write(monitor, 'over/inner/own.txt')
	assert _at_the_start(monitor, pool, remembered, table) == (set(), {})
	assert not any(os.path.lexists(os.path.join(place, 'over')) for place in places)


def _a_pool_with_its_disks_unknown(tmp_path):
	'''
	(the monitored path, a PoolState with no disks, as when its branch list could not be read) for a folder sub/ that d2 shows a file in and
	whose place on d1 is empty: with no places, the look through the monitored path is the whole answer.
	'''
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	os.mkdir(os.path.join(place1, 'sub'))
	_write(place2, 'sub/x.txt')
	_write(monitor, 'sub/x.txt')
	return monitor, pool._replace(ids=(), problem=f'the disks of pool {pool.pool} cannot be listed: Transport endpoint is not connected')


@pytest.mark.unit
def test_with_the_pools_disks_unknown_the_look_through_the_pool_alone_decides(tmp_path):
	# pin: no places, so the look through the monitored path, which finds d2's file, is the whole answer: not paused
	monitor, unknown = _a_pool_with_its_disks_unknown(tmp_path)
	assert _paused(monitor, unknown) == set()


@pytest.mark.unit
def test_with_the_pools_disks_unknown_there_is_no_place_to_tell(tmp_path):
	# fails on 7dff53f only at the batch's start's alerts and pool_places() (neither exists there): not paused, nothing told, no places
	monitor, unknown = _a_pool_with_its_disks_unknown(tmp_path)
	assert _at_the_start(monitor, unknown) == (set(), {})
	assert rv.pool_places(os.path.realpath(monitor), unknown) == []


def _a_place_that_is_a_file(tmp_path):
	'''(the monitored path, its PoolState) for a folder sub/ that d2 shows a file in and whose place on d1 is a regular file, no folder.'''
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	_write(place1, 'sub')
	_write(place2, 'sub/x.txt')
	_write(monitor, 'sub/x.txt')
	return monitor, pool


@pytest.mark.unit
def test_a_place_that_is_a_regular_file_does_not_pause_the_folder(tmp_path):
	# pin: a place that is no folder says nothing, as a place that is gone does (the pool shows d2's file there, so the folder is backed
	# up as what it now is)
	monitor, pool = _a_place_that_is_a_file(tmp_path)
	assert _paused(monitor, pool) == set()


@pytest.mark.unit
def test_a_place_that_is_a_regular_file_is_not_told(tmp_path):
	# fails on 7dff53f only at the batch's start's alerts (no such argument): not paused, so nothing told
	monitor, pool = _a_place_that_is_a_file(tmp_path)
	assert _at_the_start(monitor, pool) == (set(), {})


def _place_lookups(monkeypatch, monitor, pool):
	'''
	asked(remembered, table) -> how many times paused_inner_mounts() itself asks pool_places() for the places of the monitored path (not
	counting the ones inner_mount_rels() asks for the mounts of the pool, which it makes before the loop over what is remembered).
	'''
	calls, mark = [], []
	real_places, real_rels = rv.pool_places, rv.inner_mount_rels
	def counting(root, pool):
		calls.append(root)
		return real_places(root, pool)
	def rels(*args, **kwargs):
		result = real_rels(*args, **kwargs)
		mark.append(len(calls))
		return result
	monkeypatch.setattr(rv, 'pool_places', counting)
	monkeypatch.setattr(rv, 'inner_mount_rels', rels)
	def asked(remembered, table=UNMOUNTED):
		calls.clear()
		mark.clear()
		rv.paused_inner_mounts(monitor, list(remembered), table, pool=pool)
		return len(calls) - mark[0]
	return asked


@pytest.mark.unit
@pytest.mark.parametrize('case', ['mounted', 'empty through the pool', 'cannot be looked at through the pool', 'gone through the pool', 'a file through the pool'])
def test_the_places_are_not_worked_out_where_no_folder_needs_them(tmp_path, monkeypatch, case):
	# fails on 74aac91 (it asks pool_places(), with os.path.realpath() of the monitored path, at each call for a job on a pool, whether or
	# not an inner mount is remembered): the places are looked up at the first folder that is unmounted and whose look through
	# the pool finds entries (spec 2's cost line: none without a remembered unmounted inner mount), and only for those
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	table = UNMOUNTED
	if case == 'mounted':
		table = UNMOUNTED + [(os.path.join(place1, 'sub'), ('3',))]
		_write(monitor, 'sub/f.txt')
	elif case == 'a file through the pool':
		_write(monitor, 'sub')
	elif case != 'gone through the pool':
		os.mkdir(os.path.join(monitor, 'sub'))
	if case == 'cannot be looked at through the pool':
		_scandir_failing(monkeypatch, os.path.join(monitor, 'sub'))
	asked = _place_lookups(monkeypatch, monitor, pool)
	assert asked(['sub/'], table) == 0


@pytest.mark.unit
def test_the_places_are_worked_out_once_for_all_the_folders_that_need_them(tmp_path, monkeypatch):
	# pin: two remembered unmounted folders that the pool shows entries in, and one it shows none in, ask for the places once
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	for rel in ('sub', 'other'):
		os.mkdir(os.path.join(place1, rel))
		_write(monitor, f'{rel}/x.txt')
	os.mkdir(os.path.join(monitor, 'empty'))
	asked = _place_lookups(monkeypatch, monitor, pool)
	assert asked(['sub/']) == 1 and asked(['sub/', 'other/', 'empty/']) == 1
	assert _paused(monitor, pool, ['sub/', 'other/', 'empty/']) == {'sub/', 'other/', 'empty/'}


@pytest.mark.unit
def test_a_monitored_path_given_through_a_link_looks_at_the_places_it_leads_to(tmp_path):
	# fails on 7dff53f (not paused): the monitored path is given as <tmp>/link, a link to <pool>/data. Its places on the disks are
	# those of what it leads to (<d1>/data/sub, not <d1>/../link/sub, which a path mapped as given against the pool's mount point
	# would reach), so the empty mount point on d1 pauses the folder, and is the place told
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	link = os.path.join(os.path.realpath(tmp_path), 'link')
	os.symlink(monitor, link)
	os.mkdir(os.path.join(place1, 'sub'))
	_write(place2, 'sub/x.txt')
	_write(monitor, 'sub/x.txt')
	assert _paused(link, pool) == {'sub/'}
	assert _at_the_start(link, pool) == ({'sub/'}, {'sub/': [(os.path.join(place1, 'sub'), None)]})


@pytest.mark.unit
def test_at_the_pools_own_mount_point_each_disks_folder_is_looked_at(tmp_path):
	# Review Focus 4, fails on 7dff53f (not paused): the monitored path is the pool's own mount point, so each disk's place is the
	# disk itself, and the inner disk's folder is <d1>/sub, empty, while d2 holds <d2>/sub/x.txt: paused, d1's folder told
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path, monitor_rel='.')
	assert monitor == pool.pool and [place1, place2] == [disk for disk, _ in pool.ids]
	os.mkdir(os.path.join(place1, 'sub'))
	_write(place2, 'sub/x.txt')
	_write(monitor, 'sub/x.txt')
	assert _paused(monitor, pool) == {'sub/'}
	assert _at_the_start(monitor, pool) == ({'sub/'}, {'sub/': [(os.path.join(place1, 'sub'), None)]})
	assert rv.pool_places(monitor, pool) == [place1, place2]


@pytest.mark.unit
@pytest.mark.parametrize('place', ['empty', 'cannot be looked at'])
def test_the_batchs_start_names_the_place_that_pauses_a_folder_the_pool_shows_entries_in(job, tmp_path, fake_pool, monkeypatch, poll_fast, place):
	# fails on 7dff53f (V1 lacks sub/f.txt: through the pool the folder shows d2's x.txt, so the inner disk under d1 was not paused,
	# and its files left the version): a fake pool of d1 and d2 (the fake pool's folder stands for what the pool shows), the monitored
	# path <pool>/data, a disk mounted at <d1>/data/sub; a first version holds its file. The disk is unmounted, its mount point left
	# empty (or, a variant, it cannot be listed: an os.scandir() stand-in raising EIO), and a file written onto d2 in a folder of that
	# name; a.txt changed. The batch pauses the folder: V1 keeps f.txt and lacks x.txt, the mount is remembered and the matched time
	# held, as for any pause, and the batch's start logs one NOT BACKED UP line naming d1's place, in its form for an empty place (with
	# how to retire the disk instead) or for one that cannot be looked at (with the error), which the firewatcher patterns match. Then
	# (the empty place) the folder removed through the pool, from every disk as mergerfs's rmdir does: the pause ends, the mount is
	# forgotten, and no line
	from tests.test_inner_mounts import _lines, _read, _recorded
	from tests.test_jobs import _firewatcher_matches
	pool = os.path.realpath(tmp_path / 'pool')
	d1, d2 = fake_pool.add(pool, ['d1', 'd2'])
	monitor = os.path.join(pool, 'data')
	os.makedirs(os.path.join(monitor, 'sub'))
	disk = fake_pool.add_mount(os.path.join(d1, 'data', 'sub'))
	job = job._replace(monitor=monitor)
	seed_monitor(job, {'a.txt': 'a', 'sub/f.txt': 'f'})
	run_backup(job, matched_since=time.time_ns())
	(_, since), _ = _recorded(job)
	fake_pool.drop(disk)
	_write(os.path.join(d2, 'data'), 'sub/x.txt')
	os.remove(os.path.join(monitor, 'sub', 'f.txt'))
	_write(monitor, 'sub/x.txt')
	if place == 'cannot be looked at':
		_scandir_failing(monkeypatch, disk)
	_write(monitor, 'a.txt', 'changed')
	lines = _lines(monkeypatch)
	said = _told(monkeypatch)
	run_backup(job, matched_since=time.time_ns())
	v1 = committed_versions(job)[1]
	assert _read(os.path.join(v1, 'sub', 'f.txt')) == 'f' and not os.path.lexists(os.path.join(v1, 'sub', 'x.txt'))
	assert _read(os.path.join(v1, 'a.txt')) == 'changed'
	assert 'Inner mounts not mounted, keeping their last backed-up contents: sub/' in lines
	assert _recorded(job) == ((os.path.basename(v1), since), ['sub/'])
	if place == 'empty':
		told = (f"{disk} is empty, shows entries through the pool that are not backed up while it stays paused: mount its disk again (to retire "
			f"the inner disk instead, whose files then leave the new versions, give {disk} files of its own or remove it)")
	else:
		told = f'{disk} cannot be looked at (Input/output error), shows entries through the pool that are not backed up while it stays paused: mount its disk again'
	assert said == [f"reverberator job {job.job_name} NOT BACKED UP: {os.path.join(monitor, 'sub')}: an inner disk's folder, paused while {told}"]
	assert _firewatcher_matches(said[0])
	if place == 'empty':
		for folder in (os.path.join(monitor, 'sub'), disk, os.path.join(d2, 'data', 'sub')):
			shutil.rmtree(folder)
		said.clear()
		run_backup(job)
		assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'sub')) and said == [] and _recorded(job)[1] == []


def _pause_line(job, rel, place):
	'''The NOT BACKED UP line of the folder rel (no trailing /) of job's monitored path, paused while place, its folder on a disk, is empty.'''
	return (f"reverberator job {job.job_name} NOT BACKED UP: {os.path.join(job.monitor, rel)}: an inner disk's folder, paused while {place} is empty, "
		"shows entries through the pool that are not backed up while it stays paused: mount its disk again (to retire the inner disk instead, whose "
		f"files then leave the new versions, give {place} files of its own or remove it)")


def _an_inner_disk_under_disk_1_paused_while_disk_2_shows_a_file(job, tmp_path, fake_pool, monkeypatch):
	'''
	The start of spec 2's VM sequence on a fake pool (disks d1 and d2; the monitored folder <pool>/data stands for what the pool shows, and
	is kept by hand to be the union of the disks' folders), Keep N Versions 2. A disk mounted at <d1>/data/sub holds f.txt and g/h.txt, and
	the first version has them. The disk is unmounted, its mount point left empty, and x.txt written onto d2 in a folder of that name, the
	only file the pool shows in sub/. Three batches keep it paused: V0 is pruned, each version keeps the disk's files and lacks x.txt, each
	batch's start names d1's place. (the job, d1's place, d2's place, the marker lines said from now on).
	'''
	from tests.test_inner_mounts import _lines, _read, _recorded
	pool = os.path.realpath(tmp_path / 'pool')
	d1, d2 = fake_pool.add(pool, ['d1', 'd2'])
	job = job._replace(monitor=os.path.join(pool, 'data'))
	seed_monitor(job, {'a.txt': 'a', 'sub/f.txt': 'f', 'sub/g/h.txt': 'h'})
	place1 = fake_pool.add_mount(os.path.join(d1, 'data', 'sub'))
	place2 = os.path.join(d2, 'data', 'sub')
	said = _told(monkeypatch)
	run_backup(job, keep_n_versions=2)
	assert _read(os.path.join(committed_versions(job)[0], 'sub', 'g', 'h.txt')) == 'h' and said == []
	fake_pool.drop(place1)
	_write(place2, 'x.txt', 'x')
	shutil.rmtree(os.path.join(job.monitor, 'sub'))
	_write(job.monitor, 'sub/x.txt', 'x')
	lines = _lines(monkeypatch)
	for n in range(3):
		said.clear()
		_write(job.monitor, 'a.txt', f'a{n}')
		run_backup(job, keep_n_versions=2)
		newest = committed_versions(job)[-1]
		assert _read(os.path.join(newest, 'sub', 'f.txt')) == 'f' and _read(os.path.join(newest, 'sub', 'g', 'h.txt')) == 'h'
		assert not os.path.lexists(os.path.join(newest, 'sub', 'x.txt')) and _read(os.path.join(newest, 'a.txt')) == f'a{n}'
		assert said == [_pause_line(job, 'sub', place1)]
	assert 'Inner mounts not mounted, keeping their last backed-up contents: sub/' in lines
	assert not any(os.path.basename(version).startswith('V0--') for version in committed_versions(job))
	assert all(_read(os.path.join(version, 'sub', 'g', 'h.txt')) == 'h' for version in committed_versions(job))
	assert _recorded(job)[1] == ['sub/']
	return job, place1, place2, said


@pytest.mark.unit
def test_a_file_in_the_first_disks_place_keeps_a_folder_paused_while_the_second_disks_copy_is_empty(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# spec 2's VM sequence on a fake pool, so the VM run (test_an_inner_disk_under_one_disk_of_a_real_pool_stays_paused_while_its_place_there_is_empty)
	# is not its first run; fails on 7dff53f at the first paused batch (its version lacks sub/f.txt: the pool shows d2's x.txt in the folder, so
	# the inner disk is not paused). After the batches of the helper: d2's file removed, its folder left empty: through the pool the folder
	# is empty, so it is paused with no line; a file written into d1's place: the pool shows it, d2's empty copy keeps the folder paused, the
	# line names d2's place, and the file is not in the version; d2's copy removed: not paused, the version holds the file, the mount is
	# forgotten; the folder removed through the pool: left out. The order is the one in which the mount stays remembered, as a retired
	# folder is forgotten when it unpauses (spec 2's Real paragraph)
	from tests.test_inner_mounts import _recorded
	job, place1, place2, said = _an_inner_disk_under_disk_1_paused_while_disk_2_shows_a_file(job, tmp_path, fake_pool, monkeypatch)
	said.clear()
	os.remove(os.path.join(place2, 'x.txt'))
	os.remove(os.path.join(job.monitor, 'sub', 'x.txt'))
	_write(job.monitor, 'a.txt', 'b')
	run_backup(job, keep_n_versions=2)
	newest = committed_versions(job)[-1]
	assert sorted(os.listdir(os.path.join(newest, 'sub'))) == ['f.txt', 'g'] and said == [] and _recorded(job)[1] == ['sub/']
	_write(place1, 'y.txt', 'y')
	_write(job.monitor, 'sub/y.txt', 'y')
	_write(job.monitor, 'a.txt', 'c')
	run_backup(job, keep_n_versions=2)
	newest = committed_versions(job)[-1]
	assert sorted(os.listdir(os.path.join(newest, 'sub'))) == ['f.txt', 'g'] and said == [_pause_line(job, 'sub', place2)]
	assert _recorded(job)[1] == ['sub/']
	said.clear()
	os.rmdir(place2)
	_write(job.monitor, 'a.txt', 'd')
	run_backup(job, keep_n_versions=2)
	assert os.listdir(os.path.join(committed_versions(job)[-1], 'sub')) == ['y.txt'] and said == [] and _recorded(job)[1] == []
	shutil.rmtree(os.path.join(job.monitor, 'sub'))
	shutil.rmtree(place1)
	run_backup(job, keep_n_versions=2)
	assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'sub')) and said == [] and _recorded(job)[1] == []


@pytest.mark.unit
def test_a_file_into_the_inner_disks_place_retires_it_while_disk_2_keeps_its_file(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# fails on 7dff53f at the first paused batch (as the sequence's test above): after the helper's batches, a file written into d1's place
	# while d2's x.txt stays: not paused, both files are backed up (the disk's own leave), no line, the mount forgotten
	from tests.test_inner_mounts import _recorded
	job, place1, place2, said = _an_inner_disk_under_disk_1_paused_while_disk_2_shows_a_file(job, tmp_path, fake_pool, monkeypatch)
	said.clear()
	_write(place1, 'y.txt', 'y')
	_write(job.monitor, 'sub/y.txt', 'y')
	_write(job.monitor, 'a.txt', 'b')
	run_backup(job, keep_n_versions=2)
	newest = committed_versions(job)[-1]
	assert sorted(os.listdir(os.path.join(newest, 'sub'))) == ['x.txt', 'y.txt'] and said == [] and _recorded(job)[1] == []


@pytest.mark.unit
def test_a_mount_only_the_set_holds_over_a_folder_with_another_disks_files_is_neither_paused_nor_remembered(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# fails on 8746d84 (the final review's F1, its probe 1: V1 kept sub/x.txt as x0, and every later batch kept the folder paused with its NOT
	# BACKED UP line): a pool of d1 and d2, monitored <pool>/data, where sub/ is a plain folder holding a file on d2 and an empty folder on d1
	# (a bare mount point, say). The monitor's tables showed a mount at sub/ during a batch (made and undone within it, in neither table the
	# batch reads), so the job's set holds sub/. The look after the locks judges it by the look through the pool alone, which finds the file:
	# not paused, so the batch's change under it is backed up; the commit finds the folder holding entries and does not remember it; the next
	# batches back up sub/x.txt as it changes, with no NOT BACKED UP line
	from tests.test_inner_mounts import _a_backup_for, _read, _recorded
	from tests.harness import event_entry
	pool = os.path.realpath(tmp_path / 'pool')
	d1, d2 = fake_pool.add(pool, ['d1', 'd2'])
	job = job._replace(monitor=os.path.join(pool, 'data'))
	seed_monitor(job, {'a.txt': 'a', 'sub/x.txt': 'x0'})
	os.makedirs(os.path.join(d1, 'data', 'sub'))
	_write(os.path.join(d2, 'data'), 'sub/x.txt', 'x0')
	run_backup(job)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	control.note_inner_mounts({'sub/'})
	for folder in (job.monitor, os.path.join(d2, 'data')):
		_write(folder, 'sub/x.txt', 'x1')
	_write(job.monitor, 'a.txt', 'a1')
	said = _told(monkeypatch)
	entries = OrderedDict([event_entry(job, 'a.txt', 'modify'), event_entry(job, 'sub/x.txt', 'modify')])
	versions = _a_backup_for(job, control, entries, vaultInfo=rv.get_vault_info(job.job_vault))
	assert len(versions) == 2 and _read(os.path.join(versions[1], 'sub', 'x.txt')) == 'x1'
	assert _recorded(job)[1] == [] and rv.read_inner_mounts_file(job.job_vault) == []
	for text in ('x2', 'x3'):
		for folder in (job.monitor, os.path.join(d2, 'data')):
			_write(folder, 'sub/x.txt', text)
		versions = run_backup(job)
		assert _read(os.path.join(versions[-1], 'sub', 'x.txt')) == text and _recorded(job)[1] == []
	assert said == []


@pytest.mark.privileged
@needs_mergerfs
def test_an_inner_disk_under_one_disk_of_a_real_pool_stays_paused_while_its_place_there_is_empty(monkeypatch):
	# spec 2's VM cases (the VM gate's: it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build), fails on 7dff53f (the
	# batch after the unmount: its newest version lacks sub/g/h.txt, as the pool shows disk 2's x.txt in the folder and the inner disk is not
	# paused). The monitored path is a folder of a real mergerfs pool (real_pool()'s two f2fs images; the job's vault off it), and a tmpfs
	# (bound from one kept aside, so it comes back with what it held, as test_a_tmpfs_under_a_real_branch_is_paused_when_unmounted() has it)
	# is mounted under disk 1 at the monitored path's place, data/sub. Keep N Versions 2.
	# - the tmpfs unmounted, x.txt written straight onto disk 2 in a folder of that name: paused at each of three batches, past Keep N
	#   Versions (V0, which held its files, pruned), each version keeping its files and lacking x.txt, each batch's start naming disk 1's place;
	# - disk 2's file removed, its folder left empty, disk 1's place empty: the pool shows the folder empty, so it is paused, with no line;
	# - a file written into disk 1's place: the pool shows it, disk 2's empty copy keeps the folder paused, the line naming disk 2's place,
	#   the file not in the version (a retired folder is forgotten when it unpauses, so these two steps come before the third; the case of
	#   a file written into disk 1's place while disk 2's file stays, both files backed up, is the container's:
	#   test_a_file_into_the_inner_disks_place_retires_it_while_disk_2_keeps_its_file);
	# - disk 2's copy of the folder removed: not paused, the version holds the file, the mount is forgotten;
	# - the folder removed through the pool (mergerfs's rmdir removes it from every disk): left out of the next version.
	# The spec's last case, disk 1 taken out of the pool's list (the job waits), is Task 8's (tests/test_pool_record.py, tests/test_pool_cut.py)
	from tests.crash_batches import put_text
	from tests.test_inner_mounts import _lines, _read, _recorded
	with real_pool() as root:
		pool = os.path.join(root, 'vault')
		job = create_job(os.path.join(root, 'job'))._replace(monitor=os.path.join(pool, 'data'))
		disk1, disk2 = (os.path.realpath(branch) for branch in rv.read_pool_branches(pool))
		place1, place2 = os.path.join(disk1, 'data', 'sub'), os.path.join(disk2, 'data', 'sub')
		store = os.path.join(root, 'store')
		os.makedirs(place1)
		os.makedirs(store)
		subprocess.check_call(['mount', '-t', 'tmpfs', '-o', 'size=16m', 'tmpfs', store])
		try:
			# written on the tmpfs itself: through the pool, a create can land on another disk
			for rel, text in (('f.txt', 'f'), ('g/h.txt', 'h')):
				put_text(store, rel, text)
			subprocess.check_call(['mount', '--bind', store, place1])
			put_text(job.monitor, 'a.txt', 'a')
			said = _told(monkeypatch)
			run_backup(job, keep_n_versions=2)
			assert _read(os.path.join(committed_versions(job)[0], 'sub', 'g', 'h.txt')) == 'h' and said == []
			subprocess.check_call(['umount', place1])
			put_text(disk2, 'data/sub/x.txt', 'x')
			assert os.listdir(place1) == [] and os.listdir(os.path.join(job.monitor, 'sub')) == ['x.txt']
			lines = _lines(monkeypatch)
			for n in range(3):
				said.clear()
				put_text(job.monitor, 'a.txt', f'a{n}')
				run_backup(job, keep_n_versions=2)
				newest = committed_versions(job)[-1]
				assert _read(os.path.join(newest, 'sub', 'f.txt')) == 'f' and _read(os.path.join(newest, 'sub', 'g', 'h.txt')) == 'h'
				assert not os.path.lexists(os.path.join(newest, 'sub', 'x.txt')) and _read(os.path.join(newest, 'a.txt')) == f'a{n}'
				assert said == [_pause_line(job, 'sub', place1)]
			assert 'Inner mounts not mounted, keeping their last backed-up contents: sub/' in lines
			assert not any(os.path.basename(version).startswith('V0--') for version in committed_versions(job))
			assert all(_read(os.path.join(version, 'sub', 'g', 'h.txt')) == 'h' for version in committed_versions(job))
			assert _recorded(job)[1] == ['sub/']
			# disk 2's file removed, its folder left empty: through the pool the folder is empty, so it is paused with no line
			said.clear()
			os.remove(os.path.join(place2, 'x.txt'))
			assert os.listdir(os.path.join(job.monitor, 'sub')) == []
			put_text(job.monitor, 'a.txt', 'b')
			run_backup(job, keep_n_versions=2)
			newest = committed_versions(job)[-1]
			assert sorted(os.listdir(os.path.join(newest, 'sub'))) == ['f.txt', 'g'] and said == [] and _recorded(job)[1] == ['sub/']
			# a file written into disk 1's place: the pool shows it, disk 2's empty copy keeps the folder paused, and the line names it
			put_text(place1, 'y.txt', 'y')
			put_text(job.monitor, 'a.txt', 'c')
			run_backup(job, keep_n_versions=2)
			newest = committed_versions(job)[-1]
			assert sorted(os.listdir(os.path.join(newest, 'sub'))) == ['f.txt', 'g'] and said == [_pause_line(job, 'sub', place2)]
			assert _recorded(job)[1] == ['sub/']
			# that copy removed: not paused, the version as the pool shows the folder, the mount forgotten
			said.clear()
			os.rmdir(place2)
			put_text(job.monitor, 'a.txt', 'd')
			run_backup(job, keep_n_versions=2)
			assert os.listdir(os.path.join(committed_versions(job)[-1], 'sub')) == ['y.txt'] and said == [] and _recorded(job)[1] == []
			# removed through the pool: left out of the next version
			shutil.rmtree(os.path.join(job.monitor, 'sub'))
			assert not os.path.lexists(place1)
			run_backup(job, keep_n_versions=2)
			assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'sub')) and said == [] and _recorded(job)[1] == []
		finally:
			subprocess.call(['umount', place1], stderr=subprocess.DEVNULL)
			subprocess.call(['umount', store])


@pytest.mark.privileged
@needs_mergerfs
def test_a_disk_inside_a_filesystem_mounted_over_a_real_pools_path_is_paused_with_no_line(monkeypatch):
	# pin: (the VM gate's: it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build) spec 2's VM case of a filesystem mounted
	# over the pool's own path: a tmpfs at <pool>/data/over, a folder of the pool, and inside it a second tmpfs (bound from one kept aside) at
	# over/inner, whose folder has no place on any disk of the pool. The second unmounted, its folder on the first empty: the look through
	# the monitored path pauses it, the version keeps its file, and no NOT BACKED UP line is logged (0.55.6 paused it the same way)
	from tests.crash_batches import put_text
	from tests.test_inner_mounts import _lines, _read, _recorded
	with real_pool() as root:
		pool = os.path.join(root, 'vault')
		job = create_job(os.path.join(root, 'job'))._replace(monitor=os.path.join(pool, 'data'))
		over, inner, store = os.path.join(job.monitor, 'over'), os.path.join(job.monitor, 'over', 'inner'), os.path.join(root, 'store')
		os.makedirs(over)
		os.makedirs(store)
		mounted = []
		try:
			for point in (store, over):
				subprocess.check_call(['mount', '-t', 'tmpfs', '-o', 'size=16m', 'tmpfs', point])
				mounted.insert(0, point)
			put_text(store, 'f.txt', 'f')
			os.mkdir(inner)
			subprocess.check_call(['mount', '--bind', store, inner])
			mounted.insert(0, inner)
			put_text(job.monitor, 'a.txt', 'a')
			run_backup(job)
			assert _read(os.path.join(committed_versions(job)[0], 'over', 'inner', 'f.txt')) == 'f'
			subprocess.check_call(['umount', inner])
			mounted.remove(inner)
			assert os.listdir(inner) == [] and not any(os.path.lexists(os.path.join(disk, 'data', 'over', 'inner')) for disk in rv.read_pool_branches(pool))
			put_text(job.monitor, 'a.txt', 'changed')
			lines = _lines(monkeypatch)
			said = _told(monkeypatch)
			run_backup(job)
			assert _read(os.path.join(committed_versions(job)[-1], 'over', 'inner', 'f.txt')) == 'f'
			assert 'Inner mounts not mounted, keeping their last backed-up contents: over/inner/' in lines and said == []
			assert 'over/inner/' in _recorded(job)[1]
		finally:
			for point in mounted:
				subprocess.call(['umount', point])


# ---- round 0.55.9, spec 4 (Task 11, C-h): a disk the monitored folder's pool lists again. Its files show in the pool with no event, so the
# watcher, which reads the pool's list at each mount table it takes ( follow_inner_mounts() ), walks the tree for watches (the disk's folders
# show with no event too) and then queues a full comparison when the list holds a disk the one before lacked

# the watcher's line then, with the pool, 'disk' or 'disks', and the disks the list adds
_POOL_LISTS = 'Pool {} lists {} {} now, watching the whole tree again and comparing it with the vault'


class _NoWatches:
	'''The inotify a unit test hands follow_inner_mounts(): every watch is wd 1.'''
	def rm_watch(self, wd):
		pass

	def add_watch(self, path, mask):
		return 1


def _a_monitored_pool(tmp_path, fake_pool):
	'''The pool at <tmp>/pool over disks a and b (folders in <tmp>/disks), with no inner mount: (the monitored path <tmp>/pool/data, the pool).'''
	pool = os.path.realpath(tmp_path / 'pool')
	fake_pool.add(pool, ['a', 'b'])
	monitor = os.path.join(pool, 'data')
	os.makedirs(monitor)
	return monitor, pool


def _follow(monitor, seen, queue):
	'''The watcher's follow_inner_mounts() of monitor at the mount table now, seen its pool_seen: how many it queued.'''
	return rv.follow_inner_mounts(_NoWatches(), monitor, rv.read_mount_table(), {}, seen, {}, rv.inotify_resource_manager(), 0, queue, threading.Lock())


def _text(path):
	with open(path) as f:
		return f.read()


@pytest.mark.inotify
def test_a_disk_a_monitored_pool_lists_again_makes_a_full_comparison(job, tmp_path, fake_pool, poll_fast, monkeypatch):
	# FAILS: the job's two threads on the fake pool holding the monitored folder, disk b out of the pool's list at the start (as at the
	# daemon's first look after a reboot), then listed again, then a monitor pass: the watcher logs one line naming b, walks the tree again
	# (its second 'Adding watch for') and queues one full comparison, the next batch runs it ('Full scan requested'), with no failed attempt,
	# and a change no event told of (x.txt's bytes rewritten through a link to it outside the tree, standing in for the files the pool shows
	# again with no event) is in its version; a later pass queues nothing more. On 0.55.8 the pass queues nothing: no full comparison runs,
	# and the change is in no version
	from tests.test_inotify import _a_supervised_job, _passes, _root_looks
	monitor, pool = _a_monitored_pool(tmp_path, fake_pool)
	job = job._replace(monitor=monitor)
	seed_monitor(job, {'x.txt': 'x', 'd/y.txt': 'y'})
	outside = os.path.join(tmp_path, 'outside')
	os.mkdir(outside)
	os.link(os.path.join(monitor, 'x.txt'), os.path.join(outside, 'x.txt'))
	fake_pool.leave(pool, 'b')
	with _a_supervised_job(job, monkeypatch, monitor=monitor) as run:
		seen = _root_looks(job, monkeypatch, monitor=monitor)
		assert _text(os.path.join(committed_versions(job)[-1], 'x.txt')) == 'x'
		with open(os.path.join(outside, 'x.txt'), 'w') as f:
			f.write('x as the disk listed again holds it')
		fake_pool.come_back(pool, 'b')
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: run.full_comparisons() == 1, message='no full comparison after the pool listed the disk again')
		wait_until(lambda: _text(os.path.join(committed_versions(job)[-1], 'x.txt')) == 'x as the disk listed again holds it',
			message='the change no event told of is in no version')
		_passes(seen, 1)
		assert run.queued('full_scan') == [monitor] and run.full_comparisons() == 1
		assert run.attempts == [1]
		assert run.watcher_said('Pool ') == [_POOL_LISTS.format(pool, 'disk', fake_pool.branch_path('b'))]
		assert run.watcher_said('Adding watch for ') == [f'Adding watch for {monitor}'] * 2


@pytest.mark.unit
def test_the_folders_a_disk_listed_again_brings_are_watched_before_the_comparison(tmp_path, fake_pool, monkeypatch):
	# FAILS: the watcher's state read with b out of the pool's list; data/only_b/deeper made with no watcher running (standing in for the
	# folders only b holds, which show in the pool with no event once b is listed again), beside data/refused, unwatched already (its watch
	# refused at the start, as at the watch limit, and again now); b listed again: follow_inner_mounts() logs one line naming b, asks a watch
	# of both of b's folders (a recording inotify, reached) with nothing queued yet, then queues the full comparison; refused stays
	# unwatched, with no new line of its failure. On 1e49e2d no watch is asked: b's folders stay unwatched, so a file written into one later
	# raises no event, and one moved into one raises only its move-out, recorded as its delete
	monitor, pool = _a_monitored_pool(tmp_path, fake_pool)
	fake_pool.leave(pool, 'b')
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	only_b, deeper, refused = os.path.join(monitor, 'only_b'), os.path.join(monitor, 'only_b', 'deeper'), os.path.join(monitor, 'refused')
	os.makedirs(deeper)
	os.mkdir(refused)
	queue = rv.ChangeEventQueue(monitor)
	asked = []
	class Recording(_NoWatches):
		def add_watch(self, path, mask):
			path = path.rstrip('/')
			asked.append((path, len(queue)))
			if path == refused:
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
			return len(asked) + 1
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: lines.append(message))
	unwatched = {refused}
	fake_pool.come_back(pool, 'b')
	assert rv.follow_inner_mounts(Recording(), monitor, rv.read_mount_table(), {}, seen, {}, rv.inotify_resource_manager(), 0, queue,
		threading.Lock(), unwatched=unwatched, found={}) == 1
	assert (only_b, 0) in asked and (deeper, 0) in asked, asked
	assert [(event.event, event.path) for event in queue] == [('full_scan', monitor)]
	assert (refused, 0) in asked and unwatched == {refused}
	assert lines[:2] == [_POOL_LISTS.format(pool, 'disk', fake_pool.branch_path('b')), f'Adding watch for {monitor}']
	assert [line for line in lines if refused in line] == []


@pytest.mark.unit
@pytest.mark.parametrize('change', ['b swapped for c', 'c added'])
def test_a_disk_the_list_never_held_queues_one_comparison_whatever_the_count(tmp_path, fake_pool, change):
	# pin: the watcher's state read with disks a and b listed; then, in one step, b leaves and a new disk c joins (the count unchanged), or c
	# joins alone (a disk never listed before): one full comparison of the monitored path is queued and counted, the lists compared by their
	# disks, not their counts; a table after it queues none. Passes on 1e49e2d, which compares them so (0.55.8 queues nothing)
	monitor, pool = _a_monitored_pool(tmp_path, fake_pool)
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	queue = rv.ChangeEventQueue(monitor)
	if change == 'b swapped for c':
		fake_pool.leave(pool, 'b')
	c = fake_pool.join(pool, str(tmp_path / 'disk_c'), 'c')
	assert len(fake_pool.pools[pool]) == (2 if change == 'b swapped for c' else 3)
	assert _follow(monitor, seen, queue) == 1 and [branch for branch, _ in seen[0].ids][-1] == os.path.realpath(c)
	assert [(event.event, event.path) for event in queue.take()] == [('full_scan', monitor)]
	assert _follow(monitor, seen, queue) == 0
	assert not queue


@pytest.mark.unit
def test_a_good_read_after_a_failed_first_read_queues_one_comparison(tmp_path, fake_pool):
	# FAILS: the watcher's first read of the pool's list fails (EIO, the fake's read reached), so its state holds no disk, as watched_pool()
	# gives it; the next table's read answers: one full comparison of the monitored path is queued and counted. A table after it queues none,
	# and so does a read that fails again (the list kept) and the good one after it. 0.55.8 queues nothing at the good read
	monitor, pool = _a_monitored_pool(tmp_path, fake_pool)
	fake_pool.unreadable(pool, errno.EIO)
	reads = fake_pool.reads
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	assert fake_pool.reads > reads and seen[0].pool == pool and seen[0].ids == ()
	fake_pool.unreadable_pools.pop(pool)
	queue = rv.ChangeEventQueue(monitor)
	assert _follow(monitor, seen, queue) == 1
	assert [(event.event, event.path) for event in queue.take()] == [('full_scan', monitor)]
	assert _follow(monitor, seen, queue) == 0
	fake_pool.unreadable(pool, errno.EIO)
	reads = fake_pool.reads
	assert _follow(monitor, seen, queue) == 0 and fake_pool.reads > reads
	fake_pool.unreadable_pools.pop(pool)
	assert _follow(monitor, seen, queue) == 0 and len(seen[0].ids) == 2
	assert not queue


@pytest.mark.unit
def test_a_pool_list_unchanged_or_losing_a_disk_queues_no_comparison(tmp_path, fake_pool):
	# pin: the watcher's state read with disks a and b listed; a table with the list unchanged, one with the list in another order, and one
	# with b taken out of it queue nothing (0.55.8 queues nothing at any table)
	monitor, pool = _a_monitored_pool(tmp_path, fake_pool)
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	queue = rv.ChangeEventQueue(monitor)
	assert _follow(monitor, seen, queue) == 0
	fake_pool.pools[pool].reverse()
	assert _follow(monitor, seen, queue) == 0 and [branch for branch, _ in seen[0].ids] == [fake_pool.branch_path('b'), fake_pool.branch_path('a')]
	fake_pool.leave(pool, 'b')
	assert _follow(monitor, seen, queue) == 0 and [branch for branch, _ in seen[0].ids] == [fake_pool.branch_path('a')]
	assert not queue


@pytest.mark.unit
def test_a_monitored_folder_off_any_pool_queues_no_comparison(tmp_path, fake_pool):
	# pin: the monitored path on no pool: the watcher's state is None and a table queues nothing; a pool then mounted above it, and unmounted
	# again (each the root's lost way, the watcher's root_difference(), in the daemon), queues nothing either, with None on one side
	pool = os.path.realpath(tmp_path / 'pool')
	monitor = os.path.join(pool, 'data')
	os.makedirs(monitor)
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	queue = rv.ChangeEventQueue(monitor)
	assert seen == [None] and _follow(monitor, seen, queue) == 0
	fake_pool.add(pool, ['a', 'b'])
	assert _follow(monitor, seen, queue) == 0 and seen[0].pool == pool and len(seen[0].ids) == 2
	fake_pool.drop(pool)
	assert _follow(monitor, seen, queue) == 0 and seen == [None]
	assert not queue
