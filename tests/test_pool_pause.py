import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.crash_batches import backup_events, put_text
from tests.harness import (write_scan_leftover, change_list_of, committed_versions, create_job, latest_version, recording_renames, run_backup, seed_monitor, skeleton_on_the_disks, wait_for_committed_count,
	wait_until, write_fstab, write_incomplete_version, write_rule)
from tests.test_pool_writer import actions_reason, backuper_on, Captured, exdev_pool, goes_on_line, MERGERFS_OPTIONS, needs_mergerfs, real_pool, set_pool_option
from tests.test_vault_units import KEPT, base, lists_of, modify_big, no_exchange, pool_vault, roll_forward, tree_of, vault_wrong
from tests.vault_oracle import check_vault, snapshot_tree
from tests import version_view_ground_truth as view_truth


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
	inner, watches = {}, {}
	seen = [None]
	def follow():
		return rv.follow_inner_mounts(FakeINotify(), monitor, rv.read_mount_table(), inner, seen, watches, rv.inotify_resource_manager(), 0, queue, threading.Lock())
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
	inner, watches = {}, {}
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	assert [branch for branch, _ in seen[0].ids] == [os.path.realpath(os.path.join(tmp_path, 'disks', 'disk1'))]
	def follow():
		return rv.follow_inner_mounts(FakeINotify(), monitor, rv.read_mount_table(), inner, seen, watches, rv.inotify_resource_manager(), 0, queue, threading.Lock())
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
def test_off_a_pool_inner_mounts_are_as_today(tmp_path, monkeypatch):
	# pin: off a pool, an inner mount is a mount point under the monitored path, and a disk mounted at a folder of the same name
	# elsewhere is none: pool_state() is None there, so no caller passes a pool
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))	# the disks the table names are none of this machine's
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
	# the pool finds entries (spec 2's cost line: none without a remembered unmounted inner mount), and only for those. One that is mounted
	# asks for them once, all together: they say where it is, below a disk of the pool, as its device can be gone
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
	assert asked(['sub/'], table) == asked(['sub/', 'sub/'], table) == (case == 'mounted')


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
			f"the inner disk instead, whose files then leave the new versions, give {disk} files of its own or remove it, and restart reverberator)")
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
		f"files then leave the new versions, give {place} files of its own or remove it, and restart reverberator)")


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
	# (no second 'Adding watch for': the walk finds the root's watch held and adds none, which cefbb25 logged all the same, the start's line
	# the only one now) and queues one full comparison, the next batch runs it ('Full scan requested'), with no failed attempt,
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
		assert run.watcher_said('Adding watch for ') == [f'Adding watch for {monitor}']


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
@pytest.mark.parametrize('failure', ['its stat answers EIO', 'its own watch fails with EIO', 'it is gone'])
def test_a_walk_that_cannot_start_leaves_the_root_unwatched_for_the_retry(tmp_path, fake_pool, monkeypatch, failure):
	# FAILS: as the folders test above (b out of the list, listed again), with data/refused unwatched already (its watch refused earlier) and the
	# root failing: (1) the root's stat answers EIO at that table, which root_difference() lets pass, so the walk starts nowhere and logs nothing
	# (os.path.exists() is False for it); (2) the root's own watch fails with EIO ( 'Failed to add watch', and the walk's forget has dropped
	# refused ). Either way follow_inner_mounts() queues the full comparison all the same, and the root is in unwatched with refused, so that no
	# read time publishes over the folders b brought and retry_unwatched() walks the root at a take; (1) logs one line of its own, (2) only the
	# walk's. (3) the root gone (the parent no longer lists it): nothing joins unwatched, and no line, a pin. On 83c04b0 (1) leaves unwatched
	# holding refused alone, (2) the root alone, and (3) passes
	monitor, pool = _a_monitored_pool(tmp_path, fake_pool)
	fake_pool.leave(pool, 'b')
	seen = [rv.watched_pool(monitor, rv.read_mount_table(), None)]
	refused = os.path.join(monitor, 'refused')
	os.makedirs(os.path.join(monitor, 'only_b'))
	os.mkdir(refused)
	queue = rv.ChangeEventQueue(monitor)
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: lines.append(message))
	asked = []
	class Inotify(_NoWatches):
		def add_watch(self, path, mask):
			asked.append(path.rstrip('/'))
			if failure == 'its own watch fails with EIO':
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return 1
	real_stat = os.stat
	def stat(path, *args, **kwargs):
		if failure == 'its stat answers EIO' and os.fspath(path).rstrip('/') == monitor:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)
	unwatched = {refused}
	fake_pool.come_back(pool, 'b')
	if failure == 'it is gone':
		shutil.rmtree(monitor)
	with monkeypatch.context() as patch:
		patch.setattr(os, 'stat', stat)
		assert rv.follow_inner_mounts(Inotify(), monitor, rv.read_mount_table(), {}, seen, {}, rv.inotify_resource_manager(), 0, queue,
			threading.Lock(), unwatched=unwatched, found={}) == 1
	assert [(event.event, event.path) for event in queue] == [('full_scan', monitor)]
	assert lines[0] == _POOL_LISTS.format(pool, 'disk', fake_pool.branch_path('b'))
	walk_says = [line for line in lines[1:] if line.startswith('Could not walk ')]
	if failure == 'it is gone':
		assert unwatched == {refused} and walk_says == [] and asked == []
	else:
		assert unwatched == {refused, monitor}
		assert [line for line in lines if refused in line] == []
		if failure == 'its stat answers EIO':
			assert asked == [] and len(walk_says) == 1 and monitor in walk_says[0]
		else:
			failed = [line for line in lines if line.startswith('Failed to add watch for ')]
			assert asked == [monitor] and walk_says == [] and len(failed) == 1 and failed[0].startswith(f'Failed to add watch for {monitor}: ')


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


# ---- spec §8 (round 0.56, Q64 (a)): the job vault's wait holds the job while its pool's create policy keeps paths, or may, and
# ignorepponrename is not true (mergerfs then answers EXDEV to a link or rename into a folder the source's disk lacks, which a record's rename
# into the version before cannot copy over); the exdev options are no longer read. fake_pool's os.getxattr answers each pool's options
# (FakePool.set_option(); otherwise mergerfs 2.42.0's defaults: category.create pfrd, ignorepponrename false, category.action epall, both
# exdev options passthrough), so the real read_pool_option() reads the options of the wait from it (from round 0.56.1 category.action too,
# whichever way the create check passed: its tests follow this section's), and the tests that set an exdev option show it is not read


def _kept_paths_reason(pool, said, other_policy=True):
	'''
	The job vault's wait's reason, as spec §8 words it, while ignorepponrename is not true on the pool at pool (its real path) under the
	create policy said names ('epmfs keeps paths'); other_policy False: without the way out of a create policy that keeps no path, for a
	pool that does not answer its create policy.
	'''
	way_out = f"setfattr -n user.mergerfs.ignorepponrename -v true {pool}/.mergerfs, and ignorepponrename=true in the pool's mount options"
	if other_policy:
		way_out += "; or a create policy that keeps no path, pfrd, the default since mergerfs 2.41.0"
	return f'ignorepponrename is not true on pool {pool}, whose create policy {said}: waiting for it ({way_out})'


def _links_and_renames_into(monkeypatch, folder):
	'''os.link, os.rename and os.replace recorded as (call, destination) where the destination is folder or under it, each call then made: the list.'''
	made = []
	def recorded(name):
		real = getattr(os, name)
		def stand_in(src, dst, *args, **kwargs):
			at = os.path.abspath(os.fsdecode(dst))
			if at == folder or at.startswith(folder + os.sep):
				made.append((name, at))
			return real(src, dst, *args, **kwargs)
		monkeypatch.setattr(os, name, stand_in)
	for name in ('link', 'rename', 'replace'):
		recorded(name)
	return made


def _vault_on_a_pool(job, fake_pool, options):
	'''
	V0 committed, a scan leftover and a change since in the monitored folder, then the vault a pool of disks a and b with options set
	(FakePool.set_option()): (the scan leftover, disk a, the pool's real path).
	'''
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	orphan = write_scan_leftover(job)
	# a change since V0, so the comparison once the job goes on commits a version
	seed_monitor(job, {'b.txt': 'b'})
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	for name, value in options.items():
		fake_pool.set_option(job.vault, name, value)
	return orphan, a, os.path.realpath(job.vault)


@pytest.mark.unit
@pytest.mark.parametrize('policy', ['epmfs', 'mspmfs', 'a_list', 'an_unknown_name', 'no_policy', 'no_ignorepponrename'])
def test_a_path_keeping_pool_without_ignorepponrename_waits_before_the_scan(job, fake_pool, grace, board, output, tmp_path, monkeypatch, policy):
	# FAILS: 0.55.9 reads both exdev options, at passthrough here, and nothing more, so the job scans its vault and commits. Each a create
	# policy that keeps paths, or may, with both exdev options at passthrough and ignorepponrename not true: epmfs and mspmfs (keep), a list
	# where the category's functions were set apart and a name the rule does not know (may keep), the policy unanswered (ENODATA) with
	# ignorepponrename false, and ignorepponrename unanswered (ENODATA) under epmfs. The job waits before its scan, the marker and status
	# naming the setting and its way out: no version, the scan leftover stays, no os.link or os.rename into the job vault. Set as the reason
	# says (ignorepponrename true; with it unanswered, a create policy that keeps no path), the goes-on line once and the commit; no exdev
	# option is ever read
	created, setting = {'epmfs': ('epmfs', 'false'), 'mspmfs': ('mspmfs', 'false'), 'a_list': ('epmfs,pfrd', 'false'),
		'an_unknown_name': ('a-policy-it-does-not-know', 'false'), 'no_policy': (errno.ENODATA, 'false'),
		'no_ignorepponrename': ('epmfs', errno.ENODATA)}[policy]
	orphan, _, pool = _vault_on_a_pool(job, fake_pool, {'category.create': created, 'ignorepponrename': setting})
	reason = {'epmfs': _kept_paths_reason(pool, 'epmfs keeps paths'), 'mspmfs': _kept_paths_reason(pool, 'mspmfs keeps paths'),
		'a_list': _kept_paths_reason(pool, 'epmfs,pfrd may keep paths'),
		'an_unknown_name': _kept_paths_reason(pool, 'a-policy-it-does-not-know may keep paths'),
		'no_policy': _kept_paths_reason(pool, 'mergerfs does not name may keep paths', other_policy=False),
		'no_ignorepponrename': (f'pool {pool} does not answer ignorepponrename (a mergerfs too old for it), and its create policy epmfs keeps '
			"paths: waiting for a create policy that keeps no path (pfrd, the default since mergerfs 2.41.0)")}[policy]
	release = ('category.create', 'pfrd') if policy == 'no_ignorepponrename' else ('ignorepponrename', 'true')
	into = _links_and_renames_into(monkeypatch, job.job_vault)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert os.path.lexists(orphan), 'the vault was scanned while its pool keeps paths'
		assert len(committed_versions(job)) == 1 and into == []
		assert _state(tmp_path)['state'] == 'waiting' and _state(tmp_path)['detail'] == f'{job.job_vault}: {reason}'
		fake_pool.set_option(job.vault, *release)
		wait_until(lambda: not os.path.lexists(orphan), timeout=5, message='the orphan stayed')
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.job_vault) in output(), timeout=5, message='no goes on line')
		assert output().count(_goes_on(job.job_vault)) == 1
		# the stand-ins were reached: the commit links and renames into the job vault, and the wait read the pool's options
		assert into and fake_pool.option_reads
		assert {name for _, name in fake_pool.option_reads} <= {'category.create', 'ignorepponrename', 'category.action'}, fake_pool.option_reads
	finally:
		_stop(control, thread)


@pytest.mark.unit
@pytest.mark.parametrize('which', ['category.create', 'ignorepponrename'])
def test_an_unreadable_policy_or_setting_is_the_reason(job, fake_pool, grace, board, output, tmp_path, which):
	# FAILS: 0.55.9 reads both exdev options alone, at passthrough here, and goes on. The read of which answers EIO ('ignorepponrename' under
	# epmfs): nothing is known then, so the job waits before its scan with that read's cannot-be-read reason. Once it answers (the create
	# policy pfrd, or ignorepponrename true), the job goes on
	options = {which: errno.EIO}
	if which == 'ignorepponrename':
		options['category.create'] = 'epmfs'
	orphan, _, pool = _vault_on_a_pool(job, fake_pool, options)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		what = 'the create policy' if which == 'category.create' else 'ignorepponrename'
		reason = f'{what} of pool {pool} cannot be read: {os.strerror(errno.EIO)}'
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert os.path.lexists(orphan) and len(committed_versions(job)) == 1
		assert _state(tmp_path)['detail'] == f'{job.job_vault}: {reason}'
		assert (pool, which) in fake_pool.option_reads
		fake_pool.set_option(job.vault, which, {'category.create': 'pfrd', 'ignorepponrename': 'true'}[which])
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.job_vault) in output(), timeout=5, message='no goes on line')
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_neither_option_answered_waits_naming_both(job, fake_pool, grace, board, output, tmp_path):
	# FAILS: 0.55.9 reads both exdev options alone, at passthrough here, and goes on. A mergerfs that answers neither category.create nor
	# ignorepponrename (ENODATA: older than both): whether the pool keeps paths is not known, so the job waits before its scan, its reason
	# naming the two. Once both answer (a newer mergerfs: 2.42.0's defaults, pfrd and false), the job goes on
	orphan, _, pool = _vault_on_a_pool(job, fake_pool, {'category.create': errno.ENODATA, 'ignorepponrename': errno.ENODATA})
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		reason = (f'pool {pool} answers neither category.create nor ignorepponrename (a mergerfs too old for them), so whether it keeps paths '
			'is not known: waiting')
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert os.path.lexists(orphan) and len(committed_versions(job)) == 1
		assert _state(tmp_path)['detail'] == f'{job.job_vault}: {reason}'
		fake_pool.set_option(job.vault, 'ignorepponrename', 'false')
		fake_pool.set_option(job.vault, 'category.create', 'pfrd')
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.job_vault) in output(), timeout=5, message='no goes on line')
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_a_missing_disk_shows_before_the_options_reason(job, fake_pool, grace, board, output, tmp_path):
	# FAILS: 0.55.9 reads both exdev options at passthrough and nothing more, so once the disk is back the job goes on. Disk a of the vault's
	# pool missing, under epmfs with ignorepponrename false: the disk's reason shows first (the Vault Path's wait), as its fix comes first;
	# once the disk is back the pool's reason follows, in the job folder's own wait. That disk missing again while it waits: the poll that
	# sees both says the disk's, and once the disk is back the pool's again. ignorepponrename set true, the job goes on
	orphan, a, pool = _vault_on_a_pool(job, fake_pool, {'category.create': 'epmfs'})
	fake_pool.drop(a)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		missing = f'disk {a} of pool {pool} is not mounted'
		wait_until(lambda: _marker(job.vault, missing) in output(), timeout=5, message='no waiting marker for the disk')
		assert _state(tmp_path)['detail'] == f'{job.vault}: {missing}'
		fake_pool.mount(a)
		option = _kept_paths_reason(pool, 'epmfs keeps paths')
		wait_until(lambda: _marker(job.job_vault, option) in output(), timeout=5, message='no waiting marker for the option')
		fake_pool.drop(a)
		wait_until(lambda: _state(tmp_path).get('detail') == f'{job.job_vault}: {missing}', timeout=5, message='the disk\'s reason did not win')
		fake_pool.mount(a)
		wait_until(lambda: _state(tmp_path).get('detail') == f'{job.job_vault}: {option}', timeout=5, message='the option\'s reason did not follow')
		assert os.path.lexists(orphan) and len(committed_versions(job)) == 1
		fake_pool.set_option(job.vault, 'ignorepponrename', 'true')
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.job_vault) in output(), timeout=5, message='no goes on line')
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_ignorepponrename_set_false_between_batches_holds_the_next_one(job, fake_pool, grace, board, output, tmp_path):
	# FAILS: 0.55.9 reads both exdev options alone, at passthrough here, and goes on. The wait before a batch's first write, whose polls share
	# the batch's look (wait_for_path()'s table): under epmfs with ignorepponrename true V0 commits; ignorepponrename set false then holds the
	# next batch, its marker naming the setting, no version. Set true again, the batch commits
	seed_monitor(job, {'a.txt': 'a'})
	fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.set_option(job.vault, 'category.create', 'epmfs')
	fake_pool.set_option(job.vault, 'ignorepponrename', 'true')
	to_process = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	to_process_flag = threading.Event()
	control = _control(job)
	thread = _run_backuper(job, control, to_process, lock, to_process_flag)
	try:
		wait_for_committed_count(job, 1)
		fake_pool.set_option(job.vault, 'ignorepponrename', 'false')
		seed_monitor(job, {'b.txt': 'b'})
		with lock:
			to_process.append(rv.ChangeEvent(time.monotonic(), False, 'create', os.path.join(job.monitor, 'b.txt'), None))
		to_process_flag.set()
		reason = _kept_paths_reason(os.path.realpath(job.vault), 'epmfs keeps paths')
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert len(committed_versions(job)) == 1
		fake_pool.set_option(job.vault, 'ignorepponrename', 'true')
		wait_for_committed_count(job, 2)
		assert os.path.isfile(os.path.join(latest_version(job).path, 'b.txt'))
	finally:
		_stop(control, thread)


@pytest.mark.unit
@pytest.mark.parametrize('case', ['pfrd', 'epmfs_ignorepponrename'])
def test_a_symlink_mode_alone_holds_nothing_where_paths_are_not_kept(job, fake_pool, grace, output, case):
	# pin: link-exdev and rename-exdev both at a symlink mode, under pfrd (a create policy that keeps no path) and under epmfs with
	# ignorepponrename true: mergerfs applies them only where paths are kept, so the job does not wait and its batch commits, on 0.55.9 (which
	# reads them, then the policy, and under epmfs ignorepponrename, and gives no reason) and now (which never reads them). The wait a path-keeping
	# policy with ignorepponrename false makes with no mode set is test_a_path_keeping_pool_without_ignorepponrename_waits_before_the_scan's
	options = {'link-exdev': 'rel-symlink', 'rename-exdev': 'abs-symlink', 'category.create': 'pfrd'}
	if case == 'epmfs_ignorepponrename':
		options.update({'category.create': 'epmfs', 'ignorepponrename': 'true'})
	orphan, _, _ = _vault_on_a_pool(job, fake_pool, options)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
		assert not os.path.lexists(orphan)
		assert 'FAILED: waiting' not in output()
		assert fake_pool.option_reads
	finally:
		_stop(control, thread)


@pytest.mark.unit
@pytest.mark.parametrize('case', ['pfrd', 'ff', 'epmfs_ignorepponrename', 'msppfrd_ignorepponrename', 'monitored_pool_only'])
def test_a_pool_whose_options_do_nothing_does_not_hold_the_job(job, fake_pool, grace, output, case):
	# pin: on 0.55.9 and now the job does not wait where the options do nothing: link-exdev=rel-symlink under pfrd or ff (create policies that
	# keep no path); under epmfs or msppfrd with ignorepponrename true; under epmfs on the pool of the monitored folder, the vault off any pool
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	orphan = write_scan_leftover(job)
	seed_monitor(job, {'b.txt': 'b'})
	pool = job.monitor if case == 'monitored_pool_only' else job.vault
	fake_pool.add(pool, ['a', 'b'])
	fake_pool.set_option(pool, 'category.create', {'pfrd': 'pfrd', 'ff': 'ff', 'msppfrd_ignorepponrename': 'msppfrd'}.get(case, 'epmfs'))
	fake_pool.set_option(pool, 'link-exdev', 'rel-symlink')
	if case.endswith('_ignorepponrename'):
		fake_pool.set_option(pool, 'ignorepponrename', 'true')
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
		assert not os.path.lexists(orphan)
		assert 'FAILED: waiting' not in output()
		# the stand-in was reached, but for the monitored pool's case, whose wait does not read the vault's options at all
		if case != 'monitored_pool_only':
			assert fake_pool.option_reads
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_history_and_restore_print_nothing_of_the_options(job, fake_pool, tmp_path, monkeypatch, capsys):
	# pin: the options are read in the job vault's wait alone (history and restore link or rename nothing in a vault): on a vault whose pool
	# sets link-exdev=rel-symlink under epmfs, history and a file restore exit 0 with nothing on stderr, print nothing of the options and
	# read none, on 0.55.8 and now
	write_rule(job)
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'keep': 'k0'})
	_v0(job)
	fake_pool.set_option(job.vault, 'link-exdev', 'rel-symlink')
	fake_pool.set_option(job.vault, 'category.create', 'epmfs')
	# as a command's process has it
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	def command(*argv):
		capsys.readouterr()
		code = rv.run_command(list(argv))
		captured = capsys.readouterr()
		return code, captured.out, captured.err
	code, out, err = command('history', os.path.join(job.monitor, 'keep'), '--rule', job.rule_path)
	assert (code, err) == (0, '') and 'V0' in out and 'exdev' not in out, out
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command('restore', '--version', '0', os.path.join(job.monitor, 'keep'), str(dest), '--rule', job.rule_path)
	assert (code, err) == (0, '') and 'exdev' not in out, out
	with open(dest / 'keep', 'rb') as f:
		assert f.read() == b'k0'
	assert fake_pool.option_reads == []


def _reads_of_a_batch(job, fake_pool, options):
	'''The names of the options the job read (a set: it reads at every poll and wait point) as its first batch commits, with options set on its vault's pool.'''
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	seed_monitor(job, {'b.txt': 'b'})
	fake_pool.add(job.vault, ['a', 'b'])
	for name, value in options.items():
		fake_pool.set_option(job.vault, name, value)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
	finally:
		_stop(control, thread)
	assert {pool for pool, _ in fake_pool.option_reads} <= {os.path.realpath(job.vault)}
	return {name for _, name in fake_pool.option_reads}


@pytest.mark.unit
def test_ignorepponrename_true_is_no_wait_and_three_reads(job, fake_pool, grace):
	# FAILS: 0.56 reads no category.action, so the set of options it read lacks it. epmfs with ignorepponrename true: the wait reads the create policy,
	# ignorepponrename and, from round 0.56.1, the action policies (spec §8's cost, two getxattrs a poll under a policy that keeps paths, and
	# round 0.56.1's spec §9's one more; the assert is of the set of options read, not of how many reads, as the wait reads at every poll),
	# never an exdev option, and the job goes on: its batch commits
	assert _reads_of_a_batch(job, fake_pool, {'category.create': 'epmfs', 'ignorepponrename': 'true'}) == {'category.create', 'ignorepponrename',
		'category.action'}


@pytest.mark.unit
@pytest.mark.parametrize('policy', ['pfrd', 'ff', 'lup'])
def test_a_policy_without_paths_is_no_wait_and_two_options_read(job, fake_pool, grace, policy):
	# FAILS: 0.56 reads no category.action, so the set of options it read lacks it. A create policy that keeps no path (pfrd, the default since mergerfs 2.41.0; ff; lup,
	# under which round 0.55.9's VM run saw a link and renames across the disks land on the source's disk): the wait reads the policy and, from
	# round 0.56.1, the action policies (spec §8's cost, one getxattr a poll, and round 0.56.1's spec §9's one more), never ignorepponrename
	# nor an exdev option, and the job goes on
	assert _reads_of_a_batch(job, fake_pool, {'category.create': policy}) == {'category.create', 'category.action'}


# ---- round 0.56.1's spec §9, the wait (Q104 (a), chief's decision of 2026-12-15): whichever way the create check passed, the job vault's wait
# reads the pool's action policies (category.action, which lists the policy of each action function, rename's included) and holds unless
# every policy it lists is all or epall: under any other but erofs a rename of a folder with parts on two disks moves one disk's part and answers done, and under erofs it is refused (EROFS)
# (pool-P1, mergerfs 2.42.0). fake_pool answers category.action epall unless set_option() sets it


def _held_by_the_action_policies(job, fake_pool, output, tmp_path, options, reason_of, monkeypatch=None):
	'''
	V0, a scan leftover and a change since, the vault a pool of two disks with options set (_vault_on_a_pool()), then the backuper: it waits
	before its scan with reason_of(the pool's real path), its marker and status naming it; nothing written (the leftover stays, V0 alone), and
	category.action read. With monkeypatch, os.link, os.rename and os.replace into the job vault are recorded from the backuper's start
	(_links_and_renames_into()), none made while it waits. (the leftover, that record or None, the job's control, its thread), the job still
	waiting: the caller stops it (_stop()).
	'''
	orphan, _, pool = _vault_on_a_pool(job, fake_pool, options)
	reason = reason_of(pool)
	into = None if monkeypatch is None else _links_and_renames_into(monkeypatch, job.job_vault)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert os.path.lexists(orphan), "the vault was scanned while the pool's action policies may act on one disk"
		assert len(committed_versions(job)) == 1 and not into
		assert _state(tmp_path)['state'] == 'waiting' and _state(tmp_path)['detail'] == f'{job.job_vault}: {reason}'
		assert (pool, 'category.action') in fake_pool.option_reads
	except BaseException:
		_stop(control, thread)
		raise
	return orphan, into, control, thread


@pytest.mark.unit
def test_an_action_policy_listing_one_disk_holds_the_job_vaults_wait(job, fake_pool, grace, board, output, tmp_path):
	# FAILS: 0.56 reads no category.action, so under pfrd the job scans its vault and commits: no waiting marker. category.action reads
	# epall,epmfs, pool-P1's answer under func.rename=epmfs alone, with the create policy pfrd (which keeps no path, so ignorepponrename is
	# not read): the job waits before its scan, its marker and status naming the list and both ways to set it, nothing written
	_, _, control, thread = _held_by_the_action_policies(job, fake_pool, output, tmp_path, {'category.action': 'epall,epmfs'},
		lambda pool: actions_reason(pool, 'epall,epmfs'))
	_stop(control, thread)
	assert ('category.create' in {name for _, name in fake_pool.option_reads}
		and 'ignorepponrename' not in {name for _, name in fake_pool.option_reads}), fake_pool.option_reads


@pytest.mark.unit
@pytest.mark.parametrize('value', ['epmfs', 'ff', 'mfs', 'rand', 'newest', 'epff', 'eprand', 'epall,ff', 'epmfs,erofs', 'erofs', 'epall,erofs', 'epall',
	'all'])
def test_each_action_policy(job, fake_pool, grace, board, output, tmp_path, value):
	# FAILS: [epmfs] [ff] [mfs] [rand] [newest] [epff] [eprand] [epall,ff] [epmfs,erofs] 0.56 reads no category.action, so the job scans its
	# vault and commits: no waiting marker. Each a policy that may act on one disk (pool-P1 ran thirteen rename policies, each splitting a folder:
	# epmfs, ff, epff, eplfs, eplus, eppfrd, eprand, mfs, lfs, lus, pfrd, rand and newest; lup and the msp policies were not run, and the wait
	# holds under them as under any policy but all and epall), or a list holding one, erofs beside it or not: the job waits with the one-disk
	# reason, nothing written.
	# FAILS: [erofs] [epall,erofs] the same on 0.56; here the wait holds with erofs's own reason, as erofs is the only policy outside all and epall,
	# alone or beside them (pool-P1: erofs refused a rename, EROFS; its refusing a link, a removal, or a change of a mode, an owner, times or
	# extended attributes is reasoned, from mergerfs's docs): no policy there
	# acts on one disk, so the one-disk text would name a cause that is not there, and the job waits all the same.
	# pin: [epall] [all] the two policies that moved both parts in pool-P1: no wait, no waiting line, and the batch commits, on 0.56 and now
	# (the options read are test_a_policy_without_paths_is_no_wait_and_two_options_read's: a read of category.action fails on 0.56, so
	# asserting it here would make these two cases FAILS, not pins)
	if value in ('epall', 'all'):
		orphan, _, _ = _vault_on_a_pool(job, fake_pool, {'category.action': value})
		control = _control(job)
		thread = _run_backuper(job, control)
		try:
			wait_for_committed_count(job, 2)
			assert not os.path.lexists(orphan) and 'FAILED: waiting' not in output()
			assert fake_pool.option_reads
		finally:
			_stop(control, thread)
		return
	_, _, control, thread = _held_by_the_action_policies(job, fake_pool, output, tmp_path, {'category.action': value},
		lambda pool: actions_reason(pool, value, erofs=value in ('erofs', 'epall,erofs')))
	_stop(control, thread)


@pytest.mark.unit
def test_a_pool_that_does_not_answer_category_action_waits_with_the_too_old_text(job, fake_pool, grace, board, output, tmp_path):
	# FAILS: 0.56 reads no category.action, so the job scans its vault and commits: no waiting marker. A mergerfs that answers ENODATA for
	# category.action (one older than the option) under pfrd: whether a change takes every disk's part is not known, so the job waits before
	# its scan with the too-old text (the repo's lesson of 2026-12-13: where the program is too old to answer, the job waits and says so)
	_, _, control, thread = _held_by_the_action_policies(job, fake_pool, output, tmp_path, {'category.action': errno.ENODATA},
		lambda pool: f"pool {pool} does not answer category.action (a mergerfs too old for it), so whether a change takes every disk's part is not known: waiting")
	_stop(control, thread)


@pytest.mark.unit
def test_an_action_policy_read_that_fails_holds_the_wait(job, fake_pool, grace, board, output, tmp_path):
	# FAILS: 0.56 reads no category.action, so the job scans its vault and commits: no waiting marker. The read of category.action answers EIO
	# under pfrd: nothing is known then, so the job waits before its scan, the reason naming the read and its error
	_, _, control, thread = _held_by_the_action_policies(job, fake_pool, output, tmp_path, {'category.action': errno.EIO},
		lambda pool: f'the action policies of pool {pool} cannot be read: {os.strerror(errno.EIO)}')
	_stop(control, thread)


@pytest.mark.unit
def test_a_one_disk_action_policy_set_back_to_epall_ends_the_wait_and_the_batch_commits(job, fake_pool, grace, board, output, tmp_path, monkeypatch):
	# FAILS: 0.56 reads no category.action, so the job scans its vault and commits at once: no waiting marker. category.action epmfs (as
	# category.action=epmfs sets it) under pfrd: the job waits before its scan, no os.link or os.rename into the job vault; set back to epall,
	# the reason's way out, the wait ends within a poll: the scan removes its leftover, the batch commits, and the goes-on line comes once
	orphan, into, control, thread = _held_by_the_action_policies(job, fake_pool, output, tmp_path, {'category.action': 'epmfs'},
		lambda pool: actions_reason(pool, 'epmfs'), monkeypatch)
	try:
		assert into == []
		fake_pool.set_option(job.vault, 'category.action', 'epall')
		wait_until(lambda: not os.path.lexists(orphan), timeout=5, message='the orphan stayed')
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.job_vault) in output(), timeout=5, message='no goes on line')
		assert output().count(_goes_on(job.job_vault)) == 1
		assert os.path.isfile(os.path.join(latest_version(job).path, 'b.txt'))
		# the stand-in was reached: the commit links and renames into the job vault
		assert into
	finally:
		_stop(control, thread)


@pytest.mark.unit
def test_the_create_reason_comes_before_the_action_reason(job, fake_pool, grace, board, output, tmp_path):
	# pin: the create check comes first, on 0.56 and now: under epmfs with ignorepponrename false and category.action epall,epmfs, the job
	# waits with the create policy's reason (its marker and status), and category.action is not read while that reason stands (0.56 never
	# reads it; here the create check's reason returns before the action read), so the action reason never shows
	orphan, _, pool = _vault_on_a_pool(job, fake_pool, {'category.create': 'epmfs', 'category.action': 'epall,epmfs'})
	reason = _kept_paths_reason(pool, 'epmfs keeps paths')
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert _state(tmp_path)['detail'] == f'{job.job_vault}: {reason}'
		assert os.path.lexists(orphan) and len(committed_versions(job)) == 1
	finally:
		_stop(control, thread)
	names = {name for _, name in fake_pool.option_reads}
	assert names == {'category.create', 'ignorepponrename'}, fake_pool.option_reads
	assert 'action policies' not in output()


def _action_policies(pool):
	'''category.action as the control file of the real pool at pool gives it.'''
	return os.getxattr(os.path.join(pool, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.category.action').decode()


@pytest.mark.privileged
@needs_mergerfs
def test_a_real_pool_with_a_one_disk_action_policy_waits(capsys, monkeypatch, poll_fast):
	# FAILS: 0.56 reads no category.action, so under func.rename=epmfs (create policy pfrd) the job makes V0 at once: no waiting marker. Run in
	# the test VM, 2026-12-20: on 0.56.1 it fails at its first wait, as no marker carries the reason's text round 0.56.2's Task 10 changed; on the
	# branch (c94a676's code and tests, reverted after by 345fe8f) 20 runs of 20, and on c75a135 in Task 20's gates on c75a135, 2026-12-21 (run 6). VM (9) of round 0.56.1's spec, section 9 (it needs root, mergerfs and REVERB_SCRATCH, and was not run in the build): mergerfs
	# 2.42.0 over two f2fs images (exdev_pool()), mounted with func.rename=epmfs after the pool tests' own options; category.action then lists
	# epmfs (pool-P1 read epall,epmfs). The job waits before its first write, its marker naming that list and both ways to set it, and makes no
	# version. category.action=epall set at runtime through the control file (the reason's way out; that setfattr's first run, pool-P1 having
	# set func.rename at runtime): the wait ends and V0 commits. Then func.rmdir=epmfs set at runtime, an action function other than rename
	# (the wait reads the whole category, spec Q104 (a)): the next batch waits, its marker naming the new list (the same text as the first
	# wait's, as category.action lists epall,epmfs under either, so the step waits for a marker printed after it set func.rmdir: a build that
	# reads func.rename alone has none, and the step fails), no version made; epall again, it commits, and the goes-on line has come twice.
	# Every version right, no wrong line
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	output = Captured(capsys)
	with exdev_pool(f'{MERGERFS_OPTIONS},func.rename=epmfs') as pool:
		listed = _action_policies(pool.vault)
		assert 'epmfs' in listed.split(','), listed
		job = create_job(pool.root)
		real = os.path.realpath(job.vault)
		put_text(job.monitor, 'a.txt', 'a')
		expected = {0: snapshot_tree(job.monitor)}
		run = backuper_on(job)
		try:
			marker = _marker(job.job_vault, actions_reason(real, listed))
			wait_until(lambda: marker in output(), timeout=60, message='no waiting marker')
			assert committed_versions(job) == [] and not os.path.lexists(job.job_vault)
			set_pool_option(pool.vault, 'category.action', 'epall')
			wait_for_committed_count(job, 1, timeout=60)
			wait_until(lambda: goes_on_line(job) in output(), timeout=10, message='no goes on line')
			# the marker under func.rmdir=epmfs is the first wait's text (category.action lists epall,epmfs under either), and Captured keeps
			# all output: only a marker printed after this point is the second wait's, so the wait for it reads what came after seen
			seen = len(output())
			set_pool_option(pool.vault, 'func.rmdir', 'epmfs')
			listed = _action_policies(pool.vault)
			assert 'epmfs' in listed.split(','), listed
			put_text(job.monitor, 'b.txt', 'b')
			expected[1] = snapshot_tree(job.monitor)
			run.queue((False, 'create', 'b.txt', None))
			marker = _marker(job.job_vault, actions_reason(real, listed))
			wait_until(lambda: marker in output()[seen:], timeout=60, message='no waiting marker for func.rmdir')
			assert len(committed_versions(job)) == 1
			set_pool_option(pool.vault, 'category.action', 'epall')
			wait_for_committed_count(job, 2, timeout=60)
			assert output().count(goes_on_line(job)) == 2, output()
			assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []
		finally:
			run.stop()


@pytest.mark.privileged
@needs_mergerfs
def test_a_real_pool_with_the_settings_mergerfs_ships_does_not_wait(capsys, monkeypatch, poll_fast):
	# pin: the condition of the wait on the action policies (round 0.56.1's spec Q104 (a), chief's decision of 2026-12-15; the VM gate's, not
	# run in the build): a pool mounted with the settings mergerfs ships, only its branches given (mergerfs 2.42.0: create policy pfrd, every
	# action policy epall), does not wait: category.action reads epall, the job logs no waiting line, and V0 and the batch after it, whose
	# hand-over renames the version's folder, commit, every version right; on 0.56 too, which reads the create policy alone. Two f2fs images of
	# 6 GiB (sparse: each holds only what is written), as with no options mergerfs creates only on a disk with 4 GiB free (minfreespace's
	# default), which exdev_pool()'s 256 MiB images lack
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	output = Captured(capsys)
	with exdev_pool(None, size_mib=6 * 1024) as pool:
		control = os.path.join(pool.vault, rv.MERGERFS_CONTROL_FILE)
		assert os.getxattr(control, 'user.mergerfs.category.create') == b'pfrd'
		assert _action_policies(pool.vault) == 'epall'
		job = create_job(pool.root)
		put_text(job.monitor, 'a.txt', 'a')
		expected = {0: snapshot_tree(job.monitor)}
		run = backuper_on(job)
		try:
			wait_for_committed_count(job, 1, timeout=60)
			put_text(job.monitor, 'b.txt', 'b')
			expected[1] = snapshot_tree(job.monitor)
			run.queue((False, 'create', 'b.txt', None))
			wait_for_committed_count(job, 2, timeout=60)
		finally:
			run.stop()
		assert 'FAILED: waiting' not in output()
		assert check_vault(job.job_vault, expected, set()) == [] and view_truth.wrong_lists(job.job_vault) == []


# ---- spec §12, part 1 (round 0.56): a disk of the job vault's pool that is read-only, by its mount (statvfs's ST_RDONLY) or by its mode in
# the pool's branch list (=RO in user.mergerfs.branches), and holds part of the job vault's folder makes the job wait before any write, as
# mergerfs's renames and creates pass over it and answer done. fake_pool answers the branch list's modes (FakePool.set_mode(), RW for every
# branch by default) and stands in for os.statvfs (FakePool.set_read_only())


def _read_only_reason(pool, branch, path):
	'''The vault's look's problem while branch (a real path) of the pool at pool is read-only and holds part of path (spec §12's text).'''
	return (f'disk {branch} of pool {os.path.realpath(pool)} is read-only and holds part of {path}: waiting for it to be writable (mount -o '
		f'remount,rw {branch}, or its mode set back to RW in user.mergerfs.branches; an NTFS disk that Windows left hibernated is mounted '
		"read-only: end the hibernation, or take the disk out of the pool's list and mount the pool again)")


def _read_only_nested_reason(pool, disk, path):
	'''The vault's look's problem while disk, a disk nested at the job vault's place on a branch of the pool at pool, is read-only and holds part of path: it names the disk and its remount, not the branch's (a branch's own mount is writable then, so remounting it changes nothing).'''
	return (f'disk {disk} of pool {os.path.realpath(pool)} is read-only and holds part of {path}: waiting for it to be writable (mount -o '
		f'remount,rw {disk}; an NTFS disk that Windows left hibernated is mounted read-only: end the hibernation)')


def _read_only_seen(pool, branch, path):
	'''The same disk's text for history and restore, which wait for nothing: what was seen, and what a read shows (the reference's clause).'''
	return (f'disk {branch} of pool {os.path.realpath(pool)} is read-only and holds part of {path} (a backup it split shows the previous version '
		"short until the daemon's next scan finishes it, once the disk is writable)")


def _make_read_only(fake_pool, pool, branch, how, read_only=True):
	'''branch of the pool at pool made read-only (read_only False: writable again) by its mount ('mount', ST_RDONLY) or by its mode ('mode', RO).'''
	if how == 'mount':
		fake_pool.set_read_only(branch, read_only)
	else:
		fake_pool.set_mode(pool, branch, 'RO' if read_only else 'RW')


def _statvfs_reads_at(fake_pool, *roots):
	'''The statvfs calls fake_pool recorded on one of roots or below it: the stand-in records every call on a branch or inside one, so a read of b's place counts for b.'''
	return [path for path in fake_pool.statvfs_reads if any(path == root or path.startswith(root + '/') for root in roots)]


def _vault_on_a_pool_holding(job, fake_pool):
	'''_vault_on_a_pool() with mergerfs's default options, and the job vault's folder on disk b too, so b holds part of it: (the scan leftover, b, the pool's real path).'''
	orphan, _, pool = _vault_on_a_pool(job, fake_pool, {})
	b = fake_pool.branch_path('b')
	os.makedirs(os.path.join(b, job.job_name))
	return orphan, b, pool


def _waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, reason, writable, orphan):
	'''
	The backuper of job, started: it waits before its scan with reason (the marker and the status), nothing linked or renamed into the job
	vault, no version, the scan leftover kept; once writable() ran, its scan and batch commit, with one goes-on line.
	'''
	into = _links_and_renames_into(monkeypatch, job.job_vault)
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_until(lambda: _marker(job.job_vault, reason) in output(), timeout=5, message='no waiting marker')
		assert os.path.lexists(orphan), 'the vault was scanned while a disk holding part of it is read-only'
		assert len(committed_versions(job)) == 1 and into == []
		assert _state(tmp_path)['state'] == 'waiting' and _state(tmp_path)['detail'] == f'{job.job_vault}: {reason}'
		writable()
		wait_until(lambda: not os.path.lexists(orphan), timeout=5, message='the orphan stayed')
		wait_for_committed_count(job, 2)
		wait_until(lambda: _goes_on(job.job_vault) in output(), timeout=5, message='no goes on line')
		assert output().count(_goes_on(job.job_vault)) == 1
		# the commit links and renames into the job vault
		assert into
	finally:
		_stop(control, thread)


@pytest.mark.unit
@pytest.mark.parametrize('how', ['mount', 'mode'])
def test_a_read_only_disk_holding_part_of_the_vault_makes_the_job_wait(job, fake_pool, grace, board, output, tmp_path, monkeypatch, how):
	# FAILS: the base never asks whether a disk of the pool is read-only, so the job scans its vault and commits. Disk b of the vault's pool,
	# holding part of the job vault's folder, read-only by its mount (statvfs's ST_RDONLY) or by its mode (=RO in user.mergerfs.branches): the
	# job waits before its scan, the marker and status naming b and the way out; nothing linked or renamed into the job vault, no version, the
	# scan leftover kept. b writable again: the scan and the commit, one goes-on line
	orphan, b, pool = _vault_on_a_pool_holding(job, fake_pool)
	_make_read_only(fake_pool, job.vault, b, how)
	_waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, _read_only_reason(pool, b, job.job_vault),
		lambda: _make_read_only(fake_pool, job.vault, b, how, False), orphan)
	# the stand-ins were reached: b's statvfs, and the branch list's modes
	assert b in fake_pool.statvfs_reads and fake_pool.mode_reads


@pytest.mark.unit
def test_a_read_only_disk_holding_none_of_the_vault_holds_nothing(job, fake_pool, grace, output):
	# pin: the base never asks; now disk b, read-only by its mount and by its mode, holds nothing of the job vault (no folder of it there: its
	# lstat answers ENOENT), so the job does not wait: its scan runs and its batch commits. Disk a, writable, holds part of it. The last
	# assertion holds for the new order only (the lstat of the job vault's place first, then the statvfs of a disk that holds part): a, which
	# holds part, was asked, and b, which holds none, was not (8039e4b asked b's statvfs before its lstat, 86274b6 asked none)
	orphan, a, _ = _vault_on_a_pool(job, fake_pool, {})
	os.makedirs(os.path.join(a, job.job_name))
	b = fake_pool.branch_path('b')
	fake_pool.set_read_only(b)
	fake_pool.set_mode(job.vault, b, 'RO')
	# the stand-ins answer read-only, asked here
	assert os.statvfs(b).f_flag & os.ST_RDONLY
	assert f'{b}=RO' in os.getxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches').decode()
	fake_pool.statvfs_reads.clear()
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
		assert not os.path.lexists(orphan)
		assert 'FAILED: waiting' not in output()
	finally:
		_stop(control, thread)
	assert a in fake_pool.statvfs_reads and not _statvfs_reads_at(fake_pool, b)


@pytest.mark.unit
def test_a_read_only_disk_of_the_monitored_pool_holds_nothing(job, fake_pool, grace, output):
	# pin: a monitored path's look never asks whether a disk is read-only (the base asks no look): the monitored folder on a pool whose disk n,
	# holding the monitored tree's place (the pool's root), is read-only by its mount and by its mode; the vault on a pool of writable disks a
	# and b. The job goes on, its scan runs and its batch commits, and no statvfs reaches m or n
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	orphan = write_scan_leftover(job)
	seed_monitor(job, {'b.txt': 'b'})
	fake_pool.add(job.vault, ['a', 'b'])
	m, n = fake_pool.add(job.monitor, ['m', 'n'])
	fake_pool.set_read_only(n)
	fake_pool.set_mode(job.monitor, n, 'RO')
	# the stand-in answers read-only, asked here
	assert os.statvfs(n).f_flag & os.ST_RDONLY
	fake_pool.statvfs_reads.clear()
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
		assert not os.path.lexists(orphan)
		assert 'FAILED: waiting' not in output()
	finally:
		_stop(control, thread)
	assert not _statvfs_reads_at(fake_pool, m, n)


@pytest.mark.unit
def test_the_fake_pool_takes_the_branch_list_through_set_mode_alone(job, fake_pool):
	# pin: the stand-in's own (it has no base to fail on): option_reader() answers user.mergerfs.branches from set_mode() and never reaches set_option()'s table, so a
	# set_option(pool, 'branches', ...) would be ignored without a word: it raises instead
	fake_pool.add(job.vault, ['a', 'b'])
	with pytest.raises(ValueError, match='set_mode'):
		fake_pool.set_option(job.vault, 'branches', '/x=RO')
	a = fake_pool.branch_path('a')
	fake_pool.set_mode(job.vault, a, 'RO')
	assert f'{a}=RO' in os.getxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches').decode()


@pytest.mark.unit
def test_a_read_only_disk_nested_at_the_vaults_place_makes_the_job_wait(job, fake_pool, grace, board, output, tmp_path, monkeypatch):
	# FAILS: on 8039e4b the look asks the statvfs of the branch's root alone, which is writable. Disk b holds part of the job vault, and a
	# disk of its own is mounted at the job vault's place on b (a vault on its disk under a branch, as fstab names it), read-only: b's root is
	# writable, so mergerfs does not pass over b, and the nested disk refuses the rename of its part with EROFS while the other disks'
	# parts answer done, a split (read from mergerfs's source, not run). The job waits before its scan with the nested disk's reason, and goes on once the nested disk is writable. The
	# look asked the statvfs of the place. FAILS (final review, t4's wrong way out): the reason named b and its remount (b's own mount is writable:
	# the way out changed nothing), where the disk that is read-only is the nested one: it names the nested disk, its mount point, and its
	# remount, and no mode of the branch's
	orphan, b, pool = _vault_on_a_pool_holding(job, fake_pool)
	nested = fake_pool.add_mount(os.path.join(b, job.job_name))
	fake_pool.set_read_only(nested)
	# the stand-in answers: the nested disk read-only, b's root writable, asked here
	assert os.statvfs(nested).f_flag & os.ST_RDONLY and not os.statvfs(b).f_flag & os.ST_RDONLY
	fake_pool.statvfs_reads.clear()
	reason = _read_only_nested_reason(pool, nested, job.job_vault)
	assert nested != b and rv.pool_state(job.job_vault, vault=True).read_only == (nested,)
	_waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, reason, lambda: fake_pool.set_read_only(nested, False), orphan)
	assert nested in fake_pool.statvfs_reads


@pytest.mark.unit
def test_a_read_only_branch_root_over_a_writable_nested_disk_makes_the_job_wait(job, fake_pool, grace, board, output, tmp_path, monkeypatch):
	# pin: passes on 8039e4b and now. mergerfs's policies ask the statvfs of the branch's root before they pass over a branch (statvfs of
	# branch.path in its policy code, read in its source, not run), whatever is mounted below it: disk b's root read-only, with a writable disk
	# of its own mounted at the job vault's place on b, is passed over, and its part of a rename stays under the old name while the other
	# disks' parts answer done, a split. So the job waits with b's reason, as for any read-only disk holding part, and goes on once b is
	# writable. b's root was asked
	orphan, b, pool = _vault_on_a_pool_holding(job, fake_pool)
	nested = fake_pool.add_mount(os.path.join(b, job.job_name))
	fake_pool.set_read_only(b)
	# the stand-in answers: b's root read-only, the nested disk writable, asked here
	assert os.statvfs(b).f_flag & os.ST_RDONLY and not os.statvfs(nested).f_flag & os.ST_RDONLY
	fake_pool.statvfs_reads.clear()
	_waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, _read_only_reason(pool, b, job.job_vault),
		lambda: fake_pool.set_read_only(b, False), orphan)
	assert b in fake_pool.statvfs_reads


@pytest.mark.unit
def test_a_disk_turning_read_only_after_the_tree_rename_fails_the_second_flush(job, fake_pool, errseq, monkeypatch):
	# FAILS: the base never asks, so the hand-over's second flush passes and the batch commits. A hook right after the hand-over's tree rename
	# (the newest version's folder renamed to the new version's) makes disk b, holding the job vault's folder, read-only: the second flush
	# (VaultUnit.holding()'s look) fails the attempt with b's reason, nothing committed, skel-<V> kept in staging. b writable again: the next
	# attempt's scan finishes the hand-over and its first batch commits, every version reading right. errseq puts the real
	# sync_vault_filesystems back: isolated_runtime()'s stand-in never asks the flush's pool look
	branches = pool_vault(job, fake_pool)
	base(job)
	before, lists = committed_versions(job), lists_of(job)
	expected = {0: snapshot_tree(job.monitor)}
	events = modify_big(job)
	expected[1] = snapshot_tree(job.monitor)
	hooked = []
	real_rename = os.rename
	def rename(source, target, *args, **kwargs):
		real_rename(source, target, *args, **kwargs)
		source, target = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
		if not hooked and os.path.dirname(source) == os.path.dirname(target) == job.job_vault and all(
				rv.is_version_folder_name(os.path.basename(path)) for path in (source, target)):
			hooked.append(target)
			fake_pool.set_read_only(branches[1])
	monkeypatch.setattr(os, 'rename', rename)
	with pytest.raises(rv.PoolNotReady) as failure:
		backup_events(job, events, **KEPT)
	assert hooked and failure.value.reason == _read_only_reason(job.vault, branches[1], job.job_vault)
	# a cut between the two renames: the tree stands under the new version's name, with no list, and its skeleton waits in staging
	assert lists_of(job) == lists and os.path.isdir(hooked[0])
	assert [name for name in os.listdir(rv.staging_path(job.job_vault)) if name.startswith(rv.SKELETON_PREFIX)]
	assert branches[1] in fake_pool.statvfs_reads
	fake_pool.set_read_only(branches[1], False)
	# FakePool's writes land in the pool's view alone, and the scan renames each disk's part of the skeleton on that disk (spec section 10):
	# the parts go on the disks' own staging, as a real pool keeps them, and those renames are carried to the view
	[skeleton] = [os.path.join(rv.staging_path(job.job_vault), name) for name in os.listdir(rv.staging_path(job.job_vault)) if name.startswith(rv.SKELETON_PREFIX)]
	names = sorted(os.listdir(skeleton))
	skeleton_on_the_disks(skeleton, job.vault, {branches[0]: names[:1], branches[1]: names[1:]})
	on_disks, through = recording_renames(monkeypatch, job.vault, branches, through=True)
	roll_forward(job)
	assert len(on_disks) == 2
	# a roll-forward makes no hand-over, so no skeleton is renamed through the pool: the repair renames each part on its own disk
	assert not [source for source, _ in through if os.path.basename(source).startswith(rv.SKELETON_PREFIX)]
	assert committed_versions(job)[:-1] == before and len(committed_versions(job)) == len(before) + 1
	assert not [name for name in os.listdir(rv.staging_path(job.job_vault)) if name.startswith(rv.SKELETON_PREFIX)]
	assert vault_wrong(job, expected) == []


@pytest.mark.unit
def test_no_branch_modes_waits_for_nothing_by_mode(job, fake_pool, grace, output):
	# [Q75] pin: 0.55.9's behaviour, kept where the modes cannot be read. Disk b holds part of the job vault, is writable by its mount, and has
	# its mode set to RO (the stand-in keeps it, as a mergerfs given the mode at mount may); the pool's control file answers ENODATA for
	# user.mergerfs.branches (a mergerfs that does not give it), so the mode alone cannot be seen: the job does not wait, its scan runs and
	# its batch commits. (The INFO line is the next test's.) The last two assertions hold for the new look only (the base reads no modes and
	# asks no statvfs): it asked the modes' read and b's statvfs
	orphan, b, _ = _vault_on_a_pool_holding(job, fake_pool)
	fake_pool.set_mode(job.vault, b, 'RO')
	fake_pool.set_mode(job.vault, None, None)
	# the stand-ins answer: b writable by its mount, the modes' read ENODATA, asked here
	assert not os.statvfs(b).f_flag & os.ST_RDONLY
	with pytest.raises(OSError) as unread:
		os.getxattr(os.path.join(job.vault, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches')
	assert unread.value.errno == errno.ENODATA
	asked = fake_pool.mode_reads
	fake_pool.statvfs_reads.clear()
	control = _control(job)
	thread = _run_backuper(job, control)
	try:
		wait_for_committed_count(job, 2)
		assert not os.path.lexists(orphan)
		assert 'FAILED: waiting' not in output()
	finally:
		_stop(control, thread)
	assert fake_pool.mode_reads > asked and b in fake_pool.statvfs_reads


@pytest.mark.unit
def test_no_branch_modes_says_so_once(job, fake_pool, grace, monkeypatch, capsys):
	# [Q75] FAILS: the base reads no modes and logs no such line. The pool's control file answers ENODATA for user.mergerfs.branches: the
	# daemon says so in one INFO line for the pool over two batches (every look of the job vault meets it), and history and restore, which read
	# the modes too (vault_pool_warning()) through a command's read-only record, print none and exit 0
	write_rule(job)
	orphan, _, pool = _vault_on_a_pool_holding(job, fake_pool)
	fake_pool.set_mode(job.vault, None, None)
	logger = _InfoLines(rv.tl)
	monkeypatch.setattr(rv, 'tl', logger)
	said = f'Pool {pool} gives no user.mergerfs.branches, so a disk of it set read-only by mode is not seen'
	to_process = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	to_process_flag = threading.Event()
	control = _control(job)
	thread = _run_backuper(job, control, to_process, lock, to_process_flag)
	try:
		wait_for_committed_count(job, 2)
		seed_monitor(job, {'c.txt': 'c'})
		with lock:
			to_process.append(rv.ChangeEvent(time.monotonic(), False, 'create', os.path.join(job.monitor, 'c.txt'), None))
		to_process_flag.set()
		wait_for_committed_count(job, 3)
	finally:
		_stop(control, thread)
	assert [line for line in logger.lines if 'user.mergerfs.branches' in line] == [said]
	read_by_the_daemon = fake_pool.mode_reads
	assert read_by_the_daemon
	# as a command's process has it
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	def command(*argv):
		capsys.readouterr()
		code = rv.run_command(list(argv))
		captured = capsys.readouterr()
		return code, captured.out, captured.err
	code, out, err = command('history', os.path.join(job.monitor, 'c.txt'), '--rule', job.rule_path)
	assert (code, err) == (0, '') and 'user.mergerfs.branches' not in out, out
	restored = os.path.join(os.path.dirname(job.monitor), 'out')
	os.makedirs(restored)
	newest = str(rv.vault_version_number(os.path.basename(committed_versions(job)[-1])))
	code, out, err = command('restore', '--version', newest, os.path.join(job.monitor, 'c.txt'), restored, '--rule', job.rule_path)
	assert (code, err) == (0, '') and 'user.mergerfs.branches' not in out, out
	with open(os.path.join(restored, 'c.txt'), 'rb') as f:
		assert f.read() == b'c'
	assert fake_pool.mode_reads > read_by_the_daemon
	assert [line for line in logger.lines if 'user.mergerfs.branches' in line] == [said]


@pytest.mark.unit
def test_no_branch_modes_still_waits_for_a_read_only_mount(job, fake_pool, grace, board, output, tmp_path, monkeypatch):
	# [Q75] FAILS: the base never asks statvfs. The pool's control file answers ENODATA for user.mergerfs.branches, and disk b, holding part of
	# the job vault, is read-only by its mount (ST_RDONLY): the job waits as in the first test, from the statvfs alone, and goes on once b is
	# writable
	orphan, b, pool = _vault_on_a_pool_holding(job, fake_pool)
	fake_pool.set_mode(job.vault, None, None)
	fake_pool.set_read_only(b)
	_waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, _read_only_reason(pool, b, job.job_vault),
		lambda: fake_pool.set_read_only(b, False), orphan)
	assert b in fake_pool.statvfs_reads and fake_pool.mode_reads


@pytest.mark.unit
def test_a_read_only_ntfs_3g_disk_waits_like_any_other(job, fake_pool, grace, board, output, tmp_path, monkeypatch):
	# pin: passes on 8039e4b, whose look already asked the branch root's statvfs; it fails on 68ffb80 (0.55.9), which never asks whether a
	# disk is read-only. Disk b an NTFS disk through ntfs-3g (a fuseblk line in the mount table), the kind
	# Windows can leave hibernated, which ntfs-3g mounts read-only, holding part of the job vault: it is a disk like any other to the look, and
	# the job waits with the reason every read-only disk gets (its ways out, the hibernation's among them, are in the text the helper pins);
	# writable, the job goes on
	seed_monitor(job, {'a.txt': 'a'})
	_v0(job)
	orphan = write_scan_leftover(job)
	seed_monitor(job, {'b.txt': 'b'})
	_, b = fake_pool.add(job.vault, ['a', 'b'], fstype=['xfs', 'fuseblk'])
	os.makedirs(os.path.join(b, job.job_name))
	fake_pool.set_read_only(b)
	_waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, _read_only_reason(job.vault, b, job.job_vault),
		lambda: fake_pool.set_read_only(b, False), orphan)
	assert b in fake_pool.statvfs_reads


@pytest.mark.unit
@pytest.mark.parametrize('call', ['statvfs', 'lstat'])
def test_a_statvfs_or_lstat_error_is_cannot_be_read(job, fake_pool, grace, board, output, tmp_path, monkeypatch, call):
	# FAILS: the base asks neither. Disk b's statvfs answers EIO ('statvfs'), or b is read-only and the lstat of the job vault's place on it
	# answers EIO ('lstat'): the job waits with the disk's cannot-be-read reason (the look's per-disk text: no error escapes the wait), and goes
	# on once the call answers again and b is writable
	orphan, b, pool = _vault_on_a_pool_holding(job, fake_pool)
	place = os.path.join(b, job.job_name)
	# the call that fails: b's statvfs, or the lstat of the job vault's place on b
	target = b if call == 'statvfs' else place
	failing, failed = [True], []
	real = getattr(os, call)
	def answer(path, *args, **kwargs):
		if failing and not isinstance(path, int) and os.fsdecode(path) == target:
			failed.append(target)
			raise OSError(errno.EIO, os.strerror(errno.EIO), target)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, call, answer)
	if call == 'lstat':
		fake_pool.set_read_only(b)
	def answering():
		failing.clear()
		fake_pool.set_read_only(b, False)
	_waits_with_the_reason_then_commits(job, output, tmp_path, monkeypatch, f'disk {b} of pool {pool} cannot be read: {os.strerror(errno.EIO)}',
		answering, orphan)
	assert failed


@pytest.mark.unit
def test_a_read_only_disk_at_the_committed_placement_is_the_warning(job, fake_pool, monkeypatch, capsys):
	# FAILS: the base's flush at the change list's placement asks no disk whether it is read-only: no line. Disk b, holding the job vault's
	# folder, made read-only just as the placement's flush (fsync_vault_folder(committed=True)) runs: the version is committed, as it was before
	# that flush, and one WARNING names b as for a disk the flush could not reach
	branches = pool_vault(job, fake_pool)
	base(job)
	before = committed_versions(job)
	events = modify_big(job)
	real_flush, armed = rv.fsync_vault_folder, []
	def flushing(job_vault, *args, committed=False, **kwargs):
		if committed and not armed:
			armed.append(job_vault)
			fake_pool.set_read_only(branches[1])
		return real_flush(job_vault, *args, committed=committed, **kwargs)
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushing)
	capsys.readouterr()
	backup_events(job, events, **KEPT)
	text = capsys.readouterr().out
	assert armed == [job.job_vault] and len(committed_versions(job)) == len(before) + 1
	placed, = [name for name in lists_of(job) if name.startswith(os.path.basename(committed_versions(job)[-1]) + '--')]
	warnings = [line for line in text.splitlines() if 'Could not sync the folder of' in line]
	assert len(warnings) == 1 and warnings[0].endswith(f'Could not sync the folder of {os.path.join(job.job_vault, placed)} to disk: '
		f'{_read_only_reason(job.vault, branches[1], job.job_vault)}'), warnings
	assert branches[1] in fake_pool.statvfs_reads


@pytest.mark.unit
def test_a_guard_built_with_vault_asks_the_vaults_look_for_its_path_alone(fake_pool, tmp_path, monkeypatch):
	# FAILS: the base's PoolGuard takes no vault. A guard of a batch, its job vault spelled vault//job and its monitored folder on a pool of its
	# own, built with vault=vault/job: each look of the job vault, at its start and at each check, asks with vault=True, whatever the spelling,
	# and each of the monitored folder's without. Disk n of the monitored pool read-only by its mount and its mode, holding the monitored tree:
	# no problem. Disk b of the vault's pool, holding part of the job vault, read-only: the guard's problem names it
	vault_root, monitor = str(tmp_path / 'vault'), str(tmp_path / 'monitor')
	_, b = fake_pool.add(vault_root, ['a', 'b'])
	_, n = fake_pool.add(monitor, ['m', 'n'])
	job_vault = os.path.join(vault_root, 'job')
	os.makedirs(job_vault)
	os.makedirs(os.path.join(b, 'job'))
	asked = []
	real_state = rv.pool_state
	def pool_state(path, *args, **kwargs):
		asked.append((path, kwargs.get('vault', False)))
		return real_state(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'pool_state', pool_state)
	guard = rv.PoolGuard([vault_root + '//job', monitor], vault=vault_root + '/job')
	assert asked == [(job_vault, True), (monitor, False)]
	assert guard.problem() is None
	fake_pool.set_read_only(n)
	fake_pool.set_mode(monitor, n, 'RO')
	assert guard.problem() is None
	fake_pool.set_read_only(b)
	assert guard.problem() == _read_only_reason(vault_root, b, job_vault)
	assert asked[2:] == [(job_vault, True), (monitor, False)] * 2 + [(job_vault, True)]
	assert b in fake_pool.statvfs_reads and not _statvfs_reads_at(fake_pool, n)


@pytest.mark.unit
def test_a_mode_path_through_a_link_matches_its_branch(fake_pool, tmp_path):
	# FAILS: the base has no read_only_branches(), and its look reads no mode. mergerfs lists a branch as it was given, here through a link to
	# its folder, in user.mergerfs.srcmounts and in user.mergerfs.branches alike: the modes' paths are resolved as the branch list's are, so a
	# mode RO given through the link names disk b, and the vault's look names b as read-only
	disk_b = fake_pool.named('b')
	os.makedirs(disk_b)
	os.makedirs(tmp_path / 'links')
	link = str(tmp_path / 'links' / 'b')
	os.symlink(disk_b, link)
	pool = str(tmp_path / 'pool')
	_, b = fake_pool.add(pool, ['a', link])
	assert b == os.path.realpath(disk_b) != link
	job_vault = os.path.join(pool, 'job')
	os.makedirs(job_vault)
	os.makedirs(os.path.join(b, 'job'))
	fake_pool.set_mode(pool, link, 'RO')
	assert os.getxattr(os.path.join(pool, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.branches').decode() == f'{fake_pool.named("a")}=RW:{link}=RO'
	assert rv.read_only_branches(pool) == (b,)
	assert rv.pool_problem(job_vault, vault=True) == _read_only_reason(pool, b, job_vault)


@pytest.mark.unit
@pytest.mark.parametrize('how', ['mount', 'mode'])
def test_history_and_restore_name_a_read_only_disk_and_exit_1(job, fake_pool, tmp_path, monkeypatch, capsys, how):
	# FAILS: on 8039e4b the warning is in the daemon's voice, "waiting for it to be writable" and a way out that hides the disk's part from
	# a restore; on 86274b6 the commands warn of no read-only disk and exit 0. Disk b of the vault's pool, holding part of the job vault, read-only by
	# its mount or by its mode: history and a file restore each warn once on stderr, in the commands' voice (what was seen, and what a read
	# shows: a hand-over split by it returns the previous version short, and a restore holds no backup lock; they wait for nothing, so not the
	# daemon's "waiting for it to be writable"), the vault maybe incomplete, and exit 1, as for a missing disk; the restore still restores
	write_rule(job)
	fake_pool.add(job.vault, ['a', 'b'])
	b = fake_pool.branch_path('b')
	os.makedirs(os.path.join(b, job.job_name))
	seed_monitor(job, {'keep': 'k0'})
	_v0(job)
	_make_read_only(fake_pool, job.vault, b, how)
	# as a command's process has it
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	warning = f'Warning: {_read_only_seen(job.vault, b, job.job_vault)}: {job.job_vault} may be incomplete'
	def command(*argv):
		capsys.readouterr()
		code = rv.run_command(list(argv))
		captured = capsys.readouterr()
		return code, captured.out, captured.err
	fake_pool.statvfs_reads.clear()
	code, out, err = command('history', os.path.join(job.monitor, 'keep'), '--rule', job.rule_path)
	assert 'V0' in out and err == warning + '\n' and code == 1, (code, out, err)
	assert 'waiting for it to be writable' not in err
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command('restore', '--version', '0', os.path.join(job.monitor, 'keep'), str(dest), '--rule', job.rule_path)
	assert err.count(warning) == 1 and code == 1, (code, out, err)
	with open(dest / 'keep', 'rb') as f:
		assert f.read() == b'k0'
	# the stand-ins were reached: the modes' read, and b's statvfs where its mount is what made it read-only (a mode RO is seen first, as the
	# look asks the mode before the statvfs)
	assert fake_pool.mode_reads and (how == 'mode' or b in fake_pool.statvfs_reads)


# ---- spec §12, part 2 (round 0.56): on a pool, a look after each folder rename. mergerfs answers a rename done once one disk renamed its
# part, and a disk that did not (set read-only since the vault's last look, or refusing the name, as an NTFS disk does: VM P1) keeps its
# part under the old name, with no error. The stand-in rename below moves the folder, then puts its first entry back under the old name in
# a folder of its own: one disk's part renamed, the other's left behind (VM P1's shape)


def _splitting_rename(monkeypatch, splits):
	'''
	os.rename stood in for, wrapping the function current: a rename for which splits(source, target) holds, both made absolute, moves the
	folder, then its first entry by name back under the old name, in a folder made there, as a disk of a pool that refused its part keeps it;
	every other rename goes through. The (source, target) of each rename split, as given: a list.
	'''
	real = os.rename
	split = []
	def rename(source, target, *args, **kwargs):
		real(source, target, *args, **kwargs)
		source, target = os.fsdecode(source), os.fsdecode(target)
		if splits(os.path.abspath(source), os.path.abspath(target)):
			split.append((source, target))
			os.mkdir(source)
			first = sorted(os.listdir(target))[0]
			real(os.path.join(target, first), os.path.join(source, first))
	monkeypatch.setattr(os, 'rename', rename)
	return split


def _folder_on_a_pool(job, fake_pool):
	'''V0 of job on a fake pool of disks a and b, holding d/a.txt, d/b.txt and top.txt: (V0's folder, {0: what V0 must read as}).'''
	pool_vault(job, fake_pool)
	for rel in ('d/a.txt', 'd/b.txt', 'top.txt'):
		put_text(job.monitor, rel, rel)
	run_backup(job, **KEPT)
	return committed_versions(job)[-1], {0: snapshot_tree(job.monitor)}


@pytest.mark.unit
def test_a_record_whose_folder_rename_leaves_a_part_fails_and_puts_the_link_back(job, fake_pool, monkeypatch):
	# FAILS: the base looks at nothing after exchange_in()'s second rename, so the batch commits with the version before short of d/a.txt
	# (the part left in staging, which the next scan removes), silently. On the pool a change in d records d in the version before
	# (unfold()): its folder, built in staging, is renamed onto the version before's d, and the stand-in leaves part of it (a.txt) under the
	# staged name. The look finds it: what moved goes to staging under a name of its own, the forward link is renamed back to d, and the
	# attempt fails with the line naming both; the next attempt commits, and every version reads right. From round 0.56.2 (spec section 10)
	# the folder is first renamed onto d inside staging, which the stand-in lets through: the staged name is then <staging>/<6 hex>/d, and
	# staging holds that folder of its own and what moved
	# (final review, c18-1: the renames of the link into staging and back bump the previous version's folder, which the undo now gives back
	# at once, where it read the bumped time until the next attempt's scan did: asserted right after the failure)
	previous, expected = _folder_on_a_pool(job, fake_pool)
	put_text(job.monitor, 'd/a.txt', 'a1')
	expected[1] = snapshot_tree(job.monitor)
	staging = os.path.abspath(rv.staging_path(job.job_vault))
	kept = os.path.abspath(os.path.join(previous, 'd'))
	before = os.lstat(previous).st_mtime_ns
	with monkeypatch.context() as stand_in:
		# exchange_in()'s second rename, the folder from staging onto d, from round 0.56.2 from its folder of its own there (<staging>/<6 hex>/d,
		# spec section 10): the first such, as the undo renames the link back onto d too
		split = _splitting_rename(stand_in, lambda source, target: target == kept and staging in (os.path.dirname(source),
			os.path.dirname(os.path.dirname(source))) and not split)
		with pytest.raises(rv.JobFailure) as failure:
			backup_events(job, [(False, 'modify', 'd/a.txt', None)], **KEPT)
	assert len(split) == 1
	holder, onto = split[0]
	assert failure.value.reason == (f'a disk of the pool left part of {holder} behind when it was renamed onto {onto} (a disk read-only, or '
		'refusing the name): the version before is put back as it was, and the next attempt records d again')
	# the forward link is back at d; the part left behind and what moved are in staging, the next scan's leftovers
	assert os.readlink(kept) == rv.forward_text('d', os.path.basename(tree_of(job)))
	assert os.listdir(holder) == ['a.txt'] and len(os.listdir(staging)) == 2
	assert os.lstat(previous).st_mtime_ns == before
	roll_forward(job)
	assert len(committed_versions(job)) == 2
	assert vault_wrong(job, expected) == []


@pytest.mark.unit
def test_a_second_rename_that_raises_puts_the_link_back(job, fake_pool, monkeypatch):
	# FAILS: on the base the forward link stays in staging, d missing from the version before until the next scan's put-back. On the pool a
	# change in d records d by exchange_in()'s two renames; a stand-in takes the first (the forward link into staging) and refuses the second
	# (the folder onto d) with EINVAL, as a disk refusing the name does (spec §4): the link is renamed back to d at once and the error
	# re-raised, in unfold()'s line (the raw one; spec §4's plain line is a later change's), so the version before holds d again, as its forward
	# link, right after the failed attempt (asserted there: its text and times); the whole read, the suite's ground truth, is after the roll-forward;
	# the next attempt commits. From round 0.56.2 (spec section 10) the folder is first renamed onto d inside staging, which the stand-in lets
	# through, so the refused rename's source is <staging>/<6 hex>/d
	# (final review, c18-1: the undo also gives the previous version's folder its times back at once, asserted right after the failure)
	previous, expected = _folder_on_a_pool(job, fake_pool)
	put_text(job.monitor, 'd/a.txt', 'a1')
	expected[1] = snapshot_tree(job.monitor)
	staging = os.path.abspath(rv.staging_path(job.job_vault))
	kept = os.path.abspath(os.path.join(previous, 'd'))
	before = os.lstat(previous).st_mtime_ns
	real = os.rename
	refused = []
	def rename(source, target, *args, **kwargs):
		# the folder from staging onto d, from round 0.56.2 from its folder of its own there (<staging>/<6 hex>/d, spec section 10)
		source_path = os.path.abspath(os.fsdecode(source))
		if not refused and os.path.abspath(os.fsdecode(target)) == kept and staging in (os.path.dirname(source_path), os.path.dirname(os.path.dirname(source_path))):
			refused.append(OSError(errno.EINVAL, os.strerror(errno.EINVAL), source, None, target))
			raise refused[0]
		return real(source, target, *args, **kwargs)
	with monkeypatch.context() as stand_in:
		stand_in.setattr(os, 'rename', rename)
		with pytest.raises(rv.JobFailure) as failure:
			backup_events(job, [(False, 'modify', 'd/a.txt', None)], **KEPT)
	assert len(refused) == 1
	assert failure.value.reason == f'recording d in {previous} failed: {refused[0]}'
	assert os.readlink(kept) == rv.forward_text('d', os.path.basename(tree_of(job)))
	assert os.lstat(previous).st_mtime_ns == before
	roll_forward(job)
	assert len(committed_versions(job)) == 2
	assert vault_wrong(job, expected) == []


@pytest.mark.unit
def test_a_folder_move_that_leaves_a_part_fails_and_is_redone(job, fake_pool, monkeypatch):
	# FAILS: the base looks at nothing after a move's rename, so the batch goes on with part of d left under its old name in the tree. On the
	# pool d is moved to e (mv d e): the replay's move renames the tree's d to e by the rels it reads, which never end in / (TreeWriter.rename()
	# decides by the kind it read), and the stand-in leaves part of d (a.txt) under d. The look finds it: the attempt fails with the line
	# naming both; the next attempt's roll-forward and full comparison redo the move, and every version reads right (the version before
	# holds d, recorded before the rename)
	previous, expected = _folder_on_a_pool(job, fake_pool)
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e'))
	expected[1] = snapshot_tree(job.monitor)
	def the_move(source, target):
		# the tree's d to the tree's e, not a rename of the version before's
		return (os.path.basename(source), os.path.basename(target)) == ('d', 'e') and os.path.dirname(source) == os.path.dirname(target) != previous
	with monkeypatch.context() as stand_in:
		split = _splitting_rename(stand_in, the_move)
		with pytest.raises(rv.JobFailure) as failure:
			backup_events(job, [(True, 'move', 'e', 'd')], **KEPT)
	assert len(split) == 1
	source, target = split[0]
	assert os.path.dirname(source) == tree_of(job)
	assert failure.value.reason == f'a disk of the pool left part of {source} behind when it was moved to {target}; the next attempt compares it again'
	roll_forward(job)
	assert len(committed_versions(job)) == 2
	assert vault_wrong(job, expected) == []


@pytest.mark.unit
def test_a_prune_rename_that_leaves_a_part_keeps_the_list(job, fake_pool, monkeypatch):
	# FAILS: on bbb48ff (round 0.56.2's Task 6's parent, 0.56.1's behaviour here) at the assert on the refusal's reason (run in the container:
	# its text ends 'and the next prune removes it again', where this expects '... the next attempt goes on, or names what is next'), before
	# the next scan: that scan would remove the staged name as any leftover, and V0 stays listed, short, until the next prune removes it.
	# It was first written against a base that looked at nothing after the prune's rename (0.55.9,
	# round 0.56's base), which removed what reached staging, then V0's change list, leaving part of V0 under its name with no list. On the pool, three
	# versions; the prune of V0 renames its folder into staging, and the stand-in leaves part of it under V0's name. The look finds it: a
	# JobFailure before any removal, V0's change list kept. From round 0.56.2 (spec section 4) the next scan finishes that prune, the name it
	# staged V0's moved part under holding V0's folder name: V0 gone with its list, staging empty, and every version left reads right
	previous, expected = _folder_on_a_pool(job, fake_pool)
	for number, rel in ((1, 'top.txt'), (2, 'd/a.txt')):
		put_text(job.monitor, rel, f'{rel} {number}')
		backup_events(job, [(False, 'modify', rel, None)], **KEPT)
		expected[number] = snapshot_tree(job.monitor)
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	v0 = info[0]
	assert os.path.abspath(v0.path) == os.path.abspath(previous)
	listed = lists_of(job)
	with monkeypatch.context() as stand_in:
		split = _splitting_rename(stand_in, lambda source, target: source == os.path.abspath(v0.path))
		with pytest.raises(rv.JobFailure) as failure:
			rv.prune_tree_version(info, job.job_name)
	assert len(split) == 1
	assert failure.value.reason == (f'a disk of the pool left part of {v0.path} behind when it was renamed into staging; its change list stays, and '
		'the next attempt goes on, or names what is next')
	assert os.path.isdir(v0.path) and lists_of(job) == listed and list(info) == [0, 1, 2]
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	assert list(info) == [1, 2] and os.listdir(rv.staging_path(job.job_vault)) == []
	assert not os.path.lexists(v0.path) and len(lists_of(job)) == 2
	del expected[0]
	assert vault_wrong(job, expected) == []


@pytest.mark.unit
def test_no_look_after_a_rename_off_a_pool(job, monkeypatch):
	# pin (the base has no look, and none runs off a pool now): off a pool, on a vault with no RENAME_EXCHANGE, whose writer takes two renames
	# as on a pool (the look must not follow two_renames, which such a vault sets too), one batch prunes the oldest version (prune_version()),
	# records d by exchange_in()'s two renames (a change in d) and moves the folder f to g (TreeWriter.rename()): a counting os.lstat sees no
	# lstat of a renamed folder's old name made after its rename inside the call that renamed it. Each of the three renamed a folder (the
	# count was in their path)
	no_exchange(monkeypatch)
	for rel in ('d/a.txt', 'f/x.txt', 'top.txt'):
		put_text(job.monitor, rel, rel)
	run_backup(job, **KEPT)
	put_text(job.monitor, 'top.txt', 'top 1')
	backup_events(job, [(False, 'modify', 'top.txt', None)], **KEPT)
	put_text(job.monitor, 'd/a.txt', 'a 2')
	os.rename(os.path.join(job.monitor, 'f'), os.path.join(job.monitor, 'g'))
	functions = {rv.TreeWriter.exchange_in.__code__: 'exchange_in', rv.TreeWriter.rename.__code__: 'rename', rv.prune_version.__code__: 'prune_version'}
	real_rename, real_lstat = os.rename, os.lstat
	# {the frame of a call of one of the functions: the old names of the folders it renamed so far}, and each lstat of one of them made after
	renamed, looked, asked = {}, [], set()
	def caller(frame):
		while frame is not None and frame.f_code not in functions:
			frame = frame.f_back
		return frame
	def rename(source, target, *args, **kwargs):
		real_rename(source, target, *args, **kwargs)
		frame = caller(sys._getframe(1))
		# by the real lstat: os.path.islink() would go through the counting one, with the function that renamed still on the stack, and fill asked
		# from this probe alone (the wave's re-review, t12 F2)
		if frame is not None and stat.S_ISDIR(real_lstat(target).st_mode):
			renamed.setdefault(frame, set()).add(os.fsdecode(source))
	def lstat(path, *args, **kwargs):
		frame = caller(sys._getframe(1))
		if frame is not None:
			asked.add(functions[frame.f_code])
		if frame is not None and not isinstance(path, int) and os.fsdecode(path) in renamed.get(frame, ()):
			looked.append((functions[frame.f_code], os.fsdecode(path)))
		return real_lstat(path, *args, **kwargs)
	with monkeypatch.context() as counting:
		counting.setattr(os, 'rename', rename)
		counting.setattr(os, 'lstat', lstat)
		backup_events(job, [(False, 'modify', 'd/a.txt', None), (True, 'move', 'g', 'f')], keep_n_versions=2)
	assert {functions[frame.f_code] for frame in renamed} == {'exchange_in', 'prune_version', 'rename'}, renamed
	renamed.clear()
	# the counting lstat was reached from inside these functions (by code of theirs, not by this test's probe), so its silence about a renamed
	# folder's old name means something. Not every one of the three makes an lstat off a pool (run: exchange_in() and rename() do, prune_version() makes none), so
	# only that something was asked is pinned
	assert asked, 'no lstat was made inside the three functions'
	assert looked == []
	assert len(committed_versions(job)) == 2
