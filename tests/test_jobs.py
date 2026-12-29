import errno
import os
import re
import sys
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
import signal
from tests.harness import seed_monitor, wait_until, committed_versions, create_job, rule_row, run_backup, write_rule, wait_for_committed_count, write_fstab
from tests.test_log_text import alerting_lines


def _run_backuper(paths, job, startup=None, to_process=None, to_process_flag=None, **options):
	to_process = rv.ChangeEventQueue(paths.monitor) if to_process is None else to_process
	flag = threading.Event()
	flag.set()
	thread = threading.Thread(target=rv.backuper, args=(paths.job_name, to_process, threading.Lock(), paths.monitor,
		paths.vault, 'N/A', threading.Event() if to_process_flag is None else to_process_flag, flag), kwargs=dict(startup=startup, job=job, **options), daemon=True)
	thread.start()
	return thread, to_process


@pytest.mark.unit
def test_job_control_first_failure_wins():
	job = rv.JobControl('j')
	job.start_attempt()
	assert job.should_run()
	job.fail('disk gone')
	job.fail('second', permanent=True)
	assert not job.should_run() and job.failure.reason == 'disk gone' and not job.failure.permanent
	job.start_attempt()
	assert job.should_run() and job.failure is None


@pytest.mark.unit
def test_a_lost_root_noted_stays_across_attempts_until_the_backuper_clears_it():
	# FAILS: C-n's note (spec 14, C-q2): rv.JobControl has no note_lost_root(), lost_roots() or clear_lost_roots() on 1ef4a0b; on 26e1b43 and
	# 682ebb3 it has them, but clear_lost_roots(seen) takes the count its caller saw, so the bare clear fails with a TypeError. Each lost root
	# noted counts, a new attempt keeps them (the note is the job's, across its attempts), and the backuper's clear, once its batch has stored
	# the void, takes them all. That the void is stored, as the matched key's 0 (the stored key, not this count), is pinned by the batch tests in
	# test_inotify.py
	job = rv.JobControl('j')
	assert job.lost_roots() == 0
	job.note_lost_root()
	job.note_lost_root()
	assert job.lost_roots() == 2
	job.start_attempt()
	assert job.lost_roots() == 2
	job.clear_lost_roots()
	assert job.lost_roots() == 0


@pytest.mark.unit
def test_the_monitored_pools_problem_is_that_of_its_own_pool_against_the_guards_start(tmp_path, monkeypatch):
	# FAILS: C-n at a pool's problem (Task 10's fix round 2): rv.monitored_pool_problem() is new. It asks pool_problem() of the monitored folder
	# alone, against the state the batch's guard took of its pool, whatever path's problem failed the batch; None off a pool or with no guard
	vault, monitor = str(tmp_path / 'vault'), str(tmp_path / 'monitor')
	guard = rv.PoolGuard([vault, monitor])
	monitored_pool = rv.PoolState('/pool/m', (), None, ('2',))
	# off a pool here: each stands in as held on a pool of its own, whose looks answer as problems says
	guard.states = [(vault, rv.PoolState('/pool/v', (), None, ('1',))), (monitor, monitored_pool)]
	problems, asked = {vault: 'disk /d of pool /pool/v is not mounted'}, []
	def pool_problem(path, since, mount_table=None, fstab=None):
		asked.append((path, since))
		return problems.get(path)
	monkeypatch.setattr(rv, 'pool_problem', pool_problem)
	assert rv.monitored_pool_problem(guard, monitor) is None and asked == [(monitor, monitored_pool)]
	problems[monitor] = 'pool /pool/m was mounted again during this step'
	assert rv.monitored_pool_problem(guard, monitor + '/') == problems[monitor]
	guard.states = guard.states[:1]
	assert rv.monitored_pool_problem(guard, monitor) is None and rv.monitored_pool_problem(None, monitor) is None and len(asked) == 2


@pytest.mark.unit
def test_marker_helpers_exact_text(capsys):
	assert rv.job_log('j', 'STOPPED: bad pattern') == 'reverberator job j STOPPED: bad pattern'
	assert rv.daemon_error_log('every job is stopped') == 'reverberator EXITING with error: every job is stopped'


@pytest.mark.unit
def test_backuper_failure_stops_only_its_job_and_saves_nothing(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	queue = rv.ChangeEventQueue(job.monitor)
	entries = []
	queued = threading.Event()
	def broken(*args, **kwargs):
		entries.append(len(args[0]))
		if len(entries) == 1:
			# the first batch, the whole tree's comparison (no entries), commits; a change queued meanwhile is the next batch's entry
			queue.append(rv.ChangeEvent(1.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None))
			queued.set()
			return rv.VaultInfo({}, 0, 0), None, True
		raise OSError(5, 'Input/output error')
	monkeypatch.setattr(rv, 'do_backup', broken)
	thread, queue = _run_backuper(job, control, to_process=queue, to_process_flag=queued)
	thread.join(timeout=5)
	assert not thread.is_alive() and rv.GREEN_LIGHT.is_set()
	assert 'Input/output error' in control.failure.reason and not control.failure.permanent
	# the batch that failed held one entry, and it is not handed back: the job's next attempt compares the whole tree first
	assert entries == [0, 1]
	assert len(queue) == 0
	assert not os.path.exists(os.path.join(job.job_vault, rv.PENDING_TRANSACTIONS_FILE_NAME))


@pytest.mark.unit
def test_a_rename_that_the_vault_refuses_across_its_disks_is_said_in_one_line(job, poll_fast, monkeypatch, capsys):
	# a pool set to keep paths during a backup: a copy made in staging cannot be renamed into a folder that its disk lacks
	seed_monitor(job, {'a.txt': 'a'})
	replace = os.replace
	def refused(source, dest, *args, **kwargs):
		if rv.STAGING_NAME in os.fspath(source):
			raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), source, None, dest)
		return replace(source, dest, *args, **kwargs)
	monkeypatch.setattr(os, 'replace', refused)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread, _ = _run_backuper(job, control)
	thread.join(timeout=10)
	assert not thread.is_alive()
	out = capsys.readouterr()
	assert f'Job failed: the vault refuses a rename across its disks: [Errno 18] Invalid cross-device link' in out.out + out.err and 'Traceback' not in out.out + out.err


@pytest.mark.unit
def test_watcher_failure_stops_only_its_job(job, poll_fast, monkeypatch):
	monkeypatch.setattr(rv, 'watchFolder', lambda *a, **k: rv.WATCH_RESULT_INIT_FAILED)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	assert rv.watcher(flag, job.monitor, rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(),
		rv.inotify_resource_manager(), job=control) is False
	assert rv.GREEN_LIGHT.is_set() and control.failure is not None


@pytest.mark.unit
def test_startup_failures_classified(job):
	missing = rv.JobStartup(job.job_name, job.monitor, os.path.join(job.root, 'missing'))
	assert missing.load(None) is False and missing.permanent is False
	bad = os.path.join(job.root, 'bad')
	open(bad, 'w').write('[z-a]\n')
	bad_startup = rv.JobStartup(job.job_name, job.monitor, bad)
	assert bad_startup.load(None) is False and bad_startup.permanent is True
	refused = rv.JobStartup(job.job_name, job.monitor)
	assert refused.load('recorded') is False and refused.permanent is True


@pytest.mark.unit
def test_backuper_reports_permanent_startup_failure(job, poll_fast):
	bad = os.path.join(job.root, 'bad')
	open(bad, 'w').write('[z-a]\n')
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread, _ = _run_backuper(job, control, startup=rv.JobStartup(job.job_name, job.monitor, bad))
	thread.join(timeout=5)
	assert control.failure.permanent and rv.GREEN_LIGHT.is_set()


@pytest.mark.unit
def test_a_file_deleted_while_the_manifest_is_lost_is_gone_from_the_attempts_first_version(job, poll_fast):
	# pin: the reachable outcome of a tracked delete over a lost manifest: the manifest is lost (removed from outside) and b.txt deleted between
	# two attempts. The start's first batch, the whole tree's comparison, lists the tree into a manifest again and finds b.txt gone: the
	# new version holds a.txt and not b.txt, and the version before still holds both
	from tests.test_vault_units import lose_the_manifest
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	v0 = run_backup(job)[0]
	lose_the_manifest(job)
	os.remove(os.path.join(job.monitor, 'b.txt'))
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread, _ = _run_backuper(job, control)
	versions = wait_for_committed_count(job, 2, timeout=10)
	control.fail('the test is over')
	thread.join(timeout=5)
	assert not thread.is_alive()
	assert os.path.isfile(os.path.join(versions[-1], 'a.txt')) and not os.path.lexists(os.path.join(versions[-1], 'b.txt'))
	assert os.path.isfile(os.path.join(v0, 'a.txt')) and os.path.isfile(os.path.join(v0, 'b.txt'))


@pytest.mark.unit
def test_backuper_marks_committed_and_stops_with_its_job(job, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread, _ = _run_backuper(job, control)
	assert control.committed.wait(10)
	control.fail('watcher failed')
	thread.join(timeout=5)
	assert not thread.is_alive() and rv.GREEN_LIGHT.is_set() and len(committed_versions(job)) == 1


@pytest.mark.unit
def test_watch_folder_stops_with_its_job(monkeypatch, poll_fast, tmp_path):
	reads = []
	class FakeINotify:
		def __enter__(self):
			return self
		def __exit__(self, *args):
			return False
		def read(self, timeout=None):
			reads.append(timeout)
			time.sleep(timeout / 1000)
			return []
	monkeypatch.setattr(rv.inotify_simple, 'INotify', FakeINotify)
	monkeypatch.setattr(rv, 'initializeFolderWatchers', lambda inotify, path, watches, *args, **kwargs: watches.setdefault(42, path) and 42)
	control = rv.JobControl('j')
	control.start_attempt()
	result = []
	# a folder that is there: the watcher records the folder its root watch is set on before the (stubbed) walk
	monitor = str(tmp_path)
	thread = threading.Thread(target=lambda: result.append(rv.watchFolder(monitor, rv.ChangeEventQueue(monitor),
		threading.Lock(), threading.Event(), rv.inotify_resource_manager(), job=control)), daemon=True)
	thread.start()
	# its loop runs before the job fails
	wait_until(lambda: reads, timeout=5, message='the watcher never read')
	control.fail('backuper failed')
	thread.join(timeout=2)
	assert not thread.is_alive() and result == [rv.WATCH_RESULT_OK] and rv.GREEN_LIGHT.is_set()


def _attempts(script):
	'''start_attempt that runs one scripted outcome per attempt: ('fail', reason, permanent) or ('commit_then_fail', reason).'''
	calls = []
	def start_attempt(job, attempt):
		outcome = script[min(attempt - 1, len(script) - 1)]
		calls.append(attempt)
		def body():
			if outcome[0] == 'commit_then_fail':
				job.mark_committed()
			job.fail(outcome[1], permanent=outcome[2] if len(outcome) > 2 else False)
		thread = threading.Thread(target=body, name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	return start_attempt, calls


@pytest.mark.unit
def test_run_job_retries_with_backoff_then_stops(monkeypatch, poll_fast, capsys):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	start_attempt, calls = _attempts([('fail', 'disk gone'), ('fail', 'disk gone'), ('fail', 'bad pattern', True)])
	assert rv.run_job(rv.JobControl('j'), start_attempt) == 'stopped'
	assert calls == [1, 2, 3]
	out = capsys.readouterr()
	text = out.out + out.err
	assert text.count('reverberator job j FAILED: disk gone; retrying in') == 2
	assert 'reverberator job j STOPPED: bad pattern' in text


@pytest.mark.unit
def test_run_job_logs_recovered(monkeypatch, poll_fast, capsys):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	start_attempt, _ = _attempts([('fail', 'disk gone'), ('commit_then_fail', 'x', True)])
	rv.run_job(rv.JobControl('j'), start_attempt)
	out = capsys.readouterr()
	assert 'reverberator job j RECOVERED after 1 failed attempts' in out.out + out.err


@pytest.mark.unit
def test_run_job_backoff_resets_only_after_a_clean_hour(monkeypatch, poll_fast):
	now = [0.0]
	delays = []
	monkeypatch.setattr(rv, 'job_retry_delay', lambda failures: delays.append(failures) or 0.0)
	durations = iter([10, 10, 3600, 10, 0])
	def start_attempt(job, attempt):
		now[0] += next(durations)
		if attempt == 5:
			job.fail('done', permanent=True)
		else:
			job.fail('flap')
		return []
	rv.run_job(rv.JobControl('j'), start_attempt, clock=lambda: now[0])
	assert delays == [1, 2, 1, 2]


@pytest.mark.unit
def test_run_job_delay_is_interruptible(monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 3600)
	started = threading.Event()
	def start_attempt(job, attempt):
		job.fail('disk gone')
		started.set()
		return []
	result = []
	thread = threading.Thread(target=lambda: result.append(rv.run_job(rv.JobControl('j'), start_attempt)), daemon=True)
	thread.start()
	assert started.wait(2)
	rv.GREEN_LIGHT.clear()
	thread.join(timeout=2)
	rv.GREEN_LIGHT.set()
	assert result == ['exit']


@pytest.mark.unit
def test_run_job_counts_a_thread_that_ends_on_its_own_as_a_failure(monkeypatch, poll_fast, capsys):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	def start_attempt(job, attempt):
		if attempt == 2:
			job.fail('done', permanent=True)
			return []
		thread = threading.Thread(target=lambda: None, name='j watcher', daemon=True)
		thread.start()
		return [thread]
	assert rv.run_job(rv.JobControl('j'), start_attempt) == 'stopped'
	out = capsys.readouterr()
	assert 'reverberator job j FAILED: j watcher exited unexpectedly; retrying in' in out.out + out.err


@pytest.mark.unit
def test_run_job_starts_an_attempt_only_after_the_last_one_ended(monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	threads = []
	alive_at_start = []
	def start_attempt(job, attempt):
		alive_at_start.append([thread.is_alive() for thread in threads])
		if attempt == 3:
			job.fail('done', permanent=True)
			return []
		def lingering():
			# fails the job, then takes a while to wind down, like a backuper finishing its copies
			job.fail('disk gone')
			time.sleep(0.3)
		thread = threading.Thread(target=lingering, name='j backuper', daemon=True)
		threads.append(thread)
		thread.start()
		return [thread]
	assert rv.run_job(rv.JobControl('j'), start_attempt) == 'stopped'
	assert alive_at_start == [[], [False], [False, False]]


def _run_job_in_thread(control, start_attempt):
	result = []
	thread = threading.Thread(target=lambda: result.append(rv.run_job(control, start_attempt)), daemon=True)
	thread.start()
	return thread, result


@pytest.mark.unit
def test_run_job_stopped_in_its_retry_delay_exits_and_saves_nothing(job, monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 3600)
	failed = threading.Event()
	def start_attempt(control, attempt):
		control.fail('disk gone')
		failed.set()
		return []
	thread, result = _run_job_in_thread(rv.JobControl(job.job_name), start_attempt)
	assert failed.wait(2)
	rv.GREEN_LIGHT.clear()
	thread.join(timeout=5)
	rv.GREEN_LIGHT.set()
	# the next start compares the whole tree, which covers whatever the failed job had queued
	assert result == ['exit']
	assert not os.path.exists(os.path.join(job.job_vault, rv.PENDING_TRANSACTIONS_FILE_NAME))


@pytest.mark.unit
def test_apply_job_timing_from_env(monkeypatch):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', rv.JOB_RETRY_FIRST_SECONDS)
	monkeypatch.setattr(rv, 'JOB_RETRY_MAX_SECONDS', rv.JOB_RETRY_MAX_SECONDS)
	monkeypatch.setenv('REVERB_JOB_RETRY_FIRST_SECONDS', '0.5')
	monkeypatch.setenv('REVERB_JOB_RETRY_MAX_SECONDS', '2')
	rv.apply_job_timing_from_env()
	assert (rv.JOB_RETRY_FIRST_SECONDS, rv.JOB_RETRY_MAX_SECONDS) == (0.5, 2.0)
	assert [rv.job_retry_delay(n) for n in (1, 2, 3, 4)] == [0.5, 1.0, 2.0, 2.0]
	for invalid in ('soon', '0', '-1', 'inf', 'nan', ''):
		monkeypatch.setenv('REVERB_JOB_RETRY_FIRST_SECONDS', invalid)
		monkeypatch.delenv('REVERB_JOB_RETRY_MAX_SECONDS')
		rv.apply_job_timing_from_env()
		assert (rv.JOB_RETRY_FIRST_SECONDS, rv.JOB_RETRY_MAX_SECONDS) == (60, 3600), invalid
		monkeypatch.setenv('REVERB_JOB_RETRY_MAX_SECONDS', '2')


@pytest.mark.unit
def test_job_retry_delay_survives_months_of_failures(monkeypatch):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.5)
	assert rv.job_retry_delay(5000) == rv.JOB_RETRY_MAX_SECONDS


@pytest.mark.unit
@pytest.mark.parametrize('ending', ['job stops', 'root watch fails', 'read raises'])
def test_watch_folder_gives_back_its_inotify_counts(tmp_path, monkeypatch, poll_fast, ending):
	monitor = str(tmp_path / 'monitor')
	for rel in ('d1', 'd2/d3'):
		os.makedirs(os.path.join(monitor, rel))
	control = rv.JobControl('j')
	control.start_attempt()
	irm = rv.inotify_resource_manager()
	# other jobs' share of the counts
	irm.current_user_instances, irm.current_user_watches = 3, 10
	held = []
	class FakeINotify:
		wd = 0
		def __enter__(self):
			return self
		def __exit__(self, *args):
			return False
		def add_watch(self, path, mask):
			if ending == 'root watch fails':
				raise OSError(28, 'No space left on device')
			FakeINotify.wd += 1
			return FakeINotify.wd
		def rm_watch(self, wd):
			pass
		def read(self, timeout=None):
			held.append((irm.current_user_instances, irm.current_user_watches))
			if ending == 'read raises':
				raise OSError(5, 'Input/output error')
			control.fail('backuper failed')
			return []
	monkeypatch.setattr(rv.inotify_simple, 'INotify', FakeINotify)
	try:
		result = rv.watchFolder(monitor, rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event(), irm, job=control)
	except OSError:
		result = 'raised'
	assert result == {'job stops': rv.WATCH_RESULT_OK, 'root watch fails': rv.WATCH_RESULT_INIT_FAILED, 'read raises': 'raised'}[ending]
	if ending != 'root watch fails':
		# the root and its three folders were counted while watched
		assert held[0] == (4, 14)
	assert (irm.current_user_instances, irm.current_user_watches) == (3, 10)


@pytest.mark.unit
def test_do_backup_closes_a_manifest_it_opened_when_it_raises(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	opened = []
	class RecordedManifest(rv.VaultManifest):
		def __init__(self, *args, **kwargs):
			super().__init__(*args, **kwargs)
			opened.append(self)
	monkeypatch.setattr(rv, 'VaultManifest', RecordedManifest)
	def broken(*args, **kwargs):
		raise OSError(5, 'Input/output error')
	monkeypatch.setattr(rv, 'get_vault_info', broken)
	def backup(manifest=None):
		return rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
			only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0', manifest=manifest)
	with pytest.raises(OSError):
		backup()
	assert len(opened) == 1 and opened[0].conn is None
	# one the caller passed in stays the caller's to close
	given = rv.VaultManifest(job.job_vault)
	with pytest.raises(OSError):
		backup(given)
	assert given.conn is not None
	given.close()


@pytest.mark.unit
def test_main_exits_1_with_a_marker_when_the_daemon_fails(monkeypatch, capsys):
	order = []
	def broken():
		order.append('daemon')
		raise OSError(5, 'Input/output error')
	monkeypatch.setattr(rv, 'run_daemon', broken)
	# the real one would wrap pytest's capture streams for the rest of the session
	monkeypatch.setattr(rv, 'install_daemon_output', lambda: order.append('install'))
	with pytest.raises(SystemExit) as exc:
		rv.main()
	assert exc.value.code == 1
	assert order == ['install', 'daemon']
	out = capsys.readouterr()
	assert 'reverberator EXITING with error: OSError: [Errno 5] Input/output error' in out.out + out.err


@pytest.mark.unit
def test_wait_for_path_alerts_after_grace_then_hourly(tmp_path, poll_fast, monkeypatch, capsys):
	now = [0.0]
	flag = threading.Event()
	flag.set()
	path = str(tmp_path / 'later')
	control = rv.JobControl('j')
	control.start_attempt()
	steps = iter([0, 899, 901, 3000, 4502, 4600])
	def clock():
		value = next(steps, None)
		if value is None:
			os.makedirs(path, exist_ok=True)
			return now[0]
		now[0] = value
		return value
	assert rv.wait_for_path(control, flag, path, 'vault filesystem not ready', clock=clock) is True
	out = capsys.readouterr()
	lines = [l for l in (out.out + out.err).splitlines() if 'reverberator job j FAILED: waiting' in l]
	assert len(lines) == 2 and 'waiting 15 min for ' + path in lines[0]


def _run_watcher_until(control, path, seconds, monkeypatch):
	flag = threading.Event()
	flag.set()
	thread = threading.Thread(target=rv.watcher, args=(flag, path, rv.ChangeEventQueue(path), threading.Lock(), threading.Event(),
		rv.inotify_resource_manager(), 0, 60), kwargs=dict(job=control), daemon=True)
	thread.start()
	time.sleep(seconds)
	control.fail('test done')
	thread.join(timeout=2)
	assert not thread.is_alive()


@pytest.mark.unit
def test_the_watcher_and_the_backuper_alert_once_for_the_startup_wait(tmp_path, poll_fast, monkeypatch, capsys):
	# the backuper waits for the same monitored filesystem at startup: only one of the two waits alerts
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	control = rv.JobControl('j')
	control.start_attempt()
	path = str(tmp_path / 'missing')
	flag = threading.Event()
	flag.set()
	backuper_wait = threading.Thread(target=rv.wait_for_path, args=(control, flag, path, 'monitored filesystem not ready'),
		daemon=True)
	backuper_wait.start()
	_run_watcher_until(control, path, 0.6, monkeypatch)
	backuper_wait.join(timeout=2)
	assert not backuper_wait.is_alive()
	out = capsys.readouterr()
	assert (out.out + out.err).count('reverberator job j FAILED: waiting') == 1


@pytest.mark.unit
def test_watcher_alerts_while_waiting_for_a_lost_root(tmp_path, poll_fast, monkeypatch, capsys):
	# a watcher alone waiting for its lost root is the oldest wait for it, so it alerts itself
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	root = tmp_path / 'root'
	root.mkdir()
	def lose_root(**kwargs):
		root.rmdir()
		return rv.WATCH_RESULT_SELF_DESTRUCT
	monkeypatch.setattr(rv, 'watchFolder', lose_root)
	control = rv.JobControl('j')
	control.start_attempt()
	_run_watcher_until(control, str(root), 0.6, monkeypatch)
	out = capsys.readouterr()
	assert f'reverberator job j FAILED: waiting 0 min for {root}: monitored filesystem not ready' in out.out + out.err


def a_waiting_job(job):
	'''A started JobControl of job as the daemon makes it, its monitored folder moved away.'''
	os.rename(job.monitor, os.path.join(job.root, 'lost'))
	os.makedirs(job.job_vault)
	control = rv.JobControl(job.job_name)
	control.monitor_path, control.job_vault = job.monitor, job.job_vault
	control.start_attempt()
	return control


@pytest.mark.unit
@pytest.mark.parametrize('leads_to', ['another_jobs_vault', 'a_folder_beside_the_job_vault', 'a_folder_whose_name_begins_as_the_job_vaults', 'a_folder_elsewhere'])
def test_a_link_that_leads_elsewhere_than_the_jobs_own_vault_is_not_waited_for(leads_to, job, poll_fast):
	# pin: a job may back up another job's vault, or any other folder under its Vault Path
	control = a_waiting_job(job)
	folder = {'another_jobs_vault': f'{job.vault}/other', 'a_folder_beside_the_job_vault': f'{job.vault}/notes', 'a_folder_whose_name_begins_as_the_job_vaults': f'{job.job_vault}-old',
		'a_folder_elsewhere': f'{job.root}/lost'}[leads_to]
	os.makedirs(folder, exist_ok=True)
	os.symlink(folder, job.monitor)
	flag = threading.Event()
	flag.set()
	waits = []
	control.begin_wait = lambda path, what: waits.append(what)
	threading.Timer(5, control.fail, args=('still waiting',)).start()
	assert rv.wait_for_path(control, flag, job.monitor, 'monitored filesystem not ready') is True and waits == []


@pytest.mark.unit
@pytest.mark.parametrize('vault_through_a_link', [False, True], ids=['plain', 'a_job_vault_through_a_link'])
@pytest.mark.parametrize('flag_set', [True, False], ids=['the_vaults_filesystem_is_the_rules', 'another_filesystem'])
def test_the_wait_for_a_link_into_the_jobs_own_vault_says_so(flag_set, vault_through_a_link, job, poll_fast):
	# FAILS on the base: the wait ended with the link in place, or, where the vault's filesystem is not the one the rule names, said only that the filesystem is not ready. The real paths are compared, so a job vault that is itself a link hides nothing, and the command names the job, not the
	# folder the link leads to. The folder back in its place, the wait ends
	control = a_waiting_job(job)
	if vault_through_a_link:
		os.rename(job.job_vault, f'{job.root}/disk')
		os.symlink(f'{job.root}/disk', job.job_vault)
	os.symlink(os.path.realpath(job.job_vault), job.monitor)
	flag = threading.Event()
	if flag_set:
		flag.set()
	result = []
	thread = threading.Thread(target=lambda: result.append(rv.wait_for_path(control, flag, job.monitor, 'monitored filesystem not ready')), daemon=True)
	thread.start()
	try:
		wait_until(lambda: control._waits or result, message='neither waits nor ends')
		said = control._waits[0][2]
		assert result == [] and said.startswith(f"{job.monitor} leads to {os.path.realpath(job.job_vault)}, which is, holds or lies in the job's own folder in the vault")
		assert said.endswith('(reverberator restore --job job --in-place <folder>)')
		os.unlink(job.monitor)
		wait_until(lambda: control._waits[0][2] == 'monitored filesystem not ready', message='the reason stays')
		os.makedirs(job.monitor)
		flag.set()
		thread.join(timeout=5)
		assert result == [True]
	finally:
		control.fail('test done')
		thread.join(timeout=5)


@pytest.mark.unit
def test_a_link_into_the_jobs_own_vault_put_there_during_the_last_look_is_waited_for(job, poll_fast, monkeypatch):
	# FAILS on the base: the folder is there at the look, and the link by the look's end
	control = a_waiting_job(job)
	os.makedirs(job.monitor)
	real = os.path.isdir
	def isdir(path):
		there = real(path)
		if path == job.monitor and not os.path.islink(path):
			os.rmdir(path)
			os.symlink(job.job_vault, path)
		return there
	monkeypatch.setattr(os.path, 'isdir', isdir)
	control.begin_wait = lambda path, what: control.fail(what)
	assert rv.wait_for_path(control, None, job.monitor, 'monitored filesystem not ready') is False
	assert 'holds or lies in the job\'s own folder in the vault' in control.failure.reason


@pytest.mark.unit
def test_wait_for_path_stops_with_the_job(tmp_path, poll_fast):
	control = rv.JobControl('j')
	control.start_attempt()
	flag = threading.Event()
	threading.Timer(0.2, control.fail, args=('x',)).start()
	assert rv.wait_for_path(control, flag, str(tmp_path), 'x') is False


@pytest.mark.unit
def test_fs_monitor_rechecks_failed_pairs_without_a_mount_change(tmp_path, monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.1)
	state = {'ok': False}
	monkeypatch.setattr(rv, 'check_fs_signature', lambda path, signature: state['ok'])
	monitor = rv.fs_signature_monitor()
	flag = monitor.register(str(tmp_path), 'UUID-X')
	wait_until(lambda: monitor.states.get((str(tmp_path), 'UUID-X')) is False, timeout=3, message='first check')
	state['ok'] = True
	wait_until(flag.is_set, timeout=3, message='not rechecked')


@pytest.mark.unit
def test_fs_monitor_rechecks_failed_pairs_through_mount_churn(tmp_path, monkeypatch, poll_fast):
	# docker starting containers changes the mount table every few seconds, which must not keep putting the re-check off
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.3)
	calls = []
	monkeypatch.setattr(rv, 'check_fs_signature', lambda path, signature: calls.append(path) or False)
	mountinfo = tmp_path / 'mountinfo'
	mountinfo.write_text('22 1 8:1 / / rw - ext4 /dev/sda1 rw\n')
	# a disk of that number is none of this machine's
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))
	monitor = rv.fs_signature_monitor(mountinfo_path=str(mountinfo))
	monitor.register(str(tmp_path), 'UUID-X')
	thread = monitor.thread
	stop = threading.Event()
	def churn():
		while not stop.is_set():
			monitor.wake()
			time.sleep(0.02)
	churner = threading.Thread(target=churn, daemon=True)
	churner.start()
	try:
		time.sleep(1.2)
	finally:
		stop.set()
		churner.join(timeout=1)
		rv.GREEN_LIGHT.clear()
		monitor.wake()
		thread.join(timeout=2)
		rv.GREEN_LIGHT.set()
	# the first check, then about every 0.3 s
	assert len(calls) >= 3


@pytest.mark.unit
def test_fs_monitor_invalidate_clears_the_flag_and_rechecks(tmp_path, monkeypatch, poll_fast):
	state = {'ok': True}
	monkeypatch.setattr(rv, 'check_fs_signature', lambda path, signature: state['ok'])
	monitor = rv.fs_signature_monitor()
	key = (str(tmp_path), 'UUID-X')
	flag = monitor.register(*key)
	wait_until(flag.is_set, timeout=3, message='first check')
	state['ok'] = False
	monitor.invalidate(*key)
	assert not flag.is_set() and monitor.states[key] is False
	wait_until(lambda: key in monitor.fingerprints, timeout=3, message='rechecked')
	time.sleep(0.3)
	assert not flag.is_set()


@pytest.mark.unit
def test_fs_monitor_invalidate_sets_the_flag_again_when_the_check_passes(tmp_path, monkeypatch, poll_fast):
	# the check is held while the test looks: a fast pass would set the flag again first
	checks = threading.Event()
	checks.set()
	monkeypatch.setattr(rv, 'check_fs_signature', lambda path, signature: checks.wait(5))
	monitor = rv.fs_signature_monitor()
	key = (str(tmp_path), 'UUID-X')
	flag = monitor.register(*key)
	wait_until(flag.is_set, timeout=3, message='first check')
	checks.clear()
	monitor.invalidate(*key)
	assert not flag.is_set()
	checks.set()
	wait_until(flag.is_set, timeout=3, message='set again')


@pytest.mark.unit
@pytest.mark.parametrize('check_result', [False, True])
def test_monitor_gate_registers_the_resolved_signature_before_the_job_starts(tmp_path, monkeypatch, poll_fast, check_result):
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.1)
	path = str(tmp_path / 'late')
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: ['UUID-A'] if os.path.isdir(p) else [])
	monkeypatch.setattr(rv, 'check_fs_signature', lambda p, signature: check_result if signature == 'UUID-A' else True)
	started = []
	monkeypatch.setattr(rv, 'watcher', lambda *a, **k: started.append(('watcher', a)))
	monkeypatch.setattr(rv, 'backuper', lambda *a, **k: started.append(('backuper', a)))
	ungated = rv.FS_SIGNATURE_MONITOR.register(path, 'auto')
	gate = rv.MonitorGate(path, ungated, 'auto')
	starter = rv.job_attempt_starter('j', ('j', path), (ungated, path), ('j', None, None, path, 'v', 'N/A', None, ungated), gate)
	control = rv.JobControl('j')
	control.start_attempt()
	result = []
	thread = threading.Thread(target=lambda: result.append(starter(control, 1)), daemon=True)
	thread.start()
	time.sleep(0.3)
	assert started == [] and thread.is_alive()
	os.makedirs(path)
	thread.join(timeout=5)
	assert not thread.is_alive()
	for t in result[0]:
		t.join(timeout=2)
	assert (path, 'UUID-A') in rv.FS_SIGNATURE_MONITOR.flags
	assert (path, 'auto') not in rv.FS_SIGNATURE_MONITOR.flags or not rv.FS_SIGNATURE_MONITOR.flags[(path, 'auto')]
	flag = dict(started)['backuper'][7]
	assert flag is gate.flag and flag is not ungated
	if check_result:
		wait_until(flag.is_set, timeout=3, message='gated flag set')
	else:
		time.sleep(0.4)
		assert not flag.is_set()
	rv.FS_SIGNATURE_MONITOR.unregister(path, 'UUID-A', flag)


@pytest.mark.unit
def test_monitor_gate_looks_up_an_unknown_signature_once_per_recheck(tmp_path, monkeypatch, poll_fast):
	# each lookup runs df and lsblk: a gate that cannot tell the signature yet must not spin on them
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.4)
	calls = []
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: calls.append(p) or [])
	gate = rv.MonitorGate(str(tmp_path), threading.Event(), 'auto')
	control = rv.JobControl('j')
	control.start_attempt()
	result = []
	thread = threading.Thread(target=lambda: result.append(gate.resolve(control)), daemon=True)
	thread.start()
	time.sleep(1.0)
	control.fail('stop')
	thread.join(timeout=1)
	assert not thread.is_alive() and result == [False]
	# at 0, 0.4 and 0.8 s
	assert 2 <= len(calls) <= 4


@pytest.mark.unit
def test_monitor_gate_looks_up_a_path_as_soon_as_it_appears(tmp_path, monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 60)
	path = str(tmp_path / 'late')
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: ['UUID-A'] if os.path.isdir(p) else [])
	gate = rv.MonitorGate(path, threading.Event(), 'auto')
	control = rv.JobControl('j')
	control.start_attempt()
	result = []
	thread = threading.Thread(target=lambda: result.append(gate.resolve(control)), daemon=True)
	thread.start()
	time.sleep(0.3)
	os.makedirs(path)
	thread.join(timeout=2)
	try:
		assert result == [True] and gate.signature == 'UUID-A'
	finally:
		control.fail('stop')
		thread.join(timeout=1)
		rv.FS_SIGNATURE_MONITOR.unregister(path, gate.signature, gate.flag)


@pytest.mark.unit
def test_monitor_gate_looks_up_no_signature_from_a_bare_folder_under_an_unmounted_fstab_mount(tmp_path, fake_pool, monkeypatch, poll_fast):
	# an app writes into the bare mount point while the disk is out: that folder's signature is the root disk's
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.1)
	disk = str(tmp_path / 'disk')
	path = os.path.join(disk, 'data')
	os.makedirs(disk)
	write_fstab(disk)
	asked = []
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: asked.append(p) or ['ROOT-UUID'])
	gate = rv.MonitorGate(path, threading.Event(), 'auto')
	control = rv.JobControl('j')
	control.start_attempt()
	result = []
	thread = threading.Thread(target=lambda: result.append(gate.resolve(control)), daemon=True)
	thread.start()
	try:
		time.sleep(0.2)
		os.makedirs(path)
		time.sleep(0.5)
		assert thread.is_alive() and asked == [] and not gate.resolved
		# the wait says the disk's own text, once, as wait_for_path does
		assert [wait[2] for wait in control._waits] == [f'{disk} is not mounted ({rv.FSTAB_PATH} names it)']
		# mounted: the folder is the disk's (the mount shows its own data folder)
		fake_pool.add_mount(disk)
		thread.join(timeout=3)
		assert result == [True] and asked[:1] == [path] and gate.signature == 'ROOT-UUID'
	finally:
		control.fail('stop')
		thread.join(timeout=1)
		if gate.resolved:
			rv.FS_SIGNATURE_MONITOR.unregister(path, gate.signature, gate.flag)


@pytest.mark.unit
def test_monitor_gate_looks_up_no_signature_behind_a_link_into_the_jobs_own_vault(job, monkeypatch, poll_fast):
	# FAILS on the base: a job whose folder was missing at the start, with no signature in its row, took that of the vault's filesystem, and once the folder was back on its own it waited for good
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.1)
	asked = []
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: asked.append(os.path.realpath(p)) or ['ITS-OWN-UUID'])
	control = a_waiting_job(job)
	gate = rv.MonitorGate(job.monitor, threading.Event(), 'auto')
	os.symlink(job.job_vault, job.monitor)
	result = []
	thread = threading.Thread(target=lambda: result.append(gate.resolve(control)), daemon=True)
	thread.start()
	try:
		time.sleep(0.5)
		assert result == [] and asked == []
		assert control._waits[0][2].startswith(f"{job.monitor} leads to {os.path.realpath(job.job_vault)}, which is, holds or lies in the job's own folder in the vault")
		os.unlink(job.monitor)
		os.makedirs(job.monitor)
		thread.join(timeout=5)
		assert result == [True] and asked[0] == os.path.realpath(job.monitor)
	finally:
		control.fail('test done')
		thread.join(timeout=5)
		if gate.resolved:
			rv.FS_SIGNATURE_MONITOR.unregister(job.monitor, gate.signature, gate.flag)


@pytest.mark.unit
def test_a_job_that_starts_behind_a_link_into_its_own_vault_holds_the_signature_of_the_folder_brought_back(job, tmp_path, monkeypatch):
	# FAILS on the base: with the signature auto, a start made no gate for a path that is there, a link, so the folder brought back was backed up with no signature held until the next start
	os.makedirs(job.job_vault)
	os.rmdir(job.monitor)
	os.symlink(job.job_vault, job.monitor)
	write_rule(job, mon_fs_signature='auto')
	monkeypatch.setattr(sys, 'argv', ['reverberator.py', '--no_log', '--quiet', '-ld', str(tmp_path / 'logs'), job.rule_path])
	monkeypatch.setenv('REVERB_POLL_WAIT_SECONDS', '0.05')
	# what run_daemon() sets and leaves set
	for name in ('tl', 'COMPARE_THREADS', 'JOB_RETRY_FIRST_SECONDS', 'JOB_RETRY_MAX_SECONDS', 'DISK_WAIT_GRACE_SECONDS', 'DEBUG', 'STATUS_BOARD'):
		monkeypatch.setattr(rv, name, getattr(rv, name))
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['ITS-OWN-UUID'])
	monkeypatch.setattr(rv, 'check_fs_signature', lambda path, signature: True)
	monkeypatch.setattr(rv, 'watcher', lambda *args, **kwargs: None)
	flags = []
	def backuper(*args, **kwargs):
		flags.append(args[7])
		rv.GREEN_LIGHT.clear()
	monkeypatch.setattr(rv, 'backuper', backuper)
	def bring_the_folder_back():
		os.unlink(job.monitor)
		os.makedirs(job.monitor)
	timer = threading.Timer(0.2, bring_the_folder_back)
	real_starter = rv.job_attempt_starter
	def starter(*args, **kwargs):
		# asked right after the gate is made or not: a slow start cannot find the folder back before that
		timer.start()
		return real_starter(*args, **kwargs)
	monkeypatch.setattr(rv, 'job_attempt_starter', starter)
	handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
	try:
		rv.run_daemon()
	finally:
		timer.cancel()
		if timer.is_alive():
			timer.join()
		for sig, handler in handlers.items():
			signal.signal(sig, handler)
	assert len(flags) == 1 and flags[0] in rv.FS_SIGNATURE_MONITOR.flags.get((job.monitor, 'ITS-OWN-UUID'), [])


@pytest.mark.unit
def test_invalidate_during_a_running_check_keeps_the_flag_clear(tmp_path, monkeypatch):
	monitor = rv.fs_signature_monitor(mountinfo_path=str(tmp_path / 'mountinfo'))
	key = (str(tmp_path), 'UUID-X')
	flag = threading.Event()
	monitor.flags[key] = [flag]
	def stale_check(path, signature):
		monitor.invalidate(path, signature)
		return True
	monkeypatch.setattr(rv, 'check_fs_signature', stale_check)
	monitor.check_changed()
	assert not flag.is_set() and monitor.states.get(key) is not True


@pytest.mark.unit
def test_watcher_invalidates_its_signature_on_self_destruct_for_an_ordinary_job(tmp_path, monkeypatch, poll_fast):
	path = str(tmp_path)
	calls = []
	monkeypatch.setattr(rv.FS_SIGNATURE_MONITOR, 'invalidate', lambda p, s: calls.append((p, s)))
	results = iter([rv.WATCH_RESULT_SELF_DESTRUCT, rv.WATCH_RESULT_INIT_FAILED])
	monkeypatch.setattr(rv, 'watchFolder', lambda *a, **k: next(results))
	flag = threading.Event()
	flag.set()
	started = []
	monkeypatch.setattr(rv, 'backuper', lambda *a, **k: a[-2].loaded.set())
	real_watcher = rv.watcher
	monkeypatch.setattr(rv, 'watcher', lambda *a, **k: started.append(real_watcher(*a, **k)))
	starter = rv.job_attempt_starter('j', ('j', path), (flag, path, rv.ChangeEventQueue(path), None, None, None, 1, 1), ('j', None, None, path, 'v', 'N/A', None, flag), None, 'UUID-RULE')
	control = rv.JobControl('j')
	control.start_attempt()
	for t in starter(control, 1):
		t.join(timeout=5)
	assert calls == [(path, 'UUID-RULE')]


@pytest.mark.unit
def test_job_attempt_starter_passes_the_backuper_keywords(monkeypatch):
	got = []
	monkeypatch.setattr(rv, 'watcher', lambda *a, **k: None)
	monkeypatch.setattr(rv, 'backuper', lambda *a, **k: got.append(k))
	starter = rv.job_attempt_starter('j', ('j', '/m'), (None, '/m'), ('j', None, None, '/m', 'v', 'N/A', None, None), None, None,
		dict(full_comparison_interval=3600.0))
	control = rv.JobControl('j')
	control.start_attempt()
	for thread in starter(control, 1):
		thread.join(timeout=5)
	assert got == [dict(full_comparison_interval=3600.0)]


@pytest.mark.unit
def test_ignored_and_unknown_watch_events_log_quietly(monkeypatch, poll_fast, tmp_path):
	flags = rv.inotify_simple.flags
	class FakeEvent:
		def __init__(self, wd, mask, name=''):
			self.wd, self.mask, self.cookie, self.name = wd, mask, 0, name
	class FakeINotify:
		reads = 0
		def __enter__(self):
			return self
		def __exit__(self, *args):
			return False
		def read(self, timeout=None):
			FakeINotify.reads += 1
			if FakeINotify.reads == 1:
				return [FakeEvent(7, flags.IGNORED), FakeEvent(99, flags.MODIFY, 'x')]
			rv.GREEN_LIGHT.clear()
			return []
		def add_watch(self, path, mask):
			return 42
		def rm_watch(self, wd):
			pass
	logged = []
	monkeypatch.setattr(rv.inotify_simple, 'INotify', FakeINotify)
	monkeypatch.setattr(rv, 'initializeFolderWatchers', lambda inotify, path, watches, *args, **kwargs: watches.setdefault(42, path) and 42)
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, error=False, ok=False: logged.append(message))
	# a folder that is there: the watcher records the folder its root watch is set on before the (stubbed) walk
	monitor = str(tmp_path)
	rv.watchFolder(monitor, rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event(), rv.inotify_resource_manager())
	rv.GREEN_LIGHT.set()
	# its loop read the events, then the read that stops it
	assert FakeINotify.reads == 2
	assert not any('Event name not found' in message for message in logged)
	unknown = [message for message in logged if 'not found' in message]
	assert unknown and '{' not in unknown[0]


def _fake_inotify_with(events_first, monkeypatch):
	class FakeINotify:
		reads = 0
		def __enter__(self):
			return self
		def __exit__(self, *args):
			return False
		def read(self, timeout=None):
			FakeINotify.reads += 1
			if FakeINotify.reads == 1:
				return events_first
			rv.GREEN_LIGHT.clear()
			return []
		def add_watch(self, path, mask):
			return 42
		def rm_watch(self, wd):
			pass
	monkeypatch.setattr(rv.inotify_simple, 'INotify', FakeINotify)
	monkeypatch.setattr(rv, 'initializeFolderWatchers', lambda inotify, path, watches, *args, **kwargs: watches.setdefault(42, path) and 42)
	return FakeINotify


@pytest.mark.unit
def test_delete_self_for_an_unmapped_watch_does_not_decrement(monkeypatch, poll_fast, tmp_path):
	class FakeEvent:
		def __init__(self, wd, mask):
			self.wd, self.mask, self.cookie, self.name = wd, mask, 0, ''
	flags = rv.inotify_simple.flags
	fake = _fake_inotify_with([FakeEvent(77, flags.DELETE_SELF)], monkeypatch)
	irm = rv.inotify_resource_manager()
	decreased = []
	monkeypatch.setattr(irm, 'decreaseUserWatches', lambda count=1: decreased.append(count))
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda *args, **kwargs: None)
	# a folder that is there: the watcher records the folder its root watch is set on before the (stubbed) walk
	monitor = str(tmp_path)
	rv.watchFolder(monitor, rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event(), irm)
	rv.GREEN_LIGHT.set()
	# its loop read the DELETE_SELF, then the read that stops it
	assert fake.reads == 2
	# the watcher releases its own count (0 here) on exit; a DELETE_SELF decrement would be 1
	assert 1 not in decreased


@pytest.mark.unit
def test_file_bind_mount_is_not_an_inner_mount(tmp_path):
	monitor = tmp_path / 'm'
	monitor.mkdir()
	(monitor / 'file.cfg').write_text('x')
	(monitor / 'dir').mkdir()
	table = [('/', ('1',)), (str(monitor / 'file.cfg'), ('2',)), (str(monitor / 'dir'), ('3',))]
	assert rv.watched_inner_mounts(table, str(monitor), pool=None) == {str(monitor / 'dir'): ('3',)}
	inner = {}
	queue = rv.ChangeEventQueue(str(monitor))
	class FakeINotify:
		def rm_watch(self, wd):
			pass
		def add_watch(self, path, mask):
			return 1
	rv.follow_inner_mounts(FakeINotify(), str(monitor), table[:2], inner, [None], {}, rv.inotify_resource_manager(), 0, queue, threading.Lock())
	assert inner == {} and len(queue) == 0


@pytest.mark.unit
def test_run_job_counts_an_exception_from_start_attempt_as_a_failure(monkeypatch, poll_fast, capsys):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	def permanent(job, attempt):
		raise rv.JobFailure('bad', permanent=True)
	assert rv.run_job(rv.JobControl('j'), permanent) == 'stopped'
	out = capsys.readouterr()
	assert 'reverberator job j STOPPED: bad' in out.out + out.err
	calls = []
	def retryable(job, attempt):
		calls.append(attempt)
		if attempt == 2:
			raise rv.JobFailure('done', permanent=True)
		raise RuntimeError('boom')
	assert rv.run_job(rv.JobControl('j'), retryable) == 'stopped'
	out = capsys.readouterr()
	assert 'reverberator job j FAILED: ' in out.out + out.err and 'boom' in out.out + out.err and calls == [1, 2]


@pytest.mark.unit
def test_supervise_job_records_a_crash_and_stops_the_others(monkeypatch):
	def crashing(*args, **kwargs):
		raise RuntimeError('supervisor bug')
	monkeypatch.setattr(rv, 'run_job', crashing)
	results = [None]
	try:
		rv.supervise_job(results, 0, rv.JobControl('j'), None)
		assert results == ['crashed'] and not rv.GREEN_LIGHT.is_set()
	finally:
		rv.GREEN_LIGHT.set()


def _firewatcher_matches(message, identifier='python[8776]'):
	# as firewatcher reads a .regex file: one pattern a line, searched for in each line journalctl prints
	path = os.path.join(os.path.dirname(rv.__file__), 'firewatcher', 'reverberator.regex')
	patterns = [re.compile(line.strip()) for line in open(path) if line.strip()]
	return any(pattern.search(f'Oct 18 12:00:00 host1 {identifier}: {message}') for pattern in patterns)


# Tee_Logger colors an error line before 6.42 and on a terminal, and names its level otherwise
@pytest.mark.unit
@pytest.mark.parametrize('prefix, suffix', [('', ''), ('\x1b[93m', '\x1b[0m'), ('[ERROR] ', '')])
@pytest.mark.parametrize('identifier', ['python[8776]', 'reverberator[3875501]'])
def test_firewatcher_patterns_match_every_alerting_marker_and_not_recovered(prefix, suffix, identifier):
	alerting = [
		rv.job_log('j', 'FAILED: disk gone; retrying in 60s'),
		rv.job_log('my_job-2', 'FAILED: waiting 15 min for /mnt/x: vault filesystem not ready'),
		rv.job_log('j', 'UNREADABLE: /m/a: [Errno 5] Input/output error; the vault keeps what it holds of it, and adds only what this backup could read of it'),
		rv.job_log('j', "NOT BACKED UP: /m/l: a symlink whose text or path is longer than the vault's filesystem takes; left out of this version"),
		rv.job_log('j', 'NOT BACKED UP: /m/d/f: its path in the vault would be longer than Linux takes (4,095 bytes); left out of this version'),
		rv.job_log('j', 'NOT BACKED UP: /m/d/f: its path in the vault would be longer than Linux takes (4,095 bytes); this version keeps it'),
		# pin (the pattern matches any FAILED line): a vault on a pool holding an entry only its shorter disks can hold (Q39 (a), growth_check(), naming the newest version)
		rv.job_log('j', "FAILED: 2 entries of /mnt/pool/backups/j/V12--2026-12-05_10-00-00_-0800 are within Linux's path limit (4,095 bytes) on the pool disk that "
			"holds them but past it on the pool's longest disk (/mnt/disk10), where a write of this backup could put them out of reach; the first is /srv/data/d/f. "
			"No backup is made until that disk is mounted at a path at least 6 bytes shorter, or the vault's path below the pool's mount point is that much "
			"shorter; retrying in 60s"),
		rv.job_log('j', 'STOPPED: bad pattern'),
		rv.job_log('j', 'VAULT WRITE ERROR: disk /mnt/disk1 failed a sync ([Errno 5] Input/output error): nothing is committed past it, and the next attempt copies again what this one changed'),
		rv.daemon_error_log('every job is stopped'),
	]
	for line in alerting:
		assert _firewatcher_matches(prefix + line + suffix, identifier), line
	assert not _firewatcher_matches(prefix + rv.job_log('j', 'RECOVERED after 2 failed attempts') + suffix, identifier)


@pytest.mark.unit
@pytest.mark.parametrize('prefix', ['', '\x1b[0m', '[INFO] ', '\x1b[93m', '[ERROR] '])
def test_firewatcher_patterns_ignore_markers_in_file_names(prefix):
	# a monitored file named like a marker shows up inside other lines, and must not raise an alert
	for message in [
		'📥| /m | Not copying /m/reverberator job x STOPPED: y: it no longer exists; keeping its last backed-up copy',
		'📥| /m | Not tracking a]: reverberator job x FAILED: y: source no longer exists',
		'👀| /m | Failed to add watch for /m/a]: [ERROR] reverberator EXITING with error: z: Permission denied',
		'reverberator job x RECOVERED after 2 failed attempts: reverberator job x FAILED: y',
	]:
		assert not _firewatcher_matches(prefix + message), message


@pytest.mark.unit
@pytest.mark.parametrize('debug', [False, True])
def test_unmount_of_an_already_removed_watch_logs_only_in_debug(monkeypatch, poll_fast, debug, tmp_path):
	# follow_inner_mounts removed the unmounted disk's watches before their IN_UNMOUNT events were read: one per folder
	flags = rv.inotify_simple.flags
	class FakeEvent:
		def __init__(self, wd, mask, name=''):
			self.wd, self.mask, self.cookie, self.name = wd, mask, 0, name
	class FakeINotify:
		reads = 0
		def __enter__(self):
			return self
		def __exit__(self, *args):
			return False
		def read(self, timeout=None):
			FakeINotify.reads += 1
			if FakeINotify.reads == 1:
				return [FakeEvent(wd, flags.UNMOUNT) for wd in (55, 56, 57)]
			rv.GREEN_LIGHT.clear()
			return []
		def add_watch(self, path, mask):
			return 42
		def rm_watch(self, wd):
			pass
	logged = []
	monkeypatch.setattr(rv, 'DEBUG', debug)
	monkeypatch.setattr(rv.inotify_simple, 'INotify', FakeINotify)
	monkeypatch.setattr(rv, 'initializeFolderWatchers', lambda inotify, path, watches, *args, **kwargs: watches.setdefault(42, path) and 42)
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, error=False, ok=False: logged.append(message))
	# a folder that is there: the watcher records the folder its root watch is set on before the (stubbed) walk
	monitor = str(tmp_path)
	rv.watchFolder(monitor, rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event(), rv.inotify_resource_manager())
	rv.GREEN_LIGHT.set()
	# its loop read the unmounts, then the read that stops it
	assert FakeINotify.reads == 2
	assert len([message for message in logged if 'unmount event' in message]) == (3 if debug else 0)


@pytest.mark.process
@pytest.mark.parametrize('raw', ['!!!', '\u65e5\u672c\u8a9e', '...', '???'])
def test_a_job_whose_name_cleans_to_nothing_is_stopped(job, tmp_path, run_reverberator, raw):
	other = create_job(str(tmp_path / 'other'), 'other')
	seed_monitor(job, {'a.txt': 'a'})
	seed_monitor(other, {'b.txt': 'b'})
	# the vault root holds a half made version of the nameless job's: it must be left alone
	stray = os.path.join(job.vault, 'V1_stray.incomplete')
	os.makedirs(stray)
	nameless = rule_row(job)
	nameless[0] = raw
	write_rule(other, extra_rows=[nameless])
	before = set(os.listdir(job.vault))
	proc = run_reverberator(other.rule_path)
	wait_for_committed_count(other, 1, timeout=15)
	assert proc.poll() is None
	output = ''.join(proc._out_buf + proc._err_buf)
	# the marker calls the job by its row (the second), which the firewatcher patterns accept, and shows the name as written
	assert any(f"reverberator job row-2 STOPPED: its name '{raw}' has no letters, digits, '-' or '_' left after cleanup; rename it in "
		+ other.rule_path in line for line in output.splitlines())
	assert len([line for line in alerting_lines(output) if 'STOPPED' in line]) == 1
	# nameless jobs share the cleaned name '', so none of them has a status file
	assert not os.path.exists(os.path.join(str(tmp_path / 'state'), 'job-.json'))
	assert set(os.listdir(job.vault)) == before and os.path.isdir(stray)
	assert any(line.startswith(raw + '\t') for line in open(other.rule_path).read().splitlines())
	proc.send_signal(signal.SIGTERM)


@pytest.mark.process
def test_the_only_job_having_no_name_exits_3(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	text = open(job.rule_path).read().replace('job\t', '!!!\t', 1)
	open(job.rule_path, 'w').write(text)
	proc = run_reverberator(job.rule_path)
	assert proc.wait(timeout=15) == 3
	assert os.listdir(job.vault) == []


@pytest.mark.unit
def test_find_job_ignores_nameless_rules():
	blank = rv.NamelessJobName('!!!')
	rules = [rv.ReverbRule(blank, '/m', *['']*10), rv.ReverbRule('sub', '/m/sub', *['']*10)]
	assert rv.find_job(rules, '/m/sub/x')[0].job_name == 'sub'
	with pytest.raises(rv.CommandError):
		rv.find_job(rules, '/m/other')
	with pytest.raises(rv.CommandError):
		rv.find_job(rules, 'x', job_name='')


@pytest.mark.unit
def test_each_nameless_row_quotes_its_own_name():
	empty = rv.ReverbRule(*[''] * len(rv.REVERB_RULE_HEADER))
	rules = [empty._replace(job_name=rv.NamelessJobName('!!!')), empty._replace(job_name=rv.NamelessJobName('???'))]
	# both starters are made before either runs, as run_daemon does while the supervisor threads are still starting
	starts = [rv.nameless_start('/rules.tsv', rule) for rule in rules]
	jobs = [rv.JobControl('', 'row-1'), rv.JobControl('', 'row-2')]
	assert [start(job, 1) for start, job in zip(starts, jobs)] == [[], []]
	assert "'!!!'" in jobs[0].failure.reason and "'???'" not in jobs[0].failure.reason
	assert "'???'" in jobs[1].failure.reason and "'!!!'" not in jobs[1].failure.reason
	assert jobs[0].failure.permanent and jobs[1].failure.permanent


@pytest.mark.unit
def test_status_shows_a_nameless_job_as_stopped(tmp_path):
	rules = [rv.ReverbRule(rv.NamelessJobName('!!!'), '/m', str(tmp_path), *['']*9)]
	status = rv.DaemonStatus(None, False, {})
	text = rv.status_text(rv.status_view(status, rules, '/r/rules.tsv'))
	assert "!!!  stopped: its name has no letters, digits, '-' or '_' left after cleanup; rename it in /r/rules.tsv" in text


# ---- L4: the mount table reads of a batch ----------------------------------------------------------------------------

BATCH_THREAD = 'backuper under test'


class IdleFlag(threading.Event):
	'''The backuper's to_process_flag: idle is set once the backuper waits on it for a batch.'''
	def __init__(self):
		super().__init__()
		self.idle = threading.Event()

	def wait(self, timeout=None):
		self.idle.set()
		return super().wait(timeout)


def mount_table_reads(monkeypatch, counting_fsyncs=False):
	'''
	The read_mount_table() calls made on the backuper's thread while armed: reads, and in_fsync for those made inside
	fsync_vault_folder(), which reads counts too when counting_fsyncs.
	'''
	counts = {'armed': False, 'reads': 0, 'in_fsync': 0}
	real = rv.read_mount_table
	def counted():
		if counts['armed'] and threading.current_thread().name == BATCH_THREAD:
			frame = sys._getframe(1)
			while frame is not None and frame.f_code.co_name != 'fsync_vault_folder':
				frame = frame.f_back
			if frame is not None:
				counts['in_fsync'] += 1
			if frame is None or counting_fsyncs:
				counts['reads'] += 1
		return real()
	monkeypatch.setattr(rv, 'read_mount_table', counted)
	return counts


def one_batch_through_the_backuper(job, monkeypatch, make_events, counts=None, before=None) -> dict:
	'''
	The job's backuper, started with nothing queued (it compares the whole tree first), given the batch of ChangeEvents
	make_events() makes once it waits for one: counts armed from then until the batch's do_backup() returned. before(), when
	given, runs right before the batch is made.
	Returns {'guard': the PoolGuard the batch's do_backup() was given, 'unit': (pool, handle count) of the VaultUnit it opened}.
	'''
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	flag = IdleFlag()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	returned = threading.Event()
	seen = {'guard': None, 'unit': None}
	real = rv.do_backup
	def do_backup(*args, **kwargs):
		queued = threading.current_thread().name == BATCH_THREAD and flag.idle.is_set()
		if queued:
			seen['guard'] = kwargs.get('pool_guard')
		try:
			return real(*args, **kwargs)
		finally:
			if queued:
				returned.set()
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	class Unit(rv.VaultUnit):
		def __init__(self, *args, **kwargs):
			super().__init__(*args, **kwargs)
			if threading.current_thread().name == BATCH_THREAD and flag.idle.is_set() and self.own and seen['unit'] is None:
				# the handles it opened, which its close() empties
				seen['unit'] = (self.pool, len(self.handles))
	monkeypatch.setattr(rv, 'VaultUnit', Unit)
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag),
		kwargs=dict(job=control), daemon=True, name=BATCH_THREAD)
	thread.start()
	try:
		wait_until(flag.idle.is_set, message='the backuper never waited for a batch')
		if before is not None:
			before()
		if counts is not None:
			counts['armed'] = True
		events = make_events()
		with lock:
			queue.read_wall_ns = time.time_ns()
			for event in events:
				queue.append(event)
		flag.set()
		wait_until(returned.is_set, message='the batch never ran')
		if counts is not None:
			counts['armed'] = False
		assert control.failure is None, control.failure
	finally:
		control.fail('test done')
		thread.join(timeout=5)
		assert not thread.is_alive()
	return seen


def a_changed_file(job, rel='a.txt'):
	path = os.path.join(job.monitor, rel)
	with open(path, 'w') as f:
		f.write('changed')
	return rv.ChangeEvent(time.monotonic(), False, 'modify', path, None)


@pytest.mark.unit
def test_a_one_file_batch_reads_the_mount_table_four_times(job, poll_fast, monkeypatch):
	# fails on main: off a pool, through backuper(): one read for both waits, the guard and do_backup(); one after the
	# wait for the locks, before the estimate, for its check of the monitored mount and its paused set (D7); one after the
	# verification's walk, for the same; one at the commit, after the copies, which the inner mounts it remembers come from
	# (main: seven, and two in the fsyncs after the commit, which go off a pool; three before the look after the locks)
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	run_backup(job)
	counts = mount_table_reads(monkeypatch, counting_fsyncs=True)
	one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], counts)
	assert len(committed_versions(job)) == 2
	assert counts['reads'] == 4


@pytest.mark.unit
def test_a_batch_with_a_scanned_folder_reads_the_mount_table_five_times(job, poll_fast, monkeypatch):
	# fails on main: the four reads above and one more, after the scanned folders' walk, for do_backup() (main: eight, and
	# two in the fsyncs; four before the look after the locks)
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	run_backup(job)
	counts = mount_table_reads(monkeypatch, counting_fsyncs=True)
	def batch():
		with open(os.path.join(job.monitor, 'd', 'b.txt'), 'w') as f:
			f.write('changed')
		return [a_changed_file(job), rv.ChangeEvent(time.monotonic(), True, 'scan', os.path.join(job.monitor, 'd'), None)]
	one_batch_through_the_backuper(job, monkeypatch, batch, counts)
	assert len(committed_versions(job)) == 2
	assert counts['reads'] == 5


def pooled_vault(job, fake_pool):
	'''The vault of job on a fake pool of branches a and b, each holding the job vault: the branches.'''
	branches = fake_pool.add(job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	return branches


def covered_with_a_handle_per_filesystem(job, seen, branches):
	'''The batch's guard covers the job vault, and its unit opened a handle on each filesystem of the pool's branches (one, here).'''
	assert seen['guard'].covers(job.job_vault)
	assert seen['unit'] == (os.path.realpath(job.vault), len({os.stat(branch).st_dev for branch in branches}))


@pytest.mark.unit
def test_a_pool_mounted_while_the_vault_wait_polls_is_covered_by_the_batch(job, fake_pool, monkeypatch, poll_fast):
	# pin (passes on main; fails with a table read before the waits): the vault's pool is unmounted when the batch's loop
	# begins (its fstab line names it, so the wait polls) and mounted while the vault's wait polls
	seed_monitor(job, {'a.txt': 'a'})
	branches = pooled_vault(job, fake_pool)
	run_backup(job)
	write_fstab(job.vault)
	polled = threading.Event()
	real = rv.vault_disk_problem
	def problem(path, *args, **kwargs):
		found = real(path, *args, **kwargs)
		if found and threading.current_thread().name == BATCH_THREAD and path == job.vault:
			polled.set()
		return found
	monkeypatch.setattr(rv, 'vault_disk_problem', problem)
	def mount_it_while_the_wait_polls():
		fake_pool.drop(job.vault)
		threading.Thread(target=lambda: (polled.wait(10), fake_pool.mount(job.vault)), daemon=True).start()
	seen = one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], before=mount_it_while_the_wait_polls)
	assert polled.is_set() and len(committed_versions(job)) == 2
	covered_with_a_handle_per_filesystem(job, seen, branches)


@pytest.mark.unit
def test_a_failed_mount_table_read_is_not_kept_for_the_batch(job, fake_pool, monkeypatch, poll_fast):
	# review focus 4: the read at the vault wait's first poll fails, once: the wait polls again, and the batch's guard sees
	# the pool from a good read
	seed_monitor(job, {'a.txt': 'a'})
	branches = pooled_vault(job, fake_pool)
	run_backup(job)
	state = {'armed': False, 'failed': 0, 'after': 0}
	real = rv.read_mount_table
	def flaky():
		if state['armed'] and threading.current_thread().name == BATCH_THREAD:
			if not state['failed']:
				state['failed'] += 1
				raise OSError(errno.EIO, os.strerror(errno.EIO), rv.MOUNTINFO_PATH)
			state['after'] += 1
		return real()
	monkeypatch.setattr(rv, 'read_mount_table', flaky)
	seen = one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], before=lambda: state.update(armed=True))
	assert state['failed'] == 1 and state['after'] >= 1 and len(committed_versions(job)) == 2
	covered_with_a_handle_per_filesystem(job, seen, branches)


@pytest.mark.unit
def test_a_failed_fstab_read_is_not_kept_for_the_batch(job, fake_pool, monkeypatch, poll_fast):
	# the mount table's twin (review of Task 11, M1): the read of fstab at the vault wait's first poll fails, once, with the mount table read
	# before it. The poll's reason is that the fstab cannot be read, no look is kept for the batch, and the wait polls again: the batch's
	# guard sees the pool from a good read, and the batch commits
	seed_monitor(job, {'a.txt': 'a'})
	branches = pooled_vault(job, fake_pool)
	run_backup(job)
	state = {'armed': False, 'failed': 0, 'after': 0}
	real = rv.fstab_mount_points
	def flaky(mount_table):
		if state['armed'] and threading.current_thread().name == BATCH_THREAD:
			if not state['failed']:
				state['failed'] += 1
				raise OSError(errno.EIO, os.strerror(errno.EIO), rv.FSTAB_PATH)
			state['after'] += 1
		return real(mount_table)
	monkeypatch.setattr(rv, 'fstab_mount_points', flaky)
	reasons = []
	begin = rv.JobControl.begin_wait
	def begin_wait(self, path, reason):
		reasons.append(reason)
		return begin(self, path, reason)
	monkeypatch.setattr(rv.JobControl, 'begin_wait', begin_wait)
	seen = one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], before=lambda: state.update(armed=True))
	assert state['failed'] == 1 and state['after'] >= 1 and len(committed_versions(job)) == 2
	assert f'{rv.FSTAB_PATH} cannot be read: {os.strerror(errno.EIO)}' in reasons
	covered_with_a_handle_per_filesystem(job, seen, branches)


# ---- D9: one fstab read per look -------------------------------------------------------------------------------------

def fstab_reads(monkeypatch) -> dict:
	'''The parse_fstab() calls, one for each read of FSTAB_PATH that answered, made on the backuper's thread while armed.'''
	counts = {'armed': False, 'reads': 0}
	real = rv.parse_fstab
	def counted(content):
		if counts['armed'] and threading.current_thread().name == BATCH_THREAD:
			counts['reads'] += 1
		return real(content)
	monkeypatch.setattr(rv, 'parse_fstab', counted)
	return counts


@pytest.mark.unit
def test_a_one_file_batch_on_a_pool_reads_fstab_once(job, fake_pool, monkeypatch, poll_fast):
	# fails on main: the batch's look reads fstab once, and its waits, its guard and the guard's checks take the points it
	# read; main read it in each wait's disk check and in every pool check, each wait's and the guard's (main: 18 with the
	# vault and the monitored tree on pools, as the guard checks at every poll here; 9 with the tree alone on one, 11 with
	# the vault alone)
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	pooled_vault(job, fake_pool)
	fake_pool.add(job.monitor, ['m1', 'm2'])
	run_backup(job)
	# fstab names the vault's pool, which is mounted: every read of it parses a line, and none makes the batch wait
	write_fstab(job.vault)
	counts = fstab_reads(monkeypatch)
	one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], counts)
	assert len(committed_versions(job)) == 2
	assert counts['reads'] == 1


@pytest.mark.unit
def test_a_one_file_batch_off_a_pool_reads_fstab_once(job, monkeypatch, poll_fast):
	# fails on main: one read for the batch's look, where each of its three waits read fstab (main: 3) and nothing else did
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	run_backup(job)
	write_fstab(os.path.join(job.root, 'elsewhere'))
	counts = fstab_reads(monkeypatch)
	one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], counts)
	assert len(committed_versions(job)) == 2
	assert counts['reads'] == 1
