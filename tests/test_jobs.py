import contextlib
import errno
import os
import re
import sys
import threading
import time
import types
from collections import OrderedDict
import pytest
import reverberator as rv
import signal
from tests.harness import flag_up, running_job, SeenControl, signatures_of, seed_monitor, wait_until, committed_versions, create_job, rule_row, run_backup, write_rule, wait_for_committed_count, write_fstab
from tests.test_inner_mounts import _mount_line, fake_mount_table  # noqa: F401 (fake_mount_table is the fixture)
from tests.test_history import a_commit_cut_before_its_placement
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
			return rv.VaultInfo({}), None, True
		raise OSError(5, 'Input/output error')
	monkeypatch.setattr(rv, 'do_backup', broken)
	thread, queue = _run_backuper(job, control, to_process=queue, to_process_flag=queued)
	thread.join(timeout=5)
	assert not thread.is_alive() and rv.GREEN_LIGHT.is_set()
	assert 'Input/output error' in control.failure.reason and not control.failure.permanent
	# the batch that failed held one entry, and it is not handed back: the job's next attempt compares the whole tree first
	assert entries == [0, 1]
	assert len(queue) == 0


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
		job=control) is False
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
	control = SeenControl(job.job_name)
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
		threading.Lock(), threading.Event(), job=control)), daemon=True)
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
	assert (out.out + out.err).count('reverberator job j RECOVERED after 1 failed attempts') == 1


@pytest.mark.unit
@pytest.mark.parametrize('ending', ['raises', 'returns'])
@pytest.mark.parametrize('which', ['watcher', 'backuper'])
def test_a_thread_of_a_job_that_ends_fails_the_attempt_and_the_next_commit_says_recovered(monkeypatch, poll_fast, capsys, which, ending):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	ended = []
	def ends(*args, job, **kwargs):
		control = job
		ended.append(control)
		if len(ended) == 1:
			if ending == 'raises':
				raise ValueError('a bug')
			return
		control.mark_committed()
		control.mark_committed()
		control.fail('the test is over', permanent=True)
	def runs(*args, job, **kwargs):
		# the other one ends once its job has failed, whoever says so
		while job.should_run():
			time.sleep(0.01)
	monkeypatch.setattr(rv, which, ends)
	monkeypatch.setattr(rv, {'watcher': 'backuper', 'backuper': 'watcher'}[which], runs)
	thread, result = _run_job_in_thread(rv.JobControl('j'), rv.job_attempt_starter('j', ('j', '/m'), (), ()))
	thread.join(20)
	text = capsys.readouterr().out
	assert result == ['stopped'] and f'reverberator job j FAILED: j {which} exited unexpectedly; retrying in' in text
	assert text.count('reverberator job j RECOVERED after 1 failed attempts') == 1 and ('ValueError: a bug' in text) == (ending == 'raises')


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
	assert 'reverberator job j FAILED: its threads ended unexpectedly; retrying in' in out.out + out.err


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
		0, 60), kwargs=dict(job=control), daemon=True)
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


@contextlib.contextmanager
def _started_with_no_folder(monkeypatch, control, path, args=None):
	'''
	A job of control under run_job() whose monitored path was not there as its rule was read, with its first retry after 0.01 s. Yields (its thread, the flag that each attempt's backuper was given for the monitored
	filesystem, as (flag, the watcher's signature)). args, when given, are the watcher's and the backuper's, which run then; else stand-ins do, that end with their job.
	'''
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	given, signatures = [], []
	if args is None:
		def stand_in(*args, job, monitor_signature=None):
			if len(args) > 8:
				given.append((args[7], signatures[-1]))
			else:
				signatures.append(monitor_signature)
			while job.should_run():
				time.sleep(0.01)
		def backuper(*args, scan_only=False, **kwargs):
			if scan_only:
				return
			wait_until(lambda: len(signatures) > len(given))
			stand_in(*args, **kwargs)
		monkeypatch.setattr(rv, 'watcher', stand_in)
		monkeypatch.setattr(rv, 'backuper', backuper)
	flag = rv.FS_SIGNATURE_MONITOR.register(path, 'auto')
	watcher_args, backuper_args = ((flag, path), (control.job_name, None, None, path, 'v', 'N/A', None, flag)) if args is None else args(flag)
	starter = rv.job_attempt_starter(control.job_name, (control.job_name, path), watcher_args, backuper_args, 'auto')
	thread = threading.Thread(target=rv.run_job, args=(control, starter), daemon=True)
	thread.start()
	try:
		yield thread, given
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=20)
		rv.GREEN_LIGHT.set()
		for signature in [signature for held, signature in rv.FS_SIGNATURE_MONITOR.flags if held == path]:
			for flag in list(rv.FS_SIGNATURE_MONITOR.flags[(path, signature)]):
				rv.FS_SIGNATURE_MONITOR.unregister(path, signature, flag)
		assert not thread.is_alive()


@pytest.mark.unit
@pytest.mark.parametrize('check_result', [False, True])
def test_a_job_whose_folder_was_not_there_is_held_to_the_disk_it_then_finds(tmp_path, monkeypatch, poll_fast, check_result):
	path = str(tmp_path / 'late')
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: ['UUID-A'] if os.path.isdir(p) else [])
	monkeypatch.setattr(rv, 'check_fs_signature', lambda p, signature: check_result if signature == 'UUID-A' else True)
	control = rv.JobControl('j')
	with _started_with_no_folder(monkeypatch, control, path) as (thread, given):
		time.sleep(0.3)
		assert given == [] and thread.is_alive()
		os.makedirs(path)
		wait_until(lambda: given)
		flag, signature = given[0]
		assert signature == 'UUID-A' and rv.FS_SIGNATURE_MONITOR.flags[(path, 'UUID-A')] == [flag] and (path, 'auto') not in rv.FS_SIGNATURE_MONITOR.flags
		if check_result:
			wait_until(flag.is_set, timeout=3, message='the flag set')
		else:
			time.sleep(0.4)
			assert not flag.is_set()
		# and so is each attempt after it, which asks for no signature again
		monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: ['ANOTHER'])
		control.fail('disk gone')
		wait_until(lambda: len(given) == 2)
		assert given[1] == (flag, 'UUID-A')


@pytest.mark.unit
def test_an_attempt_that_cannot_tell_the_disk_of_a_folder_that_was_not_there_fails_and_the_next_asks_again(tmp_path, monkeypatch, poll_fast, capsys):
	# the share that an automounter has for the folder does not come at once
	path, answers = str(tmp_path / 'late'), [[], ['UUID-A']]
	signatures_of(monkeypatch, path, lambda: answers.pop(0))
	monkeypatch.setattr(rv, 'check_fs_signature', lambda p, signature: True)
	with _started_with_no_folder(monkeypatch, rv.JobControl('j'), path) as (_, given):
		os.makedirs(path)
		wait_until(lambda: given)
	assert [signature for _, signature in given] == ['UUID-A'] and answers == []
	assert f'reverberator job j FAILED: the disk that holds {path} cannot be told; retrying in' in capsys.readouterr().out


@pytest.mark.inotify
@pytest.mark.parametrize('goes, lsblk', [('between_batches', 'answers'), ('after_a_failed_attempt', 'answers'), ('in_a_retry_delay', 'answers'), ('between_batches', 'knows_none')])
def test_a_stick_that_comes_after_the_start_and_goes_leaves_no_version_without_its_files(job, monkeypatch, poll_fast, fake_mount_table, goes, lsblk):
	path, stick, bare = job.monitor, os.path.join(job.root, 'stick'), os.path.join(job.root, 'bare')
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	os.rename(path, stick)
	def there():
		return any(point == path for point, _ in rv.current_mount_table())
	if lsblk == 'answers':
		monkeypatch.setattr(rv, 'get_fs_signatures', lambda p: ['UUID-STICK', '/dev/sdz1'] if there() else ['UUID-ROOT', '/dev/sda1'])
		held = 'UUID-STICK'
	else:
		# as of a share or a FUSE filesystem: the mount table alone names what is there
		run = rv.multiCMD.run_command
		monkeypatch.setattr(rv.multiCMD, 'run_command', lambda command, **kwargs: types.SimpleNamespace(returncode=1, stdout=[], stderr=[]) if command[0] == 'lsblk' else run(command, **kwargs))
		held = '/dev/sdz1'
	def comes():
		# never the empty folder and the stick's mount at once, as no mount shows them
		if os.path.isdir(path):
			os.rename(path, bare)
			os.rename(stick, path)
		fake_mount_table.write(_mount_line(40, path, '/dev/sdz1'))
		if not os.path.isdir(path):
			os.rename(stick, path)
	def leaves():
		# the folder that it was mounted at stays, empty
		fake_mount_table.write()
		os.rename(path, stick)
		os.mkdir(path)
	queue, lock, flag = rv.ChangeEventQueue(path), threading.Lock(), threading.Event()
	def args(fs_flag):
		return (fs_flag, path, queue, lock, flag, 0.1, 60), (job.job_name, queue, lock, path, job.vault, 'N/A', flag, fs_flag, True, 0, '0')
	control = rv.JobControl(job.job_name)
	with _started_with_no_folder(monkeypatch, control, path, args) as (thread, _):
		wait_until(lambda: control._waits)
		time.sleep(0.3)
		assert committed_versions(job) == []
		comes()
		v0 = wait_for_committed_count(job, 1, timeout=20)[0]
		assert sorted(os.listdir(v0)) == ['a.txt', 'd'] and (path, held) in rv.FS_SIGNATURE_MONITOR.flags
		if goes == 'after_a_failed_attempt':
			control.fail('disk gone')
			wait_until(lambda: control.failure is None and control._state == 'running', timeout=20)
		elif goes == 'in_a_retry_delay':
			monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 1.5)
			control.fail('disk gone')
			wait_until(lambda: control._state == 'retrying', timeout=20)
		leaves()
		wait_until(lambda: any(path in wait for wait in control._waits), timeout=20, message='the job does not wait for its stick')
		time.sleep(1)
		assert committed_versions(job) == [v0] and sorted(os.listdir(v0)) == ['a.txt', 'd']
		# back, with a change made elsewhere meanwhile
		with open(os.path.join(stick, 'a.txt'), 'w') as f:
			f.write('changed')
		comes()
		v1 = wait_for_committed_count(job, 2, timeout=20)[-1]
		assert open(os.path.join(v1, 'a.txt')).read() == 'changed' and open(os.path.join(v1, 'd', 'b.txt')).read() == 'b'
		assert thread.is_alive()



@pytest.mark.unit
def test_no_signature_is_asked_of_a_bare_folder_under_an_unmounted_fstab_mount(tmp_path, fake_pool, monkeypatch, poll_fast):
	# an app writes into the bare mount point while the disk is out: that folder's signature is the root disk's
	disk = str(tmp_path / 'disk')
	path = os.path.join(disk, 'data')
	os.makedirs(disk)
	write_fstab(disk)
	control, asked = rv.JobControl('j'), signatures_of(monkeypatch, path, lambda: ['ROOT-UUID'])
	with _started_with_no_folder(monkeypatch, control, path) as (thread, given):
		time.sleep(0.2)
		os.makedirs(path)
		time.sleep(0.5)
		assert thread.is_alive() and asked == [] and given == []
		# the wait says the disk's own text, once
		assert [wait[2] for wait in control._waits] == [f'{disk} is not mounted ({rv.FSTAB_PATH} names it)']
		# mounted: the folder is the disk's (the mount shows its own data folder)
		fake_pool.add_mount(disk)
		wait_until(lambda: given)
		assert asked[:1] == [os.path.realpath(path)] and given[0][1] == 'ROOT-UUID'



@contextlib.contextmanager
def _a_job_that_names_no_disk_yet(job, monkeypatch, path=None):
	'''job under run_job() with its real backuper, the signature of its rule auto, and a watcher that only lasts as long as the job. Yields its JobControl.'''
	path = path or job.monitor
	def watcher(*args, job, monitor_signature=None):
		while job.should_run():
			time.sleep(0.01)
	monkeypatch.setattr(rv, 'watcher', watcher)
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	queue, flag = rv.ChangeEventQueue(path), rv.FS_SIGNATURE_MONITOR.register(path, 'auto')
	control = rv.JobControl(job.job_name)
	control.monitor_path, control.job_vault = path, job.job_vault
	starter = rv.job_attempt_starter(job.job_name, (job.job_name, path), (flag, path, queue, threading.Lock(), threading.Event(), 1, 1),
		(job.job_name, queue, threading.Lock(), path, job.vault, 'N/A', threading.Event(), flag, True, 0, '0'), 'auto')
	thread = threading.Thread(target=rv.run_job, args=(control, starter), daemon=True)
	thread.start()
	try:
		yield control
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=20)
		rv.GREEN_LIGHT.set()
		for signature in [signature for held, signature in rv.FS_SIGNATURE_MONITOR.flags if held == path]:
			for each in list(rv.FS_SIGNATURE_MONITOR.flags[(path, signature)]):
				rv.FS_SIGNATURE_MONITOR.unregister(path, signature, each)
		assert not thread.is_alive()


@pytest.mark.unit
@pytest.mark.parametrize('stands', ['nothing', 'a bare mount point', 'the folder'])
def test_the_vault_is_scanned_before_a_job_waits_to_learn_its_disk(job, monkeypatch, stands):
	# FAILS on a draft of round 0.56.12 (a bare mount point, nothing), and on 0.56.11 (nothing): the attempt waited for the monitored folder's disk before anything scanned the vault, so a backup cut right after its
	# commit point stayed hidden from history and restore for as long as that disk was out. With the folder there, the backuper's own scan alone looks
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('b')
	named = a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'))
	away = os.path.join(job.root, 'away')
	if stands != 'the folder':
		os.rename(job.monitor, away)
	if stands == 'a bare mount point':
		os.mkdir(job.monitor)
		write_fstab(job.monitor)
	signatures_of(monkeypatch, job.monitor, lambda: ['UUID-A'])
	# the monitor's first look takes a moment, as it can on a busy host, and comes well within one poll (at this job's folder alone: the monitor can still hold folders of other tests, and asks one after another)
	monkeypatch.setattr(rv, 'check_fs_signature', lambda p, signature: p != job.monitor or time.sleep(0.2) or True)
	monkeypatch.setattr(rv, 'POLL_WAIT_SECONDS', 1.0)
	scans, real = [], rv.get_vault_info
	def scanning(*args, **kwargs):
		scans.append(args)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'get_vault_info', scanning)
	# the backuper reads the skip list once it is past its scan and the wait for the monitored folder
	loads, load = [], rv.JobStartup.load
	monkeypatch.setattr(rv.JobStartup, 'load', lambda self, recorded: loads.append(recorded) or load(self, recorded))
	placed = lambda: [version.name for version in rv.list_versions(job.job_vault)][-1] == named
	attempt_threads = lambda: [thread for thread in threading.enumerate() if thread.name.startswith(f'{job.job_name} ')]
	with _a_job_that_names_no_disk_yet(job, monkeypatch) as control:
		if stands == 'the folder':
			wait_until(lambda: loads)
		wait_until(placed)
		time.sleep(0.3)
		assert len(scans) == 1
		if stands != 'the folder':
			assert [wait[1] for wait in control._waits] == [job.monitor] and attempt_threads() == []
			# the scan was all: once the folder is there the attempt goes on to its threads
			if stands == 'nothing':
				os.rename(away, job.monitor)
			else:
				write_fstab()
			wait_until(lambda: loads)
			assert len(attempt_threads()) == 2


@pytest.mark.unit
@pytest.mark.parametrize('vault', ['none yet', 'on a disk that is out'])
def test_no_vault_is_made_for_a_folder_that_is_not_there(job, monkeypatch, poll_fast, vault):
	# FAILS on a draft of round 0.56.12 (none yet): a typing error in the rule, or two disks that fstab does not name, made <Vault Path>/<job>/ on the disk below
	os.rmdir(job.monitor)
	if vault == 'none yet':
		os.rmdir(job.vault)
	else:
		write_fstab(job.vault)
	with _a_job_that_names_no_disk_yet(job, monkeypatch) as control:
		wait_until(lambda: control._waits)
		time.sleep(0.3)
		assert not os.path.lexists(job.job_vault)
		assert [wait[1] for wait in control._waits] == [job.monitor if vault == 'none yet' else job.vault]
		assert os.path.isdir(job.vault) == (vault != 'none yet')


@pytest.mark.unit
def test_no_alert_for_a_folder_that_came_back_while_the_scan_waited_for_the_vault(job, capsys, monkeypatch, poll_fast):
	# FAILS on a draft of round 0.56.12: once the vault was there, a FAILED marker said that the folder, back for long, was not there yet
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.3)
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	os.rename(job.monitor, os.path.join(job.root, 'away'))
	write_fstab(job.vault)
	loads, load = [], rv.JobStartup.load
	monkeypatch.setattr(rv.JobStartup, 'load', lambda self, recorded: loads.append(recorded) or load(self, recorded))
	capsys.readouterr()
	with _a_job_that_names_no_disk_yet(job, monkeypatch) as control:
		wait_until(lambda: [wait[1] for wait in control._waits] == [job.vault])
		os.rename(os.path.join(job.root, 'away'), job.monitor)
		time.sleep(0.5)
		write_fstab()
		wait_until(lambda: loads)
	assert [line for line in capsys.readouterr().out.split('\n') if 'FAILED' in line and job.monitor in line] == []


@pytest.mark.unit
def test_a_scan_that_fails_before_the_wait_fails_the_attempt_with_its_reason(job, capsys, monkeypatch, poll_fast):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	os.rename(job.monitor, os.path.join(job.root, 'away'))
	def refused(*args, **kwargs):
		raise rv.VaultScanError('the vault is refused')
	monkeypatch.setattr(rv, 'get_vault_info', refused)
	said = []
	def failed():
		said.append(capsys.readouterr().out)
		return f'reverberator job {job.job_name} FAILED: the vault is refused; retrying in' in ''.join(said)
	with _a_job_that_names_no_disk_yet(job, monkeypatch) as control:
		kept = []
		monkeypatch.setattr(control, 'keep_vault_refusal', kept.append)
		wait_until(failed)
		wait_until(lambda: kept)
		assert kept[0] == 'the vault is refused' and not [thread for thread in threading.enumerate() if thread.name.startswith(f'{job.job_name} ')]


@pytest.mark.unit
def test_no_signature_is_asked_behind_a_link_into_the_jobs_own_vault(job, monkeypatch, poll_fast):
	# FAILS on 0.56.5: a job whose folder was missing at the start, with no signature in its row, took that of the vault's filesystem, and once the folder was back on its own it waited for good
	asked = signatures_of(monkeypatch, job.monitor, lambda: ['ITS-OWN-UUID'])
	control = a_waiting_job(job)
	os.symlink(job.job_vault, job.monitor)
	with _started_with_no_folder(monkeypatch, control, job.monitor) as (_, given):
		time.sleep(0.5)
		assert given == [] and asked == []
		assert control._waits[0][2].startswith(f"{job.monitor} leads to {os.path.realpath(job.job_vault)}, which is, holds or lies in the job's own folder in the vault")
		os.unlink(job.monitor)
		os.makedirs(job.monitor)
		wait_until(lambda: given)
		assert asked[0] == os.path.realpath(job.monitor) and given[0][1] == 'ITS-OWN-UUID'



@pytest.mark.unit
@pytest.mark.parametrize('stands, cell', [('a link into its own vault', 'auto'), ('nothing', 'auto'), ('nothing', 'AUTO'), ('nothing', ''), ('the folder of a share that does not come at once', 'auto')])
def test_a_job_whose_rows_disk_cannot_be_told_at_the_start_holds_the_one_its_folder_then_shows(job, tmp_path, monkeypatch, stands, cell):
	# FAILS on 0.56.5 (the link): with the signature auto, a start did not wait to ask for it where the path is there, a link, so the folder brought back was backed up with no signature held until the next start.
	# FAILS on 0.56.11 (the share): the job ran held to no disk, and one that went later read as emptied. FAILS on a draft of round 0.56.12 (AUTO): taken for a disk's name, it never matched, and the job waited for good
	os.makedirs(job.job_vault)
	answers = []
	if stands == 'the folder of a share that does not come at once':
		answers.append([])
	else:
		os.rmdir(job.monitor)
		if stands == 'a link into its own vault':
			os.symlink(job.job_vault, job.monitor)
	write_rule(job, mon_fs_signature=cell)
	monkeypatch.setattr(sys, 'argv', ['reverberator.py', '--no_log', '--quiet', '-ld', str(tmp_path / 'logs'), job.rule_path])
	monkeypatch.setenv('REVERB_POLL_WAIT_SECONDS', '0.05')
	# what run_daemon() sets and leaves set
	for name in ('tl', 'COMPARE_THREADS', 'JOB_RETRY_FIRST_SECONDS', 'JOB_RETRY_MAX_SECONDS', 'DISK_WAIT_GRACE_SECONDS', 'DEBUG', 'STATUS_BOARD'):
		monkeypatch.setattr(rv, name, getattr(rv, name))
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: answers.pop() if answers else ['ITS-OWN-UUID'])
	monkeypatch.setattr(rv, 'watcher', lambda *args, **kwargs: None)
	flags = []
	def backuper(*args, scan_only=False, **kwargs):
		if not scan_only:
			flags.append(args[7])
			rv.GREEN_LIGHT.clear()
	monkeypatch.setattr(rv, 'backuper', backuper)
	def bring_the_folder_back():
		if os.path.islink(job.monitor):
			os.unlink(job.monitor)
		os.makedirs(job.monitor, exist_ok=True)
	timer = threading.Timer(0.2, bring_the_folder_back)
	# a job that waits for good fails the test, and does not hang it
	end = threading.Timer(20, rv.GREEN_LIGHT.clear)
	end.start()
	real_starter = rv.job_attempt_starter
	def starter(*args, **kwargs):
		# asked right after the path was looked at: a slow start cannot find the folder back before that
		timer.start()
		return real_starter(*args, **kwargs)
	monkeypatch.setattr(rv, 'job_attempt_starter', starter)
	handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
	try:
		rv.run_daemon()
	finally:
		end.cancel()
		timer.cancel()
		if timer.is_alive():
			timer.join()
		for sig, handler in handlers.items():
			signal.signal(sig, handler)
	assert len(flags) == 1 and flags[0] in rv.FS_SIGNATURE_MONITOR.flags.get((job.monitor, 'ITS-OWN-UUID'), []) and not answers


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
	def backuper(*args, job):
		args[-1].loaded.set()
		while job.should_run():
			time.sleep(0.01)
	monkeypatch.setattr(rv, 'backuper', backuper)
	real_watcher = rv.watcher
	monkeypatch.setattr(rv, 'watcher', lambda *a, **k: started.append(real_watcher(*a, **k)))
	starter = rv.job_attempt_starter('j', ('j', path), (flag, path, rv.ChangeEventQueue(path), None, None, 1, 1), ('j', None, None, path, 'v', 'N/A', None, flag), 'UUID-RULE')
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
	starter = rv.job_attempt_starter('j', ('j', '/m'), (None, '/m'), ('j', None, None, '/m', 'v', 'N/A', None, None), None,
		dict(full_comparison_interval=3600.0))
	control = rv.JobControl('j')
	control.start_attempt()
	for thread in starter(control, 1):
		thread.join(timeout=5)
	assert got == [dict(full_comparison_interval=3600.0, job=control)]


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
	rv.watchFolder(monitor, rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event(), job=running_job())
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
	rv.follow_inner_mounts(FakeINotify(), str(monitor), table[:2], inner, [None], {}, 0, queue, threading.Lock())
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
@pytest.mark.parametrize('how', ['raises', 'its handler raises too', 'ends by what is no Exception'])
def test_supervise_job_records_a_crash_and_stops_the_others(monkeypatch, how):
	def crashing(*args, **kwargs):
		raise SystemExit(7) if how == 'ends by what is no Exception' else RuntimeError('supervisor bug')
	monkeypatch.setattr(rv, 'run_job', crashing)
	if how == 'its handler raises too':
		def no_room(*args):
			raise MemoryError()
		monkeypatch.setattr(rv, 'daemon_error_log', no_room)
	results, (woken, wake_main) = [None], os.pipe()
	# the main thread waits for the byte with no end: none would leave the daemon asleep for good
	os.set_blocking(woken, False)
	try:
		with contextlib.suppress(MemoryError, SystemExit):
			rv.supervise_job(results, 0, rv.JobControl('j'), None, wake_main)
		assert results == ['crashed'] and not rv.GREEN_LIGHT.is_set() and os.read(woken, 10) == b'\0'
	finally:
		rv.GREEN_LIGHT.set()
		os.close(woken), os.close(wake_main)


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
		rv.job_log('j', f'NOT BACKED UP: /m/d/f: {rv.PATH_TOO_LONG}; {rv.PATH_TOO_LONG_END}'),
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
	rv.watchFolder(monitor, rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event(), job=running_job())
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
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, flag_up()),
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
	# wait for the locks, for do_backup()'s check of the monitored mount and its paused set (D7); one after the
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
