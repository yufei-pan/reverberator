import json
import os
import threading
import time
import pytest
import reverberator as rv
from tests.harness import seed_monitor, write_rule, wait_for_committed_count, wait_until
from tests.test_history import cut_shape, t_b_opening, t_c_opening, the_daemons_job, v3_and_its_list_moved_out, v3_with_no_list, write
from tests.test_jobs import _attempts
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)


def _read(path):
	try:
		with open(path) as f:
			return json.load(f)
	except (OSError, ValueError):
		return None


@pytest.fixture
def board(tmp_path):
	rv.STATUS_BOARD = rv.StatusBoard(str(tmp_path / 'state'), '/r.tsv')
	return rv.STATUS_BOARD


@pytest.fixture
def read_job(tmp_path):
	return lambda name: _read(tmp_path / 'state' / f'job-{name}.json')


@pytest.mark.unit
def test_status_board_writes_the_daemon_record(tmp_path):
	rv.StatusBoard(str(tmp_path / 's'), '/etc/r.tsv')
	with open(tmp_path / 's' / 'daemon.json') as f:
		record = json.load(f)
	assert record['pid'] == os.getpid() and record['start_ticks'] == rv.process_start_ticks(os.getpid())
	assert record['version'] == rv.__version__ and record['rule_path'] == '/etc/r.tsv'


@pytest.mark.unit
def test_status_board_never_raises(tmp_path):
	(tmp_path / 'file').write_text('x')
	board = rv.StatusBoard(str(tmp_path / 'file'), '/r.tsv')
	board.write_job('j', {'state': 'running'})


@pytest.mark.unit
def test_state_dir_path_prefers_override_then_environment(monkeypatch):
	monkeypatch.setenv('REVERB_STATE_DIR', '/env')
	assert rv.state_dir_path('/x') == '/x' and rv.state_dir_path() == '/env'
	monkeypatch.delenv('REVERB_STATE_DIR')
	assert rv.state_dir_path() == rv.DEFAULT_STATE_DIR


@pytest.mark.unit
def test_process_start_ticks_is_none_for_a_missing_process():
	assert rv.process_start_ticks(2 ** 22 + 12345) is None


@pytest.mark.unit
def test_waits_publish_waiting_until_the_last_ends(board, read_job):
	job = rv.JobControl('j')
	job.start_attempt()
	job.set_state('running')
	a = job.begin_wait('/v', 'vault filesystem not ready')
	b = job.begin_wait('/m', 'monitored filesystem not ready')
	assert read_job('j')['state'] == 'waiting' and read_job('j')['detail'] == '/v: vault filesystem not ready'
	job.end_wait(a)
	assert read_job('j')['state'] == 'waiting' and read_job('j')['detail'].startswith('/m')
	job.end_wait(b)
	assert read_job('j')['state'] == 'running'


@pytest.mark.unit
def test_wait_for_path_reports_waiting(tmp_path, board, read_job, poll_fast):
	flag = threading.Event()
	flag.set()
	path = str(tmp_path / 'later')
	job = rv.JobControl('j')
	job.start_attempt()
	job.set_state('running')
	result = []
	thread = threading.Thread(target=lambda: result.append(rv.wait_for_path(job, flag, path, 'vault filesystem not ready')))
	thread.start()
	wait_until(lambda: (read_job('j') or {}).get('state') == 'waiting')
	assert read_job('j')['detail'] == f'{path}: vault filesystem not ready'
	os.makedirs(path)
	thread.join(5)
	assert result == [True] and read_job('j')['state'] == 'running'


@pytest.mark.unit
def test_run_job_publishes_retrying_then_stopped(board, read_job, monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.3)
	start_attempt, _ = _attempts([('fail', 'disk gone'), ('fail', 'bad pattern', True)])
	seen = []

	def retrying():
		# the time first: the record read after it was still the one waiting for its retry
		seen.append((time.time(), read_job('j')))
		return (seen[-1][1] or {}).get('state') == 'retrying'
	thread = threading.Thread(target=rv.run_job, args=(rv.JobControl('j'), start_attempt))
	thread.start()
	wait_until(retrying)
	read_at, record = seen[-1]
	assert record['detail'] == 'disk gone' and record['failures'] == 1 and record['retry_at'] > read_at
	thread.join(10)
	stopped = read_job('j')
	assert stopped['state'] == 'stopped' and stopped['detail'] == 'bad pattern'


@pytest.mark.unit
def test_a_monitor_gate_wait_shows_what_it_waits_for_now(tmp_path, board, read_job, monkeypatch, poll_fast):
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 60)
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: [])
	path = str(tmp_path / 'late')
	gate = rv.MonitorGate(path, threading.Event(), 'auto')
	job = rv.JobControl('j')
	job.start_attempt()
	job.set_state('starting')
	result = []
	thread = threading.Thread(target=lambda: result.append(gate.resolve(job)), daemon=True)
	thread.start()
	try:
		wait_until(lambda: (read_job('j') or {}).get('detail') == f'{path}: monitored path not there yet')
		since = read_job('j')['since']
		os.makedirs(path)
		# the path is there, but its disk cannot be told yet
		wait_until(lambda: (read_job('j') or {}).get('detail') == f'{path}: monitored filesystem signature unknown')
		assert read_job('j')['state'] == 'waiting' and read_job('j')['since'] == since
	finally:
		job.fail('stop')
		thread.join(timeout=2)
	assert result == [False] and read_job('j')['state'] == 'starting'


@pytest.mark.unit
def test_a_stalled_status_write_holds_up_no_other_job_thread(board, read_job):
	job = rv.JobControl('j')
	job.start_attempt()
	writing, release = threading.Event(), threading.Event()
	write_job = board.write_job
	def stalled(name, record):
		if record['state'] == 'running':
			writing.set()
			release.wait(5)
		write_job(name, record)
	board.write_job = stalled
	publisher = threading.Thread(target=job.set_state, args=('running',))
	publisher.start()
	later = threading.Thread(target=job.set_state, args=('stopped', 'bad pattern'))
	try:
		assert writing.wait(2)
		# fail() and should_run() take the job's lock, which no status write holds
		failed = threading.Thread(target=job.fail, args=('disk gone',), daemon=True)
		failed.start()
		failed.join(1)
		assert not failed.is_alive() and not job.should_run()
		later.start()
	finally:
		release.set()
		publisher.join(5)
		if later.ident is not None:
			later.join(5)
	# the records are written in the order they were taken
	assert read_job('j')['state'] == 'stopped'


@pytest.mark.unit
def test_status_board_logs_one_error_for_writes_failing_together(tmp_path, capsys):
	main = threading.current_thread()
	class RacingBoard(rv.StatusBoard):
		# another job's write fails while this one has just found no error logged yet
		@property
		def _failed(self):
			failed = self.__dict__.get('failed', False)
			if not failed and threading.current_thread() is main and self.state_dir == str(blocker):
				other = threading.Thread(target=self.write_job, args=('k', {}))
				other.start()
				other.join(0.3)
				self.others.append(other)
			return failed
		@_failed.setter
		def _failed(self, value):
			self.__dict__['failed'] = value
	blocker = tmp_path / 'file'
	blocker.write_text('x')
	board = RacingBoard(str(tmp_path / 'state'), '/r.tsv')
	board.others = []
	board.state_dir = str(blocker)
	board.write_job('j', {})
	for other in board.others:
		other.join(5)
	assert capsys.readouterr().out.count('Cannot write status files') == 1


@pytest.mark.unit
def test_a_failed_status_write_leaves_no_temp_file_and_logs_once(tmp_path, capsys):
	state = tmp_path / 'state'
	board = rv.StatusBoard(str(state), '/r.tsv')
	capsys.readouterr()
	# a record json cannot write fails after the temp file was made: the file must not stay, the old record must
	board.write_job('j', {'state': 'running'})
	board.write_job('j', {'state': object()})
	board.write_job('k', {'state': object()})
	assert sorted(os.listdir(state)) == ['daemon.json', 'job-j.json']
	assert _read(state / 'job-j.json') == {'state': 'running'}
	assert capsys.readouterr().out.count('Cannot write status files') == 1


@pytest.mark.unit
def test_mark_committed_records_last_success(board, read_job):
	job = rv.JobControl('j')
	job.set_state('running')
	assert read_job('j')['last_success'] is None
	before = time.time()
	job.mark_committed()
	assert read_job('j')['last_success'] >= before


@pytest.mark.unit
@pytest.mark.parametrize('state', ['t_b', 't_c'])
def test_the_vault_scans_refusal_is_kept_in_the_jobs_record_through_the_next_start_until_a_scan_reads_the_vault(job, tmp_path, board, monkeypatch, poll_fast, root_records, state):
	# FAILS: 0.56.1 (and 175bd39, this task's parent) keeps no vault_refusal in the job's record (the first assertion below): its refusal
	# shows there only as the retrying state's detail, which the next attempt's start empties. Round 0.56.2, spec section 12 (Q129 (1)): the
	# daemon's own path (the_daemons_job(): run_job() with each attempt the real backuper(), retries 0.3 s apart and doubling), its scan
	# refusing the vault in [t_b] T-B's state as the daemon refuses it (V3's folder and its change list both moved out, the vault database
	# naming V3) or [t_c] T-C's (V3 with no change list, the database emptied, current_version naming V3). Each refused attempt's retrying
	# record holds vault_refusal: the scan's VaultScanError's whole text (the record's detail, which the FAILED line logs; T-B's or T-C's own)
	# and the time of that scan, after the job began and before that record; the next attempt's start (state starting, detail emptied) keeps
	# it, and that attempt's refused scan writes its own time. [t_b] Then the refusal's own step (V3's folder and its list put back): the next
	# attempt's scan reads the vault, the key goes, and no record after that holds one or says retrying
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.3)
	if state == 't_b':
		v3, folder, listed = v3_and_its_list_moved_out(job, tmp_path)
		opening = t_b_opening(job, v3)
	else:
		opening = t_c_opening(job, v3_with_no_list(job))
	began = time.time()
	with the_daemons_job(job) as records:
		retrying = lambda: [record for record in records if record['state'] == 'retrying']
		wait_until(lambda: len(retrying()) >= 2, timeout=30, message='the job was not refused twice')
		first, second = retrying()[:2]
		assert 'vault_refusal' in first, first
		refusal = first['vault_refusal']
		assert refusal['reason'] == first['detail'] and refusal['reason'].startswith(opening), refusal
		assert began <= refusal['time'] <= first['updated'], (began, refusal, first)
		# the next attempt's start keeps it, detail emptied; its scan's refusal is a new one, with its own time
		between = records[records.index(first) + 1:records.index(second)]
		started = [record for record in between if record['state'] == 'starting']
		assert started and started[0]['detail'] == '' and started[0]['vault_refusal'] == refusal, between
		assert second['vault_refusal']['reason'] == refusal['reason'] and second['vault_refusal']['time'] > refusal['time'], second
		if state == 't_b':
			os.rename(folder, v3.path)
			os.rename(listed, v3.change_list)
			put_right = len(records)
			wait_until(lambda: any('vault_refusal' not in record for record in records[put_right:]), timeout=30, message='no scan read the vault')
	if state == 't_b':
		cleared = next(index for index in range(put_right, len(records)) if 'vault_refusal' not in records[index])
		assert all('vault_refusal' not in record and record['state'] != 'retrying' for record in records[cleared:]), records[cleared:]


@pytest.mark.unit
def test_a_healthy_jobs_records_hold_no_vault_refusal_and_its_scan_writes_none(job, tmp_path, board, poll_fast, root_records):
	# pin: 0.56.1 writes these same records. Round 0.56.2, spec section 12: a scan that reads the vault drops a refusal only where one is
	# kept, so a healthy attempt writes no record more: the daemon's own path (the_daemons_job()) on cut_shape()'s V0 and V1 with c.txt made
	# since, which the start's full comparison commits as V2. Up to that commit's record (the first with last_success) every record written
	# changes something of the one before it ('updated' aside: the start, running, a wait for the vault's disk and its end, as the run gives
	# them), so the scan that read the vault wrote none, and no record holds vault_refusal
	cut_shape(job)
	write(job, 'c.txt', 'c')
	with the_daemons_job(job) as records:
		wait_until(lambda: any(record['last_success'] for record in records), timeout=30, message='the start did not commit')
	committed = next(index for index, record in enumerate(records) if record['last_success'])
	same = lambda record: {key: value for key, value in record.items() if key != 'updated'}
	assert records[0]['state'] == 'starting' and all(same(records[index]) != same(records[index - 1]) for index in range(1, committed + 1)), records
	assert not any('vault_refusal' in record for record in records), records


@pytest.mark.process
def test_daemon_writes_status_files(job, run_reverberator, tmp_path):
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1)
	state = tmp_path / 'state'
	wait_until(lambda: (_read(state / 'job-job.json') or {}).get('last_success'))
	assert _read(state / 'daemon.json')['rule_path'] == os.path.abspath(job.rule_path)
	assert _read(state / 'job-job.json')['state'] == 'running'
