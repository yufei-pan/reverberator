import json
import os
import signal
import subprocess
import sys

import pytest
import reverberator as rv
from tests.harness import write_rule, rule_row, create_job

pytestmark = pytest.mark.unit


@pytest.fixture
def start(tmp_path, monkeypatch):
	'''
	start(rule_path): a start of the daemon on rule_path, with stand-ins for the two threads of a job, which end it once each job has started. Gives {job name: (the arguments its watcher got, those its
	backuper got)}. The state folder is the test's.
	'''
	def run(rule_path, jobs = 1, extra = ()):
		monkeypatch.setattr(sys, 'argv', ['reverberator.py', '--no_log', '-ld', str(tmp_path / 'logs'), *extra, *([rule_path] if rule_path else [])])
		monkeypatch.setenv('REVERB_POLL_WAIT_SECONDS', '0.05')
		monkeypatch.setenv('REVERB_STATE_DIR', str(tmp_path / 'state'))
		# what run_daemon() sets and leaves set
		for name in ('tl', 'COMPARE_THREADS', 'POLL_WAIT_SECONDS', 'JOB_RETRY_FIRST_SECONDS', 'JOB_RETRY_MAX_SECONDS', 'DISK_WAIT_GRACE_SECONDS', 'DEBUG', 'STATUS_BOARD', 'POOL_BRANCHES'):
			monkeypatch.setattr(rv, name, getattr(rv, name))
		started = {}
		def stand_in(which):
			def thread(*args, **kwargs):
				job = args[-1] if which else args[-2]
				started.setdefault(job.job_name, {})[which] = args
				if sum(len(found) for found in started.values()) == 2 * jobs:
					rv.GREEN_LIGHT.clear()
				while rv.GREEN_LIGHT.is_set() and job.should_run():
					rv.time.sleep(0.01)
			return thread
		monkeypatch.setattr(rv, 'watcher', stand_in(0))
		monkeypatch.setattr(rv, 'backuper', stand_in(1))
		handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
		try:
			rv.run_daemon()
		finally:
			for sig, handler in handlers.items():
				signal.signal(sig, handler)
			rv.GREEN_LIGHT.set()
		return {name: (found[0], found[1]) for name, found in started.items()}
	return run


def test_the_intervals_reach_the_watcher_in_seconds(job, start):
	# FAILS on 0.56.5: both cells gave their defaults, 60 s and a day, each with an ERROR line
	write_rule(job, min_snapshot='1h', max_snapshot='12h')
	watcher, _ = start(job.rule_path)[job.job_name]
	assert watcher[6:8] == (3600, 43200)


def test_a_blank_before_a_yes_in_only_sync_attributes_is_no_part_of_the_word(job, start):
	# FAILS on 0.56.5 and on 0.56.7 as built: ' true' was read as no, with no line
	write_rule(job, only_sync_attributes=' true')
	_, backuper = start(job.rule_path)[job.job_name]
	assert backuper[8] is True


def _crossed(tmp_path, a_vault='b/vaults', b_vault='a/vaults', a_list='', b_list=''):
	'''Two jobs, a and b, each with a folder of its name; the vault of each where its argument says. The rule file's path.'''
	jobs = []
	for name, vault, skip_list in (('a', a_vault, a_list), ('b', b_vault, b_list)):
		os.makedirs(tmp_path / name, exist_ok=True)
		os.makedirs(tmp_path / vault, exist_ok=True)
		if skip_list:
			(tmp_path / f'{name}.skip').write_text(skip_list + '\n')
		jobs.append(rule_row(create_job(str(tmp_path / 'unused'), name)._replace(monitor=str(tmp_path / name), vault=str(tmp_path / vault)), skip_list_file=f'{name}.skip' if skip_list else ''))
	path = tmp_path / 'rules.tsv'
	path.write_text(''.join('\t'.join(row) + '\n' for row in (rv.REVERB_RULE_TSV_HEADER[:12], *jobs)))
	return str(path)


@pytest.mark.parametrize('given, copies', [((), 2 * os.cpu_count()), (('-t', '0'), 200000), (('-t', '-3'), 3 * os.cpu_count()), (('--threads', '5'), 5)], ids=['default', '0', 'below_0', 'above_0'])
def test_each_job_has_the_copies_at_once_that_threads_gives(tmp_path, start, given, copies):
	# FAILS: one set of that size, for all jobs together
	sets = [backuper[-1].copy_permits for _, backuper in start(_crossed(tmp_path, 'vaults', 'vaults'), jobs=2, extra=given).values()]
	assert [permits._value for permits in sets] == [copies, copies] and sets[0] is not sets[1]


def _entangled(out):
	return [line for line in out.splitlines() if 'back up each other for good' in line]


def test_two_jobs_that_back_up_each_others_vault_are_told_once_with_the_patterns_that_part_them(tmp_path, start, capsys):
	# FAILS on 0.56.5: no line. Both jobs start all the same
	path = _crossed(tmp_path, a_vault='b/my [vaults]')
	assert sorted(start(path, jobs=2)) == ['a', 'b']
	line, = _entangled(capsys.readouterr().out)
	assert f'Warning: Jobs a and b back up each other for good: the vault of each ({tmp_path}/b/my [vaults]/a, {tmp_path}/a/vaults/b) lies in the folder the other watches' in line
	assert line.endswith(r'Leave one of the two out with a line in a Skip List File: /vaults/b/ in that of a, or /my \[vaults\]/a/ in that of b')
	# either pattern, written down as the line has it, ends both the loop and the line
	for lists in ({'a_list': '/vaults/b/'}, {'b_list': r'/my \[vaults\]/a/'}):
		rv.warn_of_entangled_vaults(rv.parse_rules(_crossed(tmp_path, a_vault='b/my [vaults]', **lists)), path)
		assert _entangled(capsys.readouterr().out) == []


@pytest.mark.parametrize('where, told', [({'b_vault': 'elsewhere'}, 0), ({'a_vault': 'b', 'b_vault': 'a'}, 1), ({'a_list': '*.tmp'}, 1), ({'a_list': 'vaults/'}, 0), ({'a_list': '[z-a]'}, 1), ({'b_vault': 'way/vaults'}, 1), ({'a_list': '/vaults/b/**'}, 0), ({'b_list': '/vaults/a/**'}, 0),
	({'a_list': '/vaults/b/*/'}, 1), ({'a_list': '/vaults/b/V*'}, 1), ({'a_list': 'V*/'}, 1), ({'a_list': '/vaults/b/'}, 0), ({'a_list': '/vaults/b/*'}, 0), ({'a_list': '/vaults/**/'}, 0)],
	ids=['one_way_alone', 'right_below', 'another_pattern', 'a_folder_above_it', 'a_list_that_cannot_be_read', 'a_vault_path_through_a_link', 'all_in_it', 'all_in_the_other',
		'the_folders_in_it', 'its_version_folders', 'version_folders_anywhere', 'the_folder_itself', 'each_entry_of_it', 'every_folder_below_one_above_it'])
def test_only_jobs_that_go_round_are_told(where, told, tmp_path, capsys):
	# 'way' is a link to a's folder: the real paths decide, as the daemon watches them
	os.symlink('a', tmp_path / 'way')
	path = _crossed(tmp_path, **where)
	rv.warn_of_entangled_vaults(rv.parse_rules(path), path)
	assert len(_entangled(capsys.readouterr().out)) == told


def test_a_start_notes_the_rule_file_as_it_leaves_it_and_marks_its_records_as_its_own(job, start, tmp_path, monkeypatch):
	# FAILS on 0.56.5: neither key. The row is written back first, so what is noted is the file with it
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'])
	write_rule(job, mon_fs_signature='auto')
	start(job.rule_path)
	assert 'fake-uuid' in open(job.rule_path).read()
	daemon, record = (json.loads((tmp_path / 'state' / f'{name}.json').read_text()) for name in ('daemon', f'job-{job.job_name}'))
	assert daemon['rule_file'] == rv.rule_file_stamp(job.rule_path) and record['start_ticks'] == daemon['start_ticks'] == rv.process_start_ticks(os.getpid())


def test_a_record_of_this_very_process_keeps_no_start_from_running(job, start):
	# the record a start left names this process and this rule file: it is no other daemon
	write_rule(job)
	assert list(start(job.rule_path)) == list(start(job.rule_path)) == [job.job_name]


def test_a_sample_rule_file_is_written_while_a_running_daemon_goes_by_that_path(tmp_path, start):
	# FAILS where the look for a running daemon takes this start too: a sample writes into no vault. The record names a live process that is not this one
	path = str(tmp_path / 'rules.tsv')
	with subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.read()'], stdin=subprocess.PIPE) as daemon:
		os.makedirs(tmp_path / 'state')
		(tmp_path / 'state' / 'daemon.json').write_text(json.dumps({'pid': daemon.pid, 'start_ticks': rv.process_start_ticks(daemon.pid), 'started_at': 0, 'rule_path': path}))
		assert start(path, jobs=0, extra=['--drop-sample-rule']) == {}
	assert os.path.isfile(path)


def test_a_start_with_no_rule_file_given_runs_on_the_standard_one_and_says_so(job, start, monkeypatch, capsys):
	write_rule(job)
	monkeypatch.setattr(rv, 'DEFAULT_RULE_PATH', job.rule_path)
	assert list(start(None)) == [job.job_name]
	assert f"'{job.rule_path}' (no RULE_PATH was given: taking the standard one)\n" in capsys.readouterr().out
