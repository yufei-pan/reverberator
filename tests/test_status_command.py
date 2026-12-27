import errno
import json
import shutil
import os
import subprocess
import sys
import time
import pytest
import reverberator as rv
from tests.harness import create_job, rule_row, write_rule, write_committed_version, reverberator_script


def state_dir(tmp_path):
	return str(tmp_path / 'state')


def write_state(tmp_path, name, record):
	os.makedirs(state_dir(tmp_path), exist_ok=True)
	with open(os.path.join(state_dir(tmp_path), name), 'w') as f:
		f.write(record if isinstance(record, str) else json.dumps(record))


def daemon_record(job, pid = None, ticks_shift = 0, started_at = None):
	pid = os.getpid() if pid is None else pid
	return {'pid': pid, 'start_ticks': rv.process_start_ticks(pid) + ticks_shift, 'version': 0.38,
		'started_at': time.time() - 100 if started_at is None else started_at, 'rule_path': job.rule_path}


def job_record(job, state = 'running', **fields):
	record = {'job': job.job_name, 'state': state, 'detail': '', 'since': time.time() - 50, 'retry_at': None,
		'failures': 0, 'last_success': None, 'updated': time.time() - 10}
	record.update(fields)
	return record


def two_versions(job, keep = '0'):
	write_rule(job, keep_n_versions=keep)
	write_committed_version(job, 0, {'a': 'x'}, timestamp='2021-01-01_00-00-00_-0800')
	write_committed_version(job, 1, {'a': 'xy'}, timestamp='2021-01-02_00-00-00_-0800')


def status(tmp_path, capsys, *extra):
	code = rv.run_command(['status', '--state_dir', state_dir(tmp_path), *extra])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


@pytest.mark.unit
def test_main_dispatches_commands_and_keeps_the_daemon_argv(monkeypatch):
	calls = []
	monkeypatch.setattr(rv, 'run_command', lambda argv: calls.append(('cmd', argv)) or 0)
	monkeypatch.setattr(rv, 'run_daemon', lambda: calls.append(('daemon',)))
	# the real one would wrap pytest's capture streams for the rest of the session
	monkeypatch.setattr(rv, 'install_daemon_output', lambda: calls.append(('install',)))
	with pytest.raises(SystemExit):
		rv.main(['status'])
	rv.main(['-t', '6', 'rule.tsv'])
	# the daemon path installs its output between the command check and run_daemon; a command never does
	assert calls == [('cmd', ['status']), ('install',), ('daemon',)]


@pytest.mark.unit
def test_command_args_define_all_three_commands():
	args = rv.get_command_args(['restore', 'p', 'd', '--job', 'j', '--version', '3', '--at', 'x', '--in-place', '--threads', '2', '--yes', '--rule', 'r', '--state_dir', 's'])
	assert (args.command, args.path, args.dest, args.job, args.version, args.at, args.in_place, args.threads, args.yes, args.rule, args.state_dir) == ('restore', 'p', 'd', 'j', 3, 'x', True, 2, True, 'r', 's')
	assert rv.get_command_args(['history', 'p', '--files']).files is True
	assert rv.get_command_args(['status']).rule is None


@pytest.mark.unit
def test_restore_runs_four_copies_at_once_by_default(capsys):
	# however many processors there are, so a restore does not keep the vault disk busy with more by default
	assert rv.get_command_args(['restore', 'p']).threads == 4
	with pytest.raises(SystemExit):
		rv.get_command_args(['restore', '--help'])
	assert 'Copies to run at once (default 4)' in ' '.join(capsys.readouterr().out.split())


@pytest.mark.unit
def test_status_with_a_live_daemon(job, tmp_path, capsys):
	two_versions(job, keep='5')
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	code, out, err = status(tmp_path, capsys)
	assert code == 0 and err == ''
	assert 'running since' in out and f'(pid {os.getpid()})' in out and f'rules {job.rule_path}' in out
	assert 'last known' not in out
	assert f'{job.job_name}  ' in out and ' running\n' in out
	assert 'last backup 2021-01-02 00:00 (V1)' in out
	assert '2 versions (limit 5), oldest V0 2021-01-01 00:00' in out
	assert 'no limit' in out and 'inodes' in out


@pytest.mark.unit
def test_status_after_the_daemon_died(job, tmp_path, capsys):
	two_versions(job)
	proc = subprocess.Popen([sys.executable, '-c', 'pass'])
	proc.wait()
	record = daemon_record(job)
	record['pid'] = proc.pid
	write_state(tmp_path, 'daemon.json', record)
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	code, out, err = status(tmp_path, capsys)
	assert code == 0
	assert 'reverberator is not running (last started ' in out
	assert 'last known: running' in out


@pytest.mark.unit
def test_status_with_a_reused_pid(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job, ticks_shift=1))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	code, out, err = status(tmp_path, capsys)
	assert code == 0 and 'is not running' in out and 'last known: running' in out


@pytest.mark.unit
@pytest.mark.parametrize('clock', [-7200, 0, 7200], ids=['set_back', 'right', 'set_forward'])
@pytest.mark.parametrize('run, last_known', [(-1, True), (0, False)], ids=['an_earlier_run', 'this_run'])
def test_a_record_is_the_running_daemons_by_its_start_ticks_whatever_the_clock_did(run, last_known, clock, job, tmp_path, capsys):
	# FAILS on 0.56.5, which went by the clock: [this_run] once it was set back after the start, a healthy job read as last known for as long; [an_earlier_run] the reverse
	two_versions(job)
	daemon = daemon_record(job, started_at=time.time() - 10)
	write_state(tmp_path, 'daemon.json', daemon)
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, updated=time.time() - 5 + clock, start_ticks=daemon['start_ticks'] + run))
	code, out, err = status(tmp_path, capsys)
	assert 'running since' in out and ('last known: running' in out) == last_known
	assert status_json(tmp_path, capsys)[1]['jobs'][0]['last_known'] is last_known


@pytest.mark.unit
@pytest.mark.parametrize('updated, last_known', [(-5, False), (-20, True)], ids=['written_since_the_start', 'written_before_it'])
def test_an_older_releases_record_with_no_start_ticks_is_told_by_the_clock(updated, last_known, job, tmp_path, capsys):
	# FAILS on 0.56.7 as built for [written_before_it]: taken for the running daemon's, so a job taken out of the rules, or a start that had not reached its jobs yet, showed an old record as running
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job, started_at=time.time() - 10))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, updated=time.time() + updated))
	code, out, err = status(tmp_path, capsys)
	assert 'running since' in out and ('last known: running' in out) == last_known
	assert status_json(tmp_path, capsys)[1]['jobs'][0]['last_known'] is last_known


@pytest.mark.unit
def test_status_says_that_the_rule_file_was_changed_since_the_daemon_read_it(job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.5: status showed the limits of the file as it is now as if they were in force, with no word
	two_versions(job, keep='3')
	monkeypatch.setattr(rv, 'STATUS_BOARD', rv.StatusBoard(state_dir(tmp_path), job.rule_path))
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'])
	said = 'the rule file was changed since the daemon read it: restart reverberator for the change to count'
	told = lambda *extra: (said in status(tmp_path, capsys, *extra)[1], status_json(tmp_path, capsys, *extra)[1]['daemon']['rule_changed'])
	# a daemon that has not read its rules yet, or an older release's: nothing is told
	assert told() == (False, None)
	# what the daemon itself writes back into the file is no change
	write_rule(job, keep_n_versions='3', mon_fs_signature='auto')
	rv.parse_rules(job.rule_path)
	assert open(job.rule_path).read().count('fake-uuid') == 1 and told() == (False, False)
	# the commands read it, and change nothing of that
	rv.parse_rules(job.rule_path, read_only=True)
	assert told() == (False, False)
	text = open(job.rule_path).read()
	open(job.rule_path, 'w').write(text.replace('\t3\t', '\t30\t'))
	assert told() == (True, True)
	# another file than the daemon's says nothing of the daemon's, however the daemon's own is named
	other = tmp_path / 'other.tsv'
	other.write_text(text)
	assert told('--rule', str(other)) == (False, None) and told('--rule', f'{tmp_path}/./{os.path.relpath(job.rule_path, tmp_path)}') == (True, True)
	# the next start reads the change
	rv.parse_rules(job.rule_path)
	assert told() == (False, False)
	# with no daemon running there is nothing to restart
	record = daemon_record(job, ticks_shift=1)
	write_state(tmp_path, 'daemon.json', {**record, 'rule_file': [1, 1]})
	assert told() == (False, None)


@pytest.mark.unit
def test_an_edit_made_while_the_daemon_reads_its_rules_shows_as_one_made_since(job, tmp_path, capsys, monkeypatch):
	two_versions(job, keep='3')
	monkeypatch.setattr(rv, 'STATUS_BOARD', rv.StatusBoard(state_dir(tmp_path), job.rule_path))
	real = rv.TSVZ.readTabularFile
	def reading(*args, **kwargs):
		rules = real(*args, **kwargs)
		open(job.rule_path, 'a').write('# edited\n')
		return rules
	monkeypatch.setattr(rv.TSVZ, 'readTabularFile', reading)
	rv.parse_rules(job.rule_path)
	monkeypatch.undo()
	assert status_json(tmp_path, capsys)[1]['daemon']['rule_changed'] is True


@pytest.mark.unit
def test_an_edit_saved_before_what_a_start_writes_back_shows_as_one_made_since(job, tmp_path, capsys, monkeypatch):
	# FAILS: the edit is kept by the write-back, and the file's stamp was taken anew after it, so that status never said the change
	two_versions(job, keep='3')
	write_rule(job, keep_n_versions='3', mon_fs_signature='auto')
	monkeypatch.setattr(rv, 'STATUS_BOARD', rv.StatusBoard(state_dir(tmp_path), job.rule_path))
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'])
	real = rv.TSVZ.readTabularFile
	def reading(*args, **kwargs):
		rules = real(*args, **kwargs)
		open(job.rule_path, 'a').write('# edited\n')
		return rules
	monkeypatch.setattr(rv.TSVZ, 'readTabularFile', reading)
	rv.parse_rules(job.rule_path)
	monkeypatch.undo()
	with open(job.rule_path, encoding='utf-8') as f:
		written = f.read()
	assert 'fake-uuid' in written and '# edited' in written
	capsys.readouterr()
	assert status_json(tmp_path, capsys)[1]['daemon']['rule_changed'] is True


@pytest.mark.unit
def test_status_says_since_when_a_first_backup_runs(job, tmp_path, capsys):
	# FAILS on 0.56.5: "running", "no versions yet" for hours, as of a job that hangs. By the time in the name of the folder it is made in: the job's record moves with each wait
	write_rule(job)
	since = 1797735845
	write_state(tmp_path, 'daemon.json', daemon_record(job, started_at=since - 10.5))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	# the folder is not made yet: the tree is still walked for its watches
	os.makedirs(job.job_vault)
	assert '  no versions yet\n' in status(tmp_path, capsys)[1] and status_json(tmp_path, capsys)[1]['jobs'][0]['first_backup_since'] is None
	os.makedirs(os.path.join(job.job_vault, 'V0--2026-12-20_03-04-05_+0000'))
	assert f'  no versions yet: the first backup, a copy of everything, has been running since {rv.show_time(since)} (cut short, it begins again from nothing)\n' in status(tmp_path, capsys)[1]
	assert status_json(tmp_path, capsys)[1]['jobs'][0]['first_backup_since'] == since
	# FAILS on 0.56.7 as built: nor does a daemon started since the folder was begun, for as long as it takes to remove that folder, whose time was taken for the new backup's
	write_state(tmp_path, 'daemon.json', daemon_record(job, started_at=since + 1))
	assert '  no versions yet\n' in status(tmp_path, capsys)[1] and status_json(tmp_path, capsys)[1]['jobs'][0]['first_backup_since'] is None
	# one begun in the second the daemon started in is its own
	write_state(tmp_path, 'daemon.json', daemon_record(job, started_at=since + 0.7))
	assert status_json(tmp_path, capsys)[1]['jobs'][0]['first_backup_since'] == since
	# a job that does not run makes none: its folder is what a cut left
	for fields in ({'state': 'retrying', 'retry_at': 5}, {'state': 'waiting'}, {'start_ticks': 1}):
		write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, **fields))
		assert '  no versions yet\n' in status(tmp_path, capsys)[1]


@pytest.mark.unit
def test_status_looks_at_no_monitored_path(job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.5: status looked at each job's monitored path, which it does not show, so one on a disk or a server that does not answer held it up for good
	two_versions(job, keep='5')
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	monkeypatch.chdir(tmp_path)
	for name in ('stat', 'lstat', 'readlink', 'listdir', 'scandir', 'open', 'statvfs'):
		def looked(path, *args, real = getattr(os, name), **kwargs):
			assert isinstance(path, int) or not os.fsdecode(path).startswith(job.monitor), f'{real} of {path}'
			return real(path, *args, **kwargs)
		monkeypatch.setattr(os, name, looked)
	code, out, err = status(tmp_path, capsys)
	monkeypatch.undo()
	assert (code, err) == (0, '') and '2 versions (limit 5)' in out


@pytest.mark.unit
def test_status_state_phrases(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	at = time.mktime((2026, 10, 19, 8, 40, 0, 0, 0, -1))
	now = time.time()
	cases = [
		(dict(state='retrying', detail='boom', failures=3, retry_at=now), f'retrying at {time.strftime("%H:%M", time.localtime(now))} after 3 failed attempts: boom'),
		# FAILS before this: the time alone, which for a wait of a day reads as today's
		(dict(state='retrying', detail='boom', failures=3, retry_at=at), 'retrying at 2026-10-19 08:40 after 3 failed attempts: boom'),
		(dict(state='waiting', detail='/mnt/x: not mounted', since=at), 'waiting since 2026-10-19 08:40: /mnt/x: not mounted'),
		(dict(state='stopped', detail='skip list lost'), 'stopped: skip list lost'),
		(dict(state='starting'), 'starting'),
	]
	for fields, phrase in cases:
		write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, **fields))
		code, out, err = status(tmp_path, capsys)
		assert code == 0 and phrase in out and 'last known' not in out


@pytest.mark.unit
def test_status_vault_not_mounted(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	shutil.rmtree(job.vault)
	code, out, err = status(tmp_path, capsys)
	assert code == 0 and f'vault not mounted: {job.vault}' in out and 'no versions yet' in out


@pytest.mark.unit
def test_status_shows_a_detail_with_control_characters_escaped(job, tmp_path, capsys):
	# a job's detail can quote a monitored path, which anyone writing there names
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, state='stopped', detail='cannot read /m/\x1b[2Jx\nnext \udcff'))
	code, out, err = status(tmp_path, capsys)
	assert (code, err) == (0, '')
	assert 'stopped: cannot read /m/\\x1b[2Jx\\x0anext \\xff\n' in out
	assert '\x1b' not in out


@pytest.mark.unit
def test_status_numbers_match_the_vault(job, tmp_path, monkeypatch):
	two_versions(job, keep='4')
	rules = rv.parse_rules(job.rule_path, read_only=True)
	rules[0] = rules[0]._replace(backup_size_limit='5%,i5%')
	# the limits are checked against the one answer vault_numbers() got: a second statvfs can differ, as other tests write
	# on the same filesystem and XFS's inode total moves with its free space
	asked = []
	real = rv.get_path_fs_info
	monkeypatch.setattr(rv, 'get_path_fs_info', lambda path: asked.append((path, real(path))) or asked[-1][1])
	numbers = rv.vault_numbers(rules[0])
	versions = rv.list_versions(job.job_vault)
	assert numbers.present and len(versions) == 2 and rv.rule_keep_n(rules[0]) == 4
	assert numbers.size == sum(v.size for v in versions) and numbers.inodes == sum(v.inodes for v in versions)
	# FAILS on 0.56.6, which asked the Vault Path's: a disk or a link of its own at the job's folder has another size. Before that folder is made there is only the Vault Path's
	assert [path for path, _ in asked] == [job.job_vault]
	assert (numbers.size_limit, numbers.inode_limit) == rv.get_backup_limits_from_str('5%,i5%', *asked[0][1])
	rv.vault_numbers(rules[0]._replace(job_name='new'))
	assert asked[1][0] == job.vault


@pytest.mark.unit
def test_status_needs_a_rule_without_a_record(tmp_path, capsys):
	code, out, err = status(tmp_path, capsys)
	assert code == rv.EXIT_USAGE and '--rule' in err and out == ''


@pytest.mark.unit
def test_status_takes_the_rule_from_a_stale_record(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job, ticks_shift=1))
	assert status(tmp_path, capsys)[0] == 0


@pytest.mark.unit
def test_status_ignores_malformed_files(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'job-garbage.json', '{not json')
	write_state(tmp_path, f'job-{job.job_name}.json', '{not json')
	code, out, err = status(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0 and 'unknown' in out and 'reverberator is not running\n' in out
	write_state(tmp_path, 'daemon.json', '[1]')
	write_state(tmp_path, f'job-{job.job_name}.json', {'job': job.job_name, 'state': 'nonsense'})
	code, out, err = status(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0 and 'unknown' in out


@pytest.mark.unit
def test_status_names_an_unreadable_rule_file(tmp_path, capsys):
	code, out, err = status(tmp_path, capsys, '--rule', str(tmp_path))
	assert code != 0 and str(tmp_path) in err and 'Traceback' not in err
	empty = tmp_path / 'ignored.tsv'
	# its one row is ignored: it names no folder
	empty.write_text('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n' + 'j\t\t/m/vault\n')
	code, out, err = status(tmp_path, capsys, '--rule', str(empty))
	assert code != 0 and 'no jobs' in err


@pytest.mark.unit
def test_status_keeps_the_header_mismatch_dump_off_the_output(job, tmp_path, capsys):
	two_versions(job)
	with open(job.rule_path) as f:
		lines = f.read().splitlines()
	with open(job.rule_path, 'w') as f:
		f.write('\n'.join('\t'.join(line.split('\t')[:-1]) for line in lines) + '\n')
	code, out, err = status(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0 and 'mismatch' not in (out + err).lower()


@pytest.mark.unit
def test_status_writes_nothing(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	def snapshot():
		found = {}
		for top in (job.root, state_dir(tmp_path)):
			for folder, names, files in os.walk(top):
				for name in names + files:
					path = os.path.join(folder, name)
					found[path] = os.lstat(path)
		return {path: (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_mode, st.st_uid, st.st_gid) for path, st in found.items()}, open(job.rule_path, 'rb').read()
	before = snapshot()
	assert status(tmp_path, capsys)[0] == 0
	assert snapshot() == before


@pytest.mark.process
def test_status_runs_as_a_subprocess(job, tmp_path, process_env):
	two_versions(job)
	done = subprocess.run([sys.executable, reverberator_script(), 'status', '--rule', job.rule_path, '--state_dir', state_dir(tmp_path)],
		capture_output=True, text=True, env=process_env, timeout=60)
	assert done.returncode == 0 and job.job_name in done.stdout


@pytest.mark.unit
def test_status_shows_an_unreadable_vault_and_the_other_jobs(job, tmp_path, capsys, monkeypatch):
	two_versions(job)
	other = create_job(str(tmp_path / 'other'), 'second')
	write_committed_version(other, 0, {'a': 'x'})
	write_rule(job, extra_rows=[rule_row(other)])
	real_listdir = os.listdir
	def listdir(path = '.'):
		if os.fspath(path) in (job.vault, job.job_vault):
			raise OSError(errno.ENOTCONN, 'Transport endpoint is not connected')
		return real_listdir(path)
	monkeypatch.setattr(os, 'listdir', listdir)
	code, out, err = status(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0 and 'Traceback' not in err
	assert f'vault not readable: {job.vault}: ' in out and 'not connected' in out
	assert 'last backup' in out and out.index('second') > out.index('vault not readable')


@pytest.mark.unit
def test_show_size_and_count_below_a_thousand_are_plain():
	assert [rv.show_size(n) for n in (0, 5, 1023)] == ['0 B', '5 B', '1023 B']
	assert rv.show_size(1536) == '1.50 KiB' and rv.show_size(0, 0) == 'no limit'
	assert [rv.show_count(n) for n in (0, 4, 999)] == ['0', '4', '999']
	assert rv.show_count(1000) == '1.00 K' and rv.show_count(5, 0) == 'no limit'


@pytest.mark.unit
def test_status_vault_line_formats(job, tmp_path, capsys):
	two_versions(job)
	code, out, err = status(tmp_path, capsys, '--rule', job.rule_path)
	line = next(line for line in out.split('\n') if 'inodes' in line)
	versions = rv.list_versions(job.job_vault)
	assert line.strip() == f'vault {rv.show_size(sum(v.size for v in versions))} / no limit, {sum(v.inodes for v in versions)} inodes / no limit'
	assert 'limit no limit' not in out and ' 4.00 inodes' not in line


@pytest.mark.unit
def test_status_lists_each_vault_once(job, tmp_path, capsys, monkeypatch):
	two_versions(job)
	listed = []
	real = rv.list_versions
	monkeypatch.setattr(rv, 'list_versions', lambda path: listed.append(path) or real(path))
	assert status(tmp_path, capsys, '--rule', job.rule_path)[0] == 0
	assert listed == [job.job_vault]


def status_json(tmp_path, capsys, *extra):
	code, out, err = status(tmp_path, capsys, '--json', *extra)
	return code, json.loads(out) if out else None, err


@pytest.mark.unit
def test_status_json_with_a_live_daemon(job, tmp_path, capsys):
	two_versions(job, keep='5')
	record = daemon_record(job)
	write_state(tmp_path, 'daemon.json', record)
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, since=1000.5))
	code, view, err = status_json(tmp_path, capsys)
	assert code == 0 and err == ''
	assert view['daemon'] == {'alive': True, 'pid': os.getpid(), 'version': 0.38, 'started_at': record['started_at'], 'rule_path': job.rule_path, 'rule_changed': None}
	versions = rv.list_versions(job.job_vault)
	numbers = rv.vault_numbers(rv.parse_rules(job.rule_path, read_only=True)[0])
	assert view['jobs'] == [{'job': job.job_name, 'state': 'running', 'phrase': 'running', 'last_known': False, 'detail': '',
		'failures': 0, 'retry_at': None, 'since': 1000.5, 'last_backup': versions[1].timestamp, 'last_version': 1,
		'oldest_backup': versions[0].timestamp, 'oldest_version': 0, 'first_backup_since': None, 'versions': 2, 'keep': 5,
		'vault': {'path': job.vault, 'mounted': True, 'error': None, 'size': numbers.size, 'size_limit': numbers.size_limit,
			'inodes': numbers.inodes, 'inode_limit': numbers.inode_limit}}]


@pytest.mark.unit
def test_status_json_prints_one_line(job, tmp_path, capsys):
	two_versions(job)
	code, out, err = status(tmp_path, capsys, '--json', '--rule', job.rule_path)
	assert code == 0 and out.count('\n') == 1 and out.endswith('}\n')


@pytest.mark.unit
def test_status_json_and_text_say_the_same(job, tmp_path, capsys):
	# both are made from status_view(): each phrase and number the text shows is in the JSON
	two_versions(job, keep='5')
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	at = time.mktime((2026, 10, 19, 8, 40, 0, 0, 0, -1))
	for fields in (dict(state='retrying', detail='boom', failures=3, retry_at=at), dict(state='waiting', detail='/mnt/x: not mounted', since=at),
			dict(state='stopped', detail='skip list lost', failures=2), dict(state='starting')):
		write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, **fields))
		code, text, err = status(tmp_path, capsys)
		code_json, view, err_json = status_json(tmp_path, capsys)
		assert (code, err) == (code_json, err_json) == (0, '')
		found = view['jobs'][0]
		assert f'{job.job_name}  {found["phrase"]}\n' in text
		assert found['state'] == fields['state'] and found['detail'] == fields.get('detail', '')
		assert found['failures'] == fields.get('failures', 0) and found['retry_at'] == fields.get('retry_at')
		assert f'last backup {rv.show_time(found["last_backup"])} (V{found["last_version"]})' in text
		assert f'{found["versions"]} versions (limit {found["keep"]}), oldest V{found["oldest_version"]} {rv.show_time(found["oldest_backup"])}' in text
	assert found['phrase'] == 'starting'


@pytest.mark.unit
def test_status_json_after_the_daemon_died(job, tmp_path, capsys):
	two_versions(job)
	proc = subprocess.Popen([sys.executable, '-c', 'pass'])
	proc.wait()
	record = daemon_record(job)
	record['pid'] = proc.pid
	write_state(tmp_path, 'daemon.json', record)
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	code, view, err = status_json(tmp_path, capsys)
	assert code == 0
	assert view['daemon']['alive'] is False and view['daemon']['pid'] == proc.pid and view['daemon']['started_at'] == record['started_at']
	assert view['jobs'][0]['state'] == 'running' and view['jobs'][0]['last_known'] is True
	assert view['jobs'][0]['phrase'] == 'last known: running'


@pytest.mark.unit
def test_status_json_without_a_daemon_record(job, tmp_path, capsys):
	two_versions(job)
	code, view, err = status_json(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0
	assert view['daemon'] == {'alive': False, 'pid': None, 'version': None, 'started_at': None, 'rule_path': job.rule_path, 'rule_changed': None}
	assert view['jobs'][0]['state'] == 'unknown' and view['jobs'][0]['phrase'] == 'unknown' and view['jobs'][0]['last_known'] is False
	assert view['jobs'][0]['last_version'] == 1


@pytest.mark.unit
def test_status_json_lists_jobs_in_rule_file_order(job, tmp_path, capsys):
	other = create_job(str(tmp_path / 'other'), 'aaa_first_by_name')
	write_committed_version(other, 0, {'a': 'x'})
	write_rule(job, extra_rows=[rule_row(other), ['!!!', '/m', str(tmp_path), *[''] * 9]])
	code, view, err = status_json(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0
	assert [found['job'] for found in view['jobs']] == [job.job_name, 'aaa_first_by_name', '!!!']
	fresh, second, nameless = view['jobs']
	# its vault folder is empty, which status takes for a disk that is not mounted, as the text says
	assert fresh['versions'] == 0 and fresh['last_backup'] is None and fresh['last_version'] is None and fresh['vault']['mounted'] is False
	assert second['versions'] == 1 and second['last_version'] == 0
	assert nameless['state'] == 'stopped' and nameless['vault'] is None
	assert nameless['phrase'] == f'stopped: {nameless["detail"]}' and 'rename it in' in nameless['detail']


@pytest.mark.unit
def test_status_json_vault_not_mounted(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	shutil.rmtree(job.vault)
	code, view, err = status_json(tmp_path, capsys)
	vault = view['jobs'][0]['vault']
	assert code == 0 and vault['mounted'] is False and vault['error'] is None and vault['size'] is None
	assert view['jobs'][0]['versions'] == 0 and view['jobs'][0]['last_backup'] is None


@pytest.mark.unit
def test_status_json_shows_an_unreadable_vault_and_the_other_jobs(job, tmp_path, capsys, monkeypatch):
	two_versions(job)
	other = create_job(str(tmp_path / 'other'), 'second')
	write_committed_version(other, 0, {'a': 'x'})
	write_rule(job, extra_rows=[rule_row(other)])
	real_listdir = os.listdir
	def listdir(path = '.'):
		if os.fspath(path) in (job.vault, job.job_vault):
			raise OSError(errno.ENOTCONN, 'Transport endpoint is not connected')
		return real_listdir(path)
	monkeypatch.setattr(os, 'listdir', listdir)
	code, view, err = status_json(tmp_path, capsys, '--rule', job.rule_path)
	assert code == 0 and 'Traceback' not in err
	broken, second = view['jobs']
	assert 'not connected' in broken['vault']['error'] and broken['vault']['mounted'] is None
	assert broken['versions'] is None and broken['last_backup'] is None
	assert second['vault']['error'] is None and second['last_version'] == 0


@pytest.mark.unit
def test_status_json_escapes_control_characters(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, state='stopped', detail='cannot read /m/\x1b[2Jx\nnext \udcff'))
	code, out, err = status(tmp_path, capsys, '--json')
	assert (code, err) == (0, '') and '\x1b' not in out
	found = json.loads(out)['jobs'][0]
	assert found['detail'] == 'cannot read /m/\\x1b[2Jx\\x0anext \\xff' and found['phrase'] == f'stopped: {found["detail"]}'


@pytest.mark.unit
def test_status_json_needs_a_rule_without_a_record(tmp_path, capsys):
	code, out, err = status(tmp_path, capsys, '--json')
	assert code == rv.EXIT_USAGE and '--rule' in err and out == ''


@pytest.mark.unit
def test_status_json_writes_nothing(job, tmp_path, capsys):
	two_versions(job)
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	before = sorted(os.walk(str(tmp_path)))
	assert status(tmp_path, capsys, '--json')[0] == 0
	assert sorted(os.walk(str(tmp_path))) == before


@pytest.mark.process
def test_status_json_runs_as_a_subprocess(job, tmp_path, process_env):
	two_versions(job)
	done = subprocess.run([sys.executable, reverberator_script(), 'status', '--json', '--rule', job.rule_path, '--state_dir', state_dir(tmp_path)],
		capture_output=True, text=True, env=process_env, timeout=60)
	assert done.returncode == 0 and done.stderr == ''
	assert json.loads(done.stdout)['jobs'][0]['job'] == job.job_name
