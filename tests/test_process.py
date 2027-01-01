import contextlib
import ctypes
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
import pytest
import reverberator as rv
from tests.test_log_text import alerting_lines
from tests.test_restore import destination, read_text, restore, Terminal, tree, turned_reason, two_jobs_one_through_a_turned_link
from tests.harness import (
	write_rule, seed_monitor, wait_for_committed_count, committed_versions,
	write_incomplete_version, write_pending, write_tree, wait_until, create_job, rule_row, JobPaths, reverberator_script, children_running, held_by_a_lease,
)

pytestmark = pytest.mark.process


def test_drop_sample_writes_file_and_exits(job, run_reverberator):
	rule = write_rule(job)
	os.remove(rule)
	proc = run_reverberator(job.rule_path, extra_args=('--drop_sample_reverb_rule_file',))
	assert proc.wait(timeout=10) == 0
	text = open(job.rule_path, encoding='utf-8').read()
	assert text == rv.SAMPLE_REVERB_RULE_FILE.strip() + '\n' and text.startswith('Job Name (Unique Key)\t')


@pytest.mark.parametrize('what', ['rules', 'a_link_to_rules', 'a_link_to_nothing'])
def test_drop_sample_writes_over_nothing(what, job, run_reverberator):
	# FAILS on 0.56.5 (exit 0): the sample was written over the rules that were there, through a link too
	elsewhere = os.path.join(job.root, 'elsewhere.tsv')
	if what == 'rules':
		write_rule(job)
	else:
		if what == 'a_link_to_rules':
			os.replace(write_rule(job), elsewhere)
		os.symlink(elsewhere, job.rule_path)
	before = open(job.rule_path).read() if os.path.exists(job.rule_path) else None
	proc = run_reverberator(job.rule_path, extra_args=('--drop-sample-rule',))
	assert proc.wait(timeout=10) == rv.EXIT_COMMAND_FAILED
	assert (open(job.rule_path).read() if os.path.exists(job.rule_path) else None) == before and os.path.exists(elsewhere) == (what == 'a_link_to_rules')
	wait_until(lambda: f'{job.rule_path} is there already and stays as it is' in ''.join(proc._out_buf + proc._err_buf))


@pytest.mark.parametrize('stands', ['nothing', 'a_file_as_the_rules_folder', 'a_file_in_the_folders_place', 'a_name_too_long'])
def test_drop_sample_makes_the_folder_it_is_told_to_write_in(stands, job, run_reverberator):
	# FAILS: a path in a folder that is not there ended in a traceback, and so did one below a file
	folder = os.path.join(job.root, 'etc', 'reverberator')
	# below a file that stands one folder higher the error is no FileExistsError
	# a refusal that names the file itself, as that of a folder closed to this user does, is no FileExistsError either
	rule = os.path.join(folder, *(['sub'] if stands == 'a_file_in_the_folders_place' else []), 'r' * 256 if stands == 'a_name_too_long' else 'reverb_rule.tsv')
	if stands.startswith('a_file'):
		os.makedirs(os.path.dirname(folder))
		open(folder, 'w').close()
	proc = run_reverberator(rule, extra_args=('--drop-sample-rule',))
	code = proc.wait(timeout=10)
	said = ''.join(proc._out_buf + proc._err_buf)
	if stands == 'nothing':
		assert code == 0 and 'Job Name (Unique Key)' in open(rule, encoding='utf-8').read(), said
	else:
		wait_until(lambda: f'Cannot write the sample rule file {rule}: [Errno ' in ''.join(proc._out_buf + proc._err_buf))
		said = ''.join(proc._out_buf + proc._err_buf)
		assert code == rv.EXIT_COMMAND_FAILED and 'Traceback' not in said and 'is there already' not in said, said


def test_start_creates_v0(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	run_reverberator(job.rule_path)
	versions = wait_for_committed_count(job, 1, timeout=10)
	assert os.path.isfile(os.path.join(versions[0], 'a.txt'))


def test_a_first_version_is_made_where_the_locale_cannot_encode_an_accent(job, run_reverberator, process_env):
	# a daemon started under a Latin-1 or a KOI8-R locale, here an ASCII one, names with the second accent question a file that it cannot encode. FAILS: no version, and a traceback for each attempt
	process_env.update(LC_ALL='POSIX', PYTHONUTF8='0', PYTHONCOERCECLOCALE='0')
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=30)
	assert 'UnicodeEncodeError' not in ''.join(proc._out_buf + proc._err_buf)


def test_a_link_of_ones_own_turned_to_another_folder_is_followed_at_the_next_start(job, run_reverberator, process_env, tmp_path, capsys):
	# FAILS on 0.56.5: the first start wrote the old folder over the link's path in the row, and the second went on over it, with no version and no word
	seed_monitor(job, {'a.txt': 'a photo', 'b.txt': 'another'})
	link, larger = os.path.join(job.root, 'photos'), os.path.join(job.root, 'larger')
	os.symlink(job.monitor, link)
	write_rule(job._replace(monitor=link), mon_fs_signature='auto')
	daemon = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	daemon.send_signal(signal.SIGTERM)
	daemon.wait(timeout=10)
	# the photos are copied to a larger folder, more are added there, and the link is turned; the old copy stays for a while
	shutil.copytree(job.monitor, larger)
	write_tree(larger, {'c.txt': 'a new one'})
	os.unlink(link)
	os.symlink(larger, link)
	run_reverberator(job.rule_path)
	versions = wait_for_committed_count(job, 2, timeout=10)
	assert read_text(os.path.join(versions[-1], 'c.txt')) == 'a new one' and open(job.rule_path).read().splitlines()[1].split('\t')[1] == link
	# the commands find the job by the path in its row, and the older version under it too
	capsys.readouterr()
	assert rv.run_command(['history', f'{link}/a.txt', '--rule', job.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']]) == 0
	assert 'V0' in capsys.readouterr().out


def test_a_second_daemon_on_the_same_rule_file_ends_before_it_writes_anything(job, run_reverberator, process_env, tmp_path):
	# FAILS on 0.56.6: a bare reverberator typed while the service ran started a second daemon on the live rule file, and both wrote into the same vault at once
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	first = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	record = tmp_path / 'state' / 'daemon.json'
	before = record.read_bytes()
	# the same file by another name
	other_name = os.path.join(job.root, 'rules-by-another-name.tsv')
	os.symlink(job.rule_path, other_name)
	second = run_reverberator(other_name)
	assert second.wait(timeout=10) == rv.EXIT_COMMAND_FAILED
	for thread in second._drain_threads:
		thread.join(timeout=5)
	said = ''.join(second._err_buf)
	assert said == f'reverberator EXITING with error: a daemon already runs {other_name} (pid {first.pid}): `reverberator status` shows it\n' and alerting_lines(said)
	assert not second._out_buf and record.read_bytes() == before and first.poll() is None
	# the service's own restart: the old daemon has ended and its record stays, so the next starts. FAILS without its line while the old one's parent has not asked for its end (state Z in /proc), as here:
	# it kept its pid and start ticks, so status said running and each start exited 1
	first.send_signal(signal.SIGKILL)
	os.waitid(os.P_PID, first.pid, os.WEXITED | os.WNOWAIT)
	assert not rv.read_status(str(tmp_path / 'state')).alive
	third = run_reverberator(job.rule_path)
	wait_until(lambda: json.loads(record.read_bytes())['pid'] == third.pid, message='the start over a dead daemon\'s record')
	assert third.poll() is None
	# a daemon on another rule file is none of this: it starts as before
	other = create_job(os.path.join(job.root, 'another'))
	seed_monitor(other, {'b.txt': 'other'})
	write_rule(other)
	run_reverberator(other.rule_path)
	wait_for_committed_count(other, 1, timeout=10)


def test_a_mistyped_command_leaves_the_commands_the_running_daemons_record(job, run_reverberator, process_env, tmp_path, capsys):
	# FAILS up to 0.56.11: `reverberator statsu` wrote itself over the daemon's record, and status, history and restore said "Rule file <folder>/statsu does not exist" until a daemon started again
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	record = tmp_path / 'state' / 'daemon.json'
	wait_until(lambda: 'rule_file' in json.loads(record.read_bytes()), message='the whole record')
	before = record.read_bytes()
	assert run_reverberator(os.path.join(job.root, 'statsu')).wait(timeout=10) == rv.EXIT_ALL_STOPPED
	assert record.read_bytes() == before
	capsys.readouterr()
	assert rv.run_command(['history', f'{job.monitor}/a.txt', '--state_dir', process_env['REVERB_STATE_DIR']]) == 0
	assert 'V0' in capsys.readouterr().out


def test_the_option_journal_says_that_it_does_nothing_and_an_old_journal_stays(job, run_reverberator):
	# up to 0.56.11 the backups' actions went into that file, which nothing read
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	os.makedirs(job.job_vault, 0o700)
	old = os.path.join(job.job_vault, 'journal.tsv')
	with open(old, 'w') as f:
		f.write('at_path\tiso_time\tevent\tsource_path\n')
	daemon = run_reverberator(job.rule_path, ['--journal'])
	wait_for_committed_count(job, 1, timeout=10)
	open(os.path.join(job.monitor, 'b.txt'), 'w').write('new')
	wait_for_committed_count(job, 2, timeout=10)
	wait_until(lambda: sum('--journal does nothing any more' in line for line in daemon._out_buf + daemon._err_buf) == 1, message='the one line that says so')
	assert read_text(old) == 'at_path\tiso_time\tevent\tsource_path\n'


def test_file_write_creates_second_version(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	open(os.path.join(job.monitor, 'b.txt'), 'w').write('new')
	versions = wait_for_committed_count(job, 2, timeout=10)
	assert any(os.path.isfile(os.path.join(v, 'b.txt')) for v in versions)


def test_sigterm_does_not_commit_incomplete(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	open(os.path.join(job.monitor, 'c.txt'), 'w').write('c')
	proc.send_signal(signal.SIGTERM)
	proc.wait(timeout=5)
	# a cut batch's tree has no list, and the link never names it
	link = os.path.join(job.job_vault, 'current_version')
	assert os.path.realpath(link) in committed_versions(job)


def test_restart_finishes_incomplete_keeps_committed(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	proc.send_signal(signal.SIGTERM)
	proc.wait(timeout=5)
	# the attempt after the latest commit, which a crash leaves, is finished; any other orphan stops the job (Task 2b)
	latest = max(int(name[1:].partition('--')[0]) for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name))
	orphan = write_incomplete_version(job, latest + 1, {'junk': 'x'}, timestamp='2021-12-31_00-00-00_-0800')
	run_reverberator(job.rule_path)
	wait_until(lambda: orphan in committed_versions(job), timeout=10, message='the tree of the cut batch was not rolled forward')
	assert sorted(os.listdir(orphan)) == ['a.txt'] and open(os.path.join(orphan, 'a.txt')).read() == 'hello'


def test_a_pending_file_an_older_release_left_stays_unread_and_the_start_backs_up(job, run_reverberator):
	# nothing reads or removes it since 0.55.6 (0.55.5 removed it at the start): the job vault holds it beside the first version
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	a = os.path.join(job.monitor, 'a.txt')
	os.makedirs(job.job_vault, exist_ok=True)
	pending = write_pending(job, [rv.ChangeEvent(1.0, False, 'modify', a, None)])
	# bytes no reader of the old format accepts: a start that read the file would fail on it or remove it, which its event (a modify of a file
	# the start's full comparison copies anyway) could not show
	with open(pending, 'wb') as f:
		f.write(b'\xff\xfe not a pending file: nothing reads it\n')
	with open(pending, 'rb') as f:
		written = f.read()
	run_reverberator(job.rule_path)
	v0 = wait_for_committed_count(job, 1, timeout=10)[0]
	assert open(os.path.join(v0, 'a.txt')).read() == 'hello'
	with open(pending, 'rb') as f:
		assert f.read() == written


def test_skip_list_relative_to_rule_file_keeps_matches_out(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'a', 'x.tmp': 't'})
	open(os.path.join(job.root, 'skip.txt'), 'w').write('*.tmp\n')
	write_rule(job, skip_list_file='skip.txt')
	run_reverberator(job.rule_path)
	v0 = wait_for_committed_count(job, 1, timeout=10)[0]
	assert os.path.isfile(os.path.join(v0, 'a.txt')) and not os.path.lexists(os.path.join(v0, 'x.tmp'))
	open(os.path.join(job.monitor, 'y.tmp'), 'w').write('y')
	open(os.path.join(job.monitor, 'b.txt'), 'w').write('b')
	versions = wait_for_committed_count(job, 2, timeout=10)
	assert os.path.lexists(os.path.join(versions[-1], 'b.txt')) and not os.path.lexists(os.path.join(versions[-1], 'y.tmp'))


def test_job_with_missing_skip_list_does_not_stop_other_jobs(job, tmp_path, run_reverberator):
	other = create_job(str(tmp_path / 'other'), 'other')
	seed_monitor(job, {'a.txt': 'a'})
	seed_monitor(other, {'b.txt': 'b'})
	write_rule(job, skip_list_file=os.path.join(job.root, 'missing'), extra_rows=[rule_row(other)])
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(other, 1, timeout=10)
	assert proc.poll() is None and committed_versions(job) == []


def test_failing_job_retries_and_others_keep_running(job, tmp_path, run_reverberator, process_env):
	process_env['REVERB_JOB_RETRY_FIRST_SECONDS'] = '0.5'
	process_env['REVERB_JOB_RETRY_MAX_SECONDS'] = '1'
	other = create_job(str(tmp_path / 'other'), 'other')
	seed_monitor(job, {'a.txt': 'a'})
	seed_monitor(other, {'b.txt': 'b'})
	blocker = os.path.join(job.root, 'blocker')
	open(blocker, 'w').write('x')
	broken = rule_row(job)
	broken[2] = os.path.join(blocker, 'vault')   # a vault path under a regular file cannot be created
	write_rule(other, extra_rows=[broken])
	proc = run_reverberator(other.rule_path)
	wait_for_committed_count(other, 1, timeout=10)
	wait_until(lambda: 'reverberator job job FAILED' in ''.join(proc._out_buf + proc._err_buf), timeout=10, message='no FAILED line')
	os.remove(blocker)
	os.makedirs(os.path.join(blocker, 'vault'))
	wait_until(lambda: 'reverberator job job RECOVERED' in ''.join(proc._out_buf + proc._err_buf), timeout=15, message='no RECOVERED line')
	assert proc.poll() is None


def test_a_job_whose_copies_wait_for_their_source_holds_up_no_other_job(job, tmp_path, run_reverberator):
	# FAILS: --threads 2 was two copies for all jobs together, so with two that waited no other job made a backup. The first job's files are leased, so that each cp waits as it opens one, as it does where a disk
	# does not answer, and each file is long enough for a cp of its own
	other = create_job(str(tmp_path / 'other'), 'other')
	seed_monitor(job, {f'{number}.txt': 'x' for number in range(4)})
	leased = [os.path.join(job.monitor, name) for name in os.listdir(job.monitor)]
	for path in leased:
		os.truncate(path, rv.COPY_BYTES)
	seed_monitor(other, {'a.txt': 'a'})
	write_rule(job, extra_rows=[rule_row(other)])
	with held_by_a_lease(*leased):
		proc = run_reverberator(job.rule_path, ['--threads', '2'])
		wait_until(lambda: len(children_running('cp', proc.pid)) == 2, timeout=15, message='the first job copies nothing')
		waiting = children_running('cp', proc.pid)
		wait_for_committed_count(other, 1, timeout=15)
		seed_monitor(other, {'b.txt': 'b'})
		wait_for_committed_count(other, 2, timeout=15)
		# the job that waits keeps to its two, and a stop ends the daemon and them at once, not as the leases end (45 s)
		now = children_running('cp', proc.pid)
		assert set(waiting) <= set(now) and len(now) == 2 and committed_versions(job) == []
		stopped = time.monotonic()
		proc.terminate()
		assert proc.wait(timeout=30) == 0 and time.monotonic() - stopped < 10
		wait_until(lambda: all(rv.process_start_ticks(pid) is None for pid in waiting), timeout=5, message='a copy outlived the daemon')


def test_every_job_stopped_exits_3(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'a'})
	open(os.path.join(job.root, 'skip.txt'), 'w').write('[z-a]\n')
	write_rule(job, skip_list_file='skip.txt')
	proc = run_reverberator(job.rule_path)
	assert proc.wait(timeout=15) == 3
	text = ''.join(proc._out_buf + proc._err_buf)
	assert 'reverberator job job STOPPED' in text and 'reverberator EXITING with error' in text


@pytest.mark.parametrize('rule_file', ['missing', 'no_usable_row'])
def test_a_rule_file_with_no_job_exits_3(job, run_reverberator, rule_file):
	# only fixing the rule file helps, so systemd is told not to restart the daemon every 5 s
	if rule_file == 'no_usable_row':
		row = rule_row(job)
		row[1] = ''   # an empty Path Monitoring drops the row
		write_rule(job)
		open(job.rule_path, 'w', encoding='utf-8').write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n' + '\t'.join(row) + '\n')
	proc = run_reverberator(job.rule_path)
	assert proc.wait(timeout=15) == rv.EXIT_ALL_STOPPED
	assert 'reverberator EXITING with error: rule file' in ''.join(proc._out_buf + proc._err_buf)


def test_sigterm_exits_0(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	proc.send_signal(signal.SIGTERM)
	assert proc.wait(timeout=10) == 0


def test_a_stop_the_kernel_gives_another_thread_is_acted_on(job, run_reverberator):
	# a signal sent to the daemon can be taken by any of its threads, and Python runs its handler in the main thread, which is
	# waiting for the jobs: here the oldest other thread gets it, so the main thread's wait has to end by itself
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)
	other = min(int(tid) for tid in os.listdir(f'/proc/{proc.pid}/task') if int(tid) != proc.pid)
	assert ctypes.CDLL(None).tgkill(proc.pid, other, signal.SIGTERM) == 0
	assert proc.wait(timeout=30) == 0
	for drain in proc._drain_threads:
		drain.join(timeout=5)
	assert 'Ctrl C caught, cleanning up' in ''.join(proc._out_buf + proc._err_buf)


def test_job_waits_for_a_monitored_path_that_appears_later(job, run_reverberator):
	missing = os.path.join(job.root, 'late')
	write_rule(job)
	text = open(job.rule_path, encoding='utf-8').read().replace(job.monitor, missing)
	open(job.rule_path, 'w', encoding='utf-8').write(text)
	proc = run_reverberator(job.rule_path)
	time.sleep(1)
	assert committed_versions(job) == [] and proc.poll() is None
	os.makedirs(missing)
	open(os.path.join(missing, 'a.txt'), 'w').write('a')
	wait_for_committed_count(job, 1, timeout=15)


def test_colliding_job_names_are_both_stopped(job, tmp_path, run_reverberator):
	other = create_job(str(tmp_path / 'other'), 'other')
	seed_monitor(job, {'a.txt': 'a'})
	seed_monitor(other, {'b.txt': 'b'})
	twin = rule_row(other)
	twin[0] = 'JOB'   # cleans up to 'job'
	write_rule(job, extra_rows=[twin])
	proc = run_reverberator(job.rule_path)
	assert proc.wait(timeout=15) == 3
	assert ''.join(proc._out_buf + proc._err_buf).count('reverberator job job STOPPED') == 2
	assert any(line.startswith('JOB\t') for line in open(job.rule_path).read().splitlines())


@pytest.mark.parametrize('verbose', [False, True])
def test_names_that_are_not_text_are_kept_exactly_and_never_alert(job, run_reverberator, process_env, verbose):
	process_env['LANG'] = process_env['LC_ALL'] = 'C.UTF-8'
	seed_monitor(job, {'keep': 'k'})
	write_rule(job)
	proc = run_reverberator(job.rule_path, extra_args=('-v',) if verbose else ())
	wait_for_committed_count(job, 1, timeout=15)
	m = os.fsencode(job.monitor)
	forged = b'reverberator job job FAILED: forged'
	files = {b'bad\xff.txt': b'bad', b'd\xfe/x\xfd': b'nested', b'nl\n' + forged: b'newline', b'esc\x1b[31mred': b'esc'}
	os.makedirs(m + b'/d\xfe')
	for name, content in files.items():
		with open(m + b'/' + name, 'wb') as f:
			f.write(content)
	def kept():
		latest = committed_versions(job)[-1]
		return all(os.path.lexists(os.path.join(os.fsencode(latest), name)) for name in files)
	wait_until(kept, timeout=30, message='the names were not backed up')
	latest = os.fsencode(committed_versions(job)[-1])
	for name, content in files.items():
		assert open(os.path.join(latest, name), 'rb').read() == content
	assert os.path.isdir(os.path.join(latest, b'd\xfe'))
	time.sleep(1)
	assert proc.poll() is None
	proc.send_signal(signal.SIGTERM)
	proc.wait(timeout=15)
	output = ''.join(proc._out_buf + proc._err_buf)
	assert alerting_lines(output) == []
	assert '\x1b[31mred' not in output and not any('\udc80' <= c <= '\udcff' for c in output)


def test_a_copy_and_a_restore_run_cp_alone_in_the_c_locale_and_no_posix_mode(job, tmp_path, run_reverberator, process_env):
	# FAILS on 0.56.6: a second program (env) for each copied file. A backup's cp copies both files. With POSIXLY_CORRECT set where the daemon or a restore runs, cp would go by other rules than copy_command() counts on,
	# and in another language its lines could not be read
	tools, log = tmp_path / 'tools', tmp_path / 'log'
	tools.mkdir()
	(tools / 'cp').write_text(f'#!/bin/sh\necho "cp $LC_ALL [$POSIXLY_CORRECT]" >> {log}\nexec {shutil.which("cp")} "$@"\n')
	(tools / 'env').write_text(f'#!/bin/sh\necho env >> {log}\nexec {shutil.which("env")} "$@"\n')
	for tool in tools.iterdir():
		tool.chmod(0o755)
	process_env.update(PATH=f'{tools}:{process_env["PATH"]}', LC_ALL='de_DE.UTF-8', LANG='de_DE.UTF-8', LANGUAGE='de', POSIXLY_CORRECT='1')
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=15)
	assert log.read_text().splitlines() == ['cp C []']
	proc.send_signal(signal.SIGTERM)
	proc.wait(timeout=15)
	log.unlink()
	out = tmp_path / 'out'
	out.mkdir()
	ran = subprocess.run([sys.executable, reverberator_script(), 'restore', f'{job.monitor}/a.txt', str(out), '--version', '0', '--rule', job.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']],
		env=process_env, capture_output=True, text=True, timeout=60)
	assert ran.returncode == 0 and re.fullmatch(r'Restoring V0 of .+\n', ran.stderr) and (out / 'a.txt').read_text() == 'a', ran.stderr
	assert log.read_text().splitlines() == ['cp C []']


def test_the_daemon_follows_a_link_another_user_can_turn_and_leaves_its_row(tmp_path, run_reverberator, capsys):
	# FAILS: the change lists named the files where the link led. The daemon backs up what the link leads to and says so at each start, the rule file stays as it is, and the change lists
	# and the commands go by the path in the row
	top = two_jobs_one_through_a_turned_link(tmp_path, 'turned', 'srv/conf')
	job = JobPaths(top, f'{top}/shared/data', f'{top}/vault-turned', 'turned', f'{top}/vault-turned/turned', f'{top}/rule.tsv')
	rows = read_text(job.rule_path)
	for start in (1, 2):
		proc = run_reverberator(job.rule_path)
		said = lambda: ''.join(proc._out_buf + proc._err_buf)
		# each of the two jobs has compared its folder with its vault, which makes a version of the first at the first start
		wait_until(lambda: len(re.findall('Created new backup|No differences after delta', said())) == 2, timeout=30, message=f'start {start}: {said()}')
		proc.terminate()
		proc.wait(timeout=30)
		assert f"Rule turned has Path Monitoring {job.monitor}, where {turned_reason(job.monitor)}: the job goes by what it leads to, now {top}/srv/conf\n" in said()
		assert read_text(job.rule_path) == rows
	assert [read_text(f'{version}/tool.sh') for version in committed_versions(job)] == ['of the job turned', 'v0']
	assert [row.path for row in rv.iter_change_list(rv.list_versions(job.job_vault)[1].change_list) if row.event == 'modify'] == [f'{job.monitor}/tool.sh']
	mine = destination(tmp_path, 'mine')
	code, stdout, err = restore(tmp_path, capsys, f'{top}/srv/conf/tool.sh', mine, '--version', '0')
	assert (code, err) == (0, '') and read_text(f'{mine}/tool.sh') == 'v0', stdout
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/tool.sh', '--in-place', '--version', '0')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f"Not restoring in place: on the way of turned's path, {turned_reason(job.monitor)}; restore into a folder of your own instead\n")


def test_what_is_read_behind_a_link_another_user_can_turn_stays_out_of_the_row(job, run_reverberator, other_filesystem):
	# what is read behind such a link stays out of the row: the rule leaves the signature to the daemon, and a link to another filesystem stands in the
	# folder's place at the first start; then the step of docs/limitations.md, "A job whose monitored folder is replaced by a link ..."
	shared, moved = os.path.join(job.root, 'shared'), os.path.join(job.root, 'shared', 'moved')
	job = job._replace(monitor=os.path.join(shared, 'data'))
	write_tree(moved, {'mine.txt': 'mine'})
	os.chmod(shared, 0o777)
	write_tree(other_filesystem, {'other.txt': 'of the other folder'})
	os.symlink(other_filesystem, job.monitor)
	write_rule(job, mon_fs_signature='auto')
	rows = read_text(job.rule_path)
	def a_run_backs_up(name):
		proc = run_reverberator(job.rule_path)
		wait_until(lambda: committed_versions(job) and os.path.exists(os.path.join(committed_versions(job)[-1], name)), timeout=30, message=f'{name} is not backed up')
		proc.terminate()
		proc.wait(timeout=30)
	a_run_backs_up('other.txt')
	assert read_text(job.rule_path) == rows
	assert os.path.realpath(job.monitor) == other_filesystem
	subprocess.run(['rm', job.monitor], check=True)
	subprocess.run(['mv', '-T', moved, job.monitor], check=True)
	a_run_backs_up('mine.txt')
	assert os.listdir(other_filesystem) == ['other.txt']


def test_a_path_that_came_after_the_start_and_is_gone_again_offers_every_version(tmp_path, run_reverberator, capsys, monkeypatch):
	# FAILS: a folder's history showed the oldest copy alone, and the picker took it unasked. The job's path goes through a link of one's own to a disk that comes after the daemon's
	# start, so the change lists name the files by the path in the row; the versions are looked at once the disk is gone again, and while it is there, where the path is another name of one folder:
	# FAILS on 0.56.4, which then says that what changed cannot be told
	top = os.path.realpath(tmp_path)
	job = JobPaths(top, f'{top}/photos', f'{top}/vault', 'job', f'{top}/vault/job', f'{top}/rule.tsv')
	os.symlink(f'{top}/disk/photos', job.monitor)
	os.makedirs(job.vault)
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	said = lambda: ''.join(proc._out_buf + proc._err_buf)
	wait_until(lambda: said().count('Started job') == 1, timeout=30, message='no start')
	write_tree(f'{top}/away/photos', {'sub/a.txt': 'v0'})
	os.rename(f'{top}/away', f'{top}/disk')
	made = lambda count: wait_until(lambda: said().count('Created new backup') == count, timeout=60, message=f'no version {count - 1}')
	made(1)
	for number in (1, 2):
		write_tree(f'{top}/disk/photos', {'sub/a.txt': f'v{number}' + number * '+'})
		made(number + 1)
	proc.terminate()
	proc.wait(timeout=30)
	what = '0 created, 1 modified, 0 deleted'
	for number, disk in enumerate(('gone', 'there')):
		if disk == 'gone':
			os.rename(f'{top}/disk', f'{top}/away')
		else:
			os.rename(f'{top}/away', f'{top}/disk')
		mine = destination(tmp_path, f'mine{number}')
		monkeypatch.setattr(sys, 'stdin', Terminal('V2\n'))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/sub', mine)
		assert re.findall(r'^  (V\d)  \S+ \S+  (.*)', err, re.M) == [('V2', what), ('V1', what), ('V0', 'oldest kept copy')], err
		assert code == 0 and read_text(f'{mine}/sub/a.txt') == 'v2++', stdout


INTO_ITS_OWN_VAULT = {
	'the_job_vault': lambda job: job.job_vault,
	'current_version': lambda job: os.path.join(job.job_vault, 'current_version'),
	'a_version': lambda job: committed_versions(job)[0],
	'the_vault_path': lambda job: job.vault,
	# the link stands above the path, which then holds the vault with no link at the path itself
	'a_folder_that_holds_it_by_a_link_above': lambda job: f'{job.root}/disk2',
}


def printed_commands(said, link, folder):
	'''The two commands of a waiting job's line as words, <link> and <folder> filled in; the restore's without the program's name.'''
	remove, bring_back = re.search(r'FAILED: waiting .*\((rm <link>), with no slash after it\).*\((reverberator restore [^)]*)\)', said).groups()
	return shlex.split(remove.replace('<link>', shlex.quote(link))), shlex.split(bring_back.replace('<folder>', shlex.quote(folder)))[1:]


@pytest.mark.parametrize('when', ['while_it_runs', 'before_a_start'])
@pytest.mark.parametrize('leads_to', INTO_ITS_OWN_VAULT)
def test_a_job_whose_lost_folder_became_a_link_into_its_own_vault_waits_and_goes_on_by_itself(leads_to, when, job, run_reverberator, process_env, tmp_path, capsys):
	# FAILS on the base: the daemon backed the vault up into itself, Keep 2 pruning the versions that held the folder; a start wrote the path a link to a version or to current_version leads to
	# into the row, and left the job out where the folder then holds the Vault Path, which ended a daemon with that one job. The job waits, its versions and its row as they were, and says why and what to do; once the two commands it gives are run,
	# it goes on with no restart
	link = job.monitor
	if leads_to == 'a_folder_that_holds_it_by_a_link_above':
		# /srv/data is backed up into /disk2/data/vaults: /srv is lost, and a link to /disk2 put in its place
		link = f'{job.root}/srv'
		job = job._replace(monitor=f'{link}/data', vault=f'{job.root}/disk2/data/vaults', job_vault=f'{job.root}/disk2/data/vaults/job')
		os.makedirs(job.vault)
	process_env['REVERB_DISK_WAIT_GRACE_SECONDS'] = '1'
	seed_monitor(job, {'a.txt': 'v0', 'sub/b.txt': 'b'})
	write_rule(job, keep_n_versions='2')
	rows = read_text(job.rule_path)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=30)
	write_tree(job.monitor, {'a.txt': 'v1, longer'})
	wait_for_committed_count(job, 2, timeout=30)
	kept = {version: tree(version) for version in committed_versions(job)}
	if when == 'before_a_start':
		proc.terminate()
		proc.wait(timeout=30)
	# deleted: a folder moved away with the one above it sends its watch no event, and a running daemon looks again only within a minute
	shutil.rmtree(link)
	os.symlink(INTO_ITS_OWN_VAULT[leads_to](job), link)
	if when == 'before_a_start':
		proc = run_reverberator(job.rule_path)
	said = lambda: ''.join(proc._out_buf + proc._err_buf)
	reason = f"{job.monitor} leads to {os.path.realpath(job.monitor)}, which is, holds or lies in the job's own folder in the vault"
	# a time's end of its own: on the base the vault grows for as long as this looks
	wait_until(lambda: f'reverberator job job FAILED: waiting 0 min for {job.monitor}: {reason}' in said(), timeout=15, message='the job does not wait')
	# twice the time a batch waits for a quiet folder
	time.sleep(2)
	assert {version: tree(version) for version in committed_versions(job)} == kept
	assert read_text(job.rule_path) == rows and proc.poll() is None
	capsys.readouterr()
	assert rv.run_command(['status', '--rule', job.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']]) == 0
	assert f': {job.monitor}: {reason}' in capsys.readouterr().out
	# the commands go by the path in the row too, so the vault reads through the link's place as ever
	assert rv.run_command(['history', f'{job.monitor}/a.txt', '--rule', job.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']]) == 0
	assert re.findall(r'^V\d', capsys.readouterr().out, re.M) == ['V1', 'V0']
	remove, bring_back = printed_commands(said(), link, job.monitor)
	subprocess.run(remove, check=True)
	assert not os.path.lexists(job.monitor) and {version: tree(version) for version in committed_versions(job)} == kept
	# where the link stood above the path, the folder it replaced is made again first, as the restore would say
	os.makedirs(os.path.dirname(job.monitor), exist_ok=True)
	assert rv.run_command([*bring_back, '--version', '1', '--yes', '--rule', job.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']]) == 0
	write_tree(job.monitor, {'c.txt': 'after'})
	whole = {'a.txt': 'v1, longer', 'sub/': None, 'sub/b.txt': 'b', 'c.txt': 'after'}
	wait_until(lambda: tree(os.path.realpath(os.path.join(job.job_vault, 'current_version'))) == whole, timeout=30, message='the next version is not the folder brought back')
	assert proc.poll() is None and read_text(job.rule_path) == rows


@pytest.mark.parametrize('row', ['names_a_version_of_its_own', 'holds_a_dot_dot_and_ends_in_a_slash'])
def test_a_job_whose_row_brings_it_into_its_own_vault_waits(row, job, run_reverberator, process_env):
	# FAILS on the base. A version (0.56.3 wrote such rows at a start): it is backed up as the folder. Dot dot: the start left the job out, which ended the daemon. Where the parse and the wait
	# read the slash at the end differently, the job runs and the vault is backed up into itself
	process_env['REVERB_DISK_WAIT_GRACE_SECONDS'] = '1'
	seed_monitor(job, {'a.txt': 'v0', 'sub/b.txt': 'b'})
	write_rule(job, keep_n_versions='2')
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=30)
	write_tree(job.monitor, {'a.txt': 'v1, longer'})
	wait_for_committed_count(job, 2, timeout=30)
	proc.terminate()
	proc.wait(timeout=30)
	kept = {version: tree(version) for version in committed_versions(job)}
	if row == 'names_a_version_of_its_own':
		path = committed_versions(job)[-1]
	else:
		os.mkdir(f'{job.root}/x')
		path = f'{job.root}/x/../monitor/'
		os.rename(job.monitor, os.path.join(job.root, 'lost'))
		os.symlink(job.vault, job.monitor)
	write_rule(job._replace(monitor=path), keep_n_versions='2')
	proc = run_reverberator(job.rule_path)
	said = lambda: ''.join(proc._out_buf + proc._err_buf)
	# a time's end of its own: on the base the vault grows for as long as this looks
	wait_until(lambda: f'reverberator job job FAILED: waiting 0 min for {path}: {path} leads to ' in said(), timeout=15, message='the job does not wait')
	# twice the time a batch waits for a quiet folder
	time.sleep(2)
	assert {version: tree(version) for version in committed_versions(job)} == kept and proc.poll() is None


def test_a_job_on_a_link_to_another_jobs_vault_folder_is_backed_up(job, run_reverberator):
	# pin, and FAILS where the daemon gives a job's control the Vault Path for its job vault: the job then waits for good
	other = os.path.join(job.vault, 'other')
	write_tree(other, {'a.txt': 'kept by another job'})
	os.rmdir(job.monitor)
	os.symlink(other, job.monitor)
	write_rule(job)
	run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=30)
	assert tree(committed_versions(job)[0]) == {'a.txt': 'kept by another job'}


def test_the_restore_a_waiting_line_prints_names_its_job_where_two_back_one_folder(tmp_path, run_reverberator, process_env):
	# FAILS on the base: no line. A command that names no job takes the first row of a folder, whose newest version is by then a copy of the second job's vault
	process_env['REVERB_DISK_WAIT_GRACE_SECONDS'] = '1'
	root = str(tmp_path)
	one, two = (JobPaths(root, f'{root}/data', f'{root}/{name}-vault', name, f'{root}/{name}-vault/{name}', f'{root}/rule.tsv') for name in ('one', 'two'))
	os.makedirs(one.vault)
	os.makedirs(two.vault)
	seed_monitor(one, {'a.txt': 'v0', 'sub/b.txt': 'b'})
	write_rule(one, extra_rows=[rule_row(two)])
	proc = run_reverberator(one.rule_path)
	wait_for_committed_count(one, 1, timeout=30)
	wait_for_committed_count(two, 1, timeout=30)
	os.rename(one.monitor, f'{root}/lost')
	os.symlink(two.job_vault, two.monitor)
	said = lambda: ''.join(proc._out_buf + proc._err_buf)
	wait_until(lambda: 'reverberator job two FAILED: waiting' in said(), timeout=15, message='the job does not wait')
	# the first job backs the second's vault up, as it may
	wait_for_committed_count(one, 2, timeout=30)
	remove, bring_back = printed_commands(said(), two.monitor, two.monitor)
	subprocess.run(remove, check=True)
	assert rv.run_command([*bring_back, '--at', '2099-01-01', '--yes', '--rule', one.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']]) == 0
	# the folder, and no copy of the vault: by the names first, as the vault's database is no text
	assert sorted(os.listdir(two.monitor)) == ['a.txt', 'sub'] and tree(two.monitor) == {'a.txt': 'v0', 'sub/': None, 'sub/b.txt': 'b'}


@pytest.mark.parametrize('there', [False, True], ids=['new', 'there_already'])
def test_a_new_log_folder_is_for_the_daemons_user_alone(there, tmp_path):
	# the log names every file that is backed up. FAILS on a draft of round 0.56.4 [new]: the folder took the umask's mode (755 here). One that is there keeps its mode
	folder = tmp_path / 'logs' / 'reverberator_log'
	if there:
		os.makedirs(folder)
		os.chmod(folder, 0o755)
	subprocess.run([sys.executable, reverberator_script(), '-ld', str(tmp_path / 'logs'), '--drop_sample_reverb_rule_file', str(tmp_path / 'rule.tsv')],
		check=True, capture_output=True, timeout=30, preexec_fn=lambda: os.umask(0o022))
	assert stat.S_IMODE(os.stat(folder).st_mode) == (0o755 if there else 0o700)
	# and the log is written in it
	assert list(folder.rglob('*.log*'))


# ---- the vault's disk, off a pool, goes while its job runs, and it or a copy of it comes back with files of the newest version missing (round 0.56.5). The job runs on over the vault database it has open on the disk that went, and at a
# comparison of its Full Comparison Interval it looks at the newest version again, as that is on another filesystem (VaultManifest.hold_to_folder()). What that look finds is said only once its writes commit: where SQLite refuses the first one,
# as the file at the database's path is not the one it opened (a traceback, FAILED, a retry), the new attempt's first look says the loss, which every attempt makes; only where the database stays writable does the running attempt say it

def with_files_missing(vault):
	"""b/ and c.txt removed from the newest version of the job vault in vault: its folder's name."""
	newest = max(filter(rv.is_version_folder_name, os.listdir(os.path.join(vault, 'job'))), key=rv.vault_version_number)
	shutil.rmtree(os.path.join(vault, 'job', newest, 'b'))
	os.remove(os.path.join(vault, 'job', newest, 'c.txt'))
	return newest


@contextlib.contextmanager
def held_still(daemon):
	"""The process daemon stopped meanwhile, so that a copy made of its vault is of one moment."""
	daemon.send_signal(signal.SIGSTOP)
	try:
		yield
	finally:
		daemon.send_signal(signal.SIGCONT)


def told_by_the_running_job_and_copied_again(job, process_env, run_reverberator, replace, signature):
	"""
	A daemon with a Full Comparison Interval of 2 s, its first look at the newest version made and two comparisons at the interval done, over a vault with the filesystem signature given; replace(daemon) puts the vault's disk, or a copy of it,
	in its place with_files_missing(). Within two minutes the WARNING tells the loss, at most one attempt fails, and the next version is whole.
	"""
	tree = {'a/x.txt': 'x0', 'b/y.txt': 'y0', 'c.txt': 'c0'}
	seed_monitor(job, tree)
	with open(job.rule_path, 'w', encoding='utf-8') as f:
		f.write('\n'.join('\t'.join(cells) for cells in (rv.REVERB_RULE_TSV_HEADER, [*rule_row(job, vault_fs_signature=signature), '2s'])) + '\n')
	process_env['REVERB_JOB_RETRY_FIRST_SECONDS'] = '2'
	daemon = run_reverberator(job.rule_path)
	def said():
		return ''.join(daemon._out_buf + daemon._err_buf)
	try:
		# (two comparisons done, not begun: a disk replaced while one runs is another state, and the next is 2 s away)
		wait_until(lambda: said().count('No differences after delta') >= 2, timeout=60, message='no comparison at the interval')
		newest = replace(daemon)
		wait_until(lambda: 'are gone from' in said(), timeout=120, message='the loss was not told')
		assert f'3 entries of {newest}, b/ the first, are gone from {job.job_vault}: ' in said()
		made = wait_for_committed_count(job, 2, timeout=60)[1]
	finally:
		daemon.terminate()
		daemon.wait(60)
	assert said().count('; retrying in ') <= 1, said()
	for rel, text in tree.items():
		with open(os.path.join(made, rel), encoding='utf-8') as f:
			assert f.read() == text
	assert len(committed_versions(job)) == 2
	return said()


def test_what_a_copy_in_the_vaults_place_lacks_is_told_by_the_running_job(job, process_env, run_reverberator, other_filesystem):
	# pin: passes on 0.56.4, which looks at each comparison. A copy of the vault on another filesystem in its place at one stroke (a link to it and the folder exchanged), so with no root. SQLite refuses the running attempt's first write there, so
	# the next attempt's look says the loss, and the test pins that, not which looks stand. The test VM does it with
	# a disk pulled and found again, a copy of its image and a copy of its files (tests/test_privileged.py)
	def replace(daemon):
		with held_still(daemon):
			subprocess.run(['cp', '-a', job.vault + '/.', other_filesystem], check=True)
		newest = with_files_missing(other_filesystem)
		os.symlink(other_filesystem, job.vault + '.new')
		rv.rename_exchange(job.vault, job.vault + '.new')
		return newest
	said = told_by_the_running_job_and_copied_again(job, process_env, run_reverberator, replace, 'N/A')
	# FAILS on 0.56.6: a traceback, and "attempt to write a readonly database", which sends a reader after mount options
	assert 'Traceback' not in said and 'the vault database is no longer the one that is open: the disk there, or the file, was replaced; the next attempt opens the one that is there now' in said, said


@pytest.mark.parametrize('size_limit, keep_n', [('1,500GB', '0'), ('0', '-1')], ids=['a comma in the size limit', 'a keep n below 0'])
def test_a_limit_written_otherwise_prunes_no_version(job, tmp_path, process_env, run_reverberator, size_limit, keep_n):
	# FAILS on 0.56.4: each backup prunes every version but the newest, for a limit of 1 byte, or of -1 versions
	seed_monitor(job, {'a.txt': '0'})
	write_rule(job, backup_size_limit=size_limit, keep_n_versions=keep_n)
	proc = run_reverberator(job.rule_path)
	for count in (1, 2, 3):
		wait_for_committed_count(job, count, timeout=30)
		with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
			f.write(str(count))
	assert [os.path.basename(version).partition('--')[0] for version in wait_for_committed_count(job, 4, timeout=30)] == ['V0', 'V1', 'V2', 'V3']
	proc.terminate()
	proc.wait(timeout=20)
	said = [line for line in proc._out_buf + proc._err_buf if 'Backup Size Limit that cannot be read' in line]
	assert len(said) == (size_limit != '0')
	if said:
		assert '[WARNING]' in said[0] and f'Rule {job.job_name} has' in said[0] and f' {size_limit}. ' in said[0]
	# the cell stays as it was written, and status shows no limit
	with open(job.rule_path, encoding='utf-8') as f:
		assert size_limit in f.read().splitlines()[1].split('\t')
	shown = subprocess.run([sys.executable, reverberator_script(), 'status', '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')], env=process_env, capture_output=True, text=True, timeout=60)
	assert '4 versions (no limit)' in shown.stdout and ' / no limit, ' in shown.stdout, shown


IDLE_SCRIPT = '''
import runpy, sys, threading
sys.path.insert(0, {root!r})
import reverberator as rv
supervise_job = rv.supervise_job
def noted(*args):
	with open({noted!r}, 'a') as f:
		f.write(f'{{threading.get_native_id()}}\\n')
	supervise_job(*args)
rv.supervise_job = noted
runpy.run_path({script!r}, run_name='__main__')
'''


def test_an_idle_daemon_wakes_neither_its_main_thread_nor_a_supervisor(job, tmp_path, run_reverberator, process_env):
	# FAILS on 0.56.11: each of the five looked every REVERB_POLL_WAIT_SECONDS whether there was something to do
	process_env['REVERB_POLL_WAIT_SECONDS'] = '0.5'
	noted, script = tmp_path / 'supervisors', tmp_path / 'idle.py'
	script.write_text(IDLE_SCRIPT.format(root=os.path.dirname(os.path.abspath(rv.__file__)), noted=str(noted), script=reverberator_script()))
	jobs = [job] + [create_job(str(tmp_path / name), name) for name in ('two', 'three', 'four')]
	for one in jobs:
		seed_monitor(one, {'a.txt': 'a'})
	write_rule(job, extra_rows=[rule_row(one) for one in jobs[1:]])
	proc = run_reverberator(job.rule_path, script=str(script))
	for one in jobs:
		wait_for_committed_count(one, 1, timeout=30)
	threads = [proc.pid, *map(int, noted.read_text().split())]
	assert len(set(threads)) == 5
	def waits(thread):
		with open(f'/proc/{proc.pid}/task/{thread}/status') as f:
			return next(int(line.split()[1]) for line in f if line.startswith('voluntary_ctxt_switches'))
	time.sleep(2)
	before = [waits(thread) for thread in threads]
	time.sleep(10)
	assert [waits(thread) for thread in threads] == before
	# and a stop is heard by the thread that sleeps
	proc.terminate()
	assert proc.wait(timeout=15) == 0


STOPS_SCRIPT = '''
import json, os, signal, sys, threading, time
sys.path.insert(0, {root!r})
import reverberator as rv
rv.LIBC_SYNCFS = lambda fd: os.fstat(fd) and 0
rv.INOTIFY_LIMITS_PATH = os.environ['REVERB_TEST_INOTIFY_LIMITS']
# this thread alone takes the signal: the main one, and every other made after it, block it
threading.Thread(target=threading.Event().wait, daemon=True).start()
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGINT])
handler, took, sent = rv.signal_handler, [], [0]
def heard(number, frame):
	took.append(time.monotonic() - sent[0])
	handler(number, frame)
rv.signal_handler = heard
def stop_it():
	while not os.path.exists({copying!r}):
		time.sleep(0.01)
	os.remove({copying!r})
	sent[0] = time.monotonic()
	os.kill(os.getpid(), signal.SIGINT)
sys.argv = ['reverberator.py', '--no_log', '--quiet', '-ld', {logs!r}, {rule!r}]
for _ in range({stops}):
	rv.GREEN_LIGHT.set()
	threading.Thread(target=stop_it, daemon=True).start()
	rv.run_daemon()
with open({answer!r}, 'w') as f:
	json.dump(took, f)
'''


def test_fifty_stops_that_another_thread_is_given_are_each_heard_at_once(job, tmp_path, process_env):
	# a stop that the kernel gives to a thread that copies is heard by the main thread, which sleeps with no end: one that is lost ends nothing, and the test with it
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	copying, answer, bin_ = tmp_path / 'copying', tmp_path / 'answer', tmp_path / 'bin'
	bin_.mkdir()
	(bin_ / 'cp').write_text(f'#!/bin/sh\n: > {copying}\nexec sleep 60\n')
	(bin_ / 'cp').chmod(0o755)
	script = tmp_path / 'stops.py'
	script.write_text(STOPS_SCRIPT.format(root=os.path.dirname(os.path.abspath(rv.__file__)), copying=str(copying), logs=str(tmp_path / 'logs'), rule=job.rule_path, answer=str(answer), stops=50))
	ran = subprocess.run([sys.executable, str(script)], env={**process_env, 'PATH': f'{bin_}:{os.environ["PATH"]}'}, capture_output=True, text=True, timeout=600)
	assert ran.returncode == 0, ran.stdout[-3000:] + ran.stderr[-3000:]
	took = json.loads(answer.read_text())
	print(f'heard after {max(took):.4f} s at most')
	# a second each, with room for a host that is busy
	assert len(took) == 50 and max(took) < 5


@pytest.mark.parametrize('number', [signal.SIGINT, signal.SIGTERM])
def test_a_stop_while_a_versions_files_are_removed_ends_that_and_the_next_start_finishes_it(job, tmp_path, run_reverberator, process_env, number):
	# FAILS on 0.56.11: the stop waited for the rm, however long that took, as each command has a process group of its own
	seed_monitor(job, {'a.txt': '0'})
	write_rule(job, min_snapshot='0', keep_n_versions='1')
	removing, bin_, path = tmp_path / 'removing', tmp_path / 'bin', process_env['PATH']
	bin_.mkdir()
	(bin_ / 'rm').write_text(f'#!/bin/sh\n: > {removing}\nexec sleep 60\n')
	(bin_ / 'rm').chmod(0o755)
	process_env['PATH'] = f'{bin_}:{path}'
	proc = run_reverberator(job.rule_path)
	v0 = wait_for_committed_count(job, 1, timeout=20)[0]
	for count in (1, 2):
		seed_monitor(job, {'a.txt': str(count) * 9})
		wait_until(lambda: removing.exists() or len(committed_versions(job)) > count, timeout=20, message='no version')
	wait_until(removing.exists, timeout=20, message='no version was let go')
	started = time.monotonic()
	proc.send_signal(number)
	assert proc.wait(timeout=30) == 0
	took = time.monotonic() - started
	print(f'ended after {took:.2f} s')
	# some 5 s, with room for a host that is busy; the rm would have taken 60
	assert took < 15
	staging = os.path.join(job.job_vault, rv.STAGING_NAME)
	assert not os.path.lexists(v0) and os.listdir(staging)
	process_env['PATH'] = path
	seed_monitor(job, {'a.txt': 'last'})
	run_reverberator(job.rule_path)
	wait_until(lambda: committed_versions(job) and open(os.path.join(committed_versions(job)[-1], 'a.txt')).read() == 'last', timeout=20, message='the next start made no version')
	wait_until(lambda: os.listdir(staging) == [], timeout=20, message='what the prune left is still there')
	assert len(committed_versions(job)) == 2

def rm_that_hangs(tmp_path, process_env):
	'''Every rm of the daemons started from here on writes its arguments as a line into the file that is returned, and waits for a minute.'''
	removing, bin_ = tmp_path / 'removing', tmp_path / 'bin'
	bin_.mkdir()
	(bin_ / 'rm').write_text(f'#!/bin/sh\necho "$@" >> {removing}\nexec sleep 60\n')
	(bin_ / 'rm').chmod(0o755)
	process_env['PATH'] = f'{bin_}:{process_env["PATH"]}'
	return removing


def stopped(proc, removing):
	'''SIGTERM to proc once its rm runs: what it has said from the line of the signal on, once it ended with 0.'''
	wait_until(removing.exists, timeout=30, message='no rm ran')
	time.sleep(0.2)
	started = time.monotonic()
	proc.send_signal(signal.SIGTERM)
	assert proc.wait(timeout=30) == 0
	# the rm would have taken 60 s
	assert time.monotonic() - started < 15
	for thread in proc._drain_threads:
		thread.join(10)
	said = ''.join(proc._out_buf + proc._err_buf)
	assert 'Ctrl C caught' in said, said
	return said.partition('Ctrl C caught')[2]


def test_a_stop_while_staging_is_emptied_begins_no_further_rm_and_the_next_start_empties_it(job, tmp_path, run_reverberator, process_env):
	# FAILS on 0.56.11: each rm of the three was waited for in turn, whatever stop had come
	seed_monitor(job, {'a.txt': '0'})
	write_rule(job, min_snapshot='0')
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=20)
	proc.terminate()
	assert proc.wait(timeout=15) == 0
	staging, path = os.path.join(job.job_vault, rv.STAGING_NAME), process_env['PATH']
	for name in ('one', 'two', 'three'):
		write_tree(os.path.join(staging, name), {'f': 'x'})
	removing = rm_that_hangs(tmp_path, process_env)
	said = stopped(run_reverberator(job.rule_path), removing)
	assert len(removing.read_text().splitlines()) == 1 and sorted(os.listdir(staging)) == ['one', 'three', 'two'] and '[ERROR]' not in said, said
	process_env['PATH'] = path
	run_reverberator(job.rule_path)
	wait_until(lambda: os.listdir(staging) == [], timeout=20, message='what the stop left is still there')


def test_a_stop_while_a_cut_first_version_is_removed_is_no_refusal_of_the_vault(job, tmp_path, run_reverberator, process_env):
	# FAILS where the stop's kill is taken for a removal that failed: ERROR lines, and a refusal that history warns of with exit 1
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job, min_snapshot='0')
	# as a first backup cut before its change list leaves the vault (test_r_scan.py's lone V0)
	os.makedirs(job.job_vault)
	rv.VaultManifest(job.job_vault).close()
	os.mkdir(os.path.join(job.job_vault, rv.STAGING_NAME))
	v0 = os.path.join(job.job_vault, 'V0--2021-01-01_00-00-00_-0800')
	write_tree(v0, {'a.txt': 'half'})
	path = process_env['PATH']
	removing = rm_that_hangs(tmp_path, process_env)
	said = stopped(run_reverberator(job.rule_path), removing)
	assert os.path.isdir(v0) and '[ERROR]' not in said, said
	history = subprocess.run([sys.executable, reverberator_script(), 'history', f'{job.monitor}/a.txt', '--rule', job.rule_path, '--state_dir', process_env['REVERB_STATE_DIR']],
		env=process_env, capture_output=True, text=True, timeout=60)
	assert history.returncode == 0 and 'refusal' not in history.stdout + history.stderr, history
	process_env['PATH'] = path
	run_reverberator(job.rule_path)
	wait_until(lambda: committed_versions(job) and open(os.path.join(committed_versions(job)[0], 'a.txt')).read() == 'a', timeout=20, message='the next start made no version')


NO_HARD_LINKS_SCRIPT = '''
import errno, os, sys
sys.path.insert(0, {root!r})
import reverberator as rv
rv.LIBC_SYNCFS = lambda fd: os.fstat(fd) and 0
rv.INOTIFY_LIMITS_PATH = os.environ['REVERB_TEST_INOTIFY_LIMITS']
def refuse(*args, **kwargs):
	raise OSError(errno.EPERM, os.strerror(errno.EPERM))
os.link = refuse
rv.main()
'''


def test_a_stop_while_a_copy_stands_in_for_a_hard_link_is_no_failure_and_the_next_start_goes_on(job, tmp_path, run_reverberator, process_env):
	# FAILS on a draft of round 0.56.12: the cp that the stop ended was a "Job failed" ERROR line, in a batch and in the roll-forward of the scan after it
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	write_rule(job, min_snapshot='0')
	script = tmp_path / 'no_hard_links.py'
	script.write_text(NO_HARD_LINKS_SCRIPT.format(root=os.path.dirname(os.path.abspath(rv.__file__))))
	# the copies of the vault into itself keep an entry for the version before: each writes its arguments, and from the number in go on waits for a minute
	go, began, bin_, path = tmp_path / 'go', tmp_path / 'began', tmp_path / 'bin', process_env['PATH']
	bin_.mkdir()
	(bin_ / 'cp').write_text(f'#!/bin/sh\nif [ -e "{go}" ]; then case "$*" in *"{job.vault}"*"{job.vault}"*) echo "$@" >> "{began}"; [ $(wc -l < "{began}") -ge $(cat "{go}") ] && exec sleep 60;; esac; fi\nexec /bin/cp "$@"\n')
	(bin_ / 'cp').chmod(0o755)
	process_env['PATH'] = f'{bin_}:{path}'
	def copies():
		return began.read_text().splitlines() if began.exists() else []
	def stop_at(number):
		go.write_text(str(number))
		proc = run_reverberator(job.rule_path, script=str(script))
		wait_until(lambda: len(copies()) == number, timeout=30, message='no copy of the kind ran')
		said = stopped(proc, began)
		assert len(copies()) == number and '[ERROR]' not in said, said
		return copies()[-1].split()[-2]
	proc = run_reverberator(job.rule_path, script=str(script))
	v0 = wait_for_committed_count(job, 1, timeout=20)[0]
	proc.terminate()
	assert proc.wait(timeout=15) == 0
	seed_monitor(job, {'a.txt': 'changed', 'b.txt': 'changed too'})
	# a batch: the first entry is kept, and the stop comes to the copy of the second. then the next start's scan, which puts the first back: a copy from the version before
	assert not stop_at(2).startswith(v0 + '/')
	assert stop_at(3).startswith(v0 + '/')
	go.unlink()
	run_reverberator(job.rule_path, script=str(script))
	wait_until(lambda: len(committed_versions(job)) == 2 and os.path.exists(os.path.join(v0, 'b.txt')), timeout=30, message='the cut backup was not finished')
	versions = committed_versions(job)
	assert [[open(os.path.join(version, name)).read() for name in ('a.txt', 'b.txt')] for version in versions] == [['a', 'b'], ['changed', 'changed too']]
