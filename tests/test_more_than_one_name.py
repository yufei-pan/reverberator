'''
Files with more than one name (hard links): a change made through one name raises an event for that name alone, so the others are backed up at the next
start or full comparison. What the versions hold, and the WARNING of a start on a job that holds such files and has no Full Comparison Interval.
'''
import os
import threading
import time
from collections import Counter, OrderedDict

import pytest

import reverberator as rv
from tests.harness import (
	committed_versions, event_entry, latest_version, matched_ahead, run_backup, seed_monitor, wait_for_committed_count, wait_until,
	write_rule, write_tree,
)
from tests.test_log_text import alerting_lines

SAID = 'Files with more than one name'


def read(*parts):
	with open(os.path.join(*parts), encoding='utf-8') as f:
		return f.read()


def second_name(job, rel, other):
	'''other, a second name of the monitored file rel: a rel of the monitored folder, or with a leading ../ one outside it. Returns its path.'''
	path = os.path.normpath(os.path.join(job.monitor, other))
	os.makedirs(os.path.dirname(path), exist_ok=True)
	os.link(os.path.join(job.monitor, rel), path)
	return path


# --- what the versions hold ---

@pytest.mark.process
@pytest.mark.parametrize('other', ['b', '../b'], ids=['in_the_folder', 'outside_it'])
def test_a_change_through_one_name_is_backed_up_under_the_other_at_the_next_start(job, run_reverberator, other):
	# pin of the versions, on real events; FAILS on the start's line, which is new
	seed_monitor(job, {'a': 'old'})
	path = second_name(job, 'a', other)
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1)
	with open(path, 'a', encoding='utf-8') as f:
		f.write(' and new')
	write_tree(job.monitor, {'c': 'c'})
	wait_until(lambda: os.path.exists(os.path.join(committed_versions(job)[-1], 'c')), message='no version of the change')
	newest = committed_versions(job)[-1]
	assert read(newest, 'a') == 'old'
	assert os.path.exists(os.path.join(newest, 'b')) == (other == 'b') and (other != 'b' or read(newest, 'b') == 'old and new')
	proc.terminate()
	assert proc.wait(timeout=10) == 0
	proc = run_reverberator(job.rule_path)
	wait_until(lambda: read(committed_versions(job)[-1], 'a') == 'old and new', message='the start did not back the other name up')
	wait_until(lambda: SAID in ''.join(proc._out_buf), message='the start did not say it')
	lines = ''.join(proc._out_buf + proc._err_buf).splitlines()
	said = [line for line in lines if SAID in line]
	assert len(said) == 1 and f'in {job.monitor}: {2 if other == "b" else 1}, each name counted' in said[0]
	assert alerting_lines('\n'.join(lines)) == []


@pytest.mark.unit
@pytest.mark.parametrize('change, later, found', [
	('contents', True, True), ('mode', True, True), ('attribute', False, True), ('attribute', True, False),
], ids=['contents', 'mode', 'an_attribute_soon', 'an_attribute_later'])
def test_a_full_comparison_backs_up_the_other_names(job, change, later, found):
	# pin: the batch of the name that was used leaves the other as it was, and the comparison of the whole tree finds it; but an extended attribute alone only where no batch 10 s and
	# more after the change was backed up first (docs/limitations.md, "A file with more than one name, changed through one of them")
	seed_monitor(job, {'a': 'old'})
	path = second_name(job, 'a', 'b')
	os.chmod(path, 0o644)
	run_backup(job, matched_since=time.time_ns())
	if change == 'contents':
		with open(path, 'a', encoding='utf-8') as f:
			f.write(' and new')
	elif change == 'mode':
		os.chmod(path, 0o600)
	else:
		os.setxattr(path, 'user.x', b'1')
	def held(version):
		'''Whether the version holds the change, under a and under b.'''
		return [{'contents': lambda: read(version, name) == 'old and new', 'mode': lambda: os.stat(os.path.join(version, name)).st_mode & 0o777 == 0o600,
			'attribute': lambda: 'user.x' in os.listxattr(os.path.join(version, name))}[change]() for name in ('a', 'b')]
	entries = OrderedDict([event_entry(job, 'b', 'modify' if change == 'contents' else 'attrib')])
	assert held(run_backup(job, entries, matched_since=time.time_ns())[-1]) == [False, True]
	if later:
		matched_ahead(job)
	assert held(run_backup(job)[-1]) == [found, True]


@pytest.mark.unit
def test_each_name_takes_the_size_of_the_file_in_the_vault(job):
	# pin: the version holds a copy for each name, and the total that a size limit is held against counts each
	seed_monitor(job, {'a': 'x' * 300_000})
	second_name(job, 'a', 'b')
	newest = run_backup(job)[-1]
	assert not os.path.samefile(os.path.join(newest, 'a'), os.path.join(newest, 'b'))
	assert 600_000 <= rv.get_vault_info(job.job_vault).vault_size < 900_000


# --- the WARNING of a start ---

def said_by_a_start(job, monkeypatch, capsys, interval=0, skip=None, then=()):
	'''
	The lines on files with more than one name that one start of job logs, as the daemon runs it: run_job() with the real backuper(), and no watcher. After the start's
	comparison comes one more of the whole tree for each of then: 'events lost', asked for as the watcher does, or 'attempt failed', by the next attempt.
	'''
	real, compared, failing = rv.do_backup, [], []
	def do_backup(entries, *args, **kwargs):
		if failing:
			raise OSError(5, failing.pop())
		assert not entries and kwargs['touched'] is None
		done = real(entries, *args, **kwargs)
		compared.append(done)
		return done
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	monkeypatch.setattr(rv, 'job_retry_delay', lambda failures: 0)
	skip_file = None
	if skip is not None:
		skip_file = os.path.join(job.root, 'skip.txt')
		write_tree(job.root, {'skip.txt': '\n'.join(skip)})
	queues, lock = [], threading.Lock()
	def start_attempt(control, attempt):
		queue, flag, startup = rv.ChangeEventQueue(job.monitor), threading.Event(), rv.JobStartup(job.job_name, job.monitor, skip_file)
		startup.watching.set()
		queues.append((queue, flag))
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag),
			kwargs=dict(startup=startup, job=control, full_comparison_interval=interval), name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	capsys.readouterr()
	runner = threading.Thread(target=rv.run_job, args=(rv.JobControl(job.job_name), start_attempt), daemon=True)
	runner.start()
	try:
		for count, what in enumerate(('start', *then), start=1):
			if what == 'attempt failed':
				failing.append('Input/output error')
			if what != 'start':
				queue, flag = queues[-1]
				with lock:
					queue.append(rv.ChangeEvent(time.monotonic(), False, 'full_scan', job.monitor, None))
				flag.set()
			wait_until(lambda: len(compared) == count, message=f'no comparison of the whole tree ({what})')
	finally:
		rv.GREEN_LIGHT.clear()
		runner.join(10)
		rv.GREEN_LIGHT.set()
		monkeypatch.setattr(rv, 'do_backup', real)
	assert not runner.is_alive(), 'the job did not stop'
	assert len(queues) == 1 + then.count('attempt failed')
	out = capsys.readouterr()
	return [line for line in (out.out + out.err).splitlines() if SAID in line]


@pytest.mark.unit
@pytest.mark.parametrize('others, interval, skip, told', [
	pytest.param(['b'], 0, None, 2, id='two_names'),
	pytest.param(['b'], 3600, None, None, id='two_names_and_an_interval'),
	pytest.param([], 0, None, None, id='one_name'),
	pytest.param([], 3600, None, None, id='one_name_and_an_interval'),
	pytest.param(['../b'], 0, None, 1, id='a_name_outside_the_folder'),
	pytest.param(['b', 'd/b', '../b'], 0, None, 3, id='four_names_one_of_them_outside'),
	pytest.param(['b'], 0, ['b'], 1, id='one_of_two_names_skipped'),
	pytest.param(['b'], 0, ['a', 'b'], None, id='both_names_skipped'),
	pytest.param(['d/b'], 0, ['a', 'd/'], None, id='one_skipped_and_one_in_a_skipped_folder'),
])
def test_a_start_says_how_many_files_have_more_than_one_name(job, monkeypatch, capsys, poll_fast, others, interval, skip, told):
	# FAILS: no such line, but for the cases told None, which are pins (no line comes). Folders, whose link count is that of their subfolders on many filesystems, and a link and a FIFO with two names are
	# not counted: no regular file
	seed_monitor(job, {'a': 'a', 'one': '1', 'd/e/f/': None, 'd/g/': None})
	os.symlink('one', os.path.join(job.monitor, 'link'))
	os.link(os.path.join(job.monitor, 'link'), os.path.join(job.monitor, 'link 2'), follow_symlinks=False)
	os.mkfifo(os.path.join(job.monitor, 'fifo'))
	os.link(os.path.join(job.monitor, 'fifo'), os.path.join(job.monitor, 'fifo 2'))
	for other in others:
		second_name(job, 'a', other)
	run_backup(job, skip_list=rv.SkipList(job.monitor, skip or []))
	lines = said_by_a_start(job, monkeypatch, capsys, interval, skip)
	assert len(committed_versions(job)) == 1
	assert len(lines) == (told is not None)
	if told:
		assert '[WARNING]' in lines[0] and alerting_lines(lines[0]) == []
		assert lines[0].endswith(f'| {job.job_name} | Files with more than one name (hard links) in {job.monitor}: {told}, each name counted. A change made through one name, '
			'inside the folder or outside it, is backed up under the others only at the next start or full comparison. This job has no Full Comparison Interval: '
			'with one (column 13 of its rule, 1d say) it compares that often')


@pytest.mark.unit
@pytest.mark.parametrize('state, first, second', [('first_version', 0, 2), ('cut_backup', 1, 2), ('a_new_name', 1, 2)], ids=['first_version', 'cut_backup', 'a_new_name'])
def test_a_start_counts_what_its_comparison_looks_at(job, monkeypatch, capsys, poll_fast, state, first, second):
	# FAILS: no such line. A start that makes the first version compares nothing with a version, and says nothing; a name that is new since the last version, at one that finishes a cut
	# backup too, is copied with no look: the start after it counts each
	class Cut(BaseException):
		'''A kill at this point of an attempt: nothing after it runs.'''
	def cut(*args, **kwargs):
		raise Cut
	seed_monitor(job, {'a': 'a', 'one': '1'})
	if state != 'first_version':
		run_backup(job)
	if state == 'cut_backup':
		write_tree(job.monitor, {'one': 'changed'})
		with monkeypatch.context() as patched, pytest.raises(Cut):
			patched.setattr(rv, 'prepare_change_list', cut)
			run_backup(job)
	second_name(job, 'a', 'b')
	for told in (first, second):
		lines = said_by_a_start(job, monkeypatch, capsys)
		assert [f': {told}, each name counted' in line for line in lines] == [True] * bool(told)
	assert read(latest_version(job).path, 'b') == 'a'


@pytest.mark.unit
def test_the_line_comes_once_a_start(job, monkeypatch, capsys, poll_fast):
	# FAILS: no such line. Not again at a later comparison of the same start, nor by the attempt after a failed one; the next start says it again
	seed_monitor(job, {'a': 'a'})
	second_name(job, 'a', 'b')
	run_backup(job)
	assert len(said_by_a_start(job, monkeypatch, capsys, then=('events lost', 'attempt failed', 'events lost'))) == 1
	assert len(said_by_a_start(job, monkeypatch, capsys)) == 1


@pytest.mark.unit
def test_the_names_are_counted_right_from_every_thread_and_cost_no_call(job, monkeypatch, capsys, poll_fast):
	# FAILS: no such line. 350 names, 250 of them of files with two or three: the count is exact, though the comparison's threads make it, a file that changed among
	# them, and each file is looked at by the one lstat of its comparison, as one with a single name is
	seed_monitor(job, {f'd{i % 7}/{i}': str(i) for i in range(200)})
	names = {f'd{i % 7}/{i}' for i in range(200)}
	for i in range(100):
		second_name(job, f'd{i % 7}/{i}', f'e{i % 5}/{i}')
		second_name(job, f'd{i % 7}/{i}', f'../f{i}') if i % 2 else second_name(job, f'd{i % 7}/{i}', f'e/{i}')
		names |= {f'e{i % 5}/{i}'} | (set() if i % 2 else {f'e/{i}'})
	run_backup(job)
	write_tree(job.monitor, {'d0/0': 'changed'})
	real, looks = os.lstat, Counter()
	def lstat(path, *args, **kwargs):
		looks[path] += 1
		return real(path, *args, **kwargs)
	comparing = rv.compare_scopes
	def compare_scopes(*args, **kwargs):
		if kwargs.get('trusted') is None:
			# the comparison of the whole tree, not the check of the backup that follows it
			with monkeypatch.context() as patch:
				patch.setattr(os, 'lstat', lstat)
				return comparing(*args, **kwargs)
		return comparing(*args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', compare_scopes)
	lines = said_by_a_start(job, monkeypatch, capsys)
	assert len(lines) == 1 and f': {100 + 100 + 50}, each name counted' in lines[0]
	assert {path: count for path, count in looks.items() if not os.path.isdir(path)} == {os.path.join(job.monitor, rel): 1 for rel in names}
	assert read(latest_version(job).path, 'e/0') == 'changed'
