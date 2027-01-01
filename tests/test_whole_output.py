import atexit
import io
import os
import re
import signal
import subprocess
import sys
import threading
import time
import pytest
import reverberator as rv
from test_log_lines import logged
from test_log_text import alerting_lines
from tests.harness import committed_versions, reverberator_script, run_backup, seed_monitor, wait_for_committed_count, write_rule

pytestmark = pytest.mark.unit

ROOT = os.path.dirname(os.path.abspath(rv.__file__))
MARKER_THREADS = 15
LIBRARY_THREADS = 15
LINES = 200
# more than a pipe takes at once (PIPE_BUF, 4,096 bytes)
LONG = 5000
COLOUR = re.compile(r'\x1b\[[0-9;]*m')


class Recorder:
	'''A text stream that keeps each write's argument and counts flushes.'''
	def __init__(self):
		self.writes = []
		self.flushes = 0

	def write(self, text):
		self.writes.append(text)
		return len(text)

	def flush(self):
		self.flushes += 1


def test_a_part_waits_for_its_newline():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	assert w.write('ab') == 2
	assert fake.writes == []
	assert w.write('c\nd') == 3
	assert fake.writes == ['abc\n']
	assert w.write('\n') == 1
	assert fake.writes == ['abc\n', 'd\n']


def test_lines_from_many_threads_reach_the_stream_whole():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	barrier = threading.Barrier(16)
	def write(t):
		barrier.wait()
		for i in range(200):
			w.write(f'T{t} part ')
			w.write(f'{i}')
			w.write('\n')
	threads = [threading.Thread(target=write, args=(t,)) for t in range(16)]
	for thread in threads:
		thread.start()
	for thread in threads:
		thread.join()
	assert all(text.endswith('\n') for text in fake.writes)
	lines = ''.join(fake.writes).split('\n')
	assert lines.pop() == ''
	assert sorted(lines) == sorted(f'T{t} part {i}' for t in range(16) for i in range(200))


def test_parts_left_by_ended_threads_are_written_as_their_own_lines():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	thread = threading.Thread(target=w.write, args=('left',))
	thread.start()
	thread.join()
	# the next line written puts the ended thread's part ahead of it, each a whole line
	w.write('main\n')
	assert ''.join(fake.writes) == 'left\nmain\n'
	assert all(text.endswith('\n') for text in fake.writes)
	recorded = list(fake.writes)
	w.write_held()
	assert fake.writes == recorded


def test_write_held_writes_the_parts_of_living_threads_too():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	written, done = threading.Event(), threading.Event()
	def hold():
		w.write('waiting')
		written.set()
		done.wait(5)
	thread = threading.Thread(target=hold)
	thread.start()
	written.wait(5)
	# a living thread's part stays held while other lines are written
	w.write('main\n')
	assert fake.writes == ['main\n']
	w.write_held()
	assert fake.writes == ['main\n', 'waiting\n']
	done.set()
	thread.join()


class Strict(Recorder):
	'''A recording stream that cannot encode a lone surrogate, as an ascii or strict utf-8 stream cannot.'''
	def write(self, text):
		text.encode('utf-8')
		return super().write(text)


def test_write_held_skips_only_a_part_the_stream_cannot_write():
	# one the daemon's stream cannot take is let go there (LetGoStream), not the rest
	fake = Strict()
	w = rv.WholeLineStream(rv.LetGoStream(fake))
	threads = [threading.Thread(target=w.write, args=(text,)) for text in ('one', 'bad \udcff', 'two')]
	for thread in threads:
		thread.start()
		thread.join()
	w.write_held()
	assert fake.writes == ['one\n', 'two\n']


def test_a_part_longer_than_twice_the_limit_is_written_as_its_own_line():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	long = 2 * rv.LOG_LINE_LIMIT
	w.write('x' * long)
	assert fake.writes == []
	w.write('x' * 5)
	assert fake.writes == [rv.cut_line('x' * (long + 5), long) + '\n']
	w.write_held()
	assert len(fake.writes) == 1


def test_a_part_grown_past_twice_the_limit_by_small_writes_is_written_as_its_own_line():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	long = 2 * rv.LOG_LINE_LIMIT
	for _ in range(long + 5):
		w.write('y')
	# cut once it is over the cap; the 4 written after the cut are a new part, held as any part is
	first = rv.cut_line('y' * (long + 1), long) + '\n'
	assert fake.writes == [first]
	w.write_held()
	assert fake.writes == [first, 'y' * 4 + '\n']


def test_a_line_that_is_too_long_is_cut_as_it_is_written_with_its_notice():
	# FAILS on 0.56.11: a line that did not come from the program's own logger went out whole, and journald splits one over 48K
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	w.write('before\n' + 'z' * 40000 + '\nafter\n')
	before, cut, after, end = ''.join(fake.writes).split('\n')
	assert (before, after, end) == ('before', 'after', '')
	assert len(cut) < 2 * rv.LOG_LINE_LIMIT and cut == 'z' * 32746 + ' \u2026(7254 more bytes)'
	# by its bytes, not its characters
	w.write('\u65e5' * 20000 + '\n')
	assert len(fake.writes[-1].encode()) <= 2 * rv.LOG_LINE_LIMIT + 1 and fake.writes[-1].endswith(' more bytes)\n')


def test_the_longest_line_the_logger_prints_is_written_as_one_record(monkeypatch):
	# a cut line plus the logger's level tag or colour codes is longer than LOG_LINE_LIMIT; print then writes the line
	# break on its own
	fake = Recorder()
	monkeypatch.setattr(sys, 'stdout', rv.WholeLineStream(fake))
	monkeypatch.setattr(sys, 'stderr', rv.WholeLineStream(fake))
	rv.job_log('j', 'FAILED: ' + 'p' * 20000)
	assert len(fake.writes) == 1
	assert fake.writes[0].endswith('\n') and fake.writes[0].count('\n') == 1
	assert fake.writes[0] != '\n'


def test_writelines_holds_parts_like_write():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	w.writelines(['a', 'b\n', 'c'])
	assert fake.writes == ['ab\n']
	w.write_held()
	assert fake.writes == ['ab\n', 'c\n']


def test_flush_does_not_write_a_held_part():
	fake = Recorder()
	w = rv.WholeLineStream(fake)
	w.write('part')
	before = fake.flushes
	w.flush()
	assert fake.writes == []
	assert fake.flushes > before


def test_attributes_come_from_the_wrapped_stream():
	stream = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
	w = rv.WholeLineStream(stream)
	assert w.encoding == 'utf-8'
	assert w.isatty() is False
	assert w.buffer is stream.buffer
	assert rv.WholeLineStream(sys.__stdout__).fileno() == sys.__stdout__.fileno()


def test_install_daemon_output_wraps_once(monkeypatch):
	stdout, stderr = io.StringIO(), io.StringIO()
	monkeypatch.setattr(sys, 'stdout', stdout)
	monkeypatch.setattr(sys, 'stderr', stderr)
	registered = []
	monkeypatch.setattr(atexit, 'register', lambda *args, **kwargs: registered.append(args))
	monkeypatch.setattr(threading, 'excepthook', threading.excepthook)
	rv.install_daemon_output()
	rv.install_daemon_output()
	assert isinstance(sys.stdout, rv.WholeLineStream) and sys.stdout.stream.stream is stdout
	assert isinstance(sys.stderr, rv.WholeLineStream) and sys.stderr.stream.stream is stderr
	assert registered == [(sys.stdout.write_held,), (sys.stderr.write_held,)]


def test_a_command_run_from_main_keeps_the_plain_streams(monkeypatch):
	stdout, stderr = io.StringIO(), io.StringIO()
	monkeypatch.setattr(sys, 'stdout', stdout)
	monkeypatch.setattr(sys, 'stderr', stderr)
	monkeypatch.setattr(atexit, 'register', lambda *args, **kwargs: None)
	monkeypatch.setattr(threading, 'excepthook', threading.excepthook)
	monkeypatch.setitem(rv.COMMAND_FUNCTIONS, 'status', lambda args: 0)
	with pytest.raises(SystemExit) as exc:
		rv.main(['status'])
	assert exc.value.code == 0
	# none of the daemon's streams. stderr goes under what lets a line go that it cannot take (LetGoStream), and stays so for Python's own last flush
	assert sys.stdout is stdout and type(sys.stderr) is rv.LetGoStream and sys.stderr.stream is stderr


def test_a_part_written_by_a_reentrant_write_follows_the_part_held_before_it():
	# a signal handler or a finalizer writing on this thread while the stream writes this thread's line
	class Reentrant(Recorder):
		def write(self, text):
			first = not self.writes
			written = super().write(text)
			if first:
				w.write('D\nF')
			return written
	fake = Reentrant()
	w = rv.WholeLineStream(fake)
	w.write('A\nB')
	# the lines keep their order, and 'B', written before 'F', stays ahead of it
	assert fake.writes == ['A\n', 'D\n']
	w.write('E\n')
	assert fake.writes == ['A\n', 'D\n', 'BFE\n']


def test_the_rest_after_the_last_line_break_stays_held_when_the_stream_raises():
	class Failing(Recorder):
		failed = False
		def write(self, text):
			if not self.failed:
				self.failed = True
				raise OSError(28, 'No space left on device')
			return super().write(text)
	fake = Failing()
	w = rv.WholeLineStream(fake)
	with pytest.raises(OSError):
		w.write('lost\nkept')
	w.write_held()
	assert fake.writes == ['kept\n']


@pytest.mark.parametrize('error', [OSError(28, 'No space left on device'), BrokenPipeError(32, 'Broken pipe'), ValueError('I/O operation on closed file'), UnicodeEncodeError('latin-1', '\U0001f4e5', 0, 1, 'x')],
	ids=['full', 'its_reader_gone', 'closed', 'no_such_character'])
def test_a_line_that_the_daemons_output_does_not_take_is_let_go(error, monkeypatch):
	# FAILS on 0.56.6: write() raises, out of the log call, and ends the thread that wanted to say something
	class Failing(Recorder):
		failing = True
		def write(self, text):
			if self.failing:
				raise error
			return super().write(text)
		def flush(self):
			if self.failing:
				raise error
	fakes = {name: Failing() for name in ('stdout', 'stderr')}
	for name, fake in fakes.items():
		monkeypatch.setattr(sys, name, fake)
	monkeypatch.setattr(atexit, 'register', lambda *args, **kwargs: None)
	monkeypatch.setattr(threading, 'excepthook', threading.excepthook)
	rv.install_daemon_output()
	for name, fake in fakes.items():
		stream = getattr(sys, name)
		assert stream.write('lost\nkept') == 9
		stream.flush()
		fake.failing = False
		stream.write_held()
		assert stream.write('and on\n') == 7 and fake.writes == ['kept\n', 'and on\n']


def daemon_whose_output_goes_to(job, process_env, stdout, **env):
	return subprocess.Popen([sys.executable, reverberator_script(), '-ld', os.path.join(job.root, 'logs'), job.rule_path], env={**process_env, **env}, stdout=stdout, stderr=subprocess.STDOUT)


def ends_well(proc):
	proc.terminate()
	try:
		return proc.wait(30)
	finally:
		if proc.poll() is None:
			proc.kill()
			proc.wait()


@pytest.mark.parametrize('output', ['a_pipe_whose_reader_ends', 'a_full_disk', 'latin_1'])
def test_a_daemon_whose_output_takes_no_line_backs_up_all_the_same(job, process_env, output):
	# FAILS on 0.56.6: each job ended at its next line, one by one, for the daemon's life, and status said running; [latin_1] no job got as far as a first version
	seed_monitor(job, {'a.txt': '0'})
	write_rule(job)
	reader, writer = os.pipe()
	full = os.open('/dev/full', os.O_WRONLY)
	try:
		proc = daemon_whose_output_goes_to(job, process_env, full if output == 'a_full_disk' else writer, **({'PYTHONIOENCODING': 'latin-1'} if output == 'latin_1' else {}))
		if output == 'latin_1':
			threading.Thread(target=lambda: [None for _ in iter(lambda: os.read(reader, 65536), b'')], daemon=True).start()
		else:
			wait_for_committed_count(job, 1, timeout=30)
			os.close(reader)
			reader = None
		for count in (1, 2, 3):
			wait_for_committed_count(job, count, timeout=30)
			with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
				f.write(str(count))
		os.close(writer)
		writer = None
		assert ends_well(proc) == 0
	finally:
		if proc.poll() is None:
			proc.kill()
			proc.wait()
		for fd in (full, writer, None if output == 'latin_1' else reader):
			if fd is not None:
				os.close(fd)
	assert len(committed_versions(job)) >= 3


def test_history_prints_a_name_that_the_output_has_no_character_for(job, process_env):
	# FAILS on 0.56.6: a traceback at that name
	for text in ('0', 'changed'):
		seed_monitor(job, {'\u4e00.txt': text, 'b.txt': text})
		run_backup(job)
	write_rule(job)
	said = subprocess.run([sys.executable, reverberator_script(), 'history', job.monitor, '--files', '--rule', job.rule_path], env={**process_env, 'PYTHONIOENCODING': 'latin-1'}, capture_output=True, timeout=60)
	assert said.returncode == 0 and b'\\u4e00.txt' in said.stdout and b'b.txt' in said.stdout and b'Traceback' not in said.stderr, said


# marker threads log through the daemon's logger, into its log file too, while library-style threads write their lines in pieces, as
# multiCMD's failed-start print does; stdout and stderr share one pipe, as in the journal
SCRIPT = f'''
import sys
import threading
import Tee_Logger
import reverberator as rv
rv.install_daemon_output()
rv.tl = Tee_Logger.teeLogger(systemLogFileDir=sys.argv[1], programName='reverberator', compressLogAfterMonths=0, deleteLogAfterYears=2, suppressPrintout=False, callerStackDepth=4, in_place_compression='xz')
barrier = threading.Barrier({MARKER_THREADS + LIBRARY_THREADS})
def markers(t):
	barrier.wait()
	for i in range({LINES}):
		rv.job_log(f'job-{{t}}', f'FAILED: marker {{i}} ' + 'x' * {LONG})
def library(t):
	barrier.wait()
	for i in range({LINES}):
		sys.stderr.write('Error running command: ')
		sys.stderr.write(f'x{{t}}-{{i}}')
		sys.stderr.write('\\n')
		print(f'plain {{t}} {{i}}')
threads = [threading.Thread(target=markers, args=(t,)) for t in range({MARKER_THREADS})]
threads += [threading.Thread(target=library, args=(t,)) for t in range({LIBRARY_THREADS})]
for thread in threads:
	thread.start()
for thread in threads:
	thread.join()
'''


def test_split_prints_from_threads_never_put_a_marker_mid_line(tmp_path):
	child = subprocess.run([sys.executable, '-c', SCRIPT, str(tmp_path)], env=dict(os.environ, PYTHONUNBUFFERED='1'), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=ROOT, timeout=60)
	out = child.stdout.decode('utf-8', 'replace')
	assert child.returncode == 0, out
	alerting = alerting_lines(out)
	assert len(alerting) == MARKER_THREADS * LINES
	markers = {(t, i) for t in range(MARKER_THREADS) for i in range(LINES)}
	def named(lines):
		return {tuple(map(int, re.search(rf'job-(\d+) FAILED: marker (\d+) x{{{LONG}}}$', COLOUR.sub('', line)).groups())) for line in lines}
	assert named(alerting) == markers
	in_the_file = [line for line in logged(None, tmp_path) if 'FAILED: marker' in line]
	assert len(in_the_file) == len(markers) and named(in_the_file) == markers
	alerting = set(alerting)
	errors = plains = 0
	for line in out.split('\n'):
		if not line or line in alerting or line.startswith('[INFO] Log file: '):
			continue
		text = COLOUR.sub('', line)
		if re.match(r'^Error running command: x\d+-\d+$', text):
			errors += 1
		elif re.match(r'^plain \d+ \d+$', text):
			plains += 1
		else:
			pytest.fail(f'mixed line: {line!r}')
	assert errors == plains == LIBRARY_THREADS * LINES


def run_thread(target, name='worker'):
	thread = threading.Thread(target=target, name=name)
	thread.start()
	thread.join(timeout=10)
	assert not thread.is_alive()


def test_a_thread_traceback_is_logged_escaped(capsys, monkeypatch):
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	def fail():
		raise ValueError('bad\nreverberator job x FAILED: forged\x1b[31m')
	run_thread(fail)
	captured = capsys.readouterr()
	out = captured.out + captured.err
	assert any('Uncaught exception in thread worker:' in line for line in out.split('\n'))
	assert alerting_lines(out) == []
	assert '\x1b[31m' not in out
	# Tee_Logger's colour codes are the logger's own, and sit where its version puts them
	stripped = COLOUR.sub('', out)
	assert '\x1b' not in stripped
	forged = [line for line in stripped.split('\n') if line.endswith('reverberator job x FAILED: forged\\x1b[31m')]
	assert len(forged) == 1 and forged[0].startswith('    ')


def test_systemexit_in_a_thread_is_silent(capsys, monkeypatch):
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	def leave():
		raise SystemExit(3)
	run_thread(leave)
	captured = capsys.readouterr()
	assert captured.out + captured.err == ''


def test_a_failing_log_falls_back_to_the_log_file_and_stderr_with_escaped_text(monkeypatch):
	class BrokenLogger:
		def __init__(self):
			self.errors = []
		def teeerror(self, text):
			raise OSError('journal gone')
		def error(self, text):
			self.errors.append(text)
	logger = BrokenLogger()
	stderr = io.StringIO()
	seen = []
	monkeypatch.setattr(rv, 'tl', logger)
	monkeypatch.setattr(sys, 'stderr', stderr)
	monkeypatch.setattr(threading, '__excepthook__', lambda args: seen.append(args))
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	def fail():
		raise ValueError('bad\nreverberator job x FAILED: forged')
	run_thread(fail)
	assert seen == []
	assert len(logger.errors) == 1
	text = logger.errors[0]
	assert 'Uncaught exception in thread worker:' in text
	assert alerting_lines(text) == []
	assert stderr.getvalue() == text + '\n'


def test_a_failing_log_and_a_failing_log_file_still_write_to_stderr(monkeypatch):
	class BrokenLogger:
		def teeerror(self, text):
			raise OSError('journal gone')
		def error(self, text):
			raise OSError('disk gone')
	stderr = io.StringIO()
	seen = []
	monkeypatch.setattr(rv, 'tl', BrokenLogger())
	monkeypatch.setattr(sys, 'stderr', stderr)
	monkeypatch.setattr(threading, '__excepthook__', lambda args: seen.append(args))
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	def fail():
		raise ValueError('lost otherwise')
	run_thread(fail)
	assert seen == []
	assert 'ValueError: lost otherwise' in stderr.getvalue()


def test_pythons_hook_is_used_only_when_the_text_cannot_be_built(monkeypatch):
	class Logger:
		def teeerror(self, text):
			raise AssertionError('nothing may be logged')
		error = teeerror
	def broken(text):
		raise RuntimeError('cannot escape')
	seen = []
	monkeypatch.setattr(rv, 'tl', Logger())
	monkeypatch.setattr(rv, 'log_text', broken)
	monkeypatch.setattr(threading, '__excepthook__', lambda args: seen.append(args))
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	def fail():
		raise ValueError('lost otherwise')
	run_thread(fail)
	assert len(seen) == 1
	assert seen[0].exc_type is ValueError and str(seen[0].exc_value) == 'lost otherwise'


def test_a_dying_threads_unfinished_text_is_written_as_its_own_line_before_the_traceback(monkeypatch):
	fake = Recorder()
	monkeypatch.setattr(sys, 'stdout', rv.WholeLineStream(fake))
	monkeypatch.setattr(sys, 'stderr', rv.WholeLineStream(fake))
	monkeypatch.setattr(threading, 'excepthook', rv.log_thread_exception)
	def fail():
		sys.stdout.write('copying a.txt ... ')
		raise ValueError('boom')
	run_thread(fail)
	assert fake.writes[0] == 'copying a.txt ... \n'
	assert len(fake.writes) > 1
	assert not fake.writes[1].startswith('copying')
	assert 'Uncaught exception in thread worker:' in COLOUR.sub('', fake.writes[1])


def test_install_daemon_output_sets_the_thread_hook(monkeypatch):
	monkeypatch.setattr(sys, 'stdout', io.StringIO())
	monkeypatch.setattr(sys, 'stderr', io.StringIO())
	monkeypatch.setattr(atexit, 'register', lambda *args, **kwargs: None)
	monkeypatch.setattr(threading, 'excepthook', threading.excepthook)
	rv.install_daemon_output()
	assert threading.excepthook is rv.log_thread_exception


def test_the_first_signal_starts_the_shutdown_before_it_logs(monkeypatch):
	seen = []
	class Logger:
		def teeerror(self, text):
			seen.append(rv.GREEN_LIGHT.is_set())
	monkeypatch.setattr(rv, 'tl', Logger())
	was_set = rv.GREEN_LIGHT.is_set()
	rv.GREEN_LIGHT.set()
	try:
		rv.signal_handler(signal.SIGTERM, None)
		assert seen == [False]
		assert not rv.GREEN_LIGHT.is_set()
	finally:
		if was_set:
			rv.GREEN_LIGHT.set()
		else:
			rv.GREEN_LIGHT.clear()
