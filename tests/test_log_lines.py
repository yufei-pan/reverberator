import linecache
import lzma
import os
import re
import subprocess
import sys
import threading
import time
import traceback
import pytest
import Tee_Logger
import reverberator as rv
from test_log_text import alerting_lines

pytestmark = pytest.mark.unit

ROOT = os.path.dirname(os.path.abspath(rv.__file__))
THREADS = 16
MARKERS = 200

# many threads log markers at the same moment, through the module's own printing logger
SCRIPT = f'''
import threading
import reverberator as rv
rv.install_daemon_output()
barrier = threading.Barrier({THREADS})
def log(t):
	barrier.wait()
	for i in range({MARKERS}):
		rv.job_log(f'job-{{t}}', f'FAILED: marker {{i}}')
threads = [threading.Thread(target=log, args=(t,)) for t in range({THREADS})]
for thread in threads:
	thread.start()
for thread in threads:
	thread.join()
'''


def test_markers_logged_at_once_from_many_threads_each_start_a_line():
	child = subprocess.run([sys.executable, '-c', SCRIPT], env=dict(os.environ, PYTHONUNBUFFERED='1'), stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT, timeout=60)
	out = child.stdout.decode('utf-8', 'replace')
	assert child.returncode == 0, child.stderr.decode('utf-8', 'replace')
	lines = alerting_lines(out)
	assert len(lines) == THREADS * MARKERS
	pairs = {tuple(int(n) for n in re.search(r'job job-(\d+) FAILED: marker (\d+)', line).groups()) for line in lines}
	assert pairs == {(t, i) for t in range(THREADS) for i in range(MARKERS)}
	assert [line for line in out.split('\n') if line] == lines


def test_a_log_call_of_the_thread_that_writes_a_line_does_not_wait_for_itself(monkeypatch):
	# as the handler of a signal that comes while the main thread is in the middle of a line. A lock that is not re-entrant would hang here: the thread is joined with a timeout, so that the test fails instead
	written = []
	class Stream:
		def write(self, text):
			written.append(text)
			if 'outer' in text:
				rv.tl.teeerror('inner')
		def flush(self):
			pass
	monkeypatch.setattr(sys, 'stdout', rv.WholeLineStream(Stream()))
	outer = threading.Thread(target=rv.tl.teeerror, args=('outer',), daemon=True)
	outer.start()
	outer.join(timeout=5)
	assert not outer.is_alive() and [plain(text).split()[-1] for text in written] == ['outer', 'inner']
	other = threading.Thread(target=rv.tl.teeerror, args=('other',))
	with rv.LOG_LOCK:
		other.start()
		time.sleep(0.2)
		assert len(written) == 2
	other.join(timeout=10)
	assert not other.is_alive() and len(written) == 3


def daemon_logger(log_dir, program_name='reverberator', printed=False):
	# as run_daemon builds it, writing a log file
	return Tee_Logger.teeLogger(systemLogFileDir=str(log_dir), programName=program_name, compressLogAfterMonths=0, deleteLogAfterYears=2, suppressPrintout=not printed, noLog=False, callerStackDepth=4, in_place_compression='xz')



def logged(logger, log_dir):
	'''The lines of the log file, once what it holds back is written.'''
	for handler in list(logger.logger.handlers) if logger else ():
		handler.close()
	texts = []
	for folder, _, names in os.walk(log_dir):
		for name in names:
			path = os.path.join(folder, name)
			if os.path.islink(path):
				continue
			with open(path, 'rb') as f:
				data = f.read()
			if data.startswith(b'\xfd7zXZ'):
				data = lzma.decompress(data)
			texts.append(data.decode('utf-8'))
	return [line for text in texts for line in text.split('\n') if line]


@pytest.mark.parametrize('debug', [False, True], ids=['', 'verbose'])
@pytest.mark.parametrize('log, level', [(rv.watcherTeeLogToTl, level) for level in ('error', 'ok', 'warning', None)] + [(rv.backuperTeeLogToTl, level) for level in ('error', 'ok', 'warning', 'debug', None)])
def test_the_log_file_names_the_line_that_logged(tmp_path, monkeypatch, log, level, debug):
	# FAILS on 0.56.11: [warning], and [debug] of a verbose daemon, named the line of the helper itself
	logger = daemon_logger(tmp_path)
	monkeypatch.setattr(rv, 'tl', logger)
	monkeypatch.setattr(rv, 'DEBUG', debug)
	here = sys._getframe().f_lineno + 1
	log('/m', 'probe', **({level: True} if level else {}))
	line, = [line for line in logged(logger, tmp_path) if line.endswith(' probe')]
	assert re.search(r'(\d+) *\] \S+\| /m \| probe$', line).group(1) == str(here), line



def test_a_trim_lets_go_of_the_programs_own_text():
	# FAILS on 0.56.11: each traceback that was logged left some 2 MB of it in memory for good
	try:
		rv.parse_duration('1M')
	except ValueError:
		rv.log_text(traceback.format_exc())
	assert any(path == rv.__file__ for path in linecache.cache)
	rv.trim_heap()
	assert linecache.cache == {}


def assert_cut(line, expected):
	# the result, notice included, fits the limit, and cutting it again changes nothing
	result = rv.cut_line(line)
	assert result == expected
	assert len(result.encode('utf-8', 'surrogatepass')) <= rv.LOG_LINE_LIMIT
	assert rv.cut_line(result) == result


def test_cut_line_never_splits_a_character():
	assert_cut('\U0001f600' * 5000, '\U0001f600' * 4090 + ' \u2026(3640 more bytes)')
	assert_cut('ab' + '\u65e5' * 6000, 'ab' + '\u65e5' * 5453 + ' \u2026(1641 more bytes)')


def test_cut_line_steps_back_over_up_to_three_bytes_of_a_character():
	# the notice reserves 22 bytes, so the cut starts at byte 16362, and with 0, 1, 2 or 3 bytes of padding
	# that byte is the third, second or first byte of an emoji, or its fourth (steps back 2, 1, 0 or 3)
	for pad, kept, left in ((0, 4090, 3640), (1, 4090, 3640), (2, 4090, 3640), (3, 4089, 3644)):
		assert_cut('x' * pad + '\U0001f600' * 5000, 'x' * pad + '\U0001f600' * kept + f' \u2026({left} more bytes)')


def test_cut_line_keeps_a_line_exactly_at_the_limit():
	assert_cut('x' * 16384, 'x' * 16384)
	line = 'a' + '\u65e5' * 5461
	assert len(line.encode()) == 16384
	assert_cut(line, line)


def test_cut_line_cuts_a_line_one_byte_over_the_limit():
	assert_cut('x' * 16385, 'x' * 16362 + ' \u2026(23 more bytes)')


def test_cut_line_counts_a_lone_surrogate_as_three_bytes():
	assert_cut('\udcff' * 6000, '\udcff' * 5454 + ' \u2026(1638 more bytes)')


def test_cutting_a_cut_line_again_keeps_its_count_of_bytes_left_out():
	assert rv.cut_line(rv.cut_line('x' * 20000)) == 'x' * 16362 + ' \u2026(3638 more bytes)'


def plain(out):
	return re.sub(r'\x1b\[[0-9;]*m', '', out)


def test_the_line_job_log_prints_is_the_line_it_returns(capsys):
	line = rv.job_log('j', 'UNREADABLE: ' + 'b' * 50000)
	assert line.endswith(' \u2026(33669 more bytes)')
	assert line in plain(capsys.readouterr().out)


def test_the_line_tl_prints_is_the_text_log_text_returns(capsys):
	text = rv.log_text('a' * 30000)
	assert text == 'a' * 16362 + ' \u2026(13638 more bytes)'
	rv.tl.teeerror(text)
	assert text in plain(capsys.readouterr().out)


def test_a_continuation_line_of_log_text_is_printed_as_log_text_returns_it(capsys):
	text = rv.log_text('short\n' + 'a' * 30000)
	second = text.split('\n')[1]
	assert second == '    ' + 'a' * 16358 + ' \u2026(13642 more bytes)'
	assert len(second.encode()) <= rv.LOG_LINE_LIMIT
	rv.tl.teeerror(text)
	assert second in plain(capsys.readouterr().out).split('\n')


def assert_each_line_is_cut(capsys):
	out = capsys.readouterr().out
	lines = [line for line in plain(out).split('\n') if line]
	assert lines
	# log_text cuts the joined line once; Tee_Logger puts its own level tag before it
	assert all(len(line.encode()) <= len('[ERROR] ') + rv.LOG_LINE_LIMIT for line in lines)
	assert lines[0].endswith('more bytes)')


def test_a_joined_watcher_line_is_cut_in_bytes(capsys):
	rv.watcherTeeLogToTl('/m/' + '\u65e5' * 10000, '\u65e5' * 10000, error=True)
	assert_each_line_is_cut(capsys)


def test_a_joined_backuper_line_is_cut_in_bytes(capsys):
	rv.backuperTeeLogToTl('/m/' + '\u65e5' * 10000, '\u65e5' * 10000, error=True)
	assert_each_line_is_cut(capsys)


JOINED_LOGS = [(rv.watcherTeeLogToTl, 'WATCHER_LOG_PREFIX'), (rv.backuperTeeLogToTl, 'BACKUPER_LOG_PREFIX')]


@pytest.mark.parametrize('log, prefix', JOINED_LOGS)
def test_a_joined_line_notice_counts_every_byte_left_out(capsys, log, prefix):
	path = '/m/' + 'p' * 16370
	message = 'a' * 30000
	assert len(path.encode()) == 16373
	log(path, message, error=True)
	first = plain(capsys.readouterr().out).split('\n')[0]
	expected = rv.cut_line(rv.shown(f'{getattr(rv, prefix)}| {path} | {message}'))
	assert first.endswith(expected)
	# the line's own bytes less what is kept: the path's tail and all of the message
	left = int(re.search(r'\((\d+) more bytes\)$', expected).group(1))
	assert left > 30000


class Recorder:
	def __init__(self):
		self.seen = []
	def teeerror(self, msg, callerStackDepth=...):
		self.seen.append(msg)


@pytest.mark.parametrize('log, prefix', JOINED_LOGS)
def test_a_short_joined_line_is_what_it_was_when_its_pieces_were_cut_one_by_one(monkeypatch, log, prefix):
	recorder = Recorder()
	monkeypatch.setattr(rv, 'tl', recorder)
	path = '/m/a\nb \x1b[31m\udcff c'
	message = 'x \n y\x1b\udcff  z\n'
	log(path, message, error=True)
	assert recorder.seen == [f'{getattr(rv, prefix)}| {rv.log_text(path)} | ' + rv.log_text(message)]


def test_a_command_has_a_logger_that_says_nothing(monkeypatch):
	seen = []
	def command(args):
		seen.append(rv.tl.suppressPrintout and rv.tl.noLog)
		return 0
	monkeypatch.setattr(rv, 'COMMAND_FUNCTIONS', {'status': command})
	before = rv.tl
	assert rv.run_command(['status']) == 0
	assert seen == [True]
	assert rv.tl is before


def test_an_output_that_nobody_reads_holds_up_no_record_of_the_log_file_and_loses_no_line(tmp_path, monkeypatch):
	# FAILS on 0.56.11: each log call waited for the one that could not write, before its record was made
	logger = daemon_logger(tmp_path, printed=True)
	monkeypatch.setattr(rv, 'tl', logger)
	reader, writer = os.pipe()
	monkeypatch.setattr(sys, 'stdout', rv.WholeLineStream(open(writer, 'w', encoding='utf-8')))
	threads = [threading.Thread(target=rv.job_log, args=(f'j{number}', 'FAILED: ' + 'x' * 16000), daemon=True) for number in range(12)]
	try:
		for thread in threads:
			thread.start()
		# a pipe holds 64 KiB: the fifth line has no room
		for thread in threads:
			thread.join(1)
		assert sum(thread.is_alive() for thread in threads) >= 7
		assert len([line for line in logged(logger, tmp_path) if 'FAILED' in line]) == 12
		held = b''
		while held.count(b'\n') < 12:
			held += os.read(reader, 65536)
		for thread in threads:
			thread.join(10)
	finally:
		sys.stdout.stream.close()
		os.close(reader)
	assert not any(thread.is_alive() for thread in threads)
	lines = plain(held.decode()).split('\n')
	assert lines.pop() == '' and sorted(line.partition('reverberator ')[2] for line in lines) == sorted(f'job j{number} FAILED: ' + 'x' * 16000 for number in range(12))
