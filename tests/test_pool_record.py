'''
Round 0.55.7, spec 3.1 (Task 9): the daemon's record of the disks each pool mount has listed (POOL_BRANCHES) kept across a
restart within one boot, in the state folder's pool-disks.json. The daemon's start (start_pool_record(), which run_daemon() calls)
loads this boot's pools from it, and a thread of its own writes the record there whenever an entry is new, replaced or gains a
branch, outside the record's lock, through the status board's writer. Without unique mount ids the record stays in memory; a
command's process has no record, and so writes no file. The stand-in pool; REVERB_STATE_DIR is the test's own folder (conftest).
'''
import errno
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import pytest
import reverberator as rv
from tests.harness import committed_versions, reverberator_script, seed_monitor, wait_until, write_committed_version, write_rule


def left_text(pool, branch, restart=False):
	'''The pool's problem while branch, which its mount listed, is out of its list (PoolBranches.left_text()), the pool by its real path.'''
	way_out = 'restart reverberator' if restart else 'mount the pool again'
	return f'disk {branch} left pool {os.path.realpath(pool)}: waiting for it to be listed again ({way_out} if it was taken out for good)'


def record_path():
	return os.path.join(rv.state_dir_path(), rv.POOL_DISKS_FILE_NAME)


def read_record():
	'''The record the file holds, or None while there is none.'''
	try:
		with open(record_path(), encoding='utf-8') as f:
			return json.load(f)
	except (OSError, ValueError):
		return None


def daemon_start():
	'''The status board and the record as the daemon's start sets them (run_daemon(): StatusBoard, then start_pool_record()): the record.'''
	rv.STATUS_BOARD = rv.StatusBoard(rv.state_dir_path(), '/r.tsv')
	rv.start_pool_record()
	return rv.POOL_BRANCHES


def wait_in_thread(path):
	'''A started JobControl and its wait_for_path() for path in a thread: (the control, the thread, the results).'''
	control = rv.JobControl('job')
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	results = []
	thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, flag, path, 'vault filesystem not ready')), daemon=True)
	thread.start()
	return control, thread, results


def waits_with(control, thread, results, reason):
	'''Whether the wait of control waits with reason, once it either waits with it or ends.'''
	wait_until(lambda: results or (control._waits and control._waits[0][2] == reason), timeout=5, message='the wait neither waited nor ended')
	return not results and control._waits[0][2] == reason


class InfoLines:
	'''rv.tl with the text of each info() call kept, every call passed on.'''
	def __init__(self, logger):
		self.logger = logger
		self.lines = []

	def info(self, msg, *args, **kwargs):
		self.lines.append(msg)
		return self.logger.info(msg, *args, **kwargs)

	def __getattr__(self, name):
		return getattr(self.logger, name)


def lines_with(capsys, text):
	out = capsys.readouterr()
	return [line for line in (out.out + out.err).splitlines() if text in line]


@pytest.mark.unit
def test_the_record_saved_then_loaded_as_the_daemons_start_does_still_waits(job, fake_pool, poll_fast):
	# fails on 14aa707 (no start_pool_record): the restart entry of 0.55.6. The daemon keeps the disks each pool mount listed in memory
	# only, so a restart while a disk is out of its pool's list forgot it, and the jobs went on with a view of the pool that hides what
	# that disk holds. The record is written to the state folder, one line of JSON, as the looks feed it; a daemon started again within
	# the boot loads it, and its first wait still waits for the disk, until the pool lists it again
	assert rv.boot_id(), 'this boot has no id to read'
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	first = daemon_start()
	assert first.unique_ids
	assert rv.vault_disk_problem(job.vault) is None
	pool_id = first.pools[pool][0]
	wait_until(lambda: (read_record() or {}).get('pools'), timeout=5, message='the record was not written')
	with open(record_path(), 'rb') as f:
		content = f.read()
	assert b'\n' not in content
	assert json.loads(content) == {'v': 1, 'boot_id': rv.boot_id(), 'pools': {pool: {'id': pool_id, 'disks': sorted([a, b])}}}
	fake_pool.leave(job.vault, b)
	assert rv.vault_disk_problem(job.vault) == left_text(pool, b)
	# reverberator restarted: a fresh record, from the file
	second = daemon_start()
	assert second is not first and second.pools == {pool: (pool_id, frozenset({a, b}))}
	control, thread, results = wait_in_thread(job.vault)
	try:
		assert waits_with(control, thread, results, left_text(pool, b)), f'the restarted daemon\'s wait does not wait for the disk: {results}'
		fake_pool.come_back(job.vault, b)
		thread.join(timeout=5)
		assert results == [True]
	finally:
		control.fail('test done')
		thread.join(timeout=5)


@pytest.mark.unit
def test_a_loaded_entry_whose_pool_is_mounted_again_lets_its_disk_go_with_one_info_line(job, fake_pool, poll_fast, monkeypatch):
	# pin: passes on 8d3f2ed. The reference's way out across a restart (stop reverberator, mount the pool again, start it) is look()'s own
	# replace path; its teeth are by mutation: look() taking an entry of another mount id for the same entry (`entry[0] == pool_id`
	# dropped) keeps the disk waited for after the pool was mounted again, and a look that logs no INFO line fails the line. The file
	# holds a disk that is out of the pool's list and the id the kernel gave the pool's old mount; the pool now has another: the first
	# look replaces the loaded entry with one INFO line naming the disk, nothing waits any more, and the file is written again from
	# the pool's own list
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	first = daemon_start()
	assert rv.vault_disk_problem(job.vault) is None
	old_id = first.pools[pool][0]
	wait_until(lambda: (read_record() or {}).get('pools'), timeout=5, message='the record was not written')
	fake_pool.leave(job.vault, b)
	assert rv.vault_disk_problem(job.vault) == left_text(pool, b)
	# reverberator stopped, the pool mounted again without the disk, reverberator started: the file still says the old mount's id
	fake_pool.mount(job.vault)
	second = daemon_start()
	assert second.pools == {pool: (old_id, frozenset({a, b}))}
	logger = InfoLines(rv.tl)
	monkeypatch.setattr(rv, 'tl', logger)
	assert rv.vault_disk_problem(job.vault) is None
	assert logger.lines == [f'Pool {pool} was mounted again: reverberator no longer waits for disk {b}']
	new_id = second.pools[pool][0]
	assert new_id != old_id and second.pools[pool][1] == frozenset({a})
	wait_until(lambda: (read_record() or {}).get('pools', {}).get(pool) == {'id': new_id, 'disks': [a]}, timeout=5,
		message='the file does not hold the new mount\'s list')
	assert rv.vault_disk_problem(job.vault) is None
	assert len(logger.lines) == 1


@pytest.mark.unit
def test_another_boot_ids_file_gives_an_empty_record(tmp_path, capsys):
	# fails on 14aa707 (PoolBranches has no load()): mount ids hold only within a boot. A state folder set on a disk keeps the file across
	# a reboot: another boot's file, like none, gives an empty record with no line, as 0.55.6 begins
	path = tmp_path / 'pool-disks.json'
	path.write_text(json.dumps({'v': 1, 'boot_id': 'another boot', 'pools': {'/mnt/pool': {'id': 7, 'disks': ['/mnt/disk1', '/mnt/disk2']}}}))
	record = rv.PoolBranches()
	record.load(str(path), 'this boot')
	assert record.pools == {} and not record.changed.is_set()
	none = rv.PoolBranches()
	none.load(str(tmp_path / 'none.json'), 'this boot')
	assert none.pools == {}
	assert lines_with(capsys, 'Cannot read') == []
	# the same file, read in its own boot, is taken whole
	record.load(str(path), 'another boot')
	assert record.pools == {'/mnt/pool': (7, frozenset({'/mnt/disk1', '/mnt/disk2'}))} and not record.changed.is_set()


@pytest.mark.unit
@pytest.mark.parametrize('content', [b'not json', b'[]', b'{"v": 1, "boot_id": "b", "pools": []}',
	b'{"v": 1, "boot_id": "b", "pools": {"/mnt/pool": {"id": "7", "disks": []}}}', b'{"v": 1, "boot_id": "b"}',
	pytest.param(b'[' * 100000, id='nested_past_the_recursion_limit')])
def test_a_file_that_cannot_be_decoded_gives_one_error_line_and_an_empty_record(tmp_path, capsys, content):
	# fails on 14aa707 (PoolBranches has no load()): a file that is not JSON, or not of the record's form (a field missing or of another
	# type), never stops the daemon: an empty record, as 0.55.6 begins, and one error line naming the file. The last case is a file
	# nested past Python's recursion limit: json.loads raises RecursionError, which is no ValueError (fails on 8d3f2ed, where load()
	# caught OSError and ValueError only: the RecursionError reached the daemon's start)
	path = tmp_path / 'pool-disks.json'
	path.write_bytes(content)
	record = rv.PoolBranches()
	record.load(str(path), 'b')
	assert record.pools == {}
	lines = lines_with(capsys, 'Cannot read')
	assert len(lines) == 1 and f'Cannot read {path}: ' in lines[0] and lines[0].endswith("; starting with no record of the pools' disks"), lines


@pytest.mark.unit
def test_a_state_folder_that_cannot_be_written_gives_one_error_line_and_the_wait_still_works(job, fake_pool, tmp_path, capsys, poll_fast):
	# fails on 14aa707 (no start_pool_record): the file is the status board's to write (temp file and rename, no fsync), which never
	# raises and logs its first error once: a state folder that cannot be written costs one line, every write after it fails with
	# none, and the record in memory still makes the wait wait for a disk taken out of the pool's list
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	board = rv.StatusBoard(rv.state_dir_path(), '/r.tsv')
	rv.STATUS_BOARD = board
	tries = []
	write_file = board.write_file
	board.write_file = lambda name, record: (write_file(name, record), tries.append(name))
	rv.start_pool_record()
	assert lines_with(capsys, 'Cannot') == []
	# a file in the folder's place: a mode on it would not stop root
	shutil.rmtree(rv.state_dir_path())
	open(rv.state_dir_path(), 'w').close()
	assert rv.vault_disk_problem(job.vault) is None
	wait_until(lambda: len(tries) == 1, timeout=5, message='the writer did not write the new entry')
	# the entry gains a disk: written again, and failing again, with no second line
	c = fake_pool.add_mount(str(tmp_path / 'disk_c'))
	fake_pool.come_back(job.vault, c)
	assert rv.vault_disk_problem(job.vault) is None
	wait_until(lambda: len(tries) == 2, timeout=5, message='the writer did not write the entry that gained a disk')
	assert tries == [rv.POOL_DISKS_FILE_NAME] * 2
	assert len(lines_with(capsys, 'Cannot write status files')) == 1
	fake_pool.leave(job.vault, b)
	control, thread, results = wait_in_thread(job.vault)
	try:
		assert waits_with(control, thread, results, left_text(pool, b)), f'the wait does not wait for the disk: {results}'
		fake_pool.come_back(job.vault, b)
		thread.join(timeout=5)
		assert results == [True]
	finally:
		control.fail('test done')
		thread.join(timeout=5)
	assert lines_with(capsys, 'Cannot') == []


@pytest.mark.unit
def test_a_write_that_blocks_holds_no_look(job, fake_pool, tmp_path, poll_fast):
	# fails on 14aa707 (no start_pool_record): the writer takes the record under its lock and writes it outside, so a state folder that
	# stalls (a write that does not end) holds up no look, the monitor's among them: a pool_state() from another thread returns, and a
	# look that changes the entry too; once the write ends, the next one takes the newest record
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	board = rv.StatusBoard(rv.state_dir_path(), '/r.tsv')
	rv.STATUS_BOARD = board
	entered, release = threading.Event(), threading.Event()
	written = []
	write_file = board.write_file
	def blocking(name, record):
		entered.set()
		# bounded, so a failed test leaves no thread blocked for good
		release.wait(30)
		written.append(record)
		write_file(name, record)
	board.write_file = blocking
	rv.start_pool_record()
	try:
		assert rv.vault_disk_problem(job.vault) is None
		assert entered.wait(5), 'the writer never wrote'
		looked = []
		looker = threading.Thread(target=lambda: looked.append(rv.pool_state(job.vault)), daemon=True)
		looker.start()
		looker.join(1)
		assert looked and looked[0].recorded and looked[0].problem is None, 'a look waited for the write'
		c = fake_pool.add_mount(str(tmp_path / 'disk_c'))
		fake_pool.come_back(job.vault, c)
		started = time.monotonic()
		# (seen once with the list whole: one that joins while another is out is taken in when that one is back)
		assert rv.vault_disk_problem(job.vault) is None
		fake_pool.leave(job.vault, b)
		assert rv.vault_disk_problem(job.vault) == left_text(pool, b)
		assert time.monotonic() - started < 1
		assert not written
	finally:
		release.set()
	wait_until(lambda: len(written) == 2, timeout=5, message='the write after the blocked one did not come')
	assert written[0]['pools'][pool]['disks'] == sorted([a, b])
	assert written[1]['pools'][pool]['disks'] == sorted([a, b, c])
	wait_until(lambda: (read_record() or {}).get('pools', {}).get(pool, {}).get('disks') == sorted([a, b, c]), timeout=5,
		message='the file does not hold the newest record')


@pytest.mark.unit
@pytest.mark.parametrize('answer', [None, OSError], ids=['no_unique_id', 'statx_fails'])
def test_without_unique_ids_no_file_is_written(job, fake_pool, monkeypatch, tmp_path, answer):
	# fails on 14aa707 (no start_pool_record): the daemon's start asks statx_mount('/') once. Without a unique mount id (a kernel before 6.8,
	# whose statx gives none for any path, or a statx of / that fails, as a seccomp filter can make it), mountinfo's ids are what a pool
	# mounted again is told by, and the kernel reuses a freed one: the record stays in memory, no file and no writer, and its text names
	# a restart as the way out
	fake = rv.statx_mount
	def statx_mount(path):
		if answer is None:
			return None
		if path == '/':
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
		return fake(path)
	monkeypatch.setattr(rv, 'statx_mount', statx_mount)
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	writers = {thread for thread in threading.enumerate() if thread.name == 'pool-disks writer'}
	record = daemon_start()
	assert record is not None and not record.unique_ids
	assert {thread for thread in threading.enumerate() if thread.name == 'pool-disks writer'} == writers
	assert rv.vault_disk_problem(job.vault) is None
	fake_pool.leave(job.vault, b)
	assert rv.vault_disk_problem(job.vault) == left_text(job.vault, b, restart=True)
	# the entry was new, and no writer took it
	time.sleep(0.2)
	assert record.changed.is_set()
	assert sorted(os.listdir(rv.state_dir_path())) == ['daemon.json']


@pytest.mark.unit
def test_a_commands_look_writes_no_file(job, fake_pool, monkeypatch, tmp_path):
	# pin (14aa707 fails it at the first assert below, not by a behaviour of the look: its vault_pool_warning() answers False where this
	# one answers None, and POOL_DISKS_FILE_NAME, which record_path() reads, is not there either). It pins what a
	# command's look does in a process where POOL_BRANCHES is None (this test sets it itself, and no STATUS_BOARD, so it says nothing of
	# what a command's start does: the process test below does). The look feeds no record and writes no file. Its second look stays
	# silent after a disk was taken out of the pool's list as no daemon file is there: a command reads the daemon's pool-disks.json
	# (round 0.55.9, spec 4), and nothing else tells it of the disk
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	os.makedirs(rv.state_dir_path())
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	assert rv.vault_pool_warning(job.job_vault) is None
	fake_pool.leave(job.vault, b)
	assert rv.vault_pool_warning(job.job_vault) is None
	assert not os.path.lexists(record_path())
	assert os.listdir(rv.state_dir_path()) == []


@pytest.mark.process
def test_a_command_in_a_process_of_its_own_leaves_the_daemons_file_alone(job, tmp_path, process_env):
	# pin: passes on 14aa707 and 8d3f2ed. The daemon's start alone loads and writes pool-disks.json (run_daemon() calls
	# start_pool_record(); main() sends a command to run_command() before it): status and history, as processes over a state folder
	# whose pool-disks.json cannot be decoded, print no "Cannot read" line (the daemon's start prints one, see the test below) and leave
	# the file as it was. Teeth, by mutation on a copy: main() giving a command a status board and start_pool_record() before it
	# runs makes the line appear. A start placed inside run_command() would not be caught: that function swaps tl for a logger that
	# prints nothing, so no line would appear. A command's process has no pool in the Docker run, so the file staying unchanged is the
	# pin of the rest: no feed, so no write
	state = tmp_path / 'state'
	state.mkdir()
	path = state / 'pool-disks.json'
	path.write_text('not json')
	write_rule(job)
	write_committed_version(job, 0, {'a.txt': 'x'})
	def snapshot():
		found = os.stat(path)
		return path.read_bytes(), found.st_mtime_ns, found.st_ino, [name for name in os.listdir(state) if name.startswith('pool-disks')]
	before = snapshot()
	for argv in (['status'], ['history', f'{job.monitor}/a.txt']):
		done = subprocess.run([sys.executable, reverberator_script(), *argv, '--rule', job.rule_path, '--state_dir', str(state)],
			capture_output=True, text=True, env=process_env, timeout=60)
		assert done.returncode == 0, (argv, done.stdout, done.stderr)
		assert 'Cannot read' not in done.stdout + done.stderr, argv
		assert snapshot() == before, argv


try:
	UNIQUE_IDS = rv.statx_mount('/') is not None
except OSError:
	UNIQUE_IDS = False


@pytest.mark.process
@pytest.mark.skipif(not UNIQUE_IDS, reason='needs unique mount ids (a kernel of 6.8 on): the daemon keeps no file without them')
def test_the_daemons_start_reads_the_record(job, run_reverberator, tmp_path):
	# fails on 14aa707 (no line: nothing reads the file): run_daemon() itself starts the record (start_pool_record()), as every unit test
	# above gives itself one: a daemon whose start set no record, or kept it in memory with unique ids, would never read the file. A file
	# that cannot be decoded shows that the start read it, and that it does not stop the daemon: one line, and the job backs up
	assert rv.boot_id(), 'this boot has no id to read'
	state = tmp_path / 'state'
	state.mkdir()
	(state / 'pool-disks.json').write_text('not json')
	seed_monitor(job, {'a.txt': 'a'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	line = f'Cannot read {state / "pool-disks.json"}: '
	wait_until(lambda: line in ''.join(proc._out_buf + proc._err_buf), timeout=10, message='the daemon did not read the record')
	wait_until(lambda: len(committed_versions(job)) == 1, timeout=10, message='the daemon did not back up')
	output = ''.join(proc._out_buf + proc._err_buf)
	assert output.count(line) == 1 and "; starting with no record of the pools' disks" in output


@pytest.mark.unit
def test_the_record_of_a_pool_has_an_end_and_goes_with_the_pool(monkeypatch):
	# FAILS where the record of a pool whose lists go on changing has no end, or where one is kept for a pool that is gone. Past the end a whole list still takes in what joined
	monkeypatch.setattr(rv, 'POOL_DISKS_HELD', 5)
	record, first = rv.PoolBranches(), ['/mnt/a', '/mnt/b']
	assert record.look('/srv/one', 1, first) == []
	for n in range(100):
		assert record.look('/srv/one', 1, ['/mnt/b', f'/mnt/{n}'])[-1] == '/mnt/a'
	held = [*first, '/mnt/0', '/mnt/1', '/mnt/2']
	assert record.pools == {'/srv/one': (1, frozenset(held))}
	assert record.look('/srv/one', 1, [*held, '/mnt/c']) == [] and record.look('/srv/one', 1, held) == ['/mnt/c']
	# the mount table now, which the record reads as a pool comes in
	table = [(point, ()) for point in ('/', '/srv/one', '/srv/two', '/srv/three')]
	mounted = [table]
	monkeypatch.setattr(rv, 'current_mount_table', lambda: mounted[0])
	record.look('/srv/two', 2, first)
	assert sorted(record.pools) == ['/srv/one', '/srv/two']
	mounted[0] = [mount for mount in table if mount[0] != '/srv/one']
	record.look('/srv/two', 3, first)
	assert record.pools == {'/srv/two': (3, frozenset(first))}
	# a table that cannot be read says of no pool that it is gone
	mounted[0] = []
	record.look('/srv/three', 4, first)
	assert sorted(record.pools) == ['/srv/three', '/srv/two']


@pytest.mark.unit
def test_a_disk_that_joins_a_pool_while_another_is_out_and_leaves_it_again_is_waited_for(job, fake_pool, tmp_path):
	# FAILS on a draft of round 0.56.12: once the first was back the job went on, and the files that somebody had moved onto the other one meanwhile were in the next version as deleted
	pool = job.monitor
	a, _ = fake_pool.add(pool, [fake_pool.add_mount(str(tmp_path / 'mnt' / name)) for name in ('a', 'b')], fstype=None)
	assert rv.vault_disk_problem(pool) is None
	fake_pool.leave(pool, a)
	assert rv.vault_disk_problem(pool) == left_text(pool, a)
	c = fake_pool.add_mount(str(tmp_path / 'mnt' / 'c'))
	fake_pool.come_back(pool, c)
	assert rv.vault_disk_problem(pool) == left_text(pool, a)
	fake_pool.leave(pool, c)
	fake_pool.come_back(pool, a)
	assert rv.vault_disk_problem(pool) == left_text(pool, c)
	fake_pool.come_back(pool, c)
	assert rv.vault_disk_problem(pool) is None


@pytest.mark.unit
def test_a_pool_recorded_since_the_callers_mount_table_is_kept(fake_pool, tmp_path):
	# FAILS where the pools to keep are those of the caller's table: a job whose first look at a pool is slow drops the entry that another job made meanwhile of a pool mounted since, and a disk that then leaves it is not waited for
	one, two = str(tmp_path / 'one'), str(tmp_path / 'two')
	fake_pool.add(one, ['a', 'b'])
	older = rv.read_mount_table()
	_, branch = fake_pool.add(two, ['c', 'd'])
	record = rv.PoolBranches()
	rv.pool_state(os.path.join(two, 'x'), record=record)
	rv.pool_state(os.path.join(one, 'x'), older, record=record)
	fake_pool.leave(two, branch)
	assert rv.pool_state(os.path.join(two, 'x'), record=record).left == (os.path.realpath(branch),)
