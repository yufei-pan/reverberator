'''
The footprint gate (spec section 6, the user's pick of 2026-11-13, "Trim, shrink, 2 arenas (Recommended)"): the daemon, run as a
process of its own over a small tree, gives back what glibc's allocators freed once it starts and once each backup commits
(malloc_trim(0), with sqlite's shrink_memory), under MALLOC_ARENA_MAX=2 as its unit sets. The compile of the 17,000-line script at
every start is about 29 MB of garbage whatever the tree's size, so a small tree catches a daemon that keeps it. That gate measures
after a restart's backup, which leaves about 2 MB for the trim after each commit to give back: it passes without that trim. The
second (round 0.55.6's spec section 11, D15) measures after a burst of batches, and its run with that trim stubbed out shows it
fails when the trim is lost through the start's commit (V0), in the measured process: the 14 MB or so that commit leaves is what tells.
It bounds the growth of each later batch only coarsely (more than about 280 kB a batch from the highest trimmed run, about 430 kB from
the lowest: 5.5 to 8.4 MB over its 20), and cannot tell a trim lost only after the later commits: the burst's batches (100 files) free about 2 MB each, and what one freed the next reuses, so a
daemon that keeps its trim after V0 and loses it after every later commit ends inside the trimmed runs' spread (11 MB over the runs of round 0.55.9's final wave). A unit pin
counts the calls instead: test_every_commit_of_a_job_gives_back_what_it_freed. Another unit pin bounds what a command the daemon runs
costs while it runs: the wakeups of the thread multiCMD watches it from, counted from WAKE_FROM_SECONDS of the command's age (45 s) and so
bounding the thread only from that age (multiCMD 1.80 steps faster in a command's first seconds), not at every age (round 0.56's spec
section 21; the final review, t23 O5).
'''
import json
import os
import shutil
import signal
import threading
import time

import pytest

import reverberator as rv
from tests.harness import committed_versions, create_job, seed_monitor, wait_until, write_rule
from tests.test_jobs import IdleFlag, a_changed_file

HERE = os.path.dirname(os.path.abspath(__file__))

# the footprint report's gate (section 6): one job of 3,000 folders and 19,843 files, a restart, then idle. Plain 0.55.4: [heap]
# 34.0 MB and RssAnon + VmSwap 57 to 60 MB; trimmed: 5.8 and 25 to 29 MB, 10.3 MB of [heap] with MALLOC_ARENA_MAX=2. The bounds
# sit 11 MB above the highest fixed figure and 17 below the lowest plain one
HEAP_LIMIT_KB = 15 * 1024
ANON_LIMIT_KB = 40 * 1024
FOLDERS = 3000
FILES = 20000
# a start over this tree: the full comparison of 20,000 files, about 10 s in the report's container; generous for a loaded host
START_SECONDS = 300
# the report's idle point after the commit
IDLE_SECONDS = 5
# the gate after a burst: 2,000 of the tree's files rewritten in 20 waves of 100, each wave written once the one before committed,
# so each is a batch of its own (spec section 11; in its measurement every run made 21 versions, V0 and one a wave)
BURST_WAVES = 20
WAVE_FILES = 100
# a wave's batch: the 1 s snapshot delay and the backup of 100 files, 1.11 s on a quiet host and up to 1.52 s at a load of 85 in
# the measurement's container; generous for a loaded host
WAVE_SECONDS = 60
# its bound, measured on round 0.55.6 (Task 16, Docker, uid 65534, six runs each way, at loads of 5 to 85): after the burst and
# IDLE_SECONDS, RssAnon + VmSwap 34,912 to 37,928 kB with the trim after each commit, 49,180 to 52,128 kB with it stubbed out.
# [heap] is left out: 5,556 to 5,960 kB trimmed, 15,704 to 18,628 stubbed in five runs of six, but 6,440 in the sixth, whose freed memory
# sat outside [heap] (its anon was the others'). Round 0.55.9's final wave measured again, since the bound of 42.5 MiB (43,520 kB), halfway
# between those, failed three whole-suite runs (44,208, 44,956 and 46,288 kB) and passed isolated ones: alone, one test process at a time at
# loads of 7 to 30, 35,012 to 39,944 kB trimmed in ten runs (5 base, 5 branch, the same figures on both) and 49,664 to 56,044 stubbed; in
# the whole suite at `-n auto`, as the daemon's start and the 20 batches meet the other tests' load, 38,636, 44,208 and 37,052 kB trimmed in
# three runs of the wave (besides the two earlier failures above) and 50,236 to 55,364 stubbed in those three. So the trimmed figure spreads 11,376 kB
# (11.1 MiB) over all the runs, the widest under load, and the stubbed one stays 2,892 kB (2.8 MiB) above the highest trimmed (46,288 kB; the lowest
# stubbed is 49,180). 47,616 kB (46.5 MiB) sits between those two, 1,328 kB (1.3 MiB) over the highest trimmed figure seen and 1,564 kB (1.5 MiB)
# under the lowest stubbed, a little nearer the trimmed one: a judgement from those figures (five whole-suite runs under load, three of them above
# the old bound), not a measure of the worst load, so a heavier one can fail the trimmed case again. A lost trim costs 9,720 kB (9.5 MiB) or more where trimmed and stubbed ran alike: the
# isolated runs' lowest stubbed figure less their highest trimmed one, and 10,604 kB at the least in a whole-suite run's own pair (44,208 and
# 54,812 kB); across the whole spread under load the margin is the 2,892 kB above
BURST_ANON_LIMIT_KB = 47616
# the multiCMD the daemon runs on wakes a running command's thread at most this often a second once the command has run a while (round
# 0.56's spec section 21): 1.51 about 590 times a second for as long as the command runs (587 to 598 in each of a `sleep`'s first 50
# seconds); 1.80 waits a 600th of the command's age between its looks past its first second, at most 0.1 s, so 15 a second from 40 s
# of age (measured in the test container, one second at a time: 15 in each from 38 s to 42 s, 13 from 44 s to 48 s, 12 from 48 s to 50 s)
WAKE_LIMIT_PER_SECOND = 15
# the window measured, past those 40 s: on 1.80 about 13 a second, 600 ln(48 / 45) / 3 (39 wakeups in 3.00 s in the container)
WAKE_FROM_SECONDS = 45
WAKE_WINDOW_SECONDS = 3


def make_tree(root):
	'''FOLDERS folders, 50 at the top each holding the rest in turn, and FILES small files spread over them; the files' paths.'''
	folders, files = [], []
	for top in range(50):
		folders.append(os.path.join(root, f'top{top:02d}'))
		for sub in range(FOLDERS // 50 - 1):
			folders.append(os.path.join(root, f'top{top:02d}', f'sub{sub:02d}'))
	for folder in folders:
		os.makedirs(folder)
	for i in range(FILES):
		files.append(os.path.join(folders[i % len(folders)], f'f{i:05d}.txt'))
		with open(files[-1], 'w') as f:
			f.write(f'{i}\n' * 20)
	return files


def last_success(state_dir, job_name):
	try:
		with open(os.path.join(state_dir, f'job-{job_name}.json'), encoding='utf-8') as f:
			return json.load(f).get('last_success')
	except (OSError, ValueError):
		return None


def daemon_env(tmp_path, env):
	'''The child's environment as the unit's: MALLOC_ARENA_MAX=2, and reverberator.py compiled at its start.'''
	env['MALLOC_ARENA_MAX'] = '2'
	# the unit starts reverberator.py as a script, compiled at every start: about 29 MB of garbage to give back. The tests' daemon
	# imports it (daemon_without_syncfs.py, footprint_child.py), and an import reads a cached .pyc when a valid one stands beside it
	# (any import of reverberator by a pytest run, or by hand, writes one): no compile, no garbage, and the gate passes with no trim at
	# all. So the child looks for its cache in a folder of its own, empty, and no start writes one
	env['PYTHONPYCACHEPREFIX'] = str(tmp_path / 'pycache')
	env['PYTHONDONTWRITEBYTECODE'] = '1'


def stop_and_clear(daemon, job):
	'''A passed gate's end: the daemon stopped, then the job's tree and vault removed; a failed gate keeps them. The burst leaves 21
	versions of a 23,000 entry tree, and pytest keeps its last three basetemps.'''
	daemon.send_signal(signal.SIGTERM)
	assert daemon.wait(timeout=60) == 0, 'the daemon did not stop with exit status 0'
	shutil.rmtree(job.monitor)
	shutil.rmtree(job.vault)


def heap_kb(pid):
	'''Rss + Swap of the process's [heap] mapping (glibc's main arena), in kB.'''
	total, in_heap = 0, False
	with open(f'/proc/{pid}/smaps', encoding='utf-8') as f:
		for line in f:
			if not line[0].isupper():
				# a mapping's own line, its address range first; its fields follow, each a capitalised name
				in_heap = line.rstrip().endswith('[heap]')
			elif in_heap and line.split()[0] in ('Rss:', 'Swap:'):
				total += int(line.split()[1])
	return total


def anon_kb(pid):
	'''RssAnon + VmSwap of the process, in kB: what it holds of its own whether the host swapped it out or not.'''
	fields = {}
	with open(f'/proc/{pid}/status', encoding='utf-8') as f:
		for line in f:
			name, _, value = line.partition(':')
			fields[name] = value.split()
	return int(fields['RssAnon'][0]) + int(fields['VmSwap'][0])


def voluntary_switches(tid):
	'''The voluntary context switches of this process's thread tid so far: one each time it waited, so its wakeups.'''
	with open(f'/proc/self/task/{tid}/status', encoding='utf-8') as f:
		for line in f:
			if line.startswith('voluntary_ctxt_switches:'):
				return int(line.split()[1])
	raise AssertionError(f'thread {tid}: no voluntary_ctxt_switches line in its status')


@pytest.mark.unit
def test_the_trim_is_there():
	# the gate below would pass on a libc without malloc_trim for the wrong reason
	assert rv.LIBC_MALLOC_TRIM is not None


@pytest.mark.unit
def test_the_multicmd_it_runs_on_wakes_a_running_commands_thread_at_most_15_times_a_second():
	# (from WAKE_FROM_SECONDS of the command's age: the name says it for every age, and the first seconds are not counted, as docs/deps.md says)
	# pin: passes on multiCMD 1.80 with or without round 0.56's Task 23 (no code of reverberator's is in it); fails on 1.51 (about 590
	# a second). Runs about 48 s: one `sleep` under an AsyncExecutor, as the daemon runs its copies, the wakeups of the thread that
	# watches it (its voluntary context switches, as spec section 21's measurement counted them) counted from WAKE_FROM_SECONDS of
	# its age for WAKE_WINDOW_SECONDS, then the command stopped. Every voluntary switch of the thread counts, so a GIL wait that another busy
	# thread of the same xdist worker causes would add some (not observed: the bound, 45 in the window, stands over the 39 or so measured)
	executor = rv.multiCMD.AsyncExecutor(semaphore=threading.Semaphore(1), quiet=True)
	# the command lives a minute past the window, so it is still running at the assert below unless the test thread stalls for about a minute (which fails it loudly)
	task = executor.run_command(['sleep', str(WAKE_FROM_SECONDS + WAKE_WINDOW_SECONDS + 60)])
	try:
		wait_until(lambda: task.thread is not None and task.thread.native_id is not None, message='the command never got its thread')
		thread, started = task.thread.native_id, time.monotonic()
		time.sleep(WAKE_FROM_SECONDS - (time.monotonic() - started))
		first, at = voluntary_switches(thread), time.monotonic()
		time.sleep(WAKE_WINDOW_SECONDS)
		woken, seconds = voluntary_switches(thread) - first, time.monotonic() - at
		assert task.is_alive(), 'the command ended before its measurement did'
	finally:
		executor.stop(timeout=10)
	measured = f'multiCMD {rv.multiCMD.__version__}: {woken} wakeups of the command\'s thread in {seconds:.2f} s from {WAKE_FROM_SECONDS} s of its age'
	# none counted would mean the count never reached the thread that watches the command
	assert woken > 0, measured
	assert woken / seconds <= WAKE_LIMIT_PER_SECOND, measured


@pytest.mark.unit
def test_every_commit_of_a_job_gives_back_what_it_freed(job, poll_fast, monkeypatch):
	# pin: counts the calls of release_idle_memory() the backuper makes, one for each commit of a job (V0, and two batches that each
	# change a file) and one for a batch that commits no version (a scan of a folder that matches the vault: no batch of the burst
	# gate takes that path). The burst gate below cannot tell a trim lost only after the later commits (a probe that kept the first
	# call's ended inside the trimmed runs' range). Each call is recorded with the versions committed when it is made, so a call moved
	# before its commit shows, and with the manifest it is given, which must be one (a None would skip sqlite's shrink)
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b', 'd/c.txt': 'c'})
	calls = []
	monkeypatch.setattr(rv, 'release_idle_memory', lambda manifest: calls.append((manifest, len(committed_versions(job)))))
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	flag = IdleFlag()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag),
		kwargs=dict(job=control), daemon=True)
	thread.start()

	def back_to_waiting(expected_calls, expected_versions, what):
		# the backuper waits for a batch again: what follows the commit is done too, so a second call would be counted
		wait_until(lambda: len(calls) >= expected_calls, message=f'{what}: no call of release_idle_memory() after its commit')
		flag.idle.clear()
		wait_until(flag.idle.is_set, message=f'{what}: the backuper never waited for the next batch')
		assert control.failure is None, control.failure
		assert (len(calls), len(committed_versions(job))) == (expected_calls, expected_versions), what

	def batch(events):
		with lock:
			queue.read_wall_ns = time.time_ns()
			for event in events:
				queue.append(event)
		flag.set()

	try:
		back_to_waiting(1, 1, 'the first version')
		batch([a_changed_file(job, 'a.txt')])
		back_to_waiting(2, 2, 'a first batch')
		batch([a_changed_file(job, 'b.txt')])
		back_to_waiting(3, 3, 'a second batch')
		batch([rv.ChangeEvent(time.monotonic(), True, 'scan', os.path.join(job.monitor, 'd'), None)])
		back_to_waiting(4, 3, 'a batch that makes no version')
		assert [versions for _, versions in calls] == [1, 2, 3, 3], 'a call made before its commit, or not after each'
		assert all(isinstance(manifest, rv.VaultManifest) for manifest, _ in calls), calls
	finally:
		control.fail('test done')
		thread.join(timeout=5)
		assert not thread.is_alive()


@pytest.mark.process
def test_an_idle_daemon_gives_back_what_its_start_and_its_backup_freed(tmp_path, run_reverberator, process_env):
	# fails on 2c47969 ([heap] about 34 MB): nothing gave back the compile's garbage or the comparison's
	job = create_job(str(tmp_path))
	make_tree(job.monitor)
	rule = write_rule(job, min_snapshot='1')
	state_dir = process_env['REVERB_STATE_DIR']
	daemon_env(tmp_path, process_env)
	# the first start makes V0; the measured one is a restart, as the report's: the scan and the full comparison of the whole tree
	first = run_reverberator(rule)
	wait_until(lambda: last_success(state_dir, job.job_name) is not None, timeout=START_SECONDS, message='the first start committed no backup')
	first.send_signal(signal.SIGTERM)
	first.wait(timeout=60)
	started = time.time()
	daemon = run_reverberator(rule)
	wait_until(lambda: (last_success(state_dir, job.job_name) or 0) >= started, timeout=START_SECONDS, message='the restart committed no backup')
	time.sleep(IDLE_SECONDS)
	assert daemon.poll() is None
	heap, anon = heap_kb(daemon.pid), anon_kb(daemon.pid)
	measured = f'[heap] {heap} kB, RssAnon + VmSwap {anon} kB'
	assert heap <= HEAP_LIMIT_KB, measured
	assert anon <= ANON_LIMIT_KB, measured
	stop_and_clear(daemon, job)


@pytest.mark.process
@pytest.mark.parametrize('trim', ['after_each_commit', 'stubbed'])
def test_an_idle_daemon_after_a_burst_gives_back_what_its_commits_freed(tmp_path, run_reverberator, process_env, trim):
	# 'stubbed' must break the bound, so the gate can tell a missing trim: footprint_child.py makes release_idle_memory() a no-op.
	# What it tells: a trim lost through the start's commit (V0), in the measured process. The daemon whose release_idle_memory() loses
	# its trim_heap() fails 'after_each_commit' (RssAnon + VmSwap 52,244 kB) and passes the start gate. What it cannot tell: a trim lost
	# only after the later commits (a probe that kept the first call's, ended at 37,052 kB, inside the trimmed range), or sqlite's
	# shrink alone (about 2 MB, inside the runs' spread); test_every_commit_of_a_job_gives_back_what_it_freed counts the calls
	job = create_job(str(tmp_path))
	files = make_tree(job.monitor)
	rule = write_rule(job, min_snapshot='1')
	state_dir = process_env['REVERB_STATE_DIR']
	daemon_env(tmp_path, process_env)
	if trim == 'stubbed':
		process_env['REVERB_FOOTPRINT_NO_COMMIT_TRIM'] = '1'
	else:
		# a shell that exported the switch must not stub the trimmed case
		process_env.pop('REVERB_FOOTPRINT_NO_COMMIT_TRIM', None)
	daemon = run_reverberator(rule, script=os.path.join(HERE, 'footprint_child.py'))
	wait_until(lambda: last_success(state_dir, job.job_name) is not None, timeout=START_SECONDS, message='the start committed no backup')
	for wave in range(BURST_WAVES):
		done = last_success(state_dir, job.job_name)
		for i in range(wave * WAVE_FILES, (wave + 1) * WAVE_FILES):
			with open(files[i], 'w') as f:
				f.write(f'{i} {wave}\n' * 30)
		wait_until(lambda: (last_success(state_dir, job.job_name) or 0) > done, timeout=WAVE_SECONDS, message=f'wave {wave} committed no backup')
	time.sleep(IDLE_SECONDS)
	assert daemon.poll() is None
	heap, anon = heap_kb(daemon.pid), anon_kb(daemon.pid)
	measured = f'trim {trim}: [heap] {heap} kB, RssAnon + VmSwap {anon} kB'
	if trim == 'stubbed':
		assert anon > BURST_ANON_LIMIT_KB, f'the stubbed daemon no longer breaks the bound: the gate cannot tell a lost trim; measure again (spec section 11). {measured}'
	else:
		assert anon <= BURST_ANON_LIMIT_KB, measured
	stop_and_clear(daemon, job)
