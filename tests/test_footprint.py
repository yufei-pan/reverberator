'''
The footprint gate (the user's pick of 2026-11-13, "Trim, shrink, 2 arenas (Recommended)"): the daemon, run as a process of its own over a small
tree with the environment its unit sets, gives back what it freed once it starts (trim_heap()) and once a batch (release_idle_memory(): a full
collection after a large one, sqlite's shrink_memory, malloc_trim(0)). The compile of the script, at each start that gives it by its path, is about 29 MB
of garbage whatever the tree's size, so a small tree catches a daemon that keeps it.
Three gates measure an idle daemon. After a restart that finds nothing changed: it tells a daemon that trims nowhere, and passes where only the
start's trim is lost (the first batch's release trims too) or only the release after a batch. After a burst of small batches, whose run with
that release stubbed out shows that the gate tells it lost: what V0 leaves is most of what tells, so it passes where V0's batch releases and
no later one does. After one large delete. A unit pin counts the calls instead: test_every_commit_of_a_job_gives_back_what_it_freed.
Another unit pin bounds what a command the daemon runs costs while it runs: the wakeups of the thread multiCMD watches it from, counted from
WAKE_FROM_SECONDS of the command's age (45 s) and so bounding the thread only from that age (multiCMD 1.80 steps faster in a command's first
seconds), not at every age (round 0.56's spec section 21; the final review, t23 O5).
'''
import json
import os
import shutil
import signal
import sys
import threading
import time

import pytest

import reverberator as rv
from tests.harness import flag_up, committed_versions, create_job, seed_monitor, wait_until, write_rule
from tests.test_jobs import IdleFlag, a_changed_file

HERE = os.path.dirname(os.path.abspath(__file__))

# The bounds of the three gates, measured on round 0.56.4 in the container (uid 65534, multiCMD 1.83, three to eight tests at a time, the host at loads
# of 27 to 5,300): kB of RssAnon + VmSwap, IDLE_SECONDS after the last batch, on Python 3.13.18 and 3.14.8, which holds 1.6 MB more at rest and 2 to 3.5
# more after a batch; 3.11.18 and 3.12.15 read as 3.13 does (three runs each). "Stubbed" is with release_idle_memory() a no-op. The bounds
# after a batch lie about halfway between the highest run with the release and the lowest without it, so a lost release fails each time and nothing
# else does.
# A restart that finds nothing changed: 22,532 to 23,316, on 3.14 24,544 to 24,816; with no malloc_trim() at all 61,376 at the least; its [heap]
# 6,168 to 6,236, on 3.14 6,652, and 42,948 with no malloc_trim(). The two bounds are those of 0.55.5, far from either side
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
# 28,472 to 36,064 (forty-two runs), stubbed 48,324 to 61,904 (thirty-two); on 3.14 32,544 to 39,752 (thirteen), stubbed 52,372 at the least (ten).
# [heap] is left out: the two come within 0.4 MB of each other there
BURST_ANON_LIMIT_KB = 42 * 1024
# the gate after a large delete, the tree's FILES files gone while the daemon was down, so one batch of the restart: 28,256 to 35,076 (forty-two
# runs), stubbed 39,480 to 48,648 (thirty); on 3.14 35,104 to 37,620 (thirteen), stubbed 45,272 to 46,304 (ten). One bound for both would have
# 0.9 MB to either side, so 3.14 has its own
DELETE_ANON_LIMIT_KB = 36 * 1024 + 512 if sys.version_info < (3, 14) else 40 * 1024 + 512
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
	'''The child's environment as the unit's, the Environment= lines of reverberator.service, but with reverberator.py compiled at its start.'''
	with open(os.path.join(os.path.dirname(HERE), 'reverberator.service'), encoding='utf-8') as f:
		env.update(line.strip().removeprefix('Environment=').split('=', 1) for line in f if line.startswith('Environment='))
	# a start that gives reverberator.py by its path compiles it each time: about 29 MB of garbage to give back, which the unit's start, by the installed command, has not. The gate
	# holds the harder of the two. The tests' daemon imports the program (daemon_without_syncfs.py, footprint_child.py), and an import reads a cached .pyc when a valid one stands beside it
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
	# call's stayed under its bound). Each call is recorded with the versions committed when it is made, so a call moved
	# before its commit shows, and with the manifest it is given, which must be one (a None would skip sqlite's shrink)
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b', 'd/c.txt': 'c'})
	calls = []
	monkeypatch.setattr(rv, 'release_idle_memory', lambda manifest: calls.append((manifest, len(committed_versions(job)))))
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	flag = IdleFlag()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, flag_up()),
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


def idle_after_a_restart(tmp_path, run_reverberator, process_env, job, while_down=lambda files: None):
	'''
	A start over make_tree()'s tree that makes V0, stopped, and while_down(the tree's files); then the daemon started again, past its first
	batch (the scan and the full comparison of the whole tree) and IDLE_SECONDS. Returns that daemon.
	'''
	files = make_tree(job.monitor)
	rule = write_rule(job, min_snapshot='1')
	state_dir = process_env['REVERB_STATE_DIR']
	daemon_env(tmp_path, process_env)
	first = run_reverberator(rule)
	wait_until(lambda: last_success(state_dir, job.job_name) is not None, timeout=START_SECONDS, message='the first start committed no backup')
	first.send_signal(signal.SIGTERM)
	first.wait(timeout=60)
	while_down(files)
	started = time.time()
	daemon = run_reverberator(rule)
	wait_until(lambda: (last_success(state_dir, job.job_name) or 0) >= started, timeout=START_SECONDS, message='the restart committed no backup')
	time.sleep(IDLE_SECONDS)
	assert daemon.poll() is None
	return daemon


@pytest.mark.process
def test_an_idle_daemon_gives_back_what_its_start_and_its_backup_freed(tmp_path, run_reverberator, process_env):
	# fails on 2c47969 ([heap] about 34 MB): nothing gave back the compile's garbage or the comparison's
	job = create_job(str(tmp_path))
	daemon = idle_after_a_restart(tmp_path, run_reverberator, process_env, job)
	heap, anon = heap_kb(daemon.pid), anon_kb(daemon.pid)
	measured = f'[heap] {heap} kB, RssAnon + VmSwap {anon} kB'
	assert heap <= HEAP_LIMIT_KB, measured
	assert anon <= ANON_LIMIT_KB, measured
	stop_and_clear(daemon, job)


@pytest.mark.process
def test_an_idle_daemon_after_a_large_delete_gives_back_what_it_held(tmp_path, run_reverberator, process_env):
	# FAILS with release_idle_memory() stubbed out, each time. Before round 0.56.4, which trimmed with the comparison's 20,000 entries still in
	# backuper()'s hands and never collected, it failed in 14 runs of 20 (35,292 to 41,272 kB): tests/test_batch_memory.py tells those two each time
	job = create_job(str(tmp_path))
	def delete_all(files):
		for path in files:
			os.remove(path)
	daemon = idle_after_a_restart(tmp_path, run_reverberator, process_env, job, delete_all)
	# the restart's batch, and no other
	assert len(committed_versions(job)) == 2
	anon = anon_kb(daemon.pid)
	assert anon <= DELETE_ANON_LIMIT_KB, f'[heap] {heap_kb(daemon.pid)} kB, RssAnon + VmSwap {anon} kB'
	stop_and_clear(daemon, job)


@pytest.mark.process
@pytest.mark.parametrize('trim', ['after_each_commit', 'stubbed'])
def test_an_idle_daemon_after_a_burst_gives_back_what_its_commits_freed(tmp_path, run_reverberator, process_env, trim):
	# 'stubbed' must break the bound, so the gate can tell a missing trim: footprint_child.py makes release_idle_memory() a no-op.
	# Before round 0.56.4, which trimmed with the batch still held and never collected, 'after_each_commit' failed in 17 runs of 20 (38,884 to 51,968 kB).
	# What it cannot tell: a release lost only after the later batches (a probe that kept the first call's ended at 34,660 to 37,596 kB, seven
	# runs), or sqlite's shrink alone (about 2 MB); test_every_commit_of_a_job_gives_back_what_it_freed counts the calls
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
