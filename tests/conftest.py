import ctypes
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import pytest
import reverberator as rv
from tests.harness import FakePool, create_job, one_by_one, reverberator_script, shm_held

# what each committed version reads around every batch on design R (REVERB_VIEW_GROUND_TRUTH=0 turns it off)
pytest_plugins = ['tests.version_view_ground_truth']

# the real helper and binding, for the tests that run them: isolated_runtime() replaces them for every test. the real
# syncfs only ever on a scratch image's own mount (tests/scratch_images.py)
REAL_SYNC_VAULT_FILESYSTEMS = rv.sync_vault_filesystems
REAL_LIBC_SYNCFS = rv.LIBC_SYNCFS
# a restore's first line, for the tests of it (None on a release before 0.56.7): isolated_runtime() leaves it out for every other
REAL_SAY_PICKED = getattr(rv, 'say_picked', None)
# do_backup() as it is, for the test of a job folder that is not there: isolated_runtime() has it made for every other
REAL_DO_BACKUP = rv.do_backup
# the real settle time of a large copy's room, for the test of it (None on a release before 0.56.3): isolated_runtime() sets 0 for every test
REAL_ROOM_SETTLED_SECONDS = getattr(rv, 'ROOM_SETTLED_SECONDS', None)
# and that of a monitored entry's change time (None on a release before 0.56.9)
REAL_LOOK_SETTLED_SECONDS = getattr(rv, 'LOOK_SETTLED_SECONDS', None)

# the environment that main() gives the program, for the tests that call it without main(). a daemon that a test starts gets the one the tests were given (process_env)
GIVEN_LOCALE = os.environ.setdefault('REVERB_GIVEN_LC_ALL', os.environ.get('LC_ALL', ''))
os.environ['LC_ALL'] = 'C'
os.environ.pop('POSIXLY_CORRECT', None)

# the seconds the harness gives a wait that ends by itself on a right tree (a crash child's answer, a mount's start, a thread's end) before it
# takes it for hung: a hang stop, not a speed check, so at least twice the slowest such wait of a healthy run on a contended host. A crash
# child's answer took over 3.4 s there so far, the others 0.421 s at most: 30 s leaves room for a busier host, and a lower number would gain only a faster
# report of a hang. The gates print the slowest of each wait (pytest_terminal_summary()): one over 15 s asks for twice that here
HANG_SECONDS = 30

# the environment variable naming the file of the session's crash children's seconds, one line each, with the kind of caller that ran the child
# ('kill_run', 'retry' or 'direct', in_child()'s `kind`) and its test module (tests/crash_child.py's in_child(), each from its fork to the end of its
# pipe, which its answer comes before), which a gate's reader holds against HANG_SECONDS. A file, as every process of the session writes to it:
# the pool-cut sweep runs its children in forked workers, and the VM suite's -n runs xdist's workers. The session's first process names it
# (pytest_configure()), the workers inherit the name, and that first process prints the slowest of each module and kind at the session's end and
# removes the file. By module and kind, as a direct caller's line (history-recheck's Lockstep, whose child pauses at every vault change and has
# no bound; pool-writer's) would otherwise hide its module's kill_run and retry lines. The file also holds the harness's waits under their
# bounds, a kind of their own (note_wait_seconds())
CHILD_SECONDS = 'REVERB_CHILD_SECONDS'
# the file, in the process that named it
OWN_CHILD_SECONDS = None


def note_child_seconds(seconds:float, kind:str) -> None:
	'''One crash child's seconds, the kind of its caller and its test module, a line of the session's file (CHILD_SECONDS); nothing where no session named one.'''
	path = os.environ.get(CHILD_SECONDS)
	if path:
		# pytest sets PYTEST_CURRENT_TEST ('<module>::<test> (<phase>)') in the test process, and every fork of it inherits it
		module = os.environ.get('PYTEST_CURRENT_TEST', '?').split('::')[0]
		with open(path, 'a', encoding='utf-8') as f:
			f.write(f'{seconds:.3f} {kind} {module}\n')


def note_wait_seconds(seconds:float, bound:str, limit:float) -> None:
	'''
	One wait's seconds, the label of the bound it waits under, the seconds that bound held for this wait (limit) and its test module, a line of
	a second kind in the session's file (CHILD_SECONDS), `<seconds> wait:<bound>@<limit> <module>`; nothing where no session named one. The
	limit is the one in force, which a test may set otherwise (tests/test_r_batch.py sets KILLED_GONE_SECONDS and STOP_SECONDS to 1 s,
	CASE_SECONDS to 1 s or 8 s), so the slowest of each label is read beside the limit it ran under.
	The harness's hang stops (HANG_SECONDS), and the longest silence of each worker of the pool-cut sweep (in_workers()), each noted after its wait
	and before any assert or raise of its outcome, so one that reached its bound is recorded too, with its label: the bound's constant where it
	has one (KILLED_GONE_SECONDS, STOP_SECONDS, CASE_SECONDS), else <module>:<the function or test holding the wait>, with a short suffix where
	one function holds two (a line number would name other code in every version). A session prints the slowest of each label and limit at its
	end (pytest_terminal_summary()).
	Hang stops not noted here include a crash child's answer (in_child() records the seconds of one whose pipe ended, under its kind, and
	nothing of one that ran out), end_worker()'s wait for the worker it killed, and the time in_workers() gives the workers of a call that raised.
	'''
	note_child_seconds(seconds, f'wait:{bound}@{limit:g}')

# the layers of the full-test-suite spec (docs/superpowers/specs/2026-08-12-full-test-suite-design.md), by what a test does:
# unit in-process (it may spawn a helper such as cp, or a child that only runs library code; it may need root only for a
# trusted.* attribute or a chown), inotify a real watch (an instance made by watchFolder() or by the test), process the daemon
# or its CLI started as a process (run_reverberator, reverberator_script()), privileged a mount (a loop image, tmpfs, mergerfs,
# dm). every collected test carries exactly one: the hook below fails the collection of a module that holds a test with none or two
LAYERS = ('unit', 'inotify', 'process', 'privileged')


def syncfs_stand_in(fd:int) -> int:
	'''The syncfs(2) binding without the syncfs: an fd that is not open raises, as the call would fail; else 0, done.'''
	os.fstat(fd)
	return 0


def with_the_real_syncfs() -> list:
	'''The loaded modules whose LIBC_SYNCFS is still the C function: reverberator.py, or a second load of it, such as an older release's, with no stand-in set yet.'''
	return [name for name, module in list(sys.modules.items()) if isinstance(getattr(module, '__dict__', {}).get('LIBC_SYNCFS'), ctypes._CFuncPtr)]


@pytest.fixture(autouse=True)
def restore_runtime_globals(tmp_path):
	# the isolation below has a monkeypatch of its own: a test's monkeypatch.undo() would otherwise drop it too
	with pytest.MonkeyPatch.context() as isolation:
		yield from isolated_runtime(tmp_path, isolation)


def isolated_runtime(tmp_path, monkeypatch):
	old_poll = rv.POLL_WAIT_SECONDS
	rv.GREEN_LIGHT.set()
	# 68ffb80's (0.55.9's) 0.54 reader kept a version's moves, aborted prunes and missing-secret warnings across tests: round 0.56 has
	# none of them, but its new tests also run on 68ffb80's reverberator.py with this conftest (the VM gate's runs on 0.55.9), where
	# one test's would leak into the next
	for name in ('VERSION_MOVES', 'VERSION_MOVES_WARNED', 'PRUNE_ABORTED', 'PRUNE_SALT_MISSING'):
		if hasattr(rv, name):
			getattr(rv, name).clear()
	# and a test's vault seen with versions must not make a later scan of a new vault at that path fail
	rv.VAULTS_WITH_VERSIONS.clear()
	rv.RESTORE_STOP.clear()
	# and a test's lock that could not be checked must not hold back another's FAILED marker
	rv.JOB_LOCK_UNCHECKED.clear()
	# nor an entry that another test's job was told of for an attribute the vault refused, which would leave it untold here
	rv.REFUSED_ATTRIBUTES_SAID.clear()
	# nor an answer of the accent question, which a test's stand-in gave for a vault at that path
	getattr(rv, 'ACCENT_ANSWERS', {}).clear()
	# the daemon publishes status files: keep them out of /run/reverberator
	monkeypatch.setenv('REVERB_STATE_DIR', str(tmp_path / 'state'))
	# and keeps the disks each pool mount has listed: a fresh record per test, as the daemon's own, so a pool a test took a
	# disk out of holds no later test's look
	pool_branches = rv.POOL_BRANCHES
	rv.POOL_BRANCHES = rv.PoolBranches()
	# and never writes the kernel's limits on inotify, which a daemon of root's raises where they are met: here they are files in a folder of the test's own, which is there where a test makes it (inotify_limits()), and
	# a daemon that a test starts is given it too (daemon_without_syncfs.py)
	monkeypatch.setattr(rv, 'INOTIFY_LIMITS_PATH', str(tmp_path / 'inotify_limits'))
	monkeypatch.setenv('REVERB_TEST_INOTIFY_LIMITS', str(tmp_path / 'inotify_limits'))
	rv.INOTIFY_LIMITS_TOLD.clear()
	# a real syncfs would flush the whole (ext4) filesystem under /tmp for every comparison that checks a copy; tests that count
	# or fail syncs patch it themselves
	monkeypatch.setattr(rv, 'sync_vault_filesystems', lambda job_vault, job_name: {})
	# nor anything else: a restore syncs its target, and the filesystem under a basetemp can hold live trees. never a real
	# syncfs: the stand-in is the binding itself, so every function above it runs
	monkeypatch.setattr(rv, 'LIBC_SYNCFS', syncfs_stand_in)
	# a second load of the program has the real one until whoever loads it sets the stand-in too: no test runs beside one that does not have it
	assert not with_the_real_syncfs()
	# a test that stands in for one file's cp stands in for a backup's cp of many too
	monkeypatch.setattr(rv, 'copies_command', one_by_one(rv))
	# a restore's first line names the version and the minute its backup ended: the tests hold what else a restore says word for word, and tests/test_history_and_picking.py this
	if REAL_SAY_PICKED is not None:
		monkeypatch.setattr(rv, 'say_picked', lambda version: None)
	# a backup made by hand has no job's wait before it, which makes the job's folder in the vault ( backuper() ). Beneath the check of each version around a backup
	# (tests/version_view_ground_truth.py), as a test that takes the check off (view_truth._wrapped) makes backups by hand too
	from tests import version_view_ground_truth as view_truth
	checked = rv.do_backup is view_truth.checking_do_backup
	do_backup = view_truth._wrapped if checked else rv.do_backup
	def in_its_folder(backup_entries, job_name, monitor_path, vault_path, *args, **kwargs):
		folder = os.path.join(vault_path, job_name)
		if not os.path.isdir(folder):
			os.makedirs(folder, 0o700)
		return do_backup(backup_entries, job_name, monitor_path, vault_path, *args, **kwargs)
	monkeypatch.setattr(*((view_truth, '_wrapped') if checked else (rv, 'do_backup')), in_its_folder)
	# and never reads the host's fstab: a missing file, which a test writes with write_fstab() when it means to
	monkeypatch.setattr(rv, 'FSTAB_PATH', str(tmp_path / 'fstab'))
	# a large copy's room is stored only once the copy has been at rest a minute: 0 here, as a test's copies are made moments before the look
	# that is to store them (tests/test_r_sizes.py has one test of the real value)
	if REAL_ROOM_SETTLED_SECONDS is not None:
		monkeypatch.setattr(rv, 'ROOM_SETTLED_SECONDS', 0)
	# and so is a change time, which a test's files got moments before the backup (tests/test_looks.py has the tests of the real value)
	if REAL_LOOK_SETTLED_SECONDS is not None:
		monkeypatch.setattr(rv, 'LOOK_SETTLED_SECONDS', 0)
	yield
	rv.STATUS_BOARD = None
	rv.POOL_BRANCHES = pool_branches
	rv.POLL_WAIT_SECONDS = old_poll
	stop_fs_signature_monitor()
	rv.GREEN_LIGHT.set()
	if threading.current_thread() is threading.main_thread():
		# run_daemon() leaves its pipe there
		signal.set_wakeup_fd(-1)


def stop_fs_signature_monitor(monitor=None):
	'''
	End the fs signature monitor's thread a test started: GREEN_LIGHT set again would keep it running into the next
	tests, whose memory measures would take in its passes over the mount table. A later register() starts it again.
	monitor is one a fixture put in place of rv's (fake_pool, fake_mount_table), which the fixture ends itself: the autouse
	fixture above ends rv's current one only after the fixture's monkeypatch is undone, and would leave it polling for the
	session. None is rv's current one.
	'''
	monitor = rv.FS_SIGNATURE_MONITOR if monitor is None else monitor
	with monitor.lock:
		thread = monitor.thread
	if thread is None or not thread.is_alive():
		return
	rv.GREEN_LIGHT.clear()
	monitor.wake()
	thread.join(timeout=10)
	assert not thread.is_alive(), 'the fs signature monitor did not stop'


@pytest.fixture
def inotify_limits(tmp_path):
	'''inotify_limits(max_user_watches=8) has the kernel's limits as these say, for this process and the daemons that the test starts; inotify_limits.now(name) is what one says now.'''
	folder = tmp_path / 'inotify_limits'
	def write(**limits):
		folder.mkdir(exist_ok=True)
		for name, value in limits.items():
			(folder / name).write_text(f'{value}\n')
	write.now = lambda name: int((folder / name).read_text())
	return write


@pytest.fixture
def job(tmp_path):
	return create_job(str(tmp_path))


@pytest.fixture
def fake_pool(tmp_path, monkeypatch):
	'''
	mergerfs pools in a fake mount table that current_mount_table and a fresh shared monitor read, with a patched branch
	reader, statx and f2fs sysfs. Every pool check runs, as POOL_CHECK_SECONDS is 0. os.getxattr answers each pool's options on
	its control file (FakePool.option_reader(), set_option()), passing every other call to the function current here, so a
	stand-in made before this fixture (or after it, wrapping this one) still answers. An rm -rf on a branch also removes the same
	place below the pool's mount point (FakePool.removal_carrier()), as the daemon removes a staged name on each disk directly.
	'''
	monitor = rv.fs_signature_monitor(mountinfo_path=str(tmp_path / 'fake_mountinfo'))
	pool = FakePool(tmp_path, monkeypatch, monitor)
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', pool.mountinfo_path)
	monkeypatch.setattr(rv, 'FS_SIGNATURE_MONITOR', monitor)
	monkeypatch.setattr(rv, 'read_pool_branches', pool.read)
	monkeypatch.setattr(os, 'getxattr', pool.option_reader(os.getxattr))
	monkeypatch.setattr(rv.multiCMD, 'run_command', pool.removal_carrier(rv.multiCMD.run_command))
	monkeypatch.setattr(rv, 'statx_mount', pool.statx_mount)
	monkeypatch.setattr(rv, 'F2FS_SYSFS_PATH', pool.f2fs_sysfs)
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', pool.sys_dev_block)
	monkeypatch.setattr(rv, 'F2FS_UNTOLD', set())
	monkeypatch.setattr(rv, 'POOL_CHECK_SECONDS', 0)
	yield pool
	# the fixture's own monitor: its monkeypatch is undone before the autouse fixture ends rv's, so its thread would poll on
	stop_fs_signature_monitor(monitor)


@pytest.fixture
def errseq(monkeypatch):
	'''
	The kernel's writeback error rule at the syncfs binding (tests/errseq.py), with the real vault sync helper above it: every
	vault sync of the test goes through the handles its unit opened, and fail() and seen_elsewhere() say what the kernel met.
	'''
	from tests.errseq import Errseq
	model = Errseq(monkeypatch)
	monkeypatch.setattr(rv, 'sync_vault_filesystems', REAL_SYNC_VAULT_FILESYSTEMS)
	return model


@pytest.fixture
def other_filesystem(tmp_path):
	'''A folder on a filesystem other than tmp_path's: in /dev/shm, a tmpfs. Removed at the end.'''
	if not os.path.isdir('/dev/shm') or os.stat('/dev/shm').st_dev == os.stat(str(tmp_path)).st_dev:
		pytest.skip('needs /dev/shm on a filesystem other than the basetemp\'s')
	with shm_held():
		folder = tempfile.mkdtemp(prefix='reverb-', dir='/dev/shm')
		yield folder
		shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def poll_fast():
	rv.POLL_WAIT_SECONDS = 0.05
	return 0.05


@pytest.fixture
def process_env(tmp_path):
	env = os.environ.copy()
	del env['LC_ALL']
	if GIVEN_LOCALE:
		env['LC_ALL'] = GIVEN_LOCALE
	env['REVERB_STATE_DIR'] = str(tmp_path / 'state')
	env['REVERB_POLL_WAIT_SECONDS'] = '0.05'
	env['PYTHONUNBUFFERED'] = '1'
	return env


@pytest.fixture
def run_reverberator(tmp_path, process_env):
	procs = []
	log_dir = str(tmp_path / 'proc_logs')
	os.makedirs(log_dir, exist_ok=True)

	def _drain(stream, buf):
		try:
			for line in iter(stream.readline, ''):
				buf.append(line)
		except Exception:
			pass

	def _run(rule_path, extra_args=(), preexec_fn=None, script=None):
		'''The daemon over rule_path in a process of its own: reverberator_script(), or script, a launcher of the same kind.'''
		p = subprocess.Popen(
			[sys.executable, script or reverberator_script(), '--no_log', '-ld', log_dir, *list(extra_args), str(rule_path)],
			env=process_env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			# a byte that is not UTF-8 must show in the capture, not end the reading of it
			errors='surrogateescape',
			preexec_fn=preexec_fn,
		)
		p._out_buf = []
		p._err_buf = []
		p._drain_threads = (
			threading.Thread(target=_drain, args=(p.stdout, p._out_buf), daemon=True),
			threading.Thread(target=_drain, args=(p.stderr, p._err_buf), daemon=True),
		)
		for t in p._drain_threads:
			t.start()
		procs.append(p)
		return p

	yield _run
	for p in procs:
		if p.poll() is None:
			p.send_signal(signal.SIGTERM)
			try:
				p.wait(timeout=2)
			except subprocess.TimeoutExpired:
				p.kill()
				p.wait()
		for t in getattr(p, '_drain_threads', ()):
			t.join(timeout=1)
		out = ''.join(getattr(p, '_out_buf', []))
		err = ''.join(getattr(p, '_err_buf', []))
		if out:
			print('--- reverberator stdout ---')
			print(out)
		if err:
			print('--- reverberator stderr ---')
			print(err)


def pytest_configure(config):
	# every process of the suite runs with the open file limit the daemon gives itself at start (soft raised to hard), so no
	# test depends on whether an earlier one in its worker built the daemon's limits: a 1,500 folder deep tree's rmtree
	# holds an fd per level, over the 1,024 a login shell starts with (2026-11-09, VM gate, EMFILE). The daemon and restore raise
	# their own the same way (history holds no listing a level): tests/test_deep_trees.py starts all three at 1,024
	rv.raise_open_file_limit()
	global OWN_CHILD_SECONDS
	if CHILD_SECONDS not in os.environ:
		handle, OWN_CHILD_SECONDS = tempfile.mkstemp(prefix='reverb-child-seconds-')
		os.close(handle)
		os.environ[CHILD_SECONDS] = OWN_CHILD_SECONDS


def pytest_terminal_summary(terminalreporter, exitstatus, config):
	# the slowest crash child of each test module and kind of the session, one line each (CHILD_SECONDS), and the slowest wait of each module,
	# bound and limit (note_wait_seconds()), each read against its limit. No line where none ran
	if OWN_CHILD_SECONDS is None:
		return
	runs = {}
	with open(OWN_CHILD_SECONDS, encoding='utf-8') as f:
		for line in f:
			seconds, kind, module = line.rstrip('\n').split(' ', 2)
			runs.setdefault((module, kind), []).append(float(seconds))
	for (module, kind), seconds in sorted(runs.items()):
		wait = kind.removeprefix('wait:')
		if wait == kind:
			terminalreporter.write_line(f'crash children of {module} by {kind}: {len(seconds)}, the slowest {max(seconds):.3f} s from its fork to the end of its pipe (in_child())')
			continue
		bound, _, limit = wait.partition('@')
		terminalreporter.write_line(f'bounded waits of {module} by {bound}: {len(seconds)}, the slowest {max(seconds):.3f} s (a bound of {limit} s)')


def pytest_unconfigure(config):
	global OWN_CHILD_SECONDS
	if OWN_CHILD_SECONDS is not None:
		os.remove(OWN_CHILD_SECONDS)
		os.environ.pop(CHILD_SECONDS, None)
		OWN_CHILD_SECONDS = None


def unmarked_tests(items) -> list:
	'''The node id of each collected test that carries none of the layer markers; a doctest needs none.'''
	return [item.nodeid for item in items
		if not isinstance(item, pytest.DoctestItem) and not any(item.get_closest_marker(name) is not None for name in LAYERS)]


def multi_layer_tests(items) -> list:
	'''The node id of each collected test that carries more than one of the layer markers, each name counted once, a module's
	mark and the test's own alike: `-m` would select it by both layers, so it would not go by what the test does.'''
	return [item.nodeid for item in items if len({mark.name for mark in item.iter_markers() if mark.name in LAYERS}) > 1]


def report_layer_errors(config, nodeids:list, what:str):
	'''One failed collection report per module that holds a node id of the list, naming its tests.'''
	by_module = {}
	for nodeid in nodeids:
		by_module.setdefault(nodeid.split('::')[0], []).append(nodeid)
	for module, names in by_module.items():
		config.hook.pytest_collectreport(report=pytest.CollectReport(module, 'failed',
			f'tests with {what} ({", ".join(LAYERS)}): ' + ', '.join(names), []))


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
	# a test made without its layer, or with two, is a collection error of its module, naming its tests: twenty modules once
	# missed theirs, and `pytest -m unit` left most of design R's unit tests out. first, so no -m has deselected it yet. a
	# collection error and not a UsageError, because an xdist worker hands it on as any other, where a UsageError ends the
	# controller in an INTERNALERROR that names one test (xdist's crashed item) and loses the reason. Without xdist the error
	# interrupts the run (exit 2, no test runs); under xdist the ERROR line shows, the run exits 1, and every test runs, the named ones too
	report_layer_errors(config, unmarked_tests(items), 'no layer marker')
	report_layer_errors(config, multi_layer_tests(items), 'more than one layer marker')
	if sys.platform == 'linux':
		return
	skip = pytest.mark.skip(reason='inotify/process tests require Linux')
	for item in items:
		if item.get_closest_marker('inotify') or item.get_closest_marker('process'):
			item.add_marker(skip)
