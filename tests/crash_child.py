'''
A batch or a retry run in a forked child that is killed before its n-th change of the job vault, as the service's
control-group kill or a power loss cuts the daemon. The child is forked from the test process (a spawn costs an import per
kill point), under isolated_runtime()'s patches: no real syncfs can reach the filesystem under the vault.

An audit hook counts each mutating call under the job vault; VaultManifest.commit and rename_exchange, which no audit
event sees, count through wrappers. The kill goes to the child's own process group, which every command it starts stays in
(in_this_group()), so the cp and rm it started die with it, a copy half written, and the parent waits until the group is gone, so
nothing races the retry.
'''
import errno
import itertools
import json
import os
import select
import signal
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter, namedtuple, OrderedDict

import reverberator as rv
from tests.conftest import HANG_SECONDS, REAL_SYNC_VAULT_FILESYSTEMS, note_child_seconds, note_wait_seconds, stop_fs_signature_monitor
from tests.crash_batches import OPTIONS, UNREADABLE, batch3_of

# killed: SIGKILL ended it. committed: do_backup's answer, None when it did not return. steps: the calls counted, None when
# killed. counts: {kind: calls}. error: the child's traceback, when one ended it
Outcome = namedtuple('Outcome', ['killed', 'committed', 'steps', 'counts', 'error'])

# audit event -> (kind of call, the index of the argument naming the path it changes)
MUTATING_EVENTS = {'os.rename': ('rename', 1), 'os.mkdir': ('mkdir', 0), 'os.symlink': ('symlink', 1), 'os.link': ('link', 1),
	'os.remove': ('remove', 0), 'os.rmdir': ('rmdir', 0), 'os.truncate': ('truncate', 0), 'os.chmod': ('chmod', 0),
	'os.chown': ('chown', 0), 'os.utime': ('utime', 0), 'os.setxattr': ('setxattr', 0), 'os.removexattr': ('removexattr', 0)}
# the argument naming the folder a path is relative to, for the events that take one (shutil.rmtree removes by it)
DIR_FD_ARGUMENT = {'os.rename': 3, 'os.mkdir': 2, 'os.symlink': 2, 'os.link': 3, 'os.remove': 1, 'os.rmdir': 1, 'os.chmod': 2, 'os.chown': 3, 'os.utime': 3}
WRITING_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# the seconds from a crash child's fork to the end of its pipe (its answer's, where it answers), where its caller gives in_child() this deadline.
# tests/test_history_recheck.py's Lockstep passes none: its child waits at every vault change for its reader, which bounds each wait itself
# (STEP_SECONDS there)
CHILD_ANSWER_SECONDS = HANG_SECONDS
# the seconds a crash child that ended, or that the deadline killed, has to be reaped, and then its process group to be gone, each of the two
# waits recorded (note_wait_seconds()). What outlasts it is a child waiting in the kernel for a FUSE request its filesystem has taken, which a
# kill does not end (round 0.56.1 review of Task 20, from the kernel's request_wait_answer(), not run), or a member of the group doing so
KILLED_GONE_SECONDS = HANG_SECONDS
# the write end of a crash child's answer, set in the child right after its fork (in_child()), None in the runner: kill_own_group() writes
# KILL_POINT_BYTE to it before its killpg, so the parent counts a SIGKILL as a kill point only where the answer is exactly that byte, and names
# any other SIGKILL as one from outside (round 0.56.2 spec section 15 item 11). A kill from outside that lands between the byte and the killpg
# reads as the kill point, which it all but is: the child dies at the same place (reasoned)
ANSWER_FD = None
KILL_POINT_BYTE = b'k'


def kill_own_group() -> None:
	'''
	SIGKILL to the process group of this forked child, as a power cut or a kill ends the batch (kill_run() made the child its group's leader with
	os.setpgid(0, 0)). Run in the test runner's own process, killpg(0) would kill the runner's whole group and its shell (a sweep of the tests that could
	reach it, 2026-12-13), so the child's being its group's leader is asserted first, at each place a fault kills. The child's answer gets
	KILL_POINT_BYTE first, which tells the parent the SIGKILL is this one (ANSWER_FD).
	'''
	assert os.getpgrp() == os.getpid(), 'killpg(0) outside the forked child that is its own process group'
	if ANSWER_FD is not None:
		os.write(ANSWER_FD, KILL_POINT_BYTE)
	os.killpg(0, signal.SIGKILL)


def in_this_group(start):
	'''
	subprocess.Popen's __init__ (start), which leaves the command in the process group of the process that starts it. multiCMD gives each command
	a group of its own (Popen's process_group), which no kill of the crash child's group reaches: the cp of a killed batch would run on to its
	end beside the retry, and no kill point leave a copy half written, as the service's control-group kill does. The kernel kills a group whole,
	a command that another thread is starting among it, where a list of the child's commands would miss that one. multiCMD stops a command
	that has no group as a process (its _send()), so what the batch stops itself still ends.
	'''
	def started(self, *args, process_group=None, **kwargs):
		start(self, *args, **kwargs)
	return started


class KillPoints:
	'''
	Counts the mutating calls under job_vault, by kind; kills the process group before the kill_at-th, once before_kill()
	has run: a power loss model shuts the filesystem down there. flush_at, (step, call), makes that model's checkpoint: call runs
	before that step.
	'''
	def __init__(self, job_vault: str, kill_at: int = None, before_kill = None, flush_at: tuple = None):
		self.prefix = os.path.abspath(job_vault) + '/'
		self.kill_at = kill_at
		self.before_kill = before_kill
		self.flush_at = flush_at
		self.steps = itertools.count(1)
		self.lock = threading.Lock()
		self.counts = Counter()

	def step(self, kind: str) -> None:
		with self.lock:
			number = next(self.steps)
			if self.flush_at is not None and number == self.flush_at[0]:
				self.flush_at[1]()
			if number == self.kill_at:
				if self.before_kill is not None:
					self.before_kill()
				kill_own_group()
			self.counts[kind] += 1

	def under_vault(self, path, dir_fd=None) -> bool:
		if isinstance(path, int):
			try:
				path = os.readlink(f'/proc/self/fd/{path}')
			except OSError:
				return False
		else:
			path = os.fsdecode(path)
			if dir_fd not in (None, -1) and not os.path.isabs(path):
				try:
					path = os.path.join(os.readlink(f'/proc/self/fd/{dir_fd}'), path)
				except OSError:
					return False
		return (os.path.abspath(path) + '/').startswith(self.prefix)

	def hook(self, event: str, args: tuple) -> None:
		if event in MUTATING_EVENTS:
			kind, at = MUTATING_EVENTS[event]
			fd_at = DIR_FD_ARGUMENT.get(event)
			if self.under_vault(args[at], None if fd_at is None else args[fd_at]):
				self.step(kind)
		elif event == 'open':
			path, _, flags = args
			if path is not None and isinstance(flags, int) and flags & WRITING_FLAGS and self.under_vault(path):
				self.step('open')
		elif event == 'subprocess.Popen':
			if any(isinstance(arg, (str, bytes)) and self.under_vault(arg) for arg in args[1]):
				self.step('Popen')

	def counted(self, kind: str, function):
		def wrapper(*args, **kwargs):
			self.step(kind)
			return function(*args, **kwargs)
		return wrapper


def failing_copy_command(real):
	'''copy_command, a copy of a name ending UNREADABLE failing as cp fails on a file it may not read: root reads any file.'''
	def command(source_path, dest_path):
		if source_path.endswith(UNREADABLE):
			message = f"cp: cannot open '{source_path}' for reading: Permission denied"
			return ['sh', '-c', 'printf "%s\\n" "$1" >&2; exit 1', 'sh', message, dest_path]
		return real(source_path, dest_path)
	return command


def enospc_at(number: int, job_vault: str) -> None:
	'''From now on in this child, the number-th link, symlink or mkdir under job_vault and every one after it fails as a full disk fails it.'''
	prefix = os.path.abspath(job_vault) + '/'
	calls = itertools.count(1)
	def failing(real, at):
		def call(*args, **kwargs):
			if (os.path.abspath(os.fsdecode(args[at])) + '/').startswith(prefix) and next(calls) >= number:
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), args[at])
			return real(*args, **kwargs)
		return call
	os.link, os.symlink, os.mkdir = failing(os.link, 1), failing(os.symlink, 1), failing(os.mkdir, 0)


def reset_module_state() -> None:
	'''
	The module as a process started just now has it: no thread of the parent runs here, and what the module remembers is forgotten, but for
	two names the parent's copy stays: POOL_BRANCHES (the daemon keeps its record across a restart within a boot through the status board,
	where the kernel gives unique mount ids and a boot id is read (start_pool_record()), and the board is None here; tests/conftest.py gives
	each test a fresh one) and F2FS_UNTOLD (the f2fs disks the daemon told of once; only the
	fake_pool fixture resets it), so a line a fresh start would log once may not be logged again here.
	'''
	rv.GREEN_LIGHT.set()
	rv.RESTORE_STOP.clear()
	for remembered in (rv.VAULTS_WITH_VERSIONS, rv.JOB_LOCK_UNCHECKED, rv.ROOT_META_TROUBLE, rv.VAULT_UNITS):
		remembered.clear()
	# what 0.55.9's reverberator.py also remembers (the suite runs on it for the VM gate, as tests/conftest.py's isolated_runtime() says): the
	# parent's copy would stay in a forked child, and its two locks could be held at the fork (final review, t1-1)
	for name in ('VERSION_MOVES', 'VERSION_MOVES_WARNED', 'PRUNE_ABORTED', 'PRUNE_SALT_MISSING', 'REAL_VAULT_FOLDERS', 'ACCENT_ANSWERS'):
		if hasattr(rv, name):
			getattr(rv, name).clear()
	for name in ('REAL_VAULT_FOLDERS_LOCK', 'VERSION_MOVES_LOCK'):
		if hasattr(rv, name):
			setattr(rv, name, threading.Lock())
	rv.is_version_folder_name.cache_clear()
	rv.FS_SIGNATURE_MONITOR = rv.fs_signature_monitor()
	rv.STATUS_BOARD = None
	# no thread of the parent can hold one of these here, but one could have when the fork took the copy
	rv.LOG_LOCK = threading.RLock()
	rv.BACKUP_SEMAPHORE = threading.Semaphore(2 * os.cpu_count())


def kernel_wait_of(pid: int) -> str:
	'''The kernel function a process waits in (its /proc/<pid>/wchan), "unknown" where that cannot be read.'''
	try:
		with open(f'/proc/{pid}/wchan') as f:
			return f.read() or 'unknown'
	except OSError:
		return 'unknown'


def in_child(job, kill_at, work, fault=None, before_kill=None, flush_at=None, points=None, kind='direct', deadline:float = None) -> Outcome:
	'''
	Run work(), which gives do_backup's committed answer, in a forked child that dies before its kill_at-th mutating call
	under the job vault. fault, when given, is called in the child with the module, to patch what the run must meet;
	'enospc:<n>' makes the n-th link, symlink or mkdir under the job vault and each after it fail with ENOSPC. before_kill runs in the child
	just before it dies, flush_at as KillPoints has it. points, when given, counts in place of a KillPoints made of those.
	The seconds from the fork to the end of the child's pipe (as it ends, or its kill point kills it; not a child the deadline kills, below)
	go in the session's record (conftest.py's CHILD_SECONDS) with the test module that ran the child and its kind: 'kill_run' and 'retry'
	as those two helpers pass it, 'direct' for a test's own call (test_pool_cut.py's sweep, test_history_recheck.py's Lockstep).
	deadline, when given (CHILD_ANSWER_SECONDS), bounds that read, the whole of it to the pipe's end and
	not its first byte: a child with no answer by then, or one that answered and whose pipe is still held open (by the child, or by a process
	it forked, such as one stuck in a FUSE request) is killed with its process group and the call fails naming it, where a stuck child would
	stall the session for good, silently (round 0.56.1 spec section 14, t19 P3). With none the read waits for the child however long it
	takes. A child that did not end in time writes no CHILD_SECONDS line: the seconds go in the record only for a child whose pipe ended (one killed at its kill point never answers, and its pipe ends).
	The kill is not waited on blocking. The child is waited for on its pidfd, and one still there KILLED_GONE_SECONDS after its end or its
	kill fails the call too, naming it and the kernel function it waits in (/proc/<pid>/wchan, when readable): a child waiting for a FUSE
	request its filesystem has taken is not ended by SIGKILL (the kernel waits such a request out: from its source, not run), and a blocking
	waitpid() would stall for good, silently, as the read did. What ends such a child is the filesystem's own end, which closes /dev/fuse
	(test_pool_cut.py's Pool.stop() kills its mergerfs); a caller that owns one does that after the failure.
	A child ended by SIGKILL is killed at its kill point (Outcome.killed) only where its answer is KILL_POINT_BYTE, which kill_own_group() writes
	before its killpg; any other SIGKILL fails the call, naming a kill from outside (round 0.56.2 spec section 15 item 11).
	'''
	# a real syncfs would flush the live filesystem under /tmp: only isolated_runtime()'s fixture makes a fork safe
	assert rv.sync_vault_filesystems is not REAL_SYNC_VAULT_FILESYSTEMS, 'a kill run outside isolated_runtime()'
	# no thread of this process may be caught holding a lock by the fork
	stop_fs_signature_monitor()
	rv.GREEN_LIGHT.set()
	sys.stdout.flush()
	sys.stderr.flush()
	reader, writer = os.pipe()
	started = time.monotonic()
	pid = os.fork()
	if pid == 0:
		# every path of the child ends in os._exit(): nothing of pytest's runs in the child, and one that returned (an exception raised in the
		# except clause, or by the write) would run on as a second pytest session. A child with no answer written reads as "ended with no result"
		try:
			try:
				global ANSWER_FD
				ANSWER_FD = writer
				os.close(reader)
				os.setpgid(0, 0)
				points = points or KillPoints(job.job_vault, kill_at, before_kill, flush_at)
				reset_module_state()
				subprocess.Popen.__init__ = in_this_group(subprocess.Popen.__init__)
				rv.copy_command = failing_copy_command(rv.copy_command)
				rv.VaultManifest.commit = points.counted('commit', rv.VaultManifest.commit)
				if hasattr(rv, 'rename_exchange'):
					rv.rename_exchange = points.counted('exchange', rv.rename_exchange)
				if isinstance(fault, str):
					enospc_at(int(fault.partition(':')[2]), job.job_vault)
				elif fault is not None:
					fault(rv)
				sys.addaudithook(points.hook)
				committed = work()
				result = {'committed': committed, 'steps': sum(points.counts.values()), 'counts': points.counts, 'error': None}
			except BaseException:
				result = {'committed': None, 'steps': None, 'counts': {}, 'error': traceback.format_exc()}
			os.write(writer, json.dumps(result).encode())
		finally:
			os._exit(0)
	# the child's group made here too, so the deadline's killpg below finds it whenever the child's own setpgid() comes (a child stalled before
	# it would leave no group of its number, the killpg raising ProcessLookupError with the child running on: round 0.56.2 spec section 15 item
	# 10). No error is expected: the child is reaped only below, and a child that has exited and is not reaped is still found by its pid
	# (run in the container: setpgid() on one gives no error; ESRCH needs a reaped child); EACCES (a child that ran execve) cannot arise: the
	# child never execs
	os.setpgid(pid, pid)
	os.close(writer)
	named = f'the crash child {pid} ({kind}, {getattr(work, "__qualname__", work)})'
	# ended: the pipe's end came (the child and every process that held its write end are gone) within the deadline
	ended = deadline is None
	# unbuffered: read(n) is one read(2), which poll() has said will not block, and not a wait for n bytes
	with os.fdopen(reader, 'rb', buffering=0) as f:
		if ended:
			written = f.read()
		else:
			# poll(), not select(): select() raises ValueError for a descriptor of 1024 or more, which a process holding many images and files
			# open can reach, and this block would be left with the child running on
			waiting = select.poll()
			waiting.register(f, select.POLLIN)
			chunks = []
			# the deadline bounds the whole read, to the pipe's end and not to its first byte: a child that answered and cannot finish exiting (or a
			# process it forked, holding the pipe's write end) is killed and named too. Past the deadline poll() is still asked, for no time: what is
			# already there is read, and an end among it is taken as ended; an answer already there is read and the end must still come, and a
			# pipe with nothing more ready is taken for one held open
			while True:
				left = started + deadline - time.monotonic()
				if not waiting.poll(max(left, 0) * 1000):
					break
				chunk = f.read(1 << 16)
				if not chunk:
					ended = True
					break
				chunks.append(chunk)
			written = b''.join(chunks)
	if ended:
		note_child_seconds(time.monotonic() - started, kind)
		ending = 'ended'
	else:
		os.killpg(pid, signal.SIGKILL)
		# no byte by the deadline, or the answer in and the pipe's end not: its write end is still held by the child or by a process it forked
		# (a child that wrote only KILL_POINT_BYTE reached a kill point and never answered: kill_own_group() writes it before its killpg)
		held = f'it or a process it forked still held its pipe open {deadline} s after its fork'
		verdict = (f'gave no answer within {deadline} s' if not written else f'reached a kill point, but {held}' if written == KILL_POINT_BYTE
			else f'answered, but {held}')
		ending = f'was killed ({verdict})'
	# waited for on the child's pidfd, which poll() answers at its exit, and only then reaped: a bare waitpid() blocks for good on a child the kill does
	# not end (see the docstring), and the call would stall silently
	exited = os.pidfd_open(pid)
	try:
		waiting = select.poll()
		waiting.register(exited, select.POLLIN)
		waited = time.monotonic()
		gone = bool(waiting.poll(KILLED_GONE_SECONDS * 1000))
		note_wait_seconds(time.monotonic() - waited, 'KILLED_GONE_SECONDS', KILLED_GONE_SECONDS)
	finally:
		os.close(exited)
	if not gone:
		raise AssertionError(f'{named} {ending} and is still there {KILLED_GONE_SECONDS} s '
			f'later, in the kernel at {kernel_wait_of(pid)}: most likely a FUSE request its filesystem has taken, which is waited out whatever the signal, '
			'so the filesystem has to end first')
	_, status = os.waitpid(pid, 0)
	# until the group is gone: its cp or rm could still be writing into the vault
	waited = time.monotonic()
	gone_by = waited + KILLED_GONE_SECONDS
	while True:
		try:
			os.killpg(pid, 0)
		except ProcessLookupError:
			break
		except PermissionError:
			break
		if time.monotonic() >= gone_by:
			# recorded before the failure, as the reap's wait above is, so a wait that reached its bound is in the record too
			note_wait_seconds(time.monotonic() - waited, 'KILLED_GONE_SECONDS', KILLED_GONE_SECONDS)
			raise AssertionError(f'{named} {ending}, and a member of its process group is still there {KILLED_GONE_SECONDS} s later')
		time.sleep(0.001)
	note_wait_seconds(time.monotonic() - waited, 'KILLED_GONE_SECONDS', KILLED_GONE_SECONDS)
	# before the branch below, which would take the deadline's SIGKILL for a kill point reached, and a sweep would pass with its child stuck
	if not ended:
		raise AssertionError(f'{named} {verdict}: killed with its process group')
	if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL:
		# a kill point's, by its byte alone (kill_own_group()): a SIGKILL from outside (the kernel's OOM killer, a memory cap, a person) before any
		# kill point is no cut the run planned, and the child that wrote its whole answer and was killed before its exit is no kill point either.
		# A child killed after the byte writes no answer of its own, so json.loads() below is reached by a child that no SIGKILL ended: one that
		# was not killed, or one another signal ended after its whole answer, whose answer is then read as a normal end
		if written != KILL_POINT_BYTE:
			raise AssertionError(f'{named} was killed by a SIGKILL from outside it, at no kill point (kill_own_group() writes {KILL_POINT_BYTE!r} '
				f'before its own): its answer read {written[:200]!r}')
		return Outcome(True, None, None, {}, None)
	if not written:
		return Outcome(False, None, None, {}, f'the crash child ended with no result, status {status:#x}')
	result = json.loads(written)
	return Outcome(False, result['committed'], result['steps'], result['counts'], result['error'])


def run_do_backup(job, entries, options=None, **kwargs) -> bool:
	_, manifest, committed = rv.do_backup(entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **{**OPTIONS, **(options or {})}, **kwargs)
	manifest.close()
	return committed


def kill_run(job, kill_at=None, fault=None, options=None, before_kill=None, flush_at=None) -> Outcome:
	'''Batch 3, as the backuper runs a fresh batch, killed before its kill_at-th mutating call; uncut when None. options go over OPTIONS.'''
	def work():
		entries, touched = batch3_of(job)
		return run_do_backup(job, entries, options, touched=touched, matched_since=time.time_ns())
	return in_child(job, kill_at, work, fault, before_kill, flush_at, kind='kill_run', deadline=CHILD_ANSWER_SECONDS)


def retry(job, kill_at=None, fault=None, options=None, points=None) -> Outcome:
	'''
	What the daemon's restart runs (backuper()): the scan, over a connection of its own to the vault database that goes with it, then a full comparison
	and a backup of what differs, given the scan's answer and a second connection: what the scan leaves uncommitted, the batch does not have.
	points, when given, counts in place of a KillPoints, as in_child() has it.
	'''
	def work():
		scanned = rv.get_vault_info(job.job_vault)
		return run_do_backup(job, OrderedDict(), options, matched_since=time.time_ns(), vaultInfo=scanned, manifest=rv.VaultManifest(job.job_vault))
	return in_child(job, kill_at, work, fault, points=points, kind='retry', deadline=CHILD_ANSWER_SECONDS)
