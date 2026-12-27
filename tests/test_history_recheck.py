'''
Round 20: a read of an older version while a batch records under it (spec section 4.2). The batch runs in a forked child and
makes one change of the vault each time the reader is about to look at something; the reader walks every file and link of
versions 1 and 2, from each starting point of the batch. Every walk must land on what the version held, as the oracle read it
before the batch: the reader holds no lock the batch needs, so only the recheck of the links it followed can give that. The
second test takes the recheck away, to show this one can fail.

REVERB_CRASH_FULL=1 starts at every change of the batch; by default a stride of them.
'''
import os
import select
import shutil
import tempfile
import threading
import time

import pytest

import reverberator as rv
from tests.crash_batches import batch3_of, prepare, restore
from tests.crash_child import KillPoints, in_child, kill_run, run_do_backup
from tests.vault_oracle import entry_view

pytestmark = [pytest.mark.unit, pytest.mark.skipif(os.geteuid() != 0, reason='the root record is a trusted.* attribute, and a file is chowned')]

DEFAULT_STARTS = 30
# how long a read of the pipe may wait for the batch: past it, the child is stuck
STEP_SECONDS = 120
PREPARED = {}


@pytest.fixture
def crash_vault(tmp_path_factory):
	'''The crash vault on design R, as batch 2 left it. Outside tmp_path, whose vaults the ground truth plugins read: they see no fork's links.'''
	if 'vault' not in PREPARED:
		place = os.environ.get('REVERB_CRASH_ROOT')
		root = tempfile.mkdtemp(prefix='reverb-recheck-', dir=place) if place else str(tmp_path_factory.mktemp('recheck'))
		PREPARED['vault'] = prepare(root, only_sync_attributes=False)
		PREPARED['root'] = root
	restore(PREPARED['vault'])
	return PREPARED['vault']


@pytest.fixture(scope='module', autouse=True)
def remove_the_root():
	yield
	if os.environ.get('REVERB_CRASH_ROOT') and 'root' in PREPARED:
		shutil.rmtree(PREPARED['root'])
	PREPARED.clear()


class Lockstep:
	'''
	The batch in its child, one change of the vault at a time: the child stops before each change, and advance() lets it make
	that one. finished once the batch ended. The reader is this process; the child is forked by a thread, as in_child() waits for
	it, so nothing patched here (after start()) reaches it.
	'''
	def __init__(self, job):
		self.job = job
		self.go_read, self.go_write = os.pipe()
		self.stop_read, self.stop_write = os.pipe()
		self.finished = False
		self.outcome = None
		self.thread = threading.Thread(target=self.run)

	def stop_at_each_change(self, module):
		lockstep = self
		def step(points, kind):
			with points.lock:
				points.counts[kind] += 1
				os.write(lockstep.stop_write, b's')
				os.read(lockstep.go_read, 1)
		KillPoints.step = step

	def run(self):
		def work():
			try:
				entries, touched = batch3_of(self.job)
				return run_do_backup(self.job, entries, touched=touched, matched_since=time.time_ns(), options={'only_sync_attributes': False})
			finally:
				os.write(self.stop_write, b'e')
		self.outcome = in_child(self.job, None, work, self.stop_at_each_change)

	def wait(self):
		# poll(), not select(), as tests/crash_child.py waits: select() raises ValueError for a descriptor of 1024 or more, which a process holding
		# many files open reaches (round 0.56.2 spec section 15 item 9)
		waiting = select.poll()
		waiting.register(self.stop_read, select.POLLIN)
		assert waiting.poll(STEP_SECONDS * 1000), 'the batch made no step'
		if os.read(self.stop_read, 1) == b'e':
			self.finished = True

	def start(self):
		self.thread.start()
		self.wait()

	def advance(self):
		if not self.finished:
			os.write(self.go_write, b'g')
			self.wait()

	def end(self):
		while not self.finished:
			self.advance()
		self.thread.join()
		for fd in (self.go_read, self.go_write, self.stop_read, self.stop_write):
			os.close(fd)
		assert self.outcome.error is None, self.outcome.error
		assert self.outcome.committed is True


def landing(walked) -> tuple:
	'''What a reader that holds no lock takes from a walk: its kind and its lstat, never what its path holds by then, as the batch may have moved that. An inode stands for its data, as a batch never replaces a version's inode or writes its data (a chmod does change its mode, which is compared too).'''
	st = walked.st
	return walked.kind, None if st is None else (st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns)


def wrong_reads(vault, offset, monkeypatch) -> list:
	'''The walks of versions 1 and 2 that land elsewhere than in the quiet vault, whose walks the oracle checks first, the batch started offset changes before the first.'''
	restore(vault)
	reading = rv.VaultReading(None, None)
	folder = {version.number: version.name for version in rv.list_versions(vault.job.job_vault)}
	wrong = []
	wanted = {}
	for number in (1, 2):
		for rel, want in sorted(vault.base[number].items()):
			if want.kind not in ('f', 'l'):
				continue
			walked = rv.read_walked(vault.job.job_vault, folder[number], rel, reading)
			got = None if walked.kind == 'missing' else entry_view(walked.path)
			if want.kind == 'l':
				# a link's own time and owner are not what a version promises
				same = got is not None and (got.kind, got.data) == (want.kind, want.data)
			else:
				same = got == want
			if not same:
				wrong.append((number, rel, got, want))
			wanted[number, rel] = landing(walked)
	lockstep = Lockstep(vault.job)
	lockstep.start()
	for _ in range(offset):
		lockstep.advance()
	# the reader's looks alone step the batch: another thread of this process that looks at a path, as a job's monitor that an earlier test left running does every few seconds, would take the child's
	# answer from under it, and the test would wait for good (the whole suite as root in the test VM, 2026-12-26)
	real_lstat, real_readlink, reader = os.lstat, os.readlink, threading.current_thread()
	def stepping(real):
		def call(*args, **kwargs):
			if threading.current_thread() is reader:
				lockstep.advance()
			return real(*args, **kwargs)
		return call
	try:
		with monkeypatch.context() as patched:
			patched.setattr(os, 'lstat', stepping(real_lstat))
			patched.setattr(os, 'readlink', stepping(real_readlink))
			for (number, rel), want in wanted.items():
				try:
					got = landing(rv.read_walked(vault.job.job_vault, folder[number], rel, reading))
				except OSError as e:
					wrong.append((number, rel, e, want))
					continue
				if got != want:
					wrong.append((number, rel, got, want))
	finally:
		# a failed read must not leave the child stopped at a change, or the run waits for it for ever
		lockstep.end()
	return wrong


# history's reads of these, in a quiet vault and under the batch: files it changes, moves or leaves, and folders it changes
HISTORY_PATHS = (('a/x.txt', False), ('b/y.txt', False), ('a/sub/m.txt', False), ('c/z.txt', False), ('lnk', False), ('attrs.txt', False), ('a', True), ('big', True))


def history_of(vault, listed) -> dict:
	# each version's walk goes on by the one before it, as history's do
	reading = rv.VaultReading(None, None, last={})
	return {rel: [(row.version.number, row.event, row.size, row.source) for row in rv.path_history(vault.job.job_vault, listed, vault.job.monitor, rel, folder, reading=reading)]
		for rel, folder in HISTORY_PATHS}


def wrong_history(vault, offset, monkeypatch) -> dict:
	'''What history shows of the versions kept before the batch, the batch started offset changes before the first, where it differs from a quiet vault.'''
	restore(vault)
	# V0 goes with the batch's prune here, which a real history's lock holds off
	listed = rv.list_versions(vault.job.job_vault)[1:]
	want = history_of(vault, listed)
	lockstep = Lockstep(vault.job)
	lockstep.start()
	for _ in range(offset):
		lockstep.advance()
	# the reader's looks alone step the batch: another thread of this process that looks at a path, as a job's monitor that an earlier test left running does every few seconds, would take the child's
	# answer from under it, and the test would wait for good (the whole suite as root in the test VM, 2026-12-26)
	real_lstat, real_readlink, reader = os.lstat, os.readlink, threading.current_thread()
	def stepping(real):
		def call(*args, **kwargs):
			if threading.current_thread() is reader:
				lockstep.advance()
			return real(*args, **kwargs)
		return call
	try:
		with monkeypatch.context() as patched:
			patched.setattr(os, 'lstat', stepping(real_lstat))
			patched.setattr(os, 'readlink', stepping(real_readlink))
			got = history_of(vault, listed)
	finally:
		lockstep.end()
	return {rel: (got[rel], want[rel]) for rel in want if got[rel] != want[rel]}


def batch_changes(vault) -> int:
	'''How many changes of the vault the batch makes.'''
	restore(vault)
	total = kill_run(vault.job).steps
	assert total > 100
	return total


def starts(vault) -> list:
	'''Every starting point of the batch, one before each of its changes, or a stride of them.'''
	total = batch_changes(vault)
	every = list(range(total + 1))
	if os.environ.get('REVERB_CRASH_FULL'):
		return every
	return every[::max(1, total // DEFAULT_STARTS)]


def test_no_read_is_wrong_while_a_batch_runs(crash_vault, monkeypatch):
	wrong = {}
	points = starts(crash_vault)
	for offset in points:
		found = wrong_reads(crash_vault, offset, monkeypatch)
		if found:
			wrong[offset] = found
	print(f'recheck on: {len(points)} starts, {len(wrong)} with a wrong read')
	assert not wrong, (len(wrong), next(iter(wrong.items())))


def test_history_shows_the_same_rows_while_a_batch_runs(crash_vault, monkeypatch):
	wrong = {}
	for offset in starts(crash_vault):
		found = wrong_history(crash_vault, offset, monkeypatch)
		if found:
			wrong[offset] = found
	assert not wrong, (len(wrong), next(iter(wrong.items())))


def test_without_the_recheck_some_reads_are_wrong(crash_vault, monkeypatch):
	monkeypatch.setattr(rv, 'followed_unchanged', lambda followed: True)
	# few starts give a wrong read (21 wrong reads over 383 starts, measured in the test VM on 2026-12-06), and a stride can pass them all:
	# this one goes through them all, until it finds one in a default run
	full = bool(os.environ.get('REVERB_CRASH_FULL'))
	wrong = runs = 0
	for offset in range(batch_changes(crash_vault) + 1):
		wrong += len(wrong_reads(crash_vault, offset, monkeypatch))
		runs += 1
		if wrong and not full:
			break
	print(f'recheck off: {runs} starts, {wrong} wrong reads')
	assert wrong > 0
