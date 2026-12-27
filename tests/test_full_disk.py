'''
A vault whose disk is full: a backup too large for it fills it once, not at every attempt (round 0.56.7).
'''
import errno
import fcntl
import os
import shutil
import sqlite3
import tempfile
import threading

import pytest

import reverberator as rv
from tests.harness import committed_versions, create_job, run_backup, seed_monitor

pytestmark = pytest.mark.unit

# a real filesystem of a test's own, the test container's /dev/shm, a tmpfs of 64 MiB
SHM = '/dev/shm'
MIB = 1 << 20


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture
def small():
	'''A folder on SHM, which one test at a time fills.'''
	if not os.path.ismount(SHM) or shutil.disk_usage(SHM).total > 128 * MIB:
		pytest.skip(f'{SHM} is not the small filesystem of a test container')
	lock = os.open(SHM, os.O_RDONLY | os.O_DIRECTORY)
	try:
		fcntl.flock(lock, fcntl.LOCK_EX)
		with tempfile.TemporaryDirectory(dir=SHM) as folder:
			yield folder
	finally:
		os.close(lock)


@pytest.fixture
def job(tmp_path, small):
	'''A job whose vault alone is on the small disk.'''
	return create_job(str(tmp_path))._replace(vault=small, job_vault=os.path.join(small, 'job'))


def image(job, name, size):
	with open(os.path.join(job.monitor, name), 'wb') as f:
		f.write(os.urandom(MIB) * (size // MIB))


def free(job):
	return shutil.disk_usage(job.vault).free


@pytest.fixture
def copies(monkeypatch):
	'''The sources copied into the vault, each noted as its copy is made ready.'''
	real, tried = rv.copy_command, []
	def copying(source, dest):
		tried.append(os.path.basename(source))
		return real(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	return tried


def full_disk(why):
	'''Whether an attempt failed for space: by cp's words, or by SQLite's, whichever met the disk first.'''
	return 'No space left on device' in why or 'database or disk is full' in why


def attempt(job, control):
	'''One attempt of the job's backuper until its first batch has ended: why it failed, None where it committed.'''
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, job.vault, 'N/A', threading.Event(), flag),
		kwargs=dict(job=control, backup_size_limit='0'), daemon=True)
	thread.start()
	while thread.is_alive() and not control.committed.is_set():
		thread.join(0.02)
	failure = control.failure
	control.fail('the test is over')
	thread.join(30)
	assert not thread.is_alive()
	return failure and failure.reason


def test_a_first_backup_too_large_for_its_disk_fills_it_once(job, copies):
	# FAILS on 0.56.6: each attempt copied until the disk was full, for ever
	image(job, 'a.img', 40 * MIB)
	image(job, 'b.img', 40 * MIB)
	control = rv.JobControl(job.job_name)
	assert full_disk(attempt(job, control)) and sorted(copies) == ['a.img', 'b.img']
	copies.clear()
	for _ in range(2):
		why = attempt(job, control)
		assert copies == [], why
		assert why.startswith(f'the last backup ran out of space on the disk of {job.job_vault}, which has {rv.show_size(free(job))} free: '), why
		# the other jobs of that disk have it to themselves
		assert free(job) > 60 * MIB and not committed_versions(job)
	# it has no estimate of its own to tell that it fits now: it is tried after a day, or at a restart, whose count is a new one
	os.remove(os.path.join(job.monitor, 'b.img'))
	assert attempt(job, control) is not None and copies == []
	control.ran_out = control.ran_out[0], 0
	assert attempt(job, control) is None and copies == ['a.img'] and len(committed_versions(job)) == 1 and control.ran_out is None


def test_a_later_backup_too_large_for_its_disk_waits_for_room_and_then_is_finished(job, copies, monkeypatch):
	# FAILS on 0.56.6 as the first backup does
	seed_monitor(job, {'old.txt': 'old', 'kept.txt': 'kept'})
	run_backup(job)
	filler = os.path.join(job.vault, 'filler')
	with open(filler, 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, 20 * MIB)
	image(job, 'new.img', 50 * MIB)
	os.remove(os.path.join(job.monitor, 'old.txt'))
	control = rv.JobControl(job.job_name)
	copies.clear()
	assert full_disk(attempt(job, control)) and copies == ['new.img']
	copies.clear()
	why = attempt(job, control)
	cut = next(name for name in os.listdir(job.job_vault) if name.startswith('V1--'))
	assert copies == [] and f' free, and this one takes about {rv.show_size(50 * MIB)}: ' in why and f'{cut} there is that backup; do not remove that folder by hand' in why, why
	# more is free than that backup had: it is tried, however large the estimate still is, as a clone takes no room
	os.remove(filler)
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda **kwargs: (1 << 40, 1))
	assert attempt(job, control) is None and copies == ['new.img']
	v0, v1 = committed_versions(job)
	assert sorted(os.listdir(v1)) == ['kept.txt', 'new.img'] and open(os.path.join(v0, 'old.txt')).read() == 'old'


def test_a_later_backup_that_fits_is_made_at_once(job, copies):
	# what was too large went from the monitored folder
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	image(job, 'new.img', 70 * MIB)
	control = rv.JobControl(job.job_name)
	assert full_disk(attempt(job, control)) and attempt(job, control) is not None
	os.remove(os.path.join(job.monitor, 'new.img'))
	seed_monitor(job, {'b.txt': 'b'})
	assert attempt(job, control) is None and sorted(os.listdir(committed_versions(job)[-1])) == ['a.txt', 'b.txt']


def test_a_disk_that_sqlite_is_the_first_to_meet_is_said_in_one_line(job):
	# FAILS on 0.56.6, and before this: nothing is copied by a batch of deletes, so the vault database met the full disk first, and the attempt ended in a traceback
	seed_monitor(job, {f'{number:03}.txt': 'x' for number in range(200)})
	run_backup(job)
	with open(os.path.join(job.vault, 'filler'), 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, free(job))
	for number in range(100):
		os.remove(os.path.join(job.monitor, f'{number:03}.txt'))
	control = rv.JobControl(job.job_name)
	why = attempt(job, control)
	assert why == 'no room is left on a disk, or a quota is used up (database or disk is full): free some, or leave folders out (Skip List File)' and control.ran_out is not None


def test_a_try_that_fails_for_space_keeps_the_highest_mark(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'b.txt': 'b'})
	def full(*args, **kwargs):
		raise OSError(errno.ENOSPC, 'No space left on device')
	monkeypatch.setattr(rv, 'finish_copies', full)
	control = rv.JobControl(job.job_name)
	# a day has passed since a look found this much free: it is tried
	control.ran_out = 1 << 40, 0
	assert full_disk(attempt(job, control)) and control.ran_out == (1 << 40, None)


def test_an_estimate_alone_refuses_no_backup(job, copies, monkeypatch):
	# pin: a clone, or a vault that compresses, takes less than the estimate; so an attempt that failed for another reason says nothing of the room
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	image(job, 'new.img', MIB)
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda **kwargs: (1 << 40, 1 << 40))
	real = rv.finish_copies
	def failing(*args, **kwargs):
		monkeypatch.setattr(rv, 'finish_copies', real)
		raise rv.JobFailure('copying it into the vault failed: No space left on device, says its name') from OSError(errno.EIO, 'Input/output error')
	monkeypatch.setattr(rv, 'finish_copies', failing)
	control = rv.JobControl(job.job_name)
	assert 'says its name' in attempt(job, control)
	assert attempt(job, control) is None and len(committed_versions(job)) == 2


@pytest.mark.parametrize('ran_out, takes, waits', [(None, 1 << 60, False), ((0, None), None, True), ((0, None), 101, True), ((0, None), 100, False), ((200, None), None, True), ((100, 60), None, True),
	((99, 60), None, False), ((100, 0), None, False)], ids=['nothing_ran_out', 'the_first_look', 'too_large', 'it_fits', 'more_was_free_before', 'no_more_is_free', 'more_is_free', 'a_day_has_passed'])
def test_what_a_backup_after_one_that_ran_out_waits_for(ran_out, takes, waits, tmp_path, monkeypatch):
	import time
	import types
	control = rv.JobControl('job')
	# ext4 keeps 5% that root writes into: none is free for others, 100 bytes for the daemon
	monkeypatch.setattr(os, 'statvfs', lambda path: types.SimpleNamespace(f_frsize=1, f_bfree=100, f_bavail=0))
	if ran_out is not None:
		control.ran_out = ran_out[0], None if ran_out[1] is None else time.monotonic() + ran_out[1]
	if waits:
		with pytest.raises(rv.JobFailure, match='ran out of space on the disk of .*, which has 100 B free'):
			rv.room_to_copy(control, str(tmp_path), takes)
	else:
		rv.room_to_copy(control, str(tmp_path), takes)
	if ran_out is not None and ran_out[1] is None:
		# the highest mark of the looks is kept
		assert control.ran_out[0] == max(ran_out[0], 100)


def test_a_full_disk_is_told_by_the_systems_and_sqlites_own_word():
	full = sqlite3.OperationalError('database or disk is full')
	full.sqlite_errorcode = sqlite3.SQLITE_FULL
	assert rv.out_of_room(full) and rv.out_of_room(OSError(errno.ENOSPC, 'x')) and rv.out_of_room(OSError(errno.EDQUOT, 'x'))
	assert not rv.out_of_room(sqlite3.OperationalError('database or disk is full')) and not rv.out_of_room(None)
