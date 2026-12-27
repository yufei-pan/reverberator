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
	# FAILS on 0.56.6: each attempt copied until the disk was full, for ever, and never said how much is missing
	image(job, 'a.img', 40 * MIB)
	image(job, 'b.img', 40 * MIB)
	control = rv.JobControl(job.job_name)
	assert 'No space left on device' in attempt(job, control) and sorted(copies) == ['a.img', 'b.img']
	copies.clear()
	for _ in range(2):
		why = attempt(job, control)
		assert copies == [], why
		assert why.startswith(f'{job.job_vault} has {rv.show_size(free(job))} free, and this backup takes about {rv.show_size(80 * MIB)}'), why
		# the other jobs of that disk have it to themselves
		assert free(job) > 60 * MIB and not committed_versions(job)
	os.remove(os.path.join(job.monitor, 'b.img'))
	assert attempt(job, control) is None and copies == ['a.img'] and len(committed_versions(job)) == 1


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
	assert 'No space left on device' in attempt(job, control) and copies == ['new.img']
	copies.clear()
	why = attempt(job, control)
	cut = next(name for name in os.listdir(job.job_vault) if name.startswith('V1--'))
	assert copies == [] and f'this backup takes about {rv.show_size(50 * MIB)}: a backup before it ran out of space' in why and f'{cut} there is that backup; do not remove that folder by hand' in why, why
	# more is free than that backup had: it is tried, however large the estimate still is, as a clone takes no room
	os.remove(filler)
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda **kwargs: (1 << 40, 1))
	assert attempt(job, control) is None and copies == ['new.img']
	v0, v1 = committed_versions(job)
	assert sorted(os.listdir(v1)) == ['kept.txt', 'new.img'] and open(os.path.join(v0, 'old.txt')).read() == 'old'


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


@pytest.mark.parametrize('files, left, refused', [(100, 5, '5 inodes free, and this backup takes about 6 inodes'), (100, 6, None), (0, 0, None)],
	ids=['too_few', 'enough', 'a_filesystem_that_counts_none'])
def test_the_inodes_are_asked_where_the_filesystem_counts_them(files, left, refused, tmp_path, monkeypatch):
	import types
	control = rv.JobControl('job')
	control.ran_out = (1 << 40, left)
	monkeypatch.setattr(os, 'statvfs', lambda path: types.SimpleNamespace(f_frsize=4096, f_bavail=1 << 28, f_blocks=1 << 28, f_files=files, f_favail=left))
	if refused is None:
		assert rv.room_to_copy(control, str(tmp_path), (1, 6)) == (1 << 40, left if files else float('inf'))
	else:
		with pytest.raises(rv.JobFailure, match=refused):
			rv.room_to_copy(control, str(tmp_path), (1, 6))
	# with no attempt before it that ran out, none is refused; nor where the filesystem tells nothing at all, as one of FUSE with no such call does
	control.mark_committed()
	rv.room_to_copy(control, str(tmp_path), (1 << 50, 1 << 50))
	control.ran_out = (0, 0)
	monkeypatch.setattr(os, 'statvfs', lambda path: types.SimpleNamespace(f_frsize=512, f_bavail=0, f_blocks=0, f_files=0, f_favail=0))
	assert rv.room_to_copy(control, str(tmp_path), (1, 1)) == (float('inf'), float('inf'))


def test_a_full_disk_is_told_by_the_systems_and_sqlites_own_word():
	full = sqlite3.OperationalError('database or disk is full')
	full.sqlite_errorcode = sqlite3.SQLITE_FULL
	assert rv.out_of_room(full) and rv.out_of_room(OSError(errno.ENOSPC, 'x')) and rv.out_of_room(OSError(errno.EDQUOT, 'x'))
	assert not rv.out_of_room(sqlite3.OperationalError('database or disk is full')) and not rv.out_of_room(None)
