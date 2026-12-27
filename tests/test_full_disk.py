'''
A vault whose disk is full: a backup too large for it gives back at once what it had copied, and the next attempt waits by what it took (round 0.56.7).
'''
import errno
import fcntl
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time

import pytest

import reverberator as rv
from tests.harness import committed_versions, create_job, run_backup, seed_monitor, shm_held, wait_until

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
	# the sizes below fill one of 64 MiB
	if not os.path.ismount(SHM) or shutil.disk_usage(SHM).total > 64 * MIB:
		pytest.skip(f'{SHM} is not the small filesystem of a test container')
	with shm_held(alone=True), tempfile.TemporaryDirectory(dir=SHM) as folder:
		yield folder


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
def clock(monkeypatch):
	'''
	What the next batch's copies take by the clock, in seconds, put in by a test: added once, as they are waited for. Each wait for the job's locks
	and each comparison takes an hour, which is no copying.
	'''
	real, takes, passed = time.monotonic, [0], [0]
	def slow(owner, name, seconds):
		step = getattr(owner, name)
		def taking(*args, **kwargs):
			passed[0] += seconds()
			return step(*args, **kwargs)
		monkeypatch.setattr(owner, name, taking)
	def copying():
		taken, takes[0] = takes[0], 0
		return taken
	slow(rv, 'finish_copies', copying)
	slow(rv.BackupLocks, 'take', lambda: 3600)
	slow(rv, 'delta_generate_backup_entries', lambda: 3600)
	monkeypatch.setattr(time, 'monotonic', lambda: real() + passed[0])
	return takes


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


WAY_OUT = '; free some room, or leave folders out (Skip List File); a restart of reverberator tries again at once'


def test_a_first_backup_too_large_for_its_disk_gives_the_room_back_and_waits(job, clock):
	# FAILS on 0.56.6: what was copied stayed on the disk until the next attempt, 60 s to an hour later, which copied it again
	seed_monitor(job, {f'{number:03}': 'x' * 1000 for number in range(100)})
	image(job, 'a.img', 20 * MIB)
	image(job, 'b.img', 60 * MIB)
	before, control = free(job), rv.JobControl(job.job_name)
	clock[0] = 44 * 60
	why = attempt(job, control)
	assert full_disk(why) and why.endswith(WAY_OUT), why
	assert not [name for name in os.listdir(job.job_vault) if name.startswith('V')] and before - free(job) < MIB
	# 44 minutes, 400 GB at 150 MB/s: 17.6 hours
	assert 24 * 44 * 60 <= control.least_delay < 24 * 45 * 60
	clock[0] = 5 * 3600
	assert full_disk(attempt(job, control)) and control.least_delay == 86400
	# nothing is remembered of it: the next attempt is made as any is
	os.remove(os.path.join(job.monitor, 'b.img'))
	assert attempt(job, control) is None and control.least_delay == 0 and len(committed_versions(job)) == 1


def test_a_small_backup_beside_one_that_fills_the_disk_does_not_queue_behind_it(tmp_path, small, monkeypatch):
	# FAILS: the small copy waited for a permit until the large ones had filled the disk, so its job failed too, and waited 24 times as long as they had taken
	big, little = (create_job(str(tmp_path / name), name)._replace(vault=small, job_vault=os.path.join(small, name)) for name in ('big', 'little'))
	seed_monitor(little, {'a.txt': 'a'})
	run_backup(little)
	image(little, 'b.dat', 8 * MIB)
	image(big, 'a.img', 40 * MIB)
	image(big, 'b.img', 40 * MIB)
	# a large copy takes until the small backup is made; one that waited 10 s for it in vain notes that with a line more
	real, began, made = rv.copy_command, tmp_path / 'began', tmp_path / 'made'
	# a set for all jobs as small as one job's, so that a job that took its permits there would wait
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', threading.Semaphore(2))
	def command(source, dest):
		slow = ['sh', '-c', 'echo >> "$0"; for i in $(seq 100); do [ -e "$1" ] && break; sleep 0.1; done; [ -e "$1" ] || echo >> "$0"; shift; exec "$@"', str(began), str(made)] if source.endswith('.img') else []
		return slow + real(source, dest)
	monkeypatch.setattr(rv, 'copy_command', command)
	control, other, said = rv.JobControl('big', copies=2), rv.JobControl('little', copies=2), []
	thread = threading.Thread(target=lambda: said.append(attempt(big, control)))
	thread.start()
	wait_until(lambda: began.exists() and len(began.read_text().splitlines()) == 2)
	why = attempt(little, other)
	made.touch()
	thread.join(60)
	assert (why, other.least_delay, len(committed_versions(little)), len(began.read_text().splitlines())) == (None, 0, 2, 2)
	assert full_disk(said[0]) and control.least_delay > 0


def test_a_later_backup_too_large_for_its_disk_gives_the_room_back_and_is_finished_once_there_is_room(job, clock):
	# FAILS on 0.56.6 as the first backup does
	seed_monitor(job, {'old.txt': 'old', 'kept.txt': 'kept', 'd/in.txt': 'in'})
	run_backup(job)
	filler = os.path.join(job.vault, 'filler')
	with open(filler, 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, 10 * MIB)
	seed_monitor(job, {'kept.txt': 'changed', 'd/new.txt': 'new'})
	image(job, 'a.img', 20 * MIB)
	image(job, 'b.img', 40 * MIB)
	os.remove(os.path.join(job.monitor, 'old.txt'))
	before, control = free(job), rv.JobControl(job.job_name)
	clock[0] = 600
	why = attempt(job, control)
	assert full_disk(why) and why.endswith(WAY_OUT) and 4 * 3600 <= control.least_delay < 5 * 3600, why
	assert before - free(job) < MIB
	# the version before reads whole beside the tree, which keeps nothing of the batch
	v0, = committed_versions(job)
	assert {name: open(os.path.join(v0, name)).read() for name in ('old.txt', 'kept.txt', 'd/in.txt')} == {'old.txt': 'old', 'kept.txt': 'kept', 'd/in.txt': 'in'}
	tree = next(name for name in os.listdir(job.job_vault) if name.startswith('V1--'))
	assert sorted(os.listdir(os.path.join(job.job_vault, tree))) == ['d', 'kept.txt', 'old.txt']
	os.remove(filler)
	assert attempt(job, control) is None
	v0, v1 = committed_versions(job)
	assert sorted(os.listdir(v1)) == ['a.img', 'b.img', 'd', 'kept.txt'] and open(os.path.join(v1, 'kept.txt')).read() == 'changed' and open(os.path.join(v0, 'old.txt')).read() == 'old'


def test_a_full_disk_met_as_an_old_copy_is_kept_on_a_vault_with_no_hard_links_is_said_as_one(job, clock, monkeypatch):
	# FAILS on 0.56.6, and before this: the line had cp's words and no way out, and what was copied stayed
	def refused(*args, **kwargs):
		raise PermissionError(errno.EPERM, 'Operation not permitted')
	monkeypatch.setattr(os, 'link', refused)
	image(job, 'big.img', 20 * MIB)
	run_backup(job)
	image(job, 'big.img', 20 * MIB)
	with open(os.path.join(job.vault, 'filler'), 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, free(job) - 10 * MIB)
	before, control = free(job), rv.JobControl(job.job_name)
	clock[0] = 600
	why = attempt(job, control)
	assert 'by a copy, as it cannot be hard linked' in why and full_disk(why) and why.endswith(WAY_OUT) and control.least_delay and before - free(job) < MIB, why


def no_room_for_its_database():
	error = sqlite3.OperationalError('database or disk is full')
	error.sqlite_errorcode = sqlite3.SQLITE_FULL
	return error


@pytest.mark.parametrize('met', [rv.VaultScanError('a disk is out'), no_room_for_its_database(), OSError(errno.EIO, 'a disk is out')], ids=['refused', 'sqlite', 'system'])
def test_a_backup_that_could_not_give_the_room_back_is_tried_again_as_soon_as_any(job, clock, monkeypatch, met):
	# the next attempt's own scan gives it back then: a longer wait would leave the disk full that long. The line is the full disk's own
	image(job, 'a.img', 20 * MIB)
	image(job, 'b.img', 60 * MIB)
	control, scan, failed = rv.JobControl(job.job_name), rv.get_vault_info, []
	def failing(*args, **kwargs):
		if sys.exc_info()[1] is None:
			return scan(*args, **kwargs)
		failed.append(1)
		raise met
	monkeypatch.setattr(rv, 'get_vault_info', failing)
	clock[0] = 3600
	why = attempt(job, control)
	assert 'No space left on device' in why and 'a disk is out' not in why and why.endswith(WAY_OUT) and failed and control.least_delay == 0, why


def test_a_version_that_is_whole_and_had_no_room_for_its_commit_alone_is_kept_and_no_longer_wait_follows(job, clock, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'b.txt': 'b'})
	def full(*args, **kwargs):
		monkeypatch.setattr(rv.VaultManifest, 'set_rule_count', real)
		raise no_room_for_its_database()
	real = rv.VaultManifest.set_rule_count
	monkeypatch.setattr(rv.VaultManifest, 'set_rule_count', full)
	clock[0], control = 3600, rv.JobControl(job.job_name)
	assert full_disk(attempt(job, control)) and control.least_delay == 0 and len(committed_versions(job)) == 2


def test_a_disk_full_before_the_copying_began_is_not_scanned_again(job, clock, monkeypatch):
	# nothing of the batch is on it yet
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'b.txt': 'b'})
	def full(*args, **kwargs):
		raise OSError(errno.ENOSPC, 'No space left on device')
	scan, again = rv.get_vault_info, []
	def looking(*args, **kwargs):
		again.extend([1] if sys.exc_info()[1] else [])
		return scan(*args, **kwargs)
	monkeypatch.setattr(rv, 'get_backup_size_inode', full)
	monkeypatch.setattr(rv, 'get_vault_info', looking)
	control = rv.JobControl(job.job_name)
	why = attempt(job, control)
	assert why.endswith(WAY_OUT) and not again and control.least_delay == 0, why


def test_the_room_is_given_back_under_the_jobs_locks(job, clock, monkeypatch, tmp_path):
	# no restore reads the versions while the scan changes them
	os.makedirs(tmp_path / 'state', exist_ok=True)
	image(job, 'a.img', 20 * MIB)
	image(job, 'b.img', 60 * MIB)
	scan, held = rv.get_vault_info, []
	def looking(*args, **kwargs):
		if sys.exc_info()[1]:
			fd = os.open(rv.job_lock_path(job.job_name, 'backup'), os.O_RDWR | os.O_CREAT, 0o600)
			try:
				fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
				held.append(False)
			except BlockingIOError:
				held.append(True)
			finally:
				os.close(fd)
		return scan(*args, **kwargs)
	monkeypatch.setattr(rv, 'get_vault_info', looking)
	assert full_disk(attempt(job, rv.JobControl(job.job_name))) and held == [True]


def test_the_next_attempt_waits_at_least_what_the_last_one_asked(monkeypatch, poll_fast):
	# by a clock that only the waits move: when the next attempt starts, and what its record says of it
	now, began, said, set_state = [0.0], [], [], rv.JobControl.set_state
	def noting(self, state, detail='', retry_at=None, failures=0):
		if state == 'retrying':
			said.append(retry_at - time.time())
		set_state(self, state, detail, retry_at, failures)
	monkeypatch.setattr(rv.JobControl, 'set_state', noting)
	monkeypatch.setattr(time, 'monotonic', lambda: now[0])
	monkeypatch.setattr(time, 'sleep', lambda seconds: now.__setitem__(0, now[0] + seconds))
	def start_attempt(job, attempt):
		began.append(now[0])
		if attempt == 1:
			job.least_delay = 3600
		job.fail('x', permanent=attempt == 3)
		return []
	assert rv.run_job(rv.JobControl('j'), start_attempt) == 'stopped'
	# asked by that attempt alone: the next failure waits as any, a second one in a row here
	assert said == pytest.approx([3600, 120], abs=1) and [began[1] - began[0], began[2] - began[1]] == pytest.approx(said, abs=1)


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
	assert why == 'no room is left on a disk, or a quota is used up (database or disk is full)' + WAY_OUT


def test_a_backup_that_failed_for_another_reason_waits_no_longer_than_any(job, clock, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	def failing(*args, **kwargs):
		raise rv.JobFailure('copying it into the vault failed: No space left on device, says its name') from OSError(errno.EIO, 'Input/output error')
	monkeypatch.setattr(rv, 'finish_copies', failing)
	control = rv.JobControl(job.job_name)
	assert attempt(job, control).endswith('says its name') and control.least_delay == 0


def test_a_full_disk_is_told_by_the_systems_and_sqlites_own_word():
	full = sqlite3.OperationalError('database or disk is full')
	full.sqlite_errorcode = sqlite3.SQLITE_FULL
	assert rv.out_of_room(full) and rv.out_of_room(OSError(errno.ENOSPC, 'x')) and rv.out_of_room(OSError(errno.EDQUOT, 'x'))
	assert not rv.out_of_room(sqlite3.OperationalError('database or disk is full')) and not rv.out_of_room(None)
	# what TSVZ raises over the system's error, for a change list that the disk has no room to begin
	over = FileNotFoundError('Failed to create file')
	over.__context__ = OSError(errno.ENOSPC, 'x')
	assert rv.out_of_room(over) and not rv.out_of_room(FileNotFoundError('Failed to create file'))
