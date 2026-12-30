import contextlib
import errno
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.conftest import REAL_LIBC_SYNCFS, REAL_SYNC_VAULT_FILESYSTEMS
from tests.scratch_images import LoopImage, needs_f2fs, SCRATCH
from tests.harness import copy_alone, create_job, mark_unchecked_by_hand, on_folder_open, seed_monitor, tracked_manifest, run_backup, latest_version, event_entry, reads_the_file_before, vault_unit, write_rule
from tests.test_names import columns, contents, database
from tests import version_view_ground_truth as view_truth
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)
from tests.vault_oracle import check_vault, read_view, snapshot_tree


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def count_vault_reads(monkeypatch):
	reads = []
	read = rv.read_vault_record

	def counting(version_path, rel, *args):
		reads.append(rel)
		return read(version_path, rel, *args)
	monkeypatch.setattr(rv, 'read_vault_record', counting)
	return reads


@pytest.mark.unit
def test_backup_records_what_the_new_version_holds(job):
	seed_monitor(job, {'a.txt': 'hello', 'sub/b.txt': 'world'})
	v0 = run_backup(job)[0]
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.describes(v0)
	assert (manifest.folders, manifest.files) == (['sub/'], ['a.txt', 'sub/b.txt'])
	record = manifest.lookup('a.txt')
	copy = os.lstat(os.path.join(v0, 'a.txt'))
	assert (record.kind, record.size, record.mtime_ns, record.hash) == ('f', 5, copy.st_mtime_ns, rv.hash_file(os.path.join(v0, 'a.txt'), 5))
	# the commit flushed the copy before its commit point, so the record a read right after the copy makes is checked
	assert record.unchecked == 0
	manifest.close()


@pytest.mark.unit
def test_a_start_reads_each_copy_an_older_release_left_unchecked_back_once_then_only_the_monitored_side(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'hello', 'sub/b.txt': 'world'})
	run_backup(job)
	mark_unchecked_by_hand(job)
	reads = count_vault_reads(monkeypatch)
	assert len(run_backup(job)) == 1
	assert sorted(reads) == ['a.txt', 'sub/b.txt']
	reads.clear()
	assert len(run_backup(job)) == 1
	assert reads == []


@pytest.mark.unit
def test_mark_vouched_keeps_the_record_until_an_add(job):
	seed_monitor(job, {'a.txt': 'hello', 'd/b.txt': 'b'})
	run_backup(job)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		record = manifest.lookup('a.txt')
		manifest.mark_vouched('a.txt')
		manifest.mark_vouched('untracked')
		assert manifest.take_dirty_records(10) == [('a.txt', record._replace(**dict.fromkeys(rv.LOOK_HEADER)))]
		manifest.add('a.txt', dirty=True)
		assert manifest.take_dirty_records(10) == [('a.txt', None)]
	finally:
		manifest.rollback()
		manifest.close()


def recording_sync(monkeypatch, failing=False):
	'''
	rv.sync_vault_filesystems replaced by a recorder of the job vaults it is asked to sync, answering {} (no disk failed), and
	raising EIO when failing, as it does for a branch list it cannot read.
	'''
	calls = []
	def sync(job_vault, job_name):
		calls.append(job_vault)
		if failing:
			raise OSError(errno.EIO, os.strerror(errno.EIO), job_vault)
		return {}
	monkeypatch.setattr(rv, 'sync_vault_filesystems', sync)
	return calls


def warning_lines(monkeypatch):
	'''The backuper log's messages from now on: (message, whether a warning).'''
	lines = []
	real = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kw: lines.append((message, bool(kw.get('warning')))) or real(path, message, **kw))
	return lines


def unchecked_flags(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return {rel: manifest.lookup(rel).unchecked for rel in manifest.files}
	finally:
		manifest.close()


@pytest.mark.unit
def test_a_comparison_makes_no_sync_however_many_copies_it_checks(job, monkeypatch):
	# every copy a version commits was flushed before its commit through the batch's own handles: a copy read back is recorded
	# checked with no sync of the comparison's
	seed_monitor(job, {**{f'f{i}.txt': str(i) for i in range(6)}, 'sub/g.txt': 'g'})
	calls = recording_sync(monkeypatch)
	run_backup(job)
	# the commit's flush, of the copies it placed: no comparison ran
	assert calls == [job.job_vault] and set(unchecked_flags(job).values()) == {0}
	calls.clear()
	# as an older release left them
	mark_unchecked_by_hand(job)
	run_backup(job)                                   # the next start reads all seven back
	assert calls == []
	assert set(unchecked_flags(job).values()) == {0}


@pytest.mark.unit
def test_a_comparison_storing_no_checked_file_record_makes_no_sync(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	run_backup(job)
	calls = recording_sync(monkeypatch)
	run_backup(job)                                   # every row is checked: nothing is read back
	assert calls == []
	# a batch's own new copy, which its commit flushes, is recorded checked
	seed_monitor(job, {'b.txt': 'b'})
	run_backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]), touched=rv.TouchedScopes(['b.txt/'], ['b.txt']))
	# the commit's flush alone
	assert calls == [job.job_vault]
	assert unchecked_flags(job)['b.txt'] == 0


@pytest.mark.privileged
@needs_f2fs
def test_the_real_sync_succeeds_on_the_test_filesystem(monkeypatch):
	# the real binding, on a scratch image's own mount: nothing else lives there
	with LoopImage(os.path.join(SCRATCH, 'real-sync'), 64) as image:
		job = create_job(image.mount_point)
		os.makedirs(job.job_vault)
		monkeypatch.setattr(rv, 'LIBC_SYNCFS', REAL_LIBC_SYNCFS)
		with vault_unit(job.job_vault):
			assert REAL_SYNC_VAULT_FILESYSTEMS(job.job_vault, 'job') == {}
		# a job vault that is not there has no handle to sync through
		gone = os.path.join(job.job_vault, 'not there')
		with vault_unit(gone):
			with pytest.raises(FileNotFoundError):
				REAL_SYNC_VAULT_FILESYSTEMS(gone, 'job')


@pytest.mark.unit
def test_unchecked_copy_missing_its_bytes_is_copied_again(job):
	# a crash mid copy can leave the size and mtime in place over space whose bytes never reached the disk: a row an older release
	# marked unchecked is read back, and its copy is copied again
	seed_monitor(job, {'a.txt': 'hello'})
	copy = os.path.join(run_backup(job)[0], 'a.txt')
	mark_unchecked_by_hand(job, ['a.txt'])
	st = os.lstat(copy)
	with open(copy, 'r+b') as f:
		f.write(b'\0' * st.st_size)
	os.utime(copy, ns=(st.st_atime_ns, st.st_mtime_ns))
	versions = run_backup(job)
	assert len(versions) == 2
	assert open(os.path.join(versions[1], 'a.txt')).read() == 'hello'


@pytest.mark.unit
def test_content_rewritten_keeping_size_and_mtime_is_modify_without_reading_the_vault(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	run_backup(job)
	source = os.path.join(job.monitor, 'a.txt')
	st = os.lstat(source)
	open(source, 'w').write('jello')
	os.utime(source, ns=(st.st_atime_ns, st.st_mtime_ns))
	reads = count_vault_reads(monkeypatch)
	entries = OrderedDict()
	rv.delta_generate_backup_entries(entries, latest_version(job), job.monitor, paused=frozenset()).close()
	assert entries[source].event == 'modify'
	assert reads == []


@pytest.mark.unit
def test_relative_symlink_is_not_copied_again_at_each_start(job):
	seed_monitor(job, {'lib/x.txt': 'x'})
	os.symlink('lib', os.path.join(job.monitor, 'lib64'))
	run_backup(job)
	assert len(run_backup(job)) == 1


@pytest.mark.unit
def test_attribute_change_is_attrib(job):
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	source = os.path.join(job.monitor, 'a.txt')
	os.chmod(source, 0o600)
	entries = OrderedDict()
	rv.delta_generate_backup_entries(entries, latest_version(job), job.monitor, paused=frozenset()).close()
	assert entries == OrderedDict([(source, entries[source])]) and entries[source].event == 'attrib'


@pytest.mark.unit
def test_moved_folder_is_read_from_the_vault_again(job, monkeypatch):
	seed_monitor(job, {'sub/x.txt': 'x'})
	run_backup(job)
	os.rename(os.path.join(job.monitor, 'sub'), os.path.join(job.monitor, 'moved'))
	run_backup(job, OrderedDict([
		(os.path.join(job.monitor, 'moved') + '/', rv.BackupEntryValues('t', 'move', os.path.join(job.monitor, 'sub') + '/')),
	]))
	reads = count_vault_reads(monkeypatch)
	assert len(run_backup(job)) == 2
	# the folder's row the move wrote; its file keeps the checked record its copy had (L3, L9)
	assert sorted(reads) == ['moved/']


@pytest.mark.unit
def test_folder_moved_to_another_depth_needs_no_copy(job):
	# a folder moved to another depth keeps its files, whatever the depth, as the older version gets them by hard links
	seed_monitor(job, {'sub/x.txt': 'x', 'deep/er/p.txt': 'p'})
	run_backup(job)
	os.rename(os.path.join(job.monitor, 'sub'), os.path.join(job.monitor, 'deep', 'er', 'sub'))
	run_backup(job, OrderedDict([event_entry(job, 'deep/er/sub/', 'move', 'sub/')]))
	entries = OrderedDict()
	rv.delta_generate_backup_entries(entries, latest_version(job), job.monitor, paused=frozenset()).close()
	assert entries == {}
	copy = os.path.join(latest_version(job).path, 'deep', 'er', 'sub', 'x.txt')
	assert reads_the_file_before(latest_version(job).path, 'deep/er/sub/x.txt', 'sub/x.txt') and open(copy).read() == 'x'


@pytest.mark.unit
def test_manifest_for_another_version_is_listed_again_from_the_vault(job):
	# a database that names an earlier version than the newest (one that names a later one is another daemon's, and refused) is listed again from the newest version's folder
	seed_monitor(job, {'a.txt': 'hello', 'new.txt': 'n'})
	v1 = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	os.makedirs(v1)
	copy_alone(os.path.join(job.monitor, 'a.txt'), os.path.join(v1, 'a.txt'))
	tracked_manifest(job.job_vault, os.path.join(job.job_vault, 'V0--2021-01-01_00-00-00_-0800'), ['gone.txt']).close()
	entries = OrderedDict()
	manifest = rv.delta_generate_backup_entries(entries, rv.VaultEntry(1, v1, 0, 1, 1), job.monitor, paused=frozenset())
	assert {path: values.event for path, values in entries.items()} == {os.path.join(job.monitor, 'new.txt'): 'create'}
	assert manifest.describes(v1) and manifest.lookup('a.txt').kind == 'f'
	manifest.close()


@pytest.mark.unit
def test_interrupted_backup_leaves_the_manifest_on_the_previous_version(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'hello'})
	v0 = run_backup(job)[0]
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('hello again')
	real = rv.record_dirty_entries

	def stop_then_record(*args):
		rv.GREEN_LIGHT.clear()
		real(*args)
	monkeypatch.setattr(rv, 'record_dirty_entries', stop_then_record)
	_, manifest, committed = rv.do_backup(
		OrderedDict([(os.path.join(job.monitor, 'a.txt'), rv.BackupEntryValues('t', 'modify', None))]),
		job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0',
	)
	manifest.close()
	assert committed is False
	reopened = rv.VaultManifest(job.job_vault)
	assert reopened.describes(v0) and reopened.lookup('a.txt').size == len('hello')
	reopened.close()


@pytest.mark.unit
def test_unreadable_manifest_is_started_over(job):
	os.makedirs(job.job_vault)
	with open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'wb') as f:
		f.write(b'not a database' * 100)
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.files == [] and not manifest.describes(os.path.join(job.job_vault, 'V0--x'))
	manifest.close()


@pytest.mark.unit
def test_a_malformed_manifest_is_started_over(job):
	seed_monitor(job, {'a.txt': 'hello', 'sub/b.txt': 'world'})
	run_backup(job)
	path = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	size = os.path.getsize(path)
	with open(path, 'r+b') as f:
		# the pages after the first, where the rows are, are not a database's
		f.seek(4096)
		f.write(os.urandom(size - 4096))
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.files == [] and not manifest.describes(latest_version(job).path)
	manifest.close()


@pytest.mark.unit
def test_a_lock_held_past_the_timeout_keeps_the_manifest(job, monkeypatch):
	# the manifest of a cut batch holds the only copy of version n's folder times: a lock, a failing disk or a full table of
	# file handles says nothing of the file, and it stays as it is. Since round 0.56 (spec 2) its line gives no advice to remove it
	seed_monitor(job, {'a.txt': 'hello', 'sub/b.txt': 'world'})
	run_backup(job)
	before = contents(job)
	inode = os.stat(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)).st_ino
	holder = database(job)
	holder.execute('BEGIN EXCLUSIVE')
	connect = sqlite3.connect
	monkeypatch.setattr(rv.sqlite3, 'connect', lambda *args, **kwargs: connect(*args, **{**kwargs, 'timeout': 0}))
	with pytest.raises(rv.JobFailure, match='database is locked') as failure:
		rv.VaultManifest(job.job_vault)
	assert 'remove' not in failure.value.reason and failure.value.reason.endswith('; the next attempt opens it again')
	holder.rollback()
	holder.close()
	assert contents(job) == before and os.stat(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)).st_ino == inode
	reopened = rv.VaultManifest(job.job_vault)
	assert reopened.describes(latest_version(job).path) and reopened.files == ['a.txt', 'sub/b.txt']
	reopened.close()


@pytest.mark.unit
@pytest.mark.parametrize('message', ['disk I/O error', 'unable to open database file', 'database or disk is full'])
def test_an_error_of_the_operation_keeps_the_manifest(job, monkeypatch, message):
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	before = contents(job)
	connect = sqlite3.connect
	failures = []
	def failing(*args, **kwargs):
		if not failures:
			failures.append(message)
			raise sqlite3.OperationalError(message)
		return connect(*args, **kwargs)
	monkeypatch.setattr(rv.sqlite3, 'connect', failing)
	with pytest.raises(rv.JobFailure, match=message):
		rv.VaultManifest(job.job_vault)
	assert contents(job) == before
	reopened = rv.VaultManifest(job.job_vault)
	assert reopened.files == ['a.txt']
	reopened.close()


@pytest.mark.unit
def test_a_vault_whose_manifest_cannot_be_opened_says_so_first_and_what_fixes_it(job, monkeypatch):
	# every open fails: the scan stops at the layout, before any open of the manifest of the backup itself, so the reason is the scan's.
	# Since round 0.56 (spec 1.1) it gives no advice to remove the database: the next attempt reads it again
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	connect = sqlite3.connect
	def failing(*args, **kwargs):
		if rv.MANIFEST_FILE_NAME in str(args[0]):
			raise sqlite3.OperationalError('unable to open database file')
		return connect(*args, **kwargs)
	monkeypatch.setattr(rv.sqlite3, 'connect', failing)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, job.vault, 'N/A', threading.Event()),
		kwargs=dict(job=control), daemon=True)
	thread.start()
	thread.join(20)
	assert not thread.is_alive() and control.failure is not None and not control.failure.permanent
	reason = control.failure.reason
	# the error first: a status card cuts the reason at 40 characters
	assert reason[:40] == 'unable to open database file: cannot tel'
	assert reason == f'unable to open database file: cannot tell the layout of {job.job_vault}; the next attempt reads it again'


@pytest.mark.unit
def test_an_attempt_that_cannot_open_the_manifest_fails_and_the_next_one_commits(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	seed_monitor(job, {'b.txt': 'second'})
	before = contents(job)
	connect = sqlite3.connect
	failures = []
	def failing(*args, **kwargs):
		if not failures:
			failures.append(1)
			raise sqlite3.OperationalError('disk I/O error')
		return connect(*args, **kwargs)
	monkeypatch.setattr(rv.sqlite3, 'connect', failing)
	with pytest.raises(rv.JobFailure):
		run_backup(job)
	assert contents(job) == before
	run_backup(job)
	reopened = rv.VaultManifest(job.job_vault)
	assert reopened.files == ['a.txt', 'b.txt'] and reopened.describes(latest_version(job).path)
	reopened.close()


def first_attempt(job, monkeypatch):
	'''
	The job's backuper run under the daemon's supervisor, run_job(), until its first attempt ends: the second attempt stops the job, so
	run_job() returns at once after the first one's FAILED line. The first attempt's failure as the backuper left it, None when it failed
	nothing.
	'''
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	to_process, lock, flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	failures = []
	def start_attempt(control, attempt):
		if attempt > 1:
			raise rv.JobFailure('stopped by the test', permanent=True)
		def backuper():
			rv.backuper(job.job_name, to_process, lock, job.monitor, job.vault, 'N/A', flag, keep_n_versions=0, job=control)
			failures.append(control.failure)
		thread = threading.Thread(target=backuper, name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	result = []
	supervisor = threading.Thread(target=lambda: result.append(rv.run_job(rv.JobControl(job.job_name), start_attempt)), daemon=True)
	supervisor.start()
	supervisor.join(30)
	if supervisor.is_alive():
		# an attempt that failed nothing backs up and waits for events: stopped here, so the test fails on its asserts, not by hanging
		rv.GREEN_LIGHT.clear()
		supervisor.join(10)
		rv.GREEN_LIGHT.set()
	assert not supervisor.is_alive()
	return failures[0] if failures else None


@pytest.mark.unit
@pytest.mark.parametrize('case', ['journal', 'reopen', 'reopen sqlite'])
def test_an_oserror_at_the_database_open_fails_the_attempt_with_its_line(job, monkeypatch, capsys, case):
	# FAILS: 89a136d catches only sqlite3 errors of the first open, so an OSError of the journal's touch, of the re-open's folder flush, or a
	# sqlite3 error of the re-open after "Discarding unreadable manifest", reaches the backuper's generic handler: a Traceback, then FAILED:
	# FileNotFoundError, OSError or OperationalError (spec 2). Case journal: the journal's name a link into a missing folder, as a pool's
	# cached name of a journal on a disk out of its list answers (probed on 68ffb80). Case reopen: a file that is no database, discarded, and
	# a stand-in failing the folder flush of the open made again. Case reopen sqlite: the same file, and the open made again meeting a lock
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	path = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	reached = []
	if case == 'journal':
		os.remove(path + '-journal')
		os.symlink(os.path.join(job.root, 'missing', 'journal'), path + '-journal')
	else:
		with open(path, 'wb') as f:
			f.write(b'not a database' * 100)
	if case == 'reopen':
		flush = rv.fsync_vault_folder
		def failing_flush(folder, *args, **kwargs):
			# the open made again: the file that is no database removed, and an empty one or none in its place
			if not reached and folder == job.job_vault and not (os.path.exists(path) and os.path.getsize(path)):
				reached.append(folder)
				raise OSError(errno.EIO, os.strerror(errno.EIO), folder)
			return flush(folder, *args, **kwargs)
		monkeypatch.setattr(rv, 'fsync_vault_folder', failing_flush)
	elif case == 'reopen sqlite':
		connect = sqlite3.connect
		def locked(*args, **kwargs):
			# the open made again, after the file that is no database was removed: the layout check's read opens it by its URI
			if not reached and args and args[0] == path and not os.path.lexists(path):
				reached.append(args[0])
				raise sqlite3.OperationalError('database is locked')
			return connect(*args, **kwargs)
		monkeypatch.setattr(rv.sqlite3, 'connect', locked)
	failure = first_attempt(job, monkeypatch)
	out = capsys.readouterr()
	text = out.out + out.err
	assert failure is not None and not failure.permanent, text
	assert 'Traceback' not in text, text
	assert failure.reason.endswith(f'cannot open the vault database {path}; the next attempt opens it again'), failure.reason
	if case == 'journal':
		assert f"No such file or directory: '{path}-journal'" in failure.reason
	else:
		assert reached and ('Discarding unreadable manifest' in text)
		assert failure.reason.startswith(f'[Errno {errno.EIO}]' if case == 'reopen' else 'database is locked: ')
	# the JobFailure's own line, then the job's FAILED line with its reason
	assert f'Job failed: {failure.reason}' in text
	failed = [line for line in text.splitlines() if f'reverberator job {job.job_name} FAILED: ' in line]
	assert len(failed) == 1 and failure.reason in failed[0] and 'remove' not in failed[0], failed


# --- a job vault whose real path is too long for SQLite (round 0.55.9, spec section 6) ---
# SQLite 3.46.1 opens a database whose real path, links followed, is at most 504 bytes: a job vault of at most 474, as the
# database's name and its slash take 30 more

def name_of(length, char):
	'''A name of length bytes in char, filled out with x where char's bytes do not divide it.'''
	width = len(char.encode())
	return char * (length // width) + 'x' * (length % width)


def folder_of(base, length, char='v'):
	'''A folder, made, under base's real path, whose path is length bytes, in names of up to 201 bytes of char.'''
	path = os.path.realpath(base)
	room = length - len(os.fsencode(path))
	while room > 202:
		path = os.path.join(path, name_of(200, char))
		room -= 201
	path = os.path.join(path, name_of(room - 1, char))
	os.makedirs(path, exist_ok=True)
	assert len(os.fsencode(path)) == length
	return path


def vault_for(job, base, length, char='v'):
	'''A Vault Path, made under base, at which the job's vault has a real path of length bytes.'''
	return folder_of(base, length - len(os.fsencode(os.sep + job.job_name)), char)


def at(job, vault):
	'''job with its Vault Path at vault.'''
	return job._replace(vault=vault, job_vault=os.path.join(vault, job.job_name))


def vaults_named(job, base):
	'''
	A function of width: job with its Vault Path a folder whose name is width v's, in a folder made under base where a width of 100 makes the
	job vault's real path 474 bytes, so renaming that folder moves the job vault to another length.
	'''
	above = folder_of(base, 474 - len(os.fsencode(os.sep + job.job_name)) - 101)
	return lambda width: at(job, os.path.join(above, 'v' * width))


def too_long(job_vault, n, error):
	'''The reason both doors of the vault database give for a job vault whose real path is job_vault, its database n bytes, as the open failed with error.'''
	database = os.path.join(job_vault, rv.MANIFEST_FILE_NAME)
	assert len(os.fsencode(database)) == n
	return (f"the job vault's path is too long for SQLite: the vault database {database} is {n} bytes, past the 504 SQLite opens ({error}); it "
		f"opens once the job vault's real path is at least {n - 504} bytes shorter (a link to the vault does not shorten it, as SQLite follows "
		"links: move the vault, or rename a folder above it, then point the job's Vault Path at its new place and restart reverberator)")


@pytest.mark.unit
def test_a_fresh_job_vault_past_474_bytes_names_the_sqlite_limit(job, tmp_path):
	# FAILS: the reason is SQLite's words and "cannot open the vault database ... (if it stays, remove that file: ...)", a file never made. A
	# fresh job vault whose real path is 475 bytes: the reason names the limit and the byte to take off, not permanent, with no "remove"; the
	# Vault Path's own folder renamed a byte shorter and the Vault Path pointed there, the next attempt commits V0 (the way out the line names, run)
	seed_monitor(job, {'a.txt': 'hello'})
	named = vaults_named(job, tmp_path)
	far = named(101)
	os.mkdir(far.vault)
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(far)
	assert failed.value.reason == too_long(far.job_vault, 505, 'unable to open database file')
	assert not failed.value.permanent and 'remove' not in failed.value.reason
	# no database was made, so history and restore read none, and print nothing of it
	assert not os.path.lexists(os.path.join(far.job_vault, rv.MANIFEST_FILE_NAME))
	assert rv.read_command_layout(far.job_vault) == (None, False)
	near = named(100)
	os.rename(far.vault, near.vault)
	assert len(os.fsencode(near.job_vault)) == 474
	versions = run_backup(near)
	assert len(versions) == 1
	with open(os.path.join(versions[0], 'a.txt')) as f:
		assert f.read() == 'hello'


@pytest.mark.unit
@pytest.mark.parametrize('char', ['v', 'é', '漢'])
def test_a_job_vault_of_474_bytes_commits(job, tmp_path, char):
	# pin: a job vault whose real path is 474 bytes, in ASCII or in characters of two or three bytes, its database 504, opens: V0 commits, and
	# V1 after it, the database opened again
	seed_monitor(job, {'a.txt': 'hello'})
	edge = at(job, vault_for(job, tmp_path, 474, char))
	assert len(os.fsencode(os.path.join(edge.job_vault, rv.MANIFEST_FILE_NAME))) == 504
	assert len(run_backup(edge)) == 1
	seed_monitor(job, {'b.txt': 'world'})
	assert len(run_backup(edge)) == 2


@pytest.mark.unit
@pytest.mark.parametrize('char', ['é', '漢'])
def test_a_job_vault_of_475_bytes_in_multibyte_characters_names_the_limit(job, tmp_path, char):
	# FAILS: the old line. A job vault whose real path is 475 bytes in characters of two or three bytes, far fewer than 475 characters: the
	# count is of bytes, as SQLite's is
	seed_monitor(job, {'a.txt': 'hello'})
	far = at(job, vault_for(job, tmp_path, 475, char))
	assert len(far.job_vault) < 400
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(far)
	assert failed.value.reason == too_long(far.job_vault, 505, 'unable to open database file') and not failed.value.permanent


@pytest.mark.unit
def test_a_vault_moved_past_the_limit_fails_the_scan_naming_it(job, tmp_path, monkeypatch, capsys):
	# FAILS: the scan's reason is SQLite's words and "cannot tell the layout of ... (if it stays, remove <database>: ...)", advice that
	# discards the database, and a cut backup's folder times, for nothing. V0 and V1 in a job vault of 375 bytes; the Vault Path's own folder
	# renamed so the job vault is 480 bytes, and the Vault Path pointed there: the daemon's attempt fails at its scan with the line (510 bytes, 6
	# to take off; SQLite's words as the scan's connect gives them), get_vault_info() raises the same, and so does do_backup(), which opens the
	# database first; the database keeps its inode and bytes. The scan's own connect (file:...?mode=rw) reads the vault at 474 bytes and names
	# the limit at 475 (505 bytes); renamed back, the Vault Path too, V2 commits and the oracle reads every version
	named = vaults_named(job, tmp_path)
	short = named(1)
	os.mkdir(short.vault)
	contents_of = ['one', 'second', 'third!!']
	for content in contents_of[:2]:
		seed_monitor(job, {'a.txt': content})
		run_backup(short)
	database = os.path.join(short.job_vault, rv.MANIFEST_FILE_NAME)
	def held(path):
		with open(path, 'rb') as f:
			return os.fstat(f.fileno()).st_ino, f.read()
	before = held(database)
	far = named(106)
	os.rename(short.vault, far.vault)
	reason = too_long(far.job_vault, 510, 'unable to open database file')
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, far.vault, 'N/A', threading.Event()),
		kwargs=dict(job=control), daemon=True)
	thread.start()
	thread.join(20)
	assert not thread.is_alive() and control.failure is not None and not control.failure.permanent
	assert control.failure.reason == reason
	capsys.readouterr()
	with pytest.raises(rv.VaultScanError) as scanned:
		rv.get_vault_info(far.job_vault)
	assert scanned.value.reason == reason and not scanned.value.permanent
	out = capsys.readouterr()
	assert f'Cannot read the vault, nothing in it is removed: {reason}' in out.out + out.err
	# the oracle's own look before a batch opens the database too, and fails at this path: do_backup() is called past it
	with monkeypatch.context() as patch:
		patch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(far)
	assert failed.value.reason == reason and not failed.value.permanent
	assert held(os.path.join(far.job_vault, rv.MANIFEST_FILE_NAME)) == before
	# the scan's own boundary
	edge = named(100)
	os.rename(far.vault, edge.vault)
	assert len(os.fsencode(edge.job_vault)) == 474
	assert len(rv.get_vault_info(edge.job_vault).vault_info_dict) == 2
	past = named(101)
	os.rename(edge.vault, past.vault)
	with pytest.raises(rv.VaultScanError) as scanned:
		rv.get_vault_info(past.job_vault)
	assert scanned.value.reason == too_long(past.job_vault, 505, 'unable to open database file')
	os.rename(past.vault, short.vault)
	seed_monitor(job, {'a.txt': contents_of[2]})
	versions = run_backup(short)
	assert len(versions) == 3
	assert [read_view(short.job_vault, os.path.basename(version))['a.txt'].data for version in versions] == [
		hashlib.sha256(content.encode()).hexdigest() for content in contents_of]


@pytest.mark.unit
def test_a_vault_path_through_a_link_names_the_real_path(job, tmp_path):
	# FAILS: the old line. The Vault Path a short link to a folder in which the job vault's real path is 480 bytes: SQLite follows the link,
	# so the line names the real path and its 510 bytes, though the path through the link is far within the limit
	seed_monitor(job, {'a.txt': 'hello'})
	real = vault_for(job, tmp_path, 480)
	link = os.path.join(tmp_path, 'L')
	os.symlink(real, link)
	linked = at(job, link)
	assert len(os.fsencode(os.path.join(linked.job_vault, rv.MANIFEST_FILE_NAME))) < 300
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(linked)
	assert failed.value.reason == too_long(os.path.join(real, job.job_name), 510, 'unable to open database file')


# --- schema 3: the keys design R reads, and the entries table with or without 0.54's copy_version ---

@pytest.mark.unit
def test_the_new_keys_roll_back_with_the_transaction(job):
	os.makedirs(job.job_vault)
	manifest = rv.VaultManifest(job.job_vault)
	nothing = (None, None)
	keys = lambda: (manifest.layout(), manifest.previous_list())
	assert keys() == nothing
	manifest.begin()
	manifest.set_layout('r')
	manifest.set_previous_list('old.list', 'new.list')
	whole = ('r', {'from': 'old.list', 'to': 'new.list'})
	assert keys() == whole
	manifest.rollback()
	assert keys() == nothing
	manifest.begin()
	manifest.set_layout('r')
	manifest.set_previous_list('old.list', 'new.list')
	manifest.commit()
	manifest.close()
	manifest = rv.VaultManifest(job.job_vault)
	assert keys() == whole
	manifest.close()
	conn = database(job)
	assert json.loads(dict(conn.execute('SELECT * FROM meta'))['previous_list']) == {'from': 'old.list', 'to': 'new.list'}
	conn.close()


@pytest.mark.unit
@pytest.mark.parametrize('schema', [rv.VaultManifest.SCHEMA, '2'], ids=['schema 3 cut before its table', 'another schema with no table'])
def test_a_database_with_no_entries_table_gets_it_at_the_next_open(job, schema):
	# pin: the open's start-over runs statement by statement with no transaction (DROP TABLE, the schema's INSERT, then CREATE TABLE), so a
	# kill after the INSERT leaves the current schema and no entries table, and only the CREATE after the mismatch branch repairs it at the
	# next open. A database holding only its meta table, with the current schema or another: the open makes the table, with the columns of
	# SCHEMA_1_COLUMNS and no row, records the current schema, and the manifest counts nothing
	os.makedirs(job.job_vault)
	conn = database(job)
	conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID')
	conn.execute("INSERT INTO meta VALUES ('schema', ?)", (schema,))
	conn.close()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.counts() == (0, 0)
	finally:
		manifest.close()
	assert columns(job) == [column.split()[0] for column in rv.VaultManifest.SCHEMA_1_COLUMNS.split(', ')]
	assert dict(contents(job)[1]) == {'schema': rv.VaultManifest.SCHEMA}


@pytest.mark.unit
@pytest.mark.parametrize('copy_version', [True, False], ids=['with copy_version', 'without copy_version'])
def test_databases_with_and_without_copy_version_both_back_up_and_read(job, tmp_path, capsys, copy_version):
	# pin: the column is unread and unwritten on 68ffb80 too. T8: a database 0.55.9 made has 0.54's copy_version column and one round 0.56
	# makes has not (spec 1.2); every statement names its columns, so each release backs up on the other's and history and restore read it.
	# The entries table is made again by SQL in the shape asked, its rows kept, after V0; then a batch, history and restore
	seed_monitor(job, {'a.txt': 'a0', 'd/b.txt': 'b'})
	run_backup(job)
	names = ', '.join(column.split()[0] for column in ENTRIES_0_56_2.split(', '))
	conn = database(job)
	try:
		conn.execute('BEGIN')
		conn.execute('ALTER TABLE entries RENAME TO entries_before')
		conn.execute(f"CREATE TABLE entries({ENTRIES_0_56_2}{', copy_version INTEGER' if copy_version else ''}) WITHOUT ROWID")
		conn.execute(f'INSERT INTO entries({names}) SELECT {names} FROM entries_before')
		conn.execute('DROP TABLE entries_before')
		conn.execute('COMMIT')
	finally:
		conn.close()
	shape = columns(job)
	assert ('copy_version' in shape) == copy_version
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('a1')
	run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	# neither release made these: the open adds them
	shape += ['room', *rv.LOOK_HEADER]
	assert columns(job) == shape
	rows, _ = contents(job)
	assert {row[0] for row in rows} == {'a.txt', 'd/', 'd/b.txt'}
	write_rule(job)
	capsys.readouterr()
	code = rv.run_command(['history', os.path.join(job.monitor, 'a.txt'), '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')])
	out = capsys.readouterr()
	assert (code, out.err) == (0, '')
	assert [re.sub(r'  [^ ].*?  ', '  <time>  ', line, count=1) for line in out.out.split('\n')[1:]] == [
		f'V1  <time>  modified  {rv.show_size(2)}', f'V0  <time>  oldest kept copy  {rv.show_size(2)}', '']
	target = tmp_path / 'out'
	target.mkdir()
	code = rv.run_command(['restore', os.path.join(job.monitor, 'a.txt'), str(target), '--version', '0', '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')])
	out = capsys.readouterr()
	assert (code, out.err) == (0, '')
	with open(target / 'a.txt', encoding='utf-8') as f:
		assert f.read() == 'a0'
	assert columns(job) == shape


def manifest_of_rows(job, rows):
	'''A manifest holding rows {path: record}, a path ending with / being a folder, a record of None unverified.'''
	os.makedirs(job.job_vault, exist_ok=True)
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	for rel in rows:
		manifest.add(rel)
	manifest.set_records(rows.items())
	manifest.commit()
	return manifest


def file_row(size):
	return rv.ManifestRecord('f', size, 1, 0o100644, 0, 0, 'h', None, 0)


LINK_ROW = rv.ManifestRecord('l', None, None, 0o120777, 0, 0, None, 'to', 0)
FOLDER_ROW = rv.ManifestRecord('d', None, 1, 0o40755, 0, 0, None, None, 0)
FOLDER_BYTES = 4096


@pytest.mark.unit
def test_totals_counts_files_and_folders(job):
	manifest = manifest_of_rows(job, {'a.txt': file_row(5), 'd/': FOLDER_ROW, 'd/b.txt': file_row(7), 'd/l': LINK_ROW, 'd/e/': FOLDER_ROW})
	# a link has no bytes and one inode, as sizes_by_newest_holder counts it
	assert manifest.totals() == (5 + 7 + 2 * FOLDER_BYTES, 5)
	big = 3 << 60
	manifest.begin()
	manifest.set_records([('a.txt', file_row(big))])
	manifest.commit()
	# exact, where a float sum would round
	assert manifest.totals() == (big + 7 + 2 * FOLDER_BYTES, 5)
	manifest.close()


@pytest.mark.unit
def test_totals_of_no_rows_is_zero_and_an_unverified_row_is_an_inode_of_no_bytes(job):
	manifest = manifest_of_rows(job, {})
	assert manifest.totals() == (0, 0)
	assert manifest.size_under('d/') == (0, 0)
	manifest.begin()
	manifest.add('a.txt')
	manifest.commit()
	assert manifest.totals() == (0, 1)
	manifest.close()


@pytest.mark.unit
def test_size_under_counts_only_below_the_folder(job):
	escape = rv.NAME_ESCAPE
	manifest = manifest_of_rows(job, {
		# a name sorting between d and d/, one beside it sharing its prefix, and one above it
		'd-': file_row(1000), 'de/': FOLDER_ROW, 'de/x': file_row(2000), 'top': file_row(4000), 'c/': FOLDER_ROW,
		'd/': FOLDER_ROW, 'd/a': file_row(3), 'd/s/': FOLDER_ROW, 'd/s/b': file_row(4), 'd/l': LINK_ROW,
		'd/' + escape + '\udcff': file_row(8),
	})
	assert manifest.size_under('d/') == (3 + 4 + 8 + FOLDER_BYTES, 5)
	assert manifest.size_under('d') == manifest.size_under('d/')
	assert manifest.size_under('d/s/') == (4, 1)
	assert manifest.size_under('none/') == (0, 0)
	manifest.close()


@pytest.mark.unit
def test_size_under_finds_a_name_that_is_not_utf8(job):
	manifest = manifest_of_rows(job, {'b\udcff/': FOLDER_ROW, 'b\udcff/x': file_row(6)})
	assert manifest.size_under('b\udcff/') == (6, 1)
	manifest.close()


# --- round 0.56.3 (spec D9): the room of a large file's copy ---

MIB = 1 << 20
# the entries table as 0.56.2 makes it
ENTRIES_0_56_2 = ('path TEXT PRIMARY KEY, kind TEXT, size INTEGER, mtime_ns INTEGER, mode INTEGER, uid INTEGER, gid INTEGER, hash TEXT, '
	'link TEXT, unchecked INTEGER, dirty INTEGER NOT NULL DEFAULT 0')


def rooms(manifest):
	'''{stored path: room} of every row, None where it has none.'''
	return dict(manifest.conn.execute('SELECT path, room FROM entries'))


@pytest.mark.unit
@pytest.mark.parametrize('copy_version', [True, False], ids=['with copy_version', 'without copy_version'])
def test_a_database_without_the_room_column_gets_it_at_its_next_open(job, copy_version):
	# FAILS: no column room. A database 0.56.2 wrote, with 0.54's copy_version column too where an older release made it: the open adds the
	# column last, NULL in every row, and changes nothing else, the schema's number among it; the open after that finds it
	os.makedirs(job.job_vault)
	shape = ENTRIES_0_56_2 + (', copy_version INTEGER' if copy_version else '')
	names = [column.split()[0] for column in shape.split(', ')]
	held = [('a.img', 'f', 64 * MIB, 5, 0o100644, 0, 0, 'h', None, 0, 0), ('d/', 'd', None, 6, 0o40755, 0, 0, None, None, 0, 0),
		('d/new', None, None, None, None, None, None, None, None, None, 1)]
	conn = database(job)
	conn.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID')
	conn.executemany('INSERT INTO meta VALUES (?, ?)', [('schema', '3'), ('version', 'V3--2021-01-01_00-00-00_-0800')])
	conn.execute(f'CREATE TABLE entries({shape}) WITHOUT ROWID')
	conn.executemany(f"INSERT INTO entries({', '.join(names[:11])}) VALUES ({', '.join('?' * 11)})", held)
	conn.close()
	rows, meta = contents(job)
	for _ in range(2):
		manifest = rv.VaultManifest(job.job_vault)
		try:
			assert manifest.recorded_version() == 'V3--2021-01-01_00-00-00_-0800'
			assert manifest.totals() == (64 * MIB + FOLDER_BYTES, 3)
		finally:
			manifest.close()
		assert columns(job) == names + ['room', *rv.LOOK_HEADER]
		assert contents(job) == ([row + (None,) * (1 + len(rv.LOOK_HEADER)) for row in rows], meta)


@pytest.mark.unit
def test_totals_and_size_under_count_a_rows_room(job):
	# FAILS: no column room. A row's room in place of its length in both sums, and its length alone with lengths, as 0.56.2 names a list. A move
	# carries the room with the row, whose copy keeps its inode; a row this backup wrote loses it with its record when a move leaves the row
	# unverified, and so does one written anew
	manifest = manifest_of_rows(job, {'top.img': file_row(4 * MIB), 'd/': FOLDER_ROW, 'd/a.img': file_row(64 * MIB), 'd/b.img': file_row(2 * MIB), 'd/c': file_row(7)})
	manifest.conn.execute("UPDATE entries SET room = CASE path WHEN 'd/a.img' THEN 4096 WHEN 'top.img' THEN 0 END")
	assert manifest.totals() == (0 + FOLDER_BYTES + 4096 + 2 * MIB + 7, 5)
	assert manifest.totals(lengths=True) == (4 * MIB + FOLDER_BYTES + 64 * MIB + 2 * MIB + 7, 5)
	assert manifest.size_under('d/') == (4096 + 2 * MIB + 7, 3)
	manifest.begin()
	manifest.move_tree('d/', 'e/')
	assert rooms(manifest) == {'top.img': 0, 'e/': None, 'e/a.img': 4096, 'e/b.img': None, 'e/c': None}
	manifest.conn.execute("UPDATE entries SET dirty = 1 WHERE path = 'e/a.img'")
	manifest.move_tree('e/', 'g/')
	assert manifest.lookup('g/a.img').kind is None and rooms(manifest)['g/a.img'] is None
	manifest.move_file('top.img', 'moved.img')
	assert rooms(manifest)['moved.img'] == 0
	manifest.add('moved.img', dirty=True)
	assert rooms(manifest)['moved.img'] is None
	manifest.rollback()
	manifest.close()



@pytest.mark.unit
def test_a_row_with_no_record_that_kept_its_room_counts_once(job):
	# FAILS: totals() counts the room beside tree_totals()'s look, so the copy counts twice. 0.56.2's UNVERIFIED (spelled out here) names no
	# room, so a row it empties keeps the one this release stored: the sums of the rows count it as no bytes, as any row with no record, and
	# tree_totals() looks at its copy
	tree = os.path.join(job.job_vault, 'V0--2021-01-01_00-00-00_-0800')
	os.makedirs(os.path.join(tree, 'd'))
	with open(os.path.join(tree, 'd', 'a.img'), 'wb') as f:
		f.truncate(64 * MIB)
		f.write(os.urandom(MIB))
	manifest = manifest_of_rows(job, {'d/': FOLDER_ROW, 'd/a.img': file_row(64 * MIB)})
	manifest.conn.execute("UPDATE entries SET room = 4096 WHERE path = 'd/a.img'")
	manifest.conn.execute("UPDATE entries SET kind = NULL, size = NULL, mtime_ns = NULL, mode = NULL, uid = NULL, gid = NULL, hash = NULL, link = NULL, "
		"unchecked = NULL, dirty = 0 WHERE path = 'd/a.img'")
	assert manifest.totals() == (FOLDER_BYTES, 2) and manifest.size_under('d/') == (0, 1)
	assert rv.tree_totals(manifest, tree) == (FOLDER_BYTES + rv.vault_room(os.lstat(os.path.join(tree, 'd', 'a.img'))), 2)
	manifest.close()


@pytest.mark.unit
def test_a_look_at_rooms_takes_only_the_copy_its_row_describes(job):
	# FAILS: look_at_rooms() writes the rooms and returns nothing. Of the rows under the folder asked for: a copy of its row's length and mtime
	# gets a pair to store and what its room takes off the sum of the rows; a copy of another mtime or length, a link or nothing in its place,
	# a file shorter than 1 MiB and a row with a room already keep what they have. The look writes nothing: store_rooms() does, in the
	# caller's transaction
	tree = os.path.join(job.job_vault, 'V0--2021-01-01_00-00-00_-0800')
	os.makedirs(os.path.join(tree, 'd\udcff'))
	records, names = {'d\udcff/': FOLDER_ROW}, ('right', 'moved_mtime', 'cut', 'link', 'gone', 'short', 'looked')
	for name in ('d\udcff/' + name for name in names):
		path = os.path.join(tree, name)
		with open(path, 'wb') as f:
			f.truncate(MIB - 1 if name.endswith('short') else 2 * MIB)
		st = os.lstat(path)
		records[name] = file_row(st.st_size)._replace(mtime_ns=st.st_mtime_ns)
	with open(os.path.join(tree, 'above'), 'wb') as f:
		f.truncate(2 * MIB)
	records['above'] = file_row(2 * MIB)._replace(mtime_ns=os.lstat(os.path.join(tree, 'above')).st_mtime_ns)
	folder = os.path.join(tree, 'd\udcff')
	os.utime(os.path.join(folder, 'moved_mtime'), ns=(1, 1))
	st = os.lstat(os.path.join(folder, 'cut'))
	os.truncate(os.path.join(folder, 'cut'), 3 * MIB)
	os.utime(os.path.join(folder, 'cut'), ns=(st.st_atime_ns, st.st_mtime_ns))
	os.remove(os.path.join(folder, 'gone'))
	os.remove(os.path.join(folder, 'link'))
	os.symlink('right', os.path.join(folder, 'link'))
	manifest = manifest_of_rows(job, records)
	manifest.conn.execute('UPDATE entries SET room = 5 WHERE path = ?', (rv.storable_name('d\udcff/looked'),))
	def held():
		return {rv.stored_name(path).rpartition('/')[2]: room for path, room in rooms(manifest).items() if not path.endswith('/')}
	unlooked = {**dict.fromkeys(names), 'looked': 5, 'above': None}
	found, spared = manifest.look_at_rooms(tree, 'd\udcff')
	assert found == [(0, rv.storable_name('d\udcff/right'))] and spared == 2 * MIB and held() == unlooked
	manifest.begin()
	manifest.store_rooms(found)
	assert held() == {**unlooked, 'right': 0}
	manifest.rollback()
	assert held() == unlooked
	found, spared = manifest.look_at_rooms(tree)
	assert sorted(path for room, path in found) == ['above', rv.storable_name('d\udcff/right')] and spared == 4 * MIB
	manifest.begin()
	manifest.store_rooms(found)
	manifest.commit()
	assert held() == {**unlooked, 'right': 0, 'above': 0}
	manifest.close()


@pytest.mark.unit
def test_synchronous_stays_full(job):
	# the manifest's commit is the commit point of a version
	os.makedirs(job.job_vault)
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.conn.execute('PRAGMA synchronous').fetchone()[0] >= 2
	manifest.close()


# --- round 0.56.4 (spec E3): the vault database listed anew in little free space ---

class Cut(BaseException):
	'''A kill at this point of an attempt: nothing after it runs.'''


def recorded_100_000(job):
	'''The rels of 100,000 files, 200 a folder, and a committed manifest holding each with its record: a database of 10.8 MB.'''
	rels = [f'top{i // 200 % 20:02d}/project-{i // 200:03d}/component-{i // 10:06d}/some-file-name-{i:07d}.txt' for i in range(100_000)]
	return rels, manifest_of_rows(job, dict.fromkeys(rels, file_row(100)._replace(hash='a' * 16)))


@pytest.mark.unit
def test_a_listing_anew_takes_a_small_journal(job, monkeypatch):
	# FAILS: 10.4 MiB in one commit. What the vault's disk must have free for a listing anew is its journal, which only grows until its commit, so its
	# size is read right before each: the emptying's (its free pages' list, where nothing is wiped) and the listing's (pages free since a commit
	# before are used again uncopied). 64 KiB: about twice the 29,240 bytes measured (SQLite 3.46.1). The tree's walk is a stand-in
	rels, manifest = recorded_100_000(job)
	sizes, walked = [], []
	real_commit = rv.VaultManifest.commit
	def commit(self, *args):
		sizes.append(os.path.getsize(self.path + '-journal'))
		real_commit(self, *args)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	monkeypatch.setattr(rv, 'iter_tree_entries', lambda top, errors, **kwargs: walked.append(top) or ((os.path.join(top, rel), rel, False) for rel in rels))
	version = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	manifest.begin()
	manifest.rebuild(version)
	manifest.commit()
	assert walked == [version] and manifest.describes(version) and manifest.counts() == (100_000, 0)
	manifest.close()
	assert max(sizes) < 64 * 1024, sizes


@pytest.mark.unit
def test_a_large_delete_wipes_no_freed_page(job):
	# FAILS on a SQLite built with SECURE_DELETE, as Debian's is: the pragma answers 1 and the delete writes 1,607,724 bytes. The rows of 5,000 files
	# of one run of folders out of 100,000, deleted and committed: 915,020 bytes with no freed page wiped (FAST, which the pragma answers as 2), the same to the byte in five runs each way
	# (SQLite 3.46.1), as what the thread writes is the journal and the database alone. The bound is between the two
	rels, manifest = recorded_100_000(job)
	def written():
		with open('/proc/thread-self/io') as f:
			return int(next(line for line in f if line.startswith('wchar:')).split()[1])
	before = written()
	manifest.begin()
	for rel in rels[40_000:45_000]:
		manifest.discard(rel)
	manifest.commit()
	wrote, wipes = written() - before, manifest.conn.execute('PRAGMA secure_delete').fetchone()[0]
	assert manifest.counts() == (95_000, 0)
	manifest.close()
	assert wipes == 2 and wrote < 1_250_000, (wipes, wrote)


@pytest.mark.unit
@pytest.mark.parametrize('how', ['a_comparison', 'a_roll_forward'])
def test_a_kill_between_the_emptying_and_the_listing_costs_nothing(job, root_records, monkeypatch, how):  # Review Focus 5
	# FAILS: the database holds V0's rows and names V0 after the kill, as the emptying was rolled back with the listing. V0 and V1 with the vault
	# database of V0 put back, which the attempt lists anew: from V1, or [a_roll_forward] from the tree of a V2 cut before its commit. Killed as the
	# listing begins, the database holds no row and names V0 marked as being listed anew, a name no folder has (on a draft of round 0.56.4 none, so the scan's
	# refusals on a pool had nothing to read), and every version reads as before; the next attempt makes no version of it, or finishes V2
	# (current_version says that V2 is a cut backup's), with a record in every row. The commands read V0, the mark left off
	seed_monitor(job, {'a/x.txt': 'x0', 'b/y.txt': 'y0'})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job)
	path = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	with open(path, 'rb') as f:
		of_v0 = f.read()
	seed_monitor(job, {'a/x.txt': 'changed in 1'})
	expected[1] = snapshot_tree(job.monitor)
	versions = run_backup(job)
	def cut(*args, **kwargs):
		raise Cut()
	if how == 'a_roll_forward':
		seed_monitor(job, {'b/y.txt': 'changed in 2'})
		with monkeypatch.context() as patched, pytest.raises(Cut):
			patched.setattr(rv, 'prepare_change_list', cut)
			run_backup(job)
	with open(path, 'wb') as f:
		f.write(of_v0)
	listed = []
	real_rebuild = rv.VaultManifest.rebuild
	def rebuild(self, version_path, tree_path=None, tell=None):
		listed.append(version_path)
		# in the listing alone, as the scan walks folders by the same function
		patched.setattr(rv, 'iter_tree_entries', cut)
		real_rebuild(self, version_path, tree_path, tell)
	with monkeypatch.context() as patched, pytest.raises(Cut):
		patched.setattr(rv.VaultManifest, 'rebuild', rebuild)
		run_backup(job)
	rows, meta = contents(job)
	assert listed == versions[-1:]
	v0 = os.path.basename(versions[0])
	assert rows == [] and dict(meta)['version'] == f'{v0} (being listed anew)'
	assert rv.read_command_version(job.job_vault) == v0
	# the rows are none, so no folder is described, V0's own among them (as after a V1 removed by hand)
	with contextlib.closing(rv.VaultManifest(job.job_vault)) as opened:
		assert opened.recorded_version() == v0 and not opened.describes(versions[0])
	assert check_vault(job.job_vault, expected, set(), unfinished_tree=how == 'a_roll_forward') == []
	if how == 'a_roll_forward':
		expected[2] = snapshot_tree(job.monitor)
	assert len(run_backup(job)) == len(expected)
	assert check_vault(job.job_vault, expected, set()) == []
	assert sorted((row[0], row[1]) for row in contents(job)[0]) == [('a/', 'd'), ('a/x.txt', 'f'), ('b/', 'd'), ('b/y.txt', 'f')]


def emptied_to_be_listed_anew(job):
	'''The vault database as a kill between the emptying of its rows and the listing leaves it: it names the version it named, and describes none.'''
	conn = database(job)
	try:
		conn.execute('DELETE FROM entries')
		conn.execute("UPDATE meta SET value = value || ? WHERE key = 'version'", (rv.MANIFEST_LISTING_MARK,))
	finally:
		conn.close()


@pytest.mark.unit
@pytest.mark.parametrize('error', [errno.EIO, errno.ENOTDIR], ids=['unreadable', 'gone'])
@pytest.mark.parametrize('how', ['a_comparison', 'a_roll_forward'])
def test_a_folder_that_cannot_be_listed_fails_a_listing_anew(job, root_records, monkeypatch, how, error):
	# FAILS: a folder of the newest version (or [a_roll_forward] of the tree of a V1 cut before its commit) whose open answers EIO once, as a disk with a bad sector does, counts as
	# empty, so the comparison finds all under it new: the version made then stores d/a.txt a second time. The attempt ends with a line that names the folder and what to do, no row
	# stays, and the next one lists the folder: no version for d, or V1 with t.txt alone in its list. [gone] the open answers ENOTDIR, which the walk reads as a folder gone, as where a hand has
	# just put a file in its place: that fails it too, as nothing but a hand takes a folder of the newest version away while the attempt holds the vault
	seed_monitor(job, {'d/a.txt': 'a0', 't.txt': 't0'})
	run_backup(job)
	expected = {0: snapshot_tree(job.monitor)}
	if how == 'a_roll_forward':
		seed_monitor(job, {'t.txt': 'changed in 1'})
		def cut(*args, **kwargs):
			raise Cut()
		with monkeypatch.context() as patched, pytest.raises(Cut):
			patched.setattr(rv, 'prepare_change_list', cut)
			run_backup(job)
		expected[1] = snapshot_tree(job.monitor)
	emptied_to_be_listed_anew(job)
	[holder] = [os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith(f'V{len(expected) - 1}--') and os.path.isdir(os.path.join(job.job_vault, name))]
	folder, stored = os.path.join(holder, 'd'), os.lstat(os.path.join(holder, 'd', 'a.txt')).st_ino
	broken = [True]
	def fail():
		if broken:
			broken.clear()
			raise OSError(error, os.strerror(error), folder)
	with monkeypatch.context() as patched, pytest.raises(rv.JobFailure) as failed:
		on_folder_open(patched, folder, fail)
		run_backup(job)
	assert not failed.value.permanent and failed.value.reason.startswith(f'cannot list {folder}: {os.strerror(error)}, ') and '; do not remove that folder by hand: ' in failed.value.reason, failed.value.reason
	assert contents(job)[0] == []
	assert len(run_backup(job)) == len(expected)
	assert check_vault(job.job_vault, expected, set()) == []
	assert os.lstat(os.path.join(holder, 'd', 'a.txt')).st_ino == stored
	assert [os.path.relpath(row.path, job.monitor) for row in rv.iter_change_list(rv.list_versions(job.job_vault)[-1].change_list)] == (['t.txt'] if how == 'a_roll_forward' else [])
