import ast
import errno
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
import pytest
import reverberator as rv
from tests.harness import on_folder_open, run_backup, seed_monitor, committed_versions, event_entry
from tests.test_long_paths import name_limited_vault, name_lines  # noqa: F401
from tests.vault_oracle import landing, rows_match_vault, version_number

pytestmark = pytest.mark.unit


def _backup(job, entries=None):
	return rv.do_backup(OrderedDict() if entries is None else entries, job_name=job.job_name, monitor_path=job.monitor,
		vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')


def _fail_open(monkeypatch, failing_path, err):
	'''Every open of the folder at failing_path for a listing fails with err (on_folder_open()).'''
	def fail():
		raise OSError(err, os.strerror(err), failing_path)
	on_folder_open(monkeypatch, failing_path, fail)


def _fail_lstat(monkeypatch, failing_path, err):
	original = os.lstat
	def lstat(path, *args, **kwargs):
		if isinstance(path, (str, bytes)) and os.path.abspath(os.fsdecode(path)).rstrip('/') == os.path.abspath(failing_path).rstrip('/'):
			raise OSError(err, os.strerror(err), path)
		return original(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)


def test_unreadable_folder_keeps_entries_and_logs_once(job, poll_fast, monkeypatch, capsys):
	seed_monitor(job, {'a.txt': 'a', **{f'big/f{i}.txt': str(i) for i in range(500)}})
	_backup(job)[1].close()
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	_fail_open(monkeypatch, os.path.join(job.monitor, 'big'), errno.EIO)
	capsys.readouterr()
	_backup(job)[1].close()
	v1 = committed_versions(job)[1]
	assert len(os.listdir(os.path.join(v1, 'big'))) == 500
	out = capsys.readouterr()
	assert (out.out + out.err).count(f'reverberator job {job.job_name} UNREADABLE: {os.path.join(job.monitor, "big")}') == 1


def test_unreadable_root_fails_the_job_without_deletions(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	_backup(job)[1].close()
	_fail_open(monkeypatch, job.monitor, errno.ENOTCONN)
	with pytest.raises(rv.JobFailure):
		_backup(job)
	assert len(committed_versions(job)) == 1


def test_unreadable_folder_in_first_backup_is_reported(job, poll_fast, monkeypatch, capsys):
	seed_monitor(job, {'a.txt': 'a', 'locked/b.txt': 'b'})
	_fail_open(monkeypatch, os.path.join(job.monitor, 'locked'), errno.EACCES)
	_backup(job)[1].close()
	out = capsys.readouterr()
	assert 'UNREADABLE: ' + os.path.join(job.monitor, 'locked') in out.out + out.err


def test_new_unreadable_folder_is_logged_once(job, poll_fast, monkeypatch, capsys):
	seed_monitor(job, {'a.txt': 'a'})
	_backup(job)[1].close()
	seed_monitor(job, {'new/x': 'x'})
	_fail_open(monkeypatch, os.path.join(job.monitor, 'new'), errno.EIO)
	capsys.readouterr()
	_backup(job)[1].close()
	out = capsys.readouterr()
	assert (out.out + out.err).count(f'reverberator job {job.job_name} UNREADABLE: {os.path.join(job.monitor, "new")}') == 1


class FakeTask:
	def __init__(self, returncode, stderr=()):
		self.returncode = returncode
		self.stderr = list(stderr)


def _tracked(job, version, rel):
	os.makedirs(job.job_vault, exist_ok=True)
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	manifest.add(rel, dirty=True)
	return manifest


def test_unreadable_source_keeps_the_previous_entry(job, capsys, monkeypatch):
	src = os.path.join(job.monitor, 'locked.txt')
	open(src, 'w').write('locked')
	monkeypatch.setattr(rv, 'source_readable', lambda path: False)
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	dest = os.path.join(version, 'a.txt')
	os.symlink('../V0--x/a.txt', dest)
	temp = os.path.join(version, '.a.txt.reverberator-partial')
	open(temp, 'w').write('partial')
	manifest = _tracked(job, version, 'a.txt')
	rv.finish_copies([rv.PendingCopy(FakeTask(1, ['Input/output error']), src, temp, dest)],
		manifest, version, job.job_name)
	assert os.readlink(dest) == '../V0--x/a.txt' and not os.path.exists(temp)
	assert 'UNREADABLE: ' in ''.join(capsys.readouterr())
	manifest.rollback(); manifest.close()


def test_new_entry_with_unreadable_source_is_untracked(job):
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	manifest = _tracked(job, version, 'new.txt')
	rv.finish_copies([rv.PendingCopy(FakeTask(1), os.path.join(job.monitor, 'gone.txt'),
		os.path.join(version, '.new.txt.reverberator-partial'), os.path.join(version, 'new.txt'))], manifest, version, job.job_name)
	assert manifest.lookup('new.txt') is None
	manifest.rollback(); manifest.close()


def test_readable_source_with_failed_copy_fails_the_job(job):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('a')
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	manifest = _tracked(job, version, 'a.txt')
	with pytest.raises(rv.JobFailure) as exc:
		rv.finish_copies([rv.PendingCopy(FakeTask(1, ['No space left on device']), src,
			os.path.join(version, '.a.txt.reverberator-partial'), os.path.join(version, 'a.txt'))], manifest, version, job.job_name)
	assert 'No space left on device' in exc.value.reason and not exc.value.permanent
	manifest.rollback(); manifest.close()


def test_failed_vault_copy_commits_nothing_and_next_attempt_cleans_up(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	_backup(job)[1].close()
	v0 = committed_versions(job)[0]
	open(os.path.join(job.monitor, 'b.txt'), 'w').write('b')
	def vault_full(*args, **kwargs):
		raise rv.JobFailure('copying b.txt into the vault failed: No space left on device')
	monkeypatch.setattr(rv, 'finish_copies', vault_full)
	with pytest.raises(rv.JobFailure):
		_backup(job, OrderedDict({os.path.join(job.monitor, 'b.txt'): rv.BackupEntryValues('t', 'create', None)}))
	monkeypatch.undo()
	assert committed_versions(job) == [v0]
	_backup(job)[1].close()   # the next attempt compares the whole tree
	versions = committed_versions(job)
	assert len(versions) == 2 and os.path.isfile(os.path.join(versions[1], 'b.txt'))
	assert sorted(name for name in os.listdir(job.job_vault) if name.startswith('V') and rv.CONTENT_FILE_EXTENSION_NAME not in name) == [os.path.basename(v) for v in versions]


def test_successful_async_copy_replaces_the_link(job):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('new')
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	dest = os.path.join(version, 'a.txt')
	os.symlink('../V0--x/a.txt', dest)
	pending = []
	mcae = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True)
	rv.cp_af_copy_path(src, dest, mcae, pending)
	assert os.path.islink(dest)   # untouched until finished
	while mcae.runningThreads:
		mcae.wait(timeout=0.1)
	manifest = _tracked(job, version, 'a.txt')
	rv.finish_copies(pending, manifest, version, job.job_name)
	assert not os.path.islink(dest) and open(dest).read() == 'new'
	manifest.rollback(); manifest.close()


def _partial_files(root):
	return [os.path.join(folder, name) for folder, dirs, files in os.walk(root) for name in dirs + files if name.endswith('.reverberator-partial')]


def test_failed_synchronous_copy_keeps_the_destination(job, monkeypatch):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('new')
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	dest = os.path.join(version, 'a.txt')
	os.symlink('../V0--x/a.txt', dest)
	def cp_fails_midway(command, **kwargs):
		open(command[-1], 'w').write('part')
		return 1
	monkeypatch.setattr(rv.multiCMD, 'run_command', cp_fails_midway)
	assert rv.cp_af_copy_path(src, dest) == 1
	assert os.readlink(dest) == '../V0--x/a.txt' and not _partial_files(job.vault)


def _sleep_running():
	'''Whether this process has a running `sleep 30` child.'''
	me = os.getpid()
	for entry in os.listdir('/proc'):
		if not entry.isdigit():
			continue
		try:
			with open(f'/proc/{entry}/stat') as stat:
				ppid = int(stat.read().rsplit(')', 1)[1].split()[1])
			with open(f'/proc/{entry}/cmdline', 'rb') as cmdline:
				argv = cmdline.read().split(b'\0')[:2]
		except (OSError, ValueError, IndexError):
			continue
		if ppid == me and argv == [b'sleep', b'30']:
			return True
	return False


@pytest.mark.parametrize('first_backup', [True, False])
def test_failed_backup_leaves_no_copy_running(job, poll_fast, monkeypatch, first_backup):
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	semaphore = threading.Semaphore(4)
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', semaphore)
	entries = None
	if not first_backup:
		_backup(job)[1].close()
		entries = OrderedDict((os.path.join(job.monitor, name), rv.BackupEntryValues('t', 'modify', None)) for name in ('a.txt', 'b.txt'))
	executors = []
	class RecordingExecutor(rv.multiCMD.AsyncExecutor):
		def __init__(self, *args, **kwargs):
			super().__init__(*args, **kwargs)
			executors.append(self)
	monkeypatch.setattr(rv.multiCMD, 'AsyncExecutor', RecordingExecutor)
	tasks = []
	started = []
	def slow_copy(source_path, dest_path, mcae=..., pending=None, look=None, names=None):
		# the first copy is still running when the second one fails to reach the vault
		if tasks:
			deadline = time.monotonic() + 10
			# multiCMD 1.51 and 1.54 differ in what a Task shows of a started command (1.54 sets thread before the
			# process exists and clears it afterwards), so wait for the sleep process itself
			while not _sleep_running() and time.monotonic() < deadline:
				time.sleep(0.01)
			started.append(_sleep_running())
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), dest_path)
		temp = rv.partial_copy_path(dest_path)
		open(temp, 'w').write('partial')
		tasks.append(mcae.run_command(['sleep', '30']))
		if pending is not None:
			pending.append(rv.PendingCopy(tasks[-1], source_path, temp, dest_path))
		return tasks[-1]
	monkeypatch.setattr(rv, 'cp_af_copy_path', slow_copy)
	with pytest.raises(OSError):
		_backup(job, entries)
	assert executors and not executors[-1].runningThreads
	assert started == [True] and tasks[0].returncode is not None and not tasks[0].is_alive()   # killed and reaped
	assert semaphore._value == 4   # every permit is back
	if first_backup:
		# the uncommitted V0 keeps them until it is removed whole, as the next attempt does
		rv.get_vault_info(job.job_vault)
	assert not _partial_files(job.vault)


def test_two_copies_to_one_destination_both_finish(job):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('new')
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	dest = os.path.join(version, 'a.txt')
	copies = []
	for content in ('first', 'second'):
		temp = rv.partial_copy_path(dest)
		open(temp, 'w').write(content)
		copies.append(rv.PendingCopy(FakeTask(0), src, temp, dest))
	manifest = _tracked(job, version, 'a.txt')
	rv.finish_copies(copies, manifest, version, job.job_name)
	assert open(dest).read() == 'second' and not _partial_files(job.vault)
	manifest.rollback(); manifest.close()


def _finish_one(job, src, stderr, temp_content=None, returncode=1, rel='a.txt', unsynced=None):
	'''Finish one failed copy of src over the version entry rel, linked to the previous version; returns its path.'''
	version = os.path.join(job.job_vault, 'V1--x')
	dest = os.path.join(version, rel)
	os.makedirs(os.path.dirname(dest), exist_ok=True)
	os.symlink(os.path.relpath(os.path.join(job.job_vault, 'V0--x', rel), os.path.dirname(dest)), dest)
	temp = rv.partial_copy_path(dest)
	if temp_content is not None:
		open(temp, 'w').write(temp_content)
	manifest = _tracked(job, version, rel)
	try:
		rv.finish_copies([rv.PendingCopy(FakeTask(returncode, [line.format(src=src, temp=temp) for line in stderr]), src, temp, dest)],
			manifest, version, job.job_name, unsynced=unsynced)
	finally:
		manifest.rollback(); manifest.close()
	return dest


@pytest.mark.parametrize('recreated', [False, True])
def test_vanished_source_keeps_the_previous_entry_quietly(job, capsys, recreated):
	src = os.path.join(job.monitor, 'gone.txt')
	if recreated:
		# gone while cp ran, back by the time the copy is looked at
		open(src, 'w').write('back')
	dest = _finish_one(job, src, ["cp: cannot stat '{src}': No such file or directory"], temp_content='partial')
	assert os.readlink(dest) == '../V0--x/a.txt' and not _partial_files(job.vault)
	assert 'UNREADABLE' not in ''.join(capsys.readouterr())


def test_source_read_error_named_by_cp_keeps_the_previous_entry(job, capsys):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('a')   # opens fine, yet a read failed
	dest = _finish_one(job, src, ["cp: error reading '{src}': Input/output error"], temp_content='part')
	assert os.readlink(dest) == '../V0--x/a.txt' and not _partial_files(job.vault)
	assert f'reverberator job {job.job_name} UNREADABLE: {src}: ' in ''.join(capsys.readouterr())


def test_vault_error_named_by_cp_fails_the_job_whatever_the_source(job, monkeypatch):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('a')
	monkeypatch.setattr(rv, 'source_readable', lambda path: False)
	with pytest.raises(rv.JobFailure) as exc:
		# the vault folder vanished: an ENOENT on the destination is not a vanished source
		_finish_one(job, src, ["cp: cannot create regular file '{temp}': No such file or directory"])
	assert 'cannot create regular file' in exc.value.reason and not _partial_files(job.vault)


# 'a': the source grew after cp copied it, as an actively written file does
@pytest.mark.parametrize('temp_content', ['abc', 'a', None])
def test_metadata_only_failure_accepts_the_copy(job, capsys, temp_content):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('abc')
	stderr = ["cp: failed to preserve ownership for '{temp}': Operation not permitted", "cp: preserving times for '{temp}': Operation not permitted"]
	if temp_content is not None:
		unsynced = []
		dest = _finish_one(job, src, stderr, temp_content=temp_content, unsynced=unsynced)
		assert not os.path.islink(dest) and open(dest).read() == temp_content
		out = ''.join(capsys.readouterr())
		assert 'without all of its metadata' in out and src in out and 'UNREADABLE' not in out
		# its extended attributes may be missing: the commit marks its row, so the next comparison that meets it copies it once more
		assert unsynced == [src]
	else:
		# no partial file: nothing arrived to accept
		with pytest.raises(rv.JobFailure):
			_finish_one(job, src, stderr)
	assert not _partial_files(job.vault)


def test_copies_run_cp_with_the_c_locale(job, monkeypatch):
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('a')
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	pending = []
	mcae = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True)
	task = rv.cp_af_copy_path(src, os.path.join(version, 'a.txt'), mcae, pending)
	while mcae.runningThreads:
		mcae.wait(timeout=0.1)
	rv.discard_copies(pending)
	commands = []
	def run_command(command, **kwargs):
		commands.append(command)
		return 1
	monkeypatch.setattr(rv.multiCMD, 'run_command', run_command)
	rv.cp_af_copy_path(src, os.path.join(version, 'b.txt'))
	for command in (task.command, commands[0]):
		assert command[:5] == ['env', '-u', 'POSIXLY_CORRECT', 'LC_ALL=C', 'cp'] and command[5:10] == ['-af', '-T', '--remove-destination', '--reflink=auto', '--sparse=always']


def test_a_copy_does_not_take_on_the_environments_posix_mode():
	# fails on 51cff91: with POSIXLY_CORRECT set where the daemon or a restore runs, cp goes by other rules than the ones copy_command() counts on
	command = rv.copy_command('source', 'dest')
	seen = subprocess.run([*command[:command.index('cp')], 'env'], env={'PATH': os.environ['PATH'], 'POSIXLY_CORRECT': '1', 'LC_ALL': 'de_DE.UTF-8'}, capture_output=True, text=True, check=True).stdout
	assert 'LC_ALL=C' in seen.splitlines() and 'POSIXLY_CORRECT' not in seen


@pytest.mark.parametrize('stands', ['a_link_to_a_file', 'a_link_to_a_folder', 'a_file_kept_open', 'a_folder'])
def test_a_copy_writes_through_nothing_at_its_hidden_name(stands, tmp_path):
	# nothing that stands at a copy's hidden name is written through or into (fails on 803ae6a): cp makes the copy's own file or fails
	source, there, outside = tmp_path / 'source', tmp_path / 'there', tmp_path / 'outside'
	for folder in (source, there, outside):
		folder.mkdir()
	(source / 'name').write_text('from the version')
	(outside / 'file').write_text('outside')
	temp = rv.partial_copy_path(str(there / 'x'))
	held = None
	if stands == 'a_link_to_a_file':
		os.symlink(outside / 'file', temp)
	elif stands == 'a_link_to_a_folder':
		os.symlink(outside, temp)
	elif stands == 'a_folder':
		os.mkdir(temp)
	else:
		held = os.open(temp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
	done = subprocess.run(rv.copy_command(str(source / 'name'), temp), capture_output=True, text=True)
	assert (outside / 'file').read_text() == 'outside' and os.listdir(outside) == ['file']
	if stands == 'a_folder':
		assert done.returncode != 0 and os.listdir(temp) == []
		return
	assert done.returncode == 0 and stat.S_ISREG(os.lstat(temp).st_mode), done.stderr
	with open(temp) as f:
		assert f.read() == 'from the version'
	if held is not None:
		assert os.pread(held, 100, 0) == b'' and os.fstat(held).st_ino != os.lstat(temp).st_ino
		os.close(held)


def test_file_name_cannot_make_a_content_failure_look_metadata_only(job):
	# the partial file sits in the folder mirroring the source's, whose name is cp's metadata phrase
	src = os.path.join(job.monitor, 'failed to preserve ownership for', 'a.txt')
	os.makedirs(os.path.dirname(src))
	open(src, 'w').write('abc')
	with pytest.raises(rv.JobFailure):
		# full size, as when writing failed only once all of it was sent, so the size tells nothing either
		_finish_one(job, src, ["cp: error writing '{temp}': No space left on device"], temp_content='abc', rel='failed to preserve ownership for/a.txt')
	assert not _partial_files(job.vault)


def test_file_name_with_the_partial_suffix_cannot_make_a_read_error_the_vaults(job, capsys):
	src = os.path.join(job.monitor, 'x.reverberator-partial')
	open(src, 'w').write('x')
	dest = _finish_one(job, src, ["cp: error reading '{src}': Input/output error"], temp_content='part')
	assert os.readlink(dest) == '../V0--x/a.txt'
	assert f'UNREADABLE: {src}: ' in ''.join(capsys.readouterr())


def test_file_name_cannot_make_a_read_error_look_vanished(job, capsys):
	src = os.path.join(job.monitor, 'No such file or directory')
	open(src, 'w').write('x')
	dest = _finish_one(job, src, ["cp: error reading '{src}': Input/output error"], temp_content='part')
	assert os.readlink(dest) == '../V0--x/a.txt'
	assert f'UNREADABLE: {src}: ' in ''.join(capsys.readouterr())


def test_stuck_copy_bounds_the_wait(job, poll_fast, monkeypatch, capsys):
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	monkeypatch.setattr(rv, 'COPY_STOP_WAIT_SECONDS', 0.5)
	original = rv.multiCMD.AsyncExecutor
	executors = []
	class StubbornExecutor(original):
		def __init__(self, *args, **kwargs):
			super().__init__(*args, **kwargs)
			executors.append(self)
		def stop(self, timeout=None):
			# its commands ignore being stopped
			return self.tasks
	monkeypatch.setattr(rv.multiCMD, 'AsyncExecutor', StubbornExecutor)
	tasks = []
	def slow_copy(source_path, dest_path, mcae=..., pending=None, look=None, names=None):
		if tasks:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), dest_path)
		tasks.append(mcae.run_command(['sleep', '30']))
		pending.append(rv.PendingCopy(tasks[-1], source_path, rv.partial_copy_path(dest_path), dest_path))
		return tasks[-1]
	monkeypatch.setattr(rv, 'cp_af_copy_path', slow_copy)
	start = time.monotonic()
	try:
		with pytest.raises(OSError):
			_backup(job)
		assert time.monotonic() - start < 10
		out = capsys.readouterr()
		assert 'stopped commands still running' in out.out + out.err and 'sleep 30' in out.out + out.err
	finally:
		original.stop(executors[0], timeout=10)


def test_entry_named_like_a_partial_copy_is_backed_up_as_itself(job, poll_fast):
	seed_monitor(job, {'foo': 'foo', '.foo.reverberator-partial': 'not a partial copy'})
	_backup(job)[1].close()
	open(os.path.join(job.monitor, 'foo'), 'w').write('foo changed')
	_backup(job, OrderedDict({os.path.join(job.monitor, 'foo'): rv.BackupEntryValues('t', 'modify', None)}))[1].close()
	versions = committed_versions(job)
	assert len(versions) == 2
	for version, foo in zip(versions, ('foo', 'foo changed')):
		assert open(os.path.join(version, 'foo')).read() == foo
		assert open(os.path.join(version, '.foo.reverberator-partial')).read() == 'not a partial copy'


@pytest.mark.parametrize('flags', [{'warning': True}, {'debug': True}, {}])
@pytest.mark.parametrize('debug_mode', [True, False])
def test_backuper_log_needs_only_old_tee_logger_methods(monkeypatch, flags, debug_mode):
	# Tee_Logger 6.40 has no teewarning, teedebug or debug
	lines = []
	class OldLogger:
		def info(self, message, callerStackDepth=None):
			lines.append(message)
		teeprint = teeerror = teeok = teelog = info
	monkeypatch.setattr(rv, 'tl', OldLogger())
	monkeypatch.setattr(rv, 'DEBUG', debug_mode)
	rv.backuperTeeLogToTl('p', 'm', **flags)
	assert len(lines) == 1 and lines[0].endswith('m')


class _DoneTask:
	returncode = 0
	stderr = ()
	command = ['cp']
	def is_alive(self):
		return False


def test_interrupted_complete_v0_leaves_its_partial_files_to_the_sweep(job, poll_fast, monkeypatch):
	# unlinking each partial file of a large first backup would only hold up the stop: the uncommitted version goes whole
	seed_monitor(job, {f'f{i}.txt': str(i) for i in range(20)})
	def copy(source_path, dest_path, mcae=..., pending=None, look=None, names=None):
		temp = rv.partial_copy_path(dest_path)
		open(temp, 'w').write('part')
		pending.append(rv.PendingCopy(_DoneTask(), source_path, temp, dest_path))
		rv.GREEN_LIGHT.clear()
	monkeypatch.setattr(rv, 'cp_af_copy_path', copy)
	removed = []
	real_remove = rv.remove_entry
	monkeypatch.setattr(rv, 'remove_entry', lambda path: removed.append(path) or real_remove(path))
	try:
		_, manifest, committed = _backup(job)
		manifest.close()
	finally:
		rv.GREEN_LIGHT.set()
	assert committed is False and committed_versions(job) == []
	assert removed == []
	assert _partial_files(job.vault)
	rv.get_vault_info(job.job_vault)
	assert not _partial_files(job.vault)


def test_stopped_copies_lose_their_partial_files_by_default(job):
	version = os.path.join(job.job_vault, 'V1--x')
	os.makedirs(version)
	temp = os.path.join(version, '.a.txt.reverberator-partial')
	open(temp, 'w').write('part')
	pending = [rv.PendingCopy(_DoneTask(), os.path.join(job.monitor, 'a.txt'), temp, os.path.join(version, 'a.txt'))]
	mcae = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True)
	rv.stop_copies(mcae, pending, version)
	assert pending == [] and not os.path.lexists(temp)


def _failing_rm(monkeypatch, job, rel, remove=False):
	'''
	The rm of the version's rel runs a stand-in that fails as rm does (after removing the entry, with remove). A record without keep
	takes an entry out of the tree with no rm to fail, so here it keeps it, as a record earlier in the batch does.
	'''
	real = rv.multiCMD.AsyncExecutor.run_command
	real_record = rv.TreeWriter.record
	def record(self, recorded, keep, *args, **kwargs):
		real_record(self, recorded, keep or recorded.rstrip('/') == rel, *args, **kwargs)
	monkeypatch.setattr(rv.TreeWriter, 'record', record)
	script = ('rm -rf -- "$1"; ' if remove else '') + 'echo "rm: cannot remove \'$1\': Operation not permitted" >&2; exit 1'
	def run_command(self, command, *args, **kwargs):
		if list(command[:1]) == ['rm'] and command[-1].startswith(job.job_vault + '/') and command[-1].endswith('/' + rel):
			command = ['sh', '-c', script, 'sh', command[-1]]
		return real(self, command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'run_command', run_command)


@pytest.mark.parametrize('rel, tree', [('b.txt', {'b.txt': 'b'}), ('d', {'d/x': 'x'})])
def test_a_delete_whose_rm_fails_fails_the_batch_and_commits_nothing(job, poll_fast, monkeypatch, rel, tree):
	seed_monitor(job, {'a.txt': 'a', **tree})
	_backup(job)[1].close()
	v0 = committed_versions(job)[0]
	path = os.path.join(job.monitor, rel)
	shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
	_failing_rm(monkeypatch, job, rel)
	entry = path + ('/' if rel == 'd' else '')
	with pytest.raises(rv.JobFailure) as exc:
		_backup(job, OrderedDict({entry: rv.BackupEntryValues('t', 'delete', None)}))
	assert 'Operation not permitted' in exc.value.reason and rel in exc.value.reason and not exc.value.permanent
	assert committed_versions(job) == [v0]
	monkeypatch.undo()
	_backup(job)[1].close()                    # the next attempt compares the whole tree
	assert not os.path.lexists(os.path.join(committed_versions(job)[-1], rel))


def test_a_failed_rm_whose_entry_went_is_no_failure(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	_backup(job)[1].close()
	os.remove(os.path.join(job.monitor, 'b.txt'))
	_failing_rm(monkeypatch, job, 'b.txt', remove=True)
	_, manifest, committed = _backup(job, OrderedDict({os.path.join(job.monitor, 'b.txt'): rv.BackupEntryValues('t', 'delete', None)}))
	manifest.close()
	assert committed and not os.path.lexists(os.path.join(committed_versions(job)[-1], 'b.txt'))


def test_failed_removal_reads_each_rm_task(tmp_path):
	there = str(tmp_path / 'there')
	open(there, 'w').write('x')
	gone = str(tmp_path / 'gone')
	assert rv.failed_removal([(FakeTask(0), there), (FakeTask(1, ['rm: x']), gone)]) is None
	removals = [(FakeTask(1, ['  ', "rm: cannot remove 'there': Device or resource busy"]), there)]
	assert rv.failed_removal(removals) == f"removing {there} from the version failed: rm: cannot remove 'there': Device or resource busy"
	assert removals == []
	assert rv.failed_removal([(FakeTask(-1), there)]) == f'removing {there} from the version failed: rm exited with -1'
	assert rv.failed_removal([(FakeTask(None), there)]) == f'removing {there} from the version failed: rm did not run'


def test_failed_removal_shows_the_first_line_and_counts_the_rest():
	there = '/'
	lines = [f"rm: cannot remove 'f{i}': Operation not permitted" for i in range(1000)]
	assert rv.failed_removal([(FakeTask(1, lines), there)]) == f"removing {there} from the version failed: {lines[0]} (and 999 more)"


# ---- F4: a batch whose every entry drops out (an unreadable file, a path gone, a link the vault refuses) is compared as one
# with none, and commits nothing when that finds nothing else. As uid 65534 a mode-000 file is unreadable; as root it reads,
# so these skip there (needs_unreadable)

needs_unreadable = pytest.mark.skipif(os.geteuid() == 0, reason='as root a mode-000 file or folder reads: Docker runs this as uid 65534')
KEPT = dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')


def _settled(job):
	'''V0 of the tree, and a full comparison that finds nothing: a vault whose next comparison writes nothing.'''
	from tests.harness import run_backup
	run_backup(job)
	run_backup(job)
	return committed_versions(job)


def _full(job):
	'''A full comparison, as a start or the interval runs it: whether it committed.'''
	_, manifest, committed = _backup(job)
	manifest.close()
	return committed


def _events(job, events, **options):
	'''A batch of raw events (is_dir, event, rel, moved_from rel), collapsed and verified by what they touched.'''
	from tests.crash_batches import backup_events
	backup_events(job, events, **{**KEPT, **options})


def _lines(capsys, kind, path):
	out = capsys.readouterr()
	return (out.out + out.err).count(f'{kind}: {path}: ')


@needs_unreadable
@pytest.mark.parametrize('changed', [True, False], ids=['size_changed', 'unchanged'])
def test_a_full_comparison_meeting_only_an_unreadable_file_makes_no_version(job, poll_fast, capsys, changed):
	# fails on main: the comparison calls it a modify (its size changed, or its hash cannot be read), its copy keeps the last
	# copy with an UNREADABLE line, and the batch commits a version that changes nothing
	from tests.harness import header_counter
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	if changed:
		stat = os.stat(path)
		open(path, 'w').write('b, longer')
		os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
	os.chmod(path, 0)
	counter = header_counter(job.job_vault)
	capsys.readouterr()
	assert _full(job) is True
	assert committed_versions(job) == before
	# with nothing to write, the manifest is not written either
	assert header_counter(job.job_vault) == counter
	assert _lines(capsys, 'UNREADABLE', path) == 1


@needs_unreadable
def test_an_attrib_of_an_unreadable_file_under_only_sync_attributes_makes_no_version(job, poll_fast, capsys):
	# fails on main: its record cannot vouch for the copy, as its tail cannot be read, so the replay copies it, the copy keeps the
	# last copy, and the batch commits a version that changes nothing
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	os.chmod(path, 0)
	capsys.readouterr()
	_events(job, [(False, 'attrib', 'b.txt', None)], only_sync_attributes=True)
	assert committed_versions(job) == before
	assert _lines(capsys, 'UNREADABLE', path) == 1


def test_a_create_of_a_file_gone_since_still_commits_the_removal_it_hid(job, poll_fast):
	# pin (the design review's probe H): create tmp; mv tmp f; rm f, with f in the vault, beside the create of a file gone since.
	# Every entry drops out, and the comparison of the places the batch touched still finds f deleted
	seed_monitor(job, {'a.txt': 'a', 'f': 'f'})
	before = _settled(job)
	os.remove(os.path.join(job.monitor, 'f'))
	_events(job, [(False, 'create', 'gone.txt', None), (False, 'create', 'tmp', None), (False, 'move', 'f', 'tmp'), (False, 'delete', 'f', None)])
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert not os.path.lexists(os.path.join(versions[-1], 'f')) and os.path.lexists(os.path.join(before[-1], 'f'))


@needs_unreadable
def test_a_scanned_folder_meeting_only_an_unreadable_file_makes_no_version_and_one_comparison(job, poll_fast, monkeypatch, capsys):
	# fails on main: the folder's comparison finds the file, and the batch commits a version that changes nothing
	from tests.harness import wait_until
	seed_monitor(job, {'a.txt': 'a', 'disk/b.txt': 'b'})
	before = _settled(job)
	compared = []
	real = rv.compare_scopes
	def compare_scopes(found, manifest, version_path, monitor_path, scopes, *args, **kwargs):
		compared.append((list(scopes.subtrees), list(scopes.paths)))
		return real(found, manifest, version_path, monitor_path, scopes, *args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', compare_scopes)
	queue, lock, flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag),
		kwargs=dict(job=control), daemon=True)
	thread.start()
	try:
		# the start's full comparison first, then the change and its batch, the scan of disk/
		wait_until(lambda: control.committed.is_set(), message='the start did not end')
		path = os.path.join(job.monitor, 'disk', 'b.txt')
		open(path, 'w').write('b, longer')
		os.chmod(path, 0)
		del compared[:]
		capsys.readouterr()
		control.committed.clear()
		with lock:
			queue.append(rv.ChangeEvent(1.0, True, 'scan', os.path.join(job.monitor, 'disk'), None))
		flag.set()
		wait_until(lambda: control.committed.is_set(), message='the batch did not end')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=10)
		rv.GREEN_LIGHT.set()
	assert committed_versions(job) == before
	# the folder's own comparison, and no comparison of the batch again
	assert compared == [(['disk/'], [])]
	assert _lines(capsys, 'UNREADABLE', path) == 1


def test_a_move_into_a_paused_inner_mount_from_an_untracked_path_makes_no_version(job, poll_fast, monkeypatch):
	# fails on main: the paused drop makes the move a delete of its source, which the vault does not track, after the drop of
	# such deletes ran, and the batch commits a version that changes nothing
	from tests.test_inner_mounts import _fake_mounts
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	before = _settled(job)
	os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
	_fake_mounts(monkeypatch, job, [])
	# a file the vault never held, moved into the disk before it went
	_, manifest, committed = _backup(job, OrderedDict([event_entry(job, 'disk/new.txt', 'move', 'new.txt')]))
	manifest.close()
	assert committed is True and committed_versions(job) == before


def test_a_create_of_a_folder_removed_before_the_check_makes_no_version(job, poll_fast):
	# fails on main: its replay finds nothing to copy, and the batch commits a version that changes nothing
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a'})
	before = _settled(job)
	_, manifest, committed = _backup(job, OrderedDict([event_entry(job, 'made-and-gone/', 'create')]))
	manifest.close()
	assert committed is True and committed_versions(job) == before


def test_a_file_gone_between_the_check_and_its_open_is_gone_not_unreadable(job, poll_fast, monkeypatch, capsys):
	# fails at 15b3108: the open's FileNotFoundError is taken for an unreadable file, and the batch logs a false UNREADABLE line,
	# which alerts. The file is looked at, then gone at the open (faked once: the entry is not there at that moment)
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	_settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	open(path, 'w').write('b, longer')
	real_open = os.open
	gone = []
	def opening(target, flags, *args, **kwargs):
		if not gone and os.fspath(target) == path and flags & os.O_NONBLOCK:
			gone.append(True)
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), target)
		return real_open(target, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	capsys.readouterr()
	_events(job, [(False, 'modify', 'b.txt', None)])
	out = capsys.readouterr()
	assert gone and 'UNREADABLE' not in out.out + out.err
	# the replay's own line for a path gone, as the lstat's ENOENT gets
	assert (out.out + out.err).count('Not tracking b.txt: source no longer exists') == 1


@needs_unreadable
def test_an_unreadable_file_beside_a_real_change_commits(job, poll_fast, capsys):
	# pin: the check stops at the readable change; the unreadable file keeps its last copy, with its line
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	open(path, 'w').write('b, longer')
	os.chmod(path, 0)
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a changed')
	capsys.readouterr()
	_events(job, [(False, 'modify', 'b.txt', None), (False, 'modify', 'a.txt', None)])
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert open(os.path.join(versions[-1], 'a.txt')).read() == 'a changed' and open(os.path.join(versions[-1], 'b.txt')).read() == 'b'
	assert _lines(capsys, 'UNREADABLE', path) == 1


def test_a_one_file_batch_checks_its_file_once_and_probes_nothing(job, poll_fast, monkeypatch):
	# fails on main, which makes no check: one lstat, one open and one close of the file before the estimate, and no probe
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	path = os.path.join(job.monitor, 'a.txt')
	open(path, 'w').write('a changed')
	calls, fds = [], set()
	estimating = []
	real_lstat, real_open, real_close, real_symlink = os.lstat, os.open, os.close, os.symlink
	def lstat(target, *args, **kwargs):
		if not estimating and os.fspath(target) == path:
			calls.append('lstat')
		return real_lstat(target, *args, **kwargs)
	def opening(target, flags, *args, **kwargs):
		fd = real_open(target, flags, *args, **kwargs)
		if not estimating and os.fspath(target) == path:
			calls.append('open')
			fds.add(fd)
		return fd
	def closing(fd):
		if not estimating and fd in fds:
			fds.discard(fd)
			calls.append('close')
		return real_close(fd)
	def symlink(text, target, *args, **kwargs):
		if os.path.basename(os.fspath(target)).startswith('.link-probe-'):
			calls.append('probe')
		return real_symlink(text, target, *args, **kwargs)
	real_estimate = rv.get_backup_size_inode
	def estimate(*args, **kwargs):
		estimating.append(True)
		return real_estimate(*args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	monkeypatch.setattr(os, 'open', opening)
	monkeypatch.setattr(os, 'close', closing)
	monkeypatch.setattr(os, 'symlink', symlink)
	monkeypatch.setattr(rv, 'get_backup_size_inode', estimate)
	_events(job, [(False, 'modify', 'a.txt', None)])
	assert estimating and calls == ['lstat', 'open', 'close']


@needs_unreadable
def test_an_unreadable_file_written_again_and_again_makes_no_version(job, poll_fast, capsys):
	# review focus 2 (fails on main, one version a batch): another user's file, written again and again, as three event batches
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	for round in range(3):
		os.chmod(path, 0o600)
		open(path, 'w').write('b' * (round + 2))
		os.chmod(path, 0)
		capsys.readouterr()
		_events(job, [(False, 'modify', 'b.txt', None)])
		assert committed_versions(job) == before
		assert _lines(capsys, 'UNREADABLE', path) == 1


@pytest.mark.parametrize('kind', ['fifo', 'socket'])
def test_a_batch_of_only_a_fifo_or_a_socket_commits_it(job, poll_fast, monkeypatch, kind):
	# pin (review focus 3): the check counts another kind as a change, and the version holds it, as cp -a copies it as itself
	import socket
	import stat as stats
	seed_monitor(job, {'a.txt': 'a'})
	before = _settled(job)
	if kind == 'fifo':
		os.mkfifo(os.path.join(job.monitor, 'entry'))
	else:
		# a socket's path must fit in sun_path's 108 bytes: bound by its name, from the monitored folder
		monkeypatch.chdir(job.monitor)
		bound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
		bound.bind('entry')
		bound.close()
	_events(job, [(False, 'create', 'entry', None)])
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	mode = os.lstat(os.path.join(versions[-1], 'entry')).st_mode
	assert (stats.S_ISFIFO if kind == 'fifo' else stats.S_ISSOCK)(mode)


# ---- L10: a folder gone when a walk reaches it is no error

def _removed_at_its_listing(monkeypatch, folder):
	'''folder is removed when it is opened for a listing, just before the kernel's open: a folder made and removed while a walk passed.'''
	def remove():
		if os.path.isdir(folder):
			shutil.rmtree(folder)
	on_folder_open(monkeypatch, folder, remove)


def _walk_lines(monkeypatch):
	'''The walk's log lines from now on (iter_tree_entries() logs as the watcher), as (message, whether an error line).'''
	lines = []
	real = rv.watcherTeeLogToTl
	def record(monitor_path, message, error=False, ok=False):
		lines.append((message, error))
		return real(monitor_path, message, error=error, ok=ok)
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', record)
	return lines


def _gone_lines(lines, folder):
	return [message for message, error in lines if message.startswith(f'{folder} was gone when the walk reached it: ') and not error]


def _scan_errors(lines):
	return [message for message, error in lines if error and message.startswith('Error scanning')]


def _row(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel)
	finally:
		manifest.close()


def test_a_folder_removed_between_its_parents_listing_and_its_own_is_one_info_line(job, poll_fast, monkeypatch, capsys):
	# a full comparison meets a folder its parent listed and that went before its own listing opened (git's objects/xx, a build's
	# scratch): one info line, no ERROR line, no UNREADABLE alert, and its rows kept for its delete event or the next comparison.
	# Fails on 82732dd: "Error scanning <path>: [Errno 2] ..." at ERROR, and an UNREADABLE line
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x', 'd/sub/y.txt': 'y'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	_removed_at_its_listing(monkeypatch, folder)
	lines = _walk_lines(monkeypatch)
	capsys.readouterr()
	_full(job)
	assert len(_gone_lines(lines, folder)) == 1
	assert _scan_errors(lines) == []
	assert _lines(capsys, 'UNREADABLE', folder) == 0
	assert _row(job, 'd/x.txt') is not None and _row(job, 'd/sub/y.txt') is not None


def test_a_touched_folder_removed_after_its_lstat_is_one_info_line(job, poll_fast, monkeypatch, capsys):
	# a batch's comparison of a folder its events touched: the folder looked at (iter_scope_entries()'s lstat), then gone before its
	# listing opened. Fails on 82732dd: "Error scanning <path>: [Errno 2] ..." at ERROR, and an UNREADABLE line
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	_settled(job)
	seed_monitor(job, {'d/new/n.txt': 'n'})
	folder = os.path.join(job.monitor, 'd', 'new')
	real = rv.iter_tree_entries
	def walk(path, *args, **kwargs):
		# the walk of the scope, right after its lstat
		if sys._getframe(1).f_code.co_name == 'iter_scope_entries' and os.path.abspath(path).rstrip('/') == folder and os.path.isdir(folder):
			shutil.rmtree(folder)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'iter_tree_entries', walk)
	lines = _walk_lines(monkeypatch)
	capsys.readouterr()
	_events(job, [(True, 'create', 'd/new', None), (False, 'create', 'd/new/n.txt', None)])
	assert len(_gone_lines(lines, folder)) == 1
	assert _scan_errors(lines) == []
	assert _lines(capsys, 'UNREADABLE', folder) == 0


def test_a_mode_000_folder_still_logs_its_error_and_unreadable_lines(job, poll_fast, monkeypatch, capsys):
	# pin: a folder the walk cannot open while it is there (EACCES, what a folder of mode 000 is to a user other than root, given by a
	# stand-in so root sees it too) keeps its ERROR line and its UNREADABLE alert, and its rows
	seed_monitor(job, {'a.txt': 'a', 'locked/b.txt': 'b'})
	_settled(job)
	folder = os.path.join(job.monitor, 'locked')
	_fail_open(monkeypatch, folder, errno.EACCES)
	lines = _walk_lines(monkeypatch)
	capsys.readouterr()
	_full(job)
	assert len(_scan_errors(lines)) == 1 and _gone_lines(lines, folder) == []
	assert _lines(capsys, 'UNREADABLE', folder) == 1
	assert _row(job, 'locked/b.txt') is not None


@pytest.mark.parametrize('lookup', ['lstat_finds_it', 'lstat_fails_too'])
def test_a_folder_listed_but_never_opened_keeps_its_error_and_unreadable_lines(job, poll_fast, monkeypatch, capsys, lookup):
	# pin, R32 and R44: a folder its parent lists and the kernel cannot open, every time (name trouble on a FUSE, CIFS or NTFS mount):
	# its contents are not backed up, so it keeps its ERROR line and UNREADABLE alert at every walk, and its rows stay. An lstat of it
	# may find it, or fail with ENOENT as well, since a name the kernel cannot look up fails both: only the parent's listing says
	# whether it is gone. Fails on 850ecf5 with the lstat failing too: one INFO line, no ERROR line, no UNREADABLE alert
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	_fail_open(monkeypatch, folder, errno.ENOENT)
	if lookup == 'lstat_fails_too':
		_fail_lstat(monkeypatch, folder, errno.ENOENT)
	for _ in range(2):
		lines = _walk_lines(monkeypatch)
		capsys.readouterr()
		_full(job)
		assert len(_scan_errors(lines)) == 1 and _gone_lines(lines, folder) == []
		assert _lines(capsys, 'UNREADABLE', folder) == 1
	assert _row(job, 'd/x.txt') is not None


def test_a_monitored_root_gone_at_the_walk_still_fails_the_attempt(job, poll_fast, monkeypatch):
	# pin: the monitored root gone when the comparison's walk opens it fails the attempt, before anything is recorded as deleted
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	before = _settled(job)
	_removed_at_its_listing(monkeypatch, job.monitor.rstrip('/'))
	with pytest.raises(rv.JobFailure):
		_backup(job)
	assert committed_versions(job) == before


# ---- P11: a folder is opened without following a link at its name (spec section 2, items 2 and 6)

def _outside(tmp_path):
	'''A folder beside the monitored tree, holding secret.txt and a subfolder: what a link swapped in for a folder points to.'''
	outside = tmp_path / 'outside'
	os.makedirs(outside / 'sub')
	(outside / 'secret.txt').write_text('not in the tree')
	(outside / 'sub' / 'deeper.txt').write_text('not in the tree either')
	return str(outside)


def _swap(folder, aside, replaced_by, target=None):
	'''What mv folder aside; ln -s target folder does (or puts a file at folder's place), once: an action for on_folder_open().'''
	def swap():
		if os.path.isdir(folder) and not os.path.islink(folder):
			os.rename(folder, aside)
			if replaced_by == 'link':
				os.symlink(target, folder)
			else:
				with open(folder, 'w') as f:
					f.write('a file now')
	return swap


def _holding(job, name):
	'''The paths in every committed version of job that end with name (links not followed).'''
	return [os.path.join(base, found) for version in committed_versions(job) for base, dirs, files in os.walk(version)
		for found in dirs + files if found == name]


@pytest.mark.parametrize('replaced_by', ['link', 'file'])
def test_a_folder_replaced_at_its_open_is_gone_with_one_info_line(tmp_path, monkeypatch, replaced_by):
	# spec section 2, test 4: d, listed by its parent, is replaced before the walk opens it by a link to a folder outside the tree
	# (mv d d.old; ln -s /srv/other d) or by a file: no entry of the outside folder, one INFO line, no ERROR line, a FolderGone.
	# Fails on ed959e0: the walk lists the outside folder through the link; for the file, "Error scanning" at ERROR
	from tests.harness import write_tree
	root = str(tmp_path / 'm')
	write_tree(root, {'a.txt': 'a', 'd/x.txt': 'x', 'e/y.txt': 'y'})
	folder = os.path.join(root, 'd')
	on_folder_open(monkeypatch, folder, _swap(folder, str(tmp_path / 'd.old'), replaced_by, _outside(tmp_path)))
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = sorted((rel, is_dir) for _, rel, is_dir in rv.iter_tree_entries(root, errors=errors))
	assert walked == [('a.txt', False), ('d/', True), ('e/', True), ('e/y.txt', False)]
	assert [(rel, type(error)) for rel, error in errors] == [('d/', rv.FolderGone)]
	assert len(_gone_lines(lines, folder)) == 1 and _scan_errors(lines) == []


def test_a_full_comparison_meeting_a_link_swapped_in_mid_walk_commits_nothing_from_outside(job, tmp_path, poll_fast, monkeypatch):
	# spec section 2, test 4: the same swap while a full comparison walks the tree. Fails on ed959e0: the walk lists the outside
	# folder through the link, and the version holds its files under d, with their rows
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	on_folder_open(monkeypatch, folder, _swap(folder, str(tmp_path / 'd.old'), 'link', _outside(tmp_path)))
	_full(job)
	assert os.path.islink(folder)
	assert _holding(job, 'secret.txt') == [] and _holding(job, 'deeper.txt') == []
	assert _row(job, 'd/secret.txt') is None and _row(job, 'd/sub/') is None


def test_a_new_folder_replaced_by_a_link_before_its_copy_walk_is_not_followed(job, tmp_path, poll_fast, monkeypatch):
	# review focus 2 (beyond the spec): a batch's create of a folder copies it with a walk from that folder, which is not a
	# configured path: n is replaced by a link to a folder outside the tree before that walk opens it, and nothing of the outside
	# folder is copied. Fails on ed959e0: the copy walk opens its root following the link, and the version holds the outside
	# folder's files under n
	from tests.harness import event_entry, run_backup
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	seed_monitor(job, {'n/inner.txt': 'i'})
	folder = os.path.join(job.monitor, 'n')
	on_folder_open(monkeypatch, folder, _swap(folder, str(tmp_path / 'n.old'), 'link', _outside(tmp_path)))
	run_backup(job, OrderedDict([event_entry(job, 'n/', 'create')]))
	assert os.path.islink(folder)
	assert _holding(job, 'secret.txt') == [] and _holding(job, 'deeper.txt') == []
	assert _row(job, 'n/secret.txt') is None


@pytest.mark.parametrize('skip', ['no_skip_list', 'skip_list'])
def test_the_size_estimate_of_a_new_folder_replaced_by_a_link_charges_nothing_of_the_links_target(job, tmp_path, monkeypatch, skip):
	# review of Task 6, I1: the size estimate walks each folder entry of a batch from that folder, which is not a configured path: n
	# is replaced by a link to a folder outside the tree after the estimate's lstat found it and before its walk opens it. The
	# copy walk copies none of the outside folder, so the estimate must charge none of it either (a limit would otherwise prune the
	# oldest versions for good to make room for bytes never written). Fails on 3869779: the walk opens n following the link and
	# charges the outside folder's file and subfolder
	seed_monitor(job, {'n/inner.txt': 'i' * 5000})
	folder = os.path.join(job.monitor, 'n')
	os.makedirs(job.job_vault, exist_ok=True)
	outside = _outside(tmp_path)
	with open(os.path.join(outside, 'big.bin'), 'wb') as f:
		f.write(b'o' * (1 << 20))
	# n itself, which the lstat found before the swap
	own_blocks = os.lstat(folder).st_blocks * 512
	on_folder_open(monkeypatch, folder, _swap(folder, str(tmp_path / 'n.old'), 'link', outside))
	entries = OrderedDict([(folder + '/', rv.BackupEntryValues('t', 'create', None))])
	skip_list = rv.SkipList(job.monitor, ['*.tmp']) if skip == 'skip_list' else None
	size, inodes = rv.get_backup_size_inode(entries, False, job.job_vault, job.monitor, skip_list, version_bytes=0, vault_names=None)
	assert os.path.islink(folder)
	assert (size, inodes) == (own_blocks, 1)


def test_a_root_with_a_trailing_slash_yields_the_same_paths(tmp_path):
	# pin: review focus 3: a listing of a handle names its entries only, so the walk joins each path itself, where DirEntry.path
	# joined it. A root given with a trailing / (a rule path may end with one) yields the same paths as without, none with //, and
	# the walk of / itself yields paths with one / at their start (only its own names kept, the walk stopped early)
	import itertools
	from tests.harness import write_tree
	root = str(tmp_path / 'm')
	write_tree(root, {'a.txt': 'a', 'd/e/f.txt': 'f', 'd/g.txt': 'g', 'h/': None})
	plain = list(rv.iter_tree_entries(root))
	assert list(rv.iter_tree_entries(root + '/')) == plain
	assert sorted(rel for _, rel, _ in plain) == ['a.txt', 'd/', 'd/e/', 'd/e/f.txt', 'd/g.txt', 'h/']
	assert all(path == os.path.join(root, rel) and '//' not in path for path, rel, _ in plain)
	walk = rv.iter_tree_entries('/', skip=lambda rel: '/' in rel.rstrip('/'))
	first = list(itertools.islice(walk, 5))
	walk.close()
	assert first and all(path == '/' + rel and not path.startswith('//') for path, rel, _ in first)


def test_a_folder_whose_path_passes_4095_bytes_keeps_its_error_and_unreadable_lines(job, poll_fast, monkeypatch, capsys):
	# pin: spec section 2, test 9: the kernel refuses a path of 4,096 bytes and more (ENAMETOOLONG), which no swap explains: the
	# folder whose path passes it keeps its ERROR line and its UNREADABLE alert. The monitored folder is itself deep, so its
	# files' places in the vault, which is not, stay short
	# 3,900 bytes of the monitored folder's path, made of names of 200 bytes and one shorter
	monitor = os.path.join(job.root, 'm')
	while len(os.fsencode(monitor)) < 3690:
		monitor = os.path.join(monitor, 'x' * 200)
	monitor = os.path.join(monitor, 'y' * (3900 - len(os.fsencode(monitor)) - 1))
	job = job._replace(monitor=monitor)
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	name = 'f' * 200
	folder = os.path.join(monitor, name)
	assert len(os.fsencode(folder)) >= 4096 > len(os.fsencode(monitor)) + len('/a.txt')
	monkeypatch.chdir(monitor)
	os.mkdir(name)
	lines = _walk_lines(monkeypatch)
	capsys.readouterr()
	_full(job)
	# the comparison's walk and, as the check before the replay takes the unreadable folder entry for a change (the version holds no folder
	# there: the replay makes its empty folder, fix round 2 of Task 6, H3), the replay's own walk of it (its path ends with /) each keep their error line
	assert [message for message in _scan_errors(lines) if message.startswith(f'Error scanning {folder}: [Errno {errno.ENAMETOOLONG}]') or message.startswith(f'Error scanning {folder}/: [Errno {errno.ENAMETOOLONG}]')] == _scan_errors(lines)
	assert len(_scan_errors(lines)) >= 1 and _gone_lines(lines, folder) == []
	assert _lines(capsys, 'UNREADABLE', folder) == 1


# ---- D14: a listing kept per parent (spec section 2, item 4)

def _listings_of(monkeypatch, folder):
	'''The listings of folder (an absolute path) from now on, each by its path or by a handle of it, as a list that grows as os.scandir() is called.'''
	folder_id = (os.stat(folder).st_dev, os.stat(folder).st_ino)
	listings = []
	real_scandir = os.scandir
	def scandir(name='.'):
		if isinstance(name, int):
			st = os.fstat(name)
			if (st.st_dev, st.st_ino) == folder_id:
				listings.append(name)
		elif os.path.abspath(os.fsdecode(name)).rstrip('/') == folder:
			listings.append(name)
		return real_scandir(name)
	monkeypatch.setattr(os, 'scandir', scandir)
	return listings


def test_a_mass_deletion_while_the_walk_passes_lists_the_parent_at_most_twice(tmp_path, monkeypatch):
	# spec section 2, test 6 (D14): 200 sibling folders, all removed as the walk opens the first of them (an rm -rf of a build's
	# output while a full comparison passes): one listing of their parent, kept, tells the rest gone, rather than a listing a
	# folder. Each is still a FolderGone with its INFO line. Fails on 249ee52: the parent is listed 201 times (its own listing,
	# then once for each folder gone)
	root = str(tmp_path / 'm')
	parent = os.path.join(root, 'p')
	names = [f'd{i:03}' for i in range(200)]
	for name in names:
		os.makedirs(os.path.join(parent, name, 'sub'))
	# the first the walk opens: an unchanged folder is listed in the same order every time
	with os.scandir(parent) as listing:
		first = next(entry.name for entry in listing)
	def remove_all():
		for name in names:
			shutil.rmtree(os.path.join(parent, name), ignore_errors=True)
	on_folder_open(monkeypatch, os.path.join(parent, first), remove_all)
	listings = _listings_of(monkeypatch, parent)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = [rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors)]
	assert walked[0] == 'p/' and sorted(walked[1:]) == [f'p/{name}/' for name in names]
	assert len(listings) <= 2, listings
	assert sorted((rel, type(error)) for rel, error in errors) == [(f'p/{name}/', rv.FolderGone) for name in names]
	assert all(len(_gone_lines(lines, os.path.join(parent, name))) == 1 for name in names) and _scan_errors(lines) == []


def test_two_folders_gone_at_their_opens_are_judged_by_one_listing(tmp_path, monkeypatch):
	# round 0.55.7, spec 10 (was the Opus review of Task 7's Minor 1, D14): p/a and p/b are each removed just before their own open.
	# p holds nothing else, so both are set aside, one run of failed opens, and judged together at the end of p's listing by one
	# listing of p, made after both opens: it names neither. Both are a FolderGone with their INFO line and no ERROR line, and p is
	# listed twice: by its own handle, then once for the run. A listing made at the first failure would still name the second, which
	# is removed after it, and could not tell it gone. Fails on 446f4a5: p is listed three times, once for each folder gone
	root = str(tmp_path / 'm')
	parent = os.path.join(root, 'p')
	for name in ('a', 'b'):
		os.makedirs(os.path.join(parent, name, 'sub'))
		_removed_at_its_listing(monkeypatch, os.path.join(parent, name))
	listings = _listings_of(monkeypatch, parent)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = sorted(rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors))
	assert walked == ['p/', 'p/a/', 'p/b/']
	assert sorted((rel, type(error)) for rel, error in errors) == [('p/a/', rv.FolderGone), ('p/b/', rv.FolderGone)]
	assert [len(_gone_lines(lines, os.path.join(parent, name))) for name in ('a', 'b')] == [1, 1] and _scan_errors(lines) == []
	assert len(listings) == 2, listings


def test_a_parent_that_cannot_be_listed_leaves_the_folders_error_and_unreadable_lines(job, poll_fast, monkeypatch, capsys):
	# pin: the Opus and Haiku B reviews of Task 7: p/d cannot be opened (ENOENT, as name trouble on a FUSE mount gives it), and the
	# listing of p by its path, which tells whether d is gone, fails with EIO. Nothing tells d gone, so it keeps its ERROR line and its
	# UNREADABLE alert, and its rows stay: a rule that took any failed listing for "gone" would drop its rows from the next version
	# and say nothing. Fails on a walk that answers gone for any error of that listing
	seed_monitor(job, {'a.txt': 'a', 'p/d/x.txt': 'x', 'p/e.txt': 'e'})
	_settled(job)
	parent, folder = os.path.join(job.monitor, 'p'), os.path.join(job.monitor, 'p', 'd')
	_fail_open(monkeypatch, folder, errno.ENOENT)
	real_scandir = os.scandir
	def scandir(name='.'):
		if not isinstance(name, int) and os.path.abspath(os.fsdecode(name)).rstrip('/') == parent:
			raise OSError(errno.EIO, os.strerror(errno.EIO), name)
		return real_scandir(name)
	monkeypatch.setattr(os, 'scandir', scandir)
	lines = _walk_lines(monkeypatch)
	capsys.readouterr()
	_full(job)
	scan_errors = _scan_errors(lines)
	assert len(scan_errors) == 1 and scan_errors[0].startswith(f'Error scanning {folder}: [Errno {errno.ENOENT}] ') and _gone_lines(lines, folder) == []
	assert _lines(capsys, 'UNREADABLE', folder) == 1
	assert _row(job, 'p/d/x.txt') is not None


# ---- round 0.55.7, spec 10: the walk judges a run of failed opens with one listing of their parent

class _SortedListing:
	'''A listing of a folder by handle whose entries come sorted by name: an order the test sets, where a filesystem's own is its hash's.'''
	def __init__(self, listing):
		self._listing, self._entries = listing, iter(sorted(listing, key=lambda entry: entry.name))

	def __iter__(self):
		return self._entries

	def close(self):
		self._listing.close()


def _listed_by_name(monkeypatch, folder):
	'''The walk's listings of folder (an absolute path) by its handle come sorted by name from now on (_SortedListing).'''
	from tests.harness import listed_folder
	real_scandir = os.scandir
	def scandir(name='.'):
		listing = real_scandir(name)
		return _SortedListing(listing) if isinstance(name, int) and listed_folder(name) == folder else listing
	monkeypatch.setattr(os, 'scandir', scandir)


class _Verdicts(list):
	'''A walk's errors list that also notes each verdict, in order: ('gone', rel) for a FolderGone, ('error', rel) for another.'''
	def __init__(self, order):
		super().__init__()
		self._order = order

	def append(self, item):
		self._order.append(('gone' if isinstance(item[1], rv.FolderGone) else 'error', item[0]))
		super().append(item)


def test_a_walk_inside_a_folder_whose_subfolders_go_lists_it_once_for_the_wave(tmp_path, monkeypatch):
	# spec 10, the entry "A deletion running in a folder a walk is inside slows the walk": an rm -rf of p's 2,000 subfolders runs just
	# ahead of the walk inside p. From the walk's first yield inside p on, each is removed just before the walk opens it, so each is
	# there at p's listing and gone at its open: one run of failed opens, judged by one listing of p at the end of its listing. p is
	# listed twice, by its own handle and once for the wave; each name is yielded and a FolderGone with its INFO line, no ERROR line.
	# Fails on 446f4a5: p is listed about 2,001 times, as the names kept from each listing still hold the next folder
	root = str(tmp_path / 'm')
	parent = os.path.join(root, 'p')
	names = [f'd{i:04}' for i in range(2000)]
	for name in names:
		os.makedirs(os.path.join(parent, name))
	deleting = []
	real_open = os.open
	def opening(name, flags, *args, **kwargs):
		# the deletion, one folder ahead of the walk's open of it
		if deleting and flags & os.O_DIRECTORY and kwargs.get('dir_fd') is None and os.path.dirname(os.path.abspath(os.fsdecode(name))) == parent:
			shutil.rmtree(name, ignore_errors=True)
		return real_open(name, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	listings = _listings_of(monkeypatch, parent)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = []
	for _, rel, _ in rv.iter_tree_entries(root, errors=errors):
		walked.append(rel)
		if rel.startswith('p/'):
			deleting.append(rel)
	assert walked[0] == 'p/' and sorted(walked[1:]) == [f'p/{name}/' for name in names]
	assert len(listings) == 2, len(listings)
	assert sorted((rel, type(error)) for rel, error in errors) == [(f'p/{name}/', rv.FolderGone) for name in names]
	gone = sorted(message.partition(' was gone when the walk reached it: ')[0] for message, error in lines if not error and ' was gone when the walk reached it: ' in message)
	assert gone == [os.path.join(parent, name) for name in names] and _scan_errors(lines) == []


def test_a_name_the_parent_still_lists_that_cannot_be_opened_keeps_its_error(tmp_path, monkeypatch):
	# pin: spec 10: p/d, which p lists, cannot be opened (ENOENT every time, as name trouble on a FUSE mount gives it; a stand-in
	# here). It is set aside, and the listing of p that judges it still names it: it keeps its error as its open gave it (no
	# FolderGone) and its 'Error scanning' line, with no INFO line
	from tests.harness import write_tree
	root = str(tmp_path / 'm')
	write_tree(root, {'p/d/x.txt': 'x', 'p/e.txt': 'e'})
	folder = os.path.join(root, 'p', 'd')
	_fail_open(monkeypatch, folder, errno.ENOENT)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = sorted(rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors))
	assert walked == ['p/', 'p/d/', 'p/e.txt']
	# OSError(ENOENT, ...) is a FileNotFoundError
	assert [(rel, type(error), error.errno) for rel, error in errors] == [('p/d/', FileNotFoundError, errno.ENOENT)]
	scan_errors = _scan_errors(lines)
	assert len(scan_errors) == 1 and scan_errors[0].startswith(f'Error scanning {folder}: [Errno {errno.ENOENT}] ') and _gone_lines(lines, folder) == []


def test_a_folder_replaced_by_a_file_is_gone_at_once_with_no_listing(tmp_path, monkeypatch):
	# pin: spec 10: p/d replaced by a file before the walk opens it (ENOTDIR from an open that follows no link) is gone at once, a
	# FolderGone with its INFO line, and p is not listed for it: its one listing is by its own handle
	from tests.harness import write_tree
	root = str(tmp_path / 'm')
	write_tree(root, {'p/d/x.txt': 'x', 'p/e.txt': 'e'})
	parent, folder = os.path.join(root, 'p'), os.path.join(root, 'p', 'd')
	on_folder_open(monkeypatch, folder, _swap(folder, str(tmp_path / 'd.old'), 'file'))
	listings = _listings_of(monkeypatch, parent)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = sorted(rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors))
	assert walked == ['p/', 'p/d/', 'p/e.txt']
	assert [(rel, type(error), error.errno) for rel, error in errors] == [('p/d/', rv.FolderGone, errno.ENOTDIR)]
	assert len(_gone_lines(lines, folder)) == 1 and _scan_errors(lines) == []
	assert len(listings) == 1, listings


def test_a_set_aside_name_is_judged_before_the_next_file_is_yielded(tmp_path, monkeypatch):
	# pin: spec 10: p lists folder a, then file f (its listing sorted by name here). a is removed at its open and set aside; the
	# listing of p that judges it is made at f, before f is yielded: a single failure is judged at its next sibling, within moments,
	# as 0.55.6 judges it at once. Fails on a walk that judges only at the end of p's listing
	from tests.harness import write_tree
	root = str(tmp_path / 'm')
	write_tree(root, {'p/a/x.txt': 'x', 'p/f': 'f'})
	parent = os.path.join(root, 'p')
	_removed_at_its_listing(monkeypatch, os.path.join(parent, 'a'))
	_listed_by_name(monkeypatch, parent)
	order = []
	errors = _Verdicts(order)
	for _, rel, _ in rv.iter_tree_entries(root, errors=errors):
		order.append(('yield', rel))
	assert order.index(('gone', 'p/a/')) < order.index(('yield', 'p/f'))
	assert [(rel, type(error)) for rel, error in errors] == [('p/a/', rv.FolderGone)]


def test_a_set_aside_name_is_judged_right_after_the_next_folder_opens(tmp_path, monkeypatch):
	# pin: spec 10: p lists folder a, then folder b (sorted by name here). a is removed at its open and set aside; the listing of p
	# that judges it is made right after b's open, before anything in b is yielded, not after b's whole subtree. Fails on a walk that
	# judges only at p's next file or the end of its listing
	from tests.harness import write_tree
	root = str(tmp_path / 'm')
	write_tree(root, {'p/a/x.txt': 'x', 'p/b/c/y.txt': 'y', 'p/b/z.txt': 'z'})
	parent = os.path.join(root, 'p')
	_removed_at_its_listing(monkeypatch, os.path.join(parent, 'a'))
	_listed_by_name(monkeypatch, parent)
	order = []
	errors = _Verdicts(order)
	for _, rel, _ in rv.iter_tree_entries(root, errors=errors):
		order.append(('yield', rel))
	below_b = [index for index, (kind, rel) in enumerate(order) if kind == 'yield' and rel.startswith('p/b/') and rel != 'p/b/']
	assert len(below_b) == 3 and order.index(('gone', 'p/a/')) < min(below_b)
	assert [(rel, type(error)) for rel, error in errors] == [('p/a/', rv.FolderGone)]


def test_a_parent_gone_with_its_set_aside_folders_takes_every_one_for_gone(tmp_path, monkeypatch):
	# pin: spec 10: p is removed whole (rm -rf p) at the walk's open of the first of its folders: the open of each answers ENOENT, and
	# the listing of p that judges them fails with ENOENT too, which takes every one for gone: each a FolderGone with its INFO line,
	# no ERROR line
	root = str(tmp_path / 'm')
	parent = os.path.join(root, 'p')
	names = ['a', 'b', 'c']
	for name in names:
		os.makedirs(os.path.join(parent, name, 'sub'))
	def remove_parent():
		if os.path.isdir(parent):
			shutil.rmtree(parent)
	for name in names:
		on_folder_open(monkeypatch, os.path.join(parent, name), remove_parent, by_path=False)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = sorted(rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors))
	assert walked == ['p/'] + [f'p/{name}/' for name in names]
	assert sorted((rel, type(error)) for rel, error in errors) == [(f'p/{name}/', rv.FolderGone) for name in names]
	assert [len(_gone_lines(lines, os.path.join(parent, name))) for name in names] == [1, 1, 1] and _scan_errors(lines) == []


# the listings of p that 0.55.6 (446f4a5) makes in each deletion below, counted by running this test there: its own handle,
# then one listing per failed open that its kept names could not tell gone
_LISTINGS_ON_0556 = {'every_other': 2, 'shuffled': 34}


@pytest.mark.parametrize('order', ['every_other', 'shuffled'])
def test_a_deletion_in_another_order_than_the_walks_lists_the_parent_no_more_than_0556(tmp_path, monkeypatch, order):
	# pin: spec 10, the build's change to it: a deletion inside p that does not follow the walk's order, as rm -rf p/* does where the
	# filesystem lists in hash order, or a deletion of some of p's folders. every_other: every other one of p's 2,000 folders (in
	# the walk's order, sorted by name here) is removed at the walk's first open in p, before the walk reaches them. shuffled: at
	# each open of one of p's folders, one more, the next of a seeded shuffle, is removed first, a deletion at the walk's pace. A
	# failed open whose name the last listing of p already lacks is gone at once, as 0.55.6 tells it, so p is listed no more often
	# than 0.55.6 lists it, and each folder removed before its open is a FolderGone with its INFO line, no ERROR line. Fails on the
	# spec's design, which lists p once per run of failed opens and lost the names: about 1,001 listings for every_other
	import random
	root = str(tmp_path / 'm')
	parent = os.path.join(root, 'p')
	names = [f'd{i:04}' for i in range(2000)]
	for name in names:
		os.makedirs(os.path.join(parent, name))
	if order == 'every_other':
		pending = [os.path.join(parent, name) for name in names[1::2]]
	else:
		pending = [os.path.join(parent, name) for name in names]
		random.Random(1).shuffle(pending)
		pending.reverse()
	gone_at_open = set()
	real_open = os.open
	def opening(name, flags, *args, **kwargs):
		if flags & os.O_DIRECTORY and kwargs.get('dir_fd') is None and os.path.dirname(os.path.abspath(os.fsdecode(name))) == parent:
			for _ in range(len(pending) if order == 'every_other' else min(1, len(pending))):
				os.rmdir(pending.pop())
			if not os.path.lexists(name):
				gone_at_open.add(os.path.basename(name))
		return real_open(name, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	_listed_by_name(monkeypatch, parent)
	listings = _listings_of(monkeypatch, parent)
	lines = _walk_lines(monkeypatch)
	errors = []
	walked = [rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors)]
	assert walked == ['p/'] + [f'p/{name}/' for name in names]
	assert len(listings) <= _LISTINGS_ON_0556[order], len(listings)
	assert sorted((rel, type(error)) for rel, error in errors) == [(f'p/{name}/', rv.FolderGone) for name in sorted(gone_at_open)]
	gone_lines = [message for message, error in lines if not error and ' was gone when the walk reached it: ' in message]
	assert len(gone_at_open) > 100 and len(gone_lines) == len(gone_at_open) and _scan_errors(lines) == []


# ---- P12: only the reads' OSError caught (spec section 2, item 5)

def test_a_walk_raises_what_its_skip_raises(tmp_path):
	# spec section 2, test 8 (P12): a bug in what the walk calls between its reads (here its skip, at the bottom of a deep tree) is
	# raised to the caller with its traceback, not taken for an unreadable folder. And with that exception and its traceback still
	# held, every listing the walk had open is closed: the traceback keeps the walk's frame, so only the walk's own finally closes
	# them (a walk stopped early by a break or a close() is freed with its listings anyway). Fails on 249ee52: the ValueError is
	# swallowed as an unreadable folder (the one whose listing called the skip), with an "Error scanning" line, and the walk goes on
	from tests.harness import deep_tree
	from tests.test_deep_trees import open_fds
	root = str(tmp_path / 't')
	depth = 20
	deep_tree(root, depth)
	bottom = 'd/' * depth
	def skip(rel):
		if rel == bottom:
			raise ValueError(f'a bug at {rel}')
		return False
	before = open_fds()
	with pytest.raises(ValueError) as excinfo:
		list(rv.iter_tree_entries(root, skip=skip))
	assert open_fds() == before
	assert str(excinfo.value) == f'a bug at {bottom}' and excinfo.traceback[-1].name == 'skip'


@pytest.mark.parametrize('raised_by', ['skip', 'consumer'])
def test_a_walk_raises_an_oserror_of_its_skip_or_its_consumer_as_it_is(tmp_path, monkeypatch, raised_by):
	# ruling R17 (the walk's loop shape), a pin of P12 for what is an OSError: the walk catches an OSError of its own reads only, so
	# one that the skip raises (a bug in it that reads a file, say) or one thrown into the walk at a yield (the caller's own) is no
	# unreadable folder either: it leaves the walk as it is, with no ERROR line and no errors entry, and, with it and its traceback
	# held, every listing the walk had open is closed. Fails on a walk whose catch cannot tell its reads from its body: the OSError
	# is taken as the folder's error (an ERROR line, an errors entry) and the walk goes on
	from tests.harness import deep_tree
	from tests.test_deep_trees import open_fds
	root = str(tmp_path / 't')
	depth = 20
	deep_tree(root, depth)
	bottom = 'd/' * depth
	def skip(rel):
		if raised_by == 'skip' and rel == bottom:
			raise OSError(errno.EIO, 'a bug in the skip', rel)
		return False
	lines = _walk_lines(monkeypatch)
	errors = []
	before = open_fds()
	with pytest.raises(OSError) as excinfo:
		walk = rv.iter_tree_entries(root, skip=skip, errors=errors)
		for _, rel, _ in walk:
			if raised_by == 'consumer' and rel == bottom:
				walk.throw(OSError(errno.EIO, 'thrown in by the caller', rel))
	assert open_fds() == before
	assert excinfo.value.errno == errno.EIO and excinfo.value.strerror == ('a bug in the skip' if raised_by == 'skip' else 'thrown in by the caller')
	assert errors == [] and _scan_errors(lines) == []


class _FailingListing:
	'''
	A listing of a folder by handle, as os.scandir(fd) gives one, whose entries come sorted by name and which fails with EIO as a folder
	on a dying disk does: its next entry after `served` entries (fail_at 'next'), or the is_dir() of the entry with the name `name`
	(fail_at 'is_dir', the way a DirEntry whose type the filesystem does not give stats through the handle).
	'''
	def __init__(self, listing, fail_at, served=1, name=None):
		self._listing, self._fail_at, self._name = listing, fail_at, name
		self._entries = iter(sorted(listing, key=lambda entry: entry.name))
		self._served = served

	def __enter__(self):
		return self

	def __exit__(self, *_):
		self.close()

	def __iter__(self):
		return self

	def __next__(self):
		if self._fail_at == 'next' and not self._served:
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		self._served -= 1
		entry = next(self._entries)
		return _FailingEntry(entry) if self._fail_at == 'is_dir' and entry.name == self._name else entry

	def close(self):
		self._listing.close()


class _FailingEntry:
	def __init__(self, entry):
		self.name = entry.name

	def is_dir(self, *, follow_symlinks=True):
		raise OSError(errno.EIO, os.strerror(errno.EIO), self.name)


@pytest.mark.parametrize('fail_at', ['next', 'is_dir'])
def test_an_oserror_of_a_listings_next_entry_or_an_entrys_type_is_the_folders_error(tmp_path, monkeypatch, fail_at):
	# pin: ruling R17, the reads the walk catches (P12): d is listed and its entries x then y come, the next entry after x, or the
	# type of y, failing with EIO. That is d's error and no other's: the entry before it is yielded, d gets its ERROR line and its
	# errors entry (no FolderGone), and the walk goes on with the next folder and its files. It passes on 249ee52 too, whose broad
	# catch took these errors as well: it keeps what the narrower catch must not lose, and fails on a walk with no catch of its
	# reads (the OSError leaves the walk)
	from tests.harness import listed_folder, write_tree
	from tests.test_deep_trees import open_fds
	root = str(tmp_path / 'm')
	write_tree(root, {'a.txt': 'a', 'd/x.txt': 'x', 'd/y.txt': 'y', 'e/z.txt': 'z'})
	folder = os.path.join(root, 'd')
	real_scandir = os.scandir
	def scandir(name='.'):
		listing = real_scandir(name)
		if isinstance(name, int) and listed_folder(name) == folder:
			return _FailingListing(listing, fail_at, name='y.txt')
		return listing
	monkeypatch.setattr(os, 'scandir', scandir)
	lines = _walk_lines(monkeypatch)
	errors = []
	before = open_fds()
	walked = [rel for _, rel, _ in rv.iter_tree_entries(root, errors=errors)]
	assert open_fds() == before
	assert sorted(walked) == ['a.txt', 'd/', 'd/x.txt', 'e/', 'e/z.txt']
	assert [(rel, type(error), error.errno) for rel, error in errors] == [('d/', OSError, errno.EIO)]
	scan_errors = _scan_errors(lines)
	assert len(scan_errors) == 1 and scan_errors[0].startswith(f'Error scanning {folder}: [Errno {errno.EIO}] ')


@pytest.mark.parametrize('version', ['none', 'in_place'], ids=['first_version', 'full_comparison'])
def test_a_start_whose_skip_raises_fails_the_attempt(job, poll_fast, monkeypatch, version):
	# spec section 2, test 8 (P12), the backuper's half: the job's skip list raises a ValueError at d/ (a bug in it), and the
	# start's walk raises it: the attempt fails with it, and nothing is committed. With no version the walk is the first version's
	# (do_backup()'s, with first_skip); with one in place it is the full comparison's (compare_scopes()): the two walks a start makes.
	# Fails on 249ee52: the walk swallows it as an unreadable folder, the one whose listing called the skip (here the monitored
	# folder), so the attempt fails as "cannot read <the monitored folder>: a bug in the skip list", and with the skip at a deeper
	# folder it would commit V0 without that one
	from tests.harness import wait_until
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	before = _settled(job) if version == 'in_place' else []
	real = rv.SkipList.skips
	def skips(self, rel):
		if rel == 'd/':
			raise ValueError('a bug in the skip list')
		return real(self, rel)
	monkeypatch.setattr(rv.SkipList, 'skips', skips)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	# the backuper as a start runs it, its watches in place
	startup = rv.JobStartup(job.job_name, job.monitor)
	startup.watching.set()
	queue, lock, flag, ready = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), threading.Event()
	ready.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, ready),
		kwargs=dict(startup=startup, job=control), daemon=True)
	thread.start()
	try:
		wait_until(lambda: control.failure is not None or len(committed_versions(job)) > len(before), message='the attempt neither failed nor committed')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()
	assert committed_versions(job) == before
	assert control.failure is not None and control.failure.reason == 'ValueError: a bug in the skip list'


# ---- F4's check meets two cases the copy answers otherwise (the final review's measurement, F-fix): a file another process
# holds a write lease on, and an entry under a folder the version has no row of

# a holder of a write lease, as knfsd (a write delegation), Samba (kernel oplocks) or any F_SETLEASE caller is: it lets the
# lease go some time after the break begins, as a client returns a delegation. A blocking open waits for that; one with
# O_NONBLOCK fails at once with EWOULDBLOCK, though the break still begins (fcntl(2)). 1.5 s is longer than the check's
# comparison after the drop takes (milliseconds), so the comparison's own check meets the lease too
LEASE_HOLDER = '''
import fcntl, os, signal, sys, time
fd = os.open(sys.argv[1], os.O_RDWR)
try:
	fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
except OSError as e:
	print('refused', e.errno, flush=True)
	sys.exit(0)
def broken(*_):
	time.sleep(1.5)
	fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
signal.signal(signal.SIGIO, broken)
print('held', flush=True)
sys.stdin.read()
'''


def test_a_file_under_another_processs_write_lease_is_backed_up_as_on_main(job, poll_fast, capsys):
	# fails on 260f399: the check's open (O_NONBLOCK) fails at once with EWOULDBLOCK, the file is classed unreadable, and the batch
	# is dropped with an UNREADABLE line and no copy, where main's blocking cp waits for the lease to break and backs it up. A real
	# lease, taken by a helper process (it needs the file's owner and no other open of it)
	import subprocess
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	with open(path, 'w') as f:
		f.write('b, longer')
	holder = subprocess.Popen([sys.executable, '-c', LEASE_HOLDER, path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
	try:
		said = holder.stdout.readline().strip()
		if said.startswith('refused'):
			pytest.skip(f'this filesystem takes no write lease ({said})')
		# a helper that died before saying anything is a failure of the test, not of the filesystem
		assert said == 'held', f'the lease helper said {said!r} and exited {holder.poll()}'
		capsys.readouterr()
		_events(job, [(False, 'modify', 'b.txt', None)])
	finally:
		holder.stdin.close()
		holder.wait(timeout=30)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	with open(os.path.join(versions[-1], 'b.txt')) as f:
		assert f.read() == 'b, longer'
	assert _lines(capsys, 'UNREADABLE', path) == 0


# ---- spec section 3 (D2, D1): a comparison waits for a leased file as cp does, and the check reads the last 64 KiB of the file it
# opens, so a file whose tail cannot be read drops out there

def _matched(job):
	'''The vault's matched time (VaultManifest.matched).'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.matched
	finally:
		manifest.close()


def test_a_full_comparison_waits_for_a_leased_file_and_finds_it_unchanged(job, poll_fast, capsys):
	# fails on main ("Error comparing <path>: [Errno 11] Resource temporarily unavailable, treating as modify", and a version that
	# changes nothing): b.txt matches its record by size and mtime, and the helper holds a write lease on it through a full
	# comparison, letting go 1.5 s after the break begins. The comparison's tail read waits for that, as cp's open does
	import subprocess
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	holder = subprocess.Popen([sys.executable, '-c', LEASE_HOLDER, path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
	try:
		said = holder.stdout.readline().strip()
		if said.startswith('refused'):
			pytest.skip(f'this filesystem takes no write lease ({said})')
		assert said == 'held', f'the lease helper said {said!r} and exited {holder.poll()}'
		capsys.readouterr()
		began = time.monotonic()
		assert _full(job) is True
		took = time.monotonic() - began
	finally:
		holder.stdin.close()
		holder.wait(timeout=30)
	out = capsys.readouterr()
	assert 'Error comparing' not in out.out + out.err
	assert committed_versions(job) == before
	assert took >= 1


def test_a_fifo_swapped_in_after_the_ewouldblock_does_not_hold_the_comparison(tmp_path, monkeypatch):
	# fails on main at once, never by blocking: main raises the EWOULDBLOCK itself. A stand-in on os.open answers the non-blocking
	# open of f with EWOULDBLOCK, as a lease does, after putting a FIFO with no writer at f's place, so the reopen meets the FIFO:
	# its O_PATH handle cannot block, and its fstat refuses it as "Not a regular file", where a blocking open would wait for ever
	path = str(tmp_path / 'f')
	with open(path, 'w') as f:
		f.write('f')
	real_open = os.open
	swapped = []
	def opening(target, flags, *args, **kwargs):
		if not swapped and os.fspath(target) == path and flags & os.O_NONBLOCK:
			swapped.append(True)
			os.remove(path)
			os.mkfifo(path)
			raise BlockingIOError(errno.EWOULDBLOCK, os.strerror(errno.EWOULDBLOCK), target)
		return real_open(target, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	outcome = []
	def hash_it():
		try:
			outcome.append(rv.hash_file(path, 1))
		except OSError as e:
			outcome.append(e)
	worker = threading.Thread(target=hash_it, daemon=True)
	worker.start()
	worker.join(timeout=5)
	if worker.is_alive():
		# a writer's open lets a blocked reader's open return, so the thread does not outlive the test
		os.close(real_open(path, os.O_WRONLY | os.O_NONBLOCK))
	assert not worker.is_alive(), 'hash_file blocked on the FIFO'
	assert swapped and isinstance(outcome[0], OSError)
	assert (outcome[0].errno, outcome[0].strerror) == (errno.EINVAL, 'Not a regular file'), outcome[0]


@pytest.mark.parametrize('stopping', [True, False], ids=['stopping', 'running'])
def test_a_stopping_daemon_does_not_wait_for_a_lease_to_break(tmp_path, monkeypatch, stopping):
	# fails on b73897c with GREEN_LIGHT clear: the opener meets EWOULDBLOCK (a stand-in on the non-blocking open, as a lease answers it)
	# and reopens the file through its O_PATH handle and a blocking open, which waits for the lease to break (the lease-break time, 45 s
	# by default), and every comparison still queued on the pool would wait again. A stopping daemon raises the BlockingIOError at once
	# and opens nothing more; a running one (the pin) reopens, as cp's open waits, and hashes the file
	path = str(tmp_path / 'f')
	with open(path, 'w') as f:
		f.write('f')
	real_open = os.open
	reopened = []
	def opening(target, flags, *args, **kwargs):
		if os.fspath(target) == path and flags & os.O_NONBLOCK:
			raise BlockingIOError(errno.EWOULDBLOCK, os.strerror(errno.EWOULDBLOCK), target)
		if flags & os.O_PATH or os.fspath(target).startswith('/proc/self/fd/'):
			reopened.append(os.fspath(target))
		return real_open(target, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	try:
		if stopping:
			rv.GREEN_LIGHT.clear()
			with pytest.raises(BlockingIOError):
				rv.hash_file(path, 1)
			assert reopened == []
		else:
			assert rv.hash_file(path, 1) == rv.xxhash.xxh64(b'f').hexdigest()
			assert len(reopened) == 2
	finally:
		rv.GREEN_LIGHT.set()


@pytest.mark.parametrize('changed', [True, False], ids=['changed', 'unchanged'])
def test_a_file_whose_tail_cannot_be_read_makes_no_version(job, poll_fast, monkeypatch, capsys, changed):
	# fails on main (a version that changes nothing): b.txt opens and its read fails with EIO (a bad sector under its tail), at the
	# check's read (os.pread of a handle of its inode). Changed, it was rewritten and its modify is a batch's only entry; unchanged, a
	# full comparison meets it, its tail failing there too (rv.hash_file), which logs "Error comparing ..., treating as modify". The
	# check drops it with one UNREADABLE line, and the matched time stays
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	if changed:
		with open(path, 'w') as f:
			f.write('b, longer')
	st = os.lstat(path)
	real_pread = os.pread
	def pread(fd, length, offset):
		held = os.fstat(fd)
		if (held.st_dev, held.st_ino) == (st.st_dev, st.st_ino):
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return real_pread(fd, length, offset)
	monkeypatch.setattr(os, 'pread', pread)
	if not changed:
		real_hash = rv.hash_file
		def hash_file(target, *args, **kwargs):
			if os.path.abspath(target) == path:
				raise OSError(errno.EIO, os.strerror(errno.EIO), target)
			return real_hash(target, *args, **kwargs)
		monkeypatch.setattr(rv, 'hash_file', hash_file)
	matched = _matched(job)
	capsys.readouterr()
	if changed:
		_events(job, [(False, 'modify', 'b.txt', None)])
	else:
		assert _full(job) is True
	out = capsys.readouterr()
	assert committed_versions(job) == before
	assert (out.out + out.err).count(f'UNREADABLE: {path}: ') == 1
	# the file has a last copy: the line says it stays
	assert [line for line in (out.out + out.err).splitlines() if f'UNREADABLE: {path}: ' in line][0].endswith('; keeping its last backed-up copy')
	assert changed or f'Error comparing {path}: ' in out.out + out.err
	assert _matched(job) == matched


def test_a_fifo_swapped_in_after_the_checks_lstat_counts_as_a_change(job, poll_fast, monkeypatch, capsys):
	# pin (review focus 4): the check's lstat sees a regular file f, then a FIFO is put at f's place, which its open takes without
	# blocking (O_NONBLOCK). An entry of another kind changes the version, as the lstat pass counts one, and the tail read of a FIFO,
	# which fails (ESPIPE), must not make it an unreadable file
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'f': 'f'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'f')
	real_lstat = os.lstat
	swapped = []
	def lstat(target, *args, **kwargs):
		got = real_lstat(target, *args, **kwargs)
		if not swapped and os.fspath(target) == path:
			swapped.append(True)
			os.remove(path)
			os.mkfifo(path)
		return got
	capsys.readouterr()
	with monkeypatch.context() as patch:
		patch.setattr(os, 'lstat', lstat)
		manifest = rv.VaultManifest(job.job_vault)
		try:
			dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'f', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
		finally:
			manifest.close()
	assert swapped and dropped is False
	assert _lines(capsys, 'UNREADABLE', path) == 0


def test_a_socket_swapped_in_after_the_checks_lstat_counts_as_a_change(job, poll_fast, monkeypatch, capsys):
	# fails on b73897c: the check's lstat sees a regular file f, then a socket is put at f's place, which no open takes (ENXIO): the
	# check read it as an unreadable file and dropped the batch with a false UNREADABLE line. An entry of another kind changes the
	# version (cp -a copies it as itself), as the FIFO's case above, which opens. The socket is bound at a short relative name (a
	# socket's path holds 107 bytes) and renamed into place
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'f': 'f'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'f')
	real_lstat = os.lstat
	swapped = []
	sockets = []
	def lstat(target, *args, **kwargs):
		got = real_lstat(target, *args, **kwargs)
		if not swapped and os.fspath(target) == path:
			swapped.append(True)
			bound = socket.socket(socket.AF_UNIX)
			sockets.append(bound)
			with monkeypatch.context() as inside:
				inside.chdir(job.monitor)
				bound.bind('f.sock')
			os.replace(os.path.join(job.monitor, 'f.sock'), path)
		return got
	capsys.readouterr()
	try:
		with monkeypatch.context() as patch:
			patch.setattr(os, 'lstat', lstat)
			manifest = rv.VaultManifest(job.job_vault)
			try:
				dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'f', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
			finally:
				manifest.close()
	finally:
		for bound in sockets:
			bound.close()
	assert swapped and stat.S_ISSOCK(os.lstat(path).st_mode)
	assert dropped is False
	assert _lines(capsys, 'UNREADABLE', path) == 0


def test_a_link_swapped_in_after_the_checks_lstat_counts_as_a_change_and_is_not_followed(job, poll_fast, monkeypatch, capsys):
	# fails before the fix wave's FW3 (the final review's s13 (3)): the check's lstat sees a regular file f, then a link is put at f's
	# place, which the check's open followed: here to a path that is not there, so the check took f for gone ("Not tracking f: source
	# no longer exists") and dropped the batch, which the replay would have given the link (cp -a copies it as itself); to a file
	# elsewhere it read that file's last 64 KiB. The open takes no link now (ELOOP): an entry of another kind changes the version, as
	# the FIFO's and the socket's above
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'f': 'f'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'f')
	real_lstat = os.lstat
	swapped = []
	def lstat(target, *args, **kwargs):
		got = real_lstat(target, *args, **kwargs)
		if not swapped and os.fspath(target) == path:
			swapped.append(True)
			os.remove(path)
			os.symlink(os.path.join(job.root, 'nowhere'), path)
		return got
	capsys.readouterr()
	with monkeypatch.context() as patch:
		patch.setattr(os, 'lstat', lstat)
		manifest = rv.VaultManifest(job.job_vault)
		try:
			dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'f', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
		finally:
			manifest.close()
	assert swapped and os.path.islink(path)
	out = capsys.readouterr()
	assert dropped is False
	assert 'source no longer exists' not in out.out + out.err and f'UNREADABLE: {path}: ' not in out.out + out.err


@pytest.mark.parametrize('failing', ['this_version', 'the_version_before'])
def test_the_unreadable_lines_end_says_when_a_place_cannot_be_looked_at(tmp_path, monkeypatch, failing):
	# fails before the fix wave's FW6 (the final review's s04): unreadable_end() read an lstat that fails (EIO, EACCES) as nothing there
	# (os.path.lexists()), so the UNREADABLE line said 'left out of this version' of a copy that may still be in it, or 'which may be
	# damaged' of a last backed-up copy. Only ENOENT and ENOTDIR are nothing there: any other error is said as what it is
	dest, previous = str(tmp_path / 'this'), str(tmp_path / 'before')
	for path in (dest, previous):
		open(path, 'w').close()
	_fail_lstat(monkeypatch, dest if failing == 'this_version' else previous, errno.EIO)
	if failing == 'this_version':
		assert rv.unreadable_end(dest, previous) == 'what this version holds for it cannot be looked at (Input/output error)'
	else:
		assert rv.unreadable_end(dest, previous) == 'keeping the copy this version holds, which may be one a cut backup made, and damaged: the version before cannot be looked at (Input/output error)'


def test_the_unreadable_lines_end_says_when_the_version_before_cannot_be_looked_at_for_a_file_left_out(tmp_path, monkeypatch):
	# fails before the residual round's W2 (the fix wave's second-opinion finding on FW6): with nothing at this version's place the ending was
	# 'left out of this version' before the version before's place was looked at, so an I/O error there went unnamed, where the README says
	# the ending names it. The ending stays as it was where that place is not there, or is
	dest, previous = str(tmp_path / 'this'), str(tmp_path / 'before')
	assert rv.unreadable_end(dest, None) == 'left out of this version'
	assert rv.unreadable_end(dest, previous) == 'left out of this version'
	open(previous, 'w').close()
	assert rv.unreadable_end(dest, previous) == 'left out of this version'
	_fail_lstat(monkeypatch, previous, errno.EIO)
	assert rv.unreadable_end(dest, previous) == 'left out of this version; the version before cannot be looked at (Input/output error)'


def test_an_unchanged_readable_file_compares_as_unchanged(job, poll_fast, capsys):
	# pin: a full comparison reads each file's tail through its non-blocking open, which a file no lease is on takes at once
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b' * (rv.HASH_SIZE + 10)})
	before = _settled(job)
	capsys.readouterr()
	assert _full(job) is True
	out = capsys.readouterr()
	assert committed_versions(job) == before
	assert 'Error comparing' not in out.out + out.err and 'UNREADABLE' not in out.out + out.err


@pytest.mark.parametrize('where', ['comparison', 'check'])
def test_a_file_deleted_between_its_lstat_and_its_tail_read_is_handled_as_on_main(job, poll_fast, monkeypatch, capsys, where):
	# pin: b.txt goes after its lstat. At a full comparison it goes at the tail read's open: the comparison's error line, then the
	# check's lstat finds it gone ("Not tracking"), and no version. At the check of a batch, it goes just after the check's open, and
	# its tail is read through the handle: a change, as main's open counted it, and the version drops it. Neither is unreadable. The
	# comparison's removal moves the top folder's mtime forward, and the test sets it back (os.utime) as a full comparison checks the
	# root's own mtime against the newest version's record (spec 8): where that record is kept (as root), a moved mtime alone would make a
	# version of the root
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	root_times = os.lstat(job.monitor)
	if where == 'check':
		with open(path, 'w') as f:
			f.write('b, longer')
	real_open = os.open
	gone = []
	def opening(target, flags, *args, **kwargs):
		if gone or os.fspath(target) != path or not flags & os.O_NONBLOCK:
			return real_open(target, flags, *args, **kwargs)
		gone.append(True)
		if where == 'comparison':
			os.remove(path)
			os.utime(job.monitor, ns=(root_times.st_atime_ns, root_times.st_mtime_ns))
			return real_open(target, flags, *args, **kwargs)
		fd = real_open(target, flags, *args, **kwargs)
		os.remove(path)
		return fd
	monkeypatch.setattr(os, 'open', opening)
	capsys.readouterr()
	if where == 'comparison':
		assert _full(job) is True
	else:
		_events(job, [(False, 'modify', 'b.txt', None)])
	out = capsys.readouterr()
	text = out.out + out.err
	assert gone and 'UNREADABLE' not in text
	versions = committed_versions(job)
	if where == 'comparison':
		assert f'Error comparing {path}: [Errno {errno.ENOENT}] ' in text and text.count('Not tracking b.txt: source no longer exists') == 1
		assert versions == before
	else:
		assert len(versions) == len(before) + 1 and not os.path.lexists(os.path.join(versions[-1], 'b.txt'))


def test_a_new_file_whose_tail_cannot_be_read_is_left_out_and_its_line_says_so(job, poll_fast, monkeypatch, capsys):
	# the check drops a new file it cannot read (as the test above drops a changed one), and its UNREADABLE line says it is left out of the
	# version: there is no last copy to keep. The line ended "keeping its last backed-up copy" on 0.55.5
	seed_monitor(job, {'a.txt': 'a'})
	before = _settled(job)
	seed_monitor(job, {'new.txt': 'n'})
	path = os.path.join(job.monitor, 'new.txt')
	st = os.lstat(path)
	real_pread = os.pread
	def pread(fd, length, offset):
		held = os.fstat(fd)
		if (held.st_dev, held.st_ino) == (st.st_dev, st.st_ino):
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return real_pread(fd, length, offset)
	monkeypatch.setattr(os, 'pread', pread)
	capsys.readouterr()
	_events(job, [(False, 'create', 'new.txt', None)])
	out = capsys.readouterr()
	assert committed_versions(job) == before
	lines = [line for line in (out.out + out.err).splitlines() if f'UNREADABLE: {path}: ' in line]
	assert len(lines) == 1 and lines[0].endswith('; left out of this version'), lines


def test_a_readable_change_beside_a_file_whose_tail_cannot_be_read_commits(job, poll_fast, monkeypatch, capsys):
	# pin: the check's read of b.txt fails (EIO at os.pread), and it goes on to a.txt, a readable change, so the batch commits; b.txt's
	# copy fails as cp fails on a read error, and it keeps its last copy with its UNREADABLE line, once. b.txt leads the batch (checked:
	# the batch is [b.txt, a.txt] for these events), and the stand-in records each read, so the test asserts the check met the
	# unreadable file first and then read the readable one: it fails when the check stops at an unreadable entry (the batch is then
	# dropped to a comparison, which finds a.txt's change: the same version, a second walk), or never reads b.txt
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'b.txt')
	with open(path, 'w') as f:
		f.write('b, longer')
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('a changed')
	st = os.lstat(path)
	other = os.lstat(os.path.join(job.monitor, 'a.txt'))
	real_pread = os.pread
	read = []
	def pread(fd, length, offset):
		held = os.fstat(fd)
		if (held.st_dev, held.st_ino) == (st.st_dev, st.st_ino):
			read.append('b.txt')
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		if (held.st_dev, held.st_ino) == (other.st_dev, other.st_ino):
			read.append('a.txt')
		return real_pread(fd, length, offset)
	monkeypatch.setattr(os, 'pread', pread)
	real_check = rv.entries_all_drop_out
	checks = []
	def check(*args, **kwargs):
		checks.append(True)
		return real_check(*args, **kwargs)
	monkeypatch.setattr(rv, 'entries_all_drop_out', check)
	real_command = rv.copy_command
	def copy_command(source_path, dest_path):
		if source_path == path:
			return ['sh', '-c', 'printf "%s\\n" "$1" >&2; exit 1', 'sh', f"cp: error reading '{source_path}': Input/output error", dest_path]
		return real_command(source_path, dest_path)
	monkeypatch.setattr(rv, 'copy_command', copy_command)
	capsys.readouterr()
	_events(job, [(False, 'modify', 'b.txt', None), (False, 'modify', 'a.txt', None)])
	# the check read the unreadable file first, failed it, and went on to the readable one, whose read it stopped at: once, the batch
	# not dropped to a comparison (a check that stops at an unreadable entry says the batch drops out, and do_backup() compares as
	# one with none: the same version, a second walk)
	assert read == ['b.txt', 'a.txt'] and len(checks) == 1
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	with open(os.path.join(versions[-1], 'a.txt')) as f:
		assert f.read() == 'a changed'
	with open(os.path.join(versions[-1], 'b.txt')) as f:
		assert f.read() == 'b'
	seen = capsys.readouterr()
	lines = [line for line in (seen.out + seen.err).splitlines() if f'UNREADABLE: {path}: ' in line]
	assert len(lines) == 1 and lines[0].endswith('; keeping its last backed-up copy'), lines


def _a_version_lacking_the_folder_with_the_files(job, monkeypatch):
	'''
	The state a folder with no row comes from: a batch's copy walk of p/ could not list p/s (EIO), so the newest version holds p/s
	and not p/s/t, whose files are in the monitored tree. Returns the versions before the next batch.
	'''
	from tests.harness import commit_with_a_subfolder_unlisted
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	seed_monitor(job, {'p/s/t/r.txt': 'r', 'p/s/t/u.txt': 'u'})
	versions = commit_with_a_subfolder_unlisted(job, monkeypatch, 'p/', 'p/s')
	assert os.path.isdir(os.path.join(versions[-1], 'p', 's')) and not os.path.lexists(os.path.join(versions[-1], 'p', 's', 't'))
	return versions


@needs_unreadable
def test_an_unreadable_file_under_a_folder_the_version_has_no_row_of_commits_the_folder(job, poll_fast, monkeypatch, capsys):
	# fails on 260f399: a folder's copy walk that could not list p/s (EIO) left p/s/t out of the version, with no row. copy_path() copies
	# it whole for an entry below it, as main does for every batch: the check never asked, dropped a batch of only an unreadable file
	# under it, and the folder's readable file stayed out of the newest version until a readable event under it or the next full
	# comparison
	from tests.harness import event_entry
	before = _a_version_lacking_the_folder_with_the_files(job, monkeypatch)
	path = os.path.join(job.monitor, 'p', 's', 't', 'u.txt')
	os.chmod(path, 0)
	capsys.readouterr()
	_, manifest, committed = _backup(job, OrderedDict([event_entry(job, 'p/s/t/u.txt', 'modify')]))
	manifest.close()
	assert committed is True
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	with open(os.path.join(versions[-1], 'p', 's', 't', 'r.txt')) as f:
		assert f.read() == 'r'
	assert _lines(capsys, 'UNREADABLE', path) == 1


@pytest.mark.parametrize('event, copies_the_folder', [('attrib', True), ('modify', False)], ids=['attrib', 'modify'])
def test_a_path_gone_under_a_folder_the_version_has_no_row_of_commits_the_folder_for_an_attrib_only(job, poll_fast, monkeypatch, capsys, event, copies_the_folder):
	# the replay's attrib branch copies an untracked folder whole before it looks at the entry, so an attrib entry whose path is gone,
	# under a folder the newest version lacks, is a change; a create or a modify of a gone path returns at copy_path()'s lexists check,
	# before the folder, and drops out. fails on ea4f8a3 for the attrib (the check looked at the entry first: gone, dropped)
	from tests.harness import event_entry
	before = _a_version_lacking_the_folder_with_the_files(job, monkeypatch)
	os.remove(os.path.join(job.monitor, 'p', 's', 't', 'u.txt'))
	capsys.readouterr()
	_, manifest, committed = _backup(job, OrderedDict([event_entry(job, 'p/s/t/u.txt', event)]))
	manifest.close()
	assert committed is True
	versions = committed_versions(job)
	if copies_the_folder:
		assert len(versions) == len(before) + 1
		with open(os.path.join(versions[-1], 'p', 's', 't', 'r.txt')) as f:
			assert f.read() == 'r'
	else:
		assert versions == before


@pytest.mark.parametrize('how', [pytest.param('eio', id='eio'), pytest.param('eacces', marks=needs_unreadable, id='eacces')])
@pytest.mark.parametrize('event', ['create', 'modify'])
def test_a_create_whose_lstat_fails_under_a_folder_the_version_has_no_row_of_is_a_change(job, poll_fast, monkeypatch, how, event):
	# fix round 1 of Task 6 (C2): the check's own lstat of an entry fails (EIO through a stand-in, or a real EACCES: its folder made mode 000), under a
	# folder the newest version does not hold as a real folder (_a_version_lacking_the_folder_with_the_files()). The replay tries such an entry's
	# copy (monitored_there()), and copy_path()'s untracked_folder_above() copies that folder whole first: a change. Before, the check took the
	# entry for an unreadable file and dropped it, as the batch's one entry, without the under_untracked_folder() question its open errors ask:
	# True, "nothing changes", and the folder's readable file stayed out of the newest version
	from tests.harness import event_entry
	before = _a_version_lacking_the_folder_with_the_files(job, monkeypatch)
	path = os.path.join(job.monitor, 'p', 's', 't', 'u.txt')
	if how == 'eio':
		_fail_lstat(monkeypatch, path, errno.EIO)
	else:
		os.chmod(os.path.dirname(path), 0)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'p/s/t/u.txt', event)]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()
		if how == 'eacces':
			os.chmod(os.path.dirname(path), 0o755)
	assert dropped is False


def test_a_create_whose_lstat_fails_under_a_folder_the_version_has_a_row_of_still_drops_out(job, poll_fast, monkeypatch, capsys):
	# pin (fix round 1 of Task 6, C2): the same lstat failure under a folder the newest version holds as a real folder: the copy keeps the last
	# copy and the entry drops out, with its one UNREADABLE line
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'd/r.txt': 'r', 'd/u.txt': 'u'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'd', 'u.txt')
	_fail_lstat(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'd/u.txt', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert dropped is True
	assert _lines(capsys, 'UNREADABLE', path) == 1


@needs_unreadable
def test_an_unreadable_file_under_a_folder_the_version_has_a_row_of_still_makes_no_version(job, poll_fast, capsys):
	# pin: the folder is a real folder in the newest version (it has its row), so the check's one lstat of it says so and the entry drops out as before
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'd/r.txt': 'r', 'd/u.txt': 'u'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'd', 'u.txt')
	with open(path, 'w') as f:
		f.write('u, longer')
	os.chmod(path, 0)
	capsys.readouterr()
	_, manifest, committed = _backup(job, OrderedDict([event_entry(job, 'd/u.txt', 'modify')]))
	manifest.close()
	assert committed is True and committed_versions(job) == before
	assert _lines(capsys, 'UNREADABLE', path) == 1


@needs_unreadable
def test_an_unreadable_file_under_a_folder_over_a_lost_manifest_still_makes_no_version(job, poll_fast, capsys):
	# pin: the attempt's first batch over a lost manifest, the full comparison, lists the tree into the manifest from the newest version
	# (the rows the replay and the check ask), finds u.txt changed and cannot read it: the check drops it, as it does with a manifest that
	# describes the version, so the batch makes no version, with one UNREADABLE line. (Before round 0.55.6 this sent a batch with entries over
	# the lost manifest, a state the daemon never reaches: a batch with entries comes after the attempt's first batch.)
	from tests.test_vault_units import lose_the_manifest
	seed_monitor(job, {'a.txt': 'a', 'd/r.txt': 'r', 'd/u.txt': 'u'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'd', 'u.txt')
	with open(path, 'w') as f:
		f.write('u, longer')
	os.chmod(path, 0)
	lose_the_manifest(job)
	capsys.readouterr()
	_, manifest, committed = _backup(job)
	manifest.close()
	assert committed is True and committed_versions(job) == before
	assert _lines(capsys, 'UNREADABLE', path) == 1


# the folder-metadata healing check (spec section 16, step 1; the user's pick 2026-11-03, "Not an issue, check healing
# (Recommended)"): a folder's own metadata copy fails once, and later versions are read for whether they heal it

# the kernel's POSIX ACL as an extended attribute: version 2, then (tag, permissions, id) per entry. A minimal default ACL,
# user::rwx group::r-x other::r-x, which a folder made in its folder inherits as its own default ACL (and no access ACL)
ACL_DEFAULT = 'system.posix_acl_default'
DEFAULT_ACL = (2).to_bytes(4, 'little') + b''.join(tag.to_bytes(2, 'little') + perm.to_bytes(2, 'little') + (0xFFFFFFFF).to_bytes(4, 'little')
	for tag, perm in ((0x01, 7), (0x04, 5), (0x20, 5)))
# copy_file_meta()'s steps after the owner, in its order: drop_xattrs_missing_from(), then copystat()'s times, extended attributes and
# mode (Python 3.13's order). A step named here is the one the stand-in fails at: everything before it is done
FOLDER_COPY_STEPS = ('drop_missing', 'copy_xattrs', 'before_chmod')


def fail_folder_copy_once(monkeypatch, vault_rel:str, step:str, every:bool = False) -> list:
	'''
	rv.copy_new_folder_meta() and rv.copy_file_meta() replaced so that the first copy onto any version's folder at vault_rel
	(<job vault>/V<n>--<time>/<vault_rel>; never one into staging, on its way into the previous version) runs the real
	copy_file_meta() with its steps after the owner done for real up to step, one of FOLDER_COPY_STEPS, where an EIO skips this stand-in's own
	steps after it (copy_file_meta() itself still runs copystat() after a failed removal, and sets the mode and times after a failed copystat()):
	copy_file_meta()'s own except then writes its ERROR line and traceback, appends the source to failed and returns False.
	Every later call is the real one; with every, each such copy fails so, a failure that hits every time. Both are replaced, as
	copy_new_folder_meta()'s fast path falls back to copy_file_meta(), which would mend a single failed request at once. Returns
	the list of the destinations it failed, empty until then.
	'''
	assert step in FOLDER_COPY_STEPS
	parts = vault_rel.strip('/').split('/')
	real_new_folder_meta, real_file_meta, real_drop, real_copystat = rv.copy_new_folder_meta, rv.copy_file_meta, rv.drop_xattrs_missing_from, rv.copystat
	failed_at = []

	def first_at_place(dest:str) -> bool:
		held = os.path.normpath(dest).split(os.sep)
		if (failed_at and not every) or len(held) <= len(parts) or held[-len(parts):] != parts or version_number(held[-len(parts) - 1]) is None:
			return False
		failed_at.append(dest)
		return True

	def fail_at(here:str, path:str):
		if here == step:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)

	def drop(source:str, dest:str):
		fail_at('drop_missing', dest)
		real_drop(source, dest)

	def copystat(src:str, dst:str):
		# shutil.copystat() of 3.13 on a folder, step by step, as copy_file_meta() calls it
		st = os.stat(src)
		os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
		fail_at('copy_xattrs', dst)
		shutil._copyxattr(src, dst)
		fail_at('before_chmod', dst)
		os.chmod(dst, stat.S_IMODE(st.st_mode))

	def failing_copy(source:str, dest:str, failed:list):
		rv.drop_xattrs_missing_from, rv.copystat = drop, copystat
		try:
			return real_file_meta(source, dest, failed)
		finally:
			rv.drop_xattrs_missing_from, rv.copystat = real_drop, real_copystat

	def copy_new_folder_meta(source_folder, backup_folder_path, st, failed=None):
		if first_at_place(backup_folder_path):
			return failing_copy(source_folder, backup_folder_path, failed)
		return real_new_folder_meta(source_folder, backup_folder_path, st, failed)

	def copy_file_meta(source_file, backup_file_path, failed=None):
		if first_at_place(backup_file_path):
			return failing_copy(source_file, backup_file_path, failed)
		return real_file_meta(source_file, backup_file_path, failed)

	monkeypatch.setattr(rv, 'copy_new_folder_meta', copy_new_folder_meta)
	monkeypatch.setattr(rv, 'copy_file_meta', copy_file_meta)
	return failed_at


def _give(path:str, case:str):
	'''The monitored folder at path gets what case names: setgid, the default ACL, or user.note. Skips where the filesystem keeps no such attribute.'''
	try:
		if case == 'setgid':
			os.chmod(path, stat.S_IMODE(os.lstat(path).st_mode) | stat.S_ISGID)
		elif case == 'default_acl':
			os.setxattr(path, ACL_DEFAULT, DEFAULT_ACL)
		else:
			os.setxattr(path, 'user.note', b'x')
	except OSError as e:
		if e.errno != errno.ENOTSUP:
			raise
		pytest.skip(f'the basetemp\'s filesystem keeps no {ACL_DEFAULT if case == "default_acl" else "user.*"} attribute: {e}')


def _case_reading(path:str, case:str):
	'''What case reads of the folder at path: whether it has setgid, its default ACL, or its user.note (None for none).'''
	if case == 'setgid':
		return bool(os.lstat(path).st_mode & stat.S_ISGID)
	try:
		return os.getxattr(path, ACL_DEFAULT if case == 'default_acl' else 'user.note', follow_symlinks=False)
	except OSError as e:
		if e.errno != errno.ENODATA:
			raise
		return None


def healed_at(job, versions:list, steps:list, case:str, monitored:str, rel:str):
	'''
	The step in steps (one name per version in versions, the failing version first) of the first version from which the folder at
	rel, read through its daemon links, reads as the monitored folder does what case reads, and every later version reads so too:
	'failing' when the failing version already does (its failure left nothing to heal), None when the last one does not. Also
	returns each version's reading.
	'''
	want = _case_reading(monitored, case)
	reads = [_case_reading(os.path.join(job.job_vault, *landing(job.job_vault, os.path.basename(version), rel)), case) for version in versions]
	return next((step for i, step in enumerate(steps) if all(read == want for read in reads[i:])), None), reads


CASES = {
	# P setgid, C without (uid 65534 sets both on its own folders); copystat() fails before its chmod. At settle C inherited the bit
	# from the vault's P (at first_version it inherits none), and at attrib the bit is the one the test's _give() gave the monitored C
	# before the batch that reports its attrib, which the vault's C lacks. Since round 0.56 (spec section 17, step 4) copy_file_meta()
	# sets the mode after a failed copystat() all the same, so the failing version already reads as the monitored C at every place: at
	# settle the inherited bit cleared, at attrib the given one set. A folder with no extended attributes on either side is copied first
	# by copy_new_folder_meta()'s fast path (a request each for the owner, mode and times), and one failed request there falls back to
	# copy_file_meta(); fail_folder_copy_once() sends the copy straight to copy_file_meta() with its stand-ins. (V0's walk copies each
	# folder with copy_file_meta() itself: no fast path at first_version)
	'setgid': 'before_chmod',
	# P with a default ACL (system.posix_acl_default, an ACL blob written by os.setxattr), C without; the removal step fails. The
	# single-failure case: at settle the vault's C holds the inherited ACL and at attrib the monitored C has one, so
	# copy_new_folder_meta() sends the copy straight to copy_file_meta(), which has no fallback (V0's walk calls it itself). The
	# removal is real only at settle: at first_version and attrib the vault's C has no extended attributes at that step, so the real
	# drop_xattrs_missing_from() lists the destination's attributes (xattr_names(dest), a listxattr) and returns before any removal.
	# The stand-in fails before that listing, as an EIO from the listing would at first_version and attrib. Since round 0.56 (spec
	# section 17, step 4, and its Call 18: a failed removal does not skip copystat()) copystat() runs after the failed step, copying the
	# times, the monitored C's attributes and its mode: at settle the inherited ACL stays (its removal failed), which the mark heals;
	# at attrib copystat() copies the ACL the monitored C was given, so the failing version already reads right; at first_version
	# there is nothing to heal
	'default_acl': 'drop_missing',
	# C with user.note = b'x'; copystat()'s attribute step fails, after the times. The single-failure case: the monitored C has an
	# attribute, so copy_new_folder_meta() sends the copy straight to copy_file_meta(), which has no fallback (V0's walk calls it
	# itself). Since round 0.56 (spec section 17, step 4) copy_file_meta() sets the mode and times after the failed copystat(), so a C
	# that is new gets the monitored C's mode, which mkdir gives both under umask 022 (umask_022) anyway, as the test asserts: only
	# user.note differs, which the attribute check or the mark finds
	'own_xattr': 'copy_xattrs',
	# the same with the monitored C at mode 0775, which differs from the mode mkdir gives the vault's new C. Until round 0.56 the
	# failed copy left C at that 0755, so the next full comparison found it by the mode, wherever it came; since step 4 of its section
	# 17 the copy gets 0775, so only user.note differs, as for own_xattr. At attrib, V0 copied the mode (C was right), so this case is
	# as own_xattr there
	'own_xattr_0775': 'copy_xattrs',
}
# step 1's three places: V0's walk, and settle() of a folder a batch made (mkdir C), where the vault's C is new; at V0 it inherits
# nothing from P, whatever P has (V0's walk makes every folder with os.makedirs() before it copies any folder's metadata, so the
# vault's P has nothing to give yet), and at settle() it inherits what the vault's P has (V0 copied P's metadata); and a batch's attrib
# of C, where C is right in the vault and the test gives the monitored C what the case names (_give(): chmod g+s, a default ACL,
# user.note) before the batch that reports it, which settle() copies too
PLACES = ['first_version', 'settle', 'attrib']
# What comes between the failing version and the full comparison, and whether the full comparison's attribute check reaches C. That
# check compares the extended attributes of the entries whose ctime is not before the matched time less VERIFY_CTIME_MARGIN_SECONDS
# (10 s: full_comparison_since(), ctime_bound()). A commit records a matched time when no inner mount was paused, nothing was logged
# unreadable and there is a time to record (the read time of a batch, which is none while a folder is unwatched, or the start of a
# full comparison): since round 0.56 (spec section 17, step 1) a failed metadata copy holds none back, so the failing version records
# its own where it has one. A commit with no time of its own carries the older time over, and with none recorded the bound starts at
# a version's folder time, which holds whole seconds. So the commits up to the full comparison decide, never how late it runs. The
# test differs from the daemon in where a matched time comes from: its _full() and _backup() pass no matched_since, so a full
# comparison records none of its own (record_matched() carries the older one over, or writes nothing with none to carry), while a
# batch of _events() (backup_events()) is stamped with the time of the call, milliseconds after C's last change: the failing version
# records that time at settle and attrib, and none at the first version (V0, made by _full())
# no_batch: the full comparison is the commit right after the failing version, which no batch comes between. At settle and attrib its
# bound is the failing batch's time, carried over, less the margin, which reaches C. In the daemon that time is the batch's watcher
# read time, which reaches C only where it is within the margin of C's last change, as next_commit below says: at the sample rule's
# 60 s these cells are after_another_batch's, which the mark heals. At the first version the bound comes from full_comparison_since()'s
# fallback, V0's folder time (its start in whole seconds), within a second of the daemon's, which records the start of V0's full
# comparison; either reaches C, whose last change came just before V0 (the folder time can fall just before it)
# no_batch_old_folder: the same at the first version, with C's last change more than the margin before V0's folder time (a folder that
# was there long before the first backup). The margin is -1 for the full comparison, which puts the bound after C's ctime (0 would
# leave a C made in the same whole second as the folder's name after it). Not at settle or attrib: there the failing batch records a
# time after C's last change, and after_another_batch covers a bound past it
# next_commit: a batch elsewhere, then a batch that writes into C (the file moves C's ctime and mtime), then the full comparison as
# the next commit. backup_events() stamps the batch into C with the time of the call, milliseconds after C's last change, so the
# bound reaches C. In the daemon a batch's matched time is its watcher read time, and next_commit holds only where that is within the
# margin of C's last change: a minimum interval under about 10 s (blank or none is 0), a take at the maximum interval of a tree
# never quiet that long, or a late take by a busy backuper (the watcher goes on restamping while the batch waits). At the sample
# rule's 60 s (auto is 60 too) it does not occur for a batch taken at the quiet signal: the watcher signals a batch after the
# minimum interval of quiet and restamps its read time at every empty read, so such a batch into C carries a read time about 57 s
# or more after C's last change (the interval less the watcher's read wait, 3 s by default), and the bound misses C: the
# next_commit cells are then after_another_batch's. From about 13 s up (the margin and the read wait) the minimum interval alone
# cannot produce next_commit
# after_another_batch: next_commit's sequence with the margin 0 for the full comparison, which puts the bound at the matched time of
# the batch into C, past C's ctime. The margin 0 stands for a batch whose read time is more than the margin after C's last change: in
# the daemon at 60 s any batch taken at the quiet signal, the batch into C included (see next_commit). A real 11 s wait and
# one more batch after the one into C, with the margin left at 10, gave the same cells
TIMINGS = {'no_batch': (False, None), 'no_batch_old_folder': (False, -1), 'next_commit': (True, None), 'after_another_batch': (True, 0)}
PLACE_TIMINGS = [(place, timing) for place in PLACES for timing in ('no_batch', 'next_commit', 'after_another_batch')] + [('first_version', 'no_batch_old_folder')]
# the cells main 0.55.5 left wrong (None there): its full comparison found no difference in C. Since step 2 (spec section 16; the
# user's answer to Q7, 2026-11-17, "Build the retry (Recommended)") C's row holds a mark from the failing version's commit on
# (META_RETRY_MODE), which the batches between keep (the batch into C gives C its times only), so they heal at the full comparison
# (HEALS), and at the next batch that compares C (test_a_folder_whose_copy_failed_heals_at_the_next_batch_comparing_it). But
# default_acl at attrib: since round 0.56 (spec section 17, step 4) its failing version already holds C right, copystat() copying the
# ACL after the failed removal (HEALS 'failing'), so no batch has anything left to heal there
LEFT_WRONG_ON_MAIN = [('default_acl', 'settle', 'after_another_batch'), ('default_acl', 'attrib', 'after_another_batch'),
	('own_xattr', 'first_version', 'no_batch_old_folder'), ('own_xattr', 'first_version', 'after_another_batch'),
	('own_xattr', 'settle', 'after_another_batch'), ('own_xattr', 'attrib', 'after_another_batch'), ('own_xattr_0775', 'attrib', 'after_another_batch')]
# (case, place, timing): the step of the first version that holds C as the monitored C is, from which every later one does:
# 'failing' when the failing version already does, 'elsewhere' (after a batch that does not touch C), 'into_c' (after a batch that
# touches C), 'full' (after the full comparison), None when the last one does not
HEALS = {
	# main 0.55.5: nothing to heal, at any timing: V0's walk makes every folder before it copies any folder's metadata, so the vault's C
	# inherits nothing from P and reads as the monitored C does
	('setgid', 'first_version', 'no_batch'): 'failing',
	('setgid', 'first_version', 'no_batch_old_folder'): 'failing',
	('setgid', 'first_version', 'next_commit'): 'failing',
	('setgid', 'first_version', 'after_another_batch'): 'failing',
	# main 0.55.5 (and 0.55.9): healed at the full comparison, at any timing, by C's mode against its record (the failed copy stopped
	# before its chmod). Since round 0.56 (spec section 17, step 4) copy_file_meta() sets the mode after the failed copystat(), so the
	# failing version already reads as the monitored C (see CASES)
	('setgid', 'settle', 'no_batch'): 'failing',
	('setgid', 'settle', 'next_commit'): 'failing',
	('setgid', 'settle', 'after_another_batch'): 'failing',
	('setgid', 'attrib', 'no_batch'): 'failing',
	('setgid', 'attrib', 'next_commit'): 'failing',
	('setgid', 'attrib', 'after_another_batch'): 'failing',
	# main 0.55.5: nothing to heal, at any timing, as for setgid
	('default_acl', 'first_version', 'no_batch'): 'failing',
	('default_acl', 'first_version', 'no_batch_old_folder'): 'failing',
	('default_acl', 'first_version', 'next_commit'): 'failing',
	('default_acl', 'first_version', 'after_another_batch'): 'failing',
	# main 0.55.5: heals at the full comparison, by C's mtime against its record while no batch has written into C (the failed
	# removal stopped the times too: the vault's C has its mkdir time), and by the attribute check while it reaches C. Since round 0.56
	# (spec section 17, step 4) copystat() runs after the failed removal, so the times and the mode are copied and C's record matches:
	# by the mark, and by the attribute check while it reaches C
	('default_acl', 'settle', 'no_batch'): 'full',
	('default_acl', 'settle', 'next_commit'): 'full',
	# main 0.55.5: None, it did not heal after another batch: the batch that wrote into C gave it its times and recorded them, so C's
	# record no longer differed, and the attribute check no longer reached C. It healed by C's mode where that was not the 0755 the ACL
	# gave the vault's C (probed with 0700, 0750, 0775 and 0777, not pinned). Since step 2: at the full comparison, by the mark
	('default_acl', 'settle', 'after_another_batch'): 'full',
	# main 0.55.5: healed at the full comparison by the attribute check, which reaches C (its record never differed: an extended
	# attribute moves no mtime, and the failed copy stopped before it changed anything of C); after another batch it did not heal
	# (None), as the attribute check no longer reached C and its record never differed, and since step 2 the mark healed it at the full
	# comparison. Since round 0.56 (spec section 17, step 4, and its Call 18: a failed removal does not skip copystat()) copystat()
	# copies the ACL the monitored C was given, so the failing version already holds it, at any timing
	('default_acl', 'attrib', 'no_batch'): 'failing',
	('default_acl', 'attrib', 'next_commit'): 'failing',
	('default_acl', 'attrib', 'after_another_batch'): 'failing',
	# main 0.55.5: heals at the full comparison by the attribute check, which reaches C: the bound (the first version's folder time, or
	# the matched time of the batch into C, less the margin) is not after C's last change here. This is the only way it heals, with the
	# monitored C at the mode mkdir gave the vault's C (0755): see own_xattr_0775
	('own_xattr', 'first_version', 'no_batch'): 'full',
	('own_xattr', 'first_version', 'next_commit'): 'full',
	# main 0.55.5: None, it did not heal where the attribute check did not reach C (C last changed more than the margin before the first
	# version's folder time, or the matched time of a batch more than the margin after C's last change: the margin 0): C's record
	# matched the monitored C's, as the times were copied before the failing step and the mode is the 0755 mkdir gave both (at another
	# mode it healed, by the mode: own_xattr_0775). Since step 2: at the full comparison, by the mark
	('own_xattr', 'first_version', 'no_batch_old_folder'): 'full',
	('own_xattr', 'first_version', 'after_another_batch'): 'full',
	# main 0.55.5: heals at the full comparison by the attribute check, which reaches C: C changed after V0's start, so after the bound
	# of no_batch (V0's folder time less the margin), and the matched time of the batch that wrote into C (next_commit) is within the
	# margin of its ctime. The mode condition is as at the first version
	('own_xattr', 'settle', 'no_batch'): 'full',
	('own_xattr', 'settle', 'next_commit'): 'full',
	# main 0.55.5: None, it did not heal after another batch: C's record matched the monitored C's, as at the first version. Since
	# step 2: at the full comparison, by the mark
	('own_xattr', 'settle', 'after_another_batch'): 'full',
	# main 0.55.5: heals at the full comparison by the attribute check, which reaches C (the monitored C's attribute changed after V0's
	# start, so after the bound of no_batch, V0's folder time less the margin; for next_commit, the matched time of the batch into C is
	# within the margin of C's ctime)
	('own_xattr', 'attrib', 'no_batch'): 'full',
	('own_xattr', 'attrib', 'next_commit'): 'full',
	# main 0.55.5: None, it did not heal after another batch: C's record matched the monitored C's (V0 copied the mode and the times).
	# Since step 2: at the full comparison, by the mark
	('own_xattr', 'attrib', 'after_another_batch'): 'full',
	# main 0.55.5 (and 0.55.9): healed at the full comparison, at any timing, by C's mode against its record: the failed copy stopped
	# before its chmod, so the vault's C (new here) kept the 0755 mkdir gave it, and the monitored C is 0775. Since round 0.56 (spec
	# section 17, step 4) the failed copy sets the 0775 all the same, so only user.note differs: it heals at the full comparison by the
	# mark, and by the attribute check where it reaches C, as own_xattr does, at any timing
	('own_xattr_0775', 'first_version', 'no_batch'): 'full',
	('own_xattr_0775', 'first_version', 'no_batch_old_folder'): 'full',
	('own_xattr_0775', 'first_version', 'next_commit'): 'full',
	('own_xattr_0775', 'first_version', 'after_another_batch'): 'full',
	('own_xattr_0775', 'settle', 'no_batch'): 'full',
	('own_xattr_0775', 'settle', 'next_commit'): 'full',
	('own_xattr_0775', 'settle', 'after_another_batch'): 'full',
	# main 0.55.5: as own_xattr at attrib: V0 copied the 0775 (C was right), so the full comparison healed it only by the attribute
	# check, and after another batch not at all (None). Since step 2 that cell heals at the full comparison too, by the mark
	('own_xattr_0775', 'attrib', 'no_batch'): 'full',
	('own_xattr_0775', 'attrib', 'next_commit'): 'full',
	('own_xattr_0775', 'attrib', 'after_another_batch'): 'full',
}


@pytest.fixture
def umask_022():
	'''
	The process's umask 022 for the test, the old one back after it. Listed before job, so it holds when anything is made: the
	monitored C and the daemon's vault C (made in this process, by do_backup) then get the same mode from mkdir whoever runs the test.
	'''
	old = os.umask(0o022)
	try:
		yield
	finally:
		os.umask(old)


def _failing_version(job, monkeypatch, case:str, place:str, every:bool = False) -> tuple:
	'''
	The healing check's failing version: the monitored P and P/C as case (CASES) names them, and C's own metadata copy failing at
	place (PLACES) through fail_folder_copy_once() (every: at each copy onto C in a version, not only the first). Returns (P, C, the
	stand-in's list of the destinations it failed, the failing version's index in committed_versions()).
	'''
	own = case.startswith('own_xattr')
	parent, folder = os.path.join(job.monitor, 'P'), os.path.join(job.monitor, 'P', 'C')
	seed_monitor(job, {'a.txt': 'a'})
	os.mkdir(parent)
	if not own:
		_give(parent, case)
		# the kernel keeps setgid only for a chmod by the folder's group: P must have what the case names
		assert _case_reading(parent, case)

	def make_folder():
		# made in P, so it inherits what P has; then without it, as the case's C is
		os.mkdir(folder)
		if not own:
			assert _case_reading(folder, case), 'C did not inherit from P what the case names'
		if case == 'setgid':
			os.chmod(folder, stat.S_IMODE(os.lstat(folder).st_mode) & ~stat.S_ISGID)
		elif case == 'default_acl':
			os.removexattr(folder, ACL_DEFAULT)
		elif case == 'own_xattr_0775':
			os.chmod(folder, 0o775)
		assert _case_reading(folder, case) in (False, None)
		if own:
			# the mode mkdir gives a folder under the umask the fixture sets (022), the same in the vault, unless the case sets another
			assert stat.S_IMODE(os.lstat(folder).st_mode) == (0o775 if case == 'own_xattr_0775' else 0o755)
			if place != 'attrib':
				_give(folder, case)

	if place == 'first_version':
		make_folder()
		failed_at = fail_folder_copy_once(monkeypatch, 'P/C', CASES[case], every)
		assert _full(job) is True
	elif place == 'settle':
		assert _full(job) is True
		make_folder()
		failed_at = fail_folder_copy_once(monkeypatch, 'P/C', CASES[case], every)
		_events(job, [(True, 'create', 'P/C', None)])
	else:
		make_folder()
		assert _full(job) is True
		_give(folder, case)
		failed_at = fail_folder_copy_once(monkeypatch, 'P/C', CASES[case], every)
		_events(job, [(True, 'attrib', 'P/C', None)])
	failing = len(committed_versions(job)) - 1
	# the stand-in failed C's copy in the failing version, once
	assert [os.path.dirname(os.path.dirname(os.path.normpath(dest))) for dest in failed_at] == [committed_versions(job)[failing]]
	return parent, folder, failed_at, failing


def _read_in(job, version:str, rel:str, case:str):
	'''What case reads of the folder at rel in the committed version folder version, through its daemon links.'''
	return _case_reading(os.path.join(job.job_vault, *landing(job.job_vault, os.path.basename(version), rel)), case)


@pytest.mark.parametrize('case', CASES)
@pytest.mark.parametrize('place, timing', PLACE_TIMINGS)
def test_a_folder_metadata_copy_that_failed_once(umask_022, job, poll_fast, monkeypatch, capsys, case, place, timing):
	# fails on main for all seven cells of LEFT_WRONG_ON_MAIN, which main 0.55.5 left wrong (None) and step 2's mark heals at the full
	# comparison; for the one of them that HEALS expects 'failing', ('default_acl', 'attrib', 'after_another_batch'), one of the nine below,
	# round 0.56 heals it in the failing version itself, so on 0.55.9 it fails at the HEALS assert instead; every other cell pins main's answer to the healing check (spec section 16, step 1), but nine that round 0.56 heals in
	# the failing version itself (setgid at settle and attrib, default_acl at attrib: spec section 17, step 4, see CASES), which fail on
	# 0.55.9 at the HEALS assert, healing there only at the full comparison. The failing version, then (by
	# timing) a batch that does not touch C (a file elsewhere) and a batch that touches C (a file in it), and a full comparison (with a
	# file changed elsewhere, so it commits a version whatever it finds of C): C's setgid bit, its system.posix_acl_default, or its
	# user.note, read in each version through its daemon links
	batches, margin = TIMINGS[timing]
	parent, folder, failed_at, failing = _failing_version(job, monkeypatch, case, place)
	steps = ['failing']
	if batches:
		steps += ['elsewhere', 'into_c']
		seed_monitor(job, {'elsewhere.txt': 'e'})
		_events(job, [(False, 'create', 'elsewhere.txt', None)])
		seed_monitor(job, {'P/C/f.txt': 'f'})
		_events(job, [(False, 'create', 'P/C/f.txt', None)])
	steps.append('full')
	seed_monitor(job, {'a.txt': 'a, changed'})
	if margin is not None:
		monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', margin)
	assert _full(job) is True
	versions = committed_versions(job)[failing:]
	assert len(versions) == len(steps)
	out = capsys.readouterr()
	assert (out.out + out.err).count('Failed to copy metadata ') == 1
	heals, reads = healed_at(job, versions, steps, case, folder, 'P/C')
	assert heals == HEALS[(case, place, timing)], f'{case} at {place}, {timing}: heals at {heals}; the versions read {reads}, the monitored C {_case_reading(folder, case)!r}'


@pytest.mark.parametrize('case, place', sorted({(case, place) for case, place, timing in LEFT_WRONG_ON_MAIN if HEALS[(case, place, timing)] != 'failing'}))
def test_a_folder_whose_copy_failed_heals_at_the_next_batch_comparing_it(umask_022, job, poll_fast, monkeypatch, capsys, case, place):
	# fails on main 0.55.5, at the mark assert first (`assert [] == ['P/C/']`: that main marks no row; 0.55.9 marks folder rows, so there
	# the mark assert passes), and without it at the assert on Q/C's
	# reading (the batch left C as the failing version held it): the batch that renames P to Q compares the tree under Q (its
	# verification, compare_scopes()), C's record there matches the monitored C's, and the attribute check does not reach C, so the
	# newest version keeps C as the failing one left it. Since step 2 C's row holds the mark (it moved with C:
	# VaultManifest.move_tree()), and the batch copies C's metadata again. The batch is stamped now, as the watcher stamps one
	# (backup_events() stamps its events at a monotonic 1.0 s, near the boot, which would put every ctime in the window), and
	# VERIFY_CTIME_MARGIN_SECONDS is 0, as for after_another_batch: C's last change came more than the margin before the batch
	parent, folder, failed_at, failing = _failing_version(job, monkeypatch, case, place)
	failed = _read_in(job, committed_versions(job)[failing], 'P/C', case)
	assert failed != _case_reading(folder, case), 'the failing version holds C right: nothing to heal'
	assert _marked_rows(job) == ['P/C/']
	moved = os.path.join(job.monitor, 'Q')
	os.rename(parent, moved)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	raw = deque([rv.ChangeEvent(time.monotonic(), True, 'move', moved, parent)])
	_, manifest, committed = rv.do_backup(rv.change_events_to_backup_entries(deque(raw), job.monitor), job_name=job.job_name, monitor_path=job.monitor,
		vault_path=job.vault, touched=rv.touched_scopes(raw, job.monitor), matched_since=time.time_ns(), **KEPT)
	manifest.close()
	assert committed is True and len(committed_versions(job)) == failing + 2
	want = _case_reading(os.path.join(moved, 'C'), case)
	assert _read_in(job, committed_versions(job)[-1], 'Q/C', case) == want, f'{case} at {place}: the batch comparing C left it {failed!r}, the monitored C {want!r}'
	out = capsys.readouterr()
	assert (out.out + out.err).count('Failed to copy metadata ') == 1


def _marked_rows(job) -> list:
	'''
	The rels of the manifest rows whose mode is no entry's (below 0): the mark of a folder, a file or an 'o' row (a FIFO, a socket, a
	device) whose metadata is to be copied again.
	'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return [rv.stored_name(path) for (path,) in manifest.conn.execute('SELECT path FROM entries WHERE mode < 0 ORDER BY path')]
	finally:
		manifest.close()


@pytest.mark.parametrize('place', PLACES)
def test_a_folder_copy_that_fails_every_time_is_tried_once_more_and_then_left(umask_022, job, poll_fast, monkeypatch, capsys, place):
	# fails on main 0.55.5, at the mark assert first (`assert [] == ['P/C/']`: that main marks no row; 0.55.9 marks folder rows), and would fail at the count of versions
	# without it: no comparison meets C again (its record matches the monitored C's, and the attribute check misses it), so its
	# copy is never tried again: no version follows the failing one. Since step 2 the full comparison after the failing version finds
	# C by its mark and tries the copy once more, which fails again: one more version, which changes nothing of C, its row recorded from
	# that version with no mark; the next full comparison finds nothing. The stand-in fails every copy onto C, at copystat()'s attribute
	# step (own_xattr), with its ERROR line and traceback each time. VERIFY_CTIME_MARGIN_SECONDS at -3600 puts each full comparison's
	# bound an hour past the version it starts from, so the attribute check reaches no entry, as for a folder last changed more than
	# the margin before the matched time (after_another_batch, no_batch_old_folder): only the mark can find C
	parent, folder, failed_at, failing = _failing_version(job, monkeypatch, 'own_xattr', place, every=True)
	# the failing version's commit marked C's row, which the row oracle passes over (its mode alone)
	assert _marked_rows(job) == ['P/C/']
	assert rows_match_vault(job.job_vault) == []
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', -3600)
	assert _full(job) is True
	versions = committed_versions(job)
	assert len(versions) == failing + 2, 'the full comparison after the failing version made no version: C was not tried again'
	assert [os.path.dirname(os.path.dirname(os.path.normpath(dest))) for dest in failed_at] == versions[failing:]
	assert _marked_rows(job) == []
	assert _full(job) is True
	assert committed_versions(job) == versions, 'a failure every time was tried more than once more'
	assert len(failed_at) == 2
	assert _read_in(job, versions[-1], 'P/C', 'own_xattr') is None
	out = capsys.readouterr()
	text = out.out + out.err
	assert text.count('Failed to copy metadata ') == 2
	assert text.count('Traceback (most recent call last)') == 2


def _full_now(job):
	'''A full comparison as the backuper runs one, its matched time its own start (do_backup()'s caller): whether it committed.'''
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		matched_since=time.time_ns(), **KEPT)
	manifest.close()
	return committed


@pytest.mark.parametrize('place', PLACES)
def test_a_folder_copy_that_fails_every_time_is_tried_once_more_and_then_left_at_margin_0(umask_022, job, poll_fast, monkeypatch, capsys, place):
	# FAILS at each place (run on the base, 2026-12-13): 0.55.9's hold records no time at the commits whose copy of C failed (the failing
	# version and the first full comparison), so the second full comparison's bound is full_comparison_since()'s fallback, a version's folder
	# time in whole seconds, which reaches C at margin 0 (C last changed in that second here): C's attributes differ, and it makes a version
	# again. The twin of the test above at margin 0, with fail_folder_copy_once()'s EIO stand-in failing every copy onto C, and each
	# full comparison passing its own start as its matched time, as the backuper does (_full_now()): the first full comparison finds C by its
	# mark and tries once more, one version; the second, whose bound is the first one's time, makes none. At first_version the failing
	# version is V0, made by _full(), which records no time: passing a time from the first full comparison on is what keeps the second off C.
	# The failure on the base rests on that whole-second fallback: where C's last change and the version's folder name share a second, the
	# fallback bound reaches C (compare_entry() reads C's attributes from a ctime at or past the bound), as it does here, C changing
	# milliseconds before the version is named, so the cell fails on the base wherever the two share a second (it did in the one base run
	# kept); it passes only where C's last change is before that
	# second (a pin, as the tests file's item 3 calls such a cell), and at first_version the base's retry may come from the
	# fallback and not from the mark. The code under test is deterministic: it records the time, and the mark carries the one retry
	parent, folder, failed_at, failing = _failing_version(job, monkeypatch, 'own_xattr', place, every=True)
	assert _marked_rows(job) == ['P/C/']
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	assert _full_now(job) is True
	versions = committed_versions(job)
	assert len(versions) == failing + 2, 'the full comparison after the failing version made no version: C was not tried again'
	assert [os.path.dirname(os.path.dirname(os.path.normpath(dest))) for dest in failed_at] == versions[failing:]
	assert _marked_rows(job) == []
	assert _full_now(job) is True
	assert committed_versions(job) == versions, 'a failure every time was tried more than once more'
	assert len(failed_at) == 2
	assert _read_in(job, versions[-1], 'P/C', 'own_xattr') is None
	out = capsys.readouterr()
	assert (out.out + out.err).count('Failed to copy metadata ') == 2


def test_a_folder_whose_copy_works_keeps_its_record(job, poll_fast):
	# pin: no row holds the mark after normal batches: a first version, a batch that makes a folder, changes another's mode and
	# renames a third, and a full comparison, all of whose copies work. Every row's record describes the version (rows_match_vault()),
	# and the full comparison finds nothing to back up
	seed_monitor(job, {'a.txt': 'a', 'P/C/f.txt': 'f', 'P/D/g.txt': 'g', 'P/E/h.txt': 'h'})
	_give(os.path.join(job.monitor, 'P', 'C'), 'own_xattr')
	assert _full(job) is True
	os.mkdir(os.path.join(job.monitor, 'N'))
	os.chmod(os.path.join(job.monitor, 'P', 'D'), 0o750)
	os.rename(os.path.join(job.monitor, 'P', 'E'), os.path.join(job.monitor, 'F'))
	_events(job, [(True, 'create', 'N', None), (True, 'attrib', 'P/D', None), (True, 'move', 'F', 'P/E')])
	versions = committed_versions(job)
	assert len(versions) == 2
	assert _full(job) is True
	assert committed_versions(job) == versions
	assert _marked_rows(job) == []
	assert rows_match_vault(job.job_vault) == []


def test_a_roll_forward_keeps_a_folders_mark(tmp_path):
	# the rows of a cut batch's tree (read_rows_from_tree(), a roll-forward) keep a folder row's mark, so the roll-forward's comparison
	# copies the folder's metadata again: its mtime, owner and group are read from the tree as any folder's, its mode stays the mark. A
	# marked folder the tree holds a file in place of loses its record, as any row of another kind; a row with no record is not marked
	tree, vault = str(tmp_path / 'tree'), str(tmp_path / 'vault')
	for rel in ('C', 'G', 'U'):
		os.makedirs(os.path.join(tree, rel))
	os.makedirs(vault)
	manifest = rv.VaultManifest(vault)
	try:
		manifest.begin()
		for rel in ('C/', 'G/'):
			manifest.add(rel, dirty=True)
		manifest.add('U/')
		rv.record_dirty_entries(manifest, tree)
		manifest.mark_meta_retry(['C/', 'G/', 'U/', 'X/'])
		assert [manifest.lookup(rel).mode for rel in ('C/', 'G/')] == [rv.META_RETRY_MODE] * 2
		assert manifest.lookup('U/').kind is None and manifest.lookup('U/').mode is None and manifest.lookup('X/') is None
		st = os.lstat(os.path.join(tree, 'C'))
		os.utime(os.path.join(tree, 'C'), ns=(st.st_atime_ns, st.st_mtime_ns - 10 ** 9))
		os.rmdir(os.path.join(tree, 'G'))
		open(os.path.join(tree, 'G'), 'w').close()
		rv.read_rows_from_tree(manifest, tree)
		assert manifest.lookup('C/') == rv.ManifestRecord('d', None, st.st_mtime_ns - 10 ** 9, rv.META_RETRY_MODE, st.st_uid, st.st_gid, None, None, 0)
		assert manifest.lookup('G/').kind is None
	finally:
		manifest.close()


# ---- round 0.56, spec section 17, step 3 [Q74]: a folder whose place in the version is not a folder (a file, a link, a FIFO, a socket: an
# outside change to the vault) loses its rows, and the next comparison makes it again with all under it. The monitored tree's P/C holds
# f.txt and sub/g.txt; P/C.txt and P/CA/x.txt beside it sort inside the range a raw key P/C would take (folder_range_end()), never inside
# the folder key P/C/'s

HEALED = {'a.txt': 'a', 'P/C/f.txt': 'f', 'P/C/sub/g.txt': 'g', 'P/C.txt': 'c', 'P/CA/x.txt': 'x'}
UNDER_C = {'P/C/', 'P/C/f.txt', 'P/C/sub/', 'P/C/sub/g.txt'}
BESIDE_C = {'a.txt', 'P/', 'P/C.txt', 'P/CA/', 'P/CA/x.txt'}


def _not_a_folder(path:str, kind:str):
	'''The version's real folder at path replaced from outside by kind: a file, a link leading nowhere, a FIFO or a socket.'''
	shutil.rmtree(path)
	if kind == 'file':
		open(path, 'w').close()
	elif kind == 'link':
		os.symlink('nowhere', path)
	elif kind == 'fifo':
		os.mkfifo(path)
	else:
		# a socket's path must fit in sun_path's 108 bytes: bound by its name, from its folder
		here = os.getcwd()
		os.chdir(os.path.dirname(path))
		try:
			bound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			bound.bind(os.path.basename(path))
			bound.close()
		finally:
			os.chdir(here)


def _c_in(version:str):
	'''What version holds at P/C: the texts of the files under it by their rels, when it is a real folder; else its kind (kind_in_version()).'''
	c = os.path.join(version, 'P', 'C')
	kind = rv.kind_in_version(c)
	if kind != 'd':
		return kind
	texts = {}
	for folder, _, files in os.walk(c):
		for name in files:
			with open(os.path.join(folder, name)) as f:
				texts[os.path.relpath(os.path.join(folder, name), c)] = f.read()
	return texts


def _rows_of(job, rels) -> set:
	'''The rels of rels that have a row.'''
	return {rel for rel in rels if _row(job, rel) is not None}


def _add_row(job, version:str, rel:str):
	'''A row for rel recorded from what version holds there (a file or a link row beside a folder's of the same name), committed.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		manifest.add(rel, dirty=True)
		rv.record_dirty_entries(manifest, version)
		manifest.commit()
	finally:
		manifest.close()


def _changes(version:str) -> set:
	'''(event, monitored path) of each row of version's change list.'''
	from tests.harness import change_list_of
	return {(row.event, row.path) for row in rv.iter_change_list(change_list_of(version))}


def _at_the_verification(monkeypatch, rels) -> dict:
	'''
	What each batch's replay left, seen when its verification begins (compare_scopes() inside do_reverb_backup(), after the replay): 'rows',
	the rels of rels that have a row then, one set a verification; 'unsynced', each replay's unsynced list once it returned (the paths the
	commit marks). Both stand-ins wrap the functions current at their setup.
	'''
	seen = {'rows': [], 'unsynced': []}
	real_replay, real_compare = rv.do_reverb_backup, rv.compare_scopes
	inside = []
	def replay(*args, **kwargs):
		inside.append(True)
		try:
			return real_replay(*args, **kwargs)
		finally:
			inside.clear()
			seen['unsynced'].append(list(kwargs['unsynced']))
	def compare(fixes, manifest, *args, **kwargs):
		if inside:
			seen['rows'].append({rel for rel in rels if manifest.lookup(rel) is not None})
		return real_compare(fixes, manifest, *args, **kwargs)
	monkeypatch.setattr(rv, 'do_reverb_backup', replay)
	monkeypatch.setattr(rv, 'compare_scopes', compare)
	return seen


def _no_version_after(job, versions:list, full, times:int = 3):
	for _ in range(times):
		assert full() is True
		assert committed_versions(job) == versions, 'a full comparison after the heal made a version'


def _the_outside_changes_lines(version:str, shape):
	# the change lists name the sizes of what the rows hold, which the test's own change to a version took out of it: the version view
	# oracle's lines on that (and only those) are this test's own, looked at and taken out. They name V1, the version made after the one the
	# test changed (the middle one where the test makes a V2: dumped), whose recorded counts the test's outside change to the one before
	# leaves unlike what the oracle counts, so the lines cannot be pinned to the version the test changed (the final review's t9-1 asked for
	# that; its premise, that they name the changed one, is wrong). shape is (size, inodes), what version's one listed record holds beyond
	# what the oracle counts, by the case: (0, -1) where the oracle counts the planted file or link no row counts, (+4096, +2) for the mkdir
	# race's rows of entries its version lacks (the names' rounded records, 20.00 KiB and 10 against 16.00 KiB and 8: the spec's section 19);
	# None where the case leaves no line, asserted. So a wrong count of any other kind fails (round 0.56.1 spec section 14, t9-1)
	from tests import version_view_ground_truth as view_truth
	lines = list(view_truth.WRONG)
	view_truth.WRONG.clear()
	# with the oracle off (REVERB_VIEW_GROUND_TRUTH=0) it writes no line, so there is nothing to shape-check, as every other reader of WRONG
	if not view_truth.ENABLED:
		return
	if shape is None:
		assert lines == [], lines
		return
	name = os.path.basename(version)
	head = f'{name}: its list should be {name}--'
	assert lines, f'no line on {name}, whose listed record should hold {shape} beyond what the oracle counts'
	for line in lines:
		wanted, _, listed = line.partition(', the lists are ')
		assert wanted.startswith(head), line
		listed = ast.literal_eval(listed)
		assert len(listed) == 1 and listed[0].startswith(name + '--'), line
		have, want = rv.change_list_record(listed[0][len(name) + 2:]), rv.change_list_record(wanted[len(head):])
		assert have is not None and want is not None, line
		assert (have[0] - want[0], have[1] - want[1]) == shape, line


def _text(capsys) -> str:
	out = capsys.readouterr()
	return out.out + out.err


@pytest.mark.parametrize('row', [False, True], ids=['no_row_beside', 'a_row_beside'])
@pytest.mark.parametrize('margin', [None, 0], ids=['default_margin', 'margin_0'])
@pytest.mark.parametrize('place', ['file', 'link'])
def test_a_folder_attrib_refused_where_the_version_holds_no_folder_drops_its_rows_and_heals(job, poll_fast, monkeypatch, capsys, place, margin, row):
	# FAILS at the ERROR line: 0.55.9 (and the base of Task 16) logs it with no "; not tracking it", keeps C's rows (the matched time held on
	# 0.55.9; since Task 15 C is put in unsynced and unmarked), so its batch makes a version that changes nothing, the folder still a file or
	# a link, and one more at each full comparison. Branch D of the attrib replay: the watched batch of an attrib of P/C (user.note) where the
	# version holds a file or a link at P/C (an outside change). Since spec section 17 step 3, D logs its ERROR ending "; not tracking it" and
	# drops P/C/ and all under it (remove_tree() of the folder key), and the batch's own verification (it compares P/C/ alone, and P/C as a
	# file) finds P/C/ untracked and makes it again: the batch's version holds the real P/C with f.txt and sub/g.txt (its change list: create
	# P/C/); three full comparisons after it make none, at the default margin and at margin 0. Row pin (a_row_beside): a file or link row
	# P/C, recorded beside P/C/ for the test, is not among the rows D drops (the verification still finds it, and lists its delete), and the
	# delete-first replay (order_backup_entries_for_replay()) removes it with the file or link before the create makes the folder
	if margin is not None:
		monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', margin)
	seed_monitor(job, HEALED)
	assert _full_now(job) is True
	folder = os.path.join(job.monitor, 'P', 'C')
	v0 = committed_versions(job)[-1]
	_not_a_folder(os.path.join(v0, 'P', 'C'), place)
	if row:
		_add_row(job, v0, 'P/C')
		assert _row(job, 'P/C').kind == place[0]
	_give(folder, 'own_xattr')
	capsys.readouterr()
	_events(job, [(True, 'attrib', 'P/C', None)])
	text = _text(capsys)
	versions = committed_versions(job)
	assert len(versions) == 2
	v1 = versions[-1]
	assert text.count(f'Not syncing the attributes of {folder}/ onto {os.path.join(v1, "P", "C")}, which is not a real folder in the version; not tracking it') == 1, text
	assert _c_in(v1) == {'f.txt': 'f', 'sub/g.txt': 'g'}
	assert os.getxattr(os.path.join(v1, 'P', 'C'), 'user.note') == b'x'
	assert ('create', folder + '/') in _changes(v1)
	assert _rows_of(job, UNDER_C | BESIDE_C) == UNDER_C | BESIDE_C and _marked_rows(job) == []
	if row:
		assert ('delete', folder) in _changes(v1) and _row(job, 'P/C') is None
	_no_version_after(job, versions, lambda: _full_now(job))
	_the_outside_changes_lines(v1, None)


@pytest.mark.parametrize('place', ['file', 'link'])
@pytest.mark.parametrize('case', ['margin_0', 'margin_0-a_row_beside', 'aged_11_s', 'aged_11_s-a_row_beside', 'within_the_margin'])
def test_a_file_or_link_in_place_of_a_folder_heals_by_a_full_comparison(job, poll_fast, monkeypatch, capsys, place, case):
	# FAILS at the ERROR line: 0.55.9 makes a version at each full comparison, with the ERROR, the folder still a file or a link. The
	# monitored C's mtime moved (put 5 s on, never back), no batch: the full comparison finds C's attrib by its folder times and branch D
	# refuses it. Aged (margin 0, or the default margin with each recorded matched time put 11 s ahead before the next full comparison,
	# matched_ahead()): C's children are compared as usual (size, mtime, tail hash), but their extended attributes are not (below the bound),
	# so none differs and the first full comparison makes a version holding the ERROR only (D drops C's rows,
	# P/C still a file or a link), the second finds P/C/ untracked and heals it (create P/C/, its children copied), then none. The row pin
	# (a_row_beside) goes in after the ERROR-only version, not before: a file or link row P/C there at the first full comparison is deleted
	# first, and the folder's attrib then finds nothing in its place (D is not met). Within the margin (the default margin, nothing aged):
	# C's children's extended attributes are read too (where the version holds a file or a link), and their entries, replayed
	# after D, find P/C/ untracked and make it whole in the same version: one version, then none. No child changes in this case (as the tests
	# file's item 9 says; its item 10's test below changes one): the heal runs through xattrs_differ()'s
	# ENOTDIR (place 'file'; the dangling link of place 'link' fails the listing with ENOENT) and compare_entry()'s "Error comparing ...,
	# treating as modify" path
	if case.startswith('margin_0'):
		monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	from tests.harness import matched_ahead
	def full():
		if case.startswith('aged'):
			matched_ahead(job)
		return _full_now(job)
	seed_monitor(job, HEALED)
	assert _full_now(job) is True
	folder = os.path.join(job.monitor, 'P', 'C')
	v0 = committed_versions(job)[-1]
	_not_a_folder(os.path.join(v0, 'P', 'C'), place)
	st = os.lstat(folder)
	os.utime(folder, ns=(st.st_atime_ns, st.st_mtime_ns + 5 * 10 ** 9))
	capsys.readouterr()
	assert full() is True
	text = _text(capsys)
	versions = committed_versions(job)
	assert len(versions) == 2
	assert text.count(f'Not syncing the attributes of {folder}/ onto {os.path.join(versions[-1], "P", "C")}, which is not a real folder in the version; not tracking it') == 1, text
	if case != 'within_the_margin':
		assert _c_in(versions[-1]) == place[0], 'the first full comparison healed it: the children were compared'
		assert _rows_of(job, UNDER_C | BESIDE_C) == BESIDE_C
		if case.endswith('a_row_beside'):
			_add_row(job, versions[-1], 'P/C')
			assert _row(job, 'P/C').kind == place[0]
		assert full() is True
		versions = committed_versions(job)
		assert len(versions) == 3
		assert ('create', folder + '/') in _changes(versions[-1])
		if case.endswith('a_row_beside'):
			assert ('delete', folder) in _changes(versions[-1]) and _row(job, 'P/C') is None
	assert _c_in(versions[-1]) == {'f.txt': 'f', 'sub/g.txt': 'g'}
	assert _rows_of(job, UNDER_C | BESIDE_C) == UNDER_C | BESIDE_C and _marked_rows(job) == []
	_no_version_after(job, versions, full, 2)
	_the_outside_changes_lines(versions[1], None if case == 'within_the_margin' else (0, -1))


@pytest.mark.parametrize('margin', [None, 0], ids=['default_margin', 'margin_0'])
@pytest.mark.parametrize('above', ['file', 'link', 'fifo', 'socket'])
def test_a_child_under_a_folder_that_is_not_a_folder_in_the_version_heals(job, poll_fast, monkeypatch, capsys, above, margin):
	# FAILS at the rows the replay leaves: 0.55.9 drops f.txt's own row alone and puts it in unsynced, so the verification finds f.txt
	# untracked and refuses its create (P/C/ still tracked, make_folders_to() still False), and the batch and each full comparison after it
	# make a version with the ERROR, P/C still not a folder (3 of 3). Branch A of the attrib replay: the watched batch of f.txt's chmod
	# where the version holds a file, a link, a FIFO or a socket at P/C (kind_in_version() neither None nor 'd'; a device node, the same
	# branch as the FIFO's, needs root and is not made here). Since spec section 17 step 3, not_through_link() drops the entry's row and the
	# rows of the topmost entry above it that is not a folder (P/C/, by its folder key: P/C.txt and P/CA/ beside it stay), with nothing in
	# unsynced; the batch records its own time, and its verification finds f.txt under a folder no row tracks and copies P/C whole: the
	# batch's own version heals it (create P/C/f.txt), then three full comparisons make none, at the default margin and at margin 0
	if margin is not None:
		monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', margin)
	seed_monitor(job, HEALED)
	assert _full_now(job) is True
	v0 = committed_versions(job)[-1]
	_not_a_folder(os.path.join(v0, 'P', 'C'), above)
	assert rv.kind_in_version(os.path.join(v0, 'P', 'C')) not in (None, 'd')
	child = os.path.join(job.monitor, 'P', 'C', 'f.txt')
	os.chmod(child, 0o600)
	seen = _at_the_verification(monkeypatch, UNDER_C | BESIDE_C)
	capsys.readouterr()
	since = time.time_ns()
	_events(job, [(False, 'attrib', 'P/C/f.txt', None)])
	text = _text(capsys)
	versions = committed_versions(job)
	assert len(versions) == 2
	v1 = versions[-1]
	name, matched = _matched(job)
	assert name == os.path.basename(v1) and matched >= since, 'the batch did not record its own time'
	assert seen['rows'] == [BESIDE_C], 'the replay left rows under the folder that is not a folder in the version'
	assert seen['unsynced'] == [[]]
	assert text.count(f'Not syncing attributes onto {os.path.join(v1, "P", "C", "f.txt")}: a folder above it in the version is not a real folder; not tracking it') == 1, text
	assert _c_in(v1) == {'f.txt': 'f', 'sub/g.txt': 'g'}
	assert stat.S_IMODE(os.lstat(os.path.join(v1, 'P', 'C', 'f.txt')).st_mode) == 0o600
	assert ('create', child) in _changes(v1)
	assert _rows_of(job, UNDER_C | BESIDE_C) == UNDER_C | BESIDE_C and _marked_rows(job) == []
	_no_version_after(job, versions, lambda: _full_now(job))
	_the_outside_changes_lines(v1, None)


@pytest.mark.parametrize('above', ['file', 'link'])
@pytest.mark.parametrize('case', ['margin_0', 'aged_11_s', 'within_the_margin', 'a_second_create', 'a_second_modify', 'a_second_attrib', 'a_delete_under_it'])
def test_a_child_reached_only_by_a_full_comparison_heals_in_two_versions(umask_022, job, poll_fast, monkeypatch, capsys, above, case):
	# FAILS: 0.55.9 refuses the copy of each child a full comparison meets, P/C/ still tracked, a version each, for good (aged: at the
	# second full comparison, whose version lists no create of P/C/; within the margin, and at margin 0 with a second entry or with a delete:
	# at the count of refusal lines, one for each child met). The umask 022 makes the files 0644, so a_second_attrib's chmod 0600 changes one.
	# f.txt's contents changed, no batch, the version holding a file or a link at P/C: the
	# full comparison's modify of f.txt reaches copy_path(), whose make_folders_to() answers False, and not_through_link() drops f.txt's row
	# and P/C/ with all under it. Aged (margin 0, or the default margin with each recorded matched time put 11 s ahead, matched_ahead()): no
	# other entry under P/C differs (their extended attributes are not read below the bound), so that version holds the ERROR only, and the next full comparison finds P/C/ untracked and makes it
	# whole: two versions, then none. One version, then none, where the same full comparison holds a second entry under P/C, replayed after
	# the drop: the default margin with nothing aged (within_the_margin: the children's extended attributes are compared), or, aged at margin
	# 0, a file created, modified, or chmod-ed beside it. A delete under it (a_delete_under_it, margin 0) moves its folder's mtime, which the
	# full comparison finds as that folder's attrib: a second entry under P/C, so one version too
	if case != 'within_the_margin' and case != 'aged_11_s':
		monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	from tests.harness import matched_ahead
	def full():
		if case == 'aged_11_s':
			matched_ahead(job)
		return _full_now(job)
	seed_monitor(job, HEALED)
	assert _full_now(job) is True
	v0 = committed_versions(job)[-1]
	_not_a_folder(os.path.join(v0, 'P', 'C'), above)
	child = os.path.join(job.monitor, 'P', 'C', 'f.txt')
	with open(child, 'w') as f:
		f.write('changed')
	want = {'f.txt': 'changed', 'sub/g.txt': 'g'}
	beside = os.path.join(job.monitor, 'P', 'C', 'sub', 'g.txt')
	if case == 'a_second_create':
		with open(os.path.join(job.monitor, 'P', 'C', 'sub', 'new.txt'), 'w') as f:
			f.write('new')
		want['sub/new.txt'] = 'new'
	elif case == 'a_second_modify':
		with open(beside, 'w') as f:
			f.write('g changed')
		want['sub/g.txt'] = 'g changed'
	elif case == 'a_second_attrib':
		os.chmod(beside, 0o600)
	elif case == 'a_delete_under_it':
		os.remove(beside)
		del want['sub/g.txt']
	capsys.readouterr()
	assert full() is True
	text = _text(capsys)
	versions = committed_versions(job)
	assert len(versions) == 2
	# one refusal: the first entry under P/C the replay meets (f.txt, or a folder beside it, at the same depth), the next finding P/C/ untracked
	assert text.count('a folder above it in the version is not a real folder; not tracking it') == 1, text
	if case in ('margin_0', 'aged_11_s'):
		assert text.count(f'Not copying to {os.path.join(versions[-1], "P", "C", "f.txt")}: a folder above it in the version is not a real folder; not tracking it') == 1, text
		assert _c_in(versions[-1]) == above[0], 'the first full comparison healed it: another entry under the folder was compared'
		assert full() is True
		versions = committed_versions(job)
		assert len(versions) == 3, 'the second full comparison did not heal it'
		assert ('create', os.path.join(job.monitor, 'P', 'C') + '/') in _changes(versions[-1])
	assert _c_in(versions[-1]) == want
	if case == 'a_second_attrib':
		# the chmod of sub/g.txt is in the healed version: _c_in() reads contents alone, so a heal that dropped it passed (final review, t9-3)
		assert stat.S_IMODE(os.lstat(os.path.join(versions[-1], 'P', 'C', 'sub', 'g.txt')).st_mode) == 0o600
	assert _rows_of(job, UNDER_C | BESIDE_C) == (UNDER_C - ({'P/C/sub/g.txt'} if case == 'a_delete_under_it' else set())) | BESIDE_C
	assert _marked_rows(job) == []
	_no_version_after(job, versions, full, 2)
	_the_outside_changes_lines(versions[1], (0, -1) if case in ('margin_0', 'aged_11_s') else None)


@pytest.mark.parametrize('margin', [None, 0], ids=['default_margin', 'margin_0'])
@pytest.mark.parametrize('above', ['file', 'link'])
def test_a_create_refused_through_copy_path_heals_alike(job, poll_fast, monkeypatch, capsys, above, margin):
	# FAILS at the rows the replay leaves: 0.55.9's copy_path() drops the new file's own row alone (it has none), so P/C/ stays tracked and
	# every comparison refuses the create again, a version each with the ERROR, for good. copy_path()'s create, the other caller of
	# not_through_link(): the watched batch of the create of P/C/new.txt where the version holds a file or a link at P/C. Since spec section
	# 17 step 3, P/C/ and all under it lose their rows, and the batch's verification finds new.txt under a folder no row tracks and copies
	# P/C whole: the batch's own version heals it, then three full comparisons make none, at the default margin and at margin 0
	if margin is not None:
		monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', margin)
	seed_monitor(job, HEALED)
	assert _full_now(job) is True
	v0 = committed_versions(job)[-1]
	_not_a_folder(os.path.join(v0, 'P', 'C'), above)
	new = os.path.join(job.monitor, 'P', 'C', 'new.txt')
	with open(new, 'w') as f:
		f.write('new')
	seen = _at_the_verification(monkeypatch, UNDER_C | BESIDE_C)
	capsys.readouterr()
	_events(job, [(False, 'create', 'P/C/new.txt', None)])
	text = _text(capsys)
	versions = committed_versions(job)
	assert len(versions) == 2
	v1 = versions[-1]
	assert seen['rows'] == [BESIDE_C], 'the replay left rows under the folder that is not a folder in the version'
	assert seen['unsynced'] == [[]]
	assert text.count(f'Not copying to {os.path.join(v1, "P", "C", "new.txt")}: a folder above it in the version is not a real folder; not tracking it') == 1, text
	assert _c_in(v1) == {'f.txt': 'f', 'sub/g.txt': 'g', 'new.txt': 'new'}
	assert ('create', new) in _changes(v1)
	assert _rows_of(job, UNDER_C | BESIDE_C | {'P/C/new.txt'}) == UNDER_C | BESIDE_C | {'P/C/new.txt'}
	_no_version_after(job, versions, lambda: _full_now(job))
	_the_outside_changes_lines(v1, None)


@pytest.mark.parametrize('race', ['ENOENT', 'ENOTDIR-file', 'ENOTDIR-link'])
def test_the_mkdir_race_drops_only_what_its_answer_says(job, poll_fast, monkeypatch, capsys, race):
	# FAILS for ENOTDIR (0.55.9 drops the entry's own row alone: Q/P/ and all under it keep their rows, the version holding a file or a link
	# there); a pin for ENOENT (branch A already drops the entry's own rows there, and nothing more is dropped now). The version lacks
	# Q/P/C (removed from outside), whose rows stay; a watched batch's attrib of Q/P/C/f.txt (a chmod) makes the folders to it, and the mkdir
	# of Q/P/C, a stand-in, loses a race at its first call: ENOENT, its folder above, Q/P, gone (removed by the stand-in): the entry's own row
	# alone goes (file_in_place_of_folder() finds no level that is a file or a link: a level gone gives None); ENOTDIR, Q/P replaced by a
	# file or by a link to a file: the entry's row and those of the topmost entry above it that is not a folder, Q/P/ and all under it, by
	# its folder key (Q/P.txt and Q/PA/ beside it stay, and so do Q/ and a.txt above and beside). Read where the verification begins, as it
	# copies the entry again. Q/P holds nothing but C, so the version before, unfolded down to Q/P by the batch, leads into nothing the race
	# removes
	from tests.crash_batches import attempt_events
	tree = {'a.txt': 'a', 'Q/P/C/f.txt': 'f', 'Q/P/C/sub/g.txt': 'g', 'Q/P.txt': 'p', 'Q/PA/x.txt': 'x'}
	under_p = {'Q/P/', 'Q/P/C/', 'Q/P/C/f.txt', 'Q/P/C/sub/', 'Q/P/C/sub/g.txt'}
	beside_p = {'a.txt', 'Q/', 'Q/P.txt', 'Q/PA/', 'Q/PA/x.txt'}
	seed_monitor(job, tree)
	assert _full_now(job) is True
	shutil.rmtree(os.path.join(committed_versions(job)[-1], 'Q', 'P', 'C'))
	os.chmod(os.path.join(job.monitor, 'Q', 'P', 'C', 'f.txt'), 0o600)
	raced = []
	real_mkdir = os.mkdir
	def mkdir(target, *args, **kwargs):
		path = os.fspath(target)
		if not raced and path.startswith(job.job_vault + os.sep) and path.endswith(os.path.join(os.sep, 'Q', 'P', 'C')):
			raced.append(path)
			above = os.path.dirname(path)
			shutil.rmtree(above)
			if race == 'ENOENT':
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			if race == 'ENOTDIR-file':
				open(above, 'w').close()
			else:
				os.symlink(os.path.join('..', 'a.txt'), above)
			raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
		return real_mkdir(target, *args, **kwargs)
	monkeypatch.setattr(os, 'mkdir', mkdir)
	seen = _at_the_verification(monkeypatch, under_p | beside_p)
	capsys.readouterr()
	committed = attempt_events(job, [(False, 'attrib', 'Q/P/C/f.txt', None)], **KEPT)
	assert len(raced) == 1, 'the mkdir stand-in was not reached'
	# the batch committed (final review, t9-2: the answer was not asserted, nor the log read, so a race that left it uncommitted or logged a
	# traceback passed); no traceback in what it logged
	assert committed is True
	v1 = committed_versions(job)[-1]
	if race == 'ENOENT':
		assert seen['rows'] == [(under_p - {'Q/P/C/f.txt'}) | beside_p]
	else:
		assert seen['rows'] == [beside_p]
	text = _text(capsys)
	assert 'Traceback' not in text
	# make_folders() answers False on either errno, so not_through_link() logs its line in each case: once, at error level, and no other
	# error or warning line (round 0.56's t4 F7: a race that logged another passed), read by the level text of the log lines
	line = f'Not syncing attributes onto {os.path.join(v1, "Q", "P", "C", "f.txt")}: a folder above it in the version is not a real folder; not tracking it'
	loud = [each for each in text.splitlines() if '[ERROR]' in each or '[WARNING]' in each]
	assert text.count(line) == 1 and len(loud) == 1 and '[ERROR]' in loud[0] and line in loud[0], text
	_the_outside_changes_lines(v1, (4096, 2) if race == 'ENOENT' else None)


@pytest.fixture
def cp_saying(monkeypatch):
	'''
	say(line, command) -> list: from then on rv.copy_command is stood in, as test_restore.py's test_restore_reports_a_failed_copy does, by a
	copy made with command (cp and its options, given the source and the partial file), then line printed to stderr, its {partial} the
	partial file's path, and exit 1: what cp says when it copied the contents and could not keep some metadata. A copy that command fails
	exits 2 with its own lines. The list returned records each call, as (source, partial file).
	'''
	calls = []
	def say(line:str, command:list) -> list:
		def copy_command(source_path, dest_path):
			calls.append((source_path, dest_path))
			return ['sh', '-c', 'line=$1; shift; "$@" || exit 2; printf "%s\\n" "$line" >&2; exit 1', 'sh', line.format(partial=dest_path),
				*command, source_path, dest_path]
		monkeypatch.setattr(rv, 'copy_command', copy_command)
		return calls
	return say


# cp's own words for an owner it could not keep, and the line the test VM recorded for an ACL'd file copied by the daemon's cp onto a vault
# mounted noacl (f2fs; Task 17's Step 0, 2026-12-13, coreutils 9.7): both are phrases COPY_METADATA_FAILURES lists
CP_OWNER_LINE = "cp: failed to preserve ownership for '{partial}': Operation not permitted"
CP_NOACL_LINE = "cp: preserving permissions for '{partial}': Operation not supported"


def _copies_without_all_metadata(capsys) -> int:
	'''How many copies finish_copies() put in place with its WARNING that some metadata could not be kept, since the last read.'''
	out = capsys.readouterr()
	return (out.out + out.err).count(' without all of its metadata: ')


def test_cps_owner_line_marks_a_file_once(job, poll_fast, monkeypatch, capsys, cp_saying):
	# FAILS: 0.55.9 (and the base) takes cp's owner line for a WARNING and an accepted copy that holds the matched time, and marks no file
	# row, so nothing brings the file back: no retry. Margin 0, Only Sync Attributes off (as the cp route's test below). A new file copied by
	# cp -af, then cp's owner line printed: a WARNING, the copy in place, the batch's own time recorded and the row marked; the next full
	# comparison copies it once more (the same stand-in, the same line, no new mark), one version; the one after none, the owner being
	# 65534's on both sides. The tests file's item 11 names item 8's stand-in with an owner line (cp -f --preserve=mode,timestamps on a file
	# with a user.* attribute, which loses the attribute): this one is cp -af on a plain file, so an owner line together with a lost
	# attribute is not covered (the next test has that stand-in with the noacl line): a change from the tests file, named in the fix wave's calls to confirm
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)
	seed_monitor(job, {'n.txt': 'n'})
	calls = cp_saying(CP_OWNER_LINE, ['cp', '-af'])
	capsys.readouterr()
	since = time.time_ns()
	v1 = run_backup(job, OrderedDict([event_entry(job, 'n.txt', 'create')]), matched_since=since, only_sync_attributes=False)[-1]
	assert len(calls) == 1 and _copies_without_all_metadata(capsys) == 1
	assert _row(job, 'n.txt').mode == rv.META_RETRY_MODE
	assert _matched(job) == (os.path.basename(v1), since)
	assert open(os.path.join(v1, 'n.txt')).read() == 'n'
	v2 = run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)[-1]
	assert v2 != v1 and len(calls) == 2 and _copies_without_all_metadata(capsys) == 1
	assert _marked_rows(job) == []
	assert run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)[-1] == v2
	assert len(calls) == 2


def test_a_cp_metadata_line_marks_the_file_and_it_is_retried_once(job, poll_fast, monkeypatch, capsys, cp_saying):
	# FAILS: by the line the test VM recorded for a vault mounted noacl (CP_NOACL_LINE), a phrase COPY_METADATA_FAILURES lists: 0.55.9 (and
	# the base) take it for a WARNING and an accepted copy, which holds the matched time and marks no file row, so each full comparison reads
	# the file's extended attributes again, finds user.x missing from its copy and copies it again, a version each, for good. The cp route:
	# Only Sync Attributes off, margin 0. The stand-in copies with cp -f --preserve=mode,timestamps (the file's mode and mtime kept, no
	# attribute: an ACL would be kept by mode, so the file carries a user.* one), then prints that line: through finish_copies() a WARNING,
	# the copy in place, the time recorded, the row marked; the next full comparison makes one version (one retry: the same stand-in, the
	# same line, a copy without the attribute again), the one after none. The line's fault is the ACL's alone, so the copy leaves nothing
	# the row compares: one retry, then none (a mode or a times line would leave it copied again at each comparison, the caveat)
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)
	new = os.path.join(job.monitor, 'n.txt')
	seed_monitor(job, {'n.txt': 'n'})
	os.setxattr(new, 'user.x', b'1')
	calls = cp_saying(CP_NOACL_LINE, ['cp', '-f', '--preserve=mode,timestamps'])
	capsys.readouterr()
	since = time.time_ns()
	v1 = run_backup(job, OrderedDict([event_entry(job, 'n.txt', 'create')]), matched_since=since, only_sync_attributes=False)[-1]
	assert len(calls) == 1 and _copies_without_all_metadata(capsys) == 1
	copy, source = os.lstat(os.path.join(v1, 'n.txt')), os.lstat(new)
	assert (copy.st_mode, copy.st_mtime_ns) == (source.st_mode, source.st_mtime_ns)
	assert 'user.x' not in os.listxattr(os.path.join(v1, 'n.txt'))
	assert _row(job, 'n.txt').mode == rv.META_RETRY_MODE
	assert _matched(job) == (os.path.basename(v1), since)
	v2 = run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)[-1]
	assert v2 != v1 and len(calls) == 2 and _copies_without_all_metadata(capsys) == 1
	assert _row(job, 'n.txt').mode == source.st_mode
	assert run_backup(job, matched_since=time.time_ns(), only_sync_attributes=False)[-1] == v2
	assert len(calls) == 2


def test_an_o_row_whose_copy_reports_a_metadata_line_is_marked_and_retried_once(job, poll_fast, monkeypatch, capsys, cp_saying):
	# FAILS: 0.55.9 marks no 'o' row, so nothing brings the FIFO back after cp's owner line: no retry version. Margin 0. A FIFO in the
	# monitored folder copied by cp -af (as itself), then cp's owner line: a WARNING, the row (kind 'o') marked; the next full comparison
	# makes one version, a whole cp copy (record_vouches() and same_contents() cannot vouch for a FIFO), the row then holding its mode; the
	# one after none
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, matched_since=time.time_ns())
	fifo = os.path.join(job.monitor, 'p')
	os.mkfifo(fifo)
	calls = cp_saying(CP_OWNER_LINE, ['cp', '-af'])
	capsys.readouterr()
	since = time.time_ns()
	v1 = run_backup(job, OrderedDict([event_entry(job, 'p', 'create')]), matched_since=since)[-1]
	assert len(calls) == 1 and _copies_without_all_metadata(capsys) == 1
	assert stat.S_ISFIFO(os.lstat(os.path.join(v1, 'p')).st_mode)
	assert _marked_rows(job) == ['p']
	# the batch's own time is recorded beside the mark (a hold would record none, and the retry would come from the bound alone)
	assert _matched(job) == (os.path.basename(v1), since)
	v2 = run_backup(job, matched_since=time.time_ns())[-1]
	assert v2 != v1 and len(calls) == 2 and _copies_without_all_metadata(capsys) == 1
	assert _row(job, 'p').mode == os.lstat(fifo).st_mode
	assert run_backup(job, matched_since=time.time_ns())[-1] == v2
	assert len(calls) == 2


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_marked_row_a_rule_now_refuses_makes_no_version(job, fake_pool, name_limited_vault, poll_fast, monkeypatch, capsys, kind):
	# pin: margin 0. A row holding the mark (META_RETRY_MODE, written by hand: 0.55.9 marks folder rows alone) whose 60-byte name a rule now
	# refuses (the pool's reported limit lowered to 50, as a pool's limit falls when a disk of shorter names joins it): each full comparison
	# finds it by its mark, and entries_all_drop_out()'s pass 1 leaves it out with its NOT BACKED UP line before any version: no version,
	# its line at each full comparison, the row still marked (the spec's §17, Not an issue)
	from tests.test_long_paths import LIMIT_50_LINE, lines_of
	fake_pool.add(job.vault, ['a', 'b'])
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	held = 'h' * 60
	rel = held if kind == 'file' else held + '/'
	seed_monitor(job, {'a.txt': 'a', held if kind == 'file' else f'{held}/x.txt': 'h'})
	versions = run_backup(job, matched_since=time.time_ns())
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		manifest.conn.execute('UPDATE entries SET mode = ? WHERE path = ?', (rv.META_RETRY_MODE, rv.storable_name(rel)))
		manifest.commit()
	finally:
		manifest.close()
	assert _marked_rows(job) == [rel]
	name_limited_vault.reported = 50
	for _ in range(2):
		capsys.readouterr()
		assert run_backup(job, matched_since=time.time_ns()) == versions
		assert name_lines(capsys, name_limited_vault) == lines_of(os.path.join(job.monitor, held), cause=LIMIT_50_LINE)
	assert _marked_rows(job) == [rel]


# ---- round 0.56, spec section 17, step 4: copy_file_meta() sets the mode and the times after a refused attribute, so a copy whose attribute
# the vault refuses reads as the entry does but for that attribute, and its row matches after the mark's one retry

@pytest.mark.parametrize('kind', ['folder', 'file'])
def test_a_new_folder_of_mode_0700_with_a_refused_attribute_keeps_its_mode(umask_022, job, poll_fast, monkeypatch, capsys, kind):
	# FAILS: 0.55.9 (and the base) give the new folder mkdir's 0755 in the version, and leave the file at its old 0644: copystat() sets the
	# times, then the extended attributes, then the mode, so the refusal it raises skips its chmod, the copy keeps the mode it was made with,
	# its row differs from the source's and every full comparison copies it again, a version each. Margin 0. user.x refused at each set on
	# the vault's entry (ENOSPC under the real copystat(), as a vault with no room for the attribute refuses it): (folder) a batch creating d
	# at mode 0700 with user.x; (file) a batch of a.txt's attrib, its chmod to 0600 and user.x in one sync, Only Sync Attributes on. The
	# version's entry has the source's mode and mtime, without user.x; its row is marked and the batch's own time recorded; the first full
	# comparison makes one version (the mark's retry, refused again with its ERROR line), the row then holding the source's mode; the second
	# none, with no ERROR line
	from tests.test_matched_time import refuse_at
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, matched_since=time.time_ns())
	rel, mode, event = ('d', 0o700, 'create') if kind == 'folder' else ('a.txt', 0o600, 'attrib')
	row = rel + '/' if kind == 'folder' else rel
	entry = os.path.join(job.monitor, rel)
	if kind == 'folder':
		os.mkdir(entry)
	os.chmod(entry, mode)
	os.setxattr(entry, 'user.x', b'1')
	refused = refuse_at(monkeypatch, job, rel, 'setxattr', errno.ENOSPC)

	def failed_copies() -> int:
		out = capsys.readouterr()
		return (out.out + out.err).count('Failed to copy metadata ')
	capsys.readouterr()
	since = time.time_ns()
	v1 = run_backup(job, OrderedDict([event_entry(job, row, event)]), matched_since=since)[-1]
	assert len(refused) == 1 and failed_copies() == 1
	copy, source = os.lstat(os.path.join(v1, rel)), os.lstat(entry)
	assert stat.S_IMODE(copy.st_mode) == mode, f'the version holds {rel} at mode {stat.S_IMODE(copy.st_mode):o}, the monitored one {mode:o}'
	assert copy.st_mtime_ns == source.st_mtime_ns
	assert 'user.x' not in os.listxattr(os.path.join(v1, rel))
	assert _row(job, row).mode == rv.META_RETRY_MODE
	assert _matched(job) == (os.path.basename(v1), since)
	v2 = run_backup(job, matched_since=time.time_ns())[-1]
	assert v2 != v1, 'the full comparison after the failing version made no version'
	assert len(refused) == 2 and failed_copies() == 1
	assert _row(job, row).mode == source.st_mode
	assert stat.S_IMODE(os.lstat(os.path.join(v2, rel)).st_mode) == mode
	assert run_backup(job, matched_since=time.time_ns())[-1] == v2, 'a refusal every time was tried more than once more'
	assert len(refused) == 2 and failed_copies() == 0


# ---- round 0.55.7, spec 7 (the version side): a look at the version a backup writes that fails otherwise than as an absence (EACCES, EIO)
# is no "not there". The step that asked fails the attempt with its line (VersionLookError: cannot look at <path> in the version: <error>,
# and the next attempt goes on, or names what is next): no row is dropped, no delete passed over, nothing committed, and the next attempt, whose looks work,
# commits the version right

def _rows(job):
	'''Every row of the job's manifest, as committed.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return sorted([*manifest.iter_folders(), *manifest.iter_files()])
	finally:
		manifest.close()


def _texts(root):
	'''{rel: text} of each regular file a version reads as holding, links followed (a version's forward links lead to the next one).'''
	found = {}
	for folder, _, files in os.walk(root, followlinks=True):
		for name in files:
			path = os.path.join(folder, name)
			rel = os.path.relpath(path, root)
			if not rel.startswith('.reverberator'):
				with open(path) as f:
					found[rel] = f.read()
	return found


def _refuse_exchange(a, b):
	# a vault whose filesystem has no RENAME_EXCHANGE (NFS, a FUSE filesystem): the writer finds out at its first exchange and goes on by two renames
	raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)


def _a_version_look_fails(job, monkeypatch, capsys, site, how, exchange=True):
	'''
	The site's batch while every look at the folder d/x of the version being written fails, from before the batch (a delete; a move out
	of it; a folder to make below it; one to make as the folder d/x/new, below d/x), or from the moment the batch's copies are put in place
	(a finished copy; a copy that failed, its source unreadable): with how 'eacces' for real, its parent d (d/x for the deeper folder) made
	mode 000 by the test user (in the newest version, whose folder the hand-over makes the tree's, or in the tree); with 'eio' through an
	os.lstat stand-in for that path in the version being written alone (an error a test user cannot make). The vault is of the kind with
	the rename exchange, or, with exchange False, one whose filesystem has none: its hand-over finds that out at its own exchange, and the
	batch's writer goes by two renames from the start (asserted). The attempt fails with the line below, and commits nothing, every row
	as it was: the spec's, naming the look's path (d/x, or d/x/new for the deeper folder) and the error, wherever the look is the first
	step to meet the folder; on two renames with a real EACCES, a delete, a move or a folder to make records first, and record() lists
	the unreadable folder (unfold(), whose listing of the tree's folder is a look, fix round 3), so the spec's line names the folder the
	listing met (d, or d/x for the deeper folder). Once the looks work again the next attempt (a full comparison, rolling the tree forward) commits it
	right, and the version before reads as it did.
	'''
	seed_monitor(job, {'a.txt': 'a', 'd/x/f.txt': 'f', 'd/x/g.txt': 'g'})
	_backup(job)[1].close()
	if not exchange:
		monkeypatch.setattr(rv, 'rename_exchange', _refuse_exchange)
	v0 = committed_versions(job)[-1]
	# the folder whose looks fail: d/x, or one deeper, the folder a batch makes, under d/x with d/x unreadable, a case of its own
	deeper = site == 'deeper_folder'
	looked = ('d', 'x', 'new') if deeper else ('d', 'x')
	held_rel = looked[:2] if deeper else looked[:1]
	rows, before, mode = _rows(job), _texts(v0), stat.S_IMODE(os.lstat(os.path.join(v0, *held_rel)).st_mode)
	f = os.path.join(job.monitor, 'd', 'x', 'f.txt')
	entries = OrderedDict()
	if site == 'delete':
		os.remove(f)
		entries[f] = rv.BackupEntryValues('t', 'delete', None)
	elif site == 'move':
		os.rename(f, os.path.join(job.monitor, 'moved.txt'))
		entries[os.path.join(job.monitor, 'moved.txt')] = rv.BackupEntryValues('t', 'move', f)
	elif site in ('folder_to_make', 'deeper_folder'):
		seed_monitor(job, {'d/x/new/h.txt': 'h'})
		entries[os.path.join(job.monitor, 'd', 'x', 'new') + '/'] = rv.BackupEntryValues('t', 'create', None)
	else:
		open(f, 'w').write('f2')
		entries[f] = rv.BackupEntryValues('t', 'modify', None)
		if site == 'failed_copy':
			# its copy fails reading it (cp: Permission denied), the source's failure, which keeps the last copy; a readable change
			# beside it keeps the batch from dropping out whole (entries_all_drop_out())
			os.chmod(f, 0)
			seed_monitor(job, {'b.txt': 'b'})
			entries[os.path.join(job.monitor, 'b.txt')] = rv.BackupEntryValues('t', 'create', None)
	failing = []
	def fail(version):
		failing.append(version)
		if how == 'eacces':
			os.chmod(os.path.join(version, *held_rel), 0)
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if failing and how == 'eio' and isinstance(path, (str, bytes)) and os.path.isabs(path):
			parts = os.path.relpath(os.path.normpath(os.fsdecode(path)), job.job_vault).split(os.sep)
			# d/x (or d/x/new) of the version being written: a version's folder of the job vault, but not v0's (its forward links once handed over)
			if parts[1:] == list(looked) and parts[0] != os.path.basename(v0) and version_number(parts[0]) is not None:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	if site in ('delete', 'move', 'folder_to_make', 'deeper_folder'):
		fail(v0)
	else:
		real_finish = rv.finish_copies
		def finish(pending, manifest, version_path, *args, **kwargs):
			if not failing and any(copy.source_path == f for copy in pending):
				fail(version_path)
			return real_finish(pending, manifest, version_path, *args, **kwargs)
		monkeypatch.setattr(rv, 'finish_copies', finish)
	# the attempt is run without the version view oracle, whose reads before and after it would meet the failing looks themselves; the
	# next attempt's run checks that the version before reads as it did
	from tests import version_view_ground_truth as view_truth
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	# the batch's writer, made by the hand-over: its filesystem's answer to the exchange decides how it goes
	writers = []
	real_hand_over = rv.hand_over
	def hand_over(*args, **kwargs):
		writers.append(real_hand_over(*args, **kwargs))
		return writers[-1]
	monkeypatch.setattr(rv, 'hand_over', hand_over)
	capsys.readouterr()
	try:
		with pytest.raises(rv.JobFailure) as failed:
			_backup(job, entries)
	finally:
		failing.clear()
		for name in os.listdir(job.job_vault):
			held = os.path.join(job.job_vault, name, *held_rel)
			if version_number(name) is not None and os.path.isdir(held) and not os.path.islink(held) and stat.S_IMODE(os.lstat(held).st_mode) == 0:
				os.chmod(held, mode)
		if site == 'failed_copy':
			os.chmod(f, 0o644)
	out = capsys.readouterr()
	assert [writer.two_renames for writer in writers] == [not exchange]
	reason = failed.value.reason
	code = errno.EACCES if how == 'eacces' else errno.EIO
	error = f'[Errno {code}] {os.strerror(code)}'
	assert not failed.value.permanent
	trees = [name for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.join(job.job_vault, name) != v0]
	assert len(trees) == 1
	tree = os.path.join(job.job_vault, trees[0])
	if not exchange and how == 'eacces' and site in ('delete', 'move', 'folder_to_make', 'deeper_folder'):
		# on two renames the batch's records come first, and one that cannot list the unreadable folder (unfold(): d, or d/x) fails with the
		# spec's line, record() letting it through as itself (fix round 3), naming that folder, where on a vault with the exchange the
		# replay's own look came first
		path = os.path.join(tree, *held_rel)
	else:
		path = os.path.join(tree, *looked)
	assert reason == f"cannot look at {path} in the version: {error}: '{path}', and the next attempt goes on, or names what is next", reason
	assert committed_versions(job) == [v0] and _rows(job) == rows
	assert 'is not a real folder' not in out.out + out.err, 'a failed look was taken for a link or a file in a folder\'s place'
	monkeypatch.undo()
	if not exchange:
		monkeypatch.setattr(rv, 'rename_exchange', _refuse_exchange)
	assert _full(job) is True
	versions = committed_versions(job)
	assert len(versions) == 2 and _texts(versions[-1]) == _texts(job.monitor) and _texts(v0) == before


_LOOK_SITES = ['delete', 'move', 'finished_copy', 'failed_copy', 'folder_to_make', 'deeper_folder']
# the (site, exchange) cases that fail on f42e9c6 (fix round 2 of Task 5 ran them there): the deeper folder's look was a bare OSError (kind_at()),
# and on two renames the records' looks too (record()'s and held_in_tree()'s kind_at() raised a plain OSError, which record() wrapped as
# "recording ... failed", where the spec's line is the look's); with a real EACCES on two renames it was unfold()'s listing of the tree's
# folder, a plain OSError that record() wrapped the same way (red on ca211d8 too: fix round 3 made it a look)
_RED_ON_EACCES = {('deeper_folder', True), ('delete', False), ('move', False), ('folder_to_make', False), ('deeper_folder', False)}
_RED_ON_EIO = {('delete', False), ('move', False), ('folder_to_make', False), ('deeper_folder', False), ('deeper_folder', True)}


def _look_cases(red, wanted, copy_needs_unreadable=False):
	"""The (site, exchange) cases of a version look test as pytest params: those in red when wanted, else the others."""
	return [pytest.param(site, exchange, id=f'{site}-{"exchange" if exchange else "two_renames"}',
		marks=[needs_unreadable] if copy_needs_unreadable and site == 'failed_copy' else [])
		for site in _LOOK_SITES for exchange in (True, False) if ((site, exchange) in red) == wanted]


@needs_unreadable
@pytest.mark.parametrize('site, exchange', _look_cases(_RED_ON_EACCES, True))
def test_a_version_folder_that_cannot_be_looked_at_fails_the_attempt_and_drops_no_row(job, poll_fast, monkeypatch, capsys, site, exchange):
	# a folder of the version made mode 000 by the test user, a real EACCES, at the places of the replay that act on "not there": a delete
	# (delete_path()'s real_folders_to() dropped the row and left the file in the version, with no line), a move out of it (the move branch
	# took the look's failure for a folder that is no real one, with that false line, and fell back to a delete & copy, whose delete
	# dropped the row and left the file), a finished copy (finish_copies() dropped its row with the same false line, its partial file left
	# in the version), a copy that failed, its source unreadable (its row dropped, as its destination looked gone), and a folder to be made
	# under it (TreeWriter.make_folders(), whose look raised a bare PermissionError, a traceback). The cases here fail on f42e9c6: the
	# deeper folder's look (make_folder()) raised a bare PermissionError, and, on two renames, unfold()'s listing of the unreadable folder
	# was a plain OSError that record() wrapped ("recording ... failed"; red on ca211d8 too, as fix round 3 made that listing a look)
	_a_version_look_fails(job, monkeypatch, capsys, site, 'eacces', exchange)


@needs_unreadable
@pytest.mark.parametrize('site, exchange', _look_cases(_RED_ON_EACCES, False))
def test_a_version_folder_that_cannot_be_looked_at_fails_the_attempt_on_the_sites_that_held_before(job, poll_fast, monkeypatch, capsys, site, exchange):
	# pin: the same sites, which pass on f42e9c6 as well: the strict looks of Tasks 4 and 5 (delete_path(), the move branch, make_folders(),
	# finish_copies()) stay as guards of the two kinds of vault, each case's line exact
	_a_version_look_fails(job, monkeypatch, capsys, site, 'eacces', exchange)


@pytest.mark.parametrize('site, exchange', _look_cases(_RED_ON_EIO, True))
def test_eio_at_a_strict_look_fails_the_attempt(job, poll_fast, monkeypatch, capsys, site, exchange):
	# the same places, the look failing with EIO, as a failing disk answers (an os.lstat stand-in for that one path: an error a test
	# user cannot make for real). The cases here fail on f42e9c6: on two renames the records' looks (held_in_tree(), record()) raised a plain
	# OSError, which record() wrapped as "recording ... failed: <error>", and the deeper folder's look (make_folder()) a bare OSError
	_a_version_look_fails(job, monkeypatch, capsys, site, 'eio', exchange)


@pytest.mark.parametrize('site, exchange', _look_cases(_RED_ON_EIO, False, copy_needs_unreadable=True))
def test_eio_at_a_strict_look_fails_the_attempt_on_the_sites_that_held_before(job, poll_fast, monkeypatch, capsys, site, exchange):
	# pin: the same sites, which pass on f42e9c6 as well (the strict looks of Tasks 4 and 5 on a vault with the exchange, and of
	# finish_copies() on both kinds), as guards of the spec's line
	_a_version_look_fails(job, monkeypatch, capsys, site, 'eio', exchange)


def test_a_strict_look_meeting_a_file_in_a_folders_place_answers_no_folder(tmp_path):
	# ENOTDIR at a strict look (real_folders_to( strict=True )), a file where a folder on the way is, as a race between two looks leaves it,
	# is no real folder, with missing_ok or without, and no failure. Before, only ENOENT was taken, and NotADirectoryError was raised. The
	# version's own place a file is the one way to meet it at the first look, so a real ENOTDIR
	place = tmp_path / 'version'
	place.write_text('a file')
	assert [rv.real_folders_to(str(place), 'd/f', strict=True, missing_ok=missing_ok) for missing_ok in (False, True)] == [False, False]


def _race_at_the_mkdir(monkeypatch, path, how):
	"""os.mkdir of path answering as it does when another process got there between the look and the mkdir, or the folder above it went; the list is appended to when it did."""
	raced = []
	real_mkdir = os.mkdir
	def mkdir(target, *args, **kwargs):
		if os.fspath(target) == path:
			raced.append(path)
			if how in ('dir', 'eio_after'):
				real_mkdir(path)
			elif how == 'file':
				open(path, 'w').close()
			elif how == 'link':
				os.symlink('d', path)
			elif how in ('gone', 'a_file_above'):
				raise (FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path) if how == 'gone' else NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path))
			elif how == 'no_space':
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		return real_mkdir(target, *args, **kwargs)
	monkeypatch.setattr(os, 'mkdir', mkdir)
	return raced


@pytest.mark.parametrize('how, answer', [('dir', True), ('file', False), ('link', False), ('gone', False), ('a_file_above', False)],
	ids=['made_by_another_process', 'a_file_made_there', 'a_link_made_there', 'the_folder_above_went', 'the_folder_above_became_a_file'])
def test_a_mkdir_that_loses_a_race_answers_by_what_is_there(tmp_path, monkeypatch, how, answer):
	# fix round 2 of Task 5 (HR2, and HR1 for the real look below): a mkdir answering EEXIST (another process made the entry since the
	# look) keeps a real folder and takes any other entry for no real folder; one answering ENOENT or ENOTDIR (the folder above it went,
	# or became a file, since the look) is no real folder either, as the look says: none of them fails the attempt. Before, ENOENT and
	# ENOTDIR under strict raised the mkdir's JobFailure (the two cases red on cc28113; the three of EEXIST pass there and stay as guards
	# of that branch, whose look the next test fails)
	version = tmp_path / 'version'
	(version / 'd').mkdir(parents=True)
	_race_at_the_mkdir(monkeypatch, str(version / 'd' / 'e'), how)
	assert rv.real_folders_to(str(version), 'd/e/f', make=True, strict=True) is answer


def test_a_mkdir_that_loses_a_race_and_a_look_that_then_fails_raises_the_line(tmp_path, monkeypatch):
	# fix round 2 of Task 5 (HR1): the entry another process made is looked at, and a look that fails (EIO) is no "not a real folder",
	# whose rows would be dropped with a false line: VersionLookError, naming the entry. Before, os.path.isdir() took the failure for "no"
	version = tmp_path / 'version'
	(version / 'd').mkdir(parents=True)
	made = str(version / 'd' / 'e')
	raced = _race_at_the_mkdir(monkeypatch, made, 'eio_after')
	real_lstat, real_stat = os.lstat, os.stat
	def failing(real):
		# the look before the mkdir finds nothing there; the one after it, at the entry the other process made, fails
		def look(path, *args, **kwargs):
			if raced and os.fspath(path) == made:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(path, *args, **kwargs)
		return look
	monkeypatch.setattr(os, 'lstat', failing(real_lstat))
	monkeypatch.setattr(os, 'stat', failing(real_stat))
	with pytest.raises(rv.VersionLookError) as failed:
		rv.real_folders_to(str(version), 'd/e/f', make=True, strict=True)
	assert failed.value.path == made and failed.value.error.errno == errno.EIO


def test_a_mkdir_that_fails_otherwise_fails_the_attempt_with_or_without_strict(tmp_path, monkeypatch):
	# fix round 2 of Task 5 (RF2): a make has no mode that reads a mkdir's failure (ENOSPC, EROFS, EIO, EACCES) as "no real folder": the
	# rows of the entry stay and the attempt fails
	version = tmp_path / 'version'
	(version / 'd').mkdir(parents=True)
	_race_at_the_mkdir(monkeypatch, str(version / 'd' / 'e'), 'no_space')
	for strict in (True, False):
		with pytest.raises(rv.JobFailure) as failed:
			rv.real_folders_to(str(version), 'd/e/f', make=True, strict=strict)
		assert failed.value.reason.startswith(f'making the folder {version}/d/e in the version failed: ') and os.strerror(errno.ENOSPC) in failed.value.reason and not failed.value.permanent


@pytest.mark.parametrize('where, on_its_way_up', [('V1--x', True), ('V1--x', False), ('restore_target', True)], ids=['version-an_error_on_its_way_up', 'version-none', 'restore_target'])
def test_a_failed_look_in_a_clean_up_is_logged_not_raised_over_the_first_error(job, tmp_path, monkeypatch, capsys, on_its_way_up, where):
	# stop_copies() in a finally discards the partial files of the copies that will not be finished (discard_copies()): one whose folder
	# cannot be looked at (EIO) is left, the others go, and the look's failure does not replace an exception already on its way up, which
	# arrives as it was, with one error line naming the look; with none on its way up the look's failure is raised once every copy is dealt
	# with. Before, the look's failure was taken for a folder no longer real: its partial file was left with no line, and nothing raised.
	# stop_copies() is a restore's too, for its target, which is no version and has no next attempt (fix round 1 of Task 5, M3): the line
	# says neither "in the version" nor "next attempt". The target is a folder outside the vault, and only what a restore can meet is
	# run for it: a restore finishes its copies before any normal exit, so its clean-up has pending copies only with an exception on its way
	# up (a stop, an error), and the raise of the look's failure is a version's alone
	version = os.path.join(job.job_vault, where) if where == 'V1--x' else str(tmp_path / 'restore_target')
	temps = []
	pending = []
	for folder in ('d', 'e'):
		os.makedirs(os.path.join(version, folder))
		temp = os.path.join(version, folder, rv.PARTIAL_COPY_SUFFIX)
		open(temp, 'w').write('part')
		temps.append(temp)
		pending.append(rv.PendingCopy(_DoneTask(), os.path.join(job.monitor, 'f.txt'), temp, os.path.join(version, folder, 'f.txt')))
	_fail_lstat(monkeypatch, os.path.join(version, 'd'), errno.EIO)
	mcae = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failed:
		try:
			if on_its_way_up:
				raise rv.JobFailure('the first error')
		finally:
			rv.stop_copies(mcae, pending, version)
	out = capsys.readouterr()
	monkeypatch.undo()
	look = f'cannot look at {os.path.join(version, "d")} in the version: '
	if on_its_way_up:
		assert failed.value.reason == 'the first error'
	else:
		assert failed.value.reason.startswith(look) and os.strerror(errno.EIO) in failed.value.reason, failed.value.reason
	lines = [line for line in (out.out + out.err).splitlines() if f'Leaving a partial copy: cannot look at {os.path.join(version, "d")}: ' in line]
	assert len(lines) == (1 if on_its_way_up else 0) and all(os.strerror(errno.EIO) in line and 'in the version' not in line and 'next attempt' not in line for line in lines), out
	assert pending == [] and os.path.exists(temps[0]) and not os.path.lexists(temps[1])


@needs_unreadable
def test_a_folder_that_cannot_be_made_in_the_version_fails_the_attempt_and_drops_no_row(job, poll_fast, monkeypatch, capsys):
	# fix round 1 of Task 5 (M1): the mkdir of real_folders_to( make=True, strict=True ), for a folder a row tracks that the version lacks (cut
	# away by hand) in a folder that can be looked at but not written (mode 0o555 by the test user, a real EACCES at the mkdir; made so
	# just before the mkdir, as a folder of that mode cannot be unfolded into the previous version, which comes first), answered "no real
	# folder": the entry's rows were dropped with a false "a folder above it in the version is not a real folder" line and the batch
	# committed without it. The attempt fails naming the path and the error, no row dropped, nothing committed
	seed_monitor(job, {'a.txt': 'a', 'd/x/new/h.txt': 'h'})
	_backup(job)[1].close()
	v0 = committed_versions(job)[-1]
	held = os.path.join(v0, 'd', 'x')
	st = os.lstat(held)
	shutil.rmtree(os.path.join(held, 'new'))
	# its times as they were, as the view of the version before is checked to read the same after the batches
	os.utime(held, ns=(st.st_atime_ns, st.st_mtime_ns))
	rows, mode = _rows(job), stat.S_IMODE(st.st_mode)
	f = os.path.join(job.monitor, 'd', 'x', 'new', 'h.txt')
	open(f, 'w').write('h2')
	entries = OrderedDict({f: rv.BackupEntryValues('t', 'modify', None)})
	made_read_only = []
	real_folders_to = rv.real_folders_to
	def folders_to(version_path, rel, make=False, *args, **kwargs):
		if make:
			made_read_only.append(os.path.join(version_path, 'd', 'x'))
			os.chmod(made_read_only[-1], 0o555)
		return real_folders_to(version_path, rel, make, *args, **kwargs)
	monkeypatch.setattr(rv, 'real_folders_to', folders_to)
	capsys.readouterr()
	try:
		with pytest.raises(rv.JobFailure) as failed:
			_backup(job, entries)
	finally:
		for read_only in made_read_only:
			os.chmod(read_only, mode)
	out = capsys.readouterr()
	monkeypatch.undo()
	reason = failed.value.reason
	assert '/d/x/new in the version failed: ' in reason and os.strerror(errno.EACCES) in reason and not failed.value.permanent, reason
	assert committed_versions(job) == [v0] and _rows(job) == rows
	assert 'is not a real folder' not in out.out + out.err, 'a failed mkdir was taken for a link or a file in a folder\'s place'
	assert _full(job) is True
	versions = committed_versions(job)
	assert len(versions) == 2 and _texts(versions[-1]) == _texts(job.monitor)


@pytest.mark.parametrize('site', ['forwards', 'ensure_real', 'held_in_tree', 'new_in_tree', 'new_in_tree_link', 'record_tree_folder', 'record_kept_folder'])
def test_a_look_of_the_writer_at_the_version_that_fails_raises_the_line(tmp_path, monkeypatch, site):
	# fix rounds 1 and 2 of Task 5 (M2, K1, H1, HR3, HT4): the looks of TreeWriter and of the roll-forward's new_in_tree() that Task 5 left on
	# kind_at(), a bare lstat or a re-raise raised a plain OSError (a traceback, and in the move branch a fallback to delete & copy; for
	# record() on two renames, "recording ... failed", the wrap of an OSError), and new_in_tree()'s nested look (is_regular_file()) took a
	# failure for "not a regular file", leaving the file out of the batch's new ones, with no line; the text of a forward link there
	# (readlink) was a plain OSError. EIO at each (an error a test user cannot make for real): the spec's line, naming the path
	job_vault = tmp_path / 'vault' / 'job'
	previous, tree = job_vault / 'V1--old', job_vault / 'V2--new'
	for folder in (previous, tree / 'd' / 'e', tree / 'made'):
		folder.mkdir(parents=True)
	(tree / 'd' / 'f').write_text('f')
	(tree / 'made' / 'g').write_text('g')
	if site.startswith('record'):
		# d and d/e are real folders in both versions, as the batch's earlier records made them: a delete of d meets both
		(previous / 'd' / 'e').mkdir(parents=True)
	else:
		os.symlink(rv.forward_text('d', 'V2--new'), previous / 'd')
	# record() on the two-renames route (a pool's writer, the same code as on one with the exchange, but the line its error took there)
	writer = rv.TreeWriter(str(tree), previous=str(previous), job_vault=str(job_vault), pooled=site.startswith('record'))
	looked = {'forwards': previous / 'd', 'ensure_real': previous, 'held_in_tree': tree / 'd', 'new_in_tree': tree / 'made' / 'g', 'new_in_tree_link': previous / 'd',
		'record_tree_folder': tree / 'd' / 'e', 'record_kept_folder': previous / 'd' / 'e'}[site]
	if site in ('forwards', 'new_in_tree_link'):
		real_readlink = os.readlink
		def readlink(path, *args, **kwargs):
			if os.fspath(path) == str(looked):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real_readlink(path, *args, **kwargs)
		monkeypatch.setattr(os, 'readlink', readlink)
	else:
		_fail_lstat(monkeypatch, str(looked), errno.EIO)
	calls = {'forwards': lambda: writer.forwards('d'), 'ensure_real': lambda: writer.ensure_real('d'), 'held_in_tree': lambda: writer.held_in_tree('d'),
		'new_in_tree': lambda: rv.new_in_tree(str(previous), str(tree), ['']), 'new_in_tree_link': lambda: rv.new_in_tree(str(previous), str(tree), ['']),
		'record_tree_folder': lambda: writer.record('d', True), 'record_kept_folder': lambda: writer.record('d', True)}
	with pytest.raises(rv.VersionLookError) as failed:
		calls[site]()
	assert failed.value.path == str(looked) and failed.value.error.errno == errno.EIO
	assert failed.value.reason == f'cannot look at {looked} in the version: {failed.value.error}, and the next attempt goes on, or names what is next'


def test_a_look_at_the_new_version_of_a_pooled_hand_over_that_fails_raises_the_line(tmp_path, monkeypatch):
	# fix round 2 of Task 5 (HT7): the pooled hand-over's guard against a new version folder already there (os.path.lexists(), which answers
	# "not there" for any error) is a look at the version a backup writes: a look that fails (EIO) is no "not there", and nothing is built
	job_vault = tmp_path / 'vault' / 'job'
	newest, new = job_vault / 'V1--old', job_vault / 'V2--new'
	newest.mkdir(parents=True)
	(newest / 'f').write_text('f')
	_fail_lstat(monkeypatch, str(new), errno.EIO)
	with pytest.raises(rv.VersionLookError) as failed:
		rv.hand_over(str(job_vault), str(newest), str(new), pooled=True)
	assert failed.value.path == str(new) and failed.value.error.errno == errno.EIO
	monkeypatch.undo()
	assert os.listdir(newest) == ['f'] and not os.path.lexists(new) and os.listdir(rv.staging_path(str(job_vault))) == []


def _unfold_at_the_settle(tmp_path, monkeypatch, look, err, whole):
	'''
	WrittenFolders.settle() of the folder d, whose entry in the previous version is a forward link, so the writer unfolds it (ensure_real()
	from folder_times(), or from folder_meta() when whole) and the tree's own lstat or listing of d (unfold(), look) fails with err. The
	lstat fails only once held_in_tree() has looked at d (the settle's own look and that one pass), and a listing only of d. Returns the
	folders and the tree's d.
	'''
	job_vault = tmp_path / 'vault' / 'job'
	previous, tree, monitor = job_vault / 'V1--old', job_vault / 'V2--new', tmp_path / 'monitor'
	for folder in (previous, tree / 'd', monitor / 'd'):
		folder.mkdir(parents=True)
	(tree / 'd' / 'f').write_text('f')
	os.symlink(rv.forward_text('d', 'V2--new'), previous / 'd')
	writer = rv.TreeWriter(str(tree), previous=str(previous), job_vault=str(job_vault))
	folders = rv.WrittenFolders()
	folders.add('d', whole=whole)
	armed = []
	if look == 'lstat':
		real_held, real_lstat = rv.TreeWriter.held_in_tree, os.lstat
		def held_in_tree(self, rel):
			kind = real_held(self, rel)
			armed.append(rel)
			return kind
		def lstat(path, *args, **kwargs):
			if armed and isinstance(path, (str, bytes)) and os.fsdecode(path) == str(tree / 'd'):
				raise OSError(err, os.strerror(err), path)
			return real_lstat(path, *args, **kwargs)
		monkeypatch.setattr(rv.TreeWriter, 'held_in_tree', held_in_tree)
		monkeypatch.setattr(os, 'lstat', lstat)
	else:
		real_scandir = os.scandir
		def scandir(path=None, *args, **kwargs):
			if path is not None and os.fsdecode(path) == str(tree / 'd'):
				raise OSError(err, os.strerror(err), path)
			return real_scandir(path, *args, **kwargs)
		monkeypatch.setattr(os, 'scandir', scandir)
	return folders, writer, str(tree), str(monitor)


@pytest.mark.parametrize('whole', [False, True], ids=['times', 'whole'])
@pytest.mark.parametrize('look', ['lstat', 'scandir'])
def test_a_look_at_the_tree_that_an_unfold_at_the_settle_makes_and_that_fails_raises_the_line(tmp_path, monkeypatch, look, whole):
	# fix round 3 of Task 5 (Haiku re-review 2, 7): unfold() reads the tree's folder (an lstat, then a listing) and is reached by ensure_real()
	# outside record(), from folder_times() and folder_meta() at the settle: an OSError there was logged by the settle as "Failed to copy the
	# times" and the version committed with those times unset, or, from folder_meta(), a traceback. EIO (an error a test user cannot make for
	# real): the spec's line, naming the tree's folder, and the attempt fails
	folders, writer, tree, monitor = _unfold_at_the_settle(tmp_path, monkeypatch, look, errno.EIO, whole)
	with pytest.raises(rv.VersionLookError) as failed:
		folders.settle(tree, monitor, [], writer=writer)
	assert failed.value.path == os.path.join(tree, 'd') and failed.value.error.errno == errno.EIO
	assert failed.value.reason == f'cannot look at {failed.value.path} in the version: {failed.value.error}, and the next attempt goes on, or names what is next'
	assert folders.settled == []


@pytest.mark.parametrize('whole', [False, True], ids=['times', 'whole'])
@pytest.mark.parametrize('look', ['lstat', 'scandir'])
@pytest.mark.parametrize('err', [errno.ENOENT, errno.ENAMETOOLONG], ids=['gone', 'too_long'])
def test_a_tree_folder_that_is_gone_or_past_the_limit_at_the_unfold_of_the_settle_is_a_plain_error_as_before(tmp_path, monkeypatch, capsys, err, look, whole):
	# pin: fix round 3 of Task 5: ENOENT at unfold()'s two reads of the tree's folder (a race: held_in_tree() has just seen it) keeps what it
	# meant, and so does ENAMETOOLONG (an entry already past the path limit, or a folder below one, which no attempt can list: the batch commits, as
	# test_long_paths.py's folder at the edge needs; a VersionLookError would fail it at every attempt): an OSError, which the settle logs for a
	# folder's times and lets through from folder_meta(); no VersionLookError
	folders, writer, tree, monitor = _unfold_at_the_settle(tmp_path, monkeypatch, look, err, whole)
	capsys.readouterr()
	if whole:
		with pytest.raises(OSError) as failed:
			folders.settle(tree, monitor, [], writer=writer)
		assert not isinstance(failed.value, rv.JobFailure) and failed.value.errno == err
	else:
		assert folders.settle(tree, monitor, [], writer=writer) == []
		out = capsys.readouterr()
		assert f'Failed to copy the times of {os.path.join(monitor, "d")} onto {os.path.join(tree, "d")}: ' in out.out + out.err
	assert folders.settled == []


@pytest.mark.parametrize('whole', [False, True], ids=['times', 'whole'])
def test_a_record_at_the_settle_that_fails_between_its_two_renames_fails_the_attempt_and_the_scan_puts_the_link_back(tmp_path, monkeypatch, capsys, whole):
	# fails on 8746d84 (the final review's F2, its probe of S1 and R17; times: DID NOT RAISE, the settle logged "Failed to copy the times" and
	# the batch went on to commit the version before missing d; whole: a raw OSError): on two renames (a pool, or a filesystem with no
	# RENAME_EXCHANGE) the settle's unfold of d, whose entry in the version before is a forward link, moves that link to staging, then the
	# rename of the folder built in staging into its place fails (EIO). The version before then holds nothing at d: a JobFailure naming the
	# record, whichever way the settle reached it, so the attempt fails; the counts told of the folder built are taken back (R17: 8746d84 kept
	# a folder and its link, (4096, 2), with nothing exchanged in); and the scan's put-back gives the link back from staging
	job_vault = tmp_path / 'vault' / 'job'
	previous, tree, monitor = job_vault / 'V1--old', job_vault / 'V2--new', tmp_path / 'monitor'
	for folder in (previous, tree / 'd', monitor / 'd'):
		folder.mkdir(parents=True)
	(tree / 'd' / 'f').write_text('f')
	os.symlink(rv.forward_text('d', 'V2--new'), previous / 'd')
	writer = rv.TreeWriter(str(tree), previous=str(previous), job_vault=str(job_vault), pooled=True)
	# a unit of the writer: no vault to flush
	monkeypatch.setattr(writer, 'flush', lambda: None)
	folders = rv.WrittenFolders()
	folders.add('d', whole=whole)
	real_rename = os.rename
	def rename(src, dst, *args, **kwargs):
		if os.fsdecode(dst) == str(previous / 'd'):
			raise OSError(errno.EIO, os.strerror(errno.EIO), dst)
		return real_rename(src, dst, *args, **kwargs)
	before = (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared.copy())
	with monkeypatch.context() as failing:
		failing.setattr(os, 'rename', rename)
		with pytest.raises(rv.JobFailure) as failed:
			folders.settle(str(tree), str(monitor), [], writer=writer)
	assert failed.value.reason.startswith(f'recording d in {previous} failed: ') and 'Input/output error' in failed.value.reason
	assert (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared) == before
	out = capsys.readouterr()
	assert 'Failed to copy the times' not in out.out + out.err and folders.settled == []
	assert not os.path.lexists(previous / 'd')
	assert rv.put_back_staged_links(str(previous), str(tree), str(job_vault), rv.PoolGuard([]))
	assert os.readlink(previous / 'd') == rv.forward_text('d', 'V2--new') and os.listdir(previous / 'd') == ['f']


@pytest.mark.parametrize('whole', [False, True], ids=['times', 'whole'])
def test_an_unfold_that_kept_an_entry_by_a_hard_link_and_failed_takes_back_only_its_own_shared_entries(tmp_path, monkeypatch, whole):
	# pin: P3 Task 1's rollback of BatchSizes.shared, a dict there (popitem() to its length before), as the base's del of the list's tail:
	# the test above's vault, writer and rename, with d holding two files, shared holding one entry before the unfold, and an os.symlink
	# stand-in answering ENAMETOOLONG for the forward links of d/f and d/g, so the unfold keeps both by hard links (keep_entry(): shared
	# gains each, seen by a spy on pending()) before the rename into place fails. shared comes back to its copy, the first entry kept:
	# the base's `del sizes.shared[before[2]:]` on a dict answers KeyError (TypeError before Python 3.12, where a slice is no dict key)
	# in place of the JobFailure, a rollback that clears shared loses the first entry, one that takes back a single entry keeps one of
	# d's, and none keeps both
	job_vault = tmp_path / 'vault' / 'job'
	previous, tree, monitor = job_vault / 'V1--old', job_vault / 'V2--new', tmp_path / 'monitor'
	for folder in (previous, tree / 'd', monitor / 'd'):
		folder.mkdir(parents=True)
	(tree / 'd' / 'f').write_text('f')
	(tree / 'd' / 'g').write_text('g')
	os.symlink(rv.forward_text('d', 'V2--new'), previous / 'd')
	writer = rv.TreeWriter(str(tree), previous=str(previous), job_vault=str(job_vault), pooled=True)
	# a unit of the writer: no vault to flush
	monkeypatch.setattr(writer, 'flush', lambda: None)
	folders = rv.WrittenFolders()
	folders.add('d', whole=whole)
	writer.sizes.pending('other', 1, 2)                 # an entry an earlier record of the batch left in shared
	real_pending, shared_seen = writer.sizes.pending, []
	def pending(rel, size, links):                       # the spy: shared as each of the unfold's entries left it
		real_pending(rel, size, links)
		shared_seen.append(list(writer.sizes.shared))
	monkeypatch.setattr(writer.sizes, 'pending', pending)
	real_rename, real_symlink, reached, too_long = os.rename, os.symlink, [], [rv.forward_text(rel, 'V2--new') for rel in ('d/f', 'd/g')]
	def rename(src, dst, *args, **kwargs):
		if os.fsdecode(dst) == str(previous / 'd'):
			raise OSError(errno.EIO, os.strerror(errno.EIO), dst)
		return real_rename(src, dst, *args, **kwargs)
	def symlink(text, path, *args, **kwargs):
		if text in too_long:
			reached.append(text)
			raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), path)
		return real_symlink(text, path, *args, **kwargs)
	before = (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared.copy())
	with monkeypatch.context() as failing:
		failing.setattr(os, 'rename', rename)
		failing.setattr(os, 'symlink', symlink)
		with pytest.raises(rv.JobFailure):
			folders.settle(str(tree), str(monitor), [], writer=writer)
	assert sorted(reached) == sorted(too_long)           # the stand-in was reached for both: the unfold kept d/f and d/g by hard links
	assert len(shared_seen) == 2 and sorted(shared_seen[-1]) == ['d/f', 'd/g', 'other']      # both in shared before the failure
	assert (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared) == before


@pytest.mark.parametrize('error', [errno.EIO, errno.EINVAL, errno.ENOENT, errno.ENAMETOOLONG, errno.EACCES], ids=['EIO', 'EINVAL', 'ENOENT', 'ENAMETOOLONG', 'EACCES'])
def test_the_settles_look_at_a_folder_of_the_version_fails_the_attempt_on_eio_and_passes_over_no_real_folder(tmp_path, monkeypatch, error):
	# fails on 8746d84 at EIO (the final review's S2; DID NOT RAISE: the settle's is_real() took any error of its lstat for "no real folder",
	# and the folder got no times and no line): the settle's look at the version's folder d fails otherwise than as an absence, a path
	# past the limit or a folder on the way it cannot search: a VersionLookError naming it, which fails the attempt (spec 7). ENOENT (a race:
	# d went since), ENAMETOOLONG (a folder the length rule left out, which the batch touched, as test_long_paths.py's touched folder past the
	# limit is) and EACCES (a version's copy of a mode-000 folder above it, which a daemon not run as root cannot search, as
	# test_history.py's folder made again under an unreadable folder has it) are no real folder, passed over as before (pins). EINVAL (round
	# 0.55.9's Q60, fixed in its fix round: fails on c587acc, DID NOT RAISE) is a failed look too, where the folder's name holds no byte that
	# is not UTF-8: only for one that does is it a name the vault cannot store (test_the_settles_look_at_a_folder_whose_name_the_vault_cannot_store...)
	version, monitor = tmp_path / 'V1--x', tmp_path / 'monitor'
	for folder in (version / 'd', monitor / 'd'):
		folder.mkdir(parents=True)
	folders = rv.WrittenFolders()
	folders.add('d')
	_fail_lstat(monkeypatch, str(version / 'd'), error)
	if error not in (errno.EIO, errno.EINVAL):
		assert folders.settle(str(version), str(monitor), []) == [] and folders.settled == []
		return
	with pytest.raises(rv.VersionLookError) as failed:
		folders.settle(str(version), str(monitor), [])
	assert failed.value.path == str(version / 'd') and failed.value.error.errno == error and folders.settled == []


@pytest.mark.parametrize('error', [errno.EINVAL, errno.EILSEQ, errno.EIO], ids=['EINVAL', 'EILSEQ', 'EIO'])
@pytest.mark.parametrize('rel', ['d', 'e/' + os.fsdecode(b'd\xff')], ids=['utf8', 'not utf8'])
def test_the_settles_look_at_a_folder_whose_name_the_vault_cannot_store_is_passed_over_only_for_a_name_that_is_not_utf8(tmp_path, monkeypatch, rel, error):
	# round 0.55.9's Q60, its fix round (the EINVAL case above fails on c587acc): the settle takes EINVAL and EILSEQ for no real folder (the
	# name rule left a touched folder of that name out, VaultNames) only where the rel it looks at holds a byte that is not UTF-8; for any other
	# rel they, as EIO anywhere, fail the attempt. Here the look at the folder's place in the version fails; for a rel that is not UTF-8 EIO
	# still fails it (a look that fails otherwise)
	version, monitor = tmp_path / 'V1--x', tmp_path / 'monitor'
	for folder in (version / rel, monitor / rel):
		folder.mkdir(parents=True)
	folders = rv.WrittenFolders()
	folders.add(rel)
	_fail_lstat(monkeypatch, str(version / rel), error)
	if rel == 'd' or error == errno.EIO:
		with pytest.raises(rv.VersionLookError) as failed:
			folders.settle(str(version), str(monitor), [])
		assert failed.value.error.errno == error and folders.settled == []
	else:
		assert folders.settle(str(version), str(monitor), []) == [] and folders.settled == []


@pytest.mark.parametrize('scope', ['d/', 'd/e/'], ids=['the folder', 'below a folder'])
@pytest.mark.parametrize('error', [errno.EINVAL, errno.EILSEQ], ids=['EINVAL', 'EILSEQ'])
@pytest.mark.parametrize('name', ['d', os.fsdecode(b'd\xff')], ids=['utf8', 'not utf8'])
def test_the_sweeps_look_at_a_touched_folder_is_silent_only_for_a_name_the_vault_cannot_store(job, monkeypatch, capsys, name, error, scope):
	# round 0.55.9's Q60, its fix round (the utf8 cases fail on c587acc: no line): the sweep's lstat of a touched scope (the folder itself, or a
	# folder above the scope) answering EINVAL or EILSEQ is a name the vault cannot store, which the name rule leaves out whole, when the rel
	# looked at holds a byte that is not UTF-8: nothing to look at, no line. For any other rel it is a look that failed, with the "Cannot look
	# at" line at error level (the scope goes unswept, as for any failed look), as on 0.55.8
	seed_monitor(job, {'a.txt': 'a'})
	version = run_backup(job)[-1]
	scope = scope.replace('d', name)
	failing = os.path.join(version, name)
	_fail_lstat(monkeypatch, failing, error)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		capsys.readouterr()
		removed, missing = rv.sweep_version_folder(manifest, version, rv.TouchedScopes([scope], []))
	finally:
		manifest.close()
	out = capsys.readouterr()
	assert removed == [] and missing == []
	# keyed by the path as printed: a line prints a byte that is not UTF-8 as \x.. (rv.shown()), not as the raw name
	text = out.out + out.err
	lines = [line for line in text.splitlines() if 'Cannot look at ' + rv.shown(failing) in line]
	if name == 'd':
		assert lines and all('[ERROR]' in line for line in lines), rv.shown(text)
	else:
		assert lines == [], rv.shown(text)


@pytest.mark.parametrize('shape', ['path', 'wide_path', 'name', 'name_at_the_limit'])
@pytest.mark.parametrize('look', ['kind', 'kind_follow', 'lstat', 'forwards'])
def test_a_look_at_a_path_the_kernel_refuses_as_too_long_fails_the_attempt_with_a_line_that_says_no_attempt_can_look_at_it(tmp_path, look, shape):
	# fix round 4 of Task 5 (R21) and the design check after it: a look the kernel refuses as too long is no absence (a delete passed over, a
	# row dropped) and no look that a next attempt may get through: it fails the attempt with a line naming the path, once, where it read "the
	# next attempt goes on with it" (false: none can). Which of two things it is, the path's own bytes tell: past 4,095 (an entry already past
	# the limit, spec 1, or a folder below one), the line says the job goes on once the vault's path is short enough to hold it again, where it
	# read "until it is removed from the vault by hand" (a remedy that was reasoned, and not run before it was written); within 4,095, one name is longer than the
	# vault's filesystem takes (300 bytes here), which no shorter vault path mends. The kernel's own refusals, so the same on every filesystem of
	# the test and of the vault. Fix round 6 of Task 5 (the code Haiku's 4): the shapes also pin that the bytes of the path are counted, not its
	# characters (wide_path: 21 components of 100 two-byte characters, over 4,095 bytes and under 4,095 characters), and that 4,095 bytes is
	# within the limit (name_at_the_limit: one name of about 4,000 bytes, the path exactly 4,095 bytes, which the kernel refuses for its name)
	previous = tmp_path / 'vault' / 'job' / 'V1--old'
	previous.mkdir(parents=True)
	too_long = {'path': '/'.join(['d' * 200] * 21), 'wide_path': '/'.join(['\u00e9' * 100] * 21), 'name': 'd' * 300,
		'name_at_the_limit': 'd' * (4095 - len(os.fsencode(str(previous))) - 1)}[shape]
	path = str(previous / too_long)
	past = shape in ('path', 'wide_path')
	assert (len(os.fsencode(path)) > 4095) == past
	if shape == 'wide_path':
		assert len(path) < 4095
	if shape == 'name_at_the_limit':
		assert len(os.fsencode(path)) == 4095
	writer = rv.TreeWriter(str(tmp_path / 'vault' / 'job' / 'V2--new'), previous=str(previous), job_vault=str(tmp_path / 'vault' / 'job'))
	calls = {'kind': lambda: rv.kind_in_version(path), 'kind_follow': lambda: rv.kind_in_version(path, follow=True), 'lstat': lambda: rv.lstat_in_version(path),
		'forwards': lambda: writer.forwards(too_long)}
	with pytest.raises(rv.VersionLookError) as failed:
		calls[look]()
	assert failed.value.path == path and failed.value.error.errno == errno.ENAMETOOLONG and not failed.value.permanent
	if past:
		assert failed.value.reason == (f'cannot look at {path} in the version: File name too long; its path is {len(os.fsencode(path)):,} bytes, past the limit of 4,095, '
			"so no attempt can look at it: every attempt fails until the vault's path is short enough to hold it again")
	else:
		assert failed.value.reason == (f"cannot look at {path} in the version: File name too long; a name in it is longer than the vault's filesystem takes, or its path on "
			'a disk of a pool passes the limit of 4,095 bytes, so no attempt can look at it: every attempt fails here while the monitored tree holds that name, '
			"or the pool's vault path is that long")
	assert failed.value.reason.count(path) == 1 and 'next attempt' not in failed.value.reason and 'by hand' not in failed.value.reason


# ---- round 0.55.7, spec 7 (the monitored side): a look at the monitored tree that fails otherwise than as an absence (EACCES, EIO) is no
# "not there" (monitored_there()): the copy is tried, and its own failure keeps the last copy with its UNREADABLE line, as an unreadable
# file's does; never "source no longer exists" and a row left as if the entry were gone

@needs_unreadable
def test_a_monitored_file_in_a_folder_made_unreadable_after_its_event_keeps_its_copy(job, poll_fast, capsys):
	# its folder made mode 000 by the test user after the file's modify (a real EACCES at every look at the file): before, the replay's
	# lexists() took it for gone ("Not tracking d/f.txt: source no longer exists"), and its copy was never tried. Now the copy is tried, fails
	# reading it (cp: Permission denied), and keeps the last copy with its UNREADABLE line; a readable change beside it keeps the batch from
	# dropping out whole (entries_all_drop_out())
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f'})
	before = _settled(job)
	folder, path = os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'd', 'f.txt')
	open(path, 'w').write('f, changed')
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a changed')
	os.chmod(folder, 0)
	capsys.readouterr()
	try:
		_events(job, [(False, 'modify', 'd/f.txt', None), (False, 'modify', 'a.txt', None)])
	finally:
		os.chmod(folder, 0o755)
	out = capsys.readouterr()
	text = out.out + out.err
	assert 'source no longer exists' not in text, 'a look that failed was taken for a file gone'
	# one line, the copy's own ( cp: cannot stat ...: Permission denied ), which copy_failure_side() takes for the source's failure, not a
	# source gone ( the comparison after the replay meets the file too, and its line would stand in for a copy taken for gone )
	assert text.count(f'reverberator job {job.job_name} UNREADABLE: {path}: ') == 1, text
	assert f'reverberator job {job.job_name} UNREADABLE: {path}: cp: ' in text, text
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert open(os.path.join(versions[-1], 'a.txt')).read() == 'a changed'
	# the last copy, kept, and its row
	assert open(os.path.join(versions[-1], 'd', 'f.txt')).read() == 'f'
	assert 'd/f.txt' in _rows(job)


@pytest.mark.parametrize('site', ['modify', 'walk', 'move'])
def test_eio_at_a_monitored_look_tries_the_copy(job, poll_fast, monkeypatch, capsys, site):
	# EIO at the lstat of one monitored path (a stand-in for os.lstat on that path: an error a test user cannot make for real), where the
	# replay asks whether the source is there: a modify's copy (copy_path()), an entry of a new folder's copy walk, and a move the version
	# cannot rename (its source is not in the version: copy_instead_of_move()). Before, each took the error for the entry gone: "Not tracking
	# ...: source no longer exists", or, for the move, nothing copied and no line. Now the copy is tried; cp, which the stand-in does not
	# reach, copies it, and the version holds it with its row
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f'})
	_backup(job)[1].close()
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a changed')
	entries = OrderedDict()
	if site == 'modify':
		rel, text = 'd/f.txt', 'f, changed'
		open(os.path.join(job.monitor, rel), 'w').write(text)
		entries[os.path.join(job.monitor, rel)] = rv.BackupEntryValues('t', 'modify', None)
	elif site == 'walk':
		rel, text = 'n/g.txt', 'g'
		seed_monitor(job, {rel: text})
		entries[os.path.join(job.monitor, 'n') + '/'] = rv.BackupEntryValues('t', 'create', None)
	else:
		# moved from a name the version never held ( a file made and moved within the batch's time ): nothing there to rename
		rel, text = 'd/moved.txt', 'm'
		seed_monitor(job, {rel: text})
		entries[os.path.join(job.monitor, rel)] = rv.BackupEntryValues('t', 'move', os.path.join(job.monitor, 'd', 'tmp'))
	entries[os.path.join(job.monitor, 'a.txt')] = rv.BackupEntryValues('t', 'modify', None)
	path = os.path.join(job.monitor, rel)
	_fail_lstat(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	_, manifest, committed = _backup(job, entries)
	manifest.close()
	out = capsys.readouterr()
	assert committed is True
	assert 'source no longer exists' not in out.out + out.err, 'a look that failed was taken for a file gone'
	monkeypatch.undo()
	versions = committed_versions(job)
	assert len(versions) == 2
	assert open(os.path.join(versions[-1], rel)).read() == text
	assert rel in _rows(job)


@pytest.mark.parametrize('stderr', [["cp: cannot stat '{src}': Input/output error"], []], ids=['named_by_cp', 'no_line'])
def test_eio_at_the_look_at_a_failed_copys_source_is_the_sources_failure(job, monkeypatch, capsys, stderr):
	# copy_failure_side(): EIO at the lstat of the source of a copy that failed (a stand-in for os.lstat on that path), cp's line naming it
	# with that error, or no line at all. Before, the look's failure was taken for the source gone ('vanished'): the last copy kept with no
	# line. Now it is the source's failure: the last copy kept with its UNREADABLE line
	src = os.path.join(job.monitor, 'a.txt')
	open(src, 'w').write('a')
	_fail_lstat(monkeypatch, src, errno.EIO)
	dest = _finish_one(job, src, stderr, temp_content='part')
	assert os.readlink(dest) == '../V0--x/a.txt' and not _partial_files(job.vault)
	assert f'reverberator job {job.job_name} UNREADABLE: {src}: ' in ''.join(capsys.readouterr())


def test_monitored_there_answers_as_lexists_for_a_folder_path_with_its_slash(tmp_path):
	# Review Focus 5: a folder's monitored path keeps its trailing /, as the replay hands it over, and monitored_there() answers for it as
	# os.path.lexists() did at those places (the lstat of the path as given: a link to a folder followed by the /, a link to a file or a file
	# not a folder, ENOTDIR), so a folder replaced by such an entry stays what it was. Fails on the base: there is no monitored_there()
	os.mkdir(tmp_path / 'folder')
	(tmp_path / 'file').write_text('f')
	os.symlink('folder', tmp_path / 'link_to_folder')
	os.symlink('file', tmp_path / 'link_to_file')
	os.symlink('nowhere', tmp_path / 'dangling')
	names = ['folder', 'link_to_folder', 'link_to_file', 'file', 'dangling', 'nothing']
	for name in names:
		for path in (os.path.join(tmp_path, name) + '/', os.path.join(tmp_path, name)):
			assert rv.monitored_there(path) == os.path.lexists(path), path
	assert [rv.monitored_there(os.path.join(tmp_path, name) + '/') for name in names] == [True, True, False, False, False, False]


def test_eio_at_the_look_at_a_moved_folders_place_after_the_rename_syncs_its_metadata(job, poll_fast, monkeypatch, capsys):
	# fix round 1 of Task 6 (M1): the move branch's look at its source after the version's rename (monitored_there()). EIO at the lstat of
	# the moved folder e (a stand-in for os.lstat on that path): before, os.path.lexists() took it for gone and the branch passed over the
	# folder's metadata ( "the later move, or the verification, takes it" ), so the version's e kept d's mode; now the look says it may be
	# there, and the folder's own metadata copy is tried (copy_file_meta() reads with os.stat, which the stand-in does not reach) and gives
	# e its mode. The rename itself is made, and the move needs no copy
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f'})
	_backup(job)[1].close()
	old, new = os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e')
	mode = stat.S_IMODE(os.lstat(old).st_mode)
	os.rename(old, new)
	os.chmod(new, 0o700)
	assert mode != 0o700
	entries = OrderedDict([event_entry(job, 'e/', 'move', 'd/')])
	_fail_lstat(monkeypatch, new, errno.EIO)
	capsys.readouterr()
	_, manifest, committed = _backup(job, entries)
	manifest.close()
	monkeypatch.undo()
	text = ''.join(capsys.readouterr())
	assert committed is True
	assert 'source no longer exists' not in text
	versions = committed_versions(job)
	assert len(versions) == 2
	assert os.path.isdir(os.path.join(versions[-1], 'e')) and not os.path.lexists(os.path.join(versions[-1], 'd'))
	assert stat.S_IMODE(os.lstat(os.path.join(versions[-1], 'e')).st_mode) == 0o700, text
	assert 'e/f.txt' in _rows(job)


@pytest.mark.parametrize('source, made', [('eio', True), ('gone', False)])
def test_a_copys_folders_are_made_for_a_source_that_cannot_be_looked_at_and_not_for_one_gone(tmp_path, monkeypatch, source, made):
	# fix round 1 of Task 6 (M1): TreeWriter._folders_for_copy()'s look at the source (monitored_there()). The folder above a copy's place is
	# missing from the tree: for a source whose lstat fails with EIO (a stand-in) the folders are made, as copy_path() tries such a copy;
	# before, os.path.lexists() took the error for the source gone and made nothing. A source really gone makes nothing (a pin, as before)
	tree, monitor = tmp_path / 'tree', tmp_path / 'monitor'
	tree.mkdir()
	(monitor / 'd').mkdir(parents=True)
	file = monitor / 'd' / 'f.txt'
	if source == 'eio':
		file.write_text('f')
		_fail_lstat(monkeypatch, str(file), errno.EIO)
	writer = rv.TreeWriter(str(tree))
	writer._folders_for_copy(str(file), 'd/f.txt')
	monkeypatch.undo()
	assert (tree / 'd').is_dir() is made


# the one ending of every UNREADABLE line that log_unreadable() prints, for a folder or for a file's path alike (fix round 3 of Task 6, ruling R19): it
# asks nothing of any version, so it is true wherever it is printed. A file whose copy fails ends with unreadable_end()'s own words, not with this
LOG_UNREADABLE_END = '; the vault keeps what it holds of it, and adds only what this backup could read of it'


@needs_unreadable
def test_a_new_folder_whose_parent_cannot_be_searched_says_what_stays_of_it(job, poll_fast, capsys):
	# fix round 1 of Task 6 (C3), rewritten in fix round 3: a folder n new to the version, in a folder p made mode 000 after its event (the lstat of n
	# fails EACCES, which the replay tries as copy_path()'s look: monitored_there()). The replay makes n in the version, with its row, and cannot
	# open it: the vault holds the empty n (0.55.6's own), and the line said "keeping its last backed-up copy", though the version before never
	# held n. It says one sentence about the vault, true of the empty folder as of any other case
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	folder, path = os.path.join(job.monitor, 'p'), os.path.join(job.monitor, 'p', 'n')
	seed_monitor(job, {'p/n/f.txt': 'f'})
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a changed')
	os.chmod(folder, 0)
	capsys.readouterr()
	try:
		_events(job, [(True, 'create', 'p/n', None), (False, 'modify', 'a.txt', None)])
	finally:
		os.chmod(folder, 0o755)
	text = ''.join(capsys.readouterr())
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	lines = [line for line in text.splitlines() if f'UNREADABLE: {path}: ' in line]
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)


def test_a_folder_the_version_held_that_a_copys_walk_cannot_read_keeps_its_last_copy(job, poll_fast, monkeypatch, capsys):
	# pin (fix round 1 of Task 6, C3): the walk of a folder's create meets d/s, which the version before holds, unreadable (EIO at its listing, as
	# the mode 000 of a real folder would be copied onto the version's own and shut the vault's oracle out): the version keeps d/s with what it
	# held, and its line says what the vault keeps (before fix round 3: "keeping its last backed-up copy")
	seed_monitor(job, {'a.txt': 'a', 'd/s/x.txt': 'x'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'd', 's')
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a changed')
	_fail_open(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	_events(job, [(True, 'create', 'd', None), (False, 'modify', 'a.txt', None)])
	text = ''.join(capsys.readouterr())
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	lines = [line for line in text.splitlines() if f'UNREADABLE: {path}: ' in line]
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert open(os.path.join(versions[-1], 'd', 's', 'x.txt')).read() == 'x'


# ---- fix rounds 2 and 3 of Task 6: one UNREADABLE ending, true wherever it is printed. Round 2 computed it where the line is printed, from what
# the version holds at the folder's place; round 3 (the design check, ruling R19) says one sentence about the vault, which asks nothing of any
# version: the vault keeps what it holds of it, and adds only what this backup could read of it. Each test below pins the words and what the
# vault holds, so a case where the words are false fails on the vault side


def _folder_lines(text, path):
	return [line for line in text.splitlines() if f'UNREADABLE: {path}: ' in line]


def _kind_of(path):
	'''What is at path: ('d', its names), 'f', 'link', or None.'''
	if not os.path.lexists(path):
		return None
	if os.path.islink(path):
		return 'link'
	return ('d', sorted(os.listdir(path))) if os.path.isdir(path) else 'f'


def test_a_full_comparison_says_what_stays_of_a_new_folder_it_cannot_list(job, poll_fast, monkeypatch, capsys):
	# F1/H1: the comparison walks a folder with no row, emits its create and logs its walk error first (reported keeps the copy walk's line
	# out): the line said "keeping its last backed-up copy", though the version before never held p/n. The create's walk cannot open it: the
	# version holds the empty p/n and its row (0.55.6's own), and the line says what the vault keeps
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	seed_monitor(job, {'p/n/f.txt': 'f'})
	path = os.path.join(job.monitor, 'p', 'n')
	_fail_open(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	assert _full(job) is True
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)


def test_the_first_versions_walk_says_what_stays_of_a_folder_it_cannot_list(job, poll_fast, monkeypatch, capsys):
	# F2/H2: V0 has no version before and so no copy to keep: its walk made p/n, with its row, before it failed to list it
	seed_monitor(job, {'a.txt': 'a', 'p/n/f.txt': 'f'})
	path = os.path.join(job.monitor, 'p', 'n')
	_fail_open(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	_, manifest, committed = _backup(job)
	manifest.close()
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert committed is True and len(versions) == 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)


def test_a_folder_that_took_a_files_place_says_what_stays_of_it(job, poll_fast, monkeypatch, capsys):
	# F3: x was a file and is now a folder whose walk fails: the file went to the version before, and the version holds only the empty folder (the
	# line said its last backed-up copy is kept, as the version before holds an entry at x)
	seed_monitor(job, {'a.txt': 'a', 'x': 'x'})
	before = _settled(job)
	os.remove(os.path.join(job.monitor, 'x'))
	seed_monitor(job, {'x/f.txt': 'f'})
	path = os.path.join(job.monitor, 'x')
	_fail_open(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	_events(job, [(False, 'delete', 'x', None), (True, 'create', 'x', None), (False, 'modify', 'a.txt', None)])
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'x')) == ('d', [])
	assert _kind_of(os.path.join(versions[-2], 'x')) == 'f'


class _CutListing:
	'''A listing that gives its first keep entries (one by default), then fails with EIO, as a getdents that meets a bad block. With keep 0 the
	folder opens and fails at its first read.'''
	def __init__(self, real, keep=1):
		self.real = real
		self.keep = keep
		self.given = 0

	def __iter__(self):
		return self

	def __next__(self):
		if self.given >= self.keep:
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		self.given += 1
		return next(self.real)

	def close(self):
		self.real.close()

	def __enter__(self):
		return self

	def __exit__(self, *args):
		self.close()


def _cut_listing(monkeypatch, path, keep):
	'''The listing of the folder at path (its scandir of the open folder) gives keep entries and then fails with EIO.'''
	target = os.path.realpath(path)
	real = os.scandir
	def scandir(name='.'):
		listing = real(name)
		if isinstance(name, int) and os.readlink(f'/proc/self/fd/{name}') == target:
			return _CutListing(listing, keep)
		return listing
	monkeypatch.setattr(os, 'scandir', scandir)


def test_a_new_folder_whose_listing_fails_after_an_entry_keeps_the_entry_read(job, poll_fast, monkeypatch, capsys):
	# F4: the listing of a new folder fails after its first entry: the entry read is copied, with its row, so the line cannot say that only an
	# empty folder stays
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	seed_monitor(job, {'p/n/f1.txt': '1', 'p/n/f2.txt': '2'})
	path = os.path.join(job.monitor, 'p', 'n')
	_cut_listing(monkeypatch, path, 1)
	capsys.readouterr()
	_events(job, [(True, 'create', 'p/n', None), (False, 'modify', 'a.txt', None)])
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	kind = _kind_of(os.path.join(versions[-1], 'p', 'n'))
	assert kind[0] == 'd' and len(kind[1]) == 1, kind
	assert len([rel for rel in _rows(job) if rel.startswith('p/n/') and rel != 'p/n/']) == 1


def test_the_line_of_a_file_at_a_path_scope_says_what_the_vault_keeps(job, poll_fast, monkeypatch, capsys):
	# R1 (the re-review's PROBE5): a file move is renamed in the version, with no copy and no line; the verification's touched scope of its
	# target, a file, is walked as a subtree d/b.txt/ whose lstat fails (EIO). Its line was computed for a folder, and said the file is "left
	# out of this version, but for its folder", though the newest version holds the moved file. The ending asks nothing of a version, so it is true
	seed_monitor(job, {'a.txt': 'a', 'd/r.txt': 'r'})
	before = _settled(job)
	os.rename(os.path.join(job.monitor, 'a.txt'), os.path.join(job.monitor, 'd', 'b.txt'))
	path = os.path.join(job.monitor, 'd', 'b.txt')
	_fail_lstat(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	_events(job, [(False, 'move', 'd/b.txt', 'a.txt')])
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'd', 'b.txt')) == 'f' and open(os.path.join(versions[-1], 'd', 'b.txt')).read() == 'a'
	assert 'd/b.txt' in _rows(job)


def test_the_line_of_a_deleted_file_that_cannot_be_looked_at_says_what_the_vault_keeps(job, poll_fast, monkeypatch, capsys):
	# P7 (the design check): rm D/x.txt, and the lstat of D/x.txt answers EACCES (the test fakes only that lstat: D stays searchable, as a D made
	# unsearchable after the event would fail the look at every entry in it): the replay removes the file from the version, and the verification's
	# scope of it cannot be looked at. Its line said "left out of this version, but for its folder and what was read of it before the error",
	# where there is no folder: the version before holds the file, the newest version holds nothing at its place
	seed_monitor(job, {'a.txt': 'a', 'D/x.txt': 'x', 'D/y.txt': 'y'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'D', 'x.txt')
	os.remove(path)
	_fail_lstat(monkeypatch, path, errno.EACCES)
	capsys.readouterr()
	_events(job, [(False, 'delete', 'D/x.txt', None)])
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'D', 'x.txt')) is None
	assert _kind_of(os.path.join(versions[-2], 'D', 'x.txt')) == 'f'
	assert 'D/x.txt' not in _rows(job)


def test_the_line_of_a_folder_deleted_and_made_again_that_cannot_be_listed_says_what_the_vault_keeps(job, poll_fast, monkeypatch, capsys):
	# P10 (the design check): rm -r d; mkdir d in one batch, the new d's listing failing (EIO). Its line said "keeping its last backed-up copy",
	# which the copy walk asked of the version before, where the old d still stood: the newest version holds an empty d, and the version before holds
	# d/x.txt. How the empty d and its row 'd/' come to be (traced by running it): the batch's delete of d is skipped by the repeated-event rule of
	# change_events_to_backup_entries() (the batch is read newest first, and the create of d comes first), so no rm of d runs and the old folder stays
	# in the version, emptied by the delete of d/x.txt; the create's copy_path() keeps that folder (make_folder()) and re-marks its row 'd/' (manifest.add()), which never left, before its walk opens the listing,
	# which fails. The vault holds the empty d and its row: 0.55.6's own
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	before = _settled(job)
	shutil.rmtree(os.path.join(job.monitor, 'd'))
	os.mkdir(os.path.join(job.monitor, 'd'))
	path = os.path.join(job.monitor, 'd')
	_fail_open(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	_events(job, [(False, 'delete', 'd/x.txt', None), (True, 'delete', 'd', None), (True, 'create', 'd', None)])
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'd')) == ('d', [])
	assert _kind_of(os.path.join(versions[-2], 'd')) == ('d', ['x.txt'])
	assert [rel for rel in _rows(job) if rel == 'd/' or rel.startswith('d/')] == ['d/']


def test_a_file_under_a_new_folder_whose_listing_does_not_open_is_copied_by_its_own_event(job, poll_fast, monkeypatch, capsys):
	# fix round 4 of Task 6 (ruling R20, the re-review's F2): a new folder whose listing does not open is made empty in the version, with its row
	# (0.55.6's own; round 3 made it in no version). An event for a readable file under it, while it still cannot be listed (a watch added before
	# the folder was shut), finds the row and copies that file: the version holds it. Round 3 copied nothing, and committed a version that
	# changed nothing
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	seed_monitor(job, {'p/n/f.txt': 'f', 'p/n/g.txt': 'g'})
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a changed')
	path = os.path.join(job.monitor, 'p', 'n')
	_fail_open(monkeypatch, path, errno.EACCES)
	capsys.readouterr()
	_events(job, [(True, 'create', 'p/n', None), (False, 'modify', 'a.txt', None)])
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)
	open(os.path.join(job.monitor, 'p', 'n', 'f.txt'), 'w').write('f changed')
	_events(job, [(False, 'modify', 'p/n/f.txt', None)])
	monkeypatch.undo()
	after = committed_versions(job)
	assert len(after) == len(versions) + 1
	assert _kind_of(os.path.join(after[-1], 'p', 'n')) == ('d', ['f.txt'])
	assert open(os.path.join(after[-1], 'p', 'n', 'f.txt')).read() == 'f changed'
	assert {'p/n/', 'p/n/f.txt'} <= set(_rows(job))


def test_full_comparisons_of_a_new_folder_whose_first_read_fails_commit_one_version(job, poll_fast, monkeypatch, capsys):
	# fix round 4 of Task 6 (ruling R20, the re-review's F1/Q1): a new folder whose listing opens and fails at its first read (a bad block under
	# its listing). The first comparison makes the empty folder with its row, a real change; the next two find the row and no entry, and commit
	# nothing. Round 3 made it in no version, so every comparison emitted its create again and committed another version that held what the one
	# before held, each pushing the oldest out
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	seed_monitor(job, {'p/n/f.txt': 'f'})
	path = os.path.join(job.monitor, 'p', 'n')
	_cut_listing(monkeypatch, path, 0)
	capsys.readouterr()
	added = []
	for _ in range(3):
		_full(job)
		added.append(len(committed_versions(job)) - len(before))
	monkeypatch.undo()
	versions = committed_versions(job)
	assert added == [1, 1, 1], added
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)


@pytest.mark.parametrize('event', ['create', 'modify'])
@pytest.mark.parametrize('how', ['first_read_fails', 'open_fails'])
def test_a_lone_event_of_a_new_folder_whose_listing_gives_nothing_makes_its_empty_folder(job, poll_fast, monkeypatch, capsys, how, event):
	# fix round 4 of Task 6 (ruling R20, the re-review's F1/Q3): the batch of a new folder alone, whose listing opens and fails at its first read, or
	# does not open (EACCES, the mode 000 of a folder of another user). The check takes it for a change (a folder with no row), and so does the
	# replay: it makes the empty folder with its row, with its one line. Round 3's check said a change where the replay made nothing, and the
	# version that changed nothing was committed
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	seed_monitor(job, {'p/n/f.txt': 'f'})
	path = os.path.join(job.monitor, 'p', 'n')
	if how == 'first_read_fails':
		_cut_listing(monkeypatch, path, 0)
	else:
		_fail_open(monkeypatch, path, errno.EACCES)
	capsys.readouterr()
	_events(job, [(True, event, 'p/n', None)])
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)


@needs_unreadable
def test_a_new_folder_alone_whose_parent_cannot_be_searched_makes_its_empty_folder(job, poll_fast, capsys):
	# fix round 4 of Task 6 (ruling R20), P9 of the design check: the batch of a new folder alone, whose own lstat fails (EACCES, its parent made
	# mode 000 after the event): the replay tries it (monitored_there()), makes the empty folder with its row, and cannot open it. The check takes
	# it for a change (H3), and the replay makes one: round 3's check dropped it out, and committed nothing
	seed_monitor(job, {'a.txt': 'a', 'p/q.txt': 'q'})
	before = _settled(job)
	folder, path = os.path.join(job.monitor, 'p'), os.path.join(job.monitor, 'p', 'n')
	seed_monitor(job, {'p/n/f.txt': 'f'})
	os.chmod(folder, 0)
	capsys.readouterr()
	try:
		_events(job, [(True, 'create', 'p/n', None)])
	finally:
		os.chmod(folder, 0o755)
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	versions = committed_versions(job)
	assert len(versions) == len(before) + 1
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines
	assert _kind_of(os.path.join(versions[-1], 'p', 'n')) == ('d', [])
	assert 'p/n/' in _rows(job)


@pytest.mark.parametrize('event', ['create', 'modify'])
def test_an_unreadable_folder_entry_the_version_does_not_hold_is_a_change(job, poll_fast, monkeypatch, event):
	# H3: the check's lstat of a folder entry fails (EIO) under a folder the version holds, and the version holds no folder there: the replay
	# tries the entry (monitored_there()), makes the empty folder and logs the line for a new folder. A change, as the replay makes it; the
	# check dropped it with "left out of this version", a version that changes nothing
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'd/r.txt': 'r'})
	before = _settled(job)
	seed_monitor(job, {'d/n/f.txt': 'f'})
	path = os.path.join(job.monitor, 'd', 'n')
	_fail_lstat(monkeypatch, path, errno.EIO)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'd/n/', event)]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert dropped is False


def test_an_unreadable_folder_entry_the_version_holds_still_drops_out(job, poll_fast, monkeypatch, capsys):
	# pin (fix round 2 of Task 6, H3): the same failure for a folder the newest version holds: the replay's folder stays as it is, so the entry
	# drops out with its one line, which keeps its last backed-up copy
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'd/s/f.txt': 'f'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'd', 's')
	_fail_lstat(monkeypatch, path, errno.EIO)
	capsys.readouterr()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'd/s/', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert dropped is True
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	assert len(lines) == 1 and lines[0].endswith(LOG_UNREADABLE_END), lines


# round 0.55.9, spec 9: the check before the hand-over lists a folder the version holds before it counts the folder's create or modify (a move
# out and back, a folder made again) a change. V0 and V1 hold d/f.txt (Keep N 2), and the raw events delete d, create d collapse to create d/

# the raw events of d moved out of the monitored tree and back
_D_BACK = [(True, 'delete', 'd', None), (True, 'create', 'd', None)]


def _held_folder(job, files=('f.txt',), **options):
	'''
	V0 and V1 of a tree of a.txt and the folder d (mode 755) holding files (each holding its own name; none: d empty), V1 committed by a
	change of a.txt, both under Keep N 2 and options (a skip_list). Then d is moved out of the monitored tree and back, as by hand, its mode,
	owner, times and attributes as they were. (the committed versions, the oldest first; d's path)
	'''
	from tests.harness import run_backup
	seed_monitor(job, {'a.txt': 'a', **{f'd/{name}': name for name in files}})
	path = os.path.join(job.monitor, 'd')
	os.makedirs(path, exist_ok=True)
	os.chmod(path, 0o755)
	run_backup(job, keep_n_versions=2, **options)
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('a2')
	versions = run_backup(job, keep_n_versions=2, **options)
	assert len(versions) == 2
	aside = os.path.join(os.path.dirname(job.monitor), 'aside')
	os.rename(path, aside)
	os.rename(aside, path)
	return versions, path


def test_a_held_folder_that_cannot_be_listed_moved_back_makes_no_version(job, poll_fast, monkeypatch, capsys):
	# FAILS: p2a, 0.55.8 commits V2 ('create d/') and prunes V0 under Keep N 2. Here no version, V0 kept, one UNREADABLE line ending
	# UNREADABLE_END: the check drops the entry with the folder's line, and no walk of the replay comes. One 'Error scanning' line stays, the
	# walk's of the comparison of the places the batch touched (d/, a subtree scope), as every walk meeting a folder it cannot list logs
	# one (0.55.8 logged three, the replay's walk and the verification's among them); with no touched scopes, none (the next test)
	versions, path = _held_folder(job)
	_fail_open(monkeypatch, path, errno.EIO)
	scans = _walk_lines(monkeypatch)
	capsys.readouterr()
	_events(job, _D_BACK, keep_n_versions=2)
	monkeypatch.undo()
	text = ''.join(capsys.readouterr())
	lines = _folder_lines(text, path)
	assert committed_versions(job) == versions
	assert len(lines) == 1 and lines[0].endswith(rv.UNREADABLE_END), lines
	assert len(_scan_errors(scans)) == 1 and text.count('Error scanning') == 1, text


def test_a_held_folder_that_cannot_be_listed_with_no_touched_scopes_makes_no_version(job, poll_fast, monkeypatch, capsys):
	# FAILS: p2b, 0.55.8 commits V2 for the entry alone (create d/), with no touched scopes. Here no version, one UNREADABLE line, and, with
	# no walk, no 'Error scanning' line
	from tests.harness import event_entry, run_backup
	versions, path = _held_folder(job)
	_fail_open(monkeypatch, path, errno.EIO)
	scans = _walk_lines(monkeypatch)
	capsys.readouterr()
	assert run_backup(job, OrderedDict([event_entry(job, 'd/', 'create')]), keep_n_versions=2) == versions
	monkeypatch.undo()
	text = ''.join(capsys.readouterr())
	lines = _folder_lines(text, path)
	assert len(lines) == 1 and lines[0].endswith(rv.UNREADABLE_END), lines
	assert _scan_errors(scans) == [] and 'Error scanning' not in text, text


def test_a_readable_empty_held_folder_moved_out_and_back_makes_no_version(job, poll_fast):
	# FAILS: p2c, 0.55.8 commits V2 ('create d/') for an empty folder the versions hold, moved out and back. Here no version: its listing
	# finds no name, the version holds the folder and no row under it, and its row and attributes match
	versions, _ = _held_folder(job, files=())
	_events(job, _D_BACK, keep_n_versions=2)
	assert committed_versions(job) == versions


def test_a_held_folder_listing_only_a_skipped_name_moved_back_makes_no_version(job, poll_fast):
	# FAILS: 0.55.8 commits V2 ('create d/') for a folder the versions hold empty, its one name, x.tmp, skipped ('*.tmp'). Here no version:
	# the walk would skip the name, so the listing finds none the walk keeps
	skip_list = rv.SkipList(job.monitor, ['*.tmp'])
	versions, _ = _held_folder(job, files=('x.tmp',), skip_list=skip_list)
	assert _kind_of(os.path.join(versions[-1], 'd')) == ('d', [])
	_events(job, _D_BACK, keep_n_versions=2, skip_list=skip_list)
	assert committed_versions(job) == versions


def test_a_held_folder_listing_only_a_long_name_moved_back_makes_no_version(job, poll_fast, name_limited_vault, capsys):
	# FAILS: 0.55.8 commits V2 ('create d/') for a folder the versions hold empty, its one name past the vault's name limit (Task 1's
	# fixture: 101 bytes, the limit 100), which its walk leaves out with its NOT BACKED UP line. Here no version, and the check logs that
	# line, once. The entry alone, with no touched scopes, so the line is the check's own (a comparison of the places a batch touched
	# walks d and logs it as well)
	from tests.harness import event_entry, run_backup
	from tests.test_long_paths import LIMIT_LINE
	long_name = 'f' * 101
	versions, path = _held_folder(job, files=(long_name,))
	assert _kind_of(os.path.join(versions[-1], 'd')) == ('d', [])
	capsys.readouterr()
	assert run_backup(job, OrderedDict([event_entry(job, 'd/', 'create')]), keep_n_versions=2) == versions
	assert name_lines(capsys, name_limited_vault) == {rv.shown(os.path.join(path, long_name)): LIMIT_LINE}


def test_an_unlistable_folder_whose_mode_changed_makes_a_version(job, poll_fast, monkeypatch, capsys):
	# pin: p2d, the same folder moved out and back with its mode changed (to 0o700), whose listing fails (EIO), is a change, rightly: the
	# version records its new mode, as on 0.55.8. The check alone says so first (the comparison of the places the batch touched would
	# find the mode as well), and says so of its extended attributes changed alone
	from tests.harness import event_entry
	versions, path = _held_folder(job)
	_fail_open(monkeypatch, path, errno.EIO)
	def dropped():
		manifest = rv.VaultManifest(job.job_vault)
		try:
			return rv.entries_all_drop_out(OrderedDict([event_entry(job, 'd/', 'create')]), job.monitor, versions[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
		finally:
			manifest.close()
	os.setxattr(path, 'user.tag', b'changed')
	assert dropped() is False
	os.removexattr(path, 'user.tag')
	os.chmod(path, 0o700)
	assert dropped() is False
	_events(job, _D_BACK, keep_n_versions=2)
	monkeypatch.undo()
	after = committed_versions(job)
	assert len(after) == 2 and after[0] == versions[1]
	assert stat.S_IMODE(os.lstat(os.path.join(after[-1], 'd')).st_mode) == 0o700 and stat.S_IMODE(_row(job, 'd/').mode) == 0o700


def test_a_readable_held_folder_holding_a_file_moved_back_makes_a_version(job, poll_fast):
	# pin: Q49 and Q58's record (chief's decisions, 2026-12-07): a folder the versions hold, moved out and back unchanged, whose listing finds
	# a name the walk keeps (d/f.txt, readable) is a change by that name, unread, and commits a version that changes nothing, as on 0.55.8
	versions, _ = _held_folder(job)
	_events(job, _D_BACK, keep_n_versions=2)
	after = committed_versions(job)
	assert len(after) == 2 and after[0] == versions[1]
	assert _texts(after[-1]) == _texts(versions[-1])


def test_a_held_folder_listing_only_a_skipped_name_with_rows_under_it_makes_a_version(job, poll_fast):
	# pin: d/x.tmp backed up in V0 and V1, then skipped ('*.tmp'): d moved out and back lists only that name, and the version holds a row
	# under d, which the verification removes, a change: the version is made and the row goes, as on 0.55.8
	versions, _ = _held_folder(job, files=('x.tmp',))
	assert _row(job, 'd/x.tmp') is not None
	_events(job, _D_BACK, keep_n_versions=2, skip_list=rv.SkipList(job.monitor, ['*.tmp']))
	after = committed_versions(job)
	assert len(after) == 2 and after[0] == versions[1]
	assert _row(job, 'd/x.tmp') is None


def test_a_held_folder_empty_in_the_tree_with_rows_under_it_is_a_change(job, poll_fast):
	# pin: a unit test of entries_all_drop_out(): d's create, d emptied in the tree (its mtime put back) where the newest version holds
	# d/f.txt and its row, which the replay's verification removes: a change (rule 4), as 0.55.8 counted every folder one. The check's
	# listing leaves no handle open
	from tests.harness import event_entry
	from tests.test_deep_trees import open_fds
	versions, path = _held_folder(job)
	times = os.lstat(path)
	os.remove(os.path.join(path, 'f.txt'))
	os.utime(path, ns=(times.st_atime_ns, times.st_mtime_ns))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		before = open_fds()
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'd/', 'create')]), job.monitor, versions[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
		assert open_fds() == before
	finally:
		manifest.close()
	assert dropped is False


@pytest.mark.parametrize('code', ['ENOTDIR', 'ELOOP', 'ENOENT'])
def test_a_held_folder_whose_open_fails_after_its_lstat(job, poll_fast, monkeypatch, capsys, code):
	# FAILS: rule 2, a stand-in os.open answering the code for the folder's O_DIRECTORY open alone, in the check (its reach asserted), as for
	# a folder replaced by a file or a link, or gone, since the check's lstat. ENOTDIR and ELOOP: a change, the version made, as on 0.55.8,
	# which fails only for its stand-in never reached; ENOENT: 'gone', no version, the `Not tracking d: source no longer exists` line (0.55.8
	# makes a version)
	versions, path = _held_folder(job)
	err = getattr(errno, code)
	checking, reached = [], []
	real_check, real_open = rv.entries_all_drop_out, os.open
	def check(*args, **kwargs):
		checking.append(True)
		try:
			return real_check(*args, **kwargs)
		finally:
			checking.pop()
	def os_open(name, flags, *args, **kwargs):
		if checking and flags & os.O_DIRECTORY and kwargs.get('dir_fd') is None and os.path.abspath(os.fsdecode(name)).rstrip('/') == path:
			reached.append(name)
			raise OSError(err, os.strerror(err), name)
		return real_open(name, flags, *args, **kwargs)
	monkeypatch.setattr(rv, 'entries_all_drop_out', check)
	monkeypatch.setattr(os, 'open', os_open)
	capsys.readouterr()
	_events(job, _D_BACK, keep_n_versions=2)
	monkeypatch.undo()
	text = ''.join(capsys.readouterr())
	after = committed_versions(job)
	if code == 'ENOENT':
		assert after == versions
		assert text.count('Not tracking d: source no longer exists') == 1, text
	else:
		assert len(after) == 2 and after[0] == versions[1]
	assert len(reached) == 1


def test_a_held_folder_whose_entries_types_fail_to_read_makes_no_version(job, poll_fast, monkeypatch, capsys):
	# FAILS: rule 1's type read, a stand-in os.scandir for the folder whose entries' is_dir() raises EIO (its reach asserted): the listing's
	# failure, so no version and one UNREADABLE line, as p2a (0.55.8 makes a version)
	from tests.harness import listed_folder
	versions, path = _held_folder(job)
	real_scandir = os.scandir
	reached = []
	def scandir(name='.'):
		listing = real_scandir(name)
		if isinstance(name, int) and listed_folder(name) == os.path.realpath(path):
			reached.append(name)
			return _FailingListing(listing, 'is_dir', name='f.txt')
		return listing
	monkeypatch.setattr(os, 'scandir', scandir)
	capsys.readouterr()
	_events(job, _D_BACK, keep_n_versions=2)
	monkeypatch.undo()
	lines = _folder_lines(''.join(capsys.readouterr()), path)
	assert committed_versions(job) == versions
	assert len(lines) == 1 and lines[0].endswith(rv.UNREADABLE_END), lines
	assert reached


# round 0.55.9, spec 9 (p2e): an attribute change that changes nothing drops out of the check before the hand-over: a regular file's or a
# folder's attrib whose row, extended attributes and vault copy match the monitored entry. A link's attrib stays a change (C-t)

def _held_file(job):
	'''V0 of a.txt and f.txt and a full comparison that finds nothing (the committed versions, the oldest first; f.txt's path).'''
	seed_monitor(job, {'a.txt': 'a', 'f.txt': 'f'})
	return _settled(job), os.path.join(job.monitor, 'f.txt')


def _own_mode(path):
	'''A chmod of path to the mode it has, which moves only its ctime and raises an attrib event.'''
	os.chmod(path, stat.S_IMODE(os.lstat(path).st_mode))


def _attrib_alone(job, rel, newest, event='attrib'):
	'''Whether entries_all_drop_out() alone drops the entry of rel (a folder when it ends with /) of event, an attrib unless given, newest the
	newest version, with do_backup()'s PoolGuard (a link asks whether the vault is a pool's).'''
	from tests.harness import event_entry
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return rv.entries_all_drop_out(OrderedDict([event_entry(job, rel, event)]), job.monitor, newest, job.job_vault,
			rv.PoolGuard([job.job_vault, job.monitor]), job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_file_chmodded_to_its_own_mode_makes_no_version(job, poll_fast, only_sync_attributes):
	# FAILS: p2e, 0.55.8 makes one: its check counts every file that opens and reads a change, so a chmod of f.txt to the mode it has commits a
	# version that changes nothing, which under Keep N Versions pushes the oldest out. Here no version: its row, its extended attributes and its
	# vault copy match
	before, path = _held_file(job)
	_own_mode(path)
	_events(job, [(False, 'attrib', 'f.txt', None)], only_sync_attributes=only_sync_attributes)
	assert committed_versions(job) == before


@pytest.mark.parametrize('only_sync_attributes', [True, False])
@pytest.mark.parametrize('held', ['empty', 'skipped_only'])
def test_a_folder_chmodded_to_its_own_mode_makes_no_version(job, poll_fast, held, only_sync_attributes):
	# FAILS: p2e, 0.55.8 makes one: its check counts every folder's attrib a change. Here no version, for d empty, or holding only a skipped
	# name (a.tmp under '*.tmp'), made before the backup that records d, so d's recorded mtime is its own and only the chmod differs (a name
	# made after it moves the mtime, a real attrib)
	from tests.harness import run_backup
	skip_list = rv.SkipList(job.monitor, ['*.tmp'])
	seed_monitor(job, {'a.txt': 'a', **({'d/a.tmp': 'tmp'} if held == 'skipped_only' else {})})
	path = os.path.join(job.monitor, 'd')
	os.makedirs(path, exist_ok=True)
	run_backup(job, skip_list=skip_list)
	before = run_backup(job, skip_list=skip_list)
	assert _kind_of(os.path.join(before[-1], 'd')) == ('d', [])
	_own_mode(path)
	_events(job, [(True, 'attrib', 'd', None)], only_sync_attributes=only_sync_attributes, skip_list=skip_list)
	assert committed_versions(job) == before


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_folder_chmodded_to_its_own_mode_whose_copy_mode_was_changed_is_given_it_again(job, poll_fast, only_sync_attributes):
	# pin: the folder side of the copy test (copy=True) the attrib branch has had since p2e. d's copy in the newest version chmodded by hand to
	# 0o700: the check's lstat of the copy finds a mode its row does not hold, so the chmod of d to its own mode is a change, and the version
	# gives its folder d's mode again
	versions, path = _held_folder(job, files=())
	assert _attrib_alone(job, 'd/', versions[-1]) is True
	os.chmod(os.path.join(versions[-1], 'd'), 0o700)
	_own_mode(path)
	assert _attrib_alone(job, 'd/', versions[-1]) is False
	_events(job, [(True, 'attrib', 'd', None)], keep_n_versions=2, only_sync_attributes=only_sync_attributes)
	after = committed_versions(job)
	assert len(after) == 2 and after[-1] != versions[-1] and stat.S_IMODE(os.lstat(os.path.join(after[-1], 'd')).st_mode) == 0o755


@pytest.mark.parametrize('event', ['create', 'modify'])
def test_a_folders_create_or_modify_whose_copy_mode_was_changed_is_not_dropped(job, poll_fast, event):
	# FAILS ('create', 'modify') on cefbb25: the check's rule 5 of a folder's create or modify compared the monitored folder with its row alone
	# (copy=False), so a folder whose copy in the newest version had its mode changed by hand dropped out and the copy kept it: nothing
	# healed it but an attrib event of d. Here the copy is looked at as the attrib branch looks at it: its mode (chmodded to 0o700) is not its
	# row's, so the entry counts as a change; with the copy as its row says (the first assert), it drops out, as before. Its owner is
	# compared by the same lstat as its mode (vault_copy_matches()) and is not exercised here: a test that is no root cannot change the uid
	versions, path = _held_folder(job, files=())
	assert _attrib_alone(job, 'd/', versions[-1], event) is True
	os.chmod(os.path.join(versions[-1], 'd'), 0o700)
	assert _attrib_alone(job, 'd/', versions[-1], event) is False


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_folder_moved_out_and_back_whose_copy_mode_was_changed_makes_a_version_with_the_mode_again(job, poll_fast, only_sync_attributes):
	# FAILS on cefbb25: d, held empty, moved out and back (the events delete d, create d: a create of d/) with its copy in the newest version
	# chmodded by hand to 0o700, dropped out of the check, so no version was made and the copy kept the wrong mode. Here a version, whose d has
	# the monitored folder's mode
	versions, _ = _held_folder(job, files=())
	os.chmod(os.path.join(versions[-1], 'd'), 0o700)
	_events(job, _D_BACK, keep_n_versions=2, only_sync_attributes=only_sync_attributes)
	after = committed_versions(job)
	assert len(after) == 2 and after[-1] != versions[-1] and stat.S_IMODE(os.lstat(os.path.join(after[-1], 'd')).st_mode) == 0o755


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_file_chmodded_to_its_own_mode_whose_copy_size_was_changed_is_copied_again(job, poll_fast, only_sync_attributes):
	# pin: f.txt's copy in the newest version rewritten by hand to another size, its mtime put back: the check's lstat of the copy finds a size
	# its row does not hold, so the chmod of f.txt to its own mode is a change, and the version copies f.txt again, as on 0.55.8
	before, path = _held_file(job)
	copy = os.path.join(before[-1], 'f.txt')
	times = os.lstat(copy)
	with open(copy, 'w') as f:
		f.write('changed by hand')
	os.utime(copy, ns=(times.st_atime_ns, times.st_mtime_ns))
	_own_mode(path)
	_events(job, [(False, 'attrib', 'f.txt', None)], only_sync_attributes=only_sync_attributes)
	after = committed_versions(job)
	assert len(after) == len(before) + 1
	assert _texts(after[-1])['f.txt'] == 'f'


@pytest.mark.parametrize('only_sync_attributes', [True, False])
def test_a_file_chmodded_to_its_own_mode_whose_copy_mode_was_changed_is_synced_again(job, poll_fast, only_sync_attributes):
	# pin: f.txt's copy in the newest version chmodded by hand to 0o600: the check's lstat of the copy finds a mode its row does not hold, so the
	# chmod of f.txt to its own mode is a change, and the version gives the copy f.txt's mode again (synced, or copied without Only Sync
	# Attributes), as on 0.55.8
	before, path = _held_file(job)
	mode = stat.S_IMODE(os.lstat(path).st_mode)
	assert mode != 0o600
	os.chmod(os.path.join(before[-1], 'f.txt'), 0o600)
	_own_mode(path)
	_events(job, [(False, 'attrib', 'f.txt', None)], only_sync_attributes=only_sync_attributes)
	after = committed_versions(job)
	assert len(after) == len(before) + 1
	copy = os.lstat(os.path.join(after[-1], 'f.txt'))
	assert stat.S_ISREG(copy.st_mode) and stat.S_IMODE(copy.st_mode) == mode


def test_a_chmod_that_changes_a_files_mode_makes_a_version(job, poll_fast):
	# pin: a chmod of f.txt to another mode (0o600) is a change, the check's own (the comparison of the places the batch touched finds it as
	# well): the version and the row record the new mode, as on 0.55.8
	before, path = _held_file(job)
	assert stat.S_IMODE(os.lstat(path).st_mode) != 0o600
	os.chmod(path, 0o600)
	assert _attrib_alone(job, 'f.txt', before[-1]) is False
	_events(job, [(False, 'attrib', 'f.txt', None)])
	after = committed_versions(job)
	assert len(after) == len(before) + 1
	assert stat.S_IMODE(os.lstat(os.path.join(after[-1], 'f.txt')).st_mode) == 0o600 and stat.S_IMODE(_row(job, 'f.txt').mode) == 0o600


def test_a_links_times_changed_alone_still_make_a_version(job, poll_fast):
	# pin: Review Focus 5, the main session's call C-t: a link's row holds no size and no mtime ( read_vault_record() ), and its compare reads
	# its text and owner alone, so links stay out of the attrib drop-out: lnk's times changed alone (touch -h) make a version, as on 0.55.8, and
	# so does an lchown of lnk to its own owner
	seed_monitor(job, {'a.txt': 'a'})
	link = os.path.join(job.monitor, 'lnk')
	os.symlink('a.txt', link)
	before = _settled(job)
	os.utime(link, ns=(1_000_000_000, 2_000_000_000), follow_symlinks=False)
	assert _attrib_alone(job, 'lnk', before[-1]) is False
	_events(job, [(False, 'attrib', 'lnk', None)])
	after = committed_versions(job)
	assert len(after) == len(before) + 1
	owner = os.lstat(link)
	os.lchown(link, owner.st_uid, owner.st_gid)
	assert _attrib_alone(job, 'lnk', after[-1]) is False
	_events(job, [(False, 'attrib', 'lnk', None)])
	assert len(committed_versions(job)) == len(after) + 1


def test_the_check_reads_a_files_tail_through_its_own_handle_once(job, poll_fast, monkeypatch):
	# pin: entries_all_drop_out() called alone on f.txt's attrib (a whole batch's replay opens and compares the file again): one open of the
	# file and no hash_file(), as the compare hashes the tail read through the check's own non-blocking handle. Passes on 0.55.8, which opens
	# it once and counts a change; a compare that called hash_file() would open it a second time, an open that waits on another process's lease
	from tests.harness import event_entry
	before, path = _held_file(job)
	_own_mode(path)
	opens, hashes = [], []
	real_open, real_hash = os.open, rv.hash_file
	def os_open(name, flags, *args, **kwargs):
		if kwargs.get('dir_fd') is None and isinstance(name, (str, bytes)) and os.path.abspath(os.fsdecode(name)) == path:
			opens.append(flags)
		return real_open(name, flags, *args, **kwargs)
	def hash_file(*args, **kwargs):
		hashes.append(args)
		return real_hash(*args, **kwargs)
	manifest = rv.VaultManifest(job.job_vault)
	monkeypatch.setattr(os, 'open', os_open)
	monkeypatch.setattr(rv, 'hash_file', hash_file)
	try:
		rv.entries_all_drop_out(OrderedDict([event_entry(job, 'f.txt', 'attrib')]), job.monitor, before[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		monkeypatch.undo()
		manifest.close()
	assert len(opens) == 1 and hashes == []


# ---- round 0.55.9, spec 11 (the backup's half): what a batch could not read (a failed look or listing, not a file's failed open or read)
# is looked at again, quietly, before every batch that is not a full comparison, and what reads is compared in that batch. A backuper
# thread fed events by hand, as the daemon runs it with no watcher

class _Batches:
	'''
	The job's backuper as the daemon runs it, with no watcher, on monitor (the job's monitored folder by default, or that folder given through
	a link), its start's full comparison ended when made: batch() feeds it one batch of events and waits for it to end; stop() stops it. kwargs
	go to backuper() (only_sync_attributes).
	'''
	def __init__(self, job, monitor=None, **kwargs):
		self.monitor = job.monitor if monitor is None else monitor
		self.queue, self.lock, self.flag = rv.ChangeEventQueue(self.monitor), threading.Lock(), threading.Event()
		self.control = rv.JobControl(job.job_name)
		self.control.start_attempt()
		self.thread = threading.Thread(target=rv.backuper, args=(job.job_name, self.queue, self.lock, self.monitor, job.vault, 'N/A', self.flag),
			kwargs=dict(job=self.control, **kwargs), daemon=True)
		self.thread.start()
		try:
			self._wait('the start did not end')
		except BaseException:
			# the caller's finally is not reached yet: the thread stops here
			self.stop()
			raise

	def _wait(self, message):
		from tests.harness import wait_until
		wait_until(lambda: self.control.committed.is_set() or self.control.failure is not None, timeout=30, message=message)
		assert self.control.failure is None, self.control.failure.reason

	def batch(self, *events, read_wall_ns=None):
		'''One batch of events, each (is_dir, event, rel) or (is_dir, 'move', rel, its source's rel) of the monitored folder (rel None: the folder
		itself), the watcher's read time read_wall_ns when given; waits for the batch to end.'''
		self.control.committed.clear()
		with self.lock:
			for is_dir, event, rel, *source in events:
				path = self.monitor if rel is None else os.path.join(self.monitor, rel)
				self.queue.append(rv.ChangeEvent(time.monotonic(), is_dir, event, path, os.path.join(self.monitor, source[0]) if source else None))
			if read_wall_ns is not None:
				self.queue.read_wall_ns = read_wall_ns
		self.flag.set()
		self._wait('the batch did not end')

	def stop(self):
		rv.GREEN_LIGHT.clear()
		self.thread.join(timeout=10)
		rv.GREEN_LIGHT.set()


def _listing_fails(monkeypatch, folder, err=errno.EIO):
	'''Each open of folder for a listing (on_folder_open()) fails with err while the dict returned says 'on'; its 'count' counts the failures.'''
	state = {'on': True, 'count': 0}
	def fail():
		if state['on']:
			state['count'] += 1
			raise OSError(err, os.strerror(err), folder)
	on_folder_open(monkeypatch, folder, fail)
	return state


def _lstat_fails(monkeypatch, path, err):
	'''Each os.lstat of path (absolute, as given) fails with err while the dict returned says 'on'; its 'count' counts the failures.'''
	path = os.path.abspath(path)
	state = {'on': True, 'count': 0}
	real_lstat = os.lstat
	def lstat(target, *args, **kwargs):
		if state['on'] and kwargs.get('dir_fd') is None and isinstance(target, (str, bytes)) and os.path.abspath(os.fsdecode(target)) == path:
			state['count'] += 1
			raise OSError(err, os.strerror(err), target)
		return real_lstat(target, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	return state


def _as_root_finds_the_vault(monkeypatch):
	'''
	The version view oracle stands aside (as for test_history.py's folder made mode 000): a monitored folder of mode 000 or 0644, which the
	daemon run here as its owner (uid 65534) cannot list or search, is made in the version with that mode, which neither the oracle nor that
	daemon can read under. Root, which the service runs as, reads both; _searchable_in_the_tree() gives the version's copy back to the
	daemon.
	'''
	from tests import version_view_ground_truth as view_truth
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)


def _searchable_in_the_tree(job, *rels):
	'''Each folder rel of the newest version made searchable again (_as_root_finds_the_vault()), as root finds it.'''
	newest = committed_versions(job)[-1]
	for rel in rels:
		os.chmod(os.path.join(newest, rel), 0o755)


def _lstats_of(monkeypatch, paths):
	'''A stand-in for os.lstat that lists each call on one of paths (absolute, as given) in the list returned, and answers as os.lstat.'''
	paths = {os.path.abspath(path) for path in paths}
	calls = []
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if kwargs.get('dir_fd') is None and isinstance(path, (str, bytes)) and os.path.abspath(os.fsdecode(path)) in paths:
			calls.append(os.path.abspath(os.fsdecode(path)))
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	return calls


def _counting_looks(monkeypatch):
	'''A stand-in for rv.unread_to_scan() that lists each call in the list returned: a call is a batch whose look found the set holding
	something. Set where the name is missing too (a build with no look), where it is never called.'''
	looks = []
	real_look = getattr(rv, 'unread_to_scan', None)
	def unread_to_scan(*args, **kwargs):
		looks.append(args)
		return real_look(*args, **kwargs)
	monkeypatch.setattr(rv, 'unread_to_scan', unread_to_scan, raising=False)
	return looks


def _write(job, rel, text):
	with open(os.path.join(job.monitor, rel), 'w') as f:
		f.write(text)


def _unlock(*folders):
	'''Each of folders searchable again, where it is there, so the basetemp can be removed.'''
	for folder in folders:
		if os.path.lexists(folder) and not os.path.islink(folder):
			os.chmod(folder, 0o755)


def _read(version, rel):
	with open(os.path.join(version, rel)) as f:
		return f.read()


def test_a_folder_created_while_its_listing_failed_is_compared_once_it_lists(job, poll_fast, monkeypatch):
	# FAILS: p4a, 0.55.8 lacks both files: the copy walk of d's create cannot list it (a stand-in, EIO), so its version holds d empty, and no
	# later batch looks at it again: only a full comparison would copy them. A batch while d still fails keeps it; the first batch after it
	# lists compares it whole
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	backuper = _Batches(job)
	try:
		folder = os.path.join(job.monitor, 'd')
		seed_monitor(job, {'d/f.txt': 'f', 'd/s/g.txt': 'g'})
		listing = _listing_fails(monkeypatch, folder)
		backuper.batch((True, 'create', 'd'))
		assert listing['count'] > 0, 'the stand-in was never reached'
		assert os.listdir(os.path.join(committed_versions(job)[-1], 'd')) == []
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
		listing['on'] = False
		_write(job, 'a.txt', 'a2')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	newest = committed_versions(job)[-1]
	assert _read(newest, 'a.txt') == 'a2'
	assert _read(newest, 'd/f.txt') == 'f' and _read(newest, 'd/s/g.txt') == 'g'


@needs_unreadable
def test_a_folder_unreadable_at_its_create_is_compared_at_the_next_batch(job, poll_fast, monkeypatch):
	# FAILS: p4b, a real EACCES: d, made mode 000 by its owner before its create's batch, holds both files, and the batch of its chmod back
	# (an attrib) syncs d's metadata alone on 0.55.8, which lacks both files. Here the look before that batch finds d readable, and d is
	# compared in it
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	_as_root_finds_the_vault(monkeypatch)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'d/f.txt': 'f', 'd/s/g.txt': 'g'})
		os.chmod(folder, 0)
		backuper.batch((True, 'create', 'd'))
		_searchable_in_the_tree(job, 'd')
		os.chmod(folder, 0o755)
		backuper.batch((True, 'attrib', 'd'))
	finally:
		_unlock(folder)
		backuper.stop()
	newest = committed_versions(job)[-1]
	assert _read(newest, 'd/f.txt') == 'f' and _read(newest, 'd/s/g.txt') == 'g'


@needs_unreadable
def test_a_file_under_a_folder_the_daemon_cannot_search_is_copied_once_it_can(job, poll_fast, monkeypatch, capsys):
	# FAILS: d, mode 0644 by its owner, can be listed but not searched: created holding f.txt in a batch with a readable change elsewhere,
	# so the check returns at that change and only the walk's copy meets f.txt, which fails (cp cannot stat it) with its UNREADABLE line, the
	# source's lstat failing too. Made searchable, the next batch from elsewhere looks at f.txt and compares it alone. 0.55.8 lacks it
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	path = os.path.join(folder, 'f.txt')
	_as_root_finds_the_vault(monkeypatch)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'d/f.txt': 'f'})
		os.chmod(folder, 0o644)
		_write(job, 'a.txt', 'a1')
		capsys.readouterr()
		backuper.batch((True, 'create', 'd'), (False, 'modify', 'a.txt'))
		assert _lines(capsys, 'UNREADABLE', path) == 1
		_searchable_in_the_tree(job, 'd')
		assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'd', 'f.txt'))
		os.chmod(folder, 0o755)
		_write(job, 'a.txt', 'a2')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		_unlock(folder)
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'd/f.txt') == 'f'


def test_a_file_under_an_unsearchable_folder_reached_by_a_full_comparison_is_copied_once_it_can(job, poll_fast, monkeypatch):
	# FAILS: f.txt, tracked, is changed, and its lstat refused (EACCES, a stand-in for a folder above it the daemon can list but not search:
	# a real mode 0644 there reaches the vault's copy of d at the start's commit, which the daemon run here as d's owner cannot search) before
	# the start: its full comparison lists d, compare_entry()'s lstat of f.txt fails (taken for a create), and so does the check's, which
	# drops it out with its UNREADABLE line. Searchable again, the next batch from elsewhere looks at f.txt and compares it alone. 0.55.8 keeps its
	# old copy until the next full comparison
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f'})
	_settled(job)
	_write(job, 'd/f.txt', 'f, changed')
	refused = _lstat_fails(monkeypatch, os.path.join(job.monitor, 'd', 'f.txt'), errno.EACCES)
	backuper = _Batches(job)
	try:
		assert refused['count'] > 0, 'the stand-in was never reached'
		assert _read(committed_versions(job)[-1], 'd/f.txt') == 'f'
		refused['on'] = False
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'd/f.txt') == 'f, changed'


@needs_unreadable
def test_three_files_under_an_unsearchable_folder_cost_one_look_a_batch(job, poll_fast, monkeypatch):
	# FAILS: three files in d (mode 0644, its own), each fed by its failed copy at d's create: each later batch while d stays unsearchable
	# makes one failed lstat of them, as the first's EACCES skips d's other paths for the batch (C-k), counted by a stand-in for os.lstat;
	# once d is searchable all three are copied. 0.55.8 makes no look (no lstat of them) and copies none
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	names = ('f1.txt', 'f2.txt', 'f3.txt')
	_as_root_finds_the_vault(monkeypatch)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {f'd/{name}': name for name in names})
		os.chmod(folder, 0o644)
		_write(job, 'a.txt', 'a0')
		backuper.batch((True, 'create', 'd'), (False, 'modify', 'a.txt'))
		_searchable_in_the_tree(job, 'd')
		lstats = _lstats_of(monkeypatch, [os.path.join(folder, name) for name in names])
		for round in range(2):
			del lstats[:]
			_write(job, 'a.txt', f'a{round + 1}')
			backuper.batch((False, 'modify', 'a.txt'))
			assert len(lstats) == 1, lstats
		os.chmod(folder, 0o755)
		_write(job, 'a.txt', 'a3')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		_unlock(folder)
		backuper.stop()
	newest = committed_versions(job)[-1]
	assert [_read(newest, f'd/{name}') for name in names] == list(names)


@needs_unreadable
def test_an_unopenable_folder_holds_back_no_sibling_made_readable(job, poll_fast, monkeypatch):
	# FAILS: two folders made mode 000 (their own) and created in one batch, each fed by its copy walk's failed listing; then b_opened is
	# made readable while a_locked stays so. At the next batch from elsewhere a_locked's look, the first in order, fails at its open
	# (EACCES), which refuses no other path, and b_opened is compared. 0.55.8 lacks b_opened's file
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	locked, opened = (os.path.join(job.monitor, name) for name in ('a_locked', 'b_opened'))
	_as_root_finds_the_vault(monkeypatch)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'a_locked/x.txt': 'x', 'b_opened/y.txt': 'y'})
		os.chmod(locked, 0)
		os.chmod(opened, 0)
		backuper.batch((True, 'create', 'a_locked'), (True, 'create', 'b_opened'))
		_searchable_in_the_tree(job, 'a_locked', 'b_opened')
		os.chmod(opened, 0o755)
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		_unlock(locked, opened)
		backuper.stop()
	newest = committed_versions(job)[-1]
	assert _read(newest, 'b_opened/y.txt') == 'y'
	assert not os.path.lexists(os.path.join(newest, 'a_locked', 'x.txt'))


def test_a_quiet_batch_while_a_backup_could_not_read_a_folder_records_no_matched_time(job, poll_fast, monkeypatch):
	# FAILS: on 0.55.8 the quiet batch, while d (its listing failed at its create's batch, a stand-in) still cannot be listed, records its
	# own matched time. Here its version carries the version before's (record_matched() given none); once d reads and is compared, that
	# batch records its own; a batch of scans alone that finds the folders matching records none, as on 0.55.8
	from tests.test_matched_time import matched, record_matched_since
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	_settled(job)
	calls = record_matched_since(monkeypatch)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'d/x.txt': 'x'})
		listing = _listing_fails(monkeypatch, os.path.join(job.monitor, 'd'))
		backuper.batch((True, 'create', 'd'), read_wall_ns=111)
		assert listing['count'] > 0, 'the stand-in was never reached'
		held = matched(job)
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'), read_wall_ns=222)
		quiet = committed_versions(job)[-1]
		assert calls[-1] is None
		assert matched(job) == (os.path.basename(quiet), held[1])
		listing['on'] = False
		_write(job, 'b.txt', 'b1')
		backuper.batch((False, 'modify', 'b.txt'), read_wall_ns=333)
		compared = committed_versions(job)[-1]
		assert _read(compared, 'd/x.txt') == 'x'
		assert calls[-1] == 333 and matched(job) == (os.path.basename(compared), 333)
		count = len(calls)
		backuper.batch((True, 'scan', 'd'), read_wall_ns=444)
		assert len(calls) == count and matched(job) == (os.path.basename(compared), 333)
	finally:
		backuper.stop()


@pytest.mark.parametrize('given', ['as_is', 'through_link'])
def test_a_retried_path_at_or_under_an_inner_mount_is_not_looked_at(job, tmp_path, poll_fast, monkeypatch, given):
	# FAILS: [Q59]; the stand-in is never reached on 0.55.8, which looks at nothing. The batch's table names two inner mount points, disk and
	# disk2; the start's full comparison cannot list disk/s (under the one), disk2 (at the other) or o (outside both), stand-ins each, which
	# feeds them. At a later batch the look's lstats (a counting os.lstat, inside unread_to_scan()) reach o and never a path at or under
	# either mount, the monitored folder given as is or through a link; once they list, the mounts' scans compare them. A build without
	# [Q59] fails it too (the look lstats disk, disk/s and disk2)
	from tests.test_inner_mounts import _fake_mounts
	seed_monitor(job, {'a.txt': 'a', 'disk/s/g.txt': 'g', 'disk2/h.txt': 'h', 'o/i.txt': 'i'})
	_fake_mounts(monkeypatch, job, ['disk/', 'disk2/'])
	_settled(job)
	monitor = job.monitor
	if given == 'through_link':
		monitor = str(tmp_path / 'monitor-link')
		os.symlink(job.monitor, monitor)
	under, at, outside = (os.path.join(monitor, rel) for rel in ('disk/s', 'disk2', 'o'))
	# new files only a comparison of their folders brings in
	seed_monitor(job, {'disk/s/new.txt': 'n1', 'disk2/new.txt': 'n2', 'o/new.txt': 'n3'})
	listings = [_listing_fails(monkeypatch, path) for path in (under, at, outside)]
	# the lstats of the look, made in unread_to_scan() by the backuper's thread
	looking, looked = set(), []
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if threading.get_ident() in looking and isinstance(path, (str, bytes)):
			looked.append(os.fsdecode(path))
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	real_look = getattr(rv, 'unread_to_scan', None)
	def unread_to_scan(*args, **kwargs):
		looking.add(threading.get_ident())
		try:
			return real_look(*args, **kwargs)
		finally:
			looking.discard(threading.get_ident())
	monkeypatch.setattr(rv, 'unread_to_scan', unread_to_scan, raising=False)
	backuper = _Batches(job, monitor=monitor)
	try:
		assert all(listing['count'] for listing in listings), 'a stand-in was never reached'
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
		assert outside in looked, looked
		mounts = (os.path.join(monitor, 'disk'), at)
		assert not [path for path in looked if any(path == mount or path.startswith(mount + '/') for mount in mounts)], looked
		for listing in listings:
			listing['on'] = False
		backuper.batch((True, 'scan', 'disk'), (True, 'scan', 'disk2'))
	finally:
		backuper.stop()
	newest = committed_versions(job)[-1]
	assert [_read(newest, rel) for rel in ('disk/s/new.txt', 'disk2/new.txt', 'o/new.txt')] == ['n1', 'n2', 'n3']


def test_an_inner_mount_under_a_pools_disk_covers_its_paths(tmp_path, fake_pool):
	# FAILS: rv.at_or_under, given inner_mount_rels() of a pool's state as the backuper takes it (PoolGuard.state_of()) ([Q59]): a disk mounted
	# under a disk of the pool, at the path the pool shows it (<tmp>/pool/data/sub), covers the paths at and under that place, and not a
	# sibling sharing its prefix
	from tests.test_pool_pause import _a_pool_with_a_disk_under_its_branch
	monitor, _ = _a_pool_with_a_disk_under_its_branch(tmp_path, fake_pool)
	table = rv.read_mount_table()
	guard = rv.PoolGuard([monitor], mount_table=table)
	rels = rv.inner_mount_rels(table, monitor, pool=guard.state_of(monitor))
	paths = [os.path.join(monitor, rel) for rel in ('sub', 'sub/x/y', 'subx', 'other')]
	assert [rv.at_or_under(os.path.relpath(path, monitor) + '/', rels) for path in paths] == [True, True, False, False]


@pytest.mark.parametrize('failing', ['listing', 'lstat'])
def test_the_checks_failed_listing_or_look_feeds_the_set(job, poll_fast, monkeypatch, capsys, failing):
	# FAILS: on 0.55.8 entries_all_drop_out() feeds nothing (no ('unread', path) in reported). The create of d, a folder the newest version
	# holds as it is, whose listing fails (a stand-in, EIO: Task 3's 'unreadable folder'), or the modify of f.txt, whose lstat fails (a
	# stand-in, EACCES: 'unreadable look'), drops out with its UNREADABLE line and its key, fed where the line prints
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x', 'f.txt': 'f'})
	before = _settled(job)
	if failing == 'listing':
		path, entry = os.path.join(job.monitor, 'd'), event_entry(job, 'd/', 'create')
		stand_in = _listing_fails(monkeypatch, path)
	else:
		path, entry = os.path.join(job.monitor, 'f.txt'), event_entry(job, 'f.txt', 'modify')
		stand_in = _lstat_fails(monkeypatch, path, errno.EACCES)
	reported = set()
	capsys.readouterr()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([entry]), job.monitor, before[-1], job.job_vault, None, job.job_name, reported, manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert stand_in['count'] > 0, 'the stand-in was never reached'
	assert dropped is True and _lines(capsys, 'UNREADABLE', path) == 1
	assert ('unread', path) in reported


def test_the_checks_failed_open_feeds_nothing(job, poll_fast, monkeypatch, capsys):
	# pin: the modify of f.txt, whose lstat works and whose open fails (a stand-in, EACCES, as a mode-000 file's does), drops out with its
	# UNREADABLE line and no ('unread', path) key: a chmod that makes it readable is its own attrib event. Passes on 0.55.8, which feeds
	# nothing; fails on a check that feeds a file's failed open
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'f.txt': 'f'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'f.txt')
	refused = []
	real_open = os.open
	def opening(target, flags, *args, **kwargs):
		if kwargs.get('dir_fd') is None and isinstance(target, (str, bytes)) and os.fsdecode(target) == path and flags & os.O_NONBLOCK:
			refused.append(target)
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), target)
		return real_open(target, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	reported = set()
	capsys.readouterr()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'f.txt', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, reported, manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert refused, 'the stand-in was never reached'
	assert dropped is True and _lines(capsys, 'UNREADABLE', path) == 1
	assert [key for key in reported if isinstance(key, tuple) and key[0] == 'unread'] == []


class _TypelessListing(_FailingListing):
	'''A listing of a folder by handle whose every entry's type read fails with EACCES, as a DT_UNKNOWN listing of a folder the daemon can
	list but not search does.'''
	def __next__(self):
		return _RefusedType(next(self._entries))


class _RefusedType:
	def __init__(self, entry):
		self.name = entry.name

	def is_dir(self, *, follow_symlinks=True):
		raise OSError(errno.EACCES, os.strerror(errno.EACCES), self.name)


def test_a_folder_whose_entries_types_fail_to_read_is_not_compared_at_every_batch(job, poll_fast, monkeypatch):
	# pin: d, whose listing's entries' types fail to read (a stand-in os.scandir() of its handle, each is_dir() raising EACCES), is fed at its
	# create's batch; its look reads the types as the walk does, so it fails too, and the batches from elsewhere after it compare no folder.
	# Passes on 0.55.8, which never looks (the create's batch reaches the stand-in there too); fails on a look that lists names alone
	from tests.harness import listed_folder
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	folder = os.path.realpath(os.path.join(job.monitor, 'd'))
	reached = []
	real_scandir = os.scandir
	def scandir(name='.'):
		listing = real_scandir(name)
		if isinstance(name, int) and listed_folder(name) == folder:
			reached.append(name)
			return _TypelessListing(listing, 'is_dir')
		return listing
	scanned = []
	real_compare = rv.compare_scanned_folders
	def compare_scanned_folders(backup_entries, scan_folders, *args, **kwargs):
		scanned.append(list(scan_folders))
		return real_compare(backup_entries, scan_folders, *args, **kwargs)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'d/f.txt': 'f'})
		monkeypatch.setattr(os, 'scandir', scandir)
		backuper.batch((True, 'create', 'd'))
		assert reached, 'the stand-in was never reached'
		monkeypatch.setattr(rv, 'compare_scanned_folders', compare_scanned_folders)
		for round in range(2):
			_write(job, 'a.txt', f'a{round}')
			backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert scanned == []


def test_a_retried_folder_whose_listing_still_fails_logs_nothing_and_makes_no_version(job, poll_fast, monkeypatch, capsys):
	# pin: d, whose listing fails (a stand-in, EIO), is fed at its create's batch; two later batches of a.txt's attrib that changes nothing
	# (spec 9, p2e) log no line naming d, compare no scanned folder (a stand-in for rv.compare_scanned_folders() lists its calls) and make
	# no version, as its look is quiet and a look that fails compares nothing. Passes on 0.55.8, which never looks
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	scanned = []
	real_compare = rv.compare_scanned_folders
	def compare_scanned_folders(backup_entries, scan_folders, *args, **kwargs):
		scanned.append(list(scan_folders))
		return real_compare(backup_entries, scan_folders, *args, **kwargs)
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'d/f.txt': 'f'})
		listing = _listing_fails(monkeypatch, folder)
		backuper.batch((True, 'create', 'd'))
		assert listing['count'] > 0, 'the stand-in was never reached'
		before = committed_versions(job)
		lines = _walk_lines(monkeypatch)
		monkeypatch.setattr(rv, 'compare_scanned_folders', compare_scanned_folders)
		capsys.readouterr()
		for _ in range(2):
			backuper.batch((False, 'attrib', 'a.txt'))
	finally:
		backuper.stop()
	assert committed_versions(job) == before
	assert scanned == []
	assert [message for message, _ in lines if folder in message] == []
	out = capsys.readouterr()
	assert folder not in out.out + out.err


def test_a_retried_folder_its_parent_lists_whose_lstat_answers_enoent_stays(job, poll_fast, monkeypatch):
	# FAILS: only the look reaches the lstat stand-in at the later batch (the stand-in rule), and 0.55.8 never compares d/x again. d/x, a
	# name d lists whose open and lstat answer ENOENT every time (a FUSE, CIFS or NTFS mount's name trouble), is fed by the start's full
	# comparison; at a later batch its look answers that it still fails (folder_gone(): d lists it), not that it went, so it stays, and once
	# it opens and lstats again it is compared
	seed_monitor(job, {'a.txt': 'a', 'd/x/old.txt': 'o'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd', 'x')
	seed_monitor(job, {'d/x/new.txt': 'n'})
	listing = _listing_fails(monkeypatch, folder, errno.ENOENT)
	lookup = _lstat_fails(monkeypatch, folder, errno.ENOENT)
	backuper = _Batches(job)
	try:
		assert listing['count'] > 0, 'the stand-in was never reached'
		count = lookup['count']
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
		assert lookup['count'] > count, 'no look at d/x'
		listing['on'] = lookup['on'] = False
		_write(job, 'a.txt', 'a2')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'd/x/new.txt') == 'n'


@needs_unreadable
def test_a_refused_link_and_a_failed_copy_whose_source_lstats_are_never_looked_at_again(job, poll_fast, monkeypatch, capsys):
	# pin: a link the vault refuses (a stand-in for link_refused_by_vault()) is left out with its NOT BACKED UP line, and a file whose copy
	# fails while its lstat works (mode 000, its own) keeps its UNREADABLE line, one each: neither is fed, so no later batch looks at them (a
	# counting os.lstat sees neither); a chmod that makes the file readable is its own attrib event. Passes on 0.55.8, which never looks
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	link, path = os.path.join(job.monitor, 'l'), os.path.join(job.monitor, 'u.txt')
	refused = []
	real_refused = rv.link_refused_by_vault
	def link_refused_by_vault(text, *args, **kwargs):
		if text == 'refused-text':
			refused.append(text)
			return rv.LINK_TOO_LONG
		return real_refused(text, *args, **kwargs)
	monkeypatch.setattr(rv, 'link_refused_by_vault', link_refused_by_vault)
	backuper = _Batches(job)
	try:
		os.symlink('refused-text', link)
		capsys.readouterr()
		backuper.batch((False, 'create', 'l'))
		assert refused, 'the stand-in was never reached'
		assert _lines(capsys, 'NOT BACKED UP', link) == 1
		_write(job, 'u.txt', 'u')
		os.chmod(path, 0)
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'create', 'u.txt'), (False, 'modify', 'a.txt'))
		assert _lines(capsys, 'UNREADABLE', path) == 1
		lstats = _lstats_of(monkeypatch, [link, path])
		for round in range(2):
			_write(job, 'a.txt', f'a{round + 2}')
			backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	looked = list(lstats)
	os.chmod(path, 0o644)
	assert looked == []
	newest = committed_versions(job)[-1]
	assert not os.path.lexists(os.path.join(newest, 'l')) and not os.path.lexists(os.path.join(newest, 'u.txt'))


def test_with_nothing_unread_a_batch_makes_no_look(job, poll_fast, monkeypatch):
	# pin: with the set empty, a batch computes nothing for it: no look (unread_to_scan(), quiet_look(), link_on_the_way() never called) and
	# no inner mount points read for it (inner_mount_rels() never called from backuper()). Passes on 0.55.8, which has none of them
	calls = []
	for name in ('unread_to_scan', 'quiet_look', 'link_on_the_way'):
		monkeypatch.setattr(rv, name, lambda *args, called=name, **kwargs: calls.append(called), raising=False)
	real_rels = rv.inner_mount_rels
	def inner_mount_rels(*args, **kwargs):
		if sys._getframe(1).f_code.co_name == 'backuper':
			calls.append('inner_mount_rels')
		return real_rels(*args, **kwargs)
	monkeypatch.setattr(rv, 'inner_mount_rels', inner_mount_rels)
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	backuper = _Batches(job)
	try:
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
		seed_monitor(job, {'d/b.txt': 'b'})
		backuper.batch((True, 'create', 'd'), (True, 'scan', 'd'))
	finally:
		backuper.stop()
	assert calls == []
	assert _read(committed_versions(job)[-1], 'd/b.txt') == 'b'


def test_a_full_comparison_rebuilds_the_set(job, poll_fast, monkeypatch):
	# pin: d, fed at its create's batch (its listing failed, a stand-in), lists again before a full comparison, which compares it whole and is
	# the set from then on: the next batch makes no look at d (a counting os.lstat). Passes on 0.55.8, which never looks; fails on a build
	# that keeps d in the set past the full comparison (its look lstats d)
	seed_monitor(job, {'a.txt': 'a'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	backuper = _Batches(job)
	try:
		seed_monitor(job, {'d/f.txt': 'f'})
		listing = _listing_fails(monkeypatch, folder)
		backuper.batch((True, 'create', 'd'))
		assert listing['count'] > 0, 'the stand-in was never reached'
		listing['on'] = False
		backuper.batch((False, 'full_scan', None))
		assert _read(committed_versions(job)[-1], 'd/f.txt') == 'f'
		lstats = _lstats_of(monkeypatch, [folder])
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert lstats == []


@needs_unreadable
@pytest.mark.parametrize('only_sync_attributes', [True, False], ids=['only_sync_attributes', 'copies'])
def test_a_file_unreadable_at_its_create_is_copied_by_its_chmods_batch(job, poll_fast, monkeypatch, capsys, only_sync_attributes):
	# pin: u.txt, mode 000 (its own) at its create's batch, whose check cannot open it (its UNREADABLE line, one, no version, and nothing fed,
	# as a failed open is no failed look: the next batch makes no look, unread_to_scan() never called); chmodded readable, its own attrib's
	# batch copies it, Only Sync Attributes on and off, as on 0.55.8
	seed_monitor(job, {'a.txt': 'a'})
	before = _settled(job)
	path = os.path.join(job.monitor, 'u.txt')
	looks = _counting_looks(monkeypatch)
	backuper = _Batches(job, only_sync_attributes=only_sync_attributes)
	try:
		_write(job, 'u.txt', 'u')
		os.chmod(path, 0)
		capsys.readouterr()
		backuper.batch((False, 'create', 'u.txt'))
		assert committed_versions(job) == before
		assert _lines(capsys, 'UNREADABLE', path) == 1
		os.chmod(path, 0o644)
		backuper.batch((False, 'attrib', 'u.txt'))
	finally:
		os.chmod(path, 0o644)
		backuper.stop()
	assert looks == []
	assert _read(committed_versions(job)[-1], 'u.txt') == 'u'


def test_a_retried_path_whose_folder_became_a_link_backs_up_the_link_alone(job, tmp_path, poll_fast, monkeypatch, capsys):
	# pin: Review Focus 4, C-u; passes on 0.55.8, which never looks. d/f, a folder, is in the set (its listing failed at the start's full
	# comparison, a stand-in); then d is moved aside and a link to a folder outside the tree, holding f/secret.txt, put in its place. The
	# version holds d as the link, no version holds secret.txt or anything else of the link's target, and nothing under the link's place is
	# looked at or opened (counting stand-ins for os.lstat and os.open). A build without C-u's look fails it: the quiet look's lstat and
	# open of d/f go through the link, and its scan reads f/secret.txt into a copy, which the replay then refuses to put in place, with an
	# ERROR line
	seed_monitor(job, {'a.txt': 'a', 'd/f/x.txt': 'x'})
	_settled(job)
	outside = tmp_path / 'outside'
	os.makedirs(outside / 'f')
	(outside / 'f' / 'secret.txt').write_text('not in the tree')
	(outside / 'other.txt').write_text('not in the tree either')
	folder = os.path.join(job.monitor, 'd')
	listing = _listing_fails(monkeypatch, os.path.join(folder, 'f'))
	backuper = _Batches(job)
	try:
		assert listing['count'] > 0, 'the stand-in was never reached'
		listing['on'] = False
		os.rename(folder, folder + '.old')
		os.symlink(str(outside), folder)
		# what is looked at or opened under the link's place, which leads outside the tree
		through = []
		real_lstat, real_open = os.lstat, os.open
		def under_the_link(name, kwargs):
			if kwargs.get('dir_fd') is None and isinstance(name, (str, bytes)) and os.path.abspath(os.fsdecode(name)).startswith(folder + '/'):
				through.append(os.fsdecode(name))
		def lstat(name, *args, **kwargs):
			under_the_link(name, kwargs)
			return real_lstat(name, *args, **kwargs)
		def opening(name, *args, **kwargs):
			under_the_link(name, kwargs)
			return real_open(name, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)
		monkeypatch.setattr(os, 'open', opening)
		capsys.readouterr()
		backuper.batch((True, 'move', 'd.old', 'd'), (False, 'create', 'd'))
		looked = list(through)
	finally:
		backuper.stop()
	assert looked == []
	out = capsys.readouterr()
	assert 'Not putting the copy' not in out.out + out.err
	newest = committed_versions(job)[-1]
	assert os.path.islink(os.path.join(newest, 'd')) and os.readlink(os.path.join(newest, 'd')) == str(outside)
	assert _read(newest, 'd.old/f/x.txt') == 'x'
	held = [name for version in committed_versions(job) for _, _, names in os.walk(version) for name in names]
	assert 'secret.txt' not in held and 'other.txt' not in held


# ---- round 0.55.9, spec 11, the fix round of the backup's half: what a batch's scans compared leaves the set (C-w); a refusal of one name
# holds back no sibling (C-k); a path too long for the kernel is never fed; the look holds one parent's listing at a time

def test_a_path_under_an_inner_mount_leaves_the_set_once_its_mounts_scan_reads_it(job, poll_fast, monkeypatch):
	# FAILS: on 8922d52 (Task 7 as first built): a path at or under an inner mount ([Q59]), which no look reaches, left the set only at a full
	# comparison, so the matched time stayed held after its mount's scan had read it. disk/s, under a fake inner mount, cannot be listed at the
	# start's full comparison (a stand-in), which feeds it; a batch while it still fails records no matched time of its own. Once it lists, the
	# batch of its mount's scan compares it, and it leaves the set before that batch's matched time is read: that batch records its own, and
	# the next batch makes no look
	from tests.test_inner_mounts import _fake_mounts
	from tests.test_matched_time import matched, record_matched_since
	seed_monitor(job, {'a.txt': 'a', 'disk/s/g.txt': 'g'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_settled(job)
	seed_monitor(job, {'disk/s/new.txt': 'n'})
	listing = _listing_fails(monkeypatch, os.path.join(job.monitor, 'disk', 's'))
	calls = record_matched_since(monkeypatch)
	looks = _counting_looks(monkeypatch)
	backuper = _Batches(job)
	try:
		assert listing['count'] > 0, 'the stand-in was never reached'
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'), read_wall_ns=111)
		assert calls[-1] is None and looks
		listing['on'] = False
		backuper.batch((True, 'scan', 'disk'), read_wall_ns=222)
		compared = committed_versions(job)[-1]
		assert _read(compared, 'disk/s/new.txt') == 'n'
		assert calls[-1] == 222 and matched(job) == (os.path.basename(compared), 222)
		del looks[:]
		_write(job, 'a.txt', 'a2')
		backuper.batch((False, 'modify', 'a.txt'), read_wall_ns=333)
		assert looks == [] and calls[-1] == 333
	finally:
		backuper.stop()


def test_a_path_under_a_retried_folder_leaves_the_set_once_that_folder_is_compared_unless_it_failed_again(job, poll_fast, monkeypatch):
	# FAILS: on 8922d52 (Task 7 as first built): a path of the set under another path of the set, which the look passes over, stayed after that
	# one read and was compared, and was looked at (and compared) again at the next batch. d/s and d/t cannot be listed at the start's full
	# comparison, which feeds them, nor d at its create's batch, which feeds d (stand-ins). Once d and d/s list, the next batch compares d
	# whole: d/s leaves the set with d, while d/t, failing again in d's walk, is fed again and stays, so the batch after looks at d/t alone (a
	# counting os.lstat)
	seed_monitor(job, {'a.txt': 'a', 'd/s/x.txt': 'x', 'd/t/y.txt': 'y'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	s, t = os.path.join(folder, 's'), os.path.join(folder, 't')
	seed_monitor(job, {'d/s/new.txt': 'n1', 'd/t/new.txt': 'n2'})
	listings = {path: _listing_fails(monkeypatch, path) for path in (s, t)}
	backuper = _Batches(job)
	try:
		assert all(listing['count'] for listing in listings.values()), 'a stand-in was never reached'
		parent = _listing_fails(monkeypatch, folder)
		backuper.batch((True, 'create', 'd'))
		assert parent['count'] > 0, 'the stand-in was never reached'
		parent['on'] = listings[s]['on'] = False
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
		newest = committed_versions(job)[-1]
		assert _read(newest, 'd/s/new.txt') == 'n1' and not os.path.lexists(os.path.join(newest, 'd', 't', 'new.txt'))
		lstats = _lstats_of(monkeypatch, [s, t])
		_write(job, 'a.txt', 'a2')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert lstats == [t]


def test_a_refusal_of_one_name_holds_back_no_sibling(job, poll_fast, monkeypatch):
	# FAILS: on 8922d52 (Task 7 as first built): a set path whose lstat answered EACCES skipped its parent's other paths for the batch, whoever
	# refused it. d/f1.txt and d/f2.txt, tracked and changed, are refused at the start's full comparison (EACCES lstat stand-ins: a rule on
	# those names alone, as a security module or a FUSE server gives, in a folder the daemon can search), which feeds them. Then f2.txt lstats
	# again while f1.txt stays refused: f1.txt's look asks d once (a counting os.access), which can be searched, and f2.txt's look has it
	# compared alone at the next batch from elsewhere
	seed_monitor(job, {'a.txt': 'a', 'd/f1.txt': '1', 'd/f2.txt': '2'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	_write(job, 'd/f1.txt', '1, changed')
	_write(job, 'd/f2.txt', '2, changed')
	first, second = (_lstat_fails(monkeypatch, os.path.join(folder, name), errno.EACCES) for name in ('f1.txt', 'f2.txt'))
	backuper = _Batches(job)
	try:
		assert first['count'] and second['count'], 'a stand-in was never reached'
		assert _read(committed_versions(job)[-1], 'd/f2.txt') == '2'
		second['on'] = False
		count = first['count']
		asked = []
		real_access = os.access
		def access(path, *args, **kwargs):
			if isinstance(path, (str, bytes)) and os.path.abspath(os.fsdecode(path)) == folder:
				asked.append(args)
			return real_access(path, *args, **kwargs)
		monkeypatch.setattr(os, 'access', access)
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
		assert first['count'] > count, 'no look at d/f1.txt'
		assert asked == [(os.X_OK,)]
	finally:
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'd/f2.txt') == '2, changed'


def test_a_path_the_kernel_refuses_as_too_long_is_never_fed(job, poll_fast, monkeypatch, capsys):
	# FAILS: on 8922d52 (Task 7 as first built): a path whose look failed with ENAMETOOLONG was fed, and no look can ever read it: it would
	# cost a failed look a batch and hold the matched time until the next full comparison. A walk's error (log_unreadable()) and the check's
	# failed lstat of f.txt (a stand-in) each print their UNREADABLE line and hold the batch's matched time (the plain path) with no ('unread',
	# path) key, while a walk's EIO is fed
	from tests.harness import event_entry
	seed_monitor(job, {'a.txt': 'a', 'f.txt': 'f'})
	before = _settled(job)
	long, failing = os.path.join(job.monitor, 'deep'), os.path.join(job.monitor, 'io')
	reported = set()
	capsys.readouterr()
	rv.log_unreadable(job.job_name, job.monitor, [('deep/', OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG))),
		('io/', OSError(errno.EIO, os.strerror(errno.EIO)))], reported)
	out = capsys.readouterr()
	assert [(out.out + out.err).count(f'UNREADABLE: {path}: ') for path in (long, failing)] == [1, 1]
	assert reported == {long, failing, ('unread', failing)}
	path = os.path.join(job.monitor, 'f.txt')
	refused = _lstat_fails(monkeypatch, path, errno.ENAMETOOLONG)
	reported = set()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'f.txt', 'modify')]), job.monitor, before[-1], job.job_vault, None, job.job_name, reported, manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert refused['count'] > 0, 'the stand-in was never reached'
	assert dropped is True and _lines(capsys, 'UNREADABLE', path) == 1
	assert reported == {path}


def test_the_look_holds_one_parents_listing_at_a_time(tmp_path, monkeypatch):
	# FAILS: on 8922d52 (Task 7 as first built): one dict held every parent's listing (all its names) until the look's end. p1/x and p2/y,
	# names their parents list whose lstat answers ENOENT (stand-ins, a FUSE, CIFS or NTFS mount's name trouble), each have folder_gone() list
	# their parent, with no other parent's listing held; both stay, as their parents list them
	for rel in ('p1/x', 'p2/y'):
		os.makedirs(tmp_path / rel)
	paths = [str(tmp_path / 'p1' / 'x'), str(tmp_path / 'p2' / 'y')]
	lookups = [_lstat_fails(monkeypatch, path, errno.ENOENT) for path in paths]
	held = []
	real_gone = rv.folder_gone
	def folder_gone(path, listings=None):
		held.append(sorted(listings))
		return real_gone(path, listings)
	monkeypatch.setattr(rv, 'folder_gone', folder_gone)
	unread = {}
	for path in paths:
		unread.setdefault(os.path.dirname(path), set()).add(path)
	assert rv.unread_to_scan(unread, str(tmp_path), set()) == ([], [])
	assert all(lookup['count'] for lookup in lookups), 'a stand-in was never reached'
	assert held == [[], []]
	assert sorted(path for parent in unread.values() for path in parent) == paths


def test_an_xattr_changed_under_a_retried_folder_reaches_the_version_that_compares_it(job, poll_fast, monkeypatch):
	# FAILS: on 134f10d (fix round 1): a scan compared extended attributes from the time of the version before the newest alone, not from the
	# matched time the backuper holds while a path it could not read is in its set, so an xattr-only change made under such a folder, with two
	# versions committed from other changes meanwhile, was not compared once the folder read; the set then emptied and the matched time moved
	# past it. d/f.txt is tracked; d's listing fails at a scan of d (a stand-in, EIO), which feeds d; f.txt gets a user xattr, whose event the
	# backuper never sees; two versions from a.txt's changes, made past the next whole second (their folders' names keep whole seconds), so
	# with no margin (VERIFY_CTIME_MARGIN_SECONDS set to 0) the version before the newest dates after the xattr's ctime; then d lists, and the
	# batch from elsewhere whose look finds it compares it: its version holds the new attribute
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f'})
	_settled(job)
	folder = os.path.join(job.monitor, 'd')
	backuper = _Batches(job)
	try:
		listing = _listing_fails(monkeypatch, folder)
		backuper.batch((True, 'scan', 'd'))
		assert listing['count'] > 0, 'the stand-in was never reached'
		count = listing['count']
		os.setxattr(os.path.join(folder, 'f.txt'), 'user.tag', b'new')
		time.sleep(1.05 - time.time() % 1)
		for text in ('a1', 'a2'):
			_write(job, 'a.txt', text)
			backuper.batch((False, 'modify', 'a.txt'))
		assert listing['count'] > count, 'no look at d while it failed'
		listing['on'] = False
		_write(job, 'a.txt', 'a3')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	newest = committed_versions(job)[-1]
	assert _read(newest, 'a.txt') == 'a3' and _read(newest, 'd/f.txt') == 'f'
	copy = os.path.join(newest, 'd', 'f.txt')
	assert {name: os.getxattr(copy, name) for name in os.listxattr(copy)}.get('user.tag') == b'new'


def test_a_name_its_parent_lists_whose_lstat_answers_enoent_stays_in_the_set_after_its_parents_scan(job, poll_fast, monkeypatch):
	# FAILS: on 134f10d (fix round 1): what a batch's scans compared left the set whatever the comparison met there, and a comparison passes
	# over a name its parent lists whose lstat answers ENOENT (a FUSE, CIFS or NTFS mount's name trouble) as gone, feeding nothing: the set
	# emptied and the matched time moved with that name never read. d/x.txt, tracked and changed, cannot be looked at at the start's full
	# comparison (an EIO lstat stand-in), which feeds it; then its lstat answers ENOENT while d lists it (another stand-in). The batch of d's
	# scan with a change elsewhere records no matched time of its own (do_backup() given none), the next batch looks at d/x.txt again, and
	# once it lstats the batch after compares it alone and copies it
	from tests.test_matched_time import record_matched_since
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	_settled(job)
	path = os.path.join(job.monitor, 'd', 'x.txt')
	_write(job, 'd/x.txt', 'x, changed')
	failing = _lstat_fails(monkeypatch, path, errno.EIO)
	calls = record_matched_since(monkeypatch)
	backuper = _Batches(job)
	try:
		assert failing['count'] > 0, 'the stand-in was never reached'
		failing['on'] = False
		lookup = _lstat_fails(monkeypatch, path, errno.ENOENT)
		_write(job, 'a.txt', 'a1')
		backuper.batch((True, 'scan', 'd'), (False, 'modify', 'a.txt'), read_wall_ns=111)
		assert lookup['count'] > 0, 'the stand-in was never reached'
		assert _read(committed_versions(job)[-1], 'a.txt') == 'a1'
		assert calls[-1] is None
		count = lookup['count']
		_write(job, 'a.txt', 'a2')
		backuper.batch((False, 'modify', 'a.txt'), read_wall_ns=222)
		assert lookup['count'] > count, 'no look at d/x.txt'
		lookup['on'] = False
		_write(job, 'a.txt', 'a3')
		backuper.batch((False, 'modify', 'a.txt'), read_wall_ns=333)
	finally:
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'd/x.txt') == 'x, changed'


# ---- round 0.56, spec §16: a path of the backuper's set that reads at the look and is no folder is compared alone, as touched_scopes() compares
# a file (its rel, and its name as a subtree), never through its parent folder; C-u's level is a scope of its own. So one file whose look
# failed costs no comparison of the whole tree, or of its folder

def _compared_scopes(monkeypatch):
	'''A stand-in for rv.compare_scopes() that lists each call's scopes as (subtrees, paths) in the list returned, and compares as it does.'''
	calls = []
	real = rv.compare_scopes
	def compare_scopes(backup_entries, manifest, version_path, monitor_path, scopes, *args, **kwargs):
		calls.append((list(scopes.subtrees), list(scopes.paths)))
		return real(backup_entries, manifest, version_path, monitor_path, scopes, *args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', compare_scopes)
	return calls


def _whole_tree(scopes):
	'''The calls of _compared_scopes() that walked the whole tree.'''
	return [subtrees for subtrees, _ in scopes if '' in subtrees]


def _backuper_lines(monkeypatch):
	'''The backuper's log lines from now on (rv.backuperTeeLogToTl()), as (message, whether an error line).'''
	lines = []
	real = rv.backuperTeeLogToTl
	def record(path, message, error=False, **kwargs):
		lines.append((message, error))
		return real(path, message, error=error, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', record)
	return lines


def _fed_while_failing(job, backuper, monkeypatch, rel, text):
	'''rel of the monitored folder written with text while its lstat fails (a stand-in, EIO) for the batch of its modify, which feeds it to the
	backuper's set (its check's failed look); then it lstats again.'''
	failing = _lstat_fails(monkeypatch, os.path.join(job.monitor, rel), errno.EIO)
	_write(job, rel, text)
	backuper.batch((False, 'modify', rel))
	assert failing['count'] > 0, 'the stand-in was never reached'
	failing['on'] = False


def test_a_top_file_whose_look_failed_is_compared_alone(job, poll_fast, monkeypatch, capsys):
	# FAILS: E3 on the base: the look's 'other' answer for top.txt adds its parent, the monitored folder, so the batch from elsewhere is a full
	# comparison (a compare_scopes() stand-in sees the whole tree's scope ''). top.txt, changed while its lstat fails, is fed; then it lstats,
	# and the batch of a.txt's change compares it alone: no walk of the root, the line "Comparing 1 file with the vault", and the version
	# holds its new contents
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't', 'd/x.txt': 'x'})
	_settled(job)
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'top.txt', 't, changed')
		assert _read(committed_versions(job)[-1], 'top.txt') == 't'
		scopes = _compared_scopes(monkeypatch)
		lines = _backuper_lines(monkeypatch)
		_write(job, 'a.txt', 'a1')
		capsys.readouterr()
		backuper.batch((False, 'modify', 'a.txt'))
		# a file compared alone leaves the set: the batch after it makes no look (a build that kept it would look at it, and compare it, at every batch)
		looks = _counting_looks(monkeypatch)
		backuper.batch((False, 'attrib', 'a.txt'))
	finally:
		backuper.stop()
	assert looks == [], 'the file stayed in the set'
	assert scopes, 'the stand-in was never reached'
	assert _whole_tree(scopes) == []
	assert scopes.count((['top.txt/'], ['top.txt'])) == 1
	assert [message for message, _ in lines if message.startswith('Comparing ')] == ['Comparing 1 file with the vault']
	newest = committed_versions(job)[-1]
	assert _read(newest, 'top.txt') == 't, changed' and _read(newest, 'a.txt') == 'a1'
	out = capsys.readouterr()
	assert 'UNREADABLE' not in out.out + out.err


def test_a_subfolder_file_whose_look_failed_is_compared_alone(job, poll_fast, monkeypatch):
	# FAILS: d not compared: on the base the look's 'other' answer for d/x.txt adds its parent, d, which the batch from elsewhere walks whole
	# (the scope d/ at a compare_scopes() stand-in). Here d/x.txt is compared alone, as touched_scopes() compares a file (its rel, and its name
	# as a subtree), and d is not walked. A build that compares a subfolder file's parent passes the top.txt test
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x', 'd/y.txt': 'y'})
	_settled(job)
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'd/x.txt', 'x, changed')
		scopes = _compared_scopes(monkeypatch)
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert scopes, 'the stand-in was never reached'
	assert [subtrees for subtrees, _ in scopes if '' in subtrees or 'd/' in subtrees] == []
	assert scopes.count((['d/x.txt/'], ['d/x.txt'])) == 1
	assert _read(committed_versions(job)[-1], 'd/x.txt') == 'x, changed'


def test_a_modify_event_of_a_compared_file_is_replaced_by_its_compare(job, poll_fast, monkeypatch):
	# FAILS at the assert _whole_tree(scopes) == [] (no full comparison) on the base (E3: the look adds top.txt's parent, the monitored folder). top.txt, unchanged, is
	# fed by the batch of its attrib, whose lstat fails (a stand-in, EIO); the next batch holds a modify event of top.txt and a.txt's change.
	# The file's own compare finds top.txt as the vault holds it, and the batch's entry at its path is dropped before that compare, so no
	# copy of top.txt is made: the version's top.txt is the very file the version before reads. A build that compares the file without
	# dropping the batch's entries at its path replays the modify beside its compare: a copy
	from tests.harness import reads_the_file_before
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't'})
	_settled(job)
	backuper = _Batches(job)
	try:
		failing = _lstat_fails(monkeypatch, os.path.join(job.monitor, 'top.txt'), errno.EIO)
		backuper.batch((False, 'attrib', 'top.txt'))
		assert failing['count'] > 0, 'the stand-in was never reached'
		failing['on'] = False
		scopes = _compared_scopes(monkeypatch)
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'top.txt'), (False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert scopes, 'the stand-in was never reached'
	assert _whole_tree(scopes) == []
	assert scopes.count((['top.txt/'], ['top.txt'])) == 1
	newest = committed_versions(job)[-1]
	assert _read(newest, 'a.txt') == 'a1' and _read(newest, 'top.txt') == 't'
	assert reads_the_file_before(newest, 'top.txt')


def test_a_lone_failed_top_file_is_no_full_comparison(job, poll_fast, monkeypatch):
	# FAILS: on the base the look adds top.txt's parent, the monitored folder, and the batch is a full comparison (a compare_scopes() stand-in
	# sees ''). top.txt is fed (its lstat failed at its modify's batch); then it lstats, and a batch with no entry (the monitored folder's own
	# attrib) has it compared alone: no walk of the root, and its new contents in the version. A build whose gates let only folders through
	# (backuper()'s, or compare_scanned_folders()'s early return) takes it out of the set at the look and never compares it
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't'})
	_settled(job)
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'top.txt', 't, changed')
		scopes = _compared_scopes(monkeypatch)
		backuper.batch((True, 'attrib', None))
	finally:
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'top.txt') == 't, changed'
	assert scopes, 'the stand-in was never reached'
	assert _whole_tree(scopes) == []


def test_unread_to_scan_returns_folders_and_files(tmp_path):
	# FAILS (probed, d60watch-e34): the look answers one list of folders, a file's parent among them: the monitored folder for top.txt, d for
	# d/x.txt, and the monitored folder for l/s/y under l, a folder directly under it put aside for a link to a folder outside (C-u). Here the
	# pair: the folders e (a folder of the set) and l (C-u's level, a scope of its own), the files top.txt and d/x.txt themselves; the set
	# empties
	root = tmp_path / 'm'
	for folder in (root / 'd', root / 'e', tmp_path / 'outside' / 's' / 'y'):
		os.makedirs(folder)
	for path in (root / 'top.txt', root / 'd' / 'x.txt'):
		path.write_text('x')
	os.symlink(str(tmp_path / 'outside'), str(root / 'l'))
	unread = {}
	for rel in ('top.txt', 'e', 'd/x.txt', 'l/s/y'):
		path = os.path.join(str(root), rel)
		unread.setdefault(os.path.dirname(path), set()).add(path)
	answer = rv.unread_to_scan(unread, str(root), set())
	def rels(paths):
		return [os.path.relpath(path, str(root)) for path in paths]
	assert isinstance(answer, tuple), rels(answer)
	folders, files = answer
	assert rels(folders) == ['e', 'l'] and rels(files) == ['top.txt', 'd/x.txt']
	assert unread == {}


def test_a_link_in_place_of_a_folder_at_the_top_is_its_own_scope(job, tmp_path, poll_fast, monkeypatch, capsys):
	# FAILS at the assert _whole_tree(scopes) == [] (no full comparison): on the base C-u's level, d (directly under the monitored folder, put aside and replaced by a
	# link to a folder outside the tree), adds its parent, the monitored folder, so the batch is a full comparison (a compare_scopes() stand-in
	# sees ''); its result is right. Here d/ is a scope of its own, "Comparing d/ with the vault": no walk of the root, d in the version as the
	# link, nothing of its target in any version. d/f is in the set (its listing failed at the start's full comparison, a stand-in)
	seed_monitor(job, {'a.txt': 'a', 'd/f/x.txt': 'x'})
	_settled(job)
	outside = tmp_path / 'outside'
	os.makedirs(outside / 'f')
	(outside / 'f' / 'secret.txt').write_text('not in the tree')
	folder = os.path.join(job.monitor, 'd')
	listing = _listing_fails(monkeypatch, os.path.join(folder, 'f'))
	backuper = _Batches(job)
	try:
		assert listing['count'] > 0, 'the stand-in was never reached'
		listing['on'] = False
		os.rename(folder, folder + '.old')
		os.symlink(str(outside), folder)
		scopes = _compared_scopes(monkeypatch)
		lines = _backuper_lines(monkeypatch)
		capsys.readouterr()
		backuper.batch((True, 'move', 'd.old', 'd'), (False, 'create', 'd'))
		# d/f left the set with d/'s comparison: the batch after it makes no look
		looks = _counting_looks(monkeypatch)
		backuper.batch((False, 'attrib', 'a.txt'))
	finally:
		backuper.stop()
	assert looks == [], 'd/f stayed in the set'
	assert scopes, 'the stand-in was never reached'
	assert _whole_tree(scopes) == []
	assert [message for message, _ in lines if message.startswith('Comparing ')] == ['Comparing d/ with the vault']
	out = capsys.readouterr()
	assert 'Not putting the copy' not in out.out + out.err
	newest = committed_versions(job)[-1]
	assert os.path.islink(os.path.join(newest, 'd')) and os.readlink(os.path.join(newest, 'd')) == str(outside)
	assert _read(newest, 'd.old/f/x.txt') == 'x'
	held = [name for version in committed_versions(job) for _, _, names in os.walk(version) for name in names]
	assert 'secret.txt' not in held


def test_a_file_failing_again_stays_in_the_set(job, poll_fast, monkeypatch):
	# pin: top.txt is fed (its lstat failed at its modify's batch). At the next batches its lstat answers at the look and at drop_compared()
	# (quiet_look()'s and drop_compared()'s calls let through by the stand-in) and fails at every other (EIO): its compare fails again and
	# feeds it again, so it stays in the set and each batch after looks at it again; once it lstats, its contents reach the version. Passes on
	# the base, whose full comparison fails at it and feeds it; fails on a build whose file compare is not given the batch's reported (no feed:
	# the look took it out of the set, so the next batch makes no look at it, which the 'no look at top.txt at batch' assert catches)
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't'})
	_settled(job)
	path = os.path.join(job.monitor, 'top.txt')
	state = {'on': True, 'looked': 0, 'failed': 0}
	real_lstat = os.lstat
	def lstat(target, *args, **kwargs):
		if state['on'] and kwargs.get('dir_fd') is None and isinstance(target, (str, bytes)) and os.path.abspath(os.fsdecode(target)) == path:
			if sys._getframe(1).f_code.co_name in ('quiet_look', 'drop_compared'):
				state['looked'] += 1
			else:
				state['failed'] += 1
				raise OSError(errno.EIO, os.strerror(errno.EIO), target)
		return real_lstat(target, *args, **kwargs)
	backuper = _Batches(job)
	try:
		monkeypatch.setattr(os, 'lstat', lstat)
		_write(job, 'top.txt', 't, changed')
		backuper.batch((False, 'modify', 'top.txt'))
		assert state['failed'] > 0, 'the stand-in was never reached'
		for round in range(2):
			looked, failed = state['looked'], state['failed']
			backuper.batch((False, 'attrib', 'a.txt'))
			assert state['looked'] > looked, f'no look at top.txt at batch {round}'
			assert state['failed'] > failed, f'no compare of top.txt at batch {round}'
			assert _read(committed_versions(job)[-1], 'top.txt') == 't'
		state['on'] = False
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert _read(committed_versions(job)[-1], 'top.txt') == 't, changed'


def test_a_file_under_a_scanned_folder_is_compared_once(job, poll_fast, monkeypatch):
	# pin: d/x.txt is fed (its lstat failed at its modify's batch); then it lstats, and the batch of d's scan looks at it: it is under that
	# scan's scope d/, whose walk compares it, so it is compared once, with d (a compare_scopes() stand-in sees no scope of it alone), the line
	# names d/ alone, and its contents reach the version. Passes on the base, whose look adds d; fails on a build that also compares it alone
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	_settled(job)
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'd/x.txt', 'x, changed')
		scopes = _compared_scopes(monkeypatch)
		lines = _backuper_lines(monkeypatch)
		backuper.batch((True, 'scan', 'd'))
	finally:
		backuper.stop()
	assert scopes, 'the stand-in was never reached'
	assert [paths for _, paths in scopes if 'd/x.txt' in paths] == []
	assert [subtrees for subtrees, _ in scopes if 'd/' in subtrees] == [['d/']]
	assert [message for message, _ in lines if message.startswith('Comparing ')] == ['Comparing d/ with the vault']
	assert _read(committed_versions(job)[-1], 'd/x.txt') == 'x, changed'


def test_a_gone_file_leaves_the_set(job, poll_fast, monkeypatch, capsys):
	# pin: top.txt is fed (its lstat failed at its modify's batch), then removed: the batch of its delete looks at it, finds it gone (its folder
	# lists it no more) and takes it out of the set, comparing nothing (no scan compared: a compare_scanned_folders() stand-in is not called);
	# the batch after makes no look (a counting stand-in for rv.unread_to_scan()), and the version holds no top.txt. Passes on the base
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't'})
	_settled(job)
	scanned = []
	real_compare = rv.compare_scanned_folders
	def compare_scanned_folders(*args, **kwargs):
		scanned.append(args[1])
		return real_compare(*args, **kwargs)
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'top.txt', 't, changed')
		monkeypatch.setattr(rv, 'compare_scanned_folders', compare_scanned_folders)
		looks = _counting_looks(monkeypatch)
		os.remove(os.path.join(job.monitor, 'top.txt'))
		capsys.readouterr()
		backuper.batch((False, 'delete', 'top.txt'))
		assert len(looks) == 1
		_write(job, 'a.txt', 'a1')
		backuper.batch((False, 'modify', 'a.txt'))
	finally:
		backuper.stop()
	assert len(looks) == 1 and scanned == []
	newest = committed_versions(job)[-1]
	assert _read(newest, 'a.txt') == 'a1' and not os.path.lexists(os.path.join(newest, 'top.txt'))
	# a file gone is no error: no UNREADABLE and no error line for it
	out = capsys.readouterr()
	assert 'UNREADABLE' not in out.out + out.err and 'top.txt' not in ''.join(line for line in (out.out + out.err).splitlines(True) if 'rror' in line)


def test_a_top_file_renamed_away_and_written_again_before_the_look_is_compared_alone(job, poll_fast, monkeypatch, capsys):
	# FAILS at the assert _whole_tree(scopes) == [] (no full comparison) on the base (E3: the look adds top.txt's parent, the monitored folder, for the file now at its
	# name, which it answers 'other'; run on 984b831). top.txt is fed (its lstat failed at its modify's batch); then an editor's save by rename: top.txt moved
	# to top.txt~ and a new top.txt written, before the next batch, whose events are the move and the create (no stand-in around the look: the
	# ordinary timing). The look finds the new top.txt readable and the file's own compare replaces the batch's entry at its name; the move
	# is a create of top.txt~: the version holds top.txt~ with the contents top.txt had, and top.txt with the new ones, with no walk of the root
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't'})
	_settled(job)
	path = os.path.join(job.monitor, 'top.txt')
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'top.txt', 't, changed')
		scopes = _compared_scopes(monkeypatch)
		capsys.readouterr()
		os.rename(path, path + '~')
		_write(job, 'top.txt', 't, saved')
		backuper.batch((False, 'move', 'top.txt~', 'top.txt'), (False, 'create', 'top.txt'))
	finally:
		backuper.stop()
	assert scopes, 'the stand-in was never reached'
	assert _whole_tree(scopes) == []
	newest = committed_versions(job)[-1]
	assert _read(newest, 'top.txt') == 't, saved' and _read(newest, 'top.txt~') == 't, changed'
	out = capsys.readouterr()
	assert 'UNREADABLE' not in out.out + out.err


def test_a_scan_and_two_files_the_look_found_are_one_line_in_the_combined_form(job, poll_fast, monkeypatch):
	# FAILS at the assert _whole_tree(scopes) == [] (no full comparison) on 984b831 (0.55.9, run: the look adds the files' parents, so the batch is a full comparison, a
	# scope ''); it pins the combined and plural forms of the batch's comparison line. top.txt and e/y.txt are fed (their lstats failed at their modifies'
	# batch); then they lstat, and a batch holding d's scan looks at both: d/ is a scope, the two files, not under it, are compared beside it:
	# one line, "Comparing d/ and 2 files with the vault" (the combined and the plural forms), and each file's new contents in the
	# version
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't', 'd/x.txt': 'x', 'e/y.txt': 'y'})
	_settled(job)
	backuper = _Batches(job)
	try:
		# both fed by one batch (a batch looks at what the set holds: a second feeding batch would compare the first file)
		failing = [_lstat_fails(monkeypatch, os.path.join(job.monitor, rel), errno.EIO) for rel in ('top.txt', 'e/y.txt')]
		_write(job, 'top.txt', 't, changed')
		_write(job, 'e/y.txt', 'y, changed')
		backuper.batch((False, 'modify', 'top.txt'), (False, 'modify', 'e/y.txt'))
		assert all(state['count'] > 0 for state in failing), 'a stand-in was never reached'
		for state in failing:
			state['on'] = False
		scopes = _compared_scopes(monkeypatch)
		lines = _backuper_lines(monkeypatch)
		backuper.batch((True, 'scan', 'd'))
	finally:
		backuper.stop()
	assert scopes, 'the stand-in was never reached'
	assert _whole_tree(scopes) == []
	assert [message for message, _ in lines if message.startswith('Comparing ')] == ['Comparing d/ and 2 files with the vault']
	newest = committed_versions(job)[-1]
	assert _read(newest, 'top.txt') == 't, changed' and _read(newest, 'e/y.txt') == 'y, changed'


def test_an_unread_top_file_moved_by_the_batch_lands_at_its_target(job, poll_fast, monkeypatch, capsys):
	# FAILS: Review Focus 4, at the assert _whole_tree(scopes) == [] (no full comparison) (E3 on the base). top.txt is fed (its lstat failed at its modify's batch); it
	# lstats at the look of the next batch and is moved into d right after it (a stand-in wraps rv.unread_to_scan()), the move's event in that
	# batch (a stand-in for a look made before the move, whose rename comes after the batch's events were queued: no real ordering, which
	# test_a_top_file_renamed_away_and_written_again_before_the_look_is_compared_alone has). Its own compare drops the batch's entries at its
	# path first, which turns the move into a create of d/top.txt (drop_entries_under()), and finds it gone (compare_scopes()'s "Deleted file/folder" line): the version holds d/top.txt with the new
	# contents and no top.txt, with no walk of the root and no UNREADABLE or error line for the gone path; the check after the replay has
	# nothing to fix, where the move replayed as a move would take the vault's old top.txt to d/top.txt, for that check to copy again
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't', 'd/keep.txt': 'k'})
	_settled(job)
	path = os.path.join(job.monitor, 'top.txt')
	moved = []
	real_look = rv.unread_to_scan
	def unread_to_scan(*args, **kwargs):
		answer = real_look(*args, **kwargs)
		if not moved:
			os.rename(path, os.path.join(job.monitor, 'd', 'top.txt'))
			moved.append(answer)
		return answer
	backuper = _Batches(job)
	try:
		_fed_while_failing(job, backuper, monkeypatch, 'top.txt', 't, changed')
		monkeypatch.setattr(rv, 'unread_to_scan', unread_to_scan)
		scopes = _compared_scopes(monkeypatch)
		lines = _backuper_lines(monkeypatch)
		capsys.readouterr()
		backuper.batch((False, 'move', 'd/top.txt', 'top.txt'))
	finally:
		backuper.stop()
	assert moved and scopes, 'a stand-in was never reached'
	assert _whole_tree(scopes) == []
	newest = committed_versions(job)[-1]
	assert _read(newest, 'd/top.txt') == 't, changed' and not os.path.lexists(os.path.join(newest, 'top.txt'))
	assert f'Deleted file/folder {path}' in [message for message, _ in lines]
	assert [message for message, _ in lines if message.startswith('Fixed ')] == []
	assert [message for message, error in lines if error and path in message] == []
	out = capsys.readouterr()
	assert f'UNREADABLE: {path}' not in out.out + out.err


def test_a_file_read_again_unchanged_says_compared_paths_match_the_vault(job, poll_fast, monkeypatch):
	# FAILS: the base says 'Compared folders match the vault' (run), where no folder was compared. top.txt, unchanged, is fed by the batch of
	# its attrib, whose lstat fails (a stand-in, EIO); then it lstats. disk, an inner mount V0 remembers (a fake mount table), is unmounted, its
	# folder left empty, and the next batch holds its scan, the one the watcher queues at an inner mount's unmount (a batch is taken only for an
	# event, and a scan is the one event that gives the batch neither an entry nor a scope of its own): disk is paused and compares nothing, so
	# the batch's only comparison is top.txt alone, which finds nothing: 'Compared paths match the vault; no new version for this batch' once,
	# and no new version
	from tests.test_inner_mounts import _fake_mounts
	seed_monitor(job, {'a.txt': 'a', 'top.txt': 't', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_settled(job)
	backuper = _Batches(job)
	try:
		failing = _lstat_fails(monkeypatch, os.path.join(job.monitor, 'top.txt'), errno.EIO)
		backuper.batch((False, 'attrib', 'top.txt'))
		assert failing['count'] > 0, 'the stand-in was never reached'
		failing['on'] = False
		versions = committed_versions(job)
		os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
		_fake_mounts(monkeypatch, job, [])
		scopes = _compared_scopes(monkeypatch)
		lines = _backuper_lines(monkeypatch)
		backuper.batch((True, 'scan', 'disk'))
	finally:
		backuper.stop()
	assert scopes == [(['top.txt/'], ['top.txt'])]
	assert [message for message, _ in lines if 'match the vault' in message] == ['Compared paths match the vault; no new version for this batch']
	assert committed_versions(job) == versions


def test_drop_entries_under_reads_its_folder_paths_once():
	# FAILS: the base reads its folder paths once per entry and move check (read: its under() is an any() over them), E × m in all. 5,000
	# folder paths, one per file, as compare_scanned_folders() passes the files it compares alone (spec §16), in a list that counts its
	# iterations, and 5,000 entries, half at those files and half elsewhere: the paths are read once, and the entries at the files go
	class Counted(list):
		iterations = 0
		def __iter__(self):
			self.iterations += 1
			return super().__iter__()
	folders = Counted(f'/m/d/f{i}/' for i in range(5000))
	entries = OrderedDict((path, rv.BackupEntryValues('t', 'modify', None)) for i in range(2500) for path in (f'/m/d/f{i}', f'/m/e/g{i}'))
	assert rv.drop_entries_under(entries, folders) == 2500
	iterations = folders.iterations
	assert iterations == 1
	assert list(entries) == [f'/m/e/g{i}' for i in range(2500)]


def test_drop_entries_under_edge_cases():
	# pin: the same answers as the base's any() over the folder paths (each ending with /, as every caller passes them). Under /m/d/: the folder's
	# path without the slash (/m/d, a file or a link in its place), the folder entry itself (/m/d/) and a path two levels down (/m/d/s/f); not
	# /m/dx, nor the parent's own entry (/m/). A move out of a folder becomes a create of its target (/m/out, and /m/ex from /m/e, the folder's
	# path without the slash), a move into one from outside a delete of its source (/m/src), a move inside a folder or from one into another goes
	# with no delete
	entries = OrderedDict((path, rv.BackupEntryValues('t', event, source)) for path, event, source in [
		('/m/d', 'create', None), ('/m/d/', 'attrib', None), ('/m/dx', 'modify', None), ('/m/', 'attrib', None), ('/m/d/s/f', 'modify', None),
		('/m/out', 'move', '/m/d/s/a'), ('/m/d/in', 'move', '/m/src'), ('/m/d/s/b', 'move', '/m/d/c'), ('/m/e/x', 'move', '/m/d/y'),
		('/m/ex', 'move', '/m/e')])
	assert rv.drop_entries_under(entries, ['/m/d/', '/m/e/']) == 6
	assert [(path, values.event, values.source_path) for path, values in entries.items()] == [
		('/m/dx', 'modify', None), ('/m/', 'attrib', None), ('/m/out', 'create', None), ('/m/ex', 'create', None), ('/m/src', 'delete', None)]


# ---- a daemon not run as root (spec section 15, Q68 (a), a known limitation in docs/limitations.md): a version keeps a monitored
# folder's mode, so its copy of a folder of mode 0644 or 000 shuts out the daemon that wrote it. As root it reads, so these skip there


def _version_tree(job, number):
	'''The folder of version number in the job vault, committed or cut.'''
	trees = [os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault)
		if rv.vault_version_number(name) == number and os.path.isdir(os.path.join(job.job_vault, name))]
	assert len(trees) == 1, f'the job vault holds {len(trees)} folders of version {number}: {trees}'
	return trees[0]


def _unlock_everywhere(job, rel):
	'''_unlock() of rel in the monitored tree and in each folder of the job vault, for the basetemp's removal.'''
	_unlock(*[os.path.join(top, rel) for top in [job.monitor] + [os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault)]])


@needs_unreadable
def test_a_non_root_daemon_meets_a_0644_folder_as_the_limitation_says(job, poll_fast, capsys):
	# pin: the design check's e2 (spec section 15): d made 0644 while a daemon not run as root was down. The start's full comparison
	# cannot look at d's files and keeps their copies (an UNREADABLE line each), gives the version's copy of d mode 0644, and its size
	# count, tree_totals(), fails the attempt with a PermissionError that is no JobFailure (the daemon logs its traceback); every attempt
	# after it fails at the vault's scan with the same FAILED reason, the roll-forward's preparation of that version, d opened again or not
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f', 'd/g.txt': 'g'})
	before = _settled(job)
	d = os.path.join(job.monitor, 'd')
	os.chmod(d, 0o644)
	try:
		capsys.readouterr()
		with pytest.raises(PermissionError) as raised:
			_backup(job)
		assert not isinstance(raised.value, rv.JobFailure) and raised.traceback[-1].name == 'tree_totals'
		tree = _version_tree(job, len(before))
		assert os.path.dirname(raised.value.filename) == os.path.join(tree, 'd')
		assert stat.S_IMODE(os.lstat(os.path.join(tree, 'd')).st_mode) == 0o644
		out = capsys.readouterr()
		for name in ('f.txt', 'g.txt'):
			assert (out.out + out.err).count(f'UNREADABLE: {os.path.join(d, name)}: ') == 1
		for opened in (False, True):
			if opened:
				os.chmod(d, 0o755)
			with pytest.raises(rv.VaultScanError) as raised:
				_backup(job)
			assert raised.value.reason.startswith(f'cannot make the tree {tree} ready for its roll-forward: [Errno 13] Permission denied')
		assert committed_versions(job) == before
	finally:
		_unlock_everywhere(job, 'd')


@needs_unreadable
@pytest.mark.parametrize('limit', ['0', '1'], ids=['under_no_limit', 'at_the_limit'])
def test_a_non_root_daemon_meets_a_000_folder_version_as_the_limitation_says(job, poll_fast, monkeypatch, limit):
	# pin: the design check's e2b (spec section 15): through events, chmod 000 d makes a version holding d at mode 000, which a daemon not
	# run as root cannot search. Once d is opened again (chmod 755 d), every attempt, its attrib batch and the full comparison after it
	# alike, fails with a VersionLookError naming the new version's d, met where the batch unfolds it (unfold()). [at_the_limit] (round
	# 0.56.3): the job is over its size limit, so each attempt sums the newest version before its replay. The attrib batch's sum is made,
	# and the version before d's goes by it; the roll-forward's cannot look at the rows under d, counts nothing for them, and finds one
	# version left, and the replay names d as above
	from tests.crash_batches import attempt_events
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f', 'd/g.txt': 'g'})
	before = _settled(job)
	_as_root_finds_the_vault(monkeypatch)
	d = os.path.join(job.monitor, 'd')
	os.chmod(d, 0)
	try:
		_events(job, [(True, 'attrib', 'd', None)])
		versions = committed_versions(job)
		assert len(versions) == len(before) + 1
		assert stat.S_IMODE(os.lstat(os.path.join(versions[-1], 'd')).st_mode) == 0
		os.chmod(d, 0o755)
		kept = {**KEPT, 'backup_size_limit': limit}
		full = lambda: rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **kept)
		for attempt in (lambda: attempt_events(job, [(True, 'attrib', 'd', None)], **kept), full):
			with pytest.raises(rv.VersionLookError) as raised:
				attempt()
			tree = _version_tree(job, len(versions))
			assert raised.value.reason.startswith(f'cannot look at {os.path.join(tree, "d")} in the version: [Errno 13] Permission denied')
			assert 'unfold' in [entry.name for entry in raised.traceback]
		assert committed_versions(job) == (versions[1:] if limit == '1' else versions)
	finally:
		_unlock_everywhere(job, 'd')


@needs_unreadable
@pytest.mark.parametrize('settled', [True, False], ids=['the_room_stored', 'the_room_too_young_to_store'])
def test_a_sum_that_cannot_be_made_prunes_no_version_that_fits(job, poll_fast, monkeypatch, settled):
	# FAILS: [the_room_stored] every version but the newest goes at the second attempt; [the_room_too_young_to_store] a roll-forward's sum
	# raises. The state of the test above with a sparse file (64 MiB long, 1 MiB of data) beside it and four more versions, over a limit of
	# 40 MiB by the lengths and far under it by what the copies take. The first attempt's look stores the room, in a transaction of its own
	# that the failed batch leaves standing, so a roll-forward's look spares nothing, or finds the copy too young to store it, and each look
	# spares it again. A roll-forward's sum cannot look at the two files under d, of 1 byte each: it counts nothing for them and all the rest,
	# so every version stays through all three attempts
	from tests.crash_batches import attempt_events
	from tests.conftest import REAL_ROOM_SETTLED_SECONDS
	if not settled:
		monkeypatch.setattr(rv, 'ROOM_SETTLED_SECONDS', REAL_ROOM_SETTLED_SECONDS)
	seed_monitor(job, {'a.txt': 'a', 'd/f.txt': 'f', 'd/g.txt': 'g'})
	with open(os.path.join(job.monitor, 'never.img'), 'wb') as f:
		f.truncate(64 << 20)
		f.seek(32 << 20)
		f.write(os.urandom(1 << 20))
	_settled(job)
	_as_root_finds_the_vault(monkeypatch)
	for n in range(4):
		with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
			f.write(f'a{n}')
		_events(job, [(False, 'modify', 'a.txt', None)])
	d = os.path.join(job.monitor, 'd')
	os.chmod(d, 0)
	try:
		_events(job, [(True, 'attrib', 'd', None)])
		versions = committed_versions(job)
		assert len(versions) == 6
		stored = (64 << 20) - rv.vault_room(os.lstat(os.path.join(versions[-1], 'never.img'))) if settled else 0
		os.chmod(d, 0o755)
		sums = []
		real_totals = rv.tree_totals
		def totals(*args, **kwargs):
			found = real_totals(*args, **kwargs)
			sums.append(found[0])
			return found
		monkeypatch.setattr(rv, 'tree_totals', totals)
		kept = {**KEPT, 'backup_size_limit': str(40 << 20)}
		full = lambda: rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **kept)
		for attempt in (lambda: attempt_events(job, [(True, 'attrib', 'd', None)], **kept), full, full):
			with pytest.raises(rv.VersionLookError):
				attempt()
			assert committed_versions(job) == versions
		# the first attempt's sum, by the rows alone, then the two roll-forwards'
		rolled = sums[0] - stored - 2
		assert sums[0] > 64 << 20 and sums[1:] == [rolled, rolled]
	finally:
		_unlock_everywhere(job, 'd')
