'''
0.55.2: a restore syncs the target's filesystem before its marker goes (before the folders are handed over), and again
after, before the command returns; a file target once, once it is in place. Every sync goes through handles opened before
the first copy, so it reports every writeback error since: off a pool the target as this run claimed it (a file target's
folder, opened before the copy), on a pool one per filesystem, at the target's place on each branch or its nearest existing
parent. The marker says what the target holds is not known to be
on disk until a sync succeeds; a sync that fails is a failure of the restore that names the disk, the record stays, and
the run again copies everything again while --accept is refused. A run stopped before its sync syncs on its way out, so a
run again keeps what it copied; one killed before it leaves a record that a run again copies everything again over. A
pool disk none of whose branches the user can open is a warning, once per restore. From 0.55.7 (spec 6) a folder restore looks at
its folder's filesystem (one statx), and on a pool at the pool's list, once per batch of copies, and stops there when the folder moved
or the list cannot be read, and from round 0.56.4 when a disk is there that was not there, or not in the list, at the claim, of which the
sync then asks nothing. The claim's own branches fail the sync when they left the pool with the folder on them, and are judged
by the filesystem the claim found at their place, whether a handle is of the one there now or not; from fix round 5 each
batch look judges every place the claim recorded by that rule too, and stops the restore there. A folder restore's
hand-over, and --accept's walk and hand-over, look at the folder's filesystem before the first folder they write in and once per that
many folders after, and a hand-over again just before the target's own step.
'''
import contextlib
import ctypes
import errno
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import pytest
import reverberator as rv
from tests.harness import create_job, seed_monitor, run_backup, write_rule
from tests.scratch_images import LoopImage, needs_ext4, needs_mount, SCRATCH, ScratchTmpfs
from tests.test_pool_writer import MERGERFS_OPTIONS, needs_mergerfs, real_pool
from tests.test_restore_pool import gone_line, untold_line


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def restore(tmp_path, capsys, path, *extra):
	# what building the vault logged is not the command's output
	capsys.readouterr()
	code = rv.run_command(['restore', path, *extra, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def destination(tmp_path):
	path = tmp_path / 'out'
	path.mkdir()
	return str(path)


FILES = ('proj/a.txt', 'proj/sub/b.txt')


def backed_up(job):
	seed_monitor(job, {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)


def record(monkeypatch, fail=None):
	'''
	Record each sync through an fd (the folder it names, whether a restore's marker was in it, and the inode the fd is
	open on) and the hand-over's start and end, in order, in the list returned. fail(n) gives the OSError the nth sync
	(from 1) raises, or None.
	'''
	events = []
	hand_over_folders = rv.hand_over_folders

	def syncfs(fd, path=None):
		events.append(('sync', path, os.path.lexists(os.path.join(path, rv.RESTORE_MARKER_NAME)), os.fstat(fd).st_ino))
		error = fail(sum(1 for event in events if event[0] == 'sync')) if fail else None
		if error is not None:
			raise error

	def handing(*args):
		events.append('hand over')
		hand_over_folders(*args)
		events.append('handed over')
	monkeypatch.setattr(rv, 'syncfs_fd', syncfs)
	monkeypatch.setattr(rv, 'hand_over_folders', handing)
	return events


def copies(monkeypatch):
	'''The sources of the copies the restore makes, in the list returned.'''
	made = []
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: made.append(source) or copy_command(source, dest))
	return made


def unfinished(job, tmp_path, capsys, monkeypatch, out=None):
	'''A folder restore of proj into out (a new folder by default) that failed on sub/b.txt, leaving its marker: the target.'''
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('b.txt') else copy_command(source, dest))
	out = destination(tmp_path) if out is None else out
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'FAILED proj/sub/b.txt' in stdout
	monkeypatch.setattr(rv, 'copy_command', copy_command)
	target = os.path.join(out, 'proj')
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	return target


def claimed(monkeypatch):
	'''The fds claim_restore_target() hands out, in the list returned.'''
	fds = []
	claim = rv.claim_restore_target
	monkeypatch.setattr(rv, 'claim_restore_target', lambda target, check=None: fds.append(claim(target, check)) or fds[-1])
	return fds


@pytest.mark.unit
def test_a_folder_restore_syncs_before_the_hand_over_and_again_after(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	events = record(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	ino = os.lstat(target).st_ino
	# the first with the marker still there and nothing handed over, the second once the marker is gone; both through the
	# target as claimed, which no copy came before
	assert events == [('sync', target, True, ino), 'hand over', 'handed over', ('sync', target, False, ino)]
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_both_syncs_go_through_the_fd_the_target_was_claimed_by(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	fds = claimed(monkeypatch)
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(fd))
	# never by opening the target again
	monkeypatch.setattr(rv, 'LIBC_SYNCFS', lambda fd: pytest.fail(f'fd {fd} synced past syncfs_fd()'))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert len(fds) == 1 and synced == fds * 2


@pytest.mark.unit
def test_a_file_restore_syncs_through_its_folder_opened_before_the_copy(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	restored = os.path.join(out, 'a.txt')
	held = os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj', 'a.txt')
	events = []
	real_open = os.open

	def opening(path, flags, *args, **kwargs):
		fd = real_open(path, flags, *args, **kwargs)
		if os.fspath(path) == out and flags & os.O_DIRECTORY:
			events.append(('opened', fd))
		return fd
	monkeypatch.setattr(os, 'open', opening)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: events.append('copy') or copy_command(source, dest))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: events.append(('sync', fd, path, os.lstat(restored).st_mtime_ns, os.fstat(fd).st_ino)))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	# its folder opened before the copy, and synced through that fd once the file has its metadata
	opened = [event for event in events if event[0] == 'opened']
	assert len(opened) == 1
	fd = opened[0][1]
	assert events.index(opened[0]) < events.index('copy')
	assert events[-1] == ('sync', fd, out, os.lstat(held).st_mtime_ns, os.lstat(out).st_ino)
	assert [event for event in events if event[0] == 'sync'] == [events[-1]]


@pytest.mark.unit
def test_accept_syncs_before_the_hand_over_and_again_after(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	events = record(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	ino = os.lstat(target).st_ino
	assert events == [('sync', target, True, ino), 'hand over', 'handed over', ('sync', target, False, ino)]


def write_error(n):
	return OSError(errno.EIO, os.strerror(errno.EIO))


def disk_of(path):
	return rv.vault_disks(path)[1][0][0]


def marker_of(target):
	with open(os.path.join(target, rv.RESTORE_MARKER_NAME), encoding='utf-8') as f:
		return json.load(f)


def marker_bytes(target):
	with open(os.path.join(target, rv.RESTORE_MARKER_NAME), 'rb') as f:
		return f.read()


@pytest.mark.unit
@pytest.mark.parametrize('accept', [False, True], ids=['restore', 'accept'])
def test_a_failed_sync_before_the_hand_over_keeps_the_marker_and_records_it(job, tmp_path, capsys, monkeypatch, accept):
	backed_up(job)
	if accept:
		target = unfinished(job, tmp_path, capsys, monkeypatch)
		out = os.path.dirname(target)
	else:
		out = destination(tmp_path)
		target = os.path.join(out, 'proj')
	events = record(monkeypatch, fail=lambda n: write_error(n) if n == 1 else None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', *(['--accept'] if accept else []))
	assert code == rv.EXIT_COMMAND_FAILED
	# nothing handed over: the marker stays, recording the failed sync, and the target stays private
	assert [event[:3] for event in events] == [('sync', target, True)]
	assert marker_of(target).get('recopy') == 'sync failed' and 'unsynced' not in marker_of(target)
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert failed == [f'FAILED proj: the disk {disk_of(target)} reported a write error as the restore was written out to it ({write_error(1)}): what was restored may not be on it']
	if accept:
		# nothing was kept: the head says so
		assert stdout.splitlines()[0] == f'Did not keep {target} as it is, restored from V0: gave no folder its own metadata, copied nothing'
	# the run again is offered as what it does: it copies everything again
	assert 'run the same restore again, which copies everything again' in stdout
	assert 'retry them' not in stdout and 'as not everything was restored' not in stdout


@pytest.mark.unit
def test_a_run_again_after_a_failed_sync_copies_everything_again(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	# the kernel reports a writeback error once: the first sync fails, every later one succeeds
	record(monkeypatch, fail=lambda n: write_error(n) if n == 1 else None)
	code, _, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	# nothing kept as already there: every file copied again
	assert sorted(os.path.relpath(source, rv.list_versions(job.job_vault)[0].path) for source in made) == sorted(FILES)
	assert 'keeping' not in stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	with open(os.path.join(target, 'a.txt')) as f:
		assert f.read() == 'a' * 5000


@pytest.mark.unit
def test_accept_over_a_failed_sync_is_refused(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	record(monkeypatch, fail=lambda n: write_error(n) if n == 1 else None)
	code, _, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	handed = []
	monkeypatch.setattr(rv, 'hand_over_folders', lambda *args, **kwargs: handed.append(args))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert 'a sync of what it holds failed' in err and 'copies everything again' in err and 'known to have succeeded' not in err
	assert handed == [] and marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
def test_a_marker_without_the_record_reads_as_before(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	assert 'unsynced' not in marker_of(target)
	assert 'unsynced' not in rv.read_restore_marker(target)
	# a run again keeps what is there
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert [os.path.basename(source) for source in made] == ['b.txt']


@pytest.mark.unit
def test_a_failed_sync_after_the_hand_over_fails_the_restore(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	events = record(monkeypatch, fail=lambda n: write_error(n) if n == 2 else None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert [event if isinstance(event, str) else event[:3] for event in events] == [('sync', target, True), 'hand over', 'handed over', ('sync', target, False)]
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	# the copies were synced and the marker is gone: the line says what the sync was for, and the files restored are on disk
	assert failed == [f"FAILED proj: the disk {disk_of(target)} reported a write error as the restore's last changes were written out to it ({write_error(2)}): the files restored are on disk, but their folders' owners, modes and times and the marker's removal may not be"]
	assert 'what was restored may not be on it' not in stdout
	assert 'run the same restore again' not in stdout + err


@pytest.mark.unit
def test_accept_whose_sync_after_the_hand_over_fails_does_not_say_all_went_well(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	record(monkeypatch, fail=lambda n: write_error(n) if n == 2 else None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert code == rv.EXIT_COMMAND_FAILED
	lines = stdout.splitlines()
	# the failure is written as it happens too
	assert err == lines[1] + '\n'
	# kept as it is, with the failure below, which says what may not be on disk (from Task 15's fix round 8; before, "but not all of it
	# is known to be on disk", which a folder gone at the hand-over is not about)
	assert lines[0] == f'Kept {target} as it is, restored from V0: gave 2 folders their own metadata, copied nothing, but with the failures below'
	assert len(lines) == 2 and lines[1].startswith(f'FAILED proj: the disk {disk_of(target)} reported a write error as the restore\'s last changes were written out to it (')
	assert lines[1].endswith("the files restored are on disk, but their folders' owners, modes and times and the marker's removal may not be")
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_failed_sync_of_a_file_target_fails_the_restore(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: (_ for _ in ()).throw(write_error(1)))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and failed[0].startswith('FAILED proj/a.txt: ') and 'write error' in failed[0] and disk_of(out) in failed[0]


def statfs_fails(monkeypatch, since=lambda: True):
	'''
	os.fstatvfs answers ENOSYS, as a FUSE filesystem with no statfs of its own does (a share whose server stops answering between the run's
	calls too: reasoned), once since() is true: the fds refused, in the list returned.
	'''
	real, refused = os.fstatvfs, []
	def fstatvfs(fd):
		if not since():
			return real(fd)
		refused.append(fd)
		raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
	monkeypatch.setattr(os, 'fstatvfs', fstatvfs)
	return refused


@pytest.mark.unit
@pytest.mark.parametrize('form', ['restore', 'accept'])
@pytest.mark.parametrize('where', ['off_a_pool', 'on_a_pool'])
def test_a_restore_goes_on_where_the_targets_filesystem_answers_no_statfs(job, tmp_path, capsys, monkeypatch, fake_pool, where, form):
	# FAILS: a traceback, OSError ENOSYS out of read_only_handles() at the claim, which leaves the folder this run made, so a run again says it already exists.
	# 0.56.2 asks no statfs
	backed_up(job)
	out = destination(tmp_path) if where == 'off_a_pool' else pooled(tmp_path, fake_pool, {'one': ['one']})[0]
	if form == 'accept':
		unfinished(job, tmp_path, capsys, monkeypatch, out=out)
	refused = statfs_fails(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', *(['--accept'] if form == 'accept' else []))
	assert (code, err) == (0, ''), stdout
	assert refused and not os.path.lexists(os.path.join(out, 'proj', rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('form', ['restore', 'accept'])
@pytest.mark.parametrize('where', ['off_a_pool', 'on_a_pool'])
def test_a_statfs_that_stops_answering_after_the_claim_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, where, form):
	# FAILS: the line says the disk has turned read-only since the restore began, without the error. A handle that answered at the claim and does not at
	# the sync fails the restore with its error, as what was restored is not known to be on disk
	backed_up(job)
	out = destination(tmp_path) if where == 'off_a_pool' else pooled(tmp_path, fake_pool, {'one': ['one']})[0]
	if form == 'accept':
		unfinished(job, tmp_path, capsys, monkeypatch, out=out)
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(fd))
	refused = statfs_fails(monkeypatch, since=lambda: synced)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', *(['--accept'] if form == 'accept' else []))
	assert code == rv.EXIT_COMMAND_FAILED, (code, stdout, err)
	gone = OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
	assert err.count(f'reported a write error as the restore was written out to it ({gone}): what was restored may not be on it') == 1, (stdout, err)
	assert refused and marker_of(os.path.join(out, 'proj')).get('recopy') == 'sync failed'


def pooled(tmp_path, fake_pool, disks, other=None):
	'''
	The folder to restore into, out, on a mergerfs pool (FakePool) over the branches of disks, {disk: [branch names]}: each
	disk a mount of its own and its branches folders of it, as two branches of one disk are. The fake mounts are folders of
	the basetemp's filesystem, and a restore keeps one handle per filesystem: with other, a folder on another filesystem
	(other_filesystem), the disks after the first are mounts made there, a filesystem other than the first disk's, as a real
	disk is. (out, {branch name: its path}).
	'''
	branches = {}
	for index, (disk, names) in enumerate(disks.items()):
		mount = fake_pool.add_mount(os.path.join(other, disk) if other is not None and index else str(tmp_path / 'disks' / disk))
		for name in names:
			branches[name] = os.path.join(mount, name)
	fake_pool.add(str(tmp_path / 'pool'), list(branches.values()))
	for branch in branches.values():
		# a folder of its disk, with no mount of its own
		fake_pool.drop(branch)
	out = tmp_path / 'pool' / 'out'
	out.mkdir()
	return str(out), branches


def opened_branches(monkeypatch, branches, events):
	'''
	Append ('opened', path, fd) to events for each open of one of branches, or of a folder on one, and 'copy' for each copy the
	restore starts.
	'''
	real_open = os.open

	def opening(path, flags, *args, **kwargs):
		fd = real_open(path, flags, *args, **kwargs)
		if any(os.fspath(path) == branch or os.fspath(path).startswith(branch + os.sep) for branch in branches.values()):
			events.append(('opened', os.fspath(path), fd))
		return fd
	monkeypatch.setattr(os, 'open', opening)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: events.append('copy') or copy_command(source, dest))


@pytest.mark.unit
@pytest.mark.parametrize('kind', ['folder', 'file'])
def test_a_pools_disks_are_opened_before_the_first_copy_and_every_sync_goes_through_them(job, tmp_path, capsys, monkeypatch, fake_pool, kind, other_filesystem):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	events = []
	opened_branches(monkeypatch, branches, events)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: events.append(('sync', fd)))
	# never a path opened at the sync, the pool's own included, whose sync does not reach the disks
	monkeypatch.setattr(rv, 'LIBC_SYNCFS', lambda fd: pytest.fail(f'fd {fd} synced past syncfs_fd()'))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj' + ('/a.txt' if kind == 'file' else ''), out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	opened = [event for event in events if event[0] == 'opened']
	# each disk's branch, as the nearest existing parent of the target's place on it, once, before the first copy
	assert sorted(path for _, path, _ in opened) == sorted(branches.values())
	assert events.index(opened[-1]) < events.index('copy')
	# a folder target's two syncs, a file target's one: each of every disk, through those fds
	synced = [event[1] for event in events if event[0] == 'sync']
	assert sorted(synced) == sorted([fd for _, _, fd in opened] * (2 if kind == 'folder' else 1))


@pytest.mark.unit
def test_a_copy_landing_on_a_disk_without_the_target_at_the_claim_is_synced(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	# at the claim the target's folder is on disk one alone; mergerfs puts the first copy's folder on disk two
	os.makedirs(os.path.join(branches['one'], 'out', 'proj'))
	events = []
	opened_branches(monkeypatch, branches, events)
	copy_command = rv.copy_command

	def landing(source, dest):
		os.makedirs(os.path.join(branches['two'], 'out', 'proj'), exist_ok=True)
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', landing)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: events.append(('sync', fd, os.fstat(fd).st_ino)))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	# disk two synced too, through its branch (the nearest existing parent of the target's place there) as opened before the
	# copy that put the folder there
	opened = {event[2] for event in events if event[0] == 'opened'}
	synced = [event for event in events if event[0] == 'sync']
	assert {fd for _, fd, _ in synced} <= opened
	assert os.lstat(branches['two']).st_ino in {ino for _, _, ino in synced}


def a_disk_joins(fake_pool, tmp_path, other, holds=True):
	'''
	A new disk, a mount made in other (a folder on another filesystem than the pool's disks), joins the pool (a branch added at
	run time), and mergerfs puts the restore's folder on it unless holds is False, as it does once a copy lands there: (the
	disk, its branch).
	'''
	branch = fake_pool.join(str(tmp_path / 'pool'), os.path.join(other, 'new'), 'new')
	if holds:
		os.makedirs(os.path.join(branch, 'out', 'proj'))
	return os.path.realpath(os.path.join(other, 'new')), branch


def joining_at_the_first_copy(monkeypatch, fake_pool, tmp_path, other):
	'''The restore's first copy starts as a disk joins the pool (a_disk_joins()): the (disk, branch) once it did, in the list returned.'''
	joined = []
	copy_command = rv.copy_command

	def joining(source, dest):
		if not joined:
			joined.append(a_disk_joins(fake_pool, tmp_path, other))
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', joining)
	return joined


def joined_line(disk):
	return f'FAILED proj: the disk {disk} joined the pool while the restore ran: this run put no file on it'


@pytest.mark.unit
def test_a_disk_that_joined_the_pool_after_the_claim_fails_the_restore_and_a_run_again_finishes(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	joined = joining_at_the_first_copy(monkeypatch, fake_pool, tmp_path, other_filesystem)
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(os.fstat(fd).st_ino))
	# an fd opened now would miss a writeback error another sync of that disk met first
	monkeypatch.setattr(rv, 'LIBC_SYNCFS', lambda fd: pytest.fail(f'fd {fd} synced past syncfs_fd()'))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	(_, branch), = joined
	assert code == rv.EXIT_COMMAND_FAILED
	# said once: by the look before the copies go in place, which names its branch (from round 0.56.4; until then by the sync, which named the disk)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(branch)]
	assert sorted(kinds(target)) == [rv.RESTORE_MARKER_NAME, 'sub']
	# the disk it had a handle for was synced, the new one not at all; nothing was handed over, and a run again is offered
	assert synced == [os.lstat(branches['one']).st_ino]
	assert 'recopy' not in marker_of(target) and 'unsynced' not in marker_of(target)
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert stdout.splitlines()[-1] == f'The restore stopped before it finished: run the same restore again to go on. {rv.unfinished_note(target)}'
	# the run again opens that disk at its own claim, at the target's place there, and finishes
	synced.clear()
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert sorted(os.path.relpath(source, rv.list_versions(job.job_vault)[0].path) for source in made) == sorted(FILES)
	assert sorted(synced) == sorted([os.lstat(branches['one']).st_ino, os.lstat(os.path.join(branch, 'out', 'proj')).st_ino] * 2)
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and whole(target)


@pytest.mark.unit
def test_a_disk_mounted_onto_a_listed_branchs_folder_after_the_claim_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# named as unmounted or replaced by the branch, from Task 15's fix round 2 (spec 6: each place judged by its own filesystem, one rule
	# for the claim's and a look's), where e456ade named the disk mounted there as one that joined. The mount is made as the first copy
	# starts, before it, and the copies go to the folder under the pool's mount point (FakePool routes none to a branch): what fails the
	# restore is the look at the branch's place alone, on another filesystem than the claim found there, made from round 0.56.4 before the
	# copies go in place (the sync's judges it the same, and says no second line)
	backed_up(job)
	# two branches that are folders of one mounted disk at the claim, which names one disk for both (from round 0.56.3: folders of the root
	# filesystem, as they were, are refused before the claim)
	fake_pool.add_mount(str(tmp_path / 'disks'))
	fake_pool.add(str(tmp_path / 'pool'), ['one', 'two'], fstype=None)
	out = tmp_path / 'pool' / 'out'
	out.mkdir()
	copy_command = rv.copy_command
	two = fake_pool.branch_path('two')
	disk = os.path.join(other_filesystem, 'two')

	def mounting(source, dest):
		if not os.path.islink(two):
			# a disk mounted at the branch's folder, which mergerfs then puts the copy on: a symlink to a folder on another
			# filesystem stands in for it, as os.stat() follows it to another st_dev, and the fake table names its mount
			os.rename(two, two + '.before')
			os.makedirs(os.path.join(disk, 'out', 'proj'))
			os.symlink(disk, two)
			fake_pool.add_mount(disk)
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', mounting)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(two)]
	assert marker_of(os.path.join(str(out), 'proj')).get('recopy') == 'sync failed'


def files_of(top):
	'''{path below top: what it holds} of every file there.'''
	return {os.path.relpath(path, top): pathlib.Path(path).read_bytes() for at, _, names in os.walk(top) for path in (os.path.join(at, name) for name in names)}


def finishes(job, tmp_path, capsys, out):
	'''The same restore of proj into out run again goes to its end: nothing failed or warned of, every file and folder of the version there, no marker left.'''
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	target = os.path.join(out, 'proj')
	assert (code, err) == (0, '') and 'FAILED' not in stdout and 'WARNING' not in stdout, stdout
	assert (files_of(target), folder_modes(target)) == (files_of(f'{job.monitor}/proj'), folder_modes(f'{job.monitor}/proj')) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('then', ['still_there', 'taken_out'])
def test_an_empty_disk_that_joins_the_pool_stops_the_restore_and_a_run_again_finishes(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, then):
	# fails on a draft of round 0.56.4 (says done): a disk joins the pool as the second copy starts, with nothing on it. A disk that was not there as the restore
	# began stops it at the next look, whatever it holds. The sync after the stop has nothing against it, there still or taken out of the
	# pool's list again, so the marker records no copy to be made again, and the run again, which begins on that disk too, goes on to its end
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	joined = []
	made = at_the_copy(monkeypatch, 2, lambda: joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem, holds=False)))
	ran = syncing_once_then(monkeypatch, lambda: fake_pool.leave(str(tmp_path / 'pool'), joined[0][1]) if then == 'taken_out' else None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(joined[0][1])]
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
	assert stdout.splitlines()[-1] == f'The restore stopped before it finished: run the same restore again to go on. {rv.unfinished_note(target)}'
	finishes(job, tmp_path, capsys, out)


@pytest.mark.unit
@pytest.mark.parametrize('sync', ['accept', 'stop'])
def test_a_disk_that_joined_the_pool_leaves_no_record_of_a_failed_sync_after_accept_or_a_stop(job, tmp_path, capsys, monkeypatch, fake_pool, sync, other_filesystem):
	# fails on a draft of round 0.56.4 (the marker recorded a failed sync: everything copied again, and --accept refused until then). A disk that came since the claim holds no file of
	# the restore, so the sync asks nothing of it, and the same command again picks up what is there
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	if sync == 'accept':
		target = unfinished(job, tmp_path, capsys, monkeypatch, out=out)
		joined = []
		remove_stale_partials = rv.remove_stale_partials

		def joining(folder, *rest):
			# once accept holds the target: its handles are open
			if not joined:
				joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem))
			return remove_stale_partials(folder, *rest)
		monkeypatch.setattr(rv, 'remove_stale_partials', joining)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
		assert code == rv.EXIT_COMMAND_FAILED
		assert stdout.splitlines()[0].startswith('Did not keep ')
		failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
		assert err == failed[0] + '\n' and failed == [joined_line(joined[0][1])]
	else:
		# as the copy starts that the stop comes at: the look before the first copy goes in place would stop the restore for it
		joined = []
		at_the_copy(monkeypatch, 2, lambda: joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem)))
		code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
		assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
		assert err.splitlines() == [stopping_line(target), f'Interrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {rv.unfinished_note(target)}']
	assert joined and 'recopy' not in marker_of(target) and 'unsynced' not in marker_of(target)
	# the same command again begins on that disk too, and goes on to its end
	if sync == 'accept':
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
		assert (code, err) == (0, '') and stdout.startswith('Kept ') and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)), stdout
	else:
		finishes(job, tmp_path, capsys, out)


@pytest.mark.unit
@pytest.mark.parametrize('then', ['still_there', 'gone_again'])
def test_a_disk_that_joins_at_the_last_folder_of_a_walk_stops_the_restore_at_the_walks_end(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, then):
	# fails on a draft of round 0.56.4, which looks only before copies go in place: a version of folders alone, and a disk joins the pool as the walk makes the last of them, which the pool
	# can put on it. Still there, the sync failed for it, and everything was to be copied again; gone again by the sync, nothing saw it. Now the walk ends with a look too,
	# which stops the restore for that disk: the sync has nothing against it, no folder is given its owner, and the run again goes on to its end
	seed_monitor(job, {'proj/x/': None, 'proj/y/': None, 'proj/y/z/': None})
	run_backup(job)
	write_rule(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	target, make, made, joined = os.path.join(out, 'proj'), rv.make_restore_folder, [], []

	def making(dest):
		made.append(dest)
		if len(made) == 3:
			joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem))
		return make(dest)

	def leaving():
		if then == 'gone_again':
			fake_pool.leave(str(tmp_path / 'pool'), joined[0][1])
			unmounted_lazily(*joined[0], False)()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'make_restore_folder', making)
		ran, handed = syncing_once_then(patched, leaving), handed_folders(patched)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(joined[0][1])]
	assert stdout.splitlines()[-1] == f'The restore stopped before it finished: run the same restore again to go on. {rv.unfinished_note(target)}'
	assert handed == [] and 'recopy' not in marker_of(target) and 'unsynced' not in marker_of(target)
	finishes(job, tmp_path, capsys, out)


@pytest.mark.unit
@pytest.mark.parametrize('kind', ['folder', 'file'])
def test_a_disk_that_joins_after_the_last_look_leaves_the_restore_done(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, kind):
	# fails on a draft of round 0.56.4 (exit 1, the disk joined, with no way on, though everything was there): a disk joins the pool, holding the restore's folder, once the last look is made:
	# a file's, before its copy goes in place, or a folder restore's, before the target is given its owner. Nothing of the restore is on that disk, so it is done
	backed_up(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	target, joined, looks, look = os.path.join(out, 'proj' if kind == 'folder' else 'a.txt'), [], [], rv.restore_look

	def looking(*args):
		look(*args)
		looks.append(True)
		# a folder's: before its copies go in place, before the first folder handed over, before the target's own step
		if len(looks) == (3 if kind == 'folder' else 1):
			joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem))
	monkeypatch.setattr(rv, 'restore_look', looking)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj' + ('' if kind == 'folder' else '/a.txt'), out, '--version', '0')
	assert joined and len(looks) == (3 if kind == 'folder' else 1)
	assert (code, err) == (0, '') and 'FAILED' not in stdout and 'WARNING' not in stdout, stdout
	if kind == 'folder':
		assert files_of(target) == files_of(f'{job.monitor}/proj') and folder_modes(target) == folder_modes(f'{job.monitor}/proj')
	else:
		assert pathlib.Path(target).read_bytes() == b'a' * 5000


@pytest.mark.unit
def test_a_branch_that_failed_to_open_at_the_claim_is_not_called_a_write_error(job, tmp_path, capsys, monkeypatch, fake_pool):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	error = OSError(errno.EIO, os.strerror(errno.EIO), branches['two'])
	real_open = os.open

	def opening(path, flags, *args, **kwargs):
		# neither not there nor shut out to the user: any other failure
		if flags & os.O_DIRECTORY and os.fspath(path) == branches['two']:
			raise error
		return real_open(path, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	disk = rv.vault_disks(branches['two'])[1][0][0]
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert failed == [f'FAILED proj: the disk {disk} could not be opened to write the restore out to it ({error}): what was restored may not be on it']
	assert 'write error' not in stdout
	assert marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
def test_a_stop_on_a_pool_syncs_through_the_handles_opened_at_the_claim(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	events = []
	opened_branches(monkeypatch, branches, events)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: events.append(('sync', fd)))
	# never a path opened at the sync, the pool's own included
	monkeypatch.setattr(rv, 'LIBC_SYNCFS', lambda fd: pytest.fail(f'fd {fd} synced past syncfs_fd()'))
	code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	assert err == f'{stopping_line(target)}\nInterrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {rv.unfinished_note(target)}\n'
	opened = [event for event in events if event[0] == 'opened']
	# each disk's branch once, before the first copy, and no branch opened after it
	assert sorted(path for _, path, _ in opened) == sorted(branches.values())
	assert events.index(opened[-1]) < events.index('copy')
	# the one sync, on the way out, through both of those
	assert sorted(event[1] for event in events if event[0] == 'sync') == sorted(fd for _, _, fd in opened)
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)


@pytest.mark.unit
def test_a_failed_second_listing_of_the_pool_says_the_look_for_a_disk_that_left_failed(job, tmp_path, capsys, monkeypatch, fake_pool):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	error = OSError(errno.EIO, os.strerror(errno.EIO), 'the branch list')
	synced, armed = [], []
	# the pool is listed again right after the handles were synced
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(os.fstat(fd).st_ino) or armed.append(True))
	vault_disks = rv.vault_disks

	def listing(path, roots=False):
		if armed:
			armed.clear()
			raise error
		return vault_disks(path, roots)
	monkeypatch.setattr(rv, 'vault_disks', listing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	# the handles were synced: it is not said that the disks could not be listed to write the restore out to them
	assert failed == [f'FAILED proj: the disks holding {target} could not be listed again to check for a disk that left the pool while the restore ran: {error}']
	assert synced == [os.lstat(branches['one']).st_ino]
	assert marker_of(target).get('recopy') == 'sync failed'


def deny(monkeypatch, paths):
	'''An open of a folder of paths (a callable, or a set) as a folder fails with EACCES, as for a user its mode shuts out.'''
	real_open = os.open
	shut = paths if callable(paths) else (lambda path: path in paths)

	def opening(path, flags, *args, **kwargs):
		if flags & os.O_DIRECTORY and shut(os.fspath(path)):
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
		return real_open(path, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)


@pytest.mark.unit
def test_a_disk_none_of_whose_branches_the_user_can_open_is_a_warning_once(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one-a', 'one-b'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	# disk one's first branch shut out, its second fine, so its filesystem is synced through the second; disk two's only
	# branch shut out, as a mode without read for the user shuts a folder it can still go through
	deny(monkeypatch, {branches['one-a'], branches['two']})
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(os.fstat(fd).st_ino))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0, stdout + err
	warnings = [line for line in stdout.splitlines() if line.startswith('WARNING')]
	assert len(warnings) == 1 and warnings[0].startswith(f'WARNING proj: could not sync {branches["two"]}: ')
	assert os.strerror(errno.EACCES) in warnings[0] and warnings[0].endswith('; what was restored there is not known to be on disk')
	# disk one synced through its second branch, before the hand-over and after
	assert synced == [os.lstat(branches['one-b']).st_ino] * 2
	assert 'FAILED' not in stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_folder_shut_to_its_owner_by_the_hand_over_is_synced_on_a_pool(job, tmp_path, capsys, monkeypatch, fake_pool):
	# the hand-over gives the target its own mode, here without the owner's read: the second sync goes through the disk's
	# handle of the claim, the restore folder's place on its branch (held), never through the folder opened again
	if os.geteuid() != 0:
		pytest.skip("only root backs up a folder shut to its owner's reads, and restores out of it")
	seed_monitor(job, {'proj/a.txt': 'a'})
	os.chmod(os.path.join(job.monitor, 'proj'), 0o300)
	run_backup(job)
	write_rule(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	# the restored folder as the disk's branch holds it, shut to root as the kernel shuts it to any other user, its owner
	# included, once the target has that mode
	held = os.path.join(branches['one'], 'out', 'proj')
	os.makedirs(held)
	deny(monkeypatch, lambda path: path == held and not os.stat(target).st_mode & stat.S_IRUSR)
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(os.fstat(fd).st_ino))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o300
	assert 'WARNING' not in stdout
	assert synced == [os.lstat(held).st_ino] * 2


# ---- F2: on a pool the restore's handles open at its folder's place on each branch, or its nearest existing parent, one per
# filesystem, and every one is synced. A symlink to a folder on /dev/shm stands
# in for a mount nested under a branch, as os.open() and os.stat() follow it to another st_dev

def at_the_first_copy(monkeypatch, then):
	'''then() runs once, as the restore's first copy starts: the list returned holds True once it ran.'''
	ran = []
	copy_command = rv.copy_command

	def copying(source, dest):
		if not ran:
			ran.append(True)
			then()
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	return ran


def nested_at(fake_pool, branch, other_filesystem):
	'''The restore's folder's place on branch (out/proj), a filesystem of its own: the folder on /dev/shm it leads to, a mount in the fake table; its real path.'''
	nested = fake_pool.add_mount(os.path.join(other_filesystem, os.path.basename(branch)))
	os.makedirs(os.path.join(branch, 'out'), exist_ok=True)
	os.symlink(nested, os.path.join(branch, 'out', 'proj'))
	return nested


def write_error_line(disk):
	return f'FAILED proj: the disk {disk} reported a write error as the restore was written out to it ('


@pytest.mark.unit
def test_a_restore_onto_a_nested_mount_of_a_branch_reports_its_write_error(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on main (says done): its one handle is the branch root's, on another filesystem than the folder's place
	backed_up(job)
	# the link stands for a mount at the folder's place, which is a folder to the claim; a real link there is refused (claim_parts())
	monkeypatch.setattr(rv, 'claim_parts', lambda *args: [])
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	nested = nested_at(fake_pool, branches['one'], other_filesystem)
	ran = at_the_first_copy(monkeypatch, lambda: errseq.fail(nested))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	# it names the disk that failed, the nested mount, not the branch's own (healthy) disk
	assert len(failed) == 1 and failed[0].startswith(write_error_line(nested))
	assert marker_of(os.path.join(out, 'proj')).get('recopy') == 'sync failed'


@pytest.mark.unit
def test_a_restore_syncs_both_filesystems_of_branches_of_one_disk(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on main: one handle per disk name, the first branch's that opens, so the second filesystem is never synced
	backed_up(job)
	# the link stands for a mount at the folder's place, which is a folder to the claim; a real link there is refused (claim_parts())
	monkeypatch.setattr(rv, 'claim_parts', lambda *args: [])
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one-a', 'one-b']})
	nested = nested_at(fake_pool, branches['one-b'], other_filesystem)
	ran = at_the_first_copy(monkeypatch, lambda: errseq.fail(nested))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and failed[0].startswith(write_error_line(nested))
	# both filesystems of the disk were synced
	assert {event[3] for event in errseq.events if event[0] == 'syncfs'} == {os.stat(branches['one-a']).st_dev, os.stat(nested).st_dev}


@pytest.mark.unit
def test_a_mount_made_at_the_restore_folders_place_during_the_restore_fails_it(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on main (says done): its check for a joined disk goes by disk name, which a mount at a listed branch's folder keeps
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	# at the claim the folder's place on the branch is not there; at the first copy a mount is made there, and the copy lands on it
	made = []
	ran = at_the_first_copy(monkeypatch, lambda: made.append(nested_at(fake_pool, branches['one'], other_filesystem)))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED
	# the folder's place on the branch is on another filesystem than the claim found there: another mounted in its place, named by the
	# branch (e456ade named the disk mounted there as one that joined)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(branches['one'])]
	assert marker_of(target).get('recopy') == 'sync failed'


# ---- D6: at each sync the restore's folder must be on the filesystem it was on when the run opened it, on a pool and off one, and on
# a pool no disk that held the folder at the claim may have left it. A symlink to a folder on /dev/shm stands in for a filesystem
# mounted over a folder, as os.stat() follows it to another st_dev

def filesystem_line(folder):
	# one wording for every phase: what the run changed is its copies, the folders' metadata and the marker's removal, or under --accept
	# (which copies nothing) partial files removed and folders' metadata
	return (f'FAILED proj: the filesystem holding {folder} changed while the restore ran (unmounted, or another mounted over it): what '
		'it changed since is not on the disk it began on')


def moved_recopy_line(target):
	# from Task 15's fix round 3: after a move the summary says to run again only once the folder is back, where the claim's marker is (a
	# run now would start afresh there, or be refused); 9794879 said to run it again
	return f'What {target} holds is not known to be on disk: once {target} is on its own filesystem again, run the same restore again, which copies everything again'


def left_line(branch):
	return f'FAILED proj: the disk {branch} left the pool while the restore ran: what was restored onto it is no longer in the pool'


def mounted_over(place, other_filesystem):
	'''
	What runs to mount another filesystem over the folder at place, one that holds what place held so far (a copy of it put in
	other_filesystem), so the restore goes on there unhindered: place is moved aside, and a symlink to other_filesystem put there.
	'''
	def mount():
		os.rename(place, place + '.under')
		shutil.copytree(place + '.under', other_filesystem, symlinks=True, dirs_exist_ok=True)
		os.symlink(other_filesystem, place)
	return mount


@pytest.mark.unit
def test_a_restore_whose_folder_changes_filesystem_fails(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem):
	# fails on main (says done): off a pool a restore's syncs checked nothing of its folder. Here another filesystem is mounted over the
	# restore's folder at its first copy: the copies land there, on a filesystem the handle of the claim is not of, so no sync of the
	# restore wrote them out
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	ran = at_the_first_copy(monkeypatch, mounted_over(target, other_filesystem))
	backup_syncs = len(errseq.synced())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	# the handle of the claim is synced all the same, once: nothing is handed over
	assert errseq.synced()[backup_syncs:] == [(target + '.under', 0)]
	assert moved_recopy_line(target) in stdout
	# nothing is written by the folder's path onto the filesystem mounted over it: the marker there is the claim's, copied as it was, and
	# the claim's own (under it) says what a run again needs
	assert marker_bytes(other_filesystem) == marker_bytes(target + '.under') and marker_of(target + '.under').get('unsynced') is True


@pytest.mark.unit
def test_a_restore_onto_a_pool_whose_mount_point_changes_filesystem_fails(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on main (says done): on a pool its syncs looked for a disk that joined the pool, not at the pool itself. Here the pool is
	# unmounted, or another filesystem mounted over its mount point, at the restore's first copy: the copies land on no disk of the pool
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	# mergerfs made the restore's folder on the disk, so that the disk is one the pool listed at the claim with the folder on it: were
	# the folder on no pool taken for one the disk left, it would be failed as well
	held = os.path.join(branches['one'], 'out', 'proj')
	os.makedirs(held)
	ran = at_the_first_copy(monkeypatch, mounted_over(str(tmp_path / 'pool'), other_filesystem))
	backup_syncs = len(errseq.synced())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	# the pool's disk is not called one that left: the folder is on no pool now
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert errseq.synced()[backup_syncs:] == [(held, 0)]
	# nothing is written by the folder's path onto the filesystem mounted there: its marker is the claim's, copied there as it was
	assert marker_bytes(os.path.join(other_filesystem, 'out', 'proj')) == marker_bytes(os.path.join(str(tmp_path / 'pool') + '.under', 'out', 'proj'))


@pytest.mark.unit
def test_a_restore_onto_a_pool_whose_disk_leaves_it_fails_naming_the_disk(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on main (says done): a disk the pool listed at the claim, with the restore's folder on it, is taken out of the pool's list
	# (mergerfs's control file) at the first copy, still mounted: what a copy put there is in the pool's view no more. Beyond the
	# entry (Calls to confirm): D5's rule, in the restore. Its handle is synced all the same
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	# mergerfs made the restore's folder on disk two
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	ran = at_the_first_copy(monkeypatch, lambda: fake_pool.leave(str(tmp_path / 'pool'), branches['two']))
	backup_syncs = len(errseq.synced())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [left_line(branches['two'])]
	assert sorted(errseq.synced()[backup_syncs:]) == sorted([(branches['one'], 0), (held, 0)])
	assert marker_of(target).get('recopy') == 'sync failed'
	# listed again, the run again finishes
	fake_pool.come_back(str(tmp_path / 'pool'), branches['two'])
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_restore_onto_a_pool_whose_disk_got_its_copies_after_the_claim_and_leaves_it_fails_naming_the_disk(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on 0392dcc (says done): a pool whose create policy keeps no paths (pfrd, mfs, rand) puts the restore's folder on the disk its
	# first copy lands on, so the folder is not there at the claim on the disk that gets it, and that disk is taken out of the pool's
	# list (the control file) after the copy. Its handle is synced, and what was restored onto it is in the pool's view no more
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	assert not os.path.lexists(os.path.join(branches['two'], 'out'))
	def copy_lands_on_two_which_then_leaves():
		os.makedirs(os.path.join(branches['two'], 'out', 'proj'))
		fake_pool.leave(str(tmp_path / 'pool'), branches['two'])
	ran = at_the_first_copy(monkeypatch, copy_lands_on_two_which_then_leaves)
	backup_syncs = len(errseq.synced())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [left_line(branches['two'])]
	assert sorted(errseq.synced()[backup_syncs:]) == sorted([(branches['one'], 0), (branches['two'], 0)])
	assert marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
def test_a_disk_that_leaves_the_pool_without_the_folder_is_passed_over(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# pin: a disk the pool listed at the claim and lists no more, that holds nothing of the restore's folder (nothing can have landed
	# there), does not fail the restore
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	ran = at_the_first_copy(monkeypatch, lambda: fake_pool.leave(str(tmp_path / 'pool'), branches['two']))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and (code, err) == (0, ''), stdout
	assert 'FAILED' not in stdout


def unmounted_lazily(mount, branch, at_the_mount, under='/proc'):
	'''
	What runs to unmount the disk of a branch lazily: the folder at the branch's mount point is the empty one under the mount, a
	folder of another filesystem than the disks' (a symlink to under, /proc, stands in for it, as os.stat() follows it to another
	st_dev; a folder of a filesystem of a test's own where the folder the restore made is to be found under it, as a pool's
	create policy makes it there).
	With at_the_mount the branch is the mount point itself, so it exists and is empty; else it is a folder in the mount, which is
	no longer there.
	'''
	def unmount():
		if at_the_mount:
			os.rename(branch, branch + '.gone')
			os.symlink(under, branch)
		else:
			os.rename(mount, mount + '.gone')
			os.symlink(under, mount)
	return unmount


@pytest.mark.unit
@pytest.mark.parametrize('listed', [False, True], ids=['taken_out', 'still_listed'])
@pytest.mark.parametrize('at_the_mount', [False, True], ids=['branch_below_the_mount', 'branch_is_the_mount'])
def test_a_branch_whose_disk_was_unmounted_lazily_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem, listed, at_the_mount):
	# fails on 2f38564 (says done): the disk of branch two held the restore's folder at the claim, a copy landed on it, and then it was
	# unmounted lazily (the pool still lists it, or it was taken out first): its branch folder reads ENOENT, or is the empty mount
	# point under the mount, and the folder at its place ENOENT, which both loops took for "nothing of the restore can be there". The
	# filesystem of the nearest existing folder at its place is no longer one a handle is of
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	mount = os.path.dirname(branches['two'])
	unmount = unmounted_lazily(mount, branches['two'], at_the_mount)
	def then():
		if not listed:
			fake_pool.leave(str(tmp_path / 'pool'), branches['two'])
		unmount()
	ran = at_the_first_copy(monkeypatch, then)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	if listed:
		assert len(failed) == 1 and failed[0].startswith('FAILED proj: the disk ') and failed[0].endswith(' was unmounted, or another mounted at it or at a folder on it, while the restore ran: what was restored onto it is not known to be on disk'), failed
	else:
		assert failed == [left_line(branches['two'])]
	assert marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
@pytest.mark.skipif(os.geteuid() == 0, reason='root opens any folder')
def test_a_branch_the_user_could_not_open_that_leaves_the_pool_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails on 2f38564 (a warning, exit 0): the claim could not open branch two's place (a mode that shuts the user out, as deny() does),
	# which was warned of; the look for a disk that left passed it over, so the disk taken
	# out of the pool with the restore's folder on it did not fail the restore
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	deny(monkeypatch, {held, branches['two']})
	ran = at_the_first_copy(monkeypatch, lambda: fake_pool.leave(str(tmp_path / 'pool'), branches['two']))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [left_line(branches['two'])]
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')][0].startswith(f'WARNING proj: could not sync {held}: ')


def unmounted_line(branch):
	return f'FAILED proj: the disk {branch} was unmounted, or another mounted at it or at a folder on it, while the restore ran: what was restored onto it is not known to be on disk'


@pytest.mark.unit
def test_two_branches_unmounted_lazily_while_listed_each_fail_the_restore_by_their_branch(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails before the fix wave's FW9 (the final review's s19 (2), s20 (3)): a claimed branch whose disk was unmounted lazily while the pool
	# still lists it was named by the disk holding its folder's place now, the filesystem under its mount point ('/' on a host; /proc's
	# here, the lazy unmount's stand-in), and the lines were keyed by that name, so the second such branch got none. Each is named by its
	# branch now, as the pool listed it at the claim, as a branch that left the pool is
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two'], 'three': ['three']}, other_filesystem)
	unmounts = []
	for name in ('two', 'three'):
		os.makedirs(os.path.join(branches[name], 'out', 'proj'))
		unmounts.append(unmounted_lazily(os.path.dirname(branches[name]), branches[name], False))
	ran = at_the_first_copy(monkeypatch, lambda: [unmount() for unmount in unmounts])
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert sorted(line for line in stdout.splitlines() if line.startswith('FAILED')) == sorted(unmounted_line(branches[name]) for name in ('two', 'three'))


@pytest.mark.unit
def test_branches_unmounted_lazily_with_the_folder_made_under_the_mount_each_fail_the_restore_by_their_branch(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails before the residual round's R2 (the fix wave's second-opinion finding on FW9): a claimed branch whose disk was unmounted lazily
	# while the pool still lists it, where the pool then made the restore's folder under the bare mount point (a create policy such as
	# pfrd), stats fine, on a filesystem no handle is of, so it was named as a disk that joined (the disk holding the folder now, '/' on a
	# host) and deduped by that name: "the disk ... joined the pool", and one line for the two. Each is named by its branch now. The
	# disks of the pool are all on the basetemp's filesystem, one handle; the folder under each mount is on another one
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two'], 'three': ['three']})
	unmounts = []
	for name in ('two', 'three'):
		os.makedirs(os.path.join(branches[name], 'out', 'proj'))
		under = os.path.join(other_filesystem, name)
		# what the mount point shows once its disk is out: the folders the policy made there
		os.makedirs(os.path.join(under, name, 'out', 'proj'))
		unmounts.append(unmounted_lazily(os.path.dirname(branches[name]), branches[name], False, under))
	ran = at_the_first_copy(monkeypatch, lambda: [unmount() for unmount in unmounts])
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert sorted(line for line in stdout.splitlines() if line.startswith('FAILED')) == sorted(unmounted_line(branches[name]) for name in ('two', 'three'))


@pytest.mark.unit
@pytest.mark.skipif(os.geteuid() == 0, reason='root opens any folder')
def test_a_branch_the_user_could_not_open_unmounted_lazily_while_listed_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails before the fix wave's FW9 (the final review's s20 (4); says done, exit 0, with the claim's warning alone): the claim could not
	# open branch two's place (warned of), and the look for a disk unmounted or replaced since passed it over with the branches whose
	# handle failed, against sync_restore()'s rule. It is looked at now, by the filesystem its place was on at the claim, which it no longer is
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	deny(monkeypatch, {held, branches['two']})
	ran = at_the_first_copy(monkeypatch, unmounted_lazily(os.path.dirname(branches['two']), branches['two'], False))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(branches['two'])]
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')][0].startswith(f'WARNING proj: could not sync {held}: ')


@pytest.mark.unit
@pytest.mark.skipif(os.geteuid() == 0, reason='root opens any folder')
def test_a_branch_the_user_could_not_open_still_on_its_disk_is_a_warning_alone(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# pin: the same branch, its disk still there at the sync (the copies may have made folders on it since the claim, on the same
	# filesystem): the claim's warning alone, and the restore is done
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	held = os.path.join(branches['two'], 'out', 'proj')
	deny(monkeypatch, {branches['two']})
	ran = at_the_first_copy(monkeypatch, lambda: os.makedirs(held))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == 0, stdout
	assert 'FAILED' not in stdout
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')][0].startswith(f'WARNING proj: could not sync {branches["two"]}: ')


def syncing_once_then(monkeypatch, then):
	'''then() runs once, as the restore's first sync of a handle starts; the list returned holds True once it ran.'''
	ran = []
	real = rv.syncfs_fd
	def syncing(fd, path=None):
		if not ran:
			ran.append(True)
			then()
		return real(fd, path)
	monkeypatch.setattr(rv, 'syncfs_fd', syncing)
	return ran


@pytest.mark.unit
def test_a_restore_whose_folder_changes_filesystem_while_it_syncs_fails(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem):
	# fails on 2f38564 (says done, the marker and the folders' metadata written onto the other filesystem): the folder was on the
	# claim's filesystem at the check before the syncs, and another is mounted over it as the first sync runs. The folder is looked at
	# again once the syncs ran
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	ran = syncing_once_then(monkeypatch, mounted_over(target, other_filesystem))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert marker_bytes(other_filesystem) == marker_bytes(target + '.under') and marker_of(target + '.under').get('unsynced') is True


@pytest.mark.unit
@pytest.mark.parametrize('when', ['before the first sync', 'while it syncs'])
def test_accept_on_a_folder_that_changed_filesystem_fails_and_changes_nothing(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem, when):
	# pin: both cases pass on e456ade (fix round 2's base), whose --accept said the moved line as it reads now; 'while it syncs' failed
	# on 2f38564. --accept finds the restore's folder on another filesystem
	# than its claim's (a lazy unmount, or another mounted over it): it fails with that line and hands nothing over; nothing is written
	# onto the other filesystem, and the marker on the claim's stays as it was, with no record of the failed sync (README, restore)
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	with open(marker, 'rb') as f:
		before = f.read()
	handed = []
	hand_over_folders = rv.hand_over_folders
	monkeypatch.setattr(rv, 'hand_over_folders', lambda *args, **kwargs: handed.append(args) or hand_over_folders(*args, **kwargs))
	if when == 'while it syncs':
		ran = syncing_once_then(monkeypatch, mounted_over(target, other_filesystem))
	else:
		ran = []
		iter_version_entries = rv.iter_version_entries
		def walking(*args, **kwargs):
			if not ran:
				ran.append(True)
				mounted_over(target, other_filesystem)()
			return iter_version_entries(*args, **kwargs)
		monkeypatch.setattr(rv, 'iter_version_entries', walking)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert handed == []
	assert marker_bytes(target + '.under') == before and marker_bytes(other_filesystem) == before


@pytest.mark.unit
def test_a_branch_that_leaves_the_pool_is_named_by_its_branch_not_by_its_disk(job, tmp_path, capsys, monkeypatch, fake_pool, errseq):
	# two branches of one disk, and only one is taken out of the pool: the failure names that branch, as the pool listed it, not the
	# mount point of the disk, which the other branch (still listed) is on as well
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one-a', 'one-b']})
	for name in ('one-a', 'one-b'):
		os.makedirs(os.path.join(branches[name], 'out', 'proj'))
	ran = at_the_first_copy(monkeypatch, lambda: fake_pool.leave(str(tmp_path / 'pool'), branches['one-b']))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [left_line(branches['one-b'])]


@pytest.mark.unit
@pytest.mark.skipif(os.geteuid() == 0, reason='root opens any folder')
def test_a_place_the_user_can_go_through_but_not_read_is_synced_through_its_branch(job, tmp_path, capsys, monkeypatch, fake_pool, errseq, other_filesystem):
	# fails at 15b3108: the open of the place raises EACCES, the restore warns, hears no write error there and says done (0.55.4
	# opened the branch and failed it)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	# on branch two the restore folder's parent, out, can be gone through and written in by the restoring user, not read
	parent = os.path.join(branches['two'], 'out')
	os.makedirs(parent)
	os.chmod(parent, 0o311)
	landed = os.path.join(parent, 'proj')

	def lands():
		# the copy lands on branch two, whose folder is made there, and the disk meets a write error
		os.mkdir(landed)
		errseq.fail(landed)
	ran = at_the_first_copy(monkeypatch, lands)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(parent, 0o755)
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and failed[0].startswith(write_error_line(os.path.realpath(os.path.dirname(branches['two']))))


@pytest.mark.unit
def test_disks_that_cannot_be_listed_are_not_called_a_write_error(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	vault_disks = rv.vault_disks

	error = OSError(errno.EIO, os.strerror(errno.EIO), 'the branch list')

	def listing(path, roots=False):
		# for the handles the syncs go through, opened at the claim; the marker's fsync lists them too, and can
		if roots:
			raise error
		return vault_disks(path)
	monkeypatch.setattr(rv, 'vault_disks', listing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert failed == [f'FAILED proj: the disks holding {target} could not be listed to write the restore out to them: {error}']
	assert 'write error' not in stdout
	assert f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again' in stdout


@pytest.mark.unit
def test_a_run_stopped_in_the_hand_over_after_a_recopy_is_finished_by_accept(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	record(monkeypatch, fail=lambda n: write_error(n) if n == 1 else None)
	code, _, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and marker_of(target).get('recopy') == 'sync failed'
	# the run again recopies, its sync succeeds, and a signal comes while it hands the folders over
	events = []
	write_restore_marker = rv.write_restore_marker
	monkeypatch.setattr(rv, 'write_restore_marker', lambda *args, **kwargs: events.append(('mark', kwargs.get('recopy'))) or write_restore_marker(*args, **kwargs))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: events.append('sync'))
	hand_over_folders = rv.hand_over_folders
	monkeypatch.setattr(rv, 'hand_over_folders', lambda *args: events.append('hand over') or hand_over_folders(*args))
	restore_folder_meta = rv.restore_folder_meta

	def stopping(*args, **kwargs):
		rv.RESTORE_STOP.set()
		return restore_folder_meta(*args, **kwargs)
	monkeypatch.setattr(rv, 'restore_folder_meta', stopping)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and '--accept' in err
	# synced, then the marker says so, then the hand-over: never handed over under a marker that refuses --accept
	assert events[:4] == [('mark', 'sync failed'), 'sync', ('mark', None), 'hand over']
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
	monkeypatch.setattr(rv, 'restore_folder_meta', restore_folder_meta)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_recopy_whose_sync_fails_beside_a_fixable_failure_offers_no_accept(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	# an earlier run whose sync failed: its marker records the recopy
	record(monkeypatch, fail=lambda n: write_error(n) if n == 1 else None)
	code, _, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and marker_of(target).get('recopy') == 'sync failed'
	# the recopy fails a copy, and its sync fails too
	made = copies(monkeypatch)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('b.txt') else copy_command(source, dest))
	record(monkeypatch, fail=lambda n: write_error(n))
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	# a recopy: a.txt, already there, was copied again
	assert [os.path.basename(source) for source in made] == ['a.txt']
	assert 'run the same restore again, which copies everything again' in stdout
	assert '--accept' not in stdout and 'retry them' not in stdout
	assert marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
def test_a_fixable_failure_with_a_good_sync_is_picked_up_and_can_be_accepted(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	# the sync after the failed copy succeeded: the record is gone, and --accept keeps what is there
	assert 'unsynced' not in marker_of(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout


def stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out):
	'''A restore of proj into out that a signal stops as its second copy starts, once the first is in place: (code, stdout, err).'''
	copy_command = rv.copy_command
	made = []

	def stopping(source, dest):
		made.append(source)
		if len(made) == 2:
			# what the restore's signal handlers do
			rv.RESTORE_STOP.set()
		return copy_command(source, dest)
	with monkeypatch.context() as stopped:
		stopped.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		stopped.setattr(rv, 'copy_command', stopping)
		return restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')


def stopping_line(target):
	return f'Stopping: writing what was restored into {target} out to disk first, which takes as long as the disk needs'


def recopy_line(target):
	return f'Interrupted: what {target} holds is not known to be on disk: run the same restore again, which copies everything again. {rv.unfinished_note(target)}'


@pytest.mark.unit
def test_a_run_stopped_before_its_sync_syncs_on_its_way_out_and_a_run_again_keeps_it(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	fds = claimed(monkeypatch)
	synced = []
	with monkeypatch.context() as syncing:
		syncing.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append((fd, marker_of(target).get('unsynced'))))
		code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	# it says so, syncs through the target as claimed while the marker still says not known to be on disk, then the
	# record goes
	assert err == f'{stopping_line(target)}\nInterrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {rv.unfinished_note(target)}\n'
	assert synced == [(fds[0], True)]
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	# the copy in place before the stop is kept, the other one copied
	assert len(made) == 1 and 'keeping 1 already there' in stdout and whole(target)


@pytest.mark.unit
def test_a_stopped_run_whose_sync_fails_records_a_recopy(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as failing:
		record(failing, fail=write_error)
		code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	lines = err.splitlines()
	assert lines[0] == stopping_line(target) and lines[2:] == [recopy_line(target)]
	assert lines[1].startswith('FAILED proj: the disk ') and 'write error' in lines[1] and os.strerror(errno.EIO) in lines[1]
	assert marker_of(target).get('recopy') == 'sync failed' and 'unsynced' not in marker_of(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'a sync of what it holds failed' in err
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert sorted(os.path.relpath(source, rv.list_versions(job.job_vault)[0].path) for source in made) == sorted(FILES)
	assert 'keeping' not in stdout and whole(target)


@pytest.mark.unit
def test_a_stop_right_after_its_own_sync_offers_a_run_again_or_accept(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	synced = []

	def syncing(fd, path=None):
		# a signal while the sync waits for the disk: the run stops as its hand-over begins
		synced.append(path)
		rv.RESTORE_STOP.set()
	monkeypatch.setattr(rv, 'syncfs_fd', syncing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	# its record went with that sync: nothing to sync on its way out
	assert err == f'Interrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {rv.unfinished_note(target)}\n'
	assert synced == [target] and 'unsynced' not in marker_of(target)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and whole(target)


@pytest.mark.unit
def test_a_stop_whose_record_cannot_be_cleared_after_its_sync_says_a_run_again_copies_everything_again(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	write_restore_marker = rv.write_restore_marker

	def failing(*args, **kwargs):
		# the rewrite without the record, once the sync on the way out succeeded
		if rv.RESTORE_STOP.is_set() and not kwargs.get('unsynced'):
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return write_restore_marker(*args, **kwargs)
	monkeypatch.setattr(rv, 'write_restore_marker', failing)
	code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	# from Task 15's fix round 11 (R49) the rewrite's error is said, as the step after a sync says it (c6b86a0 dropped it); the failed
	# sync it then records cannot be written either, so the claim's record stays
	error = OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
	assert err.splitlines() == [stopping_line(target), f'FAILED proj: its marker could not be rewritten and made durable after the sync: {error}', recopy_line(target)]
	assert marker_of(target).get('unsynced') is True
	monkeypatch.setattr(rv, 'write_restore_marker', write_restore_marker)
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert sorted(os.path.basename(source) for source in made) == ['a.txt', 'b.txt']


@pytest.mark.unit
def test_accept_whose_record_cannot_be_written_does_not_offer_a_run_again(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	record(monkeypatch, fail=lambda n: write_error(n))
	write_restore_marker = rv.write_restore_marker

	def failing(*args, **kwargs):
		if kwargs.get('recopy'):
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return write_restore_marker(*args, **kwargs)
	monkeypatch.setattr(rv, 'write_restore_marker', failing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert code == rv.EXIT_COMMAND_FAILED
	assert any(line.startswith('FAILED proj: the failed sync could not be recorded') and 'out of the way' in line for line in stdout.splitlines())
	assert 'run the same restore again' not in stdout


@pytest.mark.unit
def test_the_marker_is_on_disk_before_the_first_copy(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	events = []
	fsync_target_folder = rv.fsync_target_folder

	def fsyncing(path, denied=None):
		events.append(('fsync', path, os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))))
		fsync_target_folder(path, denied)
	monkeypatch.setattr(rv, 'fsync_target_folder', fsyncing)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: events.append('copy') or copy_command(source, dest))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	# the target, holding the marker, then the folder this restore made it in: both before any copy
	assert events[:3] == [('fsync', target, True), ('fsync', out, True), 'copy']
	# that folder once: only the first marker of the run that made the target needs it
	assert [event for event in events if event[:2] == ('fsync', out)] == [('fsync', out, True)]


def nul_out(path):
	'''path holding NULs in place of its bytes, its size and times kept, as a power cut leaves a file on f2fs.'''
	st = os.lstat(path)
	with open(path, 'r+b') as f:
		f.write(b'\0' * st.st_size)
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def a_failed_sync_then_a_nul_file(job, tmp_path, capsys, monkeypatch):
	'''A restore of proj into out whose sync failed, and its a.txt NULs since: the target.'''
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as failing:
		record(failing, fail=lambda n: write_error(n) if n == 1 else None)
		code, _, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and marker_of(target).get('recopy') == 'sync failed'
	nul_out(os.path.join(target, 'a.txt'))
	return target


def whole(target):
	with open(os.path.join(target, 'a.txt')) as f:
		return f.read() == 'a' * 5000


@pytest.mark.unit
def test_a_recopy_stopped_at_its_first_copy_keeps_the_record(job, tmp_path, capsys, monkeypatch):
	target = a_failed_sync_then_a_nul_file(job, tmp_path, capsys, monkeypatch)
	copy_command = rv.copy_command
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(path))

	def stopping(source, dest):
		rv.RESTORE_STOP.set()
		return copy_command(source, dest)
	with monkeypatch.context() as stopped:
		stopped.setattr(rv, 'copy_command', stopping)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	# the recopy is not done: no sync on the way out drops its record, and the Interrupted line says what a run again does
	assert code == rv.EXIT_COMMAND_FAILED and synced == []
	assert marker_of(target).get('recopy') == 'sync failed'
	assert err.startswith(f'Interrupted: what {target} holds is not known to be on disk: run the same restore again, which copies everything again')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole(target)


@pytest.mark.unit
def test_a_recopy_with_a_failed_copy_keeps_the_record_past_a_good_sync(job, tmp_path, capsys, monkeypatch):
	target = a_failed_sync_then_a_nul_file(job, tmp_path, capsys, monkeypatch)
	copy_command = rv.copy_command
	with monkeypatch.context() as failing:
		failing.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('a.txt') else copy_command(source, dest))
		code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	# its sync succeeded, but a.txt was not copied again: the recopy is not done
	assert marker_of(target).get('recopy') == 'sync failed'
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert code == rv.EXIT_USAGE and 'a sync of what it holds failed' in err
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole(target)


class Killed(BaseException):
	'''A signal the restore cannot catch, SIGKILL: nothing of it runs after.'''


def killed_at_its_sync(job, tmp_path, capsys, monkeypatch):
	'''A restore of proj into out killed after its copies, before its sync: the target, its marker saying its copies are not known to be on disk.'''
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as killing:
		killing.setattr(rv, 'sync_restore', lambda *args: (_ for _ in ()).throw(Killed()))
		with pytest.raises(Killed):
			restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	# one value; and that this restore made the target
	assert marker_of(target) == {'job': job.job_name, 'path': 'proj', 'version': rv.list_versions(job.job_vault)[0].name, 'unsynced': True, 'made': True, 'disks': []}
	return target


# "unsynced" as the restore writes it, and whatever else a marker holds there: it reads as unsynced all the same
@pytest.mark.unit
@pytest.mark.parametrize('unsynced', [True, 'any text', None], ids=['as_written', 'a_string', 'null'])
def test_a_run_again_after_a_kill_copies_everything_again_and_accept_is_refused(job, tmp_path, capsys, monkeypatch, unsynced):
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	written = {**marker_of(target), 'unsynced': unsynced}
	with open(marker, 'w', encoding='utf-8') as f:
		json.dump(written, f)
	assert rv.read_restore_marker(target)['unsynced'] is True
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert 'no sync of what it holds is known to have succeeded' in err and 'a sync of what it holds failed' not in err
	made = copies(monkeypatch)
	marks = []
	write_restore_marker = rv.write_restore_marker
	monkeypatch.setattr(rv, 'write_restore_marker', lambda *args, **kwargs: marks.append((kwargs.get('unsynced'), kwargs.get('recopy'))) or write_restore_marker(*args, **kwargs))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	# read as a cut: recorded so from the claim on, nothing kept, everything copied again, then synced
	assert marks[0] == (False, 'cut') and marks[-1] == (False, None)
	assert sorted(os.path.relpath(source, rv.list_versions(job.job_vault)[0].path) for source in made) == sorted(FILES)
	assert 'keeping' not in stdout and whole(target) and not os.path.lexists(marker)


@pytest.mark.unit
def test_a_write_error_copies_everything_again(job, tmp_path, capsys, monkeypatch):
	target = a_failed_sync_then_a_nul_file(job, tmp_path, capsys, monkeypatch)
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert sorted(os.path.basename(source) for source in made) == ['a.txt', 'b.txt'] and whole(target)


@pytest.mark.unit
def test_a_file_targets_folder_that_cannot_be_opened_is_a_warning(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	real_open = os.open

	def opening(path, flags, *args, **kwargs):
		if os.fspath(path) == out and flags & os.O_DIRECTORY:
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
		return real_open(path, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(path))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	# opened once, before the copy: restored, but not known to be on disk
	assert code == 0 and synced == []
	warnings = [line for line in stdout.splitlines() if line.startswith('WARNING')]
	assert len(warnings) == 1 and warnings[0].startswith(f'WARNING proj/a.txt: could not open {out} to sync it: ')
	assert warnings[0].endswith(f'{os.path.join(out, "a.txt")} is not known to be on disk')



@pytest.mark.unit
def test_a_failed_sync_whose_record_cannot_be_written_leaves_the_claims_record(job, tmp_path, capsys, monkeypatch):
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as failing:
		record(failing, fail=lambda n: write_error(n))
		write_restore_marker = rv.write_restore_marker

		def refusing(*args, **kwargs):
			if kwargs.get('recopy'):
				raise OSError(errno.EROFS, os.strerror(errno.EROFS))
			return write_restore_marker(*args, **kwargs)
		failing.setattr(rv, 'write_restore_marker', refusing)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	# the marker of the claim stays, saying its copies are not known to be on disk, which a run again copies again over
	assert marker_of(target).get('unsynced') is True and 'recopy' not in marker_of(target)
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and 'write error' in failed[0]
	assert f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again' in stdout
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert sorted(os.path.basename(source) for source in made) == ['a.txt', 'b.txt'] and whole(target)


# the failures no run again can fix: RESTORE_FINAL_KINDS, and a path the target's filesystem refuses as too long (ENAMETOOLONG)
# at each step of restoring an entry: its copy by cp, its folder, the step of its copy into place and, as a run again
# picking up an earlier run's output looks at what is there, a look at it
FINAL_KINDS = ['referenced', 'too_long', 'folder', 'rename', 'lstat']
# the look at what is there is made only by a run picking up an earlier run's output
FIRST_RUN_KINDS = [kind for kind in FINAL_KINDS if kind != 'lstat']
# a stop in the hand-over comes between two folders: a folder that cannot be made leaves the target the only one
STOPPED_KINDS = [kind for kind in FINAL_KINDS if kind != 'folder']


def a_final_failure(kind, job, monkeypatch):
	'''
	An entry of V0 that no run again can restore, of kind (one of FINAL_KINDS): (the entry's path as its FAILED line names
	it, the pattern the line's reason matches, the files a run that copies everything makes).
	'''
	refused = OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG))
	if kind == 'referenced':
		held = os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj/sub/b.txt')
		os.remove(held)
		# a referenced backup links the vault entry to the monitored file itself
		os.symlink(f'{job.monitor}/proj/sub/b.txt', held)
		return 'proj/sub/b.txt', re.escape('not held in the vault (referenced backup)'), ['a.txt']
	if kind == 'too_long':
		copy_command = rv.copy_command
		monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', 'echo "cp: cannot create regular file \'$1\': File name too long" >&2; exit 1', 'sh', dest]
			if source.endswith('b.txt') else copy_command(source, dest))
		return 'proj/sub/b.txt', "cp: cannot create regular file '.*': File name too long", ['a.txt', 'b.txt']
	if kind == 'folder':
		make_restore_folder = rv.make_restore_folder

		def making(dest):
			if dest.endswith('/proj/sub'):
				raise refused
			return make_restore_folder(dest)
		monkeypatch.setattr(rv, 'make_restore_folder', making)
		return 'proj/sub', re.escape(f'{refused}: nothing in it was restored'), ['a.txt']
	if kind == 'rename':
		place_new_entry = rv.place_new_entry

		def placing(temp_path, dest_path, *rest):
			if dest_path.endswith('/proj/sub/b.txt'):
				raise refused
			return place_new_entry(temp_path, dest_path, *rest)
		monkeypatch.setattr(rv, 'place_new_entry', placing)
		return 'proj/sub/b.txt', re.escape(str(refused)), ['a.txt', 'b.txt']
	lstat = os.lstat

	def looking(path, *args, **kwargs):
		# at the restored copy, not the vault's
		if os.fspath(path).endswith('/out/proj/sub/b.txt'):
			raise refused
		return lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', looking)
	return 'proj/sub/b.txt', re.escape(str(refused)), ['a.txt']


@pytest.mark.unit
@pytest.mark.parametrize('kind', FIRST_RUN_KINDS)
def test_a_failure_no_run_again_fixes_does_not_hold_a_restore(job, tmp_path, capsys, monkeypatch, kind):
	backed_up(job)
	rel, reason, _ = a_final_failure(kind, job, monkeypatch)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	events = record(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and re.fullmatch(f'FAILED {rel}: ' + reason, failed[0])
	# finished, naming it: the rest restored, the folders handed over, the marker gone, and no run again offered
	assert 'hand over' in events and 'handed over' in events
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and whole(target)
	assert not os.path.lexists(os.path.join(target, 'sub', 'b.txt'))
	assert not [name for _, _, names in os.walk(target) for name in names if name.endswith(rv.PARTIAL_COPY_SUFFIX)]
	assert 'run the same restore again' not in stdout + err and '--accept' not in stdout + err


@pytest.mark.unit
@pytest.mark.parametrize('kind', FINAL_KINDS)
def test_a_run_again_after_a_kill_finishes_over_a_failure_no_run_again_fixes(job, tmp_path, capsys, monkeypatch, kind):
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	rel, reason, copied = a_final_failure(kind, job, monkeypatch)
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and re.fullmatch(f'FAILED {rel}: ' + reason, failed[0])
	# everything copied again (all that can be copied: a chain, a link or a folder that cannot be made are not), the one
	# entry named, the record cleared and the restore finished: nothing left to run again
	assert sorted(os.path.basename(source) for source in made) == copied and whole(target)
	assert 'keeping' not in stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert 'run the same restore again' not in stdout + err


@pytest.mark.unit
@pytest.mark.parametrize('kind', STOPPED_KINDS)
def test_a_run_again_after_a_kill_over_such_a_failure_that_stops_in_its_hand_over_is_finished_by_accept(job, tmp_path, capsys, monkeypatch, kind):
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	a_final_failure(kind, job, monkeypatch)
	restore_folder_meta = rv.restore_folder_meta

	def stopping(*args, **kwargs):
		rv.RESTORE_STOP.set()
		return restore_folder_meta(*args, **kwargs)
	with monkeypatch.context() as stopped:
		stopped.setattr(rv, 'restore_folder_meta', stopping)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'finish it by running the same restore again with --accept' in err
	# its sync cleared the record before it handed anything over, so --accept is not refused
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and whole(target)


# a name no UTF-16 filesystem (NTFS) can store: the target refuses it with EINVAL (ntfs3) or EILSEQ (ntfs-3g), at the step of its copy into
# place, or at the mkdir of its folder, whatever is tried again (run in the test VM for a create in the vault on both drivers, 2026-12-08 and
# 2026-12-09; a copy's step into place and a folder's mkdir in a restore onto an NTFS target are reasoned from those creates, not run: the refusals here are stand-ins)
UNSTORED_NAME = os.fsdecode(b'caf\xe9')


def refusing_the_name(monkeypatch, code):
	'''A target that refuses UNSTORED_NAME at the step of a copy into place and at a folder's mkdir, with code; the paths it was refused, in the list returned.'''
	refused = []
	place_new_entry, make_restore_folder = rv.place_new_entry, rv.make_restore_folder

	def check(path):
		if os.fsencode(UNSTORED_NAME) in os.fsencode(path).split(b'/'):
			refused.append(path)
			raise OSError(code, os.strerror(code), path)

	def placing(temp_path, dest_path, *rest):
		check(dest_path)
		return place_new_entry(temp_path, dest_path, *rest)

	def making(dest):
		check(dest)
		return make_restore_folder(dest)
	monkeypatch.setattr(rv, 'place_new_entry', placing)
	monkeypatch.setattr(rv, 'make_restore_folder', making)
	return refused


@pytest.mark.unit
@pytest.mark.parametrize('code', [errno.EINVAL, errno.EILSEQ], ids=['EINVAL', 'EILSEQ'])
@pytest.mark.parametrize('what', ['a_file', 'a_folder'])
def test_a_name_the_target_cannot_store_is_a_failure_no_run_again_fixes(job, tmp_path, capsys, monkeypatch, code, what):
	# FAILS on cefbb25: RestoreReport.fail() counted only ENAMETOOLONG final, so the rename of a file's copy into place or the mkdir of a
	# folder, refused with EINVAL or EILSEQ for a name whose bytes are not UTF-8 (NTFS keeps names in UTF-16), was a failure a run again
	# may fix: the folder restore kept its marker and its private target (0700) and its last line said to run the same restore again,
	# which fails the same, and only --accept ended it. Here the restore finishes without the entry as for a path refused as too long: the
	# rest restored, the folders handed over, the marker gone, and no run again offered
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', **({f'proj/{UNSTORED_NAME}': 'n'} if what == 'a_file' else {f'proj/{UNSTORED_NAME}/x': 'x'})})
	run_backup(job)
	write_rule(job)
	refused = refusing_the_name(monkeypatch, code)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	result, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert refused and result == rv.EXIT_COMMAND_FAILED, stdout + err
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 1 and rv.shown(UNSTORED_NAME) in failed[0], failed
	assert 'run the same restore again' not in stdout + err and '--accept' not in stdout + err
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and stat.S_IMODE(os.lstat(target).st_mode) != 0o700
	assert os.path.isfile(os.path.join(target, 'a.txt')) and os.path.isfile(os.path.join(target, 'sub', 'b.txt'))
	assert not os.path.lexists(os.path.join(target, UNSTORED_NAME))


@pytest.mark.unit
def test_einval_is_final_only_at_a_name_the_target_cannot_store():
	# FAILS on cefbb25 at its last two counts (EILSEQ at a name that is not UTF-8 was not final there). The errno alone is no sign of a name
	# the target cannot store (name_unstored()): EINVAL at a name of valid UTF-8 of no class Windows reserves, or EIO at one that is not
	# UTF-8, stay failures a run again may fix, as before; EILSEQ at a name that is not UTF-8, ENAMETOOLONG at any name and EINVAL at a name
	# of such a class, a backslash's among them, are final
	report = rv.RestoreReport()
	report.fail('proj/plain.txt', 'x', error=OSError(errno.EINVAL, os.strerror(errno.EINVAL)))
	report.fail(f'proj/{UNSTORED_NAME}', 'x', error=OSError(errno.EIO, os.strerror(errno.EIO)))
	assert (report.failed, report.final) == (2, 0)
	report.fail(f'proj/{UNSTORED_NAME}', 'x', error=OSError(errno.EILSEQ, os.strerror(errno.EILSEQ)))
	report.fail('proj/plain.txt', 'x', error=OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG)))
	assert (report.failed, report.final) == (4, 2)
	# a name Windows reserves, as a share answers for a backslash
	report.fail('proj/d\\e/f', 'x', error=OSError(errno.EINVAL, os.strerror(errno.EINVAL)))
	assert (report.failed, report.final) == (5, 3)


# the problem a stand-in vault_pool_warning() warned of, which the restore's lines name
VAULT_PROBLEM = 'disk /mnt/disk2 of pool /mnt/pool is not mounted'


@pytest.mark.unit
def test_a_recopy_of_a_vault_missing_a_disk_keeps_its_recopy_and_the_target_private(job, tmp_path, capsys, monkeypatch):
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	# a leftover of the killed run, whose bytes were lost
	nul_out(os.path.join(target, 'a.txt'))
	iter_version_entries = rv.iter_version_entries

	def without_a_txt(*args, **kwargs):
		# a disk of the vault's pool is missing: its entries are not in the walk
		for entry_rel, walked in iter_version_entries(*args, **kwargs):
			if entry_rel != 'proj/a.txt':
				yield entry_rel, walked
	handed = []
	hand_over_folders = rv.hand_over_folders
	with monkeypatch.context() as incomplete:
		incomplete.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: VAULT_PROBLEM)
		incomplete.setattr(rv, 'iter_version_entries', without_a_txt)
		incomplete.setattr(rv, 'hand_over_folders', lambda *args, **kwargs: handed.append(args) or hand_over_folders(*args, **kwargs))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	# not everything was copied again: the recopy stays, nothing is handed over, and the NUL file is not taken as done
	assert code == rv.EXIT_COMMAND_FAILED and handed == []
	assert marker_of(target).get('recopy') == 'cut' and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert not whole(target)
	assert stdout.splitlines()[-1] == f'What {target} holds is not known to be on disk, and the vault may be incomplete: {VAULT_PROBLEM}. So entries this run did not meet may be missing: run the same restore again once that is fixed, which copies everything again. {rv.unfinished_note(target)}. {rv.held_way_out(target, True, 0)}'
	assert 'If that keeps failing' not in stdout
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert code == rv.EXIT_USAGE and 'no sync of what it holds is known to have succeeded' in err
	# once the vault's disks are all there, the run again copies everything again and finishes
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_first_restore_of_a_vault_missing_a_disk_is_held_for_it(job, tmp_path, capsys, monkeypatch):
	# the walk may not have met the entries whose only copy is on the missing disk, and a target handed over would be refused to a run
	# again (it exists): the marker stays, saying its copies are synced, the target private, and the summary names the problem. The
	# run again once the vault is whole goes on from there and finishes
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as incomplete:
		incomplete.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: VAULT_PROBLEM)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'FAILED' not in stdout
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target) and whole(target)
	assert stdout.splitlines()[-1] == f'The vault may be incomplete: {VAULT_PROBLEM}. So entries this run did not meet may be missing: run the same restore again once that is fixed, which goes on from here, or again with --accept to keep the result as it is. {rv.unfinished_note(target)}. {rv.held_way_out(target, True, 0)}'
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def way_out(target, made):
	fresh = f'move {target} aside and restore it fresh' if made else 'restore into a new folder instead'
	return f'If that keeps failing, fix the cause and run it again, or {fresh}.'


@pytest.mark.unit
@pytest.mark.parametrize('reason', ['cut', 'sync failed'])
def test_a_recopy_that_keeps_failing_names_the_way_out_for_a_target_a_restore_made(job, tmp_path, capsys, monkeypatch, reason):
	if reason == 'cut':
		target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	else:
		target = a_failed_sync_then_a_nul_file(job, tmp_path, capsys, monkeypatch)
	assert marker_of(target)['made'] is True
	# --accept is refused, and says what to do about a run again that cannot finish
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert err.endswith(f'run the same restore again without --accept, which copies everything again. {way_out(target, True)}\n')
	# the run again fails a copy, and its summary says so too; the marker still says the restore made the target
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('b.txt') else copy_command(source, dest))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert stdout.splitlines()[-1] == f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again. {way_out(target, True)} {rv.unfinished_note(target)}'
	assert marker_of(target)['made'] is True and marker_of(target).get('recopy') == reason


def a_whole_job_root_killed_at_its_sync(job, tmp_path, capsys, monkeypatch):
	'''A restore in place of the whole job into its empty monitored path, which no restore made, killed before its sync: the root.'''
	backed_up(job)
	# a replaced disk: its root empty
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor, 0o755)
	with monkeypatch.context() as killing:
		killing.setattr(rv, 'sync_restore', lambda *args, **kwargs: (_ for _ in ()).throw(Killed()))
		with pytest.raises(Killed):
			restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert 'made' not in marker_of(job.monitor)
	return job.monitor


@pytest.mark.unit
def test_a_recopy_that_keeps_failing_never_says_to_remove_a_target_no_restore_made(job, tmp_path, capsys, monkeypatch):
	root = a_whole_job_root_killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, root, '--in-place', '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert err.endswith(f'run the same restore again without --accept, which copies everything again. {way_out(root, False)}\n') and 'remove' not in err
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('b.txt') else copy_command(source, dest))
	code, stdout, err = restore(tmp_path, capsys, root, '--in-place', '--version', '0', '--yes')
	assert code == rv.EXIT_COMMAND_FAILED
	assert stdout.splitlines()[-1] == f'What {root} holds is not known to be on disk: run the same restore again, which copies everything again. {way_out(root, False)} {rv.unfinished_note(root)}'
	assert 'remove' not in stdout and 'made' not in marker_of(root)


@pytest.mark.unit
def test_a_marker_without_made_never_says_to_remove_the_target(job, tmp_path, capsys, monkeypatch):
	# a marker of 0.55.1 (or one made by hand) says nothing of who made the target
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	written = {key: value for key, value in marker_of(target).items() if key != 'made'}
	with open(marker, 'w', encoding='utf-8') as f:
		json.dump(written, f)
	assert 'made' not in rv.read_restore_marker(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert code == rv.EXIT_USAGE and err.endswith(f'{way_out(target, False)}\n')


def recopy_summary(target, made=True, missing=False):
	line = f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again. {way_out(target, made)}'
	if missing:
		line += f' The vault may be incomplete: {VAULT_PROBLEM}. So entries this run did not meet may be missing: run it again once that is fixed.'
	return f'{line} {rv.unfinished_note(target)}'


@pytest.mark.unit
@pytest.mark.parametrize('first', [False, True], ids=['recopy', 'first_run'])
def test_a_failed_sync_on_a_vault_missing_a_disk_keeps_its_own_line_and_the_way_out(job, tmp_path, capsys, monkeypatch, first):
	if first:
		backed_up(job)
		out = destination(tmp_path)
		target = os.path.join(out, 'proj')
	else:
		target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
		out = os.path.dirname(target)
	with monkeypatch.context() as incomplete:
		incomplete.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: VAULT_PROBLEM)
		record(incomplete, fail=write_error)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and marker_of(target).get('recopy') == 'sync failed'
	# not the line of a recopy kept for the missing disk: the sync is what failed, and the missing disk stands beside it
	assert stdout.splitlines()[-1] == recopy_summary(target, missing=True)


@pytest.mark.unit
def test_a_stopped_recopy_on_a_vault_missing_a_disk_keeps_its_own_line(job, tmp_path, capsys, monkeypatch):
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	copy_command = rv.copy_command

	def stopping(source, dest):
		rv.RESTORE_STOP.set()
		return copy_command(source, dest)
	with monkeypatch.context() as stopped:
		stopped.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: VAULT_PROBLEM)
		stopped.setattr(rv, 'copy_command', stopping)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	assert err == recopy_line(target) + '\n'


@pytest.mark.privileged
@needs_mergerfs
@needs_mount
def test_a_restore_onto_a_real_mount_of_its_own_on_a_branch_is_synced_through_it(job, tmp_path, capsys, monkeypatch):
	# F2's test 6, the restore's case (the test VM): test_a_restore_onto_a_nested_mount_of_a_branch_reports_its_write_error with a
	# real tmpfs mounted on a branch of a real mergerfs pool, at the restore's folder out (proj, the restore's own folder, must
	# not be there before it). The restore opens its handle at the nearest existing parent of its folder's place on that branch, on
	# the tmpfs, and syncs through it. On 0.55.4 its handles were the branch roots', on the branches' f2fs, and the tmpfs was never synced
	backed_up(job)
	with real_pool() as root:
		pool = os.path.join(root, 'vault')
		branches = rv.read_pool_branches(pool)
		for branch in branches:
			os.makedirs(os.path.join(branch, 'out'), exist_ok=True)
		with ScratchTmpfs(os.path.join(branches[0], 'out')) as own:
			synced = []
			monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(os.fstat(fd).st_dev))
			code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.join(pool, 'out'), '--version', '0')
			assert (code, err) == (0, ''), stdout
			assert os.stat(own.folder).st_dev in synced
			for rel in FILES:
				with open(os.path.join(pool, 'out', rel), 'rb') as f, open(os.path.join(job.monitor, rel), 'rb') as g:
					assert f.read() == g.read(), rel


@pytest.mark.privileged
@needs_mount
def test_a_restore_onto_a_tmpfs_lazily_unmounted_fails(job, tmp_path, capsys, monkeypatch):
	# D6, the test VM: test_a_restore_whose_folder_changes_filesystem_fails with a real tmpfs at the restore's destination, out, lazily
	# unmounted (umount -l) at the restore's first copy, as a disk taken away under a running restore: out then reads as the folder it
	# was mounted on, and what the restore writes after it lands on the basetemp's filesystem, which no handle of its own is of. The
	# restore fails with the filesystem line. Main says done
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	# the folder the tmpfs is mounted on holds the folders the restore makes, as one a disk was mounted over can, so the copies after
	# the unmount land there unhindered
	os.makedirs(os.path.join(target, 'sub'))
	with ScratchTmpfs(out) as own:
		ran = at_the_first_copy(monkeypatch, own.unmount)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]


# ---- spec 6 (round 0.55.7): once a batch of a folder restore's copies is made, and from round 0.56.4 before it is put in place, it looks at its
# folder's filesystem and, on a pool, reads the pool's list (restore_look()); a folder on another filesystem than the claim's, or a list that cannot
# be read, or a disk that came since, stops it there. --accept, and a hand-over, look the same way (from round 0.56.4 the
# pool's list too) once per that many folders. RESTORE_COPY_BATCH is 1 in these tests, so each copy is a batch of its own, with a look before it is put in place

MORE = {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b', **{f'proj/more/f{n}.txt': f'f{n}' for n in range(4)}}


def backed_up_more(job):
	'''A version of proj with six files, in three folders.'''
	seed_monitor(job, MORE)
	run_backup(job)
	write_rule(job)


def at_the_copy(monkeypatch, number, then):
	'''then() runs once, as the restore's copy number (from 1) starts: the source of each copy started, in the list returned.'''
	made = []
	copy_command = rv.copy_command

	def copying(source, dest):
		made.append(source)
		if len(made) == number:
			then()
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	return made


def stopping_at_the_walk(monkeypatch, then):
	'''then() runs once, as the restore begins its walk of the version (its claim made): the list returned holds True once it ran.'''
	ran = []
	iter_version_entries = rv.iter_version_entries

	def walking(*args, **kwargs):
		if not ran:
			ran.append(True)
			then()
		return iter_version_entries(*args, **kwargs)
	monkeypatch.setattr(rv, 'iter_version_entries', walking)
	return ran


def cleared_folders(monkeypatch):
	'''The folders whose partial files a run looks for (remove_stale_partials()), in the list returned.'''
	cleared = []
	remove_stale_partials = rv.remove_stale_partials
	monkeypatch.setattr(rv, 'remove_stale_partials', lambda folder, *rest: cleared.append(folder) or remove_stale_partials(folder, *rest))
	return cleared


def unlisted_line(pool, error):
	return f'FAILED proj: the disks of pool {pool} could not be listed while the restore ran: {error}'


@pytest.mark.unit
def test_a_restore_whose_folder_moves_stops_at_the_next_look(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem):
	# fails on 1849cb8 (copies on to the end of its walk, six copies, and fails at its sync): another filesystem is mounted over the
	# restore's folder as its second copy starts, after the first batch's look. The look after the second batch finds the folder there
	# and stops the restore: no copy starts after it, the claim's handle is synced all the same, the moved line is said once, and nothing
	# is written by the folder's path onto the other filesystem
	backed_up_more(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	made = at_the_copy(monkeypatch, 2, mounted_over(target, other_filesystem))
	backup_syncs = len(errseq.synced())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED, stdout
	assert len(made) == 2, made
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert errseq.synced()[backup_syncs:] == [(target + '.under', 0)]
	assert moved_recopy_line(target) in stdout
	assert marker_bytes(other_filesystem) == marker_bytes(target + '.under') and marker_of(target + '.under').get('unsynced') is True


@pytest.mark.unit
@pytest.mark.parametrize('then', ['taken_out', 'taken_out_and_unmounted', 'unmounted_while_listed'])
def test_a_disk_that_joins_the_pool_after_a_look_and_leaves_before_the_sync_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, then):
	# fails on 1849cb8 (says done): a disk joins the pool (a branch added through the control file) as the restore's second copy starts,
	# after the first batch's look, with the restore's folder on it, as mergerfs puts it there with a copy; the look after that batch
	# lists it. As the sync begins it is taken out of the pool's list again, or its disk is unmounted lazily (the pool still lists its
	# empty mount point), or both: the claim never listed it and the sync's listing no longer shows it there, so 1849cb8 saw it nowhere. From round
	# 0.56.4 the look stops the restore before the copy goes in place, so no file is on that disk: the sync has nothing to ask of it, and no failed
	# sync is recorded (fails on a draft of round 0.56.4, which said a second line and recorded one)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	pool = str(tmp_path / 'pool')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	joined = []
	made = at_the_copy(monkeypatch, 2, lambda: joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem)))

	def leaving():
		disk, branch = joined[0]
		if then != 'unmounted_while_listed':
			fake_pool.leave(pool, branch)
		if then != 'taken_out':
			unmounted_lazily(disk, branch, False)()
	ran = syncing_once_then(monkeypatch, leaving)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	(_, branch), = joined
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(branch)]
	assert 'recopy' not in marker_of(target)


@pytest.mark.unit
def test_a_pool_whose_disks_cannot_be_listed_at_a_look_stops_the_restore_and_a_run_again_goes_on(job, tmp_path, capsys, monkeypatch, fake_pool):
	# fails on 1849cb8 (says done): the pool's control file cannot be read (EIO) at the look after the second copy, and can again by the
	# sync: the restore stops there with its line, a failure a run again fixes, no copy starts after it, and its marker, synced, is
	# written by the folder's path, as the folder is where it was. The summary says it stopped before it finished, with no --accept to
	# keep the result as it is, as that would hand over a part of the tree as the whole (fails on b041372: it offered one, as for a
	# failed entry). The run again lists the pool at its own claim, keeps the first copy, makes the second again (not put in place from round 0.56.4), and finishes
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	pool = os.path.realpath(str(tmp_path / 'pool'))
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	made = at_the_copy(monkeypatch, 2, lambda: fake_pool.unreadable(pool, errno.EIO))
	ran = syncing_once_then(monkeypatch, lambda: fake_pool.unreadable_pools.pop(pool))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert len(made) == 2 and 'Traceback' not in stdout + err
	error = OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(pool, '.mergerfs'))
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unlisted_line(pool, error)]
	assert err == unlisted_line(pool, error) + '\n'
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
	assert stdout.splitlines()[-1] == f'The restore stopped before it finished: run the same restore again to go on. {rv.unfinished_note(target)}'
	assert '--accept' not in stdout
	again = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert again == made[1:2]
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('batch', [1, rv.RESTORE_COPY_BATCH], ids=['batch_of_1', 'batch_as_shipped'])
def test_accept_on_a_folder_that_moved_ends_at_its_first_look(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem, batch):
	# fails on 1849cb8 (looks for partial files to remove in each folder on the filesystem now at the folder's path, then fails at its
	# sync): another filesystem is mounted over the restore's folder as --accept begins its walk, its claim made. Its first look, before
	# the target's own partial files are looked for, finds the folder there: it ends at that look, with the moved line, and writes
	# nothing by the folder's path. batch_as_shipped (RESTORE_COPY_BATCH as it is, 1,000) fails on b041372 too: its first look came at
	# the 1,000th folder, so a target with fewer had none before its writes
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	with open(os.path.join(target, rv.RESTORE_MARKER_NAME), 'rb') as f:
		before = f.read()
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', batch)
	cleared = cleared_folders(monkeypatch)
	ran = stopping_at_the_walk(monkeypatch, mounted_over(target, other_filesystem))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert cleared == []
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert stdout.splitlines()[0].startswith(f'Did not keep {target} as it is')
	assert marker_bytes(target + '.under') == before and marker_bytes(other_filesystem) == before


@pytest.mark.unit
@pytest.mark.parametrize('batch', [1, rv.RESTORE_COPY_BATCH], ids=['batch_of_1', 'batch_as_shipped'])
def test_accept_whose_folder_moves_in_its_hand_over_stops_at_the_next_look(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem, batch):
	# fails on 1849cb8 (hands every folder over through the folder's path, the target last, removing the marker the filesystem now
	# there holds): another filesystem is mounted over the restore's folder as its first folder (sub) is handed over. The look before
	# the next one (the target) finds the folder there, and the hand-over stops: the target and its marker are as they were, on both
	# filesystems, the summary says so, and a later --accept, the folder its filesystem's again, finishes it. batch_of_1 (pin: passes
	# on 7dccd61 too). batch_as_shipped (fails on 7dccd61, which looked only once per 1,000 folders: the target handed over and the
	# marker removed there; from Task 15's fix round 4, R33): the hand-over looks just before the target's own step, whatever the count
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', batch)
	handed = []
	restore_folder_meta = rv.restore_folder_meta

	def handing(source, dest, *args, **kwargs):
		handed.append(dest)
		if len(handed) == 1:
			mounted_over(target, other_filesystem)()
		return restore_folder_meta(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv, 'restore_folder_meta', handing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert handed == [os.path.join(target, 'sub')]
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert os.path.lexists(os.path.join(other_filesystem, rv.RESTORE_MARKER_NAME))
	assert os.path.lexists(os.path.join(target + '.under', rv.RESTORE_MARKER_NAME))
	lines = stdout.splitlines()
	assert lines[0] == f'Did not finish keeping {target} as it is, restored from V0: gave 1 folders their own metadata, copied nothing'
	assert lines[-1] == f'Once {target} is on its own filesystem again, run the same restore again with --accept to finish it. {rv.unfinished_note(target)}'
	# the mount over it undone
	os.unlink(target)
	os.rename(target + '.under', target)
	monkeypatch.setattr(rv, 'restore_folder_meta', restore_folder_meta)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	assert stdout.splitlines()[0].startswith(f'Kept {target} as it is')
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def at_the_hand_over(monkeypatch, then):
	'''then() runs once, as a hand-over of the folders starts (hand_over_folders()): the list returned holds True once it ran.'''
	ran = []
	hand_over_folders = rv.hand_over_folders

	def handing(*args, **kwargs):
		if not ran:
			ran.append(True)
			then()
		return hand_over_folders(*args, **kwargs)
	monkeypatch.setattr(rv, 'hand_over_folders', handing)
	return ran


def handed_folders(monkeypatch, then=None):
	'''The folders given their metadata (restore_folder_meta()), in the list returned; then(), when given, runs as the first is.'''
	handed = []
	restore_folder_meta = rv.restore_folder_meta

	def handing(source, dest, *args, **kwargs):
		handed.append(dest)
		if then is not None and len(handed) == 1:
			then()
		return restore_folder_meta(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv, 'restore_folder_meta', handing)
	return handed


@pytest.mark.unit
def test_accept_whose_folder_moves_as_its_hand_over_starts_stops_before_its_first_folder(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem):
	# fails on b041372 (its walk and its hand-over counted folders together, the first look at the 1,000th: it hands both folders over
	# by the folder's path, on the other filesystem, and removes the marker there): another filesystem is mounted over the restore's
	# folder right after --accept's sync, as its hand-over starts. The hand-over counts its own folders and looks before the first:
	# nothing is handed over, and the marker stays as it was on both filesystems
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	before = marker_bytes(target)
	ran = at_the_hand_over(monkeypatch, mounted_over(target, other_filesystem))
	handed = handed_folders(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert handed == []
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert stdout.splitlines()[0].startswith(f'Did not keep {target} as it is')
	assert marker_bytes(target + '.under') == before and marker_bytes(other_filesystem) == before
	# and says how to finish it once the folder is back (from Task 15's fix round 3: 9794879 gave no such line)
	assert stdout.splitlines()[-1] == f'Once {target} is on its own filesystem again, run the same restore again with --accept to finish it. {rv.unfinished_note(target)}'


@pytest.mark.unit
@pytest.mark.parametrize('when', ['as_it_starts', 'among_its_folders', 'before_the_target'])
def test_a_restore_whose_folder_moves_in_its_hand_over_stops_at_the_next_look(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem, when):
	# fails on b041372 (its hand-over had no look: it hands every folder over by the folder's path, on the other filesystem, the target
	# last, removes the marker there, and fails only at its sync after). Beyond spec 6, a folder restore's hand-over looks as --accept's
	# does, before its first folder, every RESTORE_COPY_BATCH-th after, and again just before the target's own step (from Task 15's fix
	# round 4). Another filesystem is mounted over the restore's folder right
	# after its sync, as the hand-over starts (its first look stops it: nothing is handed over), or with a batch of 1 as its first folder
	# (sub) is handed over (the look before the next one, the target, stops it). The target and the marker its sync wrote stay as they
	# were, on both filesystems, and a later --accept, the folder its filesystem's again, finishes it. before_the_target (fails on
	# 7dccd61: the target's metadata is written and its marker removed by its path, on the other filesystem; from Task 15's fix round 4,
	# R33) is the same move with the batch as shipped, 1,000 folders a look: the hand-over looks again just before the target's own step
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	restore_folder_meta = rv.restore_folder_meta
	if when == 'as_it_starts':
		ran = at_the_hand_over(monkeypatch, mounted_over(target, other_filesystem))
		handed = handed_folders(monkeypatch)
	else:
		if when == 'among_its_folders':
			monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		ran = handed = handed_folders(monkeypatch, mounted_over(target, other_filesystem))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert handed == ([] if when == 'as_it_starts' else [os.path.join(target, 'sub')])
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert marker_bytes(other_filesystem) == marker_bytes(target + '.under')
	assert 'unsynced' not in marker_of(target + '.under') and 'recopy' not in marker_of(target + '.under')
	# the summary says how to finish it once the folder is back, stopped at the first look too (from Task 15's fix round 3: 9794879 gave
	# as_it_starts no such line)
	assert stdout.splitlines()[-1] == f'Once {target} is on its own filesystem again, run the same restore again with --accept to finish it. {rv.unfinished_note(target)}'
	# the mount over it undone
	os.unlink(target)
	os.rename(target + '.under', target)
	monkeypatch.setattr(rv, 'restore_folder_meta', restore_folder_meta)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	assert stdout.splitlines()[0].startswith(f'Kept {target} as it is')
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_restore_whose_folder_a_look_found_moved_fails_its_sync_though_it_is_back(job, tmp_path, capsys, monkeypatch, errseq, other_filesystem):
	# Task 15's Calls to confirm 4, report.moved kept: it passed on b041372, fails on e456ade by the moved line's wording, as the other
	# wording tests do, and on 9794879 by the summary's recopy line alone (its "once ... on its own filesystem again"). Another
	# filesystem is mounted over the restore's folder as its second copy starts, the look after that batch finds it there and stops the
	# restore, and the mount is undone as the sync begins: the folder is on the claim's filesystem again, but the copy made meanwhile landed on the other one. The
	# sync fails all the same: the marker the claim wrote stays, saying its copies are not known to be on disk, and nothing is handed over
	backed_up_more(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	made = at_the_copy(monkeypatch, 2, mounted_over(target, other_filesystem))
	undone = []
	sync_restore = rv.sync_restore

	def syncing(*args, **kwargs):
		if not undone:
			undone.append(True)
			os.unlink(target)
			os.rename(target + '.under', target)
		return sync_restore(*args, **kwargs)
	monkeypatch.setattr(rv, 'sync_restore', syncing)
	handing = at_the_hand_over(monkeypatch, lambda: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert undone and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert handing == []
	assert marker_of(target).get('unsynced') is True
	assert moved_recopy_line(target) in stdout


@pytest.mark.unit
@pytest.mark.parametrize('then', ['unmounted_with_the_folder_under_it', 'still_there'])
def test_a_disk_that_stopped_the_restore_is_asked_nothing_by_the_sync(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, then):
	# fails on b041372: [unmounted_with_the_folder_under_it] says done, [still_there] says another line. A disk joins the pool as the restore's
	# second copy starts, with the restore's folder on it, and the look after that batch lists it. As the sync begins its disk is
	# unmounted lazily while the pool still lists it, and the pool made the folder under its bare mount point, on the filesystem branch
	# one is on: b041372 passed it over as synced by branch one's handle, and what was copied onto the disk is out of the pool's view.
	# From round 0.56.4 the look stops the restore before that copy goes in place, so nothing is on the disk that the restore needs: one line
	# says that it joined, and no failed sync is recorded, in both (fails on a draft of round 0.56.4, which recorded one, and in the first said a second line)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	joined = []
	made = at_the_copy(monkeypatch, 2, lambda: joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem)))
	# what the mount point shows once its disk is out: the folders the pool's create policy made there, on branch one's filesystem
	under = str(tmp_path / 'under')
	os.makedirs(os.path.join(under, 'new', 'out', 'proj'))

	def unmounting():
		if then != 'still_there':
			unmounted_lazily(joined[0][0], joined[0][1], False, under)()
	ran = syncing_once_then(monkeypatch, unmounting)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	(_, branch), = joined
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(branch)]
	# the first copy, and nothing of the batch the look stopped
	assert 'recopy' not in marker_of(target) and len(files_of(target).keys() - {rv.RESTORE_MARKER_NAME}) == 1


@pytest.mark.unit
@pytest.mark.parametrize('then', ['with_the_folder_under_it', 'without_the_folder', 'taken_out'])
def test_a_branch_whose_disk_was_unmounted_lazily_onto_another_branchs_filesystem_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, then):
	# fails on e456ade (says done): branch two's disk held the restore's folder at the claim, and then it was
	# unmounted lazily, its bare mount point a folder of the filesystem branch one is on (a pool with a branch on the root filesystem,
	# its disks mounted under /mnt). While the pool still lists it, the folder the pool made under the bare mount point, or the mount
	# point without it, is on a filesystem a handle is of, which e456ade took for synced by that handle; taken out of the pool too, its
	# left look the same. Each place of the claim's is judged by the filesystem the claim found there: it fails as unmounted, or as left,
	# named by its branch
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	os.makedirs(os.path.join(branches['two'], 'out', 'proj'))
	# the bare mount point, a folder of branch one's filesystem, the basetemp's, with what the pool's create policy made under it
	under = str(tmp_path / 'under')
	os.makedirs(os.path.join(under, 'out', 'proj') if then == 'with_the_folder_under_it' else under)

	def unmounting():
		if then == 'taken_out':
			fake_pool.leave(str(tmp_path / 'pool'), branches['two'])
		unmounted_lazily(os.path.dirname(branches['two']), branches['two'], True, under)()
	ran = at_the_first_copy(monkeypatch, unmounting)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [left_line(branches['two']) if then == 'taken_out' else unmounted_line(branches['two'])]
	assert marker_of(target).get('recopy') == 'sync failed'


def failing_once(monkeypatch, name, path):
	'''The next call of rv.<name> on path or below it fails with EIO once the list returned is given an entry; the calls after answer again.'''
	failing, real = [], getattr(rv, name)

	def call(where):
		if failing and isinstance(where, str) and (where + '/').startswith(path + '/'):
			failing.clear()
			raise OSError(errno.EIO, os.strerror(errno.EIO), where)
		return real(where)
	monkeypatch.setattr(rv, name, call)
	return failing


def folder_modes(top):
	return {os.path.relpath(at, top): stat.S_IMODE(os.lstat(at).st_mode) for at, _, _ in os.walk(top)}


@pytest.mark.unit
@pytest.mark.parametrize('how', ['the_list_cannot_be_read', 'a_disk_refuses_its_look'])
def test_accept_whose_walk_a_look_stops_hands_nothing_over_and_accept_again_keeps_it_whole(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, how):
	# fails on a draft of round 0.56.4 (Kept ..., the target alone given its mode, its marker gone, so no run could finish the others): the pool's list, or a disk's
	# place, cannot be read at the first look of --accept's walk and can be right after, so the sync after the stop has nothing against it. A walk a look
	# stopped hands nothing over: the marker and every folder stay as they were, and --accept again gives each folder its own
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = unfinished(job, tmp_path, capsys, monkeypatch, out=out)
	pool, marker, modes = os.path.dirname(out), marker_bytes(target), folder_modes(target)
	held = os.path.join(branches['two'], 'out', 'proj')
	if how == 'the_list_cannot_be_read':
		failing, line = failing_once(monkeypatch, 'read_pool_branches', pool), unlisted_line(pool, OSError(errno.EIO, os.strerror(errno.EIO), pool))
	else:
		failing = failing_once(monkeypatch, 'place_identity', branches['two'])
		line = f'FAILED proj: it cannot be told whether {held} is on the disk {branches["two"]}: {OSError(errno.EIO, os.strerror(errno.EIO), held)}'
	ran = stopping_at_the_walk(monkeypatch, lambda: failing.append(True))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert ran and not failing and code == rv.EXIT_COMMAND_FAILED, stdout
	assert stdout.splitlines()[0].startswith(f'Did not keep {target} as it is, ') and [said for said in stdout.splitlines() if said.startswith('FAILED')] == [line], stdout
	assert (marker_bytes(target), folder_modes(target)) == (marker, modes)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, ''), stdout
	assert folder_modes(target) == folder_modes(f'{job.monitor}/proj') != modes and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_disk_gone_in_accepts_walk_is_recorded_and_accept_is_refused_from_then_on(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin: passes on a draft of round 0.56.4. A disk of the pool's that the claim found is unmounted at --accept's walk: the look ends the walk, and the sync after it is made all the same, which
	# records that what is there is not known to be on disk. A mutant that returns at the look's stop records nothing, and --accept again would hand over a folder whose files
	# are on that disk; now it is refused, also once the disk is back
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target, two, bare = unfinished(job, tmp_path, capsys, monkeypatch, out=out), branches['two'], str(tmp_path / 'bare')
	os.mkdir(bare)
	look, looks = rv.restore_look, []

	def looking(*args):
		looks.append(True)
		if len(looks) == 2:
			unmounted_lazily(os.path.dirname(two), two, True, bare)()
		return look(*args)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		patched.setattr(rv, 'restore_look', looking)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert len(looks) == 2 and code == rv.EXIT_COMMAND_FAILED and stdout.startswith('Did not keep '), stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(two)]
	assert marker_of(target).get('recopy') == 'sync failed'
	os.unlink(two)
	os.rename(two + '.gone', two)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'a sync of what it holds failed' in err, (code, stdout, err)


@pytest.mark.unit
@pytest.mark.parametrize('when', ['before_the_first_folder', 'among_the_folders'])
def test_a_pool_whose_disks_cannot_be_listed_at_a_look_of_the_hand_over_stops_it_and_accept_finishes_it(job, tmp_path, capsys, monkeypatch, fake_pool, when):
	# fails on a draft of round 0.56.4, whose hand-over read no list, so the sync after it met the failure with every folder handed over: the pool's list cannot be read once, as
	# a restore gives its folders their owners. The look
	# stops it there and says so, the marker stays, and the way on it prints, followed, ends with each folder given its own
	backed_up_more(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	target, pool = os.path.join(out, 'proj'), os.path.dirname(out)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	failing = failing_once(monkeypatch, 'read_pool_branches', pool)
	ran = (at_the_hand_over if when == 'before_the_first_folder' else handed_folders)(monkeypatch, lambda: failing.append(True))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and not failing and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unlisted_line(pool, OSError(errno.EIO, os.strerror(errno.EIO), pool))]
	way = ('1 failed: run the same restore again to retry them, or again with --accept to keep the result as it is.' if when == 'before_the_first_folder' else
		f'Once what the FAILED line names is put right (a disk that joined may stay, if it holds nothing at {target}), run the same restore again with --accept to finish it.')
	assert stdout.splitlines()[-1] == f'{way} {rv.unfinished_note(target)}' and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, '') and whole_more(target), stdout
	assert folder_modes(target) == folder_modes(f'{job.monitor}/proj') and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('way', ['run_again', 'put_right', 'taken_out', 'its_folder_is_back'])
def test_a_file_whose_restore_a_look_stops_is_told_the_way_on(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, way):
	# fails on a first draft of round 0.56.4, and, but for [its_folder_is_back], on a later one, by its words: a disk joins the pool as the copy starts, or one of the pool's answers no look at the file's
	# folder from then on, or, off a pool, another filesystem is mounted over that folder. The look stops the restore, with nothing put in place, and each way that the
	# summary names, followed, ends with the file there
	backed_up(job)
	moved = way == 'its_folder_is_back'
	out, branches = (destination(tmp_path), {}) if moved else pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	broken, identity = [], rv.place_identity

	def looking(where):
		if broken and isinstance(where, str) and where.startswith(broken[0]):
			raise OSError(errno.EIO, os.strerror(errno.EIO), where)
		return identity(where)
	monkeypatch.setattr(rv, 'place_identity', looking)
	ran = at_the_first_copy(monkeypatch, mounted_over(out, other_filesystem) if moved else (lambda: a_disk_joins(fake_pool, tmp_path, other_filesystem)) if way == 'run_again' else
		lambda: broken.append(branches['two']))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED and len([line for line in stdout.splitlines() if line.startswith('FAILED')]) == 1, stdout
	again = ('once what the FAILED line names is put right, run the same restore again' if moved else
		"run the same restore again; if it stops or fails again, put right what the FAILED line names, or take that disk out of the pool's list "
		'(where the file is in place by then, move it out of the way before the next run)')
	assert stdout.splitlines()[-1] == f'Nothing was restored: {again}', stdout
	assert [name for name in os.listdir(out) if name != 'proj'] == []
	if moved:
		os.unlink(out)
		os.rename(out + '.under', out)
	elif way == 'put_right':
		broken.clear()
	elif way == 'taken_out':
		fake_pool.leave(os.path.dirname(out), branches['two'])
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	with open(os.path.join(out, 'a.txt')) as f:
		assert f.read() == 'a' * 5000


# ---- Task 15's fix round 3: a place is told by its identity, (st_dev, the unique mount id) from 6.8 (R30); a branch not there when the
# claim listed it has none; a place that cannot be looked at says so

# whether this kernel gives unique mount ids (6.8 on), read before any test patches statx: before, a place is told by its st_dev alone
UNIQUE_MOUNT_IDS = rv.statx_mount('/') is not None


def mounted_again(monkeypatch, mount):
	'''
	What runs to stand in for the disk at mount (a fake disk's mount point) unmounted lazily and mounted again at the same point, in
	what a restore reads of it: from then on statx of any path at or under mount reports another unique mount id, its st_dev the same,
	as the remount reuses the superblock a restore's handle keeps alive (or the block device names it), and statx of an fd keeps the
	mount it was opened through. It models the remount's effect on statx alone, through a stand-in for libc's statx around the real
	one: nothing is unmounted or hidden, and os.stat() sees no change.
	'''
	real = rv.LIBC_STATX
	done = []

	def statx(dirfd, path, flags, mask, buffer):
		result = real(dirfd, path, flags, mask, buffer)
		if result == 0 and done and path:
			place = os.path.realpath(os.fsdecode(path))
			if place == mount or place.startswith(mount + os.sep):
				mount_id = int.from_bytes(buffer.raw[144:152], sys.byteorder) + 1
				ctypes.memmove(ctypes.addressof(buffer) + 144, mount_id.to_bytes(8, sys.byteorder), 8)
		return result
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	return lambda: done.append(True)


@pytest.mark.unit
@pytest.mark.skipif(not UNIQUE_MOUNT_IDS, reason='needs unique mount ids (a kernel of 6.8 or later): before, a place is told by its st_dev alone')
def test_a_branch_whose_disk_was_mounted_again_at_its_place_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on 9794879 (says done): branch two's disk held the restore's folder at the claim, and as the first copy starts it is unmounted
	# lazily and mounted again at the same point, which keeps its st_dev: what the pool put in its bare mount point meanwhile is hidden
	# under it, out of the pool's view. Here only the remount's effect on statx is made (mounted_again()): every path on that disk gets
	# another unique mount id from then on, and nothing is unmounted. Each place is told by its st_dev and its mount (R30): it fails as
	# unmounted, named by its branch
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	os.makedirs(os.path.join(branches['two'], 'out', 'proj'))
	ran = at_the_first_copy(monkeypatch, mounted_again(monkeypatch, os.path.dirname(branches['two'])))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(branches['two'])]
	assert marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
@pytest.mark.parametrize('batch', [1, rv.RESTORE_COPY_BATCH], ids=['batch_of_1', 'batch_as_shipped'])
@pytest.mark.parametrize('holds', [False, True], ids=['without_the_folder', 'with_the_folder'])
def test_a_branch_not_there_at_the_claim_that_comes_on_a_handles_filesystem_stops_the_restore_and_a_run_again_finishes(job, tmp_path, capsys, monkeypatch, fake_pool, holds, batch):
	# fails on a draft of round 0.56.4 (says done): the pool lists branch two, whose folder is not there at the claim (mergerfs keeps listing a branch whose
	# folder was removed), which the restore says before it starts (warn_left_copies()). As the first copy starts the folder is made again on the
	# filesystem branch one's handle is of, with the restore's folder or without. The next look stops the restore for it as for any disk that comes
	# late, with a look after each copy or at the end alone. The sync after the stop has nothing against it, as branch one's handle syncs it (from
	# Task 15's fix round 2: 9794879 called it unmounted), and the run again begins on it too and goes on to its end
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', batch)
	os.rmdir(branches['two'])
	ran = at_the_first_copy(monkeypatch, lambda: os.makedirs(os.path.join(branches['two'], 'out', 'proj') if holds else branches['two']))
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(os.fstat(fd).st_ino))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert err == gone_line(branches['two'], os.path.dirname(out), target) + joined_line(branches['two']) + '\n' and 'WARNING' not in stdout
	# the one filesystem both are on, through branch one's handle
	assert synced == [os.lstat(branches['one']).st_ino] and 'recopy' not in marker_of(target)
	finishes(job, tmp_path, capsys, out)


@pytest.mark.unit
@pytest.mark.parametrize('then', ['still_listed', 'taken_out'])
@pytest.mark.parametrize('listed_by', ['the_claim', 'a_look'])
def test_a_branch_the_pool_lists_whose_folder_is_not_there_is_passed_over(job, tmp_path, capsys, monkeypatch, fake_pool, listed_by, then):
	# fails on 9794879 (FAILED, was unmounted, or left the pool): a pool lists a branch whose folder is not there (removed, as a missing
	# disk's empty mount point can be: real mergerfs keeps listing it), at the claim or from the look after the first batch, and still
	# at the sync or taken out of the list before it. Nothing can land on it, and the whole tree is on branch one: the restore is done,
	# as off that branch. 9794879 failed every such restore at its sync, run again or not. From round 0.56.3 a branch listed so as the restore
	# starts is said on stderr (warn_left_copies())
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	pool = str(tmp_path / 'pool')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	gone = branches['two']
	if listed_by == 'the_claim':
		os.rmdir(gone)
	else:
		fake_pool.leave(pool, gone)
		os.rmdir(gone)
		at_the_first_copy(monkeypatch, lambda: fake_pool.come_back(pool, gone))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	ran = syncing_once_then(monkeypatch, lambda: fake_pool.leave(pool, gone) if then == 'taken_out' else None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and (code, err) == (0, gone_line(gone, pool, target) if listed_by == 'the_claim' else ''), stdout
	assert (gone in fake_pool.read(pool)) == (then == 'still_listed')
	assert 'FAILED' not in stdout and 'WARNING' not in stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_branch_whose_folder_goes_during_the_restore_fails_it_and_a_run_again_finishes(job, tmp_path, capsys, monkeypatch, fake_pool):
	# the folder of branch two, there at the claim, is removed as the first copy starts (its disk unmounted and the mount point removed,
	# say; the pool keeps listing it): copies may have landed there and gone with it, so the restore fails it as unmounted (as on 9794879,
	# but for the line's words; from round 0.56.4 at the look before the copies go in place, the sync judging it the same). The run again finds no branch there at its claim, passes it over, and
	# finishes, saying from round 0.56.3 that the branch is not there (fails on 9794879: every run after failed the same)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	ran = at_the_first_copy(monkeypatch, lambda: os.rmdir(branches['two']))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(branches['two'])]
	assert marker_of(target).get('recopy') == 'sync failed'
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, gone_line(branches['two'], os.path.dirname(out), target)), stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('what', ['its_folder', 'its_branch'])
def test_a_place_that_cannot_be_looked_at_at_the_sync_fails_the_restore_saying_so(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, what):
	# fails on 9794879 (named as a disk that joined the pool, or as one unmounted): branch two held the restore's folder at the claim, and
	# from the first copy on a look at its folder there (its_folder), or at anything on the branch (its_branch: stat and statx), fails
	# with EIO, a disk failing. Whether that place is still on the disk the claim found cannot be told: the restore fails, saying so,
	# with the error of the look at the place itself. its_folder (pin: passes on 7dccd61 too). its_branch fails on 7dccd61 by the error's
	# path alone, the branch's: from Task 15's fix round 4 the place is looked at before the folder above it
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	broken = held if what == 'its_folder' else branches['two']
	failing = []

	def under(path):
		place = os.path.realpath(os.fsdecode(path))
		return failing and (place == broken or (what == 'its_branch' and place.startswith(broken + os.sep)))
	real_stat, real_statx = os.stat, rv.LIBC_STATX

	def looking(path, *args, **kwargs):
		if not isinstance(path, int) and under(path):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)

	def statx(dirfd, path, flags, mask, buffer):
		if path and what == 'its_branch' and under(path):
			ctypes.set_errno(errno.EIO)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	monkeypatch.setattr(os, 'stat', looking)
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	ran = at_the_first_copy(monkeypatch, lambda: failing.append(True))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	error = OSError(errno.EIO, os.strerror(errno.EIO), held)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [f'FAILED proj: it cannot be told whether {held} is on the disk {branches["two"]}: {error}']


@pytest.mark.unit
def test_a_restore_stopped_by_its_pool_list_whose_folder_then_moves_says_to_run_again_once_it_is_back(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# the pool's list cannot be read at the look after the first batch (the walk stops, a failure a run again may fix), and another
	# filesystem is mounted over the restore's folder as the sync after the stop runs. The claim's marker still says its copies are not
	# known to be on disk, so the summary's line is the one that says a run again copies everything again, never the walk's stop line
	# ("go on") or --accept; from Task 15's fix round 3 it says to run it once the folder is back, where that marker is, as a run now
	# would start afresh there, or be refused (fails on 9794879 by that alone)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	pool = os.path.realpath(str(tmp_path / 'pool'))
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	made = at_the_copy(monkeypatch, 1, lambda: fake_pool.unreadable(pool, errno.EIO))

	def moving():
		fake_pool.unreadable_pools.pop(pool)
		mounted_over(target, other_filesystem)()
	ran = syncing_once_then(monkeypatch, moving)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 1 and code == rv.EXIT_COMMAND_FAILED, stdout
	error = OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(pool, '.mergerfs'))
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unlisted_line(pool, error), filesystem_line(target)]
	assert stdout.splitlines()[-1] == f'{moved_recopy_line(target)}. {way_out(target, True)} {rv.unfinished_note(target)}'
	assert 'stopped before it finished' not in stdout and '--accept' not in stdout
	assert marker_of(target + '.under').get('unsynced') is True


# ---- Task 15's fix round 4: a place whose branch was not there is looked for again by each batch look (R32); the restore's
# own folder is told by its identity too (R31); a place's own look error is said as such; a
# statx that a seccomp filter blocks reads as no statx (R33's hand-over tests are among the hand-over tests above)

@pytest.mark.unit
def test_a_branch_missing_at_the_claim_whose_disk_a_look_found_there_and_that_is_gone_at_the_sync_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on 7dccd61 (says done): the pool lists branch two, whose folder is not there at the claim (a disk not mounted yet, its mount
	# point not made). As the second copy starts a disk is mounted there (a symlink to a folder on /dev/shm stands in, another
	# filesystem), with the restore's folder on it, as a copy that landed there leaves it, and the look after that batch finds it. As
	# the sync begins it is gone again (unmounted, its mount point removed): what was copied onto it is out of the pool's view. 7dccd61
	# kept the claim's "not there" for good and passed the place as holding nothing. From round 0.56.4 that look stops the restore for the disk
	# before the copy goes in place, and the sync has nothing to ask of it (fails on a draft of round 0.56.4, which said a second line and recorded a failed sync)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	gone = branches['two']
	os.rmdir(gone)
	disk = os.path.join(other_filesystem, 'two')
	os.makedirs(os.path.join(disk, 'out', 'proj'))
	made = at_the_copy(monkeypatch, 2, lambda: os.symlink(disk, gone))
	ran = syncing_once_then(monkeypatch, lambda: os.unlink(gone))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(gone)]
	assert 'recopy' not in marker_of(target) and len(files_of(target).keys() - {rv.RESTORE_MARKER_NAME}) == 1


@pytest.mark.unit
@pytest.mark.skipif(not UNIQUE_MOUNT_IDS, reason='needs unique mount ids (a kernel of 6.8 or later): before, the folder is told by its st_dev alone')
def test_a_restore_whose_folders_own_disk_was_mounted_again_at_its_place_fails(job, tmp_path, capsys, monkeypatch):
	# fails on 7dccd61 (says done): the disk holding the restore's folder, mounted at out, is unmounted lazily as the first copy starts
	# and mounted again at the same point, which keeps its st_dev (the remount reuses the superblock the restore's open folder keeps
	# alive), and what the restore wrote in between went under the bare mount point, hidden now. Here only the remount's effect on statx
	# is made (mounted_again()). The folder is told by its st_dev and its mount (R31): the look before the copies go in place (from round
	# 0.56.4) finds it reached through another mount, and the restore fails as moved, the claim's marker as it was
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	ran = at_the_first_copy(monkeypatch, mounted_again(monkeypatch, os.path.realpath(out)))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert moved_recopy_line(target) in stdout
	assert marker_of(target).get('unsynced') is True


@pytest.mark.unit
def test_a_place_on_a_mount_of_its_own_that_cannot_be_looked_at_at_the_sync_fails_the_restore_saying_so(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on 7dccd61 (FAILED, was unmounted): the restore's folder on branch two is a filesystem of its own, mounted at its place there
	# (nested_at(): a symlink to a folder on /dev/shm stands in), and from the first copy on a look at it fails with EIO, its disk
	# failing. 7dccd61 judged the place by the folder above it (nearest_existing_folder()'s isdir() passes over the error), on the
	# branch's filesystem, not the one the claim found at the place: unmounted. The place's own error is said: it cannot be told
	backed_up(job)
	# the link stands for a mount at the folder's place, which is a folder to the claim; a real link there is refused (claim_parts())
	monkeypatch.setattr(rv, 'claim_parts', lambda *args: [])
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	nested = nested_at(fake_pool, branches['two'], other_filesystem)
	held = os.path.join(branches['two'], 'out', 'proj')
	failing = []

	def broken(path):
		return failing and os.path.realpath(os.fsdecode(path)) == nested
	real_stat, real_statx = os.stat, rv.LIBC_STATX

	def looking(path, *args, **kwargs):
		if not isinstance(path, int) and broken(path):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)

	def statx(dirfd, path, flags, mask, buffer):
		if path and broken(path):
			ctypes.set_errno(errno.EIO)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	monkeypatch.setattr(os, 'stat', looking)
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	ran = at_the_first_copy(monkeypatch, lambda: failing.append(True))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	error = OSError(errno.EIO, os.strerror(errno.EIO), held)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [f'FAILED proj: it cannot be told whether {held} is on the disk {branches["two"]}: {error}']


@pytest.mark.unit
def test_a_disk_that_comes_and_answers_no_look_stops_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on a draft of round 0.56.4 (two lines on what could not be told, and a failed sync recorded): a disk joins the pool as the restore's second copy starts, with the restore's
	# folder on it, and no look at anything on it, its own folder too, is answered (EIO, a disk failing for a while). It is there, whatever it answers: the look before that
	# batch goes in place stops the restore for it, as for any disk that comes late. By the sync it answers again, and the sync asks nothing of it
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	joined = []
	failing = []
	real_stat, real_statx = os.stat, rv.LIBC_STATX

	def on_it(path):
		return failing and (os.path.realpath(os.fsdecode(path)) + os.sep).startswith(joined[0][1] + os.sep)

	def looking(path, *args, **kwargs):
		if not isinstance(path, int) and on_it(path):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)

	def statx(dirfd, path, flags, mask, buffer):
		if path and on_it(path):
			ctypes.set_errno(errno.EIO)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	monkeypatch.setattr(os, 'stat', looking)
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	made = at_the_copy(monkeypatch, 2, lambda: joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem)) or failing.append(True))
	ran = syncing_once_then(monkeypatch, failing.clear)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	(_, branch), = joined
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(branch)]
	assert stdout.splitlines()[-1].startswith('The restore stopped before it finished: run the same restore again to go on.'), stdout
	assert 'recopy' not in marker_of(target) and len(files_of(target).keys() - {rv.RESTORE_MARKER_NAME}) == 1


def blocked_statx(dirfd, path, flags, mask, buffer):
	'''A stand-in for libc's statx() under a seccomp filter that blocks it, as a container's can: every call answers EPERM.'''
	ctypes.set_errno(errno.EPERM)
	return -1


@pytest.mark.unit
def test_a_restore_where_a_seccomp_filter_blocks_statx_is_done_as_without_statx(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# a seccomp filter that blocks statx, as a container's can, blocks every statx of the process (7dccd61 gave a WARNING that it could
	# not sync each branch, as for a place the user cannot open). From Task 15's fix round 5 (R36) that is told once, at load: the probe
	# (probe_statx(), one statx of "/", as load_statx() makes it) answers EPERM, so there is no statx to use, and each place and the
	# restore's folder are told by st_dev alone, as before 6.8: a pool restore with a look after each copy is done (fails on d33df21,
	# which had no probe and read each EPERM as no statx, call by call)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	monkeypatch.setattr(rv, 'LIBC_STATX', rv.probe_statx(blocked_statx))
	assert rv.LIBC_STATX is None
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert 'FAILED' not in stdout and 'WARNING' not in stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert rv.place_identity(target) == (os.stat(target).st_dev, None)


@pytest.mark.unit
@pytest.mark.parametrize('blocked', ['at_the_probe', 'after_it'])
def test_statx_is_probed_once_at_load_and_a_later_eperm_is_that_looks_own(tmp_path, monkeypatch, blocked):
	# fails on d33df21 (no probe_statx; and it read every EPERM as no statx, call by call, so a look an NFS server or a FUSE daemon
	# refuses with EPERM read as st_dev alone, another identity than the one recorded: a false move): from Task 15's fix round 5 (R36)
	# whether statx is there to use is told once, at load, by one call of it (probe_statx()). A stand-in that answers EPERM there, as
	# under a seccomp filter: no statx (None), and a place is told by its st_dev alone. One that answers there and EPERM later: kept, and
	# the later EPERM is that look's own error, raised like any other
	calls = []

	def statx(dirfd, path, flags, mask, buffer):
		calls.append(path)
		if blocked == 'after_it' and len(calls) == 1:
			return 0
		ctypes.set_errno(errno.EPERM)
		return -1
	probed = rv.probe_statx(statx)
	assert calls == [b'/']
	monkeypatch.setattr(rv, 'LIBC_STATX', probed)
	if blocked == 'at_the_probe':
		assert probed is None
		assert rv.place_identity(str(tmp_path)) == (os.stat(tmp_path).st_dev, None)
	else:
		assert probed is statx
		with pytest.raises(PermissionError):
			rv.place_identity(str(tmp_path))


# ---- Task 15's fix round 5: a place under a folder the user cannot search is judged by the nearest existing folder (R34); each batch
# look judges every place the claim recorded as the sync does (R35); statx is probed once, at load (R36, the two tests above);
# a place the user could not open that is gone before the claim looked at it is not there yet (code-2 1)

# a real folder the restoring user cannot search: as root any folder is searched
needs_unreadable = pytest.mark.skipif(os.geteuid() == 0, reason='as root a mode-000 folder is searched: Docker runs this as uid 65534')


@pytest.mark.unit
@needs_unreadable
@pytest.mark.parametrize('batch', [1, rv.RESTORE_COPY_BATCH], ids=['batch_of_1', 'batch_as_shipped'])
def test_a_place_on_a_branch_shut_to_the_user_stays_the_claims_warning(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, batch):
	# fails on d33df21 (FAILED, it cannot be told whether ...: [Errno 13]): branch two's root is mode 000, its owner's (a real folder
	# the restoring user can neither read nor search; 0700 would shut out nothing of its owner's), so the claim can open neither the
	# folder's place on it nor the branch: warned of, as on 7dccd61. The look at the place itself answers EACCES, a folder on the way
	# the user cannot search, never the place's own error: from Task 15's fix round 5 (R34) the nearest existing folder is judged, as
	# the claim recorded it, the same, at each look (batch_of_1) and at the sync, and the restore is done with the claim's warning alone.
	# Fails on 4bbdb22 by its count of warnings: the marker's own syncs of its folders there by their path (write_restore_marker()), shut
	# out the same, said two lines more of what the claim's line said; from fix round 10 (F2) a place the claim warned of is said once
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', batch)
	shut = branches['two']
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [], stdout
	assert code == 0, stdout
	warnings = [line for line in stdout.splitlines() if line.startswith('WARNING')]
	error = PermissionError(errno.EACCES, os.strerror(errno.EACCES), shut)
	assert warnings == [f'WARNING proj: could not sync {shut}: {error}; what was restored there is not known to be on disk'], warnings
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def stacked_over(place, disk):
	'''
	What runs to mount another disk over place (a folder of a fake disk), and what runs to unmount it again: (mount, unmount). place
	is moved aside and a symlink to disk (a folder on /dev/shm) put there, as os.stat() and statx follow it to another st_dev; then
	the symlink goes and place is moved back, the disk the claim found there again.
	'''
	def mount():
		os.rename(place, place + '.under')
		os.symlink(disk, place)

	def unmount():
		os.unlink(place)
		os.rename(place + '.under', place)
	return mount, unmount


def whole_more(target):
	'''Whether target holds all of MORE, as backed_up_more() backed it up.'''
	for rel, content in MORE.items():
		with open(os.path.join(target, os.path.relpath(rel, 'proj'))) as f:
			if f.read() != content:
				return False
	return True


@pytest.mark.unit
@pytest.mark.parametrize('at', ['its_branch', 'its_folder'])
def test_a_disk_stacked_over_a_listed_place_and_unmounted_before_the_sync_stops_the_restore_at_the_next_look(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, at):
	# fails on d33df21 (says done): branch two holds the restore's folder at the claim. As the second copy starts a disk is mounted over
	# the branch (its_branch), or over the folder's place on it (its_folder), stacked over the disk the claim found (stacked_over(): a
	# symlink to a folder on /dev/shm stands in; it changes the place's identity only, the copies going to the fake pool's folder, where
	# mergerfs would put some on the stacked disk); as the sync begins it is unmounted again. The sync finds the place on the disk the claim found, so d33df21 said done, where on a real pool
	# what landed on the stacked disk would be out of the pool's view. From Task 15's fix round 5 (R35) each batch look judges every place the claim recorded as the sync
	# does: the look after that batch finds it replaced and stops the restore with the sync's line, named by the branch, no copy
	# starting after it. The sync after the stop finds the place as the claim did, so its marker, synced, is written by the folder's
	# path as after any failure, the summary says it stopped before it finished, and the run again, which makes its own claim, goes on
	# and finishes
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	# the stacked disk, with the folder the pool makes on it as copies land there
	disk = os.path.join(other_filesystem, 'stacked')
	os.makedirs(os.path.join(disk, 'out', 'proj') if at == 'its_branch' else disk)
	mount, unmount = stacked_over(branches['two'] if at == 'its_branch' else held, disk)
	made = at_the_copy(monkeypatch, 2, mount)
	ran = syncing_once_then(monkeypatch, unmount)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(branches['two'])], stdout
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, stdout
	assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
	assert stdout.splitlines()[-1] == f'The restore stopped before it finished: run the same restore again to go on. {rv.unfinished_note(target)}'
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole_more(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_disk_stacked_over_a_listed_branch_still_there_at_the_sync_fails_it_once(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on d33df21 (FAILED at its sync alone, the walk copying on past the stack to its end): the same stacked disk over branch two,
	# still there at the sync. The look after that batch stops the restore with the unmounted line (R35); the sync after the stop finds
	# it so too, and fails without saying it again, so the marker records that the run again copies everything again, as the summary
	# says
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	os.makedirs(os.path.join(branches['two'], 'out', 'proj'))
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	disk = os.path.join(other_filesystem, 'stacked')
	os.makedirs(os.path.join(disk, 'out', 'proj'))
	mount, _ = stacked_over(branches['two'], disk)
	made = at_the_copy(monkeypatch, 2, mount)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, (made, stdout)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(branches['two'])]
	assert err.count('FAILED') == 1, err
	assert marker_of(target).get('recopy') == 'sync failed'
	assert f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again' in stdout


@pytest.mark.unit
def test_a_disk_stacked_over_a_listed_branch_is_said_once_when_the_summarys_list_of_failures_is_full(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on 8746d84 (Haiku s-22 2, s-23 1, s-24 3: the line said twice, and counted twice): the case above with the summary's list of
	# failures full already (RESTORE_SUMMARY_LINES 0 stands in for the 20 lines a restore of a damaged vault fills before its look). The
	# sync read the lines already said from that list, which keeps the first lines alone: the look's line, not in it, was said again. The
	# lines a look said are kept apart (RestoreReport.look_lines)
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	os.makedirs(os.path.join(branches['two'], 'out', 'proj'))
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	monkeypatch.setattr(rv, 'RESTORE_SUMMARY_LINES', 0)
	disk = os.path.join(other_filesystem, 'stacked')
	os.makedirs(os.path.join(disk, 'out', 'proj'))
	mount, _ = stacked_over(branches['two'], disk)
	made = at_the_copy(monkeypatch, 2, mount)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert len(made) == 2 and code == rv.EXIT_COMMAND_FAILED, (made, stdout)
	assert err.count('FAILED') == 1 and unmounted_line(branches['two']) in err, err
	assert '1 more failed: shown above as they happened' in stdout, stdout


@pytest.mark.unit
def test_a_pool_restore_whose_folder_comes_on_its_disks_during_it_is_done_with_a_look_after_each_copy(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin: a healthy restore onto a pool of two disks on two filesystems, the restore's folder on neither at the claim (it records each
	# branch's identity, the nearest existing folder at the folder's place there), made on disk one as the first copy starts and on disk
	# two as the third does, as mergerfs makes it where copies land, with a look after each copy. From Task 15's fix round 5 (R35) each
	# look judges every place the claim recorded as the sync does: the folder made since on the disk the claim found is on its
	# filesystem and mount, so nothing stops the restore, and it is done
	backed_up_more(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	made = []
	copy_command = rv.copy_command

	def copying(source, dest):
		made.append(source)
		if len(made) in (1, 3):
			os.makedirs(os.path.join(branches['one' if len(made) == 1 else 'two'], 'out', 'proj'))
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert len(made) == len(MORE) and 'FAILED' not in stdout and 'WARNING' not in stdout
	assert whole_more(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_place_the_user_could_not_open_that_went_before_the_claim_looked_at_it_is_looked_at_again(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on d33df21 (says done, with the claim's warning alone): the claim cannot open branch two's place for the user, and then, in a
	# race, finds it gone at its look at the place (ENOENT; here the branch is not there, and deny() answers its open with EACCES all the
	# same). d33df21 recorded it as a place that could not be looked at (None) and never looked at it again; from Task 15's fix round 5
	# it is not there yet (BRANCH_ABSENT), as a place whose open found it gone is: a disk mounted at the branch as the second copy starts
	# (a symlink to a folder on /dev/shm stands in) is found by the look before that batch goes in place, which from round 0.56.4 stops the
	# restore for it as for any disk that comes late (fails on a first draft of round 0.56.4, which left it to the sync), and gone again at the sync it is asked
	# nothing (fails on a later one, which said a second line)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	gone = branches['two']
	os.rmdir(gone)
	deny(monkeypatch, {gone})
	disk = os.path.join(other_filesystem, 'two')
	os.makedirs(os.path.join(disk, 'out', 'proj'))
	made = at_the_copy(monkeypatch, 2, lambda: os.symlink(disk, gone))
	ran = syncing_once_then(monkeypatch, lambda: os.unlink(gone))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(gone)], stdout
	assert ran and len(made) == 2 and code == rv.EXIT_COMMAND_FAILED
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')][0].startswith(f'WARNING proj: could not sync {gone}: ')
	assert 'recopy' not in marker_of(target) and len(files_of(target).keys() - {rv.RESTORE_MARKER_NAME}) == 1


# ---- Task 15's fix round 6: an EPERM at a place is its look's own error, not a folder on the way the user cannot search (R37); the
# sync takes an EACCES at a place judged as it was by R34's rule (R38)

@pytest.mark.unit
@pytest.mark.parametrize('at', ['a_batch_look', 'the_sync_of_a_place_the_user_could_not_open'])
def test_a_place_whose_look_answers_eperm_cannot_be_told(job, tmp_path, capsys, monkeypatch, fake_pool, at):
	# fails on 861b551 (a_batch_look: the walk runs on to its end, the line said at the sync alone; the other: says done): branch two
	# holds the restore's folder at the claim, and from the first copy on its stat and its statx answer EPERM, an NFS server's or a
	# FUSE daemon's answer for the place itself (R36: that look's own error). 861b551 took it, as Python raises PermissionError for
	# EPERM too, for a folder on the way the user cannot search and judged the folder above it, on the same filesystem and mount: the
	# same. From Task 15's fix round 6 (R37) only an EACCES goes to the folder above, and an EPERM gives the cannot-tell line: at the
	# look after the first copy (a batch of 1), which stops the restore there; and at the sync, for a place the claim could not open
	# for the user (deny(), here with another branch's handle of its filesystem, so the claim warns of nothing; the marker's own sync
	# of the place warned too, and from fix round 9 goes through that handle, R44), which 861b551's sync passed over once
	# place_replaced() found it as it was
	if at == 'a_batch_look':
		backed_up_more(job)
	else:
		backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	target = os.path.join(out, 'proj')
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	if at == 'a_batch_look':
		monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	else:
		deny(monkeypatch, {held, branches['two']})
	failing = []

	def refused(path):
		return failing and os.path.realpath(os.fsdecode(path)) == held
	real_stat, real_statx = os.stat, rv.LIBC_STATX

	def looking(path, *args, **kwargs):
		if not isinstance(path, int) and refused(path):
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
		return real_stat(path, *args, **kwargs)

	def statx(dirfd, path, flags, mask, buffer):
		if path and refused(path):
			ctypes.set_errno(errno.EPERM)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	monkeypatch.setattr(os, 'stat', looking)
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	made = at_the_copy(monkeypatch, 1, lambda: failing.append(True))
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	if at != 'a_batch_look' and os.geteuid() == 0:
		# from round 0.56.3 the claim refuses a place that root is not let open (an NFS export that squashes root), before anything is copied
		assert code == rv.EXIT_COMMAND_FAILED and f'{held}, what {target} is on a disk of its pool, cannot be looked at: not restoring into it' in err, (code, stdout, err)
		assert not failing and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)), 'a copy was made, or a marker left'
		return
	error = OSError(errno.EPERM, os.strerror(errno.EPERM), held)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [f'FAILED proj: it cannot be told whether {held} is on the disk {branches["two"]}: {error}'], stdout
	assert code == rv.EXIT_COMMAND_FAILED, stdout
	if at == 'a_batch_look':
		# the look after the first copy stopped it, no copy starting after it
		assert len(made) == 1, (made, stdout)
	assert marker_of(target).get('recopy') == 'sync failed'


@pytest.mark.unit
@needs_unreadable
def test_a_place_under_a_folder_the_user_cannot_search_on_a_branch_it_opened_is_done(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on 861b551 (FAILED, it cannot be told whether ...: [Errno 13]): branch two's out (the folder above the restore's folder there)
	# is mode 000, its owner's, the branch's root readable: the claim opens the branch (out cannot be read; it is on the branch's
	# filesystem), so the place is not one the user could not open, and records out's identity, the nearest existing folder at the
	# place (isdir() passes over the EACCES of out/proj). Each look and the sync judge the same folder (R34) and find it as it was; the
	# sync then stats the place itself, which answers EACCES. From Task 15's fix round 6 (R38) that is judged
	# by R34's rule, as place_replaced() judged it: the place was recorded on the filesystem of the claim's handle of branch two (R41),
	# and the mount table names no mount beyond out (from fix round 9, R43), so what landed there, as root through mergerfs, is on the
	# filesystem that handle syncs, and the restore is done, where 861b551 failed a healthy restore
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	shut = os.path.join(branches['two'], 'out')
	os.makedirs(shut)
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [], stdout
	assert code == 0, stdout
	# the marker's own syncs of its folders there (write_restore_marker()), which the user cannot open by their path, warned before fix
	# round 9; from it they go through that handle (R44), and nothing is said
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')] == [], stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


# ---- Task 15's fix round 7: a folder its hand-over finds gone from where the restore made it fails the restore (R39); the marker not
# found at the target's step is a move found there (R40); the sync keeps the cannot-tell line for an EPERM at a place the claim recorded

@pytest.mark.unit
@pytest.mark.parametrize('then', ['removed', 'a_file_in_its_place'])
def test_a_folder_gone_at_its_hand_over_fails_the_restore(job, tmp_path, capsys, monkeypatch, then):
	# fails on e4b386d (WARNING proj/empty: restored without all of its metadata: [Errno 2] ..., and exit 0): the restore made
	# proj/empty, a folder holding no copied file, and it is removed as the hand-over starts (before its first look), as a folder made
	# on a mount or a disk that is gone by then is, or a file is put in its place. From Task 15's fix round 7 (R39) a folder whose own
	# open at its hand-over finds it gone is a failure of that folder, named in the summary, exit 1; the rest is handed over and the
	# marker goes, as nothing a run again of the same restore does can bring it back. Fails on 190298b too, by its line and its count:
	# from fix round 8 the line says how to get it back (restore it again into another folder, or move the target aside and restore
	# again), a file in its place is said as something else there, not as gone, and the head's count of entries restored leaves the
	# folder out (4, where 190298b said 5)
	seed_monitor(job, {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b', 'proj/empty/': None})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	gone = os.path.join(target, 'empty')

	def replacing():
		os.rmdir(gone)
		if then == 'a_file_in_its_place':
			open(gone, 'w').close()
	ran = at_the_hand_over(monkeypatch, replacing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	if then == 'removed':
		seen = f'gone from where the restore made it, with what was restored in it ({FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), gone)})'
	else:
		seen = f'something else is in its place, not the folder the restore made with what was restored in it ({NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), gone)})'
	line = f'FAILED proj/empty: {seen}: restore it again into another folder, or move {target} aside and restore again'
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [line], stdout
	assert stdout.splitlines()[0].startswith(f'Restored 4 entries ') and stdout.splitlines()[-1] == line, stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_the_marker_gone_at_the_targets_step_is_taken_as_a_move(job, tmp_path, capsys, monkeypatch):
	# fails on e4b386d (WARNING proj: .reverberator-restore could not be removed: [Errno 2] ..., exit 0, and the target's own metadata
	# written by its path): the marker is removed right after the hand-over's look before the target's own step, as it is not there
	# when the target's path leads to another filesystem mounted over it in that moment. From Task 15's fix round 7 (R40) the marker,
	# this restore's own, not found at that step means the path no longer leads to the folder the restore made: taken as a move found
	# there (the moved line; report.moved, so nothing more is written by the path), the target's own metadata not written (it stays
	# 0700), exit 1, and the summary says to finish it with --accept once the folder is back. Fails on 190298b too, by its lines: from
	# fix round 8 the line says what was seen (the marker not found: the folder unmounted or another mounted over it, or the marker
	# removed), not that the filesystem changed, and the summary's way on adds that a marker removed by hand leaves nothing a run can
	# finish. Fails on a425ec5 too, by its last line: from fix round 9 the way on gives each cause its own (unmounted or mounted over:
	# --accept once it is back; the marker removed: nothing a run can finish, move it aside and restore again). Fails on 4bbdb22 too, by
	# its last line: from fix round 10 it no longer says the folder holds what was restored, which a folder removed and made again does
	# not
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	assert stat.S_IMODE(os.lstat(os.path.join(job.monitor, 'proj')).st_mode) != 0o700
	folder_looks = rv.folder_looks
	removed = []

	def looks(*args, **kwargs):
		look = folder_looks(*args, **kwargs)

		def looking(at_target=False):
			look(at_target)
			if at_target:
				removed.append(True)
				os.unlink(marker)
		return looking
	monkeypatch.setattr(rv, 'folder_looks', looks)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert removed and code == rv.EXIT_COMMAND_FAILED, stdout
	line = f'FAILED proj: {rv.RESTORE_MARKER_NAME} was not found in {target} as the restore was to remove it (the folder unmounted, or another mounted over it, or the marker removed)'
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [line], stdout
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert stdout.splitlines()[-1] == f'If {target} was unmounted or mounted over, run the same restore again with --accept once it is on its own filesystem again; if its marker was removed, nothing is left that a run can finish: move it aside and restore again. {rv.unfinished_note(target)}'
	assert not os.path.lexists(marker)


@pytest.mark.unit
@pytest.mark.skipif(rv.LIBC_STATX is None, reason='needs statx: without it place_replaced() looks by os.stat() too, and says the line first')
def test_an_eperm_of_the_syncs_own_stat_of_a_place_fails_the_restore_saying_so(job, tmp_path, capsys, monkeypatch, fake_pool):
	# pin: passes on e4b386d. The sync stats (os.stat()) each place the claim found, once place_replaced() (a statx) finds it as it was, as a disk that fails can answer the
	# one and not the other: an error there is the cannot-tell line, but for an EACCES with no mount the mount table names beyond the nearest folder the user can look at (R38,
	# R43), as what landed there is on the filesystem a handle syncs. A stand-in answers EPERM at the place on branch two from the first copy on: a mutant that passes over it fails
	backed_up(job)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	held = os.path.join(branches['two'], 'out', 'proj')
	os.makedirs(held)
	ran = at_the_first_copy(monkeypatch, lambda: None)
	real_stat = os.stat

	def looking(path, *args, **kwargs):
		if ran and not isinstance(path, int) and os.path.realpath(os.fsdecode(path)) == held:
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
		return real_stat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', looking)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	error = OSError(errno.EPERM, os.strerror(errno.EPERM), held)
	assert [said for said in stdout.splitlines() if said.startswith('FAILED')] == [f'FAILED proj: it cannot be told whether {held} is on the disk {branches["two"]}: {error}'], stdout
	assert code == rv.EXIT_COMMAND_FAILED, stdout
	assert marker_of(os.path.join(out, 'proj')).get('recopy') == 'sync failed'


@pytest.mark.unit
@needs_unreadable
def test_a_disk_that_joined_with_a_folder_the_user_cannot_search_above_the_place_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on f16593b (says done): a disk joins the pool as the first copy starts, holding out/proj under out of mode 000, its owner's (the restoring user can neither read
	# nor search it), where mergerfs, as root, could put copies that no handle syncs. From round 0.56.4 the look before that copy goes in place (a batch of 1) stops the
	# restore for the disk, as for any that joins (fails on a first draft of round 0.56.4, which went on), and the sync asks nothing of it (fails on a later one, which said a second line, that it could
	# not be told whether the place is on that disk)
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	joined = []

	def joining():
		disk, branch = a_disk_joins(fake_pool, tmp_path, other_filesystem)
		joined.append(branch)
		os.chmod(os.path.join(branch, 'out'), 0)
	made = at_the_copy(monkeypatch, 1, joining)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		for branch in joined:
			os.chmod(os.path.join(branch, 'out'), 0o755)
	branch, = joined
	assert [said for said in stdout.splitlines() if said.startswith('FAILED')] == [joined_line(branch)], stdout
	assert len(made) == 1 and code == rv.EXIT_COMMAND_FAILED, stdout
	assert 'recopy' not in marker_of(os.path.join(out, 'proj'))

# ---- Task 15's fix round 8: a call on a folder's handle answering ENOENT at its hand-over is the folder gone, as its open's ENOENT is
# (R42); any other error keeps the metadata warning; a look that cannot look at the restore's folder says its own error, and the
# summary's way on fits it; --accept's head fits a folder gone at its hand-over

@pytest.mark.unit
@pytest.mark.parametrize('call', ['setxattr', 'chmod', 'utime', 'chown'])
def test_a_call_on_a_folders_handle_finding_it_gone_at_its_hand_over_fails_the_restore(job, tmp_path, capsys, monkeypatch, call):
	# fails on 190298b (WARNING proj/empty: restored without all of its metadata: [Errno 2] No such file or directory: <the fd>, exit
	# 0): on a real mergerfs the open of a folder already gone from the pool succeeds from mergerfs's cache, and the next call on the
	# fd answers ENOENT (the VM run of Task 15's fix round 7). A stand-in makes one of the calls on proj/empty's fd answer so at its
	# hand-over (setxattr from fix round 9, a pin there: it passes on bdebb34, as R42 covers it; an extended attribute on its vault
	# folder, so the call is made). From fix round 8 (R42)
	# that is the folder gone, as its open's ENOENT is (R39): FAILED, named by its path, exit 1, the rest handed over (the target
	# gets the monitored folder's mode) and the marker gone
	seed_monitor(job, {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b', 'proj/empty/': None})
	run_backup(job)
	write_rule(job)
	if call == 'setxattr':
		held = [os.path.join(top, name) for top, names, _ in os.walk(job.job_vault) for name in names if name == 'empty']
		try:
			for folder in held:
				os.setxattr(folder, 'user.note', b'kept')
		except OSError as e:
			pytest.skip(f'no user xattrs on the vault folder here: {e}')
		assert held
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	gone = os.path.join(target, 'empty')
	real = getattr(os, call)
	answered = []

	def answering(path, *args, **kwargs):
		if isinstance(path, int) and os.readlink(f'/proc/self/fd/{path}') == os.path.realpath(gone):
			answered.append(path)
			raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, call, answering)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert answered and code == rv.EXIT_COMMAND_FAILED, stdout
	error = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), gone)
	line = f'FAILED proj/empty: gone from where the restore made it, with what was restored in it ({error}): restore it again into another folder, or move {target} aside and restore again'
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [line], stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert stat.S_IMODE(os.lstat(target).st_mode) == stat.S_IMODE(os.lstat(os.path.join(job.monitor, 'proj')).st_mode) != 0o700


@pytest.mark.unit
def test_another_error_of_a_call_on_a_folders_handle_at_its_hand_over_is_a_warning_naming_the_folder(job, tmp_path, capsys, monkeypatch):
	# fails on a425ec5 (WARNING proj/empty: restored without all of its metadata: [Errno 1] Operation not permitted: <the fd>): an
	# EPERM of the chown on proj/empty's fd at its hand-over (a stand-in) is not the folder gone: the warning that it was restored
	# without all of its metadata, exit 0, the rest handed over (a mutant failing the folder on any error of a call on its handle fails
	# this). From Task 15's fix round 9 the warning names the folder's path, as R42's line does, not the fd's number
	seed_monitor(job, {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b', 'proj/empty/': None})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	folder = os.path.join(target, 'empty')
	real = os.chown
	answered = []

	def answering(path, *args, **kwargs):
		if isinstance(path, int) and os.readlink(f'/proc/self/fd/{path}') == os.path.realpath(folder):
			answered.append(path)
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'chown', answering)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert answered and code == 0, stdout
	error = PermissionError(errno.EPERM, os.strerror(errno.EPERM), folder)
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [f'WARNING proj/empty: restored without all of its metadata: {error}'], stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert stat.S_IMODE(os.lstat(target).st_mode) == stat.S_IMODE(os.lstat(os.path.join(job.monitor, 'proj')).st_mode) != 0o700


@pytest.mark.unit
@pytest.mark.parametrize('at', ['eacces_at_its_open', 'enoent_at_the_vault_folders_listxattr', 'enoent_at_the_vault_folders_getxattr'])
def test_any_other_error_at_a_folders_hand_over_keeps_the_metadata_warning(job, tmp_path, capsys, monkeypatch, at):
	# pin: passes on 190298b. Only the folder's own open failing ENOENT or ENOTDIR (R39), or a call on its handle failing ENOENT
	# (R42), is the folder not where the restore made it; any other error at its hand-over keeps the warning that it was restored
	# without all of its metadata, exit 0. Stand-ins, once the hand-over starts: an EACCES at proj/empty's own open (a mutant failing
	# the folder on any error of its open fails this case), or an ENOENT of a call on its vault folder, its listxattr, or its getxattr
	# of a name it listed (one taking any ENOENT after the open as the folder's own fails these)
	seed_monitor(job, {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b', 'proj/empty/': None})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	folder = os.path.join(target, 'empty')
	armed = at_the_hand_over(monkeypatch, lambda: None)
	seen = []

	def refused(path, code):
		seen.append(path)
		raise OSError(code, os.strerror(code), path)

	def vaults(path):
		# proj/empty's vault folder, which restore_folder_meta() reads the metadata from
		return armed and isinstance(path, str) and os.path.basename(path) == 'empty' and os.path.realpath(path) != os.path.realpath(folder)
	if at == 'eacces_at_its_open':
		real_open = os.open
		monkeypatch.setattr(os, 'open', lambda path, *args, **kwargs: refused(path, errno.EACCES) if armed and isinstance(path, str) and os.path.realpath(path) == os.path.realpath(folder) else real_open(path, *args, **kwargs))
	else:
		real_listxattr, real_getxattr = os.listxattr, os.getxattr

		def listing(path=None, *args, **kwargs):
			if vaults(path):
				return refused(path, errno.ENOENT) if at.endswith('listxattr') else ['user.note']
			return real_listxattr(path, *args, **kwargs)
		monkeypatch.setattr(os, 'listxattr', listing)
		monkeypatch.setattr(os, 'getxattr', lambda path, *args, **kwargs: refused(path, errno.ENOENT) if vaults(path) else real_getxattr(path, *args, **kwargs))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert armed and len(seen) == 1 and code == 0, stdout
	error = OSError(errno.EACCES if at == 'eacces_at_its_open' else errno.ENOENT, os.strerror(errno.EACCES if at == 'eacces_at_its_open' else errno.ENOENT), seen[0])
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [f'WARNING proj/empty: restored without all of its metadata: {error}'], stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('at', ['a_batch_look', 'the_hand_over'])
def test_a_look_that_cannot_look_at_the_restores_folder_says_its_own_error(job, tmp_path, capsys, monkeypatch, at):
	# fails on 190298b (FAILED proj: the filesystem holding <target> changed while the restore ran (unmounted, or another mounted over
	# it) ...): a look at the restore's folder (restore_moved(), one statx) that answers an error, EIO here, is taken as a move, as the
	# folder is not known to be on the filesystem the restore began on; that verdict stays. From Task 15's fix round 8 the line says
	# what was seen, the look's own error, and the summary's way on fits it: once the folder can be looked at again, run the same
	# restore again, which copies everything again (a batch look's, before a sync cleared the marker's record), or with --accept to
	# finish it (the hand-over's first look, after that). Fails on a425ec5 too, the_hand_over by its last line: from fix round 9 the
	# --accept line also says that if the folder is gone, nothing is left to finish and the same restore can be run again. Fails on
	# 4bbdb22 too, the_hand_over by its last line: the look's ENOENT is also what a lazy unmount of the folder's filesystem gives, so
	# from fix round 10 (F3) that case says "removed (not just unmounted)", and the note of what stays private comes with the case
	# where the folder is still there, before it
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	failing = []
	place_identity = rv.place_identity

	def looking(where):
		if failing and isinstance(where, str) and os.path.realpath(where) == os.path.realpath(target):
			raise OSError(errno.EIO, os.strerror(errno.EIO), where)
		return place_identity(where)
	monkeypatch.setattr(rv, 'place_identity', looking)
	if at == 'a_batch_look':
		monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		ran = at_the_copy(monkeypatch, 1, lambda: failing.append(True))
	else:
		ran = at_the_hand_over(monkeypatch, lambda: failing.append(True))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	error = OSError(errno.EIO, os.strerror(errno.EIO), target)
	line = f'FAILED proj: {target} could not be looked at while the restore ran ({error}): what it changed since is not known to be on the disk it began on'
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [line], stdout
	if at == 'a_batch_look':
		assert stdout.splitlines()[-1] == f'What {target} holds is not known to be on disk: once {target} can be looked at again, run the same restore again, which copies everything again. {way_out(target, True)} {rv.unfinished_note(target)}'
	else:
		assert stdout.splitlines()[-1] == f'Once {target} can be looked at again, run the same restore again with --accept to finish it. {rv.unfinished_note(target)}. If it was removed (not just unmounted), nothing is left to finish: run the same restore again'
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_accept_whose_hand_over_finds_a_folder_gone_keeps_the_rest_with_the_failure_below(job, tmp_path, capsys, monkeypatch):
	# fails on 190298b (Kept ... copied nothing, but not all of it is known to be on disk): --accept of an unfinished restore, whose
	# proj/sub is removed as its hand-over starts. The folder fails as gone (R39), and from Task 15's fix round 8 the head says the
	# result is kept with the failures below, where it said not all of it is known to be on disk, which a folder gone is not about
	backed_up(job)
	target = unfinished(job, tmp_path, capsys, monkeypatch)
	gone = os.path.join(target, 'sub')
	ran = at_the_hand_over(monkeypatch, lambda: shutil.rmtree(gone))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0', '--accept')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	lines = stdout.splitlines()
	assert lines[0] == f'Kept {target} as it is, restored from V0: gave 1 folders their own metadata, copied nothing, but with the failures below', stdout
	error = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), gone)
	assert lines[1:] == [f'FAILED proj/sub: gone from where the restore made it, with what was restored in it ({error}): restore it again into another folder, or move {target} aside and restore again'], stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))

# ---- Task 15's fix round 9 (its second design check): a place beyond a folder the user cannot search is told by the mount table too,
# which the claim and the sync read anyway: a mount it names beyond that folder that the user cannot look at is warned of at the claim,
# and one named there at the sync fails it (R43); the marker's folders there, which the user cannot open by their path, are synced
# through the claim's handle of the filesystem they are on, saying nothing (R44)

def claimed_disks(monkeypatch):
	'''What each open_restore_disks() of the restore returned, in the list returned.'''
	claimed = []
	real = rv.open_restore_disks

	def opening(*args, **kwargs):
		claimed.append(real(*args, **kwargs))
		return claimed[-1]
	monkeypatch.setattr(rv, 'open_restore_disks', opening)
	return claimed


def beyond_a_shut_folder(tmp_path, fake_pool, other_filesystem, linked=False):
	'''
	A pool of two disks on two filesystems whose branch two holds out, the folder above the restore's places there, and out/deep in it;
	the restore goes into the pool's out/deep: (into, branches, shut: out on branch two, deep: out/deep there). The caller makes shut
	mode 000, its owner's (the restoring user can neither read nor search it), and a mount at deep in the fake table. With linked, out
	on branch two is a symlink to a folder of its disk outside the branch (out-real), a shape a real pool may hold (by reading, not
	run; the fake pool stands for one): the places there are spelled through it, their mounts by their real paths.
	'''
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	into = os.path.join(out, 'deep')
	os.mkdir(into)
	shut = os.path.join(branches['two'], 'out')
	if linked:
		real = os.path.join(os.path.dirname(branches['two']), 'out-real')
		os.mkdir(real)
		os.symlink(real, shut)
	deep = os.path.join(shut, 'deep')
	os.makedirs(deep)
	return into, branches, shut, deep


@pytest.mark.unit
@needs_unreadable
@pytest.mark.parametrize('listed', ['as_is', 'a_symlink_on_the_way'])
@pytest.mark.parametrize('kind', ['folder', 'file'])
def test_a_mount_beyond_a_folder_the_user_cannot_search_at_the_claim_is_warned_of(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, kind, listed):
	# fails on bdebb34 (folder: the marker's two warnings, not the claim's; file: no warning at all; exit 0 both): branch two's out is
	# mode 000, its owner's, the branch's root readable, and the mount table names a mount at out/deep, beyond out: the restore's place
	# there (out/deep/proj, or out/deep for a file's folder) is on that mount's filesystem, which the user cannot look at. bdebb34 opened
	# the branch, out being on its filesystem, and kept that handle named by the mount, saying nothing for a file restore. From Task 15's
	# fix round 9 (R43) the claim asks the mount table it reads anyway: a mount it names below the nearest folder the user could look at,
	# refused a look (EACCES), makes the place one the user cannot open, warned of naming the mount, its record None (each look and the
	# sync leave it to that warning), no handle named by it, exit 0. Fails on 4bbdb22 too: [as_is-folder] by its lines, as the marker's
	# own sync of the restore's folder there said it again (from fix round 10 a folder of a place the claim warned of is said once, by
	# the claim: F2). [a_symlink_on_the_way] (fix round 11, B) is the shape R46 would meet on a real pool, by reading, not run, out on branch
	# two a symlink: refused before anything is written
	backed_up(job)
	into, branches, shut, deep = beyond_a_shut_folder(tmp_path, fake_pool, other_filesystem, linked=listed == 'a_symlink_on_the_way')
	branch = branches['two']
	inner = fake_pool.add_mount(deep)
	claimed = claimed_disks(monkeypatch)
	rel = 'proj' if kind == 'folder' else 'proj/a.txt'
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/{rel}', into, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	if listed == 'a_symlink_on_the_way':
		# a link on the way to the target's place on a disk is refused before anything is written (unsafe_folder_on_disks())
		assert code == 2 and 'is a symlink, not a folder' in err, (code, stdout, err)
		return
	assert code == 0 and 'FAILED' not in stdout, stdout
	error = PermissionError(errno.EACCES, os.strerror(errno.EACCES), inner)
	# the claim's line alone: a folder restore's marker, whose syncs of its folders there by their path are refused, says nothing more of
	# a place the claim warned of
	warned = [f'WARNING {rel}: could not sync {inner}: {error}; what was restored there is not known to be on disk']
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')] == warned, stdout
	# the place as the pool's list spells it
	held = os.path.join(branch, 'out', 'deep', 'proj') if kind == 'folder' else os.path.join(branch, 'out', 'deep')
	disks, = claimed
	assert disks.found[held] is None, disks.found
	assert inner not in [disk for disk, _ in disks.handles], disks.handles


@pytest.mark.unit
@needs_unreadable
def test_a_disk_whose_place_the_claim_could_not_look_at_that_leaves_the_pool_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin: passes on a draft of round 0.56.4. The shape above, warned of at the claim, which could not look at the place; as the first copy starts that disk is taken out of the pool's list.
	# While the pool lists it the warning stands alone; out of the list, what was restored there is out of the pool, and the restore fails for it
	backed_up(job)
	into, branches, shut, deep = beyond_a_shut_folder(tmp_path, fake_pool, other_filesystem)
	fake_pool.add_mount(deep)
	ran = at_the_first_copy(monkeypatch, lambda: fake_pool.leave(str(tmp_path / 'pool'), branches['two']))
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', into, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [left_line(branches['two'])], stdout
	assert marker_of(os.path.join(into, 'proj')).get('recopy') == 'sync failed'


@pytest.mark.unit
@needs_unreadable
@pytest.mark.parametrize('listed', ['as_is', 'a_symlink_on_the_way'])
def test_a_mount_made_beyond_a_folder_the_user_cannot_search_during_the_restore_fails_it(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, listed):
	# fails on bdebb34 (says done, exit 0): the same shape with nothing mounted at out/deep at the claim, which opens branch two (out is
	# on its filesystem: the healthy shape) and records out's identity; as the first copy starts a disk is mounted at out/deep (a mount
	# in the fake table), beyond out, where mergerfs, running as root, would put the copies after it. Each look and the sync find out as
	# recorded, and the sync's stat of the place answers EACCES, which bdebb34 passed over as on a filesystem a handle is of. From Task
	# 15's fix round 9 (R43) the sync passes it over only while the mount table it reads anyway names no mount below the nearest folder
	# the user can look at: here the cannot-tell line, exit 1, and the marker says the run again copies everything again. Fails on
	# 4bbdb22 too: [as_is] by its line, which named the branch (from fix round 10 the mount that kept the line: R47).
	# [a_symlink_on_the_way] (fix round 11, B) is the shape R46 would meet on a real pool, by reading, not run, out on branch two a symlink:
	# refused now before anything is written
	backed_up(job)
	into, branches, shut, deep = beyond_a_shut_folder(tmp_path, fake_pool, other_filesystem, linked=listed == 'a_symlink_on_the_way')
	branch = branches['two']
	mounted = []

	def mounting():
		# out opened for a moment, as the fake table's mount point is made when missing, and resolved
		os.chmod(shut, 0o755)
		try:
			mounted.append(fake_pool.add_mount(deep))
		finally:
			os.chmod(shut, 0)
	ran = at_the_first_copy(monkeypatch, mounting)
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', into, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	held = os.path.join(branch, 'out', 'deep', 'proj')
	error = PermissionError(errno.EACCES, os.strerror(errno.EACCES), held)
	if listed == 'a_symlink_on_the_way':
		# a link on the way to the target's place on a disk is refused before anything is written (unsafe_folder_on_disks())
		assert code == 2 and 'is a symlink, not a folder' in err, (code, stdout, err)
		return
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [f'FAILED proj: it cannot be told whether {held} is on the disk {mounted[0]}: {error}'], stdout
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert marker_of(os.path.join(into, 'proj')).get('recopy') == 'sync failed'


@pytest.mark.unit
@needs_unreadable
def test_an_eperm_at_the_claims_look_at_a_mount_beyond_a_folder_the_user_cannot_search_keeps_the_folder(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin: passes on 4bbdb22. Test 1's shape (a mount the table names at out/deep, beyond branch two's out of mode 000), the claim's
	# stat of that mount point answering EPERM (a stand-in: an LSM's answer, say). Only an EACCES there makes the place one the user
	# cannot open (R43, by errno as R37), so any other answer keeps the nearest folder: the claim opens the branch and records out,
	# saying nothing, and the sync's stat of the place, refused, finds the table naming a mount beyond out, so it cannot tell: FAILED
	# with the cannot-tell line, exit 1, the marker `sync failed`. A mutant taking an EPERM (or any error) there into the places the user
	# cannot open warns, exit 0, and fails this
	backed_up(job)
	into, branches, shut, deep = beyond_a_shut_folder(tmp_path, fake_pool, other_filesystem)
	inner = fake_pool.add_mount(deep)
	real_stat = os.stat
	refused = []

	def looking(path, *args, **kwargs):
		if not isinstance(path, int) and os.fsdecode(path) == inner:
			refused.append(path)
			raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
		return real_stat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', looking)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', into, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	held = os.path.join(inner, 'proj')
	error = PermissionError(errno.EACCES, os.strerror(errno.EACCES), held)
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert refused and len(failed) == 1, stdout
	assert failed[0].startswith(f'FAILED proj: it cannot be told whether {held} is on the disk ') and failed[0].endswith(f': {error}'), stdout
	assert code == rv.EXIT_COMMAND_FAILED and 'WARNING' not in stdout, stdout
	assert marker_of(os.path.join(into, 'proj')).get('recopy') == 'sync failed'


@pytest.mark.unit
@needs_unreadable
def test_a_restore_under_a_folder_the_user_cannot_search_syncs_its_markers_folders_through_the_claims_handle(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# fails on bdebb34 (WARNING proj: could not sync <out>/proj: [Errno 13] ..., and the same of out): the healthy shape of R38's test,
	# branch two's out mode 000 with nothing mounted beyond it. The claim opens the branch and keeps its handle (out is on its
	# filesystem), but the marker's own syncs of its folders there by their path (the restore's folder, and with its first marker the
	# folder holding it) cannot open them, and bdebb34 warned that what was restored there is not known to be on disk, of what the
	# restore's syncs wrote out. From Task 15's fix round 9 (R44) a folder whose place the claim recorded on a filesystem a handle is of
	# is synced through that handle (one syncfs, named by its disk), saying nothing: the restore is done with no warning
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	shut = os.path.join(branches['two'], 'out')
	os.makedirs(shut)
	synced = []
	real = rv.syncfs_fd

	def syncing(fd, path=None):
		synced.append((os.fstat(fd).st_ino, path))
		return real(fd, path)
	monkeypatch.setattr(rv, 'syncfs_fd', syncing)
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	assert (code, [line for line in stdout.splitlines() if line.startswith(('FAILED', 'WARNING'))]) == (0, []), stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	# besides the restore's own syncs (named by its folder), the marker's folders through the claim's handle of branch two, its root,
	# named by its disk
	assert (os.lstat(branches['two']).st_ino, os.path.dirname(branches['two'])) in synced, synced


@pytest.mark.unit
@needs_unreadable
@pytest.mark.parametrize('at', ['the_claim', 'after_the_sync'])
def test_a_failed_sync_of_the_markers_folders_through_the_claims_handle_fails_the_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, at):
	# fails on 4bbdb22 (the warning that what was restored there is not known to be on disk, exit 0, done; it was a pin of that from
	# fix round 9): the healthy shape of R44's test, whose marker's folders on branch two are synced through the claim's handle of it
	# (named by its disk), that syncfs failing EIO (a stand-in; the restore's own syncs, named by its folder, pass), at the claim's
	# marker, or only at the marker rewritten after the restore's sync succeeded. That syncfs goes through the handle the restore's later
	# syncs go through, which will not report the error again, and a folder the user can open is fsynced by its path, whose error fails
	# the marker's step. From Task 15's fix round 10 (R45) it fails that step alike: at the claim "cannot write its marker and make it
	# durable", the claim's marker saying a run again copies everything again; after the sync "its marker could not be rewritten after
	# the sync", and the marker then records a failed sync, as a sync's own error does (its rewrite's syncfs passes: the kernel reports
	# an error once to a handle). Exit 1, nothing handed over. Fails on c6b86a0 too, [after_the_sync] by its line: from fix round 11
	# (code-2 2) it says "rewritten and made durable after the sync", as the marker was rewritten and its folders' sync failed
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	target = os.path.join(out, 'proj')
	shut = os.path.join(branches['two'], 'out')
	os.makedirs(shut)
	disk = os.path.dirname(branches['two'])
	marked = []

	def syncing(fd, path=None):
		if path != target:
			# the marker's: the claim's first, the one rewritten after the sync second
			marked.append(path)
			if len(marked) == (1 if at == 'the_claim' else 2):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(rv, 'syncfs_fd', syncing)
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	error = OSError(errno.EIO, os.strerror(errno.EIO), disk)
	step = 'cannot write its marker and make it durable' if at == 'the_claim' else 'its marker could not be rewritten and made durable after the sync'
	assert [line for line in stdout.splitlines() if line.startswith(('FAILED', 'WARNING'))] == [f'FAILED proj: {step}: {error}'], stdout
	assert code == rv.EXIT_COMMAND_FAILED and set(marked) == {disk}, (marked, stdout)
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	if at == 'the_claim':
		# as when the folder's own fsync fails there: the claim's record stands, and nothing was copied
		assert marker_of(target).get('unsynced') is True and 'recopy' not in marker_of(target)
		assert stdout.splitlines()[-1] == f'Left {target} private (mode 0700), as not everything was restored', stdout
	else:
		assert marker_of(target).get('recopy') == 'sync failed' and whole(target)
		assert stdout.splitlines()[-1] == f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again. {way_out(target, True)} {rv.unfinished_note(target)}', stdout


@pytest.mark.unit
def test_a_failed_fsync_of_the_markers_folder_after_the_sync_records_a_failed_sync(job, tmp_path, capsys, monkeypatch):
	# fails on 4bbdb22 (the marker left saying its copies are on disk): the marker rewritten after the restore's sync succeeded is
	# renamed into place before its folder's fsync, which fails EIO here (a stand-in, once). The restore fails, "its marker could not be
	# rewritten after the sync", and its summary says a run again copies everything again, but the marker said synced, so a run again
	# would keep what is there and --accept would hand it over, though the error was reported once, to this run. From Task 15's fix
	# round 10 (R45, as for the same error through a handle) the marker records a failed sync, as a sync's own error does. Fails on
	# c6b86a0 too, by its line: from fix round 11 (code-2 2) "rewritten and made durable after the sync"
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(path))
	fsync_target_folder = rv.fsync_target_folder
	failed = []

	def fsyncing(path, denied=None):
		if synced and not failed:
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return fsync_target_folder(path, denied)
	monkeypatch.setattr(rv, 'fsync_target_folder', fsyncing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert failed == [target] and code == rv.EXIT_COMMAND_FAILED, stdout
	error = OSError(errno.EIO, os.strerror(errno.EIO), target)
	assert [line for line in stdout.splitlines() if line.startswith(('FAILED', 'WARNING'))] == [f'FAILED proj: its marker could not be rewritten and made durable after the sync: {error}'], stdout
	assert marker_of(target).get('recopy') == 'sync failed'
	assert stdout.splitlines()[-1] == f'What {target} holds is not known to be on disk: run the same restore again, which copies everything again. {way_out(target, True)} {rv.unfinished_note(target)}', stdout


@pytest.mark.unit
@needs_unreadable
@pytest.mark.parametrize('synced_by', ['another_branchs_handle', 'no_handle'])
def test_a_mount_made_beyond_a_shut_branch_fails_the_restore_where_a_handle_syncs_its_filesystem(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, synced_by):
	# fails on 4bbdb22 (says done, exit 0): disk one's branches one-a and one-b, one filesystem; one-a's root is mode 000, its owner's, so
	# the claim can open neither the restore's place on it nor the branch, and records the branch's identity (the nearest existing
	# folder) on the filesystem one-b's handle is of: a place the user could not open, synced by that handle, not warned of. As the first
	# copy starts a disk is mounted at one-a/out (a mount in the fake table), beyond one-a, where mergerfs, running as root, would put the
	# copies after it. 4bbdb22's sync passed over every place the user could not open that place_replaced() found as it was, before its
	# EACCES rule; from Task 15's fix round 10 (code-3 3) one synced by another branch's handle is judged as any place, so the mount the
	# table names beyond the nearest folder the user can look at fails it: the cannot-tell line naming that mount, exit 1, the marker
	# `sync failed`. On a disk of its own, which no handle syncs [no_handle], the claim warned of the place, and the warning stands alone, for what lies beyond it too (a pin)
	backed_up(job)
	alone = synced_by == 'no_handle'
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one-b'], 'two': ['one-a']} if alone else {'one': ['one-a', 'one-b']}, other_filesystem)
	shut = branches['one-a']
	mounted = []

	def mounting():
		os.chmod(shut, 0o755)
		try:
			mounted.append(fake_pool.add_mount(os.path.join(shut, 'out')))
		finally:
			os.chmod(shut, 0)
	ran = at_the_first_copy(monkeypatch, mounting)
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: None)
	claimed = claimed_disks(monkeypatch)
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	held = os.path.join(shut, 'out', 'proj')
	disks, = claimed
	# a place the user could not open, recorded on the filesystem a handle is of, or on none's
	assert (disks.found[held][0] in disks.devs) == (not alone), disks
	error = PermissionError(errno.EACCES, os.strerror(errno.EACCES), held)
	said = [line for line in stdout.splitlines() if line.startswith(('FAILED', 'WARNING'))]
	if alone:
		assert ran and code == 0 and len(said) == 1 and said[0].startswith(f'WARNING proj: could not sync {shut}: '), stdout
		return
	assert said == [f'FAILED proj: it cannot be told whether {held} is on the disk {mounted[0]}: {error}'], stdout
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert marker_of(os.path.join(out, 'proj')).get('recopy') == 'sync failed'


@pytest.mark.unit
@needs_unreadable
def test_a_folder_the_user_cannot_search_on_a_branch_that_comes_late_leaves_nothing_said_of_its_markers_folder(job, tmp_path, capsys, monkeypatch, fake_pool):
	# fails on 4bbdb22 (WARNING proj: could not sync <one-b>/out/proj: [Errno 13] ..., exit 0): a branch of disk one, one-b, holding out of mode 000, its owner's, joins the
	# pool as the first copy starts. From round 0.56.4 the look after it (a batch of 1) stops the restore for that branch, as for any that comes late (fails on a first draft of round 0.56.4, which
	# went on to its end, and on a later one). The marker is written again after the sync, and its folder on that branch cannot be synced by its path: nothing restored is on a branch the claim did
	# not list, so nothing is synced for it and nothing said, and the run again goes on to its end
	backed_up(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	joining = os.path.join(os.path.dirname(branches['one']), 'one-b')
	shut = os.path.join(joining, 'out')
	os.makedirs(shut)
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(path))
	ran = at_the_first_copy(monkeypatch, lambda: fake_pool.come_back(str(tmp_path / 'pool'), joining))
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith(('FAILED', 'WARNING'))] == [joined_line(joining)] and 'recopy' not in marker_of(target), stdout
	assert os.path.dirname(branches['one']) not in synced, synced
	finishes(job, tmp_path, capsys, out)


# ---- Task 15's fix round 11: the pool's root on a branch, as the first marker of a target at the pool's top syncs it, is its place's folder
# (R48); a stop's marker rewritten after its own sync, and the marker rewritten on the way out, fail as the step after a sync does (R49);
# the marker not found at the target's step of a whole job in place says what a run there takes (R50)

@pytest.mark.unit
@needs_unreadable
@pytest.mark.parametrize('shape', ['on_a_disk_of_its_own', 'on_a_filesystem_another_branchs_handle_syncs'])
def test_a_target_at_the_pools_top_on_a_branch_shut_to_the_user_is_said_once_or_synced(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, shape):
	# fails on c6b86a0 (on_a_disk_of_its_own: the claim's `could not sync <two>` and the marker's `could not sync <two>/.`, two lines
	# for one cause; on_a_filesystem_another_branchs_handle_syncs: a false `could not sync <two>/.: [Errno 13] ...; what was restored
	# there is not known to be on disk`, exit 0): the restore goes into the pool's top, so its first marker also syncs the folder
	# holding it, the pool's root, on each branch, which vault_disks() spells `<branch>/.`; branch two's root is mode 000, its owner's
	# (06135bf's shape), so that sync by its path is refused, and c6b86a0 looked it up by its text among the places' folders
	# (`<branch>`). From Task 15's fix round 11 (R48) it is looked up by its normal form: on a disk of its own it is the place the claim
	# warned of, said once by the claim; on the filesystem branch one's handle is of it is synced through that handle, saying nothing
	backed_up(job)
	disks = {'one': ['one'], 'two': ['two']} if shape == 'on_a_disk_of_its_own' else {'one': ['one', 'two']}
	out, branches = pooled(tmp_path, fake_pool, disks, other_filesystem)
	top = os.path.dirname(out)
	target = os.path.join(top, 'proj')
	shut = branches['two']
	synced = []
	monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(path))
	os.chmod(shut, 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', top, '--version', '0')
	finally:
		os.chmod(shut, 0o755)
	assert code == 0 and 'FAILED' not in stdout, stdout
	error = PermissionError(errno.EACCES, os.strerror(errno.EACCES), shut)
	warned = [f'WARNING proj: could not sync {shut}: {error}; what was restored there is not known to be on disk'] if shape == 'on_a_disk_of_its_own' else []
	assert [line for line in stdout.splitlines() if line.startswith('WARNING')] == warned, stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	if shape != 'on_a_disk_of_its_own':
		# besides the restore's own syncs (named by its folder), the marker's folders on branch two through the claim's handle of branch
		# one, named by their disk
		assert os.path.dirname(branches['one']) in synced, synced


@pytest.mark.unit
@pytest.mark.parametrize('through', [pytest.param('a_handle', marks=needs_unreadable), 'its_path'])
def test_a_failed_sync_of_the_markers_folders_after_a_stops_own_sync_fails_the_restore_and_is_recorded(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem, through):
	# fails on c6b86a0 (no FAILED line: the stop said a run again copies everything again, with no word of why, while the marker it
	# left said its copies are on disk): a run stopped by a signal as its second copy starts writes what it copied out through the
	# claim's handles, which passes, and rewrites its marker without the claim's record; that marker's folder sync fails EIO (a
	# stand-in, once), through the claim's handle of branch two (a_handle: R44's healthy shape, out on it mode 000), or by its path off
	# a pool (its_path). c6b86a0 dropped that error (contextlib.suppress), and the marker, renamed into place before its folders' sync,
	# said synced, so a run again would keep what is there and --accept would hand it over, though the error was reported once, to
	# this run. From Task 15's fix round 11 (R49) the stop's step fails as the step after the sync does: its FAILED line, then the
	# marker records a failed sync (write_error()), as the stop's line says. [a_handle] From round 0.56.3 the restore says first that
	# it cannot look at its folder on branch two (warn_left_copies())
	backed_up(job)
	if through == 'a_handle':
		out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
		shut = os.path.join(branches['two'], 'out')
		os.makedirs(shut)
	else:
		out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marked = []
	if through == 'a_handle':
		def syncing(fd, path=None):
			if path != target:
				# the marker's, through the claim's handle of branch two: the claim's first, the stop's rewrite second
				marked.append(path)
				if len(marked) == 2:
					raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		monkeypatch.setattr(rv, 'syncfs_fd', syncing)
		error = OSError(errno.EIO, os.strerror(errno.EIO), os.path.dirname(branches['two']))
	else:
		synced = []
		monkeypatch.setattr(rv, 'syncfs_fd', lambda fd, path=None: synced.append(path))
		fsync_target_folder = rv.fsync_target_folder

		def fsyncing(path, denied=None):
			# the first once the stop's own sync passed: the stop's rewrite's
			if synced and not marked:
				marked.append(path)
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return fsync_target_folder(path, denied)
		monkeypatch.setattr(rv, 'fsync_target_folder', fsyncing)
		error = OSError(errno.EIO, os.strerror(errno.EIO), target)
	if through == 'a_handle':
		os.chmod(shut, 0)
	try:
		code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
	finally:
		if through == 'a_handle':
			os.chmod(shut, 0o755)
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	said = [untold_line(os.path.dirname(out), target, f"{shut}/proj: {os.strerror(errno.EACCES)}")[:-1]] if through == 'a_handle' else []
	assert err.splitlines() == [*said, stopping_line(target), f'FAILED proj: its marker could not be rewritten and made durable after the sync: {error}', recopy_line(target)], err
	assert marker_of(target).get('recopy') == 'sync failed' and 'unsynced' not in marker_of(target)


@pytest.mark.unit
def test_a_failed_rewrite_of_the_marker_for_the_entries_it_names_on_the_way_out_fails_the_restore(job, tmp_path, capsys, monkeypatch):
	# fails on c6b86a0 (no FAILED line: the error was dropped): a run whose sync failed left a marker that records a failed sync and names
	# a.txt as copied without all of its metadata; the run again copies everything again, a.txt among the first, so the marker it leaves
	# no longer names it, and a signal stops it as its second copy starts. A recopy not done needs no sync on its way out, and the marker
	# is rewritten there for the entries it names, its folder's fsync failing EIO (a stand-in, once). From Task 15's fix round 11 (R49,
	# docs-2 5) that rewrite's error fails the restore as the step after a sync does ("rewritten and made durable", as no sync came before
	# it), and the marker records a failed sync, as it did
	backed_up(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	copy_command = rv.copy_command

	def unset(source, dest):
		if source.endswith('a.txt'):
			return ['sh', '-c', f'cp -a "{source}" "{dest}" && echo "cp: failed to preserve ownership for \'{dest}\': Operation not permitted" >&2; exit 1']
		return copy_command(source, dest)
	with monkeypatch.context() as failing:
		failing.setattr(rv, 'copy_command', unset)
		record(failing, fail=write_error)
		code, _, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and (marker_of(target).get('recopy'), marker_of(target).get('unset')) == ('sync failed', ['proj/a.txt']), marker_of(target)
	fsync_target_folder = rv.fsync_target_folder
	failed = []

	def fsyncing(path, denied=None):
		if rv.RESTORE_STOP.is_set() and not failed:
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return fsync_target_folder(path, denied)
	monkeypatch.setattr(rv, 'fsync_target_folder', fsyncing)
	code, stdout, err = stopped_at_its_second_copy(job, tmp_path, capsys, monkeypatch, out)
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '') and failed == [target], err
	error = OSError(errno.EIO, os.strerror(errno.EIO), target)
	assert err.splitlines() == [f'FAILED proj: its marker could not be rewritten and made durable: {error}', recopy_line(target)], err
	assert marker_of(target).get('recopy') == 'sync failed' and 'unset' not in marker_of(target)


@pytest.mark.unit
def test_the_marker_gone_at_the_targets_step_of_a_whole_job_in_place_says_what_a_run_there_takes(job, tmp_path, capsys, monkeypatch):
	# fails on c6b86a0 (its last line: `...; if its marker was removed, nothing is left that a run can finish: move it aside and restore
	# again`): the whole job restored in place into its emptied monitored path (a replaced disk), the marker removed right after the
	# hand-over's look before the target's own step, as test_the_marker_gone_at_the_targets_step_is_taken_as_a_move does it. The monitored
	# path is not moved aside (often a mount point), and a plain run there is refused while it is not empty (require_empty_root()). From
	# Task 15's fix round 11 (R50) the way on for a marker removed says what that takes: the whole job into a folder, or in place once
	# the monitored path is empty
	backed_up(job)
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor)
	target = os.path.realpath(job.monitor)
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	folder_looks = rv.folder_looks
	removed = []

	def looks(*args, **kwargs):
		look = folder_looks(*args, **kwargs)

		def looking(at_target=False):
			look(at_target)
			if at_target:
				removed.append(True)
				os.unlink(marker)
		return looking
	monkeypatch.setattr(rv, 'folder_looks', looks)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert removed and code == rv.EXIT_COMMAND_FAILED, stdout
	line = f'FAILED .: {rv.RESTORE_MARKER_NAME} was not found in {target} as the restore was to remove it (the folder unmounted, or another mounted over it, or the marker removed)'
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [line], stdout
	assert stdout.splitlines()[-1] == f'If {target} was unmounted or mounted over, run the same restore again with --accept once it is on its own filesystem again; if its marker was removed, nothing is left that a run can finish: restore the whole job into a folder instead, or in place once it is empty. {rv.unfinished_note(target)}'
	# what that run says there, as the way on says: the monitored path, not empty, is refused
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and f'{target} is not empty: ' in err, err


@pytest.mark.unit
@pytest.mark.parametrize('then', ['removed', 'a_file_in_its_place'])
def test_a_folder_gone_at_the_hand_over_of_a_whole_job_in_place_says_what_a_run_there_takes(job, tmp_path, capsys, monkeypatch, then):
	# fails on c6b86a0 (its line: `...: restore it again into another folder, or move <monitored path> aside and restore again`): the
	# whole job restored in place into its emptied monitored path (a replaced disk), proj/empty removed as the hand-over starts, or a
	# file put in its place, as test_a_folder_gone_at_its_hand_over_fails_the_restore does it. The monitored path is not moved aside (often
	# a mount point), and a plain run there is refused while it is not empty (require_empty_root()). From Task 15's fix round 11 (R50's
	# handling, by the same test: rel empty, a target no restore made) the line's second way says what that takes: the whole job into a
	# folder instead, or in place once the monitored path is empty
	seed_monitor(job, {'proj/a.txt': 'a' * 5000, 'proj/sub/b.txt': 'b', 'proj/empty/': None})
	run_backup(job)
	write_rule(job)
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor)
	target = os.path.realpath(job.monitor)
	gone = os.path.join(target, 'proj', 'empty')

	def replacing():
		os.rmdir(gone)
		if then == 'a_file_in_its_place':
			open(gone, 'w').close()
	ran = at_the_hand_over(monkeypatch, replacing)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout
	if then == 'removed':
		seen = f'gone from where the restore made it, with what was restored in it ({FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), gone)})'
	else:
		seen = f'something else is in its place, not the folder the restore made with what was restored in it ({NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), gone)})'
	line = f'FAILED proj/empty: {seen}: restore it again into another folder, or the whole job into a folder instead, or in place once {target} is empty'
	assert [said for said in stdout.splitlines() if said.startswith(('FAILED', 'WARNING'))] == [line], stdout
	assert stdout.splitlines()[-1] == line and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)), stdout


# the same on real disks (the test VM): a real mergerfs, a branch added and taken out through its control file, a loop disk unmounted
# lazily. These run as root in the VM gate, and are skipped in the container

@pytest.mark.privileged
@needs_mergerfs
@needs_mount
@pytest.mark.parametrize('then', ['taken_out', 'taken_out_and_unmounted', 'unmounted_while_listed'])
def test_a_disk_that_joins_a_real_pool_after_a_look_and_leaves_before_the_sync_fails_the_restore(job, tmp_path, capsys, monkeypatch, then):
	# spec 6's first two VM cases: test_a_disk_that_joins_the_pool_after_a_look_and_leaves_before_the_sync_fails_the_restore on a real
	# mergerfs of two f2fs disks, the disk a real tmpfs added to the pool through its control file as the second copy starts, a copy
	# placed on it at the restore's folder; as the sync begins it is taken out through the control file, or unmounted lazily, or both.
	# 1849cb8 says done. From round 0.56.4 the look after that copy says that the disk joined, and stops the restore before the copy goes in place
	backed_up(job)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	with real_pool() as root, ScratchTmpfs(os.path.join(root, 'new')) as extra:
		pool = os.path.join(root, 'vault')
		control = os.path.join(pool, rv.MERGERFS_CONTROL_FILE)
		out = os.path.join(pool, 'out')
		os.makedirs(out)
		target = os.path.join(out, 'proj')
		before = rv.read_pool_branches(pool)
		listed = []

		def joining():
			os.setxattr(control, 'user.mergerfs.branches', os.fsencode('+>' + extra.folder))
			listed.extend(branch for branch in rv.read_pool_branches(pool) if branch not in before)
			# a copy placed on it, as mergerfs's create policy can put one there
			os.makedirs(os.path.join(extra.folder, 'out', 'proj'), exist_ok=True)
			with open(os.path.join(extra.folder, 'out', 'proj', 'placed.txt'), 'w') as f:
				f.write('placed')
		made = at_the_copy(monkeypatch, 2, joining)

		def leaving():
			if then != 'unmounted_while_listed':
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + listed[0]))
			if then != 'taken_out':
				extra.unmount()
		ran = syncing_once_then(monkeypatch, leaving)
		try:
			code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		finally:
			if listed and listed[0] in rv.read_pool_branches(pool):
				os.setxattr(control, 'user.mergerfs.branches', os.fsencode('-' + listed[0]))
		assert ran and len(made) == 2 and len(listed) == 1 and code == rv.EXIT_COMMAND_FAILED, stdout
		assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [joined_line(listed[0])]
		# the marker written again after the stop stays on a disk the restore began on, saying its copies are on disk
		assert not {'unsynced', 'recopy'} & set(marker_of(target))
		assert stdout.splitlines()[-1].startswith('The restore stopped before it finished: run the same restore again to go on.')


@pytest.mark.privileged
@needs_ext4
def test_a_restore_onto_a_loop_disk_unmounted_lazily_stops_at_the_next_look(job, tmp_path, capsys, monkeypatch):
	# spec 6's third VM case: the restore's folder on an ext4 loop disk, unmounted lazily (umount -l) as the second copy starts, after
	# the first batch's look. The look after the second batch finds the folder on the filesystem under the mount point and stops the
	# restore, FAILED: no copy is put in place there, the one that was starting is removed (from round 0.56.4; until then it stayed), and no marker is written. 1849cb8 copies on into it until its
	# walk ends
	backed_up_more(job)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	# the folder under the mount point holds the restore's folders, as one a disk was mounted over can, so the copies after the unmount
	# land there unhindered
	for folder in ('sub', 'more'):
		os.makedirs(os.path.join(target, folder))
	with LoopImage(os.path.join(SCRATCH, 'restore-look'), 64, mount_point=out, filesystem='ext4'):
		made = at_the_copy(monkeypatch, 2, lambda: subprocess.run(['umount', '-l', out], check=True))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED, stdout
	assert len(made) == 2, made
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	written = sorted(os.path.relpath(os.path.join(folder, name), target) for folder, _, names in os.walk(target) for name in names)
	assert written == []


@pytest.mark.privileged
@needs_mergerfs
def test_a_real_pool_whose_disks_cannot_be_listed_at_a_look_stops_the_restore_and_a_run_again_goes_on(job, tmp_path, capsys, monkeypatch):
	# spec 6's fourth VM case: test_a_pool_whose_disks_cannot_be_listed_at_a_look_stops_the_restore_and_a_run_again_goes_on on a real
	# mergerfs, the getxattr of its control file at the look after the first batch failing with EIO (a stand-in for read_pool_branches(),
	# once). 1849cb8 says done
	backed_up(job)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	with real_pool() as root:
		pool = os.path.join(root, 'vault')
		out = os.path.join(pool, 'out')
		os.makedirs(out)
		target = os.path.join(out, 'proj')
		error = OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(os.path.realpath(pool), rv.MERGERFS_CONTROL_FILE))
		armed = []
		read_pool_branches = rv.read_pool_branches

		def reading(mount_point):
			if armed:
				armed.clear()
				raise error
			return read_pool_branches(mount_point)
		monkeypatch.setattr(rv, 'read_pool_branches', reading)
		made = at_the_copy(monkeypatch, 1, lambda: armed.append(True))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		assert code == rv.EXIT_COMMAND_FAILED and len(made) == 1 and 'Traceback' not in stdout + err, stdout + err
		assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unlisted_line(os.path.realpath(pool), error)]
		assert 'unsynced' not in marker_of(target) and 'recopy' not in marker_of(target)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		assert (code, err) == (0, ''), stdout
		assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.privileged
@needs_ext4
def test_accept_on_a_loop_disk_unmounted_lazily_ends_at_its_first_look(job, tmp_path, capsys, monkeypatch):
	# spec 6's fifth VM case: --accept on a restore's output on an ext4 loop disk, unmounted lazily as it begins its walk, its claim made:
	# with RESTORE_COPY_BATCH at 1 it ends at its first look, before the target's own partial files are looked for, FAILED, and writes
	# nothing on the filesystem under the mount point. 1849cb8 looks for partial files there, in each folder, then fails at its sync
	backed_up(job)
	out = destination(tmp_path)
	# under the mount point, as one a disk was mounted over can hold it
	os.makedirs(os.path.join(out, 'proj', 'sub'))
	with LoopImage(os.path.join(SCRATCH, 'accept-look'), 64, mount_point=out, filesystem='ext4'):
		target = unfinished(job, tmp_path, capsys, monkeypatch, out=out)
		monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		cleared = cleared_folders(monkeypatch)
		ran = stopping_at_the_walk(monkeypatch, lambda: subprocess.run(['umount', '-l', out], check=True))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [filesystem_line(target)]
	assert cleared == []
	assert stdout.splitlines()[0].startswith(f'Did not keep {target} as it is')
	assert sorted(os.listdir(target)) == ['sub'] and os.listdir(os.path.join(target, 'sub')) == []


@pytest.fixture
def off_the_root():
	'''
	A folder under REVERB_SCRATCH for the branches of a real pool that are plain folders, removed at the end: the basetemp can be on the root
	filesystem, where a restore takes such a branch for a bare mount point and is refused (round 0.56.3).
	'''
	os.makedirs(SCRATCH, exist_ok=True)
	folder = tempfile.mkdtemp(prefix='restore-pool-', dir=SCRATCH)
	yield pathlib.Path(folder)
	shutil.rmtree(folder)


@contextlib.contextmanager
def a_real_pool(tmp_path, branches, options=MERGERFS_OPTIONS):
	'''
	A real mergerfs at tmp_path/pool over branches (folders), with options, by default the pool tests' (category.create=pfrd, a random
	pick per new file); its mount point.
	'''
	pool = str(tmp_path / 'pool')
	os.makedirs(pool)
	subprocess.run(['mergerfs', ':'.join(str(branch) for branch in branches), pool, '-o', options], check=True)
	try:
		yield pool
	finally:
		subprocess.run(['fusermount3', '-u', '-z', pool], check=True)


@pytest.mark.privileged
@needs_mergerfs
@needs_ext4
@pytest.mark.skipif(not UNIQUE_MOUNT_IDS, reason='needs unique mount ids (a kernel of 6.8 or later): before, a place is told by its st_dev alone')
def test_a_real_branch_unmounted_lazily_and_mounted_again_during_the_restore_fails_it(job, tmp_path, capsys, monkeypatch, off_the_root):
	# R30 on the real thing, test_a_branch_whose_disk_was_mounted_again_at_its_place_fails_the_restore's case: a real mergerfs over a folder
	# of REVERB_SCRATCH's filesystem (a) and an ext4 loop disk mounted at another folder of it (b). As the second copy starts, the first
	# placed (a batch of 1), b is unmounted lazily (umount -l; the restore's handle keeps it alive), the test itself writes a file where
	# the pool would put one then, under b's bare mount point (placed.txt stands for a copy made in the gap), and b is mounted again at
	# the same point: the same superblock, its st_dev the same, hiding that file. All within that copy's call, so no write of the
	# restore's own falls in the gap, wherever the pool's create policy (pfrd, a random pick) puts it. 9794879 says done (it told a
	# place by st_dev alone); the mount id differs, so the restore fails as unmounted, named by b (from Task 15's fix round 5 at the
	# look after that copy, R35, the sync after it failing too, unsaid)
	backed_up_more(job)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	branch_a, branch_b = off_the_root / 'a', off_the_root / 'b'
	os.makedirs(branch_a / 'out')
	with LoopImage(os.path.join(SCRATCH, 'remount'), 64, mount_point=str(branch_b), filesystem='ext4') as disk:
		os.makedirs(branch_b / 'out')
		with a_real_pool(tmp_path, [branch_a, branch_b]) as pool:
			listed = [branch for branch in rv.read_pool_branches(pool) if os.path.realpath(branch) == os.path.realpath(branch_b)]
			out = os.path.join(pool, 'out')
			made = []
			copy_command = rv.copy_command

			def copying(source, dest):
				made.append(source)
				if len(made) == 2:
					subprocess.run(['umount', '-l', str(branch_b)], check=True)
					os.makedirs(branch_b / 'out' / 'proj', exist_ok=True)
					(branch_b / 'out' / 'proj' / 'placed.txt').write_text('placed')
					disk.mount()
				return copy_command(source, dest)
			monkeypatch.setattr(rv, 'copy_command', copying)
			code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
			# the gap's file is hidden under the disk mounted again
			hidden = not os.path.lexists(branch_b / 'out' / 'proj' / 'placed.txt')
	# the walk stops at the look after the second copy (a batch of 1: the look after the first finds b as the claim did, the remount
	# comes inside the second copy's call, before its copy starts), so no third copy starts (R35); d33df21, whose looks judged no
	# place recorded with an identity, copied all six
	assert len(made) == 2 and len(listed) == 1 and hidden, made
	assert code == rv.EXIT_COMMAND_FAILED, stdout
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(listed[0])]


@pytest.mark.privileged
@needs_mergerfs
@pytest.mark.parametrize('when', ['before_the_restore', 'at_the_first_copy'])
def test_a_real_pool_listing_a_branch_whose_folder_is_gone(job, tmp_path, capsys, monkeypatch, when, off_the_root):
	# the VM probe of fix round 2's P2: real mergerfs keeps listing a branch whose folder was removed. A pool of two folders of the
	# filesystem of REVERB_SCRATCH, the restore's out on a alone, b removed before the restore: the whole tree is on a, nothing can land on b,
	# and the restore is done (fails on 9794879: was unmounted, at every run). b removed as the first copy starts, there at the claim:
	# a branch gone since counts as replaced, so the restore fails as unmounted, and the run again, which finds no b at its claim,
	# finishes. The pool creates by epmfs (an existing path, most free space), so with out on a alone the target and every copy are made
	# on a: what fails is the look at b alone (before the copies go in place, from round 0.56.4, and the sync's), not a copy the pool happened to send to b
	# (pfrd's random pick). From round 0.56.3 the
	# restore that ends says on stderr that b is not there (warn_left_copies())
	backed_up(job)
	branch_a, branch_b = off_the_root / 'a', off_the_root / 'b'
	os.makedirs(branch_a / 'out')
	branch_b.mkdir()
	with a_real_pool(tmp_path, [branch_a, branch_b], MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=epmfs')) as pool:
		listed = [branch for branch in rv.read_pool_branches(pool) if os.path.realpath(branch) == os.path.realpath(branch_b)]
		out = os.path.join(pool, 'out')
		target = os.path.join(out, 'proj')
		if when == 'before_the_restore':
			os.rmdir(branch_b)
		else:
			at_the_first_copy(monkeypatch, lambda: shutil.rmtree(branch_b))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		still = rv.read_pool_branches(pool)
		if when == 'at_the_first_copy':
			assert code == rv.EXIT_COMMAND_FAILED, stdout
			assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unmounted_line(listed[0])]
			code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		assert len(listed) == 1 and listed[0] in still, still
		assert (code, err) == (0, gone_line(listed[0], os.path.realpath(pool), os.path.realpath(target))), stdout
		assert 'FAILED' not in stdout
		assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


# spec §13 on a real mergerfs (the test VM, as its probe ran it): a run again at once after a restore that failed as its disk went. The pool
# creates by ff (first found), so a pool of b, listed first, and a, holding out (a_real_pool keeps the order given), puts the claim's
# mkdir, the marker and every copy on b, and b removed at the first copy fails the run every time (under pfrd the folder can land on a,
# and the run finishes). Its name and attribute caches at 5 s outlast the failed run (about 0.1 to 0.3 s in the VM, with room on a
# loaded one), where the default 1 s is a race
CACHED_FF_OPTIONS = MERGERFS_OPTIONS.replace('category.create=pfrd', 'category.create=ff') + ',cache.entry=5,cache.attr=5'


def failed_as_its_first_disk_went(job, tmp_path, capsys, monkeypatch, pool, branch_a, branch_b, before=None):
	'''
	The failed run of spec §13's VM tests: a folder restore of proj into out on pool, b removed as its first copy starts (before(target)
	run just before). The target, whose name the kernel's cache still shows, on neither disk.
	'''
	out = os.path.join(pool, 'out')
	target = os.path.join(out, 'proj')

	def removing():
		if before is not None:
			before(target)
		shutil.rmtree(branch_b)
	ran = at_the_first_copy(monkeypatch, removing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert os.path.lexists(target) and not os.path.lexists(branch_a / 'out' / 'proj') and not os.path.lexists(branch_b), stdout
	return target


def kinds(top):
	'''Every name under top, by its path below top, with its type (the file type bits of its lstat).'''
	found = {}
	for folder, names, files in os.walk(top):
		for name in names + files:
			path = os.path.join(folder, name)
			found[os.path.relpath(path, top)] = stat.S_IFMT(os.lstat(path).st_mode)
	return found


def restored_whole(job, target):
	'''
	proj at target as the monitored folder holds it: the same names with the same types, nothing more (a partial copy or a stray
	file left would show), every file's bytes, and no marker.
	'''
	if kinds(target) != kinds(os.path.join(job.monitor, 'proj')):
		return False
	for rel in FILES:
		with open(os.path.join(os.path.dirname(target), rel), 'rb') as f, open(os.path.join(job.monitor, rel), 'rb') as g:
			if f.read() != g.read():
				return False
	return not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.privileged
@needs_mergerfs
def test_a_run_again_at_once_after_a_failed_restore_on_a_real_pool_is_not_refused(job, tmp_path, capsys, monkeypatch, off_the_root):
	# FAILS: 0.55.8 exits 2 at the run again, '<target> already exists: restore into another folder, or move it out of the way first':
	# its check_target() looked with an lstat, which the kernel answers from its FUSE name cache for the pool's cache times, so it saw
	# the failed run's folder, gone with b (when the cache still holds the marker's name and attributes too, its read of the marker
	# refuses first: '<marker> cannot be read as a restore marker: [Errno 2] ...', the test below). there_now()'s statx goes to
	# mergerfs, which finds none: the run again makes its folder on a and finishes, saying from round 0.56.3 that b is not there
	# (warn_left_copies())
	backed_up(job)
	branch_a, branch_b = off_the_root / 'a', off_the_root / 'b'
	os.makedirs(branch_a / 'out')
	branch_b.mkdir()
	with a_real_pool(tmp_path, [branch_b, branch_a], CACHED_FF_OPTIONS) as pool:
		target = failed_as_its_first_disk_went(job, tmp_path, capsys, monkeypatch, pool, branch_a, branch_b)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
		assert (code, err) == (0, gone_line(rv.read_pool_branches(pool)[0], os.path.realpath(pool), os.path.realpath(target))), stdout
		assert 'FAILED' not in stdout and restored_whole(job, target), stdout


@pytest.mark.privileged
@needs_mergerfs
def test_a_run_again_whose_marker_only_the_cache_holds_is_not_refused(job, tmp_path, capsys, monkeypatch, off_the_root):
	# FAILS: 0.55.8 exits 2 at the run again, '<marker> cannot be read as a restore marker: [Errno 2] ...': the failed run's copy hook
	# lstats the marker just before b goes, as a resumed run's look at it does, so the run again's lstat finds it in the kernel's
	# cache, and its open, which goes to mergerfs, finds none. read_restore_marker() takes that for no marker, and there_now() finds no
	# folder: the run again makes its folder afresh on a and finishes, with the line of the test above, whose pool this is
	backed_up(job)
	branch_a, branch_b = off_the_root / 'a', off_the_root / 'b'
	os.makedirs(branch_a / 'out')
	branch_b.mkdir()
	with a_real_pool(tmp_path, [branch_b, branch_a], CACHED_FF_OPTIONS) as pool:
		target = failed_as_its_first_disk_went(job, tmp_path, capsys, monkeypatch, pool, branch_a, branch_b,
			lambda target: os.lstat(os.path.join(target, rv.RESTORE_MARKER_NAME)))
		assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
		assert (code, err) == (0, gone_line(rv.read_pool_branches(pool)[0], os.path.realpath(pool), os.path.realpath(target))), stdout
		assert 'FAILED' not in stdout and restored_whole(job, target), stdout
