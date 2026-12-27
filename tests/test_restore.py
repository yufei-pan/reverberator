import contextlib
import ctypes
import errno
import fcntl
import io
import os
import re
import shutil
import signal
import subprocess
import sqlite3
import stat
import sys
import threading
import time
import uuid
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.conftest import HANG_SECONDS, note_wait_seconds
from tests.harness import as_an_older_release_wrote, reads_the_file_before, seed_monitor, run_backup, event_entry, write_rule, rule_row, write_committed_version, write_tree, create_job, JobPaths
from tests.test_manifest import vaults_named
from tests.test_history import (a_commit_cut_before_its_placement, a_kept_refusal, a_version_folder_with_no_change_list, checked, committed_unplaced,
	cut_shape, cut_warning, daemon_refusal, fourth_rule, hand_over_by_hand, handed_over, a_whole_list_waits, no_folder_with_no_list_reads, reads_counted,
	recorded_in, REFUSED, WAITING_STATES)
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)

pytestmark = pytest.mark.unit

T0 = '2021-01-01_00-00-00_-0800'
T1 = '2021-01-02_00-00-00_-0800'
T2 = '2021-01-03_00-00-00_-0800'


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


class Terminal(io.StringIO):
	'''A stream that says it is a terminal.'''
	def isatty(self):
		return True


def write(job, rel, content):
	path = os.path.join(job.monitor, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w', encoding='utf-8') as f:
		f.write(content)


def backup(job, *entries, **kwargs):
	'''One backup of the entries, each (rel, event) or (rel, 'move', source rel).'''
	return run_backup(job, OrderedDict(event_entry(job, *entry) for entry in entries), **kwargs)


def versions(job):
	return rv.list_versions(job.job_vault)


def version_path(job, number):
	return {v.number: v.path for v in versions(job)}[number]


def restore(tmp_path, capsys, path, *extra):
	# what building the vault logged is not the command's output
	capsys.readouterr()
	code = rv.run_command(['restore', path, *extra, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def destination(tmp_path, name='out'):
	path = tmp_path / name
	path.mkdir()
	return str(path)


def tree(top):
	'''What is under top: a file's text, a symlink's ('->', text), None for a folder (its rel ending with /).'''
	found = {}
	for folder, names, files in os.walk(top):
		for name in names + files:
			path = os.path.join(folder, name)
			rel = os.path.relpath(path, top)
			if os.path.islink(path):
				found[rel] = ('->', os.readlink(path))
			elif os.path.isdir(path):
				found[rel + '/'] = None
			else:
				with open(path, encoding='utf-8') as f:
					found[rel] = f.read()
	return found


def marked_tree(top):
	'''tree(top) of a folder restore that did not complete, which keeps its marker at the top: without it.'''
	found = tree(top)
	assert found.pop(rv.RESTORE_MARKER_NAME, None) is not None, f'no marker in {top}'
	return found


def snapshot(top):
	found = {}
	for folder, names, files in os.walk(top):
		for name in names + files:
			path = os.path.join(folder, name)
			st = os.lstat(path)
			found[path] = (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_uid, st.st_gid, os.readlink(path) if os.path.islink(path) else None)
	return found


def partial_files(top):
	return [name for _, names, files in os.walk(top) for name in names + files if name.endswith(rv.PARTIAL_COPY_SUFFIX)]


def three_versions(job):
	'''V0, V1 and V2 a day apart, each with its own copy of a.txt (v0, v1, v2).'''
	write_committed_version(job, 0, {'a.txt': 'v0'}, timestamp=T0, current=False)
	write_committed_version(job, 1, {'a.txt': 'v1'}, timestamp=T1, current=False)
	write_committed_version(job, 2, {'a.txt': 'v2'}, timestamp=T2)
	write_rule(job)


def test_restore_file_to_a_destination(job, tmp_path, capsys):
	seed_monitor(job, {'a.txt': 'hello', 'b.txt': 'b'})
	path = f'{job.monitor}/a.txt'
	os.chmod(path, 0o640)
	os.utime(path, ns=(1_600_000_000_123_456_789, 1_600_000_000_123_456_789))
	if os.geteuid() == 0:
		os.chown(path, 1234, 2345)
	run_backup(job)
	write(job, 'b.txt', 'b1')
	backup(job, ('b.txt', 'modify'))
	write_rule(job)
	# V0 reads a.txt by a link forward to V1's copy
	assert reads_the_file_before(version_path(job, 1), 'a.txt')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, path, out, '--version', '0')
	assert (code, err) == (0, '')
	restored = os.path.join(out, 'a.txt')
	st, copy = os.lstat(restored), os.lstat(os.path.join(version_path(job, 1), 'a.txt'))
	assert stat.S_ISREG(st.st_mode)
	with open(restored, encoding='utf-8') as f:
		assert f.read() == 'hello'
	assert (st.st_mode, st.st_mtime_ns, st.st_uid, st.st_gid) == (copy.st_mode, copy.st_mtime_ns, copy.st_uid, copy.st_gid)
	assert stdout == f'Restored 1 entries ({rv.show_size(5)}) from V0 to {restored}\n'
	assert os.listdir(out) == ['a.txt']


def test_restore_folder_to_a_destination(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', 'proj/empty/': None, 'other.txt': 'o'})
	os.symlink('sub/b.txt', f'{job.monitor}/proj/link')
	os.symlink('sub', f'{job.monitor}/proj/dirlink')
	os.chmod(f'{job.monitor}/proj/sub', 0o750)
	run_backup(job)
	write(job, 'proj/a.txt', 'a2')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '1')
	assert (code, err) == (0, '')
	target = os.path.join(out, 'proj')
	assert tree(target) == {'a.txt': 'a2', 'sub/': None, 'sub/b.txt': 'b', 'empty/': None,
		'link': ('->', 'sub/b.txt'), 'dirlink': ('->', 'sub')}
	held = os.path.join(version_path(job, 1), 'proj')
	for rel in ('', 'sub', 'empty'):
		st, copy = os.lstat(os.path.join(target, rel)), os.lstat(os.path.join(held, rel))
		assert (st.st_mode, st.st_mtime_ns, st.st_uid, st.st_gid) == (copy.st_mode, copy.st_mtime_ns, copy.st_uid, copy.st_gid), rel
	assert stdout == f'Restored 7 entries ({rv.show_size(3)}) from V1 to {target}\n'
	assert partial_files(out) == []


def test_restore_picks_by_number_and_time(job, tmp_path, capsys):
	three_versions(job)
	path = f'{job.monitor}/a.txt'

	def restored(name, *extra):
		out = destination(tmp_path, name)
		code, _, err = restore(tmp_path, capsys, path, out, *extra)
		if code:
			assert os.listdir(out) == []
			return code, err
		with open(os.path.join(out, 'a.txt'), encoding='utf-8') as f:
			return code, f.read()
	assert restored('number', '--version', '1') == (0, 'v1')
	assert restored('between', '--at', '2021-01-02_12-00-00_-0800') == (0, 'v1')
	assert restored('exactly', '--at', T2) == (0, 'v2')
	# a time without an offset is local time
	t1 = versions(job)[1].timestamp
	assert restored('local', '--at', time.strftime('%Y-%m-%d %H:%M', time.localtime(t1 + 3600))) == (0, 'v1')
	code, err = restored('before', '--at', '2020-12-31_00-00-00_-0800')
	assert code == rv.EXIT_USAGE and 'V0-V2' in err
	code, err = restored('not_kept', '--version', '7')
	assert code == rv.EXIT_USAGE and 'V7 is not kept' in err and 'V0-V2' in err
	code, err = restored('both', '--version', '1', '--at', T1)
	assert code == rv.EXIT_USAGE and 'not both' in err
	code, err = restored('unreadable_time', '--at', 'yesterday')
	assert code == rv.EXIT_USAGE and 'yesterday' in err


def test_restore_without_a_terminal_needs_a_version(job, tmp_path, capsys, monkeypatch):
	three_versions(job)
	monkeypatch.setattr(sys, 'stdin', io.StringIO('1\n'))
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out)
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert '--version' in err and '--at' in err
	assert os.listdir(out) == []


def test_restore_picker_reads_a_choice(job):
	three_versions(job)
	kept = versions(job)
	candidates = rv.restore_candidates(job.job_vault, kept, job.monitor, 'a.txt', 'file')
	assert [row.version.number for row in candidates] == [2, 1, 0]
	holds = lambda version: True
	shown = io.StringIO()
	assert rv.choose_version(candidates, kept, holds, stdin=Terminal('2\n'), stderr=shown) == kept[1]
	lines = shown.getvalue().split('\n')
	assert lines[1:4] == [f'  {number}  {rv.format_history_row(row, "file")}' for number, row in enumerate(candidates, 1)]
	assert lines[4].startswith('Restore which version?')
	# a wrong answer is asked again
	assert rv.choose_version(candidates, kept, holds, stdin=Terminal('9\nx\n3\n'), stderr=io.StringIO()) == kept[0]
	for answer in ('q\n', ''):
		with pytest.raises(rv.CommandError) as cancelled:
			rv.choose_version(candidates, kept, holds, stdin=Terminal(answer), stderr=io.StringIO())
		assert cancelled.value.code == rv.EXIT_COMMAND_FAILED
	# one candidate is used, and named
	shown = io.StringIO()
	assert rv.choose_version(candidates[:1], kept, holds, stdin=Terminal(''), stderr=shown) == kept[2]
	assert rv.format_history_row(candidates[0], 'file') in shown.getvalue()
	# a version that does not hold the path names the ones that do
	with pytest.raises(rv.CommandError) as refused:
		rv.choose_version(candidates, kept, lambda version: version.number != 1, version=1)
	assert refused.value.code == rv.EXIT_USAGE and 'V1 does not hold' in refused.value.message and 'V0, V2' in refused.value.message


def test_restore_refuses_an_existing_destination_name(job, tmp_path, capsys):
	three_versions(job)
	out = destination(tmp_path)
	with open(os.path.join(out, 'a.txt'), 'w', encoding='utf-8') as f:
		f.write('mine')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert 'already exists' in err
	assert tree(out) == {'a.txt': 'mine'}
	# a link there that leads nowhere is something there too
	os.remove(os.path.join(out, 'a.txt'))
	os.symlink('nowhere', os.path.join(out, 'a.txt'))
	assert restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')[0] == rv.EXIT_USAGE
	assert tree(out) == {'a.txt': ('->', 'nowhere')}


def test_a_name_only_a_cache_holds_is_not_taken_for_the_target(job, tmp_path, monkeypatch, capsys):
	# FAILS: 0.55.8 exits 2 (<target> already exists): check_target() took os.path.lexists(), which the kernel's FUSE name cache
	# answers on a mergerfs pool for its cache times after the folder went (spec §13), for the target being there. Here
	# os.path.lexists answers true for the absent target until the restore's mkdir, and there_now(), the look the kernel takes to
	# the filesystem, stands in to answer false for it, so a container whose seccomp blocks statx cannot fail it (the wiring)
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	made, asked = [], []
	lexists, mkdir = os.path.lexists, os.mkdir

	def cached(path):
		# the cache's answer, until the restore's own mkdir looks the name up again
		return True if os.fspath(path) == target and not made else lexists(path)

	def making(path, *args, **kwargs):
		if os.fspath(path) == target:
			made.append(path)
		return mkdir(path, *args, **kwargs)

	def fresh(path, **_):
		if path == target:
			asked.append(path)
			return False
		return lexists(path)
	monkeypatch.setattr(os.path, 'lexists', cached)
	monkeypatch.setattr(os, 'mkdir', making)
	monkeypatch.setattr(rv, 'there_now', fresh, raising=False)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert asked and made == [target]
	assert tree(target) == {'a.txt': 'a', 'sub/': None, 'sub/b.txt': 'b'}


def test_an_existing_target_whose_fresh_look_fails_is_refused_as_before(job, tmp_path, monkeypatch, capsys):
	# FAILS: ef2a0de exits 1 ('<target> appeared while restoring; left untouched'): its there_now() took any statx error for nothing
	# there, so a file target whose forced statx alone fails (EIO here; ESTALE, ENOTCONN, a FUSE daemon's or an NFS server's
	# refusal) read 'new', and the restore copied it and met it at the link. Only ENOENT or ENOTDIR says the name is gone; any other
	# error is answered by an lstat, the cached look, and a failure of that one but 'gone' reads as there too (when unsure, the target is
	# there; 0.55.8's os.path.lexists() read it as absent). Here the lstat finds the target, so it is refused at the start, nothing
	# written. The statx stand-in also records the mask the look asks: the link count, as links_now() asks it (FUSE answers a mask asking
	# for nothing from its cache, and NFS one asking for the type alone)
	three_versions(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'a.txt')
	with open(target, 'w', encoding='utf-8') as f:
		f.write('mine')
	real_statx, asked = rv.LIBC_STATX, []

	def statx(dirfd, path, flags, mask, buffer):
		if path == os.fsencode(target):
			asked.append((mask, flags))
			ctypes.set_errno(errno.EIO)
			return -1
		if real_statx is None:
			# a container whose seccomp blocks statx: every other look falls back as it does without one
			ctypes.set_errno(errno.ENOSYS)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')
	assert (code, stdout) == (rv.EXIT_USAGE, ''), err
	# AT_NO_AUTOMOUNT too (fails on a draft of round 0.56.4): a look at a name mounts nothing, and without it an SMB client can answer for up to a second that a name just made is not there
	assert 'already exists' in err and asked == [(rv.STATX_NLINK, rv.AT_SYMLINK_NOFOLLOW | 0x800 | rv.AT_STATX_FORCE_SYNC)]
	assert tree(out) == {'a.txt': 'mine'}


def test_there_now_reads_a_look_that_fails_as_there(tmp_path, monkeypatch):
	# FAILS on cefbb25: a statx that fails with EIO (or none at all) fell back to os.path.lexists(), which reads any failed look as absent,
	# so a target whose look failed was taken for nothing there, and the restore went on to copy over it where there is no hard link to meet
	# it at (test_a_restore_without_hard_links_never_renames_over_what_it_could_not_look_at), or met it at the link ("appeared while restoring").
	# Now an lstat decides, and any failure of it but "no such name" (ENOENT, ENOTDIR) is there: the start refuses the target or moves it aside,
	# as for one that is there
	present, absent = str(tmp_path / 'present'), str(tmp_path / 'absent')
	with open(present, 'w') as f:
		f.write('mine')
	real_statx, real_lstat = rv.LIBC_STATX, os.lstat

	def failing_statx(dirfd, path, flags, mask, buffer):
		ctypes.set_errno(errno.EIO)
		return -1

	def failing_lstat(path, *args, **kwargs):
		if os.fspath(path) in (present, absent):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	for statx in (failing_statx, None):
		monkeypatch.setattr(rv, 'LIBC_STATX', statx)
		# the lstat finds the name, or finds none
		assert rv.there_now(present) is True and rv.there_now(absent) is False
		# the lstat fails too: when unsure, it is there
		with monkeypatch.context() as failing:
			failing.setattr(os, 'lstat', failing_lstat)
			assert rv.there_now(present) is True and rv.there_now(absent) is True
	monkeypatch.setattr(rv, 'LIBC_STATX', real_statx)
	assert rv.there_now(present) is True and rv.there_now(absent) is False


@pytest.mark.parametrize('link', [True, False], ids=['no_hard_links', 'without_asking_for_one'])
def test_a_restore_without_hard_links_never_renames_over_what_it_could_not_look_at(link, tmp_path, monkeypatch):
	# place_new_entry() on a filesystem with no hard links (vfat, exFAT: link answers EPERM) once asked os.path.lexists(), which
	# reads a failed lstat as free, and renamed the copy over the file there: data lost, the restore reporting success. A look that fails
	# (EIO) raises its own error and the file stays as it was, with the copy left for the caller to discard; one that finds a name raises
	# FileExistsError, and a free name is renamed into. So with no link asked for, as inside a restore's own folder off a pool.
	# FAILS on a draft of round 0.56.4, which raised FileExistsError for the look that failed
	temp, dest = str(tmp_path / 'copy'), str(tmp_path / 'target')
	for path, text in ((temp, 'restored'), (dest, 'mine')):
		with open(path, 'w') as f:
			f.write(text)
	real_lstat, real_statx = os.lstat, rv.LIBC_STATX

	def linking(source, destination, *args, **kwargs):
		raise OSError(errno.EPERM, os.strerror(errno.EPERM), destination)

	def lstat(path, *args, **kwargs):
		if os.fspath(path) == dest and failing:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)

	def statx(dirfd, path, flags, mask, buffer):
		if path == os.fsencode(dest) and failing:
			ctypes.set_errno(errno.EIO)
			return -1
		if real_statx is None:
			ctypes.set_errno(errno.ENOSYS)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	failing = [True]
	monkeypatch.setattr(os, 'link', linking)
	monkeypatch.setattr(os, 'lstat', lstat)
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	with pytest.raises(OSError) as refused:
		rv.place_new_entry(temp, dest, link)
	assert refused.value.errno == errno.EIO
	with open(dest) as f:
		assert f.read() == 'mine'
	assert os.path.exists(temp)
	failing.clear()
	with pytest.raises(FileExistsError):
		rv.place_new_entry(temp, dest, link)
	os.remove(dest)
	assert rv.place_new_entry(temp, dest, link) is False
	with open(dest) as f:
		assert f.read() == 'restored'
	assert not os.path.exists(temp)


def test_a_restore_without_hard_links_takes_the_fresh_look_over_the_cached_one(tmp_path, monkeypatch):
	# FAILS on a draft of round 0.56.4: the fallback asked an lstat, which a FUSE filesystem can answer from the kernel's cache: a name free there and renamed over, though it
	# is on disk. The fresh look (there_now()) decides
	temp, dest = str(tmp_path / 'copy'), str(tmp_path / 'target')
	for path, text in ((temp, 'restored'), (dest, 'mine')):
		with open(path, 'w') as f:
			f.write(text)
	real_lstat = os.lstat

	def linking(source, destination, *args, **kwargs):
		raise OSError(errno.EPERM, os.strerror(errno.EPERM), destination)

	def cached(path, *args, **kwargs):
		if os.fspath(path) == dest:
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_lstat(path, *args, **kwargs)
	if rv.LIBC_STATX is None:
		pytest.skip('statx cannot be asked here, so the cached look is the only one')
	monkeypatch.setattr(os, 'link', linking)
	monkeypatch.setattr(os, 'lstat', cached)
	with pytest.raises(FileExistsError):
		rv.place_new_entry(temp, dest)
	with open(dest) as f:
		assert f.read() == 'mine'


@pytest.mark.parametrize('statx', [True, False], ids=['statx', 'the_cached_look'])
def test_a_name_too_long_for_the_target_is_not_there_and_fails_by_its_own_error(statx, tmp_path, monkeypatch):
	# FAILS: a look that ENAMETOOLONG ends counted as taken, so a copy whose name the target cannot hold 'appeared while restoring'. No look at the name comes before the copy
	# any more that would tell it. The rename's own error says it now, one that no run again fixes
	temp, dest = str(tmp_path / 'copy'), str(tmp_path / ('n' * 300))
	open(temp, 'w').close()
	if not statx:
		monkeypatch.setattr(rv, 'LIBC_STATX', None)
	assert rv.there_now(dest) is False
	with pytest.raises(OSError) as refused:
		rv.place_new_entry(temp, dest, False)
	assert refused.value.errno == errno.ENAMETOOLONG and os.path.exists(temp)


@pytest.mark.parametrize('code', [errno.EINVAL, errno.EILSEQ], ids=['EINVAL', 'EILSEQ'])
def test_a_name_the_target_cannot_hold_is_not_there_and_fails_by_its_own_error(code, tmp_path, monkeypatch):
	# FAILS where a look that fails is taken for a name there: 'appeared while restoring; left untouched'. A share answers each call on a name with a backslash in it with EINVAL, and
	# NTFS those on one that is not UTF-8 (a stand-in: the looks and the rename refuse the name alike)
	temp, dest = str(tmp_path / 'copy'), str(tmp_path / 'dev-disk-by\\x2dlabel')
	open(temp, 'w').close()
	real = {name: getattr(os, name) for name in ('lstat', 'rename')}
	def refusing(name):
		def call(*args, **kwargs):
			if dest in args:
				raise OSError(code, os.strerror(code), dest)
			return real[name](*args, **kwargs)
		return call
	def statx(dirfd, path, *args):
		ctypes.set_errno(code)
		return -1
	for name in real:
		monkeypatch.setattr(os, name, refusing(name))
	monkeypatch.setattr(rv, 'LIBC_STATX', statx)
	assert rv.there_now(dest) is False
	with pytest.raises(OSError) as refused:
		rv.place_new_entry(temp, dest, False)
	assert refused.value.errno == code and os.path.exists(temp)


def placed_by(monkeypatch, target, refused=(), comes_at=None):
	'''
	The calls that put something at target, in the list returned: 'renameat2', the one that refuses a name taken, 'link' and 'rename', each the real one, or failing with the errno that
	refused, {call: errno}, gives it. Another program's file comes at target right before the call comes_at.
	'''
	called, refused = [], dict(refused)
	real = {'renameat2': rv.LIBC_RENAMEAT2, 'link': os.link, 'rename': os.rename}

	def meets(call):
		called.append(call)
		if call == comes_at:
			with open(target, 'w', encoding='utf-8') as f:
				f.write('mine')
		return refused.get(call)

	def renameat2(a_folder, a, b_folder, b, flags):
		code = meets('renameat2') if os.fsdecode(b) == target and flags == rv.RENAME_NOREPLACE else None
		if code is None:
			return real['renameat2'](a_folder, a, b_folder, b, flags)
		ctypes.set_errno(code)
		return -1

	def calling(name):
		def call(a, b, **kwargs):
			code = meets(name) if b == target else None
			if code is not None:
				raise OSError(code, os.strerror(code), a, None, b)
			return real[name](a, b, **kwargs)
		return call
	monkeypatch.setattr(rv, 'LIBC_RENAMEAT2', renameat2)
	for name in ('link', 'rename'):
		monkeypatch.setattr(os, name, calling(name))
	return called


def a_file_to_restore_alone(job, tmp_path, mode=0o644):
	'''A version of a.txt of mode and its rule written; the destination folder and a.txt's place in it.'''
	seed_monitor(job, {'a.txt': 'a'})
	os.chmod(os.path.join(job.monitor, 'a.txt'), mode)
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	return out, os.path.join(out, 'a.txt')


def test_a_read_only_file_restored_alone_keeps_its_mode_on_a_share(job, tmp_path, monkeypatch, capsys):
	# FAILS: writable. A share's server refuses to remove a read-only name, so its client takes the attribute off the file first, whatever other name it has (stood in for): the file has one
	# name all the while now, and none of it is removed
	out, target = a_file_to_restore_alone(job, tmp_path, 0o444)
	unlink = os.unlink

	def share_unlink(path, *args, **kwargs):
		if not os.lstat(path).st_mode & 0o222:
			os.chmod(path, 0o755)
		return unlink(path, *args, **kwargs)
	monkeypatch.setattr(os, 'unlink', share_unlink)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert tree(out) == {'a.txt': 'a'} and stat.S_IMODE(os.lstat(target).st_mode) == 0o444


# the ways in place of a file restored alone that nobody may write, in their order; and what a filesystem answers that has not the first (EINVAL: NFS, sshfs and ntfs-3g) or, besides, no hard links
WAYS = ('renameat2', 'link', 'rename')
LACKING = {'none': {}, 'the_flag': {'renameat2': errno.EINVAL}, 'the_call': {'renameat2': errno.ENOSYS}, 'the_flag_by_another_errno': {'renameat2': errno.ENOTSUP},
	'the_flag_and_links': {'renameat2': errno.EINVAL, 'link': errno.EPERM}, 'the_call_and_links': {'renameat2': errno.ENOSYS, 'link': errno.ENOSYS}}


@pytest.mark.parametrize('comes', [False, True], ids=['nothing_comes', 'a_file_comes'])
@pytest.mark.parametrize('lacking', LACKING)
def test_a_file_restored_alone_goes_in_place_by_the_first_way_its_filesystem_has(lacking, comes, job, tmp_path, monkeypatch, capsys):
	# FAILS: the link first, always. Another program's file that comes once the restore has looked is left and named by the rename that refuses a name taken and by the link; the
	# rename that is left where a filesystem has neither replaces it, as before
	out, target = a_file_to_restore_alone(job, tmp_path, 0o444)
	way = next(way for way in WAYS if way not in LACKING[lacking])
	called = placed_by(monkeypatch, target, LACKING[lacking], way if comes else None)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	assert tuple(called) == WAYS[:WAYS.index(way) + 1], stdout
	if comes and way != 'rename':
		assert code == rv.EXIT_COMMAND_FAILED and f'FAILED a.txt: {target} appeared while restoring; left untouched' in stdout.split('\n'), stdout
		assert tree(out) == {'a.txt': 'mine'}
	else:
		assert (code, err, tree(out)) == (0, '', {'a.txt': 'a'}), stdout


@pytest.mark.parametrize('name', ['a.txt', 'link', 'pipe'])
def test_an_entry_that_may_be_written_goes_in_place_by_a_link_when_restored_alone(name, job, tmp_path, monkeypatch, capsys):
	# pin (0.56.4 links every file restored alone): the rename that refuses a name taken is for a copy that nobody may write. A share's client asks its server to replace on a rename and
	# not on a link, so a link is refused there for a taken name that this machine does not know of too
	seed_monitor(job, {'a.txt': 'a'})
	os.chmod(os.path.join(job.monitor, 'a.txt'), 0o644)
	os.symlink('nowhere', os.path.join(job.monitor, 'link'))
	os.mkfifo(os.path.join(job.monitor, 'pipe'), 0o640)
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	called = placed_by(monkeypatch, os.path.join(out, name))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/{name}', out, '--version', '0')
	assert (code, err, called) == (0, '', ['link']), stdout
	assert os.listdir(out) == [name]


def test_a_rename_that_is_refused_goes_on_to_the_link_and_a_copy_name_that_stays_is_named(job, tmp_path, monkeypatch, capsys):
	# FAILS on a draft of round 0.56.5, which ends at the rename's error. A folder that lets names be made and none removed (chattr +a) refuses the rename with EPERM, and after the link
	# the removal of the copy's hidden name (both stood in for): the file is in place with 0.56.4's warning
	out, target = a_file_to_restore_alone(job, tmp_path, 0o444)
	unlink = os.unlink

	def keeping(path, *args, **kwargs):
		if os.fspath(path).endswith(rv.PARTIAL_COPY_SUFFIX):
			raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
		return unlink(path, *args, **kwargs)
	monkeypatch.setattr(os, 'unlink', keeping)
	called = placed_by(monkeypatch, target, {'renameat2': errno.EPERM})
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	left = partial_files(out)
	assert (code, called, len(left)) == (0, ['renameat2', 'link'], 1), stdout + err
	assert (f'WARNING a.txt: restored, but the hidden name it was copied under stays beside it ({os.strerror(errno.EPERM)}): remove {os.path.join(out, left[0])}') in stdout.split('\n'), stdout


def a_restore_of_proj(job, tmp_path):
	'''A job backed up with proj/a.txt and proj/sub/b.txt and its rule written; the destination folder and the target of a restore of proj into it.'''
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	return out, os.path.join(out, 'proj')


def test_a_look_that_fails_as_a_copy_goes_in_place_is_a_failed_line_that_the_next_run_ends(job, tmp_path, monkeypatch, capsys):
	# FAILS on a draft of round 0.56.4: the look at a copy's name, failing once with EIO, was told as 'appeared while restoring', final: the error lost, and the same restore again
	# refused as the target is there. Now the line names the error, the marker stays, and the same restore again copies what is left. The failure is armed as the file is placed,
	# and takes the statx and the lstat of that one look
	out, target = a_restore_of_proj(job, tmp_path)
	name = os.path.join(target, 'a.txt')
	real_lstat, real_statx, real_place = os.lstat, rv.LIBC_STATX, rv.place_new_entry
	failing, placed = [], []

	def place(temp_path, dest_path, *rest):
		if dest_path == name and not placed:
			placed.append(dest_path)
			failing.append(True)
		return real_place(temp_path, dest_path, *rest)

	def lstat(path, *args, **kwargs):
		if os.fspath(path) == name and failing:
			failing.clear()
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)

	def statx(dirfd, path, flags, mask, buffer):
		if path == os.fsencode(name) and failing:
			ctypes.set_errno(errno.EIO)
			return -1
		if real_statx is None:
			ctypes.set_errno(errno.ENOSYS)
			return -1
		return real_statx(dirfd, path, flags, mask, buffer)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'place_new_entry', place)
		patched.setattr(os, 'lstat', lstat)
		patched.setattr(rv, 'LIBC_STATX', statx)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert placed and not failing and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert f"FAILED proj/a.txt: [Errno {errno.EIO}] {os.strerror(errno.EIO)}: '{name}'" in stdout.split('\n'), stdout
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert tree(target) == {'a.txt': 'a', 'sub/': None, 'sub/b.txt': 'b'}


@pytest.mark.parametrize('look', [1, 2], ids=['first_look', 'second_look'])
def test_a_target_that_cannot_be_looked_at_is_named_at_either_look(job, tmp_path, monkeypatch, capsys, look):
	# FAILS on cefbb25: the first look's OSError (restore_command()'s check_target() before the version is picked) was told as "The vault <job
	# vault> cannot be read", naming the vault, and the second's (once the version is picked, under the restore lock) escaped every handler:
	# a traceback out of run_command(). Both now end the restore with exit 1 and a line naming the target, nothing written
	out, target = a_restore_of_proj(job, tmp_path)
	read_restore_marker, asked = rv.read_restore_marker, []

	def reading(path):
		if path == target:
			asked.append(path)
			if len(asked) == look:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return read_restore_marker(path)
	monkeypatch.setattr(rv, 'read_restore_marker', reading)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and stdout == '', err
	assert err.strip() == f"{target} cannot be looked at: [Errno 5] Input/output error: '{target}'"
	assert len(asked) == look and not os.path.lexists(target)


def test_a_marker_its_open_no_longer_finds_is_no_marker(tmp_path, monkeypatch):
	# FAILS: 0.55.8 raises '<marker> cannot be read as a restore marker: [Errno 2] ...': its lstat found the marker, as the kernel's
	# FUSE name cache can still show a marker that is gone on a mergerfs pool (spec §13), and its open, which goes to the filesystem,
	# did not. Here os.open answers FileNotFoundError, then NotADirectoryError, for the marker: no marker, as its lstat finding none
	# is; any other error at the open is still the refusal
	target = tmp_path / 'target'
	target.mkdir()
	os.chmod(target, 0o700)
	class Version:
		name = 'v0'
	rv.write_restore_marker(str(target), 'job', 'proj', Version)
	marker = os.path.join(str(target), rv.RESTORE_MARKER_NAME)
	assert rv.read_restore_marker(str(target)) == {'job': 'job', 'path': 'proj', 'version': 'v0'}
	opened, failing = [], []
	real_open = os.open

	def opening(path, *args, **kwargs):
		if os.fspath(path) == marker and failing:
			opened.append(failing[0])
			raise failing[0]
		return real_open(path, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	failing.append(FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), marker))
	assert rv.read_restore_marker(str(target)) is None
	# under the lock, the run whose output it was finished meanwhile
	with pytest.raises(rv.CommandError, match='no longer holds an unfinished restore'):
		rv.held_marker(str(target), 'job', 'proj', Version)
	with pytest.raises(rv.CommandError, match='holds no unfinished restore to keep'):
		rv.held_marker(str(target), 'job', 'proj', Version, accept=True)
	failing[:] = [NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), marker)]
	assert rv.read_restore_marker(str(target)) is None
	failing[:] = [OSError(errno.EIO, os.strerror(errno.EIO), marker)]
	with pytest.raises(rv.CommandError, match='cannot be read as a restore marker: .*Input/output error'):
		rv.read_restore_marker(str(target))
	assert len(opened) == 5 and os.path.lexists(marker)


def test_restore_refuses_destination_inside_vault(job, tmp_path, capsys):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	other = create_job(str(tmp_path / 'two'), 'two')
	write_rule(job, extra_rows=[rule_row(other)])
	os.symlink(job.vault, tmp_path / 'sneaky')
	before = snapshot(job.vault), snapshot(other.vault)
	for dest in (job.vault, job.job_vault, version_path(job, 0), str(tmp_path / 'sneaky'), other.vault):
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', dest, '--version', '0')
		assert (code, stdout) == (rv.EXIT_USAGE, ''), dest
		assert 'inside the vault' in err, dest
	assert (snapshot(job.vault), snapshot(other.vault)) == before
	# a destination that is not a folder
	code, _, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', str(tmp_path / 'missing'), '--version', '0')
	assert code == rv.EXIT_USAGE and 'not a folder' in err


def test_restore_keeps_an_old_absolute_link_to_a_removed_version_as_a_link(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	v0, v1 = version_path(job, 0), version_path(job, 1)
	# an absolute link of a chain link's shape for b.txt, to a version since removed by hand; since 0.44 an absolute
	# link is a user's symlink (no released daemon wrote absolute chain links), so it is restored as it is, never dangling
	os.remove(os.path.join(v1, 'proj/b.txt'))
	text = os.path.join(job.job_vault, f'V0--2021-01-01_00-00-00_-0800/proj/b.txt')
	os.symlink(text, os.path.join(v1, 'proj/b.txt'))
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '1')
	assert (code, err) == (0, '')
	assert os.readlink(os.path.join(out, 'proj/b.txt')) == text
	assert open(os.path.join(out, 'proj/a.txt')).read() == 'a1'
	assert os.path.isdir(v0)


def test_restore_reports_a_copy_gone_and_continues(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/c.txt': 'c'})
	run_backup(job)
	write(job, 'proj/c.txt', 'c1')
	backup(job, ('proj/c.txt', 'modify'))
	write_rule(job)
	# the copy V0's link for b.txt leads to is gone
	os.remove(os.path.join(version_path(job, 1), 'proj/b.txt'))
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert 'Traceback' not in err
	lines = stdout.rstrip('\n').split('\n')
	assert lines[0].startswith('Restored 3 entries')
	assert lines[1].startswith('FAILED proj/b.txt: not in V0: proj/b.txt is not in V1--')
	target = os.path.join(out, 'proj')
	# not everything is there: nobody else may look in, or put anything in for a later run to write through
	assert lines[2:] == [f'1 failed: run the same restore again to retry them, or again with --accept to keep the result as it is. {rv.unfinished_note(target)}']
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert marked_tree(target) == {'a.txt': 'a', 'c.txt': 'c'}
	assert partial_files(out) == []


def test_a_copy_gone_on_a_vault_missing_a_disk_holds_the_restore(job, tmp_path, capsys, monkeypatch):
	# pin: the forward link of V0's b.txt leads to a copy that is not there (V1's, which sits on the disk out of the pool: the walk answers
	# 'missing', not in RESTORE_FINAL_KINDS, so a failure a run again may fix) while vault_pool_warning() names the problem: the restore
	# reports the entry, and is held as the vault may be incomplete, its marker kept, its target private, no run offered to accept it as it is
	# with the walk stopped; without the warning (test_restore_reports_a_copy_gone_and_continues) the same entry gives the plain count
	problem = 'disk /mnt/disk2 of pool /mnt/pool is not mounted'
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/c.txt': 'c'})
	run_backup(job)
	write(job, 'proj/c.txt', 'c1')
	backup(job, ('proj/c.txt', 'modify'))
	write_rule(job)
	os.remove(os.path.join(version_path(job, 1), 'proj/b.txt'))
	out = destination(tmp_path)
	monkeypatch.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: problem)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Traceback' not in err
	lines = stdout.rstrip('\n').split('\n')
	assert lines[0].startswith('Restored 3 entries') and lines[1].startswith('FAILED proj/b.txt: not in V0: proj/b.txt is not in V1--')
	target = os.path.join(out, 'proj')
	assert lines[2:] == [f'1 failed. The vault may be incomplete: {problem}. So entries this run did not meet may be missing: run the same restore '
		f'again once that is fixed, which goes on from here, or again with --accept to keep the result as it is. {rv.unfinished_note(target)}. '
		f'{rv.held_way_out(target, True, 0)}']
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert marked_tree(target) == {'a.txt': 'a', 'c.txt': 'c'}
	assert partial_files(out) == []


def test_restore_reports_referenced_links(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/r.txt': 'live'})
	run_backup(job)
	write_rule(job)
	held = os.path.join(version_path(job, 0), 'proj/r.txt')
	# a referenced backup links the vault entry to the monitored file itself
	os.remove(held)
	os.symlink(f'{job.monitor}/proj/r.txt', held)
	out = destination(tmp_path)
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert 'FAILED proj/r.txt: not held in the vault (referenced backup)' in stdout.split('\n')
	# never the live file in its place; no run again could restore it, so the restore finished: no marker, nothing held back
	assert tree(os.path.join(out, 'proj')) == {'a.txt': 'a'}
	assert 'run the same restore again' not in stdout
	out = destination(tmp_path, 'file')
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj/r.txt', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert stdout.split('\n')[:2] == [f'Restored 0 entries ({rv.show_size(0)}) from V0 to {out}/r.txt',
		'FAILED proj/r.txt: not held in the vault (referenced backup)']
	assert os.listdir(out) == []


def test_restore_reports_a_failed_copy(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/bad.txt': 'b', 'proj/meta.txt': 'm'})
	run_backup(job)
	write_rule(job)
	copy_command = rv.copy_command

	def failing(source_path, dest_path):
		if source_path.endswith('bad.txt'):
			return ['sh', '-c', f'echo "cp: error reading \'{source_path}\': Input/output error" >&2; touch "{dest_path}"; exit 1']
		if source_path.endswith('meta.txt'):
			# the contents arrived, the owner could not be kept
			return ['sh', '-c', f'cp "{source_path}" "{dest_path}" && echo "cp: failed to preserve ownership for \'{dest_path}\': Operation not permitted" >&2; exit 1']
		return copy_command(source_path, dest_path)
	monkeypatch.setattr(rv, 'copy_command', failing)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	lines = stdout.rstrip('\n').split('\n')
	assert lines[0].startswith('Restored 3 entries')
	assert lines[1].startswith('WARNING proj/meta.txt: copied without all of its metadata: cp: failed to preserve ownership')
	assert lines[2].startswith('FAILED proj/bad.txt: cp: error reading') and lines[2].endswith('Input/output error')
	assert marked_tree(os.path.join(out, 'proj')) == {'a.txt': 'a', 'meta.txt': 'm'}
	assert partial_files(out) == []


def test_restore_never_writes_the_vault(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', 'c.txt': 'c'})
	os.symlink('a.txt', f'{job.monitor}/proj/link')
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	before = snapshot(job.vault)
	for name, path in (('root', job.monitor), ('folder', f'{job.monitor}/proj'), ('file', f'{job.monitor}/proj/sub/b.txt'), ('link', f'{job.monitor}/proj/link')):
		assert restore(tmp_path, capsys, path, destination(tmp_path, name), '--version', '1')[0] == 0, name
	assert snapshot(job.vault) == before
	assert sorted(os.listdir(tmp_path / 'state')) == [f'job-{job.job_name}.{kind}.lock' for kind in ('backup', 'history', 'restore')]


def test_restore_names_with_spaces_and_unicode(job, tmp_path, capsys):
	seed_monitor(job, {'a b/café.txt': 'crème', 'a b/x.txt': 'x'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	assert restore(tmp_path, capsys, f'{job.monitor}/a b', out, '--version', '0')[0] == 0
	assert tree(os.path.join(out, 'a b')) == {'café.txt': 'crème', 'x.txt': 'x'}
	out = destination(tmp_path, 'file')
	assert restore(tmp_path, capsys, f'{job.monitor}/a b/café.txt', out, '--version', '0')[0] == 0
	assert tree(out) == {'café.txt': 'crème'}


def test_restore_reports_a_version_removed_mid_restore(job, tmp_path, monkeypatch, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/sub/c.txt': 'c'})
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	v1 = version_path(job, 1)
	choose_version = rv.choose_version

	def choose_then_remove(*args, **kwargs):
		chosen = choose_version(*args, **kwargs)
		# what V0's unchanged files lead to goes, as a manual removal of the version above would take it
		shutil.rmtree(v1)
		return chosen
	monkeypatch.setattr(rv, 'choose_version', choose_then_remove)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert 'Traceback' not in err
	lines = stdout.rstrip('\n').split('\n')
	assert lines[0] == f'Restored 3 entries ({rv.show_size(1)}) from V0 to {out}/monitor'
	assert sorted(line.partition(': ')[0] for line in lines[1:-1]) == ['FAILED proj/b.txt', 'FAILED proj/sub']
	assert all(': not in V0: ' in line for line in lines[1:-1])
	assert lines[-1] == f'2 failed: run the same restore again to retry them, or again with --accept to keep the result as it is. {rv.unfinished_note(out + "/monitor")}'
	assert marked_tree(os.path.join(out, 'monitor')) == {'proj/': None, 'proj/a.txt': 'a'}
	assert partial_files(out) == []


def test_restore_thousands_of_files(job, tmp_path, capsys, monkeypatch):
	files = {f'd{i:02}/f{j:03}.txt': f'{i}-{j}' for i in range(30) for j in range(100)}
	seed_monitor(job, files)
	run_backup(job)
	write_rule(job)
	# a progress line at every chance, rather than once a minute
	monkeypatch.setattr(rv, 'RESTORE_PROGRESS_LINE_SECONDS', 0)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, out, '--version', '0', '--threads', '4')
	assert code == 0, stdout[-2000:]
	expected = dict(files)
	expected.update({f'd{i:02}/': None for i in range(30)})
	assert tree(os.path.join(out, 'monitor')) == expected
	# 3000 files, 30 folders and the restored folder itself
	assert stdout.startswith('Restored 3031 entries (')
	assert re.search(r'^restored [1-9]\d* entries, ', err, re.M)
	assert partial_files(out) == []


def test_restore_progress_line():
	report = rv.RestoreReport()
	log = io.StringIO()
	# nothing in the first minute
	report.progress(log)
	assert log.getvalue() == ''
	report.progress_at -= rv.RESTORE_PROGRESS_LINE_SECONDS
	report.restored, report.bytes = 5, 2048
	report.progress(log)
	assert log.getvalue() == f'restored 5 entries, {rv.show_size(2048)}\n'
	terminal = Terminal()
	report = rv.RestoreReport()
	report.progress_at -= rv.RESTORE_PROGRESS_TERMINAL_SECONDS
	report.restored, report.bytes = 1, 1024 * 1024
	report.progress(terminal)
	report.progress_at -= rv.RESTORE_PROGRESS_TERMINAL_SECONDS
	report.restored, report.bytes = 2, 5
	report.progress(terminal)
	first, second = f'restored 1 entries, {rv.show_size(1024 * 1024)}', f'restored 2 entries, {rv.show_size(5)}'
	# rewritten in place, padded over the longer line before it, and ended once done
	report.progress(terminal, done=True)
	assert terminal.getvalue() == f'\r{first}\r{second.ljust(len(first))}\r{second.ljust(len(first))}\n'


def test_parse_at_time_forms():
	local = rv.datetime.datetime(2021, 1, 2, 3, 4, 5).timestamp()
	assert rv.parse_at_time('2021-01-02 03:04:05') == rv.parse_at_time('2021-01-02T03:04:05') == local
	assert rv.parse_at_time('2021-01-02 03:04') == rv.parse_at_time('2021-01-02T03:04') == local - 5
	assert rv.parse_at_time('2021-01-02') == local - 3 * 3600 - 4 * 60 - 5
	with pytest.raises(rv.CommandError) as e:
		rv.parse_at_time('2021-13-01')
	assert e.value.code == rv.EXIT_USAGE


@pytest.fixture
def new_york_time():
	# a POSIX rule rather than a zone name, so no tz database is needed
	before = os.environ.get('TZ')
	os.environ['TZ'] = 'EST5EDT,M3.2.0,M11.1.0'
	time.tzset()
	yield
	if before is None:
		del os.environ['TZ']
	else:
		os.environ['TZ'] = before
	time.tzset()


def test_parse_at_time_across_daylight_saving_changes(new_york_time):
	utc = lambda *fields: rv.datetime.datetime(*fields, tzinfo=rv.datetime.timezone.utc).timestamp()
	# the clocks went forward on 2021-03-14 and back on 2021-11-07: a local day is 23 and 25 hours long
	assert rv.parse_at_time('2021-03-14') == utc(2021, 3, 14, 5)
	assert rv.parse_at_time('2021-03-15') == utc(2021, 3, 15, 4)
	assert rv.parse_at_time('2021-03-15') - rv.parse_at_time('2021-03-14') == 23 * 3600
	assert rv.parse_at_time('2021-11-08') - rv.parse_at_time('2021-11-07') == 25 * 3600
	assert rv.parse_at_time('2021-07-01 12:00') == utc(2021, 7, 1, 16)
	assert rv.parse_at_time('2021-01-01 12:00') == utc(2021, 1, 1, 17)
	# a version folder's time carries its own offset, whatever the local one is
	assert rv.parse_at_time('2021-07-01_12-00-00_-0800') == utc(2021, 7, 1, 20)
	# 01:30 on 2021-11-07 happened twice, and 02:30 on 2021-03-14 never did: each is one moment, within the hour of the change
	ambiguous = rv.parse_at_time('2021-11-07 01:30')
	assert utc(2021, 11, 7, 5, 30) <= ambiguous <= utc(2021, 11, 7, 6, 30)
	missing = rv.parse_at_time('2021-03-14 02:30')
	assert utc(2021, 3, 14, 6, 30) <= missing <= utc(2021, 3, 14, 7, 30)


def test_restore_needs_one_destination(job, tmp_path, capsys):
	three_versions(job)
	path = f'{job.monitor}/a.txt'
	out = destination(tmp_path)
	for extra in ((), (out, '--in-place'), (out, '--threads', '0'), ('--in-place', '--threads', '0')):
		code, stdout, err = restore(tmp_path, capsys, path, *extra, '--version', '1')
		assert (code, stdout) == (rv.EXIT_USAGE, ''), extra
		assert err, extra
	assert os.listdir(out) == []


def test_restore_stops_cleanly_on_a_signal(job, tmp_path, capsys, monkeypatch):
	files = {f'd{i}/f{j:02}.txt': f'{i}-{j}' for i in range(3) for j in range(40)}
	seed_monitor(job, files)
	run_backup(job)
	write_rule(job)
	handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 20)
	finished, signalled, raised_inside = [], [], []
	finish_restore_copies = rv.finish_restore_copies
	monkeypatch.setattr(rv, 'finish_restore_copies', lambda pending, *rest: finished.append(len(pending)) or finish_restore_copies(pending, *rest))
	wait = rv.multiCMD.AsyncExecutor.wait

	def signalled_wait(self, *args, **kwargs):
		try:
			if len(finished) >= 2 and not signalled:
				signalled.append(len(finished))
				# a Ctrl-C while the executor is waited on: raised in there, it can leave the executor waiting forever
				os.kill(os.getpid(), signal.SIGINT)
				time.sleep(0.05)
			return wait(self, *args, **kwargs)
		except KeyboardInterrupt:
			raised_inside.append(True)
			raise
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'wait', signalled_wait)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, out, '--version', '0', '--threads', '4')
	target = os.path.join(out, 'monitor')
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	# what it left is written out to disk first, and marked for a re-run to pick up
	assert err == f'Stopping: writing what was restored into {target} out to disk first, which takes as long as the disk needs\nInterrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {rv.unfinished_note(target)}\n'
	assert signalled and raised_inside == []
	# the batches put in place before it are whole, under their own names; nothing of the one under way is left
	restored = {rel: text for rel, text in marked_tree(target).items() if text is not None}
	assert len(restored) == 20 * len(finished) and all(files[rel] == text for rel, text in restored.items())
	assert partial_files(out) == []
	assert {sig: signal.getsignal(sig) for sig in handlers} == handlers
	# what it left stays private
	assert stat.S_IMODE(os.lstat(os.path.join(out, 'monitor')).st_mode) == 0o700


@contextlib.contextmanager
def stopped_during_its_copy(monkeypatch, folder, stop):
	'''
	A file restore into folder, run in the block, whose copy keeps running once its partial file is written (the real cp, then exec sleep
	30), stopped from AsyncExecutor.wait once that partial file is there: stop, a signal's name, sent to this process, or 'error', a
	RuntimeError raised there. Once only, as stop_copies() waits again before its discard. Yields the list of stops sent, for the test to
	assert. The signal is at its default (SIG_DFL, and for SIGINT Python's default_int_handler) for the block, and put back after: one ignored when pytest started (nohup leaves SIGHUP
	so, a background job of a shell with no job control SIGINT) the restore keeps ignored, and it would stop nothing.
	'''
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', '"$@" && exec sleep 30', 'sh', *copy_command(source, dest)])
	wait = rv.multiCMD.AsyncExecutor.wait
	sent = []

	def stopping_wait(self, *args, **kwargs):
		if not sent and partial_files(folder):
			sent.append(stop)
			if stop == 'error':
				raise RuntimeError('stand-in error in the wait for the copy')
			os.kill(os.getpid(), getattr(signal, stop))
			time.sleep(0.05)
		return wait(self, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'wait', stopping_wait)
	if stop == 'error':
		yield sent
		return
	sig = getattr(signal, stop)
	# SIGINT is Python's own handler, not SIG_DFL: a restore that failed to install its handler would else kill the worker
	before = signal.signal(sig, signal.default_int_handler if sig == signal.SIGINT else signal.SIG_DFL)
	try:
		yield sent
	finally:
		signal.signal(sig, before)


@pytest.mark.parametrize('stop', ['SIGINT', 'SIGTERM', 'SIGHUP', 'error'])
def test_a_file_restore_stopped_during_its_copy_leaves_no_partial_file(job, tmp_path, capsys, monkeypatch, stop):
	# FAILS: 0.55.8 leaves .<32 hex>.reverberator-partial beside the target: the discard of a stop kept to the target, which a
	# file target's partial file is beside
	seed_monitor(job, {'a.txt': 'x' * 100_000})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	with stopped_during_its_copy(monkeypatch, out, stop) as sent:
		# what the restore finds, the stop's signal at its default
		handlers = {sig: signal.getsignal(sig) for sig in rv.RESTORE_STOP_SIGNALS}
		if stop == 'error':
			# run_command() catches only CommandError and KeyboardInterrupt: anything else raises out of it
			with pytest.raises(RuntimeError, match='stand-in error'):
				restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
		else:
			code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
			assert (code, stdout, err) == (rv.EXIT_COMMAND_FAILED, '', 'Interrupted\n')
		assert {sig: signal.getsignal(sig) for sig in handlers} == handlers
	assert sent == [stop]
	assert partial_files(out) == []
	# nothing is put in the target's place either
	assert os.listdir(out) == []


def test_a_signal_ignored_at_the_start_stays_ignored_for_the_restore(job, tmp_path, capsys, monkeypatch):
	# nohup leaves SIGHUP ignored: a restore it starts goes on after the terminal hangs up, and puts every handler back
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	during = {}
	copy_command = rv.copy_command

	def hanging_up(source, dest):
		during.update({sig: signal.getsignal(sig) for sig in rv.RESTORE_STOP_SIGNALS})
		os.kill(os.getpid(), signal.SIGHUP)
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', hanging_up)
	before = signal.signal(signal.SIGHUP, signal.SIG_IGN)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', destination(tmp_path), '--version', '0')
		after = signal.getsignal(signal.SIGHUP)
	finally:
		signal.signal(signal.SIGHUP, before)
	assert (code, err) == (0, ''), stdout
	assert during[signal.SIGHUP] == signal.SIG_IGN and after == signal.SIG_IGN
	# the others it still stops on
	assert callable(during[signal.SIGINT]) and callable(during[signal.SIGTERM])


def test_restore_failure_reasons():
	version = rv.KeptVersion(3, '/v/job/V3--x', 'V3--x', 0.0, 0, 0, '/v/job/V3--x.nsv')
	entry = lambda kind, detail='': rv.restore_failure(rv.ResolvedEntry(kind, '/v/job/V3--x/a', detail), version)
	assert (entry('file'), entry('symlink')) == (None, None)
	assert entry('referenced', '/m/a') == 'not held in the vault (referenced backup)'
	assert entry('unreadable', 'Input/output error') == 'unreadable in the vault: Input/output error'
	# met while walking a folder: a folder above it became a symlink, or the version went
	assert entry('missing', 'd is a symlink in V3--x') == 'not in V3: d is a symlink in V3--x'


def test_restore_folder_target_made_exclusively_and_private(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	os.chmod(f'{job.monitor}/proj', 0o751)
	if os.geteuid() == 0:
		# handed to another user only once everything else about it is set
		os.chown(f'{job.monitor}/proj', 65534, 65534)
	run_backup(job)
	write_rule(job)
	held = os.stat(os.path.join(version_path(job, 0), 'proj'))
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	modes = []
	cp_af_copy_path = rv.cp_af_copy_path

	def watching(*args, **kwargs):
		modes.append(stat.S_IMODE(os.lstat(target).st_mode))
		return cp_af_copy_path(*args, **kwargs)
	monkeypatch.setattr(rv, 'cp_af_copy_path', watching)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '')
	# private while it fills, the vault folder's own once complete
	assert modes and set(modes) == {0o700}
	st = os.lstat(target)
	assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns) == (0o751, held.st_uid, held.st_gid, held.st_mtime_ns)
	# a target planted between the check and the making of it (here a symlink to another folder) is never written through
	out = destination(tmp_path, 'raced')
	target = os.path.join(out, 'proj')
	elsewhere = destination(tmp_path, 'elsewhere')
	mkdir = os.mkdir

	def planting(path, *args, **kwargs):
		if os.fspath(path) == target and not os.path.lexists(target):
			os.symlink(elsewhere, target)
		return mkdir(path, *args, **kwargs)
	monkeypatch.setattr(os, 'mkdir', planting)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert f'{target} already exists' in err
	assert os.readlink(target) == elsewhere and os.listdir(elsewhere) == []
	assert sorted(os.listdir(out)) == ['proj']


def test_restore_file_never_replaces_what_appeared(job, tmp_path, capsys, monkeypatch):
	three_versions(job)
	# a user's symlink, held as one
	os.symlink('a.txt', os.path.join(version_path(job, 2), 'l'))
	out = destination(tmp_path)
	target = os.path.join(out, 'a.txt')
	finish_restore_copies = rv.finish_restore_copies

	def appearing(pending, *rest):
		with open(target, 'w', encoding='utf-8') as f:
			f.write('theirs')
		return finish_restore_copies(pending, *rest)
	monkeypatch.setattr(rv, 'finish_restore_copies', appearing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')
	assert code == rv.EXIT_COMMAND_FAILED
	assert stdout.split('\n')[1] == f'FAILED a.txt: {target} appeared while restoring; left untouched'
	assert tree(out) == {'a.txt': 'theirs'} and partial_files(out) == []
	monkeypatch.setattr(rv, 'finish_restore_copies', finish_restore_copies)
	# put in place as a hard link of the copy, a symlink as the symlink itself
	out = destination(tmp_path, 'links')
	assert restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')[0] == 0
	assert restore(tmp_path, capsys, f'{job.monitor}/l', out, '--version', '2')[0] == 0
	assert tree(out) == {'a.txt': 'v1', 'l': ('->', 'a.txt')} and partial_files(out) == []
	assert os.lstat(os.path.join(out, 'a.txt')).st_nlink == 1
	# where the filesystem has no hard links, a rename once the name is still free

	def no_links(*args, **kwargs):
		raise PermissionError(1, 'Operation not permitted')
	monkeypatch.setattr(os, 'link', no_links)
	out = destination(tmp_path, 'renamed')
	assert restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')[0] == 0
	assert tree(out) == {'a.txt': 'v1'}
	out = destination(tmp_path, 'renamed_raced')
	target = os.path.join(out, 'a.txt')
	monkeypatch.setattr(rv, 'finish_restore_copies', appearing)
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '1')
	assert code == rv.EXIT_COMMAND_FAILED and 'appeared while restoring; left untouched' in stdout
	assert tree(out) == {'a.txt': 'theirs'} and partial_files(out) == []


def test_restore_refuses_a_destination_others_could_change(job, tmp_path, capsys):
	three_versions(job)
	path = f'{job.monitor}/a.txt'

	def under(name, mode, uid=None):
		folder = tmp_path / name
		(folder / 'out').mkdir(parents=True)
		os.chmod(folder, mode)
		if uid is not None:
			os.chown(folder, uid, uid)
		return str(folder), str(folder / 'out')
	# a folder anyone may write in, without the sticky bit: they could swap the destination out from under the restore
	cases = [under('open', 0o777)]
	if os.geteuid() == 0:
		# another user's folder
		cases.append(under('theirs', 0o755, uid=65534))
	for folder, out in cases:
		code, stdout, err = restore(tmp_path, capsys, path, out, '--version', '1')
		assert (code, stdout) == (rv.EXIT_USAGE, ''), folder
		assert folder in err and 'only you (or root) can write to' in err, err
		assert os.listdir(out) == []
		assert rv.unsafe_folder_on_path(out) == folder
	# the destination itself counts
	open_out = tmp_path / 'open_out'
	open_out.mkdir()
	os.chmod(open_out, 0o777)
	assert restore(tmp_path, capsys, path, str(open_out), '--version', '1')[0] == rv.EXIT_USAGE
	assert os.listdir(open_out) == []
	# as /tmp is: anyone may make entries there, but only remove or rename their own
	shared, out = under('shared', 0o1777)
	assert rv.unsafe_folder_on_path(out) is None
	assert restore(tmp_path, capsys, path, out, '--version', '1')[0] == 0
	assert tree(out) == {'a.txt': 'v1'}
	assert rv.unsafe_folder_on_path('/') is None


def test_restore_writes_only_into_the_destination_as_checked(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	first, second = destination(tmp_path, 'first'), destination(tmp_path, 'second')
	link = str(tmp_path / 'link')
	restore_entry = rv.restore_entry

	def repointing(*args, **kwargs):
		# the typed path leads elsewhere once every check is done
		os.remove(link)
		os.symlink(second, link)
		return restore_entry(*args, **kwargs)
	monkeypatch.setattr(rv, 'restore_entry', repointing)
	for path, name in ((f'{job.monitor}/proj', 'proj'), (f'{job.monitor}/proj/a.txt', 'a.txt')):
		if os.path.lexists(link):
			os.remove(link)
		os.symlink(first, link)
		code, stdout, err = restore(tmp_path, capsys, path, link, '--version', '0')
		assert (code, err) == (0, ''), path
		assert stdout.startswith('Restored ') and stdout.rstrip('\n').endswith(f' to {first}/{name}')
	assert tree(first) == {'proj/': None, 'proj/a.txt': 'a', 'a.txt': 'a'}
	assert os.listdir(second) == []
	monkeypatch.setattr(rv, 'restore_entry', restore_entry)
	# <a folder>/<link>/.. is where the link leads, up one: never the folder itself. As root the folder is another user's, and the link in it is refused
	eve = tmp_path / 'eve'
	eve.mkdir()
	inner = tmp_path / 'safe' / 'inner'
	inner.mkdir(parents=True)
	os.symlink(inner, eve / 'link')
	if os.geteuid() == 0:
		os.chown(eve, 65534, 65534)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', f'{eve}/link/..', '--version', '0')
	if os.geteuid() == 0:
		assert (code, stdout, err) == (rv.EXIT_USAGE, '', turned_link_line(f'{eve}/link/..', eve / 'link', tmp_path / 'safe'))
		assert tree(tmp_path / 'safe') == {'inner/': None}
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', str(tmp_path / 'safe'), '--version', '0')
	assert (code, err) == (0, '')
	assert os.listdir(eve) == ['link']
	assert tree(tmp_path / 'safe') == {'inner/': None, 'a.txt': 'a'}


def test_restore_folder_meta_hands_the_folder_over_last(tmp_path, monkeypatch):
	source, dest = tmp_path / 'source', tmp_path / 'dest'
	source.mkdir()
	dest.mkdir()
	os.chmod(source, 0o2751)
	try:
		os.setxattr(source, 'user.note', b'kept')
		xattrs = True
	except OSError:
		xattrs = False
	if os.geteuid() == 0:
		os.chown(source, 65534, 65534)
	os.utime(source, ns=(1_600_000_000_123_456_789, 1_600_000_000_123_456_789))
	calls = []

	def recording(name, real):
		return lambda target, *args, **kwargs: calls.append((name, target)) or real(target, *args, **kwargs)
	for name in ('chmod', 'utime', 'chown', 'setxattr'):
		monkeypatch.setattr(os, name, recording(name, getattr(os, name)))
	assert rv.restore_folder_meta(str(source), str(dest)) is None
	monkeypatch.undo()
	# all on the folder as opened, never by its path, and the owner handed over last
	assert calls and all(isinstance(target, int) for _, target in calls)
	names = [name for name, _ in calls]
	assert names[-1] == 'chown' and names.count('chown') == 1 and names.index('utime') < names.index('chown')
	st, held = os.lstat(dest), os.lstat(source)
	assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns) == (stat.S_IMODE(held.st_mode), held.st_uid, held.st_gid, held.st_mtime_ns)
	if xattrs:
		assert os.getxattr(dest, 'user.note') == b'kept'
	# a symlink in the folder's place is not followed: the folder is gone from where it was made, raised for the hand-over to fail it
	# (from Task 15's fix round 7, R39; a warning's reason before)
	elsewhere = tmp_path / 'elsewhere'
	elsewhere.mkdir()
	before = os.lstat(elsewhere)
	os.symlink(elsewhere, tmp_path / 'swapped')
	with pytest.raises(NotADirectoryError):
		rv.restore_folder_meta(str(source), str(tmp_path / 'swapped'))
	after = os.lstat(elsewhere)
	assert (after.st_mode, after.st_uid, after.st_mtime_ns) == (before.st_mode, before.st_uid, before.st_mtime_ns)


@pytest.mark.parametrize('code', [errno.ENOSPC, errno.EIO])
def test_restore_folder_meta_goes_on_after_an_attribute_it_could_not_write(tmp_path, monkeypatch, code):
	# FAILS (final review, t17 K1): an attribute's write failing with ENOSPC or EIO ended restore_folder_meta() at once, so the restored folder
	# kept the mode it was made with (wider than the source's, and the owner and times unset: with root the folder stays root's) and the
	# warning was all. Now the first error is the warning's reason and the mode, the times and the owner are given all the same, the owner
	# last. The attribute is a stand-in's (listxattr, getxattr and setxattr of the folder, so no filesystem's support is needed); an EACCES is
	# one copystat() lets go, and says nothing
	source, dest = tmp_path / 'source', tmp_path / 'dest'
	source.mkdir()
	dest.mkdir()
	os.chmod(source, 0o2751)
	os.chmod(dest, 0o755)
	os.utime(source, ns=(1_600_000_000_123_456_789, 1_600_000_000_123_456_789))
	calls = []
	monkeypatch.setattr(os, 'listxattr', lambda path, *args, **kwargs: ['user.note'])
	monkeypatch.setattr(os, 'getxattr', lambda path, name, *args, **kwargs: b'kept')
	def setxattr(target, name, value, *args, **kwargs):
		calls.append(('setxattr', name))
		raise OSError(code, os.strerror(code))
	monkeypatch.setattr(os, 'setxattr', setxattr)
	reason = rv.restore_folder_meta(str(source), str(dest))
	assert calls == [('setxattr', 'user.note')] and reason == str(OSError(code, os.strerror(code), str(dest)))
	st, held = os.lstat(dest), os.lstat(source)
	assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns) == (stat.S_IMODE(held.st_mode), held.st_uid, held.st_gid, held.st_mtime_ns)
	# a write refused with EACCES is let go, as copystat() lets it go: nothing to report
	monkeypatch.setattr(os, 'setxattr', lambda *args, **kwargs: (_ for _ in ()).throw(OSError(errno.EACCES, os.strerror(errno.EACCES))))
	assert rv.restore_folder_meta(str(source), str(dest)) is None


def test_failures_are_streamed_and_the_summary_repeats_the_first_twenty(capsys):
	report = rv.RestoreReport()
	report.target = '/out/proj'
	for number in range(25):
		report.fail(f'proj/f{number:02}', 'unreadable in the vault: x')
	report.warn('proj/w', 'copied without all of its metadata')
	assert (report.failed, len(report.failures), report.warned) == (25, rv.RESTORE_SUMMARY_LINES, 1)
	err = capsys.readouterr().err.split('\n')
	assert err[:25] == [f'FAILED proj/f{number:02}: unreadable in the vault: x' for number in range(25)]
	assert err[25] == 'WARNING proj/w: copied without all of its metadata'
	lines = report.summary().split('\n')
	assert [line for line in lines if line.startswith('FAILED ')] == [f'FAILED proj/f{number:02}: unreadable in the vault: x' for number in range(20)]
	assert '5 more failed: shown above as they happened' in lines
	assert lines[0] == 'Restored 0 entries (0 B)'
	# the head, the warning, 20 failures and the count of the rest
	assert len(lines) == 23 and lines[-1] == '5 more failed: shown above as they happened'


def test_a_streamed_failure_starts_a_line_of_its_own_on_a_terminal(monkeypatch):
	terminal = Terminal()
	monkeypatch.setattr(sys, 'stderr', terminal)
	report = rv.RestoreReport()
	report.progress_at -= rv.RESTORE_PROGRESS_TERMINAL_SECONDS
	report.progress(terminal)
	report.fail('a', 'gone')
	text = terminal.getvalue()
	# the progress line is wiped before the failure is written
	assert text.endswith('\r' + ' ' * report.progress_width + '\rFAILED a: gone\n')


def test_a_failed_progress_write_stops_the_progress(capsys):
	class Broken(io.StringIO):
		writes = 0
		def write(self, text):
			Broken.writes += 1
			raise BrokenPipeError(32, 'Broken pipe')
	report = rv.RestoreReport()
	stream = Broken()
	report.progress_at -= rv.RESTORE_PROGRESS_LINE_SECONDS
	report.progress(stream)
	report.progress_at -= rv.RESTORE_PROGRESS_LINE_SECONDS
	report.progress(stream)
	report.progress(stream, done=True)
	assert Broken.writes == 1


def test_a_stop_during_the_metadata_pass_is_noticed(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', 'proj/sub/deeper/c.txt': 'c'})
	run_backup(job)
	write_rule(job)
	restore_folder_meta = rv.restore_folder_meta
	handed = []

	def stopping(source, dest, **kwargs):
		handed.append(dest)
		# a signal arrives while the folders are being given their metadata
		rv.RESTORE_STOP.set()
		return restore_folder_meta(source, dest, **kwargs)
	monkeypatch.setattr(rv, 'restore_folder_meta', stopping)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'the restore was stopped; finish it by running the same restore again with --accept' in err
	# the deepest folder only: the rest waited for the next check, and the marker stayed
	assert handed == [os.path.join(out, 'proj/sub/deeper')]
	assert os.path.isfile(os.path.join(out, 'proj', rv.RESTORE_MARKER_NAME))


def test_a_stop_check_waits_for_all_copies_no_longer_than_one_period(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {f'proj/f{i}.txt': str(i) for i in range(4)})
	run_backup(job)
	write_rule(job)
	copy_command = rv.copy_command
	# each copy holds until a wait saw two running: on a busy machine they can start further apart than any fixed sleep
	overlapped = tmp_path / 'overlapped'
	held = f'i=0; until [ -e {overlapped} ] || [ $i -ge 500 ]; do sleep 0.01; i=$((i + 1)); done; '
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', f'{held}exec {" ".join(copy_command(source, dest))}'] if ' ' not in source + dest else copy_command(source, dest))
	waits = []
	wait = rv.multiCMD.AsyncExecutor.wait

	def recording(self, timeout=None, *args, **kwargs):
		waits.append((timeout, len(self.runningThreads)))
		if len(self.runningThreads) > 1:
			overlapped.touch()
		return wait(self, timeout, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'wait', recording)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--threads', '4')
	assert code == 0, err
	assert any(running > 1 for _, running in waits)
	# multiCMD 1.80 waits at most that long in total, whatever the number of copies running (final review, t23 O1: the code divided the timeout
	# by the copies running, which was right where 1.51 gave it to each thread, and on 1.80 made the loop run every 25 ms at four copies, and
	# every 1.6 ms at --threads 64). FAILS where the timeout is split by the threads running
	timed = [timeout for timeout, running in waits if timeout is not None and timeout > 0.001]
	assert timed and all(timeout == rv.RESTORE_WAIT_SECONDS for timeout in timed)


def test_restore_picker_and_prompt_go_to_stderr(job, tmp_path, capsys, monkeypatch):
	three_versions(job)
	monkeypatch.setattr(sys, 'stdin', Terminal('2\n'))
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out)
	assert code == 0
	assert 'The versions that differ, newest first:' in err and 'Restore which version?' in err
	assert 'versions that differ' not in stdout and 'Restore which version' not in stdout
	assert stdout.startswith('Restored 1 entries')
	assert tree(out) == {'a.txt': 'v1'}


def test_a_folder_that_could_not_get_its_metadata_says_why(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	monkeypatch.setattr(rv, 'restore_folder_meta', lambda source, dest, **kwargs: '[Errno 1] Operation not permitted')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0
	assert 'WARNING proj: restored without all of its metadata: [Errno 1] Operation not permitted' in stdout


def test_restore_folder_meta_names_what_failed(tmp_path):
	source = tmp_path / 'source'
	source.mkdir()
	# the folder itself gone is raised, for the hand-over to fail it (from Task 15's fix round 7, R39); the vault folder's own error is
	# the warning's reason
	with pytest.raises(FileNotFoundError):
		rv.restore_folder_meta(str(source), str(tmp_path / 'absent'))
	reason = rv.restore_folder_meta(str(tmp_path / 'absent'), str(tmp_path))
	assert reason is not None and 'No such file' in reason


def test_a_certain_failure_does_not_move_the_live_file_aside(job, tmp_path, capsys):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	held = os.path.join(version_path(job, 0), 'a.txt')
	os.remove(held)
	# a link to the live file: not held in the vault
	os.symlink(f'{job.monitor}/a.txt', held)
	write(job, 'a.txt', 'live')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', '--in-place', '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert 'FAILED a.txt: not held in the vault' in stdout
	assert tree(job.monitor) == {'a.txt': 'live'}


def test_unsafe_folder_reasons(tmp_path):
	open_folder = tmp_path / 'open'
	open_folder.mkdir()
	os.chmod(open_folder, 0o777)
	assert rv.unsafe_folder_reason(str(open_folder)) == f'another user can change {open_folder}'
	reason = rv.unsafe_folder_reason(str(tmp_path / 'absent'))
	assert reason.startswith(f'{tmp_path / "absent"} cannot be looked at: ') and 'No such file' in reason


def test_a_refused_destination_shows_the_path_as_typed_and_as_resolved(job, tmp_path, capsys):
	three_versions(job)
	real = tmp_path / 'open'
	(real / 'out').mkdir(parents=True)
	os.chmod(real, 0o777)
	link = tmp_path / 'link'
	os.symlink(real / 'out', link)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', str(link), '--version', '1')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert f'{link} (resolved to {real / "out"})' in err and f'another user can change {real}' in err


def another_users(monkeypatch, link, uid=1234):
	'''link belongs to uid: given to it by root, else shown so by os.lstat(), as this user can give it to nobody.'''
	if os.geteuid() == 0:
		os.lchown(link, uid, uid)
		return
	lstat = os.lstat

	def looking(path, *args, **kwargs):
		st = lstat(path, *args, **kwargs)
		if os.fsdecode(path) != str(link):
			return st
		fields, named = st.__reduce__()[1]
		return os.stat_result((*fields[:4], uid, uid, *fields[6:]), named)
	monkeypatch.setattr(os, 'lstat', looking)


def turned_link_line(typed, link, real):
	'''The line a restore into typed is refused with, as another user can turn link, which leads it to the folder real now.'''
	return f'Not restoring into {typed}: {turned_reason(link)}; give the folder by its real path, {real}, once you have looked that it is the one you mean\n'


def turned_reason(link):
	'''Why a restore refuses a path through link, which another user can turn.'''
	return f"the link {link} is another user's, or lies in a folder another user can change"


def too_many_links(path):
	'''Why a restore refuses a path the kernel itself refuses.'''
	return f'{path} goes through more than 40 links, or a loop'


@pytest.mark.parametrize('typed, leads, link', [('shared/out', 'real', 'shared/out'), ('mine/two', 'real', 'shared/out'), ('mine/rel', 'real', 'shared/out'),
	('sticky/out', 'real', None), ('mine/out', 'real', None), ('mine/near', 'mine/real', None), ('mine/real', 'mine/real', None),
	('shared/../mine/real', 'mine/real', None), ('real', 'real', None)])
def test_a_destination_through_a_link(typed, leads, link, job, tmp_path, capsys):
	# FAILS on 0.56.3 where a link is named, the first on the way that lies in a folder others can write in, met directly, through a link of one's own, and through `..`. The
	# other six are pins: a link only this user can turn is followed, one of theirs in a sticky folder, as /tmp is, too
	three_versions(job)
	top = os.path.realpath(tmp_path)
	for folder, mode in (('real', 0o755), ('mine', 0o755), ('mine/real', 0o755), ('shared', 0o777), ('sticky', 0o1777)):
		os.mkdir(f'{top}/{folder}')
		os.chmod(f'{top}/{folder}', mode)
	for name, text in (('shared/out', f'{top}/real'), ('sticky/out', f'{top}/real'), ('mine/out', f'{top}/real'), ('mine/two', f'{top}/shared/out'),
			('mine/rel', '../shared/../shared/out'), ('mine/near', 'real')):
		os.symlink(text, f'{top}/{name}')
	before = snapshot(top)
	path, dest = f'{job.monitor}/a.txt', f'{top}/{typed}'
	if link is not None:
		code, stdout, err = restore(tmp_path, capsys, path, dest, '--version', '1')
		assert (code, stdout, err) == (rv.EXIT_USAGE, '', turned_link_line(dest, f'{top}/{link}', f'{top}/{leads}'))
		assert snapshot(top) == before
		# its way out, as printed
		dest = re.search(r'by its real path, (.*), once you have looked', err)[1]
	code, stdout, err = restore(tmp_path, capsys, path, dest, '--version', '1')
	assert (code, err) == (0, ''), stdout
	assert stdout.rstrip('\n').endswith(f' to {top}/{leads}/a.txt')
	assert tree(f'{top}/{leads}') == {'a.txt': 'v1'}


@pytest.mark.parametrize('folder', ['closed', 'sticky'])
def test_another_users_own_link_is_not_followed_whatever_folder_it_lies_in(folder, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.3. The folder is one that nobody else can change, or a sticky one, as /tmp is: the link's owner alone tells
	three_versions(job)
	top = os.path.realpath(tmp_path)
	real = destination(tmp_path, 'real')
	os.mkdir(f'{top}/{folder}')
	os.chmod(f'{top}/{folder}', 0o1777 if folder == 'sticky' else 0o755)
	link = f'{top}/{folder}/out'
	os.symlink(real, link)
	another_users(monkeypatch, link)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', link, '--version', '1')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', turned_link_line(link, link, f'{top}/real'))
	assert os.listdir(real) == []
	assert restore(tmp_path, capsys, f'{job.monitor}/a.txt', real, '--version', '1')[0] == 0
	assert tree(real) == {'a.txt': 'v1'}


@pytest.mark.parametrize('leads', ['to_a_folder_of_theirs', 'to_a_file', 'nowhere'])
def test_a_link_that_leads_to_no_folder_to_restore_into_is_refused_with_another_way_out(leads, job, tmp_path, capsys):
	# FAILS: the lines of 0.56.3 name no link. The link's real path would be refused next (it is no folder, or one another user can change), so the line does not offer it
	three_versions(job)
	top = os.path.realpath(tmp_path)
	os.makedirs(f'{top}/shared/theirs')
	os.chmod(f'{top}/shared', 0o777)
	(tmp_path / 'file').write_text('x')
	os.symlink({'to_a_folder_of_theirs': f'{top}/shared/theirs', 'to_a_file': f'{top}/file', 'nowhere': f'{top}/none'}[leads], f'{top}/shared/out')
	before = snapshot(top)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', f'{top}/shared/out', '--version', '1')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'Not restoring into {top}/shared/out: {turned_reason(f"{top}/shared/out")}; pick a destination only you (or root) can write to\n')
	assert snapshot(top) == before


def test_roots_own_link_is_followed_for_any_user(tmp_path, monkeypatch):
	# pin of the new walk (0.56.3 has none): a link of root's is no other user's, whoever restores
	top, real = os.path.realpath(tmp_path), destination(tmp_path, 'real')
	os.symlink(real, f'{top}/link')
	another_users(monkeypatch, f'{top}/link', 0)
	assert rv.resolve_through_own_links(f'{top}/link') == (f'{top}/real', None)


def test_a_path_is_resolved_as_it_was_judged(tmp_path, monkeypatch):
	# FAILS on a walk that judges the links and has os.path.realpath() resolve the path after it: a link pointed elsewhere right after its look changes nothing
	top = os.path.realpath(tmp_path)
	first, second = destination(tmp_path, 'first'), destination(tmp_path, 'second')
	os.symlink(first, f'{top}/link')
	judging, judged = rv.unsafe_folder_on_path, []

	def repointing(folder, *args):
		found = judging(folder, *args)
		judged.append(folder)
		os.remove(f'{top}/link')
		os.symlink(second, f'{top}/link')
		return found
	monkeypatch.setattr(rv, 'unsafe_folder_on_path', repointing)
	assert rv.resolve_through_own_links(f'{top}/link/sub') == (f'{top}/first/sub', None)
	assert judged == [top]


def chain(top, links, leads):
	'''top/link0 to leads, and link<n> to link<n-1> up to link<links-1>: the last of them.'''
	os.symlink(leads, f'{top}/link0')
	for n in range(1, links):
		os.symlink(f'link{n - 1}', f'{top}/link{n}')
	return f'{top}/link{links - 1}'


@pytest.mark.parametrize('form', ['a_loop', 'a_loop_with_more_behind_it', 'forty_one_of_ones_own', 'theirs_behind_forty_of_ones_own'])
def test_more_than_forty_links_or_a_loop_are_refused(form, job, tmp_path, capsys, monkeypatch):
	# FAILS: a loop was refused as no folder, one with more behind it as a link that had changed, at every run, and 41 links in a row, one past the kernel's limit, were gone through,
	# with another user's as the last of them too
	three_versions(job)
	top = os.path.realpath(tmp_path)
	real = destination(tmp_path, 'real')
	if form == 'a_loop':
		os.symlink('two', f'{top}/one')
		os.symlink(f'{top}/one', f'{top}/two')
		dest = f'{top}/one'
	elif form == 'a_loop_with_more_behind_it':
		os.symlink('one/more', f'{top}/one')
		dest = f'{top}/one'
	else:
		dest = chain(top, 41, real)
		if form == 'theirs_behind_forty_of_ones_own':
			another_users(monkeypatch, f'{top}/link0')
	def late(*_):
		raise AssertionError('no answer in 20 s')
	before = signal.signal(signal.SIGALRM, late)
	signal.alarm(20)
	try:
		assert rv.resolve_through_own_links(dest) == (dest, too_many_links(dest))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', dest, '--version', '1')
	finally:
		signal.alarm(0)
		signal.signal(signal.SIGALRM, before)
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'Not restoring into {dest}: {too_many_links(dest)}; pick a destination only you (or root) can write to\n')
	assert os.listdir(real) == []
	assert restore(tmp_path, capsys, f'{job.monitor}/a.txt', real, '--version', '1')[0] == 0 and tree(real) == {'a.txt': 'v1'}


def test_every_link_of_a_chain_is_judged(job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.3. 40 links in a row, as many as the kernel follows, and the last of them another user's
	three_versions(job)
	top = os.path.realpath(tmp_path)
	real = destination(tmp_path, 'real')
	dest = chain(top, 40, real)
	another_users(monkeypatch, f'{top}/link0')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', dest, '--version', '1')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', turned_link_line(dest, f'{top}/link0', f'{top}/real'))
	assert os.listdir(real) == []


@pytest.mark.parametrize('form', ['into_a_folder', 'in_place', 'accept'])
def test_a_path_typed_through_a_link_another_user_can_turn_is_refused(form, job, tmp_path, capsys):
	# FAILS on 0.56.3. `history`, which writes nothing, goes on
	three_versions(job)
	top = os.path.realpath(tmp_path)
	mine = destination(tmp_path, 'mine')
	os.mkdir(f'{top}/shared')
	os.chmod(f'{top}/shared', 0o777)
	os.symlink(job.monitor, f'{top}/shared/proj')
	seed_monitor(job, {'a.txt': 'now'})
	typed, real = f'{top}/shared/proj/a.txt', f'{os.path.realpath(job.monitor)}/a.txt'
	argv = {'into_a_folder': (mine,), 'in_place': ('--in-place',), 'accept': ('--in-place', '--accept')}[form]
	before = tree(job.monitor)
	code, stdout, err = restore(tmp_path, capsys, typed, *argv, '--version', '1')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{typed}: {turned_reason(f"{top}/shared/proj")}; give it by its real path, {real}, once you have looked that it is the one '
		'you mean\n')
	assert tree(job.monitor) == before and os.listdir(mine) == []
	assert rv.run_command(['history', typed, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')]) == 0
	assert 'V1' in capsys.readouterr().out
	if form != 'accept':
		code, stdout, err = restore(tmp_path, capsys, real, *argv, '--version', '1')
		assert (code, err) == (0, ''), stdout
		assert read_text(f'{mine}/a.txt' if form == 'into_a_folder' else real) == 'v1'


def read_text(path):
	with open(path, encoding='utf-8') as f:
		return f.read()


def two_jobs_one_through_a_turned_link(tmp_path, first, leads):
	'''
	The jobs turned, on shared/data with shared open to all, and other, on srv, a version of each, in one rule file whose first row is first's. Then shared/data is moved away
	and a link to the folder leads stands in its place. Returns top.
	'''
	top = os.path.realpath(tmp_path)
	jobs = {name: JobPaths(top, f'{top}/{monitor}', f'{top}/vault-{name}', name, f'{top}/vault-{name}/{name}', f'{top}/rule.tsv') for name, monitor in (('turned', 'shared/data'), ('other', 'srv'))}
	seed_monitor(jobs['turned'], {'tool.sh': 'of the job turned'})
	seed_monitor(jobs['other'], {'conf/tool.sh': 'v0'})
	os.chmod(f'{top}/shared', 0o777)
	for job in jobs.values():
		os.makedirs(job.vault)
		run_backup(job)
	write_rule(jobs.pop(first), extra_rows=[rule_row(job) for job in jobs.values()])
	os.rename(f'{top}/shared/data', f'{top}/shared/moved')
	os.makedirs(f'{top}/{leads}', exist_ok=True)
	os.symlink(f'{top}/{leads}', f'{top}/shared/data')
	return top


@pytest.mark.parametrize('first, started', [('turned', False), ('other', False), ('turned', True), ('other', True)],
	ids=['turned_first', 'other_first', 'turned_first_after_a_start', 'other_first_after_a_start'])
@pytest.mark.parametrize('form', ['into_a_folder', 'in_place'])
def test_a_command_keeps_a_jobs_path_as_the_row_holds_it(form, first, started, tmp_path, capsys):
	# a command keeps a job's path as the row holds it where another user can turn a link on it, and the daemon's start leaves the row as it is
	top = two_jobs_one_through_a_turned_link(tmp_path, first, 'srv/conf')
	with open(f'{top}/srv/conf/tool.sh', 'w', encoding='utf-8') as f:
		f.write('v1')
	if started:
		rows = read_text(f'{top}/rule.tsv')
		rv.parse_rules(f'{top}/rule.tsv')
		assert read_text(f'{top}/rule.tsv') == rows
	mine = destination(tmp_path, 'mine')
	code, stdout, err = restore(tmp_path, capsys, f'{top}/srv/conf/tool.sh', mine if form == 'into_a_folder' else '--in-place', '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert read_text(f'{mine}/tool.sh' if form == 'into_a_folder' else f'{top}/srv/conf/tool.sh') == 'v0'


@pytest.mark.parametrize('form', ['into_a_folder', 'in_place'])
def test_a_row_with_two_dots_behind_another_users_link_stays_as_it_is_written(form, tmp_path, capsys, monkeypatch):
	# the second job's path is `up/../conf`, where up is another user's link: the daemon follows the link on the disk, and leaves the row as it is written, start after start and wherever
	# the link leads; the first job's versions are restored by its own path all the while. Its signature is `auto`, as a new row has: the start has something to write there
	top = os.path.realpath(tmp_path)
	first, second = (JobPaths(top, f'{top}/{monitor}', f'{top}/vault-{name}', name, f'{top}/vault-{name}/{name}', f'{top}/rule.tsv') for name, monitor in (('first', 'srv'), ('second', 'srv/up/../conf')))
	seed_monitor(first, {'conf/tool.sh': 'v0', 'other/conf/tool.sh': 'v0', 'other/deep/': None})
	seed_monitor(second._replace(monitor=f'{top}/elsewhere'), {'conf/tool.sh': 'of the second', 'deep/': None})
	for job, monitor in ((first, first.monitor), (second, f'{top}/elsewhere/conf')):
		os.makedirs(job.vault)
		run_backup(job._replace(monitor=monitor))
	write_rule(second, mon_fs_signature='auto', extra_rows=[rule_row(first)])
	rows, link = read_text(first.rule_path), f'{top}/srv/up'
	for number, (leads, asked) in enumerate((('elsewhere', 'srv'), ('srv/other', 'srv/other'))):
		if number:
			os.remove(link)
		os.symlink(f'{top}/{leads}/deep', link)
		another_users(monkeypatch, link)
		for when in ('before', 'after'):
			if when == 'after':
				assert rv.parse_rules(first.rule_path)[0].mon_path == f'{top}/{leads}/conf' and read_text(first.rule_path) == rows
			mine, live = destination(tmp_path, f'mine-{number}-{when}'), f'{top}/{asked}/conf/tool.sh'
			shutil.rmtree(os.path.dirname(live))
			write_tree(os.path.dirname(live), {'tool.sh': 'as it is now'})
			code, stdout, err = restore(tmp_path, capsys, live, mine if form == 'into_a_folder' else '--in-place', '--version', '0')
			assert (code, err) == (0, ''), stdout
			assert read_text(f'{mine}/tool.sh' if form == 'into_a_folder' else live) == 'v0', (leads, when)


# a folder's line of a version whose change list, one of a release before 0.56.5, names its files under another path than the job's
UNDER_ANOTHER_PATH = 'what changed, if anything, cannot be told: its change list names the files under another path'


@pytest.mark.parametrize('names', ['the_path_in_the_row', 'where_its_link_led', 'the_link_ones_own_since', 'the_path_before_the_row_was_edited'])
@pytest.mark.parametrize('lists', ['of_this_release', 'of_an_older_one'])
def test_history_and_the_picker_show_every_version_whatever_path_its_records_name(names, lists, tmp_path, capsys, monkeypatch):
	# FAILS: a folder's history showed the oldest copy alone, and the picker took it unasked (where_its_link_led, as an older daemon wrote it, showed its counts). The change lists name the files by the path
	# the daemon went by: the row's, where another user can turn a link on it; another one, where the job's path was another as the version was made: a version is then shown all the same
	# of_this_release: FAILS on 0.56.4 but for the_path_in_the_row, as 0.56.4 cannot tell what changed where the lists name the files under another path. A list of this release names that path, and where a link led from it, and
	# the line says the path of then where today's is neither
	top = os.path.realpath(tmp_path)
	os.makedirs(f'{top}/shared')
	os.chmod(f'{top}/shared', 0o777)
	job = JobPaths(top, f'{top}/shared/data', f'{top}/vault', 'job', f'{top}/vault/job', f'{top}/rule.tsv')
	real = job.monitor if names == 'the_path_before_the_row_was_edited' else f'{top}/real'
	os.makedirs(job.vault)
	seed_monitor(job._replace(monitor=real), {'sub/a.txt': 'v0', 'same/b.txt': 'b'})
	if real != job.monitor:
		os.symlink(real, job.monitor)
	recorded = job._replace(monitor=real) if names == 'where_its_link_led' else job
	run_backup(recorded)
	seed_monitor(recorded, {'sub/a.txt': 'v1, longer'})
	backup(recorded, ('sub/a.txt', 'modify'))
	if names == 'the_path_before_the_row_was_edited':
		# to a name that the old one begins with: only the whole names of the folders tell the two apart
		os.rename(job.monitor, f'{top}/shared/dat')
		job = job._replace(monitor=f'{top}/shared/dat')
	write_rule(job)
	if names == 'the_link_ones_own_since':
		# the job's path is then where the link leads
		os.chmod(f'{top}/shared', 0o755)
		job = job._replace(monitor=real)
	if lists == 'of_an_older_one':
		as_an_older_release_wrote(*rv.list_versions(job.job_vault))
	told = lists == 'of_this_release' or names == 'the_path_in_the_row'
	then = recorded.monitor if lists == 'of_this_release' and names in ('where_its_link_led', 'the_path_before_the_row_was_edited') else None
	made_as = lambda what: '' if then is None else f'  (as {os.path.join(then, what).rstrip("/")})'
	change = '0 created, 1 modified, 0 deleted' if told else UNDER_ANOTHER_PATH
	for what, line in (('sub/a.txt', 'modified  10 B' if told else 'changed  10 B'), ('sub', change), ('', change), ('same', None if told else UNDER_ANOTHER_PATH)):
		capsys.readouterr()
		assert rv.run_command(['history', os.path.join(job.monitor, what), '--files', '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')]) == 0
		lines = [line.split('  ', 2)[2] for line in capsys.readouterr().out.splitlines() if re.match(r'V1 ', line)]
		assert lines == ([] if line is None else [line + made_as(what)]), what
	for number, (what, lands) in enumerate((('sub', 'sub/a.txt'), ('', f'{os.path.basename(job.monitor)}/sub/a.txt'))):
		mine = destination(tmp_path, f'mine{number}')
		monkeypatch.setattr(sys, 'stdin', Terminal('1\n'))
		code, stdout, err = restore(tmp_path, capsys, os.path.join(job.monitor, what), mine)
		assert code == 0 and f'  1  V1  ' in err and f'  {change}{made_as(what)}\n' in err and 'Restore which version? [1-2, q to cancel]' in err, (stdout, err)
		assert read_text(f'{mine}/{lands}') == 'v1, longer'


@pytest.mark.parametrize('spelt', ['{top}/shared/./data', '{top}/shared//data/', '{top}/shared/data/.', 'shared/data'], ids=['a_dot', 'slashes', 'a_dot_at_the_end', 'relative'])
@pytest.mark.usefixtures('root_records')
def test_a_job_is_found_by_the_path_in_its_row_however_that_is_spelt(spelt, tmp_path, capsys, monkeypatch):
	# a row a command keeps as it is written is found by --job and by a path under it, spelt with `.` or `//` or relative to the folder the command runs in, and the whole job
	# restored into a folder has the row's name
	top = two_jobs_one_through_a_turned_link(tmp_path, 'turned', 'srv/conf')
	monkeypatch.chdir(top)
	rows = read_text(f'{top}/rule.tsv')
	with open(f'{top}/rule.tsv', 'w', encoding='utf-8') as f:
		f.write(rows.replace(f'{top}/shared/data', spelt.format(top=top)))
	for number, (what, lands) in enumerate(((('tool.sh', '--job', 'turned'), 'tool.sh'), ((f'{top}/shared/data/tool.sh',), 'tool.sh'), (('.', '--job', 'turned'), 'data/tool.sh'))):
		mine = destination(tmp_path, f'mine{number}')
		code, stdout, err = restore(tmp_path, capsys, *what, mine, '--version', '0')
		assert (code, err) == (0, ''), stdout
		assert read_text(f'{mine}/{lands}') == 'of the job turned'


@pytest.mark.parametrize('typed', ['relative', 'relative_through_a_link', 'trailing_slash_on_a_link', 'not_there', 'from_a_deleted_working_folder',
	'in_place_with_the_monitored_folder_gone', 'in_place_through_ones_own_link', 'below_a_file'])
def test_a_path_typed_otherwise_goes_as_before(typed, job, tmp_path, capsys, monkeypatch):
	# pin: what an operator may type, or a rule may hold, beside a real path: the exit codes and the lines of 0.56.3
	seed_monitor(job, {'proj/a.txt': 'v0', 'b.txt': 'b'})
	run_backup(job)
	top = os.path.realpath(tmp_path)
	real = destination(tmp_path, 'real')
	os.symlink('real', f'{top}/link')
	path, dest, lands = f'{job.monitor}/proj', real, real
	monkeypatch.chdir(tmp_path)
	if typed == 'relative':
		dest = 'real'
	elif typed == 'relative_through_a_link':
		dest = './link/../link'
	elif typed == 'trailing_slash_on_a_link':
		dest = f'{top}/link/'
	elif typed == 'not_there':
		dest = f'{top}/none/out'
	elif typed == 'below_a_file':
		# a part that cannot be looked at for another reason than its absence
		(tmp_path / 'file').write_text('x')
		dest = f'{top}/file/out'
	elif typed == 'from_a_deleted_working_folder':
		os.mkdir(f'{top}/gone')
		os.chdir(f'{top}/gone')
		os.rmdir(f'{top}/gone')
	elif typed == 'in_place_with_the_monitored_folder_gone':
		# the usual reason for a restore in place
		dest, lands = '--in-place', job.monitor
	else:
		os.symlink(job.monitor, f'{top}/to_monitor')
		dest, lands = '--in-place', job.monitor
	write_rule(job._replace(monitor=f'{top}/to_monitor') if typed == 'in_place_through_ones_own_link' else job)
	if dest == '--in-place':
		shutil.rmtree(path)
	if typed == 'in_place_with_the_monitored_folder_gone':
		shutil.rmtree(job.monitor)
		code, stdout, err = restore(tmp_path, capsys, path, dest, '--version', '0')
		assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'Not restoring in place: {job.monitor} is not a folder now; make that folder, or restore it in place first, or restore into a folder\n')
		code, stdout, err = restore(tmp_path, capsys, job.monitor, dest, '--version', '0', '--yes')
		assert code == 0 and tree(job.monitor) == {'proj/': None, 'proj/a.txt': 'v0', 'b.txt': 'b'}, (code, stdout, err)
		return
	code, stdout, err = restore(tmp_path, capsys, path, dest, '--version', '0')
	if typed in ('not_there', 'below_a_file'):
		assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{dest} is not a folder: give an existing folder to restore into\n')
		assert not os.path.lexists(f'{top}/none')
		return
	assert (code, err) == (0, '') and stdout.rstrip('\n').endswith(f' to {lands}/proj'), (code, stdout, err)
	assert tree(f'{lands}/proj') == {'a.txt': 'v0'}


def test_a_target_replaced_as_it_was_made_is_never_claimed(tmp_path):
	real = tmp_path / 'real'
	real.mkdir()
	os.chmod(real, 0o755)
	(tmp_path / 'file').write_text('x')
	os.symlink(str(real), str(tmp_path / 'link'))
	for name in ('link', 'file', 'absent'):
		with pytest.raises(rv.CommandError) as e:
			rv.claim_restore_target(str(tmp_path / name))
		assert 'is not a folder to restore into' in e.value.message, name
	# what the link led to was not made private
	assert stat.S_IMODE(os.lstat(real).st_mode) == 0o755
	# a folder of this user's is claimed, its mode left to claim_parts(), and a second claim waits for the first
	own = tmp_path / 'own'
	own.mkdir(0o755)
	os.chmod(own, 0o755)
	fd = rv.claim_restore_target(str(own))
	try:
		assert stat.S_IMODE(os.lstat(own).st_mode) == 0o755
		with pytest.raises(rv.CommandError) as e:
			rv.claim_restore_target(str(own))
		assert 'another run of this restore' in e.value.message
	finally:
		os.close(fd)
	# a refusal by the caller's check comes before anything is changed
	own2 = tmp_path / 'own2'
	own2.mkdir()
	os.chmod(own2, 0o755)
	def refuse():
		raise rv.CommandError('gone meanwhile')
	with pytest.raises(rv.CommandError):
		rv.claim_restore_target(str(own2), refuse)
	assert stat.S_IMODE(os.lstat(own2).st_mode) == 0o755
	# the lock was let go with it
	os.close(rv.claim_restore_target(str(own2)))


@pytest.mark.skipif(os.geteuid() != 0, reason='needs root to give a folder to another user')
def test_a_folder_of_another_user_is_not_claimed_or_made(tmp_path):
	theirs = tmp_path / 'theirs'
	theirs.mkdir()
	os.chown(theirs, 4242, 4242)
	with pytest.raises(rv.CommandError) as e:
		rv.claim_restore_target(str(theirs))
	assert 'belongs to uid 4242' in e.value.message
	assert rv.make_restore_folder(str(theirs)) == 'the folder in its place belongs to uid 4242'


def test_make_restore_folder_never_follows_or_replaces_what_is_in_the_way(tmp_path):
	assert rv.make_restore_folder(str(tmp_path / 'new')) is None and os.path.isdir(tmp_path / 'new')
	# one an earlier run made is used as it is
	assert rv.make_restore_folder(str(tmp_path / 'new')) is None
	os.symlink(str(tmp_path / 'new'), str(tmp_path / 'link'))
	assert rv.make_restore_folder(str(tmp_path / 'link')) == 'a symlink is in its place, which is not followed'
	(tmp_path / 'file').write_text('x')
	assert rv.make_restore_folder(str(tmp_path / 'file')) == 'something other than a folder is in its place'
	assert (tmp_path / 'file').read_text() == 'x' and os.path.islink(tmp_path / 'link')


# ---- round 0.56 (spec section 19): the commands read the vault's layout once, at vault_reading(), with no note and no wait

def history(job, tmp_path, capsys, path):
	capsys.readouterr()
	code = rv.run_command(['history', path, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def test_every_restore_form_reads_the_layout_once_and_prints_no_note(job, tmp_path, capsys, monkeypatch):
	# FAILS: 68ffb80 prints "Note: the vault's layout cannot be read; links of either kind are followed by their text" for a database it cannot
	# read: 2 notes for a file restore, 2 for a folder restore, 3 in place with the target moved aside, 1 for history, 2 for --accept
	# (d60small-note). Section 19: the database a folder, so no read of it can answer; each form and history read the vault by its staging
	# folder, exit 0 and restore right, with no note. Each command reads the layout once (a counting wrapper of read_command_layout(): final
	# review, t35-2: the name said so and nothing counted). Since round 0.56.1 (spec section 7) the commands also look for a cut, which reads
	# the database's version key and staging, but only beside a version folder with no change list: none stands here (all committed), so
	# this vault, whose database cannot be read, still gives exit 0, no warning and no marker, as on 0.56; from round 0.56.2 (spec section 4,
	# the fifth rule) the check lists staging's top here too, and nothing more. The same unreadable database beside such a folder warns and
	# exits 1: test_a_database_that_cannot_be_read_holds_a_restore_beside_a_version_folder_with_no_change_list
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	checks = reads_counted(monkeypatch)
	reads, real_read = [], rv.read_command_layout
	monkeypatch.setattr(rv, 'read_command_layout', lambda vault: (reads.append(vault), real_read(vault))[1])
	def read_once():
		assert len(reads) == 1, reads
		reads.clear()
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	os.remove(database)
	os.remove(database + '-journal')
	os.mkdir(database)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	assert (code, err) == (0, '')
	assert tree(out) == {'a.txt': 'a'}
	read_once()
	out = destination(tmp_path, 'folder')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '')
	assert tree(os.path.join(out, 'proj')) == {'a.txt': 'a', 'b.txt': 'b'}
	read_once()
	# in place, the live a.txt moved aside
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', '--in-place', '--version', '0')
	assert (code, err) == (0, '')
	read_once()
	held = tree(os.path.join(job.monitor, 'proj'))
	assert held.pop('a.txt') == 'a' and held.pop('b.txt') == 'b' and list(held.values()) == ['a1']
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/proj/a.txt')
	assert (code, err) == (0, '') and stdout
	read_once()
	# --accept keeps a restore that failed part way: V1's b.txt gone for good, which V0's forward link leads to
	os.remove(os.path.join(version_path(job, 1), 'proj/b.txt'))
	out = destination(tmp_path, 'accepted')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Note:' not in err
	read_once()
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, '')
	read_once()
	assert tree(os.path.join(out, 'proj')) == {'a.txt': 'a'}
	# the check read the job vault's listing and, from round 0.56.2 (the fifth rule), staging's top, and nothing else, once each for each of
	# the six commands (counted, from Task 7's leftovers: a second listing by one command, or one that skips it, fails): no read of the
	# database (a folder here)
	assert checked(checks) == no_folder_with_no_list_reads(job) * 6


def test_a_restore_runs_at_once_while_the_database_is_locked(job, tmp_path, capsys, monkeypatch):
	# FAILS: 68ffb80 prints "Waiting for reverberator to finish writing the vault database" and waits for the lock. Section 19: the database
	# under BEGIN EXCLUSIVE in another connection, the restore reads no layout from it and judges the vault by its staging folder, at once:
	# it ends while the lock is still held. The holder lets go once the restore has ended (the finally). The threading.Timer(30.0, ...) is
	# the safety net of the run on 0.55.9 alone, which waits for the lock one 0.1 s try after another until the holder lets go, so that run
	# ends with its wait line (and this test fails) instead of hanging; the restore here reads no layout and never waits (0.02 s in the
	# container, so 30 s is far beyond it, and a restore the Timer beats is no pass). Since round 0.56.1 (spec section 7) the commands read the
	# database's version key too, to tell a commit's cut, waiting 1 s for the lock, but only beside a version folder with no change list: none
	# stands here, so the restore reads no key, waits for nothing, and says nothing, exit 0 as on 0.56. Beside such a folder a lock past that
	# second warns: test_a_database_locked_past_the_wait_warns_beside_a_version_folder_with_no_change_list
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	backup(job, ('a.txt', 'modify'))
	write_rule(job)
	out = destination(tmp_path)
	reads = reads_counted(monkeypatch)
	holder = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), isolation_level=None, check_same_thread=False)
	holder.execute('BEGIN EXCLUSIVE')
	released = threading.Event()
	def release():
		holder.close()
		released.set()
	releaser = threading.Timer(30.0, release)
	releaser.start()
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
		while_held = not released.is_set()
	finally:
		releaser.cancel()
		releaser.join()
		holder.close()
	assert (code, err) == (0, '')
	assert while_held
	assert tree(out) == {'a.txt': 'a'}
	# the check read the job vault's listing and, from round 0.56.2 (the fifth rule), staging's top, and nothing else: it never asked the
	# locked database for a version, so it waited for nothing
	assert checked(reads) == no_folder_with_no_list_reads(job)


# ---- round 0.56.1 (spec section 7): a restore warns of a backup cut part way that the daemon's next scan finishes, under its restore lock.
# The states and texts: tests/test_history.py's section of the same name


@pytest.mark.parametrize('what', ['through_v_n', 'held_by_v0', 'a_folder'])
def test_restore_after_a_hand_over_cut_past_its_tree_rename_warns(job, tmp_path, capsys, monkeypatch, what):
	# FAILS: [through_v_n] 0.56 exits 2 with "never backed up" alone: a.txt, for which V0 leads into V1, shows in no version while V1's name is
	# not there; now the warning, then that line, exit 2, nothing written. [held_by_v0] 0.56 restores V0's own b.txt and exits 0: restored,
	# warned, exit 1. [a_folder] 0.56 restores V0's own q whole and exits 0, no marker: restored, held as for a pool's problem (its marker
	# kept, the target private, the summary naming the cut), exit 1
	cut_shape(job)
	hand_over_by_hand(job, monkeypatch, cut='tree')
	warning = cut_warning(job, handed_over(1))
	out = destination(tmp_path)
	if what == 'through_v_n':
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out)
		assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{warning}{job.monitor}/a.txt was never backed up\n')
		assert os.listdir(out) == []
	elif what == 'held_by_v0':
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '0')
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and stdout.startswith('Restored 1 entr')
		assert tree(out) == {'b.txt': 'b0'}
	else:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/q', out, '--version', '0')
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning)
		target = os.path.join(out, 'q')
		assert marked_tree(target) == {'f': 'f'} and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
		assert f'The vault may be incomplete: {handed_over(1)}. So entries this run did not meet may be missing' in stdout


def test_a_staged_forward_link_whose_rel_reads_missing_warns_naming_it(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56 exits 2 with "never backed up" alone. After a whole hand-over of V1 to V2, the record of d into V1 cut between exchange_in()'s
	# two renames: its forward link moved to staging, nothing yet in its place, so neither V1 nor V0 (which leads into V1 there) shows d. The
	# warning names d in V1, then the line, exit 2. The scan then puts the link back (put_back_forward_links()): a restore of d/x from V1 exits 0
	# with no warning, the staged link still there (kept while the tree V2 stands)
	cut_shape(job, ('d/x', 'x'))
	new_path, staged = a_cut_record(job, monkeypatch)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d', out)
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{cut_warning(job, recorded_in("d", 1))}{job.monitor}/d was never backed up\n')
	rv.get_vault_info(job.job_vault)
	assert os.path.islink(staged)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d/x', out, '--version', '1')
	assert (code, err) == (0, '') and tree(out) == {'x': 'x'}


def test_a_restore_waiting_for_a_batch_checks_under_its_lock(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56 exits 0 with no warning. The restore has picked V1 when a batch takes the job's locks (a stand-in of command_restore_locks()
	# starts it there, in a thread, the real do_backup()); the batch commits V2 and holds at current_version's swap (a stand-in) until the
	# restore's try of the backup lock would block (a stand-in of fcntl.flock tells it), then dies there, V2's list not placed. The restore
	# waits for the lock, saying so, takes it once the batch let go, reads the vault again, warns of the cut, restores V1's b.txt (through
	# V2's tree), exit 1
	cut_shape(job)
	with open(os.path.join(job.monitor, 'a.txt'), 'w', encoding='utf-8') as f:
		f.write('a2')
	threads, died, blocked = a_batch_runs_while_the_restore_waits(job, monkeypatch, ('a.txt', 'modify'), cut=True)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '1')
	# the batch thread's end, once it died at the swap
	waited = time.monotonic()
	threads[0].join(HANG_SECONDS)
	note_wait_seconds(time.monotonic() - waited, 'test_restore:test_a_restore_waiting_for_a_batch_checks_under_its_lock', HANG_SECONDS)
	assert not threads[0].is_alive() and [type(e) for e in died] == [RuntimeError] and blocked.is_set()
	v2 = [name for name in os.listdir(job.job_vault) if rv.vault_version_number(name) == 2 and rv.is_version_folder_name(name)]
	assert (code, after_the_waits(job, err)) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, committed_unplaced(2)))
	assert len(v2) == 1 and tree(out) == {'b.txt': 'b1'}


def test_a_commit_cut_before_its_placement_warns(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56 exits 0 for the history of a.txt (V2, which changed it, not listed), 0 for the restore of b.txt from V1, and 2 with "never
	# backed up" alone for c.txt, which only V2 holds. The database names V2, its folder stands, its change list waits in a private folder (a
	# commit cut between its commit point and current_version's swap): each warns of it, exit 1, 1, and 2 after the warning
	cut_shape(job)
	for rel, text in (('a.txt', 'a2'), ('c.txt', 'c')):
		with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
			f.write(text)
	a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'), ('c.txt', 'create'))
	warning = cut_warning(job, committed_unplaced(2))
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning)
	assert stdout.split('\n')[1].startswith('V0 ') and not [line for line in stdout.split('\n') if line.startswith('V2 ')]
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '1')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and tree(out) == {'b.txt': 'b1'}
	out = destination(tmp_path, 'c')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/c.txt', out)
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{warning}{job.monitor}/c.txt was never backed up\n')


def test_a_restore_of_a_path_no_version_shows_checks_before_never_backed_up(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56 exits 2 with "never backed up" alone. A stand-in of path_kind() runs a batch of c.txt's create, cut right after its commit
	# point (V2 named, its list not placed), while the restore picks, after it listed V0 and V1: c.txt, which V2 alone holds, shows in neither,
	# so the restore takes its lock, warns of the cut, and then says c.txt was never backed up, exit 2
	cut_shape(job)
	with open(os.path.join(job.monitor, 'c.txt'), 'w', encoding='utf-8') as f:
		f.write('c')
	real_kind = rv.path_kind
	cut = []
	def kind(*args, **kwargs):
		if not cut:
			cut.append(a_commit_cut_before_its_placement(job, monkeypatch, ('c.txt', 'create')))
		return real_kind(*args, **kwargs)
	monkeypatch.setattr(rv, 'path_kind', kind)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/c.txt', destination(tmp_path))
	assert cut and (code, stdout) == (rv.EXIT_USAGE, '')
	assert err == f'{cut_warning(job, committed_unplaced(2))}{job.monitor}/c.txt was never backed up\n'


def test_a_prunes_leftover_and_a_stale_skeleton_in_staging_give_no_warning(job, tmp_path, capsys, monkeypatch):
	# pin: in staging, a bare once-only name (32 hex characters) holding a version's tree, what a prune of an older release (0.56.1's form)
	# cut after its rename leaves (from round 0.56.2 a prune's name carries '-' and the folder name of the version it holds, the plan's Review
	# Focus 5, so this one names no version), a stale skel-V1 beside the committed V2, and a link at its top whose text is no forward form:
	# history and a restore exit 0 with no warning, and nothing below staging's top is listed (a counter of os.listdir and os.scandir, wrapping
	# the functions current at its setup, reached by the commands' own listings), as on 0.56 and 0.56.1, which read no staging there; from
	# round 0.56.2 the check lists staging's top here for the fifth rule (a cut prune), which this pin's assert, on what is below it, leaves out
	cut_shape(job)
	with open(os.path.join(job.monitor, 'a.txt'), 'w', encoding='utf-8') as f:
		f.write('a2')
	run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	v0, v1, v2 = rv.list_versions(job.job_vault)
	staging = rv.staging_path(job.job_vault)
	shutil.copytree(v0.path, os.path.join(staging, uuid.uuid4().hex), symlinks=True)
	skeleton = os.path.join(staging, rv.SKELETON_PREFIX + v1.name)
	os.mkdir(skeleton)
	os.symlink(rv.forward_text('a.txt', v2.name), os.path.join(skeleton, 'a.txt'))
	os.symlink('elsewhere/a.txt', os.path.join(staging, 'a1b2c3'))
	listed = []
	for name in ('listdir', 'scandir'):
		def counting(path='.', real=getattr(os, name)):
			listed.append(os.path.abspath(os.fsdecode(path)) if isinstance(path, (str, bytes, os.PathLike)) else path)
			return real(path)
		monkeypatch.setattr(os, name, counting)
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (0, '') and stdout.split('\n')[1].startswith('V2 ')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '2')
	assert (code, err) == (0, '') and tree(out) == {'a.txt': 'a2'}
	assert listed and not [path for path in listed if isinstance(path, str) and path.startswith(staging + os.sep)]


# ---- round 0.56.1 (spec section 7), Task 8's review: what the check counts, what it does where it cannot look, and the restore's answer after its wait

def a_cut_record(job, monkeypatch):
	'''
	The state of test_a_staged_forward_link_whose_rel_reads_missing_warns_naming_it: after a whole hand-over of the newest version, V1, to V2
	(the tree, with no change list), the record of d into V1 cut between exchange_in()'s two renames: V1's forward link of d moved to
	staging, nothing yet in its place. Returns V2's path and the staged link's path.
	'''
	new_path = hand_over_by_hand(job, monkeypatch)
	v1 = rv.list_versions(job.job_vault)[-1]
	staged = os.path.join(rv.staging_path(job.job_vault), 'a1b2c3')
	os.rename(os.path.join(v1.path, 'd'), staged)
	assert os.readlink(staged) == rv.forward_text('d', os.path.basename(new_path))
	return new_path, staged


def a_hot_journal(database):
	'''
	A write killed in the middle of its transaction on database, as a daemon killed in a commit leaves one (MANIFEST_JOURNAL_MODE): a cache of
	ten pages spills the table made and its 200 rows of 4,000 bytes, so the journal is written and the database part changed, and the process
	dies with no lock held, the journal not rolled back. A read-only open then finds the journal hot.
	'''
	script = (
		'import os, signal, sqlite3, sys\n'
		'conn = sqlite3.connect(sys.argv[1], isolation_level=None)\n'
		'conn.execute(sys.argv[2])\n'
		'conn.execute("PRAGMA cache_size = 10")\n'
		'conn.execute("BEGIN")\n'
		'conn.execute("CREATE TABLE junk (x BLOB)")\n'
		'for _ in range(200):\n'
		'\tconn.execute("INSERT INTO junk VALUES (randomblob(4000))")\n'
		'os.kill(os.getpid(), signal.SIGKILL)\n')
	done = subprocess.run([sys.executable, '-I', '-c', script, database, rv.MANIFEST_JOURNAL_MODE], timeout=60)
	assert done.returncode == -signal.SIGKILL
	assert os.path.getsize(database + '-journal') > 0


def readlink_failing(monkeypatch, path, error, before=None):
	'''os.readlink as it is, but at path, which raises error (before, if given, is called first: a race's removal).'''
	real = os.readlink
	def readlink(name, *args, **kwargs):
		if os.path.abspath(os.fsdecode(name)) == path:
			if before is not None:
				before()
			raise error
		return real(name, *args, **kwargs)
	monkeypatch.setattr(os, 'readlink', readlink)


def after_the_waits(job, err):
	'''
	err without the line a restore says while it waits for a batch's locks, which is there once: a batch lets go of its restore lock before its
	backup lock (BackupLocks.release(); test_restore_lock.py's test of the order), so a restore woken by the second close finds both free. Fails
	the test where there is none, or a second (it was seen twice in a parallel run of the whole suite when the order was the other way).
	'''
	line = f'Waiting for reverberator to finish a backup of {job.job_name}\n'
	assert err.startswith(line)
	return err.removeprefix(line)


def a_batch_runs_while_the_restore_waits(job, monkeypatch, entry, cut):
	'''
	A stand-in of command_restore_locks() starts the real do_backup() of entry (a rel and its event) in a thread when a restore first asks for
	its locks. The batch commits, then holds at current_version's swap (a stand-in) until the restore's try of the backup lock would block (a
	stand-in of fcntl.flock tells it); then it dies there with its list not placed (cut), or goes on and places it. (The threads started,
	what the batch raised, and the event that the restore blocked.)
	'''
	committed, blocked = threading.Event(), threading.Event()
	real_flock = fcntl.flock
	def flock(fd, operation):
		try:
			return real_flock(fd, operation)
		except BlockingIOError:
			if operation == fcntl.LOCK_SH | fcntl.LOCK_NB and committed.is_set():
				blocked.set()
			raise
	monkeypatch.setattr(fcntl, 'flock', flock)
	real_swap = rv.swap_current_version
	def swap(*args, **kwargs):
		committed.set()
		assert blocked.wait(30), 'the restore never waited for the lock'
		if cut:
			raise RuntimeError('cut')
		return real_swap(*args, **kwargs)
	monkeypatch.setattr(rv, 'swap_current_version', swap)
	died = []
	def batch():
		try:
			rv.do_backup(OrderedDict([event_entry(job, *entry)]), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
				only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
		except BaseException as e:
			died.append(e)
	threads = []
	real_locks = rv.command_restore_locks
	@contextlib.contextmanager
	def locks(job_name, state_dir=None):
		if not threads:
			threads.append(threading.Thread(target=batch, daemon=True))
			threads[0].start()
			assert committed.wait(30), 'the batch never reached its commit'
		with real_locks(job_name, state_dir):
			yield
	monkeypatch.setattr(rv, 'command_restore_locks', locks)
	return threads, died, blocked


def test_a_staged_forward_link_whose_tree_is_committed_and_whose_version_is_pruned_gives_no_warning(job, tmp_path, capsys, monkeypatch):
	# FAILS: 9c4e806 warns of the record, exit 1 (a restore held), for as long as the link stays in staging. The link the scan keeps while the
	# tree V2 stands is kept after a batch rolls V2 forward (the scan that empties staging runs only at a start or after a failure), so once V1,
	# the version it was recorded into, is pruned, V1 reads missing at d: the warning names a version no longer kept, and the scan will remove
	# the link, not put it back. The state of test_a_staged_forward_link_whose_rel_reads_missing_warns_naming_it (V2, the tree, with no change
	# list: the warning), then a batch that scans (its vault info is None) and rolls V2 forward, and a second one, which the daemon's loop gives
	# the first one's vault info and so no scan: it commits V3 and prunes V1 (Keep N Versions 2). No version folder stands with no change
	# list now, so the check reads nothing and says nothing (round 0.56.1's ruling); and where one does (an empty folder made as the next
	# version: a later batch's cut), the link is still not counted, as it is counted only while the version it forwards to stands with no
	# change list (the orphan the scan keeps it for): V2 has its list now
	cut_shape(job, ('d/x', 'x'))
	new_path, staged = a_cut_record(job, monkeypatch)
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/d/x')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, recorded_in('d', 1)))
	# the scan, run here and needed: the ground truth plugin (tests/version_view_ground_truth.py, which wraps every do_backup() here and fails the
	# test at its teardown for a version that reads differently after a batch) would read V1 without d before the first batch and with d put
	# back by that batch's own scan (its vault info is None, so it scans) after it. Dropped, the test errors at its teardown with
	# "V1...:'d': read None before the batch ..." (measured in round 0.56.1's Task 8, third fix round)
	rv.get_vault_info(job.job_vault)
	info = manifest = None
	for content in ('a2', 'a3'):
		write(job, 'a.txt', content)
		info, manifest, committed = rv.do_backup(OrderedDict([event_entry(job, 'a.txt', 'modify')]), job_name=job.job_name, monitor_path=job.monitor,
			vault_path=job.vault, only_sync_attributes=True, keep_n_versions=2, backup_size_limit='0', vaultInfo=info, manifest=manifest)
		assert committed is True
		assert [kept.number for kept in versions(job)] == ([1, 2] if content == 'a2' else [2, 3]) and os.path.islink(staged)
	manifest.close()
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/d/x')
	assert (code, err) == (0, '') and stdout.split('\n')[1].startswith('V2 ')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d/x', out, '--version', '2')
	assert (code, err) == (0, '') and tree(out) == {'x': 'x'}
	a_version_folder_with_no_change_list(job)
	assert os.path.islink(staged)
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/d/x')
	assert (code, err) == (0, '') and stdout.split('\n')[1].startswith('V2 ')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d/x', destination(tmp_path, 'again'), '--version', '2')
	assert (code, err) == (0, '')


def test_a_vault_past_the_sqlite_limit_gives_no_cut_warning(job, tmp_path, capsys):
	# FAILS: 9c4e806 warns "<database> cannot be read: unable to open database file" and exits 1 for every history and restore of such a job
	# (a folder restore held), which makes the approved entry "A job vault path past 474 bytes stops every backup at the vault database" and
	# README line 71 ("history and restore of such a job read the vault by its staging folder and its links, with no note") false. V0 and V1
	# in a job vault of 375 bytes, its Vault Path's own folder renamed so that the job vault is 480 bytes: the daemon fails every backup of it at
	# the database's open, before any write, so no commit can be cut there, and rule (3) says nothing; history and restore exit 0, as before
	# round 0.56.1. A version folder with no change list stands beside the versions (an empty folder made as the next one), as the check reads
	# the database only beside one: without it nothing would be read, and the test would pass with no path-limit guard at all
	named = vaults_named(job, tmp_path)
	short = named(1)
	os.mkdir(short.vault)
	seed_monitor(job, {'a.txt': 'a0'})
	run_backup(short)
	write(job, 'a.txt', 'a1')
	backup(short, ('a.txt', 'modify'))
	a_version_folder_with_no_change_list(short)
	far = named(106)
	os.rename(short.vault, far.vault)
	assert len(os.fsencode(os.path.join(far.job_vault, rv.MANIFEST_FILE_NAME))) > rv.SQLITE_PATH_LIMIT
	write_rule(far)
	code, stdout, err = history(far, tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (0, '') and stdout.split('\n')[1].startswith('V1 ')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	assert (code, err) == (0, '') and tree(out) == {'a.txt': 'a0'}
	out = destination(tmp_path, 'folder')
	code, stdout, err = restore(tmp_path, capsys, job.monitor, out, '--version', '0')
	# without root the version has no record of the monitored folder, which is said
	assert (code, len(err.splitlines())) == (0, 0 if os.geteuid() == 0 else 1) and 'cut' not in err and tree(os.path.join(out, os.path.basename(job.monitor))) == {'a.txt': 'a0'}


def test_a_read_that_lands_in_a_commit_waits_for_it_to_end(job, tmp_path, capsys, monkeypatch):
	# FAILS: 9c4e806 opens the database with no wait, so a command whose read lands in a commit the daemon makes outside the backup lock (the
	# comparison's, the no-differences commit, the lost-root void: one journal write and its fsyncs) says "database is locked ... cannot be
	# told", exits 1, and holds a folder restore. The database held under BEGIN EXCLUSIVE by another connection (beside a version folder with no
	# change list, the only state where the check reads it): a stand-in of read_command_version() lets the holder go 0.3 s after the read
	# began, so the read began inside the hold (asserted: not released at its entry) however slow the run, and it must end after the release
	# (asserted at its return). 0.3 s: well inside the wait's 1 s, and past SQLite's first sleeps between its tries of a lock (1 ms, rising
	# to 100 ms), so the read really waits and its next try falls within about 0.1 s of the release. History and a restore end with no
	# warning, exit 0
	cut_shape(job)
	a_version_folder_with_no_change_list(job)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	real_read = rv.read_command_version
	def held(command):
		holder = sqlite3.connect(database, isolation_level=None, check_same_thread=False)
		holder.execute('BEGIN EXCLUSIVE')
		released = threading.Event()
		timers, seen = [], []
		def release():
			# set before the lock goes: a read cannot end before the hold does, so none records a return that precedes this
			released.set()
			holder.execute('ROLLBACK')
		def read(job_vault):
			timer = threading.Timer(0.3, release)
			timers.append(timer)
			# before the timer starts (round 0.56.2 spec section 15 item 8): after it, a stall of 0.3 s or more between the two (a busy host)
			# would find the hold let go already, and the assert below would fail a read that did begin inside the hold
			seen.append(('entered', released.is_set()))
			timer.start()
			try:
				return real_read(job_vault)
			finally:
				seen.append(('returned', released.is_set()))
		monkeypatch.setattr(rv, 'read_command_version', read)
		try:
			result = command()
		finally:
			for timer in timers:
				timer.join()
			holder.close()
		assert seen == [('entered', False), ('returned', True)]
		return result
	code, stdout, err = held(lambda: history(job, tmp_path, capsys, f'{job.monitor}/b.txt'))
	assert (code, err) == (0, '') and stdout.split('\n')[1].startswith('V1 ')
	out = destination(tmp_path)
	code, stdout, err = held(lambda: restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '1'))
	assert (code, err) == (0, '') and tree(out) == {'b.txt': 'b1'}


def test_a_hot_journal_a_killed_write_left_gives_sqlites_error_and_the_way_out(job, tmp_path, capsys, monkeypatch):
	# FAILS: 9c4e806 gives SQLite's "attempt to write a readonly database" with no way out; 38e520e words the way out as "starting reverberator
	# rolls it back", untrue where reverberator runs and its disk takes no writes; 5af96ce as "which reverberator rolls back at its next open of
	# the vault", which a command's own read-only open does not (the daemon's does). A commit cut before its list was placed (V2 named, its folder
	# standing with no change list: the state in which the check reads the database), then a write killed mid-transaction with its journal
	# written (a_hot_journal()): SQLite refuses a read-only open over it (SQLITE_READONLY_ROLLBACK), which lasts until the daemon next opens the
	# vault with its disk taking writes. History and restore warn, naming the error as SQLite gives it and the way out (which the daemon rolls
	# back at its next open of the vault once its disk takes writes), exit 1, and write nothing; after that open, which also places V2's list,
	# they say nothing. From round 0.56.2 (spec 2) it also pins the fourth rule's line beside the database's: V2's whole list waits in its
	# private folder, which, with the database unreadable, rule (3) cannot say, so the fourth rule's line naming V2 comes first
	cut_shape(job)
	write(job, 'a.txt', 'a2')
	a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'modify'))
	[private] = [os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	a_hot_journal(database)
	with pytest.raises(sqlite3.OperationalError) as real:
		conn = sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=0)
		conn.execute("SELECT value FROM meta WHERE key = 'version'")
	assert real.value.sqlite_errorcode == sqlite3.SQLITE_READONLY_ROLLBACK
	files = lambda: [(name, os.stat(name).st_size, os.stat(name).st_mtime_ns) for name in (database, database + '-journal')]
	before = files()
	warning = cut_warning(job, fourth_rule(2, [private]), f'{database} cannot be read: {real.value}, so a backup cut after its commit cannot be told '
		'(a write was cut and left its journal, which the daemon rolls back at its next open of the vault once its disk takes writes)')
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and stdout.split('\n')[1].startswith('V1 ')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '1')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and tree(out) == {'b.txt': 'b1'}
	assert files() == before
	rv.get_vault_info(job.job_vault)
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (0, '')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', destination(tmp_path, 'again'), '--version', '1')
	assert (code, err) == (0, '')


def test_a_hot_journal_a_killed_write_left_says_nothing_where_no_version_folder_stands_with_no_change_list(job, tmp_path, capsys, monkeypatch):
	# pin: the state of test_a_hot_journal_a_killed_write_left_gives_sqlites_error_and_the_way_out (a write killed mid-transaction, its journal hot,
	# which a read-only open cannot roll back) with every version committed and no version folder standing with no change list: no cut can stand,
	# so history and restore say nothing, exit 0, as on 0.56, and the check reads the job vault's listing and, from round 0.56.2 (the fifth
	# rule), staging's top, once each for each command, and nothing else (no database: a count of the reads, no_folder_with_no_list_reads())
	cut_shape(job)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	a_hot_journal(database)
	reads = reads_counted(monkeypatch)
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/b.txt')
	assert (code, err) == (0, '') and stdout.split('\n')[1].startswith('V1 ')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '1')
	assert (code, err) == (0, '') and tree(out) == {'b.txt': 'b1'}
	assert checked(reads) == no_folder_with_no_list_reads(job) * 2


@pytest.mark.parametrize('pooled', [False, True], ids=['no_pool', 'pool'])
def test_a_restore_warns_of_a_change_list_not_in_place_naming_the_pools_cause_only_on_a_pool(job, tmp_path, capsys, request, pooled):
	# FAILS: [no_pool] on this change's parent (1d7a2ac), whose text names a disk of the vault's pool, out of its list, as a cause off a pool.
	# pin: [pool] both causes, as since fe3ed0e (before it, 5af96ce said "a backup was cut after it committed V1 ...", though no backup was cut). Renamed
	# from test_a_restore_warns_of_a_change_list_that_a_disk_out_of_the_pools_list_holds_with_both_causes (round 0.56.2, spec section 17):
	# the state of tests/test_history.py's test_a_change_list_not_in_place_names_the_pools_cause_only_on_a_pool (the database names V1, whose folder shows, its change list, on a disk out of the pool's
	# list, not in the job vault's listing: moved out of it here; [pool] the stand-in pool then put at the Vault Path, every disk listed). A
	# restore from V0 restores, warns with the text that names both causes on a pool and the first alone off one, exit 1
	cut_shape(job)
	v1 = rv.list_versions(job.job_vault)[-1]
	hidden = tmp_path / 'the_disk_out_of_the_pools_list'
	hidden.mkdir()
	os.rename(v1.change_list, hidden / os.path.basename(v1.change_list))
	if pooled:
		request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
		assert rv.mergerfs_mount(rv.current_mount_table(), job.job_vault) is not None
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '0')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, committed_unplaced(1, pooled))) and tree(out) == {'b.txt': 'b0'}
	assert 'a backup cut after its commit' in err and ("a disk of the vault's pool, out of its list, that holds it" in err) == pooled


@pytest.mark.parametrize('database', WAITING_STATES)
def test_history_and_restore_warn_of_a_whole_list_that_waits(job, tmp_path, capsys, root_records, fake_pool, database):
	# FAILS: [names_v2] [emptied] [removed] [pool_empty_file] 0.56.1 (as on 4e40d92, this task's parent) exits 2 with "never backed up" alone
	# for new3.txt. [names_v3] rule (3)'s one warning first, without the pool cause off a pool (spec section 17: 0.56.1 prints that cause on any
	# vault, so this case fails there at its exact-text assert, the text due having no such cause off a pool); [after_the_scan] restored, exit 0,
	# no warning (fails on 0.56.1 too: its placement gate leaves V3 a tree there).
	# Spec 2, the restore half of tests/test_history.py's test of this name (its states, a_whole_list_waits()): a restore of new3.txt, which V3
	# alone holds, warns with the fourth rule's line naming V3 and its private folder ([names_v3]: rule (3)'s line, which names no folder),
	# then says new3.txt was never backed up, exit 2
	private = a_whole_list_waits(job, fake_pool, database)
	out = destination(tmp_path)
	if database == 'after_the_scan':
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/new3.txt', out, '--version', '3')
		assert (code, err) == (0, '') and tree(out) == {'new3.txt': 'new in 3'}, (code, stdout, err)
		return
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/new3.txt', out)
	warning = cut_warning(job, committed_unplaced(3) if database == 'names_v3' else fourth_rule(3, [private]))
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{warning}{job.monitor}/new3.txt was never backed up\n')


def test_a_restore_of_a_version_not_kept_warns_of_the_whole_list_that_waits_before_it_says_so(job, tmp_path, capsys, root_records, fake_pool):
	# FAILS on 0c5003c at the first assertion: restore --version 3 of a/x.txt, which V2 holds, exits 2 with "V3 is not kept; ..." alone
	# (choose_version() raises before the cut warning, which comes later, under the restore lock), so the person may take V3 for lost; the
	# first failure line is in the fix round's report (Astra's sixth point; Task 4's triage, F5). Spec 2's state [names_v2] (a_whole_list_waits():
	# V3 cut once its list had its name, the database naming V2): the fourth rule's warning, then the error, as a restore of a path no version
	# shows does (test_a_restore_of_a_path_no_version_shows_checks_before_never_backed_up): the warning, then the never-backed-up error, exit 2
	# (with --version 3 the error is "V3 is not kept; ...", the exit 2 the same). --at takes no such
	# raise for V3: a time at or after V3's is served by V2, the newest kept version holding the path, and the warning comes in the restore's
	# own course (exit 1, restored, as test_a_commit_cut_before_its_placement_warns has it for --version 1); the cut version is the newest,
	# so no time can need it among the kept ones, and the error "No kept version holding that path is from <time> or before" is about versions
	# older than the time, which a cut cannot explain
	private = a_whole_list_waits(job, fake_pool, 'names_v2')
	warning = cut_warning(job, fourth_rule(3, [private]))
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a/x.txt', out, '--version', '3')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{warning}V3 is not kept; the kept versions are V0-V2\n')
	assert os.listdir(out) == []
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a/x.txt', out, '--at', time.strftime('%Y-%m-%d %H:%M', time.localtime(time.time() + 3600)))
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and tree(out) == {'x.txt': 'changed in 1'}


def test_a_restore_of_a_path_a_batch_it_waited_for_backed_up_restores_it(job, tmp_path, capsys, monkeypatch):
	# FAILS: 9c4e806 answers from the list it took before its wait: c.txt, which a batch creates, reads "was never backed up", exit 2, after the
	# restore waited for the very batch that backed it up. A stand-in batch (a_batch_runs_while_the_restore_waits()) commits V2 holding c.txt and
	# places its list, once the restore waits for its lock; under that lock the restore lists again, finds V2 shows c.txt, and goes on as a
	# restore of a path a version shows: c.txt restored from V2, exit 0, no warning
	cut_shape(job)
	with open(os.path.join(job.monitor, 'c.txt'), 'w', encoding='utf-8') as f:
		f.write('c')
	threads, died, blocked = a_batch_runs_while_the_restore_waits(job, monkeypatch, ('c.txt', 'create'), cut=False)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/c.txt', out, '--version', '2')
	# the batch thread's end, once it committed
	waited = time.monotonic()
	threads[0].join(HANG_SECONDS)
	note_wait_seconds(time.monotonic() - waited, 'test_restore:test_a_restore_of_a_path_a_batch_it_waited_for_backed_up_restores_it', HANG_SECONDS)
	assert not threads[0].is_alive() and died == [] and blocked.is_set()
	assert (code, after_the_waits(job, err)) == (0, '') and tree(out) == {'c.txt': 'c'}
	assert [kept.number for kept in versions(job)] == [0, 1, 2]


def test_a_restore_of_a_version_a_batch_it_waited_for_committed_restores_it(job, tmp_path, capsys, monkeypatch):
	# FAILS: on d541b84 the branch for a version not kept waits for a running batch under the restore lock, then answers from the version
	# list taken before the wait: restore --version 2 of b.txt while the batch that commits V2 runs exits 2 with "V2 is not kept; the kept
	# versions are V0-V1", though V2 is kept by then (Task 4's re-review, N-1, run in the container). A stand-in batch
	# (a_batch_runs_while_the_restore_waits()) commits V2 changing b.txt and places its list once the restore waits for its lock; under that
	# lock the restore lists the versions again, V2 among them, so no cut is warned of and the version is picked from that list: b.txt
	# restored from V2, exit 0, no warning, as test_a_restore_of_a_path_a_batch_it_waited_for_backed_up_restores_it has it for a path
	cut_shape(job)
	with open(os.path.join(job.monitor, 'b.txt'), 'w', encoding='utf-8') as f:
		f.write('b2')
	threads, died, blocked = a_batch_runs_while_the_restore_waits(job, monkeypatch, ('b.txt', 'modify'), cut=False)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/b.txt', out, '--version', '2')
	# the batch thread's end, once it committed
	waited = time.monotonic()
	threads[0].join(HANG_SECONDS)
	note_wait_seconds(time.monotonic() - waited, 'test_restore:test_a_restore_of_a_version_a_batch_it_waited_for_committed_restores_it', HANG_SECONDS)
	assert not threads[0].is_alive() and died == [] and blocked.is_set()
	assert [kept.number for kept in versions(job)] == [0, 1, 2]
	assert (code, after_the_waits(job, err)) == (0, '') and tree(out) == {'b.txt': 'b2'}


def test_a_restore_of_a_version_not_kept_warns_before_its_target_is_looked_at(job, tmp_path, capsys, root_records, fake_pool):
	# FAILS: on d541b84 the branch for a version not kept runs after restore_target() and check_target(), so a target they refuse (here a
	# destination whose name is taken) comes with no warning of the cut that may be why the version is not kept, where the branch for a
	# path no version shows warns before the target is looked at (Task 4's leftovers, Q1). a_whole_list_waits()'s [names_v2] state (V3 cut
	# once its list had its name, the database naming V2): restore --version 3 of a/x.txt into a folder already holding x.txt: the fourth
	# rule's warning naming V3 and its private folder, then the target's refusal, exit 2, nothing written there
	private = a_whole_list_waits(job, fake_pool, 'names_v2')
	out = destination(tmp_path)
	with open(os.path.join(out, 'x.txt'), 'w', encoding='utf-8') as f:
		f.write('taken')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a/x.txt', out, '--version', '3')
	taken = os.path.join(os.path.realpath(out), 'x.txt')
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{cut_warning(job, fourth_rule(3, [private]))}{taken} already exists: restore into another '
		'folder, or move it out of the way first\n')
	assert tree(out) == {'x.txt': 'taken'}


def test_a_look_at_a_folder_that_cannot_be_read_is_a_problem_of_its_own(job, tmp_path, capsys, monkeypatch):
	# FAILS: 9c4e806 tests only 'missing', so a version folder that cannot be read at a staged link's rel (walk_version() answers 'unreadable', an
	# EIO say) passes silently: exit 0, no word. The state of a_cut_record(), a stand-in of walk_version() answering so at d: the warning says the folder
	# cannot be read and that a backup cut while it recorded d cannot be told, exit 1 (a restore held), with the rest of the check done
	cut_shape(job, ('d/x', 'x'))
	new_path, staged = a_cut_record(job, monkeypatch)
	v1 = rv.list_versions(job.job_vault)[-1]
	where = os.path.join(v1.path, 'd')
	detail = f"[Errno 5] Input/output error: '{where}'"
	real_walk = rv.walk_version
	def walk(job_vault, number, rel, *args):
		if rel == 'd':
			return rv.Walked('unreadable', where, None, [], detail)
		return real_walk(job_vault, number, rel, *args)
	monkeypatch.setattr(rv, 'walk_version', walk)
	warning = cut_warning(job, f'{where} cannot be read: {detail}, so a backup cut while it recorded d cannot be told')
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and tree(out) == {'a.txt': 'a'}


def test_a_staged_entry_that_cannot_be_read_does_not_drop_the_other_problems(job, tmp_path, capsys, monkeypatch):
	# FAILS: 9c4e806 returns the staging text alone for a readlink error other than EINVAL and ENOENT, dropping the problems found and
	# skipping rule (3). The state of a_cut_record() (rule (2)'s problem for the link a1b2c3), a second link b1c2d3 whose readlink fails with EIO (a
	# stand-in), and the database a file that is no database: one warning with all three, in the order of the rules, exit 1
	cut_shape(job, ('d/x', 'x'))
	new_path, staged = a_cut_record(job, monkeypatch)
	other = os.path.join(rv.staging_path(job.job_vault), 'b1c2d3')
	os.symlink('elsewhere', other)
	readlink_failing(monkeypatch, other, OSError(errno.EIO, os.strerror(errno.EIO), other))
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	with open(database, 'wb') as f:
		f.write(b'this is no database\n' * 64)
	warning = cut_warning(job, recorded_in('d', 1), f'{other} cannot be read: Input/output error, so a backup cut part way cannot be told',
		f'{database} cannot be read: file is not a database, so a backup cut after its commit cannot be told')
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/a.txt')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, warning) and tree(out) == {'a.txt': 'a'}


@pytest.mark.parametrize('case', ['text_lost', 'text_lost_with_no_version_folder_left', 'lstat_fails', 'gone_since_the_listing'])
def test_an_entry_of_staging_that_cannot_be_read_is_told_only_beside_a_version_folder_with_no_change_list_and_one_gone_since_the_listing_is_not(job, tmp_path, capsys, monkeypatch, case):
	# FAILS: [text_lost] 9c4e806 passes a link whose readlink says ENOENT over, which an f2fs power cut between a record's two renames can leave
	# (the link kept, its text not), though the scan restores such a link from the manifest's rows: exit 0, no word, where README says a power
	# cut is warned of the same. Now the entry is named as one that cannot be read, its text gone, exit 1, beside a version folder with no
	# change list (the tree the cut leaves; an empty folder made as the next version here). [text_lost_with_no_version_folder_left] pin, a
	# state of 38e520e that warned for as long as the link stayed: the scan finished the cut (a roll-forward committed the tree, every version
	# has its list) and kept the textless link, as it keeps one while an orphan stood: no cut can stand, so no warning, exit 0, as on 0.56.
	# [lstat_fails] 38e520e ended the look with the error of the lstat that follows an ENOENT (a stand-in raises EIO for the entry): the entry is
	# named as one that cannot be read, with that error, and the look goes on. [gone_since_the_listing] pin: the entry removed between the
	# listing and its readlink (a stand-in removes it, then raises ENOENT) is a race, passed over: no warning
	cut_shape(job)
	if case != 'text_lost_with_no_version_folder_left':
		a_version_folder_with_no_change_list(job)
	staging = rv.staging_path(job.job_vault)
	entry = os.path.join(staging, 'a1b2c3')
	os.symlink('elsewhere', entry)
	error = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), entry)
	readlink_failing(monkeypatch, entry, error, before=(lambda: os.unlink(entry)) if case == 'gone_since_the_listing' else None)
	if case == 'lstat_fails':
		real_lstat = os.lstat
		def lstat(name, *args, **kwargs):
			if os.path.abspath(os.fsdecode(name)) == entry:
				raise OSError(errno.EIO, os.strerror(errno.EIO), entry)
			return real_lstat(name, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/b.txt')
	if case == 'text_lost':
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, f'{entry} cannot be read: its text is gone, so a backup cut part way cannot be told'))
	elif case == 'lstat_fails':
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, f'{entry} cannot be read: Input/output error, so a backup cut part way cannot be told'))
	else:
		assert (code, err) == (0, '') and os.path.lexists(entry) == (case == 'text_lost_with_no_version_folder_left')


# ---- round 0.56.1 (spec section 7), Task 8's second review: the check reads staging and the database only beside a version folder with no
# change list, and the restore's re-check under its lock takes no job's wait

def test_a_database_that_cannot_be_read_holds_a_restore_beside_a_version_folder_with_no_change_list(job, tmp_path, capsys):
	# FAILS: 0.56 exits 0 with no warning and no marker. The states of test_every_restore_form_reads_the_layout_once_and_prints_no_note (the
	# database a folder, which no reader but the cut check asks a version of), beside a version folder with no change list (an empty folder
	# made as the next version): a file restore, a folder restore (held as for a pool's problem: its marker kept) and history each warn that a
	# backup cut after its commit cannot be told, exit 1, what they restore or show still there
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	a_version_folder_with_no_change_list(job)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	os.remove(database)
	os.remove(database + '-journal')
	os.mkdir(database)
	# the error is SQLite's own for a folder (its words vary between its releases)
	warned = lambda code, err: code == rv.EXIT_COMMAND_FAILED and err.startswith(f'Warning: {database} cannot be read: ') and err.endswith(
		f', so a backup cut after its commit cannot be told: {job.job_vault} may be incomplete\n') and err.count('\n') == 1
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/a.txt', out, '--version', '0')
	assert warned(code, err)
	assert tree(out) == {'a.txt': 'a'}
	out = destination(tmp_path, 'folder')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert warned(code, err)
	assert marked_tree(os.path.join(out, 'proj')) == {'a.txt': 'a', 'b.txt': 'b'}
	code, stdout, err = history(job, tmp_path, capsys, f'{job.monitor}/proj/a.txt')
	assert warned(code, err) and stdout


def test_a_database_locked_past_the_wait_warns_beside_a_version_folder_with_no_change_list(job, tmp_path, capsys):
	# FAILS: 0.56 exits 0 with no warning. The state of test_a_restore_runs_at_once_while_the_database_is_locked (the database under BEGIN
	# EXCLUSIVE in another connection until the restore ended), beside a version folder with no change list (an empty folder made as the next
	# version): the restore waits 1 s for the version key, as the daemon's own read of the database waits, and then warns that a cut cannot be
	# told, exit 1, what it restores still restored. The Timer(30.0) lets the holder go if the restore never ends, as in that test
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	backup(job, ('a.txt', 'modify'))
	write_rule(job)
	a_version_folder_with_no_change_list(job)
	out = destination(tmp_path)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	holder = sqlite3.connect(database, isolation_level=None, check_same_thread=False)
	holder.execute('BEGIN EXCLUSIVE')
	released = threading.Event()
	def release():
		holder.close()
		released.set()
	releaser = threading.Timer(30.0, release)
	releaser.start()
	try:
		started = time.monotonic()
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
		waited = time.monotonic() - started
		while_held = not released.is_set()
	finally:
		releaser.cancel()
		releaser.join()
		holder.close()
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, f'{database} cannot be read: database is locked, so a backup cut after its commit cannot be told'))
	# the wait is up to 1 s (SQLite cuts its last sleep short so that the sum is the timeout): 0.9 leaves room for the clock
	assert while_held and waited > 0.9
	assert tree(out) == {'a.txt': 'a'}


def test_a_restore_of_a_path_no_version_shows_does_not_wait_for_a_batch_that_waits_for_its_lock(job, tmp_path, capsys, monkeypatch):
	# FAILS: 38e520e re-checks the path under the restore lock with the job's own reading, so read_walked() waits (wait_for_backup()) for a
	# running batch. A batch that took the backup lock after the restore lock was held (BackupLocks.take(): the backup lock, exclusive, kept
	# while it polls for the restore lock) waits for that lock, so both wait for ever: "Waiting for reverberator to finish a backup of ..." and
	# nothing until the restore is stopped, the job's backups held off meanwhile. Here a stand-in of command_restore_locks() has the real
	# BackupLocks.take() run in a thread once the real locks are held, and wait_for_backup() fails the test where it is called: the restore of
	# a path no version shows ends at once, exit 2, "never backed up", with no warning (no cut stands). The stand-in waits for the batch's
	# backup lock by a look of its own (backup_lock_taken()): from round 0.56.2 (spec 11) backup_is_running() asks the writing lock, which a
	# batch that waits for the restore lock does not hold, so this pins too that such a batch is no batch that writes
	cut_shape(job)
	monkeypatch.setattr(rv, 'wait_for_backup', lambda *args, **kwargs: pytest.fail('the restore waited for a batch that waits for its lock'))
	stop = threading.Event()
	taking = []
	real_locks = rv.command_restore_locks
	def backup_lock_taken(job_name, state_dir):
		# a shared try of the backup lock, let go at once, fails while a batch holds it exclusive
		fd = os.open(rv.job_lock_path(job_name, 'backup', state_dir), os.O_RDONLY)
		try:
			fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
			return False
		except BlockingIOError:
			return True
		finally:
			os.close(fd)
	@contextlib.contextmanager
	def locks(job_name, state_dir=None):
		with real_locks(job_name, state_dir):
			try:
				if not taking:
					taking.append(threading.Thread(target=lambda: rv.BackupLocks(job_name).take(running=lambda: not stop.is_set()), daemon=True))
					taking[0].start()
					# the thread's take of the backup lock
					waited = time.monotonic()
					deadline = waited + HANG_SECONDS
					while not backup_lock_taken(job_name, state_dir) and time.monotonic() < deadline:
						time.sleep(0.01)
					note_wait_seconds(time.monotonic() - waited, 'test_restore:test_a_restore_of_a_path_no_version_shows_does_not_wait_for_a_batch_that_waits_for_its_lock:take', HANG_SECONDS)
					assert backup_lock_taken(job_name, state_dir), 'the batch never took the backup lock'
					assert not rv.backup_is_running(job_name, state_dir)
				yield
			finally:
				# while the restore lock is still held, the thread stopped and joined (round 0.56.2 spec section 15 item 8, reasoned): its try of
				# that lock cannot succeed, so its next look at stop ends it holding neither. Set after the lock went, it could take both in the
				# gap and keep them for the rest of the process; joined after it, a thread past its look at stop when the lock went could still
				# take it before it ended. A healthy thread ends within one POLL_WAIT_SECONDS
				stop.set()
				for thread in taking:
					waited = time.monotonic()
					thread.join(HANG_SECONDS)
					note_wait_seconds(time.monotonic() - waited, 'test_restore:test_a_restore_of_a_path_no_version_shows_does_not_wait_for_a_batch_that_waits_for_its_lock:join', HANG_SECONDS)
	monkeypatch.setattr(rv, 'command_restore_locks', locks)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/nothing.txt', destination(tmp_path))
	assert taking and not taking[0].is_alive()
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{job.monitor}/nothing.txt was never backed up\n')


# ---- round 0.56.2, spec section 12 (Q129 (1), chief's decision of 2026-12-20): a restore repeats the refusal the daemon's status record keeps

def test_a_folder_restore_repeats_the_refusal_the_jobs_status_record_keeps_and_is_held(job, tmp_path, capsys, root_records):
	# FAILS: 0.56.1 (and 6934c1f, the parent of Task 18's rebuilt build; 175bd39 was the reverted build's) reads no vault_refusal: the restore of q from V0 completes, no marker, exit 0. Spec 12:
	# cut_shape()'s V0 and V1 (the command judges no vault state), the job's record as the daemon writes it while it keeps a refusal, alive
	# and retrying (a_kept_refusal()): a folder restore of q from V0 warns under its restore lock with the daemon's text, its scan's time and
	# its next attempt's (exit 1), restores V0's f, and is held as for every warned state: its marker kept, the target private (0700), its
	# summary naming the refusal. A restore of a path never backed up warns, then says so, exit 2, nothing written
	cut_shape(job)
	record = a_kept_refusal(tmp_path, job)
	problem = daemon_refusal(REFUSED, record['vault_refusal']['time'], record['retry_at'])
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/q', out, '--version', '0')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, cut_warning(job, problem)), (code, stdout, err)
	target = os.path.join(out, 'q')
	assert marked_tree(target) == {'f': 'f'} and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert f'The vault may be incomplete: {problem}. So entries this run did not meet may be missing' in stdout, stdout
	elsewhere = destination(tmp_path, 'elsewhere')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/nothing.txt', elsewhere)
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'{cut_warning(job, problem)}{job.monitor}/nothing.txt was never backed up\n')
	assert os.listdir(elsewhere) == []


class CuttingTerminal(Terminal):
	'''A terminal whose answer to the restore's prompt comes once cut() has run, as a backup cut while the prompt waits.'''
	def __init__(self, cut):
		super().__init__('y\n')
		self.cut = cut

	def readline(self, *args):
		self.cut()
		return super().readline(*args)


def test_rule_3s_warning_of_a_commit_cut_while_a_restore_waits_at_its_prompt(job, tmp_path, capsys, monkeypatch, root_records):
	# pin: as on 0.56.1, the restore's check comes under its restore lock, after its Continue? prompt, so a cut made while it waits there is
	# warned of (the line's text is round 0.56.2's: rule (3)'s with no pool cause off a pool, spec section 17). Spec 12's pin of that check,
	# which now reads the job's status record there too (none here): cut_shape()'s V0 and V1, the monitored path emptied, a whole-job restore
	# --in-place of V1, from a terminal; while it waits at its prompt, a commit of V2 deleting a.txt is cut after its commit point
	# (a_commit_cut_before_its_placement(): the vault database names V2, whose change list is not placed), then the answer y: the warning
	# gives rule (3)'s line after the prompt, the restore of V1 goes on, held, exit 1, its summary naming the cut, its marker kept in the
	# monitored path and that folder private (0700), as for every warned state (Task 18's review leftovers: a pin on 5a022c2)
	cut_shape(job)
	for name in os.listdir(job.monitor):
		path = os.path.join(job.monitor, name)
		if os.path.isdir(path):
			shutil.rmtree(path)
		else:
			os.remove(path)
	cut = []
	terminal = CuttingTerminal(lambda: cut.append(a_commit_cut_before_its_placement(job, monkeypatch, ('a.txt', 'delete'))))
	monkeypatch.setattr(sys, 'stdin', terminal)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '1')
	assert len(cut) == 1 and rv.vault_version_number(cut[0]) == 2
	assert code == rv.EXIT_COMMAND_FAILED, (code, stdout, err)
	assert err.endswith(f'Continue? [y/N] {cut_warning(job, committed_unplaced(2))}'), err
	assert f'The vault may be incomplete: {committed_unplaced(2)}. So entries this run did not meet may be missing' in stdout, stdout
	assert os.path.lexists(os.path.join(job.monitor, rv.RESTORE_MARKER_NAME)) and stat.S_IMODE(os.lstat(job.monitor).st_mode) == 0o700
