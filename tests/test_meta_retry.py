'''A copy that did not take all of its entry's metadata: the entry's row is marked, and the next comparison that meets it copies it once more.'''
import errno
import os
import stat
import threading
import time
from collections import OrderedDict

import pytest
import reverberator as rv
from tests.harness import a_mode_other_than, change_list_of, event_entry, run_backup, seed_monitor
from tests.test_io_errors import _marked_rows
from tests.test_moves_then_changes import user_xattrs_or_skip
from tests.vault_oracle import version_number

pytestmark = pytest.mark.unit


def row_of(job, rel):
	'''The record of the manifest row of rel (a folder's ending with /), None with no row.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel)
	finally:
		manifest.close()


def in_the_vault(job, path, rel) -> bool:
	'''Whether path is the vault's entry at rel in a version folder (<job vault>/V<n>--<time>/<rel>), never one in staging or below rel.'''
	if not isinstance(path, (str, bytes)):
		return False
	held = os.path.normpath(os.path.abspath(os.fsdecode(path))).split(os.sep)
	top = os.path.normpath(os.path.abspath(job.job_vault)).split(os.sep)
	parts = rel.strip('/').split('/')
	return (len(held) == len(top) + 1 + len(parts) and held[:len(top)] == top and version_number(held[len(top)]) is not None
		and held[len(top) + 1:] == parts)


def refuse_at(monkeypatch, job, rel, call, err, once=False) -> list:
	'''
	os.<call> stood in: a call on the vault's entry at rel (in_the_vault()) raises err, every time, or with once the first time alone.
	Every other call goes to the function current here. Returns the paths it refused, for a test to show the stand-in was reached.
	os.setxattr's is under the real copystat(), whose shutil._copyxattr() sets each attribute so.
	'''
	real = getattr(os, call)
	refused = []
	def refusing(path, *args, **kwargs):
		if in_the_vault(job, path, rel) and not (once and refused):
			refused.append(path)
			raise OSError(err, os.strerror(err), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, call, refusing)
	return refused


def refuse_listing_in_copies(monkeypatch, job, rel, err) -> list:
	'''
	os.listxattr stood in inside a copy_file_meta() onto the vault's entry at rel alone: there a listing of that entry raises err, as a vault
	that refuses it with EPERM or EACCES does (drop_xattrs_missing_from()'s xattr_names() of it raises: it swallows ENOTSUP and ENOSYS
	alone), while the comparisons' own listings (xattrs_differ(), matches_row()) and a copy whose destination is elsewhere, the entry its
	source (a folder's record into the version before, TreeWriter.copy_folder_meta_onto(): its destination is a staged folder, no version's)
	see no refusal. A copy whose destination is the entry in a version folder is refused: the flag is set by the destination's rel alone,
	a roll-forward's copy_file_meta(previous/rel, tree/rel) onto the cut batch's tree, a version folder, included (the wave's re-review, t9 F1).
	One flag a thread. Returns the paths it refused.
	'''
	real_list, real_copy = os.listxattr, rv.copy_file_meta
	inside, refused = threading.local(), []
	def listxattr(path, *args, **kwargs):
		if getattr(inside, 'copying', False) and in_the_vault(job, path, rel):
			refused.append(path)
			raise OSError(err, os.strerror(err), path)
		return real_list(path, *args, **kwargs)
	def copy_file_meta(source, dest, *args, **kwargs):
		inside.copying = in_the_vault(job, dest, rel)
		try:
			return real_copy(source, dest, *args, **kwargs)
		finally:
			inside.copying = False
	monkeypatch.setattr(os, 'listxattr', listxattr)
	monkeypatch.setattr(rv, 'copy_file_meta', copy_file_meta)
	return refused


def failed_copies(capsys) -> int:
	'''How many metadata copies logged their failure (copy_file_meta()'s ERROR line) since the last read.'''
	out = capsys.readouterr()
	return (out.out + out.err).count('Failed to copy metadata ')


def entry_event(job, rel, event='attrib'):
	'''A batch of one event of rel, a folder's ending with /.'''
	return OrderedDict([event_entry(job, rel, event)])


def capture_errors(monkeypatch):
	lines = []
	real = rv.backuperTeeLogToTl
	def spy(path, message, error=False, **kwargs):
		if error:
			lines.append(message)
		return real(path, message, error=error, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', spy)
	return lines


def test_a_failed_metadata_copy_marks_the_file(job, monkeypatch):
	# FAILS: 0.55.9 marks no file row. The copystat() stand-in raises EIO at the call, before any of its steps, for every call on a until the test puts
	# the real one back: the attrib's batch marks a's row (META_RETRY_MODE); the next full comparison makes one version holding user.x, its row no longer marked, and the one
	# after none
	user_xattrs_or_skip(job.monitor)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	a = os.path.join(job.monitor, 'a.txt')
	os.setxattr(a, 'user.x', b'1')
	real = rv.copystat
	calls = []
	def copystat(src, dst, *args, **kwargs):
		if getattr(src, 'name', src) == a:
			calls.append(dst)
			raise OSError(errno.EIO, os.strerror(errno.EIO), dst)
		return real(src, dst, *args, **kwargs)
	monkeypatch.setattr(rv, 'copystat', copystat)
	v1 = run_backup(job, entry_event(job, 'a.txt'))[-1]
	assert len(calls) == 1
	assert row_of(job, 'a.txt').mode == rv.META_RETRY_MODE
	monkeypatch.setattr(rv, 'copystat', real)
	v2 = run_backup(job)[-1]
	assert v2 != v1 and os.getxattr(os.path.join(v2, 'a.txt'), 'user.x') == b'1'
	assert row_of(job, 'a.txt').mode == os.lstat(a).st_mode
	assert run_backup(job)[-1] == v2


def test_a_file_copy_that_fails_every_time_is_tried_once_more_and_then_left(job, monkeypatch, capsys):
	# FAILS: 0.55.9 marks no file row, and each full comparison
	# reads a's extended attributes again, finds user.x missing from its copy, syncs it, is refused again and makes a version, for good. ENOSPC
	# at each set of an attribute on the vault's a under the real copystat(), Only Sync Attributes on: the attrib's batch makes its version,
	# a's row marked; the first full comparison makes one version and one try (its ERROR line), and the row then
	# holds the version's mode, not the mark (the lookup before add(), and unmarked); the second makes none, with no ERROR line. The copy in
	# the version keeps a's mode and mtime, without user.x
	user_xattrs_or_skip(job.monitor)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	a = os.path.join(job.monitor, 'a.txt')
	os.setxattr(a, 'user.x', b'1')
	refused = refuse_at(monkeypatch, job, 'a.txt', 'setxattr', errno.ENOSPC)
	capsys.readouterr()
	v1 = run_backup(job, entry_event(job, 'a.txt'))[-1]
	assert len(refused) == 1 and failed_copies(capsys) == 1
	assert row_of(job, 'a.txt').mode == rv.META_RETRY_MODE
	v2 = run_backup(job)[-1]
	assert v2 != v1, 'the full comparison after the failing version made no version'
	assert len(refused) == 2 and failed_copies(capsys) == 1
	assert row_of(job, 'a.txt').mode == os.lstat(a).st_mode
	assert run_backup(job)[-1] == v2, 'a failure every time was tried more than once more'
	assert len(refused) == 2 and failed_copies(capsys) == 0
	copy, source = os.lstat(os.path.join(v2, 'a.txt')), os.lstat(a)
	assert (copy.st_mode, copy.st_mtime_ns) == (source.st_mode, source.st_mtime_ns)
	assert 'user.x' not in os.listxattr(os.path.join(v2, 'a.txt'))


def test_a_roll_forward_keeps_a_files_and_an_o_rows_mark(job, monkeypatch):
	# FAILS: 0.55.9 marks folder rows alone (mark_meta_retry()), and its read_rows_from_tree() keeps a folder's mark alone. a's
	# and the FIFO p's rows marked as a commit marks them, then a batch cut right after its hand-over (the next version's tree in its
	# folder): the roll-forward reads the rows from
	# the tree (read_rows_from_tree()) keeping both marks, so its comparison retries both, and its version lists each as an attrib; their rows
	# then hold their modes, and the full comparison after it makes none
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	fifo = os.path.join(job.monitor, 'p')
	os.mkfifo(fifo)
	v0 = run_backup(job)[-1]
	manifest = rv.VaultManifest(job.job_vault)
	try:
		# by SQL, as a commit marks them: mark_meta_retry() of 0.55.9 marks a folder's row alone, so a build without this round's marking would
		# stop at its own setup here and never reach the roll-forward's read below
		manifest.begin()
		manifest.conn.executemany('UPDATE entries SET mode = ? WHERE path = ?', ((rv.META_RETRY_MODE, rv.storable_name(rel)) for rel in ('a.txt', 'p')))
		manifest.commit()
	finally:
		manifest.close()
	assert _marked_rows(job) == ['a.txt', 'p']
	manifest = rv.VaultManifest(job.job_vault)
	try:
		rv.hand_over(job.job_vault, v0, os.path.join(job.job_vault, 'V1--2030-01-01_00-00-00_+0000'), manifest)
	finally:
		manifest.close()
	read, real = [], rv.read_rows_from_tree
	def read_rows_from_tree(manifest, tree):
		real(manifest, tree)
		read.append({rel: manifest.lookup(rel).mode for rel in ('a.txt', 'b.txt', 'p')})
	monkeypatch.setattr(rv, 'read_rows_from_tree', read_rows_from_tree)
	v1 = run_backup(job)[-1]
	b = os.path.join(job.monitor, 'b.txt')
	assert read == [{'a.txt': rv.META_RETRY_MODE, 'b.txt': os.lstat(b).st_mode, 'p': rv.META_RETRY_MODE}]
	assert sorted((row.event, row.path) for row in rv.iter_change_list(change_list_of(v1))) == [
		('attrib', os.path.join(job.monitor, 'a.txt')), ('attrib', fifo)]
	assert _marked_rows(job) == []
	assert row_of(job, 'p').mode == os.lstat(fifo).st_mode
	assert run_backup(job)[-1] == v1


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_failure_that_happens_once_is_mended_by_the_mark(job, monkeypatch, kind):
	# pin. The entry's user.x refused once (ENOSPC under the real copystat()), in its attrib's batch: the next full comparison
	# makes one version holding user.x, the one after none
	user_xattrs_or_skip(job.monitor)
	rel = 'a.txt' if kind == 'file' else 'd'
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	run_backup(job)
	os.setxattr(os.path.join(job.monitor, rel), 'user.x', b'1')
	refused = refuse_at(monkeypatch, job, rel, 'setxattr', errno.ENOSPC, once=True)
	v1 = run_backup(job, entry_event(job, rel if kind == 'file' else rel + '/'))[-1]
	assert len(refused) == 1
	v2 = run_backup(job)[-1]
	assert v2 != v1 and os.getxattr(os.path.join(v2, rel), 'user.x') == b'1'
	assert run_backup(job)[-1] == v2


@pytest.mark.parametrize('error', ['EPERM', 'ENODATA', 'EINVAL', 'EACCES'])
def test_a_swallowed_error_leaves_the_attribute_out_silently(job, monkeypatch, capsys, error):
	# pin. The
	# ENOTSUP has its own rule: a batch of such an attribute alone makes no version (tests/test_refused.py). The real copystat() swallows these four of a set, and ENOTSUP (CPython 3.13's shutil._copyxattr()), so copy_file_meta() works: no line, no mark, no
	# later version, the attribute left out silently (the spec's Q76)
	user_xattrs_or_skip(job.monitor)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	a = os.path.join(job.monitor, 'a.txt')
	os.setxattr(a, 'user.x', b'1')
	refused = refuse_at(monkeypatch, job, 'a.txt', 'setxattr', getattr(errno, error))
	errors = capture_errors(monkeypatch)
	capsys.readouterr()
	v1 = run_backup(job, entry_event(job, 'a.txt'))[-1]
	assert len(refused) == 1 and errors == []
	assert _marked_rows(job) == []
	assert run_backup(job)[-1] == v1
	assert len(refused) == 1 and errors == []
	assert 'user.x' not in os.listxattr(os.path.join(v1, 'a.txt'))
	# no line at any level, not an ERROR line alone (capture_errors() keeps those): neither the copy's failure nor a warning of a copy without
	# all its metadata
	out = capsys.readouterr()
	assert 'Failed to copy metadata' not in out.out + out.err and 'without all of its metadata' not in out.out + out.err


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_failed_chown_logs_and_marks_nothing(job, monkeypatch, kind):
	# pin. os.chown raising EPERM on the vault's entry, by copy_file_meta()'s route (a file's attribute sync under Only Sync
	# Attributes; a folder's own metadata copy, whose fast path's chown fails first and falls back to copy_file_meta()): its ERROR line,
	# and no mark, as copy_file_meta() appends nothing to failed for a chown. As uid 65534 both sides are 65534's, so the row matches and
	# nothing is copied again here: an entry copied again by its row is the VM's, as root, or lead L1
	rel = 'a.txt' if kind == 'file' else 'd'
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	run_backup(job)
	entry = os.path.join(job.monitor, rel)
	# a mode other than the one the umask made, so that the assert below pins the copy's mode (a fixed one may be what a new entry already has)
	mode = a_mode_other_than(entry)
	os.chmod(entry, mode)
	refused = refuse_at(monkeypatch, job, rel, 'chown', errno.EPERM)
	errors = capture_errors(monkeypatch)
	v1 = run_backup(job, entry_event(job, rel if kind == 'file' else rel + '/'))[-1]
	assert refused and [line for line in errors if line.startswith('Failed to copy the owner of ')] != []
	assert _marked_rows(job) == []
	assert stat.S_IMODE(os.lstat(os.path.join(v1, rel)).st_mode) == mode
	assert run_backup(job)[-1] == v1


@pytest.mark.parametrize('error', ['EPERM', 'EACCES'])
@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_refused_listing_of_the_vault_entry_marks_a_file(job, monkeypatch, capsys, kind, error):
	# FAILS: 0.55.9 logs the line and marks no file row. Q76's loud case: the vault refuses the listing of the entry's own attributes inside a copy_file_meta() onto it alone
	# (refuse_listing_in_copies()), so the comparisons see no refusal and the counts are the mark's: the attrib's batch makes the failing
	# version (an ERROR line, the row marked; since round 0.56's step 4 the copy holds user.x all the same, as a
	# failed removal of attributes does not skip copystat(): spec section 17, Call 18), the next full comparison one retry, the one after
	# none. The file's retry is its sync again, refused again (an ERROR again, no new mark); the folder's finds only its times to give the
	# version's d (only_times_differ(): owner, mode and attributes already right), so no copy_file_meta() is tried and no ERROR comes
	user_xattrs_or_skip(job.monitor)
	rel = 'a.txt' if kind == 'file' else 'd'
	row = rel if kind == 'file' else rel + '/'
	seed_monitor(job, {'a.txt': 'a', 'd/x.txt': 'x'})
	run_backup(job)
	os.setxattr(os.path.join(job.monitor, rel), 'user.x', b'1')
	refused = refuse_listing_in_copies(monkeypatch, job, rel, getattr(errno, error))
	capsys.readouterr()
	v1 = run_backup(job, entry_event(job, row))[-1]
	assert len(refused) == 1 and failed_copies(capsys) == 1
	assert row_of(job, row).mode == rv.META_RETRY_MODE
	assert os.getxattr(os.path.join(v1, rel), 'user.x') == b'1'
	tries = 2 if kind == 'file' else 1
	v2 = run_backup(job)[-1]
	assert v2 != v1 and len(refused) == tries and failed_copies(capsys) == tries - 1
	assert _marked_rows(job) == []
	assert run_backup(job)[-1] == v2
	assert len(refused) == tries and failed_copies(capsys) == 0


def test_a_link_whose_owner_copy_fails_is_not_marked(job, monkeypatch, capsys):
	# a link's metadata is an owner and times (copy_file_meta()'s link branch): os.lchown raising EPERM on the vault's link
	# logs its ERROR line, 'Failed to copy the owner of ...', as the file branch's chown does, and the link still gets its times (final review,
	# t16-1: the refusal skipped the utime in the same try, so the version's link kept its old mtime, which a link's comparison, by text and
	# owner alone, never repairs, and a restore gave the stale one; on 0.55.9 it fails first at the count of 'Failed to copy the owner of'
	# lines, as that link branch calls os.lchown with no try of its own: the generic 'Failed to copy metadata' line comes instead and
	# the times are skipped as well; the mtime assert is the pin for the times after a refused owner), and the commit marks no link row
	# (mark_meta_retry() marks d, f and o rows): tried once and not marked. As uid 65534 both sides are 65534's, so its row matches and no
	# version follows
	seed_monitor(job, {'a.txt': 'a'})
	link = os.path.join(job.monitor, 'lnk')
	os.symlink('a.txt', link)
	run_backup(job)
	# its times alone (touch -h): an attrib whose sync is copy_file_meta()'s link branch
	os.utime(link, ns=(time.time_ns(), time.time_ns()), follow_symlinks=False)
	refused = refuse_at(monkeypatch, job, 'lnk', 'lchown', errno.EPERM)
	capsys.readouterr()
	v1 = run_backup(job, entry_event(job, 'lnk'))[-1]
	out = capsys.readouterr()
	assert len(refused) == 1 and (out.out + out.err).count('Failed to copy the owner of ') == 1
	# the version's link has the monitored link's own times, whatever the owner's refusal
	assert os.lstat(os.path.join(v1, 'lnk')).st_mtime_ns == os.lstat(link).st_mtime_ns
	assert _marked_rows(job) == [] and row_of(job, 'lnk').kind == 'l'
	assert run_backup(job)[-1] == v1
	assert len(refused) == 1
