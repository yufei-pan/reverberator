'''
P3, the no-copy move into a new folder (spec docs/superpowers/specs/2026-11-23-no-copy-move-design.md): a file the replay is about to
copy is linked from its old copy only while the version before alone holds it, its bytes and metadata compared equal; else it is
copied as before. These are the writer's and the size books' side of it (spec section 5): BatchSizes.alone() and linked(),
TreeWriter.link_kept(), finish_copies() placing a link already made; which old copy is looked at (spec section 2): released_names()
and old_copy(); and the full compare (spec section 4): same_file() and its seams, no_follow_opener() and read_block(). Then the whole
move through do_backup() with raw events (spec sections 3 to 6): what a batch wants leaves out what the copy step will link, the copy step
links (copy_or_link() in do_reverb_backup()), the size books after it, and the line.
'''
import errno, functools, os, shutil, stat, subprocess, threading, time
from collections import OrderedDict, deque
from types import SimpleNamespace                       # old_copy()'s test below builds a key with it; Task 4's helpers use it too

import pytest

import reverberator as rv
from tests import harness
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import attempt_events, raw_events
from tests.harness import jobs_take, committed_versions, counted, run_backup, wanted, wants_of_the_batches
from tests.test_r_readers import needs_root
from tests.vault_oracle import check_vault, forward_text, paths_sharing_an_inode, read_view, sizes_by_newest_holder, snapshot_tree

pytestmark = pytest.mark.unit

V1, V2 = 'V1--old', 'V2--new'                           # the folder names of the two versions a_writer() makes
RECORD_CASES = ['folder_deleted_whole', 'top_file_deleted', 'file_then_its_folder', 'copy_before_placement', 'copy_after_placement',
	'renamed_file', 'renamed_folder', 'moved_out_of_a_folder_then_it_removed', 'name_refilled_then_removed',
	'unfold_kept_by_a_hard_link', 'record_copied', 'remove_now']      # the spec's ten kinds, in twelve cases: the copy and the renamed move two each
FILES_OF = {                                            # V1's files of each case, each a few bytes of text of its own
	'folder_deleted_whole': {'d/f': 'f', 'd/s/g': 'g'}, 'top_file_deleted': {'f': 'f'}, 'file_then_its_folder': {'d/f': 'f', 'd/g': 'g'},
	'copy_before_placement': {'f': 'f'}, 'copy_after_placement': {'f': 'f'}, 'renamed_file': {'f': 'f'}, 'renamed_folder': {'d/f': 'f'},
	'moved_out_of_a_folder_then_it_removed': {'D/g': 'g', 'D/h': 'h'}, 'name_refilled_then_removed': {'p': 'p', 'other': 'other'},
	'unfold_kept_by_a_hard_link': {'d/e': 'e', 'd/a': 'a'}, 'record_copied': {'f': 'f', 'g': 'g'}, 'remove_now': {'d/f': 'f', 'g': 'g'},
}


def a_writer(tmp_path, files, pooled=None):
	'''(writer, job_vault, V1's path): a vault of the test's own, V1 holding files ({rel: text}) with no root record (so no root is needed),
	rv.hand_over() onto V2, pooled passed as hand_over() takes it.'''
	job_vault = str(tmp_path / 'vault')
	v1 = os.path.join(job_vault, V1)
	os.makedirs(v1)
	for rel, text in files.items():
		os.makedirs(os.path.dirname(os.path.join(v1, rel)), exist_ok=True)
		with open(os.path.join(v1, rel), 'w') as f:
			f.write(text)
	return rv.hand_over(job_vault, v1, os.path.join(job_vault, V2), pooled=pooled), job_vault, v1


def regular_files(top) -> dict:
	'''{rel: lstat} of each regular file under top that os.walk() reaches without following a link.'''
	found = {}
	for folder, _, names in os.walk(top):
		for name in names:
			path = os.path.join(folder, name)
			if stat.S_ISREG(os.lstat(path).st_mode):
				found[os.path.relpath(path, top)] = os.lstat(path)
	return found


def rm(writer, rel, is_dir=False) -> None:
	'''
	writer.remove_queued() on an executor of its own, waited for as stop_copies() waits, with its deadline (wait_for_async_commands() is a
	closure of do_reverb_backup(), not callable here), and seen to have worked: an rm that failed or never ran would leave the tree's name,
	and a case would pass on "the tree still holds it" without reaching the branch it is for.
	'''
	mcae, removals = rv.multiCMD.AsyncExecutor(semaphore=threading.Semaphore(4), quiet=True), []
	writer.remove_queued(rel, is_dir, mcae, removals)
	deadline = time.monotonic() + rv.COPY_STOP_SECONDS
	while mcae.runningThreads and time.monotonic() < deadline:
		mcae.wait(timeout=rv.POLL_WAIT_SECONDS)
	assert not mcae.runningThreads
	# no rm is queued where the record took the entry out of the tree (one rename): the tree's name gone is the check either way
	assert rv.failed_removal(removals) is None and not os.path.lexists(writer.path(rel)), rel


def monitored_as_kept(writer, kept_rel, path) -> rv.Opened:
	'''The monitored file at path as it is opened, made to hold the bytes, mode and times of the previous version's file at kept_rel (shutil.copy2()): link_kept()'s caller compared the two equal first.'''
	os.makedirs(os.path.dirname(path), exist_ok=True)
	shutil.copy2(writer.kept_path(kept_rel), path)
	return rv.Opened(path, os.path.dirname(path))


def entries(m, events) -> dict:
	'''Backup entries as change_events_to_backup_entries() gives them (a folder's path ends with /), from events as raw_events() takes
	them, (is_dir, event, rel, moved_from rel or None), the paths under the monitored folder m.'''
	return rv.change_events_to_backup_entries(deque(raw_events(m, events)), m)


def deletes(m, *rels) -> dict:            # a rel ending with / is a folder
	return entries(m, [(rel.endswith('/'), 'delete', rel.rstrip('/'), None) for rel in rels])


def per_row_deletes_of(m, folder, files, subfolders=()) -> dict:
	'''A full comparison's deletes of a folder it did not see: the folder, each file and each subfolder, as one entry a row.'''
	return entries(m, [*((False, 'delete', rel, None) for rel in files), *((True, 'delete', rel, None) for rel in subfolders), (True, 'delete', folder, None)])


def moved(m, to, from_, is_dir=True) -> dict:
	return entries(m, [(is_dir, 'move', to, from_)])


SAME_MTIME_NS = 1_700_000_000_000_000_000


def made(top, rel, text='same') -> str:
	'''A file at top/rel, its folders made, holding text, its mtime_ns SAME_MTIME_NS: the files of one test then differ in no field old_copy() reads (st_size, st_mtime_ns, st_mode, st_uid, st_gid), unless given other text.'''
	path = os.path.join(top, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)
	os.utime(path, ns=(SAME_MTIME_NS, SAME_MTIME_NS))
	return path


BLOCK_SIZES = [(0, 0), (0, 1), (1, -1), (1, 0), (1, 1), (3, 0)]          # (blocks, extra): 0, 1, B - 1, B, B + 1, 3 * B, B being rv.COMPARE_BLOCK_BYTES


def buffers() -> tuple:
	return bytearray(rv.COMPARE_BLOCK_BYTES), bytearray(rv.COMPARE_BLOCK_BYTES)     # made inside each test: a module-level read of the constant would fail the collection on the base


def a_pair(folder, size) -> tuple:
	'''(source, kept) in folder, made when missing (most callers pass tmp_path, which is there), `size` random bytes each, kept a
	shutil.copy2 of source: the same bytes, mode and mtime_ns.'''
	os.makedirs(folder, exist_ok=True)
	source, kept = os.path.join(folder, 'source'), os.path.join(folder, 'kept')
	with open(source, 'wb') as f:
		f.write(os.urandom(size))
	shutil.copy2(source, kept)
	return source, kept


def poked(path, offset) -> None:
	'''The byte at offset flipped, atime and mtime put back.'''
	before = os.stat(path)
	with open(path, 'r+b') as f:
		f.seek(offset)
		byte = f.read(1)
		f.seek(offset)
		f.write(bytes([byte[0] ^ 0xFF]))
	os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def inode_of(path) -> tuple:
	st = os.stat(path)
	return st.st_dev, st.st_ino


def holes_or_skip(folder) -> None:
	'''pytest.skip() when the filesystem under folder keeps no holes: a probe file truncated to 1 MiB there reads st_blocks * 512 >= st_size.'''
	probe = os.path.join(folder, '.holes-probe')
	with open(probe, 'wb') as f:
		f.truncate(1 << 20)
	st = os.stat(probe)
	os.remove(probe)
	if st.st_blocks * 512 >= st.st_size:
		pytest.skip(f'the filesystem under {folder} keeps no holes')


def filled(path, size, pieces, dense=False) -> None:
	'''A file of size bytes at path holding each (offset, bytes) of pieces, the rest a hole, or zeros written there when dense, its
	mtime_ns SAME_MTIME_NS (Task 2's): two such files differ in no metadata same_file() compares. The size is set before the pieces
	are written, so no write extends the file (a filesystem may give an extending write blocks past its end for a while).'''
	with open(path, 'wb') as f:
		if dense:
			f.write(bytes(size))
		f.truncate(size)
		for offset, data in pieces:
			f.seek(offset)
			f.write(data)
	os.utime(path, ns=(SAME_MTIME_NS, SAME_MTIME_NS))


@pytest.mark.parametrize('pooled', [None, True], ids=['one_rename', 'two_renames'])
@pytest.mark.parametrize('kind', RECORD_CASES)
def test_alone_answers_for_each_kind_of_record(tmp_path, monkeypatch, kind, pooled):
	# FAILS: ImportError of paths_sharing_an_inode, its first line (the base's tests/vault_oracle.py has none); past it, no alone()
	from tests.vault_oracle import paths_sharing_an_inode
	source = str(tmp_path / 'monitored')                 # a file, made first: copy_after_placement copies it over f (each link has a monitored file of its own, below)
	open(source, 'w').close()
	writer, job_vault, _ = a_writer(tmp_path, FILES_OF[kind], pooled)
	reached = []                                         # what the two stand-ins below were asked
	real_symlink, real_link = os.symlink, os.link
	def symlink(text, path, *args, **kwargs):            # unfold_kept_by_a_hard_link's: ENAMETOOLONG for d/a's forward link alone, so the unfold keeps d/a by a hard link
		if text == rv.forward_text('d/a', writer.tree_name):
			reached.append(path)
			raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), path)
		return real_symlink(text, path, *args, **kwargs)
	def link(src, dst, *args, **kwargs):                 # record_copied's: EMLINK for the record's link of the tree's f, so the record keeps f by a copy
		if src == writer.path('f'):
			reached.append(dst)
			raise OSError(errno.EMLINK, os.strerror(errno.EMLINK), src, None, dst)
		return real_link(src, dst, *args, **kwargs)
	if kind == 'unfold_kept_by_a_hard_link':
		monkeypatch.setattr(os, 'symlink', symlink)
	elif kind == 'record_copied':
		monkeypatch.setattr(os, 'link', link)
	# the kind's calls on the writer, one branch a kind (deletes go by rm(writer, rel, is_dir) above): after hand_over() the version before
	# holds forward links alone, so each regular file it holds below came by one of these records
	if kind == 'folder_deleted_whole':                   # rm -r d (d/f, d/s/g)
		rm(writer, 'd', is_dir=True)
	elif kind == 'top_file_deleted':                     # rm f
		rm(writer, 'f')
	elif kind == 'file_then_its_folder':                 # rm d/f, then rm -r d
		rm(writer, 'd/f')
		rm(writer, 'd', is_dir=True)
	elif kind == 'copy_before_placement':                # a copy queued over f, not placed yet: its record alone
		writer.record('f', True)
	elif kind == 'copy_after_placement':                 # a copy over f, placed (copy_now() places it itself)
		assert harness.copy_now(writer, source, 'f') == 0
	elif kind == 'renamed_file':
		assert writer.rename('f', 'f2') is True
	elif kind == 'renamed_folder':
		assert writer.rename('d', 'd2') is True
	elif kind == 'moved_out_of_a_folder_then_it_removed':  # mv D/g y; rm -r D
		assert writer.rename('D/g', 'y') is True
		rm(writer, 'D', is_dir=True)
	elif kind == 'name_refilled_then_removed':           # mv p q; mv other p; rm p
		assert writer.rename('p', 'q') is True
		assert writer.rename('other', 'p') is True
		rm(writer, 'p')
	elif kind == 'unfold_kept_by_a_hard_link':           # rm d/e: its record unfolds d, with d/a held by a hard link; then rm -r d
		rm(writer, 'd/e')
		rm(writer, 'd', is_dir=True)
	elif kind == 'record_copied':                        # the record keeps f by a copy, another inode than the tree's, on one rename and on two
		writer.record('f', True)
	elif kind == 'remove_now':
		writer.remove_now('d')
		writer.remove_now('g')
	if kind in ('unfold_kept_by_a_hard_link', 'record_copied'):
		assert reached                                   # the stand-in was reached
	in_tree = {(st.st_dev, st.st_ino) for st in regular_files(writer.tree).values()}
	before = regular_files(writer.previous)
	assert before                                        # the kind's record left a regular file in the version before
	for rel, st in before.items():
		assert writer.sizes.alone(rel, writer.two_renames) == ((st.st_dev, st.st_ino) not in in_tree), rel
	for rel, st in before.items():
		if writer.sizes.alone(rel, writer.two_renames):
			counts, counted, was_pending = (writer.sizes.size, writer.sizes.inodes), writer.sizes.result(writer.two_renames), rel in writer.sizes.shared
			pending, linked_out = [], (counted[0] - st.st_size, counted[1] - 1)
			assert writer.link_kept(rel, monitored_as_kept(writer, rel, str(tmp_path / 'monitor' / rel)), 'new/' + rel, pending, (st.st_dev, st.st_ino)) is True
			# the books: the file counts nowhere while the tree holds the link, so result() is lower by its size and one inode, whether it
			# counted in the counts (not pending: a record renamed it in, exchanged its folder in whole, or copied it) or by its dropped
			# count (pending: a record by a hard link, the tree's name gone since); linked() takes it from the counts only when not pending
			assert writer.sizes.result(writer.two_renames) == linked_out, rel
			assert (writer.sizes.size, writer.sizes.inodes) == (counts if was_pending else (counts[0] - st.st_size, counts[1] - 1)), rel
			writer.place(pending[-1].temp_path, 'new/' + rel)
			assert writer.sizes.alone(rel, writer.two_renames) is False and writer.sizes.result(writer.two_renames) == linked_out, rel
	assert paths_sharing_an_inode(job_vault, V1) == paths_sharing_an_inode(job_vault, V2) == []


def test_paths_sharing_an_inode_gives_each_group_of_names_of_one_inode(tmp_path, monkeypatch):
	# FAILS: ImportError of paths_sharing_an_inode (the base's tests/vault_oracle.py has none)
	from tests.vault_oracle import paths_sharing_an_inode
	writer, job_vault, _ = a_writer(tmp_path, {'d/x': 'x', 'y': 'y'})
	assert paths_sharing_an_inode(job_vault, V1) == paths_sharing_an_inode(job_vault, V2) == []
	os.link(writer.path('d/x'), writer.path('w'))         # more names of V2's files, in V2 alone: V1's forward links lead to d and y,
	os.link(writer.path('y'), writer.path('c'))           # never to w, c or a
	os.link(writer.path('y'), writer.path('a'))
	assert paths_sharing_an_inode(job_vault, V2) == [('a', 'c', 'y'), ('d/x', 'w')]      # each group sorted, the groups sorted
	assert paths_sharing_an_inode(job_vault, V1) == []
	# V1's link y with no text to read (an f2fs link whose text missed the checkpoint answers ENOENT): read as a user's link, on its own
	# inode, it may be a daemon link to a shared inode, so a look that failed, never "no sharing"
	unreadable, real_readlink = os.path.join(job_vault, V1, 'y'), os.readlink
	assert os.path.islink(unreadable)
	def readlink(path, *args, **kwargs):
		if os.fspath(path) == unreadable:
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_readlink(path, *args, **kwargs)
	with monkeypatch.context() as patch:
		patch.setattr(os, 'readlink', readlink)
		with pytest.raises(ValueError, match=r"\['y'\]"):
			paths_sharing_an_inode(job_vault, V1)
	os.remove(writer.path('y'))                           # V1's forward link to y leads nowhere now: a look that failed, never "no sharing"
	with pytest.raises(ValueError, match=r"\['y'\]"):
		paths_sharing_an_inode(job_vault, V1)
	assert paths_sharing_an_inode(job_vault, V2) == [('a', 'c'), ('d/x', 'w')]


def test_link_shape_wrong_names_a_version_holding_two_paths_of_one_inode(tmp_path, monkeypatch):
	# FAILS: ImportError of link_shape_wrong, the test's own import of it (the parent's tests/crash_batches.py has none). The checker the crash,
	# power-loss and pool judgements gain (spec section 9), seen to find each thing it checks on a vault built by hand, as
	# test_the_newest_holder_counts_each_inode_once builds one: three committed versions, the version before the newest holding a file of its own
	# and a forward link, the oldest a file of its own
	from tests.crash_batches import link_shape_wrong
	job_vault = str(tmp_path / 'hand')
	oldest, old, new = 'V0--2020-12-31_00-00-00_-0800', 'V1--2021-01-01_00-00-00_-0800', 'V2--2021-01-02_00-00-00_-0800'
	def at(*parts):
		return os.path.join(job_vault, *parts)
	for name in (oldest, old, new):
		os.makedirs(at(name, 'd'))
		with open(at(f'{name}--1_B-1_ino.modified_contents.nsv'), 'w') as f:
			f.write('path\n')
	made(at(new), 'd/x', 'x')
	made(at(new), 'only.txt', '123')
	made(at(old), 'd/mine.txt', '1234567')
	made(at(oldest), 'own.txt', '12')
	os.symlink(forward_text('only.txt', new), at(old, 'only.txt'))
	os.link(at(new, 'd/x'), at(new, 'y'))                # the newest holds d/x and y as one inode
	lines = link_shape_wrong(job_vault)
	assert len(lines) == 1 and lines[0].startswith('V2:') and "'d/x'" in lines[0] and "'y'" in lines[0], lines
	os.remove(at(new, 'y'))
	made(at(new), 'y', 'y')                               # y its own file
	assert link_shape_wrong(job_vault) == []
	# the oldest holding two names of one inode: every committed version is read, not the newest alone, nor the two the size line reads
	os.link(at(oldest, 'own.txt'), at(oldest, 'twin'))
	lines = link_shape_wrong(job_vault)
	assert len(lines) == 1 and lines[0].startswith('V0:') and "'own.txt'" in lines[0] and "'twin'" in lines[0], lines
	os.remove(at(oldest, 'twin'))
	# a forward link of the version before that leads nowhere: what it would reach is unread, so a line (paths_sharing_an_inode()'s ValueError),
	# never "no sharing"
	os.symlink(forward_text('gone.txt', new), at(old, 'gone.txt'))
	lines = link_shape_wrong(job_vault)
	assert len(lines) == 1 and lines[0].startswith('V1:') and "'gone.txt'" in lines[0], lines
	os.remove(at(old, 'gone.txt'))
	assert link_shape_wrong(job_vault) == []
	# a cut batch's tree, no version yet (no change list), holding the version before's own file by an inode the two newest versions do not
	# share, as an earlier batch's no-copy move into the tree the cut batch's hand-over renamed leaves it: right, so no line, and the size line
	# counts the committed versions alone (counting the tree, the oracle would read 4096 bytes and 2 inodes of the version before)
	os.makedirs(at('V3--2021-01-03_00-00-00_-0800', 'n'))
	os.link(at(old, 'd/mine.txt'), at('V3--2021-01-03_00-00-00_-0800', 'n/mine.txt'))
	assert link_shape_wrong(job_vault) == []
	# the size line, which no real batch shows while the daemon is right: what measure_previous() counts of the version before, against the
	# oracle's count of it (a folder, a file of 7 bytes and a link: 4096 + 7 bytes, 3 inodes)
	calls = []
	monkeypatch.setattr(rv, 'measure_previous', lambda previous, tree: calls.append((previous, tree)) or (1, 1))
	lines = link_shape_wrong(job_vault)
	assert calls == [(at(old), at(new))]
	assert len(lines) == 1 and lines[0].startswith('V1:') and '(1, 1)' in lines[0] and '(4103, 3)' in lines[0], lines


def test_link_kept_does_nothing_for_a_file_the_tree_still_holds(tmp_path, monkeypatch):     # FAILS: no link_kept()
	writer, job_vault, _ = a_writer(tmp_path, {'f': 'f'})
	writer.record('f', True)                             # V1's f is a hard link of the tree's f now: not alone
	st = os.lstat(writer.kept_path('f'))
	source, pending, calls = monitored_as_kept(writer, 'f', str(tmp_path / 'monitored')), [], []
	monkeypatch.setattr(os, 'link', lambda *args, **kwargs: calls.append(args))
	assert writer.link_kept('f', source, 'n/f', pending, (st.st_dev, st.st_ino)) is False
	assert calls == [] and pending == []                 # no link attempted, nothing queued
	assert not os.path.lexists(writer.path('n')) and not os.path.lexists(writer.kept_path('n'))        # no record, no folder
	assert os.lstat(writer.kept_path('f')).st_nlink == st.st_nlink


LOOK_FAILURES = {'lstat_EIO': ('lstat', errno.EIO), 'lstat_EPERM': ('lstat', errno.EPERM), 'links_now_EIO': ('links_now', errno.EIO)}


@pytest.mark.parametrize('answer', [errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV, errno.EMLINK, errno.EIO,
	'symlink_at_the_copy_name', *LOOK_FAILURES, 'alone_raises'])
def test_link_kept_is_false_and_leaves_no_copy_name_when_the_link_or_the_look_fails(tmp_path, monkeypatch, answer):    # FAILS: no link_kept()
	# an errno: os.link() answers it; LOOK_FAILURES: the link made for real, then the look after it fails once at the copy name (its lstat,
	# or links_now() of it, read on two renames alone; EPERM there is no refusal of links); alone_raises: alone() raises, before anything
	writer, job_vault, _ = a_writer(tmp_path, {'old/x': 'x'}, pooled=True if answer == 'links_now_EIO' else None)
	writer.remove_now('old')                             # the version before alone holds old/x
	assert stat.S_ISDIR(os.lstat(writer.kept_path('old')).st_mode)      # V1's old a real folder now, no forward link
	st = os.lstat(writer.kept_path('old/x'))
	source, pending, calls, made, looked = monitored_as_kept(writer, 'old/x', str(tmp_path / 'monitored')), [], [], [], []
	books = (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared.copy())
	real_link, (look, code) = os.link, LOOK_FAILURES.get(answer, (None, None))
	def link(a, b, **kwargs):                            # an answer for copy names only: the record's own links go through
		if not is_copy_name(b):
			return real_link(a, b, **kwargs)
		calls.append(b)
		if answer == 'symlink_at_the_copy_name':         # as mergerfs's documentation says a link-exdev symlink mode does (2.42.0 aborts there instead, P19): os.link() succeeds, with a symlink at b
			return os.symlink(a, b)
		if look is None:
			raise OSError(answer, os.strerror(answer), a, None, b)
		real_link(a, b, **kwargs)
		made.append(b)
	def failing(real):
		def look_fails(path, *args, **kwargs):           # code, once, at a copy name the link made
			if path in made:
				made.remove(path)
				looked.append(path)
				raise OSError(code, os.strerror(code), path)
			return real(path, *args, **kwargs)
		return look_fails
	def alone(rel, two_renames):
		looked.append(rel)
		raise OSError(errno.EIO, os.strerror(errno.EIO), writer.kept_path(rel))
	with monkeypatch.context() as failing_here:
		failing_here.setattr(os, 'link', link)
		if look == 'lstat':
			failing_here.setattr(os, 'lstat', failing(os.lstat))
		elif look == 'links_now':
			failing_here.setattr(rv, 'links_now', failing(rv.links_now))
		elif answer == 'alone_raises':
			failing_here.setattr(writer.sizes, 'alone', alone)
		assert writer.link_kept('old/x', source, 'n/x', pending, (st.st_dev, st.st_ino)) is False
	assert pending == []
	if answer == 'alone_raises':
		assert looked == ['old/x'] and calls == []       # the stand-in was reached, and nothing done: no link, no folder (the tree has no
		assert not os.path.lexists(writer.path('n'))     # n/x, so a record there would make nothing: this test cannot show one)
	else:
		assert calls and (look is None or looked)        # the stand-ins were reached
		assert os.listdir(os.path.join(writer.tree, 'n')) == [] and os.listdir(os.path.dirname(calls[0])) == []
	assert os.lstat(writer.kept_path('old/x')).st_nlink == st.st_nlink and writer.sizes.alone('old/x', writer.two_renames) is True
	assert (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared) == books
	assert writer.links_refused == (answer in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS))


def test_a_finished_link_is_placed_and_one_whose_folder_became_a_link_is_left(tmp_path):     # FAILS: finish_copies() reads None.stderr
	writer, job_vault, _ = a_writer(tmp_path, {'old/a': 'a', 'old/b': 'b'})
	writer.remove_now('old')                             # the version before alone holds old/a and old/b, at other paths than the places below
	assert stat.S_ISDIR(os.lstat(writer.kept_path('old')).st_mode)      # V1's old a real folder now, no forward link
	version, source = writer.tree, str(tmp_path / 'monitored')
	open(source, 'w').close()
	opened = rv.Opened(source, str(tmp_path))
	for folder in ('d1', 'd2'):
		os.mkdir(os.path.join(version, folder))
	group = writer.gathering()
	temp_a, temp_b = (os.path.join(group.folder, name) for name in ('linked-1', 'linked-2'))
	os.link(writer.kept_path('old/a'), temp_a)           # the copy names: links of the old files, as link_kept() makes them
	os.link(writer.kept_path('old/b'), temp_b)
	pending = [rv.PendingCopy(None, source, temp_a, os.path.join(version, 'd1/a'), new=True, opened=opened, group=group), rv.PendingCopy(None, source, temp_b, os.path.join(version, 'd2/b'), new=True, opened=opened, group=group)]
	manifest = rv.VaultManifest(job_vault)               # as tests/test_verify_replay.py's finish_copies() tests make one
	manifest.begin()
	try:
		manifest.add('d1/a', dirty=True)
		manifest.add('d2/b', dirty=True)
		shutil.rmtree(os.path.join(version, 'd2'))
		os.symlink('d1', os.path.join(version, 'd2'))   # the second's folder above its place is a link now
		placed = rv.finish_copies(pending, manifest, version, 'job', writer=writer)
		assert placed == ['d1/a'] and pending == []     # the first put in place and returned
		assert os.lstat(os.path.join(version, 'd1/a')).st_ino == os.lstat(writer.kept_path('old/a')).st_ino and not os.path.lexists(temp_a)   # the placement is a rename of the copy name: it is gone
		assert manifest.lookup('d2/b') is None           # the second left, its row dropped, not returned
	finally:
		manifest.rollback()
		manifest.close()


def test_released_names_keeps_the_top_most_deletes_by_their_last_name(tmp_path):     # FAILS: no released_names()
	m = str(tmp_path)
	assert rv.released_names(per_row_deletes_of(m, 'P/big', ['P/big/a', 'P/big/sub/b'], ['P/big/sub']), m) == {'big': 'P/big'}
	assert rv.released_names(deletes(m, 'f.txt', 'd/'), m) == {'f.txt': 'f.txt', 'd': 'd'}
	assert rv.released_names(deletes(m, 'f.txt', 'd/'), m + '/') == {'f.txt': 'f.txt', 'd': 'd'}    # a monitored path given with its trailing /
	assert rv.released_names(deletes(m, 'x/src', 'y/src'), m) == {}                 # FAILS on a draft: {'src': None}, which asks each file for nothing
	assert rv.released_names(deletes(m, 'x/src', 'y/src', 'f'), m) == {'src': None, 'f': 'f'}
	assert rv.released_names(deletes(m, 'e', 'e/'), m) == {'e': 'e'}        # a file's and a folder's delete at one path: one old place, no ambiguity
	assert rv.released_names({**moved(m, 'y', 'd/g'), **deletes(m, 'd/')}, m) == {}        # mv d/g y; rm -r d
	assert rv.released_names({**moved(m, 'b', 'a'), **deletes(m, 'a')}, m) == {}           # a delete at a move's source


def test_old_copy_finds_the_file_below_the_deleted_entry_of_its_name(tmp_path, monkeypatch):     # FAILS: no old_copy()
	version = str(tmp_path / 'version')
	for rel in ('P/big/sub/a', 'big/sub/a', 'top.iso', 'notes'):
		made(version, rel)
	st = os.lstat(made(str(tmp_path), 'monitored'))                         # the monitored file: the same five fields as each file of the version
	assert rv.old_copy({'big': 'P/big'}, 'P/new/big/sub/a', st, version) == 'P/big/sub/a'
	assert rv.old_copy({'big': 'P/big'}, 'Q/n/big/sub/a', st, version) == 'P/big/sub/a'     # another parent
	assert rv.old_copy({'big': 'big'}, 'a/b/big/sub/a', st, version) == 'big/sub/a'         # mkdir -p a/b
	assert rv.old_copy({'top.iso': 'top.iso'}, 'n/top.iso', st, version) == 'top.iso'       # a moved file
	assert rv.old_copy({'big': 'big'}, 'r/big/sub/a', st, version) == 'big/sub/a'           # unpacked elsewhere
	made(version, 'Q/sub/a')
	assert rv.old_copy({'big': 'P/big', 'sub': 'Q/sub'}, 'n/big/sub/a', st, version) == 'P/big/sub/a'     # two names, both old files equal: the outermost first
	other = str(tmp_path / 'other')                                         # a version before whose outer candidate differs (in its size)
	made(other, 'P/big/sub/a', 'differs')
	made(other, 'Q/sub/a')
	assert rv.old_copy({'big': 'P/big', 'sub': 'Q/sub'}, 'n/big/sub/a', st, other) == 'Q/sub/a'           # the next candidate when the outer one is not equal
	for field, value in (('st_size', st.st_size + 1), ('st_mtime_ns', st.st_mtime_ns + 1), ('st_mode', st.st_mode ^ 0o001),
			('st_uid', st.st_uid + 1), ('st_gid', st.st_gid + 1)):      # a key that differs in each of its five fields
		five = {name: getattr(st, name) for name in ('st_size', 'st_mtime_ns', 'st_mode', 'st_uid', 'st_gid')}
		assert rv.old_copy({'big': 'big'}, 'n/big/sub/a', SimpleNamespace(**{**five, field: value}), version) is None, field
	assert rv.old_copy({'big': 'P/big'}, 'n/other/sub/a', st, version) == 'P/big/sub/a'      # FAILS: None. the entry renamed: a name alone is looked for at each part
	assert rv.old_copy({'top.iso': 'top.iso'}, 'n/new.iso', st, version) == 'top.iso'        # FAILS: None. a file renamed
	assert rv.old_copy({'big': 'P/big', 'gone': 'gone'}, 'n/other/sub/a', st, version) is None      # beside another delete no part of the path holds a name
	assert rv.old_copy({'big': 'P/big'}, 'n/other/a', st, version) is None                   # no such file below it
	assert rv.old_copy({'big': None}, 'n/big/sub/a', st, version) is None                    # ambiguous
	assert rv.old_copy({'big': 'P/big'}, 'n/big/missing', st, version) is None               # no file below the entry: ENOENT is "not there"
	made(version, 'big/big/sub/a')                                          # equal too: the part that bears the deleted name is tried before an outer one
	assert rv.old_copy({'big': 'big'}, 'n/big/sub/a', st, version) == 'big/sub/a'            # FAILS on a draft: 'big/big/sub/a'
	assert rv.old_copy({'big': 'big'}, 'n/big/big/sub/a', st, version) == 'big/big/sub/a'
	# what a name alone holds is looked at once, then kept: a file costs its own looks alone, and none where no old path can come from it
	seen, real_lstat, real_listdir, looked, other_name = [], os.lstat, os.listdir, {}, SimpleNamespace(st_size=1, st_mtime_ns=0, st_mode=0, st_uid=0, st_gid=0)
	with monkeypatch.context() as counting:
		counting.setattr(os, 'lstat', lambda path, *args, **kwargs: seen.append(path) or real_lstat(path, *args, **kwargs))
		counting.setattr(os, 'listdir', lambda path: seen.append(path) or real_listdir(path))
		for names, rel in (({'sub': 'P/big/sub'}, 'p/q/r'), ({'top.iso': 'top.iso'}, 'n/new.iso')):
			assert rv.old_copy(names, rel, other_name, version, looked=looked) is None
		assert seen
		seen.clear()
		for names, rel in (({'sub': 'P/big/sub'}, 'p/q/r'), ({'sub': 'P/big/sub'}, 'a/b/c/d/e/f'), ({'top.iso': 'top.iso'}, 'n/other.iso')):
			assert rv.old_copy(names, rel, other_name, version, looked=looked) is None
	assert seen == [] and looked['P/big/sub'] == {'a'} and stat.S_ISREG(looked['top.iso'].st_mode)          # FAILS: no looked
	made(version, 'd/f')                                                    # there and equal: only the old == rel guard passes it over
	assert rv.old_copy({'d': 'd'}, 'd/f', st, version) is None                               # the old path is the new one
	assert rv.old_copy({'notes': 'notes', 'gone': 'gone'}, 'n/notes/x', st, version) is None # a deleted file's name as a folder of the new path
	os.symlink('big', os.path.join(version, 'L'))
	os.symlink('top.iso', os.path.join(version, 'ln'))
	assert rv.old_copy({'big': 'L'}, 'n/big/sub/a', st, version) is None                     # the old path through a symlink to a folder
	assert rv.old_copy({'top.iso': 'ln'}, 'n/top.iso', st, version) is None                  # the old path a symlink
	real_lstat, reached = os.lstat, []
	def failing(path_ending):                                               # os.lstat answering EIO for the one path
		def lstat(path, *args, **kwargs):
			if path == os.path.join(version, path_ending):
				reached.append(path)
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real_lstat(path, *args, **kwargs)
		return lstat
	monkeypatch.setattr(os, 'lstat', failing('P/big/sub/a'))
	with pytest.raises(OSError) as raised:                                  # raised, not caught: the copy step chooses the copy for it
		rv.old_copy({'big': 'P/big'}, 'n/big/sub/a', st, version)
	assert reached and raised.value.errno == errno.EIO
	reached.clear()
	for folder in ('P', 'P/big/sub'):                                       # the strict look at a folder above it (0.55.7), above the deleted entry and below it
		reached.clear()
		monkeypatch.setattr(os, 'lstat', failing(folder))
		with pytest.raises(rv.VersionLookError):
			rv.old_copy({'big': 'P/big'}, 'n/big/sub/a', st, version)
		assert reached, folder


def test_old_copy_passes_over_rel_itself_tries_outer_parts_first_and_keeps_no_look_that_failed(tmp_path, monkeypatch):
	# pin: every file of the version before has the monitored file's five fields, so what old_copy() answers shows which old path it tried
	version = str(tmp_path / 'version')
	for rel in ('d/f', 'f', 'big/x/y/a', 'big/y/a'):
		made(version, rel)
	st = os.lstat(made(str(tmp_path), 'monitored'))
	for names, rel, old in (
			({'d': 'd', 'g': 'g'}, 'd/f', None),		# rel itself, of several names
			({'f': 'f'}, 'f', None),					# rel itself, of a file alone
			({'d': 'd'}, 'd/f', None),					# rel itself, below a folder alone
			({'big': 'big'}, 'n/x/y/a', 'big/x/y/a'),	# of the parts that do not bear the name, the outermost first
	):
		assert rv.old_copy(names, rel, st, version) == old, (names, rel)
	# one look that fails, then one that works, in the same batch: nothing was kept of the first, or one EIO would stop every link of it
	looked, real = {}, os.lstat
	def fails(path, *args, **kwargs):
		if path == os.path.join(version, 'big'):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', fails)
		with pytest.raises(OSError):
			rv.old_copy({'big': 'big'}, 'n/x/y/a', st, version, looked=looked)
	assert rv.old_copy({'big': 'big'}, 'n/x/y/a', st, version, looked=looked) == 'big/x/y/a'


@pytest.mark.parametrize('blocks,extra', BLOCK_SIZES)
def test_same_file_compares_at_block_boundaries(tmp_path, blocks, extra):          # Review Focus 3. FAILS: no same_file()
	B = rv.COMPARE_BLOCK_BYTES
	size = blocks * B + extra
	source, kept = a_pair(str(tmp_path / 'equal'), size)
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) == inode_of(kept)
	# the first and the last byte of every block changed, each in a pair of its own with the mtime set back (of three blocks: 0, B - 1,
	# B, 2B - 1, 2B and 3B - 1), so a compare that skips a block, the middle one too, or a block's edge fails; size 0 has no byte to change
	for offset in sorted({edge for start in range(0, size, B) for edge in (start, min(start + B, size) - 1)}):
		source, kept = a_pair(str(tmp_path / f'at{offset}'), size)
		poked(source, offset)
		assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) is None, offset


@pytest.mark.parametrize('blocks,extra', [(0, 0), (1, -1), (1, 0)], ids=['0', 'B-1', 'B'])
@pytest.mark.parametrize('longer', ['source', 'kept'])
def test_same_file_is_none_for_files_of_unequal_length(tmp_path, blocks, extra, longer):     # FAILS: no same_file()
	size = blocks * rv.COMPARE_BLOCK_BYTES + extra                          # the shorter file's size; the longer holds one byte more
	source, kept = a_pair(str(tmp_path), size + 1)
	long_one, short_one = (source, kept) if longer == 'source' else (kept, source)
	os.truncate(short_one, size)                                            # the shorter is the longer one's first `size` bytes: only the length tells them apart,
	st = os.stat(long_one)                                                  # and a compare that stopped at the first short read would link the longer one
	os.utime(short_one, ns=(st.st_atime_ns, st.st_mtime_ns))
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) is None


def test_same_file_is_none_for_a_source_cut_short_during_the_compare(tmp_path, monkeypatch):
	# pin: each block's length is compared too, not only the sizes the opens read. A source cut to its first block, after that block
	# compared equal, reads 0 bytes where the kept reads a block: a compare that took the 0 for the end of both would link a kept file
	# whose bytes past the cut were compared with nothing
	B = rv.COMPARE_BLOCK_BYTES
	source, kept = a_pair(str(tmp_path), 3 * B)
	real_read, reads = rv.read_block, []
	def cutting(f, buffer):                                                 # read_block() as it is, the source cut to B before its second read
		reads.append(f.name)
		if f.name == source and reads.count(source) == 2:
			os.truncate(source, B)
		return real_read(f, buffer)
	monkeypatch.setattr(rv, 'read_block', cutting)
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) is None
	assert reads.count(source) == 2 and os.path.getsize(source) == B        # the stand-in was reached, and the cut made


@pytest.mark.parametrize('swap', ['after_the_kept_open', 'before_the_kept_open'])
def test_same_file_opens_each_file_once_and_answers_the_inode_it_opened(tmp_path, monkeypatch, swap):     # FAILS: no same_file(), no no_follow_opener()
	source, kept = a_pair(str(tmp_path), 3 * rv.COMPARE_BLOCK_BYTES)
	first, opened, real = inode_of(kept), [], rv.no_follow_opener
	def replace_kept(mode=None):                                            # the kept path replaced by another inode of the same bytes, mode and mtime, or of mode
		shutil.copy2(kept, kept + '.other')
		if mode is not None:
			os.chmod(kept + '.other', mode)
		os.replace(kept + '.other', kept)
	def opener(file, flags):
		if swap == 'before_the_kept_open' and file == source:              # in the source's open, so before the kept's: the new inode is the one opened, and equal
			replace_kept()
		fd = real(file, flags)
		opened.append(file)
		if swap == 'after_the_kept_open' and file == kept:                 # after the kept's open, by one of another mode (0o700, see the mode test): metadata read
			replace_kept(0o700)                                             # at the path would differ, read through the handle it does not
		return fd
	monkeypatch.setattr(rv, 'no_follow_opener', opener)
	answer = rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1))
	assert inode_of(kept) != first and sorted(opened) == sorted([source, kept])      # the replacement happened; one open a path
	if swap == 'after_the_kept_open':
		assert stat.S_IMODE(os.stat(kept).st_mode) == 0o700 and answer == first    # the inode of the handle it read, not the one now at the path
	else:
		assert answer == inode_of(kept)                                     # the inode it opened, taken by handle, not by path before the opens


@pytest.mark.parametrize('field', ['mode', 'mtime'])
def test_same_file_compares_the_mode_and_the_mtime_read_through_its_handles(tmp_path, field):     # FAILS: no same_file()
	source, kept = a_pair(str(tmp_path), 4096)
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) == inode_of(kept)
	if field == 'mode':
		os.chmod(source, 0o700)                                             # execute bits, which no file open() makes has: never the file's mode, whatever the umask (0o600 is its mode under 077)
	else:
		st = os.stat(source)
		os.utime(source, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) is None


def test_same_file_compares_the_user_attributes_read_through_its_handles(tmp_path):     # FAILS: no same_file()
	from tests.test_moves_then_changes import user_xattrs_or_skip
	source, kept = a_pair(str(tmp_path), 4096)
	user_xattrs_or_skip(source)
	os.setxattr(source, 'user.x', b'1')
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) is None                    # on one side only
	os.setxattr(kept, 'user.x', b'2')
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) is None                    # another value
	os.setxattr(kept, 'user.x', b'1')
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) == inode_of(kept)


def test_entry_metadata_takes_an_opened_entry_and_xattr_names_an_open_fd(tmp_path, monkeypatch):
	from tests.test_moves_then_changes import user_xattrs_or_skip
	source, _ = a_pair(str(tmp_path), 4096)
	user_xattrs_or_skip(source)
	os.setxattr(source, 'user.x', b'1')
	real, calls = os.listxattr, []
	def answering(code):                                                    # os.listxattr answering `code` for an fd, as itself for a path
		def listxattr(path, *args, **kwargs):
			if not isinstance(path, int):
				return real(path, *args, **kwargs)
			calls.append(path)
			raise OSError(code, os.strerror(code))
		return listxattr
	with open(source, 'rb') as f:
		assert rv.entry_metadata(rv.Opened(source, str(tmp_path))) == rv.entry_metadata(source)
		assert rv.xattr_names(f.fileno()) == rv.xattr_names(source) == ['user.x']
		monkeypatch.setattr(os, 'listxattr', answering(errno.ENOTSUP))
		assert rv.xattr_names(f.fileno()) == [] and calls
		calls.clear()
		monkeypatch.setattr(os, 'listxattr', answering(errno.EIO))
		with pytest.raises(OSError):
			rv.xattr_names(f.fileno())
		assert calls


def test_read_block_fills_its_buffer_from_short_reads():                      # FAILS: no read_block()
	B = rv.COMPARE_BLOCK_BYTES
	data = os.urandom(B * 5 // 2)                                           # 2.5 buffers
	class Short:                                                            # readinto() gives at most 1000 bytes a call
		at = 0
		def readinto(self, view):
			n = min(1000, len(view), len(data) - self.at)
			view[:n] = data[self.at:self.at + n]
			self.at += n
			return n
	f, buffer = Short(), bytearray(B)
	assert [rv.read_block(f, buffer) for _ in range(4)] == [B, B, B // 2, 0]       # the third call's bytes are the tail: buffer[:B // 2] == data[2 * B:]
	assert buffer[:B // 2] == data[2 * B:]


def test_same_file_opens_no_fifo_and_follows_no_link(tmp_path, monkeypatch):              # FAILS: no same_file()
	sem = threading.Semaphore(1)                                            # the job's permits: after each case exactly one permit is free
	source, kept = a_pair(str(tmp_path / 'fifo'), 4096)
	os.remove(source)
	os.mkfifo(source)                                                       # a FIFO with no writer at the source: a plain open would block for ever
	outcome = []
	worker = threading.Thread(target=lambda: outcome.append(rv.same_file(source, kept, buffers(), permits=sem)), daemon=True)   # joined with a timeout, as test_hash_file_refuses_fifo_without_blocking is (tests/test_helpers_cli.py)
	worker.start()
	worker.join(5)
	assert not worker.is_alive() and outcome == [None]
	assert sem.acquire(blocking=False) is True and sem.acquire(blocking=False) is False     # the permit back after a FIFO, not a regular file, once
	sem.release()
	for linked in ('kept', 'source'):                                       # the kept path, then the source path, a symlink to a copy of the same bytes and metadata: never followed
		source, kept = a_pair(str(tmp_path / f'{linked}_link'), 4096)
		path = kept if linked == 'kept' else source
		os.rename(path, path + '.real')
		os.symlink(path + '.real', path)
		assert rv.same_file(source, kept, buffers(), permits=sem) is None, linked
		assert sem.acquire(blocking=False) is True and sem.acquire(blocking=False) is False, linked     # the permit back after the open that failed (ELOOP), once
		sem.release()


@pytest.mark.parametrize('shape', ['data_at_both_ends', 'hole_written_as_zeros', 'other_bytes_in_the_hole', 'sparse_alike_differing',
	'dense_old_copy', 'same_data_at_other_offsets', 'kept_repeats_the_data_in_the_source_hole', 'source_repeats_the_data_in_the_kept_hole',
	'zeros_written_in_the_kept_hole'])
def test_same_file_reads_two_sparse_files_by_their_data(tmp_path, monkeypatch, shape):       # FAILS: no same_file()
	holes_or_skip(str(tmp_path))                                            # all nine run, none skipped, in their venue: where holes are kept (the handback says which filesystem and the skip count)
	B, MiB = rv.COMPARE_BLOCK_BYTES, 1 << 20
	size = 64 * MiB if shape == 'data_at_both_ends' else 4 * MiB
	ends = [(0, os.urandom(4096)), (size - 4096, os.urandom(4096))]        # data in the first and last 4 KiB, a hole between
	head = (0, os.urandom(256 << 10))
	piece = os.urandom(4096)
	source_pieces, kept_pieces, source_dense, kept_dense, equal = {
		'data_at_both_ends': (ends, ends, False, False, True),             # both sparse alike: equal
		'hole_written_as_zeros': (ends, ends, True, False, True),         # the source written with zeros where the kept has its hole: equal
		'other_bytes_in_the_hole': (ends + [(1 * MiB, os.urandom(4096))], ends, False, False, False),   # the source with other bytes inside the kept's hole: None
		# both 256 KiB of equal data at 0, a hole to 2 MiB, 256 KiB at 2 MiB that differs, a hole to 4 MiB: None
		'sparse_alike_differing': ([head, (2 * MiB, os.urandom(256 << 10))], [head, (2 * MiB, os.urandom(256 << 10))], False, False, False),
		'dense_old_copy': (ends, ends, False, True, True),                # Review Focus 5: the kept written dense, the source sparse with the same bytes: equal
		# one 4 KiB piece, at 1 MiB in the source and at 2 MiB in the kept, holes elsewhere: None. It pins that both go on from the nearer
		# of their next data (min): from the further (max) neither handle goes back, and the source's piece at 1 MiB is compared with the
		# kept's at 2 MiB, equal. A handle left at its own next data is pulled back by the next SEEK_DATA from the shared pos, so this
		# shape passes without either seek-back: the next two pin them
		'same_data_at_other_offsets': ([(1 * MiB, piece)], [(2 * MiB, piece)], False, False, False),
		# pin: the source's handle goes back to the nearer data (its seek to pos): the source's piece at 2 MiB, the kept's at 1 MiB and at
		# 2 MiB, None; a source handle left at 2 MiB would compare its piece with the kept's at 1 MiB, then both at 2 MiB, as equal
		'kept_repeats_the_data_in_the_source_hole': ([(2 * MiB, piece)], [(1 * MiB, piece), (2 * MiB, piece)], False, False, False),
		# pin: the kept's handle goes back to the nearer data, the mirror of the shape above
		'source_repeats_the_data_in_the_kept_hole': ([(1 * MiB, piece), (2 * MiB, piece)], [(2 * MiB, piece)], False, False, False),
		# pin: 4 KiB of zeros written in the source at 1 MiB, where the kept keeps a hole, equal otherwise: equal. Handles that each went on
		# to their own next data (no nearer-data merge) would read the source's zeros against the kept's last piece and answer None: a
		# copy where a link was right
		'zeros_written_in_the_kept_hole': (ends + [(1 * MiB, bytes(4096))], ends, False, False, True),
	}[shape]
	source, kept = str(tmp_path / 'source'), str(tmp_path / 'kept')
	filled(source, size, source_pieces, source_dense)
	filled(kept, size, kept_pieces, kept_dense)
	assert [os.stat(path).st_blocks * 512 < size for path in (source, kept)] == [not source_dense, not kept_dense]   # each made as the shape says: a filesystem that stores written zeros as a hole fails here, not silently
	if shape == 'zeros_written_in_the_kept_hole':                         # its zeros kept as data, not stored as a hole (else the shape is data_at_both_ends and pins nothing)
		with open(source, 'rb') as f:
			assert os.lseek(f.fileno(), 1 * MiB, os.SEEK_DATA) == 1 * MiB
	real_read, read = rv.read_block, []
	def counting(f, buffer):                                                # read_block() as it is, each call's bytes counted
		got = real_read(f, buffer)
		read.append(got)
		return got
	monkeypatch.setattr(rv, 'read_block', counting)
	assert rv.same_file(source, kept, buffers(), permits=threading.Semaphore(1)) == (inode_of(kept) if equal else None)
	assert read                                                             # the stand-in was reached
	if shape == 'data_at_both_ends':
		assert sum(read) < 4 * B                                            # the data and the first block of each, not 64 MiB


def test_a_compare_holds_a_threads_permit(tmp_path, monkeypatch):            # FAILS: no same_file()
	class Counting(threading.Semaphore):                                    # the job's permits, counting its acquire calls, asked set at each
		calls, asked = 0, threading.Event()
		def acquire(self, *args, **kwargs):
			self.calls += 1
			self.asked.set()
			return super().acquire(*args, **kwargs)
	sem = Counting(1)
	source, kept = a_pair(str(tmp_path), 3 * rv.COMPARE_BLOCK_BYTES)
	def held() -> bool:                                                     # whether the permit is held: none is free to take
		free = sem.acquire(blocking=False)
		if free:
			sem.release()
		return not free
	real_read, real_opener, seen = rv.read_block, rv.no_follow_opener, {'reads': 0, 'held': [], 'opens': []}
	def opening(file, flags):                                               # a no_follow_opener() stand-in: each open, and whether a permit was held while it opened
		seen['opens'].append((file, held()))
		return real_opener(file, flags)
	monkeypatch.setattr(rv, 'no_follow_opener', opening)
	def reading(how):                                                       # a read_block() stand-in: records whether a permit was held while it read
		def read(f, buffer):
			seen['reads'] += 1
			seen['held'].append(held())
			if how == 'ValueError':
				raise ValueError('a stand-in')
			if how == 'OSError':
				raise OSError(errno.EIO, os.strerror(errno.EIO))
			got = real_read(f, buffer)
			if how == 'stop':
				rv.GREEN_LIGHT.clear()                                     # after its first block of three
			return got
		return read
	for how, outcome in (('returns', inode_of(kept)), ('ValueError', ValueError), ('OSError', None), ('stop', None)):
		seen['reads'], seen['held'], seen['opens'] = 0, [], []
		monkeypatch.setattr(rv, 'read_block', reading(how))
		try:
			if outcome is ValueError:
				with pytest.raises(ValueError):
					rv.same_file(source, kept, buffers(), permits=sem)
			else:
				assert rv.same_file(source, kept, buffers(), permits=sem) == outcome, how
		finally:
			rv.GREEN_LIGHT.set()
		assert seen['reads'] > 0 and all(seen['held']), how               # the stand-in was reached, with a permit held while it read
		assert seen['opens'] == [(source, True), (kept, True)], how       # and each file opened once, with the permit held while it opened
		assert sem.acquire(blocking=False) is True and sem.acquire(blocking=False) is False, how      # exactly one permit is there after: one given back twice would show as two
		sem.release()
	monkeypatch.setattr(rv, 'read_block', real_read)
	seen['opens'] = []
	assert sem.acquire(blocking=False) is True                              # the test holds the permit; GREEN_LIGHT is cleared below, before the call
	before, answer = sem.calls, []
	rv.GREEN_LIGHT.clear()
	try:
		worker = threading.Thread(target=lambda: answer.append(rv.same_file(source, kept, buffers(), permits=sem)), daemon=True)
		worker.start()
		worker.join(5)                                                      # on a thread: a regression that waits for the permit fails here, never hangs the run
		assert not worker.is_alive() and answer == [None]
	finally:
		rv.GREEN_LIGHT.set()
	assert sem.calls == before and seen['opens'] == []                      # no acquire, no open: the stop is looked at first
	# a stop that comes while the compare waits for the permit the test still holds, GREEN_LIGHT set when the compare started: seen
	# when the wait's acquire(timeout=0.1) times out next, as multiCMD's dispatcher sees its own
	outcome = []
	worker = threading.Thread(target=lambda: outcome.append(rv.same_file(source, kept, buffers(), permits=sem)), daemon=True)
	sem.asked.clear()
	worker.start()
	try:
		assert sem.asked.wait(5)                                            # the compare asked for the permit (5 s, the FIFO test's join)
		rv.GREEN_LIGHT.clear()
		worker.join(5)
	finally:
		rv.GREEN_LIGHT.set()
	assert not worker.is_alive() and outcome == [None] and seen['opens'] == []    # it gave up, and opened nothing
	assert sem.acquire(blocking=False) is False                             # and the test's permit is the one still held


# ---- Task 4: the whole move through do_backup() with raw events (spec sections 3 to 6) ----

# a batch's options, over crash_batches.OPTIONS (no Only Sync Attributes, unless a test says). first_version() goes through
# harness.run_backup(), whose own default turns Only Sync Attributes on
BATCH = dict(keep_n_versions=0, backup_size_limit='0')
KiB = 1 << 10


@pytest.fixture(autouse=True)
def root_records(request, monkeypatch):
	'''
	For a test through do_backup() (one that takes job) run without root: each version's record of the monitored root, a trusted.*
	attribute only root can write, kept in a dict by real path (tests/test_restore_in_place.py's root_meta_store()), so check_vault()
	reads it as the daemon wrote it. As root, the attribute itself.
	'''
	if 'job' in request.fixturenames and os.geteuid() != 0:
		from tests.test_restore_in_place import root_meta_store
		root_meta_store(monkeypatch)


@pytest.fixture(params=['one_rename', 'pooled', 'no_exchange'])
def renames(request, monkeypatch):
	'''One rename, or two (spec section 9): the writer made pooled, or a filesystem with no exchange. The fixture's param.'''
	if request.param == 'pooled':
		# hand_over() called with its fifth positional argument, pooled, True, as do_backup() passes it by position (a keyword would raise TypeError)
		real = rv.hand_over
		def hand_over(*args, **kwargs):
			if len(args) > 4:
				args = (*args[:4], True, *args[5:])
			else:
				kwargs['pooled'] = True
			return real(*args, **kwargs)
		monkeypatch.setattr(rv, 'hand_over', hand_over)
	elif request.param == 'no_exchange':
		def no_exchange(*args):                          # as test_on_a_filesystem_with_no_exchange does
			raise OSError(errno.EINVAL, 'no exchange')
		monkeypatch.setattr(rv, 'rename_exchange', no_exchange)
	return request.param


def put(top, rel, data=b'', mode=0o644) -> str:
	'''A file at top/rel holding data (bytes or str), its folders made, mode mode, mtime_ns SAME_MTIME_NS (whole seconds, as a tar keeps them).'''
	path = os.path.join(top, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'wb') as f:
		f.write(data.encode() if isinstance(data, str) else data)
	os.chmod(path, mode)
	os.utime(path, ns=(SAME_MTIME_NS, SAME_MTIME_NS))
	return path


def first_version(job, tree, **options) -> dict:
	'''The monitored tree, {rel: bytes or str, or (it, mode), or None for a folder} (put()), and its first version: {0: its snapshot}.'''
	for rel, data in tree.items():
		if data is None:
			os.makedirs(os.path.join(job.monitor, rel), exist_ok=True)
		else:
			put(job.monitor, rel, *(data if isinstance(data, tuple) else (data,)))
	run_backup(job, **{**BATCH, **options})
	return {0: snapshot_tree(job.monitor)}


def batch(job, expected, events, **options) -> bool:
	'''One batch of raw events (attempt_events()), the tree snapshotted first: committed, it is what the version must hold, expected[n].'''
	tree = snapshot_tree(job.monitor)
	committed = attempt_events(job, events, **{**BATCH, **options})
	if committed:
		expected[max(expected) + 1] = tree
	return committed


def one_inode(job, old_rel, new_rel) -> bool:
	'''Whether the newest version's new_rel and the version before's old_rel are one inode (read_view()'s inodes).'''
	versions = committed_versions(job)
	new, old = {}, {}
	read_view(job.job_vault, os.path.basename(versions[-1]), new)
	read_view(job.job_vault, os.path.basename(versions[-2]), old)
	return new_rel in new and new[new_rel] == old.get(old_rel)


def assert_right(job, expected, only_sync_attributes=False) -> None:
	'''
	Every version as expected (check_vault(), byte for byte with its metadata, but under Only Sync Attributes an older version's file of
	an inode another version reads), no two paths of a version on one inode, and each change list named for what the version alone
	holds (the ground-truth plugin checks it after each committed batch and that no older version changed; asked here too).
	'''
	assert check_vault(job.job_vault, expected, set(), free_file_meta=only_sync_attributes) == []
	for version in committed_versions(job):
		assert paths_sharing_an_inode(job.job_vault, os.path.basename(version)) == [], version
	assert view_truth.wrong_lists(job.job_vault) == []


def lines(monkeypatch) -> list:
	'''A spy on rv.backuperTeeLogToTl: (message, kwargs) of each line from now on.'''
	seen, real = [], rv.backuperTeeLogToTl
	def spy(*args, **kwargs):
		seen.append((kwargs['message'] if 'message' in kwargs else args[1], kwargs))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', spy)
	return seen


def reused(seen) -> list:
	return [(message, kwargs) for message, kwargs in seen if message.startswith('Reused')]


def compares(monkeypatch) -> list:
	'''A spy on rv.same_file() that calls it: the paths (source, kept) of each call from now on; .blocks, the buffers each was given.'''
	seen, real = [], rv.same_file
	seen = SimpleNamespace(calls=seen, blocks=[])
	def spy(source, kept, blocks, unit=1, **more):
		seen.calls.append((source.name, kept))
		seen.blocks.append(blocks)
		return real(source, kept, blocks, unit, **more)
	monkeypatch.setattr(rv, 'same_file', spy)
	return seen


def path_of(f) -> str:
	'''Where the file open as f is: the compare opens the monitored one by its handle.'''
	return os.readlink(f'/proc/self/fd/{f.fileno()}')


def replaying(monkeypatch) -> SimpleNamespace:
	'''
	A wrapper of rv.do_reverb_backup() that sets .on for the length of the call: the estimate, which do_backup() makes before it, finds it
	False, so a stand-in that must act on the replay or the verification alone tests .on.
	'''
	state, real = SimpleNamespace(on=False), rv.do_reverb_backup
	def wrapper(*args, **kwargs):
		state.on = True
		try:
			return real(*args, **kwargs)
		finally:
			state.on = False
	monkeypatch.setattr(rv, 'do_reverb_backup', wrapper)
	return state


def cpp(path) -> None:
	'''Session.apply()'s cpp: the first 100 bytes overwritten with b'N' * 100, atime and mtime put back.'''
	st = os.lstat(path)
	with open(path, 'r+b') as f:
		f.write(b'N' * 100)
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def poke(path) -> None:
	'''Session.apply()'s poke: b'POKED' written at offset 0 of an r+b open, atime and mtime put back.'''
	st = os.lstat(path)
	with open(path, 'r+b') as f:
		f.write(b'POKED')
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def mv(job, old, new) -> None:
	'''mkdir -p of new's folder, then mv old new, in the monitored tree.'''
	os.makedirs(os.path.dirname(os.path.join(job.monitor, new)), exist_ok=True)
	os.rename(os.path.join(job.monitor, old), os.path.join(job.monitor, new))


def into_new(old, created, is_dir=True) -> list:
	'''The raw events of a move into a folder made in the batch, as the watcher sees one: a delete of the old place, a create of the new folder.'''
	return [(is_dir, 'delete', old, None), (True, 'create', created, None)]


def at(job, rel) -> str:
	return os.path.join(job.monitor, rel)


def charge(job, rel) -> tuple:
	'''What a batch wants for the monitored entry at rel on its own: (bytes, 1).'''
	return counted(at(job, rel))


def folders_charge(job, rel) -> tuple:
	'''(bytes, inodes) that a batch wants for the monitored folder at rel and each folder below it, nothing else.'''
	return counted(*(folder for folder, _, _ in os.walk(at(job, rel))))


def plus(*charges) -> tuple:
	return sum(c[0] for c in charges), sum(c[1] for c in charges)


def raising(error):
	'''os.walk()'s onerror: a folder it cannot list raises, never reads as empty.'''
	raise error


def is_copy_name(path) -> bool:
	'''Whether path is one that TreeWriter.link_kept() makes its link at, in the folder of staging that the batch's copies are made in.'''
	return os.path.basename(str(path)).startswith('linked-') and os.path.basename(os.path.dirname(os.path.dirname(str(path)))) == rv.STAGING_NAME


def copy_names(top) -> list:
	'''What is in the staging folders under top: copies and links not put in place. A folder it cannot list raises.'''
	return [os.path.join(folder, name) for folder, folders, files in os.walk(top, onerror=raising) for name in folders + files if f'/{rv.STAGING_NAME}' in folder]


def linking(monkeypatch, answer=None) -> list:
	'''
	A stand-in for os.link: the destinations of the links made to a copy name (is_copy_name()), recorded before the call, and an
	OSError of answer (an errno) for them when given. Every other link (the records', on two renames) goes through.
	'''
	made, real = [], os.link
	def link(src, dst, *args, **kwargs):
		if is_copy_name(dst):
			made.append(dst)
			if answer is not None:
				raise OSError(answer, os.strerror(answer), src, None, dst)
		return real(src, dst, *args, **kwargs)
	monkeypatch.setattr(os, 'link', link)
	return made


def taken(job_vault) -> int:
	'''What the version folders take on the disk, each inode once: 4 KiB a folder and a file its blocks.'''
	found = {}
	for name in os.listdir(job_vault):
		if rv.is_version_folder_name(name):
			for folder, folders, files in os.walk(os.path.join(job_vault, name)):
				for entry in folders + files:
					st = os.lstat(os.path.join(folder, entry))
					found[st.st_ino] = 4096 if stat.S_ISDIR(st.st_mode) else st.st_blocks * 512
	return sum(found.values())


def grown(before, after) -> tuple:
	'''What the vault grew by in all, by sizes_by_newest_holder() before and after.'''
	return tuple(sum(sizes[i] for sizes in after.values()) - sum(sizes[i] for sizes in before.values()) for i in (0, 1))


# -- what a batch wants, asked in a job that has met a full disk

@pytest.mark.parametrize('where', ['top', 'below'])
def test_a_batch_wants_nothing_for_an_unchanged_move_into_a_new_folder(job, renames, monkeypatch, where):
	# FAILS where every file of big is counted, 4 MiB among them: the prune makes room for them, and of the five small versions before
	# the move only the newest is kept. n's folders alone are counted (a hard link adds a name, no inode or data block), and all stay
	P = '' if where == 'top' else 'P/'
	expected = first_version(job, {f'{P}big/a': os.urandom(4 << 20), f'{P}big/sub/b': b'b' * 5000})
	for i in range(1, 6):
		put(job.monitor, f's{i}', os.urandom(KiB))
		assert batch(job, expected, [(False, 'create', f's{i}', None)])
	seen = wants_of_the_batches(job, monkeypatch)
	mv(job, f'{P}big', f'{P}n/big')
	limit = sum(entry.size for entry in rv.get_vault_info(job.job_vault).vault_info_dict.values()) + (1 << 20)
	assert batch(job, expected, into_new(f'{P}big', f'{P}n'), backup_size_limit=str(limit))
	assert seen[-1] == folders_charge(job, f'{P}n')
	assert len(committed_versions(job)) == 7                # V0, the five small ones and the move's: none pruned
	assert one_inode(job, f'{P}big/a', f'{P}n/big/a') and one_inode(job, f'{P}big/sub/b', f'{P}n/big/sub/b')
	assert_right(job, expected)


def test_a_batch_wants_a_file_changed_in_the_move(job, monkeypatch):
	# big/a appended in the batch, so its size and mtime are not its old copy's
	expected = first_version(job, {'big/a': b'a' * 5000})
	seen = wants_of_the_batches(job, monkeypatch)
	mv(job, 'big', 'n/big')
	with open(at(job, 'n/big/a'), 'ab') as f:
		f.write(b'more')
	assert batch(job, expected, into_new('big', 'n'))
	assert seen[-1] == plus(folders_charge(job, 'n'), charge(job, 'n/big/a'))
	assert not one_inode(job, 'big/a', 'n/big/a')
	assert_right(job, expected)


def test_a_batch_wants_a_file_chmodded_in_the_move(job, monkeypatch):
	# n/big/a's mode, chmodded in the batch, is not its old copy's
	expected = first_version(job, {'big/a': b'a' * 5000})
	seen = wants_of_the_batches(job, monkeypatch)
	mv(job, 'big', 'n/big')
	os.chmod(at(job, 'n/big/a'), 0o600)
	assert batch(job, expected, into_new('big', 'n'))
	assert seen[-1] == plus(folders_charge(job, 'n'), charge(job, 'n/big/a'))
	assert not one_inode(job, 'big/a', 'n/big/a')
	assert_right(job, expected)


@pytest.mark.parametrize('beside', ['nothing', 'another_delete'])
def test_a_batch_wants_a_renamed_move_where_it_is_copied(job, monkeypatch, beside):
	# mkdir n; mv f n/g: no part of n/g is the deleted name f. FAILS [nothing]: charged, and copied: f, the batch's one delete, is n/g's old copy
	# whatever n/g is called, so it is linked and n alone is charged. pin [another_delete]: rm o too: two names, neither in n/g: charged, and copied
	expected = first_version(job, {'f': b'f' * 5000, 'o': b'o'})
	seen = wants_of_the_batches(job, monkeypatch)
	mv(job, 'f', 'n/g')
	events = into_new('f', 'n', is_dir=False)
	if beside == 'another_delete':
		os.remove(at(job, 'o'))
		events.append((False, 'delete', 'o', None))
	assert batch(job, expected, events)
	linked = beside == 'nothing'
	assert seen[-1] == (folders_charge(job, 'n') if linked else plus(folders_charge(job, 'n'), charge(job, 'n/g')))
	assert one_inode(job, 'f', 'n/g') is linked
	assert_right(job, expected)


@pytest.mark.parametrize('case', ['from_the_top', 'from_below', 'renamed', 'full_comparison', 'its_own_old_place', 'outrun_by_a_folder_move',
	'delete_behind_a_move', 'two_creates_one_old_file', 'two_deletes_one_name'])
def test_a_batch_wants_no_more_than_it_writes(job, renames, monkeypatch, case):
	# what it wants against what the versions grew by on the disk, over moves whose files a name reaches, or no name does, or which the replay renames: old versions go for what it wants, so in doubt it counts nothing
	five = b'x' * 5000
	seed = {'from_the_top': {'big/a': five, 'big/sub/b': five}, 'from_below': {'P/big/a': five, 'P/big/sub/b': five},
		'renamed': {'big/a': five}, 'full_comparison': {'big/a': five, 'big/sub/b': five}, 'its_own_old_place': {'D/x': five},
		'outrun_by_a_folder_move': {'d/f': five, 'x': five}, 'delete_behind_a_move': {'d/g': five, 'd/h': five},
		'two_creates_one_old_file': {'big/a': five}, 'two_deletes_one_name': {'x/src': five, 'y/src': b'y' * 5000}}[case]
	expected = first_version(job, seed)
	before, taken_before = sizes_by_newest_holder(job.job_vault), taken(job.job_vault)
	seen = wants_of_the_batches(job, monkeypatch)
	linked = []                                           # (old, new) of each file the case must link
	if case == 'from_the_top':
		mv(job, 'big', 'n/big')
		events, linked = into_new('big', 'n'), [('big/a', 'n/big/a'), ('big/sub/b', 'n/big/sub/b')]
	elif case == 'from_below':
		mv(job, 'P/big', 'P/n/big')
		events, linked = into_new('P/big', 'P/n'), [('P/big/a', 'P/n/big/a'), ('P/big/sub/b', 'P/n/big/sub/b')]
	elif case == 'renamed':
		mv(job, 'big', 'n/other')
		events, linked = into_new('big', 'n'), [('big/a', 'n/other/a')]
	elif case == 'full_comparison':                       # a move made while down: the start's full comparison
		mv(job, 'big', 'n/big')
		events, linked = None, [('big/a', 'n/big/a'), ('big/sub/b', 'n/big/sub/b')]
	elif case == 'its_own_old_place':                     # mv D x; mkdir D; mv x D/D
		mv(job, 'D', 'x')
		os.mkdir(at(job, 'D'))
		mv(job, 'x', 'D/D')
		events = [(True, 'move', 'x', 'D'), (True, 'create', 'D', None), (True, 'move', 'D/D', 'x')]
	elif case == 'outrun_by_a_folder_move':               # mv d e; mkdir e/sub; mv x e/sub/x
		mv(job, 'd', 'e')
		os.mkdir(at(job, 'e/sub'))
		mv(job, 'x', 'e/sub/x')
		events = [(True, 'move', 'e', 'd'), (True, 'create', 'e/sub', None), (False, 'move', 'e/sub/x', 'x')]
	elif case == 'delete_behind_a_move':                  # mv d/g y; mkdir n; mv d n/d
		mv(job, 'd/g', 'y')
		mv(job, 'd', 'n/d')
		events = [(False, 'move', 'y', 'd/g'), (True, 'create', 'n', None), (True, 'delete', 'd', None)]
	elif case == 'two_creates_one_old_file':              # rm -r big; n1/big/a and n2/big/a, each a cp -p of big/a
		for n in ('n1', 'n2'):
			os.makedirs(at(job, f'{n}/big'))
			shutil.copy2(at(job, 'big/a'), at(job, f'{n}/big/a'))
		shutil.rmtree(at(job, 'big'))
		events = [(True, 'delete', 'big', None), (True, 'create', 'n1', None), (True, 'create', 'n2', None)]
	else:                                                 # rm x/src; rm y/src; mkdir n; cp -p of x/src as n/src
		os.makedirs(at(job, 'n'))
		shutil.copy2(at(job, 'x/src'), at(job, 'n/src'))
		os.remove(at(job, 'x/src'))
		os.remove(at(job, 'y/src'))
		events = [(False, 'delete', 'x/src', None), (False, 'delete', 'y/src', None), (True, 'create', 'n', None)]
	if events is None:
		tree = snapshot_tree(job.monitor)
		run_backup(job, **BATCH, only_sync_attributes=False)
		expected[1] = tree
	else:
		assert batch(job, expected, events)
	(size, inodes), grown_inodes = seen[-1], grown(before, sizes_by_newest_holder(job.job_vault))[1]
	grown_bytes = taken(job.job_vault) - taken_before
	assert size <= grown_bytes and inodes <= grown_inodes, (seen[-1], (grown_bytes, grown_inodes))
	for old, new in linked:
		assert one_inode(job, old, new), new
	if case == 'two_creates_one_old_file':
		assert [one_inode(job, 'big/a', 'n1/big/a'), one_inode(job, 'big/a', 'n2/big/a')].count(True) == 1
	assert_right(job, expected)


# four causes, each: what the batch wants leaves the file out, and the replay copies it

def test_a_predicted_link_whose_bytes_differ_is_copied_and_not_wanted(job, monkeypatch):
	# cpp() of the monitored n/big/a from a wrapper of batch_wants(), after the real call returns: the file is
	# then another than its walk saw (other bytes under the same size and mtime), so the compare tells it apart and it is
	# copied, while n/big/sub/b is linked
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	seen = wants_of_the_batches(job, monkeypatch)
	wants = rv.batch_wants
	def wanting(*args, **kwargs):
		answer = wants(*args, **kwargs)
		cpp(at(job, 'n/big/a'))
		return answer
	monkeypatch.setattr(rv, 'batch_wants', wanting)
	assert batch(job, expected, into_new('big', 'n'))
	expected[1] = snapshot_tree(job.monitor)              # the copy read what cpp() left
	assert seen == [folders_charge(job, 'n')]
	assert not one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


@pytest.mark.parametrize('case', ['folder_where_a_file_was', 'file_where_a_folder_was'])
def test_a_predicted_link_whose_delete_removes_nothing_is_copied_and_not_wanted(job, monkeypatch, case):
	# batch_wants(), before the hand-over, finds the old copy where the batch's delete names it; the replay's
	# delete then removes nothing there, so the version before holds a forward link at that place and the copy step finds no file:
	# its place holds the other kind (a delete of a file where the version holds a folder, of a folder where it holds a file)
	seen = wants_of_the_batches(job, monkeypatch)
	if case == 'folder_where_a_file_was':                 # the version and the tree hold the folder big; the batch says a file big was deleted
		expected = first_version(job, {'big/a': os.urandom(5000)})
		shutil.copytree(at(job, 'big'), at(job, 'n/big'))
		events, old, new = [(False, 'delete', 'big', None), (True, 'create', 'n', None)], 'big/a', 'n/big/a'
	else:                                                 # the version and the tree hold the file big; the batch says a folder big was deleted
		expected = first_version(job, {'big': os.urandom(5000)})
		os.mkdir(at(job, 'n'))
		shutil.copy2(at(job, 'big'), at(job, 'n/big'))
		events, old, new = [(True, 'delete', 'big', None), (True, 'create', 'n', None)], 'big', 'n/big'
	assert batch(job, expected, events)
	assert seen[-1] == folders_charge(job, 'n')
	assert not one_inode(job, old, new)
	assert_right(job, expected)


def test_a_second_file_that_pairs_with_one_old_file_is_copied_and_not_wanted(job, monkeypatch):
	# n1/big/a and n2/big/a, each a cp -p of the deleted big/a: batch_wants() leaves both out, and the replay
	# links one and copies the other, as the version before no longer holds big/a alone once the first is linked
	expected = first_version(job, {'big/a': os.urandom(5000)})
	for n in ('n1', 'n2'):
		os.makedirs(at(job, f'{n}/big'))
		shutil.copy2(at(job, 'big/a'), at(job, f'{n}/big/a'))
	shutil.rmtree(at(job, 'big'))
	seen = wants_of_the_batches(job, monkeypatch)
	assert batch(job, expected, [(True, 'delete', 'big', None), (True, 'create', 'n1', None), (True, 'create', 'n2', None)])
	assert seen[-1] == plus(folders_charge(job, 'n1'), folders_charge(job, 'n2'))
	assert [one_inode(job, 'big/a', 'n1/big/a'), one_inode(job, 'big/a', 'n2/big/a')].count(True) == 1
	assert_right(job, expected)


def test_a_predicted_link_the_vault_refuses_is_copied_and_not_wanted(job, monkeypatch):
	# os.link answers EPERM for the copy names, as a vault with no hard links does: every file copied
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	seen, made = wants_of_the_batches(job, monkeypatch), linking(monkeypatch, errno.EPERM)
	assert batch(job, expected, into_new('big', 'n'))
	assert seen[-1] == folders_charge(job, 'n')
	assert made                                           # the stand-in was reached
	assert not one_inode(job, 'big/a', 'n/big/a') and not one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


def cut_then_rolled_forward(job, expected, events) -> None:
	'''The batch of events cut right after its hand-over (Cut, tests/test_r_scan.py, from a stand-in of rv.do_reverb_backup), then rolled forward by the next attempt.'''
	from tests.test_r_scan import Cut
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch_context() as cutting:
		cutting.setattr(rv, 'do_reverb_backup', cut)
		with pytest.raises(Cut):
			attempt_events(job, events, **BATCH)
	tree = snapshot_tree(job.monitor)
	run_backup(job, **BATCH, only_sync_attributes=False)
	expected[max(expected) + 1] = tree


def monkeypatch_context():
	return pytest.MonkeyPatch.context()


def test_a_roll_forward_wants_no_copy_of_what_was_moved(job, monkeypatch):
	# the batch is cut after its hand-over, and the next attempt rolls it forward: it wants n's folders alone, as its replay links the files
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	seen = wants_of_the_batches(job, monkeypatch)
	cut_then_rolled_forward(job, expected, into_new('big', 'n'))
	assert len(seen) == 2 and seen[-1] == folders_charge(job, 'n')
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


# -- the copy step (spec section 4)

@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
def test_an_unchanged_file_moved_into_a_new_folder_is_linked(job, renames, monkeypatch, osa):
	# FAILS: a copy is another inode on the base
	expected = first_version(job, {'f.bin': os.urandom(5000), 'g': b'g'})
	mv(job, 'f.bin', 'n/f.bin')
	seen = lines(monkeypatch)
	assert batch(job, expected, into_new('f.bin', 'n', is_dir=False), only_sync_attributes=osa)
	assert one_inode(job, 'f.bin', 'n/f.bin')
	assert [message.split(',')[0] for message, _ in reused(seen)] == ['Reused 1 files']
	assert_right(job, expected, osa)


@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
def test_an_unchanged_folder_moved_into_a_new_folder_is_linked(job, renames, monkeypatch, osa):
	# FAILS: a copy is another inode on the base. big/a (300 KiB), big/sub/b, big/empty (0 bytes), big/x with user.x, big/l -> a: the
	# four files linked, n/big/l a symlink, as today; each linked file of n has its row (the walk makes one only on copy_or_link()'s True),
	# and the newest change list holds the create of n/ and the delete of big (spec 8: a link's history is the events', as a copy's)
	harness.write_tree(job.monitor, {'probe': 'p'})
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(at(job, 'probe'))
	os.remove(at(job, 'probe'))
	files = {'big/a': os.urandom(300 * KiB), 'big/sub/b': os.urandom(5000), 'big/empty': b'', 'big/x': os.urandom(5000)}
	for rel, data in files.items():
		put(job.monitor, rel, data)
	os.setxattr(at(job, 'big/x'), 'user.x', b'1')
	os.symlink('a', at(job, 'big/l'))
	expected = first_version(job, {})
	mv(job, 'big', 'n/big')
	seen = compares(monkeypatch)
	assert batch(job, expected, into_new('big', 'n'), only_sync_attributes=osa)
	for rel in files:
		assert one_inode(job, rel, 'n/' + rel), rel
	assert os.path.islink(os.path.join(committed_versions(job)[-1], 'n/big/l'))
	# the batch's compares share one pair of buffers, two distinct bytearrays of COMPARE_BLOCK_BYTES (carried from Task 3's review)
	assert len(seen.calls) == 4 and len({(id(a), id(b)) for a, b in seen.blocks}) == 1
	a, b = seen.blocks[0]
	assert a is not b and isinstance(a, bytearray) and isinstance(b, bytearray) and len(a) == len(b) == rv.COMPARE_BLOCK_BYTES
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert all(manifest.lookup('n/' + rel) is not None for rel in files)
	finally:
		manifest.close()
	listed = rv.list_versions(job.job_vault)[-1].change_list
	assert rv.path_changes(listed, at(job, 'n'), folder=True).row.event == 'create'
	assert rv.path_changes(listed, at(job, 'big'), folder=True).row.event == 'delete'
	assert_right(job, expected, osa)


def test_a_file_copied_into_an_existing_folder_and_removed_is_linked_and_listed(job, renames, monkeypatch):
	# FAILS: a copy is another inode on the base. n/ in the first version; cp -p f.bin n/f.bin; rm f.bin: the events are the create of the
	# file n/f.bin, an entry of its own under a tracked folder (copy_path()'s file branch, not a walk), and the delete of f.bin. The link is
	# applied only when copy_or_link() answers True and finish_copies() returns its rel out of queued (applied_fixes()): the manifest's row
	# and the change list's create of n/f.bin say it was
	expected = first_version(job, {'f.bin': os.urandom(5000), 'n': None})
	shutil.copy2(at(job, 'f.bin'), at(job, 'n/f.bin'))
	os.remove(at(job, 'f.bin'))
	assert batch(job, expected, [(False, 'create', 'n/f.bin', None), (False, 'delete', 'f.bin', None)])
	assert one_inode(job, 'f.bin', 'n/f.bin')
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.lookup('n/f.bin') is not None
	finally:
		manifest.close()
	assert rv.path_changes(rv.list_versions(job.job_vault)[-1].change_list, at(job, 'n/f.bin')).row.event == 'create'
	assert_right(job, expected)


@pytest.mark.parametrize('shape', ['P/big:P/new/big', 'P/big:P/a/b/big', 'P/big:Q/n/big'])
def test_a_folder_moved_below_the_top_is_linked(job, shape):
	# FAILS: a copy is another inode on the base. cd P; mkdir new; mv big new/ | mkdir -p P/a/b; mv P/big P/a/b/ | mkdir Q/n; mv P/big Q/n/:
	# every file linked to its own old copy
	old, new = shape.split(':')
	expected = first_version(job, {'P/big/a': os.urandom(5000), 'P/big/sub/b': os.urandom(5000), 'Q/q': b'q'})
	mv(job, old, new)
	created = new.split('/')[0] + '/' + new.split('/')[1]          # the folder the batch made: P/new, P/a, Q/n
	assert batch(job, expected, into_new(old, created))
	for rel in ('a', 'sub/b'):
		assert one_inode(job, f'{old}/{rel}', f'{new}/{rel}'), rel
	assert_right(job, expected)


def test_a_move_made_while_down_that_kept_its_name_is_linked(job):
	# FAILS: a copy is another inode on the base. mkdir n; mv big n/ with no events: the start's full comparison lists the per-row deletes
	# of big and the creates of n
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	tree = snapshot_tree(job.monitor)
	run_backup(job, **BATCH, only_sync_attributes=False)
	expected[1] = tree
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


@pytest.mark.parametrize('renamed', [('big', 'large'), ('f', 'g')], ids=['folder', 'file'])
def test_a_rename_made_while_down_is_linked(job, renamed):
	# FAILS: a copy is another inode. mv big large, or mv f g, with no events: the start's full comparison lists its delete and its create, and as
	# the batch's one deleted entry it is looked for under the new name
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000), 'f': os.urandom(5000)})
	mv(job, *renamed)
	expected[1] = snapshot_tree(job.monitor)
	run_backup(job, **BATCH, only_sync_attributes=False)
	for old, new in {'big': [('big/a', 'large/a'), ('big/sub/b', 'large/sub/b')], 'f': [('f', 'g')]}[renamed[0]]:
		assert one_inode(job, old, new), new
	assert_right(job, expected)


@pytest.mark.parametrize('stand_in', ['renamed_and_poked', 'another_file'])
def test_a_file_that_only_looks_like_the_one_deleted_entry_is_copied(job, monkeypatch, stand_in):
	# FAILS: no compare. The one deleted entry is looked for under any name, so what decides is the full compare: a renamed file with other bytes at
	# the same size and mtime (a poke), and a new file of the same size, mode and mtime as the one removed, are each compared once and copied
	expected = first_version(job, {'f': b'f' * 5000, 'n/k': b'k'})
	if stand_in == 'another_file':
		os.remove(at(job, 'f'))
		put(job.monitor, 'n/g', b'g' * 5000)
	else:
		mv(job, 'f', 'n/g')
		poke(at(job, 'n/g'))
	seen = compares(monkeypatch)
	assert batch(job, expected, [(False, 'delete', 'f', None), (False, 'create', 'n/g', None)])
	assert [os.path.relpath(source, job.monitor) for source, _ in seen.calls] == ['n/g']
	assert not one_inode(job, 'f', 'n/g')
	assert_right(job, expected)


def test_a_tree_unpacked_elsewhere_under_its_name_is_linked(job, tmp_path):
	# FAILS: a copy is another inode on the base. tar cpf outside the tree; rm -r big; mkdir r; tar xpf -C r: the times kept (whole
	# seconds, put()'s), so each file is its old copy
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	archive = str(tmp_path / 'big.tar')
	subprocess.run(['tar', 'cpf', archive, '-C', job.monitor, 'big'], check=True)
	shutil.rmtree(at(job, 'big'))
	os.mkdir(at(job, 'r'))
	subprocess.run(['tar', 'xpf', archive, '-C', at(job, 'r')], check=True)
	assert batch(job, expected, into_new('big', 'r'))
	assert one_inode(job, 'big/a', 'r/big/a') and one_inode(job, 'big/sub/b', 'r/big/sub/b')
	assert_right(job, expected)


def test_a_twin_of_the_same_name_size_mtime_and_tail_is_copied(job, monkeypatch):
	# FAILS: the compare is never reached on the base (the compares() spy sees 1 call after). cpp() of the monitored n/big/a (300 KiB, so
	# its last 64 KiB are the old copy's) before the batch is taken: other bytes at the same name, size, mtime and tail: copied, never linked
	expected = first_version(job, {'big/a': os.urandom(300 * KiB), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	cpp(at(job, 'n/big/a'))
	seen = compares(monkeypatch)
	assert batch(job, expected, into_new('big', 'n'))
	assert [source for source, _ in seen.calls].count(at(job, 'n/big/a')) == 1
	assert not one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


def test_a_poke_before_the_compare_is_copied(job, monkeypatch):
	# FAILS: the compares() spy sees 1 call after. poke() of the monitored n/big/a after the events are made (its size and mtime kept): copied
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	events = into_new('big', 'n')
	poke(at(job, 'n/big/a'))
	seen = compares(monkeypatch)
	assert batch(job, expected, events)
	assert [source for source, _ in seen.calls].count(at(job, 'n/big/a')) == 1
	assert not one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


@pytest.mark.parametrize('into', ['not_yet_compared', 'already_compared'])
def test_a_write_during_the_compare(job, monkeypatch, into):
	# FAILS: the read_block() stand-in is never reached on the base. It writes into the monitored n/big/a (3 blocks) after its first block
	# is read. not_yet_compared: into its third block, so the compare tells it apart and it is copied, the copy reading the write (its
	# version is the tree after the batch); already_compared: into its first block, so it is linked to the old bytes (what the compare
	# read through its handle), then a modify batch copies the new ones and that version holds them
	B = rv.COMPARE_BLOCK_BYTES
	expected = first_version(job, {'big/a': os.urandom(3 * B)})
	mv(job, 'big', 'n/big')
	source, real, wrote = at(job, 'n/big/a'), rv.read_block, []
	def reading(f, buffer):
		got = real(f, buffer)
		if path_of(f) == source and not wrote:
			with open(source, 'r+b') as w:
				w.seek(2 * B + 10 if into == 'not_yet_compared' else 10)
				w.write(b'WRITTEN')
			wrote.append(True)
		return got
	monkeypatch.setattr(rv, 'read_block', reading)
	assert batch(job, expected, into_new('big', 'n'))
	assert wrote
	if into == 'not_yet_compared':
		expected[1] = snapshot_tree(job.monitor)
		assert not one_inode(job, 'big/a', 'n/big/a')
	else:
		assert one_inode(job, 'big/a', 'n/big/a')
		monkeypatch.setattr(rv, 'read_block', real)
		assert batch(job, expected, [(False, 'modify', 'n/big/a', None)])
		with open(os.path.join(committed_versions(job)[-1], 'n/big/a'), 'rb') as f:
			assert f.read()[10:17] == b'WRITTEN'
	assert_right(job, expected)


def test_a_file_replaced_after_the_compare_opened_it_is_judged_as_opened(job, monkeypatch):
	# FAILS: the stand-in is never reached on the base. A no_follow_opener() stand-in that, after opening the monitored n/big/a, renames over
	# its path a copy of it (cp -p) made mode 0o600: the compare reads the file it opened, equal, and links it; no version holds those
	# bytes under mode 0o600 (the replacement's event is the next batch's)
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	source, real, replaced = at(job, 'n/big/a'), rv.no_follow_opener, []
	def opener(file, flags):
		fd = real(file, flags)
		if os.readlink(f'/proc/self/fd/{fd}') == source and not replaced:
			folder = os.lstat(os.path.dirname(source))
			shutil.copy2(source, source + '.new')
			os.chmod(source + '.new', 0o600)
			os.replace(source + '.new', source)
			# the folder's times put back, so it is as the batch's snapshot holds it: the replacement's own change is the next batch's
			os.utime(os.path.dirname(source), ns=(folder.st_atime_ns, folder.st_mtime_ns))
			replaced.append(True)
		return fd
	monkeypatch.setattr(rv, 'no_follow_opener', opener)
	assert batch(job, expected, into_new('big', 'n'))
	assert replaced and one_inode(job, 'big/a', 'n/big/a')
	for version in committed_versions(job):
		for rel, view in read_view(job.job_vault, os.path.basename(version)).items():
			assert view.kind != 'f' or view.mode != 0o600, (version, rel)
	assert_right(job, expected)


def test_a_compare_that_raises_is_a_copy(job, monkeypatch):
	# FAILS: no error line on the base. The job's permits a Semaphore(1), so the copies and the compares share one permit; a read_block()
	# stand-in raising ValueError for two files: both copied, one error line and one traceback line in all; the batch's later work (c
	# linked, and z/new, a new file, copied) finishes; one permit there after; committed. The batch runs on a thread joined with a timeout: a compare
	# whose caller held the one permit would wait for it for ever (carried from Task 3's review: the caller holds none)
	sem = threading.Semaphore(1)
	jobs_take(monkeypatch, sem)
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/b': os.urandom(5000), 'big/c': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	put(job.monitor, 'z/new', os.urandom(5000))
	real, raised = rv.read_block, []
	def reading(f, buffer):
		if path_of(f) in (at(job, 'n/big/a'), at(job, 'n/big/b')):
			raised.append(path_of(f))
			raise ValueError('a stand-in')
		return real(f, buffer)
	monkeypatch.setattr(rv, 'read_block', reading)
	seen = lines(monkeypatch)
	result = []
	worker = threading.Thread(target=lambda: result.append(batch(job, expected, into_new('big', 'n') + [(True, 'create', 'z', None)])), daemon=True)
	worker.start()
	worker.join(60)
	if worker.is_alive():
		rv.GREEN_LIGHT.clear()                            # ends the wait, so the test fails here and the run goes on
		worker.join(10)
		rv.GREEN_LIGHT.set()
	assert result == [True]
	errors = [message for message, kwargs in seen if kwargs.get('error')]
	assert len([message for message in errors if message.startswith('Comparing ')]) == 1
	assert len([message for message in errors if 'Traceback' in message and 'ValueError: a stand-in' in message]) == 1
	assert sorted(raised) == [at(job, 'n/big/a'), at(job, 'n/big/b')]
	assert not one_inode(job, 'big/a', 'n/big/a') and not one_inode(job, 'big/b', 'n/big/b') and one_inode(job, 'big/c', 'n/big/c')
	assert sem.acquire(blocking=False) is True and sem.acquire(blocking=False) is False
	sem.release()
	assert_right(job, expected)


def test_a_jobs_copies_and_compares_take_permits_of_the_jobs_own(job, monkeypatch):
	# FAILS on 0.56.7: its copies, a first version's and a later one's, and its compare took theirs from a set of all jobs. The one permit of the job's own is there again after each
	control, taken = rv.JobControl(job.job_name, copies=1), []
	control.start_attempt()
	class Counting(threading.Semaphore):
		def acquire(self, *args, **kwargs):
			got = super().acquire(*args, **kwargs)
			taken.extend([1] * got)
			return got
	control.copy_permits = Counting(1)
	monkeypatch.setattr(rv, 'do_backup', functools.partial(rv.do_backup, job=control))
	compared = compares(monkeypatch)
	expected = first_version(job, {'big/a': os.urandom(5000)})
	assert len(taken) == 1
	mv(job, 'big', 'n/big')
	put(job.monitor, 'z/new', os.urandom(5000))
	assert batch(job, expected, into_new('big', 'n') + [(True, 'create', 'z', None)])
	# the compare's and the new file's
	assert len(taken) == 3
	assert len(compared.calls) == 1 and one_inode(job, 'big/a', 'n/big/a') and control.copy_permits._value == 1
	assert_right(job, expected)


@pytest.mark.parametrize('shape', ['data_at_both_ends', 'hole_written_as_zeros', 'other_bytes_in_the_hole', 'sparse_alike_differing'])
def test_a_sparse_file_is_compared_by_its_data(job, monkeypatch, shape):
	# FAILS: the read_block() stand-in, which counts the bytes read, is never reached on the base. Task 3's shapes, moved into a new folder
	# (the old copy is the vault's, as sparse as the file it copied: a reflink clone or cp --sparse=always): linked, linked, copied, copied;
	# the first reads its data, under four blocks (4 x COMPARE_BLOCK_BYTES) of its 64 MiB. hole_written_as_zeros: the file sparse in the
	# first version, then written with zeros in its hole after the move, its mtime put back, so the old copy is sparse and the file dense
	# (a dense file's copy is dense where cp clones it, as XFS with reflink does, and then the shape pins nothing): both asserted
	holes_or_skip(job.monitor)
	B, MiB = rv.COMPARE_BLOCK_BYTES, 1 << 20
	size = 64 * MiB if shape == 'data_at_both_ends' else 4 * MiB
	ends = [(0, os.urandom(4096)), (size - 4096, os.urandom(4096))]
	head = (0, os.urandom(256 * KiB))
	path = at(job, 'big/a')
	os.makedirs(os.path.dirname(path))
	if shape == 'sparse_alike_differing':
		filled(path, size, [head, (2 * MiB, os.urandom(256 * KiB))])
	else:
		filled(path, size, ends)
	expected = first_version(job, {})
	mv(job, 'big', 'n/big')
	path = at(job, 'n/big/a')
	if shape == 'other_bytes_in_the_hole':
		filled_over(path, [(1 * MiB, os.urandom(4096))])
	elif shape == 'sparse_alike_differing':
		filled_over(path, [(2 * MiB, os.urandom(256 * KiB))])
	elif shape == 'hole_written_as_zeros':
		filled_over(path, [(4096, bytes(size - 8192))])
		kept = os.path.join(committed_versions(job)[-1], 'big/a')
		assert [os.stat(p).st_blocks * 512 < size for p in (path, kept)] == [False, True]      # the file dense, its old copy sparse
	real, read = rv.read_block, []
	def counting(f, buffer):
		got = real(f, buffer)
		read.append(got)
		return got
	monkeypatch.setattr(rv, 'read_block', counting)
	assert batch(job, expected, into_new('big', 'n'))
	assert read and sum(read) > 0
	assert one_inode(job, 'big/a', 'n/big/a') == (shape in ('data_at_both_ends', 'hole_written_as_zeros'))
	if shape == 'data_at_both_ends':
		assert sum(read) < 4 * B
	assert_right(job, expected)


def filled_over(path, pieces) -> None:
	'''Each (offset, bytes) of pieces written into the file at path, its size, atime and mtime put back.'''
	st = os.lstat(path)
	with open(path, 'r+b') as f:
		for offset, data in pieces:
			f.seek(offset)
			f.write(data)
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
	assert os.lstat(path).st_size == st.st_size


def test_a_source_gone_before_the_compare_is_copied_as_today(job, monkeypatch):
	# FAILS: the stand-in is never reached on the base. An old_copy() stand-in that acts only on its first call made while replaying().on
	# (batch_wants() can ask old_copy() first, before the hand-over: acting there would remove the file before the replay's walk, and the test
	# would pass without the copy step's own handling) removes the monitored file and calls the real one: copy_path()'s lstat
	# has seen the file, the open for the compare does not, so nothing is compared and the file goes to the copy, which finds no
	# source: today's line, no row, no link
	expected = first_version(job, {'big/a': os.urandom(5000)})          # one file: no other of the folder is linked
	mv(job, 'big', 'n/big')
	state, real, removed = replaying(monkeypatch), rv.old_copy, []
	def old_copy(names, rel, st, version_path, *args, **kwargs):
		if state.on and not removed:
			os.remove(at(job, rel))
			removed.append(rel)
		return real(names, rel, st, version_path, *args, **kwargs)
	monkeypatch.setattr(rv, 'old_copy', old_copy)
	seen, made, compared = lines(monkeypatch), linking(monkeypatch), compares(monkeypatch)
	assert batch(job, expected, into_new('big', 'n'))
	assert removed
	gone = at(job, removed[0])
	assert compared.calls == []                                         # there was nothing to open for it
	assert [message for message, _ in seen if message.startswith(f'Not copying {gone} to ') and message.endswith(': source no longer exists')]
	assert not [message for message, _ in seen if message.startswith('Comparing')] and made == []
	expected[1] = snapshot_tree(job.monitor)
	assert_right(job, expected)


def test_a_moved_file_is_compared_through_real_folders_alone(job, monkeypatch):
	# FAILS where the compare opens its path: a link stands in its folder's place from the batch's look at the file until the compare ended, and leads to a file with the old bytes, so the version got those
	expected = first_version(job, {'big/a': b'o' * 5000, 'keep': 'k'})
	mv(job, 'big', 'n/big')
	shutil.copytree(at(job, 'n/big'), job.monitor + '.other')
	poke(at(job, 'n/big/a'))
	state, folder, aside, real = replaying(monkeypatch), at(job, 'n/big'), job.monitor + '.aside', rv.old_copy
	above = os.lstat(at(job, 'n'))
	def old_copy(*args, **kwargs):
		found = real(*args, **kwargs)
		if state.on and found and not os.path.lexists(aside):
			os.rename(folder, aside)
			os.symlink(job.monitor + '.other', folder)
		return found
	def back_first(name):
		called = getattr(rv.TreeWriter, name)
		def wrapper(*args, **kwargs):
			if os.path.islink(folder):
				os.unlink(folder)
				os.rename(aside, folder)
				os.utime(at(job, 'n'), ns=(above.st_atime_ns, above.st_mtime_ns))
			return called(*args, **kwargs)
		monkeypatch.setattr(rv.TreeWriter, name, wrapper)
	monkeypatch.setattr(rv, 'old_copy', old_copy)
	back_first('copy')
	back_first('link_kept')
	assert batch(job, expected, into_new('big', 'n'))
	assert not one_inode(job, 'big/a', 'n/big/a') and not os.path.lexists(aside)
	assert_right(job, expected)


@pytest.mark.parametrize('field', ['mode', 'mtime', 'xattr', pytest.param('owner', marks=needs_root), pytest.param('group', marks=needs_root)])
def test_metadata_that_differs_is_copied(job, field):
	# pin: a file whose mode (chmod), mtime (touch), extended attribute (setfattr user.x), owner (chown 1234) or group (chgrp 1235) changed
	# with the move is no copy of its old one: copied, as on the base. The owner and group cases need root (the VM gate)
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	path = at(job, 'n/big/a')
	if field == 'mode':
		os.chmod(path, 0o600)
	elif field == 'mtime':
		os.utime(path, ns=(SAME_MTIME_NS, SAME_MTIME_NS + 5 * 10**9))
	elif field == 'xattr':
		from tests.test_moves_then_changes import user_xattrs_or_skip
		user_xattrs_or_skip(path)
		os.setxattr(path, 'user.x', b'1')
	elif field == 'owner':
		os.chown(path, 1234, -1)
	else:
		os.chown(path, -1, 1235)
	assert batch(job, expected, into_new('big', 'n'))
	assert not one_inode(job, 'big/a', 'n/big/a')
	assert_right(job, expected)


def test_two_new_files_and_one_old_file_link_one(job, monkeypatch):
	# FAILS: the first is a copy on the base. rm -r big (big/a); n1/big/a and n2/big/a its cp -p: exactly one is one inode with the old big/a
	# and the other a copy of its own (which is first is the replay's order); the second is copied with no compare, as alone() then answers
	# False: one compare
	expected = first_version(job, {'big/a': os.urandom(5000)})
	for n in ('n1', 'n2'):
		os.makedirs(at(job, f'{n}/big'))
		shutil.copy2(at(job, 'big/a'), at(job, f'{n}/big/a'))
	shutil.rmtree(at(job, 'big'))
	seen = compares(monkeypatch)
	assert batch(job, expected, [(True, 'delete', 'big', None), (True, 'create', 'n1', None), (True, 'create', 'n2', None)])
	assert [one_inode(job, 'big/a', 'n1/big/a'), one_inode(job, 'big/a', 'n2/big/a')].count(True) == 1
	assert len(seen.calls) == 1
	assert_right(job, expected)


def test_an_old_copy_the_tree_still_holds_is_copied_with_no_compare(job, renames, monkeypatch):
	# FAILS: old_copy() is never asked during the replay on the base. alone() is the guard of a candidate the version being written still
	# holds (carried from Task 2's review; spec 1, item 1: "were it looked at, alone() would answer no"). mv D E, a move the replay renames,
	# whose record keeps D/f.bin in the version before by a hard link of the tree's E/f.bin; then E/n/f.bin, a cp -p of it, made in a new
	# folder under the move's target, so it replays after the move on one rename too; a released_names() stand-in names f.bin as the
	# deleted D/f.bin's (the real one gives no name at or above a move's source): old_copy() finds the version before's D/f.bin, alone()
	# answers no, and E/n/f.bin is copied with no compare, no two paths of a version on one inode. The batch deletes x too, as names are
	# made only for a batch that deletes
	expected = first_version(job, {'D/f.bin': os.urandom(5000), 'x': b'x'})
	os.remove(at(job, 'x'))
	os.rename(at(job, 'D'), at(job, 'E'))
	os.mkdir(at(job, 'E/n'))
	shutil.copy2(at(job, 'E/f.bin'), at(job, 'E/n/f.bin'))
	monkeypatch.setattr(rv, 'released_names', lambda *args: {'f.bin': 'D/f.bin'})
	state, real, found = replaying(monkeypatch), rv.old_copy, []
	def old_copy(names, rel, st, version_path, unit=1, listings=None, looked=None):
		answer = real(names, rel, st, version_path, unit)
		if state.on:
			found.append((rel, answer))
		return answer
	monkeypatch.setattr(rv, 'old_copy', old_copy)
	seen = compares(monkeypatch)
	assert batch(job, expected, [(False, 'delete', 'x', None), (True, 'move', 'E', 'D'), (True, 'create', 'E/n', None)])
	assert found == [('E/n/f.bin', 'D/f.bin')]
	assert seen.calls == [] and not one_inode(job, 'D/f.bin', 'E/n/f.bin') and one_inode(job, 'D/f.bin', 'E/f.bin')
	assert_right(job, expected)


@pytest.mark.parametrize('case', ['renamed_move', 'two_deletes_one_name', 'out_of_a_folder_it_deletes', 'delete_behind_a_move',
	'unpacked_at_its_own_place'])
def test_what_the_names_do_not_reach_is_copied(job, monkeypatch, case):
	# pin: spec 7's items 2 to 6, copied as on the base, with no compare: mkdir n; mv big n/other; rm o | x/src and y/src deleted, n/src one's
	# bytes | mkdir n; mv a/b/big n/; rm -r a | mv d/g y; mkdir n; mv d n/d | rm -rf d; tar x at d (the delete and the create of one path
	# collapse into the create)
	five = os.urandom(5000)
	if case == 'renamed_move':
		expected = first_version(job, {'big/a': five, 'o': b'o'})
		mv(job, 'big', 'n/other')
		os.remove(at(job, 'o'))
		events, pairs = into_new('big', 'n') + [(False, 'delete', 'o', None)], [('big/a', 'n/other/a')]
	elif case == 'two_deletes_one_name':
		expected = first_version(job, {'x/src': five, 'y/src': os.urandom(5000)})
		os.mkdir(at(job, 'n'))
		shutil.copy2(at(job, 'x/src'), at(job, 'n/src'))
		os.remove(at(job, 'x/src'))
		os.remove(at(job, 'y/src'))
		events, pairs = [(False, 'delete', 'x/src', None), (False, 'delete', 'y/src', None), (True, 'create', 'n', None)], [('x/src', 'n/src')]
	elif case == 'out_of_a_folder_it_deletes':
		expected = first_version(job, {'a/b/big/f': five, 'a/g': b'g'})
		mv(job, 'a/b/big', 'n/big')
		shutil.rmtree(at(job, 'a'))
		events, pairs = [(True, 'delete', 'a/b/big', None), (True, 'create', 'n', None), (True, 'delete', 'a', None)], [('a/b/big/f', 'n/big/f')]
	elif case == 'delete_behind_a_move':
		expected = first_version(job, {'d/g': os.urandom(5000), 'd/h': five})
		mv(job, 'd/g', 'y')
		mv(job, 'd', 'n/d')
		events, pairs = [(False, 'move', 'y', 'd/g'), (True, 'create', 'n', None), (True, 'delete', 'd', None)], [('d/h', 'n/d/h')]
	else:
		expected = first_version(job, {'d/f': five})
		shutil.copy2(at(job, 'd/f'), str(job.root) + '/saved')
		shutil.rmtree(at(job, 'd'))
		os.mkdir(at(job, 'd'))
		shutil.copy2(str(job.root) + '/saved', at(job, 'd/f'))
		events, pairs = [(True, 'delete', 'd', None), (True, 'create', 'd', None)], [('d/f', 'd/f')]
	seen = compares(monkeypatch)
	assert batch(job, expected, events)
	assert seen.calls == []
	for old, new in pairs:
		assert not one_inode(job, old, new), new
	assert_right(job, expected)


@pytest.mark.parametrize('case', ['saved_copy_put_back', 'part_of_a_left_folder_moved_back'])
def test_a_true_stand_in_below_a_deleted_entry_of_its_name_is_linked(job, case):
	# FAILS: a copy is another inode on the base. rm other; mkdir n; cp -a <saved> n/other | mv P/X /out/X; mkdir -p Q/X; mv /out/X/sub Q/X/:
	# a file whose path holds a deleted entry's name, the same as the file at its place below that entry, is a true stand-in (spec 1), linked
	out = str(job.root) + '/out'
	os.mkdir(out)
	if case == 'saved_copy_put_back':
		expected = first_version(job, {'other': os.urandom(5000)})
		shutil.copy2(at(job, 'other'), out + '/other')
		os.remove(at(job, 'other'))
		os.mkdir(at(job, 'n'))
		shutil.copy2(out + '/other', at(job, 'n/other'))
		events, old, new = [(False, 'delete', 'other', None), (True, 'create', 'n', None)], 'other', 'n/other'
	else:
		expected = first_version(job, {'P/X/sub/f': os.urandom(5000), 'P/X/g': os.urandom(5000)})
		os.rename(at(job, 'P/X'), out + '/X')
		os.makedirs(at(job, 'Q/X'))
		os.rename(out + '/X/sub', at(job, 'Q/X/sub'))
		events, old, new = [(True, 'delete', 'P/X', None), (True, 'create', 'Q', None)], 'P/X/sub/f', 'Q/X/sub/f'
	assert batch(job, expected, events)
	assert one_inode(job, old, new)
	assert_right(job, expected)


def refused_links(job, monkeypatch, code) -> int:
	'''
	A moved folder of three files, each link to a copy name refused with code (an os.link stand-in): all three copied, the vault right. The
	count of compares the batch made.
	'''
	expected = first_version(job, {f'big/{name}': os.urandom(5000) for name in 'abc'})
	mv(job, 'big', 'n/big')
	seen, made = compares(monkeypatch), linking(monkeypatch, code)
	assert batch(job, expected, into_new('big', 'n'))
	assert made                                           # the stand-in was reached
	assert not any(one_inode(job, f'big/{name}', f'n/big/{name}') for name in 'abc')
	assert_right(job, expected)
	return len(seen.calls)


@pytest.mark.parametrize('code', [errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS])
def test_a_vault_that_refuses_links_copies_the_rest_without_a_compare(job, monkeypatch, code):
	# FAILS: the compares() spy sees 0 calls on the base. After a refusal that holds for the whole filesystem the rest of the batch copies
	# with no compare: 1 compare in all
	assert refused_links(job, monkeypatch, code) == 1


@pytest.mark.parametrize('code', [errno.EXDEV, errno.EMLINK])
def test_a_link_refused_file_by_file_leaves_each_file_its_compare(job, monkeypatch, code):
	# FAILS: the compares() spy sees 0 calls on the base. EXDEV (a pool's disks) and EMLINK (one file's limit) refuse one file's link and
	# leave links_refused False, so the stand-in, which refuses every link, refuses each file in turn: each is compared, then copied, 3 compares
	assert refused_links(job, monkeypatch, code) == 3


def test_a_pool_disk_gone_during_a_compare_fails_before_the_link(job, fake_pool, monkeypatch):
	# FAILS: no PoolNotReady on the base, where the compare is never reached. The vault on a pool of two disks; ONE file moved, so its
	# compare is the last before the batch's waits (with a folder of files, the walk's poll before the next entry would find the drop and
	# the test would pass without the copy step's own poll, step 7); a same_file() stand-in calls the real one, then drops a disk: the poll
	# after the compare fails the attempt before the link or a copy is made
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	expected = first_version(job, {'f.bin': os.urandom(5000)})
	before = os.lstat(os.path.join(committed_versions(job)[-1], 'f.bin')).st_nlink
	mv(job, 'f.bin', 'n/f.bin')
	real, dropped = rv.same_file, []
	def comparing(source, kept, blocks, unit=1, **more):
		answer = real(source, kept, blocks, unit, **more)
		fake_pool.drop(b)
		dropped.append(kept)
		return answer
	monkeypatch.setattr(rv, 'same_file', comparing)
	made = linking(monkeypatch)
	with pytest.raises(rv.PoolNotReady):
		attempt_events(job, into_new('f.bin', 'n', is_dir=False), **BATCH)
	assert dropped and made == []
	assert copy_names(job.job_vault) == []
	assert os.lstat(dropped[0]).st_nlink == before


def link_kept_wrapped(monkeypatch, before=None, after=None) -> SimpleNamespace:
	'''TreeWriter.link_kept wrapped: .inside while the real one runs, .calls counted; before(writer) and after(writer, answer) run around it.'''
	state, real = SimpleNamespace(inside=False, calls=0), rv.TreeWriter.link_kept
	def wrapper(self, *args, **kwargs):
		state.calls += 1
		if before is not None:
			before(self)
		state.inside = True
		try:
			answer = real(self, *args, **kwargs)
		finally:
			state.inside = False
		if after is not None:
			after(self, answer)
		return answer
	monkeypatch.setattr(rv.TreeWriter, 'link_kept', wrapper)
	return state


def test_a_failed_record_at_the_link_fails_the_attempt(job, renames, monkeypatch):
	# FAILS: link_kept() is never reached on the base. A TreeWriter.record stand-in raises JobFailure for the link's rel the first time it is
	# called inside link_kept(): the attempt fails, with no link and no copy for the file. A link_kept() that swallowed the JobFailure and
	# returned False would reach copy(), whose own record is not inside, so the attempt would commit and the test would fail. Stand-ins
	# off, the next attempt rolls the batch forward
	expected = first_version(job, {'f.bin': os.urandom(5000)})
	mv(job, 'f.bin', 'n/f.bin')
	state, raised = link_kept_wrapped(monkeypatch), []
	real = rv.TreeWriter.record
	def record(self, rel, *args, **kwargs):
		if state.inside and rel == 'n/f.bin' and not raised:
			raised.append(rel)
			raise rv.JobFailure('the record stood in for fails')
		return real(self, rel, *args, **kwargs)
	with monkeypatch.context() as failing:
		failing.setattr(rv.TreeWriter, 'record', record)
		made = linking(failing)
		with pytest.raises(rv.JobFailure, match='stood in for'):
			attempt_events(job, into_new('f.bin', 'n', is_dir=False), **BATCH)
	assert raised == ['n/f.bin'] and state.calls == 1 and made == []
	# V1--: the attempt's tree, in the attempt's folder (the first version is V0--, the version before)
	tree = [folder for folder in os.listdir(job.job_vault) if folder.startswith('V1--')]
	assert len(tree) == 1 and not os.path.lexists(os.path.join(job.job_vault, tree[0], 'n/f.bin')) and copy_names(job.job_vault) == []
	run_backup(job, **BATCH, only_sync_attributes=False)
	expected[1] = snapshot_tree(job.monitor)
	assert_right(job, expected)


def test_a_failed_flush_at_the_link_fails_the_attempt(job, monkeypatch):
	# FAILS: link_kept() is never reached on the base. On two renames (pooled) pre_record() records and flushes every create and modify of
	# the batch before the replay, so the link's own record, inline, finds the entry recorded and leaves no flush pending: the wrapper sets
	# needs_flush before the real call (what an inline record leaves pending on two renames), so the flush runs inside link_kept(). n/f.bin
	# is in the first version with other bytes; the batch deletes f.bin and overwrites n/f.bin with a cp -p of it (a modify). An
	# rv.flush_or_fail stand-in raises JobFailure the first time it is called inside link_kept(). flush() clears needs_flush before it
	# raises, so a link_kept() that swallowed the JobFailure would reach copy() with nothing left to flush: the copy is queued and the
	# attempt commits, and the test fails. Stand-ins off, the next attempt rolls the batch forward
	real_hand_over = rv.hand_over
	monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: real_hand_over(*args[:4], True, *args[5:], **kwargs))
	other = os.urandom(5000)
	expected = first_version(job, {'f.bin': os.urandom(5000), 'n/f.bin': other})
	shutil.copy2(at(job, 'f.bin'), at(job, 'n/f.bin'))
	os.remove(at(job, 'f.bin'))
	def needing(writer):
		writer.needs_flush = True
	state, raised = link_kept_wrapped(monkeypatch, before=needing), []
	real = rv.flush_or_fail
	def flush_or_fail(*args, **kwargs):
		if state.inside and not raised:
			raised.append(True)
			raise rv.JobFailure('the flush stood in for fails')
		return real(*args, **kwargs)
	with monkeypatch.context() as failing:
		failing.setattr(rv, 'flush_or_fail', flush_or_fail)
		with pytest.raises(rv.JobFailure, match='stood in for'):
			attempt_events(job, [(False, 'delete', 'f.bin', None), (False, 'modify', 'n/f.bin', None)], **BATCH)
	assert raised == [True] and state.calls == 1
	# V1--: the attempt's tree, in the attempt's folder (the first version is V0--, the version before)
	tree = [folder for folder in os.listdir(job.job_vault) if folder.startswith('V1--')]
	with open(os.path.join(job.job_vault, tree[0], 'n/f.bin'), 'rb') as f:
		assert f.read() == other                          # neither linked nor copied
	assert copy_names(job.job_vault) == []
	run_backup(job, **BATCH, only_sync_attributes=False)
	expected[1] = snapshot_tree(job.monitor)
	assert_right(job, expected)


@pytest.mark.parametrize('error', ['oserror', 'version_look_error'])
def test_a_copy_that_fails_after_the_looks_fails_the_attempt(job, monkeypatch, error):
	# FAILS: on d465a00 (Task 4 as first built; the base before Task 4 copies outside any try and passes), whose copy_or_link() made the
	# copy inside the try of its looks: the copy's own error was caught there and the copy made again, with no line, and the attempt
	# committed. n/big/fresh, a file made in the moved folder, whose path holds the deleted name
	# big and which has no old copy: a TreeWriter.copy stand-in raises error the first time it is asked for it (an OSError, EIO, as a look
	# or a folder of the copy can; or a VersionLookError, a JobFailure): the attempt fails with it, as any other copy's failure fails it,
	# the copy asked once, no copy name left. Stand-ins off, the next attempt rolls the batch forward
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	put(job.monitor, 'n/big/fresh', os.urandom(5000))
	eio = OSError(errno.EIO, os.strerror(errno.EIO))
	failure = eio if error == 'oserror' else rv.VersionLookError(os.path.join(job.job_vault, 'n/big'), eio)
	asked, real = [], rv.TreeWriter.copy
	def copy(self, source, rel, *args, **kwargs):
		if rel == 'n/big/fresh':
			asked.append(rel)
			if len(asked) == 1:
				raise failure
		return real(self, source, rel, *args, **kwargs)
	with monkeypatch.context() as failing:
		failing.setattr(rv.TreeWriter, 'copy', copy)
		with pytest.raises(type(failure)) as caught:
			attempt_events(job, into_new('big', 'n'), **BATCH)
	assert caught.value is failure and asked == ['n/big/fresh'] and copy_names(job.job_vault) == []
	run_backup(job, **BATCH, only_sync_attributes=False)
	expected[1] = snapshot_tree(job.monitor)
	assert_right(job, expected)


def test_an_old_place_with_no_file_is_copied(job, monkeypatch):
	# pin: the old place holds no file the copy step can link, copied as on the base: a user's symlink big deleted, where the new
	# path's name big then leads to no real folder in the version before
	put(job.monitor, 't/a', os.urandom(5000))
	os.symlink('t', at(job, 'big'))                       # a user's link, which the first version holds as a link
	expected = first_version(job, {})
	os.remove(at(job, 'big'))
	os.makedirs(at(job, 'n/big'))
	shutil.copy2(at(job, 't/a'), at(job, 'n/big/a'))
	seen = compares(monkeypatch)
	assert batch(job, expected, [(False, 'delete', 'big', None), (True, 'create', 'n', None)])
	assert seen.calls == [] and not one_inode(job, 't/a', 'n/big/a')
	assert_right(job, expected)


def test_a_move_into_a_new_folder_past_the_path_limit_is_left_out_and_not_linked(job, monkeypatch, capsys):
	# pin: a link goes through the length rule as the copy it replaces. rm -r big; mkdir <deep>/n; big's files under <deep>/n/big, where a's path below the monitored folder is one of 3,527 bytes: left out with its NOT BACKED
	# UP line, no row for it, no link to a copy name, the batch commits
	from tests.test_long_paths import LEFT_OUT, long_folder, not_backed_up
	name = 'a' * 94
	expected = first_version(job, {f'big/{name}': os.urandom(5000)})
	deep = long_folder(job)                               # 3,426 bytes, n/big/ and the name 100 more, with the slash between
	os.makedirs(os.path.join(deep, 'n'))
	os.rename(at(job, 'big'), os.path.join(deep, 'n/big'))
	made = linking(monkeypatch)
	capsys.readouterr()
	top = os.path.relpath(deep, job.monitor).split('/')[0]
	assert attempt_events(job, into_new('big', top), **BATCH)
	moved = os.path.join(deep, 'n/big', name)
	assert len(os.path.relpath(moved, job.monitor)) == 3527 and not_backed_up(capsys) == {moved: [LEFT_OUT]}
	assert made == []
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.lookup(os.path.relpath(moved, job.monitor)) is None
	finally:
		manifest.close()
	assert os.listdir(os.path.join(committed_versions(job)[-1], os.path.relpath(os.path.join(deep, 'n/big'), job.monitor))) == []


def test_a_stop_during_the_compare_links_nothing(job, monkeypatch):
	# FAILS: the read_block() stand-in is never reached on the base, where attempt_events() commits. It clears GREEN_LIGHT during the
	# compare: the attempt ends as a stop does (False), with no link, no copy queued after the stop (a spy on TreeWriter.copy: without step
	# 8 the stopped compare's None reaches writer.copy(), whose cp stop_copies() then kills, and no other check here tells) and no copy name
	# in the tree; GREEN_LIGHT set again, the next attempt rolls it forward and commits
	expected = first_version(job, {'big/a': os.urandom(3 * rv.COMPARE_BLOCK_BYTES)})
	mv(job, 'big', 'n/big')
	real, stopped = rv.read_block, []
	def reading(f, buffer):
		got = real(f, buffer)
		if not stopped:
			rv.GREEN_LIGHT.clear()
			stopped.append(True)
		return got
	monkeypatch.setattr(rv, 'read_block', reading)
	made, copied, real_copy = linking(monkeypatch), [], rv.TreeWriter.copy
	def copy(self, source, rel, *args, **kwargs):
		if stopped:
			copied.append(rel)
		return real_copy(self, source, rel, *args, **kwargs)
	with monkeypatch.context() as spying:
		spying.setattr(rv.TreeWriter, 'copy', copy)
		try:
			assert attempt_events(job, into_new('big', 'n'), **BATCH) is False
		finally:
			rv.GREEN_LIGHT.set()
	assert stopped and made == [] and copied == [] and copy_names(job.job_vault) == []
	monkeypatch.setattr(rv, 'read_block', real)
	run_backup(job, **BATCH, only_sync_attributes=False)
	expected[1] = snapshot_tree(job.monitor)
	assert_right(job, expected)


def test_a_failed_look_at_the_version_before_is_a_copy(job, monkeypatch):
	# FAILS: the stand-in is never reached on the base. EIO from an os.lstat stand-in on the old path, for old_copy()'s look alone
	# (old_place(), its caller's frame), armed by a wrapper of the hand-over and off once do_reverb_backup() returns, so the ground-truth plugin's reads of
	# that version around do_backup() never meet it: copied, committed
	import sys
	expected = first_version(job, {'f.bin': os.urandom(5000)})
	old = os.path.join(committed_versions(job)[-1], 'f.bin')
	mv(job, 'f.bin', 'n/f.bin')
	armed, failed, real_lstat = [], [], os.lstat
	def lstat(path, *args, **kwargs):
		if armed and path == old and sys._getframe(1).f_code.co_name == 'old_place':
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	real_hand_over, real_replay = rv.hand_over, rv.do_reverb_backup
	def hand_over(*args, **kwargs):
		armed.append(True)
		return real_hand_over(*args, **kwargs)
	def replay(*args, **kwargs):
		try:
			return real_replay(*args, **kwargs)
		finally:
			armed.clear()
	monkeypatch.setattr(rv, 'hand_over', hand_over)
	monkeypatch.setattr(rv, 'do_reverb_backup', replay)
	assert batch(job, expected, into_new('f.bin', 'n', is_dir=False))
	assert len(failed) == 1
	assert not one_inode(job, 'f.bin', 'n/f.bin')
	assert_right(job, expected)


def test_the_verification_links_too(job, monkeypatch):
	# FAILS: a copy is another inode on the base. An iter_tree_entries() stand-in, armed by replaying().on and one-shot, leaves n/big/a out of
	# the first listing made while replaying whose root is n's: that is the replay's walk of n, which a walk of n made before
	# the hand-over cannot take away; the verification, which lists n after it, finds the file missing and links it
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	state, real, left, dropped = replaying(monkeypatch), rv.iter_tree_entries, [], []
	def kept(entry):
		if entry[0] == at(job, 'n/big/a'):
			dropped.append(entry[0])
			return False
		return True
	def walking(path, *args, **kwargs):
		if state.on and not left and path.rstrip('/') == at(job, 'n'):
			left.append(path)
			return (entry for entry in real(path, *args, **kwargs) if kept(entry))
		return real(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'iter_tree_entries', walking)
	seen = compares(monkeypatch)
	assert batch(job, expected, into_new('big', 'n'))
	assert left and dropped == [at(job, 'n/big/a')]       # the replay's walk did not meet it, so the link below is the verification's
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert [source for source, _ in seen.calls].count(at(job, 'n/big/a')) == 1      # once: the replay's walk never met it
	assert_right(job, expected)


def test_a_batch_that_only_deletes_links_what_the_verification_copies(job, monkeypatch):
	# FAILS: a copy is another inode on a do_backup() that builds the names only for a batch that also creates or modifies.
	# mv D x; mkdir D; mv x D/D, as a real watcher sends it: D's delete alone (tests/test_moves_into_new_folders.py's
	# test_a_move_into_its_own_old_place_alone_in_its_batch_is_linked). The replay deletes D, the verification copies the new D
	# it finds in the tree, and each file below D/D is linked by the name D (D/D/a's second part; its first gives the file's own
	# path) to its own old copy
	expected = first_version(job, {'D/a': os.urandom(5000), 'D/sub/b': os.urandom(5000)})
	mv(job, 'D', 'x')
	os.mkdir(at(job, 'D'))
	mv(job, 'x', 'D/D')
	seen = compares(monkeypatch)
	assert batch(job, expected, [(True, 'delete', 'D', None)])
	assert one_inode(job, 'D/a', 'D/D/a') and one_inode(job, 'D/sub/b', 'D/D/sub/b')
	assert sorted(source for source, _ in seen.calls) == [at(job, 'D/D/a'), at(job, 'D/D/sub/b')]
	assert_right(job, expected)


def test_a_roll_forward_links_what_the_cut_batch_moved(job, monkeypatch):
	# FAILS where a roll-forward has no names: n's files copied whole. Cut as in test_a_roll_forward_wants_no_copy_of_what_was_moved: each compared once, and linked
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	seen = compares(monkeypatch)
	cut_then_rolled_forward(job, expected, into_new('big', 'n'))
	assert len(seen.calls) == 2
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


@pytest.mark.parametrize('case', ['deletes_alone', 'deletes_and_a_new_file'])
def test_a_roll_forward_asks_for_the_deleted_files_only_where_the_batch_can_copy(job, monkeypatch, case):
	# FAILS where a batch of deletes keeps two keys a deleted file: a removed folder can hold a million. The folders that stay come as 'attrib' entries, as their times changed
	expected = first_version(job, {'d/a': os.urandom(5000), 'd/b': os.urandom(5000), 'k': 'k'})
	os.remove(at(job, 'd/a'))
	if case == 'deletes_and_a_new_file':
		put(job.monitor, 'new', 'n')
	asked, real = [], rv.deleted_files
	monkeypatch.setattr(rv, 'deleted_files', lambda *args: asked.append(args) or real(*args))
	cut_then_rolled_forward(job, expected, [(False, 'delete', 'd/a', None)])
	assert bool(asked) == (case == 'deletes_and_a_new_file')
	assert_right(job, expected)


def test_a_stop_ends_the_look_at_the_deleted_files_and_at_what_a_batch_wants(job, monkeypatch):
	# FAILS where either walk goes on past a stop: a removed folder of a million files is a look a file that `systemctl stop` would wait for
	first_version(job, {'old/a': os.urandom(5000)})
	entries = OrderedDict([(at(job, 'old/a'), rv.BackupEntryValues('t', 'delete', None))])
	put(job.monitor, 'new', 'n')
	created = OrderedDict([(at(job, 'new'), rv.BackupEntryValues('t', 'create', None))])
	tree = committed_versions(job)[-1]
	assert rv.deleted_files(entries, job.monitor, tree, 1) and wanted(job, created) != (0, 0)
	monkeypatch.setattr(rv, 'GREEN_LIGHT', threading.Event())
	assert rv.deleted_files(entries, job.monitor, tree, 1) == {} and wanted(job, created) == (0, 0)


def test_a_roll_forward_tells_files_of_one_size_and_time_apart_by_their_names(job):
	# FAILS where size and time alone say which file moved, as the parts of a large file unpacked from an archive have the same: one of them is linked, and the others are copied whole. No name of the folder is left here
	expected = first_version(job, {f'old/part{n}': os.urandom(5000) for n in range(4)})
	mv(job, 'old', 'new')
	cut_then_rolled_forward(job, expected, into_new('old', 'new'))
	assert all(one_inode(job, f'old/part{n}', f'new/part{n}') for n in range(4))
	assert_right(job, expected)


def test_a_roll_forward_links_each_of_two_alike_files_of_a_renamed_folder_from_its_own(job, monkeypatch):
	# FAILS where the keys that a roll-forward adds count as deletes' names: the one name that was deleted was then not looked under, both files were taken for one old file and the other was copied whole, which a disk that is full cannot take
	put(job.monitor, 'old/one/f', os.urandom(5000))
	shutil.copytree(at(job, 'old/one'), at(job, 'old/two'))
	expected = first_version(job, {})
	mv(job, 'old', 'new')
	wants = wants_of_the_batches(job, monkeypatch)
	cut_then_rolled_forward(job, expected, into_new('old', 'new'))
	assert one_inode(job, 'old/one/f', 'new/one/f') and one_inode(job, 'old/two/f', 'new/two/f')
	assert wants[-1] == folders_charge(job, 'new')
	assert_right(job, expected)


def test_a_roll_forward_with_no_deleted_name_goes_by_size_and_time_and_the_files_own_names(job):
	# FAILS where the one key of a file deleted stands for the one deleted name: two folders of one name moved give no name, and each part, alike in size and time with the others, is told by its own name alone
	parts = {f'a/old/part{n}': os.urandom(5000) for n in range(2)} | {f'b/old/part{n}': os.urandom(5000) for n in range(2, 4)}
	expected = first_version(job, parts)
	mv(job, 'a/old', 'a/new')
	mv(job, 'b/old', 'b/new')
	cut_then_rolled_forward(job, expected, into_new('a/old', 'a/new') + into_new('b/old', 'b/new'))
	assert all(one_inode(job, rel, rel.replace('/old/', '/new/')) for rel in parts)
	assert_right(job, expected)


def test_a_roll_forward_links_no_file_that_its_tree_still_holds(job, renames, monkeypatch):
	# FAILS where the roll-forward asks the books alone, which know nothing of what the cut batch recorded: a and c are one inode. The batch is cut once its replay made the delete of a, so
	# the scan gives a back to the tree; the roll-forward then leaves that delete out (the name rule, here a stand-in), so the tree keeps a as c comes
	from tests.test_r_scan import Cut
	first_version(job, {'a': os.urandom(5000), 'k': 'k'})
	shutil.copy2(at(job, 'a'), at(job, 'c'))
	os.remove(at(job, 'a'))
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch_context() as cutting:
		cutting.setattr(rv, 'flush_copies', cut)
		with pytest.raises(Cut):
			attempt_events(job, [(False, 'delete', 'a', None), (False, 'create', 'c', None)], **BATCH)
	refused = rv.VaultNames.refused
	monkeypatch.setattr(rv.VaultNames, 'refused', lambda names, rel, held=None, itself=False: 'a stand-in' if held is not None and rel == 'a' else refused(names, rel, held, itself))
	newest = run_backup(job, **BATCH, only_sync_attributes=False)[-1]
	assert os.lstat(os.path.join(newest, 'a')).st_ino != os.lstat(os.path.join(newest, 'c')).st_ino
	assert paths_sharing_an_inode(job.job_vault, os.path.basename(newest)) == []


def test_over_a_lost_database_on_a_pool_a_roll_forward_links_nothing(job, monkeypatch, fake_pool):
	# FAILS where the files that a roll-forward deletes are linked from whatever the database says: there the tree keeps what the cut batch made, so the file that it moved from a to b is still at b as c, its
	# twin, asks for the old copy of a; b cannot be read now and keeps that copy, and c would be one inode with it
	from tests.test_r_scan import Cut
	branches = fake_pool.add(job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	put(job.monitor, 'a', 'x' * 5000)
	put(job.monitor, 'k', 'k')
	run_backup(job)
	os.rename(at(job, 'a'), at(job, 'b'))
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as cutting:
		cutting.setattr(rv, 'flush_copies', cut)
		with pytest.raises(Cut):
			attempt_events(job, [(False, 'move', 'b', 'a')], **BATCH)
	os.truncate(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 0)
	# the pool's disks are asked for the link, which vouches for the cut
	os.symlink(os.readlink(os.path.join(job.job_vault, 'current_version')), os.path.join(branches[0], job.job_name, 'current_version'))
	shutil.copy2(at(job, 'b'), at(job, 'c'))
	os.chmod(at(job, 'b'), 0)
	if os.access(at(job, 'b'), os.R_OK):
		pytest.skip('root reads every file')
	run_backup(job)
	newest = max((name for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)), key=rv.vault_version_number)
	held = {name: os.lstat(os.path.join(job.job_vault, newest, name)).st_ino for name in os.listdir(os.path.join(job.job_vault, newest))}
	assert set(held) == {'b', 'c', 'k'} and len(set(held.values())) == 3, held


def test_a_file_whose_path_holds_no_name_costs_no_look(job, tmp_path, monkeypatch):
	# FAILS: the base's do_backup() never asks rv.released_names(), so its stand-in is not asked (len(asked) == 1). Spec 4 step 2. A
	# batch with two names (big and o deleted, n/ created holding big) and a new file fresh.txt whose path holds neither: fresh.txt is looked at
	# as often as in the same batch whose names are none (rv.released_names() answering {}), in another job (os.lstat stand-in); the first
	# batch's names are not empty, the second's stand-in was asked
	counts = []
	for names in (True, False):
		one = harness.create_job(str(tmp_path / ('names' if names else 'none')))
		first_version(one, {'big/a': os.urandom(5000), 'o': b'o'})
		mv(one, 'big', 'n/big')
		os.remove(at(one, 'o'))
		put(one.monitor, 'fresh.txt', b'fresh')
		fresh, looks, real, asked, real_names = at(one, 'fresh.txt'), [], os.lstat, [], rv.released_names
		def lstat(path, *args, **kwargs):
			if path == fresh:
				looks.append(path)
			return real(path, *args, **kwargs)
		def released(*args):
			asked.append(real_names(*args) if names else {})
			return asked[-1]
		with monkeypatch.context() as patch:
			patch.setattr(os, 'lstat', lstat)
			patch.setattr(rv, 'released_names', released)
			assert attempt_events(one, into_new('big', 'n') + [(False, 'delete', 'o', None), (False, 'create', 'fresh.txt', None)], **BATCH)
		assert len(asked) == 1 and len(asked[0]) == (2 if names else 0)
		counts.append(len(looks))
	assert counts[0] > 0 and counts[0] == counts[1]


@pytest.mark.parametrize('kind', ['a_file_of_a_walk', 'its_own_entry'])
def test_a_source_whose_look_fails_beside_a_delete_is_copied(job, monkeypatch, kind):
	# FAILS with old_copy() asked of a look that failed: the batch fails with AttributeError: 'bool' object has no attribute 'st_mode'
	import sys
	first_version(job, {'big/a': b'1' * 5000, 'k': b'k'})
	if kind == 'a_file_of_a_walk':
		mv(job, 'big', 'n/big')
		events, rel = into_new('big', 'n'), 'n/big/a'
	else:
		os.remove(at(job, 'k'))
		put(job.monitor, 'new', b'new')
		events, rel = [(False, 'delete', 'k', None), (False, 'create', 'new', None)], 'new'
	failed, real = [], os.lstat
	def lstat(path, *args, **kwargs):
		if path == at(job, rel) and sys._getframe(1).f_code.co_name == 'monitored_stat' and sys._getframe(3).f_code.co_name == 'copy_path':
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	assert attempt_events(job, events, **BATCH) and failed
	with open(os.path.join(committed_versions(job)[-1], rel), 'rb') as copy, open(at(job, rel), 'rb') as source:
		assert copy.read() == source.read()


@pytest.mark.parametrize('gone', ['x/gone', 'x/dir'])
def test_one_unrelated_delete_costs_no_look_a_changed_file(job, tmp_path, monkeypatch, gone):
	# FAILS on a draft of 0.56.6: a name alone was looked for at every part of every changed file's path, once in the estimate and once
	# at the copy. A file or a folder deleted alone is looked at once, and the batch's lstats beside it do not grow with its
	# changed files (counted: the ones reverberator.py makes, with the delete less without it, for 2 changed files and for 20)
	import sys
	extra = []
	for files in (2, 20):
		looks = []
		for deleting in (True, False):
			one = harness.create_job(str(tmp_path / f'{files}-{deleting}'))
			tree = [f'a/b/c/f{i}' for i in range(files)]
			first_version(one, {**dict.fromkeys(tree, b'old'), 'x/gone': b'g' * 9, 'x/dir/f': b'd' * 9})
			for rel in tree:
				put(one.monitor, rel, b'changed')
			events = [(False, 'modify', rel, None) for rel in tree]
			if deleting and gone == 'x/gone':
				os.remove(at(one, gone))
				events.append((False, 'delete', gone, None))
			elif deleting:
				shutil.rmtree(at(one, gone))
				events += [(False, 'delete', 'x/dir/f', None), (True, 'delete', gone, None)]
			seen, real = [], os.lstat
			def lstat(path, *args, **kwargs):
				# this job's paths alone: a thread that another test left can look at others meanwhile
				if sys._getframe(1).f_code.co_filename == rv.__file__ and os.fsdecode(path).startswith(one.root + '/'):
					seen.append(path)
				return real(path, *args, **kwargs)
			with monkeypatch.context() as patch:
				patch.setattr(os, 'lstat', lstat)
				assert attempt_events(one, events, **BATCH)
			looks.append(len(seen))
		extra.append(looks[0] - looks[1])
	assert extra[0] == extra[1] > 0, extra


def test_a_file_under_a_folder_of_the_deleted_name_links_its_own_old_copy(job):
	# FAILS on a draft of 0.56.6: n/big/x was compared with big/big/x, alike in size, mode, owner and mtime but not in its bytes, and
	# copied: the part of the path that bears the deleted name goes first, as on 0.56.5
	expected = first_version(job, {'big/x': b'1111', 'big/big/x': b'2222'})
	mv(job, 'big', 'n/big')
	assert batch(job, expected, into_new('big', 'n'))
	assert one_inode(job, 'big/x', 'n/big/x') and one_inode(job, 'big/big/x', 'n/big/big/x')
	assert_right(job, expected)


def test_two_names_of_one_monitored_inode_each_link_their_own_old_copy(job):
	# FAILS: a copy is another inode on the base. Review Focus 1: big/a and big/a2 one inode in the tree, which the vault holds as a copy
	# a name: each new name linked to its own old copy, two inodes in the new version as a copy gives, no two paths of a version on one
	put(job.monitor, 'big/a', os.urandom(5000))
	os.link(at(job, 'big/a'), at(job, 'big/a2'))
	expected = first_version(job, {})
	mv(job, 'big', 'n/big')
	assert batch(job, expected, into_new('big', 'n'))
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/a2', 'n/big/a2')
	assert_right(job, expected)


def test_a_fifo_in_a_moved_folder_is_copied_and_never_opened(job, monkeypatch):
	# FAILS: the folder's files are copies on the base. Review Focus 2: big/p a FIFO in a moved folder, no writer: the batch never blocks on
	# it, commits, the files linked, the FIFO copied as today (no compare of it). Run on a thread joined with a timeout, so a blocking open
	# fails the test and never hangs the run
	put(job.monitor, 'big/a', os.urandom(5000))
	put(job.monitor, 'big/b', os.urandom(5000))
	os.mkfifo(at(job, 'big/p'))
	expected = first_version(job, {})
	mv(job, 'big', 'n/big')
	seen, result = compares(monkeypatch), []
	worker = threading.Thread(target=lambda: result.append(batch(job, expected, into_new('big', 'n'))), daemon=True)
	worker.start()
	worker.join(60)
	if worker.is_alive():
		rv.GREEN_LIGHT.clear()
		worker.join(10)
		rv.GREEN_LIGHT.set()
	assert result == [True]
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/b', 'n/big/b')
	assert sorted(source for source, _ in seen.calls) == [at(job, 'n/big/a'), at(job, 'n/big/b')]
	assert stat.S_ISFIFO(os.lstat(os.path.join(committed_versions(job)[-1], 'n/big/p')).st_mode)
	assert_right(job, expected)


def test_a_moved_folder_whose_names_are_not_utf8_is_linked(job):
	# FAILS: a copy is another inode on the base. Review Focus 4: os.fsdecode(b'big\xff') holding 'new\nline', and the names str keys with
	# surrogate escapes: linked as any other
	big = os.fsdecode(b'big\xff')
	put(job.monitor, f'{big}/new\nline', os.urandom(5000))
	put(job.monitor, f'{big}/' + os.fsdecode(b'x\xfe'), os.urandom(5000))
	expected = first_version(job, {})
	mv(job, big, f'n/{big}')
	assert batch(job, expected, into_new(big, 'n'))
	assert one_inode(job, f'{big}/new\nline', f'n/{big}/new\nline')
	assert one_inode(job, f'{big}/' + os.fsdecode(b'x\xfe'), f'n/{big}/' + os.fsdecode(b'x\xfe'))
	assert_right(job, expected)


@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
def test_a_chmod_of_a_linked_file_in_a_later_batch(job, osa):
	# FAILS: the first batch's link (one_inode) is a copy on the base. Linked, then chmod 0o600 of n/big/a in an attrib batch: under Only
	# Sync Attributes synced onto the shared inode, so the version before's big/a reads 0o600 too, as after a renamed move (the oracle lets
	# it); without, copied, and big/a keeps its mode
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	assert batch(job, expected, into_new('big', 'n'), only_sync_attributes=osa)
	assert one_inode(job, 'big/a', 'n/big/a')
	os.chmod(at(job, 'n/big/a'), 0o600)
	assert batch(job, expected, [(False, 'attrib', 'n/big/a', None)], only_sync_attributes=osa)
	versions = committed_versions(job)
	mode = stat.S_IMODE(read_view(job.job_vault, os.path.basename(versions[0]))['big/a'].mode)
	assert one_inode(job, 'n/big/a', 'n/big/a') == osa and mode == (0o600 if osa else 0o644)
	assert_right(job, expected, osa)


# -- the books and the link (spec section 5, through do_backup())

@pytest.mark.parametrize('record', ['renamed_in', 'exchanged_in', 'walked_by_the_record'])
def test_the_sizes_after_a_link(job, renames, record):
	# FAILS: one_inode for each file is a copy on the base. The ground-truth plugin's lists (each version's change list named for what it
	# alone holds, sizes_by_newest_holder()) check linked()'s arithmetic in a real batch: a top file renamed in by its delete's record, a
	# folder exchanged in whole, a folder whose record walks it (the version before's folder real already: a delete of one of its files
	# replays first and unfolds it), each off and on two renames (where every record is a hard link, pending in the books)
	five = lambda: os.urandom(5000)
	if record == 'renamed_in':
		expected = first_version(job, {'f.bin': five(), 'g': b'g'})
		mv(job, 'f.bin', 'n/f.bin')
		events, pairs = into_new('f.bin', 'n', is_dir=False), [('f.bin', 'n/f.bin')]
	elif record == 'exchanged_in':
		expected = first_version(job, {'big/a': five(), 'big/sub/b': five()})
		mv(job, 'big', 'n/big')
		events, pairs = into_new('big', 'n'), [('big/a', 'n/big/a'), ('big/sub/b', 'n/big/sub/b')]
	else:
		expected = first_version(job, {'big/a': five(), 'big/sub/b': five(), 'big/x': five()})
		os.remove(at(job, 'big/x'))
		mv(job, 'big', 'n/big')
		events, pairs = [(False, 'delete', 'big/x', None)] + into_new('big', 'n'), [('big/a', 'n/big/a'), ('big/sub/b', 'n/big/sub/b')]
	assert batch(job, expected, events)
	for old, new in pairs:
		assert one_inode(job, old, new), new
	assert_right(job, expected)


def test_the_sizes_after_a_link_kept_by_an_unfold(job, monkeypatch):
	# FAILS: a copy is another inode on the base (the stand-in is reached there too: the unfold is the records'). D/e and D/a are moved into n
	# and D stays, with D/k (a D deleted whole is exchanged in and unfolds nothing), so the record of the first delete unfolds D; an os.symlink
	# stand-in answers ENAMETOOLONG for D/a's forward link, which the unfold then keeps by a hard link, pending in the books; n/a is linked
	# to it, as the rm of its delete left the version before alone holding it
	expected = first_version(job, {'D/e': os.urandom(5000), 'D/a': os.urandom(5000), 'D/k': b'k'})
	mv(job, 'D/e', 'n/e')
	mv(job, 'D/a', 'n/a')
	real, refused = os.symlink, []
	def symlink(text, path, *args, **kwargs):
		if text.startswith('../') and text.endswith('/D/a'):
			refused.append(path)
			raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), path)
		return real(text, path, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	assert batch(job, expected, [(False, 'delete', 'D/e', None), (False, 'delete', 'D/a', None), (True, 'create', 'n', None)])
	assert refused
	assert one_inode(job, 'D/a', 'n/a') and one_inode(job, 'D/e', 'n/e')
	assert_right(job, expected)


def test_a_linked_file_the_tree_lets_go_in_its_batch_counts_in_the_version_before(job, monkeypatch):
	# FAILS: the stand-in's link check fails on the base, where the file placed is a copy. A finish_copies() stand-in removes the monitored
	# n/f.bin after the real call placed the link (first asserting that the new version's n/f.bin, the placed link, is the old file's inode:
	# its own check); the verification then deletes the version's n/f.bin, so the version before holds the old file alone again: sizes
	# right, no Reused line
	expected = first_version(job, {'f.bin': os.urandom(5000), 'g': b'g'})
	old = os.path.join(committed_versions(job)[-1], 'f.bin')
	old_inode = inode_of(old)
	mv(job, 'f.bin', 'n/f.bin')
	real, checked = rv.finish_copies, []
	def finishing(pending, manifest, version_path, *args, **kwargs):
		placed = real(pending, manifest, version_path, *args, **kwargs)
		if 'n/f.bin' in placed and not checked:
			assert inode_of(os.path.join(version_path, 'n/f.bin')) == old_inode
			os.remove(at(job, 'n/f.bin'))
			checked.append(True)
		return placed
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	seen = lines(monkeypatch)
	assert batch(job, expected, into_new('f.bin', 'n', is_dir=False))
	expected[1] = snapshot_tree(job.monitor)
	assert checked and reused(seen) == []
	assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'n/f.bin')) and os.lstat(old).st_nlink == 1
	assert_right(job, expected)


@pytest.mark.parametrize('code', sorted(rv.NO_HARD_LINK_ERRNOS) + [errno.EIO])
def test_a_link_refused_with_each_errno_is_a_copy(job, monkeypatch, code):
	# FAILS: the os.link stand-in is never reached on the base (a counter above 0). Copied, sizes right, no copy name left in the tree
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	made = linking(monkeypatch, code)
	assert batch(job, expected, into_new('big', 'n'))
	assert made and copy_names(job.job_vault) == []
	assert not one_inode(job, 'big/a', 'n/big/a')
	assert_right(job, expected)


@pytest.mark.parametrize('swap', ['another_inode_at_the_kept_path', 'symlink_at_the_copy_name'])
def test_a_kept_file_swapped_after_its_compare_is_a_copy(job, monkeypatch, swap):
	# FAILS: the os.link stand-in is never reached on the base (a counter above 0). An os.link stand-in on the copy names alone (on two
	# renames the records link too): it renames over the kept path a cp -p of it, then links, so the copy name is another inode than the
	# compare read; or it makes a symlink to the kept file at the copy name and returns, as mergerfs's documentation says a link-exdev symlink
	# mode does (2.42.0 aborts there instead, P19). Copied, no copy name left, the kept file's count of names as it was
	expected = first_version(job, {'big/a': os.urandom(5000)})
	kept = os.path.join(committed_versions(job)[-1], 'big/a')
	mv(job, 'big', 'n/big')
	real, made = os.link, []
	def link(src, dst, *args, **kwargs):
		if not is_copy_name(dst):
			return real(src, dst, *args, **kwargs)
		made.append(dst)
		if swap == 'symlink_at_the_copy_name':
			return os.symlink(src, dst)
		folder = os.lstat(os.path.dirname(src))
		shutil.copy2(src, src + '.swap')
		os.replace(src + '.swap', src)
		os.utime(os.path.dirname(src), ns=(folder.st_atime_ns, folder.st_mtime_ns))     # the version before's folder as it was
		return real(src, dst, *args, **kwargs)
	monkeypatch.setattr(os, 'link', link)
	assert batch(job, expected, into_new('big', 'n'))
	assert made and copy_names(job.job_vault) == []
	assert not one_inode(job, 'big/a', 'n/big/a') and os.lstat(kept).st_nlink == 1
	assert_right(job, expected)


def test_a_copy_name_that_cannot_be_removed_goes_with_its_folder(job, monkeypatch):
	# FAILS: the stand-ins are never reached on the base. An os.lstat stand-in for the copy name that calls the real lstat and
	# answers another st_ino when it succeeds, once the link to that name is made, so the name is not the compared inode; and an os.unlink
	# stand-in raising EIO for it: a name of the kept inode is left in staging, in the folder of the batch's copies, which goes with all that is in it. The file is copied, and no two paths of a version share an inode
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	made, removals = [], []
	real_link, real_lstat, real_unlink = os.link, os.lstat, os.unlink
	def link(src, dst, *args, **kwargs):
		answer = real_link(src, dst, *args, **kwargs)
		if is_copy_name(dst):
			made.append(dst)
		return answer
	class Other:                                         # an lstat with another inode number, every other field as read
		def __init__(self, st):
			self.st = st
		def __getattr__(self, name):
			return self.st.st_ino + 1 if name == 'st_ino' else getattr(self.st, name)
	def lstat(path, *args, **kwargs):
		st = real_lstat(path, *args, **kwargs)
		return Other(st) if path in made else st
	def unlink(path, *args, **kwargs):
		if path in made:
			removals.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_unlink(path, *args, **kwargs)
	with monkeypatch.context() as failing:
		failing.setattr(os, 'link', link)
		failing.setattr(os, 'lstat', lstat)
		failing.setattr(os, 'unlink', unlink)
		assert attempt_events(job, into_new('big', 'n'), **BATCH)
	assert made and removals == made and copy_names(job.job_vault) == []
	assert not one_inode(job, 'big/a', 'n/big/a')
	expected[1] = snapshot_tree(job.monitor)
	for version in committed_versions(job):
		assert paths_sharing_an_inode(job.job_vault, os.path.basename(version)) == [], version
	assert_right(job, expected)


def test_a_batch_of_links_alone_flushes_as_a_batch_of_copies(job, renames, monkeypatch):
	# FAILS: the files are not linked on the base. A spy on rv.flush_copies: a placed link is on the disk before the commit as a placed copy is: the
	# commit flushes the vault's disks before its commit point (spec 1, item 8), off and on two renames
	expected = first_version(job, {'big/a': os.urandom(5000), 'big/sub/b': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	flushed, real = [], rv.flush_copies
	monkeypatch.setattr(rv, 'flush_copies', lambda *args, **kwargs: flushed.append(args) or real(*args, **kwargs))
	assert batch(job, expected, into_new('big', 'n'))
	assert flushed
	assert one_inode(job, 'big/a', 'n/big/a') and one_inode(job, 'big/sub/b', 'n/big/sub/b')
	assert_right(job, expected)


def test_a_stop_before_a_link_is_placed_leaves_no_copy_name(job, monkeypatch):
	# FAILS: the wrapper is never reached on the base. A TreeWriter.link_kept wrapper clears GREEN_LIGHT after the real one made the link:
	# stop_copies() discards it, so no copy name is left in the tree, and the version before's file is whole, its count of names as before
	expected = first_version(job, {'big/a': os.urandom(5000)})
	data = open(at(job, 'big/a'), 'rb').read()
	kept = os.path.join(committed_versions(job)[-1], 'big/a')
	mv(job, 'big', 'n/big')
	def stopping(writer, answer):
		assert answer is True and copy_names(job.job_vault) != []      # the link made, under its copy name, when the stop comes
		rv.GREEN_LIGHT.clear()
	state = link_kept_wrapped(monkeypatch, after=stopping)
	try:
		assert attempt_events(job, into_new('big', 'n'), **BATCH) is False
	finally:
		rv.GREEN_LIGHT.set()
	assert state.calls == 1 and copy_names(job.job_vault) == []
	with open(kept, 'rb') as f:
		assert f.read() == data
	assert os.lstat(kept).st_nlink == 1


# -- the line (spec section 6)

def test_one_line_a_batch_names_the_files_and_bytes_linked(job, monkeypatch):
	# FAILS: no such line on the base. A moved folder of three files, 300 KiB in all: exactly one line starting 'Reused 3 files, ', with
	# size_text() of their sum and the version before's path, at info level (no flag)
	sizes = {'a': 100 * KiB, 'b': 150 * KiB, 'sub/c': 50 * KiB}
	expected = first_version(job, {f'big/{rel}': os.urandom(size) for rel, size in sizes.items()})
	before = committed_versions(job)[-1]
	mv(job, 'big', 'n/big')
	seen = lines(monkeypatch)
	assert batch(job, expected, into_new('big', 'n'))
	total = rv.size_text(sum(sizes.values()))
	line = (f'Reused 3 files, {total}B, from {before} by hard links in place of copies: each had the bytes, mode, owner, group, mtime and '
		'extended attributes of a file this batch removed from the version')
	assert reused(seen) == [(line, {'path': job.monitor, 'message': line})]          # path and message alone: no flag, so info level
	assert_right(job, expected)


def test_no_reused_line_where_nothing_is_linked(job, monkeypatch):
	# pin: a batch that links nothing (a renamed move beside another delete, copied) writes no such line, as on the base
	expected = first_version(job, {'big/a': os.urandom(5000), 'o': b'o'})
	mv(job, 'big', 'n/other')
	os.remove(at(job, 'o'))
	seen = lines(monkeypatch)
	assert batch(job, expected, into_new('big', 'n') + [(False, 'delete', 'o', None)])
	assert reused(seen) == [] and not one_inode(job, 'big/a', 'n/other/a')
	assert_right(job, expected)


def test_a_link_left_unplaced_is_not_counted(job, monkeypatch):
	# FAILS: the stand-in's link check never runs on the base (the spec's pin). The first finish_copies() call that holds a link is wrapped (its
	# pending entry a link, task None): before the real call it removes the version's folder above the link's place with shutil.rmtree (the
	# copy name goes with it), puts a symlink there, and removes the monitored file below that folder, so the batch's verification, which
	# finds a link where the monitored tree has a folder, has no file to link again (it would link the same old file a second time, alone()
	# being True once the copy name is gone, and 'Reused 1 files' would come as well from a mutant that counted every link link_kept() made
	# as from the right code). No line; the batch commits, as the monitored tree the stand-in left
	expected = first_version(job, {'big/a': os.urandom(5000)})
	mv(job, 'big', 'n/big')
	real, done = rv.finish_copies, []
	def finishing(pending, manifest, version_path, *args, **kwargs):
		if not done and any(copy.task is None for copy in pending):
			assert [copy.dest_path for copy in pending if copy.task is None] == [os.path.join(version_path, 'n/big/a')]
			shutil.rmtree(os.path.join(version_path, 'n/big'))
			os.symlink('elsewhere', os.path.join(version_path, 'n/big'))
			os.remove(at(job, 'n/big/a'))
			done.append(True)
		return real(pending, manifest, version_path, *args, **kwargs)
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	seen = lines(monkeypatch)
	assert batch(job, expected, into_new('big', 'n'))
	expected[1] = snapshot_tree(job.monitor)
	assert done and reused(seen) == []
	assert_right(job, expected)


def test_one_old_file_linked_twice_counts_once(job, monkeypatch):
	# FAILS: no link on the base. n1/big/a and n2/big/a, both cp -p of one deleted file, both queued before the replay's one wait: the replay
	# links the first and, alone() being False then, copies the second. A finish_copies() stand-in removes the version's n1/big/a (the placed
	# link) after the real call, so the verification, which finds it missing, links the same old file again: 'Reused 1 files', the old file
	# counted once though linked twice
	expected = first_version(job, {'big/a': os.urandom(5000)})
	for n in ('n1', 'n2'):
		os.makedirs(at(job, f'{n}/big'))
		shutil.copy2(at(job, 'big/a'), at(job, f'{n}/big/a'))
	shutil.rmtree(at(job, 'big'))
	old_inode = inode_of(os.path.join(committed_versions(job)[-1], 'big/a'))
	real, removed = rv.finish_copies, []
	def finishing(pending, manifest, version_path, *args, **kwargs):
		placed = real(pending, manifest, version_path, *args, **kwargs)
		for rel in placed:
			if not removed and rel in ('n1/big/a', 'n2/big/a') and inode_of(os.path.join(version_path, rel)) == old_inode:
				os.remove(os.path.join(version_path, rel))    # the placed link, which the replay made of the first in its order
				removed.append(rel)
		return placed
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	seen, links = lines(monkeypatch), link_kept_wrapped(monkeypatch)
	assert batch(job, expected, [(True, 'delete', 'big', None), (True, 'create', 'n1', None), (True, 'create', 'n2', None)])
	assert removed and links.calls == 2
	assert [message.split(',')[0] for message, _ in reused(seen)] == ['Reused 1 files']
	other = 'n2/big/a' if removed[0] == 'n1/big/a' else 'n1/big/a'
	assert one_inode(job, 'big/a', removed[0]) and not one_inode(job, 'big/a', other)    # linked again by the verification
	assert_right(job, expected)
