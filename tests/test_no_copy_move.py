'''
P3, the no-copy move into a new folder (spec docs/superpowers/specs/2026-11-23-no-copy-move-design.md): a file the replay is about to
copy is linked from its old copy only while the version before alone holds it, its bytes and metadata compared equal; else it is
copied as before. These are the writer's and the size books' side of it (spec section 5): BatchSizes.alone() and linked(),
TreeWriter.link_kept(), finish_copies() placing a link already made; which old copy is looked at (spec section 2): released_names()
and old_copy(); and the full compare (spec section 4): same_file() and its seams, no_follow_opener() and read_block().
'''
import errno, os, shutil, stat, threading, time
from collections import deque
from types import SimpleNamespace                       # old_copy()'s test below builds a key with it; Task 4's helpers use it too

import pytest

import reverberator as rv
from tests import harness
from tests.crash_batches import raw_events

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
	mcae, removals = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True), []
	writer.remove_queued(rel, is_dir, mcae, removals)
	deadline = time.monotonic() + rv.COPY_STOP_WAIT_SECONDS
	while mcae.runningThreads and time.monotonic() < deadline:
		mcae.wait(timeout=rv.POLL_WAIT_SECONDS)
	assert not mcae.runningThreads
	# no rm is queued where the record took the entry out of the tree (one rename): the tree's name gone is the check either way
	assert rv.failed_removal(removals) is None and not os.path.lexists(writer.path(rel)), rel


def monitored_as_kept(writer, kept_rel, path) -> str:
	'''path, a monitored file made to hold the bytes, mode and times of the previous version's file at kept_rel (shutil.copy2()): link_kept()'s caller compared the two equal first.'''
	os.makedirs(os.path.dirname(path), exist_ok=True)
	shutil.copy2(writer.kept_path(kept_rel), path)
	return path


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


def test_paths_sharing_an_inode_gives_each_group_of_names_of_one_inode(tmp_path):
	# FAILS: ImportError of paths_sharing_an_inode (the base's tests/vault_oracle.py has none)
	from tests.vault_oracle import paths_sharing_an_inode
	writer, job_vault, _ = a_writer(tmp_path, {'d/x': 'x', 'y': 'y'})
	assert paths_sharing_an_inode(job_vault, V1) == paths_sharing_an_inode(job_vault, V2) == []
	os.link(writer.path('d/x'), writer.path('w'))         # more names of V2's files, in V2 alone: V1's forward links lead to d and y,
	os.link(writer.path('y'), writer.path('c'))           # never to w, c or a
	os.link(writer.path('y'), writer.path('a'))
	assert paths_sharing_an_inode(job_vault, V2) == [('a', 'c', 'y'), ('d/x', 'w')]      # each group sorted, the groups sorted
	assert paths_sharing_an_inode(job_vault, V1) == []
	os.remove(writer.path('y'))                           # V1's forward link to y leads nowhere now: a look that failed, never "no sharing"
	with pytest.raises(ValueError, match=r"\['y'\]"):
		paths_sharing_an_inode(job_vault, V1)
	assert paths_sharing_an_inode(job_vault, V2) == [('a', 'c'), ('d/x', 'w')]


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
		if not b.endswith(rv.PARTIAL_COPY_SUFFIX):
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
		assert not [name for name in os.listdir(os.path.join(writer.tree, 'n')) if name.endswith(rv.PARTIAL_COPY_SUFFIX)]
	assert os.lstat(writer.kept_path('old/x')).st_nlink == st.st_nlink and writer.sizes.alone('old/x', writer.two_renames) is True
	assert (writer.sizes.size, writer.sizes.inodes, writer.sizes.shared) == books
	assert writer.links_refused == (answer in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS))


def test_a_finished_link_is_placed_and_one_whose_folder_became_a_link_is_left(tmp_path):     # FAILS: finish_copies() reads None.stderr
	writer, job_vault, _ = a_writer(tmp_path, {'old/a': 'a', 'old/b': 'b'})
	writer.remove_now('old')                             # the version before alone holds old/a and old/b, at other paths than the places below
	assert stat.S_ISDIR(os.lstat(writer.kept_path('old')).st_mode)      # V1's old a real folder now, no forward link
	version, source = writer.tree, str(tmp_path / 'monitored')
	open(source, 'w').close()
	for folder in ('d1', 'd2'):
		os.mkdir(os.path.join(version, folder))
	temp_a, temp_b = (rv.partial_copy_path(os.path.join(version, folder, name)) for folder, name in (('d1', 'a'), ('d2', 'b')))
	os.link(writer.kept_path('old/a'), temp_a)           # the copy names: links of the old files, as link_kept() makes them
	os.link(writer.kept_path('old/b'), temp_b)
	pending = [rv.PendingCopy(None, source, temp_a, os.path.join(version, 'd1/a')), rv.PendingCopy(None, source, temp_b, os.path.join(version, 'd2/b'))]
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
		assert manifest.copies_unsynced is True
		assert manifest.lookup('d2/b') is None           # the second left, its row dropped, not returned
	finally:
		manifest.rollback()
		manifest.close()


def test_released_names_keeps_the_top_most_deletes_by_their_last_name(tmp_path):     # FAILS: no released_names()
	m = str(tmp_path)
	assert rv.released_names(per_row_deletes_of(m, 'P/big', ['P/big/a', 'P/big/sub/b'], ['P/big/sub']), m) == {'big': 'P/big'}
	assert rv.released_names(deletes(m, 'f.txt', 'd/'), m) == {'f.txt': 'f.txt', 'd': 'd'}
	assert rv.released_names(deletes(m, 'f.txt', 'd/'), m + '/') == {'f.txt': 'f.txt', 'd': 'd'}    # a monitored path given with its trailing /
	assert rv.released_names(deletes(m, 'x/src', 'y/src'), m) == {'src': None}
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
	assert rv.old_copy({'big': 'P/big'}, 'n/other/a', st, version) is None                   # a renamed move: no part of the path holds the name
	assert rv.old_copy({'big': None}, 'n/big/sub/a', st, version) is None                    # ambiguous
	assert rv.old_copy({'big': 'P/big'}, 'n/big/missing', st, version) is None               # no file below the entry: ENOENT is "not there"
	made(version, 'd/f')                                                    # there and equal: only the old == rel guard passes it over
	assert rv.old_copy({'d': 'd'}, 'd/f', st, version) is None                               # the old path is the new one
	assert rv.old_copy({'notes': 'notes'}, 'n/notes/x', st, version) is None                 # a deleted file's name as a folder of the new path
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
	monkeypatch.setattr(os, 'lstat', failing('P/big'))
	with pytest.raises(rv.VersionLookError):                                # the strict look at a folder above it (0.55.7)
		rv.old_copy({'big': 'P/big'}, 'n/big/sub/a', st, version)
	assert reached


@pytest.mark.parametrize('blocks,extra', BLOCK_SIZES)
def test_same_file_compares_at_block_boundaries(tmp_path, blocks, extra):          # Review Focus 3. FAILS: no same_file()
	B = rv.COMPARE_BLOCK_BYTES
	size = blocks * B + extra
	source, kept = a_pair(str(tmp_path / 'equal'), size)
	assert rv.same_file(source, kept, buffers()) == inode_of(kept)
	# the first and the last byte of every block changed, each in a pair of its own with the mtime set back (of three blocks: 0, B - 1,
	# B, 2B - 1, 2B and 3B - 1), so a compare that skips a block, the middle one too, or a block's edge fails; size 0 has no byte to change
	for offset in sorted({edge for start in range(0, size, B) for edge in (start, min(start + B, size) - 1)}):
		source, kept = a_pair(str(tmp_path / f'at{offset}'), size)
		poked(source, offset)
		assert rv.same_file(source, kept, buffers()) is None, offset


@pytest.mark.parametrize('blocks,extra', [(0, 0), (1, -1), (1, 0)], ids=['0', 'B-1', 'B'])
@pytest.mark.parametrize('longer', ['source', 'kept'])
def test_same_file_is_none_for_files_of_unequal_length(tmp_path, blocks, extra, longer):     # FAILS: no same_file()
	size = blocks * rv.COMPARE_BLOCK_BYTES + extra                          # the shorter file's size; the longer holds one byte more
	source, kept = a_pair(str(tmp_path), size + 1)
	long_one, short_one = (source, kept) if longer == 'source' else (kept, source)
	os.truncate(short_one, size)                                            # the shorter is the longer one's first `size` bytes: only the length tells them apart,
	st = os.stat(long_one)                                                  # and a compare that stopped at the first short read would link the longer one
	os.utime(short_one, ns=(st.st_atime_ns, st.st_mtime_ns))
	assert rv.same_file(source, kept, buffers()) is None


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
	assert rv.same_file(source, kept, buffers()) is None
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
	answer = rv.same_file(source, kept, buffers())
	assert inode_of(kept) != first and sorted(opened) == sorted([source, kept])      # the replacement happened; one open a path
	if swap == 'after_the_kept_open':
		assert stat.S_IMODE(os.stat(kept).st_mode) == 0o700 and answer == first    # the inode of the handle it read, not the one now at the path
	else:
		assert answer == inode_of(kept)                                     # the inode it opened, taken by handle, not by path before the opens


@pytest.mark.parametrize('field', ['mode', 'mtime'])
def test_same_file_compares_the_mode_and_the_mtime_read_through_its_handles(tmp_path, field):     # FAILS: no same_file()
	source, kept = a_pair(str(tmp_path), 4096)
	assert rv.same_file(source, kept, buffers()) == inode_of(kept)
	if field == 'mode':
		os.chmod(source, 0o700)                                             # execute bits, which no file open() makes has: never the file's mode, whatever the umask (0o600 is its mode under 077)
	else:
		st = os.stat(source)
		os.utime(source, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
	assert rv.same_file(source, kept, buffers()) is None


def test_same_file_compares_the_user_attributes_read_through_its_handles(tmp_path):     # FAILS: no same_file()
	from tests.test_moves_then_changes import user_xattrs_or_skip
	source, kept = a_pair(str(tmp_path), 4096)
	user_xattrs_or_skip(source)
	os.setxattr(source, 'user.x', b'1')
	assert rv.same_file(source, kept, buffers()) is None                    # on one side only
	os.setxattr(kept, 'user.x', b'2')
	assert rv.same_file(source, kept, buffers()) is None                    # another value
	os.setxattr(kept, 'user.x', b'1')
	assert rv.same_file(source, kept, buffers()) == inode_of(kept)


def test_entry_metadata_and_xattr_names_take_an_open_fd(tmp_path, monkeypatch):     # FAILS: entry_metadata() calls .rstrip() on an int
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
		assert rv.entry_metadata(f.fileno()) == rv.entry_metadata(source)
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
	sem = threading.Semaphore(1)                                            # rv.BACKUP_SEMAPHORE for this test: after each case exactly one permit is free
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', sem)
	source, kept = a_pair(str(tmp_path / 'fifo'), 4096)
	os.remove(source)
	os.mkfifo(source)                                                       # a FIFO with no writer at the source: a plain open would block for ever
	outcome = []
	worker = threading.Thread(target=lambda: outcome.append(rv.same_file(source, kept, buffers())), daemon=True)   # joined with a timeout, as test_hash_file_refuses_fifo_without_blocking is (tests/test_helpers_cli.py)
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
		assert rv.same_file(source, kept, buffers()) is None, linked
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
	assert rv.same_file(source, kept, buffers()) == (inode_of(kept) if equal else None)
	assert read                                                             # the stand-in was reached
	if shape == 'data_at_both_ends':
		assert sum(read) < 4 * B                                            # the data and the first block of each, not 64 MiB


def test_a_compare_holds_a_threads_permit(tmp_path, monkeypatch):            # FAILS: no same_file()
	class Counting(threading.Semaphore):                                    # rv.BACKUP_SEMAPHORE for this test, counting its acquire calls, asked set at each
		calls, asked = 0, threading.Event()
		def acquire(self, *args, **kwargs):
			self.calls += 1
			self.asked.set()
			return super().acquire(*args, **kwargs)
	sem = Counting(1)
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', sem)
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
					rv.same_file(source, kept, buffers())
			else:
				assert rv.same_file(source, kept, buffers()) == outcome, how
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
		worker = threading.Thread(target=lambda: answer.append(rv.same_file(source, kept, buffers())), daemon=True)
		worker.start()
		worker.join(5)                                                      # on a thread: a regression that waits for the permit fails here, never hangs the run
		assert not worker.is_alive() and answer == [None]
	finally:
		rv.GREEN_LIGHT.set()
	assert sem.calls == before and seen['opens'] == []                      # no acquire, no open: the stop is looked at first
	# a stop that comes while the compare waits for the permit the test still holds, GREEN_LIGHT set when the compare started: seen
	# when the wait's acquire(timeout=0.1) times out next, as multiCMD's dispatcher sees its own
	outcome = []
	worker = threading.Thread(target=lambda: outcome.append(rv.same_file(source, kept, buffers())), daemon=True)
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
