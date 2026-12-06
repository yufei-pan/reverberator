'''
P3, the no-copy move into a new folder (spec docs/superpowers/specs/2026-11-23-no-copy-move-design.md): a file the replay is about to
copy is linked from its old copy only while the version before alone holds it, its bytes and metadata compared equal; else it is
copied as before. These are the writer's and the size books' side of it (spec section 5): BatchSizes.alone() and linked(),
TreeWriter.link_kept(), finish_copies() placing a link already made; and which old copy is looked at (spec section 2): released_names()
and old_copy().
'''
import errno, os, shutil, stat, time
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
