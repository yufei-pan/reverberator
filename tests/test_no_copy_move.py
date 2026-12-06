'''
P3, the no-copy move into a new folder (spec docs/superpowers/specs/2026-11-23-no-copy-move-design.md): a file the replay is about to
copy is linked from its old copy only while the version before alone holds it, its bytes and metadata compared equal; else it is
copied as before. These are the writer's and the size books' side of it (spec section 5): BatchSizes.alone() and linked(),
TreeWriter.link_kept(), finish_copies() placing a link already made.
'''
import errno, os, shutil, stat, threading, time

import pytest

import reverberator as rv
from tests import harness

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
	'''writer.remove_queued() on an executor of its own, waited for as stop_copies() waits, with its deadline (wait_for_async_commands() is a closure of do_reverb_backup(), not callable here).'''
	mcae = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True)
	writer.remove_queued(rel, is_dir, mcae, [])
	deadline = time.monotonic() + rv.COPY_STOP_WAIT_SECONDS
	while mcae.runningThreads and time.monotonic() < deadline:
		mcae.wait(timeout=rv.POLL_WAIT_SECONDS)
	assert not mcae.runningThreads


@pytest.mark.parametrize('pooled', [None, True], ids=['one_rename', 'two_renames'])
@pytest.mark.parametrize('kind', RECORD_CASES)
def test_alone_answers_for_each_kind_of_record(tmp_path, monkeypatch, kind, pooled):
	# FAILS: ImportError of paths_sharing_an_inode, its first line (the base's tests/vault_oracle.py has none); past it, no alone()
	from tests.vault_oracle import paths_sharing_an_inode
	source = str(tmp_path / 'monitored')                 # a file, made first: copy_after_placement copies it, and link_kept() asks whether it is there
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
			pending = []
			assert writer.link_kept(rel, source, 'new/' + rel, pending, (st.st_dev, st.st_ino)) is True
			writer.place(pending[-1].temp_path, 'new/' + rel)
			assert writer.sizes.alone(rel, writer.two_renames) is False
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


def test_link_kept_does_nothing_for_a_file_the_tree_still_holds(tmp_path, monkeypatch):     # FAILS: no link_kept()
	writer, job_vault, _ = a_writer(tmp_path, {'f': 'f'})
	writer.record('f', True)                             # V1's f is a hard link of the tree's f now: not alone
	st = os.lstat(writer.kept_path('f'))
	source, pending, calls = str(tmp_path / 'monitored'), [], []
	open(source, 'w').close()
	monkeypatch.setattr(os, 'link', lambda *args, **kwargs: calls.append(args))
	assert writer.link_kept('f', source, 'n/f', pending, (st.st_dev, st.st_ino)) is False
	assert calls == [] and pending == []                 # no link attempted, nothing queued
	assert not os.path.lexists(writer.path('n')) and not os.path.lexists(writer.kept_path('n'))        # no record, no folder
	assert os.lstat(writer.kept_path('f')).st_nlink == st.st_nlink


@pytest.mark.parametrize('answer', [errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV, errno.EMLINK, errno.EIO,
	'symlink_at_the_copy_name'])
def test_link_kept_is_false_and_leaves_no_copy_name_when_the_link_or_the_look_fails(tmp_path, monkeypatch, answer):    # FAILS: no link_kept()
	writer, job_vault, _ = a_writer(tmp_path, {'old/x': 'x'})
	writer.remove_now('old')                             # the version before alone holds old/x
	st = os.lstat(writer.kept_path('old/x'))
	source, pending, calls, real_link = str(tmp_path / 'monitored'), [], [], os.link
	open(source, 'w').close()
	def link(a, b, **kwargs):                            # an answer for copy names only: the record's own links go through
		if not b.endswith(rv.PARTIAL_COPY_SUFFIX):
			return real_link(a, b, **kwargs)
		calls.append(b)
		if answer == 'symlink_at_the_copy_name':         # as mergerfs's documentation says a link-exdev symlink mode does (2.42.0 aborts there instead, P19): os.link() succeeds, with a symlink at b
			return os.symlink(a, b)
		raise OSError(answer, os.strerror(answer), a, None, b)
	monkeypatch.setattr(os, 'link', link)
	assert writer.link_kept('old/x', source, 'n/x', pending, (st.st_dev, st.st_ino)) is False
	assert calls and pending == []                       # the stand-in was reached
	assert not [name for name in os.listdir(os.path.join(writer.tree, 'n')) if name.endswith(rv.PARTIAL_COPY_SUFFIX)]
	assert os.lstat(writer.kept_path('old/x')).st_nlink == 1 and writer.sizes.alone('old/x', writer.two_renames) is True
	assert writer.links_refused == (answer in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS))


def test_a_finished_link_is_placed_and_one_whose_folder_became_a_link_is_left(tmp_path):     # FAILS: finish_copies() reads None.stderr
	writer, job_vault, _ = a_writer(tmp_path, {'old/a': 'a', 'old/b': 'b'})
	writer.remove_now('old')                             # the version before alone holds old/a and old/b, at other paths than the places below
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
