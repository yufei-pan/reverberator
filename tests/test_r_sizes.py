'''
Round 20: sizes under design R. The size in a change list's name is what that version alone holds (spec section 6), and the
retention loops rely on it, so each number here is held against the independent oracle's (tests/vault_oracle.py) or against
what the disk really gives back. Also the commit's rename of the previous version's list, the R prune and the inode estimate.
'''
import errno
import fcntl
import os
import shutil
import sqlite3
import stat
import sys
import time
from collections import OrderedDict, deque

import pytest

import reverberator as rv
from tests.crash_batches import OPTIONS, UNREADABLE, apply_batch1, apply_batch2, apply_batch3, batch3_of, build_base, expected_of, put_text, raw_events, seed_base
from tests import version_view_ground_truth as ground_truth
from tests.conftest import REAL_ROOM_SETTLED_SECONDS
from tests.crash_child import failing_copy_command
from tests.harness import as_0_56_2_left_it, copy_now, create_job
from tests.test_names import columns
from tests.test_r_batch import ITEMS, each_item, take_wrong
from tests.test_r_scan import logged_lines
from tests.test_tree_writer import V2, deep_vault, source_file
from tests.vault_oracle import check_vault, rows_match_vault, sizes_by_newest_holder, snapshot_tree, version_number

pytestmark = pytest.mark.unit

ONE_MIB = 1 << 20


class Run:
	'''A job's batches as the backuper runs them: its vaultInfo and manifest handed from one to the next.'''
	def __init__(self, job, **options):
		self.job = job
		self.options = {**OPTIONS, **options}
		self.info = None
		self.manifest = None

	def backup(self, entries=None, touched=None, **options):
		self.info, self.manifest, committed = rv.do_backup(OrderedDict() if entries is None else entries, job_name=self.job.job_name, monitor_path=self.job.monitor,
			vault_path=self.job.vault, vaultInfo=self.info, manifest=self.manifest, touched=touched, matched_since=time.time_ns(), **{**self.options, **options})
		assert committed is True

	def events(self, events, **options):
		raw = raw_events(self.job.monitor, events)
		self.backup(rv.change_events_to_backup_entries(deque(raw), self.job.monitor), rv.touched_scopes(raw, self.job.monitor), **options)

	def base(self):
		'''Batches 0-2 of the crash vault, the lists right after each.'''
		os.makedirs(self.job.job_vault, exist_ok=True)
		seed_base(self.job.monitor)
		self.backup()
		assert_sizes(self)
		for apply_batch in (apply_batch1, apply_batch2):
			self.events(apply_batch(self.job.monitor))
			assert_sizes(self)

	def close(self):
		if self.manifest is not None:
			self.manifest.close()
			self.manifest = None


def put_random(job, rel, size):
	'''The file at rel written anew: size random bytes, which a filesystem that compresses keeps whole.'''
	with open(os.path.join(job.monitor, rel), 'wb') as f:
		f.write(os.urandom(size))


@pytest.fixture
def r_job(tmp_path):
	return create_job(str(tmp_path))


@pytest.fixture
def run(r_job):
	runs = []
	def make(**options):
		runs.append(Run(r_job, **options))
		return runs[-1]
	yield make
	for one in runs:
		one.close()


def folders_of(job):
	return {version_number(name): name for name in os.listdir(job.job_vault) if version_number(name) is not None}


def lists_of(job):
	return {name for name in os.listdir(job.job_vault) if name.endswith(rv.CONTENT_FILE_EXTENSION_NAME)}


def assert_sizes(run_):
	'''
	Each kept version's list names what the oracle counts, and what the batch returned says it to the byte for the two
	versions it just wrote, as a name rounds.
	'''
	job = run_.job
	truth = sizes_by_newest_holder(job.job_vault)
	folders = folders_of(job)
	assert set(truth) == set(folders)
	wanted = {os.path.basename(rv.change_list_path(os.path.join(job.job_vault, folders[number]), *truth[number])) for number in truth}
	assert lists_of(job) == wanted, truth
	for number in sorted(truth)[-2:]:
		entry = run_.info.vault_info_dict[number]
		assert (entry.size, entry.inode) == truth[number], number
	assert run_.info.vault_size == sum(entry.size for entry in run_.info.vault_info_dict.values())
	assert run_.info.vault_inodes == sum(entry.inode for entry in run_.info.vault_info_dict.values())


def really_held(job) -> tuple:
	'''(bytes, inodes) every version folder holds on the disk, each inode once: files by size, folders at 4 KiB, links no bytes; no version's root.'''
	seen = set()
	size = 0
	for name in folders_of(job).values():
		pending = [os.path.join(job.job_vault, name)]
		while pending:
			with os.scandir(pending.pop()) as entries:
				for entry in entries:
					st = entry.stat(follow_symlinks=False)
					if (st.st_dev, st.st_ino) in seen:
						continue
					seen.add((st.st_dev, st.st_ino))
					if stat.S_ISDIR(st.st_mode):
						size += 4096
						pending.append(entry.path)
					elif stat.S_ISREG(st.st_mode):
						size += st.st_size
	return size, len(seen)


# --- what each list names ---

def test_each_list_names_what_its_version_alone_holds(r_job, run, monkeypatch):
	one = run()
	one.base()
	monkeypatch.setattr(rv, 'copy_command', failing_copy_command(rv.copy_command))
	# spec section 9's mixed batch, then more over what it left
	apply_batch3(r_job)
	entries, touched = batch3_of(r_job)
	one.backup(entries, touched)
	assert_sizes(one)
	put_text(r_job.monitor, 'y', 'y4 is longer')
	os.rename(os.path.join(r_job.monitor, 'e'), os.path.join(r_job.monitor, 'e2'))
	shutil.rmtree(os.path.join(r_job.monitor, 's1'))
	one.events([(False, 'modify', 'y', None), (True, 'move', 'e2', 'e'), (True, 'delete', 's1', None)])
	assert_sizes(one)
	put_text(r_job.monitor, 'e2/m.txt', 'again')
	os.remove(os.path.join(r_job.monitor, 'y'))
	one.events([(False, 'modify', 'e2/m.txt', None), (False, 'delete', 'y', None)])
	assert_sizes(one)
	# a full comparison finds nothing left to do
	one.backup()
	assert_sizes(one)


@each_item
@pytest.mark.parametrize('only_sync_attributes', [False, True])
def test_each_item_alone_keeps_every_list_right_through_a_real_prune(r_job, run, item, only_sync_attributes, monkeypatch):
	one = run(only_sync_attributes=only_sync_attributes)
	expected = build_base(r_job, only_sync_attributes=only_sync_attributes)
	monkeypatch.setattr(rv, 'copy_command', failing_copy_command(rv.copy_command))
	events = ITEMS[item](r_job.monitor)
	expected[3] = expected_of(snapshot_tree(r_job.monitor), expected[2])
	one.events(events)
	assert_sizes(one)
	# keep-N 3: version 0 went, and nothing that stays changed
	del expected[0]
	assert sorted(folders_of(r_job)) == [1, 2, 3]
	assert check_vault(r_job.job_vault, expected, set(), free_file_meta=only_sync_attributes) == []


def test_the_first_version_names_the_tree(r_job, run):
	put_text(r_job.monitor, 'a/x', '12345')
	os.symlink('a/x', os.path.join(r_job.monitor, 'lnk'))
	one = run()
	one.backup()
	assert_sizes(one)
	# the folder and the file and the link: no version's root is counted
	assert sizes_by_newest_holder(r_job.job_vault)[0] == (4096 + 5, 3)


def test_a_lost_manifest_still_names_the_tree_by_what_it_holds(r_job, run):
	# rows listed again from the tree hold no record, and a size of no bytes would leave the tree out of the size limit. The loss is
	# followed by the full comparison every attempt starts with, which lists the tree and finds the two changes (a batch with entries
	# never comes first over a lost manifest)
	one = run()
	one.base()
	one.close()
	one.info = None
	os.remove(os.path.join(r_job.job_vault, '.reverberator_manifest.sqlite'))
	put_text(r_job.monitor, 'top.txt', 'after the loss')
	shutil.rmtree(os.path.join(r_job.monitor, 'big'))
	one.backup()
	assert_sizes(one)
	folders = folders_of(r_job)
	newest = os.path.join(r_job.job_vault, folders[max(folders)])
	assert max(folders) == 3 and not os.path.lexists(os.path.join(newest, 'big')) and open(os.path.join(newest, 'top.txt')).read() == 'after the loss'


# --- removing ---

def test_removing_the_oldest_frees_its_size(r_job, run):
	one = run()
	one.base()
	for i in range(3):
		put_text(r_job.monitor, 'top.txt', f'top {i} ' * 100)
		shutil.rmtree(os.path.join(r_job.monitor, 'big/inner'), ignore_errors=True)
		os.rename(os.path.join(r_job.monitor, 'a/x.txt' if i == 0 else f'moved{i - 1}.txt'), os.path.join(r_job.monitor, f'moved{i}.txt'))
		one.events([(False, 'modify', 'top.txt', None), (True, 'delete', 'big/inner', None), (False, 'move', f'moved{i}.txt', 'a/x.txt' if i == 0 else f'moved{i - 1}.txt')], keep_n_versions=0)
		assert_sizes(one)
	while len(one.info.vault_info_dict) > 1:
		before = really_held(r_job)
		oldest = next(iter(one.info.vault_info_dict))
		truth = sizes_by_newest_holder(r_job.job_vault)[oldest]
		named = one.info.vault_info_dict[oldest]
		assert rv.prune_oldest(one.info.vault_info_dict, r_job.job_name) == (named.size, named.inode) == truth
		after = really_held(r_job)
		assert (before[0] - after[0], before[1] - after[1]) == truth, oldest


def test_a_folder_removed_counts_all_it_held(r_job, run):
	# an exchanged folder is counted from its rows, in one query
	one = run()
	one.base()
	big = sum(os.lstat(os.path.join(root, name)).st_size for root, _, names in os.walk(os.path.join(r_job.monitor, 'big')) for name in names)
	shutil.rmtree(os.path.join(r_job.monitor, 'big'))
	one.events([(True, 'delete', 'big', None)], keep_n_versions=0)
	assert_sizes(one)
	assert sizes_by_newest_holder(r_job.job_vault)[2][0] == 2 * 4096 + big


def test_a_failed_copy_counts_nothing_into_the_previous_version(r_job, run, monkeypatch):
	name = f'f{UNREADABLE}'
	put_text(r_job.monitor, name, 'held in both')
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	monkeypatch.setattr(rv, 'copy_command', failing_copy_command(rv.copy_command))
	put_text(r_job.monitor, name, 'cannot be read')
	one.events([(False, 'modify', name, None)])
	assert_sizes(one)
	# the tree holds it, so version 0 holds no byte alone; and its one link there, for the other top entry
	assert sizes_by_newest_holder(r_job.job_vault)[0] == (0, 1)
	assert one.info.vault_info_dict[0].size == 0


def test_a_placed_copy_counts_the_old_file_into_the_previous_version(r_job, run):
	put_text(r_job.monitor, 'f', 'old old old')
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	put_text(r_job.monitor, 'f', 'new')
	one.events([(False, 'modify', 'f', None)])
	assert_sizes(one)
	assert one.info.vault_info_dict[0][3:] == (len('old old old'), 2)


def test_a_moved_entry_counts_nothing_into_the_previous_version(r_job, run):
	put_text(r_job.monitor, 'd/inner/one', '1' * 100)
	put_text(r_job.monitor, 'd/two', '2' * 200)
	os.symlink('two', os.path.join(r_job.monitor, 'd/lnk'))
	put_text(r_job.monitor, 'f', 'f' * 300)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	os.rename(os.path.join(r_job.monitor, 'd'), os.path.join(r_job.monitor, 'e'))
	os.rename(os.path.join(r_job.monitor, 'f'), os.path.join(r_job.monitor, 'g'))
	one.events([(True, 'move', 'e', 'd'), (False, 'move', 'g', 'f')])
	assert_sizes(one)
	# only the folders made anew: d and d/inner, the link there and the top link of other. the files are the tree's
	assert one.info.vault_info_dict[0][3:] == (2 * 4096, 4)


@pytest.mark.parametrize('case', ['move_then_replace', 'move_then_delete', 'folder_move_then_delete', 'folder_move_then_replace', 'move_then_new_at_the_source'])
def test_a_drop_of_a_moved_inode_in_its_own_batch_counts_in_it(r_job, run, case, monkeypatch):
	# the entry's new path has no record to make, as the previous version never held it there, yet the previous version alone holds the inode now
	put_text(r_job.monitor, 'f', 'f' * 300)
	put_text(r_job.monitor, 'd/x', 'x' * 400)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	m = r_job.monitor
	writer_rel = {'move_then_replace': ('f', 'g'), 'move_then_delete': ('f', 'g'), 'folder_move_then_delete': ('d', 'e'), 'folder_move_then_replace': ('d', 'e'), 'move_then_new_at_the_source': ('f', 'g')}[case]
	real_rename = rv.TreeWriter.rename
	writers = []
	def rename(self, src, dst):
		writers.append(self)
		return real_rename(self, src, dst)
	real_move_file, real_move_tree, real_add = rv.VaultManifest.move_file, rv.VaultManifest.move_tree, rv.VaultManifest.add
	armed = []
	def move_file(manifest, *args):
		real_move_file(manifest, *args)
		change(writers[-1])
	def move_tree(manifest, src, dst):
		real_move_tree(manifest, src, dst)
		# the folder's own row is added again right after its rows move: the change comes after that
		armed.append(dst)
	def add(manifest, rel, *args, **kwargs):
		real_add(manifest, rel, *args, **kwargs)
		if armed and rel == armed[-1]:
			armed.clear()
			change(writers[-1])
	def change(self):
		# the tree changes right after the move and its rows, by the verbs a later entry of the batch uses
		if case == 'move_then_replace':
			temp = self.path('g') + '.new'
			with open(temp, 'w') as f:
				f.write('new')
			self.record('g', True)
			self.place(temp, 'g')
			self.manifest.add('g', dirty=True)
		elif case == 'move_then_delete':
			self.remove_now('g')
			self.manifest.discard('g')
		elif case == 'folder_move_then_delete':
			self.remove_now('e')
			self.manifest.remove_tree('e/')
		elif case == 'folder_move_then_replace':
			temp = self.path('e/x') + '.new'
			with open(temp, 'w') as f:
				f.write('new')
			self.record('e/x', True)
			self.place(temp, 'e/x')
			self.manifest.add('e/x', dirty=True)
		elif case == 'move_then_new_at_the_source':
			temp = self.path('f') + '.new'
			with open(temp, 'w') as f:
				f.write('new')
			self.record('f', True)
			self.place(temp, 'f')
			self.manifest.add('f', dirty=True)
	monkeypatch.setattr(rv.TreeWriter, 'rename', rename)
	monkeypatch.setattr(rv.VaultManifest, 'move_file', move_file)
	monkeypatch.setattr(rv.VaultManifest, 'move_tree', move_tree)
	monkeypatch.setattr(rv.VaultManifest, 'add', add)
	try:
		os.rename(os.path.join(m, writer_rel[0]), os.path.join(m, writer_rel[1]))
		one.backup(rv.change_events_to_backup_entries(deque(raw_events(m, [(writer_rel[0] == 'd', 'move', writer_rel[1], writer_rel[0])])), m))
	finally:
		monkeypatch.undo()
	assert_sizes(one)
	entry = one.info.vault_info_dict[0]
	if case == 'move_then_new_at_the_source':
		# the tree still holds the moved file at g: nothing goes to version 0
		assert entry.size == 0
	elif case in ('move_then_replace', 'move_then_delete'):
		assert entry.size == 300
	else:
		assert entry.size == 4096 + 400


def test_a_later_drop_of_a_shared_inode_counts_in_the_batch_that_drops_it(r_job, run):
	put_text(r_job.monitor, 'f', 'f' * 300)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	os.rename(os.path.join(r_job.monitor, 'f'), os.path.join(r_job.monitor, 'g'))
	one.events([(False, 'move', 'g', 'f')])
	assert_sizes(one)
	assert one.info.vault_info_dict[0].size == 0
	os.remove(os.path.join(r_job.monitor, 'g'))
	one.events([(False, 'delete', 'g', None)])
	assert_sizes(one)
	# version 1 is the newest that holds it now; version 0 shares it and still counts nothing
	assert one.info.vault_info_dict[1].size == 300
	assert sizes_by_newest_holder(r_job.job_vault)[0][0] == 0
	# so version 1 frees it only once version 0 has gone first
	before = really_held(r_job)
	rv.prune_oldest(one.info.vault_info_dict, r_job.job_name)
	assert before[0] == really_held(r_job)[0]
	rv.prune_oldest(one.info.vault_info_dict, r_job.job_name)
	assert before[0] - 300 == really_held(r_job)[0]


def test_a_failed_copy_that_a_later_batch_replaces_counts_in_that_batch(r_job, run, monkeypatch):
	name = f'f{UNREADABLE}'
	put_text(r_job.monitor, name, 'held in both')
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	failing = failing_copy_command(rv.copy_command)
	working = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', failing)
	put_text(r_job.monitor, name, 'cannot be read')
	one.events([(False, 'modify', name, None)])
	assert_sizes(one)
	monkeypatch.setattr(rv, 'copy_command', working)
	put_text(r_job.monitor, name, 'can be read now')
	one.events([(False, 'modify', name, None)])
	assert_sizes(one)
	assert one.info.vault_info_dict[1].size == len('held in both')


def test_a_refused_hard_link_counts_the_copy_it_makes(r_job, run, monkeypatch):
	put_text(r_job.monitor, 'f', 'f' * 300)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	def refused(*args, **kwargs):
		raise OSError(errno.EMLINK, 'too many links')
	monkeypatch.setattr(rv.os, 'link', refused)
	os.rename(os.path.join(r_job.monitor, 'f'), os.path.join(r_job.monitor, 'g'))
	one.events([(False, 'move', 'g', 'f')])
	assert_sizes(one)
	assert one.info.vault_info_dict[0][3:] == (300, 2)


def test_a_forward_link_removed_with_its_entry_counts_no_inode(r_job, run, monkeypatch):
	put_text(r_job.monitor, 'f', 'f' * 300)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	# removed from the tree by hand once the batch has handed it over
	real_hand_over = rv.hand_over
	def then_by_hand(*args, **kwargs):
		writer = real_hand_over(*args, **kwargs)
		os.remove(writer.path('f'))
		return writer
	monkeypatch.setattr(rv, 'hand_over', then_by_hand)
	try:
		os.remove(os.path.join(r_job.monitor, 'f'))
		one.events([(False, 'delete', 'f', None)])
	finally:
		monkeypatch.undo()
	# version 0 read as holding it until the hand did that, as the view plugin saw
	assert any("'f'" in line for line in take_wrong())
	assert sizes_by_newest_holder(r_job.job_vault)[0] == (0, 1)
	assert one.info.vault_info_dict[0][3:] == (0, 1)


def test_a_forward_text_too_long_counts_what_is_held_real(tmp_path):
	# links cannot hold this deep a path, so the record holds the entries real: folders, hard links of files, hard links of links
	levels = 1500
	job_vault, newest = deep_vault(str(tmp_path), levels)
	deepest = '/'.join(['d'] * levels)
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	assert copy_now(writer, source_file(str(tmp_path)), deepest + '/f') == 0
	assert writer.sizes.result(writer.two_renames) == sizes_by_newest_holder(job_vault)[1]


def test_a_moved_folder_whose_files_the_tree_lets_go_later_counts_them(tmp_path):
	job_vault, newest = deep_vault(str(tmp_path), 3)
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2))
	assert writer.rename('d', 'moved')
	assert writer.sizes.result(writer.two_renames) == sizes_by_newest_holder(job_vault)[1]
	writer.remove_now('moved/d')
	assert writer.sizes.result(writer.two_renames) == sizes_by_newest_holder(job_vault)[1]
	writer.remove_now('moved')
	assert writer.sizes.result(writer.two_renames) == sizes_by_newest_holder(job_vault)[1]


class StaleLinkCount:
	'''An lstat result whose link count is the one before the last drop: what a filesystem that keeps a name's attributes for a second shows.'''
	def __init__(self, st):
		self.st = st

	def __getattr__(self, name):
		return self.st.st_nlink + 1 if name == 'st_nlink' else getattr(self.st, name)


def test_a_filesystem_with_no_exchange_counts_by_the_link_count_it_reads_fresh(tmp_path, monkeypatch):
	# not a pool, so the batch is not "pooled", but with no exchange its records go by two renames and take links_now(); the sizes at the end must take
	# the same, as a filesystem like this (FUSE, NFS) can show an lstat a second old and miss a drop
	job_vault, newest = deep_vault(str(tmp_path), 3)
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	writer = rv.hand_over(job_vault, newest, os.path.join(job_vault, V2), pooled=False)
	assert writer.two_renames is True
	assert writer.rename('d', 'moved')
	writer.remove_now('moved/d')
	wanted = sizes_by_newest_holder(job_vault)[1]
	assert wanted[0] > 0
	with monkeypatch.context() as stale:
		real = os.lstat
		stale.setattr(rv.os, 'lstat', lambda path, *args, **kwargs: StaleLinkCount(real(path, *args, **kwargs)))
		assert writer.sizes.result(writer.two_renames) == wanted


def test_a_move_over_a_folder_counts_the_folder_it_replaces(r_job, run):
	# the rows of the target are the source's by the time it is recorded
	put_text(r_job.monitor, 'src/one', '1' * 100)
	put_text(r_job.monitor, 'dst/old', '2' * 2000)
	put_text(r_job.monitor, 'dst/deep/older', '3' * 3000)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	shutil.rmtree(os.path.join(r_job.monitor, 'dst'))
	os.rename(os.path.join(r_job.monitor, 'src'), os.path.join(r_job.monitor, 'dst'))
	one.backup(OrderedDict([rv_entry(r_job, 'dst/', 'src/')]), touched=None)
	assert_sizes(one)
	assert one.info.vault_info_dict[0].size == 2 * 4096 + 5000 + 4096


def test_a_move_of_a_folder_with_no_files_over_a_folder_counts_the_folder_it_replaces(r_job, run):
	# moved rows of files hold no record, which would send the count to a walk anyway; a moved folder of folders has none of those
	os.makedirs(os.path.join(r_job.monitor, 'src/empty'))
	put_text(r_job.monitor, 'dst/old', '2' * 2000)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	shutil.rmtree(os.path.join(r_job.monitor, 'dst'))
	os.rename(os.path.join(r_job.monitor, 'src'), os.path.join(r_job.monitor, 'dst'))
	one.backup(OrderedDict([rv_entry(r_job, 'dst/', 'src/')]), touched=None)
	assert_sizes(one)
	# dst and its file, src and its folder made anew by hard links
	assert one.info.vault_info_dict[0].size == 4096 + 2000 + 2 * 4096


def test_the_tree_counts_a_moved_file_by_the_record_it_carries(r_job, run):
	# a move with no verification after it: the row carries its record to its new path, as the rename keeps the inode, and the
	# sum of rows counts its bytes there
	put_text(r_job.monitor, 'f', 'f' * 5000)
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	os.rename(os.path.join(r_job.monitor, 'f'), os.path.join(r_job.monitor, 'g'))
	one.backup(OrderedDict([rv_entry(r_job, 'g', 'f')]), touched=None)
	assert one.manifest.lookup('g').kind == 'f' and one.manifest.lookup('g').size == 5000
	assert one.info.vault_info_dict[1].size == 5005


def rv_entry(job, rel, source):
	return os.path.join(job.monitor, rel), rv.BackupEntryValues('2026-11-05T00:00:00', 'move', os.path.join(job.monitor, source))


# --- the commit ---

def test_the_commit_renames_the_previous_list_and_names_it_first(r_job, run, monkeypatch):
	put_text(r_job.monitor, 'f', 'old')
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	old_list = next(iter(lists_of(r_job)))
	order = []
	real_commit = rv.VaultManifest.commit
	def commit(self, version_path=None):
		# the version's commit: one that names no version (the lookups' of fit_to_rows()) writes nothing
		if version_path is not None:
			order.append(('commit', self.previous_list(), set(lists_of(r_job)) == {old_list}))
		return real_commit(self, version_path)
	real_swap, real_rename, real_place = rv.swap_current_version, os.rename, rv.place_change_list
	def swap(*args):
		order.append('swap')
		return real_swap(*args)
	def rename(src, dst, **kwargs):
		if os.path.basename(src) == old_list:
			order.append(('rename', os.path.basename(dst)))
		return real_rename(src, dst, **kwargs)
	def place(*args, **kwargs):
		order.append('place')
		return real_place(*args, **kwargs)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	monkeypatch.setattr(rv, 'swap_current_version', swap)
	monkeypatch.setattr(rv.os, 'rename', rename)
	monkeypatch.setattr(rv, 'place_change_list', place)
	put_text(r_job.monitor, 'f', 'new')
	one.events([(False, 'modify', 'f', None)])
	monkeypatch.undo()
	assert_sizes(one)
	new_name = os.path.basename(rv.change_list_path(os.path.join(r_job.job_vault, folders_of(r_job)[0]), *sizes_by_newest_holder(r_job.job_vault)[0]))
	assert new_name != old_list
	assert order == [('commit', {'from': old_list, 'to': new_name}, True), 'swap', ('rename', new_name), 'place']


def test_the_commit_syncs_nothing_between_the_previous_list_and_the_new_one(r_job, run, monkeypatch):
	# the scan renames the previous list whenever its old name is still there, so a power loss may keep the placement and lose the rename (tests/test_r_scan.py)
	put_text(r_job.monitor, 'f', 'old')
	put_text(r_job.monitor, 'other', 'other')
	one = run(keep_n_versions=0)
	one.backup()
	old_list = next(iter(lists_of(r_job)))
	order = []
	real_rename, real_sync, real_place = os.rename, rv.fsync_vault_folder, rv.place_change_list
	def rename(src, dst, **kwargs):
		if os.path.basename(src) == old_list:
			order.append('rename')
		return real_rename(src, dst, **kwargs)
	def sync(path):
		order.append('sync')
		return real_sync(path)
	def place(*args, **kwargs):
		order.append('place')
		return real_place(*args, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', rename)
	monkeypatch.setattr(rv, 'fsync_vault_folder', sync)
	monkeypatch.setattr(rv, 'place_change_list', place)
	put_text(r_job.monitor, 'f', 'new')
	one.events([(False, 'modify', 'f', None)])
	monkeypatch.undo()
	at = order.index('rename')
	assert order[at:at + 2] == ['rename', 'place']


def test_a_previous_list_that_is_gone_fails_the_attempt_before_the_commit(r_job, run):
	put_text(r_job.monitor, 'f', 'old')
	one = run(keep_n_versions=0)
	one.backup()
	committed_as = one.manifest.conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
	os.remove(os.path.join(r_job.job_vault, next(iter(lists_of(r_job)))))
	put_text(r_job.monitor, 'f', 'new')
	with pytest.raises(rv.JobFailure):
		one.events([(False, 'modify', 'f', None)])
	assert one.manifest.conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone() == committed_as


def normalized(info) -> dict:
	'''{number: the list name it makes}: a scan reads sizes off names, which a commit's numbers round to.'''
	return {number: (entry.path, os.path.basename(rv.change_list_path(entry.path, entry.size, entry.inode))) for number, entry in info.vault_info_dict.items()}


def test_vault_info_after_a_commit_equals_a_fresh_scan(r_job, run):
	one = run()
	one.base()
	for i in range(4):
		put_text(r_job.monitor, 'top.txt', f'top {i} ' * 1000)
		put_text(r_job.monitor, f'n{i}', 'x' * 5000)
		one.events([(False, 'modify', 'top.txt', None), (False, 'create', f'n{i}', None)])
		assert_sizes(one)
		scanned = rv.get_vault_info(r_job.job_vault)
		assert normalized(one.info) == normalized(scanned)
		# and the sums, each from the numbers it holds
		assert one.info.vault_inodes == sum(entry.inode for entry in one.info.vault_info_dict.values())
		assert scanned.vault_inodes == sum(entry.inode for entry in scanned.vault_info_dict.values())
		assert abs(one.info.vault_size - scanned.vault_size) <= 0.01 * one.info.vault_size


# --- the retention loops ---

def nested_tree(monitor):
	# few entries in each folder, so a version of links costs little. 660 rows
	for i in range(10):
		for j in range(65):
			put_text(monitor, f'd{i}/f{j}', 'x')


def test_an_inode_limit_counts_the_batch_not_the_tree(r_job, run):
	# a tree at 66% of the limit: counted twice it would pass it, and every version it may lose would go
	nested_tree(r_job.monitor)
	one = run(keep_n_versions=0, backup_size_limit='i1000')
	one.backup()
	for i in range(3):
		put_text(r_job.monitor, 'd0/f0', f'change {i}')
		one.events([(False, 'modify', 'd0/f0', None)])
		assert_sizes(one)
	assert sorted(folders_of(r_job)) == [0, 1, 2, 3]
	assert one.info.vault_inodes < 1000


def test_an_inode_limit_still_prunes_a_batch_that_would_pass_it(r_job, run):
	nested_tree(r_job.monitor)
	one = run(keep_n_versions=0, backup_size_limit='i1000')
	one.backup()
	put_text(r_job.monitor, 'd0/f0', 'change')
	one.events([(False, 'modify', 'd0/f0', None)])
	assert sorted(folders_of(r_job)) == [0, 1]
	for i in range(400):
		put_text(r_job.monitor, f'new/{i}', 'x')
	# 660 and the links of the one older version, and 401 more: past the limit, until the older version goes
	one.events([(True, 'create', 'new', None)])
	assert sorted(folders_of(r_job)) == [1, 2]
	assert_sizes(one)


def test_a_flat_tree_pays_its_links_against_the_limit(r_job, run):
	# one link per top entry per version: these are real inodes, and a limit that counts them prunes for them
	for i in range(600):
		put_text(r_job.monitor, f'f{i}', 'x')
	one = run(keep_n_versions=0, backup_size_limit='i1000')
	one.backup()
	for i in range(3):
		put_text(r_job.monitor, 'f0', f'change {i}')
		one.events([(False, 'modify', 'f0', None)])
		assert_sizes(one)
	assert len(folders_of(r_job)) == 2


def test_a_batch_that_removes_inodes_leaves_no_room_by_them(r_job, run):
	# they stay in the previous version, so the vault is no smaller: the estimate is floored at 0, and a vault over its limit still prunes
	for i in range(100):
		put_text(r_job.monitor, f'd/f{i}', 'x')
	put_text(r_job.monitor, 'top', 'x')
	one = run(keep_n_versions=0)
	one.backup()
	put_text(r_job.monitor, 'top', 'y')
	one.events([(False, 'modify', 'top', None)])
	assert sorted(folders_of(r_job)) == [0, 1]
	one.options['backup_size_limit'] = f'i{one.info.vault_inodes - 1}'
	shutil.rmtree(os.path.join(r_job.monitor, 'd'))
	one.events([(True, 'delete', 'd', None)])
	assert sorted(folders_of(r_job)) == [1, 2]
	assert_sizes(one)


def test_the_size_limit_loop_prunes_by_the_new_sizes(r_job, run):
	# a version counts what it alone holds, so a limit a little over three files' size keeps three versions of one changing file, and no fewer
	put_random(r_job, 'f', ONE_MIB)
	one = run(keep_n_versions=0, backup_size_limit='3500000')
	one.backup()
	seen = []
	for i in range(1, 7):
		put_random(r_job, 'f', ONE_MIB)
		one.events([(False, 'modify', 'f', None)])
		assert_sizes(one)
		seen.append(sorted(folders_of(r_job)))
	assert seen == [[0, 1], [0, 1, 2], [1, 2, 3], [2, 3, 4], [3, 4, 5], [4, 5, 6]]
	assert one.info.vault_size == sum(sizes_by_newest_holder(r_job.job_vault)[n][0] for n in folders_of(r_job))


# --- the prune ---

def test_a_prune_stops_being_a_version_in_one_call(r_job, run, monkeypatch):
	one = run()
	one.base()
	folder = folders_of(r_job)[0]
	seen = []
	real_rename = rv.os.rename
	def rename(src, dst, **kwargs):
		done = real_rename(src, dst, **kwargs)
		if src == os.path.join(r_job.job_vault, folder):
			# in that one call the version is gone from the vault, whole, into staging, and the listing no longer has it
			listing = rv.read_job_vault(r_job.job_vault, False)
			seen.append((src, os.path.dirname(dst), os.path.isdir(dst), os.path.lexists(src), sorted(listing.versions)))
		return done
	monkeypatch.setattr(rv.os, 'rename', rename)
	oldest = one.info.vault_info_dict[0]
	removed = rv.prune_oldest(one.info.vault_info_dict, r_job.job_name)
	monkeypatch.undo()
	assert seen == [(os.path.join(r_job.job_vault, folder), rv.staging_path(r_job.job_vault), True, False, [1, 2])]
	assert sorted(folders_of(r_job)) == [1, 2]
	assert not any(name.startswith(folder) for name in os.listdir(r_job.job_vault))
	assert os.listdir(os.path.join(r_job.job_vault, rv.STAGING_NAME)) == []
	assert removed == (oldest.size, oldest.inode)
	assert 0 not in one.info.vault_info_dict


def test_a_prune_whose_removal_fails_still_stops_being_a_version(r_job, run, monkeypatch):
	one = run()
	one.base()
	size = one.info.vault_info_dict[0]
	class Failed:
		returncode = 1
		stderr = ['rm: cannot remove: I/O error']
		stdout = []
	monkeypatch.setattr(rv.multiCMD, 'run_command', lambda *args, **kwargs: Failed())
	staged = []
	real_rename = rv.os.rename
	def rename(src, dst, **kwargs):
		if src == size.path:
			staged.append(dst)
		return real_rename(src, dst, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', rename)
	removed = rv.prune_oldest(one.info.vault_info_dict, r_job.job_name)
	monkeypatch.undo()
	assert removed == (size.size, size.inode)
	assert sorted(folders_of(r_job)) == [1, 2]
	assert len(staged) == 1 and os.path.dirname(staged[0]) == rv.staging_path(r_job.job_vault) and os.path.isdir(staged[0])


def test_a_prune_whose_rename_fails_keeps_the_version(r_job, run, monkeypatch):
	one = run()
	one.base()
	def refused(src, dst, **kwargs):
		raise OSError(errno.EIO, 'disk says no')
	monkeypatch.setattr(rv.os, 'rename', refused)
	removed = rv.prune_oldest(one.info.vault_info_dict, r_job.job_name)
	monkeypatch.undo()
	assert removed == (0, 0)
	assert sorted(one.info.vault_info_dict) == [0, 1, 2]
	assert sorted(folders_of(r_job)) == [0, 1, 2]
	assert_sizes(one)


def test_the_last_version_is_never_pruned(r_job, run):
	put_text(r_job.monitor, 'f', 'f')
	one = run()
	one.backup()
	assert rv.prune_oldest(one.info.vault_info_dict, r_job.job_name) == (0, 0)
	assert sorted(folders_of(r_job)) == [0]
	# nor does a batch's keep-N of one, or a limit no version can meet
	put_text(r_job.monitor, 'f', 'g')
	one.events([(False, 'modify', 'f', None)], keep_n_versions=1, backup_size_limit='1')
	assert sorted(folders_of(r_job)) == [0, 1]


def test_a_prune_waits_for_a_history_command(r_job, run, monkeypatch, tmp_path):
	one = run()
	one.base()
	state = tmp_path / 'state'
	state.mkdir()
	monkeypatch.setattr(rv, 'job_lock_path', lambda job_name, name: str(state / f'{job_name}.{name}.lock'))
	fd = os.open(str(state / f'{r_job.job_name}.history.lock'), os.O_CREAT | os.O_RDWR)
	fcntl.flock(fd, fcntl.LOCK_SH)
	try:
		assert rv.prune_oldest(one.info.vault_info_dict, r_job.job_name) == (0, 0)
	finally:
		os.close(fd)
	assert sorted(folders_of(r_job)) == [0, 1, 2]
	# released, the same call removes V0 (a prune that never removed passed: round 0.56.1 spec section 14, t17 F2)
	assert rv.prune_oldest(one.info.vault_info_dict, r_job.job_name) != (0, 0)
	assert sorted(folders_of(r_job)) == [1, 2]


def test_a_prune_on_r_needs_no_secret(r_job, run):
	# the 0.54 prune's secret for its temps, in its file of that name: design R has no temps, and round 0.56 has no code that writes it
	one = run()
	one.base()
	put_text(r_job.monitor, 'top.txt', 'again')
	one.events([(False, 'modify', 'top.txt', None)])
	assert sorted(folders_of(r_job)) == [1, 2, 3]
	assert not os.path.lexists(os.path.join(r_job.job_vault, '.reverberator_prune_salt'))


# ---- round 0.56.3 (spec D9): a file of 1 MiB or more counts what its copy takes, looked at when a version is about to go for its size

SPARSE_LENGTH = 64 * ONE_MIB
# below the length of one sparse file, far above what its copy takes
UNDER_ITS_LENGTH = str(40 * ONE_MIB)


class Cut(BaseException):
	'''A kill at this point of a batch: nothing after it runs.'''


def cut_here(*args, **kwargs):
	raise Cut()


def put_sparse(job, rel):
	'''A file of SPARSE_LENGTH bytes holding 1 MiB in its middle, written anew: random bytes, which a filesystem that compresses keeps whole.'''
	path = os.path.join(job.monitor, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'wb') as f:
		f.truncate(SPARSE_LENGTH)
		f.seek(SPARSE_LENGTH // 2)
		f.write(os.urandom(ONE_MIB))


def change_c(one, text, **options):
	'''A batch of c.txt alone, two bytes long in every version.'''
	put_text(one.job.monitor, 'c.txt', text)
	one.events([(False, 'modify', 'c.txt', None)], **options)


def newest_of(job):
	folders = folders_of(job)
	return os.path.join(job.job_vault, folders[max(folders)])


def room_of(job, rel):
	'''What the newest version's copy at rel takes on the disk, at most its length.'''
	st = os.lstat(os.path.join(newest_of(job), rel))
	return min(st.st_blocks * 512, st.st_size)


def entries_of(job, where='1'):
	'''{path: {column: value}} of the committed rows, None values left out; {} with no database.'''
	path = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	if not os.path.exists(path):
		return {}
	conn = sqlite3.connect(f'file:{path}?immutable=1', uri=True)
	try:
		conn.row_factory = sqlite3.Row
		rows = conn.execute(f'SELECT * FROM entries WHERE {where}').fetchall()
	finally:
		conn.close()
	return {row['path']: {name: row[name] for name in row.keys() if row[name] is not None} for row in rows}


def give_blocks(copy, size):
	'''The vault copy given size bytes of blocks in the hole at its start, its mtime set back: random bytes, which a filesystem that compresses keeps whole.'''
	st = os.lstat(copy)
	with open(copy, 'r+b') as f:
		f.write(os.urandom(size))
	os.utime(copy, ns=(st.st_atime_ns, st.st_mtime_ns))


def rooms_of(job):
	'''{rel: its row's room, None before a look (and in a table with no such column)} of the files of 1 MiB or more.'''
	return {rel: row.get('room') for rel, row in entries_of(job, f"kind = 'f' AND size >= {ONE_MIB}").items()}


def test_a_job_at_its_limit_looks_at_its_large_copies_before_a_version_goes(r_job, run, monkeypatch):
	# FAILS: pruned to two versions at the second batch, the newest list naming 64 MiB. A sparse file (64 MiB long, 1 MiB of data) in V0, a
	# limit of 40 MiB and Keep N 3, then five batches of a small file: V0's own list names the length, as no look is made at a copy; from the
	# batch after it the row counts what the copy takes, and every version Keep N keeps is kept. The batch that looked says in one line what
	# it changed of the vault's size (a look that changes nothing says none: test_the_look_is_made_only_at_the_limit_and_once_a_copy)
	lines = logged_lines(monkeypatch)
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'never.img')
	one = run(backup_size_limit=UNDER_ITS_LENGTH)
	one.backup()
	assert one.info.vault_info_dict[0].size == SPARSE_LENGTH + 2
	assert_sizes(one)
	first = folders_of(r_job)[0]
	named, rooms = [], []
	for n in range(1, 6):
		change_c(one, f'c{n}')
		assert len(folders_of(r_job)) == min(n + 1, 3), n
		assert_sizes(one)
		named.append(one.info.vault_info_dict[n].size - 2)
		rooms.append(rooms_of(r_job)['never.img'])
	room = room_of(r_job, 'never.img')
	assert ONE_MIB <= room < SPARSE_LENGTH // 8 and named == rooms == [room] * 5
	assert [line for line in lines if line.startswith('Counted what the large files of ')] == [
		f'Counted what the large files of {first} take in the vault: vault size {room + 2}, was {SPARSE_LENGTH + 2}']
	assert not [line for line in lines if 'exceeds backup size limit' in line]
	assert [line for line in lines if 'exceeding keep n versions 3' in line]
	assert rows_match_vault(r_job.job_vault) == []


@pytest.mark.parametrize('change', ['rewritten_at_each_batch', 'its_attributes_alone', 'cut_to_five_bytes', 'moved_with_its_folder_then_deleted', 'its_folder_deleted_under_the_limit',
	'its_folder_moved_and_found_by_a_comparison'])
def test_a_large_files_room_follows_it(r_job, run, change):
	# FAILS: [rewritten_at_each_batch, its_folder_deleted_under_the_limit] V0 names the 64 MiB of a copy that takes 1; the others, no room
	# after the look at the limit. A sparse file whose row's room must be its copy's, or none, through each change: another copy at each
	# batch; attributes synced onto the copy, which is then given blocks in one of its holes, as an extended attribute too large for the inode
	# takes blocks of its own, so the room is asked again (kept there, the list and the row would say less than the copy takes); a small file
	# in its place; its folder moved, the row with it, then removed whole. In [its_folder_deleted_under_the_limit] no limit stands, so nothing
	# looked at the copy before its folder went into V0, which that sum of rows names for good (folder_usage(): without its look V0 names the
	# length). And a folder moved into a new one, which only a comparison finds, as its delete and a create: the copy it took into V1 is linked
	# back, and counts there no more
	limit = '0' if change == 'its_folder_deleted_under_the_limit' else UNDER_ITS_LENGTH
	one = run(keep_n_versions=0, backup_size_limit=limit, only_sync_attributes=change == 'its_attributes_alone')
	batches = []
	def checked(rooms):
		batches.append(rooms)
		assert sorted(folders_of(r_job)) == list(range(len(batches)))
		assert_sizes(one)
		assert rows_match_vault(r_job.job_vault) == []
		assert rooms_of(r_job) == rooms
	m = r_job.monitor
	put_text(m, 'c.txt', 'c0')
	put_sparse(r_job, 'd/never.img')
	one.backup()
	checked({'d/never.img': None})
	if change == 'rewritten_at_each_batch':
		for _ in range(3):
			room = room_of(r_job, 'd/never.img')
			put_sparse(r_job, 'd/never.img')
			one.events([(False, 'modify', 'd/never.img', None)])
			checked({'d/never.img': None})
			# d, made real in the version before, with the copy it had
			assert one.info.vault_info_dict[len(batches) - 2].size == 4096 + room
		return
	room = room_of(r_job, 'd/never.img')
	if change != 'its_folder_deleted_under_the_limit':
		change_c(one, 'c1')
		checked({'d/never.img': room})
	if change == 'its_attributes_alone':
		os.chmod(os.path.join(m, 'd/never.img'), 0o600)
		one.events([(False, 'attrib', 'd/never.img', None)])
		checked({'d/never.img': None})
		# by hand, as no extended attribute that large goes on every filesystem (ext4 refuses one of 60,000 bytes)
		give_blocks(os.path.join(newest_of(r_job), 'd/never.img'), ONE_MIB)
		change_c(one, 'c3')
		checked({'d/never.img': room_of(r_job, 'd/never.img')})
		assert room_of(r_job, 'd/never.img') > room
	elif change == 'cut_to_five_bytes':
		put_text(m, 'd/never.img', '12345')
		one.events([(False, 'modify', 'd/never.img', None)])
		checked({})
		assert one.info.vault_info_dict[1].size == 4096 + room
	elif change == 'its_folder_moved_and_found_by_a_comparison':
		inode = os.lstat(os.path.join(newest_of(r_job), 'd/never.img')).st_ino
		os.mkdir(os.path.join(m, 'new'))
		os.rename(os.path.join(m, 'd'), os.path.join(m, 'new/d'))
		one.backup()
		checked({'new/d/never.img': None})
		assert os.lstat(os.path.join(newest_of(r_job), 'new/d/never.img')).st_ino == inode
		assert one.info.vault_info_dict[1].size == 4096
	else:
		folder = 'd'
		if change == 'moved_with_its_folder_then_deleted':
			folder = 'e'
			os.rename(os.path.join(m, 'd'), os.path.join(m, 'e'))
			one.events([(True, 'move', 'e', 'd')])
			checked({'e/never.img': room})
		shutil.rmtree(os.path.join(m, folder))
		one.events([(True, 'delete', folder, None)])
		checked({})
		assert one.info.vault_info_dict[len(batches) - 2].size == 4096 + room


@pytest.mark.parametrize('place', ['deleted_alone', 'rewritten_where_links_are_refused', 'its_folder_deleted_with_its_row_unread', 'its_row_unread'])
def test_each_place_that_counts_a_large_copy_counts_what_it_takes(r_job, run, monkeypatch, place):
	# FAILS: a list names the sparse file's 64 MiB. The places the tests above do not reach, with no limit, so none has a room to read: a file's
	# rename into V0, a copy of it there where hard links are refused, a walk of its folder where its row holds no record, and the sum of the
	# rows itself over such a row, whose copy it looks at
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'd/never.img')
	one = run(keep_n_versions=0)
	one.backup()
	room = room_of(r_job, 'd/never.img')
	if place.endswith('unread'):
		one.manifest.conn.execute(f"UPDATE entries SET {rv.VaultManifest.UNVERIFIED} WHERE path = 'd/never.img'")
	if place == 'its_row_unread':
		change_c(one, 'c1')
		assert_sizes(one)
		assert one.manifest.lookup('d/never.img').kind is None and one.info.vault_info_dict[1].size == 4096 + room + 2
		return
	if place == 'deleted_alone':
		os.remove(os.path.join(r_job.monitor, 'd/never.img'))
		one.events([(False, 'delete', 'd/never.img', None)])
	elif place == 'rewritten_where_links_are_refused':
		refused = []
		def link(*args, **kwargs):
			refused.append(args)
			raise OSError(errno.EMLINK, 'too many links')
		monkeypatch.setattr(rv.os, 'link', link)
		put_sparse(r_job, 'd/never.img')
		one.events([(False, 'modify', 'd/never.img', None)])
		assert refused
	else:
		shutil.rmtree(os.path.join(r_job.monitor, 'd'))
		one.events([(True, 'delete', 'd', None)])
	assert_sizes(one)
	assert one.info.vault_info_dict[0].size == 4096 + room


def test_a_batch_stopped_after_the_look_hands_on_sums_that_agree(r_job, run, monkeypatch):
	# FAILS: the sums name 64 MiB. A batch at its limit that looks, then finds something at the new version's name and stops: what it hands to the
	# next batch counts the newest version alike in its entry and in the vault's sum, or the next would take off what was never added
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'never.img')
	one = run(keep_n_versions=0, backup_size_limit=UNDER_ITS_LENGTH)
	one.backup()
	def taken(*args, **kwargs):
		raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST))
	with monkeypatch.context() as stopping:
		stopping.setattr(rv, 'hand_over', taken)
		with pytest.raises(AssertionError):
			change_c(one, 'c1')
	assert one.info.vault_size == one.info.vault_info_dict[0].size == room_of(r_job, 'never.img') + 2
	change_c(one, 'c2')
	assert sorted(folders_of(r_job)) == [0, 1]
	assert_sizes(one)


@pytest.mark.parametrize('held', ['preallocated', 'blocks_in_an_old_copy'])
def test_a_copy_that_takes_less_or_more_than_its_data_counts_what_it_takes(r_job, run, held):
	# FAILS: no room after the look at the limit, and pruned to two versions by the length. What counts is the copy's own blocks, neither its
	# length nor the data in it: a monitored file of 8 MiB that posix_fallocate() alone made, whose copy is one hole, and a sparse file's copy
	# given blocks for 8 MiB of its holes by hand, as an older copy can hold them for zeros, its times set back
	put_text(r_job.monitor, 'c.txt', 'c0')
	if held == 'preallocated':
		with open(os.path.join(r_job.monitor, 'large'), 'wb') as f:
			os.posix_fallocate(f.fileno(), 0, 8 * ONE_MIB)
	else:
		put_sparse(r_job, 'large')
	one = run(keep_n_versions=0, backup_size_limit=str(6 * ONE_MIB) if held == 'preallocated' else UNDER_ITS_LENGTH)
	one.backup()
	if held == 'blocks_in_an_old_copy':
		give_blocks(os.path.join(newest_of(r_job), 'large'), 8 * ONE_MIB)
	for n in range(1, 4):
		change_c(one, f'c{n}')
		assert sorted(folders_of(r_job)) == list(range(n + 1))
		room = room_of(r_job, 'large')
		assert room < ONE_MIB if held == 'preallocated' else 9 * ONE_MIB <= room < 16 * ONE_MIB
		assert rooms_of(r_job) == {'large': room} and one.info.vault_info_dict[n].size == room + 2
		assert_sizes(one)


@pytest.mark.parametrize('batch', ['under_the_limit', 'the_second_at_the_limit'])
def test_the_look_is_made_only_at_the_limit_and_once_a_copy(r_job, run, monkeypatch, batch):
	# FAILS: no column room, and no look at the limit. Each lstat the daemon makes of a copy of 1 MiB or more by its place in the version that was the
	# newest when the batch began, where the look comes before the hand-over (past it that place holds links): none in a batch under its
	# limit; at the limit, one of each copy with no room, so the batch after it looks only at the copy made since, and the next, at a limit
	# lowered below what the three rooms take, at none, and says nothing of the large files, as that look changes no number
	lines = logged_lines(monkeypatch)
	for rel in ('one.img', 'two.img'):
		put_sparse(r_job, rel)
	put_text(r_job.monitor, 'c.txt', 'c0')
	one = run(keep_n_versions=0, backup_size_limit=str(1 << 30) if batch == 'under_the_limit' else UNDER_ITS_LENGTH)
	one.backup()
	looked, before = [], ['']
	real = os.lstat
	def lstat(path, *args, **kwargs):
		st = real(path, *args, **kwargs)
		# the daemon's own: the ground truth plugin reads every version whole around each batch
		if (sys._getframe(1).f_globals is vars(rv) and stat.S_ISREG(st.st_mode) and st.st_size >= ONE_MIB
				and os.fsdecode(path).startswith(before[0] + '/')):
			looked.append(os.path.relpath(path, before[0]))
		return st
	def looks_of(events):
		before[0] = newest_of(r_job)
		looked.clear()
		with monkeypatch.context() as counting:
			counting.setattr(rv.os, 'lstat', lstat)
			one.events(events)
		return sorted(looked)
	put_text(r_job.monitor, 'c.txt', 'c1')
	put_sparse(r_job, 'three.img')
	events = [(False, 'modify', 'c.txt', None), (False, 'create', 'three.img', None)]
	assert 'room' in columns(r_job)
	if batch == 'under_the_limit':
		assert looks_of(events) == []
		assert rooms_of(r_job) == {'one.img': None, 'two.img': None, 'three.img': None}
		return
	assert looks_of(events) == ['one.img', 'two.img']
	room = {rel: room_of(r_job, rel) for rel in ('one.img', 'two.img', 'three.img')}
	assert rooms_of(r_job) == {**room, 'three.img': None}
	put_text(r_job.monitor, 'c.txt', 'c2')
	assert looks_of(events[:1]) == ['three.img']
	assert rooms_of(r_job) == room
	put_text(r_job.monitor, 'c.txt', 'c3')
	one.options['backup_size_limit'] = str(ONE_MIB)
	lines.clear()
	assert looks_of(events[:1]) == []
	# at its limit: all the older versions but the one before went
	assert sorted(folders_of(r_job)) == [2, 3]
	assert any('exceeds backup size limit' in line for line in lines)
	assert not [line for line in lines if line.startswith('Counted what the large files of ')]


class OneSector:
	'''An lstat result counting one sector: what a filesystem that counts a new file's blocks late shows of it at first.'''
	def __init__(self, st):
		self.st = st

	def __getattr__(self, name):
		return 1 if name == 'st_blocks' else getattr(self.st, name)


def test_a_copy_whose_blocks_are_counted_late_counts_its_length_until_the_next_batch(r_job, run, monkeypatch):
	# FAILS: at the batch after it a version goes by the copy's length. ZFS counts a new file's blocks some seconds after it is written, so
	# during its own batch every look at the new copy here gives one sector: its list names the length all the same, never the sector, which
	# would stay for good, and the next batch, at its limit, what the copy takes
	put_text(r_job.monitor, 'c.txt', 'c0')
	one = run(keep_n_versions=0, backup_size_limit=UNDER_ITS_LENGTH)
	one.backup()
	put_sparse(r_job, 'never.img')
	late = []
	real = os.lstat
	def lstat(path, *args, **kwargs):
		st = real(path, *args, **kwargs)
		if stat.S_ISREG(st.st_mode) and st.st_size >= ONE_MIB and os.fsdecode(path).startswith(r_job.job_vault + '/'):
			late.append(path)
			return OneSector(st)
		return st
	with monkeypatch.context() as counted_late:
		counted_late.setattr(rv.os, 'lstat', lstat)
		one.events([(False, 'create', 'never.img', None)])
	assert late
	assert one.info.vault_info_dict[1].size == SPARSE_LENGTH + 2
	assert_sizes(one)
	change_c(one, 'c2')
	assert sorted(folders_of(r_job)) == [0, 1, 2]
	assert one.info.vault_info_dict[2].size == room_of(r_job, 'never.img') + 2
	assert_sizes(one)


@pytest.mark.parametrize('cut', ['a_new_file', 'the_sparse_file_itself', 'over_a_lost_database'])
def test_a_roll_forward_over_a_list_named_by_lengths_prunes_no_version_that_fits(r_job, run, monkeypatch, cut):
	# FAILS: six of the seven versions go. Seven versions of 0.56.2's with two sparse files, the newest list naming 128 MiB, then a batch cut
	# at the end of its replay, its copies in the tree, and a limit of 100 MiB, of which the vault takes about 2: the roll-forward keeps every
	# version. One that looked and is cut itself before its commit point leaves the rows as it found them; the next one keeps every version
	# too, stores no room, names by lengths, and the batch after it looks again and stores them
	for rel in ('one.img', 'two.img'):
		put_sparse(r_job, rel)
	put_text(r_job.monitor, 'c.txt', 'c0')
	one = run(keep_n_versions=0)
	one.backup()
	for n in range(1, 7):
		change_c(one, f'c{n}')
	one.close()
	one.info = None
	as_0_56_2_left_it(r_job)
	if cut == 'the_sparse_file_itself':
		put_sparse(r_job, 'one.img')
		events = [(False, 'modify', 'one.img', None)]
	else:
		put_text(r_job.monitor, 'new.txt', 'new')
		events = [(False, 'create', 'new.txt', None)]
	with monkeypatch.context() as cutting:
		cutting.setattr(rv, 'record_dirty_entries', cut_here)
		with pytest.raises(Cut):
			one.events(events)
	if cut == 'over_a_lost_database':
		os.remove(os.path.join(r_job.job_vault, rv.MANIFEST_FILE_NAME))
	found = entries_of(r_job)
	one.options['backup_size_limit'] = str(100 * ONE_MIB)
	with monkeypatch.context() as cutting:
		cutting.setattr(rv, 'prepare_change_list', cut_here)
		with pytest.raises(Cut):
			one.backup()
	assert sorted(folders_of(r_job)) == list(range(8))
	assert entries_of(r_job) == found
	one.backup()
	assert sorted(folders_of(r_job)) == list(range(8))
	assert_sizes(one)
	assert rows_match_vault(r_job.job_vault) == []
	assert rooms_of(r_job) == {'one.img': None, 'two.img': None}
	change_c(one, 'c8')
	assert sorted(folders_of(r_job)) == list(range(9))
	assert_sizes(one)
	assert rows_match_vault(r_job.job_vault) == []
	assert rooms_of(r_job) == {rel: room_of(r_job, rel) for rel in ('one.img', 'two.img')}


class FullDisk:
	'''
	A vault database's connection on a disk with no room for the rooms while full() says so: SQLite ends the whole transaction at their write, or
	at the COMMIT that brings them to the disk (at), as it does on a full disk, and says so. Everything else goes through.
	'''
	def __init__(self, conn, full, at='the_write'):
		self.conn = conn
		self.full = full
		self.at = at
		self.stored = False
		self.refused = 0

	def __getattr__(self, name):
		return getattr(self.conn, name)

	def executemany(self, sql, rows):
		rows = list(rows)
		if rows and sql.startswith('UPDATE entries SET room') and self.full():
			if self.at == 'the_write':
				self.refuse()
			self.stored = True
		return self.conn.executemany(sql, rows)

	def execute(self, sql, *args):
		if self.stored and sql == 'COMMIT':
			self.stored = False
			self.refuse()
		return self.conn.execute(sql, *args)

	def refuse(self):
		self.refused += 1
		if self.conn.in_transaction:
			self.conn.execute('ROLLBACK')
		raise sqlite3.OperationalError('database or disk is full')


def on_full_disks(monkeypatch, full, at='the_write') -> list:
	'''Every vault database opened from here on, on a FullDisk of full and at; returns the list they are added to.'''
	disks = []
	real_open = rv.VaultManifest.__init__
	def opened(manifest, *args):
		real_open(manifest, *args)
		manifest.conn = FullDisk(manifest.conn, full, at)
		disks.append(manifest.conn)
	monkeypatch.setattr(rv.VaultManifest, '__init__', opened)
	return disks


@pytest.mark.parametrize('at', ['the_write', 'the_commit'])
def test_a_full_disk_at_the_store_stops_no_backup(r_job, run, monkeypatch, at):
	# FAILS: 'database or disk is full' at the store, and so at every attempt while the disk stays full: at its write, or at its own commit.
	# V0 and V1 with a sparse file, over a limit of 40 MiB by its length alone, so nothing goes that would make room: the store is rolled back
	# and said in one line, the batch commits at its first attempt, its list naming the length, and no version goes. With room again the next
	# batch stores the rooms
	lines = logged_lines(monkeypatch)
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'never.img')
	one = run(keep_n_versions=0)
	one.backup()
	change_c(one, 'c1')
	one.close()
	one.options['backup_size_limit'] = UNDER_ITS_LENGTH
	newest = folders_of(r_job)[1]
	full = [True]
	with monkeypatch.context() as filled:
		disks = on_full_disks(filled, lambda: full[0], at)
		change_c(one, 'c2')
	assert sum(disk.refused for disk in disks) == 1
	assert sorted(folders_of(r_job)) == [0, 1, 2]
	assert rooms_of(r_job) == {'never.img': None}
	assert one.info.vault_info_dict[2].size == SPARSE_LENGTH + 2
	assert_sizes(one)
	assert rows_match_vault(r_job.job_vault) == []
	assert [line for line in lines if line.startswith('Cannot store ')] == [
		f'Cannot store what the large files of {newest} take (database or disk is full): the next backup at the limit looks at them again']
	full[0] = False
	change_c(one, 'c3')
	assert sorted(folders_of(r_job)) == [0, 1, 2, 3]
	assert rooms_of(r_job) == {'never.img': room_of(r_job, 'never.img')}
	assert_sizes(one)
	assert rows_match_vault(r_job.job_vault) == []


@pytest.mark.parametrize('where', ['a_row_of_the_replay', 'the_commit'])
def test_a_batch_that_meets_the_full_disk_later_is_finished_by_the_next_attempt(r_job, run, monkeypatch, where):
	# FAILS: no room stands after the failed attempt, as the store was in the transaction of the batch. A batch whose store
	# went through and that met the disk full later, the disk staying full for the rooms: at a row its replay writes, which the next attempt
	# rolls forward, its list naming what the copy takes, as the store was over before the batch began; or at its commit, whose list the next
	# start's scan places, the first comparison then listing the database anew, with no room (measured: nothing is rolled forward). Either way
	# the next attempt commits
	lines = logged_lines(monkeypatch)
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'never.img')
	one = run(keep_n_versions=0)
	one.backup()
	change_c(one, 'c1')
	one.close()
	one.options['backup_size_limit'] = UNDER_ITS_LENGTH
	full = [False]
	real_commit = rv.VaultManifest.commit
	def meet_it(manifest, *args, **kwargs):
		if where == 'the_commit' and not args:
			# the store's own, before the batch's
			return real_commit(manifest)
		full[0] = True
		manifest.rollback()
		raise sqlite3.OperationalError('database or disk is full')
	disks = on_full_disks(monkeypatch, lambda: full[0])
	with monkeypatch.context() as filling:
		if where == 'the_commit':
			filling.setattr(rv.VaultManifest, 'commit', meet_it)
		else:
			filling.setattr(rv, 'record_dirty_entries', meet_it)
		with pytest.raises(sqlite3.OperationalError):
			change_c(one, 'c2')
	assert full[0] and not sum(disk.refused for disk in disks)
	room = {'never.img': room_of(r_job, 'never.img')}
	assert rooms_of(r_job) == room
	one.close()
	one.info = None
	one.backup()
	assert sorted(folders_of(r_job)) == [0, 1, 2]
	rolled = [line for line in lines if line.startswith('Rolling forward ')]
	placed = [line for line in lines if line.startswith('Placing the change list of ')]
	if where == 'the_commit':
		assert not rolled and len(placed) == 1
		assert rooms_of(r_job) == {'never.img': None}
		# the placement names V2 by what its copies take (measure_version()), the rows rebuilt with no room: the suite's plugin, which counts a
		# room only where a row holds one, says so
		ground_truth.WRONG[:] = [line for line in ground_truth.WRONG if 'its list should be' not in line]
	else:
		assert len(rolled) == 1 and not placed
		assert rooms_of(r_job) == room
		assert one.info.vault_info_dict[2].size == room['never.img'] + 2
		assert_sizes(one)
	full[0] = False
	# the look comes at the next batch at its limit: after a placement that is the second one, as V2 is named under the limit
	change_c(one, 'c3')
	change_c(one, 'c4')
	assert sorted(folders_of(r_job)) == [0, 1, 2, 3, 4]
	assert rooms_of(r_job) == {'never.img': room_of(r_job, 'never.img')}
	assert one.info.vault_info_dict[4].size == room_of(r_job, 'never.img') + 2
	assert_sizes(one)


@pytest.mark.parametrize('batch', ['a_batch', 'a_roll_forward'])
def test_a_full_disk_is_freed_by_the_prune_before_the_rooms_are_stored(r_job, run, monkeypatch, batch):
	# FAILS: on 2983807, [a_roll_forward] 'database or disk is full' at the look's write, before any version goes, and so at every attempt;
	# [a_batch] two versions go, by the lengths, as that write is undone. V0, V1 and V2 each hold 4 MiB of f, and V2 a sparse file too: 13 MiB
	# by what the copies take, 76 by the lengths, over a limit of 10, on a disk with no room for the rooms until a version has gone. V0 goes
	# and the batch commits at its first attempt: a batch stores the rooms after it; a roll-forward stores none, its list naming the length,
	# and the next batch looks and stores them
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_random(r_job, 'f', 4 * ONE_MIB)
	put_sparse(r_job, 'never.img')
	one = run(keep_n_versions=0)
	one.backup()
	for _ in range(2):
		put_random(r_job, 'f', 4 * ONE_MIB)
		one.events([(False, 'modify', 'f', None)])
	put_text(r_job.monitor, 'c.txt', 'c3')
	events = [(False, 'modify', 'c.txt', None)]
	if batch == 'a_roll_forward':
		with monkeypatch.context() as cutting:
			cutting.setattr(rv, 'record_dirty_entries', cut_here)
			with pytest.raises(Cut):
				one.events(events)
		one.info = None
	one.close()
	one.options['backup_size_limit'] = str(10 * ONE_MIB)
	oldest = os.path.join(r_job.job_vault, folders_of(r_job)[0])
	with monkeypatch.context() as filled:
		disks = on_full_disks(filled, lambda: os.path.isdir(oldest))
		if batch == 'a_roll_forward':
			one.backup()
		else:
			one.events(events)
	assert disks and not sum(disk.refused for disk in disks)
	assert sorted(folders_of(r_job)) == [1, 2, 3]
	assert_sizes(one)
	if batch == 'a_roll_forward':
		assert rooms_of(r_job) == {'f': None, 'never.img': None}
		change_c(one, 'c4')
		assert sorted(folders_of(r_job)) == [1, 2, 3, 4]
		assert_sizes(one)
	assert rooms_of(r_job) == {rel: room_of(r_job, rel) for rel in ('f', 'never.img')}


def test_a_roll_forward_sums_the_newest_version_as_it_was(r_job, run, monkeypatch):
	# pin: the tree a roll-forward looks at is version n's again (put_back_recorded()), what the cut batch deleted or replaced among it, so the
	# sum of its rows is the whole newest version, as at its commit: with a limit just under the three versions, V0 goes, as with 0.56.2.
	# V0 and V1 each hold 2 MiB of a, V2 the tree: 14 MiB, and the cut batch deleted 8 of them
	put_random(r_job, 'big.img', 8 * ONE_MIB)
	put_random(r_job, 'a', 2 * ONE_MIB)
	one = run(keep_n_versions=0)
	one.backup()
	for _ in range(2):
		put_random(r_job, 'a', 2 * ONE_MIB)
		one.events([(False, 'modify', 'a', None)])
	os.remove(os.path.join(r_job.monitor, 'big.img'))
	with monkeypatch.context() as cutting:
		cutting.setattr(rv, 'record_dirty_entries', cut_here)
		with pytest.raises(Cut):
			one.events([(False, 'delete', 'big.img', None)])
	one.close()
	one.info = None
	one.options['backup_size_limit'] = str(13 * ONE_MIB)
	one.backup()
	assert sorted(folders_of(r_job)) == [1, 2, 3]
	assert_sizes(one)


def test_a_copy_younger_than_the_settle_time_counts_its_room_and_is_looked_at_again(r_job, run, monkeypatch):
	# FAILS: the room is stored at the first look, however young the copy. With the real settle time, a sparse file's copy made moments ago: at
	# each batch at the limit it is counted by its room, so nothing goes, and stored nowhere, so the list names its length and the next batch
	# looks again; a minute later by the daemon's clock it is stored, and the list names what it takes
	monkeypatch.setattr(rv, 'ROOM_SETTLED_SECONDS', REAL_ROOM_SETTLED_SECONDS, raising=False)
	lines = logged_lines(monkeypatch)
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'never.img')
	one = run(keep_n_versions=0, backup_size_limit=UNDER_ITS_LENGTH)
	one.backup()
	for n in (1, 2):
		change_c(one, f'c{n}')
		assert sorted(folders_of(r_job)) == list(range(n + 1))
		assert rooms_of(r_job) == {'never.img': None}
		assert one.info.vault_info_dict[n].size == SPARSE_LENGTH + 2
		assert_sizes(one)
	assert len([line for line in lines if line.startswith('Counted what the large files of ')]) == 2

	class AMinuteLater:
		def __getattr__(self, name):
			return getattr(time, name)

		def time_ns(self):
			return time.time_ns() + 61 * 10 ** 9

	monkeypatch.setattr(rv, 'time', AMinuteLater())
	change_c(one, 'c3')
	assert rooms_of(r_job) == {'never.img': room_of(r_job, 'never.img')}
	assert one.info.vault_info_dict[3].size == room_of(r_job, 'never.img') + 2
	assert sorted(folders_of(r_job)) == [0, 1, 2, 3]
	assert_sizes(one)


def test_a_vault_0_56_2_wrote_keeps_its_versions(r_job, run):
	# FAILS: pruned to two versions at every batch. Three versions as 0.56.2 leaves them, their database with no column room, then a limit of
	# 40 MiB: the start's comparison of the whole tree, then batches, each keeping Keep N's three
	put_text(r_job.monitor, 'c.txt', 'c0')
	put_sparse(r_job, 'never.img')
	one = run()
	one.backup()
	change_c(one, 'c1')
	change_c(one, 'c2')
	one.close()
	one.info = None
	as_0_56_2_left_it(r_job)
	one.options['backup_size_limit'] = UNDER_ITS_LENGTH
	put_text(r_job.monitor, 'c.txt', 'c3')
	one.backup()
	assert sorted(folders_of(r_job)) == [1, 2, 3]
	assert_sizes(one)
	for n in range(4, 7):
		change_c(one, f'c{n}')
		assert sorted(folders_of(r_job)) == [n - 2, n - 1, n]
		assert one.info.vault_info_dict[n].size == room_of(r_job, 'never.img') + 2
		assert_sizes(one)
	assert rows_match_vault(r_job.job_vault) == []


def test_a_copy_counted_short_once_makes_no_list_a_scan_cannot_read(tmp_path):
	# FAILS: on this change without the floor in result(), a size of -1048064, whose change list no scan reads as one, so the vault would be
	# refused until a person renames it. A folder is counted into the version before by its rows, and a file of it that the no-copy move links
	# back is taken off again by a look of its own: where a filesystem counted the copy's blocks late at the first look, more goes off than came
	(tmp_path / 'f').write_text('f')
	sizes = rv.BatchSizes(str(tmp_path))
	sizes.record_dropped(512, 1)
	sizes.linked('f', ONE_MIB, 1)
	name = lambda size: os.path.basename(rv.change_list_path('/v/job/V1--2021-01-01_00-00-00_-0800', size, 0))
	assert rv.parse_change_list_name(name(512 - ONE_MIB)) is None
	assert sizes.result(False) == (0, 0) and rv.parse_change_list_name(name(0)) is not None
