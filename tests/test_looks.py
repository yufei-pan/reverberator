'''What a comparison of the monitored folder opens and reads of each entry, and what it finds by that: each test is a state, then what is seen.'''
import errno
import importlib.util
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import time
from collections import OrderedDict

import pytest
import reverberator as rv
from tests.conftest import REAL_LOOK_SETTLED_SECONDS
from tests.harness import committed_versions, event_entry, header_counter, latest_version, on_folder_open, run_backup, seed_monitor
from tests.test_inner_mounts import _fake_mounts
from tests.test_moves_then_changes import user_xattrs_or_skip
from tests.test_r_scan import cut_once_its_list_has_its_name, root_records  # noqa: F401 (a fixture)

pytestmark = pytest.mark.unit
K = 1 << 10


def put(path, start=b's', middle=b'm', end=b'e', size=300 * K, like=None, mode=None):
	'''A file of size bytes: its first and last 64 KiB and what is between of one letter each, with the times of like, or its own with like='itself'.'''
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'r+b' if like == 'itself' else 'wb') as f:
		st = os.fstat(f.fileno())
		data = bytearray(middle * size)
		data[:64 * K], data[-64 * K:] = start * (64 * K), end * (64 * K)
		f.write(bytes(data[:size]))
	like = st if like == 'itself' else like
	if like is not None:
		os.utime(path, ns=(like.st_atime_ns, like.st_mtime_ns))
	if mode is not None:
		os.chmod(path, mode)


def held(job, rel='a'):
	with open(os.path.join(latest_version(job).path, rel), 'rb') as f:
		return f.read()


def number(job, rel='a'):
	return os.lstat(os.path.join(latest_version(job).path, rel)).st_ino


def first(job, *rels, compared=True, **how):
	'''The files rels (put()) in a first version, and, with compared, a comparison of the whole tree after it, as a start makes one. The first file's path.'''
	for rel in rels or ('a',):
		put(os.path.join(job.monitor, rel), mode=0o640, **how)
	run_backup(job)
	if compared:
		run_backup(job)
	assert len(committed_versions(job)) == 1
	return os.path.join(job.monitor, (rels or ('a',))[0])


@pytest.fixture
def opens(monkeypatch):
	"""(the path, whether its beginning) of each read of a file's first or last bytes, from here on."""
	seen, hash_file = [], rv.hash_file
	def spy(path, size, start=False):
		seen.append((os.fspath(path), start))
		return hash_file(path, size, start=start)
	monkeypatch.setattr(rv, 'hash_file', spy)
	return seen


def names(opens):
	return {os.path.basename(path) for path, _ in opens}


def rows(job):
	"""{rel: its row's look}."""
	conn = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	try:
		return {rel: tuple(look) for rel, *look in conn.execute(f'SELECT path, {", ".join(rv.LOOK_HEADER)} FROM entries ORDER BY path')}
	finally:
		conn.close()


def change_rows(job, statement, *values):
	conn = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	conn.execute(statement, values)
	conn.commit()
	conn.close()


def shown_with(monkeypatch, job, change_time):
	"""The entries below the monitored folder show change_time(their lstat) as their change time, by their path and as they are opened."""
	lstat, fstat = os.lstat, os.fstat
	def told(st):
		kind, (fields, more) = st.__reduce__()
		return kind(fields, {**more, 'st_ctime_ns': change_time(st)})
	def by_path(path, *args, **kwargs):
		st = lstat(path, *args, **kwargs)
		return told(st) if str(path).startswith(job.monitor + '/') else st
	def by_handle(fd):
		return told(fstat(fd)) if os.readlink(f'/proc/self/fd/{fd}').startswith(job.monitor + '/') else fstat(fd)
	monkeypatch.setattr(os, 'lstat', by_path)
	monkeypatch.setattr(os, 'fstat', by_handle)


# ---- what is not opened

@pytest.mark.parametrize('compared', [False, True], ids=['copied', 'compared'])
def test_an_unchanged_tree_is_not_opened(job, opens, monkeypatch, compared):
	# FAILS where a comparison reads the last bytes of each file or lists an entry's attributes, and [copied] where the first one after a first version does
	first(job, 'a', 'd/b', 'd/e/c', compared=compared)
	listed, differ = [], rv.xattrs_differ
	monkeypatch.setattr(rv, 'xattrs_differ', lambda *paths: listed.append(paths) or differ(*paths))
	opens.clear()
	run_backup(job)
	assert opens == [] and listed == []


def test_a_comparison_that_finds_nothing_writes_nothing(job):
	first(job, 'a', 'd/b')
	before = header_counter(job.job_vault)
	run_backup(job)
	assert header_counter(job.job_vault) == before


def test_the_one_file_that_changed_is_the_one_opened(job, opens):
	path = first(job, 'a', 'b', 'd/c')
	put(path, end=b'X', like='itself')
	opens.clear()
	run_backup(job)
	assert held(job)[-1:] == b'X' and names(opens) == {'a'}


def test_a_file_changed_less_than_a_minute_ago_is_opened_again(job, opens, monkeypatch):
	# two changes within a tick of the clock show one time, and a store through a mapping moves none while its page is dirty
	monkeypatch.setattr(rv, 'LOOK_SETTLED_SECONDS', REAL_LOOK_SETTLED_SECONDS)
	path = first(job)
	assert {rel: look[1] for rel, look in rows(job).items()} == {'a': None}
	for _ in range(2):
		opens.clear()
		run_backup(job)
		assert names(opens) == {'a'}
	put(path, end=b'X', like='itself')
	run_backup(job)
	assert len(committed_versions(job)) == 2 and held(job)[-1:] == b'X'


@pytest.mark.parametrize('ago, kept', [(61, True), (59, False), (-3600, False)], ids=['over a minute', 'under a minute', 'in the future'])
def test_a_change_time_is_kept_once_it_is_a_minute_old(ago, kept, monkeypatch):
	monkeypatch.setattr(rv, 'LOOK_SETTLED_SECONDS', REAL_LOOK_SETTLED_SECONDS)
	st = os.lstat(__file__)
	kind, (fields, more) = st.__reduce__()
	at = time.time_ns() - ago * 10 ** 9
	assert rv.look_of(__file__, kind(fields, {**more, 'st_ctime_ns': at}))[:2] == (st.st_ino, at if kept else None)


@pytest.mark.parametrize('change_time', [0, -11644473600 * 10 ** 9], ids=['0', '1601'])
def test_a_file_that_shows_no_change_time_has_its_last_bytes_read_and_no_more(job, opens, monkeypatch, change_time):
	# a read-only image, a FUSE mount or a share that knows none. FAILS where any time that is not the row's has the copy's beginning read too, at every comparison
	path = first(job, compared=False)
	shown_with(monkeypatch, job, lambda st: change_time)
	run_backup(job)
	assert rows(job)['a'][:2] == (os.lstat(path).st_ino, None)
	before = header_counter(job.job_vault)
	opens.clear()
	run_backup(job)
	assert opens == [(path, False)] and len(committed_versions(job)) == 1 and header_counter(job.job_vault) == before
	put(path, end=b'X', like='itself')
	run_backup(job)
	assert held(job)[-1:] == b'X'


def test_files_that_a_mount_numbers_anew_have_their_last_bytes_read_once(job, opens):
	# FAILS where another number alone has the copy read too: a share or a FUSE mount gives each file another one at every mount
	first(job, 'a', 'd/b')
	change_rows(job, 'UPDATE entries SET inode = inode + 7')
	opens.clear()
	run_backup(job)
	assert sorted(opens) == [(os.path.join(job.monitor, rel), False) for rel in ('a', 'd/b')]
	opens.clear()
	run_backup(job)
	assert opens == [] and len(committed_versions(job)) == 1


def test_a_number_that_a_row_cannot_hold_is_kept_all_the_same(job, opens, monkeypatch):
	# FAILS with an OverflowError: a FUSE filesystem gives any of 64 bits
	lstat = os.lstat
	def by_path(path, *args, **kwargs):
		st = lstat(path, *args, **kwargs)
		if not str(path).startswith(job.monitor + '/'):
			return st
		kind, (fields, more) = st.__reduce__()
		return kind((fields[0], fields[1] | 1 << 63, *fields[2:]), more)
	monkeypatch.setattr(os, 'lstat', by_path)
	first(job)
	opens.clear()
	run_backup(job)
	assert opens == []


@pytest.mark.parametrize('event', ['modify', 'attrib', 'create'])
def test_what_a_batch_copied_or_synced_is_not_opened_after_it(job, opens, event):
	# FAILS where a comparison alone keeps what an entry shows
	path = first(job, 'a', 'b')
	if event == 'attrib':
		os.chmod(path, 0o600)
	else:
		put(os.path.join(job.monitor, 'n') if event == 'create' else path, end=b'X')
	run_backup(job, OrderedDict([event_entry(job, 'n' if event == 'create' else 'a', event)]))
	assert len(committed_versions(job)) == 2
	opens.clear()
	run_backup(job)
	assert opens == [] and len(committed_versions(job)) == 2


def moved(job, rel, source):
	"""The batch of one move, of a folder where rel ends with /, and what it touched."""
	paths = [os.path.join(job.monitor, name) for name in (rel, source)]
	event = rv.ChangeEvent(1.0, rel.endswith('/'), 'move', *paths)
	return OrderedDict([event_entry(job, rel, 'move', source)]), rv.touched_scopes([event], job.monitor)


def test_a_moved_folder_is_not_opened_by_its_batch(job, opens):
	# FAILS where its rows lose what their entries showed, or a comparison reads the last bytes of each file: a rename read all that is in the folder
	first(job, 'd/a', 'd/e/b')
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'n'))
	entries, touched = moved(job, 'n/', 'd/')
	opens.clear()
	run_backup(job, entries, touched=touched)
	assert opens == [] and os.listdir(latest_version(job).path) == ['n']


def test_a_file_that_was_moved_and_given_another_mode_is_not_opened_after_its_batch(job, opens):
	# FAILS where the sync of a moved file keeps nothing of it
	path = first(job)
	os.rename(path, os.path.join(job.monitor, 'n'))
	os.chmod(os.path.join(job.monitor, 'n'), 0o600)
	entries, _ = moved(job, 'n', 'a')
	run_backup(job, entries)
	assert os.lstat(os.path.join(latest_version(job).path, 'n')).st_mode & 0o777 == 0o600
	opens.clear()
	run_backup(job)
	assert opens == [] and len(committed_versions(job)) == 2


@pytest.mark.parametrize('alike', [True, False])
def test_a_file_that_a_deleted_one_is_linked_for_is_not_opened_after_it(job, opens, monkeypatch, alike):
	# FAILS where a linked file keeps nothing of the one that was opened for it, or has its attributes gone through once more, which its compare read
	path = first(job, 'd/a', 'b')
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(path, os.path.join(job.monitor, 'n/a'))
	if not alike:
		put(os.path.join(job.monitor, 'n/a'), middle=b'X', like='itself')
	links, link_kept = [], rv.TreeWriter.link_kept
	monkeypatch.setattr(rv.TreeWriter, 'link_kept', lambda *args: links.append(link_kept(*args)) or links[-1])
	gone_through, give_left_out = [], rv.give_left_out
	monkeypatch.setattr(rv, 'give_left_out', lambda source, *args: gone_through.append(source) or give_left_out(source, *args))
	run_backup(job, OrderedDict([event_entry(job, 'd/a', 'delete'), event_entry(job, 'n/', 'create')]))
	assert links == [True] * alike and held(job, 'n/a')[100 * K:100 * K + 1] == (b'm' if alike else b'X')
	assert len(gone_through) == (not alike)
	opens.clear()
	run_backup(job)
	assert opens == [] and len(committed_versions(job)) == 2


@pytest.mark.parametrize('how', ['attrib', 'move'])
def test_a_link_whose_times_are_synced_keeps_no_look(job, monkeypatch, how):
	# FAILS where the sync puts a look on a link's row, which no comparison asks for
	seed_monitor(job, {'a': 'x'})
	path = os.path.join(job.monitor, 'l')
	os.symlink('a', path)
	run_backup(job)
	run_backup(job)
	assert rows(job)['l'] == rv.NO_LOOK
	synced, file_meta = [], rv.TreeWriter.file_meta
	monkeypatch.setattr(rv.TreeWriter, 'file_meta', lambda self, source, rel, failed: synced.append(rel) or file_meta(self, source, rel, failed))
	# nothing of a link but its times can be changed here, which the check before a batch passes over
	monkeypatch.setattr(rv, 'entries_all_drop_out', lambda *args, **kwargs: False)
	if how == 'move':
		rel = 'm'
		os.rename(path, os.path.join(job.monitor, rel))
		os.utime(os.path.join(job.monitor, rel), ns=(10 ** 18, 10 ** 18), follow_symlinks=False)
		run_backup(job, moved(job, rel, 'l')[0])
	else:
		rel = 'l'
		run_backup(job, OrderedDict([event_entry(job, rel, 'attrib')]))
	assert synced == [rel] and rows(job)[rel] == rv.NO_LOOK


# ---- what is found all the same

def exchange(one, other):
	os.rename(one, one + '.aside')
	os.rename(other, one)
	os.rename(one + '.aside', other)


@pytest.mark.parametrize('event', ['attrib', 'modify'])
def test_a_row_keeps_what_the_file_showed_that_was_copied(job, monkeypatch, event):
	# another file stands at the name for the one opening. FAILS where the row gets what the path shows then or later: the copy is that of one, with the numbers of the other
	path = first(job, middle=b'V')
	other = job.monitor + '.other'
	put(other, middle=b'O', like=os.lstat(path), mode=0o644)
	os.chmod(path, 0o600)
	inodes = {'V': os.lstat(path).st_ino, 'O': os.lstat(other).st_ino}
	opening, turned = rv.Opened.__init__, []
	def opened(self, name, root):
		if name != path or turned:
			return opening(self, name, root)
		turned.append(1)
		exchange(path, other)
		try:
			opening(self, name, root)
		finally:
			exchange(path, other)
	monkeypatch.setattr(rv.Opened, '__init__', opened)
	run_backup(job, OrderedDict([event_entry(job, 'a', event)]))
	assert turned
	# (an attribute event takes the other for the file with new attributes, as its size, time and both ends are the copy's)
	assert held(job)[100 * K:100 * K + 1] == (b'O' if event == 'modify' else b'V') and rows(job)['a'][0] == inodes['O']


def test_a_copy_that_fails_keeps_nothing(job, monkeypatch):
	# FAILS where the row gets what was opened as the copy is queued: it said that the change was backed up
	path = first(job)
	put(path, end=b'X', like='itself')
	with monkeypatch.context() as patch:
		patch.setattr(rv.CopyGroup, 'ended', lambda self, copy: ('source', OSError(errno.EIO, os.strerror(errno.EIO))))
		run_backup(job, OrderedDict([event_entry(job, 'a', 'modify')]))
	assert held(job)[-1:] == b'e' and rows(job)['a'] == rv.NO_LOOK
	run_backup(job)
	assert held(job)[-1:] == b'X'


def test_a_file_changed_while_it_is_copied_is_opened_again(job, monkeypatch):
	# its event comes later, or never, as on a share. FAILS where the row gets what the file shows once its copy is made
	path = first(job)
	put(path, middle=b'M')
	place = rv.TreeWriter.place
	def placed(self, *args):
		put(path, end=b'X', like='itself')
		return place(self, *args)
	with monkeypatch.context() as patch:
		patch.setattr(rv.TreeWriter, 'place', placed)
		run_backup(job, OrderedDict([event_entry(job, 'a', 'modify')]))
	assert held(job)[-1:] == b'e'
	run_backup(job)
	assert held(job)[-1:] == b'X'


def test_a_clock_set_back_hides_nothing(job, opens, monkeypatch):
	# the row's time lies in the future then, and so does the one a change gives: it counts as none
	path = first(job)
	monkeypatch.setattr(rv, 'LOOK_SETTLED_SECONDS', 86400)
	put(path, end=b'E', like='itself')
	run_backup(job)
	assert held(job)[-1:] == b'E'
	opens.clear()
	run_backup(job)
	assert opens and len(committed_versions(job)) == 2


def test_a_folder_swapped_while_down_is_found(job):
	# files of one size, time and last bytes would be taken for each other by those alone, and the folder's own change time says nothing of its files
	seed_monitor(job, {'site/v': '1.2.3', 'new/v': '1.2.4'})
	for rel in ('site/v', 'new/v'):
		os.utime(os.path.join(job.monitor, rel), (10 ** 9, 10 ** 9))
	run_backup(job)
	run_backup(job)
	os.rename(os.path.join(job.monitor, 'site'), os.path.join(job.monitor, 'old'))
	os.rename(os.path.join(job.monitor, 'new'), os.path.join(job.monitor, 'site'))
	run_backup(job)
	assert held(job, 'site/v') == b'1.2.4'


# ---- extended attributes, which no event told of

def marked(job, *rels):
	"""The value of user.k on each of rels in the newest version."""
	return [os.getxattr(os.path.join(latest_version(job).path, rel), 'user.k') for rel in rels]


def mark(job, *rels, value=b'v'):
	for rel in rels:
		os.setxattr(os.path.join(job.monitor, rel), 'user.k', value)


@pytest.mark.parametrize('rel', ['a', 'd'])
def test_an_attribute_set_while_down_is_found_once(job, opens, rel):
	first(job, 'a', 'd/b')
	user_xattrs_or_skip(job.monitor)
	mark(job, rel)
	run_backup(job)
	assert marked(job, rel) == [b'v']
	opens.clear()
	run_backup(job)
	run_backup(job)
	assert opens == [] and len(committed_versions(job)) == 2


def test_an_attribute_set_while_down_in_a_folder_that_a_batch_moves_is_in_that_batch(job):
	# the start's walk met the folder as gone, so the move's own batch is the first to compare it
	first(job, 'd/a', 'd/e/b')
	user_xattrs_or_skip(job.monitor)
	mark(job, 'd/e/b')
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'n'))
	entries, touched = moved(job, 'n/', 'd/')
	run_backup(job, entries, touched=touched)
	assert marked(job, 'n/e/b') == [b'v']


def test_an_attribute_set_through_another_name_outside_the_folder_is_found(job):
	path = first(job)
	user_xattrs_or_skip(job.monitor)
	os.link(path, job.monitor + '.other')
	run_backup(job)
	os.setxattr(job.monitor + '.other', 'user.k', b'v')
	run_backup(job)
	assert marked(job, 'a') == [b'v']


def test_a_tree_put_in_the_monitored_ones_place_is_told_apart_by_its_entries(job):
	# as another disk at the path, which holds a copy of the tree with other attributes: alike in size and time
	first(job, 'a', 'd/b', size=10)
	user_xattrs_or_skip(job.monitor)
	other = job.monitor + '.other'
	subprocess.run(['cp', '-a', job.monitor, other], check=True)
	os.rename(job.monitor, job.monitor + '.gone')
	os.rename(other, job.monitor)
	mark(job, 'a', 'd', 'd/b')
	run_backup(job)
	assert marked(job, 'a', 'd', 'd/b') == [b'v'] * 3


@pytest.mark.parametrize('error', [errno.ENOSPC, errno.EPERM], ids=['said', 'silent'])
@pytest.mark.parametrize('rel', ['a', 'd'])
def test_an_attribute_that_the_vault_refuses_comes_to_rest(job, monkeypatch, rel, error):
	# FAILS where the row keeps nothing of an entry whose attribute was refused: a version that changes nothing at every comparison
	first(job, 'a', 'd/b')
	user_xattrs_or_skip(job.monitor)
	setxattr = os.setxattr
	def refusing(path, *args, **kwargs):
		# the program's own record of the monitored root is no attribute of an entry: as root it is set on the vault too, and stays
		if str(path).startswith(job.vault) and args[0] != rv.ROOT_META_XATTR:
			raise OSError(error, os.strerror(error))
		return setxattr(path, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', refusing)
	for value in (b'1', b'2'):
		mark(job, rel, value=value)
		for _ in range(3):
			run_backup(job)
		count = len(committed_versions(job))
		for _ in range(3):
			run_backup(job)
		assert len(committed_versions(job)) == count


@pytest.mark.parametrize('sync', [True, False], ids=['synced', 'copied'])
def test_files_that_show_no_change_time_and_an_attribute_that_the_vault_refuses_are_at_rest(job, monkeypatch, sync):
	# FAILS where a time that is not the row's has the attributes compared, whatever it is: a version that changes nothing at every comparison, and with Only Sync Attributes off a copy of every file
	user_xattrs_or_skip(job.monitor)
	for rel in 'abc':
		put(os.path.join(job.monitor, rel))
	mark(job, *'abc')
	setxattr, place = os.setxattr, rv.TreeWriter.place
	def refusing(path, name, *args, **kwargs):
		if str(path).startswith(job.vault) and name == 'user.k':
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP))
		return setxattr(path, name, *args, **kwargs)
	def placed(self, temp, *args):
		# cp gave it here, where one onto a vault that refuses it leaves it out
		if 'user.k' in os.listxattr(temp):
			os.removexattr(temp, 'user.k')
		return place(self, temp, *args)
	monkeypatch.setattr(os, 'setxattr', refusing)
	monkeypatch.setattr(rv.TreeWriter, 'place', placed)
	shown_with(monkeypatch, job, lambda st: 0)
	for _ in range(4):
		run_backup(job, only_sync_attributes=sync)
	assert len(committed_versions(job)) == 1


@pytest.mark.parametrize('mounts', [True, False], ids=['with_the_file_of_inner_mounts', 'with_none'])
def test_an_attribute_set_before_a_cut_backups_list_is_placed_is_found(job, root_records, mounts):  # noqa: F811
	cut_once_its_list_has_its_name(job)
	user_xattrs_or_skip(job.monitor)
	rel = next(name for name in sorted(os.listdir(job.monitor)) if os.path.isfile(os.path.join(job.monitor, name)))
	mark(job, rel)
	if not mounts:
		os.remove(os.path.join(job.job_vault, rv.INNER_MOUNTS_FILE_NAME))
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2, 3]
	run_backup(job)
	assert marked(job, rel) == [b'v']


def test_an_attribute_set_before_a_cut_batch_is_rolled_forward_is_found(job):
	seed_monitor(job, {'x': 'x', 'd/x.txt': 'x'})
	user_xattrs_or_skip(job.monitor)
	version = run_backup(job)[-1]
	mark(job, 'x', 'd', 'd/x.txt')
	manifest = rv.VaultManifest(job.job_vault)
	try:
		rv.hand_over(job.job_vault, version, os.path.join(job.job_vault, 'V1--2030-01-01_00-00-00_+0000'), manifest)
	finally:
		manifest.close()
	run_backup(job)
	assert marked(job, 'x', 'd', 'd/x.txt') == [b'v'] * 3


def test_attributes_in_a_folder_that_could_not_be_read_for_three_versions_are_found_once_it_can(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'bad/x': 'x', 'bad/d/y': 'y'})
	user_xattrs_or_skip(job.monitor)
	run_backup(job)
	mark(job, 'bad/x', 'bad/d', 'bad/d/y')
	bad, broken = os.path.join(job.monitor, 'bad'), [True]
	def fail():
		if broken[0]:
			raise OSError(errno.EIO, os.strerror(errno.EIO), bad)
	on_folder_open(monkeypatch, bad, fail)
	for n in range(3):
		seed_monitor(job, {'a.txt': str(n)})
		run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
		run_backup(job)
	broken[0] = False
	run_backup(job)
	assert marked(job, 'bad/x', 'bad/d', 'bad/d/y') == [b'v'] * 3


def test_an_attribute_set_in_a_folder_left_unwatched_is_found_by_the_next_comparison(job):
	# a folder whose watch failed raises no event, and the batches from elsewhere meanwhile compare nothing of it: its rows keep their looks
	seed_monitor(job, {'a.txt': 'a', 'quiet/x': 'x', 'quiet/d/y': 'y'})
	user_xattrs_or_skip(job.monitor)
	run_backup(job)
	mark(job, 'quiet/x', 'quiet/d', 'quiet/d/y')
	for n in range(2):
		seed_monitor(job, {'a.txt': str(n)})
		run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]), touched=rv.touched_scopes([rv.ChangeEvent(1.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None)], job.monitor))
	assert not os.listxattr(os.path.join(latest_version(job).path, 'quiet/x'))
	run_backup(job)
	assert marked(job, 'quiet/x', 'quiet/d', 'quiet/d/y') == [b'v'] * 3


def test_an_attribute_set_on_an_inner_disk_while_it_was_out_is_found_once_it_is_back(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	user_xattrs_or_skip(job.monitor)
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job)
	disk, aside = os.path.join(job.monitor, 'disk'), job.monitor + '.aside'
	os.rename(disk, aside)
	os.mkdir(disk)
	_fake_mounts(monkeypatch, job, [])
	for n in range(2):
		seed_monitor(job, {'a.txt': str(n)})
		run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	os.setxattr(os.path.join(aside, 'f.txt'), 'user.k', b'v')
	os.rmdir(disk)
	os.rename(aside, disk)
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job)
	assert marked(job, 'disk/f.txt') == [b'v']


def test_a_full_comparison_reads_xattrs_only_of_entries_changed_since_they_were_backed_up(job, monkeypatch):
	from tests.test_restore_in_place import root_meta_store
	# the root's record kept (as root keeps it), so the full comparison's check of the root reads the root's names
	root_meta_store(monkeypatch)
	files = [os.path.join(job.monitor, f'f{i}.txt') for i in range(5)]
	seed_monitor(job, {os.path.basename(path): 'x' for path in files})
	run_backup(job)
	time.sleep(0.02)                                        # past the clock's tick in which the files were made
	os.chmod(files[2], os.stat(files[2]).st_mode)           # a new ctime, nothing else
	calls = []
	real = os.listxattr
	monkeypatch.setattr(os, 'listxattr', lambda path, *a, **kw: calls.append(path) or real(path, *a, **kw))
	run_backup(job)
	# the entries under the root are read for the one whose ctime is new; the root's own names once, by the check before the locks (the run
	# finds no entries, so it never reaches the look under them), compared with the newest version's record (spec 8), and by no comparison
	assert [path for path in calls if path.startswith(job.monitor + '/')] == [files[2]]
	assert calls.count(os.path.realpath(job.monitor)) == 1


# ---- a file of another owner than its copy

@pytest.fixture
def owners(monkeypatch):
	"""One user runs the tests: the last three bits of a file's mode are its owner here, which cp keeps as it keeps an owner, and a chmod is the chown."""
	def told(look):
		def asked(*args, **kwargs):
			st = look(*args, **kwargs)
			kind, (fields, more) = st.__reduce__()
			return kind((*fields[:4], fields[0] & 7, *fields[5:]), more)
		return asked
	monkeypatch.setattr(os, 'lstat', told(os.lstat))
	monkeypatch.setattr(os, 'fstat', told(os.fstat))


def born_or_skip(path):
	"""For a test that tells two files apart by when they were made, on a filesystem that says it."""
	if rv.birth_time(path, os.lstat(path)) is None:
		pytest.skip('a filesystem that gives no birth time')


def replaced(path, start=b's'):
	"""Another file at path, of another owner, alike in size, time and last bytes, and in its first ones with no start given."""
	put(path + '.new', start=start, middle=b'N', like=os.lstat(path), mode=0o644)
	os.rename(path + '.new', path)


@pytest.mark.parametrize('live', [False, True], ids=['start', 'event'])
def test_another_file_of_another_owner_is_copied_though_both_its_ends_are_alike(job, owners, live):
	# FAILS where the ends alone decide: the copy of the file that was there got the new owner
	path = first(job)
	born_or_skip(path)
	inode = number(job)
	replaced(path)
	run_backup(job, OrderedDict([event_entry(job, 'a', 'attrib')]) if live else None)
	assert len(committed_versions(job)) == 2 and number(job) != inode and held(job)[100 * K:100 * K + 1] == b'N'


def test_another_file_moved_to_the_name_is_copied(job, owners):
	# FAILS where a move asks the ends alone: the entry that moved in the version got the owner of the file that stands there now
	path = first(job, 'a', 'b')
	born_or_skip(path)
	inode = number(job)
	os.rename(path, os.path.join(job.monitor, 'n'))
	replaced(os.path.join(job.monitor, 'n'))
	run_backup(job, OrderedDict([event_entry(job, 'n', 'move', 'a')]), touched=rv.touched_scopes([rv.ChangeEvent(1.0, False, 'move', os.path.join(job.monitor, 'n'), path)], job.monitor))
	assert number(job, 'n') != inode and held(job, 'n')[100 * K:100 * K + 1] == b'N'


@pytest.mark.parametrize('compared', [False, True], ids=['right after the first version', 'after a start'])
@pytest.mark.parametrize('live', [False, True], ids=['start', 'event'])
def test_a_file_given_to_another_owner_is_synced_and_a_live_one_reads_nothing_of_the_vault(job, owners, opens, live, compared):
	# FAILS for the live one where every change of owner has the copy read: a chown of a large tree read all of its copies' ends
	path = first(job, compared=compared)
	if live:
		born_or_skip(path)
	inode = number(job)
	os.chmod(path, 0o644)
	opens.clear()
	run_backup(job, OrderedDict([event_entry(job, 'a', 'attrib')]) if live else None)
	assert number(job) == inode and os.lstat(os.path.join(latest_version(job).path, 'a')).st_mode & 0o777 == 0o644
	assert not live or not any(path.startswith(job.vault) for path, _ in opens)
	opens.clear()
	run_backup(job)
	assert opens == [] and len(committed_versions(job)) == 2


@pytest.mark.parametrize('start, copied', [(b's', False), (b'N', True)], ids=['both ends alike', 'another beginning'])
def test_where_no_birth_time_is_known_the_two_ends_decide(job, owners, monkeypatch, start, copied):
	# as on a share or a FUSE mount that gives none
	monkeypatch.setattr(rv, 'LIBC_STATX', None)
	path = first(job)
	inode = number(job)
	assert rows(job)['a'][2] is None
	replaced(path, start)
	run_backup(job, OrderedDict([event_entry(job, 'a', 'attrib')]))
	assert (number(job) != inode) == copied


def test_a_file_given_away_where_no_birth_time_is_known_any_more_is_synced(job, owners, monkeypatch):
	# FAILS where a time that cannot be had is taken for another one: a copy
	path = first(job)
	born_or_skip(path)
	inode = number(job)
	monkeypatch.setattr(rv, 'LIBC_STATX', None)
	os.chmod(path, 0o644)
	run_backup(job, OrderedDict([event_entry(job, 'a', 'attrib')]))
	assert number(job) == inode


def test_another_file_born_at_the_same_time_is_told_by_its_number(job, owners, monkeypatch):
	# as two files of one unpacking, on a coarse clock. FAILS where the birth time alone vouches: the old copy got the new owner
	monkeypatch.setattr(rv, 'birth_time', lambda *args: 5)
	path = first(job)
	replaced(path, b'N')
	run_backup(job, OrderedDict([event_entry(job, 'a', 'attrib')]))
	assert held(job)[:1] == b'N'


def test_a_birth_time_of_nothing_is_none_known(tmp_path, monkeypatch):
	# as a filesystem that keeps none can answer. FAILS where it is taken for a time, at which each file there was made
	statx = rv.LIBC_STATX
	if statx is None:
		pytest.skip('no statx')
	def of_nothing(*args):
		answer = statx(*args)
		# stx_btime's seconds
		struct.pack_into('=q', args[-1], 80, 0)
		return answer
	monkeypatch.setattr(rv, 'LIBC_STATX', of_nothing)
	path = str(tmp_path / 'f')
	open(path, 'w').close()
	assert rv.birth_time(path, os.lstat(path)) is None


def test_the_size_limit_counts_the_copy_of_another_file_of_another_owner(job, owners):
	# FAILS where the estimate is not told the row: it takes the file for the copy's, given to another owner
	path = first(job)
	born_or_skip(path)
	replaced(path)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert rv.attribs_to_copy(OrderedDict([event_entry(job, 'a', 'attrib')]), manifest, job.monitor, latest_version(job).path) == {path}
	finally:
		manifest.close()


def test_a_file_that_a_mount_numbers_anew_is_not_copied_for_its_new_owner(job, owners):
	path = first(job, 'a', 'd/b')
	inode = number(job)
	change_rows(job, 'UPDATE entries SET inode = inode + 7')
	os.chmod(path, 0o644)
	run_backup(job)
	assert number(job) == inode


def test_a_tree_made_anew_makes_no_version_and_a_later_change_of_owner_no_copy(job, owners):
	path = first(job, 'a', 'b', 'd/c')
	inode = number(job)
	subprocess.run(['cp', '-a', job.monitor, job.monitor + '.new'], check=True)
	shutil.rmtree(job.monitor)
	os.rename(job.monitor + '.new', job.monitor)
	run_backup(job)
	assert len(committed_versions(job)) == 1
	os.chmod(path, 0o644)
	run_backup(job)
	assert number(job) == inode


# ---- the rows of an older release, and a full disk

@pytest.fixture(scope='module')
def release_0567(tmp_path_factory):
	"""reverberator.py as 0.56.7 has it, out of the repository."""
	path = tmp_path_factory.mktemp('release') / 'reverberator_0567.py'
	with open(path, 'wb') as f:
		if subprocess.run(['git', 'show', '0a305015:reverberator.py'], stdout=f, stderr=subprocess.DEVNULL, cwd=os.path.dirname(rv.__file__)).returncode:
			pytest.skip('a copy of the repository without the commit of 0.56.7')
	spec = importlib.util.spec_from_file_location('reverberator_0567', path)
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	# before anything of it runs: a test never syncs the filesystem under the basetemp
	module.LIBC_SYNCFS = lambda fd: 0
	module.GREEN_LIGHT.set()
	assert module.__version__ == '0.56.7'
	yield module
	del sys.modules[spec.name]


def test_back_to_the_release_before_and_forward_again(job, opens, release_0567, monkeypatch):
	# whole backups by 0.56.7 and by this release in turn, each after changes with their times put back: each makes one version of them, none that changes nothing, and the newest is the tree
	monkeypatch.setattr(release_0567, 'sync_vault_filesystems', lambda *args, **kwargs: {})
	user_xattrs_or_skip(job.monitor)
	os.makedirs(job.job_vault, exist_ok=True)
	for n in range(8):
		put(os.path.join(job.monitor, f'd{n % 2}/f{n}'), size=(10 if n % 3 else 200) * K, mode=0o640)
	def back_up(module):
		_, manifest, done = module.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0',
			**({} if module is rv else {'matched_since': time.time_ns()}))
		manifest.close()
		assert done
	for turn, module in enumerate((release_0567, rv, rv, release_0567, release_0567, rv, rv)):
		count = len(committed_versions(job))
		if turn:
			put(os.path.join(job.monitor, 'd1/f1'), end=str(turn).encode(), size=10 * K, like='itself')
			put(os.path.join(job.monitor, f'd0/n{turn}'), size=K)
			os.chmod(os.path.join(job.monitor, 'd0/f2'), 0o600 + turn)
			mark(job, 'd0/f4', value=str(turn).encode())
			os.rename(*(os.path.join(job.monitor, 'd1', name) for name in (('f3', 'moved') if turn % 2 else ('moved', 'f3'))))
		back_up(module)
		assert len(committed_versions(job)) == count + 1, turn
		newest = latest_version(job).path
		assert subprocess.run(['diff', '-r', job.monitor, newest], capture_output=True).stdout == b'', turn
		for rel in ('d0/f2', 'd0/f4'):
			live, kept = (os.path.join(top, rel) for top in (job.monitor, newest))
			assert os.stat(live).st_mode == os.stat(kept).st_mode and not rv.xattrs_differ(live, kept), (turn, rel)
		back_up(module)
		assert len(committed_versions(job)) == count + 1, turn
	opens.clear()
	back_up(rv)
	assert opens == []


def test_a_database_without_the_columns_gets_them_and_each_file_is_read_once(job, opens):
	first(job, 'a', 'd/b')
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	for name in rv.LOOK_HEADER:
		change_rows(job, f'ALTER TABLE entries DROP COLUMN {name}')
	size = os.path.getsize(database)
	rv.VaultManifest(job.job_vault).close()
	assert os.path.getsize(database) == size
	opens.clear()
	run_backup(job)
	# the last and the first bytes of each file, and the first of each copy
	assert len(opens) == 6 and len(committed_versions(job)) == 1
	assert all(None not in look[:2] for look in rows(job).values())
	opens.clear()
	run_backup(job)
	assert opens == []


def test_a_full_disk_costs_the_next_comparison_its_reads_and_no_attempt(job, opens, monkeypatch, capsys):
	first(job, 'a', 'b')
	change_rows(job, 'UPDATE entries SET inode = NULL, ctime_ns = NULL')
	commit = rv.VaultManifest.commit
	def full(self, version_path=None):
		if version_path is None and self.conn.in_transaction and self.conn.execute('SELECT 1 FROM entries WHERE inode IS NOT NULL').fetchone():
			raise sqlite3.OperationalError('database or disk is full')
		return commit(self, version_path)
	capsys.readouterr()
	with monkeypatch.context() as patch:
		patch.setattr(rv.VaultManifest, 'commit', full)
		run_backup(job)
	assert ''.join(capsys.readouterr()).count('Cannot note which files are as the vault holds them (database or disk is full)') == 1
	assert len(committed_versions(job)) == 1 and rows(job)['a'][:2] == (None, None)
	run_backup(job)
	opens.clear()
	run_backup(job)
	assert opens == []


def test_the_looks_of_a_large_tree_are_put_on_their_rows_in_parts(job, opens, monkeypatch):
	# FAILS where the second part begins anew, or the parts are one transaction, which would hold a command's lock too long
	first(job, *(f'd/{n}' for n in range(7)), size=10)
	change_rows(job, 'UPDATE entries SET inode = NULL, ctime_ns = NULL')
	monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', 3)
	begun, begin, keep_looks = [], rv.VaultManifest.begin, rv.VaultManifest.keep_looks
	def keeping(self):
		with monkeypatch.context() as patch:
			patch.setattr(rv.VaultManifest, 'begin', lambda self: begun.append(1) or begin(self))
			keep_looks(self)
	monkeypatch.setattr(rv.VaultManifest, 'keep_looks', keeping)
	run_backup(job)
	# eight rows, the folder's among them
	assert len(begun) == 3 and all(None not in look[:2] for look in rows(job).values())
	opens.clear()
	run_backup(job)
	assert opens == []


def test_a_second_comparison_over_one_open_database_finds_what_went_since(job):
	# FAILS where what the first one met is not forgotten: the file that went was taken for met
	path = first(job, 'a', 'b', size=10)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		for expected in ({}, {path: 'delete'}):
			found = OrderedDict()
			rv.delta_generate_backup_entries(found, latest_version(job), job.monitor, manifest=manifest, paused=frozenset())
			assert {name: values.event for name, values in found.items()} == expected
			if not expected:
				os.remove(path)
	finally:
		manifest.close()


def cut_before_its_roll_forward(job):
	"""The newest version's tree handed over to the next one, as a batch that was cut before it wrote anything leaves it: the next backup rolls it forward."""
	version = latest_version(job).path
	manifest = rv.VaultManifest(job.job_vault)
	try:
		rv.hand_over(job.job_vault, version, os.path.join(job.job_vault, 'V1--2030-01-01_00-00-00_+0000'), manifest)
	finally:
		manifest.close()


def test_a_roll_forward_writes_no_look_before_its_commit(job, monkeypatch):
	# the first start after an update, where the stop cut a batch, has a look to keep of every row. FAILS where its transaction takes them: the journal grows as large as the database, on a disk that
	# can be full, and a command is locked out from the comparison to the commit
	seed_monitor(job, {f'd{n % 20}/a-file-of-some-name-{n:04}': 'x' for n in range(2000)})
	run_backup(job)
	change_rows(job, 'UPDATE entries SET inode = NULL, ctime_ns = NULL, born = NULL')
	cut_before_its_roll_forward(job)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	begin, commit, seen = rv.VaultManifest.begin, rv.VaultManifest.commit, []
	def small_cache(self, *args):
		# as the rows of a large tree outgrow the page cache: what is written goes to the database before the commit, which locks a reader out
		self.conn.execute('PRAGMA cache_size = 10')
		begin(self, *args)
	def read(self, version_path=None):
		if version_path is not None:
			other = sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=0)
			try:
				other.execute('SELECT value FROM meta').fetchone()
				seen.append(os.path.getsize(database + '-journal') < os.path.getsize(database) // 4)
			except sqlite3.OperationalError as e:
				seen.append(str(e))
			finally:
				other.close()
		commit(self, version_path)
	monkeypatch.setattr(rv.VaultManifest, 'begin', small_cache)
	monkeypatch.setattr(rv.VaultManifest, 'commit', read)
	assert len(run_backup(job)) == 2
	assert seen == [True]
	assert all(None not in look[:2] for look in rows(job).values())


def test_a_batch_keeps_what_its_verification_found_once_it_committed_and_forgets_it(job):
	# FAILS where the looks are not put on their rows after the commit, or what was compared is not forgotten then: the file that went since was taken for met
	first(job, 'd/a', 'd/b', size=10)
	change_rows(job, 'UPDATE entries SET inode = NULL, ctime_ns = NULL')
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'n'))
	entries, touched = moved(job, 'n/', 'd/')
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert rv.do_backup(entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0', touched=touched, manifest=manifest)[2]
		assert all(None not in look[:2] for look in rows(job).values())
		gone = os.path.join(job.monitor, 'n/b')
		os.remove(gone)
		found = OrderedDict()
		rv.delta_generate_backup_entries(found, latest_version(job), job.monitor, manifest=manifest, paused=frozenset())
		assert found[gone].event == 'delete'
	finally:
		manifest.close()


def test_a_file_that_goes_while_a_roll_forward_runs_is_gone_from_its_version(job, monkeypatch):
	# FAILS where what the roll-forward's comparison met is not forgotten: its verification takes the file for met, and the version keeps it
	first(job, 'a', 'b', size=10)
	cut_before_its_roll_forward(job)
	roll_forward = rv.roll_forward_entries
	def then_gone(*args, **kwargs):
		found = roll_forward(*args, **kwargs)
		os.remove(os.path.join(job.monitor, 'b'))
		return found
	monkeypatch.setattr(rv, 'roll_forward_entries', then_gone)
	assert len(run_backup(job)) == 2 and os.listdir(latest_version(job).path) == ['a']


@pytest.mark.parametrize('how', ['emptied', 'told'])
def test_a_person_can_have_every_file_read_once(job, how):
	# a change that no number of the file shows, as on a FAT disk
	path = first(job, 'a', 'd/b')
	put(path, end=b'X', like='itself')
	change_rows(job, "UPDATE entries SET ctime_ns = ?, inode = ? WHERE path = 'a'", os.lstat(path).st_ctime_ns, os.lstat(path).st_ino)
	run_backup(job)
	assert len(committed_versions(job)) == 1
	if how == 'emptied':
		os.truncate(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 0)
	else:
		change_rows(job, 'UPDATE entries SET ctime_ns = NULL')
	run_backup(job)
	assert len(committed_versions(job)) == 2 and held(job)[-1:] == b'X' and held(job, 'd/b')[-1:] == b'e'
	run_backup(job)
	assert len(committed_versions(job)) == 2


# ---- the first and the last 64 KiB

@pytest.mark.parametrize('where', ['start', 'end'])
def test_an_end_rewritten_with_the_time_put_back_is_found(job, where):
	# FAILS for the start where the last bytes alone are compared
	path = first(job, 'a', 'b')
	put(path, **{where: b'X'}, like='itself')
	run_backup(job)
	assert len(committed_versions(job)) == 2 and held(job)[0 if where == 'start' else -1:][:1] == b'X'


def test_a_beginning_rewritten_under_the_old_time_is_found_beside_another_mode(job):
	# FAILS where the beginning is asked only of a file that differs in nothing else: the old copy got the new mode
	path = first(job)
	put(path, start=b'X', like='itself', mode=0o644)
	run_backup(job)
	assert held(job)[:1] == b'X'


def test_a_middle_rewritten_with_the_time_put_back_stays_missed(job):
	# a pin: nothing reads it
	path = first(job)
	put(path, middle=b'M', like='itself')
	run_backup(job)
	assert len(committed_versions(job)) == 1


@pytest.mark.parametrize('at', [0, 40 * K, 100 * K - 1])
def test_a_file_that_the_two_ends_hold_whole_is_compared_whole(job, at):
	# FAILS for the first byte where the last bytes alone are compared
	path = first(job, size=100 * K)
	st = os.lstat(path)
	with open(path, 'r+b') as f:
		f.seek(at)
		f.write(b'X')
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
	run_backup(job)
	assert len(committed_versions(job)) == 2 and held(job)[at:at + 1] == b'X'


def test_a_file_whose_beginning_cannot_be_read_makes_no_version(job, monkeypatch, capsys):
	# FAILS where only its last bytes are read before a version is begun: a version with nothing in it at every comparison
	path = first(job, 'a', 'b')
	put(path, end=b'X', like='itself')
	st, pread, hash_file = os.lstat(path), os.pread, rv.hash_file
	def failing_pread(fd, length, offset):
		if offset == 0 and os.fstat(fd).st_ino == st.st_ino:
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return pread(fd, length, offset)
	def failing_hash(target, size, start=False):
		if start and os.fspath(target) == path:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return hash_file(target, size, start=start)
	monkeypatch.setattr(os, 'pread', failing_pread)
	monkeypatch.setattr(rv, 'hash_file', failing_hash)
	capsys.readouterr()
	run_backup(job)
	assert len(committed_versions(job)) == 1 and ''.join(capsys.readouterr()).count(f'UNREADABLE: {path}: ') == 1


def test_a_file_whose_row_knows_nothing_is_copied_where_its_beginning_is_another(job):
	# FAILS where its last bytes alone are held against the copy's: the old copy got the new mode
	path = first(job)
	inode = number(job)
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	manifest.set_records([('a', None)])
	manifest.commit()
	manifest.close()
	# what a row holds of its entry goes with its record
	assert rows(job)['a'] == rv.NO_LOOK
	put(path, start=b'X', like='itself', mode=0o644)
	run_backup(job, OrderedDict([event_entry(job, 'a', 'attrib')]))
	assert number(job) != inode and held(job)[:1] == b'X'
