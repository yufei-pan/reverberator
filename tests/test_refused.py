'''An extended attribute that the vault can never hold makes no version, whatever moves the entry's change time; one that it can hold does. The vault's refusal is the kernel's own: no Linux filesystem but HFS+ keeps osx.*, and none but NFS an NFSv4 list. What is
made up is the monitored side's listing, or a label's, which take a filesystem of their own, or root.'''
import errno
import os
import sqlite3
import threading
import time
from collections import OrderedDict, deque

import pytest
import reverberator as rv
from tests.harness import committed_versions, event_entry, latest_version, run_backup
from tests.test_looks import number
from tests.test_moves_then_changes import user_xattrs_or_skip
from tests.test_opened_copies import LIST, acl

pytestmark = pytest.mark.unit


@pytest.fixture(params=[True, False], ids=['synced', 'copied'])
def sync(request):
	return request.param


@pytest.fixture
def shown(monkeypatch):
	'''shown(path, name=value ...) has the entry at path list these attributes beside its own from now on, None for one no more, however it is asked.'''
	more = {}
	listxattr, getxattr = os.listxattr, os.getxattr
	def its(path, follow_symlinks):
		st = os.stat(path, follow_symlinks=follow_symlinks) if not isinstance(path, int) else os.fstat(path)
		return more.get((st.st_dev, st.st_ino), {})
	monkeypatch.setattr(os, 'listxattr', lambda path, *, follow_symlinks=True: sorted({*listxattr(path, follow_symlinks=follow_symlinks), *its(path, follow_symlinks)}))
	def get(path, name, *, follow_symlinks=True):
		own = its(path, follow_symlinks)
		return own[name] if name in own else getxattr(path, name, follow_symlinks=follow_symlinks)
	monkeypatch.setattr(os, 'getxattr', get)
	def show(path, **values):
		st = os.lstat(path)
		own = more.setdefault((st.st_dev, st.st_ino), {})
		own.update({name.replace('__', '.'): value for name, value in values.items()})
		# a change of an attribute moves the entry's change time, which its mode set again does here
		os.chmod(path, st.st_mode & 0o7777)
	return show


def put(job, rel, text='a'):
	path = os.path.join(job.monitor, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)
	return path


def moved(job, *rels):
	'''A hard link of each file made elsewhere, as cp -al makes them, and an entry made and removed in each folder, its time put back: each change time moves, and nothing a version holds.'''
	for rel in rels:
		path = os.path.join(job.monitor, rel)
		st = os.lstat(path)
		if os.path.isdir(path):
			open(os.path.join(path, 'gone'), 'w').close()
			os.remove(os.path.join(path, 'gone'))
			os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
		else:
			os.link(path, f'{job.monitor}.{number(job, rel)}.{st.st_nlink}')
		assert os.lstat(path).st_ctime_ns != st.st_ctime_ns


def rest(job, sync, *rels):
	'''Whether two more comparisons after each entry's change time moved make no version and copy nothing.'''
	count, before = len(committed_versions(job)), [number(job, rel) for rel in rels]
	moved(job, *rels)
	for _ in range(2):
		run_backup(job, only_sync_attributes=sync)
	return len(committed_versions(job)) == count and [number(job, rel) for rel in rels] == before


@pytest.mark.parametrize('name', ['osx__k', 'system__nfs4_acl'])
def test_what_the_vaults_filesystem_keeps_none_of_makes_no_version(job, shown, sync, name):
	# FAILS where a comparison holds the entry's attributes against a copy that can never have one of them: a version that changes nothing after each hard link, and with Only Sync Attributes off a whole copy
	put(job, 'a'), put(job, 'd/b')
	for rel in ('a', 'd'):
		shown(os.path.join(job.monitor, rel), **{name: b'v'})
	run_backup(job, only_sync_attributes=sync)
	for _ in range(2):
		assert rest(job, sync, 'a', 'd')
	# nor its new value, nor its end
	for value in ({name: b'w'}, {}):
		shown(os.path.join(job.monitor, 'a'), **value)
		assert rest(job, sync, 'a', 'd')


def test_a_folder_that_batches_write_in(job, shown, sync):
	put(job, 'd/b')
	shown(os.path.join(job.monitor, 'd'), osx__k=b'v')
	run_backup(job, only_sync_attributes=sync)
	for n in range(2):
		put(job, f'd/n{n}')
		entries = OrderedDict([event_entry(job, f'd/n{n}', 'create')])
		run_backup(job, entries, touched=rv.touched_scopes([rv.ChangeEvent(1.0, False, 'create', os.path.join(job.monitor, f'd/n{n}'), None)], job.monitor), only_sync_attributes=sync)
		assert len(committed_versions(job)) == n + 2 and rest(job, sync, 'd')


def test_rows_of_an_older_release_make_no_version_for_it(job, shown, sync):
	# FAILS where the first start after an update takes what the vault never kept for a change: with Only Sync Attributes off, a copy of the whole tree
	put(job, 'a'), put(job, 'd/b')
	for rel in ('a', 'd', 'd/b'):
		shown(os.path.join(job.monitor, rel), system__nfs4_acl=b'v')
	run_backup(job, only_sync_attributes=sync)
	before = number(job, 'a'), number(job, 'd/b')
	conn = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	conn.execute('UPDATE entries SET inode = NULL, ctime_ns = NULL, born = NULL')
	conn.commit(), conn.close()
	run_backup(job, only_sync_attributes=sync)
	assert len(committed_versions(job)) == 1 and (number(job, 'a'), number(job, 'd/b')) == before


@pytest.mark.parametrize('rel', ['a', 'd'])
def test_what_changes_beside_it_is_in_the_next_version(job, shown, sync, rel):
	user_xattrs_or_skip(job.monitor)
	put(job, 'a'), put(job, 'd/b')
	path = os.path.join(job.monitor, rel)
	held = lambda: {name: os.getxattr(copy, name) for copy in [os.path.join(latest_version(job).path, rel)] for name in os.listxattr(copy)}
	shown(path, osx__k=b'v')
	run_backup(job, only_sync_attributes=sync)
	for value in (b'1', b'2', None):
		count = len(committed_versions(job))
		os.removexattr(path, 'user.k') if value is None else os.setxattr(path, 'user.k', value)
		run_backup(job, only_sync_attributes=sync)
		assert len(committed_versions(job)) == count + 1 and held() == ({} if value is None else {'user.k': value})
		assert rest(job, sync, rel)


@pytest.mark.parametrize('kept', [False, True], ids=['no labels', 'labels'])
def test_a_label_that_each_copy_has_from_its_vault(job, shown, sync, monkeypatch, kept):
	# with SELinux each entry lists a label, on a mount that keeps none that mount's own: FAILS where only a name that the copy lacks is asked for, or [labels] where a new label is not found
	put(job, 'a'), put(job, 'd/b')
	labels, entries = {}, ('a', 'd', 'd/b')
	setxattr = os.setxattr
	def label(path, name, value, flags=0, *, follow_symlinks=True):
		if name != 'security.selinux':
			return setxattr(path, name, value, flags, follow_symlinks=follow_symlinks)
		if not kept:
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP))
		labels[os.path.basename(path)] = value
		shown(path, security__selinux=value)
	monkeypatch.setattr(os, 'setxattr', label)
	for rel in entries:
		shown(os.path.join(job.monitor, rel), security__selinux=b'home_t')
	run_backup(job, only_sync_attributes=sync)
	if not kept:
		for rel in entries:
			shown(os.path.join(latest_version(job).path, rel), security__selinux=b'nfs_t')
	assert rest(job, sync, *entries)
	shown(os.path.join(job.monitor, 'a'), security__selinux=b'etc_t')
	run_backup(job, only_sync_attributes=sync)
	assert len(committed_versions(job)) == (2 if kept else 1)
	assert not kept or os.getxattr(os.path.join(latest_version(job).path, 'a'), 'security.selinux') == b'etc_t'


@pytest.mark.parametrize('name, value', [('system__nfs4_acl', b'A::OWNER@:rw'), ('btrfs__compression', b'zstd')])
def test_what_the_vault_gives_each_copy_of_its_own(job, shown, sync, name, value):
	# an NFSv4 mount shows a list for each entry, and a btrfs folder with a compression property gives it to what is made in it: on the copy alone neither is an attribute that the entry lost
	put(job, 'a'), put(job, 'd/b')
	run_backup(job, only_sync_attributes=sync)
	for rel in ('a', 'd', 'd/b'):
		shown(os.path.join(latest_version(job).path, rel), **{name: value})
	assert rest(job, sync, 'a', 'd', 'd/b')


SECOND = {'system.posix_acl_access': 'trusted.SGI_ACL_FILE', 'system.posix_acl_default': 'trusted.SGI_ACL_DEFAULT'}


@pytest.fixture
def xfs(job, monkeypatch):
	'''A vault on XFS as root sees it, the monitored folder on another filesystem: beside each access list the copy lists the name that XFS keeps it under too, and a removal of that name takes the list.'''
	listxattr, getxattr, removexattr = os.listxattr, os.getxattr, os.removexattr
	held = {second: first for first, second in SECOND.items()}
	def its(path):
		return not isinstance(path, int) and os.fspath(path).startswith(job.vault + '/')
	def of(path, name):
		return held.get(name, name) if its(path) else name
	def listed(path, *, follow_symlinks=True):
		names = listxattr(path, follow_symlinks=follow_symlinks)
		# once each: as root a copy can hold the second name as an attribute of its own, on a disk that is no XFS
		return names + [SECOND[name] for name in names if name in SECOND and SECOND[name] not in names] if its(path) else names
	monkeypatch.setattr(os, 'listxattr', listed)
	monkeypatch.setattr(os, 'getxattr', lambda path, name, *, follow_symlinks=True: getxattr(path, of(path, name), follow_symlinks=follow_symlinks))
	monkeypatch.setattr(os, 'removexattr', lambda path, name, *, follow_symlinks=True: removexattr(path, of(path, name), follow_symlinks=follow_symlinks))


OTHER = acl((1, 6, 0xffffffff), (2, 4, 4242), (4, 0, 0xffffffff), (16, 4, 0xffffffff), (32, 0, 0xffffffff))


def test_a_list_that_the_vault_lists_a_second_time_makes_no_version(job, xfs, sync):
	# FAILS where the second name counts: a version that changes nothing after each hard link and batch, and with Only Sync Attributes off a whole copy
	put(job, 'a'), put(job, 'd/b')
	listed = {'a': 'system.posix_acl_access', 'd': 'system.posix_acl_default'}
	for rel, name in listed.items():
		os.setxattr(os.path.join(job.monitor, rel), name, LIST)
	run_backup(job, only_sync_attributes=sync)
	for _ in range(2):
		assert rest(job, sync, 'a', 'd')
	# a list that did change is in the next version
	for rel, name in listed.items():
		count = len(committed_versions(job))
		os.setxattr(os.path.join(job.monitor, rel), name, OTHER)
		run_backup(job, only_sync_attributes=sync)
		assert len(committed_versions(job)) == count + 1 and os.getxattr(os.path.join(latest_version(job).path, rel), name) == OTHER
		assert rest(job, sync, rel)


def test_a_moved_file_with_such_a_list_keeps_its_copy(job, xfs):
	# FAILS where the second name makes the moved entry differ from the monitored file: with Only Sync Attributes off it is copied whole, and not renamed
	path = put(job, 'a')
	os.setxattr(path, 'system.posix_acl_access', LIST)
	run_backup(job, only_sync_attributes=False)
	before = number(job, 'a')
	os.rename(path, os.path.join(job.monitor, 'b'))
	events = [rv.ChangeEvent(1.0, False, 'move', os.path.join(job.monitor, 'b'), path)]
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor), only_sync_attributes=False)
	assert number(job, 'b') == before and os.getxattr(os.path.join(latest_version(job).path, 'b'), 'system.posix_acl_access') == LIST


@pytest.mark.parametrize('rel', ['a', 'd'])
def test_a_list_that_the_vault_keeps_by_its_second_name_alone(job, shown, sync, monkeypatch, rel):
	# a monitored folder on XFS as root sees it, the vault on a filesystem that keeps trusted names and no access lists: there the second name alone tells the list. FAILS where it counts for nothing beside no first name too: a list
	# that was set, changed or taken away is in no version, and a restore to XFS gives an access back that was taken away. The names are stand-ins: root alone sets the true ones
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(rv, 'LISTED_TWICE', {'user.second': 'osx.first'})
	put(job, 'a'), put(job, 'd/b')
	path = os.path.join(job.monitor, rel)
	os.setxattr(path, 'user.second', b'0')
	shown(path, osx__first=b'0')
	run_backup(job, only_sync_attributes=sync)
	told = {rv.entry_metadata(os.path.join(latest_version(job).path, rel))}
	for n, value in enumerate((b'1', None, b'2', b'3')):
		os.removexattr(path, 'user.second') if value is None else os.setxattr(path, 'user.second', value)
		if n % 2:
			run_backup(job, OrderedDict([event_entry(job, rel + '/' * (rel == 'd'), 'attrib')]), touched=rv.touched_scopes([rv.ChangeEvent(1.0, rel == 'd', 'attrib', path + '/' * (rel == 'd'), None)], job.monitor), only_sync_attributes=sync)
		else:
			run_backup(job, only_sync_attributes=sync)
		copy = os.path.join(latest_version(job).path, rel)
		assert len(committed_versions(job)) == n + 2 and (os.getxattr(copy, 'user.second') if os.listxattr(copy) else None) == value
		assert rest(job, sync, rel)
		told.add(rv.entry_metadata(copy))
	assert len(told) == 5


def test_it_is_said_once(job, shown, capsys, monkeypatch):
	# set while the daemon was down, it is in no version: the WARNING of a copy without it says so
	monkeypatch.setattr(rv, 'REFUSED_ATTRIBUTES_SAID', {})
	for rel in 'abc':
		put(job, rel)
	run_backup(job)
	for rel in 'abc':
		shown(os.path.join(job.monitor, rel), osx__k=b'v')
	capsys.readouterr()
	run_backup(job)
	out = capsys.readouterr()
	assert (out.out + out.err).count('which the vault does not take') == 1 and len(committed_versions(job)) == 1


def test_one_line_names_every_attribute_of_an_entry_that_is_left_out(job, shown, capsys, monkeypatch):
	# FAILS where each name is told alone: the first of them is named and the job says no more of the others
	monkeypatch.setattr(rv, 'REFUSED_ATTRIBUTES_SAID', {})
	put(job, 'a'), put(job, 'b')
	run_backup(job)
	for rel in 'ab':
		shown(os.path.join(job.monitor, rel), **{name: b'v' for name in ('osx__a', 'osx__b', 'osx__c', 'osx__d', 'system__nfs4_acl')})
	capsys.readouterr()
	run_backup(job)
	out = capsys.readouterr()
	lines = [line for line in (out.out + out.err).splitlines() if 'which the vault does not take' in line]
	# a comparison copied nothing
	assert len(lines) == 1 and 'Copied' not in lines[0] and ', '.join(['osx.a', 'osx.b', 'osx.c', 'osx.d', 'system.nfs4_acl']) in lines[0]


def test_it_is_said_once_by_threads_that_meet_it_together(job, shown, capsys, monkeypatch, tmp_path):
	# the compare pool asks many entries at once, and a line is claimed for one job
	class Slow(dict):
		def get(self, *args):
			found = super().get(*args)
			time.sleep(0.01)
			return found
	monkeypatch.setattr(rv, 'REFUSED_ATTRIBUTES_SAID', Slow())
	pairs = []
	for n in range(8):
		path, copy = put(job, f'f{n}'), tmp_path / f'f{n}'
		copy.write_text('a')
		shown(path, osx__k=b'v')
		pairs.append((path, str(copy)))
	together = threading.Barrier(len(pairs))
	def meet(path, copy):
		together.wait()
		assert rv.xattrs_differ(path, copy, 'one') is False
	threads = [threading.Thread(target=meet, args=pair) for pair in pairs]
	capsys.readouterr()
	for thread in threads:
		thread.start()
	for thread in threads:
		thread.join()
	assert rv.xattrs_differ(*pairs[0], 'another') is False
	out = capsys.readouterr()
	# once for each job
	assert (out.out + out.err).count('which the vault does not take') == 2


@pytest.mark.parametrize('name, live', [('user__k', b'1'), ('system__nfs4_acl', b'1'), ('security__ima', None)], ids=['user__k', 'system__nfs4_acl', 'security__ima_gone'])
def test_a_copy_with_another_value_of_such_a_name_is_not_asked(job, shown, monkeypatch, name, live):
	# the copy's own value of a user's attribute or an NFSv4 list is never set again: a server can give a list back otherwise than it took it. nor is anything of the copy asked for a name that the entry lost
	path = put(job, 'a')
	copy = put(job, 'copy')
	if live is not None:
		shown(path, **{name: live})
	shown(copy, **{name: b'2'})
	writes = []
	for call in ('setxattr', 'removexattr'):
		monkeypatch.setattr(os, call, lambda *args, **kwargs: writes.append(args))
	assert rv.xattrs_differ(path, copy) is True and writes == []


def test_the_question_changes_nothing(job):
	path = put(job, 'a')
	user_xattrs_or_skip(job.monitor)
	os.setxattr(path, 'user.k', b'v')
	os.chmod(path, 0o640)
	before = os.lstat(path).st_mode, os.listxattr(path)
	# no btrfs.*: a btrfs keeps them
	assert [rv.never_kept(path, name) for name in ('osx.k', 'system.nfs4_acl', 'user.k', 'user.other', 'system.posix_acl_access')] == [True, True, False, False, False]
	assert (os.lstat(path).st_mode, os.listxattr(path)) == before and os.getxattr(path, 'user.k') == b'v'


def test_the_question_sets_nothing_under_a_name_that_the_copy_lacks(job, monkeypatch):
	# HFS+ answers a set that only a name already there would take as one of a name that it keeps none of, so an attribute added alone on a vault there was in no version
	path, sets = put(job, 'a'), []
	user_xattrs_or_skip(job.monitor)
	monkeypatch.setattr(os, 'setxattr', lambda *args, **kwargs: sets.append(args))
	assert [rv.never_kept(path, name) for name in ('osx.k', 'user.k', 'system.posix_acl_access')] == [True, False, False]
	assert sets == []


@pytest.mark.parametrize('rel', ['a', 'd/'])
def test_an_event_of_it_alone(job, shown, sync, rel, capsys, monkeypatch):
	# the live batch's check before a version asks the vault too
	monkeypatch.setattr(rv, 'REFUSED_ATTRIBUTES_SAID', {})
	put(job, 'a'), put(job, 'd/b')
	run_backup(job, only_sync_attributes=sync)
	path = os.path.join(job.monitor, rel)
	got = []
	for value in (b'v', b'w'):
		shown(path.rstrip('/'), osx__k=value)
		run_backup(job, OrderedDict([event_entry(job, rel, 'attrib')]), touched=rv.touched_scopes([rv.ChangeEvent(1.0, rel.endswith('/'), 'attrib', path, None)], job.monitor), only_sync_attributes=sync)
		got.append(len(committed_versions(job)))
	out = capsys.readouterr()
	assert got == [1, 1] and (out.out + out.err).count("which the vault does not take") == 1
	assert rest(job, sync, rel.rstrip('/'))


def test_a_folder_moved_with_it(job, shown, sync, capsys, monkeypatch):
	# FAILS where the check of a moved folder names it by its handle
	put(job, 'd/b')
	shown(os.path.join(job.monitor, 'd'), osx__k=b'v')
	run_backup(job, only_sync_attributes=sync)
	monkeypatch.setattr(rv, 'REFUSED_ATTRIBUTES_SAID', {})
	capsys.readouterr()
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e'))
	events = [rv.ChangeEvent(1.0, True, 'move', os.path.join(job.monitor, 'e'), os.path.join(job.monitor, 'd'))]
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor), only_sync_attributes=sync)
	out = capsys.readouterr()
	assert len(committed_versions(job)) == 2 and f'Copied {job.monitor}/e' in out.out + out.err and '/proc/' not in out.out + out.err
	assert rest(job, sync, 'e', 'e/b')


def test_a_copy_that_cannot_be_read_is_asked_no_further(job, monkeypatch):
	# a set of an access list with no entry would take away one that the failing look did not show
	path, sets = put(job, 'a'), []
	def failing(*args, **kwargs):
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(os, 'getxattr', failing)
	monkeypatch.setattr(os, 'setxattr', lambda *args, **kwargs: sets.append(args))
	assert rv.never_kept(path, 'system.posix_acl_access') is False and sets == []
