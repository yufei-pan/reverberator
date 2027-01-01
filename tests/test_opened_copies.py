'''What a backup looked at is what it copies: an entry is opened once, through real folders, and read as that, whatever is at its path by then.'''
import contextlib
import errno
import fcntl
import gc
import glob
import os
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests.crash_batches import attempt_events
from tests.harness import committed_versions, create_job, event_entry, held_by_a_lease, is_a_copy, opened_path, wait_until, write_tree

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	rv.REFUSED_ATTRIBUTES_SAID.clear()
	return poll_fast


def backup(job, entries=None, **options):
	settings = dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	settings.update(options)
	_, manifest, committed = rv.do_backup(OrderedDict() if entries is None else entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **settings)
	manifest.close()
	return committed


@pytest.mark.parametrize('moment', ['box', 'home'])
@pytest.mark.parametrize('walk', ['a comparison of the folder', 'the create of the folder'])
def test_a_walk_lists_nothing_through_a_link_above_its_root(tmp_path, monkeypatch, walk, moment):
	# the folder above the walked one is a link as the walk opens it: no name of what it leads to is in a version
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'box/home/a': 'mine', 'other': 'o'})
	if walk == 'a comparison of the folder':
		assert backup(job)
	else:
		os.rename(os.path.join(job.monitor, 'box'), str(tmp_path / 'later'))
		assert backup(job)
		os.rename(str(tmp_path / 'later'), os.path.join(job.monitor, 'box'))
	os.makedirs(tmp_path / 'elsewhere' / 'home' / 'not of the tree')
	box, turned, real = os.path.join(job.monitor, 'box'), [], os.open
	def opening(path, flags, *rest, **options):
		# the walk opens its root: by its whole path, or name by name
		if flags & (os.O_DIRECTORY | os.O_PATH) and not turned and (path == moment or os.fspath(path).rstrip('/') == os.path.join(box, 'home')):
			turned.append(path)
			os.rename(box, str(tmp_path / 'aside'))
			os.symlink(str(tmp_path / 'elsewhere'), box)
		return real(path, flags, *rest, **options)
	if walk == 'a comparison of the folder':
		monkeypatch.setattr(os, 'open', opening)
		backup(job, OrderedDict([event_entry(job, 'box/home/', 'attrib')]), touched=rv.TouchedScopes(['box/home/'], []))
	else:
		# the replay's walk, after the batch's estimate
		replay = rv.do_reverb_backup
		def replaying(*args, **options):
			monkeypatch.setattr(os, 'open', opening)
			return replay(*args, **options)
		monkeypatch.setattr(rv, 'do_reverb_backup', replaying)
		backup(job, OrderedDict([event_entry(job, 'box/home/', 'create')]))
	assert turned
	assert not [name for version in committed_versions(job) for _, folders, _ in os.walk(version) for name in folders if name == 'not of the tree']


def turned_in(monkeypatch, folder, turn, when=lambda: True):
	'''turn() runs once, as a walk is about to open a folder that is in folder, which it has listed by then, once when() is true. Returns a list with what it opened, empty until then.'''
	real, turned = os.open, []
	def opening(path, flags, *rest, **options):
		if not turned and flags & os.O_DIRECTORY and not flags & os.O_PATH and opened_path(path, options.get('dir_fd')).startswith(folder + '/') and when():
			turned.append(path)
			turn()
		return real(path, flags, *rest, **options)
	monkeypatch.setattr(os, 'open', opening)
	return turned


MOVED_FILES = {f'd/{folder}/s/f{n}': 'old' for folder in 'abc' for n in range(4)}
# what another makes where the moved one was: the same folders, with other ones in them
MADE_THERE = {f'd/{folder}/t/g': 'new' for folder in 'abc'}


def made_there(what):
	return dict.fromkeys(MOVED_FILES, 'new') if what == 'made again' else MADE_THERE


def turn_of(tmp_path, job, what):
	folder = os.path.join(job.monitor, 'd')
	def turn():
		if what == 'made again':
			shutil.rmtree(folder)
		else:
			os.rename(folder, str(tmp_path / 'aside'))
		if what != 'moved away':
			write_tree(job.monitor, made_there(what))
	return folder, turn


@pytest.mark.parametrize('what', ['moved away', 'made again', 'moved, another made there'])
@pytest.mark.parametrize('walk', ['a first version', 'its create', 'a comparison'])
def test_a_folder_that_a_walk_is_in_is_walked_as_what_stands_there(tmp_path, monkeypatch, capsys, walk, what):
	# nothing of a folder that went is walked on under its old name, with no line for each entry of it, and what another made in its place is walked like any other
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'k': 'k'})
	if walk != 'a first version':
		assert backup(job)
	write_tree(job.monitor, MOVED_FILES)
	folder, turn = turn_of(tmp_path, job, what)
	capsys.readouterr()
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda monitor_path, message, error=False, **options: lines.append((message, error)))
	# the walk that copies, which has made the folder in its version by then, and not the estimate's before it
	turned = turned_in(monkeypatch, folder, turn, when=lambda: glob.glob(os.path.join(glob.escape(job.job_vault), 'V*', 'd')))
	assert backup(job, OrderedDict([event_entry(job, 'd/', 'create')]) if walk == 'its create' else None)
	assert turned
	out, version = capsys.readouterr().out, committed_versions(job)[-1]
	held = {os.path.relpath(os.path.join(top, name), os.path.join(version, 'd')): open(os.path.join(top, name)).read() for top, _, names in os.walk(os.path.join(version, 'd')) for name in names}
	gone = [message.partition(' was gone when the walk reached it: ')[0] for message, error in lines if not error and ' was gone when the walk reached it: ' in message]
	if what == 'moved away':
		# one line for each folder not opened yet, as for one removed, and none for what is in them
		assert held == {} and sorted(gone) == [f'{folder}/{name}' for name in 'abc'], (gone, out)
		assert not [line for line in out.splitlines() if any(f'{folder}/{name}/s/f' in line for name in 'abc')]
	else:
		assert held == {rel.removeprefix('d/'): data for rel, data in made_there(what).items()} and gone == [], (gone, out)
	assert 'Error' not in out and [message for message, error in lines if error] == []


@pytest.mark.parametrize('what', ['moved away', 'made again'])
def test_a_folder_that_the_watchers_walk_is_in_is_watched_as_what_stands_there(tmp_path, monkeypatch, what):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, MOVED_FILES)
	folder, turn = turn_of(tmp_path, job, what)
	turned = turned_in(monkeypatch, folder, turn)
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda monitor_path, message, error=False, **options: lines.append((message, error)))
	watched, unwatched, irm = {}, set(), rv.inotify_resource_manager()
	with rv.inotify_simple.INotify() as inotify:
		assert rv.initializeFolderWatchers(inotify, job.monitor, watched, irm, rv.inotify_simple.flags.CREATE, unwatched=unwatched) != -1
	assert turned and unwatched == set() and [message for message, error in lines if error] == [], lines
	below = {os.path.relpath(path, folder).rstrip('/') for path in watched.values() if path.startswith(folder + '/')}
	if what == 'moved away':
		# the folders not opened yet are not walked into: none of what is in them is watched, or said to be missing
		assert not [path for path in below if '/' in path] and not [message for message, _ in lines if f'{folder}/a/s' in message], (below, lines)
	else:
		# the first folder was watched before it was opened, so its watch is the old one's: the other two are the new ones', with what is in them
		assert {path for path in below if '/' in path} >= {'b/s', 'c/s'}


def test_the_watchers_walk_goes_back_through_the_folder_that_holds_its_root(tmp_path, monkeypatch):
	# a folder moved in or renamed is walked without following it
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'new/{folder}/far/f': '' for folder in ('c1', 'c2')})
	write_tree(str(tmp_path / 'elsewhere'), {f'{folder}/far/deeper/g': '' for folder in ('c1', 'c2')})
	folder = os.path.join(job.monitor, 'new')
	def turn():
		os.rename(folder, folder + '.old')
		os.symlink(str(tmp_path / 'elsewhere'), folder)
	turned = turned_in(monkeypatch, folder, turn)
	watched, irm = {}, rv.inotify_resource_manager()
	with rv.inotify_simple.INotify() as inotify:
		assert rv.initializeFolderWatchers(inotify, folder, watched, irm, rv.inotify_simple.flags.CREATE, follow_root=False) != -1
		assert turned
		for top, _, _ in os.walk(tmp_path / 'elsewhere'):
			open(os.path.join(top, 'x'), 'w').close()
		assert [watched[event.wd] for event in inotify.read(timeout=100) if event.name == 'x'] == []


class Numbered:
	'''A listing whose entries have a number that no lstat of them shows, as FUSE, CIFS or a mount over a folder give one.'''
	def __init__(self, listing):
		self.listing = listing

	def __iter__(self):
		return (SimpleNamespace(name=entry.name, is_dir=entry.is_dir, inode=lambda: 0) for entry in self.listing)

	def close(self):
		self.listing.close()

	def __enter__(self):
		return self

	def __exit__(self, *error):
		self.close()


@pytest.mark.parametrize('numbers', ['as lstat shows them', 'never the same'])
def test_a_walk_takes_what_stands_there_whatever_the_listings_numbers_say(tmp_path, monkeypatch, numbers):
	# where the number of a folder is not the listing's, it is opened a second time, by its path through real folders: the walk gives the same
	root = str(tmp_path / 'tree')
	write_tree(root, {'a/b/c/f': '', 'a/g': ''})
	os.symlink('a', os.path.join(root, 'link'))
	scandir, init, opened = os.scandir, rv.Opened.__init__, []
	if numbers == 'never the same':
		monkeypatch.setattr(os, 'scandir', lambda path='.': Numbered(scandir(path)))
	monkeypatch.setattr(rv.Opened, '__init__', lambda self, path, at: opened.append(path) or init(self, path, at))
	assert sorted(rel for _, rel, _ in rv.iter_tree_entries(root)) == ['a/', 'a/b/', 'a/b/c/', 'a/b/c/f', 'a/g', 'link']
	assert opened == ([] if numbers == 'as lstat shows them' else [os.path.join(root, rel) for rel in ('a', 'a/b', 'a/b/c')])


def told(path):
	st = os.lstat(path)
	kind = stat.S_IFMT(st.st_mode)
	names = sorted(os.listxattr(path, follow_symlinks=False))
	held = os.readlink(path) if stat.S_ISLNK(st.st_mode) else open(path, 'rb').read() if stat.S_ISREG(st.st_mode) else st.st_rdev
	return kind, None if stat.S_ISLNK(st.st_mode) else stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns, st.st_atime_ns, held, [(name, os.getxattr(path, name, follow_symlinks=False)) for name in names]


def acl(*entries):
	return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', tag, rights, who) for tag, rights, who in entries)


LIST = acl((1, 6, 0xffffffff), (2, 5, 4242), (4, 0, 0xffffffff), (16, 5, 0xffffffff), (32, 0, 0xffffffff))


def odd_entries(folder):
	'''One entry of each kind that a copy can take another way than cp: returns their names.'''
	os.makedirs(folder, exist_ok=True)
	def file(name, data=b'x', mode=0o644, time=1_700_000_000_123_456_789, attributes=()):
		path = os.path.join(folder, name)
		with open(path, 'wb') as f:
			f.write(data)
		for key, value in attributes:
			os.setxattr(path, key, value)
		os.chmod(path, mode)
		os.utime(path, ns=(time, time))
	for mode in (0, 0o400, 0o200, 0o600, 0o640, 0o777, 0o1777, 0o2755, 0o4755, 0o6711):
		if mode & 0o400:
			file(f'mode{mode:o}', mode=mode)
	for size in (0, 1, 4095, 4096, 65536, (256 << 10) - 1, 256 << 10, (256 << 10) + 1, 1 << 20):
		file(f'size{size}', os.urandom(size))
	for time in (0, 1, 2 ** 31 * 10 ** 9 - 1, 2 ** 31 * 10 ** 9, 5 * 10 ** 18):
		file(f'time{time}', time=time)
	file('attributes', attributes=[('user.a', b'1'), ('user.empty', b''), ('user.long', b'v' * 3000)])
	file('listed', attributes=[('system.posix_acl_access', LIST)])
	os.setxattr(os.path.join(folder, 'listed'), 'system.posix_acl_access', LIST)
	os.utime(os.path.join(folder, 'listed'), ns=(10 ** 18, 10 ** 18))
	file("a 'quoted' $name\n", b'odd')
	file(os.fsdecode(b'caf\xe9'), b'odd')
	with open(os.path.join(folder, 'hole'), 'wb') as f:
		f.truncate(3 << 20); f.seek(1 << 20); f.write(b'data')
	for text in ('x', '/nowhere/at/all', 'a\\b', os.fsdecode(b'\xff'), 'l' * 1000):
		name = f'link{len(os.listdir(folder))}'
		os.symlink(text, os.path.join(folder, name))
		os.utime(os.path.join(folder, name), ns=(10 ** 18 + 7, 10 ** 18 + 7), follow_symlinks=False)
	os.mkfifo(os.path.join(folder, 'fifo'), 0o620)
	with contextlib.chdir(folder):
		s = socket.socket(socket.AF_UNIX); s.bind('socket'); s.close()
	for name in ('fifo', 'socket'):
		os.setxattr(os.path.join(folder, name), 'system.posix_acl_access', LIST)
	return sorted(os.listdir(folder))


def test_a_copy_is_what_cp_makes(tmp_path):
	job = create_job(str(tmp_path))
	names = odd_entries(os.path.join(job.monitor, 'd'))
	by_cp = str(tmp_path / 'by_cp')
	before = {name: told(os.path.join(job.monitor, 'd', name)) for name in names}
	os.makedirs(by_cp)
	for name in names:
		subprocess.run(['cp', '-a', '-T', '--reflink=auto', '--sparse=always', os.path.join(job.monitor, 'd', name), os.path.join(by_cp, name)], check=True)
	assert backup(job)
	version = committed_versions(job)[-1]
	assert sorted(os.listdir(os.path.join(version, 'd'))) == names
	for name in names:
		ours, theirs = told(os.path.join(version, 'd', name)), told(os.path.join(by_cp, name))
		# reading moves the source's own access time, so the one of a copy is that of its moment
		assert ours[:5] + ours[6:] == theirs[:5] + theirs[6:] == before[name][:5] + before[name][6:], name
	assert os.stat(os.path.join(version, 'd', 'hole')).st_blocks * 512 < 1 << 20
	assert backup(job) and len(committed_versions(job)) == 1


@pytest.mark.parametrize('call', ['lchown', 'utime'])
def test_a_links_owner_and_times_are_each_tried(tmp_path, monkeypatch, capsys, call):
	# a vault that refuses the owner still takes the times, as cp's two tries
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'k': 'k'})
	os.symlink('nowhere', os.path.join(job.monitor, 'l'))
	os.utime(os.path.join(job.monitor, 'l'), ns=(10 ** 18, 10 ** 18), follow_symlinks=False)
	real, other = getattr(os, call), {'lchown': 'utime', 'utime': 'lchown'}[call]
	tried, second = [], getattr(os, other)
	def refusing(path, *args, **options):
		if isinstance(path, str) and is_a_copy(path):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **options)
	def noting(path, *args, **options):
		if isinstance(path, str) and is_a_copy(path):
			tried.append(path)
		return second(path, *args, **options)
	monkeypatch.setattr(os, call, refusing)
	monkeypatch.setattr(os, other, noting)
	assert backup(job)
	assert len(tried) == 1
	if other == 'utime':
		assert os.lstat(os.path.join(committed_versions(job)[-1], 'l')).st_mtime_ns == 10 ** 18


def test_a_way_that_is_a_link_by_the_time_of_the_copy_is_no_way(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'box/key': 'mine', 'other': 'o'})
	assert backup(job)
	os.makedirs(tmp_path / 'closed')
	(tmp_path / 'closed' / 'key').write_text('closed')
	write_tree(job.monitor, {'box/key': 'changed', 'other': 'o2'})
	real, box = rv.copy_entry, os.path.join(job.monitor, 'box')
	def turned(source, *rest):
		if source.endswith('/key'):
			os.rename(box, str(tmp_path / 'aside')); os.symlink(str(tmp_path / 'closed'), box)
		return real(source, *rest)
	monkeypatch.setattr(rv, 'copy_entry', turned)
	assert backup(job, OrderedDict([event_entry(job, 'box/key', 'modify'), event_entry(job, 'other', 'modify')]))
	version = committed_versions(job)[-1]
	assert open(os.path.join(version, 'box', 'key')).read() == 'mine' and open(os.path.join(version, 'other')).read() == 'o2'


@pytest.mark.parametrize('size', [10, 300 << 10])
def test_the_entry_that_was_opened_is_the_one_that_is_copied(tmp_path, monkeypatch, size):
	# the name is another file's right after it was opened: contents, mode, times and attributes are one file's
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'a' * size, 'g': 'g'})
	path = os.path.join(job.monitor, 'f')
	os.chmod(path, 0o600); os.setxattr(path, 'user.mark', b'first')
	other = str(tmp_path / 'other')
	with open(other, 'w') as f: f.write('b' * size)
	os.chmod(other, 0o666)
	opened = rv.Opened.__init__
	def then_turned(self, name, root=None):
		opened(self, name, root)
		if name == path and os.path.exists(other):
			os.rename(other, path)
	monkeypatch.setattr(rv.Opened, '__init__', then_turned)
	assert backup(job)
	kind, mode, *_, held, attributes = told(os.path.join(committed_versions(job)[-1], 'f'))
	assert (mode, held[:1], len(held), attributes) == (0o600, b'a', size, [('user.mark', b'first')])


def test_nothing_past_the_limit_of_a_path_is_opened_or_walked_into(tmp_path):
	# name by name the kernel takes a longer path, which no look by it then does: it is the folder's one error, and nothing below it
	name, root = 'd' * 250, str(tmp_path)
	handle = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
	for _ in range(4096 // len(name) + 2):
		os.mkdir(name, dir_fd=handle)
		below = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=handle)
		os.close(handle)
		handle = below
	os.close(os.open('f', os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=handle))
	os.close(handle)
	errors, walked = [], []
	walked.extend(path for path, _, _ in rv.iter_tree_entries(root, errors=errors))
	assert [error.errno for _, error in errors] == [errno.ENAMETOOLONG] and max(len(path) for path in walked) <= rv.PATH_LIMIT + 1 + len(name)
	with pytest.raises(OSError) as raised:
		rv.Opened(os.path.join(root, *[name] * (4096 // len(name) + 1)), root)
	assert raised.value.errno == errno.ENAMETOOLONG


def test_no_descriptor_is_left(tmp_path):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {**{f'd{n}/f': 'x' for n in range(50)}, **{f'big{n}': 'y' * (300 << 10) for n in range(20)}})
	assert backup(job)
	held = len(os.listdir('/proc/self/fd'))
	for n in range(3):
		write_tree(job.monitor, {**{f'd{m}/f': f'x{n}' for m in range(50)}, **{f'big{m}': f'{n}' * (300 << 10) for m in range(20)}})
		assert backup(job, OrderedDict([event_entry(job, f'd{m}/f', 'modify') for m in range(50)] + [event_entry(job, f'big{m}', 'modify') for m in range(20)]))
		assert len(os.listdir('/proc/self/fd')) == held


def test_a_vault_that_gives_an_access_list_gives_it_to_no_copy(tmp_path, monkeypatch, capsys):
	# staging has the job folder's default list then, and what is made in staging would have it
	job = create_job(str(tmp_path))
	os.makedirs(job.job_vault, exist_ok=True)
	os.setxattr(job.job_vault, 'system.posix_acl_default', acl((1, 7, 0xffffffff), (2, 5, 4242), (4, 5, 0xffffffff), (16, 5, 0xffffffff), (32, 5, 0xffffffff)))
	write_tree(job.monitor, {'d/closed': 'c'})
	os.chmod(os.path.join(job.monitor, 'd/closed'), 0o600)
	remove = os.removexattr
	def removing(path, name, *rest, **options):
		# XFS answers the removal of a list that is not there with success: stood in for a filesystem that answers ENODATA
		if name == 'system.posix_acl_access' and name not in os.listxattr(path, follow_symlinks=False):
			raise OSError(errno.ENODATA, os.strerror(errno.ENODATA), path)
		return remove(path, name, *rest, **options)
	monkeypatch.setattr(os, 'removexattr', removing)
	assert backup(job)
	copy = os.path.join(committed_versions(job)[-1], 'd/closed')
	assert (os.listxattr(copy), stat.S_IMODE(os.stat(copy).st_mode)) == ([], 0o600)
	# a copy that has no list to lose says nothing of it
	assert 'without all of its metadata' not in capsys.readouterr().out


def test_a_folder_that_gives_an_access_list_gives_it_to_no_copy(tmp_path):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'d/first': 'f'})
	os.setxattr(os.path.join(job.monitor, 'd'), 'system.posix_acl_default', LIST)
	os.remove(os.path.join(job.monitor, 'd', 'first'))
	write_tree(job.monitor, {'d/own': 'o'})
	assert backup(job)
	for name, data in (('closed', 'c'), ('large', 'c' * (300 << 10))):
		write_tree(job.monitor, {f'd/{name}': data})
		path = os.path.join(job.monitor, 'd', name)
		with contextlib.suppress(OSError):
			os.removexattr(path, 'system.posix_acl_access')
		os.chmod(path, 0o600)
	assert backup(job, OrderedDict([event_entry(job, 'd/closed', 'create'), event_entry(job, 'd/large', 'create')]))
	version = committed_versions(job)[-1]
	# XFS lists its own name of a list beside it to root
	assert [name for name in os.listxattr(os.path.join(version, 'd')) if not name.startswith('trusted.SGI_ACL_')] == ['system.posix_acl_default']
	for name in ('closed', 'large'):
		assert (os.listxattr(os.path.join(version, 'd', name)), stat.S_IMODE(os.stat(os.path.join(version, 'd', name)).st_mode)) == ([], 0o600)


@pytest.mark.parametrize('staged', ['after', 'before'], ids=['staging made after the list', 'staging made before it'])
def test_a_copy_keeps_no_access_list_that_its_source_has_not_where_a_disk_of_a_pool_gives_one(tmp_path, monkeypatch, staged):
	# on a pool the default list goes from the group's folder on the one disk where it was made: a copy made on another disk has the folder made anew there, with the list, and gets an access list by it. So it is too
	# where staging was there before the job folder got its list, and gives none itself, while a disk added since makes staging anew under the job folder
	job = create_job(str(tmp_path))
	os.makedirs(job.job_vault, exist_ok=True)
	if staged == 'before':
		os.mkdir(rv.staging_path(job.job_vault))
	# the list lets the group and others do nothing: the copy's mode is cp's to give, and stays where the list goes
	given = acl((1, 7, 0xffffffff), (2, 7, 4242), (4, 0, 0xffffffff), (16, 0, 0xffffffff), (32, 0, 0xffffffff))
	os.setxattr(job.job_vault, 'system.posix_acl_default', given)
	write_tree(job.monitor, {'closed': 'c', 'shared': 's', 'listed': 'l'})
	os.mkfifo(os.path.join(job.monitor, 'fifo'))
	os.symlink('closed', os.path.join(job.monitor, 'link'))
	modes = {'closed': 0o600, 'shared': 0o640, 'fifo': 0o640}
	for name, mode in modes.items():
		os.chmod(os.path.join(job.monitor, name), mode)
	os.setxattr(os.path.join(job.monitor, 'listed'), 'system.posix_acl_access', LIST)
	real = rv.CopyGroup.start
	def start(group, mcae):
		os.setxattr(group.folder, 'system.posix_acl_default', given)
		real(group, mcae)
	monkeypatch.setattr(rv.CopyGroup, 'start', start)
	assert backup(job)
	version = committed_versions(job)[-1]
	def held(name):
		# XFS lists its own name of a list beside it to root
		path = os.path.join(version, name)
		return [kept for kept in os.listxattr(path, follow_symlinks=False) if not kept.startswith('trusted.SGI_ACL_')], stat.S_IMODE(os.lstat(path).st_mode)
	assert {name: held(name) for name in modes} == {name: ([], mode) for name, mode in modes.items()}
	assert os.getxattr(os.path.join(version, 'listed'), 'system.posix_acl_access') == os.getxattr(os.path.join(job.monitor, 'listed'), 'system.posix_acl_access')
	assert os.readlink(os.path.join(version, 'link')) == 'closed'


def staging(job):
	return os.listdir(os.path.join(job.job_vault, rv.STAGING_NAME))


def cp_that_says(monkeypatch, words, code='exit 1', left='half'):
	'''
	From here on the cp that gets a file of a name in words copies all, then leaves its copy with other contents (left, None for none at all) and says the line: {source} and {copy} stand for the two paths as cp
	quotes them. code: how it ends.
	'''
	real, given = rv.copies_command, []
	def command(folder, files):
		given.append([os.path.basename(opened.name) for opened in files])
		script = ['"$@"']
		for opened in files:
			line = words.get(os.path.basename(opened.name))
			if line is not None:
				copy = f'{folder}/{opened.fd}'
				script.append(f'rm -f {shlex.quote(copy)}' if left is None else f'printf {left} > {shlex.quote(copy)}' if left else ':')
				script.append(f'echo {shlex.quote(line.format(source=repr(os.fspath(opened)), copy=repr(copy)))} >&2')
		return real(folder, files) if len(script) == 1 else ['sh', '-c', '; '.join([*script, code]), 'sh', *real(folder, files)]
	monkeypatch.setattr(rv, 'copies_command', command)
	return given


def seeded(tmp_path, names=('f', 'g', "7'x", 'z')):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'proc/self/fd/{name}': 'old' for name in names})
	assert backup(job)
	write_tree(job.monitor, {f'proc/self/fd/{name}': 'newer' for name in names})
	return job, OrderedDict(event_entry(job, f'proc/self/fd/{name}', 'modify') for name in names)


def held(job, name):
	return open(os.path.join(committed_versions(job)[-1], 'proc/self/fd', name)).read()


@pytest.mark.parametrize('line, said', [
	('cp: error reading {source}: Input/output error', 'Input/output error'),
	('cp: cannot open {source} for reading: Permission denied', 'Permission denied'),
	('cp: cannot open {source} for reading: No such file or directory', 'No such file or directory'),
	('went:cp: cannot open {source} for reading: No such file or directory', None),
	('went:cp: cannot open {source} for reading: Stale file handle', None),
	('replaced:cp: skipping file {source}, as it was replaced while being copied', 'as it was replaced'),
	('replaced:cp: error reading {source}: Input/output error', 'Input/output error')])
def test_one_file_that_cannot_be_read_keeps_its_last_copy_and_the_others_are_copied(tmp_path, monkeypatch, capsys, line, said):
	# quietly where the file went after it was opened, which one look at its path tells: a cp's word alone can mean that it does not see the number it was given.
	# the tree's own names look like what cp prints of the files. where cp says that the file was replaced as it copied, as when a pool's mover took it to another disk, its path is looked at again
	job, entries = seeded(tmp_path)
	path, meanwhile, reported = os.path.join(job.monitor, 'proc/self/fd/g'), line[:line.index('cp: ')], set()
	line = line.removeprefix(meanwhile)
	given = cp_that_says(monkeypatch, {'g': line})
	if meanwhile:
		real = rv.finish_copies
		def finishing(pending, *rest, **options):
			goes(path, meanwhile.rstrip(':'))
			return real(pending, *rest, **options)
		monkeypatch.setattr(rv, 'finish_copies', finishing)
	assert backup(job, entries, reported=reported)
	assert [sorted(files) for files in given] == [["7'x", 'f', 'g', 'z']] and [held(job, name) for name in ("7'x", 'f', 'g', 'z')] == ['newer', 'newer', 'old', 'newer']
	out = capsys.readouterr().out
	assert ('UNREADABLE' in out) == (said is not None) and (('unread', path) in reported) == line.endswith('replaced while being copied'), (out, reported)
	if said is not None:
		assert f"UNREADABLE: {path}: {line.format(source=repr(path), copy='')}; keeping its last backed-up copy" in out, out
	assert staging(job) == []


@pytest.mark.parametrize('line, code, no_room', [
	('cp: error writing {copy}: No space left on device', 'exit 1', True),
	('cp: failed to close {copy}: Disk quota exceeded', 'exit 1', True),
	('cp: cannot create regular file {copy}: Permission denied', 'exit 1', False),
	("cp: failed to clone {copy} from {source}: Input/output error", 'exit 1', False),
	('cp: memory exhausted', 'exit 1', False),
	('killed', 'kill -9 $$', False),
	('killed', 'exit 1', False)])
def test_a_copy_that_cannot_be_written_fails_the_attempt_and_no_part_of_it_is_left(tmp_path, monkeypatch, line, code, no_room):
	# nor is any copy of a cp taken that says nothing, or nothing of a file: which of them are whole nothing tells
	job, entries = seeded(tmp_path)
	with monkeypatch.context() as patched:
		cp_that_says(patched, {'g': line}, code)
		with pytest.raises(rv.JobFailure) as failure:
			backup(job, OrderedDict(entries))
	assert rv.out_of_room(failure.value) == no_room and 'into the vault failed' in str(failure.value)
	assert staging(job) == []
	assert backup(job)
	assert {name: held(job, name) for name in ('f', 'g', "7'x", 'z')} == dict.fromkeys(('f', 'g', "7'x", 'z'), 'newer')


@pytest.mark.parametrize('mark', ["'", '"'])
def test_a_vault_path_that_reads_as_a_copys_number_counts_no_line_for_another_file(tmp_path, monkeypatch, mark):
	# what cp says of a copy names the whole path of it, the vault's included: the number is that of the copy, at its end
	job, entries = seeded(tmp_path / f'x{mark}' / 'proc' / 'self' / 'fd' / f'7{mark}')
	cp_that_says(monkeypatch, {'g': 'cp: error writing {copy}: No space left on device'})
	with pytest.raises(rv.JobFailure, match='into the vault failed'):
		backup(job, entries)
	assert staging(job) == []


def test_a_cp_that_does_not_start_fails_the_attempt(tmp_path, monkeypatch):
	job, entries = seeded(tmp_path)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copies_command', lambda folder, files: [str(tmp_path / 'no such program'), folder])
		with pytest.raises(rv.JobFailure, match='into the vault failed: cp exited with') as failure:
			backup(job, OrderedDict(entries))
	# and why, which no line of cp's says
	assert 'no such program' in str(failure.value)
	assert staging(job) == [] and backup(job) and held(job, 'f') == 'newer'


def test_a_cp_that_says_what_names_no_file_fails_the_attempt_with_the_first_of_it(tmp_path, monkeypatch):
	# what multiCMD adds beside cp where it cannot run the command is a traceback: the first line says why
	job, entries = seeded(tmp_path)
	with monkeypatch.context() as patched:
		cp_that_says(patched, {'f': '[Errno 11] Resource temporarily unavailable', 'g': 'Traceback (most recent call last):'}, code='exit 2', left='')
		with pytest.raises(rv.JobFailure) as failure:
			backup(job, OrderedDict(entries))
	assert str(failure.value).endswith('cp exited with 2: [Errno 11] Resource temporarily unavailable')


def test_a_stop_as_a_batch_waits_starts_no_cp(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'a' for n in range(5)})
	given = cp_that_says(monkeypatch, {})
	real = rv.TreeWriter.wait
	def stopped(writer, mcae, poll):
		rv.GREEN_LIGHT.clear()
		return real(writer, mcae, poll)
	monkeypatch.setattr(rv.TreeWriter, 'wait', stopped)
	try:
		assert not backup(job)
	finally:
		rv.GREEN_LIGHT.set()
	assert given == []


@pytest.mark.parametrize('batch', ['a first version', 'a batch of changes'])
def test_a_part_ends_by_what_its_files_hold_and_the_next_begins_anew(tmp_path, monkeypatch, batch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n:02}': 'a' for n in range(12)})
	if batch == 'a batch of changes':
		assert backup(job)
	write_tree(job.monitor, {f'f{n:02}': f'{n:02}' * (32 << 10) for n in range(12)})
	monkeypatch.setattr(rv, 'PART_BYTES', 150 << 10)
	real, parts = rv.finish_copies, []
	def finishing(pending, *rest, **options):
		parts.append(len(pending))
		return real(pending, *rest, **options)
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	assert backup(job, None if batch == 'a first version' else OrderedDict(event_entry(job, f'f{n:02}', 'modify') for n in range(12)))
	parts = [part for part in parts if part]
	# 64 KiB each, so a part holds three at most; one that begins anew holds more than one
	assert sum(parts) == 12 and len(parts) > 2 and all(1 < part <= 3 for part in parts[:-1]), parts


def test_a_leased_file_is_judged_from_what_was_opened(tmp_path, monkeypatch, capsys):
	# an attribute sync reads the file that was opened, by the link in /proc: one under a lease is opened again, waiting, through a handle that cannot block
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'same'})
	assert backup(job)
	before = os.stat(os.path.join(committed_versions(job)[-1], 'f')).st_ino
	path = os.path.join(job.monitor, 'f')
	os.chmod(path, 0o600)
	real, waited, judged = rv.record_vouches, [], []
	def once_asked(fd):
		wait_until(lambda: fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK, timeout=20, message='nothing waited for the file')
		waited.append(True)
		# a holder that takes a moment: only an open that waits for it reads the file
		time.sleep(1)
		fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
	def vouches(record, source, *args, **options):
		# the replay's judgement, not the estimate's look by path before it: the file is taken under a lease as it begins
		if not isinstance(source, rv.Opened):
			return real(record, source, *args, **options)
		with held_by_a_lease(path) as leases:
			releaser = threading.Thread(target=once_asked, args=(leases[0],))
			releaser.start()
			judged.append(real(record, source, *args, **options))
			releaser.join()
		return judged[-1]
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'record_vouches', vouches)
		assert backup(job, OrderedDict([event_entry(job, 'f', 'attrib')]))
	copy = os.path.join(committed_versions(job)[-1], 'f')
	assert waited and judged == [True] and stat.S_IMODE(os.stat(copy).st_mode) == 0o600 and os.stat(copy).st_ino == before
	assert 'UNREADABLE' not in capsys.readouterr().out


def test_a_file_longer_than_the_vault_takes_is_left_out_and_the_others_are_copied(tmp_path, monkeypatch, capsys):
	job, entries = seeded(tmp_path)
	cp_that_says(monkeypatch, {'g': 'cp: error writing {copy}: File too large'})
	assert backup(job, entries)
	assert (held(job, 'f'), held(job, 'g')) == ('newer', 'old') and rv.FILE_TOO_LONG in capsys.readouterr().out


def test_metadata_that_cp_could_not_keep_is_said_and_the_copy_taken(tmp_path, monkeypatch, capsys):
	job, entries = seeded(tmp_path)
	cp_that_says(monkeypatch, {'g': "cp: preserving permissions for {copy}: Operation not supported", 'z': 'nothing of cp'}, left='')
	assert backup(job, entries)
	out = capsys.readouterr().out
	assert (held(job, 'f'), held(job, 'g'), held(job, 'z')) == ('newer',) * 3
	assert out.count('without all of its metadata: cp: preserving permissions for ') == 1 and 'fd/g without all' in out.replace(' to ' + committed_versions(job)[-1] + '/proc/self/fd/g', '')


def test_files_are_gathered_for_one_cp_and_links_need_none(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'keep': 'k'})
	assert backup(job)
	given = cp_that_says(monkeypatch, {})
	links = OrderedDict()
	for n in range(10):
		os.symlink('x', os.path.join(job.monitor, f'l{n}')); links.update([event_entry(job, f'l{n}', 'create')])
	assert backup(job, links) and given == []
	write_tree(job.monitor, {f'd{n % 7}/f{n}': f'{n}' for n in range(200)})
	assert backup(job, OrderedDict(event_entry(job, f'd{n}/', 'create') for n in range(7)))
	assert [len(files) for files in given] == [64, 64, 64, 8]
	version = committed_versions(job)[-1]
	assert all(open(f'{version}/d{n % 7}/f{n}').read() == str(n) for n in range(200))
	given.clear()
	monkeypatch.setattr(rv, 'COPY_BYTES', 1000)
	write_tree(job.monitor, {f'big{n}': 'b' * 600 for n in range(5)})
	assert backup(job, OrderedDict(event_entry(job, f'big{n}', 'create') for n in range(5)))
	assert [len(files) for files in given] == [2, 2, 1] and staging(job) == []


def test_a_batch_holds_no_more_files_open_than_a_sixteenth_of_what_the_process_may(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'd{n % 7}/f{n}': f'{n}' for n in range(300)})
	monkeypatch.setattr(rv.resource, 'getrlimit', lambda what: (400, 400))
	real, open_files = rv.finish_copies, []
	def finishing(pending, *rest, **options):
		open_files.append(len(pending))
		return real(pending, *rest, **options)
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	assert backup(job)
	assert max(open_files) == 25 and sum(open_files) == 300


def open_here():
	'''What each descriptor of this process leads to.'''
	links = []
	for fd in os.listdir('/proc/self/fd'):
		with contextlib.suppress(OSError):
			links.append(os.readlink(f'/proc/self/fd/{fd}'))
	return links


def test_a_file_removed_while_an_earlier_part_waits_is_in_no_version_and_no_removed_file_is_held_longer(tmp_path, monkeypatch):
	# a first version of large files: a part of its copies ends by what their files hold too, so that not all of them are open to its end
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n:02}': f'{n}' * (32 << 10) for n in range(10, 22)})
	paths = {os.path.join(job.monitor, name) for name in os.listdir(job.monitor)}
	monkeypatch.setattr(rv, 'PART_BYTES', 200 << 10)
	real, held, after = rv.TreeWriter.wait, set(), []
	def waiting(writer, mcae, poll):
		if held:
			after.append([link for link in open_here() if link.startswith(job.monitor) and link.endswith(' (deleted)')])
		else:
			held.update(paths & set(open_here()))
			for path in {*(paths - held), min(held)}:
				os.unlink(path)
		return real(writer, mcae, poll)
	monkeypatch.setattr(rv.TreeWriter, 'wait', waiting)
	assert backup(job)
	assert 0 < len(held) < 12 and after and not any(after)
	assert {os.path.join(job.monitor, name) for name in os.listdir(committed_versions(job)[-1])} == held


def test_a_batch_that_may_open_no_more_files_fails_and_says_so(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'f'})
	def opening(self, path, root):
		self.fd = None
		raise OSError(errno.EMFILE, os.strerror(errno.EMFILE), path)
	with monkeypatch.context() as patched:
		patched.setattr(rv.Opened, '__init__', opening)
		with pytest.raises(rv.JobFailure, match=f'opening {job.monitor}/f failed: Too many open files; the next attempt goes on with it'):
			backup(job)
	assert backup(job)


@pytest.mark.parametrize('file', ['went', 'stands'], ids=['the file went', 'the file stands there'])
def test_a_file_that_a_share_says_is_stale_as_it_is_opened_is_gone_only_where_nothing_is_at_its_path(tmp_path, monkeypatch, capsys, file):
	# removed by another machine between the event and the look at what was opened: the same as one that is not there. A share that answers so for a file that stands there, as one whose export went for a while, has
	# not lost it: it has its line, and is looked at again
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'f'})
	assert backup(job)
	write_tree(job.monitor, {'g': 'g'})
	path, opening = os.path.join(job.monitor, 'g'), rv.Opened.__init__
	def stale(self, at, root):
		if at == path and sys._getframe(1).f_code.co_name == 'copy_entry':
			if file == 'went':
				os.remove(at)
			self.fd = None
			raise OSError(errno.ESTALE, os.strerror(errno.ESTALE), at)
		opening(self, at, root)
	fed, feed = [], rv.feed_unread
	monkeypatch.setattr(rv, 'feed_unread', lambda reported, at, error, *of: (fed.append(at), feed(reported, at, error, *of)))
	capsys.readouterr()
	monkeypatch.setattr(rv.Opened, '__init__', stale)
	assert backup(job, OrderedDict([event_entry(job, 'g', 'create')]))
	out = capsys.readouterr().out
	if file == 'went':
		assert f'Not copying {path} to ' in out and 'source no longer exists' in out and 'UNREADABLE' not in out and fed == []
	else:
		assert 'UNREADABLE' in out and path in out and 'source no longer exists' not in out and fed == [path]


def goes(path, what):
	'As what says: the entry at path removed, another in its place, or left.'
	if what == 'went':
		os.remove(path)
	elif what.startswith('replaced'):
		# made beside it and renamed over it, so its inode is another while the old one is held
		os.symlink('other', path + '.new') if os.path.islink(path) else write_tree(os.path.dirname(path), {os.path.basename(path) + '.new': 'other'})
		os.replace(path + '.new', path)


@pytest.mark.parametrize('what', ['went', 'replaced', 'replaced under its number', 'stands', 'its look fails too'])
@pytest.mark.parametrize('code', [errno.EBADF, errno.ESTALE], ids=['EBADF', 'ESTALE'])
@pytest.mark.parametrize('look', ['its open', 'its text', 'its attributes', 'cp'])
def test_an_entry_that_a_pool_or_a_share_says_went_is_gone_only_where_its_path_says_so(tmp_path, monkeypatch, capsys, look, code, what):
	# what a mergerfs pool (EBADF) and a share (ESTALE) answer through an open handle of an entry that was removed or replaced, and can for one that is there. An open that fails has no inode to
	# hold the path's against, so there another entry is taken for the same
	job = create_job(str(tmp_path))
	link, name = look == 'its text', 'f'
	path = os.path.join(job.monitor, name)
	def put(content):
		if link:
			os.symlink(content, path + '.put')
			os.replace(path + '.put', path)
		else:
			write_tree(job.monitor, {name: content})
	put('old')
	assert backup(job)
	put('new')
	fstat, readlink, listxattr, failed, look_at = os.fstat, os.readlink, os.listxattr, [], rv.monitored_stat
	def held(fd):
		return readlink(f'/proc/self/fd/{fd}')
	def changed():
		failed.append(os.lstat(path).st_ino)
		goes(path, what)
	def failing():
		changed()
		raise OSError(code, os.strerror(code))
	def looking(at):
		# the look at the path fails, as the handle's did; or a disk gives the new file the number of the one just removed, which the container's may not do: the new file's lstat, with the old one's number
		seen = look_at(at)
		if at == path and failed:
			if what == 'its look fails too':
				return True
			seen = SimpleNamespace(**{name: getattr(seen, name) for name in dir(seen) if name.startswith('st_')} | {'st_ino': failed[0]})
		return seen
	if what in ('replaced under its number', 'its look fails too'):
		monkeypatch.setattr(rv, 'monitored_stat', looking)
	if look == 'its open':
		def opening(fd, *rest, **options):
			if sys._getframe(2).f_code.co_name == 'copy_entry' and held(fd) == path:
				failing()
			return fstat(fd, *rest, **options)
		monkeypatch.setattr(os, 'fstat', opening)
	elif link:
		def reading(at, *rest, **options):
			if at == '' and sys._getframe(1).f_code.co_name == 'copy_link' and held(options['dir_fd']) == path:
				failing()
			return readlink(at, *rest, **options)
		monkeypatch.setattr(os, 'readlink', reading)
	elif look == 'its attributes':
		def listing(at, *rest, **options):
			if isinstance(at, rv.Opened) and at.name == path and sys._getframe(2).f_code.co_name == 'give_left_out':
				failing()
			return listxattr(at, *rest, **options)
		monkeypatch.setattr(os, 'listxattr', listing)
	else:
		cp_that_says(monkeypatch, {name: f'cp: cannot stat {{source}}: {os.strerror(code)}'})
		finish = rv.finish_copies
		def finishing(pending, *rest, **options):
			if pending and not failed:
				changed()
			return finish(pending, *rest, **options)
		monkeypatch.setattr(rv, 'finish_copies', finishing)
	capsys.readouterr()
	assert backup(job, OrderedDict([event_entry(job, name, 'create' if link else 'modify')]))
	out = capsys.readouterr().out
	quiet = what == 'went' or what.startswith('replaced') and look != 'its open'
	said = f'without all of its metadata: its extended attributes: {os.strerror(code)}' if look == 'its attributes' else f'UNREADABLE: {path}: '
	assert failed and (said in out) != quiet and ('UNREADABLE' in out or 'without all of' in out) != quiet, out
	# what could not be read is kept as it was, and never dropped; a copy whose attributes alone were not is the one cp made
	copy = os.path.join(committed_versions(job)[-1], name)
	assert (readlink(copy) if link else open(copy).read()) == ('new' if look == 'its attributes' else 'old')


@pytest.mark.parametrize('code', [errno.EBADF, errno.ESTALE], ids=['EBADF', 'ESTALE'])
def test_a_batch_goes_on_where_the_filesystem_fails_the_handle_of_a_file_it_holds(tmp_path, monkeypatch, capsys, code):
	# a file removed or replaced once it was opened leaves its descriptor open, and a look at it through the filesystem fails: whether it is open is the kernel's to say (multicmd>=1.88)
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'old' for n in range(3)})
	assert backup(job)
	write_tree(job.monitor, {f'f{n}': 'newer' for n in range(3)})
	fstat, asked = os.fstat, []
	def failing(fd, *rest, **options):
		# the handles the program holds are O_PATH's
		if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH and sys._getframe(1).f_code.co_name != '__init__' and os.readlink(f'/proc/self/fd/{fd}').startswith(job.monitor + '/'):
			asked.append(sys._getframe(1).f_code.co_name)
			raise OSError(code, os.strerror(code))
		return fstat(fd, *rest, **options)
	monkeypatch.setattr(os, 'fstat', failing)
	capsys.readouterr()
	assert backup(job, OrderedDict(event_entry(job, f'f{n}', 'modify') for n in range(3)))
	out = capsys.readouterr().out
	assert asked == [] and 'UNREADABLE' not in out, (asked, out)
	assert [open(os.path.join(committed_versions(job)[-1], f'f{n}')).read() for n in range(3)] == ['newer'] * 3


@pytest.mark.parametrize('road', ['part after part', 'a stop', 'a failed attempt', 'files opened on their disk'])
def test_a_cp_starts_with_each_descriptor_as_it_was_opened_for_it(tmp_path, monkeypatch, road):
	# a cp is queued long before it starts, here behind one permit: a descriptor closed meanwhile would be used again, and give it another file under the entry's number
	job = create_job(str(tmp_path))
	files = {f'f{n:02}': f'f{n:02}' * 4096 for n in range(16)}
	write_tree(job.monitor, dict.fromkeys(files, 'old'))
	assert backup(job)
	write_tree(job.monitor, files)
	entries = OrderedDict(event_entry(job, rel, 'modify') for rel in files)
	monkeypatch.setattr(rv, 'COPY_FILES', 2)
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', threading.Semaphore(1))
	queued, started, wrong, parts, pause = {}, [], [], [], [0.05]
	command, popen, finish = rv.copies_command, subprocess.Popen, rv.finish_copies
	def queueing(folder, given):
		queued[folder] = {opened.fd: opened.name for opened in given}
		return ['sh', '-c', f'sleep {pause[0]}; exec "$@"', 'sh', *command(folder, given)]
	def starting(argv, *rest, **options):
		if options.get('pass_fds') and '-t' in argv:
			folder = argv[argv.index('-t') + 1]
			started.append(folder)
			for fd in options['pass_fds']:
				try:
					there = os.readlink(f'/proc/self/fd/{fd}')
				except OSError:
					there = None
				if there != queued[folder][fd]:
					wrong.append((queued[folder][fd], there))
		return popen(argv, *rest, **options)
	monkeypatch.setattr(rv, 'copies_command', queueing)
	monkeypatch.setattr(subprocess, 'Popen', starting)
	monkeypatch.setattr(rv, 'finish_copies', lambda pending, *rest, **options: parts.append(len(pending)) or finish(pending, *rest, **options))
	disk = str(tmp_path / 'disk')
	if road == 'part after part':
		monkeypatch.setattr(rv, 'PART_BYTES', 100 << 10)
		assert backup(job, entries)
		assert len([part for part in parts if part]) > 1, parts
	elif road == 'a stop':
		# the first cp has started, and still sleeps and holds the permit, when the stop comes
		wait, pause[0] = rv.TreeWriter.wait, 5
		with monkeypatch.context() as patched:
			patched.setattr(rv.TreeWriter, 'wait', lambda writer, mcae, poll: wait_until(lambda: started) or rv.GREEN_LIGHT.clear() or wait(writer, mcae, poll))
			try:
				assert not backup(job, OrderedDict(entries))
			finally:
				rv.GREEN_LIGHT.set()
		assert len(started) == 1 and len(queued) == 8
		pause[0] = 0.05
		assert backup(job, entries)
	elif road == 'a failed attempt':
		opening, pause[0] = rv.Opened.__init__, 5
		def full(self, path, root):
			if path.endswith('/f10') and sys._getframe(1).f_code.co_name == 'copy_entry':
				self.fd = None
				wait_until(lambda: started)
				raise OSError(errno.EMFILE, os.strerror(errno.EMFILE), path)
			opening(self, path, root)
		with monkeypatch.context() as patched:
			patched.setattr(rv.Opened, '__init__', full)
			with pytest.raises(rv.JobFailure):
				backup(job, OrderedDict(entries))
		assert len(started) == 1 and len(queued) == 5
		pause[0] = 0.05
		assert backup(job, entries)
	else:
		# as a file with holes on a pool: opened through the pool, then on its disk, and the first handle is closed at once
		shutil.copytree(job.monitor, disk)
		monkeypatch.setattr(rv, 'read_where', lambda path, st, tell: os.path.join(disk, os.path.relpath(path, job.monitor)) if stat.S_ISREG(st.st_mode) else path)
		assert backup(job, entries)
		assert all(name.startswith(disk + '/') for given in queued.values() for name in given.values()), queued
	assert started and wrong == [], wrong
	assert {rel: open(os.path.join(committed_versions(job)[-1], rel)).read() for rel in files} == files


@pytest.mark.parametrize('others', [0, 8], ids=['one cp', 'one permit, and more cp queued behind it'])
def test_files_that_another_program_holds_leases_on_are_asked_for_at_once(tmp_path, monkeypatch, others):
	# cp opens one file after the other, and each open waits until the holder lets go, 45 s at the longest: the holders of all are asked once the first has been waited for a while
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'f' for n in range(4 + others)})
	monkeypatch.setattr(rv, 'LEASE_ASK_SECONDS', 0.2)
	monkeypatch.setattr(rv, 'LEASE_HOLD_SECONDS', 1)
	monkeypatch.setattr(rv, 'COPY_FILES', 4)
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', threading.Semaphore(1))
	given, done = cp_that_says(monkeypatch, {}), []
	first = os.listdir(job.monitor)[:4]
	asked, run = [], rv.multiCMD.run_command
	monkeypatch.setattr(rv.multiCMD, 'run_command', lambda command, *args, **options: (command[0] == 'sh' and asked.append(command)) or run(command, *args, **options))
	with held_by_a_lease(*(os.path.join(job.monitor, name) for name in first)) as leases:
		thread = threading.Thread(target=lambda: done.append(backup(job)))
		thread.start()
		# a lease that somebody waits for is told as what it is to become
		wait_until(lambda: all(fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK for fd in leases), timeout=20, message='not every holder was asked')
		assert given[0] == first and len(given) == 1 + others // 4 and not done
		# the cp that waits is asked for once, however often it is looked at
		time.sleep(1)
		assert len(asked) == 1
	thread.join(timeout=30)
	assert done == [True] and sorted(os.listdir(committed_versions(job)[-1])) == sorted(f'f{n}' for n in range(4 + others))


def test_a_compare_that_waits_for_a_permit_asks_for_the_leases_of_the_cp_that_holds_it(tmp_path, monkeypatch):
	# a moved file is compared on the thread that asks, and it waits for a permit that a cp waiting on leased files holds. FAILS where only TreeWriter.wait() asks: cp waits for its files one after the other, 45 s each
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'old': 'moved'})
	assert backup(job)
	write_tree(job.monitor, {f'f{n}': 'written' for n in range(4)})
	# (a longer name than the four: the replay takes the creates by length, and the compare comes after their cp is queued)
	os.rename(os.path.join(job.monitor, 'old'), os.path.join(job.monitor, 'moved'))
	entries = OrderedDict([*(event_entry(job, f'f{n}', 'create') for n in range(4)), event_entry(job, 'old', 'delete'), event_entry(job, 'moved', 'create')])
	monkeypatch.setattr(rv, 'LEASE_ASK_SECONDS', 0.2)
	monkeypatch.setattr(rv, 'LEASE_HOLD_SECONDS', 1)
	monkeypatch.setattr(rv, 'COPY_FILES', 4)
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', threading.Semaphore(1))
	# its own look reads the leased files before anything is copied
	monkeypatch.setattr(rv, 'entries_all_drop_out', lambda *args, **options: False)
	compared, same, done = [], rv.same_file, []
	monkeypatch.setattr(rv, 'same_file', lambda source, *args, **options: compared.append(source.name) or same(source, *args, **options))
	with held_by_a_lease(*(os.path.join(job.monitor, f'f{n}') for n in range(4))) as leases:
		thread = threading.Thread(target=lambda: done.append(backup(job, entries)))
		thread.start()
		wait_until(lambda: all(fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK for fd in leases), timeout=20, message='not every holder was asked')
	thread.join(timeout=60)
	assert done == [True] and compared == [os.path.join(job.monitor, 'moved')]
	version = committed_versions(job)[-1]
	assert {name: open(os.path.join(version, name)).read() for name in os.listdir(version)} == {**{f'f{n}': 'written' for n in range(4)}, 'moved': 'moved'}


def test_a_folder_with_no_attribute_has_its_attributes_listed_once(tmp_path, monkeypatch):
	# FAILS where the folder that the short way gave its owner, mode and times is listed again for what the vault left out: a round trip a folder on a share
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'d/e/f': 'f'})
	listed, names = [], rv.xattr_names
	def noted(path, *args, **kwargs):
		if isinstance(path, rv.Opened) and stat.S_ISDIR(path.st.st_mode):
			listed.append(path.name)
		return names(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'xattr_names', noted)
	assert backup(job)
	assert sorted(listed) == [os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'd', 'e')]


def sleeps_holding(folder):
	'''The processes of a sleep that have a file below folder open.'''
	found = []
	for pid in filter(str.isdigit, os.listdir('/proc')):
		with contextlib.suppress(OSError):
			with open(f'/proc/{pid}/comm') as f:
				name = f.read().strip()
			if name == 'sleep' and any(os.readlink(f'/proc/{pid}/fd/{fd}').startswith(folder + '/') for fd in os.listdir(f'/proc/{pid}/fd')):
				found.append(pid)
	return found


def test_files_under_no_lease_are_not_held_once_their_cp_was_asked_for(tmp_path, monkeypatch):
	# a cp that only takes long, from a slow disk or share: what asks for the leases holds none of its files, and opens no FIFO, which would let a writer of it in
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'f' for n in range(4)})
	fifo = os.path.join(job.monitor, 'fifo')
	os.mkfifo(fifo)
	opened, writer = [], threading.Thread(target=lambda: opened.append(os.open(fifo, os.O_WRONLY)), daemon=True)
	writer.start()
	monkeypatch.setattr(rv, 'LEASE_ASK_SECONDS', 0)
	monkeypatch.setattr(rv, 'LEASE_HOLD_SECONDS', 20)
	real = rv.copies_command
	monkeypatch.setattr(rv, 'copies_command', lambda folder, files: ['env', 'sh', '-c', 'sleep 1; exec "$@"', 'sh', *real(folder, files)])
	asked, run = [], rv.multiCMD.run_command
	monkeypatch.setattr(rv.multiCMD, 'run_command', lambda command, *args, **options: (command[0] == 'sh' and asked.append(command)) or run(command, *args, **options))
	finish, held = rv.finish_copies, []
	def finishing(pending, *rest, **options):
		# the asker is at its end by now, or holds files for as long as the copies wait
		held.extend(sleeps_holding(job.monitor))
		return finish(pending, *rest, **options)
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	try:
		assert backup(job) and len(asked) == 1
		assert held == []
		assert opened == []
	finally:
		reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
		writer.join(timeout=5)
		for fd in (reader, *opened):
			os.close(fd)


def takes(fd) -> bool:
	'''Whether a write lease can be had on the file of fd, which no other holds open.'''
	try:
		fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
	except BlockingIOError:
		return False
	return True


def test_a_file_that_was_asked_for_stays_open_until_its_copy_is_in_place(tmp_path, monkeypatch):
	# each file is held open until its copy is in place, as the kernel gives no write lease on one that is open for reading, so cp waits once. nothing keeps it open after that
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'f' for n in range(4)})
	monkeypatch.setattr(rv, 'LEASE_ASK_SECONDS', 0.2)
	monkeypatch.setattr(rv, 'LEASE_HOLD_SECONDS', 30)
	paths, done, refused = [os.path.join(job.monitor, name) for name in sorted(os.listdir(job.monitor))], [], []
	finish = rv.finish_copies
	def finishing(pending, *rest, **options):
		if pending:
			wait_until(lambda: len(sleeps_holding(job.monitor)) == 4, timeout=20, message='not every file is held')
			refused.extend(fd for fd in leases if not takes(fd))
		return finish(pending, *rest, **options)
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	with held_by_a_lease(*paths) as leases:
		thread = threading.Thread(target=lambda: done.append(backup(job)))
		thread.start()
		wait_until(lambda: all(fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK for fd in leases), timeout=20, message='not every holder was asked')
		# cp itself asked the first: the asker's open of that one, which finds it leased, comes before its holder lets go
		time.sleep(2)
		for fd in leases:
			fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
		thread.join(timeout=30)
		assert done == [True] and refused == leases
		wait_until(lambda: all(takes(fd) for fd in leases), timeout=10, message='a file is held after its copy is in place')


def test_two_names_of_one_file_are_two_files_in_a_version(tmp_path):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'a': 'x'})
	os.link(os.path.join(job.monitor, 'a'), os.path.join(job.monitor, 'b'))
	assert backup(job)
	version = committed_versions(job)[-1]
	assert os.stat(os.path.join(version, 'a')).st_nlink == os.stat(os.path.join(version, 'b')).st_nlink == 1


def test_what_a_kill_left_of_a_copy_goes_with_the_next_scan(tmp_path):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'a': 'x'})
	assert backup(job)
	left = os.path.join(job.job_vault, rv.STAGING_NAME, 'a1b2c3')
	os.mkdir(left, 0o700); open(os.path.join(left, '56'), 'w').close(); os.symlink('../../V1--x/a', os.path.join(left, '57'))
	assert backup(job)
	assert staging(job) == [] and os.listdir(committed_versions(job)[-1]) == ['a']


def test_a_label_comes_over_with_the_other_attributes(tmp_path):
	# asked to keep the context as well, cp -L takes the label of the link in /proc, which is the daemon's, on a host with SELinux
	(tmp_path / 'f').write_text('f')
	opened = rv.Opened(str(tmp_path / 'f'), str(tmp_path))
	assert rv.copies_command('/v/a1b2c3', [opened]) == ['cp', '-a', '-L', '--no-preserve=links,context', '--reflink=auto', '--sparse=always', '-t', '/v/a1b2c3', f'/proc/self/fd/{opened.fd}']


def without_attributes(monkeypatch, *kept):
	'''From here on cp keeps no extended attribute but those of a file named in kept, and says nothing of the others, as cp -a does where the vault refuses one.'''
	real = rv.copies_command
	give = 'import os, sys\nfor copy in sys.argv[1:]:\n\tfor name in ' + repr(kept) + ':\n\t\tos.setxattr(copy, name, b"1")'
	def command(folder, files):
		words = real(folder, files)
		words = [*words[:words.index('-a') + 1], '--no-preserve=xattr', *words[words.index('-a') + 1:]]
		if not kept:
			return words
		return ['sh', '-c', '"$@" && python3 -c ' + shlex.quote(give) + ' ' + shlex.join(f'{folder}/{opened.fd}' for opened in files), 'sh', *words]
	monkeypatch.setattr(rv, 'copies_command', command)


def refusing(monkeypatch, job, code, when=lambda path, name: True):
	'''The vault answers each attempt of the program's own to set a user.* attribute with code, where when() says so: the paths tried.'''
	tried, setxattr = [], os.setxattr
	def refuse(path, name, value, *rest, **options):
		if name.startswith('user.') and os.fspath(path).startswith(job.vault) and when(path, name):
			tried.append(path)
			raise OSError(code, os.strerror(code), path)
		return setxattr(path, name, value, *rest, **options)
	monkeypatch.setattr(os, 'setxattr', refuse)
	return tried


@pytest.mark.parametrize('code', [errno.ENOSPC, errno.ENOTSUP])
def test_an_attribute_that_the_vault_refuses_is_said_and_the_file_is_copied(tmp_path, monkeypatch, capsys, code):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'd/f{n:02}': 'a' for n in range(30)})
	for n in range(30):
		os.setxattr(os.path.join(job.monitor, 'd', f'f{n:02}'), 'user.finder', b'1')
	without_attributes(monkeypatch)
	tried = refusing(monkeypatch, job, code)
	assert backup(job)
	lines = [line for line in capsys.readouterr().out.splitlines() if 'without its extended attributes user.finder, which the vault does not take' in line]
	# 20 files of one kind, and one where the vault keeps no such attribute at all, whose names are then not looked for either
	assert len(lines) == (1 if code == errno.ENOTSUP else 20) and len(tried) == (1 if code == errno.ENOTSUP else 30), lines
	assert lines[-1].endswith(f'({os.strerror(code)}); no other entry is named for this until the daemon starts again') and job.monitor in lines[0]
	assert not any('no other entry' in line for line in lines[:-1])
	assert len(os.listdir(os.path.join(committed_versions(job)[-1], 'd'))) == 30
	# nor by the next batch
	write_tree(job.monitor, {'d/f00': 'changed'})
	assert backup(job, OrderedDict([event_entry(job, 'd/f00', 'modify')]))
	assert 'without its extended attributes' not in capsys.readouterr().out
	assert len(tried) == (1 if code == errno.ENOTSUP else 31)


def test_a_warning_names_three_attributes_of_a_kind_and_the_others_are_given(tmp_path, monkeypatch, capsys):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'a'})
	path = os.path.join(job.monitor, 'f')
	for n in range(5):
		os.setxattr(path, f'user.large{n}', b'1')
	os.setxattr(path, 'user.small', b'1')
	without_attributes(monkeypatch, 'user.small')
	refusing(monkeypatch, job, errno.ENOSPC, lambda path, name: 'large' in name)
	assert backup(job)
	out, copy = capsys.readouterr().out, os.path.join(committed_versions(job)[-1], 'f')
	line, = [line for line in out.splitlines() if 'without its extended attributes' in line]
	assert line.endswith(' and 2 more, which the vault does not take (No space left on device)') and line.count('user.large') == 3
	assert os.listxattr(copy) == ['user.small'] and 'without all of its metadata' not in out


def test_a_file_of_many_attributes_asks_the_vault_once_of_each_kind(tmp_path, monkeypatch, capsys):
	# cp has tried each of them: one answer stands for those of its namespace, and no more than three of the names are kept
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'a' for n in range(3)})
	for n in range(3):
		for i in range(40):
			os.setxattr(os.path.join(job.monitor, f'f{n}'), f'user.many{i:02}', b'1')
	without_attributes(monkeypatch)
	tried = refusing(monkeypatch, job, errno.ENOSPC)
	assert backup(job)
	lines = [line for line in capsys.readouterr().out.splitlines() if 'without its extended attributes' in line]
	assert len(tried) == 3 and len(lines) == 3 and all(line.count('user.many') == 3 and ' and 37 more, ' in line for line in lines), lines


@pytest.mark.parametrize('taken', [True, False], ids=['a vault that takes them', 'a vault that keeps none'])
def test_a_file_without_its_owners_write_bit_gets_the_vaults_answer(tmp_path, monkeypatch, capsys, taken):
	# the kernel refuses a daemon that is not root such a set for the mode alone, before the filesystem is asked: nothing is said of the vault for that
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'a'})
	os.setxattr(os.path.join(job.monitor, 'f'), 'user.finder', b'1')
	os.chmod(os.path.join(job.monitor, 'f'), 0o444)
	without_attributes(monkeypatch)
	setxattr = os.setxattr
	def vault(path, name, value, *rest, **options):
		if name.startswith('user.') and os.fspath(path).startswith(job.vault):
			if os.lstat(path).st_mode & stat.S_IWUSR == 0:
				# what the kernel would answer of the real thing
				raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
			if not taken:
				raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), path)
		return setxattr(path, name, value, *rest, **options)
	monkeypatch.setattr(os, 'setxattr', vault)
	assert backup(job)
	out, copy = capsys.readouterr().out, os.path.join(committed_versions(job)[-1], 'f')
	assert stat.S_IMODE(os.stat(copy).st_mode) == 0o444 and 'Permission denied' not in out
	if taken:
		assert os.getxattr(copy, 'user.finder') == b'1' and 'without its extended attributes' not in out
	else:
		assert f'without its extended attributes user.finder, which the vault does not take ({os.strerror(errno.ENOTSUP)}); no other entry is named for this until the daemon starts again' in out


def test_what_a_file_has_after_it_was_opened_is_not_given_to_the_older_contents(tmp_path, monkeypatch, capsys):
	# written anew in place after its copy, and given an attribute then: the version holds the older contents without it, and the file's own event has it copied again
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'tool': 'old'})
	os.setxattr(os.path.join(job.monitor, 'tool'), 'user.first', b'1')
	without_attributes(monkeypatch)
	real = rv.finish_copies
	def finishing(pending, *rest, **options):
		write_tree(job.monitor, {'tool': 'new'})
		os.setxattr(os.path.join(job.monitor, 'tool'), 'user.second', b'1')
		return real(pending, *rest, **options)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'finish_copies', finishing)
		assert backup(job)
	copy = os.path.join(committed_versions(job)[-1], 'tool')
	assert (open(copy).read(), os.listxattr(copy)) == ('old', []) and 'without' not in capsys.readouterr().out


def test_a_key_added_while_the_refused_attributes_are_read_breaks_nothing(monkeypatch):
	# another job's thread can name its first entry of a kind meanwhile: here the reading of one key adds another
	class Adding(tuple):
		def __iter__(self):
			rv.REFUSED_ATTRIBUTES_SAID.setdefault(('another job', 'user', errno.ENOTSUP), set())
			return super().__iter__()
	monkeypatch.setattr(rv, 'REFUSED_ATTRIBUTES_SAID', {Adding(('job', 'user', errno.ENOTSUP)): set()})
	assert rv.passed_namespaces('job') == {'user'}


def test_a_copy_whose_file_changed_after_it_was_opened_keeps_what_cp_gave_it(tmp_path, monkeypatch):
	# the job folder gives a default list, and the file had a list of its own as cp read it and has none by the look after: the copy keeps what cp gave it, list and mode, and the file's own event has it copied again
	job = create_job(str(tmp_path))
	os.makedirs(job.job_vault, exist_ok=True)
	os.setxattr(job.job_vault, 'system.posix_acl_default', acl((1, 7, 0xffffffff), (2, 5, 4242), (4, 5, 0xffffffff), (16, 5, 0xffffffff), (32, 0, 0xffffffff)))
	write_tree(job.monitor, {'f': 'f'})
	path = os.path.join(job.monitor, 'f')
	os.setxattr(path, 'system.posix_acl_access', LIST)
	held, mode = os.getxattr(path, 'system.posix_acl_access'), stat.S_IMODE(os.stat(path).st_mode)
	real = rv.finish_copies
	def finishing(pending, *rest, **options):
		# what setfacl -b does: the list goes, and the group's bits of the mode are the owning group's own again
		with contextlib.suppress(OSError):
			os.removexattr(path, 'system.posix_acl_access')
		os.chmod(path, 0o600)
		return real(pending, *rest, **options)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'finish_copies', finishing)
		assert backup(job)
	copy = os.path.join(committed_versions(job)[-1], 'f')
	assert (os.getxattr(copy, 'system.posix_acl_access'), stat.S_IMODE(os.stat(copy).st_mode)) == (held, mode)


@pytest.mark.parametrize('own', [False, True], ids=['no list', 'a list of its own'])
def test_a_copy_of_a_file_removed_after_it_was_opened_keeps_no_list_of_the_vault_folders(tmp_path, monkeypatch, own):
	# the job folder gives a default list, and the folder that the copy is made in has it, as where a pool makes it on another disk. FAILS where a file that was removed counts as one that changed: its copy keeps the folder's
	# list, and no event has it copied again. A list of the file's own is cp's and stays
	job = create_job(str(tmp_path))
	os.makedirs(job.job_vault, exist_ok=True)
	given = acl((1, 7, 0xffffffff), (2, 5, 4242), (4, 5, 0xffffffff), (16, 5, 0xffffffff), (32, 0, 0xffffffff))
	os.setxattr(job.job_vault, 'system.posix_acl_default', given)
	write_tree(job.monitor, {'f': 'f'})
	path = os.path.join(job.monitor, 'f')
	os.chmod(path, 0o640)
	if own:
		os.setxattr(path, 'system.posix_acl_access', LIST)
	held = [os.getxattr(path, name) for name in os.listxattr(path)], stat.S_IMODE(os.stat(path).st_mode)
	real = rv.CopyGroup.start
	def starting(group, mcae):
		os.setxattr(group.folder, 'system.posix_acl_default', given)
		# past the tick of the filesystem's change time, which the removal then moves
		time.sleep(0.05)
		os.remove(path)
		real(group, mcae)
	with monkeypatch.context() as patched:
		patched.setattr(rv.CopyGroup, 'start', starting)
		assert backup(job)
	# (removed as the copy was made, or nothing is shown here)
	assert not os.path.exists(path)
	copy = os.path.join(committed_versions(job)[-1], 'f')
	assert ([os.getxattr(copy, name) for name in os.listxattr(copy)], stat.S_IMODE(os.stat(copy).st_mode)) == held


def test_a_copy_that_lacks_other_metadata_has_its_refused_attributes_said_too(tmp_path, monkeypatch, capsys):
	job, entries = seeded(tmp_path)
	os.setxattr(os.path.join(job.monitor, 'proc/self/fd/g'), 'user.finder', b'1')
	without_attributes(monkeypatch)
	refusing(monkeypatch, job, errno.ENOSPC)
	cp_that_says(monkeypatch, {'g': "cp: failed to preserve ownership for {copy}: Operation not permitted"}, left='')
	assert backup(job, entries)
	out = capsys.readouterr().out
	assert 'without all of its metadata: cp: failed to preserve ownership' in out and 'without its extended attributes user.finder, which the vault does not take (No space left on device)' in out


@pytest.mark.parametrize('event', ['a first version', 'its create', 'its attribute'])
def test_an_attribute_of_a_folder_that_the_vault_refuses_is_said(tmp_path, monkeypatch, capsys, event):
	# give_xattrs() passes over what the vault does not take without a word, of a folder too
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'k': 'k'})
	if event != 'a first version':
		assert backup(job)
	write_tree(job.monitor, {'d/f': 'f'})
	if event == 'its attribute':
		assert backup(job)
	folder = os.path.join(job.monitor, 'd')
	os.setxattr(folder, 'user.note', b'n')
	refusing(monkeypatch, job, errno.ENOTSUP)
	capsys.readouterr()
	entries = {'a first version': None, 'its create': [event_entry(job, 'd/', 'create')], 'its attribute': [event_entry(job, 'd/', 'attrib')]}[event]
	assert backup(job, None if entries is None else OrderedDict(entries))
	lines = [line for line in capsys.readouterr().out.splitlines() if 'without its extended attributes user.note' in line]
	assert len(lines) == 1 and f'Copied {folder} ' in lines[0], lines


def test_no_descriptor_of_the_monitored_tree_is_left_by_an_attribute_that_cannot_be_given(tmp_path, monkeypatch, capsys):
	# an error that is kept holds the call that raised it, and with it what that opened, until Python collects: the monitored disk stays busy that long
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'f', 'd/g': 'g'})
	assert backup(job)
	for name in ('f', 'd'):
		os.setxattr(os.path.join(job.monitor, name), 'user.big', b'1')
	refusing(monkeypatch, job, errno.ENOSPC)
	capsys.readouterr()
	gc.collect()
	gc.disable()
	try:
		assert backup(job, OrderedDict([event_entry(job, 'f', 'attrib'), event_entry(job, 'd/', 'attrib')]))
		held = [link for link in open_here() if link.startswith(job.monitor)]
	finally:
		gc.enable()
	assert capsys.readouterr().out.count('Failed to copy metadata ') == 2 and held == []


def test_a_link_that_cannot_be_read_back_in_staging_fails_the_attempt(tmp_path, monkeypatch):
	# a vault that answers for the look at the copy with an error is not one that gives the link back as it was made
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'k': 'k'})
	os.symlink('a\\b', os.path.join(job.monitor, 'l'))
	readlink = os.readlink
	def reading(path, *args, **options):
		if isinstance(path, str) and is_a_copy(path):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return readlink(path, *args, **options)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'readlink', reading)
		with pytest.raises(rv.JobFailure, match='into the vault failed'):
			backup(job)
	assert staging(job) == [] and backup(job) and os.readlink(os.path.join(committed_versions(job)[-1], 'l')) == 'a\\b'


@pytest.mark.parametrize('kind', ['a FIFO', 'a socket', 'a link'])
def test_an_attribute_of_what_is_no_file_is_given_by_the_program(tmp_path, monkeypatch, kind):
	# cp -L looks for it at the link in /proc, and a link is made by the program. none takes a user.* one, so that a stand-in lists what only root can set and notes what is set
	job = create_job(str(tmp_path))
	path = os.path.join(job.monitor, 'odd')
	if kind == 'a link':
		os.symlink('nowhere', path)
	else:
		os.mknod(path, 0o640 | (stat.S_IFIFO if kind == 'a FIFO' else stat.S_IFSOCK))
	listxattr, getxattr, setxattr, given = os.listxattr, os.getxattr, os.setxattr, []
	names = ['trusted.note', 'security.selinux'] if kind == 'a link' else ['trusted.note']
	def ours(at):
		return isinstance(at, rv.Opened) and at.name == path
	monkeypatch.setattr(os, 'listxattr', lambda at=None, **options: names if ours(at) else listxattr(at, **options))
	monkeypatch.setattr(os, 'getxattr', lambda at, name, **options: b'n' if ours(at) and name in names else getxattr(at, name, **options))
	# set on the copy itself: what a link there leads to is another's
	monkeypatch.setattr(os, 'setxattr', lambda at, name, value, *rest, **options: given.append((name, value, options.get('follow_symlinks'))) if name in names else setxattr(at, name, value, *rest, **options))
	assert backup(job)
	assert given == [(name, b'n', False) for name in names] and stat.S_IFMT(os.lstat(os.path.join(committed_versions(job)[-1], 'odd')).st_mode) == stat.S_IFMT(os.lstat(path).st_mode)


def names_of(monkeypatch, job, lists):
	'''os.listxattr and os.getxattr stand in for a source of job whose rel lists holds, giving its names (the value is the name), and for a copy of it the names that its filesystem made it with, under 'copy'; what the
	program sets on a path in the vault is returned as (path, name) pairs.'''
	listxattr, getxattr, setxattr, given = os.listxattr, os.getxattr, os.setxattr, []
	def names(at):
		if isinstance(at, rv.Opened):
			return lists.get(os.path.relpath(at.name, job.monitor))
		return lists.get('copy') if isinstance(at, str) and is_a_copy(at) else None
	monkeypatch.setattr(os, 'listxattr', lambda at=None, **options: listxattr(at, **options) if names(at) is None else names(at))
	monkeypatch.setattr(os, 'getxattr', lambda at, name, **options: name.encode() if isinstance(at, rv.Opened) and names(at) else getxattr(at, name, **options))
	def setting(at, name, value, *rest, **options):
		if name.startswith(('security.', 'system.', 'trusted.')) and name != rv.ROOT_META_XATTR and os.fspath(at).startswith(job.vault):
			given.append((os.path.basename(os.fspath(at)), name))
			return None
		return setxattr(at, name, value, *rest, **options)
	monkeypatch.setattr(os, 'setxattr', setting)
	return given


@pytest.mark.parametrize('kind', ['a file', 'a FIFO', 'a socket', 'a link'])
def test_a_label_that_the_vaults_filesystem_gave_gives_way_to_the_sources_where_cp_gives_none(tmp_path, monkeypatch, kind):
	# a host with SELinux or Smack labels each new entry of a vault. cp gives a file the source's label over it; the program gives it what is no file
	job = create_job(str(tmp_path))
	path = os.path.join(job.monitor, 'odd')
	if kind == 'a file':
		write_tree(job.monitor, {'odd': 'o'})
	elif kind == 'a link':
		os.symlink('nowhere', path)
	else:
		os.mknod(path, 0o640 | (stat.S_IFIFO if kind == 'a FIFO' else stat.S_IFSOCK))
	given = names_of(monkeypatch, job, {'odd': ['security.selinux'], 'copy': ['security.selinux']})
	assert backup(job)
	assert [name for _, name in given] == ([] if kind == 'a file' else ['security.selinux'])


def test_a_name_of_security_that_the_vault_refuses_ends_no_other(tmp_path, monkeypatch, capsys):
	# a labelled vault on a share takes the label and refuses a capability: the labels of the others are still given, in this batch and the next
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'f'})
	os.mkfifo(os.path.join(job.monitor, 'p'))
	given = names_of(monkeypatch, job, dict.fromkeys(('f', 'p', 'q'), ['security.capability', 'security.selinux']) | {'copy': []})
	setxattr = os.setxattr
	def refusing_one(at, name, value, *rest, **options):
		if name == 'security.capability':
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), at)
		return setxattr(at, name, value, *rest, **options)
	monkeypatch.setattr(os, 'setxattr', refusing_one)
	assert backup(job)
	os.mkfifo(os.path.join(job.monitor, 'q'))
	assert backup(job, OrderedDict([event_entry(job, 'q', 'create')]))
	assert [name for _, name in given] == ['security.selinux'] * 3
	assert len([line for line in capsys.readouterr().out.splitlines() if 'without its extended attributes security.capability' in line]) == 1


def test_names_of_security_that_the_kernel_does_not_know_are_one_kind(tmp_path, monkeypatch, capsys):
	# the names of security and system that the kernel knows have each an answer of their own; the others have one for their namespace, as those of user do. FAILS where each name is a kind: a line and a kept entry for each
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'a'})
	names = [f'security.made{n:02}' for n in range(50)] + ['security.selinux', 'security.capability']
	names_of(monkeypatch, job, {'f': names, 'copy': []})
	tried, setxattr = [], os.setxattr
	def refusing_them(at, name, value, *rest, **options):
		if name.startswith('security.'):
			tried.append(name)
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), at)
		return setxattr(at, name, value, *rest, **options)
	monkeypatch.setattr(os, 'setxattr', refusing_them)
	without_attributes(monkeypatch)
	assert backup(job)
	lines = [line for line in capsys.readouterr().out.splitlines() if 'without its extended attributes' in line]
	assert len(tried) == len(lines) == 3 and sorted(key[1] for key in rv.REFUSED_ATTRIBUTES_SAID) == ['security', 'security.capability', 'security.selinux'], (tried, lines)


def test_a_file_that_was_named_for_an_attribute_is_named_once_and_others_still_are(tmp_path, monkeypatch, capsys):
	# one that changes in each batch does not use up the lines of its kind, of which each names one more file
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'a' for n in range(4)})
	for n in range(4):
		os.setxattr(os.path.join(job.monitor, f'f{n}'), 'user.finder', b'1')
	monkeypatch.setattr(rv, 'RESTORE_SUMMARY_LINES', 3)
	without_attributes(monkeypatch)
	refusing(monkeypatch, job, errno.ENOSPC)
	def said(*changed):
		for name in changed:
			write_tree(job.monitor, {name: 'changed'})
		assert backup(job, OrderedDict(event_entry(job, name, 'modify') for name in changed) or None)
		return [line for line in capsys.readouterr().out.splitlines() if 'without its extended attributes' in line]
	write_tree(job.monitor, {'f9': 'f'})
	assert backup(job) is not None
	capsys.readouterr()
	rv.REFUSED_ATTRIBUTES_SAID.clear()
	assert [len(said('f0')) for _ in range(5)] == [1, 0, 0, 0, 0]
	assert len(said('f1')) == 1
	last, = said('f2')
	assert last.endswith('; no other entry is named for this until the daemon starts again') and said('f3') == []


def test_a_files_access_list_is_given_by_cp_alone(tmp_path, monkeypatch):
	# cp names one it could not give, so the program sets none on a copy of a file
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'a'})
	given = names_of(monkeypatch, job, {'f': ['system.posix_acl_access'], 'copy': []})
	assert backup(job) and given == []


def test_each_name_of_what_is_no_file_is_asked_of_the_vault(tmp_path, monkeypatch):
	# cp has tried none of them, so one answer of the vault is not that of the others
	job = create_job(str(tmp_path))
	os.mkfifo(os.path.join(job.monitor, 'p'))
	given = names_of(monkeypatch, job, {'p': ['trusted.a', 'trusted.b'], 'copy': []})
	setxattr = os.setxattr
	def refusing_one(at, name, value, *rest, **options):
		if name == 'trusted.a':
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), at)
		return setxattr(at, name, value, *rest, **options)
	monkeypatch.setattr(os, 'setxattr', refusing_one)
	assert backup(job) and [name for _, name in given] == ['trusted.b']


def test_an_attribute_that_cannot_be_read_is_said_beside_what_cp_said(tmp_path, monkeypatch, capsys):
	job, entries = seeded(tmp_path)
	os.setxattr(os.path.join(job.monitor, 'proc/self/fd/g'), 'user.finder', b'1')
	without_attributes(monkeypatch)
	cp_that_says(monkeypatch, {'g': "cp: failed to preserve ownership for {copy}: Operation not permitted"}, left='')
	getxattr = os.getxattr
	def failing(path, name, *rest, **options):
		if name == 'user.finder' and isinstance(path, rv.Opened):
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return getxattr(path, name, *rest, **options)
	monkeypatch.setattr(os, 'getxattr', failing)
	assert backup(job, entries)
	line, = [line for line in capsys.readouterr().out.splitlines() if 'without all of its metadata' in line]
	assert 'cp: failed to preserve ownership' in line and line.endswith('; its extended attributes: Input/output error')


def test_a_stop_is_looked_at_before_the_attributes_of_each_copy(tmp_path, monkeypatch):
	# thousands of names that cp is told to skip are each given by the program, and a stop waits for them
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'a' for n in range(5)})
	real, asked = rv.give_left_out, []
	def giving(*args):
		asked.append(args[1])
		rv.GREEN_LIGHT.clear()
		return real(*args)
	monkeypatch.setattr(rv, 'give_left_out', giving)
	try:
		assert not backup(job)
	finally:
		rv.GREEN_LIGHT.set()
	assert len(asked) == 1


@pytest.mark.parametrize('code, said', [(errno.EIO, True), (errno.ENOENT, False), (errno.ESTALE, False)])
def test_an_attribute_that_cannot_be_read_is_said_of_the_source_and_tried_again(tmp_path, monkeypatch, capsys, code, said):
	# but not of a file that is gone by then, as a pool answers for a removed name
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'f': 'a'})
	os.setxattr(os.path.join(job.monitor, 'f'), 'user.finder', b'1')
	getxattr = os.getxattr
	with monkeypatch.context() as patched:
		without_attributes(patched)
		def failing(path, name, *rest, **options):
			if name == 'user.finder' and isinstance(path, rv.Opened):
				if code != errno.EIO:
					os.remove(path.name)
				raise OSError(code, os.strerror(code))
			return getxattr(path, name, *rest, **options)
		patched.setattr(os, 'getxattr', failing)
		assert backup(job)
	out = capsys.readouterr().out
	assert ('without all of its metadata: its extended attributes: Input/output error' in out) == ('without' in out) == said
	assert os.listxattr(os.path.join(committed_versions(job)[-1], 'f')) == [] and backup(job)
	if said:
		assert os.getxattr(os.path.join(committed_versions(job)[-1], 'f'), 'user.finder') == b'1'


def test_the_attributes_of_two_groups_are_asked_for_side_by_side(tmp_path, monkeypatch):
	# each is a round trip where the monitored folder is on a share
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {f'f{n}': 'x' for n in range(4)})
	monkeypatch.setattr(rv, 'COPY_FILES', 2)
	listxattr, both, first = os.listxattr, threading.Barrier(2, timeout=20), threading.local()
	def listing(path=None, **options):
		if isinstance(path, rv.Opened) and not getattr(first, 'met', False):
			first.met = True
			both.wait()
		return listxattr(path, **options)
	monkeypatch.setattr(os, 'listxattr', listing)
	assert backup(job) and not both.broken


def test_a_folder_whose_attributes_cannot_be_listed_is_committed(tmp_path, monkeypatch, capsys):
	# a listing of more than 64 KiB of names fails (E2BIG, XFS): that is said of the folder, which has its retry, and the backup goes on
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'d/f': 'f'})
	folder, listxattr = os.path.join(job.monitor, 'd'), os.listxattr
	os.mkdir(tmp_path / 'other')
	turned, real = [], rv.finish_copies
	def finishing(pending, *rest, **options):
		copied = real(pending, *rest, **options)
		if not turned:
			os.rename(folder, str(tmp_path / 'aside'))
			os.rename(str(tmp_path / 'other'), folder)
			turned.append(os.stat(folder).st_ino)
		return copied
	def listing(at=None, **options):
		if isinstance(at, rv.Opened) and at.st.st_ino in turned:
			raise OSError(errno.E2BIG, os.strerror(errno.E2BIG), at.name)
		return listxattr(at, **options)
	monkeypatch.setattr(rv, 'finish_copies', finishing)
	monkeypatch.setattr(os, 'listxattr', listing)
	assert backup(job)
	assert turned and os.path.isdir(os.path.join(committed_versions(job)[-1], 'd'))
	assert open(os.path.join(committed_versions(job)[-1], 'd', 'f')).read() == 'f'
	out = capsys.readouterr().out
	assert out.count(f'Failed to copy metadata {folder} -> ') == 1, out
	with contextlib.closing(rv.VaultManifest(job.job_vault)) as manifest:
		assert manifest.lookup('d/').mode == rv.META_RETRY_MODE


def test_a_folder_whose_owner_the_vault_refuses_has_its_refused_attributes_said(tmp_path, monkeypatch, capsys):
	# an export that squashes root gives the folder no owner and takes no attribute either: both are said of the folder, as of a file
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'d/f': 'f'})
	os.setxattr(os.path.join(job.monitor, 'd'), 'user.finder', b'1')
	refusing(monkeypatch, job, errno.ENOTSUP)
	chown = os.chown
	def owning(path, *args, **options):
		if os.fspath(path).startswith(job.vault) and os.path.basename(os.fspath(path)) == 'd':
			raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
		return chown(path, *args, **options)
	monkeypatch.setattr(os, 'chown', owning)
	assert backup(job)
	out = capsys.readouterr().out
	assert 'without its extended attributes user.finder, which the vault does not take' in out


def test_the_estimate_does_not_walk_through_a_link_above_a_folder(tmp_path):
	# the estimate counts what the copies take
	monitor, elsewhere = tmp_path / 'monitor', tmp_path / 'elsewhere'
	write_tree(str(monitor), {'box/folder/a': 'a'})
	write_tree(str(elsewhere), {'folder/big': 'x' * (1 << 20)})
	folder = str(monitor / 'box' / 'folder') + '/'
	whole = rv.get_unskipped_size_inodes(folder, None, 4096, str(monitor), 100, vault_names=None)
	os.rename(monitor / 'box', tmp_path / 'aside')
	os.symlink(elsewhere, monitor / 'box')
	assert whole[1] == 2 and rv.get_unskipped_size_inodes(folder, None, 4096, str(monitor), 100, vault_names=None)[1] == 1


@pytest.mark.parametrize('how', ['gone', 'a link on the way', 'a link in its place', 'a file in its place', 'refused'])
def test_a_folder_that_cannot_be_opened_for_its_mode_has_its_line_and_its_retry(tmp_path, monkeypatch, capsys, how):
	# nothing of what a link in the place of a folder above it leads to is given to it, nor the mode of what is no folder
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'box/d/': None})
	os.chmod(os.path.join(job.monitor, 'box', 'd'), 0o750)
	write_tree(str(tmp_path / 'elsewhere'), {'d/': None})
	os.chmod(tmp_path / 'elsewhere' / 'd', 0o777)
	box, real, opening = os.path.join(job.monitor, 'box'), rv.finish_copies, rv.Opened.__init__
	turned = os.path.join(box, 'd') if how.endswith('in its place') else box
	def finishing(*args, **options):
		done = real(*args, **options)
		if how == 'refused':
			patched.setattr(rv.Opened, '__init__', refused)
		elif not os.path.lexists(tmp_path / 'aside'):
			os.rename(turned, tmp_path / 'aside')
			if how == 'a file in its place':
				open(turned, 'w').close()
			elif how != 'gone':
				os.symlink(tmp_path / 'elsewhere', turned)
		return done
	def refused(self, path, root):
		self.fd = None
		if path.endswith('/d'):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		opening(self, path, root)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'finish_copies', finishing)
		assert backup(job)
	assert f'Failed to copy metadata {box}/d -> ' in capsys.readouterr().out
	assert stat.S_IMODE(os.stat(os.path.join(committed_versions(job)[-1], 'box', 'd')).st_mode) == 0o700
	if how != 'refused':
		if how != 'gone':
			os.unlink(turned)
		os.rename(tmp_path / 'aside', turned)
	assert backup(job)
	assert stat.S_IMODE(os.stat(os.path.join(committed_versions(job)[-1], 'box', 'd')).st_mode) == 0o750


def test_attributes_are_synced_from_the_file_that_was_judged(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'mine': 'mine'})
	assert backup(job)
	path, other = os.path.join(job.monitor, 'mine'), str(tmp_path / 'other')
	with open(other, 'w') as f:
		f.write('other')
	os.setxattr(other, 'user.mark', b'other')
	os.chmod(other, 0o777)
	os.chmod(path, 0o600)
	real, turned = rv.record_vouches, []
	def vouches(record, source, *args, **options):
		answer = real(record, source, *args, **options)
		# the replay's judgement, not the estimate's look by path before it
		if answer and not turned and isinstance(source, rv.Opened):
			turned.append(1)
			rv.rename_exchange(path, other)
		return answer
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'record_vouches', vouches)
		assert backup(job, OrderedDict([event_entry(job, 'mine', 'attrib')]))
	copy = os.path.join(committed_versions(job)[-1], 'mine')
	assert turned and (open(copy).read(), stat.S_IMODE(os.stat(copy).st_mode), os.listxattr(copy)) == ('mine', 0o600, [])


def test_a_folder_moved_to_anothers_old_place_gets_its_own_mode(tmp_path):
	# a file of d is copied, then d becomes e and c becomes d: each of the two has its own mode in the version
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'d/f': 'f', 'c/g': 'g'})
	folders = {name: os.path.join(job.monitor, name) for name in 'cde'}
	os.chmod(folders['d'], 0o700)
	os.chmod(folders['c'], 0o755)
	assert backup(job)
	write_tree(job.monitor, {'d/f': 'changed'})
	os.rename(folders['d'], folders['e'])
	os.rename(folders['c'], folders['d'])
	assert attempt_events(job, [(False, 'modify', 'd/f', None), (True, 'move', 'e', 'd'), (True, 'move', 'd', 'c')], only_sync_attributes=True)
	version = committed_versions(job)[-1]
	assert [stat.S_IMODE(os.stat(os.path.join(version, name)).st_mode) for name in 'de'] == [0o755, 0o700]
	assert open(os.path.join(version, 'e', 'f')).read() == 'changed'


@pytest.mark.parametrize('written', ['{monitor}/', '{root}/x/../monitor'])
def test_a_monitored_folder_written_otherwise_than_the_paths_of_its_events(tmp_path, written):
	job = create_job(str(tmp_path))
	os.mkdir(tmp_path / 'x')
	write_tree(job.monitor, {'d/f': 'f', 'g': 'g'})
	plain, job = job, job._replace(monitor=written.format(monitor=job.monitor, root=job.root))
	assert backup(job)
	write_tree(job.monitor, {'d/f': 'changed', 'd/new/h': 'h'})
	os.chmod(os.path.join(job.monitor, 'g'), 0o600)
	assert backup(job, OrderedDict([event_entry(plain, 'd/f', 'modify'), event_entry(plain, 'd/new/', 'create'), event_entry(plain, 'g', 'attrib')]))
	version = committed_versions(job)[-1]
	assert [open(os.path.join(version, rel)).read() for rel in ('d/f', 'd/new/h', 'g')] == ['changed', 'h', 'g'] and stat.S_IMODE(os.stat(os.path.join(version, 'g')).st_mode) == 0o600
