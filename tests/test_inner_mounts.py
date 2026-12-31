import errno
import functools
import json
import os
import random
import shutil
import sqlite3
import stat
import subprocess
import threading
import time
import pytest
import reverberator as rv
from tests.conftest import stop_fs_signature_monitor
from tests.folding import Folding
from tests.harness import committed_versions, event_entry, fstab_escape, latest_version, on_folder_open, opened_path, run_backup, seed_monitor, tracked_manifest, wait_until
from tests.test_moves_into_new_folders import Session, live_view, session, version_view
from tests.test_r_scan import cut_once_its_list_has_its_name, folder_of, privates, root_records
from tests.test_restore_lock import _logged_lines as _lines

def _privileged():
	return os.geteuid() == 0 or os.environ.get('REVERB_PRIVILEGED') == '1'

needs_root = pytest.mark.skipif(not _privileged(), reason='needs root to mount tmpfs')


@pytest.mark.unit
def test_change_events_skip_scan_events():
	entries = rv.change_events_to_backup_entries([rv.ChangeEvent(1.0, True, 'scan', '/tmp/reverb_doctest/m', None)])
	assert entries == {}


@pytest.mark.unit
def test_subscribe_calls_back_with_the_table(tmp_path, monkeypatch):
	table_file = tmp_path / 'mountinfo'
	table_file.write_bytes(b'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n')
	monitor = rv.fs_signature_monitor(mountinfo_path=str(table_file))
	seen = []
	token = monitor.subscribe(seen.append)
	monitor.check_changed()
	monitor.unsubscribe(token)
	assert seen and [mount_point for mount_point, _ in seen[-1]] == ['/']


def _events(queue, lock):
	with lock:
		return list(queue)


def _start(job, irm=None, skip_list=None, watch=None):
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	watching = threading.Event()
	thread = threading.Thread(target=watch or rv.watchFolder, kwargs=dict(monitor_path=job.monitor, to_process=queue,
		to_process_lock=lock, to_process_flag=threading.Event(), irm=rv.inotify_resource_manager() if irm is None else irm,
		min_snapshot_delay_seconds=0, max_shapshot_delay_seconds=60, skip_list=skip_list, watching=watching), daemon=True)
	thread.start()
	# a mount change before the watcher has looked is not one it can see: wait until its watches are in place
	assert watching.wait(10), 'watcher did not start'
	return thread, queue, lock


@pytest.mark.privileged
@needs_root
def test_watcher_survives_inner_unmount_and_rewatches_on_remount(job, poll_fast):
	inner = os.path.join(job.monitor, 'disk')
	os.makedirs(inner)
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', inner])
	try:
		os.makedirs(os.path.join(inner, 'a', 'b'))
		thread, queue, lock = _start(job)
		wait_until(lambda: thread.is_alive(), timeout=2)
		subprocess.check_call(['umount', inner])
		wait_until(lambda: any(e.event == 'scan' and e.path.rstrip('/') == inner for e in _events(queue, lock)), timeout=10, message='no scan on unmount')
		assert thread.is_alive()
		subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', inner])
		wait_until(lambda: sum(e.event == 'scan' for e in _events(queue, lock)) >= 2, timeout=10, message='no scan on remount')
		target = os.path.join(inner, 'new.txt')
		open(target, 'w').write('x')
		wait_until(lambda: any(e.path == target for e in _events(queue, lock)), timeout=10, message='remounted disk not watched')
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=3)
		rv.GREEN_LIGHT.set()
		subprocess.call(['umount', inner])



@pytest.mark.privileged
@needs_root
def test_a_walk_of_the_root_tells_again_what_is_unwatched_in_an_inner_mount(tmp_path, monkeypatch):
	root = str(tmp_path / 'm')
	inner = os.path.join(root, 'disk')
	os.makedirs(inner)
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', inner])
	try:
		u = os.path.join(inner, 'u')
		os.makedirs(os.path.join(u, 'v'))
		def fail():
			raise OSError(errno.EIO, os.strerror(errno.EIO), u)
		on_folder_open(monkeypatch, u, fail)
		irm = rv.inotify_resource_manager()
		wdDic, unwatched = {}, set()
		with rv.inotify_simple.INotify() as inotify_obj:
			rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, rv.inotify_simple.flags.CREATE, unwatched=unwatched)
			assert inner + '/' in wdDic.values() and unwatched == {u}
			# the walk goes into the inner mount, so a walk of the root, which drops what it held under the root, adds u back
			rv.initializeFolderWatchers(inotify_obj, root, wdDic, irm, rv.inotify_simple.flags.CREATE, unwatched=unwatched)
			assert unwatched == {u}
	finally:
		subprocess.call(['umount', inner])


ROOT_LINE = '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n'


def _mount_line(mount_id, path, source='tmpfs'):
	# mountinfo octal-escapes spaces and the like; the test paths have none
	return f'{mount_id} 22 0:{mount_id} / {path} rw - tmpfs {source} rw\n'


@pytest.fixture
def fake_mount_table(tmp_path, monkeypatch):
	'''A mount table file the watcher, current_mount_table and a fresh shared monitor all read; write() replaces it and
	has the monitor deliver it to its subscribers. The monitor's thread ends with the test: the autouse fixture ends rv's current
	monitor only after this fixture's monkeypatch is undone, and would not end this one.'''
	path = str(tmp_path / 'fake_mountinfo')
	with open(path, 'w', encoding='utf-8') as f:
		f.write(ROOT_LINE)
	monitor = rv.fs_signature_monitor(mountinfo_path=path)
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', path)
	monkeypatch.setattr(rv, 'FS_SIGNATURE_MONITOR', monitor)
	# the disks the table names are none of this machine's
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))

	class Table:
		def __init__(self):
			self.monitor = monitor

		def write(self, *lines, tell=True):
			# whoever reads it meanwhile gets the one before whole, as the kernel gives it
			with open(path + '.new', 'w', encoding='utf-8') as f:
				f.write(ROOT_LINE + ''.join(lines))
			os.replace(path + '.new', path)
			if tell:
				monitor.wake()
	yield Table()
	stop_fs_signature_monitor(monitor)


@pytest.mark.unit
def test_inner_mount_points_resolve_the_monitored_path(tmp_path):
	real = tmp_path / 'real'
	(real / 'disk').mkdir(parents=True)
	link = tmp_path / 'link'
	link.symlink_to(real)
	table = [('/', ('1',)), (str(real), ('2',)), (str(real / 'disk'), ('3',)), (str(real / 'disk'), ('4',)),
		(str(tmp_path / 'realx'), ('5',))]
	assert rv.inner_mount_points(table, str(link), pool=None) == [str(real / 'disk')]
	# the watcher works with paths under the monitored path as given, and sees the topmost of stacked mounts
	assert rv.watched_inner_mounts(table, str(link), pool=None) == {str(link / 'disk'): ('4',)}


@pytest.mark.unit
def test_watched_inner_mounts_leave_out_skipped_folders(tmp_path):
	monitor = str(tmp_path / 'm')
	table = [('/', ('1',)), (monitor + '/disk', ('2',)), (monitor + '/cache/disk', ('3',)), (monitor + '/keep', ('4',))]
	skip_list = rv.SkipList(monitor, ['disk/', 'cache/', '!cache/disk/'])
	assert rv.watched_inner_mounts(table, monitor, skip_list, pool=None) == {monitor + '/keep': ('4',)}


@pytest.mark.unit
def test_current_mount_table_is_empty_when_unreadable(tmp_path, monkeypatch):
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(tmp_path / 'missing'))
	assert rv.current_mount_table() == []


@pytest.mark.unit
def test_subscriber_gets_no_table_after_unsubscribing(tmp_path):
	table_file = tmp_path / 'mountinfo'
	table_file.write_bytes(ROOT_LINE.encode())
	monitor = rv.fs_signature_monitor(mountinfo_path=str(table_file))
	monitor.start = lambda: None
	seen = []
	token = monitor.subscribe(seen.append)
	monitor.check_changed()
	monitor.unsubscribe(token)
	monitor.check_changed()
	assert len(seen) == 1
	# an unreadable table is no table: subscribers are not told every mount went away
	other = []
	monitor.subscribe(other.append)
	table_file.unlink()
	monitor.check_changed()
	assert other == []


@pytest.mark.inotify
def test_watcher_follows_inner_mounts_in_the_mount_table(job, poll_fast, fake_mount_table):
	inner = os.path.join(job.monitor, 'disk')
	seed_monitor(job, {'disk/sub/': None})
	thread, queue, lock = _start(job)
	try:
		# the table says a disk was mounted on the folder: its subtree is watched again and compared
		fake_mount_table.write(_mount_line(40, inner))
		wait_until(lambda: [e.path for e in _events(queue, lock) if e.event == 'scan'] == [inner], timeout=5, message='no scan on mount')
		target = os.path.join(inner, 'sub', 'new.txt')
		open(target, 'w').write('x')
		wait_until(lambda: any(e.path == target for e in _events(queue, lock)), timeout=5, message='mounted subtree not watched')
		# a table change elsewhere is no change of the inner mount
		fake_mount_table.write(_mount_line(40, inner), _mount_line(41, '/elsewhere'))
		time.sleep(0.3)
		assert sum(e.event == 'scan' for e in _events(queue, lock)) == 1
		# a disk mounted again (or on top) at the same point is a new disk
		fake_mount_table.write(_mount_line(42, inner))
		wait_until(lambda: sum(e.event == 'scan' for e in _events(queue, lock)) == 2, timeout=5, message='no scan on remount')
		fake_mount_table.write()
		wait_until(lambda: sum(e.event == 'scan' for e in _events(queue, lock)) == 3, timeout=5, message='no scan on unmount')
		target = os.path.join(inner, 'sub', 'after.txt')
		open(target, 'w').write('x')
		wait_until(lambda: any(e.path == target for e in _events(queue, lock)), timeout=5, message='mount point folder not watched')
		assert all(e.path == inner and e.is_dir for e in _events(queue, lock) if e.event == 'scan')
		assert thread.is_alive()
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=3)
		rv.GREEN_LIGHT.set()
	assert not thread.is_alive()
	assert not fake_mount_table.monitor.subscribers


def _inotify_fds():
	fds = set()
	for fd in os.listdir('/proc/self/fd'):
		try:
			if os.readlink(f'/proc/self/fd/{fd}') == 'anon_inode:inotify':
				fds.add(fd)
		except OSError:
			continue
	return fds


def _kernel_watches(fds):
	'''How many watches the kernel holds for these inotify instances.'''
	count = 0
	for fd in fds:
		with open(f'/proc/self/fdinfo/{fd}', encoding='utf-8') as f:
			count += sum(line.startswith('inotify wd:') for line in f)
	return count


@pytest.mark.inotify
def test_watcher_leaves_skipped_inner_mounts_alone(job, poll_fast, fake_mount_table):
	seed_monitor(job, {'disk/': None, 'keep/': None})
	irm = rv.inotify_resource_manager()
	before = _inotify_fds()
	thread, queue, lock = _start(job, irm=irm, skip_list=rv.SkipList(job.monitor, ['disk/']))
	try:
		watcher_fds = _inotify_fds() - before
		fake_mount_table.write(_mount_line(40, os.path.join(job.monitor, 'disk')), _mount_line(41, os.path.join(job.monitor, 'keep')))
		wait_until(lambda: any(e.event == 'scan' for e in _events(queue, lock)), timeout=5, message='no scan on mount')
		fake_mount_table.write()
		wait_until(lambda: sum(e.event == 'scan' for e in _events(queue, lock)) == 2, timeout=5, message='no scan on unmount')
		assert [e.path for e in _events(queue, lock) if e.event == 'scan'] == [os.path.join(job.monitor, 'keep')] * 2
		# re-watching counted what it took and gave back: the root and keep/, as the kernel holds them
		assert irm.current_user_watches == _kernel_watches(watcher_fds) == 2
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=3)
		rv.GREEN_LIGHT.set()
	assert irm.current_user_watches == 0


@pytest.mark.unit
def test_a_watch_that_cannot_be_added_is_not_counted(tmp_path):
	class Refusing:
		def add_watch(self, path, mask):
			raise OSError(13, 'Permission denied')
	irm = rv.inotify_resource_manager()
	assert rv.initializeFolderWatchers(Refusing(), str(tmp_path), {}, irm, 0) == -1
	assert irm.current_user_watches == 0


from collections import OrderedDict
from tests.harness import change_list_of, committed_versions, wait_for_committed_count


def _backup(job, entries=None):
	return rv.do_backup(OrderedDict() if entries is None else entries, job_name=job.job_name, monitor_path=job.monitor,
		vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')


def _fake_disk(name):
	'''The fingerprint of a fake disk called name, the same at every read.'''
	return (name.encode(), b'0:0', b'/', b'fake:' + name.encode(), b'xfs')


def _real_table():
	with open(rv.MOUNTINFO_PATH, 'rb') as f:
		return rv.parse_mount_table(f.read())


def _fake_mounts(monkeypatch, job, mounted):
	'''The real mount table, with a fake disk mounted at each folder rel of mounted. At the source: a batch's waits read it, and current_mount_table() goes through it.'''
	table = _real_table() + [(os.path.join(job.monitor, rel.rstrip('/')), _fake_disk(rel)) for rel in mounted]
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(table))


@pytest.mark.unit
def test_unmounted_inner_disk_is_paused_not_deleted(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/sub/g.txt': 'g'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	for name in ('f.txt', 'sub/g.txt'):
		os.remove(os.path.join(job.monitor, 'disk', name))
	os.rmdir(os.path.join(job.monitor, 'disk', 'sub'))   # the mount point now looks like an empty folder
	_fake_mounts(monkeypatch, job, [])
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	_, manifest, _ = _backup(job)
	assert manifest.inner_mounts == ['disk/']
	manifest.close()
	v1 = committed_versions(job)[1]
	assert os.path.lexists(os.path.join(v1, 'disk', 'f.txt')) and os.path.lexists(os.path.join(v1, 'disk', 'sub', 'g.txt'))


@pytest.mark.unit
def test_paused_mount_survives_restart(job, poll_fast, monkeypatch):
	seed_monitor(job, {'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
	_fake_mounts(monkeypatch, job, [])
	open(os.path.join(job.monitor, 'b.txt'), 'w').write('b')
	_backup(job)[1].close()          # a fresh manifest object, as after a restart
	assert os.path.lexists(os.path.join(committed_versions(job)[-1], 'disk', 'f.txt'))


@pytest.mark.unit
@pytest.mark.parametrize('retire', ['remove', 'repopulate'])
def test_retiring_the_mount_point_ends_the_pause(job, poll_fast, monkeypatch, retire):
	seed_monitor(job, {'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
	_fake_mounts(monkeypatch, job, [])
	if retire == 'remove':
		os.rmdir(os.path.join(job.monitor, 'disk'))
	else:
		open(os.path.join(job.monitor, 'disk', 'other.txt'), 'w').write('o')
	_backup(job)[1].close()
	latest = committed_versions(job)[-1]
	assert not os.path.lexists(os.path.join(latest, 'disk', 'f.txt'))


@pytest.mark.unit
def test_scoped_delta_compares_only_the_scope(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_, manifest, _ = _backup(job)
	latest = rv.get_vault_info(job.job_vault).vault_info_dict
	latest = latest[next(reversed(latest))]
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('outside change')
	open(os.path.join(job.monitor, 'disk', 'f.txt'), 'w').write('inside change')
	entries = OrderedDict()
	rv.delta_generate_backup_entries(entries, latest, job.monitor, manifest=manifest, scope_rel='disk/', paused=frozenset())
	manifest.close()
	assert list(entries) == [os.path.join(job.monitor, 'disk', 'f.txt')]


@pytest.mark.unit
def test_backuper_handles_scan_events(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	queue, lock, to_process_flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A',
		to_process_flag, flag), kwargs=dict(job=control), daemon=True)
	thread.start()
	try:
		# the start's full comparison first, then the changes and their batch: f.txt, with no event of its own, comes by the scan
		assert control.committed.wait(5)
		open(os.path.join(job.monitor, 'a.txt'), 'w').write('outside')
		open(os.path.join(job.monitor, 'disk', 'f.txt'), 'w').write('inside')
		with lock:
			queue.append(rv.ChangeEvent(1.0, True, 'scan', os.path.join(job.monitor, 'disk'), None))
			queue.append(rv.ChangeEvent(2.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None))
		to_process_flag.set()
		v1 = wait_for_committed_count(job, 2)[1]
		assert open(os.path.join(v1, 'a.txt')).read() == 'outside'
		assert open(os.path.join(v1, 'disk', 'f.txt')).read() == 'inside'
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


@pytest.mark.privileged
@needs_root
def test_tmpfs_inner_disk_pause_and_remount(job, poll_fast):
	inner = os.path.join(job.monitor, 'disk')
	os.makedirs(inner)
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('a')
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', inner])
	try:
		open(os.path.join(inner, 'f.txt'), 'w').write('f')
		_backup(job)[1].close()
		subprocess.check_call(['umount', inner])
		open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
		_backup(job)[1].close()
		assert os.path.lexists(os.path.join(committed_versions(job)[1], 'disk', 'f.txt'))
		subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', inner])
		open(os.path.join(inner, 'f.txt'), 'w').write('remounted')
		_, manifest, _ = _backup(job)
		manifest.close()
		assert open(os.path.join(committed_versions(job)[2], 'disk', 'f.txt')).read() == 'remounted'
	finally:
		subprocess.call(['umount', inner])


@pytest.mark.unit
def test_paused_inner_mounts_need_an_empty_unmounted_folder(tmp_path):
	monitor = str(tmp_path / 'm')
	for rel in ('empty/', 'full/', 'mounted/', 'outer/'):
		os.makedirs(os.path.join(monitor, rel))
	open(os.path.join(monitor, 'full', 'x'), 'w').close()
	open(os.path.join(monitor, 'file'), 'w').close()
	os.symlink('empty', os.path.join(monitor, 'link'))
	table = [('/', ('1',)), (os.path.join(monitor, 'mounted'), ('2',))]
	remembered = ['empty/', 'full/', 'mounted/', 'gone/', 'file/', 'link/', 'outer/', 'outer/inner/']
	# outer/inner/ is gone with its outer disk, which keeps it
	assert rv.paused_inner_mounts(monitor, remembered, table, pool=None) == {'empty/', 'outer/'}


@pytest.mark.unit
def test_manifest_remembers_inner_mounts_and_lists_unseen_rows_of_a_folder(tmp_path):
	version = str(tmp_path / 'V0--2021-01-01_00-00-00_-0800')
	manifest = tracked_manifest(str(tmp_path), version, files=['a/x', 'a/y', 'ab', 'b/z'], folders=['a/', 'b/'])
	try:
		# never recorded: a reader takes the newest version's record instead (rv.remembered_inner_mounts())
		assert manifest.inner_mounts is None
		manifest.begin()
		manifest.set_inner_mounts(['a/', 'b/c/'])
		manifest.commit()
		manifest.clear_seen()
		manifest.mark_seen(['a/x', 'b/z'])
		assert manifest.unseen_under('a/') == ['a/', 'a/y']
		assert manifest.unseen() == ['a/', 'a/y', 'ab', 'b/']
	finally:
		manifest.close()
	reopened = rv.VaultManifest(str(tmp_path))
	try:
		assert reopened.inner_mounts == ['a/', 'b/c/']
	finally:
		reopened.close()


@pytest.mark.unit
def test_events_under_a_paused_mount_are_dropped(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/g.txt': 'g'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	for name in ('f.txt', 'g.txt'):
		os.remove(os.path.join(job.monitor, 'disk', name))
	_fake_mounts(monkeypatch, job, [])
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	# what the disk saw before it went, taken after it went
	entries = rv.change_events_to_backup_entries([
		rv.ChangeEvent(1.0, False, 'delete', os.path.join(job.monitor, 'disk', 'f.txt'), None),
		rv.ChangeEvent(2.0, False, 'move', os.path.join(job.monitor, 'moved.txt'), os.path.join(job.monitor, 'disk', 'g.txt')),
		rv.ChangeEvent(3.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None)])
	open(os.path.join(job.monitor, 'moved.txt'), 'w').write('g')
	_backup(job, entries)[1].close()
	v1 = committed_versions(job)[1]
	assert os.path.lexists(os.path.join(v1, 'disk', 'f.txt')) and os.path.lexists(os.path.join(v1, 'disk', 'g.txt'))
	assert open(os.path.join(v1, 'moved.txt')).read() == 'g'
	assert open(os.path.join(v1, 'a.txt')).read() == 'changed'


def _run_backuper(job, queue, control, to_process_flag, lock=None):
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock or threading.Lock(), job.monitor, job.vault,
		'N/A', to_process_flag), kwargs=dict(job=control), daemon=True)
	thread.start()
	return thread


@pytest.mark.unit
def test_scan_of_a_paused_mount_runs_no_backup(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
	_fake_mounts(monkeypatch, job, [])
	scopes = []
	delta = rv.delta_generate_backup_entries
	def recording_delta(*args, **kwargs):
		scopes.append(kwargs.get('scope_rel', ''))
		return delta(*args, **kwargs)
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', recording_delta)
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	to_process_flag = threading.Event()
	thread = _run_backuper(job, queue, control, to_process_flag, lock)
	try:
		# the start's full comparison, which keeps the paused disk's files, then what the disk saw before it went
		assert control.committed.wait(5)
		del scopes[:]
		control.committed.clear()
		with lock:
			queue.append(rv.ChangeEvent(1.0, False, 'delete', os.path.join(job.monitor, 'disk', 'f.txt'), None))
			queue.append(rv.ChangeEvent(2.0, True, 'scan', os.path.join(job.monitor, 'disk'), None))
		to_process_flag.set()
		wait_until(lambda: not queue, timeout=5, message='batch not taken')
		# a batch that needs no new version still counts as a clean backup
		assert control.committed.wait(5)
		# the next batch backs up as usual
		open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
		with lock:
			queue.append(rv.ChangeEvent(3.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None))
		to_process_flag.set()
		v1 = wait_for_committed_count(job, 2)[1]
		assert open(os.path.join(v1, 'a.txt')).read() == 'changed'
		assert os.path.lexists(os.path.join(v1, 'disk', 'f.txt'))
		# the paused scan neither compared the whole tree nor made a version of its own
		assert '' not in scopes
		assert len(committed_versions(job)) == 2
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


@pytest.mark.unit
@pytest.mark.parametrize('event', ['scan', 'full_scan'])
def test_a_changed_monitored_filesystem_fails_the_job_before_comparing(job, poll_fast, monkeypatch, event):
	seed_monitor(job, {'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	to_process_flag = threading.Event()
	thread = _run_backuper(job, queue, control, to_process_flag, lock)
	try:
		# the startup comparison finds nothing new
		assert control.committed.wait(5)
		# the monitored disk is lazily unmounted: its inner mount leaves the table, and the path shows another
		# filesystem, which has no disk folder
		other = _real_table() + [(job.monitor, _fake_disk('other'))]
		monkeypatch.setattr(rv, 'read_mount_table', lambda: list(other))
		import shutil
		shutil.rmtree(os.path.join(job.monitor, 'disk'))
		with lock:
			queue.append(rv.ChangeEvent(5.0, True, event, os.path.join(job.monitor, 'disk') if event == 'scan' else job.monitor, None))
		to_process_flag.set()
		thread.join(timeout=5)
		assert not thread.is_alive()
		assert control.failure is not None and not control.failure.permanent
		assert f'the monitored filesystem changed under {job.monitor}' in control.failure.reason
		# nothing is handed back, as the job's next attempt compares the whole tree first; nothing was recorded as deleted
		assert len(queue) == 0
		assert len(committed_versions(job)) == 1
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


@pytest.mark.unit
def test_scoped_delta_keeps_a_folder_it_cannot_look_at_and_drops_one_that_is_gone(job, poll_fast, monkeypatch):
	import errno
	import shutil
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_, manifest, _ = _backup(job)
	try:
		latest = rv.get_vault_info(job.job_vault).vault_info_dict
		latest = latest[next(reversed(latest))]
		disk = os.path.join(job.monitor, 'disk')
		real_lstat = os.lstat
		def failing_lstat(path, *args, **kwargs):
			if path == disk:
				raise OSError(errno.EIO, 'Input/output error', path)
			return real_lstat(path, *args, **kwargs)
		monkeypatch.setattr(rv.os, 'lstat', failing_lstat)
		entries = OrderedDict()
		rv.delta_generate_backup_entries(entries, latest, job.monitor, manifest=manifest, scope_rel='disk/', paused=frozenset())
		monkeypatch.setattr(rv.os, 'lstat', real_lstat)
		assert entries == {}
		shutil.rmtree(disk)
		rv.delta_generate_backup_entries(entries, latest, job.monitor, manifest=manifest, scope_rel='disk/', paused=frozenset())
		assert {path: values.event for path, values in entries.items()} == {disk + '/': 'delete', disk + '/f.txt': 'delete'}
	finally:
		manifest.close()


@pytest.mark.unit
def test_inner_disk_unmounted_during_a_full_comparison_is_not_deleted(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	state = {'table': [('/', ('1',)), (os.path.join(job.monitor, 'disk'), ('d',))], 'unmounted': False}
	monkeypatch.setattr(rv, 'current_mount_table', lambda: state['table'])
	_backup(job)[1].close()
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	real = rv.paused_inner_mounts
	def deciding_then_unmounting(*args, **kwargs):
		result = real(*args, **kwargs)
		if not state['unmounted']:
			# the disk is unmounted right after do_backup decided what is paused, before the walk reaches it
			state['unmounted'] = True
			os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
			state['table'] = [('/', ('1',))]
		return result
	monkeypatch.setattr(rv, 'paused_inner_mounts', deciding_then_unmounting)
	_, manifest, _ = _backup(job)
	try:
		assert manifest.inner_mounts == ['disk/']
	finally:
		manifest.close()
	v1 = committed_versions(job)[1]
	assert os.path.lexists(os.path.join(v1, 'disk', 'f.txt'))
	assert open(os.path.join(v1, 'a.txt')).read() == 'changed'
	assert os.path.join(job.monitor, 'disk') not in open(change_list_of(v1)).read()


@pytest.mark.unit
def test_a_remembered_folder_that_cannot_be_inspected_stays_paused(job, poll_fast, monkeypatch):
	import errno
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	disk = os.path.join(job.monitor, 'disk')
	os.remove(os.path.join(disk, 'f.txt'))
	_fake_mounts(monkeypatch, job, [])
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	real_lstat = os.lstat
	def failing_lstat(path, *args, **kwargs):
		if path == disk:
			raise OSError(errno.EIO, 'Input/output error', path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', failing_lstat)
	try:
		assert rv.paused_inner_mounts(job.monitor, ['disk/'], rv.current_mount_table(), pool=None) == {'disk/'}
		_, manifest, _ = _backup(job)
	finally:
		monkeypatch.setattr(rv.os, 'lstat', real_lstat)
	try:
		assert manifest.inner_mounts == ['disk/']
	finally:
		manifest.close()
	assert os.path.lexists(os.path.join(committed_versions(job)[1], 'disk', 'f.txt'))


@pytest.mark.unit
def test_a_skipped_inner_mount_is_neither_paused_nor_remembered(job, poll_fast, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	_backup(job)[1].close()
	os.remove(os.path.join(job.monitor, 'disk', 'f.txt'))
	os.makedirs(os.path.join(job.monitor, 'cache', 'usb'))
	_fake_mounts(monkeypatch, job, ['cache/usb/'])
	# the disk's folder is added to the skip list while it is unmounted, and a disk is mounted in a skipped folder
	skip_list = rv.SkipList(job.monitor, ['disk/', 'cache/'])
	assert rv.paused_inner_mounts(job.monitor, ['disk/'], rv.current_mount_table(), skip_list.skips, pool=None) == set()
	_, manifest, _ = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0', skip_list=skip_list)
	try:
		assert manifest.inner_mounts == []
	finally:
		manifest.close()
	assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'disk', 'f.txt'))


@pytest.mark.unit
def test_an_unreadable_folder_in_a_scanned_disk_is_reported_once(job, poll_fast, monkeypatch):
	import errno
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	_fake_mounts(monkeypatch, job, [])
	_backup(job)[1].close()
	bad = os.path.join(job.monitor, 'disk', 'bad')
	def fail():
		raise OSError(errno.EIO, os.strerror(errno.EIO), bad)
	on_folder_open(monkeypatch, bad, fail)
	lines = []
	monkeypatch.setattr(rv, 'job_log', lambda job_name, text: lines.append(text) or text)
	queue, lock, to_process_flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = _run_backuper(job, queue, control, to_process_flag, lock)
	try:
		# the start's full comparison first; then a disk is mounted on the folder, holding a folder that cannot be read, and
		# its scan comes
		assert control.committed.wait(5)
		seed_monitor(job, {'disk/new.txt': 'n', 'disk/bad/x': 'x'})
		_fake_mounts(monkeypatch, job, ['disk/'])
		with lock:
			queue.append(rv.ChangeEvent(1.0, True, 'scan', os.path.join(job.monitor, 'disk'), None))
		to_process_flag.set()
		v1 = wait_for_committed_count(job, 2)[1]
		assert open(os.path.join(v1, 'disk', 'new.txt')).read() == 'n'
		assert sum(line.startswith(f'UNREADABLE: {bad}:') for line in lines) == 1
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


@pytest.mark.unit
def test_an_inner_disk_unmounted_while_scanned_folders_are_walked_commits_nothing(job, poll_fast, monkeypatch):
	# pin, the re-check's run N3 (passes on main; fails with the waits' table handed to do_backup()): a batch of a scan of
	# disk/, an inner mount, which is unmounted while compare_scanned_folders() walks it. The walk finds the empty folder it
	# left, and the table read after the walk pauses it, so its deletes are dropped: no version, its files stay in the vault
	from tests.test_jobs import one_batch_through_the_backuper
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	disk = os.path.join(job.monitor, 'disk')
	real_table = rv.read_mount_table()
	mounted = real_table + [(os.path.realpath(disk), (b'9999', b'0:99', b'/', b'/dev/fakedisk', b'xfs'))]
	tables = {'now': mounted}
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(tables['now']))
	_backup(job)[1].close()
	versions = committed_versions(job)
	assert len(versions) == 1
	real = rv.delta_generate_backup_entries
	def walk(*args, **kwargs):
		if kwargs.get('scope_rel') == 'disk/' and tables['now'] is mounted:
			# unmounted: the mount point shows the empty folder under it
			os.remove(os.path.join(disk, 'f.txt'))
			tables['now'] = real_table
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', walk)
	one_batch_through_the_backuper(job, monkeypatch, lambda: [rv.ChangeEvent(time.monotonic(), True, 'scan', disk, None)])
	assert tables['now'] is real_table
	assert committed_versions(job) == versions
	assert os.path.isfile(os.path.join(versions[0], 'disk', 'f.txt'))


def _a_table_you_can_change(monkeypatch, table):
	'''A read_mount_table() that answers what tables['now'] holds, changed by the test as the batch runs.'''
	tables = {'now': table}
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(tables['now']))
	return tables


@pytest.mark.unit
def test_an_inner_disk_mounted_while_a_full_comparison_copies_is_remembered_by_its_commit(job, poll_fast, monkeypatch):
	# fails with the commit remembering inner mounts from the table read after the comparison's walk (R35): a full comparison
	# runs no verification, so no read follows its walk but the commit's. the disk is mounted during the copy phase, so what it
	# holds is in the version ( the copy of a.txt reads the mount point ), and unmounted before the next batch it would show
	# deleted in the newest version and be copied again on its return
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	real_table = rv.read_mount_table()
	disk = os.path.join(job.monitor, 'disk')
	mounted = real_table + [(os.path.realpath(disk), (b'9999', b'0:99', b'/', b'/dev/fakedisk', b'xfs'))]
	tables = _a_table_you_can_change(monkeypatch, real_table)
	_backup(job)[1].close()
	assert tracked_inner_mounts(job) == []
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('changed')
	real = rv.copy_entry
	copied = []
	def copy(source_path, dest_path, *args, **kwargs):
		copied.append(dest_path)
		tables['now'] = mounted
		return real(source_path, dest_path, *args, **kwargs)
	monkeypatch.setattr(rv, 'copy_entry', copy)
	_backup(job)[1].close()
	assert len(copied) == 1 and len(committed_versions(job)) == 2
	assert tracked_inner_mounts(job) == ['disk/']


def tracked_inner_mounts(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.inner_mounts
	finally:
		manifest.close()


@pytest.mark.unit
def test_a_monitored_mount_gone_while_a_first_version_waits_for_its_locks_commits_no_version(job, poll_fast, monkeypatch):
	# fails with the start check made on the table given before the first version's locks and vault scan (R37): the monitored
	# folder is a mount of its own, unmounted while the locks are taken, and shows the empty folder under it. the check looks
	# at a table read after them, finds another filesystem there, and the job fails, so no empty first version is committed
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	real_table = rv.read_mount_table()
	monitor = os.path.realpath(job.monitor)
	mounted = real_table + [(monitor, (b'9999', b'0:99', b'/', b'/dev/fakedisk', b'xfs'))]
	tables = _a_table_you_can_change(monkeypatch, mounted)
	root_mount = rv.mount_fingerprint(mounted, monitor)
	real_take = rv.BackupLocks.take
	def take(self, *args, **kwargs):
		taken = real_take(self, *args, **kwargs)
		os.remove(os.path.join(job.monitor, 'a.txt'))
		shutil.rmtree(os.path.join(job.monitor, 'd'))
		tables['now'] = real_table
		return taken
	monkeypatch.setattr(rv.BackupLocks, 'take', take)
	with pytest.raises(rv.JobFailure, match='the monitored filesystem changed'):
		rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True,
			keep_n_versions=0, backup_size_limit='0', root_mount=root_mount, mount_table=mounted)
	assert committed_versions(job) == []


# ---- D8: a first version looks at the disks again after its walk ---------------------------------------------------------

# a fake disk's fingerprint in a table stood in for, as the tests above give one
FAKE_DISK = (b'9999', b'0:99', b'/', b'/dev/fakedisk', b'xfs')

FIRST_WALK_LINE = "Inner mounts unmounted during the first version's walk, which left out what it had not reached under them: disk/"


def _read(path):
	with open(path, encoding='utf-8') as f:
		return f.read()


@pytest.mark.privileged
@needs_root
def test_a_first_version_walk_meeting_an_inner_disk_unmounted_midway_pauses_it(job, poll_fast, monkeypatch):
	# fails on main by its line (no line there): disk/ is an inner tmpfs (bound from one kept
	# aside, so it comes back with what it held), unmounted lazily by a hook in the first version's walk at disk/sub, a folder under it.
	# One line; the mount is remembered and paused at the next batch; once mounted again, the next
	# full comparison copies what the walk left out
	store, disk = os.path.join(job.root, 'store'), os.path.join(job.monitor, 'disk')
	os.makedirs(store)
	os.makedirs(disk)
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', store])
	try:
		seed_monitor(job, {'a.txt': 'a'})
		os.makedirs(os.path.join(store, 'sub'))
		for rel, text in (('f.txt', 'f'), ('sub/g.txt', 'g')):
			with open(os.path.join(store, rel), 'w', encoding='utf-8') as f:
				f.write(text)
		subprocess.check_call(['mount', '--bind', store, disk])
		lines = _lines(monkeypatch)
		gone = []
		def unmount():
			if not gone:
				gone.append(True)
				subprocess.check_call(['umount', '-l', disk])
		with monkeypatch.context() as walking:
			on_folder_open(walking, os.path.join(disk, 'sub'), unmount)
			run_backup(job)
		assert gone, 'the walk never opened disk/sub'
		assert lines.count(FIRST_WALK_LINE) == 1
		assert tracked_inner_mounts(job) == ['disk/']
		v0 = committed_versions(job)[0]
		assert not os.path.lexists(os.path.join(v0, 'disk', 'sub', 'g.txt'))
		# the next batch, the disk still away: paused, and the version keeps what the first one holds of it
		with open(os.path.join(job.monitor, 'a.txt'), 'w', encoding='utf-8') as f:
			f.write('changed')
		del lines[:]
		run_backup(job)
		assert 'Inner mounts not mounted, keeping their last backed-up contents: disk/' in lines
		assert _read(os.path.join(committed_versions(job)[1], 'a.txt')) == 'changed'
		# mounted again: the next full comparison copies what the first version's walk left out
		subprocess.check_call(['mount', '--bind', store, disk])
		run_backup(job)
		latest = committed_versions(job)[-1]
		assert _read(os.path.join(latest, 'disk', 'f.txt')) == 'f'
		assert _read(os.path.join(latest, 'disk', 'sub', 'g.txt')) == 'g'
	finally:
		subprocess.call(['umount', disk], stderr=subprocess.DEVNULL)
		subprocess.call(['umount', store])


@pytest.mark.unit
@pytest.mark.parametrize('left', ['a gone create', 'an untracked delete'])
def test_a_batch_the_look_after_the_locks_leaves_with_nothing_to_back_up_commits_no_version(job, poll_fast, monkeypatch, left):
	# R21 (the Task 10 review's M1 (a)): disk/, an inner mount, is unmounted while the batch waits for its locks; the batch holds a modify of
	# disk/f.txt, a change the check before the wait sees, and one more entry that changes nothing once it is alone: a create of a file that is
	# gone by then ("a gone create": entries_all_drop_out() drops it), or a move into disk/ whose source the vault never tracked
	# ("an untracked delete": the look drops the move, which leaves the delete of its source, fit_to_rows() drops that). The look
	# drops the modify, and what is left was checked only before the wait, which it did not hold: a version that changes nothing, which
	# prunes the oldest under Keep N. Now the two checks run again under the locks. Fails on 8530ca6: a second version
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'plain.txt': 'p'})
	disk = os.path.join(job.monitor, 'disk')
	real_table = rv.read_mount_table()
	mounted = real_table + [(os.path.realpath(disk), FAKE_DISK)]
	tables = _a_table_you_can_change(monkeypatch, mounted)
	_backup(job)[1].close()
	versions = committed_versions(job)
	assert len(versions) == 1 and tracked_inner_mounts(job) == ['disk/']
	with open(os.path.join(disk, 'f.txt'), 'w') as f:
		f.write('changed')
	entries = [event_entry(job, 'disk/f.txt', 'modify')]
	if left == 'a gone create':
		with open(os.path.join(job.monitor, 'new.txt'), 'w') as f:
			f.write('n')
		entries.append(event_entry(job, 'new.txt', 'create'))
	else:
		# a move of a file the vault does not track (never backed up) into disk/: the move is dropped with the disk's entries and leaves
		# the delete of its source, a path the vault has no row of
		with open(os.path.join(job.monitor, 'untracked.txt'), 'w') as f:
			f.write('u')
		os.rename(os.path.join(job.monitor, 'untracked.txt'), os.path.join(disk, 'moved.txt'))
		entries.append(event_entry(job, 'disk/moved.txt', 'move', 'untracked.txt'))
	lines = _lines(monkeypatch)
	real_take = rv.BackupLocks.take
	takes = []
	def take(self, *args, **kwargs):
		taken = real_take(self, *args, **kwargs)
		takes.append(True)
		if len(takes) > 1:
			# the wait for the locks after the comparison: the disk goes (the mount point shows an empty folder), and the create's file with it
			if tables['now'] is mounted:
				os.rename(disk, os.path.join(job.root, 'aside'))
				os.mkdir(disk)
				tables['now'] = real_table
			if left == 'a gone create':
				os.remove(os.path.join(job.monitor, 'new.txt'))
		return taken
	monkeypatch.setattr(rv.BackupLocks, 'take', take)
	vault_info, manifest, committed = _backup(job, OrderedDict(entries))
	manifest.close()
	assert tables['now'] is real_table, 'the batch never waited for its locks again'
	assert any(line.startswith('Inner mounts unmounted during the wait for the locks') for line in lines)
	assert committed is True and committed_versions(job) == versions
	assert os.path.isfile(os.path.join(versions[0], 'disk', 'f.txt')) and _read(os.path.join(versions[0], 'disk', 'f.txt')) == 'f'


@pytest.mark.unit
def test_a_first_version_walk_with_its_inner_mount_gone_from_the_table_pauses_it(job, poll_fast, monkeypatch):
	# fails on main (no line): the Docker variant of the test above, the mount table stood in for. disk/,
	# an inner mount, is unmounted as the first version's walk opens it: it leaves the table, and its folder is the empty mount point
	# (what it held moved aside). One line; the mount is remembered and paused at the next
	# batch; once mounted again, the next full comparison copies what the walk left out
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/sub/g.txt': 'g'})
	disk, aside = os.path.join(job.monitor, 'disk'), os.path.join(job.root, 'aside')
	real_table = rv.read_mount_table()
	mounted = real_table + [(os.path.realpath(disk), FAKE_DISK)]
	tables = _a_table_you_can_change(monkeypatch, mounted)
	def unmount():
		if tables['now'] is mounted:
			os.rename(disk, aside)
			os.mkdir(disk)
			tables['now'] = real_table
	lines = _lines(monkeypatch)
	with monkeypatch.context() as walking:
		on_folder_open(walking, disk, unmount)
		run_backup(job)
	assert tables['now'] is real_table, 'the walk never opened disk/'
	assert lines.count(FIRST_WALK_LINE) == 1
	assert tracked_inner_mounts(job) == ['disk/']
	v0 = committed_versions(job)[0]
	assert os.path.isdir(os.path.join(v0, 'disk')) and os.listdir(os.path.join(v0, 'disk')) == []
	# the next batch, the disk still away: paused
	with open(os.path.join(job.monitor, 'a.txt'), 'w', encoding='utf-8') as f:
		f.write('changed')
	del lines[:]
	run_backup(job)
	assert 'Inner mounts not mounted, keeping their last backed-up contents: disk/' in lines
	assert _read(os.path.join(committed_versions(job)[1], 'a.txt')) == 'changed'
	# mounted again: the next full comparison copies what the walk left out
	os.rmdir(disk)
	os.rename(aside, disk)
	tables['now'] = mounted
	run_backup(job)
	latest = committed_versions(job)[-1]
	assert _read(os.path.join(latest, 'disk', 'f.txt')) == 'f'
	assert _read(os.path.join(latest, 'disk', 'sub', 'g.txt')) == 'g'


# ---- D7: a batch that waited for its locks looks at the disks again --------------------------------------------------------

# each D7 test runs on a real mount in the test VM, and on the mount table stood in for in Docker
VENUES = [pytest.param('vm', marks=[pytest.mark.privileged, needs_root]), pytest.param('stand_in', marks=pytest.mark.unit)]


class _Disk:
	'''
	A disk mounted at folder: a real tmpfs in the test VM ('vm'), unmounted lazily; else ('stand_in') a fake disk in the table
	read_mount_table() answers, whose unmount takes it out of the table and moves what it held aside, leaving the empty folder.
	'''
	def __init__(self, monkeypatch, venue, folder, aside):
		self.venue, self.folder, self.aside = venue, folder, aside
		os.makedirs(folder, exist_ok=True)
		if venue == 'vm':
			subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', folder])
		else:
			self.real_table = rv.read_mount_table()
			self.tables = _a_table_you_can_change(monkeypatch, self.real_table + [(os.path.realpath(folder), FAKE_DISK)])

	def unmount(self):
		if self.venue == 'vm':
			subprocess.check_call(['umount', '-l', self.folder])
		else:
			os.rename(self.folder, self.aside)
			os.mkdir(self.folder)
			self.tables['now'] = self.real_table

	def close(self):
		if self.venue == 'vm':
			subprocess.call(['umount', self.folder], stderr=subprocess.DEVNULL)


def _a_batch_held_at_the_locks(job, monkeypatch, entries, meanwhile, **options):
	'''
	do_backup() of entries in a thread of its own while the test holds the job's restore lock, as a restore that copies holds it:
	once the batch says it waits for its locks, meanwhile() runs, and the lock is let go. (the batch's thread, once it ended: its
	committed and error; the lines logged from the start)
	'''
	from tests.test_restore_lock import WAITING, Backup, Held
	lines = _lines(monkeypatch)
	restore = Held('restore')
	try:
		# the vault known already, as it is to every batch after a job's start: one with none takes its locks first
		backup = Backup(job, entries, vaultInfo=rv.get_vault_info(job.job_vault), **options)
		wait_until(lambda: WAITING in lines, message='the batch never waited for its locks')
		meanwhile()
	finally:
		restore.release()
	backup.join(10)
	assert not backup.is_alive(), 'the batch did not end'
	return backup, lines


@pytest.mark.parametrize('venue', VENUES)
def test_a_batch_whose_monitored_disk_goes_while_it_waits_for_its_locks_commits_nothing(job, poll_fast, monkeypatch, venue):
	# fails on main (a version without the file): the monitored path is a disk of its own, and a batch (a.txt changed, b.txt new)
	# waits for its locks behind a restore while the disk is unmounted. The look after the locks finds another filesystem at the
	# monitored path: the attempt fails, no version
	disk = _Disk(monkeypatch, venue, job.monitor, os.path.join(job.root, 'aside'))
	try:
		seed_monitor(job, {'a.txt': 'a'})
		root_mount = rv.mount_fingerprint(rv.read_mount_table(), os.path.realpath(job.monitor))
		versions = run_backup(job, root_mount=root_mount)
		seed_monitor(job, {'a.txt': 'changed', 'b.txt': 'b'})
		entries = OrderedDict([event_entry(job, 'a.txt', 'modify'), event_entry(job, 'b.txt', 'create')])
		backup, _ = _a_batch_held_at_the_locks(job, monkeypatch, entries, disk.unmount, root_mount=root_mount)
		assert isinstance(backup.error, rv.JobFailure), backup.error
		assert backup.error.reason == f'the monitored filesystem changed under {job.monitor}'
		assert committed_versions(job) == versions
	finally:
		disk.close()


def _a_monitored_tree_with_an_inner_disk(job, monkeypatch, venue, tree):
	'''disk/, a _Disk inside the monitored folder, and tree (rels under disk/ included) backed up by a first version: the _Disk.'''
	disk = _Disk(monkeypatch, venue, os.path.join(job.monitor, 'disk'), os.path.join(job.root, 'aside'))
	try:
		seed_monitor(job, tree)
		run_backup(job)
	except BaseException:
		disk.close()
		raise
	return disk


@pytest.mark.parametrize('venue', VENUES)
def test_an_inner_mount_gone_during_the_wait_for_the_locks_is_paused(job, poll_fast, monkeypatch, venue):
	# fails on main (no line, disk/old.txt deleted from the version): a batch of a.txt changed and, on
	# disk/, an inner mount, f.txt changed and old.txt deleted, waits for its locks behind a restore while the disk is unmounted.
	# The look after the locks pauses it: one line; the version holds the new a.txt and keeps the disk's last copies, with no
	# row of its own under disk/; the mount is remembered
	disk = _a_monitored_tree_with_an_inner_disk(job, monkeypatch, venue, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/old.txt': 'o'})
	try:
		seed_monitor(job, {'a.txt': 'changed', 'disk/f.txt': 'changed'})
		os.remove(os.path.join(job.monitor, 'disk', 'old.txt'))
		entries = OrderedDict([event_entry(job, 'a.txt', 'modify'), event_entry(job, 'disk/f.txt', 'modify'), event_entry(job, 'disk/old.txt', 'delete')])
		backup, lines = _a_batch_held_at_the_locks(job, monkeypatch, entries, disk.unmount)
		assert backup.error is None and backup.committed is True
		assert [line for line in lines if line.startswith('Inner mounts unmounted during')] == \
			['Inner mounts unmounted during the wait for the locks, keeping their last backed-up contents: disk/; dropped 2 backup entries']
		v1 = committed_versions(job)[1]
		assert _read(os.path.join(v1, 'a.txt')) == 'changed'
		assert _read(os.path.join(v1, 'disk', 'f.txt')) == 'f' and _read(os.path.join(v1, 'disk', 'old.txt')) == 'o'
		assert os.path.join(job.monitor, 'disk') not in _read(change_list_of(v1))
		assert tracked_inner_mounts(job) == ['disk/']
	finally:
		disk.close()


@pytest.mark.parametrize('venue', VENUES)
def test_a_batch_emptied_by_the_look_after_the_locks_makes_no_version_and_releases_them(job, poll_fast, monkeypatch, venue):
	# fails on main (a version that changes nothing): every entry of the batch is on disk/, an inner mount unmounted while the
	# batch waits for its locks behind a restore. The look after the locks drops them all: no version, the batch done as one that
	# found no differences, and a restore taking its lock right after the batch returned finds it free
	from tests.test_restore_lock import _free
	disk = _a_monitored_tree_with_an_inner_disk(job, monkeypatch, venue, {'a.txt': 'a', 'disk/f.txt': 'f'})
	try:
		versions = committed_versions(job)
		seed_monitor(job, {'disk/f.txt': 'changed'})
		backup, lines = _a_batch_held_at_the_locks(job, monkeypatch, OrderedDict([event_entry(job, 'disk/f.txt', 'modify')]), disk.unmount)
		assert backup.error is None and backup.committed is True
		assert committed_versions(job) == versions
		assert 'No differences after delta; skipping new version' in lines
		assert _free('restore') and _free('backup')
		assert tracked_inner_mounts(job) == ['disk/']
	finally:
		disk.close()


# ---- D3, item 1: a lost manifest takes the inner mounts from the newest version's record --------------------------------------

def _lost_manifest_over_a_real_inner_tmpfs(job, monkeypatch, fail_first):
	'''
	disk/, an inner tmpfs (bound from one kept aside, so it comes back with what it held) holding f.txt and sub/g.txt, with real
	trusted.* records: V0, the vault database removed, disk/ unmounted and a.txt changed, then a start (with fail_first, after an
	attempt that fails at the estimate once its comparison committed the rebuilt manifest, which leaves the key absent). The
	new version keeps disk/'s files and "Inner mounts not mounted" is logged; mounted again, nothing is copied.
	'''
	from tests.test_restore_in_place import PAUSED_LINE, disk_inodes, holds_the_disk, remove_the_manifest
	store, disk = os.path.join(job.root, 'store'), os.path.join(job.monitor, 'disk')
	os.makedirs(store)
	os.makedirs(disk)
	subprocess.check_call(['mount', '-t', 'tmpfs', 'tmpfs', store])
	try:
		seed_monitor(job, {'a.txt': 'a'})
		os.makedirs(os.path.join(store, 'sub'))
		for rel, text in (('f.txt', 'f'), ('sub/g.txt', 'g')):
			with open(os.path.join(store, rel), 'w', encoding='utf-8') as f:
				f.write(text)
		subprocess.check_call(['mount', '--bind', store, disk])
		v0 = run_backup(job)[0]
		remove_the_manifest(job)
		subprocess.check_call(['umount', disk])
		with open(os.path.join(job.monitor, 'a.txt'), 'w', encoding='utf-8') as f:
			f.write('changed')
		lines = _lines(monkeypatch)
		if fail_first:
			def failing(*args, **kwargs):
				raise rv.JobFailure('the estimate stood in for fails')
			with monkeypatch.context() as estimating:
				estimating.setattr(rv, 'get_backup_size_inode', failing)
				with pytest.raises(rv.JobFailure, match='stood in for'):
					run_backup(job)
			manifest = rv.VaultManifest(job.job_vault)
			try:
				assert manifest.describes(v0)
				assert manifest.conn.execute("SELECT value FROM meta WHERE key = 'inner_mounts'").fetchone() is None
			finally:
				manifest.close()
			del lines[:]
		versions = run_backup(job)
		assert len(versions) == 2 and _read(os.path.join(versions[1], 'a.txt')) == 'changed'
		assert holds_the_disk(versions[1])
		assert PAUSED_LINE in lines
		inodes = disk_inodes(versions[1])
		subprocess.check_call(['mount', '--bind', store, disk])
		del lines[:]
		newest = run_backup(job)[-1]
		assert PAUSED_LINE not in lines
		assert holds_the_disk(newest) and disk_inodes(newest) == inodes
		# the job vault's file names the disk, and the version folder's real trusted.* record leaves the set to it (spec section 4.1)
		assert rv.read_inner_mounts_file(job.job_vault) == ['disk/']
		assert rv.load_root_meta(newest).inner_mounts is None and rv.load_root_meta(newest).xattrs_left_out is False
	finally:
		subprocess.call(['umount', disk], stderr=subprocess.DEVNULL)
		subprocess.call(['umount', store])


@pytest.mark.privileged
@needs_root
def test_a_lost_manifest_still_pauses_a_real_inner_tmpfs(job, poll_fast, monkeypatch):
	# fails on main (commits the folder empty): the Docker variant is test_restore_in_place.py's
	# test_a_lost_manifest_still_pauses_an_inner_disk_unmounted_at_that_moment
	_lost_manifest_over_a_real_inner_tmpfs(job, monkeypatch, fail_first=False)


@pytest.mark.privileged
@needs_root
def test_a_lost_manifest_rebuilt_by_a_comparison_still_pauses_a_real_inner_tmpfs(job, poll_fast, monkeypatch):
	# fails on main (commits the folder empty): the Docker variant is test_restore_in_place.py's
	# test_a_rebuild_committed_by_a_comparison_leaves_the_key_absent
	_lost_manifest_over_a_real_inner_tmpfs(job, monkeypatch, fail_first=True)


def _on_a_loop_image(filesystem):
	from tests import scratch_images
	return pytest.param(filesystem, marks={'ext4': scratch_images.needs_ext4, 'f2fs': scratch_images.needs_f2fs}[filesystem])


@pytest.mark.privileged
@pytest.mark.parametrize('filesystem', [_on_a_loop_image('ext4'), _on_a_loop_image('f2fs')])
def test_a_root_with_2_kib_of_attributes_and_200_inner_mounts_keeps_its_attributes_in_the_record(poll_fast, filesystem):
	# the VM gate's, as root (a real trusted.* record, real mounts; spec section 4.1): the job on a loop image of filesystem, whose folders
	# hold about 4 KiB of extended attributes, its monitored root with 2 KiB of its own (user.big) and 200 inner tmpfs mounts. Fails on
	# eaae488, whose record held the set beside the root's attributes and, as both did not fit, left the attributes out. Now the
	# version's record keeps them, says it left none out and holds no set, which the job vault's file holds
	import tempfile
	from tests.harness import create_job
	from tests.scratch_images import LoopImage, SCRATCH
	mounts = [f'm{i:03}/' for i in range(200)]
	# 512 MiB, the least that gives ext4 4 KiB blocks: mke2fs makes 1 KiB blocks under 512 MiB (its "small" type, no ea_inode), and ext4
	# keeps all of an inode's attributes in one block (xattr(7)), so a folder there holds about 1 KiB of them: the 2 KiB user.big raises
	# ENOSPC at setup and a record of 2.9 KiB could not fit (probed with mke2fs and debugfs 1.47.2: 256 MiB, ea_set of 2048 bytes fails;
	# 512 MiB, it is stored). f2fs is not affected. The image is sparse, so the size costs nothing
	with LoopImage(os.path.join(SCRATCH, f'inner-mounts-{filesystem}'), 512, filesystem=filesystem) as image:
		job = create_job(tempfile.mkdtemp(prefix='reverb-inner-', dir=image.mount_point))
		mounted = []
		try:
			seed_monitor(job, {'a.txt': 'a'})
			for rel in mounts:
				path = os.path.join(job.monitor, rel.rstrip('/'))
				os.mkdir(path)
				subprocess.check_call(['mount', '-t', 'tmpfs', '-o', 'size=1m', 'tmpfs', path])
				mounted.append(path)
			os.setxattr(job.monitor, 'user.big', b'x' * 2048)
			v0 = run_backup(job)[-1]
			meta = rv.load_root_meta(v0)
			assert meta.xattrs == {'user.big': b'x' * 2048}
			assert meta.xattrs_left_out is False and meta.inner_mounts is None
			assert rv.read_inner_mounts_file(job.job_vault) == mounts
		finally:
			for path in reversed(mounted):
				subprocess.call(['umount', path])


# ---- round 0.55.7, spec 4.2: every mount table the monitor reads feeds the job's set of inner mounts -----------------------------------

# the watcher's thread in these tests, held in a walk of its own: its loop takes no mount table, and only its subscription to the monitor runs
HELD_WATCHER = 'watcher held in its walk'


def _a_watcher_held_in_its_walk(monkeypatch, monitor, control, skip_list=None):
	'''
	watchFolder() of monitor for control's job, on a thread of its own held at its first walk's open of monitor/hold (made here) until
	the returned release is set: its subscription to the mount monitor is in place (it is made before the walk), and its loop, which takes
	the newest table only, never runs. (the thread, release)
	'''
	held, release = threading.Event(), threading.Event()
	def hold():
		if threading.current_thread().name == HELD_WATCHER:
			held.set()
			release.wait(60)
	folder = os.path.join(monitor, 'hold')
	os.makedirs(folder, exist_ok=True)
	on_folder_open(monkeypatch, folder, hold)
	thread = threading.Thread(target=rv.watchFolder, kwargs=dict(monitor_path=monitor, to_process=rv.ChangeEventQueue(monitor),
		to_process_lock=threading.Lock(), to_process_flag=threading.Event(), irm=rv.inotify_resource_manager(), min_snapshot_delay_seconds=0,
		max_shapshot_delay_seconds=60, skip_list=skip_list, job=control), daemon=True, name=HELD_WATCHER)
	thread.start()
	if not held.wait(10):
		release.set()
		raise AssertionError('the watcher never walked hold/')
	return thread, release


@pytest.mark.inotify
def test_every_table_the_monitor_hands_the_watcher_feeds_the_jobs_set(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# fails on eebe41e (no JobControl.inner_mounts_seen). The monitored path is <tmp>/pool/data, on a mergerfs pool over disk1 and disk2, and
	# its watcher is held in a walk of its own. Each table the monitor reads goes to the watcher's subscription, which adds the job's inner
	# mounts in it to the job's set: a disk at <disk2>/data/usb (below the path's place on a disk of the pool: data/usb), one at data/plain;
	# not one in a folder the skip list leaves out (data/cache/x), nor one under a disk outside the path's place (<disk1>/other). Unmounted,
	# they stay in the set until it is emptied
	pool = os.path.realpath(tmp_path / 'pool')
	disk1, disk2 = fake_pool.add(pool, ['disk1', 'disk2'])
	monitor = os.path.join(pool, 'data')
	for rel in ('plain', 'cache/x', 'later'):
		os.makedirs(os.path.join(monitor, rel))
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread, release = _a_watcher_held_in_its_walk(monkeypatch, monitor, control, rv.SkipList(monitor, ['cache/']))
	try:
		usb = fake_pool.add_mount(os.path.join(disk2, 'data', 'usb'))
		plain = fake_pool.add_mount(os.path.join(monitor, 'plain'))
		fake_pool.add_mount(os.path.join(monitor, 'cache', 'x'))
		fake_pool.add_mount(os.path.join(disk1, 'other'))
		wait_until(lambda: control.inner_mounts_seen() == {'usb/', 'plain/'}, message=f'the set holds {control.inner_mounts_seen()}')
		fake_pool.drop(usb)
		fake_pool.drop(plain)
		fake_pool.add_mount(os.path.join(monitor, 'later'))
		# a table read after both went: they stay
		wait_until(lambda: 'later/' in control.inner_mounts_seen(), message=f'the set holds {control.inner_mounts_seen()}')
		assert control.inner_mounts_seen() == {'usb/', 'plain/', 'later/'}
		# a copy: what the caller does with it leaves the set as it is
		control.inner_mounts_seen().clear()
		assert control.inner_mounts_seen() == {'usb/', 'plain/', 'later/'}
		control.clear_inner_mounts_seen()
		# emptied: what is gone does not come back (later/, still mounted, comes with the next table the monitor reads)
		assert not control.inner_mounts_seen() & {'usb/', 'plain/'}
	finally:
		control.fail('test done')
		release.set()
		thread.join(timeout=5)
	assert not thread.is_alive()


@pytest.mark.inotify
def test_a_watcher_with_no_job_takes_its_tables_as_before(job, poll_fast, fake_mount_table, monkeypatch):
	# pin: with no job (tests, outside the daemon) the watcher's subscription feeds nothing and fails at nothing: the monitor logs no error
	# for a table it hands over, and the watcher follows the inner mount in it as before
	errors = []
	real = rv.watcherTeeLogToTl
	def logged(path, message, error=False, **kwargs):
		if error:
			errors.append(message)
		return real(path, message, error=error, **kwargs)
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', logged)
	inner = os.path.join(job.monitor, 'disk')
	seed_monitor(job, {'disk/': None})
	thread, queue, lock = _start(job)
	try:
		fake_mount_table.write(_mount_line(40, inner))
		wait_until(lambda: [e.path for e in _events(queue, lock) if e.event == 'scan'] == [inner], timeout=5, message='no scan on mount')
		assert errors == []
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=3)
		rv.GREEN_LIGHT.set()


def _a_backup_for(job, control, entries=None, **kwargs) -> list:
	'''run_backup() of job as its backuper runs it, with control, its JobControl: the committed versions.'''
	_, manifest, committed = rv.do_backup(OrderedDict() if entries is None else entries, job_name=job.job_name, monitor_path=job.monitor,
		vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0', job=control, **kwargs)
	manifest.close()
	assert committed is True
	return committed_versions(job)


@pytest.mark.unit
def test_the_backuper_empties_the_set_right_before_a_batchs_waits(job, poll_fast, monkeypatch):
	# fails on eebe41e (no JobControl.note_inner_mounts): a mount the set got before a batch's waits, seen and gone before the look whose
	# table the batch takes (no walk of the batch can meet it), is out of the set when the batch's do_backup() runs; one the set got during
	# the waits is in it
	from tests.test_jobs import BATCH_THREAD, a_changed_file, one_batch_through_the_backuper
	seed_monitor(job, {'a.txt': 'a'})
	controls, at_the_batch, armed = [], [], []
	real_backup = rv.do_backup
	def do_backup(*args, **kwargs):
		controls.append(kwargs['job'])
		if armed:
			at_the_batch.append(kwargs['job'].inner_mounts_seen())
		return real_backup(*args, **kwargs)
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	real_wait = rv.wait_for_path
	def wait_for_path(control, *args, **kwargs):
		# a wait of the batch's, which reads the look: the monitor hands over a table showing during/ meanwhile
		if armed and kwargs.get('table') is not None and threading.current_thread().name == BATCH_THREAD:
			control.note_inner_mounts({'during/'})
		return real_wait(control, *args, **kwargs)
	monkeypatch.setattr(rv, 'wait_for_path', wait_for_path)
	def before():
		controls[0].note_inner_mounts({'before/'})
		assert controls[0].inner_mounts_seen() == {'before/'}
		armed.append(True)
	one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], before=before)
	assert at_the_batch == [{'during/'}]


def _the_disk_gone_at_the_look(monkeypatch, *folders):
	'''The files of each folder removed right before each look after a walk or a wait (drop_unmounted_entries()), as a disk gone from its mount point leaves it empty.'''
	real_look = rv.drop_unmounted_entries
	def look(*args, **kwargs):
		for folder in folders:
			for name in os.listdir(folder):
				os.remove(os.path.join(folder, name))
		return real_look(*args, **kwargs)
	monkeypatch.setattr(rv, 'drop_unmounted_entries', look)


@pytest.mark.unit
@pytest.mark.parametrize('commit', ['first version', 'version', 'no differences'])
def test_a_mount_only_the_set_holds_is_remembered_where_its_folder_is_empty_and_the_version_holds_rows_under_it(job, poll_fast, monkeypatch, commit):
	# fails on eebe41e (no JobControl.note_inner_mounts): the job's set holds disk/ and stick/, which the monitor's tables showed during the
	# batch, and neither table the batch reads (its look's, its commit's) nor the vault database. disk/'s files are gone by the look (its disk
	# went, its mount point empty), and the version holds rows under it (a walk or a copy met its files while it was mounted): the commit
	# remembers it. Not stick/, under which it holds none (no walk met it: a stick in and out during a wait), so stick/ is not paused for good. stick/'s empty folder, which the batch's look pauses for the batch (the look after the walk; in the version
	# case, which has no walk, the look after the wait for the locks), does not keep it either. The job vault's file holds what the vault
	# database does
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'stick/': None})
	control = rv.JobControl(job.job_name)
	# running, as its backups' wait for the locks ends when it stops
	control.start_attempt()
	if commit == 'first version':
		# a first version empties the set before its look, after its scan: the monitor's tables showed both while its walk met disk/
		_the_disk_gone_at_the_look(monkeypatch, os.path.join(job.monitor, 'disk'))
		with monkeypatch.context() as walking:
			on_folder_open(walking, os.path.join(job.monitor, 'disk'), lambda: control.note_inner_mounts({'disk/', 'stick/'}))
			versions = _a_backup_for(job, control)
		assert len(versions) == 1
	else:
		versions = run_backup(job)
		control.note_inner_mounts({'disk/', 'stick/'})
		_the_disk_gone_at_the_look(monkeypatch, os.path.join(job.monitor, 'disk'))
		entries = None
		if commit == 'version':
			seed_monitor(job, {'a.txt': 'changed'})
			entries = OrderedDict([event_entry(job, 'a.txt', 'modify')])
		# the vault known already, as it is to every batch after a job's start
		assert len(_a_backup_for(job, control, entries, vaultInfo=rv.get_vault_info(job.job_vault))) == len(versions) + (commit == 'version')
	assert tracked_inner_mounts(job) == ['disk/']
	assert rv.read_inner_mounts_file(job.job_vault) == ['disk/']


@pytest.mark.unit
def test_a_first_version_empties_the_set_after_its_scan_right_before_its_look(job, poll_fast, monkeypatch):
	# fails on eebe41e (no JobControl.note_inner_mounts): a first version takes its locks and scans the vault, then reads the mount table again
	# (its look): what the set got before that read (before/ before the backup, scan/ during the vault scan) was seen and gone before any walk
	# of the version could meet it, so it is not remembered though the version holds rows under it (plain folders' files) and its folder is
	# empty at the commit; walk/, which the set gets while the walk meets it, is. The three folders' files are gone by the look after the walk,
	# as a disk gone leaves its mount point, so the folder's look at the commit keeps walk/ (to_remember())
	seed_monitor(job, {'a.txt': 'a', 'before/f.txt': 'f', 'scan/f.txt': 'f', 'walk/f.txt': 'f'})
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	_the_disk_gone_at_the_look(monkeypatch, *(os.path.join(job.monitor, name) for name in ('before', 'scan', 'walk')))
	control.note_inner_mounts({'before/'})
	real_scan = rv.get_vault_info
	def scan(*args, **kwargs):
		control.note_inner_mounts({'scan/'})
		return real_scan(*args, **kwargs)
	monkeypatch.setattr(rv, 'get_vault_info', scan)
	with monkeypatch.context() as walking:
		on_folder_open(walking, os.path.join(job.monitor, 'walk'), lambda: control.note_inner_mounts({'walk/'}))
		_a_backup_for(job, control)
	assert tracked_inner_mounts(job) == ['walk/']


@pytest.mark.unit
@pytest.mark.parametrize('batch', ['a change under it', 'a change elsewhere'])
def test_a_mount_only_the_set_holds_over_a_folder_that_holds_entries_at_the_commit_is_not_remembered(job, poll_fast, monkeypatch, batch):
	# fails on 8746d84 (the final review's F1, its probes 1 and 4; remembered on the rows under it alone, which are the folder's own): sub/ is a
	# plain folder with a file, and the monitor's tables showed a mount at sub/ during a batch (made and undone over the folder within the
	# batch, in neither table it reads), so the job's set holds sub/. Its folder holds entries at the commit: no disk is gone from it, so the
	# commit does not remember it, whether the batch changed a file under it or not. Then sub/x.txt is deleted: the next batch takes it as
	# deleted (8746d84 paused sub/ for good, the newest version keeping x.txt with an info line alone)
	seed_monitor(job, {'a.txt': 'a', 'sub/x.txt': 'x0'})
	run_backup(job)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	control.note_inner_mounts({'sub/'})
	seed_monitor(job, {'a.txt': 'a1'})
	entries = OrderedDict([event_entry(job, 'a.txt', 'modify')])
	if batch == 'a change under it':
		seed_monitor(job, {'sub/x.txt': 'x1'})
		entries.update([event_entry(job, 'sub/x.txt', 'modify')])
	versions = _a_backup_for(job, control, entries, vaultInfo=rv.get_vault_info(job.job_vault))
	assert len(versions) == 2 and _read(os.path.join(versions[1], 'sub', 'x.txt')) == ('x1' if batch == 'a change under it' else 'x0')
	assert tracked_inner_mounts(job) == [] and rv.read_inner_mounts_file(job.job_vault) == []
	os.remove(os.path.join(job.monitor, 'sub', 'x.txt'))
	seed_monitor(job, {'a.txt': 'a2'})
	lines = _lines(monkeypatch)
	versions = run_backup(job)
	assert len(versions) == 3 and _read(os.path.join(versions[2], 'a.txt')) == 'a2'
	assert not os.path.lexists(os.path.join(versions[2], 'sub', 'x.txt')) and os.path.isdir(os.path.join(versions[2], 'sub'))
	assert not any('nner mount' in line for line in lines) and tracked_inner_mounts(job) == []


@pytest.mark.unit
def test_a_mount_met_by_a_comparisons_walk_and_gone_by_its_look_has_what_it_found_dropped_and_is_not_remembered(job, poll_fast, monkeypatch):
	# fails on eebe41e (no JobControl.note_inner_mounts; read by no look, the version would hold disk/f.txt and the next batch delete it): the
	# case of the second VM test below ([vm] and [stand_in]) with no mount monitor at all: the test puts the mount into the set itself.
	# disk/, an empty folder in V0, gets a disk as a full comparison's walk opens it (its file shows, and the
	# set gets disk/ from the monitor's table), which goes before the look after the walk (the file goes). The look pauses disk/ and drops
	# what the walk found under it; the version holds no row under it, and the commit does not remember it.
	# The disk is the-disk, a folder holding f.txt with disk/'s times (and its mode and owner, made as disk/ was), renamed over disk/ as the walk
	# opens it. A write of f.txt into disk/ moved disk/'s mtime: the walk hands disk/ to the compare pool and then opens it, so a compare the
	# pool ran after the write found disk/ changed, an attrib the look dropped too ("dropped 2", about one run in ten under load). The rename
	# is atomic: every lstat of disk/ finds the old folder or the-disk, both as V0's record holds it, so whenever the pool compares disk/ it
	# finds no change, and the look drops f.txt alone
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	run_backup(job)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	disk, the_disk = os.path.join(job.monitor, 'disk'), os.path.join(job.root, 'the-disk')
	os.mkdir(the_disk)
	with open(os.path.join(the_disk, 'f.txt'), 'w', encoding='utf-8') as f:
		f.write('f')
	held = os.lstat(disk)
	os.utime(the_disk, ns=(held.st_atime_ns, held.st_mtime_ns))
	mounted = []
	def mount():
		if not mounted:
			mounted.append(True)
			os.rename(the_disk, disk)
			control.note_inner_mounts({'disk/'})
	real_look = rv.drop_unmounted_entries
	def look(*args, **kwargs):
		if os.path.lexists(os.path.join(disk, 'f.txt')):
			os.remove(os.path.join(disk, 'f.txt'))
		return real_look(*args, **kwargs)
	monkeypatch.setattr(rv, 'drop_unmounted_entries', look)
	seed_monitor(job, {'a.txt': 'changed'})
	lines = _lines(monkeypatch)
	with monkeypatch.context() as walking:
		on_folder_open(walking, disk, mount)
		versions = _a_backup_for(job, control, vaultInfo=rv.get_vault_info(job.job_vault))
	assert mounted, 'the walk never opened disk/'
	assert 'Inner mounts unmounted during the comparison, keeping their last backed-up contents: disk/; dropped 1 backup entries' in lines
	assert len(versions) == 2 and _read(os.path.join(versions[1], 'a.txt')) == 'changed'
	assert not os.path.lexists(os.path.join(versions[1], 'disk', 'f.txt'))
	assert tracked_inner_mounts(job) == []


# the four cases of spec 4.2's VM test: on an ext4 loop image and the real mount monitor in the test VM, and on the fake_mount_table
# fixture's table and monitor in Docker
def _once_venues():
	from tests import scratch_images
	return [pytest.param('vm', marks=[pytest.mark.privileged, scratch_images.needs_ext4]), pytest.param('stand_in', marks=pytest.mark.inotify)]


ONCE_VENUES = _once_venues()


class _ADiskTheMonitorSees:
	'''
	disk/ of the monitored folder, a mount point the mount monitor sees a disk come to and go from, the disk holding f.txt and lost+found/
	(as mkfs.ext4 makes it); made unmounted, with what disk/ holds of its own hidden while it is mounted. In the test VM ('vm') an ext4 loop
	image (tests/scratch_images.py, under REVERB_SCRATCH) and the real monitor; else ('stand_in') a line of its own in the fake_mount_table
	fixture's table, which the monitor reads and hands over as the kernel's, the disk's folder swapped in for disk/ at mount() and out at
	unmount(). The stand-in differs from the loop disk in one thing a test can see: the swaps are renames, so the monitored folder's
	modified time changes twice at each mount and each unmount (a real mount leaves it alone).
	'''
	def __init__(self, request, job, venue):
		self.venue, self.folder = venue, os.path.join(job.monitor, 'disk')
		self.mounted = self.was_mounted = False
		os.makedirs(self.folder, exist_ok=True)
		if venue == 'vm':
			from tests.scratch_images import LoopImage, SCRATCH
			self.image = LoopImage(os.path.join(SCRATCH, 'inner-once'), 64, mount_point=self.folder, filesystem='ext4').__enter__()
			try:
				with open(os.path.join(self.folder, 'f.txt'), 'w', encoding='utf-8') as f:
					f.write('f')
				subprocess.check_call(['umount', self.folder])
			except BaseException:
				self.image.__exit__()
				raise
		else:
			self.table = request.getfixturevalue('fake_mount_table')
			self.disk, self.under = os.path.join(job.root, 'the-disk'), os.path.join(job.root, 'under-disk')
			os.makedirs(self.disk)
			os.mkdir(os.path.join(self.disk, 'lost+found'), 0o700)
			with open(os.path.join(self.disk, 'f.txt'), 'w', encoding='utf-8') as f:
				f.write('f')

	def mount(self):
		if self.venue == 'vm':
			self.image.mount()
		else:
			os.rename(self.folder, self.under)
			os.rename(self.disk, self.folder)
			self.table.write(_mount_line(50, os.path.realpath(self.folder)))
		self.mounted = self.was_mounted = True

	def unmount(self):
		if self.venue == 'vm':
			subprocess.check_call(['umount', '-l', self.folder])
		else:
			self.table.write()
			os.rename(self.folder, self.disk)
			os.rename(self.under, self.folder)
		self.mounted = False

	def close(self):
		if self.venue == 'vm':
			self.image.__exit__()


class _AJobsTwoThreads:
	'''
	A job's watcher and backuper as the daemon runs them, sharing one JobControl (control): the watcher held in a walk of its own for the
	test's length (_a_watcher_held_in_its_walk()), so its subscription to the mount monitor alone takes the tables; the backuper given its
	batches by the test (batch()), its first the start's full comparison, made here. armed is set from the first batch() on.
	'''
	def __init__(self, job, monkeypatch):
		from tests.test_jobs import BATCH_THREAD, IdleFlag
		self.job, self.armed, self.done = job, False, 0
		self.control = rv.JobControl(job.job_name)
		self.control.start_attempt()
		self.backuper = None
		self.watcher, self.release = _a_watcher_held_in_its_walk(monkeypatch, job.monitor, self.control)
		try:
			self.queue, self.lock, self.flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), IdleFlag()
			real = rv.do_backup
			def do_backup(*args, **kwargs):
				try:
					return real(*args, **kwargs)
				finally:
					self.done += 1
			monkeypatch.setattr(rv, 'do_backup', do_backup)
			self.backuper = threading.Thread(target=rv.backuper, args=(job.job_name, self.queue, self.lock, job.monitor, job.vault, 'N/A', self.flag),
				kwargs=dict(job=self.control), daemon=True, name=BATCH_THREAD)
			self.backuper.start()
			self.wait_for(0, "the start's comparison")
		except BaseException:
			self.close()
			raise

	def wait_for(self, done:int, what:str):
		'''Until the backuper's do_backup() returned after done of them and it waits for a batch again, or the job failed.'''
		wait_until(lambda: self.control.failure is not None or (self.done > done and self.flag.idle.is_set()), timeout=30, message=f'{what} never ended')
		assert self.control.failure is None, self.control.failure.reason

	def batch(self, *events):
		'''One batch of events (a full comparison with none), given once the backuper waits for one; returns once its do_backup() returned.'''
		self.armed = True
		done = self.done
		self.flag.idle.clear()
		with self.lock:
			for event in events or [rv.ChangeEvent(time.monotonic(), False, 'full_scan', self.job.monitor, None)]:
				self.queue.append(event)
		self.flag.set()
		self.wait_for(done, 'the batch')

	def close(self):
		self.control.fail('test done')
		self.release.set()
		for thread in (self.backuper, self.watcher):
			if thread is not None:
				thread.join(timeout=10)
				assert not thread.is_alive()


def _modify(job, rel, text):
	path = os.path.join(job.monitor, rel)
	with open(path, 'w', encoding='utf-8') as f:
		f.write(text)
	return rv.ChangeEvent(time.monotonic(), False, 'modify', path, None)


def _the_set_gets(threads, rel):
	wait_until(lambda: rel in threads.control.inner_mounts_seen(), message=f'the monitor never handed over a table showing {rel}')


@pytest.mark.parametrize('venue', ONCE_VENUES)
def test_a_disk_mounted_after_a_batchs_look_and_gone_before_its_commit_is_remembered_with_what_was_copied(request, job, poll_fast, monkeypatch, venue):
	# fails on eebe41e (no JobControl.inner_mounts_seen; and with a set no commit reads, the next version lacks disk/f.txt, with no line): disk/,
	# a mount point in the monitored folder, gets a disk after a full comparison's look (its waits' table), so its walk meets the disk and its
	# replay copies the disk's file; the disk goes once the replay is done, before the commit, whose table does not show it either. The
	# watcher is held in a walk of its own: only its subscription takes the monitor's tables. The commit remembers disk/, and the next batch
	# keeps its file, with the line
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	disk = _ADiskTheMonitorSees(request, job, venue)
	threads = None
	try:
		threads = _AJobsTwoThreads(job, monkeypatch)
		real_backup, real_replay = rv.do_backup, rv.do_reverb_backup
		def do_backup(*args, **kwargs):
			if threads.armed and not disk.was_mounted:
				disk.mount()
				_the_set_gets(threads, 'disk/')
			return real_backup(*args, **kwargs)
		def do_reverb_backup(*args, **kwargs):
			try:
				return real_replay(*args, **kwargs)
			finally:
				if disk.mounted:
					disk.unmount()
		monkeypatch.setattr(rv, 'do_backup', do_backup)
		monkeypatch.setattr(rv, 'do_reverb_backup', do_reverb_backup)
		threads.batch()
		assert disk.was_mounted and not disk.mounted
		versions = committed_versions(job)
		assert len(versions) == 2 and _read(os.path.join(versions[1], 'disk', 'f.txt')) == 'f'
		assert tracked_inner_mounts(job) == ['disk/']
		lines = _lines(monkeypatch)
		threads.batch(_modify(job, 'a.txt', 'changed'))
		versions = committed_versions(job)
		assert 'Inner mounts not mounted, keeping their last backed-up contents: disk/' in lines
		assert len(versions) == 3 and _read(os.path.join(versions[2], 'a.txt')) == 'changed'
		assert _read(os.path.join(versions[2], 'disk', 'f.txt')) == 'f'
	finally:
		# the disk's mount, loop device and image go even when a thread does not end
		try:
			if threads is not None:
				threads.close()
		finally:
			disk.close()


@pytest.mark.parametrize('venue', ONCE_VENUES)
def test_a_disk_mounted_during_a_comparisons_walk_and_gone_by_its_look_is_dropped_and_not_remembered(request, job, poll_fast, monkeypatch, venue):
	# fails on eebe41e (no JobControl.inner_mounts_seen; and with a set the look does not read, the version holds the disk's file, which the
	# next batch deletes): disk/ gets a disk as a full comparison's walk opens it, and the disk goes before the look after the walk. The look
	# drops what the walk found under it; the version holds no row under it, and the commit does not remember it
	from tests.test_jobs import BATCH_THREAD
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	disk = _ADiskTheMonitorSees(request, job, venue)
	threads = None
	try:
		threads = _AJobsTwoThreads(job, monkeypatch)
		def mount():
			if threads.armed and not disk.was_mounted and threading.current_thread().name == BATCH_THREAD:
				disk.mount()
				_the_set_gets(threads, 'disk/')
		real_look = rv.drop_unmounted_entries
		def look(*args, **kwargs):
			if disk.mounted:
				disk.unmount()
			return real_look(*args, **kwargs)
		monkeypatch.setattr(rv, 'drop_unmounted_entries', look)
		on_folder_open(monkeypatch, disk.folder, mount)
		lines = _lines(monkeypatch)
		threads.batch(_modify(job, 'a.txt', 'changed'), rv.ChangeEvent(time.monotonic(), False, 'full_scan', job.monitor, None))
		assert disk.was_mounted and not disk.mounted
		assert any(line.startswith('Inner mounts unmounted during the comparison, keeping their last backed-up contents: disk/; dropped ') for line in lines), lines
		versions = committed_versions(job)
		assert len(versions) == 2 and _read(os.path.join(versions[1], 'a.txt')) == 'changed'
		assert not os.path.lexists(os.path.join(versions[1], 'disk', 'f.txt'))
		assert tracked_inner_mounts(job) == []
	finally:
		try:
			if threads is not None:
				threads.close()
		finally:
			disk.close()


@pytest.mark.parametrize('venue', ONCE_VENUES)
def test_a_disk_mounted_and_gone_during_a_batchs_waits_is_not_remembered(request, job, poll_fast, monkeypatch, venue):
	# fails on eebe41e (no JobControl.inner_mounts_seen): disk/ gets a disk during a batch's waits, which goes before the waits' look: no walk
	# meets it. The set holds disk/ at the commit, but the version holds no row under it: not remembered
	from tests.test_jobs import BATCH_THREAD
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	disk = _ADiskTheMonitorSees(request, job, venue)
	threads = None
	try:
		threads = _AJobsTwoThreads(job, monkeypatch)
		real_wait = rv.wait_for_path
		def wait_for_path(*args, **kwargs):
			if threads.armed and not disk.was_mounted and kwargs.get('table') is not None and threading.current_thread().name == BATCH_THREAD:
				disk.mount()
				_the_set_gets(threads, 'disk/')
				disk.unmount()
			return real_wait(*args, **kwargs)
		monkeypatch.setattr(rv, 'wait_for_path', wait_for_path)
		threads.batch(_modify(job, 'a.txt', 'changed'))
		assert disk.was_mounted and not disk.mounted
		versions = committed_versions(job)
		assert len(versions) == 2 and _read(os.path.join(versions[1], 'a.txt')) == 'changed'
		assert 'disk/' in threads.control.inner_mounts_seen()
		assert tracked_inner_mounts(job) == []
	finally:
		try:
			if threads is not None:
				threads.close()
		finally:
			disk.close()


@pytest.mark.parametrize('venue', ONCE_VENUES)
def test_a_disk_mounted_and_gone_between_two_batches_is_not_remembered(request, job, poll_fast, monkeypatch, venue):
	# fails on eebe41e (no JobControl.inner_mounts_seen): disk/, a folder with a file of its own (so the version holds rows under it), gets a
	# disk while the backuper waits for a batch, which goes before the batch comes. The backuper empties the set right before the batch's
	# waits: the commit does not remember disk/
	seed_monitor(job, {'a.txt': 'a', 'disk/own.txt': 'o'})
	disk = _ADiskTheMonitorSees(request, job, venue)
	threads = None
	try:
		threads = _AJobsTwoThreads(job, monkeypatch)
		disk.mount()
		_the_set_gets(threads, 'disk/')
		disk.unmount()
		threads.batch(_modify(job, 'a.txt', 'changed'))
		versions = committed_versions(job)
		assert len(versions) == 2 and _read(os.path.join(versions[1], 'a.txt')) == 'changed'
		assert _read(os.path.join(versions[1], 'disk', 'own.txt')) == 'o'
		assert 'disk/' not in threads.control.inner_mounts_seen()
		assert tracked_inner_mounts(job) == []
	finally:
		try:
			if threads is not None:
				threads.close()
		finally:
			disk.close()


def _needs_ext4():
	from tests import scratch_images
	return scratch_images.needs_ext4


@pytest.mark.privileged
@_needs_ext4()
def test_a_chmod_of_an_inner_disks_top_folder_alone_makes_a_version_with_its_new_mode(job, poll_fast, monkeypatch):
	# fails on 68cdc43 (no version until the next full comparison): the top folder of a disk mounted inside the tree tells its parent's watch
	# nothing of a chmod, and its own watch's nameless attrib was dropped. Now the watcher queues it as that folder's attrib, which the batch
	# replays as any folder's: a version whose disk/ has the new mode (spec 8). The VM gate's: root, an ext4 loop image under REVERB_SCRATCH
	# mounted at disk/ before the watcher starts, and the real watcher, backuper and mount monitor
	import stat
	from tests.harness import a_mode_other_than, change_list_of, committed_versions, wait_for_committed_count
	from tests.scratch_images import LoopImage, SCRATCH
	from tests.test_inotify import _a_running_job
	seed_monitor(job, {'a.txt': 'a'})
	disk = os.path.join(job.monitor, 'disk')
	os.mkdir(disk)
	with LoopImage(os.path.join(SCRATCH, 'inner-top'), 64, mount_point=disk, filesystem='ext4'):
		os.chmod(disk, 0o755)
		with open(os.path.join(disk, 'f.txt'), 'w', encoding='utf-8') as f:
			f.write('f')
		v0 = run_backup(job)[-1]
		assert stat.S_IMODE(os.lstat(os.path.join(v0, 'disk')).st_mode) == 0o755
		mode = a_mode_other_than(disk)
		with _a_running_job(job, monkeypatch):
			os.chmod(disk, mode)
			wait_for_committed_count(job, 2)
	# counted once the run has stopped, so a second version it was still making is seen
	versions = committed_versions(job)
	assert len(versions) == 2 and stat.S_IMODE(os.lstat(os.path.join(versions[1], 'disk')).st_mode) == mode
	assert [(row.event, row.path) for row in rv.iter_change_list(change_list_of(versions[1]))] == [('attrib', disk + '/')]
	assert open(os.path.join(versions[1], 'disk', 'f.txt'), encoding='utf-8').read() == 'f'


# ---- round 0.56, spec §9 (Task 7): a disk listed again in a mergerfs pool mounted inside the monitored tree. Its files show in the pool with
# no event, and the pool's mount (its fingerprint) does not change with its list, so the watcher keeps each followed inner pool's list, read
# at each mount table it takes ( watched_inner_pools() ), and at a table where the pool's mount is unchanged and its list holds a disk the
# one before lacked, logs one line, walks the pool's folder for watches and then queues a 'scan' of it ( follow_inner_mounts() ).
# d60pool-relist's layout: the monitored folder <tmp>/m on no pool, a fake pool at <m>/inner over disks a and b (folders in <tmp>/disks)

# the watcher's line then, with the pool, 'disk' or 'disks', the disks the list adds, and the pool's folder in the tree
_INNER_POOL_LISTS = 'Pool {} lists {} {} now, watching {} again and comparing it with the vault'


class _InnerWatches:
	'''
	The inotify a unit test hands follow_inner_mounts(): each watch asked is recorded in asked as (the path, how many events queue held
	then) and gets a wd from 2, the same one each time its path is asked, as the kernel gives a folder's; a path in refused (path -> errno) has its watch fail with that errno.
	'''
	wds = {}

	def __init__(self, queue, refused=None):
		self.queue, self.refused, self.asked = queue, refused or {}, []

	def rm_watch(self, wd):
		pass

	def add_watch(self, path, mask):
		path = path.rstrip('/')
		self.asked.append((path, len(self.queue)))
		if path in self.refused:
			raise OSError(self.refused[path], os.strerror(self.refused[path]), path)
		return self.wd(path)

	@classmethod
	def wd(cls, path) -> int:
		return cls.wds.setdefault(path, len(cls.wds) + 2)


def _an_inner_pool(tmp_path, fake_pool) -> tuple:
	'''The fake pool at <tmp>/m/inner over disks a and b: (the monitored folder <tmp>/m, the pool's folder <m>/inner).'''
	monitor = os.path.realpath(tmp_path / 'm')
	inner = os.path.join(monitor, 'inner')
	fake_pool.add(inner, ['a', 'b'])
	return monitor, inner


class _AnInnerPoolsWatcher:
	'''
	A watcher's state of monitor read from the mount table now, as watchFolder()'s setup reads it: the monitored folder's pool (pool_seen),
	the inner mounts it follows, and the list of each inner mergerfs pool among them ( watched_inner_pools(), given each mount's real mount
	point by watched_inner_mounts()'s points ). follow() hands it the table now, with this queue and unwatched, and returns what it queued;
	lines holds the watcher's lines from the start, as (message, 'error' or 'info').
	'''
	def __init__(self, monitor, monkeypatch, unwatched=None):
		table = rv.read_mount_table()
		self.monitor = monitor
		self.seen = [rv.watched_pool(monitor, table, None)]
		points = {}
		self.inner = rv.watched_inner_mounts(table, monitor, pool=self.seen[0], points=points)
		self.pools = rv.watched_inner_pools(table, self.inner, points, {})
		# the watches the start's walk set on them
		self.watches = {_InnerWatches.wd(path): path for path in self.inner}
		self.queue = rv.ChangeEventQueue(monitor)
		self.unwatched = set() if unwatched is None else unwatched
		self.lines = []
		monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: self.lines.append((message, 'error' if kwargs.get('error') else 'info')))

	def follow(self, inotify=None) -> int:
		return rv.follow_inner_mounts(_InnerWatches(self.queue) if inotify is None else inotify, self.monitor, rv.read_mount_table(), self.inner,
			self.seen, self.watches, rv.inotify_resource_manager(), 0, self.queue, threading.Lock(), unwatched=self.unwatched, found={}, inner_pools=self.pools)

	def queued(self) -> list:
		return [(event.event, event.path) for event in self.queue]

	def listed(self, inner) -> list:
		'''The disks the list kept for the inner pool at inner holds.'''
		return [branch for branch, _ in self.pools[inner].ids]


@pytest.mark.unit
@pytest.mark.parametrize('since', ['the start', 'a table after it'])
def test_a_disk_listed_again_in_an_inner_pool_queues_its_scan(tmp_path, fake_pool, monkeypatch, since):
	# FAILS: returns 1, queues [('scan', <m>/inner)] after the watches, logs the line (probed: 68ffb80 nothing). b out of the inner pool's
	# list at the watcher's state (followed since the start; or mounted at a table after it, which queues its scan as any inner mount and
	# stores its list); inner/only_b/deeper stands in for the folders only b holds, which show in the pool with no event. b listed again:
	# follow_inner_mounts() logs one line naming the pool and b, asks a watch of inner and of both of b's folders with nothing queued yet,
	# then queues one 'scan' of inner and returns 1; a table after it queues nothing. On 33a41db the watcher keeps no inner pool's list:
	# nothing is logged, watched or queued
	monitor = os.path.realpath(tmp_path / 'm')
	inner = os.path.join(monitor, 'inner')
	if since == 'the start':
		_an_inner_pool(tmp_path, fake_pool)
		fake_pool.leave(inner, 'b')
		watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	else:
		os.makedirs(monitor)
		watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
		_an_inner_pool(tmp_path, fake_pool)
		fake_pool.leave(inner, 'b')
		assert watcher.follow() == 1 and watcher.queued() == [('scan', inner)]
		watcher.queue.take()
		del watcher.lines[:]
	only_b, deeper = os.path.join(inner, 'only_b'), os.path.join(inner, 'only_b', 'deeper')
	os.makedirs(deeper)
	fake_pool.come_back(inner, 'b')
	inotify = _InnerWatches(watcher.queue)
	assert watcher.follow(inotify) == 1
	assert watcher.queued() == [('scan', inner)]
	assert {(inner, 0), (only_b, 0), (deeper, 0)} <= set(inotify.asked), inotify.asked
	assert watcher.lines[0] == (_INNER_POOL_LISTS.format(inner, 'disk', fake_pool.branch_path('b'), inner), 'info')
	assert [message for message, _ in watcher.lines if message.startswith('Pool ')] == [watcher.lines[0][0]]
	assert watcher.follow() == 0 and watcher.queued() == [('scan', inner)]
	# the monitored folder's own pool state (none: it is on no pool) stays the root's: an inner pool's list is kept elsewhere (spec §9)
	assert watcher.seen == [None]


@pytest.mark.unit
def test_an_inner_pools_disk_taken_out_queues_nothing(tmp_path, fake_pool, monkeypatch):
	# pin: a and b listed at the watcher's state; b taken out of the inner pool's list (it stays mounted, the mount table unchanged): nothing is
	# queued, watched or logged (the batch's wait, spec §13, holds a job meanwhile), and the list kept holds a alone (its read reached). The one watch
	# asked is whether the pool's folder still has its own
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	reads = fake_pool.reads
	fake_pool.leave(inner, 'b')
	inotify = _InnerWatches(watcher.queue)
	assert watcher.follow(inotify) == 0
	assert watcher.queued() == [] and inotify.asked == [(inner, 0)] and watcher.lines == []
	assert fake_pool.reads > reads and watcher.listed(inner) == [fake_pool.branch_path('a')]


@pytest.mark.unit
def test_a_replaced_inner_pool_gives_one_scan_and_no_pool_line(tmp_path, fake_pool, monkeypatch):
	# pin: b out of the inner pool's list at the watcher's state; then, at one table, the pool mounted again (another mount id: replaced) with
	# b listed: the inner mount's own route alone, its 'replaced' line and one 'scan' of inner, and no 'Pool ... lists' line, though the new
	# list holds b, which the list before lacked; a table after it queues nothing more (the replaced pool's list was stored at its table).
	# 33a41db gives the same
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	fake_pool.leave(inner, 'b')
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	fake_pool.come_back(inner, 'b')
	fake_pool.mount(inner)
	assert watcher.follow() == 1
	assert watcher.queued() == [('scan', inner)]
	assert [message for message, _ in watcher.lines if not message.startswith(('Adding watch for ', 'Watching '))] == [
		f'Inner mount {inner} replaced, watching what is there now and comparing it with the vault']
	assert watcher.follow() == 0 and watcher.queued() == [('scan', inner)]
	assert watcher.listed(inner) == [fake_pool.branch_path('a'), fake_pool.branch_path('b')]


@pytest.mark.unit
def test_an_unreadable_inner_pool_list_keeps_the_last(tmp_path, fake_pool, monkeypatch):
	# pin: a and b listed at the watcher's state; at one table the inner pool's list cannot be read (EIO; the fake's read reached), at the
	# next it lists a and b again: nothing is queued or logged at either, the list before kept through the
	# failed read (a list reset to none would count a and b as gained at the good read). 33a41db reads no inner pool's list: the same
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	fake_pool.unreadable(inner, errno.EIO)
	reads = fake_pool.reads
	assert watcher.follow() == 0
	assert fake_pool.reads > reads and watcher.listed(inner) == [fake_pool.branch_path('a'), fake_pool.branch_path('b')]
	fake_pool.unreadable_pools.pop(os.path.realpath(inner))
	assert watcher.follow() == 0
	assert watcher.queued() == [] and watcher.lines == []


@pytest.mark.unit
def test_an_inner_pool_whose_first_read_failed_is_scanned_at_its_first_good_read(tmp_path, fake_pool, monkeypatch):
	# FAILS: Review Focus 3. The start table's read of the inner pool's list raises EIO (the fake's read reached): the watcher keeps the pool
	# with no disks, as watched_pool() gives it, and a disk out then cannot be told from one listed; the next table reads a, b: one line
	# naming both, one 'scan' of inner, and it returns 1, as for the monitored folder's own pool. A table after it queues nothing. On 33a41db
	# nothing
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	fake_pool.unreadable(inner, errno.EIO)
	reads = fake_pool.reads
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	fake_pool.unreadable_pools.pop(os.path.realpath(inner))
	assert watcher.follow() == 1
	assert watcher.queued() == [('scan', inner)]
	disks = f"{fake_pool.branch_path('a')}, {fake_pool.branch_path('b')}"
	assert [line for line in watcher.lines if line[0].startswith('Pool ')] == [(_INNER_POOL_LISTS.format(inner, 'disks', disks, inner), 'info')]
	assert fake_pool.reads > reads
	assert watcher.follow() == 0 and watcher.queued() == [('scan', inner)]


@pytest.mark.unit
@pytest.mark.parametrize('failure', ['its own watch is refused', 'its stat answers EIO'])
def test_an_inner_pools_walk_that_cannot_start_leaves_it_unwatched_and_is_scanned_anyway(tmp_path, fake_pool, monkeypatch, failure):
	# FAILS: nothing handles the relist on 68ffb80. b out of the inner pool's list at the watcher's state, inner/refused unwatched already
	# (its watch refused at the start, as at the watch limit), inner/only_b standing in for b's folders; b listed again with the pool's
	# folder failing as the walk begins: (1) its own watch refused (EACCES, a stand-in add_watch; the walk had forgotten refused first), its
	# 'Failed to add watch' line the walk's, as for the monitored root, whose walk logs no second line then; (2) its stat answers EIO, which
	# the walk meets before any watch, silently ( os.path.exists() is False ): the 'Could not walk' line names it. Either way the scan of
	# inner is queued all the same (Calls to confirm 26), inner and refused are in unwatched, with no new line of refused, and inner is a top
	# of unwatched that reads, which retry_unwatched() walks at a take. On 33a41db nothing is queued and unwatched holds refused alone
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	fake_pool.leave(inner, 'b')
	refused = os.path.join(inner, 'refused')
	os.mkdir(refused)
	os.mkdir(os.path.join(inner, 'only_b'))
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch, unwatched={refused})
	fake_pool.come_back(inner, 'b')
	# the pool's folder fails before the walk reaches refused, in both cases (its own watch refused, or its stat failing: the walk returns -1
	# first), so only that failure is set up (final review, t5-2: a refusal of refused read as if the walk tried it)
	inotify = _InnerWatches(watcher.queue, {inner: errno.EACCES} if failure == 'its own watch is refused' else None)
	real_stat = os.stat
	stats = []
	def stat(path, *args, **kwargs):
		if failure == 'its stat answers EIO' and os.fspath(path).rstrip('/') == inner:
			stats.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)
	with monkeypatch.context() as patch:
		patch.setattr(os, 'stat', stat)
		assert watcher.follow(inotify) == 1
	assert watcher.queued() == [('scan', inner)]
	assert watcher.lines[0] == (_INNER_POOL_LISTS.format(inner, 'disk', fake_pool.branch_path('b'), inner), 'info')
	assert watcher.unwatched == {refused, inner}
	# the monitored folder's own pool state (none: it is on no pool) stays the root's: an inner pool's list is kept elsewhere (spec §9)
	assert watcher.seen == [None]
	assert [line for line in watcher.lines if refused in line[0]] == []
	walk_says = [line for line in watcher.lines if line[0].startswith('Could not walk ')]
	if failure == 'its own watch is refused':
		failed = [line for line in watcher.lines if line[0].startswith('Failed to add watch for ')]
		assert [path for path, _ in inotify.asked] == [inner] and walk_says == []
		assert len(failed) == 1 and failed[0][0].startswith(f'Failed to add watch for {inner}: ') and failed[0][1] == 'error'
	else:
		assert stats and inotify.asked == []
		assert walk_says == [(f'Could not walk {inner} for watches: its folders stay unwatched, and are tried again at the backups that reach them', 'error')]
	# what retry_unwatched() takes at a take: the topmost folders of unwatched, each walked once its quiet look reads
	tops = [folder for folder in watcher.unwatched if not any(folder.startswith(other + '/') for other in watcher.unwatched)]
	assert tops == [inner] and rv.quiet_look(inner, listings={}) == 'folder'


@pytest.mark.unit
@pytest.mark.parametrize('failure', ['its own watch is refused', 'its stat answers EIO after the look'])
def test_an_inner_mount_whose_walk_cannot_start_as_it_appears_is_left_unwatched_for_the_retry(tmp_path, fake_pool, monkeypatch, failure):
	# FAILS [its stat answers EIO after the look] (final review, t7's -1 route): a disk mounted inside the monitored folder after the start, which
	# answers the look that finds it a folder (os.path.isdir()) and then fails the walk's first stat (EIO, as a dying disk may; the same call
	# twice, so a stand-in answers the first and fails the rest): follow_inner_mounts() ignored the walk's -1, so the folder was no watch and not in
	# unwatched either: retry_unwatched() never tried it, and later changes under it went unseen. Now
	# the folder is in unwatched (a top that reads, which retry_unwatched() walks at a take), the walk's line is said once, and the scan is
	# queued all the same, as for a pool's relist (test_an_inner_pools_walk_that_cannot_start_leaves_it_unwatched_and_is_scanned_anyway)
	# pin: [its own watch is refused] passes without the fix: the watch's own failure puts the folder in unwatched, with its 'Failed to add watch' line
	monitor = os.path.realpath(tmp_path / 'm')
	os.makedirs(monitor)
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	usb = fake_pool.add_mount(os.path.join(monitor, 'usb'))
	os.mkdir(os.path.join(usb, 'sub'))
	inotify = _InnerWatches(watcher.queue, {usb: errno.EACCES} if failure == 'its own watch is refused' else None)
	real_stat = os.stat
	stats = []
	def stat(path, *args, **kwargs):
		if failure != 'its own watch is refused' and os.fspath(path).rstrip('/') == usb:
			stats.append(path)
			if len(stats) > 1:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)
	with monkeypatch.context() as patch:
		patch.setattr(os, 'stat', stat)
		assert watcher.follow(inotify) == 1
	assert watcher.queued() == [('scan', usb)] and watcher.unwatched == {usb} and usb in watcher.inner
	says = [line for line in watcher.lines if line[0].startswith('Could not walk ')]
	if failure == 'its own watch is refused':
		assert says == [] and [line for line in watcher.lines if line[0].startswith(f'Failed to add watch for {usb}')]
	else:
		assert len(stats) == 2 and inotify.asked == []
		assert says == [(f'Could not walk {usb} for watches: its folders stay unwatched, and are tried again at the backups that reach them', 'error')]
	assert rv.quiet_look(usb, listings={}) == 'folder'


@pytest.mark.unit
@pytest.mark.parametrize('replaced_by', ['a file', 'a link'])
def test_an_unmounted_inner_mount_whose_path_now_holds_a_file_or_a_link_is_not_left_unwatched(tmp_path, fake_pool, monkeypatch, replaced_by):
	# FAILS (the wave's re-review, c1 F1): a disk mounted inside the monitored folder is unmounted and its mount point is replaced by a file or a
	# link (the folder removed and a file made there, say): the walk follow_inner_mounts() makes of the path adds no watch (ENOTDIR, which
	# tests/test_inotify.py's test_a_folder_whose_watch_fails_is_left_unwatched_unless_it_is_gone pins as gone for the watcher: a stand-in
	# add_watch answers it) and returns -1, and the path, which its parent still lists, was taken for a folder left unwatched: an ERROR 'Could not
	# walk' line, and the path in unwatched until a take's retry_unwatched() finds it is no folder.
	# Now nothing is logged at error level and unwatched stays empty, the scan queued all the same
	monitor = os.path.realpath(tmp_path / 'm')
	os.makedirs(monitor)
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	usb = fake_pool.add_mount(os.path.join(monitor, 'usb'))
	assert watcher.follow() == 1 and usb in watcher.inner
	watcher.queue.take()
	del watcher.lines[:]
	fake_pool.drop(usb)
	os.rmdir(usb)
	if replaced_by == 'a file':
		open(usb, 'x').close()
	else:
		os.symlink(str(tmp_path), usb)
	inotify = _InnerWatches(watcher.queue, {usb: errno.ENOTDIR})
	assert watcher.follow(inotify) == 1
	assert watcher.queued() == [('scan', usb)] and usb not in watcher.inner
	# the walk was made, and the kernel's answer for a path that is no folder was ENOTDIR
	assert [path for path, _ in inotify.asked] == [usb]
	assert watcher.unwatched == set()
	assert [line for line in watcher.lines if line[1] == 'error'] == [], watcher.lines
	assert rv.quiet_look(usb, listings={}) == 'other'


class _ListingWithout:
	'''os.scandir()'s listing of a folder with one name left out, as a parent that no longer lists it gives; iterated, or in a with.'''
	def __init__(self, listing, name):
		self.listing, self.name = listing, name

	def __enter__(self):
		return self

	def __exit__(self, *exc):
		self.listing.close()

	def __iter__(self):
		return (entry for entry in self.listing if entry.name != self.name)

	def close(self):
		self.listing.close()


@pytest.mark.unit
@pytest.mark.parametrize('case', ['the race, a folder', 'the race, EIO', 'the race, EACCES', 'gone', 'ENOENT on a listed name', 'EIO', 'EACCES', 'a file or a link'])
def test_a_relists_walk_that_could_not_start_logs_and_holds_the_folder_unless_it_is_gone_or_a_file_or_a_link(tmp_path, fake_pool, monkeypatch, case):
	# FAILS: [the race, a folder] [the race, EIO] [the race, EACCES] (round 0.56.1 spec §16, read) b out of the inner pool's list at the watcher's
	# state, then listed again: the relist's walk of the pool's folder starts with its own watch, which a stand-in fails as a folder gone's fails
	# (ENOENT, which the walk does not put in unwatched), so the walk returns -1 and walk_again() judges the folder by a look, stand-ins answering
	# each look from then on: the parent's listing no longer names it while its lstat (a stat that follows a link, for the monitored root's relist;
	# an inner pool's is an lstat) still answers: a folder (made again at the name between the two reads, or a stale answer), or EIO or EACCES.
	# One quiet_look() judges it now: 'Could not walk' at error level and the folder held in unwatched, until a take's look
	# ( retry_unwatched()'s quiet_look() ) finds it gone, or walks it once it reads as a folder; held while its look keeps failing (EIO:
	# 'failing', EACCES: 'refused': the take passes the top and keeps it). On 0.56 a folder_gone() of its own asked the parent first, took the
	# folder for gone, and logged and held nothing
	# pin: [gone] [ENOENT on a listed name] [EIO] [EACCES] [a file or a link] the same failing watch (a watch failing otherwise puts the folder in
	# unwatched with its own line, and neither version would say 'Could not walk'), and a look the walk_again() of 0.56 judges as this one
	# does: the parent no longer lists the name and its lstat answers ENOENT (nothing: gone); it lists the name and its lstat answers ENOENT (a
	# FUSE, CIFS or NTFS mount's name trouble), EIO or EACCES ('Could not walk', held); it lists the name and its lstat answers a link (nothing:
	# no folder to watch)
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	fake_pool.leave(inner, 'b')
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	fake_pool.come_back(inner, 'b')
	inotify = _InnerWatches(watcher.queue, {inner: errno.ENOENT})
	link = os.path.join(str(tmp_path), 'a_link')
	os.symlink(str(tmp_path), link)
	# what its lstat answers, as an error (the race's folder and a link are answered below), for every case, listed or not; the cases whose parent's listing leaves the name out are those of `unlisted`
	errors = {'the race, EIO': errno.EIO, 'the race, EACCES': errno.EACCES, 'gone': errno.ENOENT, 'ENOENT on a listed name': errno.ENOENT,
		'EIO': errno.EIO, 'EACCES': errno.EACCES}
	unlisted = ('the race, a folder', 'the race, EIO', 'the race, EACCES', 'gone')
	# the looks at the folder once its watch failed (inotify.asked holds that watch): its parent's listing by path ( folder_gone() ) and its
	# lstat ( quiet_look() ), each recorded
	listings, lstats = [], []
	real_scandir, real_lstat = os.scandir, os.lstat
	def scandir(name='.'):
		listing = real_scandir(name)
		if inotify.asked and not isinstance(name, int) and os.path.abspath(os.fsdecode(name)).rstrip('/') == monitor:
			listings.append(name)
			if case in unlisted:
				return _ListingWithout(listing, 'inner')
		return listing
	def lstat(path, *args, **kwargs):
		if inotify.asked and os.fspath(path).rstrip('/') == inner:
			lstats.append(path)
			if case in errors:
				raise OSError(errors[case], os.strerror(errors[case]), path)
			if case == 'a file or a link':
				return real_lstat(link, *args, **kwargs)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'scandir', scandir)
	monkeypatch.setattr(os, 'lstat', lstat)
	assert watcher.follow(inotify) == 1
	assert watcher.queued() == [('scan', inner)]
	# the walk was made and its own watch failed, and the folder was looked at after it
	assert [path for path, _ in inotify.asked] == [inner] and listings + lstats
	held = case not in ('gone', 'a file or a link')
	says = [(f'Could not walk {inner} for watches: its folders stay unwatched, and are tried again at the backups that reach them', 'error')]
	assert [line for line in watcher.lines if line[1] == 'error'] == (says if held else []), watcher.lines
	assert watcher.unwatched == ({inner} if held else set())
	if case == 'the race, a folder':
		# walked or gone by the next take: its look, the one retry_unwatched() makes, answers 'folder' while the folder is there (the take walks
		# it), and 'gone' once it is removed (the take forgets it)
		assert rv.quiet_look(inner, listings={}) == 'folder'
		shutil.rmtree(inner)
		assert rv.quiet_look(inner, listings={}) == 'gone'
	elif case in ('the race, EIO', 'the race, EACCES'):
		# the look a take makes answers 'failing' (EIO) or 'refused' (EACCES) while the error lasts, without asking the parent (the shared
		# listings dict, which folder_gone() fills with a parent's listing, stays empty). That a take passes such a top and keeps it unwatched,
		# and walks it at the take its look reads a folder, is the real watcher's test below
		# (test_a_relists_folder_held_while_its_look_fails_is_walked_at_the_take_its_look_reads; round 0.56.2 spec section 15 item 7)
		listings = {}
		assert rv.quiet_look(inner, listings=listings) == ('failing' if case == 'the race, EIO' else 'refused') and listings == {}


@pytest.mark.inotify
@pytest.mark.parametrize('error', ['EIO', 'EACCES'])
def test_a_relists_folder_held_while_its_look_fails_is_walked_at_the_take_its_look_reads(tmp_path, fake_pool, monkeypatch, error):
	# pin (this change's parent passes it: round 0.56.2 spec section 15 item 7, the test the comment above deferred, the code as it was; a stand-in
	# look answering 'gone' at the first take fails it, run once at the build). A real watcher thread (watchFolder(), as tests/
	# test_moves_into_new_folders.py drives one) on the monitored folder <m>, a fake pool at <m>/inner over disks a and b, b out of its list at the
	# start, so inner/only_b, b's folder, is not in the pool's listing then (a stand-in listing leaves it out, as mergerfs does) and gets no watch.
	# b listed again and a monitor pass: the relist's walk of inner starts with its own watch, which a stand-in fails with EIO or EACCES (an errno
	# other than ENOENT or ENOTDIR): its 'Failed to add watch' line at error level, inner left in unwatched with what it holds, the scan of inner
	# queued all the same. At the first take a stand-in of quiet_look() answers 'failing' (EIO) or 'refused' (EACCES): retry_unwatched() passes
	# inner and keeps it, as the second take's look of it shows. At the second take its look reads a folder: the take walks it, inner/only_b gets
	# its watch, the scan of inner is queued after it, and a file made in inner/only_b afterwards is queued
	monitor, inner = _an_inner_pool(tmp_path, fake_pool)
	only_b = os.path.join(inner, 'only_b')
	os.mkdir(only_b)
	fake_pool.leave(inner, 'b')
	code = getattr(errno, error)
	# b_out: the pool's listing of inner leaves only_b out; refuse: the watch of inner fails with code; relisted: the relist's walk is over, so a
	# look at inner is a take's
	state = {'b_out': True, 'refuse': False, 'relisted': False}
	refused, looks = [], []
	real_scandir, real_add_watch, real_look = os.scandir, rv.inotify_simple.INotify.add_watch, rv.quiet_look
	def scandir(name='.'):
		listing = real_scandir(name)
		if state['b_out']:
			path = os.readlink(f'/proc/self/fd/{name}') if isinstance(name, int) else os.path.abspath(os.fsdecode(name))
			if path.rstrip('/') == inner:
				return _ListingWithout(listing, 'only_b')
		return listing
	def add_watch(inotify, path, mask):
		if state['refuse'] and os.fsdecode(path).rstrip('/') == inner:
			refused.append(path)
			raise OSError(code, os.strerror(code), path)
		return real_add_watch(inotify, path, mask)
	def quiet_look(path, follow=False, listings=None):
		answer = real_look(path, follow, listings)
		if state['relisted'] and os.fspath(path).rstrip('/') == inner:
			if not looks:
				answer = 'failing' if error == 'EIO' else 'refused'
			looks.append(answer)
		return answer
	lines = []
	monkeypatch.setattr(os, 'scandir', scandir)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	monkeypatch.setattr(rv, 'quiet_look', quiet_look)
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: lines.append((message, 'error' if kwargs.get('error') else 'info')))
	queue, lock, watching = rv.ChangeEventQueue(monitor), threading.Lock(), threading.Event()
	events = lambda: [(event.event, event.path) for event in _events(queue, lock)]
	thread = threading.Thread(target=rv.watchFolder, kwargs=dict(monitor_path=monitor, to_process=queue, to_process_lock=lock,
		to_process_flag=threading.Event(), irm=rv.inotify_resource_manager(), min_snapshot_delay_seconds=0.05, max_shapshot_delay_seconds=60,
		watching=watching), daemon=True)
	thread.start()
	try:
		assert watching.wait(10), 'the watcher did not start'
		state['refuse'] = True
		fake_pool.come_back(inner, 'b')
		state['b_out'] = False
		rv.FS_SIGNATURE_MONITOR.wake()
		wait_until(lambda: ('scan', inner) in events(), message='the relist queued no scan of inner')
		state['refuse'] = False
		state['relisted'] = True
		# the relist's walk; and the look whether the mount still has its watch ( follow_inner_mounts() ), where the mount table that the watcher's own subscription brings comes after the watch began to fail
		assert set(refused) == {inner}, refused
		assert [line for line in lines if line[1] == 'error'] == [(f'Failed to add watch for {inner}: {OSError(code, os.strerror(code), inner)}', 'error')], lines
		# the first take: its look fails, and inner is kept
		with lock:
			queue.take()
		wait_until(lambda: len(looks) == 1, message='the first take did not look at inner')
		assert looks == ['failing' if error == 'EIO' else 'refused'] and ('scan', inner) not in events(), (looks, events())
		# the second take: inner still unwatched, its look reads a folder, and the take walks it
		with lock:
			queue.take()
		wait_until(lambda: len(looks) == 2, message='the second take did not look at inner: it was not kept unwatched')
		wait_until(lambda: ('scan', inner) in events(), message='the second take queued no scan of inner')
		assert looks[1] == 'folder', looks
		made = os.path.join(only_b, 'new.txt')
		with open(made, 'w') as f:
			f.write('made once the take walked inner')
		wait_until(lambda: any(path == made for _, path in events()), message='no event of the file made in inner/only_b: its folder has no watch')
		assert [line for line in lines if line[1] == 'error'] == [(f'Failed to add watch for {inner}: {OSError(code, os.strerror(code), inner)}', 'error')], lines
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()


# ---- round 0.56, spec §13 (Task 8): a mergerfs pool mounted inside the monitored tree joins the batch's waits and guard (Q72 (a), the user's
# answer: "The whole job waits"). A disk taken out of such a pool's list hides what it holds with no event, and a batch that compares the pool's
# folder would record it deleted: each batch lists the inner pools it follows ( batch_inner_pools() ), waits for each at its real mount point as
# for the monitored folder's own pool ( wait_for_path() ), and puts each in its guard. The fake pool's folder is a plain one, so b out of its
# list takes b's file out of the folder too ( _AnInnerPoolsJob.out() )

def _inner_pools(table, monitor, skip_list=None) -> list:
	'''rv.batch_inner_pools() of table and monitor: [] on a build with none (before round 0.56), where no batch waits for an inner pool.'''
	helper = getattr(rv, 'batch_inner_pools', None)
	return [] if helper is None else helper(table, monitor, skip_list)


def _left(pool, branch) -> str:
	'''The pool's problem while branch, which its mount listed, is out of its list ( PoolBranches.left_text() ).'''
	return f'disk {branch} left pool {pool}: waiting for it to be listed again (mount the pool again if it was taken out for good)'


def _guards(monkeypatch) -> list:
	'''Each rv.PoolGuard made from here on, in the list returned: the class stood in by a subclass that records its instances.'''
	made = []
	class Recorded(rv.PoolGuard):
		def __init__(self, *args, **kwargs):
			super().__init__(*args, **kwargs)
			made.append(self)
	monkeypatch.setattr(rv, 'PoolGuard', Recorded)
	return made


class _AnInnerPoolsJob:
	'''
	job's monitored folder holding top.txt, and the fake pool over disks a and b mounted at inner (a real path: the folder itself unless given,
	or a place on a disk of the monitored folder's own pool, which shows it at the folder) and shown at folder (<m>/inner), holding on_a.txt and
	on_b.txt, which stand in for what each disk holds. out() takes b out of the pool's list, then on_b.txt out of the folder, as the pool hides
	it; back() puts it back, then lists b again: in that order a batch that looks between the two steps waits, as with b out. The backuper runs
	in attempts ( start(), stop() ) of one JobControl, queue and flag ( change() writes a file and queues its modify), with the waits' grace at
	0.1 s, so the FAILED: waiting marker shows ( marker() ). waiting() is whether the job shows its wait for the inner pool with b out;
	alerted() waits until a wait has logged that marker (a spy on job_log(), which calls through), past its grace whatever the load. Used
	where tests/conftest.py's fake_pool and poll_fast are.
	'''
	def __init__(self, job, fake_pool, monkeypatch, inner=None):
		self.job, self.fake_pool = job, fake_pool
		self.folder = os.path.join(job.monitor, 'inner')
		seed_monitor(job, {'top.txt': 'top', 'inner/on_a.txt': 'a', 'inner/on_b.txt': 'b'})
		self.inner = os.path.realpath(self.folder if inner is None else inner)
		_, self.b = fake_pool.add(self.inner, ['a', 'b'])
		self.held = os.path.join(job.root, 'held_on_b.txt')
		monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
		self.marked = threading.Event()
		real_job_log = rv.job_log
		def job_log(job_name, text):
			line = real_job_log(job_name, text)
			if text.startswith('FAILED: waiting'):
				self.marked.set()
			return line
		monkeypatch.setattr(rv, 'job_log', job_log)
		self.control = rv.JobControl(job.job_name)
		self.queue, self.lock, self.flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
		self.thread = None

	def start(self, startup=None):
		self.control.start_attempt()
		self.thread = threading.Thread(target=rv.backuper, args=(self.job.job_name, self.queue, self.lock, self.job.monitor, self.job.vault,
			'N/A', self.flag), kwargs=dict(job=self.control, startup=startup), daemon=True)
		self.thread.start()

	def stop(self):
		'''The attempt stopped, as the daemon stops a job: its backuper gone.'''
		self.control.fail('test done')
		self.thread.join(timeout=10)
		assert not self.thread.is_alive(), 'the backuper did not stop'

	def committed(self, count) -> list:
		'''The committed versions once count are there and the batch that made the last of them returned (its JobControl's committed).'''
		versions = wait_for_committed_count(self.job, count)
		assert self.control.committed.wait(10), 'the batch did not return'
		return versions

	def out(self):
		self.fake_pool.leave(self.inner, self.b)
		os.rename(os.path.join(self.folder, 'on_b.txt'), self.held)

	def back(self):
		os.rename(self.held, os.path.join(self.folder, 'on_b.txt'))
		self.fake_pool.come_back(self.inner, self.b)

	def change(self, rel, text):
		path = os.path.join(self.job.monitor, rel)
		with open(path, 'w') as f:
			f.write(text)
		# committed() waits for the batch this starts, not the one before it
		self.control.committed.clear()
		with self.lock:
			self.queue.append(rv.ChangeEvent(time.monotonic(), False, 'modify', path, None))
		self.flag.set()

	def reason(self) -> str:
		return _left(self.inner, self.b)

	def marker(self) -> str:
		return f'reverberator job {self.job.job_name} FAILED: waiting 0 min for {self.inner}: {self.reason()}'

	def waiting(self) -> bool:
		with self.control._lock:
			return any(path == self.inner and what == self.reason() for _, path, what, _ in self.control._waits)

	def alerted(self):
		'''Until a wait has logged its FAILED: waiting marker, so that the wait is past its grace and says it goes on: 10 s at most.'''
		assert self.marked.wait(10), 'the wait did not alert'

	def held_or_committed(self, count):
		'''Until the job waits for the inner pool with b out, or holds more than count versions (a batch that went on): 10 s at most.'''
		wait_until(lambda: self.waiting() or len(committed_versions(self.job)) > count, timeout=10,
			message='the batch neither waited for the inner pool nor committed')


@pytest.mark.unit
def test_a_disk_out_of_an_inner_pool_holds_the_batch(job, fake_pool, capsys, poll_fast, monkeypatch):
	# FAILS: the wait's reason names the inner pool and b, nothing compared (6ce61e5 compares and records on_b.txt deleted in V1). The first
	# attempt backs up V0 with a and b listed, its batch's wait looking at the inner pool (the daemon's record then lists both); b taken out of
	# the list, the next attempt's first batch, a whole-tree comparison, waits for it: the FAILED: waiting marker names the pool's mount point,
	# the pool and b, and no comparison runs. Its end: b listed again, the wait's goes-on line, and the comparison records no delete: on_b.txt
	# is in the newest version (the fake's move of on_b.txt out of the folder and back changes the folder's times, which the comparison may
	# record as the folder's attrib row in a V1)
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	setup.start()
	try:
		v0 = setup.committed(1)[0]
	finally:
		setup.stop()
	comparisons = []
	real = rv.delta_generate_backup_entries
	def counted(*args, **kwargs):
		comparisons.append(kwargs.get('scope_rel'))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', counted)
	setup.out()
	setup.control.committed.clear()
	setup.start()
	try:
		wait_until(lambda: setup.waiting() or len(committed_versions(job)) > 1, timeout=10, message='the batch neither waited nor committed')
		assert committed_versions(job) == [v0], "a batch compared the tree with b out of the inner pool's list and committed"
		# the wait shows its marker once it has lasted over its 0.1 s grace: until it has logged it, whatever the load (a fixed sleep raced it, as
		# in the sibling tests). The output is read once, after the batch has returned (a read while the backuper prints may lose a line)
		setup.alerted()
		assert setup.waiting() and comparisons == []
		setup.back()
		assert setup.control.committed.wait(10), 'the comparison after the wait did not finish'
	finally:
		setup.stop()
	out = capsys.readouterr()
	said = out.out + out.err
	assert setup.marker() in said, said
	assert f'reverberator job job goes on: {setup.inner} is ready again after 0 min' in said, said
	rows = [(row.event, row.path) for version in committed_versions(job)[1:] for row in rv.iter_change_list(change_list_of(version))]
	assert comparisons and [row for row in rows if row[0] == 'delete'] == [], rows
	assert _read(os.path.join(committed_versions(job)[-1], 'inner', 'on_b.txt')) == 'b'


@pytest.mark.unit
def test_a_disk_leaving_an_inner_pool_during_a_batch_fails_the_attempt(job, fake_pool, poll_fast, monkeypatch):
	# FAILS: PoolNotReady with the pool's text, nothing committed (6ce61e5 commits V1 with on_b.txt deleted: no guard holds the inner pool). V0
	# backed up with a and b listed; top.txt changed with no event, so only a whole-tree comparison finds it; the next attempt's first batch
	# passes its waits with b listed, then a stand-in on its comparison ( compare_scopes() ) takes b out as the comparison begins: the
	# comparison meets on_b.txt gone, and the guard's check after it ( delta_generate_backup_entries()'s require(); compare_scopes() takes no guard)
	# fails the attempt with the inner pool's problem. b listed again, the attempt after it compares the whole tree: V1 holds top.txt's change
	# and on_b.txt, with no delete row
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	setup.start()
	try:
		v0 = setup.committed(1)[0]
	finally:
		setup.stop()
	with open(os.path.join(job.monitor, 'top.txt'), 'w') as f:
		f.write('changed')
	taken = []
	real = rv.compare_scopes
	def compare_scopes(*args, **kwargs):
		if not taken:
			taken.append(True)
			setup.out()
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', compare_scopes)
	setup.start()
	try:
		wait_until(lambda: setup.control.failure is not None or len(committed_versions(job)) > 1, timeout=10,
			message='the attempt neither failed nor committed')
		assert taken and committed_versions(job) == [v0], "the batch committed with b out of the inner pool's list"
		assert setup.control.failure.reason == setup.reason()
		setup.thread.join(timeout=10)
		assert not setup.thread.is_alive()
	finally:
		setup.stop()
	setup.back()
	setup.start()
	try:
		v1 = setup.committed(2)[1]
	finally:
		setup.stop()
	assert _read(os.path.join(v1, 'top.txt')) == 'changed' and _read(os.path.join(v1, 'inner', 'on_b.txt')) == 'b'
	assert [row.path for row in rv.iter_change_list(change_list_of(v1)) if row.event == 'delete'] == []


def _held_until_listed_again(setup):
	'''
	One attempt of setup's job: V0 with a and b listed; b out, then on_a.txt (on a) changed and its modify queued: the batch waits for the
	inner pool, its reason naming b, and holds no file on the vault's disk ( fails without its waits= ). b listed again: the wait ends, and the next version holds b's file and a's change.
	'''
	from tests.test_vault_disk import _held
	job = setup.job
	setup.start()
	try:
		setup.committed(1)
		setup.out()
		setup.change('inner/on_a.txt', 'a2')
		setup.held_or_committed(1)
		assert len(committed_versions(job)) == 1, "the batch went on with b out of the inner pool's list"
		assert setup.waiting() and _held(os.path.realpath(job.vault)) == [], 'umount answers: target is busy'
		setup.back()
		v1 = setup.committed(2)[1]
	finally:
		setup.stop()
	assert _read(os.path.join(v1, 'inner', 'on_a.txt')) == 'a2' and _read(os.path.join(v1, 'inner', 'on_b.txt')) == 'b'


@pytest.mark.unit
def test_an_inner_pools_disk_listed_again_ends_the_wait(job, fake_pool, poll_fast, monkeypatch):
	# FAILS: asserts the hold while b is out (the job's wait for the inner pool, its reason naming b), which 6ce61e5 lacks: there the batch goes
	# on with b out and commits a V1 (a batch of touched scopes, as this one's change of on_a.txt, compares those alone and records no delete; a
	# comparison of the pool's folder would record b's files deleted, which §9's scan gives back once b is listed again).
	# Then, b listed again: the wait ends, and the next version holds b's file and a's change ( _held_until_listed_again() )
	_held_until_listed_again(_AnInnerPoolsJob(job, fake_pool, monkeypatch))


@pytest.mark.unit
def test_a_folder_renamed_while_an_inner_pool_is_waited_for_is_not_copied_again(job, fake_pool, poll_fast, monkeypatch):
	# fails with the queue left as it is (a third version, its big2/data a second copy, counted toward the size limit): the batch waits for an inner pool's disk, and big/ is renamed big2/ meanwhile, the move queued. The
	# comparison of the whole tree after the wait makes big2/ from V0's copy by a hard link, so the queued move goes with it: replayed after it, it would remove big2/ and copy it all again
	from tests.test_jobs import IdleFlag
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	setup.flag = IdleFlag()
	seed_monitor(job, {'big/data': 'x' * 1000})
	setup.start()
	try:
		first = os.lstat(os.path.join(setup.committed(1)[0], 'big', 'data')).st_ino
		setup.out()
		setup.change('inner/on_a.txt', 'a2')
		setup.held_or_committed(1)
		assert setup.waiting()
		os.rename(os.path.join(job.monitor, 'big'), os.path.join(job.monitor, 'big2'))
		with setup.lock:
			setup.queue.append(rv.ChangeEvent(time.monotonic(), True, 'move', os.path.join(job.monitor, 'big2'), os.path.join(job.monitor, 'big')))
		setup.flag.idle.clear()
		setup.flag.set()
		setup.back()
		assert setup.flag.idle.wait(10), 'the job did not get back to idle'
		versions = committed_versions(job)
		assert len(versions) == 2 and os.lstat(os.path.join(versions[1], 'big2', 'data')).st_ino == first, 'copied a second time'
	finally:
		setup.stop()


@pytest.mark.unit
def test_an_inner_pool_under_a_disk_of_the_monitored_pool_is_waited_for(job, fake_pool, poll_fast, monkeypatch):
	# FAILS: the monitored folder on a pool over d1 and d2, the inner pool mounted at <d1>/inner, which the monitored pool shows at <m>/inner
	# ( pool_inner_mounts() ): the batch waits for it at its real mount point, <d1>/inner, whose list is the inner pool's (the path the
	# monitored pool shows it at answers with the monitored pool's list, which lacks nothing, and would hold nothing). As
	# test_an_inner_pools_disk_listed_again_ends_the_wait: the wait's reason names <d1>/inner and b, and once b is listed again the next version
	# holds b's file and a's change. On 6ce61e5 the batch goes on with b out
	d1, _ = fake_pool.add(job.monitor, ['d1', 'd2'])
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch, inner=os.path.join(d1, 'inner'))
	assert setup.inner == os.path.join(d1, 'inner') and setup.folder == os.path.join(job.monitor, 'inner')
	_held_until_listed_again(setup)


@pytest.mark.unit
def test_a_whole_inner_pool_holds_nothing(job, fake_pool, capsys, poll_fast, monkeypatch):
	# pin: the inner pool with a and b listed: V0 and a change's V1 commit, and no wait shows its marker (the grace is 0.1 s). 6ce61e5 waits for
	# no inner pool: the same
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	setup.start()
	try:
		setup.committed(1)
		setup.change('inner/on_a.txt', 'a2')
		v1 = setup.committed(2)[1]
	finally:
		setup.stop()
	assert _read(os.path.join(v1, 'inner', 'on_a.txt')) == 'a2'
	out = capsys.readouterr()
	assert 'FAILED: waiting' not in out.out + out.err


@pytest.mark.unit
def test_a_job_with_no_other_mergerfs_mount_reads_no_branch_list(job, fake_pool, monkeypatch):
	# pin: the monitored folder on a pool over d1 and d2, a plain disk mounted under d1 (shown inside the folder) and one inside the folder, the
	# vault on no pool: the table holds no fuse.mergerfs mount but the monitored pool, so the batch's helper gives none, reads no branch list
	# (fake_pool.reads, the conftest stand-in's count) and asks no watched_pool(); nor does it for a table with no mergerfs mount at all. On
	# 6ce61e5, which has no such helper, no batch reads an inner pool's list: the count is of the helper's call alone
	d1, _ = fake_pool.add(job.monitor, ['d1', 'd2'])
	fake_pool.add_mount(os.path.join(d1, 'disk'))
	fake_pool.add_mount(os.path.join(job.monitor, 'usb'))
	asked = []
	real = rv.watched_pool
	monkeypatch.setattr(rv, 'watched_pool', lambda *args: (asked.append(args[0]), real(*args))[1])
	reads = fake_pool.reads
	assert _inner_pools(rv.read_mount_table(), job.monitor) == [] and fake_pool.reads == reads and asked == []
	plain = [('/', (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4')), (os.path.join(job.monitor, 'usb'), (b'2', b'8:17', b'/', b'/dev/sdb1', b'xfs'))]
	assert _inner_pools(plain, job.monitor) == [] and fake_pool.reads == reads and asked == []
	# the stand-in answers where it is asked
	assert rv.watched_pool(job.monitor, rv.read_mount_table(), None).pool == os.path.realpath(job.monitor) and asked == [job.monitor]
	# and the counter counts: the two silences above are not a counter that stopped moving
	assert fake_pool.reads > reads


@pytest.mark.unit
def test_a_batch_looks_at_no_inner_mount_that_is_no_pool_or_is_left_out(tmp_path, monkeypatch):
	# FAILS (final review F1): the table holds a mergerfs pool elsewhere (so the helper goes on past its early return), a plain xfs mount at
	# <m>/usb, a mergerfs pool at <m>/skipped that the skip list leaves out, one in a folder it leaves out, and a pool at <m>/inner that is
	# followed. Only <m>/inner is looked at (an lstat of the mount point), by the skip list and the table's type first: a hung mount that is no
	# pool or is left out must not hold every batch, and the helper gives <m>/inner alone. Before the fix every mount was lstat'ed first
	monitor = os.path.realpath(tmp_path / 'm')
	ext4, xfs = (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4'), (b'3', b'8:17', b'/', b'/dev/sdb1', b'xfs')
	pool = (b'2', b'0:42', b'/', b'pool', rv.MERGERFS_FSTYPE)
	places = [os.path.join(monitor, name) for name in ('usb', 'skipped', 'cache/deep', 'inner')]
	table = [('/', ext4), ('/srv/elsewhere', pool), (places[0], xfs), (places[1], pool), (places[2], pool), (places[3], pool)]
	looked = []
	real = os.lstat
	def spy(path, *args, **kwargs):
		if os.fsdecode(path) in places:
			looked.append(os.fsdecode(path))
		return real(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', spy)
	skip_list = rv.SkipList(monitor, ['skipped/', 'cache/'])
	assert rv.batch_inner_pools(table, monitor, skip_list) == [places[3]]
	assert looked == [places[3]], looked


@pytest.mark.unit
def test_an_inner_mount_of_another_type_is_not_asked(job, fake_pool, poll_fast, monkeypatch):
	# pin: the vault on a pool, so the batch's table holds a fuse.mergerfs mount other than the monitored folder's (which is on none), and a
	# plain (xfs) disk mounted at <m>/usb: its type is the table entry's, so neither the branch list nor mergerfs_mount() is asked of it, by
	# the helper or by any look of the batch, and the batch backs up V0. 6ce61e5 asks it nothing either
	fake_pool.add(job.vault, ['v1', 'v2'])
	seed_monitor(job, {'top.txt': 'top', 'usb/f.txt': 'f'})
	usb = fake_pool.add_mount(os.path.join(job.monitor, 'usb'))
	asked = []
	read, mount = rv.read_pool_branches, rv.mergerfs_mount
	monkeypatch.setattr(rv, 'read_pool_branches', lambda point: (asked.append(os.path.realpath(point)), read(point))[1])
	monkeypatch.setattr(rv, 'mergerfs_mount', lambda table, path: (asked.append(os.path.realpath(path)), mount(table, path))[1])
	assert _inner_pools(rv.read_mount_table(), job.monitor) == []
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = _run_backuper(job, rv.ChangeEventQueue(job.monitor), control, threading.Event())
	try:
		wait_for_committed_count(job, 1)
		assert control.committed.wait(10)
	finally:
		control.fail('test done')
		thread.join(timeout=10)
	assert not thread.is_alive(), 'the backuper did not stop'
	assert os.path.realpath(job.vault) in asked and usb not in asked


def _refuses_looks(monkeypatch, point, error=errno.EACCES, calls=('lstat',)):
	'''
	From now on each of calls (os functions) on point, or below it, fails with error: EACCES, as a FUSE mount made without allow_other answers every
	other user, root too; EIO, as such a mount's server can have it (it marks its own root bad by answering with another file type); ENOTCONN, a
	server that died.
	'''
	for name in calls:
		def failing(path='.', *args, real=getattr(os, name), **kwargs):
			if not isinstance(path, int) and (opened_path(path, kwargs.get('dir_fd')) + '/').startswith(point + '/'):
				raise OSError(error, os.strerror(error), path)
			return real(path, *args, **kwargs)
		monkeypatch.setattr(os, name, failing)


def _served_as_a_pool(fake_pool, monkeypatch, point, uid, answers=False, number=900, error=errno.EACCES) -> str:
	'''
	A FUSE mount at point that uid serves, typed fuse.mergerfs as any user can have one typed (fusermount3 -o subtype=mergerfs); its real path.
	One that answers is made with allow_other. Without, root's look at it (_refuses_looks()) and at its list of disks fails with error, EACCES as the kernel has it.
	'''
	point = os.path.realpath(point)
	os.makedirs(point, exist_ok=True)
	fake_pool.lines.append((point, f'{number} 22 0:{number} / {fstab_escape(point)} rw,nosuid,nodev - fuse.mergerfs x rw,user_id={uid},group_id={uid}{",allow_other" * answers}\n',
		number, number * 10))
	if not answers:
		fake_pool.unreadable_pools[point] = error
		_refuses_looks(monkeypatch, point, error)
	fake_pool.write()
	return point


@pytest.mark.unit
def test_a_mount_another_user_names_mergerfs_holds_no_batch(job, fake_pool, capsys, poll_fast, monkeypatch):
	# FAILS: the batch waits for it (the disks of pool <m>/alice/m cannot be listed: Permission denied) and makes no version. The monitored folder
	# is on no pool, and the only mount of the type is a user's own, on a folder of theirs
	seed_monitor(job, {'top.txt': 'top', 'alice/f': 'f'})
	mine = _served_as_a_pool(fake_pool, monkeypatch, os.path.join(job.monitor, 'alice', 'm'), 1234)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = _run_backuper(job, rv.ChangeEventQueue(job.monitor), control, threading.Event())
	def waited_for():
		# the waits for the user's mount alone: the batch also shows a passing one for the vault's disk before its flag is set
		with control._lock:
			return [what for _, path, what, _ in control._waits if path == mine]
	try:
		wait_until(lambda: committed_versions(job) or waited_for(), timeout=10, message='neither a version nor a wait for the mount')
		assert committed_versions(job), waited_for()
		assert control.committed.wait(10)
	finally:
		control.fail('test done')
		thread.join(timeout=10)
	assert not thread.is_alive(), 'the backuper did not stop'
	out = capsys.readouterr()
	assert mine not in out.out + out.err and 'cannot be listed' not in out.out + out.err, out


@pytest.mark.unit
@pytest.mark.parametrize('made', ['', ',allow_other'], ids=['without_allow_other', 'with_allow_other'])
@pytest.mark.parametrize('error', [errno.EIO, errno.ENOTCONN], ids=errno.errorcode.get)
def test_a_users_mount_that_fails_roots_look_holds_no_batch_and_reads_nothing_deleted(job, fake_pool, poll_fast, monkeypatch, error, made):
	# FAILS: the batch waits for the mount, whose list cannot be read, and makes no version. V0 holds what stood at the place before the mount; every look
	# there fails with error since, and the batch that goes on keeps those files below it, with no delete row
	seed_monitor(job, {'top.txt': 'top', 'alice/m/on_it.txt': 'on it', 'alice/m/sub/deep.txt': 'deep'})
	run_backup(job)
	mine = _served_as_a_pool(fake_pool, monkeypatch, os.path.join(job.monitor, 'alice', 'm'), 1234, error=error)
	_refuses_looks(monkeypatch, mine, error, calls=('stat', 'scandir', 'listdir', 'open'))
	fake_pool.lines[-1] = (mine, fake_pool.lines[-1][1].rstrip('\n') + made + '\n', *fake_pool.lines[-1][2:])
	fake_pool.write()
	with open(os.path.join(job.monitor, 'top.txt'), 'w') as f:
		f.write('top changed')
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	thread = _run_backuper(job, rv.ChangeEventQueue(job.monitor), control, threading.Event())
	def waited_for():
		with control._lock:
			return [what for _, path, what, _ in control._waits if path == mine]
	try:
		wait_until(lambda: len(committed_versions(job)) > 1 or waited_for(), timeout=10, message='neither a version nor a wait for the mount')
		assert len(committed_versions(job)) > 1, waited_for()
		assert control.committed.wait(10)
	finally:
		control.fail('test done')
		thread.join(timeout=10)
	assert not thread.is_alive(), 'the backuper did not stop'
	newest = committed_versions(job)[-1]
	assert _read(os.path.join(newest, 'top.txt')) == 'top changed'
	assert _read(os.path.join(newest, 'alice', 'm', 'on_it.txt')) == 'on it' and _read(os.path.join(newest, 'alice', 'm', 'sub', 'deep.txt')) == 'deep'
	rows = [(row.event, row.path) for row in rv.iter_change_list(change_list_of(newest))]
	assert [row for row in rows if row[0] == 'delete'] == [], rows


@pytest.mark.unit
@pytest.mark.parametrize('error', [errno.EACCES, errno.EIO, errno.ENOTCONN], ids=errno.errorcode.get)
def test_an_inner_pool_is_a_mount_of_roots_or_this_users_or_one_that_answers_root(tmp_path, monkeypatch, error):
	# FAILS: all five waited for (0.56.2), or the answering one of uid 1234 left out too, so a disk out of it would read as files deleted. Five mounts of the
	# type inside <m>, three served by uid 1234 (one made without allow_other, which the table tells; one with; one with whose server died), one by this user and one by
	# root, and a plain disk: the batch waits for all but the two that root cannot look at, whatever error a look at them gives. pools_among() looks at the others of uid 1234's alone
	monitor = os.path.realpath(tmp_path / 'm')
	theirs, answering, dead, ours, roots, usb = (os.path.join(monitor, name) for name in ('theirs', 'answering', 'dead', 'ours', 'roots', 'usb'))
	lines = ['22 1 8:1 / / rw - ext4 /dev/sda1 rw']
	for number, (point, uid, more) in enumerate(((theirs, 1234, ''), (answering, 1234, ',allow_other'), (dead, 1234, ',allow_other'), (ours, os.geteuid(), ''), (roots, 0, ',allow_other')), 30):
		os.makedirs(point)
		lines.append(f'{number} 22 0:{number} / {fstab_escape(point)} rw - fuse.mergerfs x rw,user_id={uid},group_id={uid}{more}')
	lines.append(f'40 22 8:17 / {fstab_escape(usb)} rw - xfs /dev/sdb1 rw')
	table_file = tmp_path / 'mountinfo'
	table_file.write_text('\n'.join(lines) + '\n')
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(table_file))
	_refuses_looks(monkeypatch, theirs, error)
	_refuses_looks(monkeypatch, dead, error)
	assert rv.batch_inner_pools(rv.read_mount_table(), monitor) == sorted([answering, ours, roots])
	points = {}
	mounts = rv.watched_inner_mounts(rv.read_mount_table(), monitor, pool=None, points=points)
	looked, real = [], os.lstat
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', lambda path, *args, **kwargs: looked.append(os.fsdecode(path)) or real(path, *args, **kwargs))
		assert rv.pools_among(mounts, points) == sorted([answering, ours, roots]) and sorted(looked) == sorted([answering, dead])


@pytest.mark.unit
def test_a_disk_out_of_another_users_pool_that_answers_root_holds_the_batch(job, fake_pool, capsys, poll_fast, monkeypatch):
	# FAILS where every pool another user serves is left out: the batch compares the tree with b out and commits on_b.txt deleted. Served with allow_other by
	# uid 1234, root reads its list, and it is waited for as any other (test_a_disk_out_of_an_inner_pool_holds_the_batch)
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	fake_pool.lines = [(point, line.replace(' pool rw', ' pool rw,user_id=1234,group_id=1234,allow_other') if point == setup.inner else line, *ids)
		for point, line, *ids in fake_pool.lines]
	fake_pool.write()
	assert rv.other_users_mounts().get(setup.inner) == 1234
	_held_until_listed_again(setup)


@pytest.mark.unit
def test_a_users_mount_under_a_disk_of_the_monitored_pool_is_asked_where_it_is_mounted(tmp_path, fake_pool, monkeypatch):
	# FAILS where asked at the path the monitored pool shows it at: the table of others' mounts names where it is mounted, under the disk, so the one that
	# refuses root would be waited for. The one that answers root is, which shows that both are followed
	monitor = os.path.realpath(tmp_path / 'm')
	d1, _ = fake_pool.add(monitor, ['d1', 'd2'])
	_served_as_a_pool(fake_pool, monkeypatch, os.path.join(d1, 'alice'), 1234)
	bob = _served_as_a_pool(fake_pool, monkeypatch, os.path.join(d1, 'bob'), 1234, answers=True, number=901)
	assert rv.batch_inner_pools(rv.read_mount_table(), monitor) == [bob]


@pytest.mark.unit
def test_the_watcher_asks_no_disk_list_of_another_users_mount(tmp_path, fake_pool, monkeypatch):
	# FAILS: the watcher reads the list of the mount, at its start and at each table: a getxattr that user answers, or never does. The mount is
	# followed as any other
	monitor = os.path.realpath(tmp_path / 'm')
	mine = _served_as_a_pool(fake_pool, monkeypatch, os.path.join(monitor, 'alice', 'm'), 1234)
	reads = fake_pool.reads
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	assert mine in watcher.inner and watcher.pools == {} and fake_pool.reads == reads
	assert watcher.follow() == 0 and watcher.pools == {} and fake_pool.reads == reads and watcher.queued() == []


@pytest.mark.unit
def test_a_skipped_inner_pool_with_a_disk_out_holds_nothing(job, fake_pool, capsys, poll_fast, monkeypatch):
	# pin: not in the guard. The job's skip list leaves out inner/ (a JobStartup loading it, as the daemon's: the SkipList itself goes to the
	# watcher's rule, watched_inner_mounts()), and b is out of the inner pool's list, which the daemon's record listed (another job's look at the
	# pool, pool_state() of it with a and b listed): the batch waits for nothing (no marker) and no guard holds the pool, so V0 commits, without
	# inner/. 6ce61e5 waits for and guards no inner pool: the same
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	assert rv.pool_state(setup.inner).problem is None
	setup.out()
	assert rv.pool_problem(setup.inner) == setup.reason()
	skips = os.path.join(job.root, 'skip.txt')
	with open(skips, 'w') as f:
		f.write('inner/\n')
	startup = rv.JobStartup(job.job_name, job.monitor, skips)
	startup.watching.set()
	guards = _guards(monkeypatch)
	setup.start(startup)
	try:
		v0 = setup.committed(1)[0]
	finally:
		setup.stop()
	assert _read(os.path.join(v0, 'top.txt')) == 'top' and not os.path.lexists(os.path.join(v0, 'inner'))
	assert guards and not any(guard.covers(setup.inner) for guard in guards)
	out = capsys.readouterr()
	assert 'FAILED: waiting' not in out.out + out.err


@pytest.mark.unit
def test_an_unmounted_inner_pool_ends_the_hold_and_is_paused(job, fake_pool, poll_fast, monkeypatch, capsys):
	# FAILS by the hold: b out of the inner pool's list holds the next attempt's first batch; then the pool is unmounted (fake_pool.drop()), its
	# folder left empty first, as an unmounted pool leaves its mount point: the hold ends, and the batch's whole-tree comparison pauses the
	# folder (V0 remembered it as an inner mount), keeping what the vault holds of it, as 0.55.9 does: V1, made for top.txt's change (no event:
	# the comparison finds it), holds inner/on_a.txt and on_b.txt. On 6ce61e5 the batch goes on with b out, recording on_b.txt deleted. The wait's
	# goes-on line says the path has no pool mounted, and is not waited for: its folder is there, so not that it is ready again (the wave's
	# re-review, c1 F2 and t3 F1: the line said 'ready again' for a bare folder)
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	setup.start()
	try:
		setup.committed(1)
	finally:
		setup.stop()
	with open(os.path.join(job.monitor, 'top.txt'), 'w') as f:
		f.write('changed')
	setup.out()
	setup.start()
	try:
		setup.held_or_committed(1)
		assert len(committed_versions(job)) == 1, "the batch went on with b out of the inner pool's list"
		assert setup.waiting()
		# past the wait's grace (0.1 s here), so that it has alerted and says it goes on
		setup.alerted()
		os.rename(os.path.join(setup.folder, 'on_a.txt'), os.path.join(job.root, 'held_on_a.txt'))
		fake_pool.drop(setup.inner)
		v1 = setup.committed(2)[1]
	finally:
		setup.stop()
	assert _read(os.path.join(v1, 'top.txt')) == 'changed'
	assert _read(os.path.join(v1, 'inner', 'on_a.txt')) == 'a' and _read(os.path.join(v1, 'inner', 'on_b.txt')) == 'b'
	out = capsys.readouterr()
	assert f'reverberator job job goes on: {setup.inner} has no pool mounted, and is not waited for after 0 min' in out.out + out.err
	assert 'is ready again' not in out.out + out.err


@pytest.mark.unit
def test_a_remount_with_the_disk_still_out_ends_the_wait(job, fake_pool, poll_fast, monkeypatch):
	# FAILS: Q72 (a)'s text ("or when you remount the inner pool without it, which then records its files as deleted"), with the kernel's
	# unique mount ids (the fake's statx gives a new one at each mount, as the kernel does from 6.8; conftest's record keeps unique_ids): b out
	# holds the next attempt's first batch; the pool mounted again (fake_pool.mount(): a new mount id) with b still out of its list: the
	# daemon's record starts the pool's entry from the new list, so the wait ends, and the batch's whole-tree comparison records on_b.txt
	# deleted in V1. Without unique ids the entry keeps its old list and the disk stays a problem until a restart ( PoolBranches ), which the
	# Q51 entry's sentence says. On 6ce61e5 the batch goes on at once with b out
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	setup.start()
	try:
		setup.committed(1)
	finally:
		setup.stop()
	setup.out()
	setup.start()
	try:
		setup.held_or_committed(1)
		assert len(committed_versions(job)) == 1, "the batch went on with b out of the inner pool's list"
		assert setup.waiting()
		before = rv.POOL_BRANCHES.pools[setup.inner][0]
		fake_pool.mount(setup.inner)
		v1 = setup.committed(2)[1]
	finally:
		setup.stop()
	assert not os.path.lexists(os.path.join(v1, 'inner', 'on_b.txt')) and _read(os.path.join(v1, 'inner', 'on_a.txt')) == 'a'
	assert ('delete', os.path.join(job.monitor, 'inner', 'on_b.txt')) in [(row.event, row.path) for row in rv.iter_change_list(change_list_of(v1))]
	pool_id, disks = rv.POOL_BRANCHES.pools[setup.inner]
	assert pool_id != before and disks == {fake_pool.branch_path('a')}


@pytest.mark.unit
@pytest.mark.parametrize('left', ['nothing', 'a file'])
def test_an_inner_pools_mount_point_removed_during_its_wait_ends_it(job, fake_pool, poll_fast, monkeypatch, capsys, left):
	# pin: passes on 6ce61e5, where no batch waits for an inner pool. b out holds a batch (a change of top.txt); the pool then unmounted and its
	# folder removed between two of the wait's polls, as a pool retired with umount and rmdir (in [a file], a file is made at its path then): the
	# wait ends with nothing at the path, or a file there, and the batch goes on (V1 with top.txt's change). A wait that also needs its path to be a folder, as the monitored path's does, would hold the job
	# for good here (run in the build against that call: V0 alone after 10 s). Both steps land between two polls: the backuper's thread is
	# held at its next read of the mount table, at a poll's start, while the test makes them (the fake's folder gone with its pool still in
	# the table is a state no kernel shows, in which a look at the pool gets no mount id). The goes-on line says the pool is gone and not
	# waited for, not that it is ready again (final review, t8's docs-a 7: the line said 'ready again' for a pool nothing of which was there);
	# for a file at the path it says the path is no folder, not that it is gone (the wave's re-review, c1 F2: the line said 'gone' for it)
	setup = _AnInnerPoolsJob(job, fake_pool, monkeypatch)
	gate, at_gate = threading.Lock(), threading.Event()
	real = rv.read_mount_table
	def read_mount_table():
		if threading.current_thread() is setup.thread and gate.locked():
			at_gate.set()
			with gate:
				pass
		return real()
	monkeypatch.setattr(rv, 'read_mount_table', read_mount_table)
	setup.start()
	try:
		setup.committed(1)
		setup.out()
		setup.change('top.txt', 'changed')
		setup.held_or_committed(1)
		if getattr(rv, 'batch_inner_pools', None) is None:
			fake_pool.drop(setup.inner)
			shutil.rmtree(setup.folder)
		else:
			assert len(committed_versions(job)) == 1 and setup.waiting()
			# past the wait's grace (0.1 s here), so that it has alerted and says it goes on
			setup.alerted()
			with gate:
				assert at_gate.wait(10), 'the wait did not poll again'
				fake_pool.drop(setup.inner)
				shutil.rmtree(setup.folder)
				if left == 'a file':
					open(setup.folder, 'x').close()
		v1 = setup.committed(2)[1]
	finally:
		setup.stop()
	assert _read(os.path.join(v1, 'top.txt')) == 'changed'
	out = capsys.readouterr()
	if getattr(rv, 'batch_inner_pools', None) is not None:
		said = 'is gone, and is not waited for' if left == 'nothing' else 'is not a folder, and is not waited for'
		assert f'reverberator job job goes on: {setup.inner} {said} after 0 min' in out.out + out.err
		assert 'is ready again' not in out.out + out.err


@pytest.mark.unit
def test_watched_pool_of_an_inner_pools_real_mount_point_is_its_own_list(tmp_path, fake_pool):
	# pin: an inner pool mounted at <d1>/inner, under a disk of the monitored folder's pool, which shows it at <m>/inner: watched_pool() of its
	# real mount point gives the inner pool's own list, and of the path the monitored pool shows it at, the monitored pool's. 6ce61e5 the same
	monitor = os.path.realpath(tmp_path / 'm')
	d1, d2 = fake_pool.add(monitor, ['d1', 'd2'])
	os.mkdir(os.path.join(monitor, 'inner'))
	inner = os.path.join(d1, 'inner')
	a, b = fake_pool.add(inner, ['a', 'b'])
	table = rv.read_mount_table()
	assert rv.watched_pool(inner, table, None) == rv.PoolState(inner, ((a, None), (b, None)), None, None)
	assert rv.watched_pool(os.path.join(monitor, 'inner'), table, None) == rv.PoolState(monitor, ((d1, None), (d2, None)), None, None)


@pytest.mark.unit
def test_two_mounts_at_one_point_the_topmost_decides(tmp_path, fake_pool):
	# FAILS: a plain (xfs) disk mounted at <m>/inner and the pool mounted over it: the topmost entry, the pool's, is what the batch follows
	# there, so it is listed, and its wait's look holds while b is out of its list. On 6ce61e5, which lists no inner pool, it stops at the
	# listing (the first assert: [] against [point]), never reaching the look. With a plain mount on top, nothing is listed (that half
	# passes on 6ce61e5 too)
	monitor = os.path.realpath(tmp_path / 'm')
	point = os.path.join(monitor, 'inner')
	fake_pool.add_mount(point)
	_, b = fake_pool.add(point, ['a', 'b'])
	assert _inner_pools(rv.read_mount_table(), monitor) == [point]
	assert rv.vault_disk_problem(point) is None
	fake_pool.leave(point, b)
	assert rv.vault_disk_problem(point) == _left(point, b)
	fake_pool.add_mount(point)
	assert _inner_pools(rv.read_mount_table(), monitor) == []


@pytest.mark.unit
def test_a_monitored_path_through_a_link_finds_the_inner_pool(job, fake_pool, poll_fast, monkeypatch):
	# FAILS: the monitored path given through a link to a pool's mount point, the inner pool mounted under a disk of that pool: the batch finds
	# it from the path resolved ( pool_inner_mounts() of os.path.realpath(monitor_path): the link itself maps to no place on the pool's disks),
	# waits for it with b out ( _held_until_listed_again() ), and the batch's guard holds it. 6ce61e5 waits for and guards no inner pool
	pool = os.path.join(job.root, 'pool')
	d1, _ = fake_pool.add(pool, ['d1', 'd2'])
	link = os.path.join(job.root, 'link')
	os.symlink(pool, link)
	guards = _guards(monkeypatch)
	setup = _AnInnerPoolsJob(job._replace(monitor=link), fake_pool, monkeypatch, inner=os.path.join(d1, 'inner'))
	_held_until_listed_again(setup)
	assert guards and any(guard.covers(setup.inner) for guard in guards)


# ---- round 0.56.2, spec section 1, the companion (Task 3): the scan's placement of a cut backup's change list finishes the commit's record
# of inner mount points from the job vault's file, writing only where the set differs; a file that cannot be read fails the placement

def _inner_disks(monkeypatch, job, early, late=()):
	'''
	The mount table a batch reads, at the source (read_mount_table(), as _fake_mounts() makes it): the real one read anew at each call (a
	stand-in pool's table shows in it), with a fake disk at each folder rel of early, and of late too once V0 to V2 are committed (V3's batch
	on). The list of the rels mounted from then on, which a test takes a rel out of to unmount its disk.
	'''
	mounted = list(early) + list(late)
	def table():
		rels = mounted if len(committed_versions(job)) >= 3 else list(early)
		return _real_table() + [(os.path.join(job.monitor, rel.rstrip('/')), _fake_disk(rel)) for rel in rels]
	monkeypatch.setattr(rv, 'read_mount_table', table)
	return mounted


def _cut_with_inner_disks(job, monkeypatch, early, late=()):
	'''
	d2/f.txt and d3/g.txt in the monitored tree, a fake inner disk at each folder of early from V0 on and of late from V3's batch on
	(_inner_disks()); V0 to V2, then V3 changing a/x.txt cut once its list has its name (tests/test_r_scan.py's
	cut_once_its_list_has_its_name(): the database and current_version naming V2), so the database holds V2's set and the job vault's file
	V3's, the commit's record it had ready; a daemon's next start then (VAULTS_WITH_VERSIONS cleared). The rels mounted from then on.
	'''
	seed_monitor(job, {'d2/f.txt': 'f', 'd3/g.txt': 'g'})
	mounted = _inner_disks(monkeypatch, job, early, late)
	cut_once_its_list_has_its_name(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	return mounted


def _named_and_set(job):
	'''The version the vault database names and the inner mount points it holds (None where never recorded), read through a read-only connection of its own.'''
	conn = sqlite3.connect(f'file:{os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True)
	try:
		meta = dict(conn.execute("SELECT key, value FROM meta WHERE key IN ('version', 'inner_mounts')").fetchall())
	finally:
		conn.close()
	return meta.get('version'), None if 'inner_mounts' not in meta else json.loads(meta['inner_mounts'])


def _vault_as_it_is(job):
	'''What a placement that fails leaves as it was: current_version's text, every name in the job vault and in its private folders, and the vault database's bytes.'''
	vault = job.job_vault
	names = sorted(os.listdir(vault))
	inside = {name: sorted(os.listdir(os.path.join(vault, name))) for name in names if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)}
	with open(os.path.join(vault, rv.MANIFEST_FILE_NAME), 'rb') as f:
		database = f.read()
	return os.readlink(os.path.join(vault, 'current_version')), names, inside, database


def _placed(job, info):
	'''The scan's answer after it placed V3: no tree, versions 0 to 3, no private folder left.'''
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2, 3], (info.tree, list(info.vault_info_dict))
	assert privates(job) == []


@pytest.mark.unit
def test_a_placement_takes_the_files_set_of_inner_mount_points(job, root_records, monkeypatch):  # test 5 (a)
	# FAILS: on the base (Task 1's commit, which places with no companion) the database's set after the placement is V2's, ['d2/'] (0.56.1
	# rolls V3 forward instead). Spec 1, the companion, test 5 (a), probe S4's shape: an inner disk at d2/ from V0 on, one at d3/ from V3's
	# batch on, V3 cut once its list has its name: the database names V2 and holds its set ['d2/'], the job vault's file V3's ['d2/', 'd3/'].
	# Placed under that database: the database holds the file's set after the placement, and after the next comparison's rebuild (read right
	# after it, which commits the database naming V3, 'Manifest does not describe ...' logged), and after that batch's commit of V4
	vault = job.job_vault
	_cut_with_inner_disks(job, monkeypatch, ['d2/'], ['d3/'])
	v2 = os.path.basename(folder_of(job, 2))
	assert _named_and_set(job) == (v2, ['d2/']) and rv.read_inner_mounts_file(vault) == ['d2/', 'd3/']
	_placed(job, rv.get_vault_info(vault))
	assert _named_and_set(job) == (v2, ['d2/', 'd3/'])
	lines = _lines(monkeypatch)
	real, rebuilt = rv.delta_generate_backup_entries, []
	def compared(*args, **kwargs):
		result = real(*args, **kwargs)
		rebuilt.append(_named_and_set(job))
		return result
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', compared)
	with open(os.path.join(job.monitor, 'c.txt'), 'w') as f:
		f.write('changed in 4')
	run_backup(job)
	v3 = os.path.basename(folder_of(job, 3))
	assert rebuilt == [(v3, ['d2/', 'd3/'])]
	assert any(line.startswith('Manifest does not describe ') and v3 in line for line in lines), lines
	assert _named_and_set(job) == (os.path.basename(folder_of(job, 4)), ['d2/', 'd3/'])


@pytest.mark.unit
@pytest.mark.parametrize('where', ['no_pool', 'pool'])
def test_an_inner_disk_first_remembered_by_a_placed_version_and_unmounted_is_paused(job, root_records, fake_pool, monkeypatch, where):  # test 5 (b)
	# FAILS: on Task 1's commit V3 is placed with the database's set, V2's, which has no d3/ (0.56.1 rolls V3 forward instead): the next comparison
	# takes d3/, emptied by its disk's unmount, for a folder emptied, and V4 holds a deletion row of d3/g.txt. Spec 1, the companion, test 5
	# (b): an inner disk at d2/ from V0 on, and one at d3/ first remembered by V3's batch (in the job vault's file, not the database), which is
	# cut once its list has its name; [pool] the vault on the stand-in pool (asserted). The disk at d3/ then unmounted in the fake table, its
	# folder left empty as an unmounted disk leaves it; V3 placed: the next comparison (c.txt changed) pauses d3/ ('Inner mounts not mounted,
	# keeping their last backed-up contents: d3/'), V4 holds no deletion row under d3/ and still holds d3/g.txt
	vault = job.job_vault
	pooled = where == 'pool'
	if pooled:
		fake_pool.add(job.vault, ['a', 'b'])
	mounted = _cut_with_inner_disks(job, monkeypatch, ['d2/'], ['d3/'])
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	assert _named_and_set(job)[1] == ['d2/'] and rv.read_inner_mounts_file(vault) == ['d2/', 'd3/']
	mounted.remove('d3/')
	os.remove(os.path.join(job.monitor, 'd3', 'g.txt'))
	_placed(job, rv.get_vault_info(vault))
	lines = _lines(monkeypatch)
	with open(os.path.join(job.monitor, 'c.txt'), 'w') as f:
		f.write('changed in 4')
	run_backup(job)
	v4 = folder_of(job, 4)
	deleted = [row.path for row in rv.iter_change_list(change_list_of(v4)) if row.event == 'delete']
	assert [path for path in deleted if path.startswith(os.path.join(job.monitor, 'd3') + '/')] == [], deleted
	assert 'Inner mounts not mounted, keeping their last backed-up contents: d3/' in lines, lines
	assert os.path.lexists(os.path.join(v4, 'd3', 'g.txt'))


@pytest.mark.unit
def test_a_placement_whose_set_matches_the_database_writes_nothing(job, root_records, monkeypatch):  # test 5 (c)
	# pin: the cost (probe S5), on Task 1's commit too, whose placement writes no set: an inner disk at d2/ from V0 on, so the job vault's file holds
	# V3's set ['d2/'], the one the database holds, V2's; V3 cut once its list has its name and placed through a vault database the test
	# opened: its Connection.total_changes is the same after the scan as before it, as the companion's set writes nothing where
	# it is the database's (_set_meta()), the set still ['d2/']
	vault = job.job_vault
	_cut_with_inner_disks(job, monkeypatch, ['d2/'])
	assert _named_and_set(job)[1] == ['d2/'] and rv.read_inner_mounts_file(vault) == ['d2/']
	manifest = rv.VaultManifest(vault)
	try:
		before = manifest.conn.total_changes
		_placed(job, rv.get_vault_info(vault, manifest))
		assert manifest.conn.total_changes == before and manifest.inner_mounts == ['d2/']
	finally:
		manifest.close()


@pytest.mark.unit
@pytest.mark.parametrize('file', ['absent', 'no_record', 'nul_name', 'no_folder_path', 'lone_surrogate', 'eio'])
def test_a_placement_with_no_file_or_one_that_cannot_be_read(job, root_records, monkeypatch, file):  # test 5 (d)
	# FAILS: [no_record] [eio] on Task 1's commit V3 is placed with no read of the file (0.56.1 rolls it forward): 'DID NOT RAISE'. [eio] on the
	# companion's first build too (89c2371): its text ended at the system's words, with no way out, where [no_record]'s gave one.
	# [nul_name] [no_folder_path] on Task 3's last fix (6d8f7ef) read_inner_mounts_file() takes any string for a name, and the placement
	# commits the record to the database, where paused_inner_mounts() then meets it at every attempt: 'DID NOT RAISE' (Astra's point 2 on
	# that fix, P21). [lone_surrogate] on 0c5003c the same, for a name os.fsencode() cannot encode (a lone surrogate outside \udc80-\udcff,
	# which no keep_inner_mounts_file() write holds: Task 4's review, Neon's second point and Astra's fourth; fix round 1), which passes the
	# check, is committed by the placement, and fails every later attempt at inner_folder_look()'s os.lstat() with UnicodeEncodeError even
	# once the file is mended: 'DID NOT RAISE'.
	# pin: [absent] the file removed: placed, with no file to read, so the database's set stays V2's ['d2/'] (what the test asserts), as on
	# Task 1's commit.
	# Spec 1, the companion, test 5 (d) [R62-30]: V3's set ['d2/', 'd3/'] in the job vault's file, V2's ['d2/'] in the database. [no_record] the
	# file not JSON; [nul_name] a version 1 record of 'd2/' and 'd3\x00/'; [no_folder_path] one of 'd2/' and '../d3/'; [lone_surrogate] one of 'd2/' and 'd3\ud800/'; [eio] a
	# read_inner_mounts_file() stand-in raising OSError(EIO) once (asserted reached; the real function back before the next scan, as one
	# raising at every call would fail that scan too): the scan fails, not permanent, with 'cannot place the change list of V3: <the file>
	# cannot be read', then [eio] ': Input/output error', the others the error in parentheses, and after either remembered_inner_mounts()'s
	# way out (INNER_MOUNTS_WAY_OUT); nothing changed (current_version, every list's name, the database's bytes), and no transaction begun for the placement
	# (a VaultManifest.begin() stand-in records the scan's own alone in the failed scan, empty, and more in the next one, the companion's); then the file put
	# right, [eio] the stand-in gone: the next scan places V3, the database's set the file's
	vault = job.job_vault
	_cut_with_inner_disks(job, monkeypatch, ['d2/'], ['d3/'])
	path = os.path.join(vault, rv.INNER_MOUNTS_FILE_NAME)
	named = os.path.basename(folder_of(job, 3))
	if file == 'absent':
		os.remove(path)
		_placed(job, rv.get_vault_info(vault))
		assert _named_and_set(job)[1] == ['d2/']
		return
	if file == 'no_record':
		with open(path, 'w') as f:
			f.write('not a record\n')
	elif file in ('nul_name', 'no_folder_path', 'lone_surrogate'):
		with open(path, 'w') as f:
			json.dump({'v': 1, 'inner_mounts': ['d2/', {'nul_name': 'd3\x00/', 'no_folder_path': '../d3/', 'lone_surrogate': 'd3\ud800/'}[file]]}, f)
	begun, real_begin = [], rv.VaultManifest.begin
	def begin(self, *args, **kwargs):
		begun.append(args)
		return real_begin(self, *args, **kwargs)
	monkeypatch.setattr(rv.VaultManifest, 'begin', begin)
	before = _vault_as_it_is(job)
	reached = []
	with monkeypatch.context() as patched:
		if file == 'eio':
			real = rv.read_inner_mounts_file
			def failing(*args, **kwargs):
				if not reached:
					reached.append(args)
					raise OSError(errno.EIO, os.strerror(errno.EIO))
				return real(*args, **kwargs)
			patched.setattr(rv, 'read_inner_mounts_file', failing)
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
	if file == 'eio':
		assert reached == [(vault,)]
		want = f'cannot place the change list of {named}: {path} cannot be read: {os.strerror(errno.EIO)}: {rv.INNER_MOUNTS_WAY_OUT}{rv.KEEP_CUT_FOLDER}'
	else:
		with pytest.raises(ValueError) as bad:
			rv.read_inner_mounts_file(vault)
		want = f'cannot place the change list of {named}: {path} cannot be read ({bad.value}): {rv.INNER_MOUNTS_WAY_OUT}{rv.KEEP_CUT_FOLDER}'
	assert refused.value.reason == want and not refused.value.permanent
	# (the scan's own, empty, as it asks for the write lock)
	assert begun == [()] and _vault_as_it_is(job) == before
	if file != 'eio':
		rv.keep_inner_mounts_file(vault, ['d2/', 'd3/'])
	_placed(job, rv.get_vault_info(vault))
	assert len(begun) > 2 and _named_and_set(job)[1] == ['d2/', 'd3/']


@pytest.mark.unit
def test_a_placement_whose_database_write_fails_leaves_no_transaction_open(job, root_records, monkeypatch):  # test 5 (e)
	# FAILS: on Task 1's commit the stand-in is never reached, its placement writing no set (0.56.1 rolls V3 forward instead): 'DID NOT RAISE'.
	# Spec 1, the companion, test 5 (e): V3's set ['d2/', 'd3/'] in the job vault's file, V2's ['d2/'] in the database;
	# VaultManifest.set_inner_mounts() raising sqlite3.OperationalError once (asserted reached; the real method back before the next scan),
	# through a vault database the test opened: the placement's failure ('cannot place the change list of V3: <the error>'), not permanent,
	# its transaction rolled back (in_transaction False), nothing changed (current_version, every list's name, the database's bytes); the
	# next scan places V3, the database's set the file's
	vault = job.job_vault
	_cut_with_inner_disks(job, monkeypatch, ['d2/'], ['d3/'])
	named = os.path.basename(folder_of(job, 3))
	manifest = rv.VaultManifest(vault)
	try:
		before = _vault_as_it_is(job)
		reached = []
		with monkeypatch.context() as patched:
			real = rv.VaultManifest.set_inner_mounts
			def failing(self, rels):
				if not reached:
					reached.append(rels)
					raise sqlite3.OperationalError('disk I/O error')
				return real(self, rels)
			patched.setattr(rv.VaultManifest, 'set_inner_mounts', failing)
			with pytest.raises(rv.VaultScanError) as refused:
				rv.get_vault_info(vault, manifest)
		assert reached == [['d2/', 'd3/']]
		assert refused.value.reason == f'cannot place the change list of {named}: disk I/O error{rv.KEEP_CUT_FOLDER}' and not refused.value.permanent
		assert not manifest.in_transaction and _vault_as_it_is(job) == before
	finally:
		manifest.close()
	_placed(job, rv.get_vault_info(vault))
	assert _named_and_set(job)[1] == ['d2/', 'd3/']


@pytest.mark.unit
def test_only_the_disks_of_a_pool_that_root_or_the_daemon_serves_are_asked(tmp_path, monkeypatch):
	# FAILS: the disks of another user's pool are asked, by the watcher's walk (disks_to_ask()) and by a batch's comparison (PoolGuard.tell). Judged by the table
	# they were given: a second read of it, which fails here, would tell of no pool who serves it
	point, table_file = '/srv/m/alice/p', tmp_path / 'mountinfo'
	monkeypatch.setattr(rv, 'read_pool_branches', lambda pool: ['/closed'])
	def asked(options):
		table_file.write_text(f'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:40 / {point} rw - fuse.mergerfs x {options}\n')
		monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(table_file))
		table = rv.read_mount_table()
		monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(tmp_path / 'absent'))
		state = rv.PoolState(point, (('/closed', None),), None, None)
		return rv.disks_to_ask(table, None, {point: table[1][1]}, {point: state}) is not None, rv.PoolGuard([point], mount_table=table).tell is not None
	assert [asked(options) for options in ('rw,user_id=1234,group_id=1234,allow_other', 'rw,user_id=0,group_id=0,allow_other', f'rw,user_id={os.geteuid()},group_id=0', 'rw')] \
		== [(False, False), (True, True), (True, True), (True, True)]


class _ByName:
	'''A listing of os.scandir()'s in the order of its names, or in the one that first gives them.'''
	def __init__(self, listing, first):
		self.close, self.entries = listing.close, iter(sorted(listing, key=lambda entry: first(entry.name)))

	def __iter__(self):
		return self.entries

	def __enter__(self):
		return self

	def __exit__(self, *_):
		self.close()


class _Mounts:
	'''
	Mounts inside the monitored folder as the watcher meets them, each a folder shown at a path: where the watcher looks (its walks, the watches it asks for) a path at or below a mount is the shown folder's, and the events are the kernel's
	own, which gives a folder one watch, whatever names it has. The folder shown is one of the monitored folder, one outside it on the same disk, or one of another disk (disk). The walks go by name.
	mounts: (number in the table, path below the monitored folder, folder shown), in the order they were made. queued: (event, path below the monitored folder) of all that the watcher queued; lines: what it logged;
	walks: how often it walked the whole tree since the start; moment: called once, right before the watcher follows the next table.
	'''
	def __init__(self, job, monkeypatch, table, skip_list=None, first=lambda name: name, control=None):
		self.job, self.table, self.skip_list, self.control, self.monkeypatch = job, table, skip_list, control, monkeypatch
		self.m, top = job.monitor.rstrip('/'), os.path.dirname(job.monitor.rstrip('/'))
		self.outside, self.disk = os.path.join(top, 'outside'), os.path.join(top, 'the-disk')
		for folder in (self.outside, self.disk):
			os.makedirs(os.path.join(folder, 'sub'))
		self.mounts, self.number, self.queued, self.lines, self.walks, self.moment = [], 40, [], [], -1, None
		self.reads = self.busy = 0
		self.taken, self.watches = None, {}
		self.add, self.stat, scandir = rv.inotify_simple.INotify.add_watch, os.stat, os.scandir
		append, walk, read, follow = rv.ChangeEventQueue.append, rv.initializeFolderWatchers, rv.inotify_simple.INotify.read, rv.follow_inner_mounts
		def noted(queue, event):
			self.queued.append((event.event, os.path.relpath(event.path, self.m)))
			append(queue, event)
		def walked(inotify, path, watches, irm, mask, *args, **kwargs):
			self.walks += path == job.monitor
			self.inotify, self.watches, self.mask = inotify, watches, mask
			return walk(inotify, path, watches, irm, mask, *args, **kwargs)
		def was_read(inotify, *args, **kwargs):
			events = read(inotify, *args, **kwargs)
			self.reads += 1
			if events:
				self.busy = self.reads
			return events
		def followed(inotify, path, mount_table, *args, **kwargs):
			if self.moment is not None:
				moment, self.moment = self.moment, None
				moment()
			queued = follow(inotify, path, mount_table, *args, **kwargs)
			self.taken, self.busy = mount_table, self.reads
			return queued
		monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', lambda inotify, path, mask: self.add(inotify, self.real(path), mask))
		monkeypatch.setattr(rv.inotify_simple.INotify, 'read', was_read)
		monkeypatch.setattr(os, 'scandir', lambda path='.': _ByName(scandir(path), first) if isinstance(path, int) else scandir(self.real(path)))
		for name in ('stat', 'lstat', 'open'):
			monkeypatch.setattr(os, name, lambda path, *args, look=getattr(os, name), **kwargs: look(self.real(path), *args, **kwargs))
		mounts = self
		class Shown(rv.Opened):
			# a walk opens a mount point name by name from the folder above, which would find the folder that the mount covers
			__slots__ = ()
			def __init__(opened, path, root):
				real = mounts.real(path)
				super().__init__(real, root if real.startswith(root) else os.path.dirname(real))
				opened.name = path.rstrip('/')
		monkeypatch.setattr(rv, 'Opened', Shown)
		monkeypatch.setattr(rv.ChangeEventQueue, 'append', noted)
		monkeypatch.setattr(rv, 'initializeFolderWatchers', walked)
		monkeypatch.setattr(rv, 'follow_inner_mounts', followed)
		monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: self.lines.append(message))
		# a wait for the watcher is some reads of it, each as long as this where nothing comes
		monkeypatch.setattr(rv, 'POLL_WAIT_SECONDS', 0.001)

	def __enter__(self):
		self.thread, self.queue, self.lock = _start(self.job, skip_list=self.skip_list, watch=functools.partial(Session.watch, job=self.control))
		return self

	def __exit__(self, *_):
		rv.GREEN_LIGHT.clear()
		self.thread.join(timeout=3)
		rv.GREEN_LIGHT.set()

	# a Session's: the watcher reads nothing of what the block does before the block ends
	unread = Session.unread

	def at(self, rel):
		return os.path.join(self.m, rel)

	def seen(self):
		'''The mounts that no later one hides.'''
		return [mount for n, mount in enumerate(self.mounts) if not any((mount[1] + '/').startswith(later[1] + '/') for later in self.mounts[n + 1:])]

	def real(self, path):
		'''The folder or file that path leads to beneath the mounts, itself where it is below none.'''
		if not isinstance(path, str) or not path.startswith(self.m + '/'):
			return path
		rel = path[len(self.m) + 1:].rstrip('/')
		over = max((mount for mount in self.seen() if (rel + '/').startswith(mount[1] + '/')), key=lambda mount: len(mount[1]), default=None)
		return path if over is None else over[2] + rel[len(over[1]):]

	def write(self, tell=True):
		'''Has the mount table say what is mounted, and the watcher told that it changed.'''
		# the kernel's table names a mount point by its real path, whatever link the monitored folder is given through
		disk, top = self.disk + '/', os.path.realpath(self.m)
		self.table.write(*(f'{number} 22 {"8:17" if (folder + "/").startswith(disk) else "8:1"} {(folder[len(self.disk):] or "/") if (folder + "/").startswith(disk) else folder} {os.path.join(top, point)} rw - ext4 /dev/x rw\n'
			for number, point, folder in self.mounts), tell=tell)

	def now(self, there, anew=()):
		'''The mounts from now on, {path: folder shown}, in the order they were made; one that was there already keeps its number in the table, but for a path of anew.'''
		numbers = {(point, folder): number for number, point, folder in self.mounts if point not in anew}
		self.mounts = [(numbers.get((point, folder), self.number + n), point, folder) for n, (point, folder) in enumerate(there.items(), 1)]
		self.number += len(there)
		self.write()

	def renamed(self, old, new):
		'''A folder of the tree gets another name, and so does the path of each mount below it, and what the table says of a mount that shows it or a folder in it: to whoever reads the table next, as nobody is told that it changed.'''
		def now_at(path, old, new):
			return new + path[len(old):] if (path + '/').startswith(old + '/') else path
		self.mounts = [(number, now_at(point, old, new), now_at(folder, self.at(old), self.at(new))) for number, point, folder in self.mounts]
		self.write(tell=False)
		os.rename(self.at(old), self.at(new))

	def settled(self, table=True):
		'''The watcher took the newest table, which it need not have without table, and its last reads found nothing more.'''
		began, newest = self.reads, rv.current_mount_table()
		wait_until(lambda: (self.taken == newest or not table) and self.reads - max(began, self.busy) > 3, interval=0.001, message='the watcher does not come to rest')

	def backed_up(self):
		'''A backup took all that is queued.'''
		self.settled()
		while self.queue:
			with self.lock:
				self.queue.take()
			self.settled()

	def brings(self, there, anew=()):
		'''What the watcher queues for these mounts, after a backup took what was queued.'''
		self.backed_up()
		self.queued.clear()
		self.lines.clear()
		self.now(there, anew)
		self.settled()
		return list(self.queued)

	def told(self, folder, name):
		'''Makes the file name in folder, after a backup took what was queued, and returns the path below the monitored folder that the watcher queued it at, or None.'''
		self.backed_up()
		open(os.path.join(folder, name), 'w').close()
		self.settled()
		return next((path for _, path in self.queued if os.path.basename(path) == name), None)


@pytest.mark.inotify
@pytest.mark.parametrize('name, bound', [('mnt', 'while it runs'), ('mnt', 'before the start'), ('amnt', 'before the start')])
def test_a_folder_is_watched_again_once_the_bind_mount_that_showed_it_too_goes(job, monkeypatch, fake_mount_table, name, bound):
	# FAILS at mnt where the look at also_shown()'s places is left out (nothing tells of data/two): data's one watch had the mount's name, and went with it. data alone is watched again and compared, as what changed there was told under the
	# mount's name; no other folder is walked. Where the start's walk met the mount first, the watch has data's own name and stays: compared all the same, as nothing kept says which it was
	seed_monitor(job, {'data/sub/': None, f'{name}/': None})
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	data = mounts.at('data')
	if bound == 'before the start':
		mounts.now({name: data})
	with mounts:
		mounts.now({name: data})
		assert mounts.told(data, 'one') == ('mnt/one' if name == 'mnt' else 'data/one')
		brought = mounts.brings({})
		assert [mounts.told(data, 'two'), mounts.told(data + '/sub', 'three')] == ['data/two', 'data/sub/three']
		assert brought == [('scan', name), ('scan', 'data')] and mounts.walks == 0
		assert [line for line in mounts.lines if 'showed was at' in line] == [f'What {mounts.at(name)} showed was at {data}, watching {data} again and comparing it with the vault']


@pytest.mark.inotify
@pytest.mark.parametrize('what', ['a folder outside', 'a disk of its own'])
def test_a_mount_that_showed_nothing_of_the_tree_goes_with_no_comparison_of_it(job, monkeypatch, fake_mount_table, what):
	# FAILS where the disk alone decides: a container's volume bound from the monitored folder's own disk would have the tree walked and compared at each restart
	seed_monitor(job, {'data/sub/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		folder = mounts.outside if what == 'a folder outside' else mounts.disk
		for there in ({'mnt': folder}, {}, {'mnt': folder}, {'mnt': folder}, {}):
			assert mounts.brings(there, anew=('mnt',)) == [('scan', 'mnt')]
		assert mounts.walks == 0 and [mounts.told(mounts.at('data/sub'), 'one'), mounts.told(mounts.at('mnt'), 'two')] == ['data/sub/one', 'mnt/two']


@pytest.mark.inotify
def test_a_mount_that_goes_beside_a_bind_mount_leaves_its_name_alone(job, monkeypatch, fake_mount_table):
	# pin: the umount of another folder of the same disk moves no watch and compares nothing of data, and data is watched and compared once its own mount goes
	seed_monitor(job, {'data/sub/': None, 'mnt/': None, 'volume/': None})
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	bind = {'mnt': mounts.at('data')}
	mounts.now(bind)
	with mounts:
		assert mounts.told(mounts.at('data'), 'one') == 'mnt/one'
		assert [mounts.brings({**bind, 'volume': mounts.outside}), mounts.brings(bind)] == [[('scan', 'volume')]] * 2
		assert mounts.told(mounts.at('data'), 'two') == 'mnt/two'
		brought = mounts.brings({})
		assert mounts.told(mounts.at('data'), 'three') == 'data/three' and brought == [('scan', 'mnt'), ('scan', 'data')]


@pytest.mark.inotify
@pytest.mark.parametrize('moment', ['a folder is made in the tree as it goes', 'a folder in it is renamed as it is made anew'])
def test_what_changes_as_a_mount_from_outside_goes_brings_no_comparison(job, monkeypatch, fake_mount_table, moment):
	# pin: neither a watch that is added in that moment nor one that is met at another name of the same mount counts as one that the tree lost
	seed_monitor(job, {'work/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'mnt': mounts.outside})
		mounts.backed_up()
		if moment.startswith('a folder is made'):
			mounts.moment = lambda: os.mkdir(mounts.at('work/new'))
			assert mounts.brings({}) == [('scan', 'mnt'), ('create', 'work/new')]
		else:
			mounts.moment = lambda: os.rename(mounts.outside + '/sub', mounts.outside + '/other')
			assert 'full_scan' not in dict(mounts.brings({'mnt': mounts.outside}, anew=('mnt',)))
			assert mounts.told(mounts.outside + '/other', 'one') == 'mnt/other/one'
		assert mounts.walks == 0


@pytest.mark.inotify
@pytest.mark.parametrize('then', ['a chmod of it', 'removed and made again'])
def test_the_monitored_folder_bound_inside_itself_keeps_its_watch(job, monkeypatch, fake_mount_table, then):
	# FAILS where the root's watch goes with the mount and no new watch of the tree follows: the watcher goes on knowing the old one, so a chmod of the monitored folder is told nowhere, and one removed and made again is not
	# noticed, with nothing watched and no line
	seed_monitor(job, {'data/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'mnt': mounts.m})
		assert mounts.told(mounts.m, 'one') == 'mnt/one'
		brought = mounts.brings({})
		assert [mounts.told(mounts.m, 'two'), mounts.told(mounts.at('data'), 'three')] == ['two', 'data/three'] and ('full_scan', '.') in brought
		mounts.queued.clear()
		if then == 'a chmod of it':
			os.chmod(job.monitor, 0o700)
			wait_until(lambda: ('attrib', '.') in mounts.queued, timeout=5, message='the chmod was not told')
		else:
			shutil.rmtree(job.monitor)
			os.mkdir(job.monitor)
			wait_until(lambda: ('self_destruct', '.') in mounts.queued, timeout=5, message='the monitored folder went and came unnoticed')


@pytest.mark.inotify
def test_the_monitored_folder_given_through_a_link_is_walked_through_it_once_a_bind_mount_of_it_goes(job, monkeypatch, fake_mount_table):
	# FAILS where the walk of the monitored folder, which the mount showed a second time, does not follow the link that it is given through: a line says that its watch could not be added
	real = job.monitor.rstrip('/') + '-real'
	os.rename(job.monitor, real)
	os.symlink(real, job.monitor)
	seed_monitor(job, {'data/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'mnt': real})
		assert mounts.told(real, 'one') == 'mnt/one'
		brought = mounts.brings({})
		assert ('full_scan', '.') in brought and not [line for line in mounts.lines if line.startswith('Failed to add watch')]
		assert [mounts.told(real, 'two'), mounts.told(mounts.at('data'), 'three')] == ['two', 'data/three']


@pytest.mark.inotify
def test_a_bind_of_a_folder_of_an_inner_disk_is_watched_again_where_the_disk_goes_first(job, monkeypatch, fake_mount_table):
	# FAILS without also_shown(): the watches of what the bind mount still shows had the disk's name. (amnt sorts before disk: the start's walk leaves them there, and the look at a mount that stayed is done before the disk's go)
	seed_monitor(job, {'amnt/': None, 'disk/': None})
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	folder = mounts.disk + '/sub'
	mounts.now({'disk': mounts.disk, 'amnt': folder})
	with mounts:
		assert mounts.told(folder, 'one') == 'disk/sub/one'
		brought = mounts.brings({'amnt': folder})
		assert mounts.told(folder, 'two') == 'amnt/two' and brought == [('scan', 'disk'), ('scan', 'amnt')]


@pytest.mark.inotify
@pytest.mark.parametrize('what', ['amnt hides the folder that bmnt shows', 'bmnt hides the folder that amnt shows', 'each shows the folder that holds the other'])
def test_two_mounts_that_go_in_one_table_leave_each_folder_watched(job, monkeypatch, fake_mount_table, what):
	# FAILS where a mount's folder is looked for before every watch that goes has gone, or not at all: which of the two comes first by its name then decides whether a folder is left with no watch, and no line
	hider, bound = what[:4], 'bmnt' if what.startswith('amnt') else 'amnt'
	seed_monitor(job, {'amnt/data/sub/': None, 'bmnt/data/sub/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		if what.startswith('each'):
			there = {'amnt/data': mounts.at('bmnt'), 'bmnt/data': mounts.at('amnt')}
			folders = ['amnt', 'amnt/data', 'amnt/data/sub', 'bmnt', 'bmnt/data', 'bmnt/data/sub']
		else:
			there = {bound: mounts.at(f'{hider}/data'), hider: mounts.outside}
			folders = [f'{hider}/data', f'{hider}/data/sub']
		for n in range(1, len(there) + 1):
			mounts.now(dict(list(there.items())[:n]))
			mounts.settled()
		mounts.brings({})
		assert 'full_scan' not in dict(mounts.queued) and mounts.walks == 0
		assert [mounts.told(mounts.at(folder), str(n)) for n, folder in enumerate(folders)] == [f'{folder}/{n}' for n, folder in enumerate(folders)]


@pytest.mark.inotify
@pytest.mark.parametrize('old, new', [('amnt', 'bmnt'), ('bmnt', 'amnt')])
def test_a_disk_moved_to_another_path_is_watched_there(job, monkeypatch, fake_mount_table, old, new):
	# FAILS to amnt, the name that sorts first, where the paths that changed themselves are left out of the places looked at: its walk met the watches while they still had the old name, and they went with that
	seed_monitor(job, {'amnt/': None, 'bmnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({old: mounts.disk})
		assert mounts.told(mounts.disk + '/sub', 'one') == f'{old}/sub/one'
		brought = mounts.brings({new: mounts.disk})
		assert [mounts.told(mounts.disk, 'two'), mounts.told(mounts.disk + '/sub', 'three')] == [f'{new}/two', f'{new}/sub/three']
		assert set(brought) == {('scan', old), ('scan', new)}


@pytest.mark.inotify
def test_a_folder_is_watched_again_once_a_disk_hides_the_bind_mount_that_showed_it_too(job, monkeypatch, fake_mount_table):
	# FAILS where only the mounts that left the table are asked for what they showed: the table goes on naming the hidden one, and data's watch, which had its name, goes with what the disk hides
	seed_monitor(job, {'data/sub/': None, 'box/mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		data = mounts.at('data')
		mounts.now({'box/mnt': data})
		assert mounts.told(data, 'one') == 'box/mnt/one'
		brought = mounts.brings({'box/mnt': data, 'box': mounts.disk})
		assert [mounts.told(data, 'two'), mounts.told(data + '/sub', 'three')] == ['data/two', 'data/sub/three']
		assert brought == [('scan', 'box'), ('scan', 'data')]


@pytest.mark.inotify
@pytest.mark.parametrize('when', ['while it is mounted', 'in the moment it is mounted'])
@pytest.mark.parametrize('what', ['the folder that holds the mount', 'the folder that it shows'])
def test_a_folder_renamed_while_a_mount_is_below_it_or_shows_it_is_watched_once_that_goes(job, monkeypatch, fake_mount_table, what, when):
	# FAILS where the table is not read again after a folder's rename, which changes what the table says and tells nobody (but where the shown folder is renamed later on: its watch goes with it): the umount is looked for at the old
	# path, and the folder it uncovers has no watch; or the table that told of the mount names the shown folder by its old name, or the mount at a path that is gone, and the shown folder has no watch once the mount goes
	seed_monitor(job, {'data/sub/': None, 'box/mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		old = 'box' if what == 'the folder that holds the mount' else 'data'
		def renamed():
			mounts.renamed(old, old + '.old')
		# (the start's own table is taken: what the monitor hands over next is the mount's, once)
		mounts.settled()
		if when == 'in the moment it is mounted':
			mounts.moment = renamed
		mounts.now({'box/mnt': mounts.at('data')})
		if when == 'while it is mounted':
			mounts.settled()
			renamed()
		wait_until(lambda: mounts.moment is None, timeout=5, message='the watcher did not take the table')
		# (its reads alone: whether it takes the table that the rename changed is what is tested)
		mounts.settled(table=False)
		mounts.now({})
		folders = ['box.old/mnt', 'data', 'data/sub'] if old == 'box' else ['box/mnt', 'data.old', 'data.old/sub']
		assert [mounts.told(mounts.at(folder), str(n)) for n, folder in enumerate(folders)] == [f'{folder}/{n}' for n, folder in enumerate(folders)]


@pytest.mark.inotify
def test_a_folder_renamed_right_as_the_bind_mount_that_showed_it_goes_is_watched(job, monkeypatch, fake_mount_table):
	# FAILS where only the paths that the table names are looked at: it names the folder by its old name, and its watch, which the rename's walk met at the new one, still has the mount's name in a busy tree, as settle() waits for a read
	# that leaves no event behind
	seed_monitor(job, {'data/sub/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'mnt': mounts.at('data')})
		mounts.backed_up()
		busy = [True]
		queued_events = rv.queued_events
		monkeypatch.setattr(rv, 'queued_events', lambda inotify: busy[0] or queued_events(inotify))
		mounts.queued.clear()
		mounts.mounts = []
		mounts.write(tell=False)
		mounts.renamed('data', 'data.old')
		mounts.settled()
		busy[0] = False
		# (the folder alone: what is in it is looked at with it)
		assert [event for event in mounts.queued if event[0] == 'scan'] == [('scan', 'mnt'), ('scan', 'data.old')]
		assert [mounts.told(mounts.at('data.old'), 'one'), mounts.told(mounts.at('data.old/sub'), 'two')] == ['data.old/one', 'data.old/sub/two']


@pytest.mark.inotify
@pytest.mark.parametrize('first', ['the rename is read', 'a table is handed over'])
def test_a_backup_is_told_of_a_disk_that_a_rename_took_to_another_path(job, monkeypatch, fake_mount_table, first):
	# FAILS where the watcher alone gets the table that it reads after a rename: the disk unmounted again before the monitor's next one, a backup that met its files at the new path meanwhile takes the bare folder there for an emptied one.
	# [a table is handed over] FAILS where the old path stays in what left: the job is told of the new path before the watcher has read the rename, so the old one counts as a mount that went
	seed_monitor(job, {'box/usb/': None})
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	with _Mounts(job, monkeypatch, fake_mount_table, control=control) as mounts:
		mounts.now({'box/usb': mounts.disk})
		mounts.settled()
		if first == 'a table is handed over':
			with mounts.unread():
				mounts.renamed('box', 'box.old')
				_a_table_waits(monkeypatch, fake_mount_table.monitor)
		else:
			mounts.renamed('box', 'box.old')
		mounts.settled(table=False)
		# the old path goes as the new one comes, and is not one that left
		assert control.inner_mounts_seen() == {'box.old/usb/'} and not control.inner_mounts_left()


@pytest.mark.inotify
@pytest.mark.parametrize('way', ['to another name', 'by way of a folder that the skip list leaves out'])
def test_a_folder_renamed_over_and_over_leaves_the_job_one_path_for_the_mount_in_it(job, monkeypatch, fake_mount_table, way):
	# FAILS where the job keeps the mount's path under each name that the folder has had, in what it has seen and in what left, until its next batch
	seed_monitor(job, {'box/usb/': None, 'skip/': None})
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	with _Mounts(job, monkeypatch, fake_mount_table, skip_list=rv.SkipList(job.monitor, ['skip/']), control=control) as mounts:
		mounts.now({'box/usb': mounts.disk})
		mounts.settled()
		name = 'box'
		for n in range(100):
			if way != 'to another name':
				mounts.renamed(name, 'skip/held')
				name = 'skip/held'
			mounts.renamed(name, f'box{n}')
			name = f'box{n}'
		mounts.settled(table=False)
		assert control.inner_mounts_seen() == {'box99/usb/'} and not control.inner_mounts_left()


@pytest.mark.inotify
@pytest.mark.parametrize('bound', ['while it runs', 'before the start'])
@pytest.mark.parametrize('name', ['mnt', 'amnt'])
def test_a_folder_moved_out_of_the_tree_while_a_mount_shows_it_is_watched_there_from_the_next_table(job, monkeypatch, fake_mount_table, name, bound):
	# pin: its watch had its own name, and went with that. The monitor reads the table anew each FS_RECHECK_SECONDS, and it names the folder by its new path then, as of a mount that was replaced
	seed_monitor(job, {'data/sub/': None, name + '/': None})
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	if bound == 'before the start':
		mounts.now({name: mounts.at('data')})
	with mounts:
		mounts.now({name: mounts.at('data')})
		mounts.backed_up()
		mounts.renamed('data', mounts.outside + '/data')
		mounts.settled(table=False)
		fake_mount_table.monitor.wake()
		assert [mounts.told(mounts.outside + '/data', 'one'), mounts.told(mounts.outside + '/data/sub', 'two')] == [name + '/one', name + '/sub/two']


@pytest.mark.inotify
@pytest.mark.parametrize('left_out', ['/data/', '/data/sub/'])
def test_a_folder_that_the_skip_list_leaves_out_is_not_watched_once_its_bind_mount_goes(job, monkeypatch, fake_mount_table, left_out):
	# FAILS where the skip list is not asked about the folder itself: a walk asks it only of what is below the folder it starts at
	seed_monitor(job, {'data/sub/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table, skip_list=rv.SkipList(job.monitor, [left_out])) as mounts:
		data = mounts.at('data')
		mounts.now({'mnt': data})
		assert mounts.told(data, 'one') == 'mnt/one'
		watched = left_out == '/data/sub/'
		brought = mounts.brings({})
		assert [mounts.told(data, 'two'), mounts.told(data + '/sub', 'three')] == ['data/two' if watched else None, None]
		assert brought == [('scan', 'mnt')] + [('scan', 'data')] * watched


@pytest.mark.inotify
@pytest.mark.parametrize('by_then', ['gone', 'a link'])
def test_a_folder_that_is_none_by_the_time_its_bind_mount_goes_is_passed_over(job, monkeypatch, fake_mount_table, by_then):
	# FAILS where the folder that the table names is not looked at: a line and a comparison of what is not there, and a link followed to a folder outside
	seed_monitor(job, {'data/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		data = mounts.at('data')
		def goes():
			os.rename(data, mounts.outside + '/data')
			if by_then == 'a link':
				os.symlink(mounts.outside + '/data', data)
		mounts.now({'mnt': data})
		mounts.backed_up()
		mounts.moment = goes
		brought = mounts.brings({})
		assert ('scan', 'mnt') in brought and ('scan', 'data') not in brought and not [line for line in mounts.lines if 'showed was at' in line]
		assert mounts.told(mounts.outside + '/data', 'one') is None


@pytest.mark.inotify
@pytest.mark.parametrize('then', ['the bind mount goes', 'the next table is read'])
def test_a_link_in_place_of_a_folder_above_one_that_a_mount_shows_stays_a_link(job, session, monkeypatch, fake_mount_table, then):
	# FAILS where the folder that the table names is looked at through a link that stands above it: the next version then does not hold the link
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	one = session({'top/data/f': 'old', 'mnt/': None})
	mounts.now({'mnt': mounts.at('top/data')})
	mounts.settled()
	one.back_up_next()
	# mv top <outside>/top; ln -s <outside>/top top: the mount goes on showing data, by its new path, which the table has for whoever reads it next
	moved = mounts.outside + '/top'
	mounts.mounts = [(number, point, moved + '/data') for number, point, _ in mounts.mounts]
	mounts.write(tell=False)
	os.rename(mounts.at('top'), moved)
	os.symlink(moved, mounts.at('top'))
	one.back_up_next()
	mounts.lines.clear()
	if then == 'the bind mount goes':
		mounts.now({})
	else:
		fake_mount_table.monitor.wake()
	mounts.settled()
	one.back_up_next()
	assert version_view(job)['top'] == live_view(job)['top'] and live_view(job)['top'][0] == 'l'
	assert not [line for line in mounts.lines if 'showed was at' in line] and not [path for path in mounts.watches.values() if path.startswith(mounts.at('top') + '/')]


@pytest.mark.inotify
@pytest.mark.parametrize('bound', ['while it runs', 'before the start'])
@pytest.mark.parametrize('spelled', ['top/DATA', 'TOP/data'])
def test_a_folder_that_a_bind_mount_names_by_another_spelling_is_watched_by_its_listed_name(job, monkeypatch, fake_mount_table, spelled, bound):
	# FAILS where the folder that the table names is walked as it names it: on a filesystem that takes both spellings for one, a change is told under a second folder, top/DATA/ or TOP/, and the listed one stays as it was
	seed_monitor(job, {'top/data/sub/': None, 'mnt/': None})
	folding = Folding(monkeypatch, os.path.realpath(job.monitor), 'casefold')
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	real = mounts.real
	monkeypatch.setattr(mounts, 'real', lambda path: folding.spelled(real(path)))
	data, bind = mounts.at('top/data'), {'mnt': mounts.at(spelled)}
	if bound == 'before the start':
		mounts.now(bind)
	with mounts:
		mounts.now(bind)
		brought = mounts.brings({})
		assert [mounts.told(data, 'one'), mounts.told(data + '/sub', 'two')] == ['top/data/one', 'top/data/sub/two']
		assert brought == [('scan', 'mnt'), ('full_scan', '.')] and mounts.walks == 1
		assert [line for line in mounts.lines if 'showed was at' in line] == [f'What {mounts.at("mnt")} showed was at {bind["mnt"]}, watching {job.monitor} again and comparing it with the vault']


@pytest.mark.inotify
def test_a_level_above_a_shown_folder_that_cannot_be_listed_counts_as_listed(job, monkeypatch, fake_mount_table):
	# pin: the listing that is asked for the spelling is no more than that. Where it fails, the folder is watched at its own name, as the look after it says what it is
	seed_monitor(job, {'top/data/sub/': None, 'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		data = mounts.at('top/data')
		mounts.now({'mnt': data})
		mounts.backed_up()
		scandir = os.scandir
		def refused(path='.'):
			if path == mounts.at('top'):
				raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
			return scandir(path)
		monkeypatch.setattr(os, 'scandir', refused)
		assert mounts.brings({}) == [('scan', 'mnt'), ('scan', 'top/data')] and mounts.walks == 0
		assert mounts.told(data, 'one') == 'top/data/one'


@pytest.mark.inotify
def test_a_mount_table_that_is_older_than_the_one_it_replaced_is_read_again_as_it_is_taken(job, monkeypatch, fake_mount_table):
	# FAILS where the loop follows the table that was stored last: the one read after a folder's rename can be stored after the monitor's newer one, and a mount that went since is then followed at the next minute's table only
	seed_monitor(job, {'mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'mnt': mounts.disk})
		mounts.backed_up()
		older = rv.current_mount_table()
		mounts.lines.clear()
		mounts.mounts = []
		mounts.write(tell=False)
		for store in list(fake_mount_table.monitor.subscribers.values()):
			store(older)
		# (its reads alone: whether it follows the table that is, not the one it was handed, is what is tested)
		mounts.settled(table=False)
		assert f'Inner mount {mounts.at("mnt")} unmounted, watching what is there now and comparing it with the vault' in mounts.lines


@pytest.mark.inotify
@pytest.mark.parametrize('moved', ['out of the tree', 'to another name in it'])
def test_a_link_in_place_of_a_folder_above_a_mount_point_stays_a_link(job, session, monkeypatch, fake_mount_table, moved):
	# FAILS where the mount point's path is walked and compared whatever stands above it: the next version then does not hold the link
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	one = session({'box/mnt/': None, 'keep': 'k'})
	mounts.now({'box/mnt': mounts.disk})
	mounts.settled()
	one.back_up_next()
	new = os.path.join(mounts.outside, 'box') if moved == 'out of the tree' else 'box2'
	# mv box <new>; ln -s <new> box: the mount point goes along, and the table that is read after it names it there
	mounts.renamed('box', new)
	os.symlink(new, mounts.at('box'))
	mounts.queued.clear()
	fake_mount_table.monitor.wake()
	mounts.settled()
	one.back_up_next()
	assert ('scan', 'box/mnt') not in mounts.queued and not [path for path in mounts.watches.values() if path.startswith(mounts.at('box') + '/')]
	assert version_view(job)['box'][0] == 'l'


@pytest.mark.inotify
@pytest.mark.parametrize('seed', range(40))
def test_random_mounts_leave_every_folder_watched_and_every_change_compared(job, monkeypatch, fake_mount_table, seed):
	'''
	Up to three mounts, umounts (umount -R too), moves and mounts made anew in one table, of folders of the tree, the tree whole, folders outside it and another disk, nested, crossed and hidden, in walks of any order. After each table:
	every folder that the tree shows has its watch, at a path that shows it; what was told of a folder is in the vault at one path that shows it still, or that path is compared; and the whole tree is compared only where a mount that came or
	went showed all of it.
	'''
	rng = random.Random(seed)
	tree, points = ['a/x/sub', 'a/y', 'b/x', 'b/y', 'c/x/sub', 'd'], ['a', 'a/x', 'a/y', 'b', 'b/x', 'c', 'c/x', 'd']
	seed_monitor(job, {rel + '/': None for rel in tree})
	order = rng.sample(['a', 'b', 'c', 'd', 'x', 'y', 'sub'], 7)
	mounts = _Mounts(job, monkeypatch, fake_mount_table, first=order.index)
	for top in (mounts.outside, mounts.disk):
		os.makedirs(top + '/x/sub')
		os.makedirs(top + '/y')
		os.rmdir(top + '/sub')
	shown = [mounts.m] + [mounts.at(rel) for rel in [*tree, 'a', 'b', 'c', 'a/x', 'c/x']] * 2 + [top + rel for top in (mounts.outside, mounts.disk) for rel in ('', '/x', '/y')]
	def mount(point, folder):
		# the path is a folder now, whatever is mounted above it
		if stat.S_ISDIR(mode_of(mounts.real(mounts.at(point)))):
			mounts.number += 1
			mounts.mounts.append((mounts.number, point, folder))
	def mode_of(path):
		try:
			return mounts.stat(path).st_mode
		except OSError:
			return 0
	def change():
		what, seen = rng.choice(['mount'] * 3 + ['umount'] * 3 + ['umount -R', 'made anew', 'moved']), mounts.seen()
		if what == 'mount' or not seen:
			mount(rng.choice(points), rng.choice(shown))
			return
		one = rng.choice(seen)
		# the kernel takes no mount away while another stays mounted in it, so whatever takes one away takes those in it too
		for gone in [other for other in seen if (other[1] + '/').startswith(one[1] + '/')]:
			mounts.mounts.remove(gone)
		if what in ('made anew', 'moved'):
			mount(one[1] if what == 'made anew' else rng.choice(points), one[2])
	def names():
		'''{folder: the paths in the tree that show it}'''
		found = {}
		def walk(path):
			folder = mounts.real(path)
			found.setdefault(folder, set()).add(path)
			for name in os.listdir(folder):
				if stat.S_ISDIR(mode_of(mounts.real(f'{path}/{name}'))):
					walk(f'{path}/{name}')
		walk(mounts.m)
		return found
	def told_at(folder):
		'''The path that the folder's watch has, or None.'''
		watch = mounts.add(mounts.inotify, folder, mounts.mask)
		if watch in mounts.watches:
			return mounts.watches[watch].rstrip('/')
		mounts.inotify.rm_watch(watch)
	def whole():
		return {mount for mount in mounts.mounts if mount[2] == mounts.m}
	if rng.random() < 0.6:
		change()
		mounts.write()
	# {folder: [the paths at which the vault has each change of it]}
	changes = {}
	with mounts:
		mounts.backed_up()
		for _ in range(7):
			for folder, paths in names().items():
				changes.setdefault(folder, []).append({told_at(folder)} & paths)
			mounts.queued.clear()
			before = whole()
			for _ in range(rng.choice([1, 1, 2, 3])):
				change()
			mounts.write()
			mounts.backed_up()
			compared = [os.path.normpath(mounts.at(path)) for event, path in mounts.queued if event in ('scan', 'full_scan', 'create')]
			assert 'full_scan' not in dict(mounts.queued) or before | whole()
			for folder, paths in names().items():
				assert told_at(folder) in paths, mounts.mounts
				again = {path for path in paths if any((path + '/').startswith(top + '/') for top in compared)}
				changes[folder] = [having & paths | again for having in changes.get(folder, ())]
				assert all(changes[folder]), (folder, mounts.mounts)


@pytest.mark.unit
@pytest.mark.parametrize('box', ['a_folder', 'a_link'])
def test_a_mount_that_left_is_not_compared_while_a_link_stands_above_it(job, monkeypatch, tmp_path, box):
	# FAILS for the link: a scan of box/mnt/ is queued while a link stands above it, where nothing is looked at
	from tests.test_jobs import a_changed_file, one_batch_through_the_backuper
	seed_monitor(job, {'a.txt': 'a', 'box/mnt/f': 'f'})
	left, scans, event = set(), [], rv.ChangeEvent
	monkeypatch.setattr(rv.JobControl, 'inner_mounts_left', lambda control: set(left))
	def noted(*args):
		if args[2] == 'scan':
			scans.append(args[3])
			left.clear()
		return event(*args)
	monkeypatch.setattr(rv, 'ChangeEvent', noted)
	def before():
		left.add('box/mnt/')
		if box == 'a_link':
			os.rename(os.path.join(job.monitor, 'box'), str(tmp_path / 'elsewhere'))
			os.symlink(str(tmp_path / 'elsewhere'), os.path.join(job.monitor, 'box'))
	one_batch_through_the_backuper(job, monkeypatch, lambda: [a_changed_file(job)], before=before)
	assert scans == ([os.path.join(job.monitor, 'box', 'mnt')] if box == 'a_folder' else [])


def _below(root: str) -> dict:
	'''{path below root: its inode} of every entry but the probes, by its folders' listings alone, as no file is opened.'''
	return {os.path.relpath(os.path.join(folder, name), root): os.lstat(os.path.join(folder, name)).st_ino for folder, folders, files in os.walk(root) for name in folders + files if not name.startswith('.probe')}


def _points(m: str, mounts: dict) -> list:
	'''A mount table line for each {number: path below the monitored folder} of mounts, by its real path, as the kernel names a mount point.'''
	return [_mount_line(number, os.path.join(os.path.realpath(m), rel)) for number, rel in mounts.items()]


def _no_longer_readable(monkeypatch, m: str, rels, places):
	'''The file f in each folder of rels loses its mode, and its folder d cannot be listed at any of places, the paths that it has before and after a rename.'''
	def fail():
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	for rel in places:
		on_folder_open(monkeypatch, os.path.join(m, rel, 'd'), fail, by_path=False)
	for rel in rels:
		os.chmod(os.path.join(m, rel, 'f'), 0)


def _queued(batch, m: str) -> list:
	return [(event.event, os.path.relpath(event.path, m)) for event in batch if '.probe' not in event.path]


def _a_table_waits(monkeypatch, monitor):
	'''The monitor hands its subscribers a table now, and this returns once they have it.'''
	handed, notify = [], monitor.notify
	monkeypatch.setattr(monitor, 'notify', lambda table: (notify(table), handed.append(1)))
	monitor.wake()
	wait_until(lambda: handed, message='no table')


# (the disks mounted, {number: path}; what is done; where they are mounted then)
_RENAMES_WITH_MOUNTS = {
	'the folder that holds one': ({40: 'box/usb'}, [('mv', 'box', 'box.old')], {40: 'box.old/usb'}),
	'two below it': ({40: 'box/usb', 41: 'box/usb2'}, [('mv', 'box', 'box.old')], {40: 'box.old/usb', 41: 'box.old/usb2'}),
	'one below another': ({40: 'box/usb', 41: 'box/usb/in'}, [('mv', 'box', 'box.old')], {40: 'box.old/usb', 41: 'box.old/usb/in'}),
	'a rename of a rename in one read': ({40: 'box/usb'}, [('mv', 'box', 'box2'), ('mv', 'box2', 'box3')], {40: 'box3/usb'}),
	'beside a held move-out': ({40: 'box/usb'}, [('mv', 'two', '@out/two'), ('mv', 'box', 'box.old')], {40: 'box.old/usb'}),
}


@pytest.mark.inotify
@pytest.mark.parametrize('table', ['read after the rename', 'waiting as its events are read'])
@pytest.mark.parametrize('state', _RENAMES_WITH_MOUNTS)
def test_a_renamed_folder_keeps_what_cannot_be_read_on_the_disks_mounted_in_it(job, session, monkeypatch, fake_mount_table, state, table):
	# FAILS where the mounts stay at their old paths: the table shows each gone and one come, both are compared with the version from before the rename, and what cannot be read on a disk is in no new version. And
	# [waiting] where a table is followed before the events of the renames that it tells are handled, as one that the monitor hands over in the meantime is
	before, steps, after = _RENAMES_WITH_MOUNTS[state]
	m = job.monitor.rstrip('/')
	out = os.path.join(os.path.dirname(m), 'outside')
	os.makedirs(out)
	tree = {f'{rel}/{name}': f'{rel} {name} ' * 500 for rel in before.values() for name in ('f', 'd/g', 'ok')}
	fake_mount_table.write(*_points(m, before), tell=False)
	one = session({**tree, 'two/note': 'n', 'keep': 'k'})
	_no_longer_readable(monkeypatch, m, before.values(), {*before.values(), *after.values()})
	one.back_up_next()
	was = _below(latest_version(job).path)
	compared, same_file = [], rv.same_file
	monkeypatch.setattr(rv, 'same_file', lambda *args, **kwargs: (compared.append(args[0]), same_file(*args, **kwargs))[1])
	with one.unread():
		for step in steps:
			one.apply(tuple(part.replace('@out', out) for part in step))
		fake_mount_table.write(*_points(m, after), tell=False)
		if table == 'waiting as its events are read':
			_a_table_waits(monkeypatch, fake_mount_table.monitor)
	batch = one.take()
	assert not [event for event, _ in _queued(batch, m) if event in ('scan', 'full_scan')], _queued(batch, m)
	one.back_up(batch)
	version = _below(latest_version(job).path)
	assert set(version) == set(_below(m))
	assert not compared
	for number, rel in before.items():
		for name in ('f', 'd/g'):
			assert version[f'{after[number]}/{name}'] == was[f'{rel}/{name}']
	# the disks are watched where they are now, and the next table that the monitor hands over finds nothing to compare
	for rel in after.values():
		open(os.path.join(m, rel, 'new'), 'w').close()
	_a_table_waits(monkeypatch, fake_mount_table.monitor)
	batch = one.take()
	assert not [event for event, _ in _queued(batch, m) if event in ('scan', 'full_scan')], _queued(batch, m)
	one.back_up(batch)
	assert set(_below(latest_version(job).path)) == set(_below(m))


@pytest.mark.inotify
@pytest.mark.parametrize('table', ['read after the renames', 'waiting as their events are read'])
@pytest.mark.parametrize('before, steps, after', [
	({40: 'box/usb', 41: 'two/usb'}, [('mv', 'box', 't'), ('mv', 'two', 'box'), ('mv', 't', 'two')], {40: 'two/usb', 41: 'box/usb'}),
	({40: 'box/usb', 41: 'two/usb'}, [('exchange', 'box', 'two')], {40: 'two/usb', 41: 'box/usb'}),
	({40: 'box/usb'}, [('exchange', 'box', 'two')], {40: 'two/usb'}),
], ids=['by three moves', 'by one exchange', 'one mount, by one exchange'])
def test_two_folders_that_change_places_take_their_mounts_along(job, session, monkeypatch, fake_mount_table, before, steps, after, table):
	# FAILS as above. (What cannot be read is left out of this: such a change of places loses it with no mount in either folder too)
	m = job.monitor.rstrip('/')
	fake_mount_table.write(*_points(m, before), tell=False)
	one = session({**{f'{rel}/{name}': f'{rel} {name} ' * 500 for rel in before.values() for name in ('f', 'd/g')}, 'two/note': 'n', 'keep': 'k'})
	with one.unread():
		for step in steps:
			one.apply(step)
		fake_mount_table.write(*_points(m, after), tell=False)
		if table == 'waiting as their events are read':
			_a_table_waits(monkeypatch, fake_mount_table.monitor)
	batch = one.take()
	assert not [event for event, _ in _queued(batch, m) if event in ('scan', 'full_scan')], _queued(batch, m)
	one.back_up(batch)
	assert version_view(job) == live_view(job)


@pytest.mark.inotify
@pytest.mark.parametrize('way', ['out of the monitored folder', 'into it'])
def test_a_folder_that_holds_a_disk_leaves_the_monitored_folder_or_comes_into_it(job, session, monkeypatch, fake_mount_table, way):
	# pin: no folder of the tree is renamed, so nothing is carried: the mount that went and the one that came are compared
	m = job.monitor.rstrip('/')
	out = os.path.join(os.path.dirname(m), 'outside')
	os.makedirs(out + '/in/usb')
	open(out + '/in/usb/g', 'w').close()
	fake_mount_table.write(*_points(m, {40: 'box/usb'}), tell=False)
	one = session({'box/usb/f': 'F' * 5000, 'keep': 'k'})
	with one.unread():
		if way == 'into it':
			one.apply(('mv', out + '/in', 'in'))
			fake_mount_table.write(*_points(m, {40: 'box/usb', 41: 'in/usb'}), tell=False)
		else:
			one.apply(('mv', 'box', out + '/box'))
			fake_mount_table.write(_mount_line(40, os.path.join(out, 'box/usb')), tell=False)
		_a_table_waits(monkeypatch, fake_mount_table.monitor)
	batch = one.take()
	assert ('scan', 'in/usb' if way == 'into it' else 'box/usb') in _queued(batch, m)
	one.back_up(batch)
	assert version_view(job) == live_view(job)


@pytest.mark.inotify
def test_a_table_read_between_the_two_events_of_a_rename_is_followed_after_the_second(job, session, monkeypatch, fake_mount_table):
	# FAILS where a table is followed while an event of the rename that it tells is unread: the mount is at neither path that is known then, and both are compared
	m = job.monitor.rstrip('/')
	fake_mount_table.write(*_points(m, {40: 'box/usb'}), tell=False)
	one = session({'box/usb/f': 'F' * 5000, 'keep': 'k'})
	_no_longer_readable(monkeypatch, m, ['box/usb'], [])
	one.back_up_next()
	real_read, real_queued, unread, split = rv.inotify_simple.INotify.read, rv.queued_events, [], [True]
	def read(inotify, *args, **kwargs):
		if unread:
			events, unread[:] = list(unread), []
			return events
		events = real_read(inotify, *args, **kwargs)
		for n, event in enumerate(events):
			if split and event.mask & rv.inotify_simple.flags.MOVED_FROM:
				split.clear()
				unread.extend(events[n + 1:])
				return events[:n + 1]
		return events
	monkeypatch.setattr(rv.inotify_simple.INotify, 'read', read)
	monkeypatch.setattr(rv, 'queued_events', lambda inotify: real_queued(inotify) + len(unread))
	with one.unread():
		one.apply(('mv', 'box', 'box.old'))
		fake_mount_table.write(*_points(m, {40: 'box.old/usb'}), tell=False)
		_a_table_waits(monkeypatch, fake_mount_table.monitor)
	batch = one.take()
	assert not split and ('move', 'box.old') in _queued(batch, m) and not [event for event, _ in _queued(batch, m) if event == 'scan'], _queued(batch, m)
	one.back_up(batch)
	assert set(_below(latest_version(job).path)) == set(_below(m))


@pytest.mark.inotify
def test_a_busy_tree_does_not_hold_back_a_mount_table(job, monkeypatch, fake_mount_table):
	# pin: a table is held back while events are unread, and no longer than one read where it stays as it is: with events unread at every look, a second disk mounted is still followed
	seed_monitor(job, {'mnt/': None, 'usb/': None})
	monkeypatch.setattr(rv, 'queued_events', lambda inotify: 32)
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	mounts.now({'mnt': mounts.disk})
	with mounts:
		mounts.now({'mnt': mounts.disk, 'usb': mounts.outside})
		wait_until(lambda: ('scan', 'usb') in mounts.queued, interval=0.001, message='the table is never followed')


@pytest.mark.inotify
@pytest.mark.parametrize('shown', ['data', 'box/data'])
def test_a_renamed_folder_takes_a_bind_mount_in_it_along(job, session, monkeypatch, fake_mount_table, shown):
	# FAILS where the mount stays at its old path: box/mnt is gone and box.old/mnt new, both are compared, and what cannot be read under it is in no new version. [box/data] the folder that it shows is renamed with it, so
	# the table names that one by another path too. (The files at box/mnt stand for what the mount shows there)
	m = job.monitor.rstrip('/')
	moved = shown.replace('box/', 'box.old/')
	def bound(point, folder):
		return f'40 22 8:1 {os.path.join(os.path.realpath(m), folder)} {os.path.join(os.path.realpath(m), point)} rw - ext4 /dev/sda1 rw\n'
	fake_mount_table.write(bound('box/mnt', shown), tell=False)
	one = session({'box/mnt/f': 'F' * 5000, 'box/mnt/ok': 'O' * 5000, f'{shown}/x': 'x', 'keep': 'k'})
	_no_longer_readable(monkeypatch, m, ['box/mnt'], [])
	one.back_up_next()
	was = _below(latest_version(job).path)
	with one.unread():
		one.apply(('mv', 'box', 'box.old'))
		fake_mount_table.write(bound('box.old/mnt', moved), tell=False)
		_a_table_waits(monkeypatch, fake_mount_table.monitor)
	batch = one.take()
	assert not [event for event, _ in _queued(batch, m) if event in ('scan', 'full_scan')], _queued(batch, m)
	one.back_up(batch)
	version = _below(latest_version(job).path)
	assert set(version) == set(_below(m)) and version['box.old/mnt/f'] == was['box/mnt/f']


@pytest.mark.inotify
@pytest.mark.parametrize('then, at', [('moved by itself', 'two'), ('replaced', 'box2/mnt')])
def test_a_mount_that_goes_its_own_way_after_a_rename_is_compared_where_it_was_and_where_it_is(job, monkeypatch, fake_mount_table, then, at):
	# FAILS where a mount that the table does not show at the new path of its folder is followed there all the same: box/mnt is not compared, and the version keeps at box2/mnt what the disk held, which the folder there
	# does not. [moved by itself] mv box box2 && mount --move box2/mnt two, no rename leads to where the mount is and no event tells of it. [replaced] umount box/mnt && mv box box2 && mount another at box2/mnt
	seed_monitor(job, {'box/mnt/': None, 'two/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'box/mnt': mounts.disk})
		mounts.backed_up()
		mounts.queued.clear()
		def both():
			mounts.renamed('box', 'box2')
			if then == 'replaced':
				mounts.number += 1
				mounts.mounts = [(mounts.number, 'box2/mnt', mounts.outside)]
			else:
				mounts.mounts = [(number, 'two', folder) for number, _, folder in mounts.mounts]
			mounts.write()
		mounts.moment = both
		fake_mount_table.monitor.wake()
		wait_until(lambda: ('scan', at) in mounts.queued, interval=0.001, message='the mount at its new place is not compared')
		mounts.settled()
		assert ('scan', 'box/mnt') in mounts.queued, mounts.queued
		assert mounts.told(mounts.disk if then == 'moved by itself' else mounts.outside, 'one') == f'{at}/one'


@pytest.mark.inotify
@pytest.mark.parametrize('when', ['in one read', 'once the table after the rename is taken'])
def test_a_folder_renamed_right_as_the_mount_in_it_goes_is_watched_once_it_is_gone(job, session, monkeypatch, fake_mount_table, when):
	# FAILS where the mount is looked for at its old path: box/mnt, which is no more, is compared, and what the umount uncovers at the new name has no watch until the next start
	m = job.monitor.rstrip('/')
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	one = session({'box/mnt/': None, 'keep': 'k'})
	mounts.now({'box/mnt': mounts.disk})
	mounts.settled()
	one.back_up_next()
	mounts.queued.clear()
	with one.unread():
		mounts.renamed('box', 'box.old')
		if when == 'in one read':
			mounts.now({})
	if when != 'in one read':
		mounts.moment = lambda: mounts.now({})
		fake_mount_table.monitor.wake()
		# (the line, not the moment: that is taken before the table it writes is there)
		wait_until(lambda: any(' unmounted, ' in line for line in mounts.lines), message='the umount is not followed')
	mounts.settled()
	assert ('scan', 'box.old/mnt') in mounts.queued and ('scan', 'box/mnt') not in mounts.queued, mounts.queued
	open(mounts.at('box.old/mnt/after'), 'w').close()
	batch = one.take()
	assert ('create', 'box.old/mnt/after') in _queued(batch, m)
	one.back_up(batch)
	assert 'box.old/mnt/after' in _below(latest_version(job).path)


@pytest.mark.inotify
@pytest.mark.parametrize('when', ['as the table is followed', 'inside the next read'])
def test_a_batch_taken_right_after_a_table_is_followed_leaves_no_folder_that_drops_its_events(job, monkeypatch, fake_mount_table, when):
	# FAILS where the watch that the walk of a mount met at another path is put there after the next read, not before it: a batch taken meanwhile passes for none, so no copy of the folder is queued, and what comes in it is
	# dropped until that copy runs. a shows box/data, whose watch has data's own name until box is renamed and the table names what a shows by its new path.
	# [inside the next read] FAILS where the walk's find is only noted with the takes counted before the read, and the watch is put there after it: the take then queues a copy that nothing calls for
	seed_monitor(job, {'box/data/sub/': None, 'a/': None})
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	mounts.now({'a': mounts.at('box/data')})
	follow, read, due, taken = rv.follow_inner_mounts, rv.inotify_simple.INotify.read, [], []
	def take():
		with mounts.lock:
			taken.append(mounts.queue.take())
	def followed(*args, **kwargs):
		queued = follow(*args, **kwargs)
		if queued and not taken:
			take() if when == 'as the table is followed' else due.append(True)
		return queued
	def reading(*args, **kwargs):
		if due and not taken:
			take()
		return read(*args, **kwargs)
	monkeypatch.setattr(rv, 'follow_inner_mounts', followed)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'read', reading)
	with mounts:
		mounts.settled()
		mounts.renamed('box', 'box.old')
		fake_mount_table.monitor.wake()
		wait_until(lambda: taken, interval=0.001, message='the table is not followed')
		mounts.settled(table=False)
		# a take right at the table has a copy queued, as it left no event of the folder to the batch it took; one that comes after the watch is put there has none due
		assert (('create', 'a') in mounts.queued) == (when == 'as the table is followed'), mounts.queued
		data = mounts.at('box.old/data')
		assert [mounts.told(data, 'one'), mounts.told(data + '/sub', 'two')] == ['a/one', 'a/sub/two']


@pytest.mark.inotify
def test_a_mount_renamed_into_a_folder_that_the_skip_list_leaves_out_there_is_not_walked(job, monkeypatch, fake_mount_table):
	# pin: the skip list judges the path that a rename gives a mount too: none is looked at where it leaves it out
	seed_monitor(job, {'box/usb/': None})
	m = job.monitor.rstrip('/')
	fake_mount_table.write(*_points(m, {40: 'box/usb'}), tell=False)
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: lines.append(message))
	thread, queue, lock = _start(job, skip_list=rv.SkipList(job.monitor, ['box.old/usb/']))
	try:
		os.rename(m + '/box', m + '/box.old')
		fake_mount_table.write(*_points(m, {40: 'box.old/usb'}))
		wait_until(lambda: ('scan', 'box/usb') in _queued(_events(queue, lock), m), message='the mount is not followed')
		assert ('scan', 'box.old/usb') not in _queued(_events(queue, lock), m)
		assert not [line for line in lines if line.startswith('Adding watch for ') and line.endswith('box.old/usb')]
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=3)
		rv.GREEN_LIGHT.set()


@pytest.mark.inotify
@pytest.mark.parametrize('listed', ['as before', 'with a disk more'])
def test_a_renamed_folder_takes_the_list_of_a_pool_mounted_in_it_along(job, session, monkeypatch, fake_pool, listed):
	# FAILS [as before] where the pool's mount stays at its old path, and is compared at both. [a disk more] pin: the list kept goes with the mount, so a disk that joins at the very table of the rename is still told
	m = job.monitor.rstrip('/')
	pool = os.path.join(os.path.realpath(m), 'box/pool')
	fake_pool.add(pool, ['a', 'b'])
	one = session({'box/pool/': None, 'keep': 'k'})
	new = os.path.join(os.path.realpath(m), 'box.old/pool')
	with one.unread():
		os.rename(m + '/box', m + '/box.old')
		fake_pool.lines = [(new, line.replace(fstab_escape(pool), fstab_escape(new)), mount_id, unique) if point == pool else (point, line, mount_id, unique) for point, line, mount_id, unique in fake_pool.lines]
		fake_pool.pools[new] = fake_pool.pools.pop(pool) + ([fake_pool.named('c')] if listed == 'with a disk more' else [])
		os.makedirs(fake_pool.named('c'), exist_ok=True)
		fake_pool.write()
	batch = one.take()
	assert [path for event, path in _queued(batch, m) if event == 'scan'] == (['box.old/pool'] if listed == 'with a disk more' else []), _queued(batch, m)


@pytest.mark.inotify
def test_a_folder_renamed_while_a_batch_runs_keeps_what_cannot_be_read_on_the_disk_in_it(job, poll_fast, monkeypatch, fake_mount_table):
	# FAILS where the batch that ran compares the mount that left its old path, as the table read after the rename shows it: the next batch compares box/usb with the version from before the rename, and what cannot
	# be read on the disk is in no new version. The job's own backuper and watcher, whose table the job is told of
	m = job.monitor.rstrip('/')
	seed_monitor(job, {'box/usb/f': 'F' * 5000, 'box/usb/d/g': 'G' * 5000, 'box/usb/ok': 'O' * 5000, 'keep': 'k'})
	fake_mount_table.write(*_points(m, {40: 'box/usb'}), tell=False)
	queue, lock, flag, control = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), rv.JobControl(job.job_name)
	control.start_attempt()
	mounted, watching, held, go, armed = threading.Event(), threading.Event(), threading.Event(), threading.Event(), []
	mounted.set()
	do_backup = rv.do_backup
	def held_once(*args, **kwargs):
		done = do_backup(*args, **kwargs)
		if armed:
			armed.clear()
			held.set()
			go.wait(20)
		return done
	monkeypatch.setattr(rv, 'do_backup', held_once)
	watcher = threading.Thread(target=Session.watch, kwargs=dict(monitor_path=job.monitor, to_process=queue, to_process_lock=lock, to_process_flag=flag, irm=rv.inotify_resource_manager(),
		min_snapshot_delay_seconds=0.2, max_shapshot_delay_seconds=60, watching=watching, job=control), daemon=True)
	backuper = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, mounted), kwargs=dict(job=control), daemon=True)
	watcher.start()
	assert watching.wait(10), 'the watcher did not start'
	backuper.start()
	try:
		wait_until(lambda: committed_versions(job), timeout=30, message='no first version')
		_no_longer_readable(monkeypatch, m, ['box/usb'], ['box/usb', 'box.old/usb'])
		armed.append(True)
		open(m + '/keep', 'w').write('changed')
		assert held.wait(30), 'no batch'
		# (the table first, told to nobody: the kernel's changes with the rename itself)
		fake_mount_table.write(*_points(m, {40: 'box.old/usb'}), tell=False)
		os.rename(m + '/box', m + '/box.old')
		wait_until(lambda: 'box.old/usb/' in control.inner_mounts_seen(), timeout=10, message='the job is not told of the new path')
		go.set()
		# not by latest_version(), which would place a list that the batch is about to, and fail it
		wait_until(lambda: 'box.old/usb/ok' in _below(committed_versions(job)[-1]), timeout=30, message='no version of the rename')
		assert {'box.old/usb/f', 'box.old/usb/d/g'} <= set(_below(committed_versions(job)[-1]))
	finally:
		go.set()
		control.fail('the test ends')
		rv.GREEN_LIGHT.clear()
		watcher.join(timeout=5)
		backuper.join(timeout=5)
		rv.GREEN_LIGHT.set()


@pytest.mark.inotify
def test_the_folders_of_a_disk_mounted_before_the_start_are_watched(job, monkeypatch, fake_mount_table):
	# pin: of the stand-in too, whose walk must find what the mount shows and not the folder that it covers
	seed_monitor(job, {'mnt/': None})
	mounts = _Mounts(job, monkeypatch, fake_mount_table)
	os.makedirs(mounts.disk + '/sub/deeper')
	mounts.now({'mnt': mounts.disk})
	with mounts:
		assert [mounts.told(mounts.disk + '/sub', 'one'), mounts.told(mounts.disk + '/sub/deeper', 'two')] == ['mnt/sub/one', 'mnt/sub/deeper/two']


@pytest.mark.unit
def test_the_comparisons_of_what_a_mount_showed_are_counted(tmp_path, fake_mount_table, monkeypatch):
	# FAILS where the folder that the mount showed is compared and not counted: the watcher takes the count for whether to let the tree settle before the batch
	m = os.path.realpath(tmp_path / 'm')
	os.makedirs(m + '/data')
	os.makedirs(m + '/mnt')
	fake_mount_table.write(f'40 22 8:1 {m}/data {m}/mnt rw - ext4 /dev/sda1 rw\n', tell=False)
	watcher = _AnInnerPoolsWatcher(m, monkeypatch)
	fake_mount_table.write(tell=False)
	assert watcher.follow() == 2
	assert watcher.queued() == [('scan', m + '/mnt'), ('scan', m + '/data')]


@pytest.mark.unit
def test_a_mount_that_comes_asks_no_pass_over_the_watches_for_one_found_where_none_is(tmp_path, fake_pool, monkeypatch):
	# FAILS where the watches under the mount are looked through before found is asked, though it holds none: one pass over the watch map is the removal's own
	monitor = os.path.realpath(tmp_path / 'm')
	os.makedirs(monitor + '/disk')
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	passes, watches_under = [], rv.watches_under
	monkeypatch.setattr(rv, 'watches_under', lambda *args: (passes.append(args[1]), watches_under(*args))[1])
	fake_pool.add_mount(monitor + '/disk')
	assert watcher.follow() == 1
	assert passes == [monitor + '/disk']


@pytest.mark.inotify
@pytest.mark.parametrize('when', ['at once', 'once its folder is walked', 'once its watch is put there', 'after a table that shows it there'])
def test_a_folder_moved_into_a_new_one_is_watched_once_the_mount_in_it_goes(job, monkeypatch, fake_mount_table, when):
	# FAILS where only a rename that its events tell takes the mounts along: of a move into a folder made right before (mkdir new; mv box new/) they tell the move out alone, and settle() puts the watches where the walk found them. The
	# mount is looked for at box/mnt then, which is no more: that is compared, and what the umount uncovers at new/box/mnt has no watch until the next start
	seed_monitor(job, {'box/mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'box/mnt': mounts.disk})
		mounts.backed_up()
		mounts.queued.clear()
		walk, gone = rv.initializeFolderWatchers, []
		def umount():
			if not gone:
				gone.append(True)
				mounts.mounts = []
				mounts.write()
		def walked(inotify, path, *args, **kwargs):
			got = walk(inotify, path, *args, **kwargs)
			if when == 'once its folder is walked' and path.rstrip('/') == mounts.at('new'):
				umount()
			return got
		monkeypatch.setattr(rv, 'initializeFolderWatchers', walked)
		with mounts.unread():
			os.mkdir(mounts.at('new'))
			mounts.renamed('box', 'new/box')
			if when == 'at once':
				umount()
		mounts.settled(table=False)
		if when.startswith('after a table'):
			fake_mount_table.monitor.wake()
			mounts.settled()
		umount()
		mounts.settled()
		assert [path for event, path in mounts.queued if event == 'scan'] == ['new/box/mnt']
		assert mounts.told(mounts.at('new/box/mnt'), 'one') == 'new/box/mnt/one'


@pytest.mark.inotify
def test_a_folder_renamed_once_more_as_it_is_looked_at_brings_no_comparison_of_the_whole_tree(job, monkeypatch, fake_mount_table):
	# FAILS where a name that its folder does not list is taken for another spelling though nothing is there either: the table names the mount by a path whose events are still to come, and the folder is renamed again before it is
	# listed. The whole tree was walked and compared for it
	seed_monitor(job, {'box/mnt/': None})
	with _Mounts(job, monkeypatch, fake_mount_table) as mounts:
		mounts.now({'box/mnt': mounts.disk})
		mounts.backed_up()
		mounts.queued.clear()
		look, now, left = rv.quiet_look, rv.queued_events, [True]
		def looked(path, *args, **kwargs):
			answer = look(path, *args, **kwargs)
			if left and path == mounts.at('box1/mnt'):
				left.clear()
				mounts.renamed('box1', 'box2')
			return answer
		# (the kernel moves the folder first and queues the events after)
		def queued(inotify):
			monkeypatch.setattr(rv, 'queued_events', now)
			return 0
		monkeypatch.setattr(rv, 'quiet_look', looked)
		mounts.moment = lambda: mounts.renamed('box', 'box1')
		read = rv.current_mount_table
		def table():
			if threading.current_thread() is mounts.thread and mounts.moment is not None:
				moment, mounts.moment = mounts.moment, None
				monkeypatch.setattr(rv, 'queued_events', queued)
				moment()
			return read()
		monkeypatch.setattr(rv, 'current_mount_table', table)
		fake_mount_table.monitor.wake()
		wait_until(lambda: not left, interval=0.001, message='the folder is not looked at')
		mounts.settled(table=False)
		mounts.settled(table=False)
		assert mounts.walks == 0 and not [event for event, _ in mounts.queued if event == 'full_scan']
		assert mounts.told(mounts.disk, 'one') == 'box2/mnt/one'
