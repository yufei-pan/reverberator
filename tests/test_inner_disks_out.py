'''A disk mounted inside the monitored folder that is out only for a while: its files stay in the versions, and nothing of it is copied a second time (round 0.56.7).'''
import errno
import importlib.util
import os
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
import types
import pytest
import reverberator as rv
from tests.harness import change_list_of, committed_versions, on_folder_open, run_backup, seed_monitor, wait_until, write_fstab
from tests.test_inner_mounts import (_ADiskTheMonitorSees, _AJobsTwoThreads, _fake_mounts, _lines, _modify, _mount_line, _read, _real_table, tracked_inner_mounts, fake_mount_table,
	ONCE_VENUES)
from tests.test_io_errors import _Batches
from tests.test_pool_pause import _at_the_start, _pool_of_folders, _told, _write, UNMOUNTED


def _rows_under(version, folder) -> list:
	'''The rows of version's change list at or under folder, as (event, path).'''
	return [(row.event, row.path) for row in rv.iter_change_list(change_list_of(version)) if (row.path.rstrip('/') + '/').startswith(folder + '/')]


# ---- a disk that /etc/fstab names ----------------------------------------------------------------------------------------------

@pytest.mark.unit
@pytest.mark.parametrize('retired', ['its line taken out of fstab', 'its folder removed'])
def test_an_inner_disk_that_fstab_names_is_paused_whatever_its_bare_folder_holds(job, poll_fast, monkeypatch, retired):
	# fails on 0.56.6 (V1 lacks disk/f.txt, with no line): disk/ is a disk in /etc/fstab. It is out, and a service writes log.txt into the bare folder: V1
	# keeps the disk's files and lacks log.txt, the mount stays remembered, and one NOT BACKED UP line says how to retire it.
	# The disk back as it was: no row under disk/, so nothing of it is copied again. Retired as the line says: V2 has what the folder holds, or no folder
	folder = os.path.join(os.path.realpath(job.monitor), 'disk')
	write_fstab(folder)
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/sub/g.txt': 'g'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job)
	aside = os.path.join(job.root, 'the-disk')
	def out():
		_fake_mounts(monkeypatch, job, [])
		os.rename(folder, aside)
		_write(folder, 'log.txt', 'written while the disk was out')
	out()
	_write(job.monitor, 'a.txt', 'changed')
	said = _told(monkeypatch)
	v1 = run_backup(job)[1]
	assert _read(os.path.join(v1, 'disk', 'f.txt')) == 'f' and _read(os.path.join(v1, 'disk', 'sub', 'g.txt')) == 'g', 'the files of a disk that is only out left the version'
	assert _read(os.path.join(v1, 'a.txt')) == 'changed' and not os.path.lexists(os.path.join(v1, 'disk', 'log.txt'))
	assert tracked_inner_mounts(job) == ['disk/']
	assert said == [f"reverberator job {job.job_name} NOT BACKED UP: {os.path.join(job.monitor, 'disk')}: an inner disk's folder, paused while {folder} is not mounted ({rv.FSTAB_PATH} names it), "
		'holds entries that are not backed up while it stays paused: mount its disk again (to retire the inner disk instead, whose files then leave the new versions, '
		f'take its line out of {rv.FSTAB_PATH} and give {folder} files of its own if it has none, or remove {folder})']
	shutil.rmtree(folder)
	os.rename(aside, folder)
	_fake_mounts(monkeypatch, job, ['disk/'])
	said.clear()
	for version in run_backup(job)[1:]:
		assert _rows_under(version, os.path.join(job.monitor, 'disk')) == [], 'the disk was copied a second time'
	assert said == []
	out()
	if retired == 'its folder removed':
		shutil.rmtree(folder)
	else:
		write_fstab()
	newest = run_backup(job)[-1]
	assert said == [] and tracked_inner_mounts(job) == []
	if retired == 'its folder removed':
		assert not os.path.lexists(os.path.join(newest, 'disk'))
	else:
		assert os.listdir(os.path.join(newest, 'disk')) == ['log.txt']


@pytest.mark.unit
@pytest.mark.parametrize('ends', ['its line taken out of fstab', 'the disk mounted again'])
def test_what_was_written_into_a_paused_disks_folder_is_compared_once_the_pause_ends(job, poll_fast, monkeypatch, ends):
	# fails with no comparison of the folder after the pause (disk/log.txt is then in no version until the next start or whole comparison, and the alert has ended): disk/, a disk in /etc/fstab, is out, a service writes
	# log.txt into its bare folder, whose event is dropped, and the line is taken out of fstab as the alert says: the batch after that queues a comparison of the folder. The disk mounted again instead is compared as
	# the watcher queues it, in that batch and no second time
	folder = os.path.join(os.path.realpath(job.monitor), 'disk')
	write_fstab(folder)
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	batches = _Batches(job)
	try:
		aside = os.path.join(job.root, 'the-disk')
		_fake_mounts(monkeypatch, job, [])
		os.rename(folder, aside)
		_write(folder, 'log.txt', 'written while the disk was out')
		said = _told(monkeypatch)
		seed_monitor(job, {'a.txt': '1'})
		batches.batch((False, 'create', 'disk/log.txt'), (False, 'modify', 'a.txt'))
		assert said and not os.path.lexists(os.path.join(committed_versions(job)[-1], 'disk', 'log.txt'))
		events = [(False, 'modify', 'a.txt')]
		if ends == 'the disk mounted again':
			shutil.rmtree(folder)
			os.rename(aside, folder)
			_fake_mounts(monkeypatch, job, ['disk/'])
			events.append((True, 'scan', 'disk'))
		else:
			write_fstab()
		lines = _lines(monkeypatch)
		seed_monitor(job, {'a.txt': '2'})
		batches.batch(*events)
		with batches.lock:
			queued = [(event.event, event.path) for event in batches.queue]
		assert not [line for line in lines if 'unmounted during' in line], lines
		if ends == 'the disk mounted again':
			assert queued == []
		else:
			assert queued == [('scan', os.path.join(job.monitor, 'disk'))]
			batches.batch()
			newest = committed_versions(job)[-1]
			assert os.listdir(os.path.join(newest, 'disk')) == ['log.txt'] and _read(os.path.join(newest, 'disk', 'log.txt')) == 'written while the disk was out'
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_folder_of_its_own_files_is_not_judged_while_fstab_cannot_be_read(job, poll_fast, monkeypatch):
	# fails on 0.56.6 (V1 lacks disk/f.txt): whether /etc/fstab names the disk cannot be told, so the attempt fails with a plain reason, and nothing of it reads as deleted. A folder
	# that is empty asks no fstab, as before
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	versions = run_backup(job)
	_fake_mounts(monkeypatch, job, [])
	os.rename(os.path.join(job.monitor, 'disk', 'f.txt'), os.path.join(job.monitor, 'disk', 'other.txt'))
	os.mkdir(rv.FSTAB_PATH)
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(job)
	assert failed.value.reason == f'{rv.FSTAB_PATH} cannot be read: Is a directory' and committed_versions(job) == versions
	os.remove(os.path.join(job.monitor, 'disk', 'other.txt'))
	_write(job.monitor, 'a.txt', 'changed')
	assert os.path.lexists(os.path.join(run_backup(job)[1], 'disk', 'f.txt'))


# ---- a disk out and back while a batch runs ------------------------------------------------------------------------------------

@pytest.mark.parametrize('venue', ONCE_VENUES)
def test_a_disk_out_and_back_within_one_walk_loses_nothing(request, job, poll_fast, monkeypatch, venue):
	# fails on 0.56.6 (V1 lacks disk/f.txt): disk/, an inner disk that V0 holds, goes as a full comparison's walk opens its folder and is back before the look after that walk,
	# with a file changed on it. The monitor handed the job a table without it, so the walk may have met the bare folder: the version keeps the disk's files, with
	# the line, and the disk is compared again on its own, though the watcher (held in a walk of its own here) never saw it go
	from tests.test_jobs import BATCH_THREAD
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	disk = _ADiskTheMonitorSees(request, job, venue)
	threads = None
	try:
		disk.mount()
		threads = _AJobsTwoThreads(job, monkeypatch)
		assert len(committed_versions(job)) == 1 and tracked_inner_mounts(job) == ['disk/']
		# after the watcher's subscription, so a table here has been handed to the job before
		tables, went = [], []
		rv.FS_SIGNATURE_MONITOR.subscribe(tables.append)
		def handed_over(shown):
			wait_until(lambda: tables and (os.path.realpath(disk.folder) in dict(tables[-1])) == shown, message=f'the monitor never handed over a table that shows disk/: {shown}')
		def go():
			if threads.armed and not went and threading.current_thread().name == BATCH_THREAD:
				went.append(True)
				disk.unmount()
				handed_over(False)
		real_look = rv.drop_unmounted_entries
		def look(*args, **kwargs):
			if went and not disk.mounted:
				disk.mount()
				_write(disk.folder, 'f.txt', 'changed on the disk')
				handed_over(True)
			return real_look(*args, **kwargs)
		monkeypatch.setattr(rv, 'drop_unmounted_entries', look)
		on_folder_open(monkeypatch, disk.folder, go)
		lines = _lines(monkeypatch)
		threads.batch(_modify(job, 'a.txt', 'changed'), rv.ChangeEvent(time.monotonic(), False, 'full_scan', job.monitor, None))
		assert went and disk.mounted
		versions = committed_versions(job)
		assert _read(os.path.join(versions[1], 'a.txt')) == 'changed'
		assert os.path.lexists(os.path.join(versions[1], 'disk', 'f.txt')), 'the walk that met the bare folder took the files of the disk for deleted'
		assert any(line.startswith('Inner mounts unmounted during the comparison, keeping their last backed-up contents: disk/; dropped ') for line in lines), lines
		with threads.lock:
			queued = [(event.event, event.path) for event in threads.queue]
		assert queued == [('scan', os.path.join(job.monitor, 'disk'))]
		threads.batch(_modify(job, 'a.txt', 'again'))
		versions = committed_versions(job)
		assert _read(os.path.join(versions[2], 'disk', 'f.txt')) == 'changed on the disk' and tracked_inner_mounts(job) == ['disk/']
		with threads.lock:
			assert not list(threads.queue)
	finally:
		try:
			if threads is not None:
				threads.close()
		finally:
			disk.close()


@pytest.mark.inotify
def test_a_disk_mounted_again_before_a_table_showed_it_out_is_watched_again(job, fake_mount_table):
	# fails on 0.56.6 (nothing queued, disk/ and disk/sub/ without a watch until the daemon starts again): disk/ goes and is back before the watcher takes a table, with the mount id it
	# had, which the kernel gives again: the table reads as before. Its watches went with it (the kernel drops them, and the watcher's loop with them, at IN_UNMOUNT, done by
	# hand here): the next table has it watched whole and compared, once
	seed_monitor(job, {'a.txt': 'a', 'disk/sub/': None})
	monitor = os.path.realpath(job.monitor)
	disk = os.path.join(monitor, 'disk')
	fake_mount_table.write(_mount_line(40, disk))
	table = rv.read_mount_table()
	inner, seen, wds, unwatched = rv.watched_inner_mounts(table, monitor, pool=None), [None], {}, set()
	assert list(inner) == [disk]
	queue, lock, irm = rv.ChangeEventQueue(monitor), threading.Lock(), rv.inotify_resource_manager()
	mask = rv.inotify_simple.flags.MODIFY | rv.inotify_simple.flags.CREATE
	with rv.inotify_simple.INotify() as inotify:
		rv.initializeFolderWatchers(inotify, monitor, wds, irm, mask, unwatched=unwatched)
		def follow() -> int:
			return rv.follow_inner_mounts(inotify, monitor, rv.read_mount_table(), inner, seen, wds, irm, mask, queue, lock, unwatched=unwatched, found={})
		whole = {monitor, disk, os.path.join(disk, 'sub')}
		def watched() -> set:
			return {path.rstrip('/') for path in wds.values()}
		assert follow() == 0 and watched() == whole
		def went():
			for wd in [wd for wd, path in wds.items() if (path.rstrip('/') + '/').startswith(disk + '/')]:
				inotify.rm_watch(wd)
				del wds[wd]
				irm.decreaseUserWatches()
		went()
		assert follow() == 1 and watched() == whole and [(event.event, event.path) for event in queue] == [('scan', disk)]
		assert follow() == 0 and irm.current_user_watches == len(whole)
		# one whose watch failed is tried again at each take, not at each table
		went()
		unwatched.add(disk)
		assert follow() == 0


@pytest.mark.parametrize('venue', ONCE_VENUES)
@pytest.mark.parametrize('out', ["within a first version's walk", "within a scan's walk", 'as the replay copies'])
def test_a_disk_out_and_back_is_seen_by_the_look_that_follows(request, job, poll_fast, monkeypatch, venue, out):
	# holds each look after a walk or a replay to what left since the batch's waits (drop_unmounted_entries()): disk/, an inner disk, goes as a first version's walk or a scan's opens its folder, or as the replay
	# copies from it, and is back, with a file changed on it, before the look that follows, which finds it mounted. Without that the version lacks the disk's file, with no line, or nothing compares the disk again
	from tests.test_jobs import BATCH_THREAD
	first = out == "within a first version's walk"
	seed_monitor(job, {'a.txt': 'a', 'disk/': None})
	disk = _ADiskTheMonitorSees(request, job, venue)
	threads = None
	try:
		disk.mount()
		# whether each table the monitor handed the job showed disk/
		handed, went = [], []
		real_note = rv.JobControl.note_inner_mounts
		def note(control, rels):
			real_note(control, rels)
			handed.append('disk/' in rels)
		monkeypatch.setattr(rv.JobControl, 'note_inner_mounts', note)
		def handed_over(shown):
			wait_until(lambda: handed and handed[-1] == shown, message=f'the monitor never handed over a table that shows disk/: {shown}')
		def go():
			# the first version's walk runs as the job starts, the others in the batch asked for
			if not went and threading.current_thread().name == BATCH_THREAD and (first or (threads is not None and threads.armed)):
				went.append(True)
				disk.unmount()
				handed_over(False)
		def back():
			if went and not disk.mounted:
				disk.mount()
				_write(disk.folder, 'f.txt', 'changed on the disk')
				handed_over(True)
		real_look = rv.drop_unmounted_entries
		def look(*args, **kwargs):
			back()
			return real_look(*args, **kwargs)
		monkeypatch.setattr(rv, 'drop_unmounted_entries', look)
		if out == "within a scan's walk":
			# back once the scan has walked it, before the backup of what the scan found begins
			real_compare = rv.compare_scanned_folders
			def compare(*args, **kwargs):
				try:
					return real_compare(*args, **kwargs)
				finally:
					back()
			monkeypatch.setattr(rv, 'compare_scanned_folders', compare)
		if out == 'as the replay copies':
			real_replay = rv.do_reverb_backup
			def replay(*args, **kwargs):
				go()
				return real_replay(*args, **kwargs)
			monkeypatch.setattr(rv, 'do_reverb_backup', replay)
		else:
			on_folder_open(monkeypatch, disk.folder, go)
		lines = _lines(monkeypatch)
		threads = _AJobsTwoThreads(job, monkeypatch)
		if out == "within a scan's walk":
			threads.batch(_modify(job, 'a.txt', 'changed'), rv.ChangeEvent(time.monotonic(), True, 'scan', os.path.join(job.monitor, 'disk'), None))
		elif out == 'as the replay copies':
			_write(disk.folder, 'f.txt', 'saved')
			threads.batch(_modify(job, 'a.txt', 'changed'), rv.ChangeEvent(time.monotonic(), False, 'modify', os.path.join(disk.folder, 'f.txt'), None))
		assert went and disk.mounted
		newest = committed_versions(job)[-1]
		if first:
			assert not os.path.lexists(os.path.join(newest, 'disk', 'f.txt'))
			said = "Inner mounts unmounted during the first version's walk, which left out what it had not reached under them: disk/"
		else:
			assert _read(os.path.join(newest, 'disk', 'f.txt')) == 'f' and _rows_under(newest, os.path.join(job.monitor, 'disk')) == [], 'the disk that went and came back reads as changed'
			said = f"Inner mounts unmounted during the {'verification' if out == 'as the replay copies' else 'wait for the locks'}, keeping their last backed-up contents: disk/; dropped "
		assert any(line.startswith(said) for line in lines), lines
		with threads.lock:
			queued = [(event.event, event.path) for event in threads.queue]
		assert queued == [('scan', os.path.join(job.monitor, 'disk'))]
		threads.batch(_modify(job, 'a.txt', 'again'))
		assert _read(os.path.join(committed_versions(job)[-1], 'disk', 'f.txt')) == 'changed on the disk'
	finally:
		try:
			if threads is not None:
				threads.close()
		finally:
			disk.close()


# ---- a disk pulled while it stays mounted --------------------------------------------------------------------------------------

@pytest.mark.unit
@pytest.mark.parametrize('shows', ['nothing', 'some of its folders'])
@pytest.mark.parametrize('where', ['in the monitored folder', "below a disk of the monitored folder's pool"])
def test_a_disk_pulled_while_it_stays_mounted_is_out_whatever_it_lists(request, job, monkeypatch, tmp_path, poll_fast, where, shows):
	# FAILS on 0.56.7: V1 records what the disk no longer lists as deleted, with no line, and with two versions kept V2 has the last copies pruned. A USB stick (FAT) is mounted at usb/ and pulled: it stays
	# mounted, its device gone, and lists a folder that it cannot read as an empty one. It is out until its disk is mounted again, once it is unmounted too
	seed_monitor(job, {'a.txt': 'a', 'usb/d/f': 'the only copy', 'usb/g': 'the only copy too'})
	usb = point = os.path.join(os.path.realpath(job.monitor), 'usb')
	if where == 'in the monitored folder':
		table, blocks = request.getfixturevalue('fake_mount_table'), tmp_path / 'blocks'
		monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(blocks))
		for device in ('8:1', '8:17'):
			(blocks / device).mkdir(parents=True)
		mount, umount, pull = lambda: table.write(f'40 22 8:17 / {usb} rw - vfat /dev/sdb1 rw\n'), table.write, (blocks / '8:17').rmdir
		back = (blocks / '8:17').mkdir
	else:
		pool = request.getfixturevalue('fake_pool')
		point = os.path.join(pool.add(job.monitor, ['d1', 'd2'])[0], 'usb')
		mount, umount, pull = lambda: pool.add_mount(point, 'vfat', device='8:17'), lambda: pool.drop(point), lambda: pool.unplug(point)
		back = lambda: pool.add_block_device('8:17', 'sdb1')
	mount()
	run_backup(job, keep_n_versions=2)
	pull()
	aside = os.path.join(job.root, 'the-stick')
	shutil.copytree(usb, aside)
	shutil.rmtree(os.path.join(usb, 'd') if shows != 'nothing' else usb)
	os.makedirs(usb, exist_ok=True)
	said = _told(monkeypatch)
	line = (f"reverberator job {job.job_name} NOT BACKED UP: {point}: an inner disk's folder, paused while {point} cannot be looked at (its device 8:17 is gone), may hold entries that are not backed up "
		'while it stays paused: mount its disk again')
	# below a pool's disk the folder is compared, as the pool shows it, and what is missing there stays
	kept = [] if point == usb else [f'reverberator job {job.job_name} UNREADABLE: {usb}: the disk of {point} is out: mount it again, or retire it: unmount it if it is still mounted, move {point} aside there, not through the pool, and restart reverberator (once more after moving files back); {rv.UNREADABLE_END}']
	for text in ('changed', 'changed again'):
		_write(job.monitor, 'a.txt', text)
		newest = run_backup(job, keep_n_versions=2)[-1]
		assert not [row for row in _rows_under(newest, usb) if row[0] != 'attrib'] and said == [line, *kept]
		assert [_read(os.path.join(newest, *rel)) for rel in (('usb', 'd', 'f'), ('usb', 'g'))] == ['the only copy', 'the only copy too']
		said.clear()
	umount()
	shutil.rmtree(usb)
	os.mkdir(usb)
	_write(job.monitor, 'a.txt', 'changed with the stick unmounted')
	assert _rows_under(run_backup(job, keep_n_versions=2)[-1], usb) == [] and said == []
	os.rmdir(usb)
	os.rename(aside, usb)
	_write(usb, 'new.txt', 'new')
	back()
	mount()
	newest = run_backup(job, keep_n_versions=2)[-1]
	assert ('create', os.path.join(usb, 'new.txt')) in _rows_under(newest, usb) and said == []
	assert _read(os.path.join(newest, 'usb', 'd', 'f')) == 'the only copy'


@pytest.mark.unit
def test_a_disk_whose_device_is_there_is_never_out_while_it_is_mounted(tmp_path, monkeypatch, fake_pool):
	# FAILS on 0.56.7, which never pauses a mounted disk. Not out: a disk that is well, one with no device of its own (a share, btrfs), an f2fs that says it has stopped, which goes on listing what it holds, one
	# whose f2fs status cannot be found. Where there is no /sys/dev/block, nothing says of any disk that its device is gone
	monitor = os.path.realpath(tmp_path / 'pool')
	d1, d2 = fake_pool.add(monitor, ['d1', 'd2'])
	fake_pool.add_mount(os.path.join(d1, 'well'), device='8:33')
	fake_pool.add_mount(os.path.join(d1, 'share'), 'nfs4')
	stopped = fake_pool.add_mount(os.path.join(d2, 'stopped'), 'f2fs')
	fake_pool.fail_disk(stopped)
	pulled = fake_pool.add_mount(os.path.join(d2, 'pulled'), 'vfat', device='8:17')
	blind = fake_pool.add_mount(os.path.join(d2, 'blind'), 'f2fs')
	shutil.rmtree(os.path.dirname(os.path.dirname(fake_pool.f2fs_status(blind))))
	assert rv.disk_failed(rv.read_mount_table(), stopped) is True
	with pytest.raises(OSError):
		rv.disk_failed(rv.read_mount_table(), blind)
	fake_pool.unplug(pulled)
	remembered = [point + '/' for point in (blind, pulled, os.path.join(d1, 'share'), stopped, os.path.join(d1, 'well'))]
	def paused():
		table = rv.read_mount_table()
		return rv.paused_inner_mounts(monitor, remembered, table, pool=rv.pool_state(monitor, table))
	assert paused() == {pulled + '/'}
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))
	assert paused() == set()


@pytest.mark.unit
@pytest.mark.parametrize('shown', ['nothing', 'an entry'])
@pytest.mark.parametrize('later', ['box', 'usb'])
def test_a_pulled_disk_is_out_under_a_later_mount_too(tmp_path, monkeypatch, later, shown):
	# FAILS where a mount that a later one covers is passed over: a stick at box/usb was pulled and stays mounted, and another disk with a usb/ of its own is mounted at box/ since. Where that usb/ is empty, all that the stick held
	# would be recorded as deleted, with no line. It is out until its dead mount is gone, whatever the later disk has there
	monitor = os.path.realpath(tmp_path / 'm')
	os.makedirs(os.path.join(monitor, 'box', 'usb', *(['kept'] if shown == 'an entry' else [])))
	blocks = tmp_path / 'blocks'
	(blocks / '8:33').mkdir(parents=True)
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(blocks))
	stick = (os.path.join(monitor, 'box', 'usb'), (b'40', b'8:17', b'/', b'/dev/sdb1', b'vfat'))
	disk = (os.path.join(monitor, 'box'), (b'41', b'8:33', b'/', b'/dev/sdc1', b'xfs'))
	table = _real_table() + ([stick, disk] if later == 'box' else [disk, stick])
	assert rv.paused_inner_mounts(monitor, ['box/', 'box/usb/'], table, pool=None) == {'box/usb/'}


@pytest.mark.unit
def test_a_pulled_disk_under_a_later_disk_whose_folder_there_is_empty_keeps_its_files(job, monkeypatch, tmp_path, poll_fast, fake_mount_table):
	# FAILS where a mount that a later one covers is passed over: V1 records all that the stick held as deleted, with no line. A stick at box/usb is pulled and stays mounted, and another disk, with an empty usb/ of its own,
	# is mounted at box/ since
	seed_monitor(job, {'a.txt': 'a', 'box/usb/d/f': 'the only copy', 'box/usb/g': 'the only copy too'})
	box = os.path.join(os.path.realpath(job.monitor), 'box')
	usb = os.path.join(box, 'usb')
	blocks = tmp_path / 'blocks'
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(blocks))
	for device in ('8:1', '8:17', '8:33'):
		(blocks / device).mkdir(parents=True)
	stick = f'40 22 8:17 / {usb} rw - vfat /dev/sdb1 rw\n'
	fake_mount_table.write(stick)
	run_backup(job)
	(blocks / '8:17').rmdir()
	shutil.rmtree(box)
	os.makedirs(usb)
	_write(box, 'other', 'on the later disk')
	fake_mount_table.write(stick, f'41 22 8:33 / {box} rw - xfs /dev/sdc1 rw\n')
	said = _told(monkeypatch)
	newest = run_backup(job)[-1]
	assert _rows_under(newest, usb) == [] and said == [f"reverberator job {job.job_name} NOT BACKED UP: {usb}: an inner disk's folder, paused while {usb} cannot be looked at (its device 8:17 is gone), "
		'may hold entries that are not backed up while it stays paused: mount its disk again']
	assert [_read(os.path.join(newest, *rel)) for rel in (('box', 'usb', 'd', 'f'), ('box', 'usb', 'g'), ('box', 'other'))] == ['the only copy', 'the only copy too', 'on the later disk']


# ---- a disk mounted below a pool's disk --------------------------------------------------------------------------------------

def _files(top) -> dict:
	'''{rel: text} of the files in the folder top, a link's text '-> ' and where it leads.'''
	paths = [os.path.join(folder, name) for folder, folders, names in os.walk(top) for name in names + folders]
	return {os.path.relpath(path, top): '-> ' + os.readlink(path) if os.path.islink(path) else _read(path) for path in paths if os.path.islink(path) or os.path.isfile(path)}


class _BelowAPoolsDisks:
	'''
	A job on a pool of d1 and d2, or with such a pool inside its folder (inner), and a disk of its own mounted below each of them that at names: {the pool's disk: the folder of the pool where its mount point shows}. The pool is a plain folder
	here, made anew to show both disks' files as one tree after each change. A disk that is out leaves its bare folder.
	'''
	def __init__(self, job, tmp_path, fake_pool, at, inner=False):
		self.fake, self.away = fake_pool, str(tmp_path / 'away')
		self.pool = os.path.join(os.path.realpath(job.monitor), 'pool') if inner else os.path.realpath(tmp_path / 'pool')
		self.job = job if inner else job._replace(monitor=os.path.join(self.pool, 'x', 'data'))
		seed_monitor(self.job, {'a.txt': 'a'})
		self.disks = dict(zip(('d1', 'd2'), fake_pool.add(self.pool, ['d1', 'd2'])))
		self.points = {disk: fake_pool.add_mount(os.path.join(self.disks[disk], folder), 'vfat', device=f'8:{n}') for n, (disk, folder) in enumerate(at.items(), 17)}

	def show(self):
		for name in os.listdir(self.pool):
			if name != 'x':
				shutil.rmtree(os.path.join(self.pool, name))
		for name in os.listdir(os.path.join(self.pool, 'x', 'data')) if os.path.isdir(os.path.join(self.pool, 'x')) else ():
			if name != 'a.txt':
				path = os.path.join(self.pool, 'x', 'data', name)
				(os.unlink if os.path.isfile(path) else shutil.rmtree)(path)
		for disk in self.disks.values():
			for folder, _, names in os.walk(disk):
				shown = os.path.join(self.pool, os.path.relpath(folder, disk))
				os.makedirs(shown, exist_ok=True)
				for name in names:
					if not os.path.lexists(os.path.join(shown, name)):
						os.link(os.path.join(folder, name), os.path.join(shown, name))

	def write(self, disk, tree):
		for rel, text in tree.items():
			_write(self.disks[disk], rel, text)
		self.show()

	def out(self, disk, pulled=False):
		(self.fake.unplug if pulled else self.fake.drop)(self.points[disk])
		os.rename(self.points[disk], self.away)
		os.mkdir(self.points[disk])
		self.show()

	def back(self, disk):
		shutil.rmtree(self.points[disk])
		os.rename(self.away, self.points[disk])
		self.fake.add_block_device('8:' + str(17 + list(self.points).index(disk)), 'again')
		self.fake.mount(self.points[disk])
		self.show()

	def told(self, how):
		'''A backup of what is there now, by a start's comparison or by a batch of the comparison that the watcher asks for (batches), and what the newest version holds then.'''
		if how == 'by a start':
			run_backup(self.job)
		else:
			how.batch((False, 'full_scan', None))
		return _files(committed_versions(self.job)[-1])


BELOW = {
	'both disks have one at one place': dict(at={'d1': 'x/data/sub', 'd2': 'x/data/sub'}),
	'one, beside the files of another disk': dict(at={'d2': 'x/data/sub'}),
	"at the monitored folder's own place": dict(at={'d2': 'x/data'}),
	'above it': dict(at={'d2': 'x'}),
	'in a pool that is mounted in the monitored folder': dict(at={'d2': 'sub'}, inner=True),
}

@pytest.mark.unit
@pytest.mark.parametrize('pulled', [False, True], ids=['unmounted', 'pulled'])
@pytest.mark.parametrize('how', ['by a start', 'by a batch'])
@pytest.mark.parametrize('where', BELOW)
def test_a_disk_out_below_a_pools_disk_keeps_its_files_and_the_others_are_backed_up(job, tmp_path, fake_pool, monkeypatch, poll_fast, where, how, pulled):
	# FAILS on 0.56.8: what d2's inner disk held is recorded as deleted with no line, in each place but the second, where the whole folder is left out of the backup in its place. The folder is compared as the pool shows it, and what is
	# missing there stays, as that disk cannot tell; once it is back the version is what the pool shows, and once its mount point is gone so are its files
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, **BELOW[where])
	folder = 'sub' if 'inner' in BELOW[where] else 'x/data/sub'
	of_d1, of_d2 = {f'{folder}/one': 'of d1'}, {f'{folder}/two': 'of d2', f'{folder}/deep/er': 'deep, of d2'}
	p.write('d1', of_d1)
	p.write('d2', of_d2)
	shown = lambda *trees: {'a.txt': 'a', **{os.path.relpath(os.path.join(p.pool, rel), p.job.monitor): text for tree in trees for rel, text in tree.items()}}
	# (a backup outside the daemon knows of no pool inside the monitored folder)
	batches = _Batches(p.job) if how == 'by a batch' or 'inner' in BELOW[where] else None
	try:
		how = batches or how
		assert p.told(how) == shown(of_d1, of_d2)
		said = _told(monkeypatch)
		p.out('d2', pulled)
		new = {f'{folder}/new': 'new on d1'}
		p.write('d1', new)
		for _ in range(2):
			assert p.told(how) == shown(of_d1, of_d2, new)
		assert any(f'the disk of {p.points["d2"]} is out: mount it again, or retire it: unmount it if it is still mounted, move {p.points["d2"]} aside there, not through the pool, and restart reverberator' in line for line in said), said
		assert tracked_inner_mounts(p.job)[0] == min(p.points.values()) + '/'
		p.back('d2')
		p.write('d2', {f'{folder}/two': 'changed on d2'})
		assert p.told(how) == shown(of_d1, of_d2, new, {f'{folder}/two': 'changed on d2'})
		p.out('d2')
		os.rmdir(p.points['d2'])
		p.show()
		assert p.told(how) == shown(of_d1, new) and p.points['d2'] + '/' not in tracked_inner_mounts(p.job)
	finally:
		if batches:
			batches.stop()


@pytest.mark.unit
def test_a_file_that_the_pool_puts_into_the_bare_folder_ends_nothing(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where entries in the bare folder below the pool's disk retire the disk, as they do off a pool: the pool itself puts a new file there, and all that the disk held would be recorded as deleted. The file is backed up beside them.
	# With the mount point gone the folder is compared in the next batch by itself, as what cannot be read is looked at before each
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	p.write('d1', {'x/data/sub/one': 'of d1'})
	batches = _Batches(p.job)
	try:
		p.out('d2')
		p.write('d2', {'x/data/sub/new': 'put there by the pool'})
		batches.batch((True, 'scan', 'sub'))
		held = {'a.txt': 'a', 'sub/one': 'of d1', 'sub/two': 'of d2', 'sub/new': 'put there by the pool'}
		assert _files(committed_versions(p.job)[-1]) == held
		shutil.rmtree(p.points['d2'])
		p.show()
		for text in '12':
			_write(p.job.monitor, 'a.txt', text)
			batches.batch((False, 'modify', 'a.txt'), (False, 'delete', 'sub/new'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': '2', 'sub/one': 'of d1'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_that_is_out_below_a_pools_disk_brings_no_comparison_and_no_line_at_each_backup(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# The comparison that finds the disk out says so once, with an error that has a number, as a disk that is gone gives it, and no number in the line; the backups after it compare nothing of that folder and say nothing, for as long as
	# the disk is out. Once it is back the scan that the watcher asks for compares the folder
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d1', {'x/data/sub/one': 'of d1'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	batches, said, lines = _Batches(p.job), _told(monkeypatch), _lines(monkeypatch)
	held = {'a.txt': 'a', 'sub/one': 'of d1', 'sub/two': 'of d2'}
	try:
		p.out('d2')
		tell = rv.PoolGuard([p.job.monitor], mounts={p.points['d2'] + '/'}).tell
		assert [(name, error.errno) for name, error in tell(os.path.join(p.job.monitor, 'sub')) if name is None] == [(None, errno.ENODEV)]
		batches.batch((True, 'scan', 'sub'))
		assert len(said) == 1 and f"UNREADABLE: {p.job.monitor}/sub: the disk of {p.points['d2']} is out: " in said[0], said
		for text in '123':
			said.clear()
			lines.clear()
			_write(p.job.monitor, 'a.txt', text)
			batches.batch((False, 'modify', 'a.txt'))
			assert _files(committed_versions(p.job)[-1]) == {**held, 'a.txt': text}
			assert said == [] and not [line for line in lines if line.startswith('Comparing ')], (said, lines)
		p.back('d2')
		p.write('d2', {'x/data/sub/two': 'changed on d2'})
		batches.batch((True, 'scan', 'sub'))
		assert _files(committed_versions(p.job)[-1]) == {**held, 'a.txt': '3', 'sub/two': 'changed on d2'} and said == []
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('renamed', [False, True], ids=['as it was', 'the folder above it renamed'])
def test_a_disk_that_is_out_below_a_pools_disk_is_asked_about_and_nothing_is_compared_for_it(job, tmp_path, fake_pool, monkeypatch, poll_fast, renamed):
	# pin: the disk's word has a number, so before each batch the disks are asked whether they can tell of its folder ( told_again() ), and only their answer brings a comparison: one where the folder is no longer at its old name. With no number the folder was looked at through the
	# pool alone, which shows what another disk holds of it, and compared at each backup, with a line each time
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/box/sub'})
	p.write('d1', {'x/data/box/sub/one': 'of d1'})
	p.write('d2', {'x/data/box/sub/two': 'of d2'})
	compared, real = [], rv.delta_generate_backup_entries
	def noted(*args, **kwargs):
		compared.append(kwargs.get('scope_rel', ''))
		return real(*args, **kwargs)
	batches, said, box = _Batches(p.job), _told(monkeypatch), 'box'
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'box/sub'))
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		if renamed:
			box = 'box2'
			# as the pool renames it, on each of its disks
			for disk in p.disks.values():
				os.rename(os.path.join(disk, 'x/data/box'), os.path.join(disk, 'x/data', box))
			p.show()
			batches.batch((True, 'move', box, 'box'))
			assert compared == ['']
		for text in '12345':
			said.clear()
			compared.clear()
			_write(p.job.monitor, 'a.txt', text)
			batches.batch((False, 'modify', 'a.txt'))
			assert (compared, said) == ([], [])
			assert _files(committed_versions(p.job)[-1]) == {'a.txt': text, f'{box}/sub/one': 'of d1', f'{box}/sub/two': 'of d2'}
	finally:
		batches.stop()


def _renamed_on_each_disk(p, old, new):
	'''As the pool renames a folder of x/data: on each disk that has it.'''
	for disk in p.disks.values():
		if os.path.isdir(os.path.join(disk, 'x/data', old)):
			os.rename(os.path.join(disk, 'x/data', old), os.path.join(disk, 'x/data', new))
	p.show()


@pytest.mark.unit
def test_a_folder_above_a_disk_that_is_out_renamed_again_while_its_rename_is_backed_up_keeps_the_disks_files(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the comparison of the whole tree, which the place that no disk could tell of brings once nothing is at its old name, takes the second rename out of what is queued: the disk's file leaves the new versions, with no line. It waits
	# for the backup of that rename
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/box/sub'})
	p.write('d1', {'x/data/box/sub/one': 'of d1'})
	p.write('d2', {'x/data/box/sub/two': 'of d2'})
	batches = _Batches(p.job)
	real, done = rv.sweep_version_folder, []
	def renamed_again(*args, **kwargs):
		# past the replay of the first rename
		if not done:
			done.append(True)
			_renamed_on_each_disk(p, 'box2', 'box3')
			with batches.lock:
				batches.queue.append(rv.ChangeEvent(time.monotonic(), True, 'move', os.path.join(p.job.monitor, 'box3'), os.path.join(p.job.monitor, 'box2')))
		return real(*args, **kwargs)
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'box/sub'))
		monkeypatch.setattr(rv, 'sweep_version_folder', renamed_again)
		_renamed_on_each_disk(p, 'box', 'box2')
		batches.batch((True, 'move', 'box2', 'box'))
		_write(p.job.monitor, 'a.txt', 'changed')
		batches.batch((False, 'modify', 'a.txt'))
		assert done and _files(committed_versions(p.job)[-1]) == {'a.txt': 'changed', 'box3/sub/one': 'of d1', 'box3/sub/two': 'of d2'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_each_disk_that_is_out_below_a_pools_disk_has_a_line_that_names_it(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a batch counts these lines by the error's number, which is one for every disk that is out: the first disk's lines use up the RESTORE_SUMMARY_LINES, and no line names the second
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/m1', 'd2': 'x/data/m2'})
	for n in range(rv.RESTORE_SUMMARY_LINES + 5):
		# each folder is on both disks, so the pool goes on showing it, and what is missing in it has a line of its own
		p.write('d1', {f'x/data/m1/{n}/x': 'x', f'x/data/m2/{n}/other': 'o'})
		p.write('d2', {f'x/data/m2/{n}/y': 'y', f'x/data/m1/{n}/other': 'o'})
	run_backup(p.job)
	said = _told(monkeypatch)
	for disk, point in p.points.items():
		fake_pool.drop(point)
		os.rename(point, str(tmp_path / f'away-{disk}'))
		os.mkdir(point)
	p.show()
	run_backup(p.job)
	assert all(any(f'the disk of {point} is out' in line for line in said) for point in p.points.values()), said


@pytest.mark.unit
def test_a_disk_that_goes_below_a_pools_disk_during_a_walk_is_out(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the disks that are out are told as the batch begins: d2's inner disk goes as the walk is in its folder, d1's stays at the same place, and what it held is recorded as deleted
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, BELOW['both disks have one at one place']['at'])
	p.write('d1', {'x/data/sub/one': 'of d1'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	run_backup(p.job)
	walk = rv.iter_tree_entries
	def walked(path, *args, **kwargs):
		if path.rstrip('/') == p.job.monitor and 'd2' in p.points:
			p.out('d2')
			del p.points['d2']
		return walk(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'iter_tree_entries', walked)
	run_backup(p.job)
	assert 'd2' not in p.points and _files(committed_versions(p.job)[-1])['sub/two'] == 'of d2'


@pytest.mark.unit
def test_a_disk_below_a_pools_disk_is_retired_as_its_line_says(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS on 0.56.9, which leaves the whole folder out of the backup and says other steps. Files of another disk beside the one that is out are backed up, and one that goes there stays, as nobody can tell that the disk that is out has none
	# of that name, also with files in its bare folder. One line a backup says so, and the steps in it end it, with that folder moved back after
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/sub'})
	p.write('d1', {'x/data/sub/f.txt': 'f', 'x/data/sub/g/h.txt': 'h'})
	place1, place2, aside = p.points['d1'], os.path.join(p.disks['d2'], 'x', 'data', 'sub'), os.path.join(p.disks['d1'], 'x', 'aside')
	said = _told(monkeypatch)
	def held():
		said.clear()
		p.show()
		return sorted(rel for rel in p.told('by a start') if rel != 'a.txt')
	assert held() == ['sub/f.txt', 'sub/g/h.txt'] and said == []
	p.out('d1')
	_write(place2, 'x.txt')
	line = (f"reverberator job {job.job_name} UNREADABLE: {os.path.join(p.job.monitor, 'sub')}: the disk of {place1} is out: mount it again, or retire it: unmount it if it is still mounted, move {place1} aside there, not through the pool, and restart "
		f'reverberator (once more after moving files back); {rv.UNREADABLE_END}')
	for _ in range(3):
		assert held() == ['sub/f.txt', 'sub/g/h.txt', 'sub/x.txt'] and said == [line]
	os.remove(os.path.join(place2, 'x.txt'))
	_write(place1, 'y.txt')
	assert held() == ['sub/f.txt', 'sub/g/h.txt', 'sub/x.txt', 'sub/y.txt'] and said == [line] and tracked_inner_mounts(p.job) == [place1 + '/']
	os.rename(place1, aside)
	assert held() == [] and said == [] and tracked_inner_mounts(p.job) == []
	os.rename(aside, place1)
	assert held() == ['sub/y.txt'] and said == [] and tracked_inner_mounts(p.job) == []


@pytest.mark.unit
@pytest.mark.parametrize('ends', ['files of its own', 'its folder removed'])
def test_a_file_that_a_pool_puts_on_another_disk_retires_no_disk_mounted_at_the_pools_own_path(job, tmp_path, fake_pool, monkeypatch, poll_fast, ends):
	# FAILS where a file in the folder, as the pool shows it, says that the disk is retired: usb/ is mounted by hand at the pool's path, and is out; a program writes there, and the pool puts the file on d2, while the bare folder on d1 is empty.
	# All that the disk held was recorded as deleted, with no line. The folder is left alone, with a line that names the empty folder and the steps that end it, on that disk
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	bare = os.path.join(p.disks['d1'], 'x', 'data', 'usb')
	os.makedirs(bare)
	p.show()
	point = fake_pool.add_mount(os.path.join(p.job.monitor, 'usb'), 'vfat', device='8:20')
	_write(point, 'f', 'on the disk')
	assert p.told('by a start') == {'a.txt': 'a', 'usb/f': 'on the disk'}
	said = _told(monkeypatch)
	fake_pool.drop(point)
	p.write('d2', {'x/data/usb/new': 'of a program'})
	for _ in range(2):
		said.clear()
		assert p.told('by a start') == {'a.txt': 'a', 'usb/f': 'on the disk'} and tracked_inner_mounts(p.job) == ['usb/']
		assert len(said) == 1 and f'NOT BACKED UP: {p.job.monitor}/usb: ' in said[0] and f'paused while {bare} is empty, shows entries through the pool' in said[0] and f'give {bare} files of its own or remove it, and restart reverberator' in said[0], said
	if ends == 'files of its own':
		p.write('d1', {'x/data/usb/own': 'own'})
	else:
		os.rmdir(bare)
	assert p.told('by a start') == {'a.txt': 'a', 'usb/new': 'of a program', **({'usb/own': 'own'} if ends == 'files of its own' else {})} and tracked_inner_mounts(p.job) == []


@pytest.mark.unit
def test_a_disk_that_is_out_at_the_update_keeps_its_files_beside_what_the_pool_shows(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a set that 0.56.9 recorded, the pool's folder alone, is judged by what the pool shows there: d2's disk is out at the first start of this release, and a file on d1 took all of it out of the new versions, with no line. Mounted once,
	# it is known by its own place, and what is beside it is backed up while it is out
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	run_backup(p.job)
	manifest = rv.VaultManifest(p.job.job_vault)
	try:
		manifest.begin()
		manifest.conn.execute("DELETE FROM meta WHERE key = 'inner_places'")
		manifest.commit()
	finally:
		manifest.close()
	p.out('d2')
	p.write('d1', {'x/data/sub/new': 'new on d1'})
	said = _told(monkeypatch)
	assert p.told('by a start') == {'a.txt': 'a', 'sub/two': 'of d2'} and f'{p.points["d2"]} is empty' in said[0]
	p.back('d2')
	assert p.told('by a start') == {'a.txt': 'a', 'sub/two': 'of d2', 'sub/new': 'new on d1'} and tracked_inner_mounts(p.job) == [p.points['d2'] + '/', 'sub/']
	p.out('d2')
	p.write('d1', {'x/data/sub/more': 'more on d1'})
	assert p.told('by a start') == {'a.txt': 'a', 'sub/two': 'of d2', 'sub/new': 'new on d1', 'sub/more': 'more on d1'}


@pytest.mark.unit
def test_a_disk_below_a_pools_disk_that_is_mounted_at_another_path_keeps_its_files(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# pin: d2 comes back at another path while the disk mounted below it is out: the place that was remembered is below no disk of the pool any more, and d1 has a file in that folder. The empty folder on the disk says that it is out, as for a disk
	# mounted at the pool's own path
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	p.write('d1', {'x/data/sub/one': 'of d1'})
	assert p.told('by a start') == {'a.txt': 'a', 'sub/one': 'of d1', 'sub/two': 'of d2'}
	p.out('d2')
	said, was = _told(monkeypatch), p.disks['d2']
	p.disks['d2'] = os.path.join(os.path.dirname(was), 'd2-again')
	os.rename(was, p.disks['d2'])
	os.mkdir(was)
	fake_pool.drop(was)
	fake_pool.pools[p.pool] = [p.disks['d1'], fake_pool.add_mount(p.disks['d2'])]
	fake_pool.mount(p.pool)
	p.show()
	for _ in range(2):
		assert p.told('by a start') == {'a.txt': 'a', 'sub/one': 'of d1', 'sub/two': 'of d2'}
	assert f"paused while {p.disks['d2']}/x/data/sub is empty" in said[0]


@pytest.mark.unit
def test_a_disk_of_the_pool_that_cannot_look_pauses_no_folder(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# pin: usb/, which a commit remembers, holds files on d1, and d2 cannot look at its folder of that name: what is missing there stays by the word of d2, and what d1 has there is backed up. Nor does an empty folder on d2 pause one that no commit
	# remembers, but only the monitor's tables showed
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	p.write('d1', {'x/data/usb/f': 'f'})
	state, place, real = rv.PoolGuard([p.job.monitor]).state_of(p.job.monitor), os.path.join(p.disks['d2'], 'x', 'data', 'usb'), rv.inner_folder_look
	paused = lambda **alone: rv.paused_inner_mounts(p.job.monitor, ['usb/'], rv.current_mount_table(), pool=state, **alone)
	os.makedirs(place)
	assert paused() == {'usb/'} and paused(alone={'usb/'}) == set()
	monkeypatch.setattr(rv, 'inner_folder_look', lambda folder: OSError(errno.EIO, os.strerror(errno.EIO)) if folder == place else real(folder))
	assert paused() == set()


@pytest.mark.unit
def test_a_disk_below_a_pools_disk_in_a_folder_that_the_skip_list_names_has_no_line(job, tmp_path, fake_pool, poll_fast):
	# FAILS where the skip list, which names folders as the pool shows them, is asked by the path below the disk: a line at each backup for a folder that is left out of them
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/cache/sub'})
	place, state = p.points['d2'] + '/', rv.PoolGuard([p.job.monitor]).state_of(p.job.monitor)
	p.out('d2', pulled=True)
	out = lambda *folders: (rv.paused_inner_mounts(p.job.monitor, [place], rv.current_mount_table(), rv.SkipList(p.job.monitor, list(folders)).skips, pool=state, alerts=(alerts := {})), sorted(alerts))
	assert out() == ({place}, [place]) and out('cache/') == out('cache/sub/') == (set(), [])


@pytest.mark.unit
@pytest.mark.parametrize('how', ['renamed', 'beside a file of another disk', 'alone below a disk of the pool', 'beside a file in a pool mounted in the folder', 'alone below a disk of such a pool',
	'renamed below a disk of the pool', 'renamed in a pool mounted in the folder'])
def test_the_top_folder_of_a_disk_that_is_out_keeps_its_own_mode(job, tmp_path, fake_pool, monkeypatch, poll_fast, how):
	# FAILS where the version's folder takes the metadata of what stands at that place while the disk is out: the bare mount point's, or another disk's folder's. Nor is that a difference that makes a version at each start
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	mode, at = lambda rel: os.stat(os.path.join(committed_versions(it)[-1], rel)).st_mode & 0o777, 'usb'
	if how == 'renamed':
		it = job
		seed_monitor(job, {'a.txt': 'a', 'usb/f': 'on the disk'})
		point = fake_pool.add_mount(os.path.join(os.path.realpath(job.monitor), 'usb'), 'vfat', device='8:20')
	else:
		inner = 'such a pool' in how or 'mounted in the folder' in how
		disk_folder = 'usb' if inner else 'x/data/usb'
		p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': disk_folder}, inner=inner)
		it, point, at = p.job, os.path.join(p.pool if inner else p.job.monitor, 'usb'), 'pool/usb' if inner else 'usb'
		p.write('d2', {f'{disk_folder}/f': 'on the disk'})
		if 'beside' in how:
			p.write('d1', {f'{disk_folder}/other': 'of d1'})
	os.chmod(point, 0o700)
	if how != 'renamed':
		top = p.pool if inner else it.monitor
		times = (os.stat(top).st_atime_ns, os.stat(top).st_mtime_ns)
	batches = _Batches(it)
	try:
		assert mode(at) == 0o700
		if how == 'renamed':
			os.rename(point, tmp_path / 'the-disk')
			fake_pool.drop(point)
			at = 'finance'
			os.mkdir(os.path.join(job.monitor, at))
			batches.batch((True, 'scan', 'usb'), (True, 'move', at, 'usb'))
		else:
			p.out('d2')
			if 'renamed' in how:
				# the bare folder, on the disk of the pool and as the pool shows it
				old, at = at, os.path.join(os.path.dirname(at), 'finance')
				os.rename(p.points['d2'], os.path.join(os.path.dirname(p.points['d2']), 'finance'))
				p.show()
				batches.batch((True, 'move', at, old))
			else:
				# the stand-in makes its pool anew, and the pool's own folder, or the monitored one (whose record root alone writes), which is the place of no disk, would have new times
				os.utime(top, ns=times)
		os.chmod(os.path.join(it.monitor, at), 0o755)
		batches.batch((True, 'scan', at))
		# as of a chmod of the bare folder
		batches.batch((True, 'attrib', at))
	finally:
		batches.stop()
	versions = committed_versions(it)
	for _ in range(2):
		_Batches(it).stop()
	assert mode(at) == 0o700 and _files(versions[-1])[f'{at}/f'] == 'on the disk' and committed_versions(it) == versions


@pytest.mark.unit
def test_a_change_of_mode_made_while_a_disk_at_the_monitored_folders_place_is_out_is_backed_up(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where what a comparison finds of a folder's mode under the place of that disk is left alone, or an event of it: every folder lies below it, and one that somebody closes is closed in the version
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data'})
	p.write('d1', {'x/data/docs/f': 'f'})
	p.write('d2', {'x/data/docs/g': 'of d2'})
	batches = _Batches(p.job)
	mode = lambda: os.stat(os.path.join(committed_versions(p.job)[-1], 'docs')).st_mode & 0o777
	try:
		p.out('d2')
		os.chmod(os.path.join(p.job.monitor, 'docs'), 0o711)
		batches.batch((True, 'scan', 'docs'))
		assert mode() == 0o711
		os.chmod(os.path.join(p.job.monitor, 'docs'), 0o700)
		batches.batch((True, 'attrib', 'docs'))
		assert mode() == 0o700 and _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'docs/f': 'f', 'docs/g': 'of d2'}
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('was, now', [(0o755, 0o700), (0o700, 0o755)], ids=['closed', 'opened'])
@pytest.mark.parametrize('how', ['while stopped', 'in a batch that is compared', 'of a folder moved there'])
@pytest.mark.parametrize('at', ['x/data/sub', 'x/data'], ids=['under the place', "any folder, the disk at the monitored folder's own"])
def test_a_folder_under_the_place_of_a_disk_that_is_out_is_closed_at_once_and_opened_when_that_disk_is_back(job, tmp_path, fake_pool, monkeypatch, poll_fast, at, how, was, now):
	# FAILS where a folder under that place that somebody closes stays open in the version, and where one that gets more rights has them there before the disk is back, which can hold a folder of that name with files in it
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': at})
	top = os.path.relpath(at, 'x/data')
	docs, other, moved, to = (os.path.normpath(os.path.join(*rel)) for rel in ((top, 'docs'), (top, 'other'), ('moved',), (top, 'moved2')))
	p.write('d2', {f'{at}/two': 'on the disk'})
	p.write('d1', {f'x/data/{docs}/f': 'f', f'x/data/{other}/f': 'other', 'x/data/moved/f': 'moved'})
	def on_both(do, *rels):
		# the pool is a plain folder here, so what is done to it is done to d1 as well
		for base in (p.job.monitor, os.path.join(p.disks['d1'], 'x/data')):
			do(*(os.path.join(base, rel) for rel in rels))
	changed = to if how == 'of a folder moved there' else docs
	before = moved if changed == to else docs
	on_both(lambda path: os.chmod(path, was), before)
	p.told('by a start')
	mode = lambda rel: os.stat(os.path.join(committed_versions(p.job)[-1], rel)).st_mode & 0o777
	assert mode(before) == was
	batches = _Batches(p.job) if how != 'while stopped' else None
	try:
		p.out('d2')
		on_both(lambda path: os.chmod(path, was), before)
		if batches:
			batches.batch((True, 'scan', before))
		else:
			p.told('by a start')
		if how == 'of a folder moved there':
			on_both(os.rename, moved, to)
		on_both(lambda path: os.chmod(path, now), changed)
		if how == 'in a batch that is compared':
			on_both(shutil.rmtree, other)
			batches.batch((True, 'attrib', docs), (False, 'delete', f'{other}/f'), (True, 'delete', other))
		elif how == 'of a folder moved there':
			batches.batch((True, 'move', to, moved), (True, 'attrib', to))
		else:
			p.told('by a start')
		# a folder that is moved from one place to another under that disk's is copied anew, as the disk cannot tell of either: a new folder has what it shows
		anew = how == 'of a folder moved there' and at == 'x/data'
		assert mode(changed) == (now if anew else was & now) and _files(committed_versions(p.job)[-1])[os.path.normpath(os.path.join(top, 'two'))] == 'on the disk'
		p.back('d2')
		on_both(lambda path: os.chmod(path, now), changed)
		if batches:
			batches.batch((True, 'scan', top if top != '.' else changed))
		else:
			p.told('by a start')
		assert mode(changed) == now
	finally:
		if batches:
			batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by an event', 'by a scan', 'by a start'])
@pytest.mark.parametrize('what', ['there all along', 'made since', 'moved there since', 'made since, and opened later'])
@pytest.mark.parametrize('at', ['x/data/sub', 'x/data'], ids=['under the place', "any folder, the disk at the monitored folder's own"])
def test_a_folder_of_another_disk_does_not_open_the_one_that_a_disk_which_is_out_holds(job, tmp_path, fake_pool, monkeypatch, poll_fast, at, what, how):
	# FAILS where the version's folder, which holds the files of the disk that is out, takes the wider mode of a folder of that name that the pool shows meanwhile
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': at})
	top = os.path.relpath(at, 'x/data')
	team, docs, new = (os.path.normpath(os.path.join(top, rel)) for rel in ('team', 'team/docs', 'team/new'))
	p.write('d2', {f'x/data/{docs}/f': 'on the disk'})
	p.write('d1', {f'x/data/{team}/k': 'k', **({f'x/data/{docs}/g': 'of d1'} if what == 'there all along' else {f'x/data/{new}/g': 'g'} if what == 'moved there since' else {})})
	def on_both(do, *rels):
		# the pool is a plain folder here, so what is done to it is done to d1 as well
		for base in (p.job.monitor, os.path.join(p.disks['d1'], 'x/data')):
			do(*(os.path.join(base, rel) for rel in rels))
	os.chmod(os.path.join(p.job.monitor, docs), 0o700)
	mode = lambda: os.stat(os.path.join(committed_versions(p.job)[-1], docs)).st_mode & 0o777
	batches = _Batches(p.job)
	try:
		assert mode() == 0o700
		p.out('d2')
		if what == 'there all along':
			event = (True, 'attrib', docs)
		else:
			batches.batch((True, 'scan', team))
			event = (True, 'move', docs, new) if what == 'moved there since' else (True, 'create', docs)
			on_both(os.rename, new, docs) if what == 'moved there since' else on_both(os.mkdir, docs)
			if what == 'made since, and opened later':
				on_both(lambda path: os.chmod(path, 0o700), docs)
				batches.batch(event)
				event = (True, 'attrib', docs)
		on_both(lambda path: os.chmod(path, 0o755), docs)
		if how == 'by a start':
			batches.stop()
			_Batches(p.job).stop()
		else:
			batches.batch((True, 'scan', team) if how == 'by a scan' else event)
	finally:
		batches.stop()
	assert mode() == 0o700 and _files(committed_versions(p.job)[-1])[f'{docs}/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by an event', 'by a scan', 'by a start', 'renamed'])
def test_a_bare_folder_that_is_closed_does_not_close_the_folder_of_the_disk_that_is_out(job, tmp_path, fake_pool, monkeypatch, poll_fast, how):
	# FAILS where what takes rights away is taken there too: a mount point that nobody may write to beside its disk would close the disk's folder in the version, and make a version each time the disk goes and comes
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d2', {'x/data/usb/f': 'on the disk'})
	p.write('d1', {'x/data/usb/other': 'of d1'})
	batches, at = _Batches(p.job), 'usb'
	mode = lambda: os.stat(os.path.join(committed_versions(p.job)[-1], at)).st_mode & 0o777
	try:
		was = mode()
		p.out('d2')
		if how == 'renamed':
			at = 'finance'
			for disk in p.disks.values():
				os.rename(os.path.join(disk, 'x/data/usb'), os.path.join(disk, 'x/data', at))
			p.show()
		os.chmod(os.path.join(p.job.monitor, at), 0o500)
		if how == 'by a start':
			batches.stop()
			batches = _Batches(p.job)
		else:
			batches.batch((True, 'move', at, 'usb') if how == 'renamed' else (True, 'attrib' if how == 'by an event' else 'scan', at))
	finally:
		batches.stop()
	assert mode() == was != 0o500 and _files(committed_versions(p.job)[-1])[f'{at}/f'] == 'on the disk' and (how in ('by a start', 'renamed') or len(committed_versions(p.job)) == 1)


def _access_list(*named, mask=5):
	'''An access list as the kernel keeps one: its owner, each of named, (kind, who, rights), and what it gives at most (r-x, or mask), and nobody else.'''
	return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', kind, rights, who) for kind, who, rights in ((1, 0xffffffff, 7), *named, (0x10, 0xffffffff, mask), (0x20, 0xffffffff, 0)))


@pytest.mark.unit
def test_of_a_folder_that_a_disk_cannot_tell_of_only_what_takes_rights_away_is_taken(tmp_path):
	# FAILS where a folder is given rights or an owner, where one that takes away and gives counts as closed, or where a disk is asked of a folder that is only closed
	root, version, asked, entries = str(tmp_path / 'root'), str(tmp_path / 'version'), [], {}
	ann, ben = [_access_list((2, who, 5), (4, 0xffffffff, 0)) for who in (1234, 5678)]
	# four names and the group make 68 bytes, which two entries' are not compared by but by their digest
	staff = [(2, who, 5) for who in (1, 2, 3, 4)]
	four, five, shut = (_access_list(*names, (4, 0xffffffff, 0), mask=mask) for names, mask in ((staff, 5), ((*staff, (2, 5, 5)), 5), (staff, 1)))
	for name, was, now, *lists in (('closed', 0o755, 0o700), ('its times alone', 0o755, 0o755), ('opened', 0o700, 0o755), ('opened for others, closed for some', 0o750, 0o705), ('to be shared', 0o755, 0o3755),
			('its sticky bit given', 0o777, 0o1777), ('its sticky bit taken away', 0o1777, 0o777), ('to be shared no more', 0o1777, 0o755), ('closed to all but its group', 0o1777, 0o770), ('opened, every disk tells', 0o700, 0o755), ('not in the version', None, 0o755),
			('its list, unchanged', 0o750, 0o750, ann, ann), ('a list', 0o750, 0o750, b'', ann), ('no list', 0o750, 0o750, ann, b''), ('another list', 0o750, 0o750, ann, ben), ('no list, and closed', 0o750, 0o700, ann, b''), ('a long list, closed for some', 0o750, 0o710, four, shut), ('a long list with another name', 0o750, 0o750, four, five)):
		for folder, mode, given in zip((version, root), (was, now), lists or (b'', b'')):
			if mode is not None:
				path = os.path.join(folder, name)
				os.makedirs(path)
				os.chmod(path, mode)
				if given:
					os.setxattr(path, rv.ACCESS_LIST, given)
		entries[os.path.join(root, name, '')] = rv.BackupEntryValues('t', 'attrib', None)
	def tell(folder, name):
		assert folder == root
		asked.append(name)
		return [(f'{name}/', OSError()) if 'tells' in name else (None, OSError())]
	guard = types.SimpleNamespace(tell=tell, state_of=lambda path: None)
	def keeps(entries, guard=guard):
		reported = set()
		rv.keep_folder_rights(entries, version, root, guard, reported)
		assert {kind for kind, _ in reported} <= {'untold'}
		return [os.path.relpath(path, root) for path in sorted(path for _, path in reported)]
	before = [os.path.relpath(path, root) for path in entries]
	taken = ['closed', 'its times alone', 'its sticky bit given', 'to be shared no more', 'closed to all but its group', 'opened, every disk tells', 'its list, unchanged', 'no list, and closed', 'a long list, closed for some']
	# (one with nothing in the version can lie under a folder that the batch renames: the comparison after the replay finds it)
	assert keeps(entries) == sorted(set(before) - set(taken))
	assert [os.path.relpath(path, root) for path in entries] == taken and asked == [name for name in before if name not in taken or 'tells' in name]
	# a link in the place of a folder says nothing of its mode
	at, closed = os.path.join(root, 'opened'), os.path.join(root, 'opened for others, closed for some')
	os.rename(at, at + '.aside')
	os.chmod(closed, 0o700)
	os.symlink(closed, at)
	entries = {os.path.join(at, ''): rv.BackupEntryValues('t', 'attrib', None)}
	assert keeps(entries) == ['opened'] and not entries
	os.unlink(at)
	os.rename(at + '.aside', at)
	# off a pool nothing is asked
	entries = {os.path.join(root, 'opened', ''): rv.BackupEntryValues('t', 'attrib', None)}
	assert keeps(entries, types.SimpleNamespace(tell=None)) == [] and len(entries) == 1
	# at the mount point of a disk that is out neither is taken
	entries = {os.path.join(root, name, ''): rv.BackupEntryValues('t', 'attrib', None) for name in ('closed', 'opened')}
	pool = rv.PoolState(str(tmp_path), (('/mnt/d1', '1'), ('/mnt/d2', '2')), None, '3')
	assert keeps(entries, types.SimpleNamespace(tell=tell, state_of=lambda path: pool, out=lambda place: place if place.startswith('/mnt/d2/root/') else None)) == ['closed', 'opened'] and not entries


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by an event', 'by a scan'])
@pytest.mark.parametrize('between', ['another folder at its name', 'a link at the folder above it'])
def test_the_replay_asks_of_the_folder_that_it_has_opened(job, tmp_path, fake_pool, monkeypatch, poll_fast, between, how):
	# FAILS where the rule is asked before the replay alone, of the folder's path: what stands there at that look, closed or not on the pool at all, is not the folder whose mode the version is given later
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data'})
	p.write('d2', {'x/data/share/docs/f': 'on the disk'})
	p.write('d1', {'x/data/share/k': 'k'})
	share = os.path.join(p.job.monitor, 'share')
	docs, other = os.path.join(share, 'docs'), str(tmp_path / 'pool' / 'x' / 'other')
	os.chmod(docs, 0o700)
	os.mkdir(other, 0o700)
	batches, asks, met = _Batches(p.job), rv.keep_folder_rights, []
	def meanwhile(entries, *args, **kwargs):
		if os.path.join(docs, '') not in entries:
			return asks(entries, *args, **kwargs)
		met.append(1)
		at = docs if between.startswith('another') else share
		os.rename(at, at + '.away')
		os.rename(other, at) if at == docs else os.symlink(tmp_path, at)
		try:
			return asks(entries, *args, **kwargs)
		finally:
			os.rename(at, other) if at == docs else os.unlink(at)
			os.rename(at + '.away', at)
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'share'))
		os.mkdir(docs)
		os.chmod(docs, 0o755)
		monkeypatch.setattr(rv, 'keep_folder_rights', meanwhile)
		batches.batch((True, 'attrib' if how == 'by an event' else 'scan', 'share/docs'))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert met and os.stat(os.path.join(version, 'share/docs')).st_mode & 0o777 == 0o700 and _files(version)['share/docs/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('rel', ['usb', 'usb/docs'])
@pytest.mark.parametrize('bare', [0o700, 0o755], ids=['more closed', 'more open'])
def test_a_disk_that_goes_during_the_replay_keeps_the_modes_of_its_folders(job, tmp_path, fake_pool, monkeypatch, poll_fast, rel, bare):
	# FAILS where the rule is asked before the replay alone, or by the mount table of before it: a folder that was closed while its disk was mounted is given what shows once the disk is gone
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d2', {f'x/data/{rel}/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k', f'x/data/{rel}/g': 'of d1'})
	folder = os.path.join(p.job.monitor, rel)
	os.chmod(folder, 0o750)
	batches, replay, went = _Batches(p.job), rv.do_reverb_backup, []
	def goes(*args, **kwargs):
		if not went:
			went.append(True)
			p.out('d2')
			os.chmod(folder, bare)
		return replay(*args, **kwargs)
	try:
		os.chmod(folder, 0o710)
		monkeypatch.setattr(rv, 'do_reverb_backup', goes)
		batches.batch((True, 'attrib', rel))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	# (of a folder below the mount point one that is more closed is taken)
	assert went and os.stat(os.path.join(version, rel)).st_mode & 0o777 == (0o700 if bare == 0o700 and rel != 'usb' else 0o750) and _files(version)[f'{rel}/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('at', ['x/data', 'x', 'x/data/sub'], ids=["at the monitored folder's own place", 'above it', 'in it'])
@pytest.mark.parametrize('was, now', [(0o700, 0o755), (0o755, 0o700)], ids=['opened', 'closed'])
@pytest.mark.parametrize('how', ['by its event', 'by a comparison', 'by a start', 'beside a file'])
def test_the_monitored_folder_keeps_its_own_mode_while_a_disk_at_its_place_is_out(job, tmp_path, fake_pool, monkeypatch, poll_fast, how, was, now, at):
	# FAILS where the record of the monitored folder's own mode is what shows, whatever a disk of the pool cannot tell: the bare folder's, over that disk's files. (The record is an attribute that root alone can write: it has another name here)
	monkeypatch.setattr(rv, 'ROOT_META_XATTR', 'user.reverberator.root')
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': at})
	p.write('d2', {'x/data/sub/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k'})
	os.chmod(p.job.monitor, was)
	kept = lambda: rv.load_root_meta(committed_versions(p.job)[-1]).mode
	batches = _Batches(p.job)
	try:
		assert kept() == was
		p.out('d2')
		os.chmod(p.job.monitor, now)
		def once():
			nonlocal batches
			if how == 'by a start':
				batches.stop()
				batches = _Batches(p.job)
			elif how == 'beside a file':
				_write(p.job.monitor, 'k', f'k{len(committed_versions(p.job))}')
				batches.batch((False, 'modify', 'k'))
			else:
				batches.batch((True, 'attrib', None) if how == 'by its event' else (False, 'full_scan', None))
		once()
		# what only closes it is taken, also where what shows is the bare folder of that disk: the record alone holds it
		assert kept() == (was if now == 0o755 and at != 'x/data/sub' else now)
		made = len(committed_versions(p.job))
		if how != 'beside a file':
			once()
			assert len(committed_versions(p.job)) == made
		p.back('d2')
		batches.batch((False, 'full_scan', None))
		assert kept() == now
	finally:
		batches.stop()


@pytest.mark.unit
def test_the_monitored_folders_mode_is_in_the_version_once_a_failing_disk_reads(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where nothing remembers that the record kept the mode of before: it waits for a start, or the next comparison of the whole tree
	monkeypatch.setattr(rv, 'ROOT_META_XATTR', 'user.reverberator.root')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/usb'})
	p.write('d1', {'x/data/k': 'k'})
	os.chmod(p.job.monitor, 0o700)
	place, failing, lstat = os.path.join(p.disks['d1'], 'x/data'), [], os.lstat
	def look(path, *args, **kwargs):
		if failing and not isinstance(path, int) and os.fspath(path) == place:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', look)
	kept = lambda: rv.load_root_meta(committed_versions(p.job)[-1]).mode
	batches = _Batches(p.job)
	try:
		failing.append(True)
		os.chmod(p.job.monitor, 0o755)
		batches.batch((True, 'attrib', None))
		assert kept() == 0o700
		failing.clear()
		_write(p.job.monitor, 'k', 'k2')
		batches.batch((False, 'modify', 'k'))
		assert kept() == 0o755
	finally:
		batches.stop()


@pytest.mark.unit
def test_no_folder_below_a_disk_that_is_out_is_asked_for_by_itself(tmp_path):
	# FAILS where each folder that was kept as it is is asked for before every backup: as many looks at each disk as folders, while one answer is that of all below the mount point
	root, asked = str(tmp_path), []
	for name in ('usb/a', 'usb/b/c', 'beside'):
		os.makedirs(os.path.join(root, name))
	untold = {name: os.path.join(root, name) for name in ('usb/a', 'usb/b/c', 'beside')}
	assert rv.told_again(untold, root, lambda folder, name=None: asked.append(folder) or [], set(), {os.path.join(root, 'usb/')}) == ['beside']
	assert set(asked) == {root, os.path.join(root, 'beside')}


@pytest.mark.unit
def test_a_disk_below_an_inner_pools_disk_in_a_folder_that_the_skip_list_names_has_no_line(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a place is known by the one path at which the monitored folder's own pool shows it: a disk below a disk of a pool that is mounted in the monitored folder counts as out in a folder that is left out of the backups, with a line at each
	skips = str(tmp_path / 'skip.txt')
	_write(str(tmp_path), 'skip.txt', 'cache/\n')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'cache/sub'}, inner=True)
	p.write('d2', {'cache/sub/f': 'on the disk'})
	p.write('d1', {'more/g': 'g'})
	startup = rv.JobStartup(p.job.job_name, p.job.monitor, skips)
	startup.watching.set()
	batches = _Batches(p.job, startup=startup)
	lines, said = _lines(monkeypatch), _told(monkeypatch)
	try:
		assert p.points['d2'] + '/' in tracked_inner_mounts(p.job)
		p.out('d2', pulled=True)
		for n in range(2):
			_write(p.job.monitor, 'a.txt', f'changed {n}')
			batches.batch((False, 'modify', 'a.txt'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'changed 1', 'pool/more/g': 'g'}
		assert said == [] and not [line for line in lines if 'Inner mounts' in line], (said, lines)
		assert p.points['d2'] + '/' in tracked_inner_mounts(p.job)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_below_a_pool_that_is_mounted_below_a_branch_stays_asked_where_the_skip_list_names_hidden_folders(job, tmp_path, fake_pool, poll_fast):
	# FAILS where the disk's place, which the pool that holds it gives by a path that leads out of the monitored folder ( it starts with ../ ), is taken for one in a hidden folder: the disk is asked of nothing, and its files leave the new versions once it is out
	pool = os.path.realpath(tmp_path / 'pool')
	job = job._replace(monitor=os.path.join(pool, 'x', 'data'))
	seed_monitor(job, {'a.txt': 'a'})
	disk, _ = fake_pool.add(pool, ['d1', 'd2'])
	inner = os.path.join(disk, 'x', 'data', 'in')
	_, second = fake_pool.add(inner, ['q1', 'q2'])
	usb = fake_pool.add_mount(os.path.join(second, 'usb'), 'vfat', device='8:17')
	# what the disk holds, there and as each pool shows it
	views = [usb, os.path.join(inner, 'usb'), os.path.join(job.monitor, 'in', 'usb')]
	for folder in views:
		_write(folder, 'f', 'on the disk')
	_write(str(tmp_path), 'skip.txt', '.*\n')
	startup = rv.JobStartup(job.job_name, job.monitor, str(tmp_path / 'skip.txt'))
	startup.watching.set()
	batches = _Batches(job, startup=startup)
	try:
		assert usb + '/' in tracked_inner_mounts(job)
		fake_pool.drop(usb)
		for folder in views:
			os.remove(os.path.join(folder, 'f'))
		_write(job.monitor, 'a.txt', 'changed')
		batches.batch((False, 'full_scan', None))
		assert _files(committed_versions(job)[-1]) == {'a.txt': 'changed', 'in/usb/f': 'on the disk'}
		assert usb + '/' in tracked_inner_mounts(job)
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('first', ['the rename', 'the chmod'])
@pytest.mark.parametrize('what', ["the mount point's own folder", 'a folder under it'])
def test_a_folder_of_a_disk_that_is_out_keeps_its_mode_where_a_folder_above_it_is_renamed_in_the_same_batch(job, tmp_path, fake_pool, monkeypatch, poll_fast, what, first):
	# FAILS where a folder that the version has under its old name yet is taken for one that it does not have, and gets the mode that shows
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/a/usb'})
	rel = 'usb' if what.startswith('the') else 'usb/docs'
	p.write('d2', {f'x/data/a/{rel}/f': 'on the disk'})
	p.write('d1', {'x/data/a/k': 'k', f'x/data/a/{rel}/g': 'of d1'})
	os.chmod(os.path.join(p.job.monitor, 'a', rel), 0o700)
	mode = lambda folder: os.stat(os.path.join(committed_versions(p.job)[-1], folder, rel)).st_mode & 0o777
	batches = _Batches(p.job)
	try:
		assert mode('a') == 0o700
		p.out('d2')
		for disk in p.disks.values():
			os.rename(os.path.join(disk, 'x/data/a'), os.path.join(disk, 'x/data/b'))
		p.show()
		os.chmod(os.path.join(p.job.monitor, 'b', rel), 0o755)
		move, chmod = (True, 'move', 'b', 'a'), (True, 'attrib', f'b/{rel}' if first == 'the rename' else f'a/{rel}')
		batches.batch(*((move, chmod) if first == 'the rename' else (chmod, move)))
		assert mode('b') == 0o700
		batches.batch((True, 'scan', 'b'))
	finally:
		batches.stop()
	assert mode('b') == 0o700 and _files(committed_versions(p.job)[-1])[f'b/{rel}/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('given', [0o710, 0o770], ids=['closed before', 'opened before'])
@pytest.mark.parametrize('rel', ['usb', 'usb/docs'])
def test_a_disk_that_goes_while_a_backup_waits_for_its_locks_keeps_the_modes_of_its_folders(job, tmp_path, fake_pool, monkeypatch, poll_fast, rel, given):
	# FAILS where the rule for folders of a disk that is out is asked before that wait alone, or after it by the mount table of before: the batch goes on with a change that was made on the disk, and gives the version's folder what
	# shows once the disk is gone
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d2', {f'x/data/{rel}/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k', f'x/data/{rel}/g': 'of d1'})
	folder = os.path.join(p.job.monitor, rel)
	os.chmod(folder, 0o750)
	batches, take, went = _Batches(p.job), rv.BackupLocks.take, []
	def goes(locks, *args, **kwargs):
		if not went:
			went.append(True)
			p.out('d2')
			os.chmod(folder, 0o755)
		return take(locks, *args, **kwargs)
	try:
		os.chmod(folder, given)
		_write(p.job.monitor, 'k', 'k2')
		monkeypatch.setattr(rv.BackupLocks, 'take', goes)
		batches.batch((True, 'attrib', rel), (False, 'modify', 'k'))
		# no folder below the disk that is out is looked for by itself before the next backup, whatever waits there
		looks, quiet_look = [], rv.quiet_look
		monkeypatch.setattr(rv, 'quiet_look', lambda path, *args, **kwargs: looks.append(path) or quiet_look(path, *args, **kwargs))
		_write(p.job.monitor, 'k', 'k3')
		batches.batch((False, 'modify', 'k'))
		assert not [path for path in looks if '/usb/docs' in path]
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert went and os.stat(os.path.join(version, rel)).st_mode & 0o777 == 0o750 and _files(version)[f'{rel}/f'] == 'on the disk' and _files(version)['k'] == 'k3'


@pytest.mark.unit
def test_a_disk_that_goes_while_a_backup_waits_for_its_locks_is_out_to_a_rename_asked_of_later(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the mount table that a question before the wait read answers after it: a folder that was renamed is given what shows once the disk is gone
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d2', {'x/data/usb/docs/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k', 'x/data/usb/docs/g': 'of d1'})
	folder, renamed = os.path.join(p.job.monitor, 'usb/docs'), os.path.join(p.job.monitor, 'usb/docs2')
	os.chmod(folder, 0o750)
	batches, take, went = _Batches(p.job), rv.BackupLocks.take, []
	def goes(locks, *args, **kwargs):
		if not went:
			went.append(True)
			p.out('d2')
			os.chmod(renamed, 0o755)
		return take(locks, *args, **kwargs)
	try:
		# renamed on both disks, as the pool renames it
		for disk in p.disks.values():
			os.rename(os.path.join(disk, 'x/data/usb/docs'), os.path.join(disk, 'x/data/usb/docs2'))
		p.show()
		os.chmod(renamed, 0o750)
		_write(p.job.monitor, 'k', 'k2')
		monkeypatch.setattr(rv.BackupLocks, 'take', goes)
		# (the attributes of usb, asked before the wait, have the table read then)
		batches.batch((True, 'attrib', 'usb'), (True, 'move', 'usb/docs2', 'usb/docs'), (False, 'modify', 'k'))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert went and os.stat(os.path.join(version, 'usb/docs2')).st_mode & 0o777 == 0o750 and _files(version)['usb/docs2/f'] == 'on the disk'


@pytest.mark.unit
def test_a_disk_that_goes_after_the_check_that_follows_the_replay_keeps_the_modes_of_its_folders(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the mount table that the check after the replay read, to ask of a file that went while the copies were made, answers for the folders' modes after it: the folder of a disk that has gone is given what shows
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d2', {'x/data/usb/docs/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k', 'x/data/usb/docs/g': 'of d1'})
	folder = os.path.join(p.job.monitor, 'usb/docs')
	os.chmod(folder, 0o750)
	batches, copies, settle, went = _Batches(p.job), rv.copies_command, rv.WrittenFolders.settle, []
	def meanwhile(*args, **kwargs):
		if os.path.exists(os.path.join(p.disks['d1'], 'x/data/usb/new')):
			os.remove(os.path.join(p.disks['d1'], 'x/data/usb/new'))
			os.remove(os.path.join(p.job.monitor, 'usb/new'))
		return copies(*args, **kwargs)
	def goes(written, *args, **kwargs):
		if not went:
			went.append(True)
			p.out('d2')
			os.chmod(folder, 0o755)
		return settle(written, *args, **kwargs)
	try:
		p.write('d1', {'x/data/usb/new': 'n'})
		os.chmod(folder, 0o710)
		monkeypatch.setattr(rv, 'copies_command', meanwhile)
		monkeypatch.setattr(rv.WrittenFolders, 'settle', goes)
		batches.batch((True, 'attrib', 'usb/docs'), (False, 'create', 'usb/new'))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert went and os.stat(os.path.join(version, 'usb/docs')).st_mode & 0o777 == 0o750 and _files(version)['usb/docs/f'] == 'on the disk'


@pytest.mark.unit
def test_the_monitored_folder_whose_record_was_kept_by_the_second_reading_is_asked_for_again(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a second reading of the monitored folder, after a first that failed, keeps the record and does not say so: nothing asks for it again once the disk can tell
	monkeypatch.setattr(rv, 'ROOT_META_XATTR', 'user.reverberator.root')
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data'})
	p.write('d2', {'x/data/sub/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k'})
	os.chmod(p.job.monitor, 0o700)
	batches, now, failed = _Batches(p.job), rv.root_meta_now, []
	def unread_once(*args, **kwargs):
		if not failed:
			failed.append(True)
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return now(*args, **kwargs)
	try:
		p.out('d2')
		os.chmod(p.job.monitor, 0o755)
		monkeypatch.setattr(rv, 'root_meta_now', unread_once)
		_write(p.job.monitor, 'k', 'k2')
		batches.batch((False, 'modify', 'k'))
		assert failed and rv.load_root_meta(committed_versions(p.job)[-1]).mode == 0o700
		waiting, told = [], rv.told_again
		monkeypatch.setattr(rv, 'told_again', lambda untold, *args: waiting.extend(untold.values()) or told(untold, *args))
		_write(p.job.monitor, 'k', 'k3')
		batches.batch((False, 'modify', 'k'))
		assert p.job.monitor in waiting
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('error', [errno.ENOENT, errno.EACCES], ids=['gone', 'refused'])
@pytest.mark.parametrize('how', ['by a scan', 'by a start'])
@pytest.mark.parametrize('at', ['x/data/sub', 'x/data'], ids=['under the place', "any folder, the disk at the monitored folder's own"])
def test_a_folder_that_does_not_answer_its_look_is_not_copied_anew_over_the_one_in_the_version(job, tmp_path, fake_pool, monkeypatch, poll_fast, at, how, error):
	# FAILS where a comparison whose one look at a folder fails calls it new: the replay then gives the version's folder, which holds the files of the disk that is out, all that shows by then
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': at})
	docs = os.path.normpath(os.path.join(os.path.relpath(at, 'x/data'), 'docs'))
	p.write('d2', {f'x/data/{docs}/f': 'on the disk'})
	p.write('d1', {f'x/data/{docs}/g': 'of d1'})
	folder = os.path.join(p.job.monitor, docs)
	os.chmod(folder, 0o700)
	compare, lstat, met = rv.compare_entry, os.lstat, []
	def at_the_look(monitor_entry, *args, **kwargs):
		if os.fspath(monitor_entry).rstrip('/') != folder:
			return compare(monitor_entry, *args, **kwargs)
		me = threading.get_ident()
		def fails(path, *more, **given):
			if threading.get_ident() == me and not isinstance(path, int) and os.fspath(path).rstrip('/') == folder:
				met.append(path)
				raise OSError(error, os.strerror(error), path)
			return lstat(path, *more, **given)
		os.lstat = fails
		try:
			return compare(monitor_entry, *args, **kwargs)
		finally:
			os.lstat = lstat
	batches = _Batches(p.job)
	try:
		p.out('d2')
		os.chmod(folder, 0o755)
		monkeypatch.setattr(rv, 'compare_entry', at_the_look)
		if how == 'by a start':
			batches.stop()
			batches = _Batches(p.job)
		else:
			batches.batch((True, 'scan', docs))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert met and os.stat(os.path.join(version, docs)).st_mode & 0o777 == 0o700 and _files(version)[f'{docs}/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('bare', [0o700, 0o755], ids=['more closed', 'more open'])
def test_a_disk_that_goes_during_a_comparison_of_the_whole_tree_keeps_the_mode_of_its_top_folder(job, tmp_path, fake_pool, monkeypatch, poll_fast, bare):
	# FAILS where the places of the disks that are out are those of before the comparison: the bare folder's mode is taken where it is the more closed one
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d2', {'x/data/usb/f': 'on the disk'})
	p.write('d1', {'x/data/k': 'k', 'x/data/usb/g': 'of d1'})
	folder = os.path.join(p.job.monitor, 'usb')
	os.chmod(folder, 0o750)
	batches, compare, went = _Batches(p.job), rv.compare_scopes, []
	def goes(*args, **kwargs):
		if not went:
			went.append(True)
			p.out('d2')
			os.chmod(folder, bare)
		return compare(*args, **kwargs)
	try:
		_write(p.job.monitor, 'k', 'k2')
		monkeypatch.setattr(rv, 'compare_scopes', goes)
		batches.batch((False, 'full_scan', None))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert went and os.stat(os.path.join(version, 'usb')).st_mode & 0o777 == 0o750 and _files(version)['k'] == 'k2'


@pytest.mark.unit
@pytest.mark.parametrize('beside', ['opened', 'removed'])
def test_a_folder_opened_while_a_disk_of_the_pool_fails_is_open_in_the_version_once_that_disk_reads(job, tmp_path, fake_pool, monkeypatch, poll_fast, beside):
	# FAILS where one place alone is remembered ( opened ), or where the folders are asked about only once a disk that cannot tell has the batch compared in place of followed ( removed ): a folder below a mounted inner disk that
	# changed in the same batch, of which no disk is asked again before a start, stands for the one that was kept closed
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/usb'})
	p.write('d1', {'x/data/usb/m/f': 'f', 'x/data/docs/f': 'f', 'x/data/k': 'k'})
	p.write('d2', {'x/data/usb/m/g': 'g', 'x/data/docs/g': 'g'})
	docs, inner = 'docs', 'usb/m'
	def on(disks, do, rel):
		# the pool is a plain folder here, so what is done to it is done to its disks as well
		for base in (p.job.monitor, *(os.path.join(p.disks[disk], 'x/data') for disk in disks)):
			do(os.path.join(base, rel))
	for rel in (docs, inner):
		on(('d1', 'd2'), lambda path: os.chmod(path, 0o700), rel)
	lstat, scandir, failing, mine = os.lstat, os.scandir, [], threading.get_ident()
	def refused(path):
		return failing and threading.get_ident() != mine and not isinstance(path, int) and (os.path.abspath(os.fsdecode(path)) + '/').startswith(failing[0])
	def look(real):
		def asked(path='.', *args, **kwargs):
			if refused(path):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(path, *args, **kwargs)
		return asked
	monkeypatch.setattr(os, 'lstat', look(lstat))
	monkeypatch.setattr(os, 'scandir', look(scandir))
	mode = lambda: os.stat(os.path.join(committed_versions(p.job)[-1], docs)).st_mode & 0o777
	batches = _Batches(p.job)
	try:
		assert mode() == 0o700
		failing.append(os.path.join(p.disks['d2'], 'x', ''))
		on(('d1',), lambda path: os.chmod(path, 0o755), docs)
		on(('d1',), (lambda path: os.chmod(path, 0o755)) if beside == 'opened' else shutil.rmtree, inner)
		batches.batch((True, 'attrib' if beside == 'opened' else 'delete', inner), (True, 'attrib', docs))
		assert mode() == 0o700
		failing.clear()
		os.chmod(os.path.join(p.disks['d2'], 'x/data', docs), 0o755)
		for text in ('k2', 'k3'):
			_write(p.job.monitor, 'k', text)
			batches.batch((False, 'modify', 'k'))
		assert mode() == 0o755
	finally:
		failing.clear()
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by a scan', 'by a start', 'the folder above it renamed'])
def test_a_disk_mounted_in_a_pool_that_is_a_branch_of_the_pool_keeps_its_files_while_it_is_out(job, tmp_path, fake_pool, monkeypatch, poll_fast, how):
	# FAILS where such a branch is asked by the disks of its own pool alone: the disk is mounted in that pool, below none of them, so all of them say that nothing is there
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	for disk in fake_pool.add(p.disks['d1'], ['e1', 'e2']):
		os.makedirs(os.path.join(disk, 'x/data/a/usb'))
	p.points['d1'] = fake_pool.add_mount(os.path.join(p.disks['d1'], 'x/data/a/usb'), 'vfat', device='8:17')
	p.write('d1', {'x/data/a/usb/f': 'on the disk'})
	p.write('d2', {'x/data/a/usb/other': 'of d2'})
	batches, at = _Batches(p.job), 'a'
	try:
		p.out('d1')
		if how == 'by a start':
			batches.stop()
			batches = _Batches(p.job)
		elif how == 'by a scan':
			batches.batch((True, 'scan', 'a'))
		else:
			at = 'b'
			for disk in p.disks.values():
				os.rename(os.path.join(disk, 'x/data/a'), os.path.join(disk, 'x/data/b'))
			p.show()
			batches.batch((True, 'move', 'b', 'a'))
			batches.batch((True, 'scan', 'b'))
	finally:
		batches.stop()
	files = _files(committed_versions(p.job)[-1])
	assert files[f'{at}/usb/f'] == 'on the disk' and files[f'{at}/usb/other'] == 'of d2'


@pytest.mark.unit
def test_a_folder_opened_while_a_disk_is_out_is_open_in_the_version_once_that_disk_can_tell(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where nothing remembers that the version's folder was kept closed: no event names it once the disk is back
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data'})
	p.write('d1', {'x/data/docs/f': 'f', 'x/data/k': 'k'})
	p.write('d2', {'x/data/two': 'of d2'})
	docs = os.path.join(p.job.monitor, 'docs')
	os.chmod(docs, 0o700)
	batches = _Batches(p.job)
	mode = lambda: os.stat(os.path.join(committed_versions(p.job)[-1], 'docs')).st_mode & 0o777
	try:
		p.out('d2')
		os.chmod(docs, 0o755)
		batches.batch((True, 'attrib', 'docs'))
		assert mode() == 0o700
		p.back('d2')
		os.chmod(docs, 0o755)
		_write(p.job.monitor, 'k', 'k2')
		batches.batch((False, 'modify', 'k'))
		assert mode() == 0o755
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by an event', 'by a scan', 'by a start'])
@pytest.mark.parametrize('where', ['a second pool of its disk in the folder', 'a pool mounted on a disk of the pool'])
def test_the_folder_of_a_disk_that_is_out_keeps_its_mode_whichever_pool_shows_it(job, tmp_path, fake_pool, monkeypatch, poll_fast, where, how):
	# FAILS where a place is known by the one path at which one pool shows it
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	second = where == 'a second pool of its disk in the folder'
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'} if second else {})
	pool = os.path.join(p.job.monitor, 'other') if second else os.path.join(p.disks['d1'], 'x/data/inner')
	rel = 'sub' if second else 'inner/sub'
	shown = [os.path.join(p.job.monitor, rel)]
	if second:
		p.write('d2', {'x/data/sub/f': 'on the disk'})
		p.write('d1', {'x/data/sub/g': 'of d1'})
		os.makedirs(pool)
		fake_pool.add(pool, [p.disks['d2']], fstype=None)
	else:
		d3, d4 = fake_pool.add(pool, ['d3', 'd4'])
		disk = fake_pool.add_mount(os.path.join(d4, 'sub'), 'vfat', device='8:30')
		shown.append(os.path.join(pool, 'sub'))
		_write(disk, 'f', 'on the disk')
		for folder in (os.path.join(d3, 'sub'), *shown):
			_write(folder, 'g', 'of d3')
		for folder in shown:
			_write(folder, 'f', 'on the disk')
	def chmod(mode):
		for folder in shown:
			os.chmod(folder, mode)
	chmod(0o700)
	batches = _Batches(p.job)
	mode = lambda: os.stat(os.path.join(committed_versions(p.job)[-1], rel)).st_mode & 0o777
	try:
		assert mode() == 0o700
		if second:
			p.out('d2')
			os.makedirs(pool)
		else:
			fake_pool.drop(disk)
			os.rename(disk, tmp_path / 'the-disk')
			os.mkdir(disk)
			for folder in shown:
				os.unlink(os.path.join(folder, 'f'))
		chmod(0o755)
		if how == 'by a start':
			batches.stop()
			_Batches(p.job).stop()
		else:
			batches.batch((True, 'attrib' if how == 'by an event' else 'scan', rel))
	finally:
		batches.stop()
	assert mode() == 0o700 and _files(committed_versions(p.job)[-1])[f'{rel}/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('when', ['delta_generate_backup_entries', 'paused_inner_mounts'], ids=['as the other folder is compared', 'as the disks that are out are looked for'])
def test_a_folder_above_a_disk_that_is_out_renamed_while_another_folder_is_compared_keeps_the_disks_files(job, tmp_path, fake_pool, monkeypatch, poll_fast, when):
	# FAILS where the commit forgets a disk whose folder is not there while a rename waits, whose backup then takes nothing of the disk along
	seed_monitor(job, {'k': 'k', 'box/own': 'own', 'box/usb/f': 'on the disk', 'other/o': 'o'})
	point = fake_pool.add_mount(os.path.join(os.path.realpath(job.monitor), 'box', 'usb'), 'vfat', device='8:20')
	batches, real, done = _Batches(job), getattr(rv, when), []
	def renamed(*args, **kwargs):
		if not done:
			done.append(True)
			os.rename(os.path.join(job.monitor, 'box'), os.path.join(job.monitor, 'box2'))
			with batches.lock:
				batches.queue.append(rv.ChangeEvent(time.monotonic(), True, 'move', os.path.join(job.monitor, 'box2'), os.path.join(job.monitor, 'box')))
			batches.flag.set()
		return real(*args, **kwargs)
	try:
		os.rename(point, tmp_path / 'the-disk')
		os.mkdir(point)
		fake_pool.drop(point)
		batches.batch((True, 'scan', 'box/usb'))
		_write(job.monitor, 'other/new', 'new')
		monkeypatch.setattr(rv, when, renamed)
		batches.batch((True, 'scan', 'other'))
		batches.batch((False, 'attrib', 'k'))
	finally:
		batches.stop()
	assert done and _files(committed_versions(job)[-1]) == {'k': 'k', 'box2/own': 'own', 'box2/usb/f': 'on the disk', 'other/o': 'o', 'other/new': 'new'} and tracked_inner_mounts(job) == ['box2/usb/']


@pytest.mark.unit
@pytest.mark.parametrize('mounted', [False, True], ids=['no inner mount', 'an inner mount'])
def test_a_commit_asks_for_a_waiting_folder_rename_only_with_a_place_to_keep(job, fake_pool, monkeypatch, poll_fast, mounted):
	# FAILS where each commit goes through the queue of events, under its lock, though there is no inner mount that a folder rename could take along
	seed_monitor(job, {'k': 'k', 'usb/f': 'f'})
	if mounted:
		fake_pool.add_mount(os.path.join(os.path.realpath(job.monitor), 'usb'), 'vfat', device='8:20')
	batches, asked, real = _Batches(job), [], rv.ChangeEventQueue.folder_renamed
	monkeypatch.setattr(rv.ChangeEventQueue, 'folder_renamed', lambda self: asked.append(self) or real(self))
	try:
		_write(job.monitor, 'k', 'k2')
		batches.batch((False, 'modify', 'k'))
	finally:
		batches.stop()
	assert bool(asked) == mounted and _files(committed_versions(job)[-1])['k'] == 'k2'


@pytest.mark.unit
def test_files_that_live_for_a_moment_beside_a_disk_that_is_out_raise_no_line(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the disk that is out is asked for them too: it cannot tell of a lock file that was made and went since, and each had an UNREADABLE line
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	p.write('d1', {'x/data/sub/one': 'of d1'})
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'sub'))
		said = _told(monkeypatch)
		for n in range(3):
			_write(p.job.monitor, 'a.txt', str(n))
			batches.batch((False, 'modify', 'a.txt'), (False, 'create', f'sub/lock{n}'))
	finally:
		batches.stop()
	assert said == [] and _files(committed_versions(p.job)[-1]) == {'a.txt': '2', 'sub/one': 'of d1', 'sub/two': 'of d2'}


@pytest.mark.unit
def test_a_folder_that_the_pool_makes_again_after_the_disk_was_retired_is_one_as_others(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a place that was known once is asked for ever: the disk below d2 was retired as the line says, and the pool makes the folder there again for a new file. What went from it since was kept as what a disk that is out holds,
	# with an UNREADABLE line that asks for the step that was done, until the next start
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d1', {'x/data/sub/one': 'of d1'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'sub'))
		os.rmdir(p.points['d2'])
		p.show()
		assert p.told(batches) == {'a.txt': 'a', 'sub/one': 'of d1'}
		said = _told(monkeypatch)
		p.write('d2', {'x/data/sub/new': 'new', 'x/data/sub/new2': 'new too'})
		batches.batch((False, 'create', 'sub/new'), (False, 'create', 'sub/new2'))
		os.unlink(os.path.join(p.points['d2'], 'new2'))
		p.show()
		batches.batch((True, 'scan', 'sub'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'sub/one': 'of d1', 'sub/new': 'new'} and said == []
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('outer', ['sub', ''], ids=['in a folder', "at the monitored folder's own place"])
def test_a_disk_mounted_inside_another_below_a_pools_disk_keeps_its_files_when_the_outer_one_is_back_first(job, tmp_path, fake_pool, monkeypatch, poll_fast, outer):
	# FAILS where the inner one's place is no longer asked once its folder is away with the outer one: the comparison of the scan that the outer one's return brings records what the inner disk holds as deleted, with no line. Both are out,
	# then the outer one alone is back
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': os.path.join('x/data', outer).rstrip('/')})
	inside = os.path.join(outer, 'in')
	inner = fake_pool.add_mount(os.path.join(p.disks['d1'], 'x/data', inside), 'vfat', device='8:30')
	p.write('d1', {os.path.join('x/data', outer, 'one'): 'of the outer disk', os.path.join('x/data', inside, 'b'): 'of the inner disk'})
	p.write('d2', {os.path.join('x/data', inside, 'two'): 'of d2'})
	held = {'a.txt': 'a', os.path.join(outer, 'one'): 'of the outer disk', os.path.join(inside, 'b'): 'of the inner disk', os.path.join(inside, 'two'): 'of d2'}
	batches = _Batches(p.job)
	try:
		assert p.told(batches) == held
		os.unlink(os.path.join(inner, 'b'))
		fake_pool.drop(inner)
		p.out('d1')
		batches.batch((True, 'scan', outer or 'in'))
		assert _files(committed_versions(p.job)[-1]) == held
		p.back('d1')
		batches.batch((True, 'scan', outer or 'in'))
		assert _files(committed_versions(p.job)[-1]) == held and inner + '/' in tracked_inner_mounts(p.job)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_place_that_a_rename_took_along_is_asked_no_more(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the place that a disk had before a rename stays to be asked until a restart: what is deleted in a new folder of the old name is kept as what a disk that is out holds, with a line that asks for a disk that is not there.
	# Every disk is well: mv box box2; mkdir -p box/sub, in one batch
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/box/sub'})
	p.write('d2', {'x/data/box/sub/f': 'on the disk'})
	batches = _Batches(p.job)
	try:
		said = _told(monkeypatch)
		fake_pool.drop(p.points['d2'])
		os.rename(os.path.join(p.disks['d2'], 'x/data/box'), os.path.join(p.disks['d2'], 'x/data/box2'))
		fake_pool.add_mount(os.path.join(p.disks['d2'], 'x/data/box2/sub'), 'vfat', device='8:17')
		p.write('d2', {'x/data/box/sub/n': 'n'})
		batches.batch((True, 'move', 'box2', 'box'), (True, 'create', 'box'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'box2/sub/f': 'on the disk', 'box/sub/n': 'n'}
		os.unlink(os.path.join(p.disks['d2'], 'x/data/box/sub/n'))
		p.show()
		batches.batch((True, 'scan', 'box/sub'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'box2/sub/f': 'on the disk'} and said == []
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('beside', [False, True], ids=['alone', 'a file of the other disk beside it'])
def test_a_mount_point_renamed_while_its_disk_is_out_with_a_new_folder_at_its_old_name(job, tmp_path, fake_pool, monkeypatch, poll_fast, beside):
	# FAILS where the old place stays beside the new one: what the disk held stays at the old name, not at the new one, and a line names a mount point that is not the disk's. umount sub; mv sub sub2; mkdir sub, in one batch
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/sub'})
	p.write('d1', {'x/data/sub/f': 'on the disk', 'x/data/sub/d/g': 'deep on the disk'})
	if beside:
		p.write('d2', {'x/data/sub/two': 'of d2'})
	held = {'a.txt': 'a', 'sub2/f': 'on the disk', 'sub2/d/g': 'deep on the disk', **({'sub2/two': 'of d2'} if beside else {})}
	batches = _Batches(p.job)
	try:
		said = _told(monkeypatch)
		p.out('d1')
		for disk in p.disks.values():
			if os.path.isdir(os.path.join(disk, 'x/data/sub')):
				os.rename(os.path.join(disk, 'x/data/sub'), os.path.join(disk, 'x/data/sub2'))
		os.mkdir(os.path.join(p.disks['d1'], 'x/data/sub'))
		p.show()
		batches.batch((True, 'scan', 'sub'), (True, 'move', 'sub2', 'sub'), (True, 'create', 'sub'))
		assert _files(committed_versions(p.job)[-1]) == held and not any('/data/sub is out' in line for line in said), said
		batches.stop()
		batches = _Batches(p.job)
		assert _files(committed_versions(p.job)[-1]) == held
	finally:
		batches.stop()


# ---- the record that an older release reads --------------------------------------------------------------------------------------

@pytest.fixture(scope='module')
def release_0568(tmp_path_factory):
	"""reverberator.py as 0.56.8 has it, out of the repository."""
	path = tmp_path_factory.mktemp('release') / 'reverberator_0568.py'
	with open(path, 'wb') as f:
		if subprocess.run(['git', 'show', 'f9c50628:reverberator.py'], stdout=f, stderr=subprocess.DEVNULL, cwd=os.path.dirname(rv.__file__)).returncode:
			pytest.skip('a copy of the repository without the commit of 0.56.8')
	spec = importlib.util.spec_from_file_location('reverberator_0568', path)
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	# before anything of it runs: a test never syncs the filesystem under the basetemp
	module.LIBC_SYNCFS = lambda fd: 0
	assert module.__version__ == '0.56.8'
	yield module
	del sys.modules[spec.name]


@pytest.mark.unit
def test_an_older_release_passes_the_places_by(job, tmp_path, fake_pool, release_0568):
	# FAILS where a mount point below a pool's disk is among the inner mounts: 0.56.8 reads it in the database as a folder that is not mounted, and says so at each backup for a disk that is well, and refuses the file
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/sub'})
	p.write('d1', {'x/data/sub/f': 'on the disk'})
	run_backup(p.job)
	both = sorted([p.points['d1'] + '/', 'sub/'])
	assert tracked_inner_mounts(p.job) == both == rv.read_inner_mounts_file(p.job.job_vault)
	assert release_0568.read_inner_mounts_file(p.job.job_vault) == ['sub/']
	manifest = release_0568.VaultManifest(p.job.job_vault)
	try:
		assert manifest.inner_mounts == ['sub/']
	finally:
		manifest.close()


# ---- a rename while a disk is out ------------------------------------------------------------------------------------------------

ABOVE, ITSELF = ('box', 'box2'), ('box/usb', 'box/usb2')

@pytest.mark.unit
@pytest.mark.parametrize('named', [False, True], ids=['', 'fstab names it'])
@pytest.mark.parametrize('old, new, when', [(*names, when) for names in (ABOVE, ITSELF) for when in ('a backup between the two', 'both in one batch', 'both in one batch, the scan told after the rename', 'renamed twice')] + [(*ABOVE, 'renamed while it was mounted')])
@pytest.mark.parametrize('where', ['in the monitored folder', 'below a disk of its pool', 'below a disk of its pool, a file of the other disk beside it', 'below a disk of a pool in the monitored folder, a file of the other disk beside it'])
def test_a_disk_that_is_out_goes_along_with_a_rename_of_its_mount_point_or_of_a_folder_above_it(job, tmp_path, poll_fast, request, where, old, new, when, named):
	# FAILS on 0.56.9: the mount is looked for at the path it had, where nothing is, so what the disk held is recorded as deleted, with no line, also where fstab names it. FAILS where a scan told before the rename is compared at the old name
	# (a file of the other disk beside it, both in one batch), where the rename of a paused folder itself is dropped, and where only the pool of the monitored folder is asked for the places on its disks
	m = os.path.realpath(job.monitor)
	inside, beside = 'in the monitored folder,' in where, 'other disk' in where
	if where == 'in the monitored folder':
		table = request.getfixturevalue('fake_mount_table')
		tops = [m]
		at = lambda rel: table.write(*[_mount_line(40, os.path.join(m, rel))] if rel else [])
	else:
		fake, point = request.getfixturevalue('fake_pool'), []
		pool = os.path.join(m, 'srv') if inside else os.path.realpath(tmp_path / 'pool')
		os.makedirs(pool)
		job = job if inside else job._replace(monitor=pool)
		tops = [pool, *fake.add(pool, ['d1', 'd2'])]
		def at(rel):
			if point:
				fake.drop(point.pop())
			if rel:
				point.append(fake.add_mount(os.path.join(tops[1], rel)))
	name = lambda rel: os.path.join('srv', rel) if inside else rel
	seed_monitor(job, {'a.txt': 'a', **{name(rel): text for rel, text in {'box/own': 'own', 'box/usb/f': 'on the disk', 'box/usb/d/g': 'deep on the disk'}.items()}})
	at('box/usb')
	for top in (tops[0], tops[2]) if beside else ():
		_write(top, 'box/usb/two', 'of the other disk')
	if named:
		write_fstab(os.path.join(tops[1 % len(tops)], 'box/usb'))
	def umount(rel='box/usb'):
		at(None)
		shutil.rmtree(os.path.join(tops[0], rel))
		os.makedirs(os.path.join(tops[0], rel))
		if beside:
			_write(tops[0], os.path.join(rel, 'two'), 'of the other disk')
		return True, 'scan', name(rel)
	def renamed(old, new):
		for top in tops:
			if os.path.lexists(os.path.join(top, old)):
				os.rename(os.path.join(top, old), os.path.join(top, new))
		return True, 'move', name(new), name(old)
	batches = _Batches(job)
	try:
		if when == 'renamed while it was mounted':
			moved = renamed(old, new)
			at('box2/usb')
			batches.batch(moved, umount('box2/usb'))
		elif when == 'renamed twice':
			batches.batch(umount(), renamed(old, 'between'), renamed('between', new))
		elif when == 'both in one batch':
			batches.batch(umount(), renamed(old, new))
		elif when == 'both in one batch, the scan told after the rename':
			# the watcher reads the rename before the mount table, so the scan it asks for names the folder as it is now
			umount()
			batches.batch(renamed(old, new), (True, 'scan', name(new + 'box/usb'[len(old):])))
		else:
			batches.batch(umount())
			batches.batch(renamed(old, new))
		now = lambda rel: name(new + rel[len(old):] if rel.startswith(old + '/') else rel)
		held = {'a.txt': 'a', now('box/own'): 'own', now('box/usb/f'): 'on the disk', now('box/usb/d/g'): 'deep on the disk', **({now('box/usb/two'): 'of the other disk'} if beside else {})}
		assert _files(committed_versions(job)[-1]) == held
		batches.stop()
		batches = _Batches(job)
		mount = '/' + new + 'box/usb'[len(old):] + '/'
		assert _files(committed_versions(job)[-1]) == held and any(('/' + rel).endswith(mount) for rel in tracked_inner_mounts(job))
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('apart', [False, True], ids=['in one batch', 'a backup between'])
def test_a_folder_moved_to_a_new_disk_while_a_disk_in_it_is_out_keeps_its_files(job, fake_mount_table, poll_fast, apart):
	# FAILS where the new disk at box/ is compared at the old name before the replay: the rename is dropped, and what the disk at box/usb held is recorded as deleted. mv box box2; mkdir box; a larger disk mounted at box
	m = os.path.realpath(job.monitor)
	seed_monitor(job, {'a.txt': 'a', 'box/own': 'own', 'box/usb/f': 'on the disk'})
	fake_mount_table.write(_mount_line(40, os.path.join(m, 'box/usb')))
	batches = _Batches(job)
	try:
		fake_mount_table.write()
		os.unlink(os.path.join(m, 'box/usb/f'))
		out = [(True, 'scan', 'box/usb')]
		if apart:
			batches.batch(*out)
			out = []
		os.rename(os.path.join(m, 'box'), os.path.join(m, 'box2'))
		os.mkdir(os.path.join(m, 'box'))
		_write(m, 'box/z', 'z')
		fake_mount_table.write(_mount_line(41, os.path.join(m, 'box')))
		batches.batch(*out, (True, 'move', 'box2', 'box'), (True, 'create', 'box'), (True, 'scan', 'box'))
		assert _files(committed_versions(job)[-1]) == {'a.txt': 'a', 'box/z': 'z', 'box2/own': 'own', 'box2/usb/f': 'on the disk'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_mounted_again_as_the_folder_above_it_is_renamed_is_not_copied_anew(job, fake_mount_table, poll_fast, tmp_path):
	# FAILS where the scan told before the rename is compared at the old name: the disk's files are recorded as deleted there and copied to the new name a second time
	m, away = os.path.realpath(job.monitor), str(tmp_path / 'away')
	seed_monitor(job, {'a.txt': 'a', 'box/own': 'own', 'box/usb/f': 'on the disk'})
	fake_mount_table.write(_mount_line(40, os.path.join(m, 'box/usb')))
	batches = _Batches(job)
	try:
		fake_mount_table.write()
		os.rename(os.path.join(m, 'box/usb'), away)
		os.mkdir(os.path.join(m, 'box/usb'))
		batches.batch((True, 'scan', 'box/usb'))
		os.rmdir(os.path.join(m, 'box/usb'))
		os.rename(away, os.path.join(m, 'box/usb'))
		os.rename(os.path.join(m, 'box'), os.path.join(m, 'box2'))
		fake_mount_table.write(_mount_line(40, os.path.join(m, 'box2/usb')))
		batches.batch((True, 'scan', 'box/usb'), (True, 'move', 'box2', 'box'))
		assert [(row.event, os.path.relpath(row.path, m)) for row in rv.iter_change_list(change_list_of(committed_versions(job)[-1]))] == [('move', 'box2')]
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('where', ['one, beside the files of another disk', "at the monitored folder's own place", 'in a pool that is mounted in the monitored folder'])
def test_a_disk_that_is_out_below_a_disk_of_a_pool_that_another_user_serves_keeps_its_files(job, tmp_path, fake_pool, monkeypatch, poll_fast, where):
	# FAILS where no disk of such a pool is asked (pools_to_ask()): what the disk that is out held is recorded as deleted. Where its folder is paused instead, what is written beside the disk is in no version, with no line
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, **BELOW[where])
	inner = BELOW[where].get('inner', False)
	# the pool is served by another user with allow_other
	at = next(i for i, line in enumerate(fake_pool.lines) if line[0] == p.pool)
	point, text, *rest = fake_pool.lines[at]
	fake_pool.lines[at] = (point, text.rstrip('\n') + ',user_id=1234567,allow_other\n', *rest)
	fake_pool.write()
	below, top = ('', 'pool/') if inner else ('x/data/', '')
	p.write('d1', {below + 'box/k': 'k', below + 'sub/one': 'of d1'})
	p.write('d2', {below + 'sub/two': 'on the disk'})
	held = {'a.txt': 'a', top + 'box/k': 'k', top + 'sub/one': 'of d1', top + 'sub/two': 'on the disk'}
	batches, said = _Batches(p.job), _told(monkeypatch)
	try:
		p.out('d2')
		batches.batch((True, 'scan', top + 'sub'))
		p.write('d1', {below + 'sub/new': 'new'})
		batches.batch((False, 'create', top + 'sub/new'))
		batches.batch((False, 'full_scan', None))
		assert _files(committed_versions(p.job)[-1]) == {**held, top + 'sub/new': 'new'}
		assert any(f'the disk of {p.points["d2"]} is out' in line for line in said), said
		if where != "at the monitored folder's own place":
			# nothing of such a pool's disks is listed: a file that the pool does not show is gone, whatever a disk of it holds
			os.unlink(os.path.join(p.job.monitor, top + 'box/k'))
			batches.batch((False, 'full_scan', None))
			assert top + 'box/k' not in _files(committed_versions(p.job)[-1])
		os.rmdir(p.points['d2'])
		batches.batch((False, 'full_scan', None))
		assert top + 'sub/two' not in _files(committed_versions(p.job)[-1])
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('named', [False, True], ids=['with nothing of that name', 'with a file of that name'])
@pytest.mark.parametrize('how', ['by a scan', 'by a full comparison'])
def test_a_pulled_disk_below_a_pools_disk_keeps_its_files_under_a_later_mount(job, tmp_path, fake_pool, monkeypatch, poll_fast, how, named):
	# FAILS where only the places at or above a folder are asked as it is listed: a disk below d1 is pulled, and another filesystem with no such folder is mounted over the folder above it. The pool shows the folder no more, and the comparison
	# of the folder above records all that the stick held as deleted, though a line says that it is out
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/box/sub'})
	p.write('d1', {'x/data/box/sub/one': 'the only copy', 'x/data/box/sub/d/g': 'the only copy too'})
	p.write('d2', {'x/data/box/other': 'of d2'})
	batches = _Batches(p.job)
	try:
		fake_pool.unplug(p.points['d1'])
		box = os.path.join(p.disks['d1'], 'x/data/box')
		os.rename(box, str(tmp_path / 'hidden'))
		os.makedirs(box)
		_write(box, 'later', 'on the later disk')
		if named:
			# FAILS where a file there counts as the folder: it took the place of all that the stick held
			_write(box, 'sub', 'a file')
		fake_pool.add_mount(box, 'xfs', device='8:40')
		p.show()
		batches.batch((True, 'scan', 'box') if how == 'by a scan' else (False, 'full_scan', None))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'box/other': 'of d2', 'box/later': 'on the later disk', 'box/sub/one': 'the only copy', 'box/sub/d/g': 'the only copy too'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_below_a_pool_that_is_not_mounted_at_a_start_stays_remembered(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a place whose folder is not there counts as retired whatever the reason: a pool inside the monitored folder, and the disk of it that the place is on, are not mounted at a start. The first commit forgets the place, and once
	# the pool is back without the disk below it, what that one held is recorded as deleted
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'sub'}, inner=True)
	p.write('d1', {'sub/one': 'of d1'})
	p.write('d2', {'sub/two': 'of d2'})
	held = {'a.txt': 'a', 'pool/sub/one': 'of d1', 'pool/sub/two': 'of d2'}
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((False, 'full_scan', None))
		assert _files(committed_versions(p.job)[-1]) == held
		batches.stop()
		away = str(tmp_path / 'd2-away')
		fake_pool.drop(p.pool)
		os.rename(p.disks['d2'], away)
		os.mkdir(p.disks['d2'])
		for name in os.listdir(p.pool):
			shutil.rmtree(os.path.join(p.pool, name))
		batches = _Batches(p.job)
		assert _files(committed_versions(p.job)[-1]) == held and p.points['d2'] + '/' in tracked_inner_mounts(p.job)
		os.rmdir(p.disks['d2'])
		os.rename(away, p.disks['d2'])
		fake_pool.mount(p.pool)
		p.show()
		batches.batch((True, 'scan', 'pool'))
		assert _files(committed_versions(p.job)[-1]) == held
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_rename_that_a_pool_made_on_one_disk_alone_leaves_the_place_on_the_other(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where each place is taken along with a rename that the pool shows: d2 lacks the new parent, so the pool renames on d1 alone, as a policy that keeps paths does. The place on d2 goes to a folder that is not there and is forgotten,
	# and what its disk held is recorded as deleted, under the old name and the new one
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/box/sub'})
	p.write('d2', {'x/data/box/sub/two': 'of d2'})
	p.write('d1', {'x/data/box/sub/one': 'of d1', 'x/data/new/k': 'k'})
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'box/sub'))
		os.rename(os.path.join(p.disks['d1'], 'x/data/box/sub'), os.path.join(p.disks['d1'], 'x/data/new/sub'))
		p.show()
		for batch in ((True, 'move', 'new/sub', 'box/sub'), (False, 'full_scan', None)):
			batches.batch(batch)
			assert {'box/sub/two': 'of d2', 'new/sub/one': 'of d1'}.items() <= _files(committed_versions(p.job)[-1]).items()
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_mounted_disk_below_a_folder_that_is_asked_about_is_not_looked_at(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where each known mount point below a folder that is asked about is looked at, mounted or not: a share mounted there that hangs would hold the backup
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/sub'})
	p.write('d1', {'x/data/sub/f': 'on the disk'})
	p.write('d2', {'x/data/gone': 'of d2'})
	run_backup(p.job)
	os.unlink(os.path.join(p.disks['d2'], 'x/data/gone'))
	p.show()
	looked, real = [], os.lstat
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: looked.append(str(path)) or real(path, *args, **kwargs))
	run_backup(p.job)
	assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'sub/f': 'on the disk'}
	assert not [path for path in looked if path.startswith(p.points['d1'])], looked


@pytest.mark.unit
def test_the_disks_that_are_out_are_asked_with_one_mount_table(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the mount table is read at each question: a folder with a file missing that another disk shares brings one at every batch, as what cannot be read is looked at again before each
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/m'})
	for n in range(40):
		p.write('d1', {f'x/data/m/{n}/one': 'of d1'})
		p.write('d2', {f'x/data/m/{n}/two': 'of d2'})
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((True, 'scan', 'm'))
		reads, real = [], rv.read_mount_table
		monkeypatch.setattr(rv, 'read_mount_table', lambda: reads.append(1) or real())
		_write(p.job.monitor, 'a.txt', 'changed')
		batches.batch((False, 'modify', 'a.txt'))
		assert len(reads) < 40, len(reads)
		assert sum(rel.endswith('two') for rel in _files(committed_versions(p.job)[-1])) == 40
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_that_goes_during_a_walk_is_out_to_a_batch_that_asked_before(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the mount table of an earlier question of the batch answers for the walk: d1's disk goes as the walk is in its folder, after the look at what could not be read has asked, and what it held is recorded as deleted
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/sub', 'd2': 'x/data/other'})
	p.write('d1', {'x/data/sub/one': 'of d1', 'x/data/other/beside': 'of d1'})
	p.write('d2', {'x/data/other/two': 'of d2', 'x/data/sub/beside': 'of d2'})
	held = {'a.txt': 'a', 'sub/one': 'of d1', 'other/beside': 'of d1', 'other/two': 'of d2', 'sub/beside': 'of d2'}
	batches = _Batches(p.job)
	try:
		# d2's disk is out, and what is missing there is looked at again before each batch
		fake_pool.drop(p.points['d2'])
		os.rename(p.points['d2'], str(tmp_path / 'away2'))
		os.mkdir(p.points['d2'])
		p.show()
		batches.batch((True, 'scan', 'other'))
		walk = rv.iter_tree_entries
		def walked(path, *args, **kwargs):
			if path.rstrip('/').endswith('/data/sub') and 'd1' in p.points:
				p.out('d1')
				del p.points['d1']
			return walk(path, *args, **kwargs)
		monkeypatch.setattr(rv, 'iter_tree_entries', walked)
		batches.batch((True, 'scan', 'sub'))
		assert 'd1' not in p.points and _files(committed_versions(p.job)[-1]) == held
	finally:
		batches.stop()


@pytest.mark.unit
def test_the_folder_of_a_disk_pulled_below_a_pools_disk_is_asked_about_by_its_own_name(job, tmp_path, fake_pool, poll_fast):
	# FAILS where the question about one name asks only the places at and above the folder it is in: the disk mounted at the name itself is not asked, the delete is replayed, and what that disk holds goes. rm -r of the folder through the
	# pool, which leaves the mount point of the pulled disk
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/sub'})
	p.write('d1', {'x/data/sub/one': 'of d1'})
	p.write('d2', {'x/data/sub/two': 'of d2'})
	batches = _Batches(p.job)
	try:
		fake_pool.unplug(p.points['d2'])
		shutil.rmtree(os.path.join(p.disks['d1'], 'x/data/sub'))
		shutil.rmtree(os.path.join(p.job.monitor, 'sub'))
		batches.batch((False, 'delete', 'sub/one'), (True, 'delete', 'sub'))
		assert _files(committed_versions(p.job)[-1]).get('sub/two') == 'of d2'
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_folder_renamed_over_the_mount_point_of_a_disk_that_fstab_names_leaves_its_files(job, poll_fast, fake_mount_table):
	# FAILS where the rename of a folder onto a paused mount point is followed, as that of the mount point itself is: what the disk at box/usb held is replaced by what the folder holds
	m = os.path.realpath(job.monitor)
	seed_monitor(job, {'a.txt': 'a', 'box/d/g': 'of d', 'box/usb/f': 'on the disk'})
	fake_mount_table.write(_mount_line(40, os.path.join(m, 'box/usb')))
	write_fstab(os.path.join(m, 'box/usb'))
	batches = _Batches(job)
	try:
		fake_mount_table.write()
		os.unlink(os.path.join(m, 'box/usb/f'))
		batches.batch((True, 'scan', 'box/usb'))
		os.rename(os.path.join(m, 'box/d'), os.path.join(m, 'box/usb'))
		batches.batch((True, 'move', 'box/usb', 'box/d'))
		assert _files(committed_versions(job)[-1]) == {'a.txt': 'a', 'box/usb/f': 'on the disk'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_monitored_folder_above_the_pools_disks(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# a pin: the monitored folder holds the pool and its disks, so the place of the disk below d2 is also a folder of the monitored folder. Out, it is kept at both names; a file that the pool puts into the bare folder ends it at the folder's own
	# name, as off a pool, and is backed up there, and the pool's name keeps what the disk held
	m = os.path.realpath(job.monitor)
	pool, d1, d2 = (os.path.join(m, name) for name in ('pool', 'd1', 'd2'))
	fake_pool.add(pool, [d1, d2])
	point = fake_pool.add_mount(os.path.join(d2, 'sub'), 'vfat', device='8:17')
	for disk, name in ((d1, 'one'), (d2, 'two')):
		_write(disk, 'sub/' + name, 'of ' + name)
		os.makedirs(os.path.join(pool, 'sub'), exist_ok=True)
		os.link(os.path.join(disk, 'sub', name), os.path.join(pool, 'sub', name))
	seed_monitor(job, {'a.txt': 'a'})
	held = {'a.txt': 'a', 'd1/sub/one': 'of one', 'd2/sub/two': 'of two', 'pool/sub/one': 'of one', 'pool/sub/two': 'of two'}
	batches = _Batches(job)
	try:
		assert _files(committed_versions(job)[-1]) == held
		fake_pool.drop(point)
		os.rename(point, str(tmp_path / 'away'))
		os.mkdir(point)
		os.unlink(os.path.join(pool, 'sub', 'two'))
		batches.batch((False, 'full_scan', None))
		assert _files(committed_versions(job)[-1]) == held
		_write(d2, 'sub/new', 'new')
		os.link(os.path.join(d2, 'sub', 'new'), os.path.join(pool, 'sub', 'new'))
		for batch in (((False, 'create', 'd2/sub/new'), (False, 'create', 'pool/sub/new')), ((False, 'full_scan', None),)):
			batches.batch(*batch)
			got = _files(committed_versions(job)[-1])
			assert got.get('d2/sub/new') == 'new' and got.get('pool/sub/two') == 'of two' and got.get('pool/sub/new') == 'new'
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('pulled', [False, True], ids=['unmounted', 'pulled'])
def test_a_disk_below_a_pool_that_was_retired_is_asked_no_more(job, tmp_path, fake_pool, monkeypatch, poll_fast, pulled):
	# FAILS where a place below no disk of a pool that is there is still asked: the pool is retired, and a disk below what was one of its disks is pulled or unmounted: each backup then says so, for good
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'sub'}, inner=True)
	p.write('d2', {'sub/f': 'on the disk'})
	batches = _Batches(p.job)
	lines, said = _lines(monkeypatch), _told(monkeypatch)
	try:
		fake_pool.drop(p.pool)
		shutil.rmtree(p.pool)
		batches.batch((True, 'delete', 'pool'))
		if pulled:
			fake_pool.unplug(p.points['d2'])
		else:
			fake_pool.drop(p.points['d2'])
			os.unlink(os.path.join(p.points['d2'], 'f'))
		_write(p.job.monitor, 'a.txt', 'b')
		batches.batch((False, 'modify', 'a.txt'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'b'}
		assert said == [] and not [line for line in lines if 'Inner mounts' in line], (said, lines)
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_rename_looks_at_no_disk_that_is_mounted_at_the_new_name(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the new place is looked at first: a share mounted there that hangs would hold the backup, also one that a skip list leaves out
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/box/share'})
	p.write('d1', {'x/data/box/share/f': 'f'})
	batches = _Batches(p.job)
	try:
		fake_pool.drop(p.points['d1'])
		os.rename(os.path.join(p.disks['d1'], 'x/data/box'), os.path.join(p.disks['d1'], 'x/data/box2'))
		p.show()
		new = os.path.join(p.disks['d1'], 'x/data/box2/share')
		fake_pool.add_mount(new, 'nfs4')
		looked, real = [], os.path.isdir
		monkeypatch.setattr(os.path, 'isdir', lambda path: looked.append(os.fspath(path).rstrip('/')) or real(path))
		batches.batch((True, 'move', 'box2', 'box'))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'box2/share/f': 'f'} and new not in looked
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_dead_disk_that_stays_mounted_below_a_pools_disk_hides_no_deletion_elsewhere(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a look that fails otherwise than with nothing there is taken for a folder that is gone, as of a pulled XFS disk, shut down and still mounted, whose lstat answers EIO:
	# each folder above it then cannot be told of, the monitored one too, and no deletion elsewhere is recorded
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/box/sub'})
	p.write('d1', {'x/data/box/sub/one': 'on the disk'})
	p.write('d2', {'x/data/top': 'deleted later', 'x/data/box/other': 'o'})
	batches = _Batches(p.job)
	try:
		p.out('d1', pulled=True)
		point, real = p.points['d1'], os.lstat
		def lstat(path, *args, **kwargs):
			if str(path) == point:
				raise OSError(errno.EIO, 'Input/output error', path)
			return real(path, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)
		os.unlink(os.path.join(p.disks['d2'], 'x/data/top'))
		p.show()
		batches.batch((False, 'full_scan', None))
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'box/other': 'o', 'box/sub/one': 'on the disk'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_what_goes_from_a_folder_above_a_disk_that_is_out_is_deleted(job, tmp_path, fake_pool, poll_fast):
	# FAILS where each known mount point below a folder counts, there or not: a file deleted above a disk that is out, found by a start's comparison, stays in every new version
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d1': 'x/data/box/sub'})
	p.write('d1', {'x/data/box/sub/f': 'on the disk'})
	p.write('d2', {'x/data/top': 't', 'x/data/box/own': 'own', 'x/data/box/sub/two': 'of d2'})
	batches = _Batches(p.job)
	try:
		p.out('d1')
		batches.batch((True, 'scan', 'box/sub'))
		batches.stop()
		for rel in ('x/data/top', 'x/data/box/own'):
			os.unlink(os.path.join(p.disks['d2'], rel))
		p.show()
		batches = _Batches(p.job)
		assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'box/sub/f': 'on the disk', 'box/sub/two': 'of d2'}
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_disk_first_mounted_during_a_backup_and_out_before_the_next_batch_keeps_its_files(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the next batch's guard is not given what the commit recorded: the disk is in no table of a batch's start, so its place is not asked, and the scan that its going brings records what the version holds of it as deleted
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	batches, real, done = _Batches(p.job), rv.hand_over, []
	def hand_over(*args, **kwargs):
		if not done:
			done.append(True)
			p.write('d1', {'x/data/sub/one': 'on the disk'})
			p.points['d1'] = fake_pool.add_mount(os.path.join(p.disks['d1'], 'x/data/sub'), 'vfat')
			p.show()
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'hand_over', hand_over)
	held = {'a.txt': 'a', 'sub/one': 'on the disk', 'sub/two': 'of d2'}
	try:
		p.write('d2', {'x/data/sub/two': 'of d2'})
		batches.batch((True, 'create', 'sub'))
		assert _files(committed_versions(p.job)[-1]) == held
		p.out('d1')
		batches.batch((True, 'scan', 'sub'))
		assert _files(committed_versions(p.job)[-1]) == held
	finally:
		batches.stop()


# ---- a pulled disk that a later one hides --------------------------------------------------------------------------------------

@pytest.mark.unit
@pytest.mark.parametrize('later', [{}, {'sub/': None}, {'sub/usb/': None}, {'sub/usb/own': 'x'}, {'sub/usb': 'x'}, {'sub': 'x'}], ids=['nothing there', 'sub', 'sub_usb', 'files there', 'a file for usb', 'a file for sub'])
def test_what_a_pulled_disk_held_stays_whatever_a_later_disk_above_it_has(job, monkeypatch, tmp_path, poll_fast, fake_mount_table, later):
	# FAILS on 0.56.8 where the later disk has no sub/, or a file for sub/ or usb/: all that the stick held is recorded as deleted, though the line says that it is paused. A stick at box/sub/usb is pulled and stays mounted, and
	# another disk is mounted at box/ since
	seed_monitor(job, {'a.txt': 'a', 'box/sub/usb/d/f': 'the only copy', 'box/sub/usb/g': 'the only copy too'})
	box = os.path.join(os.path.realpath(job.monitor), 'box')
	blocks = tmp_path / 'blocks'
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(blocks))
	for device in ('8:1', '8:17', '8:33'):
		(blocks / device).mkdir(parents=True)
	stick = f'40 22 8:17 / {box}/sub/usb rw - vfat /dev/sdb1 rw\n'
	fake_mount_table.write(stick)
	run_backup(job)
	(blocks / '8:17').rmdir()
	shutil.rmtree(box)
	os.makedirs(box)
	seed_monitor(job, {'box/other': 'on the later disk', **{f'box/{rel}': text for rel, text in later.items()}})
	fake_mount_table.write(stick, f'41 22 8:33 / {box} rw - xfs /dev/sdc1 rw\n')
	said = _told(monkeypatch)
	for _ in range(2):
		assert _files(run_backup(job)[-1]) == {'a.txt': 'a', 'box/other': 'on the later disk', 'box/sub/usb/d/f': 'the only copy', 'box/sub/usb/g': 'the only copy too'}
	assert len(said) == 2 and all('its device 8:17 is gone' in line for line in said)


@pytest.mark.unit
def test_a_link_in_the_place_of_a_folder_with_a_mount_point_is_backed_up(job, tmp_path, poll_fast, fake_mount_table):
	# FAILS where the mount point is looked at through the link: the disk at box/usb is unmounted, and with reverberator stopped box/ is moved to a larger disk, a link in its place. The empty folder that the link leads to pauses box/usb/,
	# whose folders stay as they were, so the link is in no version, with no line
	seed_monitor(job, {'a.txt': 'a', 'box/own': 'own', 'box/usb/f': 'on the disk'})
	box, moved = os.path.join(os.path.realpath(job.monitor), 'box'), os.path.join(os.path.realpath(tmp_path), 'moved')
	fake_mount_table.write(_mount_line(40, os.path.join(box, 'usb')))
	run_backup(job)
	fake_mount_table.write()
	os.unlink(os.path.join(box, 'usb', 'f'))
	assert _files(run_backup(job)[-1]) == {'a.txt': 'a', 'box/own': 'own', 'box/usb/f': 'on the disk'}
	os.rename(box, moved)
	os.symlink(moved, box)
	assert _files(run_backup(job)[-1]) == {'a.txt': 'a', 'box': f'-> {moved}'} and tracked_inner_mounts(job) == []


# ---- what the disks are asked by ----------------------------------------------------------------------------------------------

def _closed_folder(job, tmp_path, fake_pool, place):
	'''
	A pool on which closed/f lies on the disk that goes out, mounted at place below d2, in a folder beside the disk's: the job, that folder below the monitored one, and the folder closed/ there as the pool shows it.
	'''
	beside = os.path.normpath(os.path.join(os.path.relpath(place, 'x/data'), 'beside'))
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': place})
	p.write('d2', {f'x/data/{beside}/closed/f': 'on the disk'})
	p.write('d1', {f'x/data/{beside}/readme': 'r', f'x/data/{beside}/other/own': 'o'})
	closed = os.path.join(p.job.monitor, beside, 'closed')
	os.chmod(closed, 0o700)
	return p, beside, closed


def _held(p, beside):
	'''(whether closed/f is in the newest version, the mode that closed/ has there)'''
	newest = committed_versions(p.job)[-1]
	return os.path.lexists(os.path.join(newest, beside, 'closed/f')), os.stat(os.path.join(newest, beside, 'closed')).st_mode & 0o777


@pytest.mark.unit
@pytest.mark.parametrize('place', ['x/data/sub', 'x/data'], ids=['under the place', "at the monitored folder's own place"])
@pytest.mark.parametrize('how', ['missing in a comparison', 'made', 'moved here'])
@pytest.mark.parametrize('given', ['as it is', 'through a link'])
def test_the_disks_are_asked_of_a_folder_by_its_name_whatever_stands_on_the_way_by_then(job, tmp_path, fake_pool, monkeypatch, poll_fast, place, how, given):
	# FAILS where the disks are asked of where a path leads by then: with a link in the place of a folder on the way they are asked of somewhere else, where each says that nothing is
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p, beside, closed = _closed_folder(job, tmp_path, fake_pool, place)
	if given == 'through a link':
		# the job's folder as it is configured, which its events and its looks go by
		link = str(tmp_path / 'link')
		os.symlink(p.job.monitor, link)
		p.job = p.job._replace(monitor=link)
		closed = os.path.join(link, beside, 'closed')
	above, elsewhere, met = os.path.join(p.job.monitor, beside), str(tmp_path / 'elsewhere'), []
	os.mkdir(elsewhere)
	# what stands where: the folder itself for what is missing in it, the folder above for a folder that is made or moved here
	at, asks = (closed, 'held_by_a_disk') if how == 'missing in a comparison' else (above, 'a_disk_cannot_tell')
	real = getattr(rv, asks)
	def asked(*args, **kwargs):
		if os.path.islink(at) or not os.path.isdir(at):
			return real(*args, **kwargs)
		met.append(1)
		os.rename(at, at + '.away')
		os.symlink(elsewhere, at)
		try:
			return real(*args, **kwargs)
		finally:
			os.unlink(at)
			os.rename(at + '.away', at)
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((True, 'scan', beside))
		os.rename(os.path.join(above, 'other'), closed) if how == 'moved here' else os.mkdir(closed)
		os.chmod(closed, 0o755)
		monkeypatch.setattr(rv, asks, asked)
		batches.batch({'missing in a comparison': (True, 'scan', beside), 'made': (True, 'create', f'{beside}/closed'), 'moved here': (True, 'move', f'{beside}/closed', f'{beside}/other')}[how])
	finally:
		batches.stop()
	assert met and _held(p, beside) == (True, 0o700)


def _fuse_of_another_users(fake_pool, point, more='', kind='sshfs', uid=1234567):
	'''A FUSE mount of another user's (or of uid) at point, without allow_other (or with it: more), of the type fuse.kind, as /proc/self/mountinfo has it.'''
	n = len(fake_pool.lines)
	fake_pool.lines.append((point, f'9{n} 22 0:9{n} / {point} rw,nosuid,nodev - fuse.{kind} h:/ rw,user_id={uid},group_id={uid}{more}\n', 9000 + n, 99000 + n))
	fake_pool.write()


def _another_user_serves(fake_pool, pool):
	'''The pool mounted at pool is one that another user serves, and that this process can look into.'''
	at = next(i for i, line in enumerate(fake_pool.lines) if line[0] == pool)
	point, text, *rest = fake_pool.lines[at]
	fake_pool.lines[at] = (point, text.rstrip('\n') + ',user_id=7654321,allow_other\n', *rest)
	fake_pool.write()


@pytest.mark.unit
@pytest.mark.parametrize('kind, others, pools', [('sshfs', '', "root's"), ('sshfs', ',allow_other', "root's"), ('mergerfs', '', "root's"), ('sshfs', ',allow_other', "another user's")],
	ids=['only its own user gets in', 'anybody gets in', "one of a pool's type", "on a pool that another user serves"])
@pytest.mark.parametrize('where', ['at the folder above', 'at the folder itself'])
@pytest.mark.parametrize('how', ['attrib', 'scan', 'create', 'move'])
def test_a_mount_of_another_users_that_has_gone_since_the_table_was_read_hides_no_disk(job, tmp_path, fake_pool, monkeypatch, poll_fast, how, where, kind, others, pools):
	# FAILS where a mount that another user serves counts as what stands at a folder: no disk is asked of it then, of a pool of root's or below one that another user serves
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p, beside, closed = _closed_folder(job, tmp_path, fake_pool, 'x/data')
	if pools == "another user's":
		_another_user_serves(fake_pool, p.pool)
	above, met = os.path.join(p.job.monitor, beside), []
	point = os.path.realpath(above if where == 'at the folder above' else closed)
	def goes_before(name):
		real = getattr(rv, name)
		def gone(*args, **kwargs):
			if not met:
				met.append(name)
				fake_pool.drop(point)
			return real(*args, **kwargs)
		monkeypatch.setattr(rv, name, gone)
	batches = _Batches(p.job)
	try:
		p.out('d2')
		batches.batch((True, 'scan', beside))
		os.rename(os.path.join(above, 'other'), closed) if how == 'move' else os.mkdir(closed)
		os.chmod(closed, 0o755)
		_fuse_of_another_users(fake_pool, point, others, kind)
		goes_before('compare_scanned_folders')
		goes_before('do_backup')
		batches.batch((True, 'move', f'{beside}/closed', f'{beside}/other') if how == 'move' else (True, how, beside if how == 'scan' else f'{beside}/closed'))
	finally:
		batches.stop()
	assert met and _held(p, beside) == (True, 0o700)


@pytest.mark.unit
@pytest.mark.parametrize('how', ['scan', 'delete', 'full', 'start'])
@pytest.mark.parametrize('uid', [0, 1234567], ids=["root's", "another user's"])
def test_what_is_removed_in_a_mount_over_a_folder_of_the_pool_leaves_the_new_versions(job, tmp_path, fake_pool, monkeypatch, poll_fast, uid, how):
	# FAILS where a name that a disk lists counts though a mount lies over its folder, so that the pool does not show it: what is removed in the mount stays in the new versions, as the disks still hold the names under it
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	p.write('d1', {'x/data/cloud/x/f': 'old', 'x/data/cloud/y/g': 'old', 'x/data/cloud/keep': 'k', 'x/data/k': 'k'})
	cloud = os.path.join(p.job.monitor, 'cloud')
	# the folder now shows what the mount holds, and the disk still holds what lies under it
	shutil.rmtree(cloud)
	for rel, text in (('x/f', 'old'), ('y/g', 'old'), ('r', 'remote')):
		_write(cloud, rel, text)
	_fuse_of_another_users(fake_pool, cloud, ',allow_other', 'rclone', uid)
	shows = lambda: sorted(os.path.relpath(name, 'cloud') for name in _files(committed_versions(p.job)[-1]) if name.startswith('cloud/'))
	batches = _Batches(p.job)
	def told():
		nonlocal batches
		if how == 'start':
			batches.stop()
			batches = _Batches(p.job)
		else:
			batches.batch((False, 'full_scan', None) if how == 'full' else (True, 'scan', 'cloud'))
	try:
		told()
		assert shows() == ['r', 'x/f', 'y/g']
		shutil.rmtree(os.path.join(cloud, 'x'))
		os.unlink(os.path.join(cloud, 'r'))
		if how == 'delete':
			batches.batch((True, 'delete', 'cloud/x'), (False, 'delete', 'cloud/r'))
		else:
			told()
		assert shows() == ['y/g']
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_file_that_goes_from_a_mount_over_a_folder_of_the_pool_before_its_copy_opens_it_is_gone_whatever_a_disk_holds_under_it(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where a disk that is asked for one name counts though a mount lies over the folder: the file has a line that says it cannot be read, and stays in the new versions
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	p.write('d1', {'x/data/cloud/f': 'old', 'x/data/k': 'k'})
	cloud = os.path.join(p.job.monitor, 'cloud')
	_fuse_of_another_users(fake_pool, cloud, ',allow_other', 'rclone')
	batches, said = _Batches(p.job), _told(monkeypatch)
	try:
		os.unlink(os.path.join(cloud, 'f'))
		batches.batch((False, 'modify', 'cloud/f'), (False, 'modify', 'k'))
		batches.batch((True, 'scan', 'cloud'))
	finally:
		batches.stop()
	assert _files(committed_versions(p.job)[-1]) == {'a.txt': 'a', 'k': 'k'} and said == []


@pytest.mark.unit
@pytest.mark.parametrize('kind', ['sshfs', 'mergerfs'])
def test_a_name_that_a_disk_lists_counts_under_a_mount_that_only_its_own_user_gets_into(tmp_path, kind):
	# FAILS where such a mount keeps the names that the disks list from counting: nothing is seen to go from one that this process cannot look into. Under one that anybody gets into none counts, in the monitored folder and in a vault
	disk, pool = (os.path.realpath(tmp_path) + name for name in ('/disk', '/pool'))
	os.makedirs(os.path.join(disk, 'd', 'f'))
	root = (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4')
	told = {}
	for others in ((b'private',), ()):
		table = [('/', root), (pool, (b'2', b'0:42', b'/', b'pool', rv.MERGERFS_FSTYPE)), (os.path.join(pool, 'd'), (b'3', b'0:43', b'/', b'x', f'fuse.{kind}'.encode(), b'1234567', *others))]
		with pytest.MonkeyPatch.context() as patch:
			patch.setattr(rv, 'pool_state', lambda path, *args, **kwargs: rv.PoolState(pool, ((disk, '7'),), None, '9'))
			patch.setattr(rv, 'VAULT_TELLS', {})
			told[bool(others)] = [[name for name, _ in tell(os.path.join(pool, 'd'), **asked)] for guard in (rv.PoolGuard([pool], mount_table=table, fstab={}, mounts=set()), rv.PoolGuard([pool], mount_table=table, fstab={}, vault=pool)) for tell in [guard.tell or guard.vault_tell] for asked in ({}, {'name': 'f'})]
	assert told == {True: [['f/']] * 4, False: [[]] * 4}


@pytest.mark.unit
def test_of_a_pool_that_another_user_serves_the_disks_that_it_lists_are_asked_about_alone(tmp_path, monkeypatch):
	# FAILS where a place on a disk of such a pool is looked up on the disks of another pool too: one look is made for each disk that the pool lists
	top = os.path.realpath(tmp_path)
	points = [os.path.join(top, name) for name in 'pqr']
	pools = [rv.PoolState(point, ((points[(n + 1) % 3], '1'),) * 50, None, '9') for n, point in enumerate(points)]
	theirs = [(point, (b'%d' % n, b'0:%d' % n, b'/', b'pool', rv.MERGERFS_FSTYPE, b'1234567')) for n, point in enumerate(points, 40)]
	table = [('/', (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4')), *theirs]
	places, asked = [os.path.join(points[1], 'd')] * 50, []
	assert rv.disk_places(os.path.join(points[0], 'd'), table, pools) == places
	assert list(rv.disks_tell(os.path.join(points[0], 'd'), table[:1], [], out=asked.append, theirs=pools)) == [] and asked == places
	# none for a folder of a filesystem of root's that is mounted in such a pool
	asked.clear()
	assert list(rv.disks_tell(os.path.join(points[0], 'usb/d'), [*table[:1], (os.path.join(points[0], 'usb'), (b'50', *table[0][1][1:]))], [], out=asked.append, theirs=pools)) == [] and asked == []
	# one pool after the other, so that the places on the disks of one alone are held at a time
	steps, inner = [], [rv.PoolState(os.path.join(top, name), (('/', '1'),) * 2, None, '9') for name in ('p', 'p/q', 'p/q/r')]
	with monkeypatch.context() as patch:
		patch.setattr(rv, 'pool_places', lambda folder, pool, real=rv.pool_places: steps.append(os.path.relpath(pool.pool, top)) or real(folder, pool))
		assert list(rv.disks_tell(os.path.join(top, 'p/q/r/d'), table[:1], [], out=lambda place: steps.append('asked'), theirs=inner)) == []
	assert steps == ['p', 'asked', 'asked', 'p/q', 'asked', 'asked', 'p/q/r', 'asked', 'asked']


@pytest.mark.unit
def test_a_rename_in_a_pool_that_another_user_serves_takes_no_mount_point_along(tmp_path):
	# FAILS where the places of the folder on the disks that such a pool lists count: which disks it has is the word of the user who serves it
	top = os.path.realpath(tmp_path)
	pool, usb, other = (os.path.join(top, name) for name in ('pool', 'usb', 'other'))
	for path in (usb, other):
		os.mkdir(path)
	moved = {f'{pool}{other}/': rv.BackupEntryValues('', 'move', f'{pool}{usb}/')}
	for uid, taken in ((b'1234567', usb), (b'0', other)):
		table = [('/', (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4')), (pool, (b'2', b'0:42', b'/', b'pool', rv.MERGERFS_FSTYPE, uid))]
		assert rv.carried_along([usb + '/'], moved, pool, table, [rv.PoolState(pool, (('/', '1'),), None, '9')]) == [taken + '/']


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by a start', 'by a scan', 'by a whole comparison', 'by a rename'])
def test_a_disk_out_below_a_pool_that_another_user_serves_in_a_folder_of_roots_pool_keeps_its_files(job, tmp_path, fake_pool, poll_fast, monkeypatch, how):
	# FAILS where the disks that are out below such a pool are asked about only where no pool of root's has the folder: the pool of root's around it has, by its path, and nothing of its disks is out, so what the disk held leaves the new versions
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'sub'}, inner=True)
	_another_user_serves(fake_pool, p.pool)
	disks = fake_pool.add(os.path.realpath(job.monitor), ['o1', 'o2'])
	# the pool's own mount comes before the one in it
	fake_pool.lines.insert(0, fake_pool.lines.pop())
	fake_pool.write()
	_write(disks[0], 'a.txt', 'a')
	os.makedirs(os.path.join(disks[0], 'pool'))
	p.write('d1', {'box/k': 'k', 'sub/one': 'of d1'})
	p.write('d2', {'sub/two': 'on the disk'})
	batches = _Batches(p.job)
	try:
		assert _files(committed_versions(p.job)[-1])['pool/sub/two'] == 'on the disk'
		p.out('d2')
		if how == 'by a start':
			batches.stop()
			batches = _Batches(p.job)
		elif how == 'by a rename':
			os.rename(os.path.join(p.disks['d1'], 'sub'), os.path.join(p.disks['d1'], 'sub2'))
			p.show()
			batches.batch((True, 'move', 'pool/sub2', 'pool/sub'))
		else:
			batches.batch((False, 'full_scan', None) if how == 'by a whole comparison' else (True, 'scan', 'pool/sub'))
		_write(p.job.monitor, 'a.txt', 'a2')
		batches.batch((False, 'modify', 'a.txt'))
	finally:
		batches.stop()
	assert [rel for rel, text in _files(committed_versions(p.job)[-1]).items() if text == 'on the disk'] == ['pool/sub/two']


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by a start', 'by a comparison'])
def test_a_disk_shown_by_a_second_pool_in_a_folder_that_the_skip_list_names_is_still_asked_for_in_the_folder_that_is_backed_up(job, tmp_path, fake_pool, poll_fast, how):
	# FAILS where a place is known by the one path at which the last pool that shows it shows it: that one lies in a folder that is left out, so the disk is asked nothing once it is out, and its files leave the versions of the folder that is
	# backed up, with no line
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/media/usb'})
	p.write('d2', {'x/data/media/usb/film': 'on the disk'})
	p.write('d1', {'x/data/k': 'k', 'x/data/media/one': 'of d1', 'x/data/media/usb/other': 'of d1 too'})
	m = p.job.monitor
	skips = str(tmp_path / 'skip.txt')
	_write(str(tmp_path), 'skip.txt', 'views/all/usb/\n')
	views = os.path.join(m, 'views', 'all')
	os.makedirs(views)
	# a second pool in the monitored folder, of the one branch that the disk's mount point is in, its picture of the disk left out
	branch = os.path.join(p.disks['d2'], 'x/data/media')
	fake_pool.add(views, [branch], fstype=None)
	fake_pool.mark(branch, 'attribute_with_a_value')
	def begin():
		startup = rv.JobStartup(p.job.job_name, m, skips)
		startup.watching.set()
		return _Batches(p.job, startup=startup)
	batches = begin()
	try:
		if how == 'by a start':
			batches.stop()
		# (by hand: p.out() would make the pool anew, the second pool's folder with it)
		fake_pool.drop(p.points['d2'])
		os.rename(p.points['d2'], p.away)
		os.mkdir(p.points['d2'])
		os.unlink(os.path.join(m, 'media/usb/film'))
		# the pool puts new files into the bare folder itself, which a disk that is out leaves
		_write(p.points['d2'], 'new', 'since')
		_write(os.path.join(m, 'media/usb'), 'new', 'since')
		_write(m, 'k', 'k2')
		if how == 'by a start':
			batches = begin()
		else:
			batches.batch((False, 'full_scan', None))
	finally:
		batches.stop()
	assert _files(committed_versions(p.job)[-1]).get('media/usb/film') == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('place', ['x/data', 'x/data/share'], ids=["at the monitored folder's own place", 'under it'])
@pytest.mark.parametrize('how', ['by its event', 'by a start'])
def test_a_shared_folder_that_is_closed_while_a_disk_is_out_is_closed_in_the_versions(job, tmp_path, fake_pool, monkeypatch, poll_fast, how, place):
	# FAILS where the sticky bit that goes counts as a right given also where nobody but the owner can write any more: the version keeps the folder that anybody could write in
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': place})
	p.write('d2', {'x/data/share/other/g': 'g'})
	p.write('d1', {'x/data/share/tmp/f': 'of d1'})
	folder = os.path.join(p.job.monitor, 'share/tmp')
	os.chmod(folder, 0o1777)
	batches = _Batches(p.job)
	try:
		p.out('d2')
		os.chmod(folder, 0o700)
		if how == 'by a start':
			batches.stop()
			batches = _Batches(p.job)
		else:
			batches.batch((True, 'attrib', 'share/tmp'))
	finally:
		batches.stop()
	assert os.stat(os.path.join(committed_versions(p.job)[-1], 'share/tmp')).st_mode & 0o7777 == 0o700


@pytest.mark.unit
@pytest.mark.parametrize('sync', [False, True], ids=['copies', 'attributes alone'])
def test_a_link_that_stands_at_a_renamed_folders_new_name_while_the_rename_is_backed_up_gives_the_versions_folder_nothing(job, monkeypatch, tmp_path, poll_fast, sync):
	# FAILS where an entry that was opened is not asked whether it is a folder: the version's folder, which holds the files, gets the link's mode of 0777 and its owner until the check after the replay
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	seed_monitor(job, {'k': 'k', 'a/f': 'f'})
	at = lambda rel: os.path.join(job.monitor, rel)
	os.chmod(at('a'), 0o700)
	other = str(tmp_path / 'other')
	os.mkdir(other)
	batches, met, given = _Batches(job, only_sync_attributes=sync), [], []
	there, meta = rv.monitored_there, rv.TreeWriter.folder_meta
	def swapped_after_the_look(path):
		seen = there(path)
		if path.rstrip('/') == at('b') and not met:
			met.append(1)
			os.rename(at('b'), str(tmp_path / 'away'))
			os.symlink(other, at('b'))
		return seen
	def back_after_the_giving(writer, source, rel, unsynced):
		answer = meta(writer, source, rel, unsynced)
		if rel.rstrip('/') == 'b' and met == [1]:
			met.append(2)
			given.append((answer, os.stat(writer.path(rel)).st_mode & 0o7777))
			os.unlink(at('b'))
			os.rename(str(tmp_path / 'away'), at('b'))
		return answer
	monkeypatch.setattr(rv, 'monitored_there', swapped_after_the_look)
	monkeypatch.setattr(rv.TreeWriter, 'folder_meta', back_after_the_giving)
	try:
		os.rename(at('a'), at('b'))
		batches.batch((True, 'move', 'b', 'a'))
	finally:
		batches.stop()
	assert given == [(False, 0o700)]


@pytest.mark.unit
def test_a_folder_of_the_newest_version_is_looked_at_through_real_folders_alone(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the version's folder is read by its path: with a link in the place of a folder above it there, the look follows that link out of the vault, where the look can wait
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data'})
	p.write('d1', {'x/data/k': 'k', 'x/data/ready/closed/f': 'f'})
	m, beside = p.job.monitor, tmp_path / 'beside'
	(beside / 'closed').mkdir(parents=True)
	share = os.path.join(m, 'share')
	os.symlink(beside, share)
	batches, looks, lstat = _Batches(p.job), [], os.lstat
	try:
		behind = os.path.join(committed_versions(p.job)[-1], 'share', '')
		assert os.path.islink(behind.rstrip('/'))
		os.unlink(share)
		os.rename(os.path.join(m, 'ready'), share)
		os.chmod(os.path.join(share, 'closed'), 0o750)
		monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: (isinstance(path, str) and path.startswith(behind) and looks.append(path)) or lstat(path, *args, **kwargs))
		batches.batch((True, 'attrib', 'share/closed'))
	finally:
		batches.stop()
	assert looks == []


@pytest.mark.unit
def test_the_monitored_folder_is_remembered_only_where_something_of_it_was_kept_back(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where it is remembered at each backup while a disk at its own place is out, the record having all that shows: it is then listed on each disk before every later backup
	monkeypatch.setattr(rv, 'ROOT_META_XATTR', 'user.reverberator.root')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data'})
	p.write('d1', {'x/data/k': 'k'})
	waiting, told = [], rv.told_again
	monkeypatch.setattr(rv, 'told_again', lambda untold, *args: waiting.extend(untold.values()) or told(untold, *args))
	batches = _Batches(p.job)
	try:
		p.out('d2')
		for n in range(3):
			_write(p.job.monitor, 'k', f'k{n}')
			batches.batch((False, 'modify', 'k'))
	finally:
		batches.stop()
	assert os.path.normpath(p.job.monitor) not in map(os.path.normpath, waiting)


@pytest.mark.unit
def test_a_disk_in_a_pool_that_is_a_branch_of_the_pool_brings_no_comparison_of_the_whole_tree_at_each_backup(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where the disks that such a branch's place is asked of leave the place itself out: all of them answer for the mount point's folder, so it is compared again before every backup, the whole tree with it
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {})
	for disk in fake_pool.add(p.disks['d1'], ['e1', 'e2']):
		os.makedirs(os.path.join(disk, 'x/data/usb'))
	p.points['d1'] = fake_pool.add_mount(os.path.join(p.disks['d1'], 'x/data/usb'), 'vfat', device='8:17')
	p.write('d1', {'x/data/usb/f': 'on the disk'})
	p.write('d2', {'x/data/usb/other': 'of d2'})
	folder = os.path.join(p.job.monitor, 'usb')
	os.chmod(folder, 0o750)
	batches, compare, whole = _Batches(p.job), rv.compare_scopes, []
	def counted(entries, manifest, version_path, monitor_path, scopes, *args, **kwargs):
		if '' in scopes.subtrees:
			whole.append(1)
		return compare(entries, manifest, version_path, monitor_path, scopes, *args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', counted)
	try:
		p.out('d1')
		os.chmod(folder, 0o755)
		batches.batch((True, 'scan', 'usb'))
		batches.batch((True, 'attrib', 'usb'))
		before = len(whole)
		for n in range(3):
			_write(p.job.monitor, 'a.txt', f'changed {n}')
			batches.batch((False, 'modify', 'a.txt'))
	finally:
		batches.stop()
	version = committed_versions(p.job)[-1]
	assert len(whole) == before and os.stat(os.path.join(version, 'usb')).st_mode & 0o777 == 0o750 and _files(version)['usb/f'] == 'on the disk'


@pytest.mark.unit
@pytest.mark.parametrize('how', ['by a start', 'by a comparison of the whole tree'])
def test_a_disk_below_one_of_two_pools_of_the_same_disks_keeps_its_files_where_the_skip_list_leaves_out_the_other_one(job, tmp_path, fake_pool, monkeypatch, poll_fast, how):
	# FAILS where a place is known by the one path at which the last pool that shows it shows it: the pool of all the disks, whose picture of the photos the skip list leaves out so that they are not backed up twice
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	mon = os.path.realpath(job.monitor)
	seed_monitor(job, {'a.txt': 'a'})
	fake_pool.add(os.path.join(mon, 'photos-all'), ['d1', 'd2'])
	d1, d2 = (os.path.realpath(tmp_path / 'disks' / disk) for disk in ('d1', 'd2'))
	fake_pool.add(os.path.join(mon, 'photos'), [os.path.join(d1, 'photos'), os.path.join(d2, 'photos')], fstype=None)
	for disk in (d1, d2):
		fake_pool.mark(os.path.join(disk, 'photos'), 'attribute_empty')
	usb = fake_pool.add_mount(os.path.join(d1, 'photos/usb'), 'vfat', device='8:17')
	_write(usb, 'f', 'on the disk')
	_write(d2, 'photos/usb/other', 'of d2')
	def show():
		# each pool is a plain folder here, made to show its disks' files anew
		for at, below in (('photos', 'photos'), ('photos-all', '')):
			top = os.path.join(mon, at)
			for name in os.listdir(top):
				shutil.rmtree(os.path.join(top, name))
			for disk in (d1, d2):
				for folder, _, files in os.walk(os.path.join(disk, below)):
					to = os.path.normpath(os.path.join(top, os.path.relpath(folder, os.path.join(disk, below))))
					os.makedirs(to, exist_ok=True)
					for name in files:
						os.path.lexists(os.path.join(to, name)) or os.link(os.path.join(folder, name), os.path.join(to, name))
	show()
	_write(str(tmp_path), 'skip.txt', 'photos-all/photos/\n')
	def begin():
		startup = rv.JobStartup(job.job_name, job.monitor, str(tmp_path / 'skip.txt'))
		startup.watching.set()
		return _Batches(job, startup=startup)
	batches = begin()
	try:
		fake_pool.drop(usb)
		os.rename(usb, tmp_path / 'away')
		os.mkdir(usb)
		show()
		_write(job.monitor, 'a.txt', 'a2')
		if how == 'by a start':
			batches.stop()
			batches = begin()
		else:
			batches.batch((False, 'full_scan', None))
	finally:
		batches.stop()
	assert _files(committed_versions(job)[-1]).get('photos/usb/f') == 'on the disk'
