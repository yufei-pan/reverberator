'''A disk mounted inside the monitored folder that is out only for a while: its files stay in the versions, and nothing of it is copied a second time (round 0.56.7).'''
import os
import shutil
import threading
import time
import pytest
import reverberator as rv
from tests.harness import change_list_of, committed_versions, on_folder_open, run_backup, seed_monitor, wait_until, write_fstab
from tests.test_inner_mounts import (_ADiskTheMonitorSees, _AJobsTwoThreads, _fake_mounts, _lines, _modify, _mount_line, _read, _real_table, _recorded, fake_mount_table,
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
	# keeps the disk's files and lacks log.txt, the mount stays remembered, the matched time is held, and one NOT BACKED UP line says how to retire it.
	# The disk back as it was: no row under disk/, so nothing of it is copied again. Retired as the line says: V2 has what the folder holds, or no folder
	folder = os.path.join(os.path.realpath(job.monitor), 'disk')
	write_fstab(folder)
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/sub/g.txt': 'g'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job, matched_since=time.time_ns())
	(_, since), _ = _recorded(job)
	aside = os.path.join(job.root, 'the-disk')
	def out():
		_fake_mounts(monkeypatch, job, [])
		os.rename(folder, aside)
		_write(folder, 'log.txt', 'written while the disk was out')
	out()
	_write(job.monitor, 'a.txt', 'changed')
	said = _told(monkeypatch)
	v1 = run_backup(job, matched_since=time.time_ns())[1]
	assert _read(os.path.join(v1, 'disk', 'f.txt')) == 'f' and _read(os.path.join(v1, 'disk', 'sub', 'g.txt')) == 'g', 'the files of a disk that is only out left the version'
	assert _read(os.path.join(v1, 'a.txt')) == 'changed' and not os.path.lexists(os.path.join(v1, 'disk', 'log.txt'))
	assert _recorded(job) == ((os.path.basename(v1), since), ['disk/'])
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
	assert said == [] and _recorded(job)[1] == []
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
@pytest.mark.parametrize('named', ['no line names it', 'its line taken out, then a file in its folder'])
def test_a_file_in_the_bare_folder_of_a_pool_disk_ends_a_protection_that_fstab_gave_alone(job, tmp_path, fake_pool, monkeypatch, poll_fast, named):
	# fails with every told folder noted (no line names it: a scan of sub/ is queued, so the next backup records the disk's files as deleted, and copies them again once it is back), and with what fstab names at the batch alone noted
	# (its line taken out: no scan is queued, so x.txt is in no version until the next start or whole comparison). A disk at <d1>/data/sub, d1 and d2 a pool, is out; the pool shows x.txt, which a program wrote to d2, so the folder is
	# told. With its line taken out, a backup runs while the folder is still paused. A file then lands in d1's bare folder, which ends the pause
	pool = os.path.realpath(tmp_path / 'pool')
	d1, d2 = fake_pool.add(pool, ['d1', 'd2'])
	job = job._replace(monitor=os.path.join(pool, 'data'))
	seed_monitor(job, {'a.txt': 'a', 'sub/f.txt': 'f'})
	place1 = fake_pool.add_mount(os.path.join(d1, 'data', 'sub'))
	write_fstab(*[place1] if named != 'no line names it' else [])
	said = _told(monkeypatch)
	batches = _Batches(job)
	try:
		fake_pool.drop(place1)
		shutil.rmtree(os.path.join(job.monitor, 'sub'))
		for folder in (os.path.join(d2, 'data'), job.monitor):
			_write(folder, 'sub/x.txt', 'x')
		for text in '12':
			# the second of these backups runs with no line in fstab
			seed_monitor(job, {'a.txt': text})
			batches.batch((False, 'modify', 'a.txt'))
			write_fstab()
		assert said
		for folder in (os.path.join(d1, 'data'), job.monitor):
			_write(folder, 'sub/y.txt', 'y')
		seed_monitor(job, {'a.txt': '3'})
		batches.batch((False, 'create', 'sub/y.txt'), (False, 'modify', 'a.txt'))
		with batches.lock:
			queued = [(event.event, event.path) for event in batches.queue]
		if named == 'no line names it':
			assert queued == []
			assert _read(os.path.join(committed_versions(job)[-1], 'sub', 'f.txt')) == 'f'
		else:
			assert queued == [('scan', os.path.join(job.monitor, 'sub'))]
			batches.batch()
			assert sorted(os.listdir(os.path.join(committed_versions(job)[-1], 'sub'))) == ['x.txt', 'y.txt']
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('named', ['on its disk', "over the pool's path", 'by a link'])
def test_an_inner_disk_on_a_pool_that_fstab_names_is_paused_while_its_place_holds_files(tmp_path, monkeypatch, named):
	# fails on 0.56.6 (not paused): the pool shows d1's and d2's files in sub/, and /etc/fstab names a disk at d1's place of it (or one mounted over the pool's own
	# path, or names d1's place by a link), which is out while d1's bare folder holds a file. It is paused, and the batch's start is told that place. Mounted there, or with
	# d1's folder gone (as the line says to retire it), it is not
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	for folder in (place1, place2, monitor):
		_write(folder, 'sub/f.txt')
	point = name = os.path.join(monitor if named == "over the pool's path" else place1, 'sub')
	if named == 'by a link':
		os.symlink(place1, os.path.join(os.path.realpath(tmp_path), 'by-link'))
		name = os.path.join(os.path.realpath(tmp_path), 'by-link', 'sub')
	write_fstab(name)
	how = f'{rv.FSTAB_PATH} names it' + ('' if name == point else f' as {name}, which leads there by a link')
	assert _at_the_start(monitor, pool) == ({'sub/'}, {'sub/': [(point, how)]})
	assert _at_the_start(monitor, pool, table=UNMOUNTED + [(point, ('3',))]) == (set(), {})
	if named == 'on its disk':
		shutil.rmtree(point)
		assert _at_the_start(monitor, pool) == (set(), {})


@pytest.mark.unit
def test_an_empty_place_that_fstab_names_says_every_step_that_retires_it(tmp_path, monkeypatch):
	# fails where the line says to take the fstab line out alone: with the line out, d1's empty folder still pauses sub/, which the pool shows d2's files in, and the line says another thing then. Both
	# steps are said at once, and once followed the folder is one as others
	monitor, pool, (place1, place2) = _pool_of_folders(tmp_path)
	for folder in (place2, monitor):
		_write(folder, 'sub/f.txt')
	point = os.path.join(place1, 'sub')
	os.makedirs(point)
	write_fstab(point)
	paused, alerts = _at_the_start(monitor, pool)
	assert paused == {'sub/'}
	said = _told(monkeypatch)
	rv.report_paused_places('job', monitor, alerts)
	assert said == [f"reverberator job job NOT BACKED UP: {os.path.join(monitor, 'sub')}: an inner disk's folder, paused while {point} is not mounted ({rv.FSTAB_PATH} names it), shows entries through the pool that are not "
		f'backed up while it stays paused: mount its disk again (to retire the inner disk instead, whose files then leave the new versions, take its line out of {rv.FSTAB_PATH} and give {point} files of its own if it has none, or remove {point})']
	write_fstab()
	assert _at_the_start(monitor, pool)[0] == {'sub/'}
	_write(point, 'own.txt')
	assert _at_the_start(monitor, pool) == (set(), {})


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
		assert len(committed_versions(job)) == 1 and _recorded(job)[1] == ['disk/']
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
		assert _read(os.path.join(versions[2], 'disk', 'f.txt')) == 'changed on the disk' and _recorded(job)[1] == ['disk/']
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
	line = (f"reverberator job {job.job_name} NOT BACKED UP: {usb}: an inner disk's folder, paused while {point} cannot be looked at (its device 8:17 is gone), may hold entries that are not backed up "
		'while it stays paused: mount its disk again')
	for text in ('changed', 'changed again'):
		_write(job.monitor, 'a.txt', text)
		newest = run_backup(job, keep_n_versions=2)[-1]
		assert _rows_under(newest, usb) == [] and said == [line]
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
	# whose f2fs status cannot be found, and one mounted at the pool's own path, over a pulled one below the pool's disk. Where there is no /sys/dev/block, nothing says of any disk that its device is gone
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
	remembered = ['blind/', 'pulled/', 'share/', 'stopped/', 'well/']
	def paused():
		table = rv.read_mount_table()
		return rv.paused_inner_mounts(monitor, remembered, table, pool=rv.pool_state(monitor, table))
	assert paused() == {'pulled/'}
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))
	assert paused() == set()
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', fake_pool.sys_dev_block)
	fake_pool.add_mount(os.path.join(monitor, 'pulled'), device='8:49')
	assert paused() == set()


@pytest.mark.unit
@pytest.mark.parametrize('pulled', [('d1',), ('d2',), ('d1', 'd2')], ids=['d1', 'd2', 'both'])
@pytest.mark.parametrize('below', ['', 'data'], ids=['the_pool', 'a_folder_of_the_pool'])
def test_each_disk_that_is_mounted_at_one_path_is_asked(tmp_path, monkeypatch, fake_pool, below, pulled):
	# FAILS on 0.56.7. Two disks of the pool with a stick each at the same place: the pool shows both folders as one, so a pulled one below the second disk pauses it as one below the first does, and of two that
	# are pulled each has its line. So too where the monitored folder is a folder of the pool and not its mount point: the sticks are below its place on each disk
	top = os.path.realpath(tmp_path / 'pool')
	tops = dict(zip(('d1', 'd2'), fake_pool.add(top, ['d1', 'd2'])))
	monitor = os.path.normpath(os.path.join(top, below))
	os.makedirs(monitor, exist_ok=True)
	devices = {'d1': '8:17', 'd2': '8:33'}
	sticks = {disk: fake_pool.add_mount(os.path.join(tops[disk], below, 'usb'), 'vfat', device=device) for disk, device in devices.items()}
	for disk in pulled:
		fake_pool.unplug(sticks[disk])
	table, alerts, said = rv.read_mount_table(), {}, _told(monkeypatch)
	assert rv.paused_inner_mounts(monitor, ['usb/'], table, pool=rv.pool_state(monitor, table), alerts=alerts) == {'usb/'}
	rv.report_paused_places('job', monitor, alerts)
	assert said == [f"reverberator job job NOT BACKED UP: {monitor}/usb: an inner disk's folder, paused while {sticks[disk]} cannot be looked at (its device {devices[disk]} is gone), may hold entries that are not "
		'backed up while it stays paused: mount its disk again' for disk in pulled]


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
