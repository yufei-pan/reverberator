'''
A FUSE mount made without allow_other inside the monitored folder, as sshfs, gocryptfs and rclone make one: the kernel lets its own user alone look into it, and refuses root too. It is no disk of the job's,
and what it covers is a folder that cannot be read: its rows stay, it is said, it is looked at again, and everybody else's backup goes on (round 0.56.7).
'''
import errno
import os
import time
import pytest
import reverberator as rv
from tests.harness import committed_versions, run_backup, seed_monitor
from tests.test_inner_mounts import _AnInnerPoolsWatcher, _lines, _mount_line, _read, _recorded, _refuses_looks, fake_mount_table
from tests.test_io_errors import _Batches
from tests.test_pool_pause import _told
from tests.test_pool_short_listing import Disks, rows

pytestmark = pytest.mark.unit

THEIRS = 'rw,nosuid,nodev,relatime - fuse.{} {} rw,user_id=1234,group_id=1234'
LOOKS = ('lstat', 'stat', 'scandir', 'listdir', 'open', 'getxattr', 'listxattr')


def _line(point, kind='sshfs', number=60) -> str:
	'''The mount table's line of such a mount of uid 1234's at point.'''
	return f'{number} 22 0:{number} / {os.path.realpath(point)} {THEIRS.format(kind, kind)}\n'


def _refused(point, error=errno.EACCES) -> pytest.MonkeyPatch:
	'''Every look at point and below it fails with error from now on, as another user's at such a mount: until undo() of what is returned.'''
	refusal = pytest.MonkeyPatch()
	_refuses_looks(refusal, point, error, calls=LOOKS)
	access = os.access
	refusal.setattr(os, 'access', lambda path, *args, **kwargs: not (os.fsdecode(path) + '/').startswith(point + '/') and access(path, *args, **kwargs))
	return refusal


@pytest.fixture
def theirs():
	'''theirs(table, folder, kind): such a mount made at folder, a line of table (fake_mount_table) and the kernel's refusal of each look at it or below it; what it returns unmounts it.'''
	made = []
	def mount(table, folder, kind='sshfs'):
		refusal = _refused(folder)
		made.append(refusal)
		table.write(_line(folder, kind))
		def unmount():
			refusal.undo()
			table.write()
		return unmount
	yield mount
	for refusal in reversed(made):
		refusal.undo()


def _unreadable(capsys) -> list:
	out = capsys.readouterr()
	return [line[line.index('UNREADABLE'):] for line in (out.out + out.err).splitlines() if 'UNREADABLE' in line]


def test_a_mount_that_the_pool_shows_a_file_at_is_passed_over(tmp_path, fake_pool, monkeypatch):
	# fails with the line and the folder unwatched: the monitored folder is a pool of d1 and d2, a disk is mounted under d2 at sub, and d1 holds a file of that name, which is what the pool shows there. No line, nothing
	# unwatched, nothing queued
	monitor = os.path.realpath(tmp_path / 'm')
	d1, d2 = fake_pool.add(monitor, ['d1', 'd2'])
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	for folder in (d1, monitor):
		open(os.path.join(folder, 'sub'), 'x').close()
	fake_pool.add_mount(os.path.join(d2, 'sub'))
	for _ in range(2):
		assert watcher.follow() == 0 and watcher.queued() == [] and watcher.unwatched == set() and watcher.lines == []


@pytest.mark.parametrize('ended', ['a file in its folder', 'its folder removed'])
def test_a_users_mount_that_an_earlier_version_remembered_is_paused_until_its_folder_has_a_file_or_goes(job, fake_mount_table, theirs, capsys, monkeypatch, poll_fast, ended):
	# fails with such a mount counted as mounted (no line that it is paused, and an UNREADABLE line): the job's record names ann/remote/, as 0.56.6 kept a mount of another user's there. It is paused while it is mounted, with no
	# UNREADABLE line, and stays paused once it is unmounted and its folder empty, until the folder holds a file or goes
	seed_monitor(job, {'bob.txt': 'b', 'ann/notes.txt': 'n', 'ann/remote/': None})
	folder = os.path.realpath(os.path.join(job.monitor, 'ann', 'remote'))
	# a mount that was one of the job's disks, so that it is remembered
	fake_mount_table.write(_mount_line(60, folder))
	run_backup(job)
	assert _recorded(job)[1] == ['ann/remote/']
	unmount = theirs(fake_mount_table, folder)
	lines = _lines(monkeypatch)
	def paused(text):
		lines.clear()
		capsys.readouterr()
		seed_monitor(job, {'bob.txt': text})
		run_backup(job)
		return [line for line in lines if line.startswith('Inner mounts not mounted')], _unreadable(capsys)
	said = ['Inner mounts not mounted, keeping their last backed-up contents: ann/remote/']
	assert paused('1') == (said, []) and _recorded(job)[1] == ['ann/remote/']
	unmount()
	assert paused('2') == (said, []) and _recorded(job)[1] == ['ann/remote/']
	if ended == 'its folder removed':
		os.rmdir(folder)
	else:
		seed_monitor(job, {'ann/remote/own.txt': 'o'})
	assert paused('3') == ([], []) and _recorded(job)[1] == []


@pytest.mark.parametrize('kind', ['sshfs', 'mergerfs'])
def test_a_users_mount_is_not_remembered_as_a_disk_of_the_job(job, fake_mount_table, theirs, capsys, monkeypatch, poll_fast, kind):
	# fails on 0.56.6 (ann/remote/ is remembered; once it is unmounted, its empty folder is paused in each backup from then on, with its line, and the matched time stays held for good):
	# ann has a folder of another machine at ann/remote while V1 is made. V1 has everybody's changes, and one UNREADABLE line says the folder. Unmounted, it is a folder as others are
	seed_monitor(job, {'bob.txt': 'b', 'ann/notes.txt': 'n', 'ann/remote/': None})
	run_backup(job, matched_since=time.time_ns())
	unmount = theirs(fake_mount_table, os.path.join(job.monitor, 'ann', 'remote'), kind)
	seed_monitor(job, {'bob.txt': 'changed', 'ann/notes.txt': 'changed'})
	capsys.readouterr()
	v1 = run_backup(job, matched_since=time.time_ns())[1]
	assert _read(os.path.join(v1, 'bob.txt')) == 'changed' and _read(os.path.join(v1, 'ann', 'notes.txt')) == 'changed' and os.path.isdir(os.path.join(v1, 'ann', 'remote'))
	assert rows(v1, 'delete') == [] and [line.split(': ')[1] for line in _unreadable(capsys)] == [os.path.join(job.monitor, 'ann', 'remote')]
	assert _recorded(job)[1] == [], 'the mount is remembered as a disk of the job'
	unmount()
	seed_monitor(job, {'bob.txt': 'again', 'ann/remote/own.txt': 'o'})
	lines, now = _lines(monkeypatch), time.time_ns()
	v2 = run_backup(job, matched_since=now)[2]
	assert _read(os.path.join(v2, 'ann', 'remote', 'own.txt')) == 'o' and not [line for line in lines if line.startswith('Inner mounts not mounted')]
	assert _recorded(job)[0] == (os.path.basename(v2), now)


def test_what_a_users_mount_covers_stays_and_is_backed_up_once_it_is_gone(job, fake_mount_table, theirs, capsys, poll_fast):
	# pin: ann/work, which V0 holds, is covered as the job starts, and a file below it was changed just before. The start's comparison and the batches after it keep what the vault holds of it, said once, and back
	# up everybody else; the first batch after it is unmounted has the change, whatever that batch is of
	seed_monitor(job, {'bob.txt': 'b', 'ann/work/own.txt': 'o', 'ann/work/sub/deep.txt': 'd'})
	run_backup(job)
	seed_monitor(job, {'bob.txt': '1', 'ann/work/own.txt': 'changed'})
	unmount = theirs(fake_mount_table, os.path.join(job.monitor, 'ann', 'work'), 'gocryptfs')
	capsys.readouterr()
	batches = _Batches(job)
	try:
		seed_monitor(job, {'bob.txt': '2'})
		batches.batch((False, 'modify', 'bob.txt'))
		versions = committed_versions(job)
		assert [_read(os.path.join(version, 'bob.txt')) for version in versions] == ['b', '1', '2'] and [line.split(': ')[1] for line in _unreadable(capsys)] == [os.path.join(job.monitor, 'ann', 'work')]
		assert [rows(version, 'delete') for version in versions[1:]] == [[], []]
		assert _read(os.path.join(versions[-1], 'ann', 'work', 'own.txt')) == 'o' and _read(os.path.join(versions[-1], 'ann', 'work', 'sub', 'deep.txt')) == 'd'
		unmount()
		seed_monitor(job, {'bob.txt': '3'})
		batches.batch((False, 'modify', 'bob.txt'))
		newest = committed_versions(job)[-1]
		assert _read(os.path.join(newest, 'bob.txt')) == '3' and _read(os.path.join(newest, 'ann', 'work', 'own.txt')) == 'changed'
	finally:
		batches.stop()


@pytest.mark.parametrize('where', ['on the pool', 'on a disk of it'])
def test_a_users_mount_on_a_pool_pauses_no_folder_that_others_work_in(job, fake_pool, monkeypatch, poll_fast, where):
	# fails on 0.56.6 (shared/ is remembered as an inner disk; d2 holds an empty copy of it, so it stays paused for good once the mount is gone, and nothing of anybody's in it is backed up any more).
	# pin, on a disk of it: what d1 holds in shared/ is in no listing of the pool while the mount covers it there, and stays in the version; bob's change on d2 is in it
	disks = Disks(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
	disks.put('d1', {'shared/bob.txt': 'b', 'top.txt': 't'})
	disks.put('d2', {'shared/': None, 'other/x.txt': 'x'})
	run_backup(job)
	point = os.path.join(disks.top, 'shared') if where == 'on the pool' else disks.at('d1', 'shared')
	fake_pool.lines.append((point, _line(point), 60, 600))
	fake_pool.write()
	disks.put('d2', {'other/x.txt.new': 'n'})
	if where == 'on a disk of it':
		disks.hide('d1', 'shared')
	refusal = _refused(point)
	try:
		v1 = run_backup(job)[1]
		assert _read(os.path.join(v1, 'shared', 'bob.txt')) == 'b' and rows(v1, 'delete') == [] and os.path.lexists(os.path.join(v1, 'other', 'x.txt.new'))
	finally:
		refusal.undo()
	assert _recorded(job)[1] == [], 'the mount is remembered as a disk of the job'
	fake_pool.lines = [line for line in fake_pool.lines if line[0] != point]
	fake_pool.write()
	disks.show('d1')
	for folder in (disks.at('d1'), disks.top):
		os.unlink(os.path.join(folder, 'shared', 'bob.txt'))
	disks.put('d1', {'shared/bob.txt': 'changed'})
	said = _told(monkeypatch)
	assert _read(os.path.join(run_backup(job)[2], 'shared', 'bob.txt')) == 'changed' and said == []


def test_a_mount_only_its_user_sees_is_told_by_the_mount_table_alone(tmp_path, monkeypatch):
	# fails on 0.56.6 (waited for as a pool, where one look at it happens to answer, as while it is mounted anew): the word of the table alone tells one that only its user can look into, with no look at the mount: one made with allow_other is an inner
	# mount as any other, and so is one of root's, or of the daemon's user, without it
	monitor = os.path.realpath(tmp_path / 'm')
	points = {}
	lines = ['22 1 8:1 / / rw - ext4 /dev/sda1 rw']
	for number, (name, options) in enumerate((('theirs', 'user_id=1234,group_id=1234'), ('open', 'user_id=1234,group_id=1234,default_permissions,allow_other'), ('mine', f'user_id={os.geteuid()},group_id=0'),
			('disk', None)), 30):
		points[name] = os.path.join(monitor, name)
		os.makedirs(points[name])
		lines.append(f'{number} 22 0:{number} / {points[name]} rw - ' + ('xfs /dev/sdb1 rw' if options is None else f'fuse.mergerfs x rw,{options}'))
	table = rv.parse_mount_table(('\n'.join(lines) + '\n').encode())
	assert rv.inner_mount_rels(table, monitor, pool=None) == {'open/', 'mine/', 'disk/'}
	assert rv.batch_inner_pools(table, monitor) == [points['mine'], points['open']]


@pytest.mark.parametrize('error', [errno.EACCES, errno.EIO], ids=errno.errorcode.get)
def test_a_mount_that_appears_and_cannot_be_looked_into_is_said_once_and_unwatched(tmp_path, fake_mount_table, theirs, monkeypatch, error):
	# fails on 0.56.6 (no line, and nothing unwatched, so each batch claims that the vault matches the whole tree): a mount comes that root may not look into (EACCES), or whose disk does not answer (EIO). One line says
	# so; its folder is unwatched, so a take looks at it again; at the next table nothing more. Once it can be looked into, its folder is watched and compared, as that of any mount that comes
	monitor = os.path.realpath(tmp_path / 'm')
	folder = os.path.join(monitor, 'ann')
	os.makedirs(folder)
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	if error == errno.EACCES:
		unmount = theirs(fake_mount_table, folder)
	else:
		refusal = _refused(folder, error)
		fake_mount_table.write(_mount_line(60, folder))
		unmount = refusal.undo
	try:
		assert watcher.follow() == 0 and watcher.queued() == [] and watcher.unwatched == {folder}
		assert [line for line, _ in watcher.lines] == [f'Inner mount {folder} cannot be looked into, so nothing on it is backed up; the vault keeps what it holds of that folder']
		assert watcher.follow() == 0 and len(watcher.lines) == 1
	finally:
		unmount()
	if error == errno.EIO:
		assert watcher.follow() == 1 and watcher.queued() == [('scan', folder)] and watcher.unwatched == set()


def test_a_mount_that_is_gone_or_hidden_when_looked_at_is_passed_over(tmp_path, fake_mount_table, monkeypatch):
	# fails with the line at each table and the folder unwatched, so that no batch claims that the vault matches the whole tree: the table names a mount point with nothing at it, as a mount that goes between the
	# table's read and the look leaves it (a container's), or one hidden below a later mount. No line, nothing unwatched, nothing queued, as on 0.56.6
	monitor = os.path.realpath(tmp_path / 'm')
	os.makedirs(monitor)
	watcher = _AnInnerPoolsWatcher(monitor, monkeypatch)
	fake_mount_table.write(_mount_line(60, os.path.join(monitor, 'gone')))
	for _ in range(2):
		assert watcher.follow() == 0 and watcher.queued() == [] and watcher.unwatched == set() and watcher.lines == []
