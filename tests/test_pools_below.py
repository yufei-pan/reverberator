'''
A mergerfs pool that has another mergerfs pool as one of its branches: a disk of the inner one that /etc/fstab names and that is not mounted is waited for, as one of the outer pool's own is.
'''
import errno
import os
import shutil
import time

import pytest

import reverberator as rv
from tests.harness import committed_versions, run_backup, seed_monitor, wait_until, write_fstab, write_rule, write_tree
from tests.test_inner_disks_out import _another_user_serves, _files, _fuse_of_another_users, _told
from tests.test_inotify import _ready_watch, _unwatched, _watcher_lines
from tests.test_io_errors import _Batches, _read
from tests.test_pool_watch import LINE, Pool
from tests.test_restore import destination, restore


class Nested:
	'''
	The folder top on a pool of o1 and of an inner pool of i1 and i2; with middle a pool of m1 and of that one lies between. folders: the inner one's branches are folders of mounted disks, with no marker of mergerfs's.
	What put() writes is on i2 alone, and in each view.
	'''
	def __init__(self, fake_pool, tmp_path, top, folders=False, middle=False):
		self.fake, self.held, self.away = fake_pool, {}, str(tmp_path / 'away')
		mounted = lambda name: fake_pool.add_mount(str(tmp_path / 'mnt' / name))
		self.points = [mounted('i1'), mounted('i2')]
		self.disks = [os.path.join(point, 'media') if folders else point for point in self.points]
		inner = self.inner = os.path.realpath(tmp_path / 'inner')
		fake_pool.add(inner, self.disks, fstype=None)
		self.views = [inner, os.path.realpath(top)]
		if middle:
			self.views.append(os.path.realpath(tmp_path / 'middle'))
			fake_pool.add(self.views[-1], [inner, mounted('m1')], fstype=None)
		fake_pool.add(self.views[1], [self.views[-1] if middle else inner, mounted('o1')], fstype=None)

	def put(self, tree):
		write_tree(self.disks[1], tree)
		self.held = dict(tree)
		for view in self.views:
			for rel in tree:
				os.makedirs(os.path.dirname(os.path.join(view, rel)), exist_ok=True)
				os.link(os.path.join(self.disks[1], rel), os.path.join(view, rel))

	def out(self):
		'''i2 is unmounted: its bare folder is empty, and no view shows what it holds.'''
		self.fake.drop(self.points[1])
		os.rename(self.points[1], self.away)
		os.mkdir(self.points[1])
		for view in self.views:
			for name in {rel.split('/')[0] for rel in self.held}:
				shutil.rmtree(os.path.join(view, name))

	def back(self):
		os.rmdir(self.points[1])
		os.rename(self.away, self.points[1])
		self.fake.mount(self.points[1])
		self.put(self.held)


@pytest.mark.unit
@pytest.mark.parametrize('then', ['mounted again', 'taken out of fstab'])
@pytest.mark.parametrize('middle', [False, True], ids=['one level', 'two levels'])
@pytest.mark.parametrize('folders', [False, True], ids=['mount points', 'folders with no marker'])
def test_a_disk_of_an_inner_pool_that_fstab_names_is_waited_for(job, fake_pool, tmp_path, poll_fast, folders, middle, then):
	# FAILS on 0.56.10: the comparison of the whole tree recorded what i2 held as deleted, with no line. Taken out for good, its line of fstab taken out ends the wait, with no pool mounted again
	pools = Nested(fake_pool, tmp_path, job.monitor, folders, middle)
	pools.put({'d/f': 'of i2 alone'})
	seed_monitor(job, {'k': 'k'})
	write_fstab(*pools.points)
	batches = _Batches(job)
	try:
		pools.out()
		before = committed_versions(job)
		write_tree(job.monitor, {'k': 'changed'})
		batches.control.committed.clear()
		with batches.lock:
			batches.queue.append(rv.ChangeEvent(time.monotonic(), False, 'full_scan', None, None))
		batches.flag.set()
		wait_until(lambda: batches.control.committed.is_set() or batches.control._waits, timeout=20)
		assert [what for _, _, what, _ in batches.control._waits] == [f'disk {pools.points[1]} of pool {pools.views[1]} is not mounted ({rv.FSTAB_PATH} names it)'] and committed_versions(job) == before
		if then == 'mounted again':
			pools.back()
		else:
			write_fstab(pools.points[0])
		wait_until(batches.control.committed.is_set, timeout=20, message='it does not go on')
		newest = committed_versions(job)[-1]
		assert _read(newest, 'k') == 'changed' and os.path.exists(os.path.join(newest, 'd/f')) == (then == 'mounted again')
	finally:
		batches.stop()


@pytest.mark.unit
@pytest.mark.parametrize('over', ['folders of mounted disks', 'folders of the root disk', 'folders of one disk', 'disks that fstab names above the pools too'])
def test_an_inner_pool_whose_disks_are_there_is_not_waited_for(job, fake_pool, tmp_path, poll_fast, over):
	# pin: nobody has to set mergerfs's marker in an inner pool's folders, and no folder that fstab does not name is taken for a disk
	inner, tops = str(tmp_path / 'inner'), [str(tmp_path / 'mnt' / name) for name in ('e1', 'e2')]
	for point in {'folders of the root disk': [], 'folders of one disk': [str(tmp_path / 'mnt')]}.get(over, tops):
		fake_pool.add_mount(point)
	fake_pool.add(inner, tops if over.startswith('disks') else [f'{top}/media' for top in tops], fstype=None)
	outer = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	fake_pool.add(job.monitor, [outer, inner], fstype=None)
	write_fstab('/', '/mnt/elsewhere', *([*tops, outer, inner] if over.startswith('disks') else []))
	seed_monitor(job, {'a': 'a'})
	batches = _Batches(job)
	try:
		for text in ('1', '2'):
			write_tree(job.monitor, {'a': text})
			batches.batch((False, 'modify', 'a'))
			assert _read(committed_versions(job)[-1], 'a') == text and rv.pool_problem(job.monitor) is None
	finally:
		batches.stop()


@pytest.mark.unit
def test_a_vault_over_an_inner_pool_waits_for_its_disk_and_a_restore_warns(job, fake_pool, tmp_path, capsys):
	# FAILS on 0.56.10: the backup went on without what i2 held of the vault, and a restore ended with exit 0, a file short
	pools = Nested(fake_pool, tmp_path, job.vault)
	seed_monitor(job, {'k': 'k', 'of i2': 'x'})
	run_backup(job)
	write_fstab(*pools.points)
	write_rule(job)
	assert rv.vault_disk_problem(job.job_vault, vault=True) is None
	fake_pool.drop(pools.points[1])
	os.unlink(os.path.join(committed_versions(job)[-1], 'of i2'))
	said = f'disk {pools.points[1]} of pool {pools.views[1]} is not mounted ({rv.FSTAB_PATH} names it)'
	assert rv.vault_disk_problem(job.job_vault, vault=True) == said
	code, _, err = restore(tmp_path, capsys, job.monitor, destination(tmp_path), '--version', '0')
	assert code == 1 and said in err


@pytest.mark.inotify
def test_a_start_asks_the_disks_of_an_inner_pool_for_folders_that_the_pool_did_not_show(job, fake_pool, monkeypatch, poll_fast, tmp_path):
	# FAILS on 0.56.10: the inner pool's disks were not asked, so changes in x/deep raised no event, with no line
	inner = str(tmp_path / 'inner')
	pool = Pool(fake_pool, inner, monkeypatch, 'i1', 'i2')
	fake_pool.add(job.monitor, [inner, fake_pool.add_mount(str(tmp_path / 'mnt' / 'o1'))], fstype=None)
	pool.put('i1', {'x/deep/f': 'f'})
	pool.put('i2', {'x/g': 'g'})
	shutil.copytree(inner, job.monitor, dirs_exist_ok=True)
	pool.failing[pool.at('i1', 'x')] = errno.EIO, False, False
	lines, unwatched = _watcher_lines(monkeypatch), _unwatched(monkeypatch)
	with _ready_watch(job):
		assert unwatched()
	assert [line for line, _ in lines if line.startswith(LINE)] == [f'{LINE}{job.monitor}/x: [Errno 5] Input/output error: {pool.at("i1", "x")!r}; looked at again at each backup']


@pytest.mark.unit
def test_disks_of_an_inner_pool_mounted_by_hand_below_a_point_that_fstab_names_hold_no_job(job, fake_pool, tmp_path, poll_fast):
	# FAILS where the point above them, which is not mounted (noauto, or an old line), counts as a missing disk of the pool: every disk is mounted, and the job waits for good
	named = tmp_path / 'mnt' / 'disks'
	disks = [fake_pool.add_mount(str(named / name)) for name in ('i1', 'i2')]
	inner, o1 = str(tmp_path / 'inner'), fake_pool.add_mount(str(tmp_path / 'mnt' / 'o1'))
	fake_pool.add(inner, disks, fstype=None)
	fake_pool.add(job.monitor, [inner, o1], fstype=None)
	write_fstab(str(named))
	seed_monitor(job, {'a': 'a'})
	assert rv.pool_problem(job.monitor) is None
	# the daemon's start goes through: it waits for no disk
	_Batches(job).stop()
	assert committed_versions(job)
	# the outer pool's own rule stays: a point on a branch of its that is not mounted is waited for, also with a disk mounted by hand below it
	at = os.path.join(o1, 'data')
	fake_pool.add_mount(os.path.join(at, 'sub'))
	write_fstab(at)
	assert f'disk {at} of pool' in rv.pool_problem(os.path.join(job.monitor, 'data', 'sub'))


@pytest.mark.unit
def test_the_pools_below_are_found_with_no_look_at_the_disks_paths(fake_pool, tmp_path, monkeypatch):
	# FAILS where each disk's path, which is resolved already, is resolved again, an lstat a name of it, at every look of a machine with a second pool
	fake_pool.add(str(tmp_path / 'p'), ['d1', 'd2'])
	fake_pool.add(str(tmp_path / 'q'), ['d3'])
	table = rv.read_mount_table()
	states = [rv.watched_pool(str(tmp_path / 'p'), table, None)]
	looks, lstat = [], os.lstat
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: looks.append(path) or lstat(path, *args, **kwargs))
	assert rv.with_pools_below(states, table) == states and looks == []


@pytest.mark.unit
def test_a_branch_below_a_mount_that_stands_over_an_inner_pool_is_on_no_pool(fake_pool, tmp_path):
	# FAILS where a mount point counts as a pool's by any of the mounts made there: what is on top is no pool, and the look at the outer one ends with an error of its own
	inner = os.path.realpath(tmp_path / 'inner')
	i1, = fake_pool.add(inner, ['i1'], fstype=None)
	at = os.path.join(inner, 'part')
	table = rv.current_mount_table()
	state = rv.PoolState(str(tmp_path / 'outer'), ((at, '7'),), None, '9')
	assert [pool.ids[-1][0] for pool in rv.with_pools_below([state], table)] == [at, i1]
	fake_pool.add_mount(inner)
	assert rv.with_pools_below([state], rv.current_mount_table()) == [state]


@pytest.mark.unit
def test_below_a_pool_that_another_user_serves_no_disk_of_another_pool_is_waited_for(job, fake_pool, tmp_path):
	# FAILS where a folder that such a pool lists is looked up on the disks of the pool that it lies on: which disks such a pool has is the word of the user who serves it
	pool = Nested(fake_pool, tmp_path, job.monitor)
	pool.put({'d/f': 'of i2 alone'})
	write_fstab(pool.points[1])
	pool.out()
	assert f'disk {pool.points[1]} of pool' in rv.pool_problem(job.monitor)
	_another_user_serves(fake_pool, pool.views[1])
	assert rv.pool_problem(job.monitor) is None


@pytest.mark.unit
@pytest.mark.parametrize('how', ['a scan of the folder', 'a whole comparison'])
def test_what_is_removed_in_a_mount_over_a_folder_of_an_inner_pool_leaves_the_new_versions(job, tmp_path, fake_pool, monkeypatch, poll_fast, how):
	# FAILS where a name counts by the mount that holds the folder in the outer pool alone: the mount lies over the inner pool's folder, at the inner pool's own path, and a disk of that one still holds the name under it
	pools = Nested(fake_pool, tmp_path, job.monitor)
	pools.put({'cloud/f': 'old', 'cloud/k': 'k'})
	_fuse_of_another_users(fake_pool, os.path.join(pools.inner, 'cloud'), ',allow_other', 'rclone')
	batches, said = _Batches(job), _told(monkeypatch)
	try:
		for view in pools.views:
			os.unlink(os.path.join(view, 'cloud/f'))
		batches.batch((True, 'scan', 'cloud') if how == 'a scan of the folder' else (False, 'full_scan', None))
	finally:
		batches.stop()
	assert _files(committed_versions(job)[-1]) == {'cloud/k': 'k'} and said == []
