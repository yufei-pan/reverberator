'''
What a batch asks more often than it needs to: a question for each file whose answer lies in the path, or one of the mount table for a job that has nothing it could be about.
'''
import collections
import itertools
import os
import sys

import pytest

import reverberator as rv
from tests.harness import run_backup, seed_monitor, write_tree
from tests.test_inner_mounts import _real_table
from tests.test_io_errors import _Batches

pytestmark = pytest.mark.unit


def asked_by(monkeypatch, module, name, when = None) -> collections.Counter:
	'''
	How often each function of the program calls module.name from here on, by the function's name; with when, those calls alone whose arguments it takes. A comprehension counts for the function
	that holds it: before Python 3.12 a list, set or dictionary one is a frame of its own.
	'''
	real, asked = getattr(module, name, None), collections.Counter()
	def counted(*args, **kwargs):
		if when is None or when(*args, **kwargs):
			frame = sys._getframe(1)
			while frame.f_code.co_name in ('<listcomp>', '<setcomp>', '<dictcomp>'):
				frame = frame.f_back
			asked[frame.f_code.co_name] += 1
		return real(*args, **kwargs)
	monkeypatch.setattr(module, name, counted, raising=False)
	return asked


# ---- a file's path below the folder

def test_a_path_in_a_folder_is_cut_as_relpath_gives_it(tmp_path, monkeypatch):
	monkeypatch.chdir(tmp_path)
	names = ['a', '..a', '.a', 'a..', 'b c', '.', '..', '']
	folders = ['/m', '/m/', '/m//', '//m', '/m/.', '/m/./', '/m/x/..', '/m//n', '/', '//', 'm', 'm/', './m', '.', '..', '/m\n']
	paths = {start + '/'.join(rest) + end for start in ['', '/', *folders, *(folder + '/' for folder in folders)] for n in (1, 2, 3) for rest in itertools.product(names, repeat=n) for end in ('', '/', '//')} - {''}
	assert len(paths) > 5000 and [(path, folder) for folder in folders for path in paths if rv.rel_in(path, folder) != os.path.relpath(path, folder)] == []
	# and with no relpath() for a path that begins as the folder is written, a folder's entry and a folder written with a / at its end among them
	asked = asked_by(monkeypatch, os.path, 'relpath')
	assert [rv.rel_in(path, folder) for folder in ('/m', '/m/') for path in ('/m/a/b', '/m/d/')] == ['a/b', 'd'] * 2 and not asked


# the functions that take each entry's path below the folder
CUT = ('fit_to_rows', 'entries_all_drop_out', 'under_untracked_folder', 'folder_counts', 'do_reverb_backup', 'delete_left_out', 'pruned_entries', 'replay', 'replay_ops', 'applied_fixes', 'finish_copies', 'rel_of')


@pytest.mark.parametrize('on_pool', [False, True])
def test_a_batch_cuts_each_files_path_itself(job, fake_pool, tmp_path, monkeypatch, poll_fast, on_pool):
	# FAILS on 0.56.11: os.path.relpath(), which makes both paths absolute and splits them, once a file
	# replay_ops() is asked with the vault on a pool alone, and entries_all_drop_out() looks a link up in the version with the vault off one alone
	if on_pool:
		fake_pool.add(job.vault, [fake_pool.add_mount(str(tmp_path / 'mnt' / name)) for name in ('v1', 'v2')], fstype=None)
	def at(rel):
		return os.path.join(job.monitor, rel)
	files = [f'd/..f{n}' for n in range(20)]
	seed_monitor(job, {**dict.fromkeys(files, 'one'), 'same/': None, 'gone': 'gone', 'moved/old': 'old', 'before/in': 'in', 'rid/in': 'in'})
	os.symlink('gone', at('link'))
	run_backup(job)
	batches = _Batches(job)
	try:
		cut = asked_by(monkeypatch, rv, 'rel_in')
		# relpath() of anything but the monitored folder itself, for which rel_in() asks it
		asked = asked_by(monkeypatch, os.path, 'relpath', lambda path, start = os.curdir: path.rstrip('/') != start.rstrip('/'))
		# a batch that would leave the version as it is, up to its link: a file's and a folder's attributes as they were, an empty folder made again, and a move from a name that no version holds
		batches.batch((False, 'move', 'nothing', 'never'), (False, 'attrib', files[0]), (True, 'attrib', 'd'), (True, 'create', 'same'), (False, 'modify', 'link'))
		# and one that changes it in each way
		write_tree(job.monitor, {**dict.fromkeys(files[2:], 'changed'), 'new': 'new', 'made.tmp': 'made'})
		os.chmod(at(files[1]), 0o600)
		os.unlink(at('gone'))
		os.rename(at('made.tmp'), at('made'))
		os.rename(at('moved/old'), at('moved/new'))
		os.rename(at('before'), at('after'))
		os.symlink('new', at('another'))
		write_tree(at('folder'), {'in': 'in'})
		os.unlink(at('rid/in'))
		os.rmdir(at('rid'))
		batches.batch(*((False, 'modify', rel) for rel in files[2:]), (False, 'attrib', files[1]), (False, 'create', 'new'), (False, 'delete', 'gone'), (False, 'create', 'made.tmp'),
			(False, 'modify', 'made.tmp'), (False, 'move', 'made', 'made.tmp'), (False, 'move', 'moved/new', 'moved/old'), (True, 'move', 'after', 'before'), (False, 'create', 'another'), (True, 'create', 'folder'), (False, 'create', 'folder/in'),
			(False, 'delete', 'rid/in'), (True, 'delete', 'rid'))
	finally:
		batches.stop()
	assert {name: asked[name] for name in (*CUT, 'rel_in') if asked[name]} == {}
	assert [name for name in CUT if not cut[name] and (on_pool or name != 'replay_ops')] == []


# ---- the mount table

@pytest.fixture
def batches(job, monkeypatch, poll_fast):
	'''A job that has backed up once, off a pool, with table for its mount table: a share at d/nas and the FUSE mount of another user's at d/x, both beside the folder.'''
	seed_monitor(job, {'k': 'k', 'd/f': 'f'})
	run_backup(job)
	table = _real_table() + [(str(place), mount) for place, mount in ((job.root + '/nas', (b'90', b'0:90', b'/', b'nas:/x', b'nfs4')), (job.root + '/x', (b'91', b'0:91', b'/', b'x', b'fuse.sshfs', b'1234567', b'private')))]
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(table))
	made = _Batches(job)
	made.table = table
	yield made
	made.stop()


def test_a_job_asks_once_a_mount_table_which_mounts_are_shares(job, batches, monkeypatch, capsys):
	# FAILS on 0.56.11: at each batch
	asked = asked_by(monkeypatch, rv, 'shares_in')
	def changed(text):
		write_tree(job.monitor, {'k': text})
		batches.batch((False, 'modify', 'k'))
		return asked['backuper']
	assert [changed('1'), changed('2')] == [0, 0]
	# another table, with a share in the folder, is asked, and told of once
	batches.table.append((os.path.join(job.monitor, 'd'), (b'92', b'0:92', b'/', b'nas:/d', b'cifs')))
	capsys.readouterr()
	assert [changed('3'), changed('4')] == [1, 1]
	assert capsys.readouterr().out.count(f'On a network share: {os.path.join(job.monitor, "d")}.') == 1


def test_off_a_pool_no_batch_looks_for_mounts_below_the_disks_of_one(job, batches, monkeypatch):
	# FAILS on 0.56.11: each mount of the table, four times a batch
	asked = asked_by(monkeypatch, rv, 'private_mount')
	write_tree(job.monitor, {'k': 'changed'})
	batches.batch((False, 'modify', 'k'))
	assert asked['mounted'] == 0 and asked['inner_mount_rels'] > 0


def test_a_guard_of_several_pools_goes_through_the_mount_table_once_for_the_mounts_below_their_disks(fake_pool, tmp_path, monkeypatch):
	# not once for each pool, as each mount of the table is asked whose it is
	paths = [str(tmp_path / name) for name in ('p', 'q', 'r')]
	for path in paths:
		fake_pool.add(path, [fake_pool.add_mount(os.path.join(path + '-disks', name)) for name in ('a', 'b')], fstype=None)
	asked = asked_by(monkeypatch, rv, 'private_mount')
	guard = rv.PoolGuard(paths, mounts=set())
	assert len(guard.held) == 3 and asked['mounted'] == len(rv.read_mount_table())


def test_the_monitored_path_is_resolved_once_however_many_mounts_below_a_pools_disks_are_shown(tmp_path, monkeypatch):
	# once for the pool and once for the folder, whatever the number of places
	monitor = str(tmp_path / 'pool')
	pool = rv.PoolState(monitor, (('/d/1', '1'), ('/d/2', '2')), None, '3')
	asked = asked_by(monkeypatch, rv, 'real_path')
	shown = rv.as_shown([f'/d/{1 + n % 2}/s{n}/' for n in range(6)], monitor, [(monitor, pool)])
	assert list(shown.values()) == [f's{n}/' for n in range(6)] and asked['as_shown'] == 2


@pytest.mark.parametrize('function', ['as_shown', 'carried_along', 'paused_inner_mounts'])
def test_a_job_with_no_inner_mount_to_remember_resolves_no_path_for_one(job, fake_pool, tmp_path, monkeypatch, poll_fast, function):
	# FAILS on 0.56.11: the monitored path, a look for each folder above it. The folder is on a pool, as there is a pool to ask about too
	fake_pool.add(job.monitor, [fake_pool.add_mount(str(tmp_path / 'mnt' / name)) for name in ('m1', 'm2')], fstype=None)
	seed_monitor(job, {'k': 'k'})
	run_backup(job)
	batches = _Batches(job)
	try:
		asked, called = asked_by(monkeypatch, rv, 'real_path'), asked_by(monkeypatch, rv, function)
		# pools_to_ask() asks whose the pools are where it is given any
		given = asked_by(monkeypatch, rv, 'pools_to_ask', lambda pools, mount_table: pools)
		write_tree(job.monitor, {'k': 'changed'})
		batches.batch((False, 'modify', 'k'))
	finally:
		batches.stop()
	assert asked[function] == 0 and given[function] == 0 and sum(called.values()) > 0


def test_a_look_at_a_pool_seeks_no_disk_of_it_on_a_pool_that_lies_elsewhere(fake_pool, tmp_path, monkeypatch):
	# FAILS on 0.56.11: for each disk of the pool a pass over the mount table, at each look of a job whose folder and vault are on two pools
	for name in ('p', 'q'):
		fake_pool.add(str(tmp_path / name), [f'{name}{n}' for n in range(3)])
	asked = asked_by(monkeypatch, rv, 'mount_holding')
	# nor whose the mounts are that are no pools
	whole = asked_by(monkeypatch, rv, 'other_users_mounts', lambda table = None: table is None or any(mount[4] != rv.MERGERFS_FSTYPE for mount in dict(table).values()))
	assert rv.pool_problem(str(tmp_path / 'p')) is None and asked['with_pools_below'] == 0 and whole['with_pools_below'] == 0
	# one that a disk lies on is found as before, by its mount point's whole name
	inner = os.path.realpath(tmp_path / 'q')
	table, disks = rv.read_mount_table(), [os.path.join(inner, 'part'), inner + '2']
	below = rv.with_pools_below([rv.PoolState(str(tmp_path / 'outer'), tuple((at, '7') for at in disks), None, '9')], table)
	assert [pool.pool for pool in below] == [str(tmp_path / 'outer'), inner]


def test_a_guard_asks_of_the_mounts_that_a_user_serves_alone_whose_they_are(fake_pool, tmp_path, monkeypatch):
	# FAILS on 0.56.11: of each mount of the table
	fake_pool.add(str(tmp_path / 'p'), [f'p{n}' for n in range(5)])
	asked = asked_by(monkeypatch, rv, 'other_users_mounts')
	assert rv.PoolGuard([str(tmp_path / 'p')], mounts=set()).tell is not None
	assert asked['<lambda>'] <= 1 < len(rv.read_mount_table())
