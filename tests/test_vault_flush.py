'''
Round 9, Task 4: mergerfs does not implement fsyncdir, so a folder fsync through the pool reaches no disk. A vault folder
is fsynced on each branch of its pool that holds it, for the change list's placement, the pruning secret, and after
current_version moves.
'''
import errno
import os
import shutil
import subprocess
import sys
import threading
from collections import OrderedDict
import pytest
import TSVZ
import reverberator as rv
from tests.conftest import REAL_SYNC_VAULT_FILESYSTEMS
from tests.errseq import open_folders
from tests.harness import committed_versions, event_entry, seed_monitor, vault_unit
from tests.test_vault_scan import (cut_off_at_the_swap, keep_modified, link_number, private_folders, restart_and_scan, run_backup,
	three_versions, vault_names)

pytestmark = pytest.mark.unit


def recording_fsync(monkeypatch, failing=()):
	'''
	rv.fsync_path replaced by a recorder of (path, folder), raising EIO for the paths in failing and FileNotFoundError for
	a folder that is not there: the list.
	'''
	calls = []
	def fsync(path, folder=False):
		if not os.path.isdir(path):
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		calls.append((path, folder))
		if path in failing:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(rv, 'fsync_path', fsync)
	return calls


def pool_with_job(tmp_path, fake_pool, holding):
	'''A pool at tmp_path/pool over branches a, b and c, with job/ made on the branches in holding: the job's path, the branches.'''
	pool = str(tmp_path / 'pool')
	os.makedirs(pool)
	branches = fake_pool.add(pool, ['a', 'b', 'c'])
	for name, branch in zip('abc', branches):
		if name in holding:
			os.makedirs(os.path.join(branch, 'job'))
	os.makedirs(os.path.join(pool, 'job'), exist_ok=True)
	return os.path.join(pool, 'job'), branches


def test_a_folder_on_a_pool_is_flushed_on_each_branch_holding_it(tmp_path, fake_pool, monkeypatch):
	job_path, (a, b, c) = pool_with_job(tmp_path, fake_pool, ['a', 'c'])
	calls = recording_fsync(monkeypatch)
	rv.fsync_vault_folder(job_path)
	assert calls == [(os.path.join(a, 'job'), True), (os.path.join(c, 'job'), True)]


def test_a_folder_off_any_pool_is_flushed_itself(tmp_path, monkeypatch):
	path = str(tmp_path / 'job')
	os.makedirs(path)
	calls = recording_fsync(monkeypatch)
	rv.fsync_vault_folder(path)
	assert calls == [(path, True)]


def test_an_error_on_one_branch_still_flushes_the_others(tmp_path, fake_pool, monkeypatch):
	job_path, (a, b, c) = pool_with_job(tmp_path, fake_pool, ['a', 'c'])
	calls = recording_fsync(monkeypatch, failing=[os.path.join(a, 'job')])
	with pytest.raises(OSError) as failure:
		rv.fsync_vault_folder(job_path)
	assert failure.value.errno == errno.EIO
	assert calls == [(os.path.join(a, 'job'), True), (os.path.join(c, 'job'), True)]


def disk_named(path):
	'''The disk an alert names for path: the mount point holding it in the mount table the test has.'''
	return rv.disk_name(rv.read_mount_table(), path)


def test_the_vault_sync_on_a_pool_syncs_each_filesystem_holding_it_once(tmp_path, fake_pool, errseq):
	job_path, (a, b, c) = pool_with_job(tmp_path, fake_pool, ['a', 'c'])
	# the fake pool's branches are folders of one filesystem: one handle, at the job's folder on the first branch, and one sync
	with vault_unit(job_path):
		assert REAL_SYNC_VAULT_FILESYSTEMS(job_path, 'job') == {}
	assert errseq.synced() == [(os.path.join(a, 'job'), 0)]


def test_the_vault_sync_on_a_pool_names_the_disk_of_a_failed_sync(tmp_path, fake_pool, errseq, capsys):
	job_path, (a, b, c) = pool_with_job(tmp_path, fake_pool, ['a', 'c'])
	with vault_unit(job_path):
		errseq.fail(job_path)
		results = REAL_SYNC_VAULT_FILESYSTEMS(job_path, 'job')
	assert list(results) == [a] and results[a].errno == errno.EIO
	assert f'VAULT WRITE ERROR: disk {a} failed a sync (' in capsys.readouterr().out


def pool_over_one_filesystem(tmp_path, fake_pool, monkeypatch, holding):
	'''
	A pool at tmp_path/pool whose two branches are the folders x and y of one filesystem (disk, a mount of the fake table), with
	job/ made on the branches in holding: the job's path, the filesystem's mount point, the folders x/job and y/job. The pool's own
	check, which a sync asks first (VaultUnit.holding(), through pool_look()), finds no disk mounted at x or y (pool_state()), so it
	answers as for a whole pool here, with x and y as the list its look read: these tests are of the handles below it.
	'''
	pool = str(tmp_path / 'pool')
	os.makedirs(pool)
	disk, = fake_pool.add(pool, ['d'])
	branches = [os.path.join(disk, 'x'), os.path.join(disk, 'y')]
	for name, branch in zip('xy', branches):
		os.makedirs(os.path.join(branch, 'job') if name in holding else branch)
	monkeypatch.setattr(rv, 'read_pool_branches', lambda mount_point: branches)
	whole = rv.PoolState(os.path.realpath(pool), tuple((branch, 1) for branch in branches), None, None)
	monkeypatch.setattr(rv, 'pool_look', lambda path, since=None, mount_table=None, fstab=None, record=None: (whole, None))
	os.makedirs(os.path.join(pool, 'job'), exist_ok=True)
	return os.path.join(pool, 'job'), disk, [os.path.join(branch, 'job') for branch in branches]


def test_two_branch_folders_on_one_filesystem_are_one_disk(tmp_path, fake_pool, monkeypatch, errseq):
	job_path, disk, (x, y) = pool_over_one_filesystem(tmp_path, fake_pool, monkeypatch, 'xy')
	assert rv.vault_disks(job_path) == (True, [(disk, x), (disk, y)])
	with vault_unit(job_path):
		assert REAL_SYNC_VAULT_FILESYSTEMS(job_path, 'job') == {} and len(errseq.synced()) == 1
	# the folders are still each flushed
	flushed = recording_fsync(monkeypatch)
	rv.fsync_vault_folder(job_path)
	assert flushed == [(x, True), (y, True)]


@pytest.mark.parametrize('holding', ['x', 'y', 'xy'])
def test_an_error_met_through_either_branch_folder_is_its_filesystems_result(tmp_path, fake_pool, monkeypatch, errseq, holding):
	job_path, disk, folders = pool_over_one_filesystem(tmp_path, fake_pool, monkeypatch, holding)
	# the kernel reports a filesystem's error once, to the one handle of it
	with vault_unit(job_path):
		errseq.fail(job_path)
		results = REAL_SYNC_VAULT_FILESYSTEMS(job_path, 'job')
	assert list(results) == [disk] and results[disk].errno == errno.EIO and len(errseq.synced()) == 1


def test_the_vault_sync_off_any_pool_reaches_the_vault_itself(tmp_path, errseq):
	path = str(tmp_path / 'job')
	os.makedirs(path)
	with vault_unit(path):
		assert REAL_SYNC_VAULT_FILESYSTEMS(path, 'job') == {}
	assert errseq.synced() == [(path, 0)]


def test_the_vault_sync_off_any_pool_gives_a_write_error_as_the_disks_result(tmp_path, errseq):
	path = str(tmp_path / 'job')
	os.makedirs(path)
	with vault_unit(path):
		errseq.fail(path)
		results = REAL_SYNC_VAULT_FILESYSTEMS(path, 'job')
	assert list(results) == [disk_named(path)] and results[disk_named(path)].errno == errno.EIO


def test_the_vault_sync_off_any_pool_raises_for_a_vault_that_is_gone(tmp_path, errseq):
	# its disk may be gone too, and that says nothing of a write error
	gone = str(tmp_path / 'gone')
	with vault_unit(gone):
		with pytest.raises(FileNotFoundError):
			REAL_SYNC_VAULT_FILESYSTEMS(gone, 'job')
	path = str(tmp_path / 'job')
	os.makedirs(path)
	with vault_unit(path):
		shutil.rmtree(path)
		with pytest.raises(FileNotFoundError):
			REAL_SYNC_VAULT_FILESYSTEMS(path, 'job')
	assert errseq.synced() == []


def test_the_vault_sync_raises_when_the_branch_list_cannot_be_read(tmp_path, fake_pool, monkeypatch, errseq):
	job_path, _ = pool_with_job(tmp_path, fake_pool, ['a', 'c'])
	with vault_unit(job_path):
		# the pool's own check, which the sync asks first, reads it: PoolNotReady with its text (round 0.55.7, spec 3.2). The sync reads
		# no list of its own, so there is no other read to fail (before the fix round of Task 10, an OSError from that one)
		def unreadable(mount_point):
			raise OSError(errno.ENODATA, os.strerror(errno.ENODATA))
		monkeypatch.setattr(rv, 'read_pool_branches', unreadable)
		with pytest.raises(rv.PoolNotReady) as failure:
			REAL_SYNC_VAULT_FILESYSTEMS(job_path, 'job')
		assert failure.value.reason == f'the disks of pool {os.path.realpath(os.path.dirname(job_path))} cannot be listed: {os.strerror(errno.ENODATA)}'
	assert errseq.synced() == []


def test_the_vault_sync_on_a_pool_reads_the_branch_list_once(tmp_path, fake_pool, monkeypatch, errseq):
	# fails on 2b9d00b (two reads): the pool's check and the sync work over one list, so a disk taken out of the pool's list between
	# two reads cannot be judged whole by the one and passed over by the other
	job_path, (a, b, c) = pool_with_job(tmp_path, fake_pool, ['a', 'c'])
	real, reads = rv.read_pool_branches, []
	monkeypatch.setattr(rv, 'read_pool_branches', lambda mount_point: reads.append(mount_point) or real(mount_point))
	with vault_unit(job_path):
		reads.clear()
		assert REAL_SYNC_VAULT_FILESYSTEMS(job_path, 'job') == {}
	assert reads == [os.path.realpath(os.path.dirname(job_path))]
	assert errseq.synced() == [(os.path.join(a, 'job'), 0)]


def test_a_vault_swapped_at_its_path_since_the_unit_opened_fails_the_sync(tmp_path, errseq, other_filesystem):
	# off a pool, a disk mounted again at the vault's mount point holds what its fd never saw: the job vault moved to another filesystem here
	path = str(tmp_path / 'job')
	os.makedirs(path)
	with vault_unit(path):
		os.rename(path, str(tmp_path / 'old'))
		os.symlink(other_filesystem, path)
		with pytest.raises(OSError, match='is not on a filesystem this step opened'):
			REAL_SYNC_VAULT_FILESYSTEMS(path, 'job')
	assert errseq.synced() == []


def test_a_sync_with_no_unit_open_is_a_bug(tmp_path, errseq):
	path = str(tmp_path / 'job')
	os.makedirs(path)
	with pytest.raises(RuntimeError, match=f'no unit of vault work is open for {path}'):
		REAL_SYNC_VAULT_FILESYSTEMS(path, 'job')
	# nor on another thread than the one that opened it
	with vault_unit(path):
		failed = []
		thread = threading.Thread(target=lambda: failed.append(pytest.raises(RuntimeError, REAL_SYNC_VAULT_FILESYSTEMS, path, 'job')))
		thread.start()
		thread.join()
		assert failed
	assert errseq.synced() == []


def test_a_unit_inside_one_of_the_same_vault_uses_its_handles_and_closes_nothing(tmp_path, errseq):
	path = str(tmp_path / 'job')
	os.makedirs(path)
	with vault_unit(os.path.join(str(tmp_path), '.', 'job')):
		opened = [event for event in errseq.events if event[0] == 'open']
		with vault_unit(path):
			assert [event for event in errseq.events if event[0] == 'open'] == opened
		errseq.fail(path)
		# the outer unit's handle, opened before the error, still open and still hearing it
		assert list(REAL_SYNC_VAULT_FILESYSTEMS(path, 'job').values())[0].errno == errno.EIO
	assert [event[0] for event in errseq.events].count('close') == 1 and open_folders(path) == []


def pooled_job_vault(job, fake_pool):
	'''job's vault on a fake pool of branches a and b, each holding the job vault.'''
	for branch in fake_pool.add(job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)


@pytest.mark.parametrize('pooled', [True, False], ids=['pool', 'off_pool'])
def test_the_commit_flushes_the_job_vault_after_the_swap_on_a_pool(job, fake_pool, monkeypatch, pooled):
	# off a pool there is one disk, which keeps its own order: no flush after the commit point
	if pooled:
		pooled_job_vault(job, fake_pool)
	seed_monitor(job, {'a.txt': 'a'})
	steps = []
	def recording(owner, name):
		real = getattr(owner, name)
		def wrapper(*args, **kwargs):
			steps.append((name, args))
			return real(*args, **kwargs)
		monkeypatch.setattr(owner, name, wrapper)
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	manifest.close()
	assert committed
	seed_monitor(job, {'b.txt': 'b'})
	for name in ('prepare_change_list', 'swap_current_version', 'fsync_vault_folder', 'place_change_list'):
		recording(rv, name)
	recording(rv.VaultManifest, 'commit')
	_, manifest, committed = rv.do_backup(OrderedDict([event_entry(job, 'b.txt', 'create')]), job_name=job.job_name,
		monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True,
		keep_n_versions=0, backup_size_limit='0')
	manifest.close()
	assert committed
	names = [name for name, _ in steps]
	start = names.index('prepare_change_list')
	if pooled:
		assert names[start:start + 5] == ['prepare_change_list', 'commit', 'swap_current_version', 'fsync_vault_folder', 'place_change_list']
		assert steps[start + 3][1] == (job.job_vault,)
	else:
		assert names[start:] == ['prepare_change_list', 'commit', 'swap_current_version', 'place_change_list']


def test_the_change_list_and_the_salt_are_flushed_through_the_helper(tmp_path, monkeypatch):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	flushed = []
	monkeypatch.setattr(rv, 'fsync_vault_folder', lambda path, **kwargs: flushed.append(path))
	content = os.path.join(job_vault, 'V0--x.nsv')
	rv.place_change_list(content, rv.prepare_change_list(content, []))
	assert flushed == [job_vault]
	assert rv.vault_prune_salt(job_vault, 'job') is not None
	assert flushed == [job_vault, job_vault]


def test_a_failed_flush_after_the_swap_fails_the_attempt_and_the_next_scan_finishes_it(tmp_path, fake_pool, monkeypatch, capsys):
	# on a pool, the list would be placed ahead of a link that is not on its disk: it stays in its private folder instead
	job = three_versions(tmp_path)
	pooled_job_vault(job, fake_pool)
	state = []
	real_swap, real_flush = rv.swap_current_version, rv.fsync_vault_folder
	def swapping(job_vault, text):
		real_swap(job_vault, text)
		state.append(text)
	def flushing(path):
		if state:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_flush(path)
	monkeypatch.setattr(rv, 'swap_current_version', swapping)
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushing)
	with pytest.raises(rv.JobFailure, match=f'cannot sync {job.job_vault} to disk after moving current_version: .*Input/output error') as failure:
		run_backup(job, keep_modified(job, 'unflushed'))
	assert failure.value.permanent is False
	monkeypatch.undo()
	attempt = os.path.join(job.job_vault, state[0])
	assert link_number(job) == 3 and os.path.isdir(attempt) and len(private_folders(job)) == 1
	assert [kept.number for kept in rv.list_versions(job.job_vault)] == [0, 1, 2]
	# the manifest committed, so the scan finishes the commit
	removed, scanned = restart_and_scan(job)
	assert attempt not in removed and scanned == [0, 1, 2, 3] and link_number(job) == 3 and private_folders(job) == []


@pytest.mark.on_054
def test_the_undo_of_a_cut_off_commit_is_flushed_before_anything_is_removed(tmp_path, monkeypatch):
	# the undo is the 0.54 rule, for a vault's scan before its conversion
	job = three_versions(tmp_path)
	attempt = cut_off_at_the_swap(job)
	events = []
	real_flush = rv.fsync_vault_folder
	def flushing(path):
		events.append(('flush', link_number(job)))
		return real_flush(path)
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushing)
	for name in ('remove_unfinished_change_lists', 'remove_orphan'):
		real = getattr(rv, name)
		monkeypatch.setattr(rv, name, lambda *args, _real=real, _name=name: events.append((_name,)) or _real(*args))
	removed, scanned = restart_and_scan(job)
	assert removed == [attempt] and scanned == [0, 1, 2]
	assert events[0] == ('flush', 2) and events[1:] == [('remove_unfinished_change_lists',), ('remove_orphan',)]


@pytest.mark.on_054
def test_an_undo_that_cannot_be_flushed_fails_the_scan_and_removes_nothing(tmp_path, monkeypatch):
	job = three_versions(tmp_path)
	attempt = cut_off_at_the_swap(job)
	def flushing(path):
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushing)
	removed, scanned = restart_and_scan(job)
	assert removed == [] and isinstance(scanned, rv.VaultScanError) and 'cannot undo the records' in str(scanned)
	assert os.path.isdir(attempt) and len(private_folders(job)) == 1
	monkeypatch.undo()
	removed, scanned = restart_and_scan(job)
	assert removed == [attempt] and scanned == [0, 1, 2] and link_number(job) == 2 and private_folders(job) == []


# --- the manifest's rollback journal is kept, and its first appearance flushed ---

def journal_of(job_vault):
	return os.path.join(job_vault, rv.MANIFEST_FILE_NAME + '-journal')


def test_the_manifest_has_its_journal_and_flushes_the_vault_at_every_open(tmp_path, monkeypatch):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	flushed = []
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushed.append)
	manifest = rv.VaultManifest(job_vault)
	try:
		assert manifest.conn.execute('PRAGMA journal_mode').fetchone()[0] == 'truncate'
		assert os.path.exists(journal_of(job_vault)) and flushed == [job_vault]
		manifest.begin()
		manifest.add('a.txt')
		manifest.commit(os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800'))
		assert os.path.exists(journal_of(job_vault)) and flushed == [job_vault]
	finally:
		manifest.close()
	# once per open, with the journal there
	rv.VaultManifest(job_vault).close()
	assert flushed == [job_vault, job_vault]
	# one a daemon before this left none between transactions, or a rollback took, is made again, and flushed
	os.remove(journal_of(job_vault))
	rv.VaultManifest(job_vault).close()
	assert os.path.exists(journal_of(job_vault)) and flushed == [job_vault] * 3


def test_the_journal_is_truncated_after_a_big_commit_and_stays(tmp_path):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	version = os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800')
	manifest = rv.VaultManifest(job_vault)
	try:
		assert manifest.conn.execute('PRAGMA journal_mode').fetchone()[0] == 'truncate'
		manifest.begin()
		rels = [f'd/{"a_fairly_long_file_name_" * 4}{i:05d}.txt' for i in range(20000)]
		for rel in rels:
			manifest.add(rel)
		manifest.commit(version)
		manifest.begin()
		for rel in rels:
			manifest.discard(rel)
		manifest.commit(version)
		assert os.path.getsize(os.path.join(job_vault, rv.MANIFEST_FILE_NAME)) > 1_000_000
		assert os.path.getsize(journal_of(job_vault)) == 0
	finally:
		manifest.close()


def test_a_rollback_then_the_next_open_makes_and_flushes_the_journal_again(tmp_path, monkeypatch):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	rv.VaultManifest(job_vault).close()
	hot_kept_journal(job_vault)
	# recorded_latest_version() reads in the journal's default mode: its rollback takes the journal away
	rv.recorded_latest_version(job_vault)
	assert not os.path.exists(journal_of(job_vault))
	flushed = []
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushed.append)
	rv.VaultManifest(job_vault).close()
	assert os.path.exists(journal_of(job_vault)) and flushed == [job_vault]


def test_a_flush_that_fails_at_open_fails_it_and_the_next_open_flushes_again(tmp_path, monkeypatch):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	def failing(path):
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(rv, 'fsync_vault_folder', failing)
	with pytest.raises(OSError):
		rv.VaultManifest(job_vault)
	flushed = []
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushed.append)
	rv.VaultManifest(job_vault).close()
	assert flushed == [job_vault]


def test_forgetting_the_recorded_version_keeps_the_journal_too(tmp_path):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	manifest = rv.VaultManifest(job_vault)
	manifest.begin()
	manifest.commit(os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800'))
	manifest.close()
	os.remove(journal_of(job_vault))
	rv.forget_manifest_meta(job_vault)
	assert os.path.exists(journal_of(job_vault))
	assert rv.recorded_latest_version(job_vault).recorded is None


def hot_kept_journal(job_vault):
	'''A write transaction on the manifest killed in its middle, in TRUNCATE mode, by a process of its own: a hot journal.'''
	code = ('import os, sqlite3, sys\n'
		'conn = sqlite3.connect(sys.argv[1], isolation_level=None)\n'
		'conn.execute("PRAGMA journal_mode = TRUNCATE")\n'
		'conn.execute("PRAGMA cache_size = 1")\n'
		'conn.execute("BEGIN IMMEDIATE")\n'
		'for i in range(2000):\n'
		'    conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (f"junk{i}", "x" * 500))\n'
		'os._exit(9)\n')
	subprocess.run([sys.executable, '-c', code, os.path.join(job_vault, rv.MANIFEST_FILE_NAME)], check=False)
	with open(journal_of(job_vault), 'rb') as f:
		assert f.read(8) != bytes(8)


def test_a_hot_kept_journal_is_rolled_back(tmp_path):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	manifest = rv.VaultManifest(job_vault)
	manifest.begin()
	manifest.commit(os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800'))
	manifest.close()
	hot_kept_journal(job_vault)
	assert rv.recorded_latest_version(job_vault).recorded == 'V0--2021-01-01_00-00-00_-0800'
	hot_kept_journal(job_vault)
	manifest = rv.VaultManifest(job_vault)
	try:
		assert manifest.conn.execute("SELECT count(*) FROM meta WHERE key LIKE 'junk%'").fetchone()[0] == 0
	finally:
		manifest.close()


def test_an_empty_journal_is_no_hot_one(tmp_path):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	manifest = rv.VaultManifest(job_vault)
	manifest.begin()
	manifest.commit(os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800'))
	manifest.close()
	assert os.path.getsize(journal_of(job_vault)) == 0
	assert rv.recorded_latest_version(job_vault).recorded == 'V0--2021-01-01_00-00-00_-0800'
	assert rv.read_recorded_monitor_paths(job_vault) == ([], False)


def test_the_scan_and_a_restart_leave_the_journal_alone(tmp_path):
	job = three_versions(tmp_path)
	journal = journal_of(job.job_vault)
	assert os.path.exists(journal)
	before = vault_names(job)
	removed, scanned = restart_and_scan(job)
	assert removed == [] and scanned == [0, 1, 2] and os.path.exists(journal) and vault_names(job) == before


def test_a_new_change_list_is_synced_and_off_a_pool_its_folder_is_not(job, monkeypatch):
	seed_monitor(job, {'a': 'a'})
	# each fsync's path, and ('placed', its path) for each os.replace(), the change list's placement among them, in order
	synced = []
	real_fsync, real_replace = os.fsync, os.replace
	def recording_fsync(fd):
		synced.append(os.path.realpath(f'/proc/self/fd/{fd}'))
		return real_fsync(fd)
	def recording_replace(source, dest, *args, **kwargs):
		synced.append(('placed', os.path.realpath(dest)))
		return real_replace(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'fsync', recording_fsync)
	monkeypatch.setattr(rv.os, 'replace', recording_replace)
	run_backup(job)
	change_list = rv.list_versions(job.job_vault)[-1].change_list
	# the commit marker, synced in its private folder before it is renamed into place, then the folder holding its name
	written = [path for path in synced if isinstance(path, str) and os.path.basename(path) == os.path.basename(change_list)
		and os.path.basename(os.path.dirname(path)).startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	assert len(written) == 1
	placed = synced.index(('placed', os.path.realpath(change_list)))
	assert placed > synced.index(written[0])
	# off a pool the folder holding its name is not synced after its placement: one disk keeps its own order, and a power cut that loses
	# the placement leaves it for the next start's scan (it is synced before, when the manifest's journal first appears, and between the
	# list's write and its placement when the job vault's file of inner mounts is written: its first write, at a vault's first commit,
	# comes after the commit's pool check from the final fix wave, FW5)
	assert not any(at > placed for at, path in enumerate(synced) if path == os.path.realpath(job.job_vault))


def test_a_change_list_appears_whole_or_not_at_all(job, monkeypatch):
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	written = []
	real_append = TSVZ.appendLinesTabularFile
	def recording_append(path, *args, **kwargs):
		written.append(path)
		return real_append(path, *args, **kwargs)
	monkeypatch.setattr(TSVZ, 'appendLinesTabularFile', recording_append)
	real_replace = os.replace
	def crashing_replace(source, dest, *args, **kwargs):
		if str(dest).endswith(rv.CONTENT_FILE_EXTENSION_NAME):
			raise OSError(errno.EIO, os.strerror(errno.EIO), dest)
		return real_replace(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'replace', crashing_replace)
	open(os.path.join(job.monitor, 'a'), 'w').write('a1')
	with pytest.raises(OSError):
		rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
			only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	monkeypatch.undo()
	# rows go to a private folder, which no reader of the job vault looks in, so V1 shows no list until the rename
	lists = [path for path in written if path.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]
	assert lists and all(os.path.basename(os.path.dirname(path)).startswith(rv.CHANGE_LIST_FOLDER_PREFIX) for path in lists)
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0]
	# the manifest named V1 before the rename, so the next scan finishes the commit, with the whole list
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1]
	assert [row.event for row in rv.iter_change_list(rv.list_versions(job.job_vault)[1].change_list)] == ['modify']
	assert [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)] == []
