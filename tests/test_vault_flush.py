'''
Round 9, Task 4: mergerfs does not implement fsyncdir, so a folder fsync through the pool reaches no disk. A vault folder
is fsynced on each branch of its pool that holds it, for the change list's placement, the pruning secret, and after
current_version moves.
'''
import errno
import os
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import threading
from collections import OrderedDict
import pytest
import TSVZ
import reverberator as rv
from tests.conftest import REAL_SYNC_VAULT_FILESYSTEMS
from tests.errseq import open_folders
from tests.harness import committed_versions, create_job, event_entry, seed_monitor, vault_unit
from tests.test_r_scan import root_records
from tests.test_vault_scan import (cut_off_at_the_swap, keep_modified, link_number, private_folders, restart_and_scan, run_backup,
	three_versions, vault_names)
from tests.vault_oracle import check_vault, snapshot_tree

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
	monkeypatch.setattr(rv, 'pool_look', lambda path, since=None, mount_table=None, fstab=None, record=None, vault=False: (whole, None))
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


def test_the_change_list_is_flushed_through_the_helper(tmp_path, monkeypatch):
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	flushed = []
	monkeypatch.setattr(rv, 'fsync_vault_folder', lambda path, **kwargs: flushed.append(path))
	content = os.path.join(job_vault, 'V0--x.nsv')
	rv.place_change_list(content, rv.prepare_change_list(content, [], pool=False, monitor_path='/m'))
	assert flushed == [job_vault]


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
	# the line that names the folder says to keep it, as every line of a backup whose change list is not in place
	assert failure.value.reason.endswith(f'; not placing the change list of {attempt}{rv.KEEP_CUT_FOLDER}')
	assert link_number(job) == 3 and os.path.isdir(attempt) and len(private_folders(job)) == 1
	assert [kept.number for kept in rv.list_versions(job.job_vault)] == [0, 1, 2]
	# the manifest committed, so the scan finishes the commit
	removed, scanned = restart_and_scan(job)
	assert attempt not in removed and scanned == [0, 1, 2, 3] and link_number(job) == 3 and private_folders(job) == []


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
	# the layout check's read (recorded_layout()) is in the journal's default mode: its rollback takes the journal away
	rv.recorded_layout(job_vault)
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
	# the attempt's own failure, with its line (round 0.56, spec 2)
	with pytest.raises(rv.JobFailure, match=f'^\\[Errno {errno.EIO}\\] .*: cannot open the vault database '):
		rv.VaultManifest(job_vault)
	flushed = []
	monkeypatch.setattr(rv, 'fsync_vault_folder', flushed.append)
	rv.VaultManifest(job_vault).close()
	assert flushed == [job_vault]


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
	# the layout check's read rolls it back: the version is still the one committed, and no junk key is left
	assert rv.recorded_layout(job_vault) == (None, False, True)
	conn = sqlite3.connect(f'file:{os.path.join(job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True)
	try:
		assert conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()[0] == 'V0--2021-01-01_00-00-00_-0800'
		assert conn.execute("SELECT count(*) FROM meta WHERE key LIKE 'junk%'").fetchone()[0] == 0
	finally:
		conn.close()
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
	assert rv.recorded_layout(job_vault) == (None, False, True)
	assert rv.read_command_layout(job_vault) == (None, False)
	# the commit survived the empty journal (an empty or wiped database gives the same layout answers)
	conn = sqlite3.connect(f'file:{os.path.join(job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True)
	try:
		assert conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()[0] == 'V0--2021-01-01_00-00-00_-0800'
	finally:
		conn.close()


def test_the_layout_is_read_from_a_vault_path_that_is_not_utf8(tmp_path):
	# pin: both reads (the daemon's, which rolls a hot journal back, and a command's, read-only) quote the database's path as bytes, so a job
	# vault whose path holds a byte that is not UTF-8 is opened as it is, and gives the layout recorded there, not the answer for no database
	job_vault = os.path.join(str(tmp_path), os.fsdecode(b'job\xff'))
	assert os.fsencode(job_vault).endswith(b'job\xff')
	os.makedirs(job_vault)
	manifest = rv.VaultManifest(job_vault)
	manifest.begin()
	manifest.set_layout('r')
	manifest.commit(os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800'))
	manifest.close()
	assert rv.recorded_layout(job_vault) == ('r', False, True)
	assert rv.read_command_layout(job_vault) == ('r', False)


def test_the_scan_and_a_restart_leave_the_journal_alone(tmp_path):
	job = three_versions(tmp_path)
	journal = journal_of(job.job_vault)
	assert os.path.exists(journal)
	before = vault_names(job)
	removed, scanned = restart_and_scan(job)
	assert removed == [] and scanned == [0, 1, 2] and os.path.exists(journal) and vault_names(job) == before


def test_a_new_change_list_is_synced_and_off_a_pool_its_folder_is_not(job, monkeypatch):
	seed_monitor(job, {'a': 'a'})
	# each fsync's path, ('renamed', its target) for each os.rename(), and ('placed', its target) for each os.replace(), the change list's
	# placement among them, in order
	synced = []
	real_fsync, real_rename, real_replace = os.fsync, os.rename, os.replace
	def recording_fsync(fd):
		synced.append(os.path.realpath(f'/proc/self/fd/{fd}'))
		return real_fsync(fd)
	def recording_rename(source, dest, *args, **kwargs):
		synced.append(('renamed', os.path.realpath(dest)))
		return real_rename(source, dest, *args, **kwargs)
	def recording_replace(source, dest, *args, **kwargs):
		synced.append(('placed', os.path.realpath(dest)))
		return real_replace(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'fsync', recording_fsync)
	monkeypatch.setattr(rv.os, 'rename', recording_rename)
	monkeypatch.setattr(rv.os, 'replace', recording_replace)
	run_backup(job)
	change_list = rv.list_versions(job.job_vault)[-1].change_list
	vault = os.path.realpath(job.job_vault)
	# the commit marker, written in its private folder under the temporary name and synced, renamed to its own name there, and that folder
	# synced, all before its placement (spec Q105 (a2)): so a list at its name in a private folder is whole and on the disk
	[renamed] = [at for at, step in enumerate(synced) if isinstance(step, tuple) and step[0] == 'renamed'
		and os.path.basename(step[1]) == os.path.basename(change_list) and os.path.basename(os.path.dirname(step[1])).startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	private = os.path.dirname(synced[renamed][1])
	placed = synced.index(('placed', os.path.realpath(change_list)))
	written = synced.index(os.path.join(private, rv.CHANGE_LIST_TEMP_NAME))
	flushed = synced.index(private)
	assert written < renamed < flushed < placed
	assert os.path.basename(private).startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	# this first backup's file of inner mount points comes before the list: its temp synced, then the job vault's folder after its rename,
	# both before the temporary name's sync (Q105's design check, probe P3: wherever a list has its name, that file holds its version's set)
	inner = next(at for at, path in enumerate(synced) if isinstance(path, str)
		and os.path.basename(path).startswith(rv.INNER_MOUNTS_FILE_NAME + rv.INNER_MOUNTS_TEMP_INFIX))
	assert inner < next(at for at, path in enumerate(synced) if at > inner and path == vault) < written
	# off a pool the job vault's folder is not synced after its placement: one disk keeps its own order, and a power cut that loses
	# the placement leaves it for the next start's scan (it is synced before: when the manifest's journal first appears, and after the
	# file of inner mounts is renamed into place, at its first write, a vault's first commit, which comes after the commit's first pool
	# check and before the list's write)
	assert not any(at > placed for at, path in enumerate(synced) if path == vault)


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
	# rows go to a private folder, which no reader of the job vault looks in, so V1 shows no list until the placement
	lists = [path for path in written if path.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]
	assert lists and all(os.path.basename(os.path.dirname(path)).startswith(rv.CHANGE_LIST_FOLDER_PREFIX) for path in lists)
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0]
	# the manifest named V1 before the placement, so the next scan finishes the commit, with the whole list
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1]
	assert [row.event for row in rv.iter_change_list(rv.list_versions(job.job_vault)[1].change_list)] == ['modify']
	assert [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)] == []


def test_a_change_list_has_its_name_only_once_whole(job, root_records, monkeypatch):
	# FAILS on the base: while tsvz writes, the private folder holds the list's own name (0.56 writes the list there and fsyncs it after the
	# write, so a kill or a power cut inside the write leaves part of a list at that name: Q105's design check, probe P1, 1 of 3 rows).
	# V0, then a batch creating three files: a stand-in on TSVZ.appendLinesTabularFile (asserted reached) calls the real function, then lists
	# the private folder before it returns (tsvz makes the file inside that call, so a listing before it sees an empty folder): only
	# CHANGE_LIST_TEMP_NAME there, in a folder whose name begins with WHOLE_LIST_FOLDER_PREFIX; once prepare_change_list() returned, the
	# folder holds one file, the list's own name, its rows whole (iter_change_list())
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	created = {'b.txt': 'b', 'c.txt': 'c', 'e.txt': 'e'}
	seed_monitor(job, created)
	during, after = [], []
	real_append, real_prepare = TSVZ.appendLinesTabularFile, rv.prepare_change_list
	def append(path, *args, **kwargs):
		result = real_append(path, *args, **kwargs)
		if rv.CHANGE_LIST_FOLDER_PREFIX in os.fspath(path):
			during.append((os.path.dirname(path), sorted(os.listdir(os.path.dirname(path)))))
		return result
	def prepare(content_file_name, rows, *args, **kwargs):
		# the rows come as an iterable read once
		rows = list(rows)
		list_path = real_prepare(content_file_name, rows, *args, **kwargs)
		after.append((content_file_name, list_path, sorted(os.listdir(os.path.dirname(list_path))), [row.path for row in rv.iter_change_list(list_path)],
			[rv.stored_name(row[0]) for row in rows]))
		return list_path
	monkeypatch.setattr(TSVZ, 'appendLinesTabularFile', append)
	monkeypatch.setattr(rv, 'prepare_change_list', prepare)
	run_backup(job, OrderedDict(event_entry(job, rel, 'create') for rel in created))
	assert len(during) == 1 and len(after) == 1
	(folder, seen), (content, list_path, left, read, given) = during[0], after[0]
	name = os.path.basename(content)
	assert name not in seen
	assert seen == [rv.CHANGE_LIST_TEMP_NAME] and os.path.basename(folder).startswith(rv.WHOLE_LIST_FOLDER_PREFIX)
	assert list_path == os.path.join(folder, name) and left == [name]
	assert len(given) >= len(created) and read == given


def test_the_change_lists_private_folder_is_made_before_the_copies_flush(job, root_records, monkeypatch):
	# FAILS on a107c6b: the private folder is made inside prepare_change_list(), after the copies' flush, so the temporary name's fsync is the
	# first checkpoint to cover the folder's creation (f2fs: a one-file batch off a pool makes 4 checkpoints, where the folder made before the
	# flush makes 3: the flush's own covers it, so that fsync makes none and the folder's flush after the rename makes the one the list needs;
	# measured in the test VM, chief's decision of 2026-12-16). V0, then a batch creating b.txt, which places a copy (so the flush runs): a recorder on
	# tempfile.mkdtemp for a folder of WHOLE_LIST_FOLDER_PREFIX, on flush_copies(), on fsync_path() (the temporary name's, then a folder's) and
	# on os.rename() into a private folder, each asserted reached once: the folder made first, then the flush, the temporary name's fsync, the
	# rename to the list's name, and the folder's flush, all in that folder
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'b.txt': 'b'})
	steps, folders = [], []
	real_mkdtemp, real_flush, real_fsync, real_rename = tempfile.mkdtemp, rv.flush_copies, rv.fsync_path, os.rename
	def mkdtemp(*args, **kwargs):
		path = real_mkdtemp(*args, **kwargs)
		if os.path.basename(path).startswith(rv.WHOLE_LIST_FOLDER_PREFIX):
			steps.append('made')
			folders.append(path)
		return path
	def flush(*args, **kwargs):
		steps.append('copies flushed')
		return real_flush(*args, **kwargs)
	def fsync(path, folder=False):
		if os.path.basename(path) == rv.CHANGE_LIST_TEMP_NAME:
			steps.append('temporary name synced')
		elif folder and os.path.basename(path).startswith(rv.WHOLE_LIST_FOLDER_PREFIX):
			steps.append('folder flushed')
			folders.append(path)
		return real_fsync(path, folder)
	def rename(source, dest, *args, **kwargs):
		if os.path.basename(os.path.dirname(os.fspath(dest))).startswith(rv.WHOLE_LIST_FOLDER_PREFIX):
			steps.append('renamed')
			folders.append(os.path.dirname(os.fspath(dest)))
		return real_rename(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv.tempfile, 'mkdtemp', mkdtemp)
	monkeypatch.setattr(rv, 'flush_copies', flush)
	monkeypatch.setattr(rv, 'fsync_path', fsync)
	monkeypatch.setattr(rv.os, 'rename', rename)
	run_backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	assert steps == ['made', 'copies flushed', 'temporary name synced', 'renamed', 'folder flushed']
	assert len(set(folders)) == 1


@pytest.mark.parametrize('fails', ['the_flush', 'the_flush_with_an_error_of_its_own', 'the_pool_check', 'the_inner_mounts_file'])
def test_a_step_that_fails_before_the_list_is_written_leaves_no_private_folder(job, root_records, monkeypatch, fails):
	# pin: passes on a107c6b, which made the folder inside prepare_change_list() after these steps, so a failure in one of them left none, and
	# it must keep passing now that do_backup() makes the folder before the copies' flush (chief's decision of 2026-12-16), where such a failure
	# would leave it empty: it fails with the handler's rmdir in do_backup() taken out (checked so). V0, then a batch creating b.txt (a copy is
	# placed, so the flush runs) in which one step between the folder's
	# making and the list's write fails (asserted reached): flush_copies() with a JobFailure, as a failed sync gives, or with an error that is
	# no JobFailure (RuntimeError, which sync_vault_filesystems() documents), the first pool check (a PoolNotReady from a PoolGuard.require()
	# once the flush ran), the file of inner mount points: do_backup() raises, no private folder is left, the database names V0, the only
	# committed version; the next backup commits V1, exact
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	expected = {0: snapshot_tree(job.monitor)}
	v0 = os.path.basename(committed_versions(job)[0])
	seed_monitor(job, {'b.txt': 'b'})
	expected[1] = snapshot_tree(job.monitor)
	reached, flushed = [], []
	real_flush, real_require, real_keep = rv.flush_copies, rv.PoolGuard.require, rv.keep_inner_mounts_file
	def flush(*args, **kwargs):
		if fails == 'the_flush':
			reached.append(fails)
			raise rv.JobFailure('a sync failed')
		if fails == 'the_flush_with_an_error_of_its_own':
			reached.append(fails)
			raise RuntimeError('a sync failed')
		real_flush(*args, **kwargs)
		flushed.append(args)
	def require(self):
		# the first check the commit makes once the flush has returned
		if flushed and fails == 'the_pool_check':
			reached.append(fails)
			raise rv.PoolNotReady('a disk of the pool is missing')
		return real_require(self)
	def keep(*args, **kwargs):
		if fails == 'the_inner_mounts_file':
			reached.append(fails)
			raise rv.JobFailure('cannot write the file of inner mount points')
		return real_keep(*args, **kwargs)
	with monkeypatch.context() as failing:
		failing.setattr(rv, 'flush_copies', flush)
		failing.setattr(rv.PoolGuard, 'require', require)
		failing.setattr(rv, 'keep_inner_mounts_file', keep)
		with pytest.raises(RuntimeError if fails == 'the_flush_with_an_error_of_its_own' else rv.JobFailure):
			run_backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	assert reached == [fails]
	assert private_folders(job) == [] and [os.path.basename(path) for path in committed_versions(job)] == [v0]
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.recorded_version() == v0
	finally:
		manifest.close()
	# a whole comparison, as the daemon's start makes, which rolls the cut batch's tree forward
	run_backup(job)
	assert check_vault(job.job_vault, expected, set()) == []


def test_on_a_pool_the_private_folder_is_flushed_on_each_disk_holding_it(tmp_path, root_records, fake_pool, monkeypatch):
	# FAILS on the base: no flush of the private folder. A first backup on a pool of a, b and c (fake_pool), each disk holding the job vault,
	# the private folder made on a and c too (a stand-in on mkdtemp, asserted reached; mergerfs makes it on the disks its create policy picks):
	# after the list's rename to its name in it and before the database's commit, the private folder is flushed at its place on a and on c,
	# never at the pool's path (mergerfs answers a folder fsync with ENOSYS, which the kernel takes for done), and b, which does not hold it,
	# is passed over
	job = create_job(str(tmp_path))
	a, b, c = fake_pool.add(job.vault, ['a', 'b', 'c'])
	for branch in (a, b, c):
		os.makedirs(os.path.join(branch, job.job_name))
	seed_monitor(job, {'a.txt': 'a', 'D/b.txt': 'b'})
	made, steps = [], []
	real_mkdtemp, real_fsync, real_rename, real_commit = tempfile.mkdtemp, rv.fsync_path, os.rename, rv.VaultManifest.commit
	def mkdtemp(*args, **kwargs):
		path = real_mkdtemp(*args, **kwargs)
		if os.path.basename(path).startswith(rv.CHANGE_LIST_FOLDER_PREFIX):
			made.append(os.path.basename(path))
			for branch in (a, c):
				os.makedirs(os.path.join(branch, job.job_name, os.path.basename(path)))
		return path
	def fsync(path, folder=False):
		# recorded once made: a disk without the folder answers FileNotFoundError, which the flush passes over
		real_fsync(path, folder)
		steps.append(('fsync', path, folder))
	def rename(source, dest, *args, **kwargs):
		steps.append(('rename', os.fspath(dest)))
		return real_rename(source, dest, *args, **kwargs)
	def commit(self, version_path=None):
		if version_path is not None:
			steps.append(('commit',))
		return real_commit(self, version_path)
	monkeypatch.setattr(rv.tempfile, 'mkdtemp', mkdtemp)
	monkeypatch.setattr(rv, 'fsync_path', fsync)
	monkeypatch.setattr(rv.os, 'rename', rename)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	run_backup(job)
	[name] = made
	flushes = [at for at, step in enumerate(steps) if step[0] == 'fsync' and step[2] and os.path.basename(step[1]) == name]
	assert [os.path.realpath(steps[at][1]) for at in flushes] == [os.path.realpath(os.path.join(branch, job.job_name, name)) for branch in (a, c)]
	renamed = next(at for at, step in enumerate(steps) if step[0] == 'rename' and os.path.basename(os.path.dirname(step[1])) == name)
	assert renamed < flushes[0] and flushes[-1] < steps.index(('commit',))


@pytest.mark.parametrize('fails', ['the_rename', 'the_folders_flush'])
def test_a_list_that_cannot_get_its_name_commits_nothing(job, root_records, monkeypatch, fails):
	# FAILS: [each] 0.56 makes no rename and no folder flush in the private folder, so the backup commits (DID NOT RAISE) and the stand-in is
	# never reached. V0, then a batch creating b.txt whose list cannot get its name: an os.rename stand-in onto a name in a private folder, or
	# an fsync_path stand-in on the private folder, answering EIO (asserted reached): do_backup() raises, no private folder is left, the
	# database names V0, the only committed version; the next backup commits V1, exact
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	expected = {0: snapshot_tree(job.monitor)}
	v0 = os.path.basename(committed_versions(job)[0])
	seed_monitor(job, {'b.txt': 'b'})
	expected[1] = snapshot_tree(job.monitor)
	reached = []
	with monkeypatch.context() as failing:
		if fails == 'the_rename':
			real_rename = os.rename
			def rename(source, dest, *args, **kwargs):
				if os.path.basename(os.path.dirname(os.fspath(dest))).startswith(rv.CHANGE_LIST_FOLDER_PREFIX):
					reached.append(dest)
					raise OSError(errno.EIO, os.strerror(errno.EIO), dest)
				return real_rename(source, dest, *args, **kwargs)
			failing.setattr(rv.os, 'rename', rename)
		else:
			real_fsync = rv.fsync_path
			def fsync(path, folder=False):
				if folder and os.path.basename(path).startswith(rv.CHANGE_LIST_FOLDER_PREFIX):
					reached.append(path)
					raise OSError(errno.EIO, os.strerror(errno.EIO))
				return real_fsync(path, folder)
			failing.setattr(rv, 'fsync_path', fsync)
		with pytest.raises(OSError) as failure:
			run_backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	assert reached and failure.value.errno == errno.EIO
	assert private_folders(job) == [] and [os.path.basename(path) for path in committed_versions(job)] == [v0]
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.recorded_version() == v0
	finally:
		manifest.close()
	# a whole comparison, as the daemon's start makes, which rolls the cut batch's tree forward
	run_backup(job)
	assert check_vault(job.job_vault, expected, set()) == []


def test_a_change_list_whose_header_cannot_be_written_is_never_made(job, root_records, monkeypatch):
	# FAILS on the base: with strict=False tsvz logs the failed header write and returns, so prepare_change_list() returns the path of a 0-byte
	# file, which fsync_path() passes, and a first backup on a full disk commits with no rows (DID NOT RAISE). A stand-in for
	# tsvz's open() (asserted reached and written to) opens the real file for the header and answers ENOSPC to its write: with strict=True
	# tsvz raises FileNotFoundError, so prepare_change_list() raises, no private folder is left and no file has a list's name; the next backup
	# makes V0 again, exact
	seed_monitor(job, {'a.txt': 'a', 'D/b.txt': 'b'})
	expected = {0: snapshot_tree(job.monitor)}
	reached, asked = [], []
	real_open = open
	class NoSpace:
		'''The file tsvz opened for the header, every write answered with ENOSPC, as a full disk answers once the open has made the file.'''
		def __init__(self, file):
			self.file = file
		def __enter__(self):
			return self
		def __exit__(self, *exc):
			self.file.close()
			return False
		def write(self, data):
			asked.append(len(data))
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		def __getattr__(self, name):
			return getattr(self.file, name)
	def opening(fileName, mode='r', *args, **kwargs):
		file = real_open(fileName, mode, *args, **kwargs)
		if mode in ('wb', 'xb') and rv.CHANGE_LIST_FOLDER_PREFIX in os.fspath(fileName):
			reached.append(fileName)
			return NoSpace(file)
		return file
	with monkeypatch.context() as full:
		full.setattr(TSVZ, 'open', opening, raising=False)
		with pytest.raises(FileNotFoundError):
			run_backup(job)
	assert reached and asked
	assert private_folders(job) == [] and not [name for name in os.listdir(job.job_vault) if name.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]
	run_backup(job)
	assert check_vault(job.job_vault, expected, set()) == []
