'''
The flush round: every vault sync of the daemon goes through handles a unit of its work (a batch, a scan) opened
before its first write (VaultUnit), so a write error that another program's sync, a restore's or another job's met first is still
heard; a sync that fails commits nothing and fails the attempt, whose next attempt copies again what the cut batch wrote; the
comparison no longer syncs; and no failed-sync marker is written. The kernel's rule stands in at the syncfs binding
(tests/errseq.py): one model per filesystem, sampled at each open.
'''
import contextlib
import datetime
import errno
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import sys
import types
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.crash_batches import backup_events, put_text
from tests.errseq import open_folders
from tests.harness import committed_versions, create_job, mark_unchecked_by_hand, on_folder_open, recording_renames, renames_noted, run_backup, skeleton_on_the_disks, vault_unit, wait_for_committed_count, wait_until, write_fstab, write_rule
from tests.scratch_images import needs_mount, ScratchTmpfs
from tests.test_pool_guards import KEEP_THE_FOLDER, record_text
from tests.test_r_scan import cut_as_prepare_change_list_returns, link_on_a_disk, root_records
from tests import version_view_ground_truth as view_truth
from tests.vault_oracle import check_vault, read_view, rows_match_vault, snapshot_tree, unlisted_changes, version_number

KEPT = {'keep_n_versions': 0}
# a source the test makes mode 000 to be unreadable at a retry: as root it reads, so the test skips there (the VM gate runs as root)
needs_unreadable = pytest.mark.skipif(os.geteuid() == 0, reason='as root a mode-000 file reads: Docker runs this as uid 65534')
# past f2fs's inline size and past the 64 KiB tail a comparison reads back: a loss before the tail is what no read-back sees
BIG = 256 * 1024
TAIL = 64 * 1024


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture
def r_job(tmp_path):
	return create_job(str(tmp_path))


def disk_of(path):
	'''The disk an alert names for path: the mount point holding it.'''
	held = rv.mount_holding(rv.read_mount_table(), os.path.realpath(path))
	return held[0] if held else path


def markers():
	'''The failed-sync markers 0.55.2 wrote in the state folder: none, from this round on.'''
	state = rv.state_dir_path()
	return sorted(name for name in os.listdir(state) if name.startswith('vault-sync-failed-')) if os.path.isdir(state) else []


def manifest_version(job):
	'''The version the manifest's meta names, read only.'''
	connection = sqlite3.connect(f'file:{os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True)
	try:
		row = connection.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
	finally:
		connection.close()
	return None if row is None else row[0]


def lists_of(job):
	return sorted(name for name in os.listdir(job.job_vault) if '--' in name and not os.path.isdir(os.path.join(job.job_vault, name)))


def at_the_commit_flush(monkeypatch, then):
	'''then() runs once, between a batch's copies and its commit flush (flush_copies()).'''
	real = rv.flush_copies
	ran = []
	def flush(*args, **kwargs):
		if not ran:
			ran.append(True)
			then()
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'flush_copies', flush)
	return ran


def big_text(tag):
	return ''.join(f'{tag}{i:07d}\n' for i in range(BIG // 12))


def base(job):
	'''V0 of a job: a big file, a small one, a file in a folder.'''
	put_text(job.monitor, 'big.txt', big_text('b0'))
	put_text(job.monitor, 'small.txt', 's0')
	put_text(job.monitor, 'd/inner.txt', 'i0')
	run_backup(job, **KEPT)


def modify_big(job):
	put_text(job.monitor, 'big.txt', big_text('b1'))
	return [(False, 'modify', 'big.txt', None)]


def vault_write_errors(out):
	return [line for line in out.splitlines() if 'VAULT WRITE ERROR' in line]


# ---- 1. the commit flush hears an error another program's sync saw first

@pytest.mark.unit
def test_the_commit_flush_hears_a_write_error_another_sync_saw_first(r_job, errseq, monkeypatch, capsys):
	base(r_job)
	before, lists = committed_versions(r_job), lists_of(r_job)
	ran = at_the_commit_flush(monkeypatch, lambda: (errseq.fail(r_job.job_vault), errseq.seen_elsewhere(r_job.job_vault)))
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failed:
		backup_events(r_job, modify_big(r_job), **KEPT)
	out = capsys.readouterr().out
	assert ran
	disk = disk_of(r_job.job_vault)
	alerts = vault_write_errors(out)
	assert len(alerts) == 1 and f'VAULT WRITE ERROR: disk {disk} failed a sync (' in alerts[0]
	assert disk in failed.value.reason and 'no version of this job is' in failed.value.reason
	assert markers() == []
	# nothing commits: the manifest names the version before, no list is placed, and current_version stays
	assert manifest_version(r_job) == os.path.basename(before[-1]) and lists_of(r_job) == lists and committed_versions(r_job) == before
	assert not [name for name in os.listdir(r_job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	# and no handle of the unit is left open
	assert open_folders(r_job.job_vault) == []


# ---- 2. the comparison no longer syncs

@pytest.mark.unit
def test_a_comparison_that_reads_copies_back_makes_no_sync(r_job, errseq):
	base(r_job)
	# copies an older release left unchecked
	mark_unchecked_by_hand(r_job)
	unchecked = rows(r_job)
	assert {rel for rel, record in unchecked.items() if record.kind == 'f' and record.unchecked} == {'big.txt', 'small.txt', 'd/inner.txt'}
	errseq.events.clear()
	# the start's full comparison reads every unchecked copy back, finds nothing, and commits no version
	run_backup(r_job, **KEPT)
	assert {rel for rel, record in rows(r_job).items() if record.kind == 'f' and record.unchecked} == set()
	assert errseq.synced() == []


@pytest.mark.unit
def test_a_batch_that_placed_a_copy_flushes_even_after_a_read_back_after_its_last_copy(r_job, errseq, monkeypatch):
	for rel in ('a/x.txt', 'a/sub/m.txt', 'a/sub/deep/k.txt'):
		put_text(r_job.monitor, rel, rel)
	run_backup(r_job, **KEPT)
	flushed = []
	real_flush = rv.flush_copies
	def flush(*args, **kwargs):
		flushed.append(len(errseq.synced()))
		return real_flush(*args, **kwargs)
	monkeypatch.setattr(rv, 'flush_copies', flush)
	errseq.events.clear()
	# the moved row carries its record, and the verification compares it after every copy of the batch is in place, with no sync
	os.rename(os.path.join(r_job.monitor, 'a/sub'), os.path.join(r_job.monitor, 'e'))
	put_text(r_job.monitor, 'e/m.txt', 'new')
	backup_events(r_job, [(True, 'move', 'e', 'a/sub'), (False, 'modify', 'e/m.txt', None)], **KEPT)
	# the commit flush ran, with no sync before it, and made the one sync of the batch
	assert flushed == [0] and [code for _, code in errseq.synced()] == [0]


def rows(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return {rel: manifest.lookup(rel) for rel in list(manifest.files) + list(manifest.folders)}
	finally:
		manifest.close()


# ---- 3. whoever saw the error first, the unit hears it itself

@pytest.mark.unit
def test_a_write_error_a_restores_sync_saw_first_is_heard_by_the_batch(r_job, errseq, monkeypatch, capsys, tmp_path):
	base(r_job)
	before = committed_versions(r_job)
	folder = str(tmp_path / 'restored')
	os.makedirs(folder)
	assert os.stat(folder).st_dev == os.stat(r_job.job_vault).st_dev
	restored = []
	def restore_syncs_first():
		errseq.fail(r_job.job_vault)
		# a restore on the vault's disk, its handles opened at its claim: its own sync takes the error first
		fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
		try:
			report = rv.RestoreReport()
			disks = rv.open_restore_disks(folder, fd, report, 'x')
			restored.append(rv.sync_restore(disks, folder, report, 'x'))
			rv.close_restore_disks(disks, fd)
		finally:
			os.close(fd)
	at_the_commit_flush(monkeypatch, restore_syncs_first)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure):
		backup_events(r_job, modify_big(r_job), **KEPT)
	out = capsys.readouterr().out
	# the restore failed on it, and the batch heard it too: one alert, the batch's, and nothing committed
	assert restored == [False]
	assert len(vault_write_errors(out)) == 1 and f'reverberator job {r_job.job_name} VAULT WRITE ERROR' in out
	assert committed_versions(r_job) == before and markers() == []
	assert 'for the daemon' not in out


@pytest.mark.unit
def test_a_write_error_another_jobs_batch_saw_first_is_heard_by_each(r_job, errseq, monkeypatch, capsys, tmp_path):
	base(r_job)
	other = create_job(str(tmp_path / 'other'), 'other')
	base(other)
	assert os.stat(other.job_vault).st_dev == os.stat(r_job.job_vault).st_dev
	before, other_before = committed_versions(r_job), committed_versions(other)
	failures = []
	def other_job_first():
		errseq.fail(r_job.job_vault)
		# another job's batch on the same disk, in the same process, on a thread of its own as each job's backuper runs
		def batch():
			try:
				backup_events(other, modify_big(other), **KEPT)
			except rv.JobFailure as e:
				failures.append(e)
		thread = threading.Thread(target=batch)
		thread.start()
		thread.join()
	at_the_commit_flush(monkeypatch, other_job_first)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure):
		backup_events(r_job, modify_big(r_job), **KEPT)
	out = capsys.readouterr().out
	# each unit that heard it alerts once, and neither commits
	alerts = vault_write_errors(out)
	assert len(failures) == 1 and len(alerts) == 2
	assert sum(f'reverberator job {r_job.job_name} VAULT WRITE ERROR' in line for line in alerts) == 1
	assert sum('reverberator job other VAULT WRITE ERROR' in line for line in alerts) == 1
	assert committed_versions(r_job) == before and committed_versions(other) == other_before and markers() == []


# ---- 4. every sync site hears it

class FirstSync(list):
	'''
	Once armed, the next vault sync meets a write error on its job vault's disk that another program's sync saw first, after the
	step's unit opened and wrote: the list of the job vaults it was met on.
	'''
	armed = False

	def arm(self):
		self.armed = True


@pytest.fixture
def heard_at_the_first_sync(errseq, monkeypatch):
	real = rv.sync_vault_filesystems
	met = FirstSync()
	def sync(job_vault, job_name):
		if met.armed and not met:
			met.append(job_vault)
			errseq.fail(job_vault)
			errseq.seen_elsewhere(job_vault)
		return real(job_vault, job_name)
	monkeypatch.setattr(rv, 'sync_vault_filesystems', sync)
	return met


def no_exchange(monkeypatch):
	'''A vault filesystem with no RENAME_EXCHANGE.'''
	def refused(a, b):
		raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
	monkeypatch.setattr(rv, 'rename_exchange', refused)


@pytest.mark.unit
def test_the_hand_over_on_a_vault_with_no_exchange_hears_it(r_job, heard_at_the_first_sync, monkeypatch, capsys):
	base(r_job)
	before = committed_versions(r_job)
	no_exchange(monkeypatch)
	heard_at_the_first_sync.arm()
	with pytest.raises(rv.JobFailure) as failed:
		backup_events(r_job, modify_big(r_job), **KEPT)
	# the hand-over's first flush, before its first rename
	assert heard_at_the_first_sync == [r_job.job_vault]
	assert 'failed a sync' in failed.value.reason and 'stops here; the next attempt goes on with it' in failed.value.reason
	assert len(vault_write_errors(capsys.readouterr().out)) == 1
	assert committed_versions(r_job) == before


@pytest.mark.unit
def test_the_scans_repair_of_a_cut_between_two_renames_hears_it(r_job, errseq, monkeypatch, capsys):
	base(r_job)
	no_exchange(monkeypatch)
	# a hand-over cut between its two renames: its second flush fails, with the tree under the new name and the skeleton in staging
	flushes = []
	def second_fails(job_vault, job_name):
		flushes.append(job_vault)
		return {'/dev/fake': OSError(errno.EIO, 'input/output error')} if len(flushes) == 2 else {}
	with monkeypatch.context() as cut:
		cut.setattr(rv, 'sync_vault_filesystems', second_fails)
		with pytest.raises(rv.JobFailure):
			backup_events(r_job, modify_big(r_job), **KEPT)
	assert len(flushes) == 2
	assert [name for name in os.listdir(rv.staging_path(r_job.job_vault)) if name.startswith(rv.SKELETON_PREFIX)]
	real = rv.sync_vault_filesystems
	met = []
	def sync(job_vault, job_name):
		met.append(job_vault)
		errseq.fail(job_vault)
		errseq.seen_elsewhere(job_vault)
		return real(job_vault, job_name)
	monkeypatch.setattr(rv, 'sync_vault_filesystems', sync)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failed:
		rv.get_vault_info(r_job.job_vault)
	# the step's one ending (Task 13's leftovers; on 907c45d it ended "; the next attempt goes on with it")
	assert met == [r_job.job_vault] and failed.value.reason.endswith(f'so the scan of {r_job.job_vault} stops here, and the next attempt goes on, or names what is next')
	assert len(vault_write_errors(capsys.readouterr().out)) == 1


def pool_vault(job, fake_pool, names=('a', 'b')):
	'''The vault of job on a fake pool of branches a and b (or of names), each holding the job vault: the branches.'''
	branches = fake_pool.add(job.vault, list(names))
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	return branches


@pytest.mark.unit
def test_a_prunes_flush_on_a_pool_hears_it(r_job, fake_pool, heard_at_the_first_sync, capsys):
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	run_backup(r_job, **KEPT)
	pool_vault(r_job, fake_pool)
	before = committed_versions(r_job)
	capsys.readouterr()
	heard_at_the_first_sync.arm()
	with pytest.raises(rv.JobFailure) as failed:
		backup_events(r_job, modify_big(r_job), keep_n_versions=2)
	# the prune is the batch's first step that syncs: its rename into staging is not on every disk
	assert heard_at_the_first_sync == [r_job.job_vault]
	assert f'{before[0]} is not removed yet, and the next attempt goes on, or names what is next' in failed.value.reason
	assert len(vault_write_errors(capsys.readouterr().out)) == 1
	assert committed_versions(r_job) == before[1:]


@pytest.mark.unit
def test_on_a_pool_the_scan_keeps_a_list_a_cut_prune_left_and_flushes_nothing_for_it(r_job, fake_pool, heard_at_the_first_sync, capsys):
	# FAILS: on ad102d6 the scan on a pool flushes every disk to remove the list of a version whose folder is gone, below the oldest, and
	# fails the attempt on a sync error heard there ('... whose folders are gone, stay for now; the next scan removes them'). Q79 (a), the
	# user's answer, 2026-12-14: on a mergerfs pool such a list is kept (a disk out of the pool's list can hide the folder while its list
	# shows), so the scan of what a prune cut after its folder went leaves syncs nothing for it and reads the other versions, and the list
	# stays, the cost the user accepted: a change list (its version's rows) whose contents nothing reads. The scan reached the pool (the fake's
	# branch list was read), so it is the pool's rule that kept the list
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	run_backup(r_job, **KEPT)
	pool_vault(r_job, fake_pool)
	versions = committed_versions(r_job)
	stale = [name for name in lists_of(r_job) if name.startswith(os.path.basename(versions[0]) + '--')]
	# a prune cut after its folder went, before its list did
	shutil.rmtree(versions[0])
	capsys.readouterr()
	heard_at_the_first_sync.arm()
	reads = fake_pool.reads
	info = rv.get_vault_info(r_job.job_vault)
	assert fake_pool.reads > reads
	assert heard_at_the_first_sync == [] and vault_write_errors(capsys.readouterr().out) == []
	assert [entry.path for entry in info.vault_info_dict.values()] == versions[1:]
	assert all(os.path.lexists(os.path.join(r_job.job_vault, name)) for name in stale) and stale


# ---- 5. a disk that joins a pool

@pytest.mark.unit
def test_a_disk_that_joins_the_pool_holding_the_job_vault_fails_the_sync(r_job, fake_pool, errseq, monkeypatch, capsys, other_filesystem):
	# a disk that joins the pool during a step can hold what the step wrote, through no handle the step opened. The pool's own check,
	# which the sync asks first from round 0.55.7 (spec 3.2), names it before any sync, as a disk mounted during the step, and alerts
	# nothing: it is no write error (0.55.6's sync refused it itself: "<its folder> is not on a filesystem this step opened"). The
	# next attempt begins with it: its unit opens a handle there too
	pool_vault(r_job, fake_pool)
	base(r_job)
	pool = os.path.realpath(r_job.vault)
	joined = []
	def a_disk_joins():
		# a disk of another filesystem, mounted at its branch, holding the job vault
		branch = fake_pool.add_mount(os.path.join(other_filesystem, 'e'))
		os.makedirs(os.path.join(branch, r_job.job_name))
		fake_pool.pools[pool].append(branch)
		fake_pool.write()
		joined.append((branch, len(errseq.events)))
	ran = at_the_commit_flush(monkeypatch, a_disk_joins)
	capsys.readouterr()
	with pytest.raises(rv.PoolNotReady) as failed:
		backup_events(r_job, modify_big(r_job), **KEPT)
	assert ran
	branch, at = joined[0]
	assert failed.value.reason == f'disk {branch} of pool {pool} was mounted again during this step'
	assert vault_write_errors(capsys.readouterr().out) == []
	assert [event for event in errseq.events[at:] if event[0] == 'syncfs'] == []
	# the next attempt rolls the cut batch's tree forward, and its flushes sync each filesystem holding the job vault, the one that
	# joined among them
	errseq.events.clear()
	roll_forward(r_job)
	synced = {event[3] for event in errseq.events if event[0] == 'syncfs'}
	assert synced == {os.stat(r_job.job_vault).st_dev, os.stat(os.path.join(branch, r_job.job_name)).st_dev}


# ---- round 0.55.7, spec 3.2: the flush asks the pool's own check. A disk taken out of the pool's list just as a flush listed the
# pool's disks, and listed again before the step's next check, was flushed by nothing; the flush now asks the pool's check first
# (VaultUnit.holding()), whose record (spec 3.1) names a disk the pool's mount listed and lists no more

def out_during(monkeypatch, fake_pool, pool, branch, name, when=lambda *args, **kwargs: True):
	'''
	branch taken out of the list of the pool at pool (FakePool.leave(), its disk still mounted) as rv.<name> is first called with
	arguments when() takes, and listed again as that call ends, however it ends: the arguments of the call it was out for.
	'''
	real = getattr(rv, name)
	out = []
	def calling(*args, **kwargs):
		if out or not when(*args, **kwargs):
			return real(*args, **kwargs)
		out.append(args)
		fake_pool.leave(pool, branch)
		try:
			return real(*args, **kwargs)
		finally:
			fake_pool.come_back(pool, branch)
	monkeypatch.setattr(rv, name, calling)
	return out


@pytest.mark.unit
def test_a_branch_out_at_the_commits_flush_and_back_by_its_check_fails_the_step(r_job, fake_pool, errseq, monkeypatch):
	# fails on 8310b8d (commits): a disk taken out of the vault pool's list through mergerfs's control file, still mounted, just before a
	# batch's commit flush, and listed again right after it, before the commit's check. The flush listed the pool once and synced the job
	# vault on each disk listed then, so what the batch wrote on that disk was flushed by nothing, and the check found the pool whole. The
	# flush now asks the pool's own check first: PoolNotReady with the record's text, nothing committed, no handle left open; the next
	# attempt, with the disk listed, rolls the batch forward and commits
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	before, lists = committed_versions(r_job), lists_of(r_job)
	out = out_during(monkeypatch, fake_pool, r_job.vault, branches[1], 'flush_copies')
	with pytest.raises(rv.PoolNotReady) as failure:
		backup_events(r_job, modify_big(r_job), **KEPT)
	assert out and failure.value.reason == record_text(r_job.vault, branches[1])
	assert manifest_version(r_job) == os.path.basename(before[-1]) and lists_of(r_job) == lists and committed_versions(r_job) == before
	assert not [name for name in os.listdir(r_job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	# the unit's handles are on each branch's folder of the job vault, not at the job vault's own path
	assert [open_folders(os.path.join(branch, r_job.job_name)) for branch in branches] == [[], []] and open_folders(r_job.job_vault) == []
	roll_forward(r_job)
	versions = committed_versions(r_job)
	assert versions[:-1] == before and read_bytes(os.path.join(versions[-1], 'big.txt')) == big_text('b1').encode()


@pytest.mark.unit
def test_the_same_for_a_prunes_flush(r_job, fake_pool, errseq, monkeypatch):
	# fails on 8310b8d (prunes, and the batch commits): the same disk out at a prune's flush, after the oldest version's rename into
	# staging, and listed again before the prune's check after its removal. PoolNotReady with the record's text: the oldest version is
	# no version (its rename is done), its list stays, nothing is committed; the next attempt's scan removes what is left of it in staging,
	# and the batch commits. Its list stays (Q79 (a), 2026-12-14: on a pool a list whose folder does not show is kept, as a disk out of the
	# pool's list could hide the folder), a small file nothing reads
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	run_backup(r_job, **KEPT)
	branches = pool_vault(r_job, fake_pool)
	before = committed_versions(r_job)
	oldest = lambda: [name for name in lists_of(r_job) if name.startswith(os.path.basename(before[0]) + '--')]
	listed = oldest()
	out = out_during(monkeypatch, fake_pool, r_job.vault, branches[1], 'flush_or_fail',
		lambda job_vault, job_name, stopped: stopped.endswith(' is not removed yet, and the next attempt goes on, or names what is next'))
	with pytest.raises(rv.PoolNotReady) as failure:
		backup_events(r_job, modify_big(r_job), keep_n_versions=2)
	assert out and failure.value.reason == record_text(r_job.vault, branches[1])
	assert committed_versions(r_job) == before[1:] and manifest_version(r_job) == os.path.basename(before[-1])
	assert listed and oldest() == listed
	roll_forward(r_job)
	versions = committed_versions(r_job)
	assert versions[:-1] == before[1:] and read_bytes(os.path.join(versions[-1], 'big.txt')) == big_text('b1').encode()
	assert oldest() == listed and os.listdir(rv.staging_path(r_job.job_vault)) == []


@pytest.mark.unit
@pytest.mark.parametrize('spelled', ['through_a_link', 'with_a_trailing_slash'])
def test_a_branch_listed_through_a_link_or_with_a_trailing_slash_does_not_fail_the_flush(r_job, fake_pool, errseq, monkeypatch, tmp_path, spelled):
	# pin: mergerfs lists a branch as it was given, so a disk taken out and listed again can come back through a link to its folder,
	# or with a trailing slash. The flush's look at the pool, as every look, takes the resolved path (pool_state()): the same disk, the
	# flush syncs, and the batch commits
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	before = committed_versions(r_job)
	if spelled == 'through_a_link':
		again = str(tmp_path / 'link_to_b')
		os.symlink(branches[1], again)
	else:
		again = branches[1] + '/'
	marks = []
	def spelled_again():
		fake_pool.leave(r_job.vault, branches[1])
		fake_pool.come_back(r_job.vault, again)
		marks.append(len(errseq.events))
	ran = at_the_commit_flush(monkeypatch, spelled_again)
	backup_events(r_job, modify_big(r_job), **KEPT)
	assert ran and fake_pool.pools[os.path.realpath(r_job.vault)][-1] == again
	assert [event for event in errseq.events[marks[0]:] if event[0] == 'syncfs']
	versions = committed_versions(r_job)
	assert versions[:-1] == before and read_bytes(os.path.join(versions[-1], 'big.txt')) == big_text('b1').encode()


@pytest.mark.unit
def test_a_branch_out_after_the_checks_look_at_the_pool_is_synced_all_the_same(r_job, fake_pool, errseq, monkeypatch, other_filesystem):
	# fails on 2b9d00b (the disk's filesystem is not synced, and the batch commits): holding() read the branch list once for the pool's
	# check and again for the sync, so a branch taken out of the list between the two (and listed again before the commit's check, which
	# then found the pool whole) was passed over, its copies flushed by nothing. The sync now goes over the list the check's look read:
	# its second read, injected here to lack b, is never made, and b's filesystem is synced. Branch a's job folder is on a filesystem of
	# its own, so b's is another handle
	own_filesystem_on_a_branch(r_job, fake_pool, other_filesystem)
	branches = [fake_pool.branch_path('a'), fake_pool.branch_path('b')]
	base(r_job)
	before = committed_versions(r_job)
	real_holding, real_read = rv.VaultUnit.holding, rv.read_pool_branches
	# the commit flush's one holding(): the reads of the branch list it makes, and where the syncs begin
	armed, flush = [], {}
	def holding(self):
		if armed and not flush:
			flush.update(reads=0, inside=True, mark=len(errseq.events))
		try:
			return real_holding(self)
		finally:
			if flush:
				flush['inside'] = False
	def read(mount_point):
		listed = real_read(mount_point)
		if flush.get('inside'):
			flush['reads'] += 1
			if flush['reads'] >= 2:
				# a second read of the list for one flush: b is out of it now
				return [branch for branch in listed if os.path.realpath(branch) != branches[1]]
		return listed
	monkeypatch.setattr(rv.VaultUnit, 'holding', holding)
	monkeypatch.setattr(rv, 'read_pool_branches', read)
	ran = at_the_commit_flush(monkeypatch, lambda: armed.append(True))
	backup_events(r_job, modify_big(r_job), **KEPT)
	assert ran and flush
	versions = committed_versions(r_job)
	assert versions[:-1] == before and read_bytes(os.path.join(versions[-1], 'big.txt')) == big_text('b1').encode()
	synced = {event[3] for event in errseq.events[flush['mark']:] if event[0] == 'syncfs'}
	assert os.stat(r_job.monitor).st_dev in synced


# ---- round 0.55.9, spec 3: the job vault's folder flush asks the pool's own check. 0.55.8's fsync_vault_folder() read the pool's list
# itself (vault_disks()), so a disk taken out of the list through mergerfs's control file, still mounted, just as a folder flush listed
# the disks was passed over, with no line. The flush now asks pool_look() (with the open unit's state, or the daemon's record), flushes
# the folder on each disk it listed and on each disk out of the list still mounted, and raises PoolNotReady with the pool's text. Each
# "b out" test looks at the pool while b is listed first, so the record knows b

def recording_folder_fsyncs(monkeypatch, failing=()):
	'''rv.fsync_path recorded, each call going through to the real one: the folders it was asked to fsync, in order, EIO for those in failing, naming no path, as os.fsync's error does.'''
	folders = []
	real = rv.fsync_path
	def fsync(path, folder=False):
		if folder:
			folders.append(path)
			if path in failing:
				raise OSError(errno.EIO, os.strerror(errno.EIO))
		return real(path, folder)
	monkeypatch.setattr(rv, 'fsync_path', fsync)
	return folders


def vault_wrong(job, expected):
	'''
	check_vault()'s lines on job's vault, but those of a version's root record when not run as root: the record is a trusted.*
	attribute, which uid 65534 (the container) cannot write, so every version reads as holding none there.
	'''
	lines = check_vault(job.job_vault, expected, set())
	return lines if os.geteuid() == 0 else [line for line in lines if not ("EntryView(kind='root', data=" in line and 'no record: ' in line)]


def called_from(name):
	'''
	An out_during() predicate that arms at a call of rv.fsync_vault_folder made by the function name: it runs in out_during()'s wrapper
	(calling()), so depth 1 is that wrapper and depth 2 the caller of rv.fsync_vault_folder.
	'''
	return lambda *args, **kwargs: sys._getframe(2).f_code.co_name == name


@pytest.mark.unit
def test_a_disk_out_at_the_flush_after_the_swap_fails_the_batch_after_flushing_both(r_job, fake_pool, monkeypatch):
	# FAILS: 0.55.8 commits, b's folder not flushed. A disk taken out of the vault pool's list, still mounted, for the flush of the job
	# vault's folder after current_version moves, and listed again as that flush ends, before the commit's check (pool_guard.require()).
	# 0.55.8's flush read the list itself and flushed a's folder alone, the check found the pool whole, and the list was placed over a
	# link not known to be on b. The flush now asks the pool's own check: it flushes the folder on a, and on b at its branch as the disk
	# is still mounted (FakePool.leave() keeps it in the mount table), then fails the batch with the record's text. The manifest names the
	# version and current_version is moved, the list still in its private folder; the next scan (finish_r_commit(), in the roll-forward
	# helper's attempt) flushes the folder on both disks and places it, and the vault reads right
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	expected = {0: snapshot_tree(r_job.monitor)}
	before, lists = committed_versions(r_job), lists_of(r_job)
	events = modify_big(r_job)
	expected[1] = snapshot_tree(r_job.monitor)
	folders = recording_folder_fsyncs(monkeypatch)
	real_swap, swapped, marks = rv.swap_current_version, [], []
	monkeypatch.setattr(rv, 'swap_current_version', lambda job_vault, text: swapped.append(text) or real_swap(job_vault, text))
	def after_the_swap(*args, **kwargs):
		if swapped:
			marks.append(len(folders))
		return bool(swapped)
	out = out_during(monkeypatch, fake_pool, r_job.vault, branches[1], 'fsync_vault_folder', after_the_swap)
	with pytest.raises(rv.PoolNotReady) as failure:
		backup_events(r_job, events, **KEPT)
	assert out == [(r_job.job_vault,)] and failure.value.reason == record_text(r_job.vault, branches[1])
	on_disks = [os.path.join(branch, r_job.job_name) for branch in branches]
	assert folders[marks[0]:] == on_disks
	version = swapped[0]
	assert manifest_version(r_job) == version and os.readlink(os.path.join(r_job.job_vault, 'current_version')) == version
	assert committed_versions(r_job) == before and lists_of(r_job) == lists
	assert [name for name in os.listdir(r_job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	del folders[:]
	roll_forward(r_job)
	assert committed_versions(r_job) == before + [os.path.join(r_job.job_vault, version)]
	assert all(folders.count(folder) >= 2 for folder in on_disks), folders
	assert not [name for name in os.listdir(r_job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	assert vault_wrong(r_job, expected) == []


@pytest.mark.unit
@pytest.mark.parametrize('unmounted', [False, True, 'listed'], ids=['still_mounted', 'unmounted_too', 'listed_and_unmounted'])
def test_a_disk_out_of_the_list_still_mounted_at_the_lists_placement_is_flushed(r_job, fake_pool, monkeypatch, capsys, unmounted):
	# FAILS: 0.55.8's flush at the list's placement, a backup's last act, read the list with b out and flushed a's folder alone, with no
	# line. Armed by its caller, place_change_list (0.55.8 passes it no committed keyword, so an arming by committed=True would never fire
	# there). A disk out of the list but still mounted is flushed through its branch: no WARNING, the version committed. One also
	# unmounted there cannot be flushed: one WARNING naming it, and the version is committed all the same, as it was before that flush.
	# listed_and_unmounted (Q52's plainest case, a pin on 83c04b0; by reading, 0.55.8 fails it: it flushed the folder on each branch the pool
	# lists, b's too (the fake keeps b's folder, where a real unmounted disk's bare mount point holds none, which it would pass over),
	# and logged nothing): b still in the pool's list and unmounted just as the flush runs: one WARNING naming b as not mounted, a's folder
	# flushed alone
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	before = committed_versions(r_job)
	events = modify_big(r_job)
	folders = recording_folder_fsyncs(monkeypatch)
	marks = []
	def placing(*args, **kwargs):
		# run in out_during()'s wrapper, as called_from()'s predicate is: depth 2 is the caller of rv.fsync_vault_folder
		if sys._getframe(2).f_code.co_name != 'place_change_list':
			return False
		marks.append(len(folders))
		if unmounted:
			fake_pool.drop(branches[1])
		return True
	if unmounted == 'listed':
		# b stays in the pool's list: the wrapper only unmounts it at the placement's call, as out_during() would take it out
		real_flush, out = rv.fsync_vault_folder, []
		def flushing(job_vault, *args, **kwargs):
			if not out and placing():
				out.append((job_vault,))
			return real_flush(job_vault, *args, **kwargs)
		monkeypatch.setattr(rv, 'fsync_vault_folder', flushing)
	else:
		out = out_during(monkeypatch, fake_pool, r_job.vault, branches[1], 'fsync_vault_folder', placing)
	capsys.readouterr()
	backup_events(r_job, events, **KEPT)
	text = capsys.readouterr().out
	assert out == [(r_job.job_vault,)] and len(committed_versions(r_job)) == len(before) + 1
	on_disks = [os.path.join(branch, r_job.job_name) for branch in branches]
	warnings = [line for line in text.splitlines() if 'Could not sync the folder of' in line]
	if unmounted == 'listed':
		placed, = [name for name in lists_of(r_job) if name.startswith(os.path.basename(committed_versions(r_job)[-1]) + '--')]
		assert folders[marks[0]:] == on_disks[:1]
		assert len(warnings) == 1 and warnings[0].split(' to disk: ')[0].endswith(f'Could not sync the folder of {os.path.join(r_job.job_vault, placed)}'), warnings
		assert branches[1] in warnings[0] and 'not mounted' in warnings[0], warnings
	elif unmounted:
		placed, = [name for name in lists_of(r_job) if name.startswith(os.path.basename(committed_versions(r_job)[-1]) + '--')]
		assert folders[marks[0]:] == on_disks[:1]
		assert len(warnings) == 1 and warnings[0].endswith(f'Could not sync the folder of {os.path.join(r_job.job_vault, placed)} to disk: '
			f'{record_text(r_job.vault, branches[1])}'), warnings
	else:
		assert folders[marks[0]:] == on_disks and warnings == []


@pytest.mark.unit
def test_a_disk_out_at_the_manifests_open_fails_with_the_pools_text(r_job, fake_pool, monkeypatch, capsys):
	# FAILS: 0.55.8 raises nothing there (its flush never sees b out), and the attempt goes on. The vault database's open flushes the job
	# vault's folder for its journal's name; it is the attempt's first fsync_vault_folder() call (the start's scan), so the predicate,
	# which only records its caller, arms on it. The attempt fails with the pool's text, as any step that meets the pool's problem does,
	# with no traceback (an OSError there reached the backuper's generic handler as one)
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	callers = []
	out = out_during(monkeypatch, fake_pool, r_job.vault, branches[1], 'fsync_vault_folder',
		lambda *args, **kwargs: not callers.append(sys._getframe(2).f_code.co_name))
	capsys.readouterr()
	control, thread, queue, lock = start_attempt(r_job, threading.Event())
	try:
		wait_until(lambda: control.failure is not None, timeout=10, message='the attempt did not fail')
		assert out == [(r_job.job_vault,)] and callers == ['_open']
		assert control.failure.reason == record_text(r_job.vault, branches[1])
	finally:
		control.fail('stop')
		thread.join(timeout=10)
	assert not thread.is_alive()
	text = printed(capsys)
	assert f'Job failed: {record_text(r_job.vault, branches[1])}' in text and 'Traceback' not in text


@pytest.mark.unit
def test_a_sync_error_beside_a_disk_out_logs_its_line_then_the_pools(r_job, fake_pool, monkeypatch, capsys):
	# FAILS: 0.55.8 raises a's EIO alone, an OSError, having tried a and c: b, out of the list and still mounted, is not seen. A pool of
	# a, b and c, b out of the list: a, c and b are each tried, then a's error is logged with its VAULT WRITE ERROR line, its disk named,
	# and PoolNotReady raised with the pool's text, so the operator sees both causes
	a, b, c = pool_vault(r_job, fake_pool, names=('a', 'b', 'c'))
	os.makedirs(r_job.job_vault)
	assert rv.pool_problem(r_job.job_vault) is None
	fake_pool.leave(r_job.vault, b)
	on = {branch: os.path.join(branch, r_job.job_name) for branch in (a, b, c)}
	folders = recording_folder_fsyncs(monkeypatch, failing=[on[a]])
	capsys.readouterr()
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.fsync_vault_folder(r_job.job_vault)
	assert failure.value.reason == record_text(r_job.vault, b)
	assert folders == [on[a], on[c], on[b]]
	error = OSError(errno.EIO, os.strerror(errno.EIO))
	lines = vault_write_errors(capsys.readouterr().out)
	assert len(lines) == 1 and lines[0].endswith(f'reverberator job {r_job.job_name} VAULT WRITE ERROR: disk {disk_of(on[a])} failed a sync '
		f'of the folder {on[a]} ({error})'), lines


@pytest.mark.unit
def test_a_sync_error_with_no_problem_of_the_pool_is_raised_naming_its_disk(r_job, fake_pool, monkeypatch, capsys):
	# FAILS on 9b52814: with the pool whole the kept error is raised as os.fsync gave it, an OSError that names no path ("[Errno 5] Input/output
	# error"), so the attempt's FAILED line says which folder was synced but not which disk failed it (the VAULT WRITE ERROR line, which does,
	# is logged only beside a problem of the pool). A pool of a, b and c, all listed and mounted, a's folder failing EIO: b's and c's are tried
	# all the same, and the OSError raised has the disk and the folder in its message and the errno of the failure; no such line is logged
	a, b, c = pool_vault(r_job, fake_pool, names=('a', 'b', 'c'))
	os.makedirs(r_job.job_vault)
	assert rv.pool_problem(r_job.job_vault) is None
	on = {branch: os.path.join(branch, r_job.job_name) for branch in (a, b, c)}
	folders = recording_folder_fsyncs(monkeypatch, failing=[on[a]])
	capsys.readouterr()
	with pytest.raises(OSError) as failure:
		rv.fsync_vault_folder(r_job.job_vault)
	assert folders == [on[a], on[b], on[c]]
	assert failure.value.errno == errno.EIO
	assert str(failure.value) == f'[Errno {errno.EIO}] disk {disk_of(on[a])} failed a sync of the folder {on[a]}: {os.strerror(errno.EIO)}'
	assert vault_write_errors(capsys.readouterr().out) == []


@pytest.mark.unit
def test_a_left_disks_mount_that_cannot_be_read_is_worded_as_that_not_as_a_failed_sync(r_job, fake_pool, monkeypatch, capsys):
	# FAILS on cefbb25: the statx of b's mount (b out of the list) that raises EIO was kept as the flush's error, so the VAULT WRITE ERROR
	# line said "disk <b> failed a sync of the folder <b's folder> ([Errno 5] ...)", though no sync ran on b. Here the line says the mount
	# of b cannot be read, with the errno's words, and no sync is named. A pool of a, b and c, b out of the list; the statx of b's look fails
	# only where the flush makes it (branch_mount(), the left disk's look from round 0.56.2, spec section 9: a stand-in of rv.statx_mount
	# selected by that frame, asserted reached; the pool's look reads the table too); a's and c's folders are flushed, then PoolNotReady with
	# the pool's text. Ported from a stand-in of mount_id_at(), which the flush asked before branch_mount() took the look
	a, b, c = pool_vault(r_job, fake_pool, names=('a', 'b', 'c'))
	os.makedirs(r_job.job_vault)
	assert rv.pool_problem(r_job.job_vault) is None
	fake_pool.leave(r_job.vault, b)
	on = {branch: os.path.join(branch, r_job.job_name) for branch in (a, b, c)}
	folders = recording_folder_fsyncs(monkeypatch)
	real, reached = rv.statx_mount, []
	def statx_mount(path):
		if path == b and sys._getframe(1).f_code is rv.branch_mount.__code__:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(rv, 'statx_mount', statx_mount)
	capsys.readouterr()
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.fsync_vault_folder(r_job.job_vault)
	assert failure.value.reason == record_text(r_job.vault, b)
	assert reached == [b] and folders == [on[a], on[c]]
	lines = vault_write_errors(capsys.readouterr().out)
	assert len(lines) == 1 and lines[0].endswith(f'reverberator job {r_job.job_name} VAULT WRITE ERROR: the mount of {b} cannot be read '
		f'({os.strerror(errno.EIO)}), so its folder was not synced'), lines
	assert 'failed a sync' not in lines[0]


@pytest.mark.unit
def test_a_placement_with_a_left_disks_mount_that_cannot_be_read_warns_the_pools_problem(r_job, fake_pool, monkeypatch, capsys):
	# FAILS on 886f027: a left disk whose mount could not be read kept its error but counted as reached, so the placement (committed, which
	# raises the pool's problem only for a disk the flush could not reach) raised that error alone: its WARNING said "[Errno 5] the mount of
	# <b> cannot be read: ...", with no VAULT WRITE ERROR line, and b out of the pool's list was not said. No sync ran on b: here the line
	# carries the mount's error and the placement's WARNING the pool's text, so both causes are seen. A pool of a, b and c, b out of the
	# list; the statx of b's look fails only where the flush makes it (branch_mount(), the left disk's look from round 0.56.2, spec section 9:
	# a stand-in of rv.statx_mount selected by that frame); the list is placed all the same. Ported from a stand-in of mount_id_at(), which
	# the flush asked before branch_mount() took the look
	a, b, c = pool_vault(r_job, fake_pool, names=('a', 'b', 'c'))
	os.makedirs(r_job.job_vault)
	assert rv.pool_problem(r_job.job_vault) is None
	fake_pool.leave(r_job.vault, b)
	on = {branch: os.path.join(branch, r_job.job_name) for branch in (a, b, c)}
	real, reached = rv.statx_mount, []
	def statx_mount(path):
		if path == b and sys._getframe(1).f_code is rv.branch_mount.__code__:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(rv, 'statx_mount', statx_mount)
	content = os.path.join(r_job.job_vault, 'V0--x.nsv')
	prepared = rv.prepare_change_list(content, [], pool=False, monitor_path='/m')
	# the placement's folder flushes alone: the private folder's own flush, in prepare_change_list(), comes before
	folders = recording_folder_fsyncs(monkeypatch)
	capsys.readouterr()
	rv.place_change_list(content, prepared)
	out = capsys.readouterr().out
	assert reached == [b] and folders == [on[a], on[c]] and os.path.isfile(content)
	lines = vault_write_errors(out)
	assert len(lines) == 1 and lines[0].endswith(f'reverberator job {r_job.job_name} VAULT WRITE ERROR: the mount of {b} cannot be read '
		f'({os.strerror(errno.EIO)}), so its folder was not synced'), lines
	warnings = [line for line in out.splitlines() if 'Could not sync the folder of' in line]
	assert len(warnings) == 1 and warnings[0].endswith(f'Could not sync the folder of {content} to disk: {record_text(r_job.vault, b)}'), warnings


@pytest.mark.unit
def test_the_restore_markers_flush_asks_no_pool_look(tmp_path, fake_pool, monkeypatch):
	# pin: a restore's marker is written in its target, which is no job vault and has no unit: its flush (fsync_target_folder(), 0.55.8's
	# body) reads the pool's list alone, with no look at the pool and no record. With b out of the list (the record knowing b) the marker
	# is written, the folder flushed on a; with b listed and holding no folder at the marker's place, b is passed over by its absence
	pool = str(tmp_path / 'pool')
	a, b = fake_pool.add(pool, ['a', 'b'])
	for place in (pool, a, b):
		os.makedirs(os.path.join(place, 'out', 'target'))
	target = os.path.join(pool, 'out', 'target')
	assert rv.pool_problem(target) is None
	looks = []
	real_look = rv.pool_look
	monkeypatch.setattr(rv, 'pool_look', lambda *args, **kwargs: looks.append(args) or real_look(*args, **kwargs))
	folders = recording_folder_fsyncs(monkeypatch)
	version = rv.KeptVersion(0, '/v/V0', 'V0', 0.0, 1, 1, '/v/V0.nsv')
	fake_pool.leave(pool, b)
	marker = rv.write_restore_marker(target, 'job', 'd', version, new=True)
	assert os.path.isfile(marker) and looks == []
	assert folders == [os.path.join(a, 'out', 'target'), os.path.join(a, 'out')]
	fake_pool.come_back(pool, b)
	shutil.rmtree(os.path.join(b, 'out', 'target'))
	del folders[:]
	rv.write_restore_marker(target, 'job', 'd', version)
	assert looks == [] and folders == [os.path.join(a, 'out', 'target'), os.path.join(b, 'out', 'target')]


@pytest.mark.unit
def test_the_flush_finds_its_unit_for_a_vault_path_spelled_with_a_double_slash(r_job, fake_pool, monkeypatch):
	# FAILS: 0.55.8's flush asks no look at the pool. The flush inside a batch finds the batch's unit by vault_unit_key(), which makes the
	# path absolute and normal as the unit's key is, so a Vault Path spelled with a double slash asks the pool's check with the state the
	# step's guard took (the unit's since), never a fresh look that would not compare the disks with the step's start
	pool_vault(r_job, fake_pool)
	base(r_job)
	looks = []
	real_look = rv.pool_look
	def look(path, since=None, *args, **kwargs):
		if sys._getframe(1).f_code.co_name == 'fsync_vault_folder':
			looks.append((path, since))
		return real_look(path, since, *args, **kwargs)
	monkeypatch.setattr(rv, 'pool_look', look)
	spelled = r_job._replace(vault=os.path.dirname(r_job.vault) + '//' + os.path.basename(r_job.vault))
	backup_events(spelled, modify_big(r_job), **KEPT)
	assert looks and any('//' in path for path, _ in looks), looks
	assert all(since is not None and since.pool == os.path.realpath(r_job.vault) for _, since in looks), looks


# ---- F2: a pool vault's handles open where the job vault is, so a job vault on a filesystem of its own on a branch (a mount
# nested under the branch, a btrfs subvolume) is synced through a handle of that filesystem. A symlink to a folder on /dev/shm
# stands in for the nested mount, as os.open() and os.stat() follow it to another st_dev

def synced_through(events):
	'''The real path each syncfs of events went through, as its fd was opened, in order.'''
	opened, paths = {}, []
	for event in events:
		if event[0] == 'open':
			opened[event[2]] = os.path.join(os.path.realpath(os.path.dirname(event[1])), os.path.basename(event[1]))
		elif event[0] == 'syncfs':
			paths.append(opened.get(event[1]))
	return paths


def own_filesystem_on_a_branch(job, fake_pool, other_filesystem):
	'''
	The vault of job on a fake pool of branches a and b, each holding the job vault, its folder on a a filesystem of its own:
	that folder.
	'''
	branches = fake_pool.add(job.vault, ['a', 'b'])
	own = fake_pool.add_mount(os.path.join(other_filesystem, 'own'))
	os.symlink(own, os.path.join(branches[0], job.job_name))
	os.makedirs(os.path.join(branches[1], job.job_name))
	return own


@pytest.mark.unit
def test_a_job_vault_on_a_filesystem_of_its_own_on_a_branch_commits(r_job, fake_pool, errseq, other_filesystem):
	# fails on main: every sync raises "is not on a filesystem this step opened", as the handle is the branch root's
	own = own_filesystem_on_a_branch(r_job, fake_pool, other_filesystem)
	base(r_job)
	before = committed_versions(r_job)
	errseq.events.clear()
	backup_events(r_job, modify_big(r_job), **KEPT)
	assert len(committed_versions(r_job)) == len(before) + 1
	# the commit flush synced both filesystems once each, the one of its own through the handle the unit opened at the job
	# vault's folder on a
	synced = [event for event in errseq.events if event[0] == 'syncfs']
	assert {event[3] for event in synced} == {os.stat(own).st_dev, os.stat(r_job.monitor).st_dev}
	assert all(event[4] == 0 for event in synced)
	assert os.path.join(fake_pool.branch_path('a'), r_job.job_name) in synced_through(errseq.events)
	assert open_folders(own) == []


@pytest.mark.unit
def test_a_write_error_on_a_branchs_own_filesystem_fails_the_batch(r_job, fake_pool, errseq, monkeypatch, capsys, other_filesystem):
	# fails on main: its sync raises "is not on a filesystem this step opened" (no write error is heard, no alert)
	own = own_filesystem_on_a_branch(r_job, fake_pool, other_filesystem)
	base(r_job)
	before = committed_versions(r_job)
	ran = at_the_commit_flush(monkeypatch, lambda: (errseq.fail(own), errseq.seen_elsewhere(own)))
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failed:
		backup_events(r_job, modify_big(r_job), **KEPT)
	assert ran
	# heard through the handle of that filesystem, opened before the batch wrote: one alert, naming the disk that failed (the
	# nested mount, not the healthy disk of the branch holding it; fails at 15b3108), and nothing commits
	lines = vault_write_errors(capsys.readouterr().out)
	assert len(lines) == 1 and f'disk {own} failed a sync' in lines[0], lines
	assert 'is not on a filesystem this step opened' not in failed.value.reason
	assert committed_versions(r_job) == before


def unmount_nested_disk(fake_pool, own, place):
	'''The disk of its own at place leaves the mount table, and the branch's folder at its place is the bare mount point.'''
	os.remove(place)
	os.mkdir(place)
	fake_pool.drop(own)


def mount_nested_disk(fake_pool, own, place):
	os.rmdir(place)
	os.symlink(own, place)
	fake_pool.mount(own)


@pytest.mark.unit
def test_a_batch_on_a_nested_vault_disk_fstab_names_that_is_not_mounted_fails_with_the_disk_named(r_job, fake_pool, errseq, other_filesystem):
	# pin: the guard of a scan and a batch, for a disk that drops while a batch runs; it held before the waits below. What a batch
	# writes into the bare mount point is hidden when the disk is mounted again, so the guard fails it whatever the waits did
	own = own_filesystem_on_a_branch(r_job, fake_pool, other_filesystem)
	place = os.path.join(fake_pool.branch_path('a'), r_job.job_name)
	write_fstab(place)
	base(r_job)
	pool = os.path.realpath(r_job.vault)
	# mounted: nothing is missing
	assert rv.vault_disk_problem(r_job.job_vault) is None
	before = committed_versions(r_job)
	unmount_nested_disk(fake_pool, own, place)
	assert rv.vault_disk_problem(r_job.job_vault) == f'disk {place} of pool {pool} is not mounted ({rv.FSTAB_PATH} names it)'
	with pytest.raises(rv.PoolNotReady) as failed:
		backup_events(r_job, modify_big(r_job), **KEPT)
	assert failed.value.args[0] == f'disk {place} of pool {pool} is not mounted ({rv.FSTAB_PATH} names it)'
	assert committed_versions(r_job) == before
	# it is mounted again: the job goes on
	mount_nested_disk(fake_pool, own, place)
	assert rv.vault_disk_problem(r_job.job_vault) is None
	backup_events(r_job, modify_big(r_job), **KEPT)
	assert len(committed_versions(r_job)) == len(before) + 1


def start_attempt(job, flag):
	'''A backuper as a start runs it, its watches in place, on a fresh queue and its own JobControl: (control, thread, queue, lock).'''
	queue, lock = rv.ChangeEventQueue(job.monitor), threading.Lock()
	ready = threading.Event()
	ready.set()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	startup = rv.JobStartup(job.job_name, job.monitor)
	startup.watching.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, ready),
		kwargs=dict(startup=startup, job=control, keep_n_versions=0), daemon=True)
	thread.start()
	return control, thread, queue, lock


def printed(capsys):
	out = capsys.readouterr()
	return out.out + out.err


def waits_for_the_job_vault(control, job, reason):
	'''Whether the job's one wait now is for its job vault, with reason.'''
	return [wait[1:3] for wait in control._waits] == [[job.job_vault, reason]]


@pytest.mark.unit
def test_an_attempt_waits_for_a_nested_vault_disk_fstab_names_that_is_not_mounted(r_job, fake_pool, errseq, other_filesystem, capsys):
	# fails at 5bfa874: the waits ask about the rule's Vault Path, whose place on each branch lies above the disk's mount point, so
	# none holds the job: the start's scan raises PoolNotReady, the attempt fails, and run_job() retries after its delay (60 s,
	# doubling to an hour) with a FAILED alert each time, the job down for what is left of the delay once the disk is back
	own = own_filesystem_on_a_branch(r_job, fake_pool, other_filesystem)
	place = os.path.join(fake_pool.branch_path('a'), r_job.job_name)
	write_fstab(place)
	base(r_job)
	pool = os.path.realpath(r_job.vault)
	before = committed_versions(r_job)
	# a change the start's full comparison backs up once the disk is back
	modify_big(r_job)
	unmount_nested_disk(fake_pool, own, place)
	capsys.readouterr()
	control, thread, queue, lock = start_attempt(r_job, threading.Event())
	reason = f'disk {place} of pool {pool} is not mounted ({rv.FSTAB_PATH} names it)'
	try:
		# the job waits for the job vault, with the disk's reason, and stays in the wait: it does not fail, log a FAILED line or commit
		wait_until(lambda: waits_for_the_job_vault(control, r_job, reason) or control.failure is not None, timeout=10,
			message='the attempt never waited for the job vault')
		assert control.failure is None, f'the attempt failed instead of waiting: {control.failure.reason}'
		time.sleep(0.5)
		assert thread.is_alive() and control.failure is None and waits_for_the_job_vault(control, r_job, reason)
		text = printed(capsys)
		assert 'FAILED' not in text and 'Job failed' not in text and 'Cannot scan the vault' not in text
		assert committed_versions(r_job) == before
		# it is mounted again: the wait ends and the start backs up the change
		mount_nested_disk(fake_pool, own, place)
		wait_for_committed_count(r_job, len(before) + 1)
		assert control.failure is None and control._waits == []
		text = printed(capsys)
		assert 'FAILED' not in text and 'Job failed' not in text
	finally:
		control.fail('stop')
		thread.join(timeout=10)
	assert not thread.is_alive()


@pytest.mark.unit
def test_a_batch_waits_for_a_nested_vault_disk_fstab_names_that_goes_out_while_the_job_idles(r_job, fake_pool, errseq, other_filesystem, capsys):
	# fails at 5bfa874: the batch's waits, which share one read of the mount table, ask about the Vault Path alone, so the batch
	# begins, and its guard, which sees the disk, fails the attempt with PoolNotReady instead of the batch waiting
	own = own_filesystem_on_a_branch(r_job, fake_pool, other_filesystem)
	place = os.path.join(fake_pool.branch_path('a'), r_job.job_name)
	write_fstab(place)
	base(r_job)
	pool = os.path.realpath(r_job.vault)
	modify_big(r_job)
	flag = threading.Event()
	control, thread, queue, lock = start_attempt(r_job, flag)
	reason = f'disk {place} of pool {pool} is not mounted ({rv.FSTAB_PATH} names it)'
	try:
		# the start's full comparison backs up the change; the job idles
		wait_until(control.committed.is_set, timeout=10, message='the start never committed')
		before = committed_versions(r_job)
		assert len(before) == 2
		# the disk goes out, then a change comes
		unmount_nested_disk(fake_pool, own, place)
		capsys.readouterr()
		put_text(r_job.monitor, 'small.txt', 's1')
		with lock:
			queue.append(rv.ChangeEvent(time.monotonic(), False, 'modify', os.path.join(r_job.monitor, 'small.txt'), None))
		flag.set()
		wait_until(lambda: waits_for_the_job_vault(control, r_job, reason) or control.failure is not None, timeout=10,
			message='the batch never waited for the job vault')
		assert control.failure is None, f'the batch failed instead of waiting: {control.failure.reason}'
		time.sleep(0.5)
		assert thread.is_alive() and control.failure is None and waits_for_the_job_vault(control, r_job, reason)
		text = printed(capsys)
		assert 'FAILED' not in text and 'Job failed' not in text
		assert committed_versions(r_job) == before
		# it is mounted again: the batch goes on
		mount_nested_disk(fake_pool, own, place)
		wait_for_committed_count(r_job, 3)
		assert control.failure is None and control._waits == []
	finally:
		control.fail('stop')
		thread.join(timeout=10)
	assert not thread.is_alive()


@pytest.mark.unit
def test_a_nested_disk_fstab_names_says_so_beside_a_branch_that_is_out(r_job, fake_pool):
	# the nested disk's text carries "(/etc/fstab names it)", as the reason of a disk off a pool does; a branch that is out has none
	a, b = fake_pool.add(r_job.vault, ['a', 'b'])
	place = os.path.join(b, r_job.job_name)
	os.makedirs(place)
	write_fstab(place)
	pool = os.path.realpath(r_job.vault)
	assert rv.vault_disk_problem(r_job.job_vault) == f'disk {place} of pool {pool} is not mounted ({rv.FSTAB_PATH} names it)'
	fake_pool.drop(a)
	assert rv.vault_disk_problem(r_job.job_vault) == f'disk {a} of pool {pool} is not mounted; disk {place} of pool {pool} is not mounted ({rv.FSTAB_PATH} names it)'


@pytest.mark.unit
def test_a_job_vault_made_later_under_a_nested_mount_is_synced_through_its_parents_handle(tmp_path, fake_pool, errseq, monkeypatch, other_filesystem):
	# fails on main: its handle is the branch root's, on another filesystem, so the sync raises "is not on a filesystem this step
	# opened"
	root = str(tmp_path / 'r')
	job = create_job(root)
	# the vault a folder of a pool; on branch a the folder above the job vault, mnt, is a filesystem of its own, without the job
	# vault when the unit opens; on b the job vault is there
	branches = fake_pool.add(str(tmp_path / 'pool'), ['a', 'b'])
	vault = str(tmp_path / 'pool' / 'mnt')
	job = job._replace(vault=vault, job_vault=os.path.join(vault, job.job_name))
	os.makedirs(job.vault)
	nested = os.path.join(other_filesystem, 'mnt')
	os.makedirs(nested)
	os.symlink(nested, os.path.join(branches[0], 'mnt'))
	os.makedirs(os.path.join(branches[1], 'mnt', job.job_name))
	base(job)
	before = committed_versions(job)
	# a copy lands on a, where the job vault was not yet: its folder is made on the nested filesystem
	ran = at_the_commit_flush(monkeypatch, lambda: os.makedirs(os.path.join(nested, job.job_name)))
	errseq.events.clear()
	backup_events(job, modify_big(job), **KEPT)
	assert ran and len(committed_versions(job)) == len(before) + 1
	# synced through the handle opened at a/mnt, no error
	assert all(event[4] == 0 for event in errseq.events if event[0] == 'syncfs')
	assert os.path.join(branches[0], 'mnt') in synced_through(errseq.events)


@pytest.mark.unit
def test_the_nearest_existing_folder_stops_at_the_branch(tmp_path):
	branch = str(tmp_path / 'branch')
	os.makedirs(os.path.join(branch, 'x'))
	put_text(branch, 'x/file', 'f')
	# nothing of rel there: the branch itself
	assert rv.nearest_existing_folder(branch, 'vault/job') == branch
	# a file at rel's place: its parent
	assert rv.nearest_existing_folder(branch, 'x/file') == os.path.join(branch, 'x')
	assert rv.nearest_existing_folder(branch, 'x/file/below') == os.path.join(branch, 'x')
	# the folder itself when it is there
	assert rv.nearest_existing_folder(branch, 'x') == os.path.join(branch, 'x')
	# never above the branch, even when the branch itself is not there
	gone = str(tmp_path / 'gone')
	assert rv.nearest_existing_folder(gone, 'vault/job') == gone


# ---- 5, in the VM: a disk swapped at its mount point, off a pool and on one (root, to mount a tmpfs)

def swapped_sync_fails(job, disk, folder, capsys):
	'''A unit opened, a sync through it, the disk at folder swapped and the job vault made again there: the next sync raises, naming it.'''
	with vault_unit(job.job_vault):
		assert rv.sync_vault_filesystems(job.job_vault, job.job_name) == {}
		capsys.readouterr()
		disk.swap()
		os.makedirs(folder)
		with pytest.raises(OSError) as failed:
			rv.sync_vault_filesystems(job.job_vault, job.job_name)
	assert f'{folder} is not on a filesystem this step opened' in str(failed.value)
	# no write error, so no alert
	assert vault_write_errors(capsys.readouterr().out) == []


@pytest.mark.privileged
@needs_mount
def test_a_disk_swapped_at_the_vaults_mount_point_fails_the_sync(tmp_path, errseq, capsys):
	with ScratchTmpfs(str(tmp_path / 'disk')) as disk:
		job = create_job(disk.folder)
		os.makedirs(job.job_vault)
		swapped_sync_fails(job, disk, job.job_vault, capsys)


@pytest.mark.privileged
@needs_mount
def test_a_disk_swapped_at_a_branchs_mount_point_fails_the_sync(r_job, fake_pool, errseq, capsys):
	branches = fake_pool.add(r_job.vault, ['a', 'b'])
	with ScratchTmpfs(branches[0]) as disk:
		for branch in branches:
			os.makedirs(os.path.join(branch, r_job.job_name), exist_ok=True)
		swapped_sync_fails(r_job, disk, os.path.join(branches[0], r_job.job_name), capsys)


# ---- 6. a one-file batch off a pool

@pytest.mark.unit
def test_a_one_file_batch_opens_one_handle_before_its_copy_and_syncs_once(r_job, errseq, monkeypatch):
	base(r_job)
	stacks = []
	real_table = rv.read_mount_table
	def table(*args, **kwargs):
		frame, names = sys._getframe(1), []
		while frame is not None:
			names.append(frame.f_code.co_qualname)
			frame = frame.f_back
		stacks.append(names)
		return real_table(*args, **kwargs)
	monkeypatch.setattr(rv, 'read_mount_table', table)
	real_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: errseq.events.append(('copy', source)) or real_command(source, dest))
	errseq.events.clear()
	backup_events(r_job, modify_big(r_job), **KEPT)
	events = errseq.events
	synced = [event for event in events if event[0] == 'syncfs']
	assert len(synced) == 1 and synced[0][4] == 0
	handle = synced[0][1]
	opened = [index for index, event in enumerate(events) if event[0] == 'open' and event[2] == handle and os.path.realpath(event[1]) == os.path.realpath(r_job.job_vault)]
	first_copy = next(index for index, event in enumerate(events) if event[0] == 'copy')
	sync_at = events.index(synced[0])
	# the handle was opened before the first copy and not closed until the sync was done
	assert opened and opened[-1] < first_copy
	assert ('close', handle) not in events[opened[-1]:sync_at]
	assert ('close', handle) in events[sync_at:]
	# no mount table read for the unit or its sync
	assert stacks and not [stack for stack in stacks if any(name.startswith(('VaultUnit.', 'sync_vault_filesystems', 'flush_vault_disks')) for name in stack)]
	assert open_folders(r_job.job_vault) == []
	# and closed when the batch raises
	def cut(*args, **kwargs):
		raise rv.JobFailure('cut')
	monkeypatch.setattr(rv, 'prepare_change_list', cut)
	put_text(r_job.monitor, 'small.txt', 's2')
	with pytest.raises(rv.JobFailure):
		backup_events(r_job, [(False, 'modify', 'small.txt', None)], **KEPT)
	assert open_folders(r_job.job_vault) == []


# ---- 7, 8, 10. the roll-forward copies again what the cut batch wrote

class Cut(BaseException):
	'''A kill at this point of a batch: nothing after it runs.'''


def cut_before_the_commit(job, events, monkeypatch, **options):
	'''
	A batch of events cut once its copies are placed and its replay done, as its change list is about to be written, before its
	commit point: what its tree holds stays for the roll-forward. (A kill before the commit flush, or a failed one, leaves the
	same tree; 0.55.2 skips that flush where a comparison synced after the last copy, and reaches this point either way.)
	'''
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(Cut):
			backup_events(job, events, **KEPT, **options)


def tree_of(job):
	'''The folder of the cut batch's tree: the version folder with no list, past the newest.'''
	names = [name for name in os.listdir(job.job_vault) if version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name))]
	newest = max(names, key=version_number)
	assert os.path.join(job.job_vault, newest) not in committed_versions(job)
	return os.path.join(job.job_vault, newest)


def overwrite_middle(path):
	'''Its middle overwritten, keeping its size, mtime and last 64 KiB: what a lost write shows no read-back of the tail.'''
	st = os.lstat(path)
	assert st.st_size > 2 * TAIL
	with open(path, 'r+b') as f:
		f.seek(TAIL // 2)
		f.write(b'X' * (st.st_size - TAIL - TAIL // 2))
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def all_nul(path):
	'''All NUL at its size and mtime: what a checkpoint that kept a new file's size and not its data leaves.'''
	st = os.lstat(path)
	with open(path, 'r+b') as f:
		f.write(bytes(st.st_size))
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def recording_reads_and_copies(monkeypatch):
	'''
	(the rels read back from the vault to be recorded checked, the sources copied), from now on. The record a commit makes of its
	own new copy reads it too (record_dirty_entries()), and is no read-back.
	'''
	reads, copies = [], []
	real_read, real_command = rv.read_vault_record, rv.copy_command
	def read(version_path, rel, known=None):
		if not sys._getframe(1).f_code.co_qualname.startswith('record_dirty_entries.'):
			reads.append(rel)
		return real_read(version_path, rel, known)
	monkeypatch.setattr(rv, 'read_vault_record', read)
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: copies.append(source) or real_command(source, dest))
	return reads, copies


def roll_forward(job, **options):
	'''The next attempt: the scan finds the cut batch's tree, and its first batch, the start's full comparison, rolls it forward.'''
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, matched_since=time.time_ns(),
		only_sync_attributes=options.get('only_sync_attributes', False), keep_n_versions=0, backup_size_limit='0')
	manifest.close()
	assert committed is True


def first_batch(job, info):
	'''The daemon's first batch after its start: it reuses the start's scan (do_backup() with a vaultInfo).'''
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, matched_since=time.time_ns(),
		only_sync_attributes=False, keep_n_versions=0, backup_size_limit='0', vaultInfo=info)
	manifest.close()
	return committed


def folders_numbered(job, number):
	'''The version folders of job's vault with this number, committed or not.'''
	return sorted(name for name in os.listdir(job.job_vault) if version_number(name) == number and os.path.isdir(os.path.join(job.job_vault, name)))


def read_bytes(path):
	with open(path, 'rb') as f:
		return f.read()


@pytest.mark.unit
def test_the_roll_forward_copies_again_what_the_cut_batch_wrote_over(r_job, monkeypatch):
	base(r_job)
	cut_before_the_commit(r_job, modify_big(r_job), monkeypatch)
	tree = tree_of(r_job)
	overwrite_middle(os.path.join(tree, 'big.txt'))
	reads, copies = recording_reads_and_copies(monkeypatch)
	roll_forward(r_job)
	assert 'big.txt' not in reads
	assert os.path.join(r_job.monitor, 'big.txt') in copies
	assert read_bytes(os.path.join(committed_versions(r_job)[-1], 'big.txt')) == read_bytes(os.path.join(r_job.monitor, 'big.txt'))


@pytest.mark.unit
def test_the_roll_forward_copies_again_a_file_an_attribute_change_copied(r_job, monkeypatch):
	# Only Sync Attributes off: a chmod copies the file, which the cut batch records before its copy
	data = b''.join(f'z{i:07d}\n'.encode() for i in range(8192)) + bytes(128 * 1024)
	path = os.path.join(r_job.monitor, 'zeros.bin')
	with open(path, 'wb') as f:
		f.write(data)
	put_text(r_job.monitor, 'small.txt', 's0')
	run_backup(r_job, only_sync_attributes=False, **KEPT)
	os.chmod(path, 0o600)
	cut_before_the_commit(r_job, [(False, 'attrib', 'zeros.bin', None)], monkeypatch, only_sync_attributes=False)
	tree = tree_of(r_job)
	all_nul(os.path.join(tree, 'zeros.bin'))
	reads, copies = recording_reads_and_copies(monkeypatch)
	roll_forward(r_job, only_sync_attributes=False)
	assert 'zeros.bin' not in reads and path in copies
	assert read_bytes(os.path.join(committed_versions(r_job)[-1], 'zeros.bin')) == data


@pytest.mark.unit
def test_the_roll_forward_over_a_rebuilt_manifest_copies_again_what_the_cut_batch_made(r_job, monkeypatch):
	base(r_job)
	put_text(r_job.monitor, 'new.txt', big_text('n1'))
	os.rename(os.path.join(r_job.monitor, 'small.txt'), os.path.join(r_job.monitor, 'moved.txt'))
	cut_before_the_commit(r_job, [(False, 'create', 'new.txt', None), (False, 'move', 'moved.txt', 'small.txt')], monkeypatch)
	tree = tree_of(r_job)
	assert os.path.isfile(os.path.join(tree, 'moved.txt')) and not os.path.lexists(os.path.join(tree, 'small.txt'))
	overwrite_middle(os.path.join(tree, 'new.txt'))
	# the manifest is lost before the retry
	for name in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
		if os.path.lexists(os.path.join(r_job.job_vault, name)):
			os.remove(os.path.join(r_job.job_vault, name))
	reads, copies = recording_reads_and_copies(monkeypatch)
	rebuilt = []
	real_rebuild = rv.VaultManifest.rebuild
	monkeypatch.setattr(rv.VaultManifest, 'rebuild', lambda self, *args, **kwargs: rebuilt.append(kwargs.get('tree_path')) or real_rebuild(self, *args, **kwargs))
	roll_forward(r_job)
	assert tree in rebuilt
	assert 'new.txt' not in reads and 'moved.txt' not in reads
	assert {os.path.join(r_job.monitor, rel) for rel in ('new.txt', 'moved.txt')} <= set(copies)
	newest = committed_versions(r_job)[-1]
	for rel in ('new.txt', 'moved.txt'):
		assert read_bytes(os.path.join(newest, rel)) == read_bytes(os.path.join(r_job.monitor, rel)), rel


# a file that took the place of an entry of another kind: what the cut batch recorded there is a link, a folder, or (for what is
# new under a folder that took a file's place) nothing, and the comparison must not read the file back for any of them. Each
# shape is cut, its file's middle overwritten, and rolled forward with the manifest standing and with it lost.
# On 5b93a71: link_to_file fails in both manifest states, and folder_to_file, file_to_folder and dirlink_to_folder fail with the
# manifest lost (the roll-forward kept only recorded regular files, and new_in_tree() skipped a name both folders list); those three
# with the manifest standing pass there, and pin that the comparison finds a create where a row of another kind stands.
# dirlink_to_folder is the one that needs new_in_tree() to tell a user's link to a folder from a real folder (kind_at(twin) == 'd',
# not isdir()): a twin that is a link to a folder must still be new, and with isdir() its lost-manifest case reads y/f back.
KIND_SHAPES = {
	# a user's link replaced by a file: the file is the new tree's x
	'link_to_file': dict(file='x', events=[(False, 'delete', 'x', None), (False, 'create', 'x', None)]),
	# a folder (with a file in it) replaced by a file
	'folder_to_file': dict(file='d', events=[(False, 'delete', 'd/inner.txt', None), (True, 'delete', 'd', None), (False, 'create', 'd', None)]),
	# a file replaced by a folder holding a new file
	'file_to_folder': dict(file='small.txt/a', events=[(False, 'delete', 'small.txt', None), (True, 'create', 'small.txt', None), (False, 'create', 'small.txt/a', None)]),
	# a user's link to a folder (y -> d) replaced by a folder holding a new file
	'dirlink_to_folder': dict(file='y/f', events=[(False, 'delete', 'y', None), (True, 'create', 'y', None), (False, 'create', 'y/f', None)]),
}


def change_kind(job, shape):
	base_files = {'big.txt': big_text('b0'), 'small.txt': 's0', 'd/inner.txt': 'i0'}
	for rel, text in base_files.items():
		put_text(job.monitor, rel, text)
	os.symlink('small.txt', os.path.join(job.monitor, 'x'))
	os.symlink('d', os.path.join(job.monitor, 'y'))
	run_backup(job, **KEPT)
	if shape == 'folder_to_file':
		shutil.rmtree(os.path.join(job.monitor, 'd'))
	elif shape == 'file_to_folder':
		os.remove(os.path.join(job.monitor, 'small.txt'))
	else:
		# a link of either kind goes
		os.remove(os.path.join(job.monitor, 'x' if shape == 'link_to_file' else 'y'))
	put_text(job.monitor, KIND_SHAPES[shape]['file'], big_text('n1'))
	return KIND_SHAPES[shape]['events']


def lose_the_manifest(job):
	for name in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
		if os.path.lexists(os.path.join(job.job_vault, name)):
			os.remove(os.path.join(job.job_vault, name))


def lose_the_manifest_on_a_pool(job):
	'''
	The vault database lost on a pool, as the vault is once its refusal's way out is taken: removed with its journal, then an empty file in
	its place (round 0.56: a vault on a pool with versions and no database is refused, as a disk out of the pool's list can hide it, and the
	empty file reads as a database recording nothing, as the one the open makes over a lost database).
	'''
	lose_the_manifest(job)
	open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()


def recording_rebuilds(monkeypatch):
	'''The tree_path of each rebuild of the manifest from now on: a roll-forward over a lost manifest rebuilds it from the cut batch's tree.'''
	rebuilt = []
	real = rv.VaultManifest.rebuild
	monkeypatch.setattr(rv.VaultManifest, 'rebuild', lambda self, version_path, tree_path=None, **kwargs: rebuilt.append(tree_path) or real(self, version_path, tree_path, **kwargs))
	return rebuilt


def contents_of(root):
	'''What a tree holds, nothing followed: {rel: ('l', text) | ('d',) | ('f', bytes)}, the daemon's own files left out.'''
	found = {}
	for folder, folders, files in os.walk(root):
		for name in folders + files:
			path = os.path.join(folder, name)
			rel = os.path.relpath(path, root)
			if rel.startswith('.reverberator'):
				continue
			found[rel] = ('l', os.readlink(path)) if os.path.islink(path) else ('d',) if os.path.isdir(path) else ('f', read_bytes(path))
	return found


@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['standing', 'lost'])
@pytest.mark.parametrize('shape', sorted(KIND_SHAPES))
def test_the_roll_forward_copies_again_a_file_that_took_the_place_of_another_kind(r_job, monkeypatch, shape, manifest):
	events = change_kind(r_job, shape)
	cut_before_the_commit(r_job, events, monkeypatch)
	tree = tree_of(r_job)
	rel = KIND_SHAPES[shape]['file']
	assert os.path.isfile(os.path.join(tree, rel)) and not os.path.islink(os.path.join(tree, rel))
	overwrite_middle(os.path.join(tree, rel))
	if manifest == 'lost':
		lose_the_manifest(r_job)
	rebuilt = recording_rebuilds(monkeypatch)
	reads, copies = recording_reads_and_copies(monkeypatch)
	roll_forward(r_job)
	# a lost manifest is rebuilt from the tree (test 10's case), and a standing one is not
	assert bool([tree_path for tree_path in rebuilt if tree_path]) == (manifest == 'lost')
	source = os.path.join(r_job.monitor, rel)
	assert rel not in reads
	assert source in copies
	newest = committed_versions(r_job)[-1]
	assert os.path.isfile(os.path.join(newest, rel)) and not os.path.islink(os.path.join(newest, rel))
	assert read_bytes(os.path.join(newest, rel)) == read_bytes(source)


# ---- the roll-forward over a lost manifest reaches through no link
# On c661652 both fail with the manifest lost and pass with it standing (pins): new_in_tree() listed what a link of the tree led to, as a
# link stood where a recorded real folder was (a: ELOOP, for a link naming its own place), and the roll-forward took each recorded
# name under a link of the monitored tree for a regular file of that tree and replayed it as a modify (b: d/inner.txt copied).

@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['standing', 'lost'])
def test_the_roll_forward_commits_over_the_link_a_cut_exchange_left_in_a_folders_place(r_job, monkeypatch, manifest):
	# a folder deleted is recorded by swapping it with the previous version's forward link, which is then unlinked: a cut between leaves
	# the tree holding at the folder's name a link whose text names its own place (TreeWriter.exchange_in()'s docstring; test_r_scan.py
	# builds the same state). With the manifest lost, new_in_tree() listed it (ELOOP) and no attempt could commit; standing, it is a pin.
	# The folder holds a subfolder too, so d/ and d/sub/ are both recorded: without new_in_tree()'s real_folders_to() half of its guard,
	# kind_at(tree/d/sub) follows the link (ELOOP) even if the folder's own kind were checked
	put_text(r_job.monitor, 'd/sub/k.txt', 'k0')
	base(r_job)
	shutil.rmtree(os.path.join(r_job.monitor, 'd'))
	cut_before_the_commit(r_job, [(False, 'delete', 'd/inner.txt', None), (False, 'delete', 'd/sub/k.txt', None), (True, 'delete', 'd/sub', None), (True, 'delete', 'd', None)], monkeypatch)
	tree = tree_of(r_job)
	# the batch recorded the folder in the previous version, and the tree holds nothing at its name until the link goes there
	previous = committed_versions(r_job)[-1]
	assert not os.path.lexists(os.path.join(tree, 'd')) and os.path.isfile(os.path.join(previous, 'd', 'inner.txt'))
	assert os.path.isdir(os.path.join(previous, 'd', 'sub')) and not os.path.islink(os.path.join(previous, 'd', 'sub'))
	os.symlink(rv.forward_text('d', os.path.basename(tree)), os.path.join(tree, 'd'))
	if manifest == 'lost':
		lose_the_manifest(r_job)
	rebuilt = recording_rebuilds(monkeypatch)
	roll_forward(r_job)
	assert bool([tree_path for tree_path in rebuilt if tree_path]) == (manifest == 'lost')
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)
	assert 'd' not in contents_of(committed_versions(r_job)[-1])


@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['standing', 'lost'])
def test_the_roll_forward_copies_nothing_a_link_of_the_monitored_tree_leads_to(r_job, monkeypatch, manifest, tmp_path, capsys):
	# a folder moved out and an absolute link put in its place: the monitored d/inner.txt is a regular file through the link, and is
	# no entry of the monitored tree. Nothing of what the link leads to is copied, whatever its size. With the manifest standing, the
	# replay of the delete of each row under the link finds the version holds nothing there but through the link: the rows go, and no
	# error line is logged (before, one "Not removing ..." per row, though the version came out right)
	base(r_job)
	outside = tmp_path / 'outside'
	outside.mkdir()
	shutil.move(os.path.join(r_job.monitor, 'd'), str(outside / 'd'))
	put_text(str(outside), 'd/extra.txt', big_text('x0'))
	os.symlink(str(outside / 'd'), os.path.join(r_job.monitor, 'd'))
	cut_before_the_commit(r_job, [(True, 'delete', 'd', None), (False, 'create', 'd', None)], monkeypatch)
	if manifest == 'lost':
		lose_the_manifest(r_job)
	reads, copies = recording_reads_and_copies(monkeypatch)
	capsys.readouterr()
	roll_forward(r_job)
	assert [line for line in capsys.readouterr().out.splitlines() if line.startswith('[ERROR]')] == []
	assert [source for source in copies if source.startswith(os.path.join(r_job.monitor, 'd') + os.sep)] == []
	newest = committed_versions(r_job)[-1]
	assert contents_of(newest) == contents_of(r_job.monitor)
	assert contents_of(newest)['d'] == ('l', str(outside / 'd'))


# ---- F1: the scan makes a cut batch's tree version n's again (put_back_recorded()), before anything reads its rows

class InnerDisk:
	'''
	The monitored folder disk as an inner mount of a fake mount table. Unmounted, its folder is the empty one it leaves, and what it
	held waits at aside.
	'''
	def __init__(self, job, monkeypatch, aside):
		self.job, self.monkeypatch, self.aside = job, monkeypatch, aside
		self.folder = os.path.join(job.monitor, 'disk')
		os.makedirs(self.folder, exist_ok=True)
		self.table('disk/')

	def table(self, *rels):
		table = [('/', ('1',))] + [(os.path.join(self.job.monitor, rel.rstrip('/')), (rel,)) for rel in rels]
		self.monkeypatch.setattr(rv, 'current_mount_table', lambda: table)

	def unmount(self):
		os.rename(self.folder, self.aside)
		os.mkdir(self.folder)
		self.table()

	def mount(self):
		os.rmdir(self.folder)
		os.rename(self.aside, self.folder)
		self.table('disk/')


def an_attribute_copy_cut(job, monkeypatch, tmp_path):
	'''
	A file on the inner disk, backed up and read back checked (as after any restart of the daemon, the full comparison reads the copies
	back); then a chmod, which with Only Sync Attributes off copies the file, in a batch cut after the copy, whose bytes did not reach
	the disk (NUL at its size and mtime, as after an f2fs checkpoint). (the InnerDisk, the monitored file, its bytes, version n's
	folder, the file's row in version n)
	'''
	data = b''.join(f'z{i:07d}\n'.encode() for i in range(40000))
	disk = InnerDisk(job, monkeypatch, os.path.join(str(tmp_path), 'aside'))
	path = os.path.join(disk.folder, 'file.bin')
	with open(path, 'wb') as f:
		f.write(data)
	put_text(job.monitor, 'a.txt', 'a0')
	run_backup(job, only_sync_attributes=False, **KEPT)
	run_backup(job, only_sync_attributes=False, **KEPT)
	assert len(committed_versions(job)) == 1
	row = rows(job)['disk/file.bin']
	assert row.unchecked == 0
	os.chmod(path, 0o600)
	cut_before_the_commit(job, [(False, 'attrib', 'disk/file.bin', None)], monkeypatch, only_sync_attributes=False)
	copy = os.path.join(tree_of(job), 'disk', 'file.bin')
	assert os.lstat(copy).st_nlink == 1, 'the cut batch placed its own copy'
	all_nul(copy)
	return disk, path, data, committed_versions(job)[-1], row


def unreadable_below(monkeypatch, folder):
	'''
	Every look into folder fails with EACCES (its open for a listing, and an lstat of anything in it), as a folder of mode 000 does for
	a user other than root, while the folder itself can still be looked at. A real mode 000 would not do: root reads it, and a daemon
	run as uid 65534 gives its own copy of the folder that mode and then cannot measure its own version. The walk opens a folder with
	os.open() before it lists it, which is where a folder of mode 000 refuses a user other than root. The list returned holds the
	folder once for each such open of it refused (the walk's own, not a listing of its path by os.scandir(), which is refused too),
	which a test asserts, as a stand-in the walk no longer meets would deny nothing.
	'''
	real_lstat = os.lstat
	inside = folder + os.sep
	opens_refused = []
	def denied(path):
		raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
	on_folder_open(monkeypatch, folder, lambda: denied(folder))
	# installed after the denial, so it runs first: it counts the walk's opens, which the denial then refuses
	on_folder_open(monkeypatch, folder, lambda: opens_refused.append(folder), by_path=False)
	def lstat(path, *args, **kwargs):
		if isinstance(path, str) and path.startswith(inside):
			denied(path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	return opens_refused


@pytest.mark.unit
def test_unreadable_below_counts_the_walks_open_and_not_a_listing_of_the_path(tmp_path, monkeypatch):
	# the list it returns is what two tests assert to say the roll-forward's walk met the folder: a listing of the folder by path is
	# refused too, and must not be counted for the walk's
	folder = tmp_path / 'd'
	folder.mkdir()
	refused = unreadable_below(monkeypatch, str(folder))
	with pytest.raises(PermissionError):
		os.scandir(str(folder))
	assert refused == []
	errors = []
	assert list(rv.iter_tree_entries(str(folder), errors=errors)) == []
	assert refused == [str(folder)] and [type(error) for _, error in errors] == [PermissionError]


@pytest.mark.unit
@pytest.mark.parametrize('mount', ['stays', 'paused_at_the_retry', 'goes_during_the_walk', 'unreadable_folder'])
def test_a_cut_batchs_file_the_roll_forward_cannot_copy_again_holds_version_ns_entry(r_job, monkeypatch, tmp_path, mount):
	# At the retry the roll-forward cannot copy the cut batch's file again: its inner mount is not mounted yet, it goes during the
	# roll-forward's walk (drop_unmounted_entries() drops the forced modify), or its monitored folder cannot be read
	# (unreadable_below(): what a folder of mode 000 is to a user other than root). The scan put version n's entry back at the
	# name, so the newest version holds version n's inode under version n's row, and the next full comparison, the mount back, reads
	# nothing back and copies the file. 'stays' is a pin: the roll-forward copies the file again. The other three fail on 82732dd:
	# the newest version holds the cut copy, all NUL, under a row marked unchecked
	disk, path, data, previous, row = an_attribute_copy_cut(r_job, monkeypatch, tmp_path)
	if mount == 'paused_at_the_retry':
		disk.unmount()
	elif mount == 'goes_during_the_walk':
		real = rv.roll_forward_entries
		def walked(*args, **kwargs):
			found = real(*args, **kwargs)
			# what drop_unmounted_entries() reads next: the disk was unmounted while the comparison ran
			disk.unmount()
			return found
		monkeypatch.setattr(rv, 'roll_forward_entries', walked)
	if mount == 'unreadable_folder':
		with monkeypatch.context() as denied:
			refused = unreadable_below(denied, disk.folder)
			roll_forward(r_job, only_sync_attributes=False)
		assert refused, 'the roll-forward\'s walk never opened the unreadable folder'
	else:
		roll_forward(r_job, only_sync_attributes=False)
	held = os.path.join(committed_versions(r_job)[-1], 'disk', 'file.bin')
	if mount != 'stays':
		assert os.lstat(held).st_ino == os.lstat(os.path.join(previous, 'disk', 'file.bin')).st_ino, 'the newest version holds a copy, not version n\'s entry'
		assert read_bytes(held) == data
		assert rows(r_job)['disk/file.bin'] == row
		if mount != 'unreadable_folder':
			disk.mount()
	reads, copies = recording_reads_and_copies(monkeypatch)
	run_backup(r_job, only_sync_attributes=False, **KEPT)
	held = os.path.join(committed_versions(r_job)[-1], 'disk', 'file.bin')
	if mount != 'stays':
		assert 'disk/file.bin' not in reads and path in copies
	assert read_bytes(held) == data, 'the newest version holds the file ' + ('all NUL' if not any(read_bytes(held)) else 'wrong')


@pytest.mark.unit
@pytest.mark.parametrize('error', [errno.EIO, errno.EACCES], ids=['eio', 'eacces'])
def test_a_cut_batchs_file_whose_second_look_fails_is_forced_to_a_modify(r_job, monkeypatch, error):
	# fix round 1 of Task 6 (C4): roll_forward_entries() looks at each file the cut batch wrote twice: before the comparison, which then
	# trusts it as a regular file, and after it, where a file the comparison did not find is replayed as a modify (a rewrite at its size with
	# its mtime set back is one no comparison sees: here small.txt, s0 to s1). The lstat of the file fails once, right after the comparison (a
	# stand-in; the first look, before, answers): the second look took the file for gone (False), and the roll-forward returned no entry for
	# it. A look that fails is no "not there" (spec 7, the monitored side): the modify is forced, so its copy is tried. What the function
	# returns is what is asserted: the verification that follows compares the whole tree, whose own looks answer, and may copy the file
	# whatever the roll-forward returned
	base(r_job)
	source = os.path.join(r_job.monitor, 'small.txt')
	st = os.lstat(source)
	put_text(r_job.monitor, 'small.txt', 's1')
	os.utime(source, ns=(st.st_atime_ns, st.st_mtime_ns))
	# a second file the cut batch wrote, which the comparison trusts too
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'small.txt', None), (False, 'modify', 'd/inner.txt', None)], monkeypatch)
	real_lstat, real_compare, real_roll = os.lstat, rv.compare_scopes, rv.roll_forward_entries
	armed, failed, returned = [], [], []
	def compare_scopes(*args, **kwargs):
		found = real_compare(*args, **kwargs)
		armed.append(True)
		return found
	def lstat(target, *args, **kwargs):
		if armed and not failed and isinstance(target, (str, bytes)) and os.fsdecode(target) == source:
			failed.append(True)
			raise OSError(error, os.strerror(error), target)
		return real_lstat(target, *args, **kwargs)
	def roll_forward_entries(*args, **kwargs):
		returned.append(real_roll(*args, **kwargs))
		return returned[-1]
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'compare_scopes', compare_scopes)
		patched.setattr(rv, 'roll_forward_entries', roll_forward_entries)
		patched.setattr(os, 'lstat', lstat)
		roll_forward(r_job)
	assert armed and failed, 'the roll-forward never took a look at the file after its comparison'
	assert sorted((os.path.relpath(path, r_job.monitor), values.event) for path, values in returned[-1].items()) == [('d/inner.txt', 'modify'), ('small.txt', 'modify')]
	# one record for all the roll-forward adds, as a comparison makes one for each kind
	assert len({id(values) for values in returned[-1].values()}) == 1
	assert read_bytes(os.path.join(committed_versions(r_job)[-1], 'small.txt')) == b's1'


# a name of another kind on the inner disk, the cut batch's change there, and the file it wrote
OTHER_KINDS = {
	# a user's link replaced by a file
	'link_to_file': dict(file='disk/x', events=[(False, 'delete', 'disk/x', None), (False, 'create', 'disk/x', None)]),
	# a folder (with a file in it) replaced by a file
	'folder_to_file': dict(file='disk/d', events=[(False, 'delete', 'disk/d/inner.txt', None), (True, 'delete', 'disk/d', None), (False, 'create', 'disk/d', None)]),
	# a file replaced by a folder holding a new file
	'file_to_folder': dict(file='disk/small.txt/a', events=[(False, 'delete', 'disk/small.txt', None), (True, 'create', 'disk/small.txt', None),
		(False, 'create', 'disk/small.txt/a', None)]),
}


@pytest.mark.unit
@pytest.mark.parametrize('shape', sorted(OTHER_KINDS))
def test_a_paused_mounts_name_of_another_kind_gets_version_ns_entry_back(r_job, monkeypatch, tmp_path, shape):
	# the cut batch changed a name's kind on the inner disk, which is not mounted at the retry: the roll-forward passes over it, and
	# the newest version holds there what version n held, a folder with its mode and times, until the next full comparison with
	# the disk back. Fails on 82732dd: the newest version holds the cut batch's entry (the file, or the folder and its new file)
	disk = InnerDisk(r_job, monkeypatch, os.path.join(str(tmp_path), 'aside'))
	put_text(r_job.monitor, 'disk/small.txt', 's0')
	put_text(r_job.monitor, 'disk/d/inner.txt', 'i0')
	os.symlink('small.txt', os.path.join(disk.folder, 'x'))
	put_text(r_job.monitor, 'top.txt', 't0')
	run_backup(r_job, **KEPT)
	held_before = contents_of(os.path.join(committed_versions(r_job)[-1], 'disk'))
	folder_before = os.lstat(os.path.join(committed_versions(r_job)[-1], 'disk', 'd'))
	if shape == 'folder_to_file':
		shutil.rmtree(os.path.join(disk.folder, 'd'))
	else:
		os.remove(os.path.join(disk.folder, 'x' if shape == 'link_to_file' else 'small.txt'))
	put_text(r_job.monitor, OTHER_KINDS[shape]['file'], big_text('n1'))
	put_text(r_job.monitor, 'top.txt', 't1')
	cut_before_the_commit(r_job, OTHER_KINDS[shape]['events'] + [(False, 'modify', 'top.txt', None)], monkeypatch)
	assert os.path.isfile(os.path.join(tree_of(r_job), OTHER_KINDS[shape]['file']))
	disk.unmount()
	roll_forward(r_job)
	newest = committed_versions(r_job)[-1]
	assert contents_of(os.path.join(newest, 'disk')) == held_before
	folder = os.lstat(os.path.join(newest, 'disk', 'd'))
	assert (folder.st_mode, folder.st_mtime_ns) == (folder_before.st_mode, folder_before.st_mtime_ns)
	assert read_bytes(os.path.join(newest, 'top.txt')) == b't1'
	disk.mount()
	run_backup(r_job, **KEPT)
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
def test_a_folder_moved_under_a_paused_mount_and_cut_comes_back_where_it_was(r_job, monkeypatch, tmp_path):
	# the design review's probe B: mv disk/a disk/b on the inner disk, the batch cut before its commit, retried with the disk not
	# mounted. The newest version holds disk/a as version n held it and no disk/b, under rows that name disk/a, and every list
	# names what the oracle counts. Fails on 82732dd: the newest version holds disk/b, its rows name disk/a
	disk = InnerDisk(r_job, monkeypatch, os.path.join(str(tmp_path), 'aside'))
	put_text(r_job.monitor, 'disk/a/x.txt', 'x0')
	put_text(r_job.monitor, 'disk/a/y.txt', big_text('y0'))
	put_text(r_job.monitor, 'top.txt', 't0')
	run_backup(r_job, **KEPT)
	held_before = contents_of(committed_versions(r_job)[-1])
	os.rename(os.path.join(disk.folder, 'a'), os.path.join(disk.folder, 'b'))
	cut_before_the_commit(r_job, [(True, 'move', 'disk/b', 'disk/a')], monkeypatch)
	assert os.path.isdir(os.path.join(tree_of(r_job), 'disk', 'b'))
	disk.unmount()
	roll_forward(r_job)
	assert contents_of(committed_versions(r_job)[-1]) == held_before
	named = sorted(rel for rel in rows(r_job) if rel.startswith('disk/'))
	assert named == ['disk/', 'disk/a/', 'disk/a/x.txt', 'disk/a/y.txt']
	assert rows_match_vault(r_job.job_vault) == []
	assert view_truth.wrong_lists(r_job.job_vault) == []


@pytest.mark.unit
@needs_unreadable
def test_a_cut_create_unreadable_at_the_retry_is_left_out_with_its_line(r_job, monkeypatch, capsys):
	# the design re-check's run N4, the manifest standing: a file the cut batch made, its copy's middle lost (a stand-in writes it
	# damaged), and its source mode 000 at the retry (uid 65534 only, as root reads it: needs_unreadable). The scan
	# removes what the batch made, so the newest version holds nothing there, with one UNREADABLE line, and once the file can be read
	# the next full comparison copies it. Fails on 82732dd: the newest version keeps the damaged copy, through both comparisons
	base(r_job)
	path = os.path.join(r_job.monitor, 'new.bin')
	put_text(r_job.monitor, 'new.bin', big_text('n1'))
	put_text(r_job.monitor, 'small.txt', 's1')
	cut_before_the_commit(r_job, [(False, 'create', 'new.bin', None), (False, 'modify', 'small.txt', None)], monkeypatch)
	overwrite_middle(os.path.join(tree_of(r_job), 'new.bin'))
	os.chmod(path, 0)
	try:
		capsys.readouterr()
		roll_forward(r_job)
		out = capsys.readouterr().out
	finally:
		os.chmod(path, 0o644)
	newest = committed_versions(r_job)[-1]
	assert not os.path.lexists(os.path.join(newest, 'new.bin'))
	assert read_bytes(os.path.join(newest, 'small.txt')) == b's1'
	unreadable = [line for line in out.splitlines() if 'UNREADABLE' in line and path in line]
	assert len(unreadable) == 1 and unreadable[0].endswith('; left out of this version'), out
	run_backup(r_job, **KEPT)
	assert read_bytes(os.path.join(committed_versions(r_job)[-1], 'new.bin')) == read_bytes(path)


@pytest.mark.unit
def test_a_put_back_where_hard_links_are_refused_copies_and_flushes_once(r_job, monkeypatch, tmp_path):
	# a vault that refuses hard links at the retry (EMLINK; a FUSE or network filesystem, or a pool answering EXDEV between its disks):
	# the put-back copies version n's entry, and the scan flushes the vault's disks once, through its own unit, before the attempt
	# goes on. The disk is not mounted at the retry, so the newest version keeps that copy. Fails on 82732dd: no put-back, no flush
	disk, path, data, previous, row = an_attribute_copy_cut(r_job, monkeypatch, tmp_path)
	disk.unmount()
	callers = []
	real_flush = rv.flush_or_fail
	def flush(*args, **kwargs):
		callers.append(sys._getframe(1).f_code.co_name)
		return real_flush(*args, **kwargs)
	def refused(source, dest, *args, **kwargs):
		raise OSError(errno.EMLINK, os.strerror(errno.EMLINK), source, None, dest)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_or_fail', flush)
		patched.setattr(rv.os, 'link', refused)
		roll_forward(r_job, only_sync_attributes=False)
	assert callers.count('prepare_roll_forward') == 1, callers
	held = os.path.join(committed_versions(r_job)[-1], 'disk', 'file.bin')
	assert os.lstat(held).st_ino != os.lstat(os.path.join(previous, 'disk', 'file.bin')).st_ino
	assert read_bytes(held) == data


@pytest.mark.unit
def test_a_pool_cut_after_the_put_back_links_every_recorded_entry_again(r_job, fake_pool, monkeypatch):
	# on a pool there is no same-inode shortcut: mergerfs makes up the inode number it shows, and after a cut each disk comes back at
	# its own point. A scan cut after its put-back (nothing after it ran) leaves the tree as version n's; the next scan unlinks and
	# links every recorded file and link again, and ends by dropping the pool's cache. Fails on 82732dd: no put-back
	pool_vault(r_job, fake_pool)
	put_text(r_job.monitor, 'big.txt', big_text('b0'))
	put_text(r_job.monitor, 'd/inner.txt', 'i0')
	os.symlink('big.txt', os.path.join(r_job.monitor, 'ln'))
	run_backup(r_job, **KEPT)
	put_text(r_job.monitor, 'big.txt', big_text('b1'))
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	os.remove(os.path.join(r_job.monitor, 'ln'))
	os.symlink('d/inner.txt', os.path.join(r_job.monitor, 'ln'))
	cut_before_the_commit(r_job, [(False, 'modify', 'big.txt', None), (False, 'modify', 'd/inner.txt', None), (False, 'delete', 'ln', None),
		(False, 'create', 'ln', None)], monkeypatch)
	tree = tree_of(r_job)
	rv.get_vault_info(r_job.job_vault)
	linked, forgotten = [], []
	real_link, real_forget = rv.link_or_copy, rv.forget_pool_cache
	def link(source, dest):
		if dest.startswith(tree + os.sep):
			linked.append(os.path.relpath(dest, tree))
		return real_link(source, dest)
	def forget(path):
		forgotten.append(path)
		return real_forget(path)
	with monkeypatch.context() as recording:
		recording.setattr(rv, 'link_or_copy', link)
		recording.setattr(rv, 'forget_pool_cache', forget)
		rv.get_vault_info(r_job.job_vault)
	assert sorted(linked) == ['big.txt', 'd/inner.txt', 'ln']
	assert forgotten and forgotten[-1] == tree
	roll_forward(r_job)
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
def test_a_pool_branch_gone_while_the_put_back_lists_a_folder_fails_the_scan_and_removes_nothing(r_job, fake_pool, monkeypatch):
	# on a pool a branch that goes after the scan read the vault and before the put-back lists a recorded folder of version n hides what that
	# branch holds: here the forward link of an unchanged name, whose entry in the tree is the only copy (R45). The listing then lacks the
	# name and pass 2 takes it for one the batch made. The put-back checks the pool after each folder's listing and before its removals, as
	# the scan's removal of a skeleton does: PoolNotReady, with every entry of the tree as it was. Fails on 850ecf5: the entry is deleted
	branches = pool_vault(r_job, fake_pool)
	put_text(r_job.monitor, 'd/other.txt', 'o0')
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	previous = committed_versions(r_job)[-1]
	assert os.path.islink(os.path.join(previous, 'd', 'other.txt')), 'version n holds a forward link to the unchanged name'
	held = os.path.join(tree, 'd', 'other.txt')
	assert read_bytes(held) == b'o0'
	hidden = os.path.join(previous, 'd')
	real_scandir, dropped = os.scandir, []
	def scandir(path='.'):
		if isinstance(path, str) and path.rstrip(os.sep) == hidden and not dropped:
			# the branch holding the link goes while it is listed: the pool neither lists the link nor finds it
			dropped.append(path)
			fake_pool.drop(branches[1])
			os.unlink(os.path.join(hidden, 'other.txt'))
		return real_scandir(path)
	monkeypatch.setattr(rv.os, 'scandir', scandir)
	with pytest.raises(rv.PoolNotReady):
		rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert read_bytes(held) == b'o0'


@pytest.mark.unit
def test_a_pool_branch_gone_while_a_mixed_name_is_checked_fails_the_scan_and_removes_no_copy(r_job, fake_pool, monkeypatch):
	# a name of the tree that is a folder on one disk and a file on another is renamed to staging through the pool and removed there on every disk
	# (remove_mixed_names(), with a check of the pool before the rename), unless version n forwards to
	# it, which it reads through the pool: a branch that is gone takes the forward link it holds away, and that read answers "no such name", which
	# reads as "not forwarded" (R46). Here the third of three branches holds the link of an unchanged name, whose copies on the two others are
	# version n's only ones, and it goes between the disks' listing and that read. The scan checks the pool before the first rename (round 0.56; the
	# first removal before): PoolNotReady, every copy in place. Fails on fd4d4e2: the copies on both disks are removed and the scan goes on
	branches = fake_pool.add(r_job.vault, ['a', 'b', 'c'])
	for branch in branches:
		os.makedirs(os.path.join(branch, r_job.job_name), exist_ok=True)
	put_text(r_job.monitor, 'd/other.txt', 'o0')
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	link = os.path.join(committed_versions(r_job)[-1], 'd', 'other.txt')
	assert os.path.islink(link), 'version n holds a forward link to the unchanged name'
	# the tree on the disks: d is a folder on each, and other.txt a file on the first and a folder on the second
	on_a = os.path.join(branches[0], r_job.job_name, os.path.basename(tree), 'd', 'other.txt')
	on_b = os.path.join(branches[1], r_job.job_name, os.path.basename(tree), 'd', 'other.txt')
	os.makedirs(os.path.dirname(on_a))
	with open(on_a, 'w') as f:
		f.write('o0')
	os.makedirs(on_b)
	with open(os.path.join(on_b, 'in'), 'w') as f:
		f.write('in')
	real_mixed, real_readlink, armed, dropped = rv.remove_mixed_names, os.readlink, [], []
	def mixed(*args):
		armed.append(True)
		return real_mixed(*args)
	def readlink(path, *args, **kwargs):
		if armed and not dropped and os.fspath(path) == link:
			# the branch holding the link goes: through the pool the name is no more
			dropped.append(path)
			fake_pool.drop(branches[2])
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_readlink(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'remove_mixed_names', mixed)
	monkeypatch.setattr(rv.os, 'readlink', readlink)
	with pytest.raises(rv.PoolNotReady):
		rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert read_bytes(on_a) == b'o0' and read_bytes(os.path.join(on_b, 'in')) == b'in'


@pytest.mark.unit
def test_a_pool_branch_gone_as_the_orphan_is_judged_fails_the_scan_and_removes_nothing(r_job, fake_pool, monkeypatch):
	# the scan takes an orphan for a skeleton when no real entry shows in it, an absence, on a view taken after its whole read. Branch c
	# holds all the cut batch's tree holds and goes as the orphan is judged: through the pool the folder is empty, the scan returned
	# no tree, removed the folder, and the first batch made a second version folder of the same number (a tree whose disk came back
	# before the removal went with it). The scan checks the pool after the judgement and before anything is removed: PoolNotReady,
	# the orphan as it was, and the scan with every disk there finds the tree. Fails on 065fa15: the scan returns, tree None
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	on_c = os.path.join(branches[2], r_job.job_name, os.path.basename(tree))
	before = sorted(os.path.relpath(os.path.join(folder, name), tree) for folder, folders, files in os.walk(tree) for name in folders + files)
	assert 'd/inner.txt' in before
	real_is_skeleton, dropped = rv.is_skeleton, []
	def is_skeleton(path, *args):
		if os.fspath(path) == tree and not dropped:
			dropped.append(path)
			fake_pool.drop(branches[2])
			# stands for all of the tree living on c: through the pool its folder is empty
			os.makedirs(os.path.dirname(on_c), exist_ok=True)
			os.rename(tree, on_c)
			os.mkdir(tree)
		return real_is_skeleton(path)
	with monkeypatch.context() as hooked:
		hooked.setattr(rv, 'is_skeleton', is_skeleton)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert os.path.isdir(tree) and os.listdir(tree) == [], 'the orphan the scan judged stands, as the pool showed it'
	assert sorted(os.path.relpath(os.path.join(folder, name), on_c) for folder, folders, files in os.walk(on_c) for name in folders + files) == before
	# c is back, with the folder as one: every disk there, the scan finds the tree and the batch rolls it forward
	fake_pool.mount(branches[2])
	os.rmdir(tree)
	os.rename(on_c, tree)
	assert rv.get_vault_info(r_job.job_vault).tree == tree
	roll_forward(r_job)
	assert read_bytes(os.path.join(committed_versions(r_job)[-1], 'd', 'inner.txt')) == b'i1'


@pytest.mark.unit
@pytest.mark.parametrize('back', [True, False], ids=['mounted-again', 'still-gone'])
def test_a_pool_branch_gone_while_the_put_back_looks_for_a_link_to_write_fails_the_scan_with_no_link_written(r_job, fake_pool, monkeypatch, back):
	# RR-C2-1: version n's own copy of a recorded name is real on branch c, and c goes as put_back_forward_links() looks at the name: through
	# the pool nothing is there, and a link to the tree's copy is due. Written, it stays when the scan then fails (the end check): a restore run
	# by hand while c is out follows it to the cut batch's bytes, and a first batch that reused a scan which returned, with its own guard made
	# once c is back, would commit it in c's real entry's place (version n restored as the newer bytes). The put-back judges which links are due
	# first and checks the pool before the first one is written: PoolNotReady (c mounted again meanwhile, or still out) and no link written.
	# Fails on f88b07b: the link is written (the scan fails after it, at its end)
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	put_text(r_job.monitor, 'd/other.txt', 'o0')
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	previous = committed_versions(r_job)[-1]
	own = os.path.join(previous, 'd', 'inner.txt')
	assert os.path.isfile(own) and not os.path.islink(own) and read_bytes(own) == b'i0'
	assert read_bytes(os.path.join(tree, 'd', 'inner.txt')) == b'i1'
	# off c's folder: a disk that is not mounted has nothing at its place, so its own look says nothing of the entry, and only the check of the pool does
	on_c = os.path.join(r_job.root, 'off-c', 'inner.txt')
	folder_times = os.stat(os.path.dirname(own))
	real_put_back, real_lstat = rv.put_back_forward_links, os.lstat
	armed, dropped = [], []
	def put_back(*args):
		armed.append(True)
		try:
			return real_put_back(*args)
		finally:
			armed.clear()
			if dropped and back:
				fake_pool.mount(branches[2])
	def lstat(path, *args, **kwargs):
		if armed and not dropped and os.fspath(path) == own:
			dropped.append(path)
			fake_pool.drop(branches[2])
			# stands for the entry living on c: through the pool it is no more, and the look that follows finds nothing (kind_at())
			os.makedirs(os.path.dirname(on_c), exist_ok=True)
			os.rename(own, on_c)
		return real_lstat(path, *args, **kwargs)
	with monkeypatch.context() as hooked:
		hooked.setattr(rv, 'put_back_forward_links', put_back)
		hooked.setattr(rv.os, 'lstat', lstat)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert not os.path.lexists(own), 'the put-back wrote a link, which the scan then refused to hand over'
	assert read_bytes(on_c) == b'i0'
	# every disk there, c's entry shown, as the next scan sees it: the batch commits both versions exact
	if not back:
		fake_pool.mount(branches[2])
	os.rename(on_c, own)
	# the move above is the emulation's, not a change of version n: its folder keeps its times
	os.utime(os.path.dirname(own), ns=(folder_times.st_atime_ns, folder_times.st_mtime_ns))
	roll_forward(r_job)
	versions = committed_versions(r_job)
	assert read_bytes(os.path.join(versions[0], 'd', 'inner.txt')) == b'i0'
	assert read_bytes(os.path.join(versions[-1], 'd', 'inner.txt')) == b'i1'


def skeleton_beside_v0(job):
	'''A hand-over's skeleton at V1 beside the committed V0, cut before its exchange: links naming their own place. (its path, its name)'''
	stamp = (datetime.datetime.now().astimezone() - datetime.timedelta(hours=1)).strftime(rv.VAULT_TIMESTAMP_FORMAT)
	name = f'V1--{stamp}'
	skeleton = os.path.join(job.job_vault, name)
	os.mkdir(skeleton)
	for rel in ('small.txt', 'big.txt'):
		os.symlink(rv.forward_text(rel, name), os.path.join(skeleton, rel))
	return skeleton, name


@pytest.mark.unit
@pytest.mark.parametrize('when', ['give_back_folder_times', 'remove_orphan'])
def test_a_pool_branch_gone_while_a_skeleton_is_removed_fails_the_scan_that_a_batch_would_reuse(r_job, fake_pool, monkeypatch, when):
	# RR-C3-1: a disk of the pool goes after the scan took an orphan for a skeleton and before its removal is over (while the previous version's
	# folders are given their times back, or as the rm -rf runs). Branch c holds a part of the skeleton, its link big.txt, which the removal through
	# the pool does not reach: the scan returned no tree and no error, the job waited for c, and the first batch made a second V1 beside what c kept
	# (every later start then fails on "two version folders ... are numbered 1" until the operator moves one). The scan checks the pool right before
	# the removal, which covers the walk, and right after it: PoolNotReady, and with c back the next scan removes what is left, so the first batch
	# makes the one V1. Fails on f88b07b: the scan returns, tree None
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	base(r_job)
	skeleton, name = skeleton_beside_v0(r_job)
	on_c = os.path.join(branches[2], r_job.job_name, name)
	real, dropped = getattr(rv, when), []
	def hooked(*args):
		if not dropped:
			dropped.append(args)
			fake_pool.drop(branches[2])
			# stands for the skeleton's folder and its link big.txt being on c too: through the pool c's part is gone
			os.makedirs(on_c)
			os.rename(os.path.join(skeleton, 'big.txt'), os.path.join(on_c, 'big.txt'))
		return real(*args)
	with monkeypatch.context() as patched:
		patched.setattr(rv, when, hooked)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped
	if when == 'give_back_folder_times':
		assert os.path.isdir(skeleton), 'the check comes before the removal'
	# c is back with its part of the skeleton
	fake_pool.mount(branches[2])
	if os.path.isdir(skeleton):
		os.rename(os.path.join(on_c, 'big.txt'), os.path.join(skeleton, 'big.txt'))
		os.rmdir(on_c)
	else:
		os.rename(on_c, skeleton)
	put_text(r_job.monitor, 'small.txt', 's1')
	info = rv.get_vault_info(r_job.job_vault)
	assert info.tree is None and not os.path.lexists(skeleton)
	assert first_batch(r_job, info) is True
	assert len(folders_numbered(r_job, 1)) == 1
	rv.get_vault_info(r_job.job_vault)


@pytest.mark.unit
def test_a_skeleton_the_scan_cannot_remove_fails_the_scan_with_the_steps_one_ending(r_job, fake_pool, monkeypatch):
	# FAILS: on 907c45d at the text, which ended "and a backup would make a version of its number beside it" and said nothing of the next attempt
	# (Task 13's leftovers: each step a vault scan's refusal prints for a person to take ends "and the next attempt goes on, or names what is next"). A hand-over's
	# skeleton beside V0, which the scan takes for a cut's and removes, on the stand-in pool as the test above has it; its rm -rf fails (a
	# stand-in for remove_orphan() answering rm's line, asserted reached): VaultScanError with the line, the skeleton kept
	pool_vault(r_job, fake_pool)
	base(r_job)
	skeleton, name = skeleton_beside_v0(r_job)
	why = f"rm: cannot remove '{skeleton}/big.txt': Permission denied"
	reached = []
	def refused(job_vault, path, *args):
		reached.append(path)
		return why
	monkeypatch.setattr(rv, 'remove_orphan', refused)
	with pytest.raises(rv.VaultScanError) as failed:
		rv.get_vault_info(r_job.job_vault)
	assert reached == [skeleton]
	assert failed.value.reason == (f'cannot remove the incomplete version {skeleton} ({why}), and a backup would make a version of its number beside it: '
		'the scan stops here, and the next attempt goes on, or names what is next')
	assert os.path.isdir(skeleton)


@pytest.mark.unit
def test_a_pool_branch_gone_while_a_skeleton_is_walked_keeps_the_folder_times_version_n_is_given_back(r_job, fake_pool, monkeypatch):
	# RR-C3-1's other harm: version n's folder d, moved by the cut batch's renames, lives on branch c, which goes as the walk that gives the
	# folders their times back starts. The walk does not see d, and the skeleton, which holds nothing on c, goes with no check: no later scan has
	# a skeleton to give the times back for, and d keeps the cut batch's time for every version that follows it. The check before the removal
	# keeps the skeleton and fails the scan, and the next one, with c back, gives d its time. Fails on f88b07b: the scan returns, d's time is wrong
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	base(r_job)
	v0 = committed_versions(r_job)[-1]
	right = os.lstat(os.path.join(v0, 'd')).st_mtime_ns
	os.utime(os.path.join(v0, 'd'), ns=(right, right + 1000 * 10**9))
	skeleton, name = skeleton_beside_v0(r_job)
	on_c = os.path.join(branches[2], r_job.job_name, os.path.basename(v0), 'd')
	real, dropped = rv.give_back_folder_times, []
	def hooked(*args):
		if not dropped:
			dropped.append(args)
			fake_pool.drop(branches[2])
			# stands for d living on c: through the pool it is no more
			os.makedirs(os.path.dirname(on_c))
			os.rename(os.path.join(v0, 'd'), on_c)
		return real(*args)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'give_back_folder_times', hooked)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped and os.path.isdir(skeleton), 'the skeleton stays for the scan that gives the times back'
	fake_pool.mount(branches[2])
	os.rename(on_c, os.path.join(v0, 'd'))
	rv.get_vault_info(r_job.job_vault)
	assert os.lstat(os.path.join(v0, 'd')).st_mtime_ns == right


@pytest.mark.unit
def test_a_pool_branch_gone_as_a_skeleton_in_staging_is_judged_fails_the_scan_and_renames_nothing(r_job, fake_pool, monkeypatch):
	# a hand-over cut between the tree's rename and the skeleton's (on a pool it makes those two) leaves the tree under the new name and the skeleton in staging, each disk's part of it
	# in that disk's own staging, which the scan renames into the version's place on that disk while the new version stands with no change list:
	# an absence through the pool, and each rename an act on it. A disk that goes as the scan looks hides what it holds (the new version's list,
	# were it on that disk), and the scan has made its guard by then. The guard is checked before each part's rename: PoolNotReady, the skeleton
	# in staging and no folder at the version's place. FakePool's writes land in the job vault's own folder, the pool's view, so the cut's parts
	# are put on the disks' staging by hand, as a real pool keeps each part on the disk it was made on. Fails on f88b07b: the skeleton is renamed
	# in (and the scan fails after it, at its whole read)
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	base(r_job)
	v0 = committed_versions(r_job)[-1]
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	real_rename = os.rename
	def cut_before_the_skeleton_goes_in(source, dest, *args, **kwargs):
		if os.path.basename(os.fspath(source)).startswith(rv.SKELETON_PREFIX):
			raise Cut()
		return real_rename(source, dest, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv.os, 'rename', cut_before_the_skeleton_goes_in)
		with pytest.raises(Cut):
			backup_events(r_job, [(False, 'modify', 'd/inner.txt', None)], **KEPT)
	skeleton = os.path.join(r_job.job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + os.path.basename(v0))
	assert os.path.isdir(skeleton) and not os.path.lexists(v0), 'the cut state: the tree is under its new name, and its skeleton is in staging'
	# disk c holds the skeleton's link of the folder, disk a the others, b none
	names = sorted(os.listdir(skeleton))
	assert 'd' in names
	part, in_version = os.path.relpath(skeleton, r_job.vault), os.path.relpath(v0, r_job.vault)
	held = {branches[0]: [name for name in names if name != 'd'], branches[2]: ['d']}
	skeleton_on_the_disks(skeleton, r_job.vault, held)
	disks = [snapshot_tree(disk) for disk in branches]
	real_lstat, dropped = os.lstat, []
	def lstat(path, *args, **kwargs):
		if os.fspath(path) == v0 and not dropped:
			dropped.append(path)
			fake_pool.drop(branches[2])
		return real_lstat(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv.os, 'lstat', lstat)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert os.path.isdir(skeleton) and not os.path.lexists(v0), 'the skeleton was renamed in on a view with a disk gone'
	assert [snapshot_tree(disk) for disk in branches] == disks, 'a part of the skeleton was renamed in on a view with a disk gone'
	# c is back: the scan's repair renames each part in on its own disk (carried to the pool's view), and the batch rolls the tree forward
	# with both versions exact
	texts = {name: os.readlink(os.path.join(skeleton, name)) for name in names}
	fake_pool.mount(branches[2])
	on_disks, through = recording_renames(monkeypatch, r_job.vault, branches, through=True)
	# the scan alone first (FakePool keeps a batch's writes in its view, so the disks are read before the roll-forward writes anything: what a
	# real pool would show of a correct repair)
	rv.get_vault_info(r_job.job_vault)
	assert on_disks == [(os.path.join(disk, part), os.path.join(disk, in_version)) for disk in held]
	# a roll-forward makes no hand-over, so no skeleton is renamed through the pool: the repair renames each part on its own disk
	assert not [source for source, _ in through if os.path.basename(source).startswith(rv.SKELETON_PREFIX)]
	for disk, links in held.items():
		assert sorted(os.listdir(os.path.join(disk, in_version))) == links
		assert [os.readlink(os.path.join(disk, in_version, name)) for name in links] == [texts[name] for name in links]
	assert not any(os.path.lexists(os.path.join(disk, part)) for disk in branches) and not os.path.lexists(os.path.join(branches[1], in_version))
	roll_forward(r_job)
	assert not [source for source, _ in through if os.path.basename(source).startswith(rv.SKELETON_PREFIX)]
	versions = committed_versions(r_job)
	assert read_bytes(os.path.join(versions[0], 'd', 'inner.txt')) == b'i0'
	assert read_bytes(os.path.join(versions[-1], 'd', 'inner.txt')) == b'i1'


SKELETON_OLD, SKELETON_NEW = 'V1--2026-01-01_00-00-00_-0800', 'V2--2026-01-02_00-00-00_-0800'


def a_skeleton_cut_between_two_disks(tmp_path, fake_pool) -> tuple:
	"""
	A hand-over's rename of the skeleton into the version before (SKELETON_OLD) reached disk a and not disk b, the tree under the new
	version's name (SKELETON_NEW) on both, which has no change list: a's part of the skeleton is in, b's ('d') still in staging. Through the
	pool the version before shows, from a, and so does the skeleton, from b. Returns (job_vault, disk a, disk b).
	"""
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault = str(tmp_path / 'vault')
	for folder in (old, new, os.path.join(rv.STAGING_NAME, rv.SKELETON_PREFIX + old)):
		os.makedirs(os.path.join(job_vault, folder))
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	for disk, rel in ((a, 'g'), (b, 'd/f')):
		put_text(os.path.join(disk, new), rel, rel)
	for folder, name in ((os.path.join(a, old), 'g'), (os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + old), 'd')):
		os.makedirs(folder)
		os.symlink(rv.forward_text(name, new), os.path.join(folder, name))
	return job_vault, a, b


def a_skeleton_cut_at_the_tree_rename(tmp_path, fake_pool) -> tuple:
	"""
	A hand-over cut at its rename of the tree (spec section 5's step 3), which reached disk a and not disk b: a's part of the tree ('g') is
	under the new version's name (SKELETON_NEW), b's ('d/f') still under the version before's (SKELETON_OLD), and each disk's part of the
	skeleton is in that disk's own staging, a's of 'g' and b's of 'd', as a real pool keeps each part on the disk it was made on. The new
	version has no change list. The repair's finish_tree_rename() gives b's part the new name, which leaves the tree under the new name on
	both disks and the old name vacated on both. The pool's view (job_vault; FakePool has no union) shows a place while a disk holds a part
	of it, each an empty folder: the version before (from b), the new version (from a) and the skeleton (from both). Returns (job_vault,
	disk a, disk b).
	"""
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault = str(tmp_path / 'vault')
	part = os.path.join(rv.STAGING_NAME, rv.SKELETON_PREFIX + old)
	for folder in (old, new, part):
		os.makedirs(os.path.join(job_vault, folder))
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	put_text(os.path.join(a, new), 'g', 'g')
	put_text(os.path.join(b, old), 'd/f', 'd/f')
	for disk, name in ((a, 'g'), (b, 'd')):
		os.makedirs(os.path.join(disk, part))
		os.symlink(rv.forward_text(name, new), os.path.join(disk, part, name))
	return job_vault, a, b


@pytest.mark.unit
def test_a_skeleton_renamed_in_on_one_disk_only_is_renamed_in_on_the_other(tmp_path, fake_pool, monkeypatch):
	# fails on dd7e0df at the readlink of b's V1/d (FileNotFoundError), here as uid 65534 (tests/test_pool_cut.py has the cases, as root). The
	# version's name stood through the pool, from a, so the repair renamed nothing in, and b's part of the skeleton stayed in staging, for
	# the scan to remove with it the top-level entries of the version before that b held
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault, a, b = a_skeleton_cut_between_two_disks(tmp_path, fake_pool)
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert [os.readlink(os.path.join(disk, old, name)) for disk, name in ((a, 'g'), (b, 'd'))] == [rv.forward_text('g', new), rv.forward_text('d', new)]
	assert not os.path.lexists(os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + old))
	assert flushes == [1]


@pytest.mark.unit
def test_a_failed_look_at_a_skeletons_part_fails_the_repair_and_renames_nothing(tmp_path, fake_pool, monkeypatch):
	# FAILS: on bdf856e, DID NOT RAISE: the repair's look at disk b's part of the skeleton in staging (os.path.lexists()) read any error as
	# no part, so b was passed over with no error, and the scan's removal of staging, where it did not meet the same error, took the part,
	# and with it the top-level entries of the version before that it held. A look that fails is no absence: here EIO (a failing disk),
	# and the repair raises it, with nothing renamed and no flush
	job_vault, a, b = a_skeleton_cut_between_two_disks(tmp_path, fake_pool)
	disks = snapshot_tree(a), snapshot_tree(b)
	part = os.path.join(b, rv.STAGING_NAME, rv.SKELETON_PREFIX + SKELETON_OLD)
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	real_lstat, looked = os.lstat, []
	def lstat(path, *args, **kwargs):
		if os.path.normpath(os.fsdecode(path)) == part:
			looked.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), os.fsdecode(path))
		return real_lstat(path, *args, **kwargs)
	manifest = rv.VaultManifest(job_vault)
	try:
		with monkeypatch.context() as patched:
			patched.setattr(rv.os, 'lstat', lstat)
			with pytest.raises(OSError) as raised:
				rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert looked and raised.value.errno == errno.EIO
	assert (snapshot_tree(a), snapshot_tree(b)) == disks and not flushes


@pytest.mark.unit
def test_a_failed_look_at_the_version_through_the_pool_fails_the_repair_and_renames_nothing(tmp_path, fake_pool, monkeypatch):
	# FAILS: on 587ca8f, DID NOT RAISE: the repair's look at the version's name through the pool (os.path.lexists()) read any error as a
	# name free, so the skeleton in staging was renamed onto it through the pool, with no look at each disk, and every disk was flushed. A
	# look that fails is no absence: here EIO (a failing disk), and the repair raises it, with nothing renamed and no flush. The look is
	# the one before finish_tree_rename(), which a name taken for free passes over; 0.55.9's second look, after it, went with its rename
	# through the pool (round 0.56, spec section 10), and this test's case of it with them
	failing = 1
	job_vault, a, b = a_skeleton_cut_between_two_disks(tmp_path, fake_pool)
	disks = snapshot_tree(a), snapshot_tree(b)
	version, skeleton = os.path.join(job_vault, SKELETON_OLD), os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + SKELETON_OLD)
	flushes = []
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(1) or [])
	real_lstat, looked = os.lstat, []
	def lstat(path, *args, **kwargs):
		if os.path.normpath(os.fsdecode(path)) == version:
			looked.append(path)
			if len(looked) == failing:
				raise OSError(errno.EIO, os.strerror(errno.EIO), os.fsdecode(path))
		return real_lstat(path, *args, **kwargs)
	manifest = rv.VaultManifest(job_vault)
	try:
		with monkeypatch.context() as patched:
			patched.setattr(rv.os, 'lstat', lstat)
			with pytest.raises(rv.VersionLookError) as raised:
				rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert len(looked) == failing and raised.value.error.errno == errno.EIO
	assert os.path.isdir(skeleton) and os.path.isdir(version) and not os.listdir(version)
	assert (snapshot_tree(a), snapshot_tree(b)) == disks and not flushes


@pytest.mark.unit
def test_after_a_cut_at_the_tree_rename_the_skeleton_goes_in_per_disk(tmp_path, fake_pool, monkeypatch):
	# FAILS (read): with a recording os.rename, finish_tree_rename() renames b's part of the tree on b, then each disk holding a part of
	# the skeleton renames it onto the vacated name on its own disk, and no os.rename goes through the pool onto that name. 0.55.9 looked at
	# the name through the pool again after finish_tree_rename(), found it free, and renamed the skeleton onto it through the pool: on a
	# real pool, once the kernel had looked into the version, a rename onto a name a disk's rename vacated behind the pool, which can
	# abort mergerfs 2.42.0 (spec section 10). The state is a_skeleton_cut_at_the_tree_rename()'s. The stand-in is reached (the renames on
	# the disks are recorded, more than none): FakePool has no union, so a rename of a pool path would move the view's empty folder alone,
	# and the stand-in records it, does not pass it on, and raises
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault, a, b = a_skeleton_cut_at_the_tree_rename(tmp_path, fake_pool)
	part = os.path.join(rv.STAGING_NAME, rv.SKELETON_PREFIX + old)
	flushes = []
	# each flush notes how many renames on the disks came before it
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: flushes.append(len(on_disks)) or [])
	on_disks, through = recording_renames(monkeypatch, job_vault, (a, b))
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert through == []
	assert on_disks == [(os.path.join(b, old), os.path.join(b, new)), (os.path.join(a, part), os.path.join(a, old)), (os.path.join(b, part), os.path.join(b, old))]
	assert [os.readlink(os.path.join(disk, old, name)) for disk, name in ((a, 'g'), (b, 'd'))] == [rv.forward_text('g', new), rv.forward_text('d', new)]
	assert not os.path.lexists(os.path.join(a, part)) and not os.path.lexists(os.path.join(b, part))
	assert os.path.isfile(os.path.join(a, new, 'g')) and os.path.isfile(os.path.join(b, new, 'd', 'f'))
	# the tree's rename flushed before the skeleton's, then the skeleton's: after the first rename, and after all three
	assert flushes == [1, 3]


@pytest.mark.unit
def test_an_empty_part_of_a_skeleton_left_in_staging_moves_no_record_into_the_tree(tmp_path, fake_pool, monkeypatch):
	# FAILS on 0.56.6: a hand-over that finished can leave an empty part of its skeleton in staging (hand_over()'s look lists entries alone), and the batch then records into the version before, here a file on disk a.
	# The repair took that folder for a tree whose rename missed the disk, and renamed it to the new version's name: what the version before kept was in the tree, and gone from it
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault = str(tmp_path / 'vault')
	part = os.path.join(rv.STAGING_NAME, rv.SKELETON_PREFIX + old)
	for folder in (old, new, part):
		os.makedirs(os.path.join(job_vault, folder))
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	put_text(os.path.join(b, new), 'g', 'the new text')
	put_text(os.path.join(a, old), 'g', 'the text before')
	os.makedirs(os.path.join(a, part))
	disks = snapshot_tree(a), snapshot_tree(b)
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: [])
	rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	assert (snapshot_tree(a), snapshot_tree(b)) == disks


@pytest.mark.unit
def test_the_renames_a_forked_child_made_are_read_back_from_the_file_noted(tmp_path, monkeypatch):
	# a crash run's retry is a forked child, whose lists recording_renames() fills out of the parent's sight: with noted, each record is also a
	# line in a file. Names as the crash batches have them, one with a newline and one that is no UTF-8
	root = os.path.realpath(tmp_path)
	pool, disk, noted = os.path.join(root, 'pool'), os.path.join(root, 'disk'), os.path.join(root, 'renames')
	over_the_pool = (os.path.join(pool, 'new\nline'), os.path.join(pool, os.fsdecode(b'bad\xff')))
	on_the_disk = (os.path.join(disk, 'x'), os.path.join(disk, 'y'))
	for folder in (pool, disk):
		os.mkdir(folder)
	for path in (over_the_pool[0], on_the_disk[0]):
		os.mkdir(path)
	on_disks, through = recording_renames(monkeypatch, pool, (disk,), through=True, noted=noted)
	pid = os.fork()
	if pid == 0:
		code = 1
		try:
			os.rename(*over_the_pool)
			os.rename(*on_the_disk)
			code = 0
		finally:
			os._exit(code)
	assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
	assert (on_disks, through) == ([], [])
	assert renames_noted(noted) == ([on_the_disk], [over_the_pool])
	assert renames_noted(noted + '.none') == ([], [])


@pytest.mark.unit
def test_a_stale_skeleton_beside_a_committed_version_is_left_for_empty_staging(tmp_path, fake_pool):
	# FAILS (read): 0.55.9 renamed it into the vacated name. The state of a_skeleton_cut_at_the_tree_rename() with the tree's rename
	# finished on b too, so the version before's name is vacated on both disks and free through the pool, and the new version's change
	# list in the job vault (a file named as change_list_names() reads: <new version folder>--1_B-1_ino.modified_contents.nsv): the new
	# version is committed, so the skeleton in staging is a stale one (not reached in normal flows). 0.55.9's rename onto a free name
	# asked nothing of the new version, and made an orphan version folder beside the committed one; now nothing is renamed, and the
	# skeleton is still in staging after the repair, for empty_staging(). (With b's tree still under the old name 0.55.9 renamed nothing
	# either: handed_over_to() answers None, so the tree's repair leaves the name standing)
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault, a, b = a_skeleton_cut_at_the_tree_rename(tmp_path, fake_pool)
	os.rename(os.path.join(b, old), os.path.join(b, new))
	os.rmdir(os.path.join(job_vault, old))
	listed = new + '--1_B-1_ino.modified_contents.nsv'
	assert rv.change_list_names(listed, new)
	open(os.path.join(job_vault, listed), 'x').close()
	disks = snapshot_tree(a), snapshot_tree(b)
	manifest = rv.VaultManifest(job_vault)
	try:
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault]))
	finally:
		manifest.close()
	assert os.path.isdir(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + old)) and not os.path.lexists(os.path.join(job_vault, old)), 'the skeleton was renamed into the vacated name'
	assert (snapshot_tree(a), snapshot_tree(b)) == disks


# ---- round 0.56.1, spec section 9, fix 2: on a pool the hand-over looks at the old name after each of its two renames. pool-P1 (mergerfs
# 2.42.0 over two f2fs and two ext4 disks): under each of the thirteen rename policies run (epmfs, ff, epff, eplfs, eplus, eppfrd, eprand, mfs, lfs, lus, pfrd, rand, newest; lup and the msp policies not run), a folder with parts on two disks renamed through the
# pool moves one disk's part, answers done and leaves the other under the old name; a disk read-only by its mode where the pool gives no
# modes does the same (the approved Q75 entry). recording_renames(through='one disk') renames so on the fake pool

LOOK_CAUSE = '(a disk read-only by its mode where the pool gives no modes, or a rename policy that picks one disk)'


def tree_on_the_disks(version, pool, held):
	'''
	The version folder the fake pool's view holds at version put on the disks too, as a real pool keeps each part on the disk it was made on:
	held is {disk: the top-level names its part holds}, each a copy of the view's entry (links as links), an empty folder for a disk given
	none. The view keeps its own, FakePool having no union. A part holds none of the folder's own attributes, its record (ROOT_META_XATTR)
	among them, which a real pool writes on each disk holding the folder: recording_renames()'s split() keeps the view's on the copy it shows.
	'''
	rel = os.path.relpath(version, pool)
	for disk, names in held.items():
		os.makedirs(os.path.join(disk, rel))
		for name in names:
			source, dest = os.path.join(version, name), os.path.join(disk, rel, name)
			if os.path.isdir(source) and not os.path.islink(source):
				shutil.copytree(source, dest, symlinks=True)
			else:
				shutil.copy2(source, dest, follow_symlinks=False)


@pytest.mark.unit
def test_a_hand_over_whose_tree_rename_leaves_a_part_fails_and_the_scan_finishes_it(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: 0.56 has no look after the tree's rename, so a part a disk kept at V0 goes unseen: on a real pool where the skeleton is on the
	# disk that renamed its part, the skeleton's rename lands beside the kept part and it commits V0 and V1 short (reasoned from pool-P1's
	# split); here, the fake's view showing the kept part at V0, the skeleton's rename onto it is refused, as on a pool where the skeleton is
	# on the disk that kept the part (on f2fs and ext4 ENOTEMPTY; on the container's XFS EEXIST, which do_backup() takes for a version folder
	# already there: "Not backing up into <V1>", uncommitted, no JobFailure, V0 reading short). Disk a holds V0's files and disk b its folder
	# d (copies of the view's), and the tree's rename through the pool renames a's part alone and answers done. The look lists V0 through
	# the pool, finds d, and fails the attempt with its text before the flush: V1 with no change list, the skeleton in staging, V0 reading
	# d alone until the scan (the ground truth's lines of its two files, taken out once looked at: spec section 7 warns of it; its record of
	# the monitored folder is still read, from the part kept). The next scan finishes the
	# rename on b itself (finish_tree_rename()), each disk's part of the skeleton goes in (put on the disks as a real pool keeps them), and
	# the roll-forward commits V1, every version reading right
	branches = pool_vault(r_job, fake_pool)
	a, b = (os.path.join(branch, r_job.job_name) for branch in branches)
	base(r_job)
	v0 = committed_versions(r_job)[-1]
	expected = {0: snapshot_tree(r_job.monitor)}
	events = modify_big(r_job)
	expected[1] = snapshot_tree(r_job.monitor)
	tree_on_the_disks(v0, r_job.vault, {branches[0]: ['big.txt', 'small.txt'], branches[1]: ['d']})
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, r_job.vault, branches, through='one disk')
		with pytest.raises(rv.JobFailure) as failed:
			backup_events(r_job, events, **KEPT)
	[v1] = [os.path.join(r_job.job_vault, name) for name in folders_numbered(r_job, 1)]
	real = os.path.realpath(r_job.job_vault)
	assert (os.path.join(real, os.path.basename(v0)), os.path.join(real, os.path.basename(v1))) in through
	assert failed.value.reason == f"a disk of the pool left part of {v0} behind when it was renamed to {v1} {LOOK_CAUSE}: the next attempt's scan finishes the rename{KEEP_THE_FOLDER}"
	# the split, and nothing committed: b's part under V0, which the pool shows there, a's under V1, V1 with no list, the skeleton in staging
	assert os.listdir(os.path.join(b, os.path.basename(v0))) == ['d'] and sorted(os.listdir(os.path.join(a, os.path.basename(v1)))) == ['big.txt', 'small.txt']
	assert os.listdir(v0) == ['d'] and committed_versions(r_job) == [v0]
	# the ground truth's lines: V0's entries on the disk that renamed its part, read as nothing after the batch. Not V0's own record of the
	# monitored folder (the '' line): the part kept at V0 holds it, as mergerfs's setxattr put it on each disk holding the folder (its default
	# policy, epall), and the pool reads it there (split() keeps it on the stand-in's copy), so it reads the same under root and without
	lost = [line for line in view_truth.WRONG if line.startswith(f'{os.path.basename(v0)}:')]
	assert not view_truth.ENABLED or {line.split(': read ', 1)[0] for line in lost} == {f'{os.path.basename(v0)}:{rel!r}' for rel in ('big.txt', 'small.txt')}, lost
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]
	staging = rv.staging_path(r_job.job_vault)
	[skeleton] = [os.path.join(staging, name) for name in os.listdir(staging) if name.startswith(rv.SKELETON_PREFIX)]
	names = sorted(os.listdir(skeleton))
	skeleton_on_the_disks(skeleton, r_job.vault, {branches[0]: names[:1], branches[1]: names[1:]})
	on_disks, _ = recording_renames(monkeypatch, r_job.vault, branches, through=True)
	rv.get_vault_info(r_job.job_vault)
	part = os.path.join(rv.STAGING_NAME, os.path.basename(skeleton))
	assert on_disks == [(os.path.join(b, os.path.basename(v0)), os.path.join(b, os.path.basename(v1))),
		(os.path.join(a, part), os.path.join(a, os.path.basename(v0))), (os.path.join(b, part), os.path.join(b, os.path.basename(v0)))]
	assert sorted(os.listdir(v0)) == names and all(os.path.islink(os.path.join(v0, name)) for name in names)
	roll_forward(r_job)
	assert committed_versions(r_job) == [v0, v1]
	assert check_vault(r_job.job_vault, expected, set()) == []


@pytest.mark.unit
def test_a_hand_over_whose_skeleton_rename_leaves_a_part_fails_and_the_scan_finishes_it(r_job, root_records, fake_pool, monkeypatch):
	# FAILS: 0.56 has no look after the skeleton's rename, so the attempt commits (DID NOT RAISE), and on a real pool the part of the
	# skeleton a disk kept in staging goes with the next scan's empty_staging(): V0 reads short of the links that part held, with no error
	# (reasoned from pool-P1's split; the fake's view keeps them). The skeleton's parts are on both disks' staging (put there right before
	# its rename, as a real pool keeps each part on the disk it was made on), and its rename through the pool renames a's part alone and
	# answers done; only that rename is split, so the tree's, which comes first, goes through whole (else the tree's look would fail it
	# first). The look lists the skeleton's name in staging through the pool, finds b's links, and fails the attempt with its text before
	# the flush. The next scan renames b's part in on b itself (finish_skeleton_rename()), and the roll-forward commits V1, every version
	# reading right
	branches = pool_vault(r_job, fake_pool)
	a, b = (os.path.join(branch, r_job.job_name) for branch in branches)
	base(r_job)
	v0 = committed_versions(r_job)[-1]
	expected = {0: snapshot_tree(r_job.monitor)}
	events = modify_big(r_job)
	expected[1] = snapshot_tree(r_job.monitor)
	staging = rv.staging_path(r_job.job_vault)
	skeleton = os.path.join(staging, rv.SKELETON_PREFIX + os.path.basename(v0))
	split_one = os.path.join(os.path.realpath(staging), os.path.basename(skeleton))
	held = {}
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, r_job.vault, branches, through='one disk', only=lambda at, to: at == split_one)
		recorded = os.rename
		def rename(source, dest, *args, **kwargs):
			if os.path.normpath(os.fsdecode(source)) == skeleton and not held:
				names = sorted(os.listdir(skeleton))
				held.update({branches[0]: names[:1], branches[1]: names[1:]})
				skeleton_on_the_disks(skeleton, r_job.vault, held)
			return recorded(source, dest, *args, **kwargs)
		patched.setattr(os, 'rename', rename)
		with pytest.raises(rv.JobFailure) as failed:
			backup_events(r_job, events, **KEPT)
	[v1] = [os.path.join(r_job.job_vault, name) for name in folders_numbered(r_job, 1)]
	assert held and (split_one, os.path.join(os.path.realpath(r_job.job_vault), os.path.basename(v0))) in through
	assert failed.value.reason == f"a disk of the pool left part of the skeleton of {v0} in staging when it was renamed in {LOOK_CAUSE}: the next attempt's scan finishes the rename"
	# a's part is in, b's still in staging, which the pool shows there; nothing committed
	part = os.path.join(rv.STAGING_NAME, os.path.basename(skeleton))
	assert sorted(os.listdir(os.path.join(a, os.path.basename(v0)))) == held[branches[0]] and sorted(os.listdir(os.path.join(b, part))) == held[branches[1]]
	assert sorted(os.listdir(skeleton)) == held[branches[1]] and committed_versions(r_job) == [v0]
	on_disks, _ = recording_renames(monkeypatch, r_job.vault, branches, through=True)
	rv.get_vault_info(r_job.job_vault)
	assert on_disks == [(os.path.join(b, part), os.path.join(b, os.path.basename(v0)))]
	assert not os.path.lexists(skeleton) and sorted(os.listdir(v0)) == held[branches[0]] + held[branches[1]]
	roll_forward(r_job)
	assert committed_versions(r_job) == [v0, v1]
	assert check_vault(r_job.job_vault, expected, set()) == []


@pytest.mark.unit
def test_an_empty_folder_left_at_the_old_name_is_no_part(r_job, root_records, fake_pool, monkeypatch):
	# pin: a part counts by its entries, not its kind (0.56 has no look, so it passes there too). Disk a holds V0's entries and disk b an
	# empty V0 folder (a part of the tree that held none of its entries, which finish_tree_rename() leaves and finish_skeleton_rename()
	# takes); the tree's rename through the pool renames a's part alone and leaves b's empty folder, which the pool shows at V0. No failure:
	# the skeleton is renamed onto that empty folder, and the batch commits, every version reading right
	branches = pool_vault(r_job, fake_pool)
	a, b = (os.path.join(branch, r_job.job_name) for branch in branches)
	base(r_job)
	v0 = committed_versions(r_job)[-1]
	expected = {0: snapshot_tree(r_job.monitor)}
	events = modify_big(r_job)
	expected[1] = snapshot_tree(r_job.monitor)
	names = sorted(os.listdir(v0))
	tree_on_the_disks(v0, r_job.vault, {branches[0]: names, branches[1]: []})
	real = os.path.realpath(r_job.job_vault)
	split_one = os.path.join(real, os.path.basename(v0))
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, r_job.vault, branches, through='one disk', only=lambda at, to: at == split_one)
		backup_events(r_job, events, **KEPT)
	[v1] = [os.path.join(r_job.job_vault, name) for name in folders_numbered(r_job, 1)]
	assert (split_one, os.path.join(real, os.path.basename(v1))) in through
	assert os.listdir(os.path.join(b, os.path.basename(v0))) == [] and sorted(os.listdir(os.path.join(a, os.path.basename(v1)))) == names
	assert committed_versions(r_job) == [v0, v1]
	assert check_vault(r_job.job_vault, expected, set()) == []


@pytest.mark.unit
def test_off_a_pool_the_hand_over_looks_at_nothing(r_job, root_records, monkeypatch):
	# pin: off a pool (0.56 has no look, so it passes there too), on a filesystem with no RENAME_EXCHANGE, where the hand-over makes its two
	# renames (no_exchange()), nothing lists either old name (the newest version's folder, the skeleton in staging) from the tree's rename to
	# the hand-over's end: the look is a pool's alone. Stand-ins for os.scandir and os.listdir note each path they list and whether the
	# tree's rename was made by then; the hand-over is wrapped to say where it ends. The hand-over's own listing of the newest version, which
	# builds the skeleton before the rename, shows the stand-ins reached
	base(r_job)
	v0 = committed_versions(r_job)[-1]
	skeleton = os.path.join(rv.staging_path(r_job.job_vault), rv.SKELETON_PREFIX + os.path.basename(v0))
	no_exchange(monkeypatch)
	renamed, ended, listed = [], [], []
	real_rename, real_hand_over = os.rename, rv.hand_over
	def rename(source, dest, *args, **kwargs):
		real_rename(source, dest, *args, **kwargs)
		if os.path.normpath(os.fsdecode(source)) == v0 and not ended:
			renamed.append(dest)
	def noting(real):
		def listing(path='.', *args, **kwargs):
			if not ended and isinstance(path, (str, bytes, os.PathLike)):
				listed.append((bool(renamed), os.path.normpath(os.fsdecode(path))))
			return real(path, *args, **kwargs)
		return listing
	def hand_over(*args, **kwargs):
		writer = real_hand_over(*args, **kwargs)
		ended.append(True)
		return writer
	monkeypatch.setattr(os, 'rename', rename)
	monkeypatch.setattr(os, 'scandir', noting(os.scandir))
	monkeypatch.setattr(os, 'listdir', noting(os.listdir))
	monkeypatch.setattr(rv, 'hand_over', hand_over)
	backup_events(r_job, modify_big(r_job), **KEPT)
	assert renamed and ended and (False, v0) in listed
	assert [path for after, path in listed if after and path in (v0, skeleton)] == []


@pytest.fixture
def mixed_names(tmp_path, fake_pool):
	"""
	A cut batch's tree (SKELETON_NEW) on a fake pool of two disks, as an apply phase cut half way leaves a change of kind: 'r' and
	'same/deep' each a file on disk a and a folder holding a file on disk b, names of two kinds, beside 'same', a folder on both (x on a, y
	on b), which stays. The version before (SKELETON_OLD) is a plain folder holding nothing at either name, so neither is forwarded. The
	pool's view (the job vault; FakePool has no union) shows the tree as a pool does, a name of two kinds by its first disk's kind, and
	holds no staging folder. No trusted.* attribute is set. Returns ((previous, tree, guard), disk a, disk b): what remove_mixed_names()
	takes, with a guard as the scan's, and the disks.
	"""
	old, new = SKELETON_OLD, SKELETON_NEW
	job_vault = str(tmp_path / 'vault')
	os.makedirs(os.path.join(job_vault, old))
	a, b = fake_pool.add(job_vault, ['a', 'b'])
	for disk, rels in ((a, ('r', 'same/x', 'same/deep')), (b, ('r/in', 'same/y', 'same/deep/in'))):
		for rel in rels:
			put_text(os.path.join(disk, new), rel, rel)
	for rel in ('r', 'same/x', 'same/y', 'same/deep'):
		put_text(os.path.join(job_vault, new), rel, rel)
	return (os.path.join(job_vault, old), os.path.join(job_vault, new), rv.PoolGuard([job_vault], vault=job_vault)), a, b


@pytest.mark.unit
def test_a_name_of_two_kinds_is_renamed_once_then_removed_on_each_disk(mixed_names, monkeypatch):
	# FAILS (read: per-disk shutil.rmtree/os.remove, no rename): each name of two kinds of mixed_names() (r, same/deep) leaves the tree by one
	# rename through the pool, from its pool path to .reverberator_staging/<32 hex>, guard.require() before the first rename and every rename
	# before any removal, then goes by one rm per disk naming only that disk's part; same/, a folder on both, stays. 0.55.9 removed each
	# disk's part under its own name behind the pool, where mergerfs may keep a node of a name the roll-forward writes again (spec section
	# 10). Moved here from tests/test_pool_cut.py (root-only: its vault's record is a trusted.* attribute) and rewritten. FakePool has no
	# union, so a rename of <tree>/<rel> would move the view's entry alone: the recording os.rename carries it to each disk as mergerfs does,
	# moving each disk's part into that disk's staging folder under the hex name (recording_renames()'s through 'disks'), and each stand-in
	# (the rename, multiCMD.run_command's rm, guard.require()) is shown reached
	(previous, tree, guard), a, b = mixed_names
	job_vault = os.path.dirname(tree)
	staging = rv.staging_path(job_vault)
	on_disks, through = recording_renames(monkeypatch, job_vault, (a, b), through='disks')
	# the renames recorded by then, at each check and each rm
	required, removals = [], []
	real_require, real_run = guard.require, rv.multiCMD.run_command
	monkeypatch.setattr(guard, 'require', lambda: required.append(len(through)) or real_require())
	def run(command, *args, **kwargs):
		if list(command[:2]) == ['rm', '-rf']:
			removals.append((len(through), list(command[2:])))
		return real_run(command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD, 'run_command', run)
	rv.remove_mixed_names(previous, tree, guard)
	assert sorted(at for at, _ in through) == [os.path.join(tree, 'r'), os.path.join(tree, 'same', 'deep')], through
	assert len({to for _, to in through}) == 2 and all(os.path.dirname(to) == staging and re.fullmatch('[0-9a-f]{32}', os.path.basename(to)) for _, to in through), through
	assert required == [0] and on_disks == []
	staged = [os.path.relpath(to, job_vault) for _, to in through]
	assert sorted(paths for _, paths in removals) == sorted([os.path.join(disk, rel)] for disk in (a, b) for rel in staged)
	assert {count for count, _ in removals} == {2}
	for disk in (a, b):
		assert not os.path.lexists(os.path.join(disk, SKELETON_NEW, 'r')) and not os.path.lexists(os.path.join(disk, SKELETON_NEW, 'same', 'deep'))
		assert os.listdir(os.path.join(disk, rv.STAGING_NAME)) == []
	assert read_bytes(os.path.join(a, SKELETON_NEW, 'same', 'x')) == b'same/x' and read_bytes(os.path.join(b, SKELETON_NEW, 'same', 'y')) == b'same/y'
	# the view as a pool shows it: both names gone from the tree, staging empty, same/ as it was
	assert sorted(os.listdir(tree)) == ['same'] and sorted(os.listdir(os.path.join(tree, 'same'))) == ['x', 'y'] and os.listdir(staging) == []


@pytest.mark.unit
def test_a_failing_removal_of_a_mixed_name_is_its_line(mixed_names, monkeypatch, capsys):
	# FAILS: 0.55.9 removed each part behind the pool, with no rm and no line. A name of two kinds renamed into staging whose rm fails on disk
	# a (a stand-in for multiCMD.run_command: its first rm on a answers an I/O error) is one line, as empty_staging() and prune_version() log
	# theirs on a pool, naming both paths: Cannot remove <staged>, what is left of <the tree's path>, for now: <rm's words>. The repair goes
	# on: the other name goes on both disks, the failed one's part on b too, and a's part stays in staging for the next scan's empty_staging()
	(previous, tree, guard), a, b = mixed_names
	job_vault = os.path.dirname(tree)
	_, through = recording_renames(monkeypatch, job_vault, (a, b), through='disks')
	class Failed:
		returncode = 1
		stderr = ['rm: cannot remove: I/O error']
		stdout = []
	failed = []
	real_run = rv.multiCMD.run_command
	def run(command, *args, **kwargs):
		if list(command[:2]) == ['rm', '-rf'] and command[2].startswith(a + os.sep) and not failed:
			failed.append(command[2])
			return Failed()
		return real_run(command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD, 'run_command', run)
	capsys.readouterr()
	rv.remove_mixed_names(previous, tree, guard)
	lines = [line for line in capsys.readouterr().out.splitlines() if 'Cannot remove' in line]
	assert len(lines) == 1 and len(failed) == 1, lines
	[(at, staged)] = [(at, to) for at, to in through if os.path.join(a, os.path.relpath(to, job_vault)) == failed[0]]
	# a raw captured line may end with a colour reset: the colour codes are taken out before the words are looked for at its end
	assert re.sub(r'\x1b\[[0-9;]*m', '', lines[0]).endswith(f'Cannot remove {staged}, what is left of {at}, for now: rm: cannot remove: I/O error'), lines
	assert os.path.isfile(failed[0]) and os.listdir(os.path.join(a, rv.STAGING_NAME)) == [os.path.basename(staged)]
	assert os.listdir(os.path.join(b, rv.STAGING_NAME)) == []
	for disk in (a, b):
		assert not os.path.lexists(os.path.join(disk, SKELETON_NEW, 'r')) and not os.path.lexists(os.path.join(disk, SKELETON_NEW, 'same', 'deep'))


@pytest.mark.unit
def test_a_failing_rename_of_a_mixed_name_fails_the_scan(r_job, fake_pool, monkeypatch, capsys):
	# FAILS: 0.55.9 made no rename: it removed each disk's part and the scan went on (DID NOT RAISE). A cut R vault on a fake pool of two
	# disks, scanned through get_vault_info() as test_a_pool_branch_gone_while_a_mixed_name_is_checked_fails_the_scan_and_removes_no_copy
	# scans it, its tree holding two names of two kinds on the disks (d/m1, d/m2: a file on a, a folder on b). The first rename through the
	# pool is done (carried to each disk), the second answers EXDEV (as a pool set to keep paths can: docs/deps.md's mergerfs section, on a rename or link that keeps paths). The rename
	# raises: read_job_vault_r()'s wrapper around prepare_roll_forward() fails the scan with its line (cannot make the tree ... ready for its
	# roll-forward), nothing is removed after it (the first's parts stay in each disk's staging for the next scan's empty_staging(), the
	# second's in the tree), and no 'Cannot remove' line: a log-and-go-on would leave a name of two kinds in the tree for the put-back to
	# work on through the pool
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	a, b = (os.path.join(branch, r_job.job_name) for branch in branches)
	for rel in ('d/m1', 'd/m2'):
		put_text(os.path.join(a, os.path.basename(tree)), rel, rel)
		put_text(os.path.join(b, os.path.basename(tree)), f'{rel}/in', 'in')
		# and in the pool's view (FakePool has no union), by the first disk's kind, as mixed_names() shows it
		put_text(tree, rel, rel)
	_, through = recording_renames(monkeypatch, r_job.vault, branches, through='disks')
	real_rename, tried = os.rename, []
	def rename(source, dest, *args, **kwargs):
		if os.fsdecode(source).startswith(tree + os.sep):
			tried.append(os.fsdecode(source))
			if len(tried) == 2:
				raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), source, None, dest)
		return real_rename(source, dest, *args, **kwargs)
	monkeypatch.setattr(os, 'rename', rename)
	capsys.readouterr()
	with pytest.raises(rv.VaultScanError) as failed:
		rv.get_vault_info(r_job.job_vault)
	assert failed.value.reason.startswith(f'cannot make the tree {tree} ready for its roll-forward: [Errno {errno.EXDEV}]'), failed.value.reason
	# the scan's other renames through the pool (a leftover in staging, which empty_staging() renames first) are not the repair's
	mixed = [(at, to) for at, to in through if at.startswith(tree + os.sep)]
	assert sorted(tried) == [os.path.join(tree, 'd', 'm1'), os.path.join(tree, 'd', 'm2')] and [at for at, _ in mixed] == tried[:1]
	moved, kept = os.path.relpath(tried[0], tree), os.path.relpath(tried[1], tree)
	staged = os.path.relpath(mixed[0][1], r_job.job_vault)
	assert read_bytes(os.path.join(a, staged)) == moved.encode() and read_bytes(os.path.join(b, staged, 'in')) == b'in'
	assert read_bytes(os.path.join(a, os.path.basename(tree), kept)) == kept.encode() and read_bytes(os.path.join(b, os.path.basename(tree), kept, 'in')) == b'in'
	assert [line for line in capsys.readouterr().out.splitlines() if 'Cannot remove' in line] == []


@pytest.mark.unit
def test_a_staging_folder_removed_by_hand_is_made_again_first(mixed_names, monkeypatch):
	# FAILS: 0.55.9 renamed nothing (and read no staging folder), so no rename is recorded. With the job vault's staging folder not there,
	# through the pool or on a disk (removed by hand: mixed_names() makes none), the repair makes it through the pool before its first rename
	# (os.makedirs(), as prune_version() does), so the rename into it fails no scan: a recording os.rename, over recording_renames()'s, looks
	# whether the staging folder stands at each call
	(previous, tree, guard), a, b = mixed_names
	job_vault = os.path.dirname(tree)
	staging = rv.staging_path(job_vault)
	assert not any(os.path.lexists(os.path.join(place, rv.STAGING_NAME)) for place in (job_vault, a, b))
	_, through = recording_renames(monkeypatch, job_vault, (a, b), through='disks')
	real_rename, standing = os.rename, []
	def rename(source, dest, *args, **kwargs):
		standing.append(os.path.isdir(staging))
		return real_rename(source, dest, *args, **kwargs)
	monkeypatch.setattr(os, 'rename', rename)
	rv.remove_mixed_names(previous, tree, guard)
	assert standing == [True, True] and len(through) == 2
	assert os.listdir(staging) == []


@pytest.mark.unit
def test_a_pool_branch_gone_before_the_put_back_acts_fails_the_scan_with_the_tree_as_the_batch_left_it(r_job, fake_pool, monkeypatch):
	# pin: pass 1 of the put-back replaces what the tree holds at each recorded name with version n's entry, on the view the walk that listed the names
	# (give_back_folder_times()) took. A disk gone since is checked before the first act, so that scan's claim, that each act that trusts a listing is
	# checked, holds for it too: PoolNotReady, with the tree's copy as the cut batch wrote it. Fails on f88b07b: the copy is version n's by then, and
	# only the check at the end of the repair fails the scan
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	held = os.path.join(tree, 'd', 'inner.txt')
	assert read_bytes(held) == b'i1'
	real, dropped = rv.give_back_folder_times, []
	def walked(*args, **kwargs):
		recorded = real(*args, **kwargs)
		dropped.append(args)
		fake_pool.drop(branches[2])
		return recorded
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'give_back_folder_times', walked)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert read_bytes(held) == b'i1', 'the put-back replaced the tree\'s copy on a view with a disk gone'
	fake_pool.mount(branches[2])
	roll_forward(r_job)
	versions = committed_versions(r_job)
	assert read_bytes(os.path.join(versions[0], 'd', 'inner.txt')) == b'i0'
	assert read_bytes(os.path.join(versions[-1], 'd', 'inner.txt')) == b'i1'


@pytest.mark.unit
def test_a_disk_dropped_during_the_starts_put_back_stops_the_scan_before_its_first_removal(r_job, fake_pool, monkeypatch):
	# fails on main (goes on): a disk taken out of the pool's list through mergerfs's control file, still mounted, as the start's
	# put-back of a cut tree begins. The pool then hides what that disk holds, a forward link of version n among it, so the names the
	# walk listed and the put-back's own listings no longer say what version n holds there. Pass 1's check before its first act names
	# the disk (the pool's own problem from round 0.55.7, the record's text, spec 3.1): PoolNotReady, with the tree as the cut batch left
	# it and version n as it was. Once the disk is listed again the next
	# attempt rolls forward. On main no check sees a disk the pool stopped listing, and pass 1 replaces the tree's entries
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	put_text(r_job.monitor, 'd/other.txt', 'o0')
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree, previous = tree_of(r_job), committed_versions(r_job)[-1]
	before = (contents_of(tree), contents_of(previous))
	assert before[0]['d/inner.txt'] == ('f', b'i1')
	real, left = rv.put_back_recorded, []
	def putting_back(*args, **kwargs):
		if not left:
			fake_pool.leave(r_job.vault, branches[1])
			left.append(True)
		return real(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'put_back_recorded', putting_back)
		with pytest.raises(rv.PoolNotReady) as failure:
			rv.get_vault_info(r_job.job_vault)
	assert left and failure.value.reason == (f'disk {branches[1]} left pool {r_job.vault}: waiting for it to be listed again '
		'(mount the pool again if it was taken out for good)')
	assert (contents_of(tree), contents_of(previous)) == before
	fake_pool.come_back(r_job.vault, branches[1])
	roll_forward(r_job)
	versions = committed_versions(r_job)
	assert read_bytes(os.path.join(versions[0], 'd', 'inner.txt')) == b'i0'
	assert contents_of(versions[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
@pytest.mark.parametrize('unreadable', ['file', 'folder'])
def test_a_lost_manifest_keeps_what_a_cut_exchange_left_in_staging(r_job, monkeypatch, unreadable):
	# pin for the newest version (passes before and after round 0.55.6's change), and case 3's test for the version before (its tail fails on
	# 102cf04). The design re-check's run N5: on a vault with no RENAME_EXCHANGE a folder goes into the previous version by two renames,
	# its forward link to staging first; a cut between them leaves version n's folder in the tree only. With the manifest lost no
	# row gives the link back, and the source cannot be read at the retry: a file in the folder (mode 000), or a folder in it with
	# files (unreadable_below()). The newest version keeps them: the scan gives the link back from staging (put_back_staged_links())
	# before the put-back's pass 2, which since round 0.55.6 runs over a lost manifest off a pool, removes what the version before
	# does not list. It fails on a pass 2 run over a lost manifest without that link given back first; 0.55.4 kept them too. The version
	# before reads d again too (spec section 6, case 3): on 102cf04 its tail fails, d gone
	put_text(r_job.monitor, 'd/x.bin', big_text('x0'))
	put_text(r_job.monitor, 'd/sub/s.txt', 's0')
	put_text(r_job.monitor, 'd/sub/t.txt', 't0')
	put_text(r_job.monitor, 'top.txt', 't0')
	run_backup(r_job, **KEPT)
	held_before = contents_of(committed_versions(r_job)[-1])
	view_before = read_view(r_job.job_vault, os.path.basename(committed_versions(r_job)[-1]))
	no_exchange(monkeypatch)
	def cut_between(self, rel, st, holder):
		# the first of the two renames, then the cut
		self.two_renames = True
		os.rename(self.kept_path(rel), self.staged())
		raise Cut()
	with monkeypatch.context() as cut:
		cut.setattr(rv.TreeWriter, 'exchange_in', cut_between)
		with pytest.raises(Cut):
			backup_events(r_job, [(True, 'delete', 'd', None)], **KEPT)
	previous = committed_versions(r_job)[-1]
	assert not os.path.lexists(os.path.join(previous, 'd')) and os.path.isdir(os.path.join(tree_of(r_job), 'd'))
	lose_the_manifest(r_job)
	with monkeypatch.context() as denied:
		if unreadable == 'file':
			os.chmod(os.path.join(r_job.monitor, 'd/x.bin'), 0)
		else:
			refused = unreadable_below(denied, os.path.join(r_job.monitor, 'd/sub'))
		try:
			roll_forward(r_job)
		finally:
			os.chmod(os.path.join(r_job.monitor, 'd/x.bin'), 0o644)
	if unreadable == 'folder':
		assert refused, 'the roll-forward\'s walk never opened the unreadable folder'
	newest = committed_versions(r_job)[-1]
	held = contents_of(newest)
	assert {rel: held.get(rel) for rel in held_before} == held_before
	# the version before reads at d what it read before the cut, through the link given back (made a real folder again where the
	# retry's comparison records d/x.bin, whose read failed). The ground truth's lines for d are the cut batch's (nothing after it)
	# and the retry's (nothing before it, as its scan gave the link back): looked at and taken out; any other line still fails the test
	assert read_view(r_job.job_vault, os.path.basename(previous)) == view_before
	lost = lines_at(os.path.basename(previous), 'd')
	# with the ground truth off (REVERB_VIEW_GROUND_TRUTH=0) nothing is watched, so there is no line to look at
	assert not view_truth.ENABLED or (lost and all(line.endswith('None after it') or ': read None before the batch, ' in line for line in lost)), lost
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost]


# ---- D3, items 2 and 3 (spec section 6): over a lost manifest a link a cut left in staging goes back, and pass 2 runs off a pool

def cut_between_the_renames(job, monkeypatch, rel, events):
	'''
	A batch of events cut between the two renames of TreeWriter.exchange_in() at rel, the real ones (the crash harness's kill point there): the
	version before's forward link moved to staging, the folder not in its place yet. The vault takes two renames (a pool, or rv.exchanged()
	faked to answer False). The ground truth's lines of the cut (when it is on) are looked at and taken out: the version before reads nothing at rel after
	it, and each folder above rel, made real on the way, only its mtime moved by the first rename. Returns the version before.
	'''
	previous = committed_versions(job)[-1]
	staging = os.path.normpath(rv.staging_path(job.job_vault))
	real = os.rename
	def rename(source, dest, *args, **kwargs):
		real(source, dest, *args, **kwargs)
		if os.path.normpath(os.fspath(source)) == os.path.join(previous, rel) and os.path.dirname(os.path.normpath(os.fspath(dest))) == staging:
			raise Cut()
	with monkeypatch.context() as cut:
		cut.setattr(rv.os, 'rename', rename)
		with pytest.raises(Cut):
			backup_events(job, events, **KEPT)
	assert not os.path.lexists(os.path.join(previous, rel)) and os.path.isdir(os.path.join(tree_of(job), rel))
	name = os.path.basename(previous)
	lost = lines_at(name, rel)
	assert not view_truth.ENABLED or (lost and all(line.endswith('None after it') for line in lost)), lost
	moved = [line for line in view_truth.WRONG if any(line.startswith(f'{name}:{folder!r}: ') for folder in folders_above(rel))]
	assert all(only_the_mtime_moved(line) for line in moved), moved
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if line not in lost + moved]
	return previous


def lines_at(name, rel):
	'''The ground truth's lines about the entry rel, and those below it, in the version folder name (not those of a sibling whose name starts like rel).'''
	return [line for line in view_truth.WRONG if line.startswith(f'{name}:{rel!r}: ') or line.startswith(f"{name}:'{rel}/")]


def folders_above(rel):
	'''The rels of the folders above rel: 'p' and 'p/q' for 'p/q/d'.'''
	parts = rel.split('/')
	return ['/'.join(parts[:depth]) for depth in range(1, len(parts))]


def only_the_mtime_moved(line):
	'''Whether a ground truth line says an entry reads the same before and after its batch but for its mtime.'''
	was, _, held = line.partition(': read ')[2].partition(' before the batch, ')
	def timeless(text):
		return re.sub(r'mtime_ns=\d+', 'mtime_ns=_', text)
	return timeless(was) == timeless(held.removesuffix(' after it'))


def timeless_at(view, folders):
	'''view with the mtimes of folders left out.'''
	return {rel: entry._replace(mtime_ns=None) if rel in folders else entry for rel, entry in view.items()}


def staged_link_texts(job):
	'''The texts of the links in job's staging folder, sorted.'''
	staging = rv.staging_path(job.job_vault)
	return sorted(os.readlink(os.path.join(staging, name)) for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name)))


def folder_backed_up(job, folder='d', top=True):
	'''folder/x.txt, folder/y.txt and, with top, top.txt backed up (without it the folder's first part is the tree's only top-level entry); what the version reads, by the oracle.'''
	put_text(job.monitor, f'{folder}/x.txt', 'x0')
	put_text(job.monitor, f'{folder}/y.txt', 'y0')
	if top:
		put_text(job.monitor, 'top.txt', 't0')
	run_backup(job, **KEPT)
	return read_view(job.job_vault, os.path.basename(committed_versions(job)[-1]))


class CutAfterThePutBack(BaseException):
	'''A kill once the scan gave the links back (and flushed them), before the rest of the tree's repair.'''


@pytest.mark.unit
@pytest.mark.parametrize('after', ['the_scan', 'two_scans', 'the_comparison'])
def test_a_folder_moved_between_two_renames_is_not_lost_where_its_disk_is_back_before_the_next_backup(r_job, fake_pool, monkeypatch, capsys, after):
	# FAILS on the base: no line tells the loss [the_comparison], or V0 lacks d for good, with no line, as the scan emptied staging [the_scan, two_scans]. V1, on the stand-in pool, cut between the two renames
	# that record d in V0, its folder on a disk out of the pool's list at the daemon's first look; the disk listed again before a second V1 is made: right
	# after that scan, after a second one (another start, or an attempt that made no version), or once a comparison had held V0's rows against it without the
	# folder, which tells the loss. V0's link to d is in staging, and then no row of the vault database says that V0 held it any more, so staging keeps that link
	# until a version has the number of the folder it names, and the roll-forward gives it back by its text: V0 reads as it did, and V1 is the tree. The link
	# goes at the next scan
	from tests.test_r_scan import a_start_ends_before_its_version, gone_from
	fake_pool.add(r_job.vault, ['a', 'b'])
	before = folder_backed_up(r_job)
	os.remove(os.path.join(r_job.monitor, 'd', 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd/x.txt', None)])
	tree = tree_of(r_job)
	out = os.path.join(r_job.root, 'on the disk out')
	os.rename(tree, out)
	if after == 'the_comparison':
		assert a_start_ends_before_its_version(r_job, monkeypatch, capsys) == [
			gone_from(r_job.job_vault, os.path.basename(previous), 4, 'd/', os.path.basename(tree), pooled=True)]
	else:
		for _ in range(2 if after == 'two_scans' else 1):
			rv.VAULTS_WITH_VERSIONS.clear()
			rv.get_vault_info(r_job.job_vault)
	assert staged_link_texts(r_job) == [rv.forward_text('d', os.path.basename(tree))]
	os.rename(out, tree)
	roll_forward(r_job)
	# the ground truth's lines of that batch: V0 reads d again, which it did not as the batch began
	assert not view_truth.ENABLED or [line.partition(': read None before the batch, ')[0] for line in view_truth.WRONG] == [
		f'{os.path.basename(previous)}:{rel!r}' for rel in ('d', 'd/x.txt', 'd/y.txt')], view_truth.WRONG
	view_truth.WRONG.clear()
	assert committed_versions(r_job) == [previous, tree]
	assert timeless_at(read_view(r_job.job_vault, os.path.basename(previous)), ['']) == timeless_at(before, [''])
	assert contents_of(tree) == contents_of(r_job.monitor)
	rv.get_vault_info(r_job.job_vault)
	assert staged_link_texts(r_job) == []


@pytest.mark.unit
@pytest.mark.parametrize('what', ['links', 'files'])
def test_a_staged_link_whose_readlink_fails_stops_the_scan(r_job, monkeypatch, what):
	# a look that fails says nothing of the staged link, the only record of the folder where the database is lost: the scan refuses, and the next one gives the link back
	from tests.test_r_scan import links_listed_as
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	before = folder_backed_up(r_job)
	os.remove(os.path.join(r_job.monitor, 'd', 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd/x.txt', None)])
	tree = tree_of(r_job)
	text = rv.forward_text('d', os.path.basename(tree))
	staging = rv.staging_path(r_job.job_vault)
	link = next(os.path.join(staging, name) for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name)))
	lose_the_manifest(r_job)
	with monkeypatch.context() as patched:
		links_listed_as(what, patched, r_job.job_vault)
		failed = looks_fail(patched, 'put_back_staged_links', link, look='readlink')
		with pytest.raises(rv.VaultScanError):
			rv.get_vault_info(r_job.job_vault)
	assert failed == [link] and staged_link_texts(r_job) == [text]
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, 'd')) == text

@pytest.mark.unit
def test_a_cut_between_two_renames_on_a_vault_that_lists_links_as_files_puts_the_staged_link_back(r_job, monkeypatch):
	# FAILS on 0.56.4: the version before keeps nothing at d, and the folder's files are in no version, with no line. On a CIFS vault, which takes two renames and lists its links as files
	# (links_listed_as(), for the scan, reached), a batch that removes d moves the version before's link to d to staging, is cut before d is in its place, and the vault database is lost. The
	# scan asks each staged entry by readlink, not the listing, and gives the link back: the version before reads as it did, and the newest is the monitored tree
	from tests.test_r_scan import links_listed_as
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	before = folder_backed_up(r_job)
	shutil.rmtree(os.path.join(r_job.monitor, 'd'))
	previous = cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd', None)])
	tree = tree_of(r_job)
	text = rv.forward_text('d', os.path.basename(tree))
	lose_the_manifest(r_job)
	with monkeypatch.context() as patched:
		links_listed_as('files', patched, r_job.job_vault)
		rv.get_vault_info(r_job.job_vault)
	assert os.path.islink(os.path.join(previous, 'd')) and os.readlink(os.path.join(previous, 'd')) == text, 'the version before holds nothing at d'
	roll_forward(r_job)
	assert committed_versions(r_job) == [previous, tree]
	assert timeless_at(read_view(r_job.job_vault, os.path.basename(previous)), ['']) == timeless_at(before, [''])
	assert contents_of(tree) == contents_of(r_job.monitor)


@pytest.mark.unit
@pytest.mark.parametrize('rel', ['d', 'p/d'])
def test_a_cut_between_two_renames_over_a_lost_manifest_puts_the_staged_link_back(r_job, monkeypatch, rel):
	# case 3 of spec section 6, fails on 102cf04 (and on 0.55.4): on a vault with no RENAME_EXCHANGE a batch that deletes <rel>/x.txt makes rel real
	# in the version before by two renames, its forward link to staging first (p first for p/d); a cut between them, the manifest lost, and a
	# start. The scan keeps the link in staging (empty_staging()) and gives it back to the version before as the tree is made ready for its
	# roll-forward (put_back_staged_links(), in prepare_roll_forward()); a cut after that, with the repair not done, leaves the link given
	# back and the staged one, which the next scan finds no longer due, and keeps in staging, as its tree stands (fails on 46ae3f2, which
	# emptied staging there). Once rolled forward every version reads right by the
	# oracle: the version before what it read before the cut, the newest the monitored tree. For p/d the time of p, which the cut's first rename
	# moved, is left out: no row gives it back over a lost manifest (the approved limitation "After a crash, a folder whose row holds no record
	# can keep the backup's time"). On 102cf04 the link goes with staging: the version before holds nothing at rel, and the retry's delete of
	# <rel>/x.txt finds nothing to record there, so x.txt is in no version
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	before = folder_backed_up(r_job, rel)
	os.remove(os.path.join(r_job.monitor, rel, 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, rel, [(False, 'delete', f'{rel}/x.txt', None)])
	tree = tree_of(r_job)
	text = rv.forward_text(rel, os.path.basename(tree))
	assert staged_link_texts(r_job) == [text]
	staging = rv.staging_path(r_job.job_vault)
	# the cut left the link, and the folder exchange_in() had built beside it (the scan removes it, and keeps the link)
	names = [name for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name))]
	assert len(names) == 1 and len(os.listdir(staging)) == 2
	lose_the_manifest(r_job)
	def cut(*args, **kwargs):
		raise CutAfterThePutBack()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'remove_mixed_names', cut)
		with pytest.raises(CutAfterThePutBack):
			rv.get_vault_info(r_job.job_vault)
	link = os.path.join(previous, rel)
	assert os.path.islink(link) and os.readlink(link) == text, f'the version before holds nothing at {rel}'
	assert os.listdir(staging) == names and staged_link_texts(r_job) == [text]
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(link) == text
	# the one link, and not the folder the cut left beside it (staged_link_texts() lists only links)
	assert os.listdir(staging) == names and staged_link_texts(r_job) == [text], 'the scan removed the link while its tree stands'
	roll_forward(r_job)
	versions = committed_versions(r_job)
	assert versions == [previous, tree]
	assert timeless_at(read_view(r_job.job_vault, os.path.basename(previous)), folders_above(rel)) == timeless_at(before, folders_above(rel))
	assert contents_of(tree) == contents_of(r_job.monitor)
	assert rows_match_vault(r_job.job_vault) == []
	assert view_truth.wrong_lists(r_job.job_vault) == []


@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['lost', 'kept'])
def test_a_link_a_cut_left_in_staging_stays_until_the_scan_after_the_commit(r_job, monkeypatch, manifest):
	# the link a cut between the two renames of exchange_in() left in staging is the entry's only record over a lost manifest: the scan keeps it
	# there (empty_staging()), whatever it judged, until a version has the number of the folder it names. The roll-forward
	# commits the tree under that name after its flush of every vault disk (flush_copies()), so the link given back is on the disk before its
	# staged copy goes: the link is still in staging once the roll-forward committed, and the scan after the commit removes it. With the
	# manifest kept the rows give the link back, and the staged one is kept the same way. Fails on 46ae3f2: the first scan empties staging
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	before = folder_backed_up(r_job)
	os.remove(os.path.join(r_job.monitor, 'd', 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd/x.txt', None)])
	tree = tree_of(r_job)
	text = rv.forward_text('d', os.path.basename(tree))
	if manifest == 'lost':
		lose_the_manifest(r_job)
	rv.get_vault_info(r_job.job_vault)
	assert staged_link_texts(r_job) == [text], 'the scan removed the link while its tree stands'
	roll_forward(r_job)
	assert committed_versions(r_job) == [previous, tree]
	assert staged_link_texts(r_job) == [text], 'the link went before the commit'
	# the crash runs' vault oracle, whose retry ends at the commit, takes the kept link as the vault's own state (its other lines need root)
	assert [line for line in check_vault(r_job.job_vault, {}, set()) if line.startswith('left in staging')] == []
	rv.get_vault_info(r_job.job_vault)
	assert os.listdir(rv.staging_path(r_job.job_vault)) == [], 'the scan after the commit kept the link'
	assert read_view(r_job.job_vault, os.path.basename(previous)) == before
	assert contents_of(tree) == contents_of(r_job.monitor)


def a_cut_between_the_renames_at_d(r_job, monkeypatch, manifest):
	'''(version before, tree, the staged link's text): folder_backed_up()'s d cut between the two renames of exchange_in(), the manifest lost with manifest 'lost'.'''
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	folder_backed_up(r_job)
	os.remove(os.path.join(r_job.monitor, 'd', 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd/x.txt', None)])
	tree = tree_of(r_job)
	if manifest == 'lost':
		lose_the_manifest(r_job)
	return previous, tree, rv.forward_text('d', os.path.basename(tree))


@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['lost', 'kept'])
def test_the_link_a_scan_gives_back_is_flushed_right_after_it_is_written(r_job, monkeypatch, manifest):
	# the link a cut between the two renames left in staging is given back to the version before as the tree is made ready (by the rows, or by
	# its text over a lost manifest). The commit removes the copy in staging, the entry's only record over a lost manifest: so the vault's disks are flushed at once, where the
	# roll-forward's own flush is many copies away. The flush finds the link there; the scan after it, with no link to give back, flushes
	# nothing for it. Fails on eedbabd: the first scan makes no flush
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, manifest)
	link = os.path.join(previous, 'd')
	seen = []
	real = rv.flush_or_fail
	def flush(*args, **kwargs):
		seen.append((sys._getframe(1).f_code.co_name, os.path.islink(link) and os.readlink(link) == text))
		return real(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_or_fail', flush)
		rv.get_vault_info(r_job.job_vault)
		assert seen == [('prepare_roll_forward', True)]
		del seen[:]
		rv.get_vault_info(r_job.job_vault)
		assert seen == []
	roll_forward(r_job)
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
def test_a_failed_sync_after_the_link_given_back_fails_the_scan_and_the_next_goes_on(r_job, monkeypatch):
	# nothing goes on past a failed sync: the link is written and its flush fails, so the scan fails (JobFailure) with the link in the version
	# before and its staged copy kept; the next scan, whose sync works, finds the link there, and the roll-forward commits right. Fails on
	# eedbabd: the scan does not fail
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, 'lost')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_vault_disks', lambda job_vault, job_name: ['/dev/fake'])
		with pytest.raises(rv.JobFailure) as failed:
			rv.get_vault_info(r_job.job_vault)
	assert '/dev/fake failed a sync' in failed.value.reason
	assert os.readlink(os.path.join(previous, 'd')) == text and staged_link_texts(r_job) == [text]
	rv.get_vault_info(r_job.job_vault)
	roll_forward(r_job)
	assert committed_versions(r_job) == [previous, tree]
	assert contents_of(tree) == contents_of(r_job.monitor)


def a_link_probe_with_its_text_lost(r_job, monkeypatch):
	'''
	A cut batch's tree (a modify of small.txt, and a create of new.txt that the version before does not hold) and, in staging, a link probe
	(link_refused_by_vault()) a cut left, whose readlink answers ENOENT from the returned context's patch on: an f2fs link whose text missed the
	checkpoint (is_skeleton() reads it so). Returns (version before, tree, the probe's path, the function that starts the stand-in). A stand-in
	for any link left so at the top of staging while a tree stands, a record's copy of a link where hard links are refused: a probe left so
	goes earlier, as link_refused_by_vault() runs only in a batch with no tree.
	'''
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	put_text(r_job.monitor, 'new.txt', 'n1')
	cut_before_the_commit(r_job, [(False, 'modify', 'small.txt', None), (False, 'create', 'new.txt', None)], monkeypatch)
	tree, previous = tree_of(r_job), committed_versions(r_job)[-1]
	assert os.path.isfile(os.path.join(tree, 'new.txt')) and not os.path.lexists(os.path.join(previous, 'new.txt'))
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging, exist_ok=True)
	probe = os.path.join(staging, '.link-probe-' + 'a' * 32)
	os.symlink('x' * 20, probe)
	real = os.readlink
	def readlink(path, *args, **kwargs):
		if os.fspath(path) == probe:
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), probe)
		return real(path, *args, **kwargs)
	return previous, tree, probe, lambda patched: patched.setattr(rv.os, 'readlink', readlink)


@pytest.mark.unit
def test_a_staged_link_without_its_text_is_passed_over_by_the_put_back(r_job, monkeypatch):
	# a link in staging whose readlink says ENOENT (a probe a cut left, its text lost on f2fs) records nothing: the put-back passes it over, and
	# writes the link due beside it. Fails on eedbabd: the put-back raises FileNotFoundError, as it did at every scan
	previous, tree, probe, lose_text = a_link_probe_with_its_text_lost(r_job, monkeypatch)
	os.symlink(rv.forward_text('new.txt', os.path.basename(tree)), os.path.join(rv.staging_path(r_job.job_vault), 'a1b2c3'))
	with monkeypatch.context() as patched, vault_unit(r_job.job_vault):
		lose_text(patched)
		written = rv.put_back_staged_links(previous, tree, r_job.job_vault, rv.PoolGuard([r_job.job_vault]))
	assert written is True
	assert os.readlink(os.path.join(previous, 'new.txt')) == rv.forward_text('new.txt', os.path.basename(tree))


@pytest.mark.unit
def test_a_link_probe_with_its_text_lost_does_not_fail_the_scan_over_a_lost_manifest(r_job, monkeypatch, capsys):
	# the scan over a lost manifest read every link in staging to give back what a cut left, and a probe with no text failed it at every scan
	# (VaultScanError) until it was removed by hand. Fails on eedbabd: the scan fails. The put-back passes over a link it cannot read
	# (readlink's ENOENT), and empty_staging() removes it at once with no line, though the cut batch's tree stands: its lstat says link, so it is there and
	# records nothing (from round 0.56.4; until then it stayed as long as the tree did, with a line at each scan, as one that a disk out of a pool hides)
	previous, tree, probe, lose_text = a_link_probe_with_its_text_lost(r_job, monkeypatch)
	lose_the_manifest(r_job)
	capsys.readouterr()
	with monkeypatch.context() as patched:
		lose_text(patched)
		rv.get_vault_info(r_job.job_vault)
		assert not os.path.lexists(probe) and probe not in capsys.readouterr().out
		roll_forward(r_job)
		assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


def textless_at(patched, path):
	'''
	From here on os.readlink() of path answers ENOENT, as for an f2fs link whose text missed the checkpoint (a checkpoint inside symlink(2), then
	a power cut), until a link is written there again (os.symlink() to path): the stand-in for that path alone, on patched. Returns the list
	that gets path at each readlink it answered so.
	'''
	real_readlink, real_symlink, answered, written = os.readlink, os.symlink, [], []
	def readlink(target, *args, **kwargs):
		if not written and os.path.normpath(os.fspath(target)) == path:
			answered.append(path)
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.fspath(target))
		return real_readlink(target, *args, **kwargs)
	def symlink(text, target, *args, **kwargs):
		real_symlink(text, target, *args, **kwargs)
		if os.path.normpath(os.fspath(target)) == path:
			written.append(path)
	patched.setattr(rv.os, 'readlink', readlink)
	patched.setattr(rv.os, 'symlink', symlink)
	return answered


def steps_of_the_put_back(patched, staging, after=None):
	'''
	What the scan makes, links and removes with os.symlink(), os.link() and os.unlink() from here on, but for a link probe: the list of (call, the path it works on, or a hard link's place), on patched, and
	('forget', the path) where it has the pool forget what it holds. With after, the scan is cut (Cut) after the first of that call that works in staging or on what lies there, as each of the three does for a link given back.
	'''
	seen, forget = [], rv.forget_pool_cache
	patched.setattr(rv, 'forget_pool_cache', lambda path: seen.append(('forget', path)) or forget(path))
	def recorded(name, real):
		def call(*args, **kwargs):
			answer = real(*args, **kwargs)
			paths = [os.path.normpath(os.fspath(path)) for path in args[1 if name == 'symlink' else 0:]]
			if not os.path.basename(paths[-1]).startswith('.link-probe'):
				seen.append((name, paths[-1]))
				if name == after and os.path.dirname(paths[0]) == staging:
					raise Cut()
			return answer
		return call
	for name in ('symlink', 'link', 'unlink'):
		patched.setattr(rv.os, name, recorded(name, getattr(os, name)))
	return seen


@pytest.mark.unit
@pytest.mark.parametrize('cut, lost', [('symlink', None), ('symlink', 'its text'), ('link', None), ('unlink', None), (None, None)])
@pytest.mark.parametrize('manifest, pool', [('kept', False), ('lost', False), ('kept', True)])
def test_a_start_cut_at_each_step_of_a_link_given_back(r_job, fake_pool, monkeypatch, manifest, pool, cut, lost):
	# the version before gets back the link that a cut between two renames moved to staging, by the rows, or over a lost manifest by the staged link's text: made in staging, hard linked in, its staging name
	# removed. No link is ever made at its place, where a power cut on f2fs could keep it without its text (docs/deps.md); in staging such a one (a stand-in: its readlink answers ENOENT) is let go, and the link
	# is given back by the start after. Fails on the code before: the link is made at its place
	if pool:
		pool_vault(r_job, fake_pool)
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, manifest)
	before = {rel: entry for rel, entry in read_view(r_job.job_vault, os.path.basename(previous)).items() if rel != 'd'}
	staging, link = os.path.normpath(rv.staging_path(r_job.job_vault)), os.path.join(previous, 'd')
	with monkeypatch.context() as patched:
		seen = steps_of_the_put_back(patched, staging, cut)
		if cut is None:
			rv.get_vault_info(r_job.job_vault)
		else:
			with pytest.raises(Cut):
				rv.get_vault_info(r_job.job_vault)
	made = [path for call, path in seen if call == 'symlink']
	assert len(made) == 1 and os.path.dirname(made[0]) == staging, seen
	# in this order, with nothing between, and the pool told at the end, as the folders above the link can have moved
	steps = [('symlink', made[0]), ('link', link), ('unlink', made[0]), ('forget', previous)]
	assert seen[:len(steps)] == steps[:[call for call, _ in steps].index(cut) + 1 if cut else None], seen
	assert (os.readlink(link) if os.path.lexists(link) else None) == (None if cut == 'symlink' else text)
	assert os.path.lexists(made[0]) == (cut in ('symlink', 'link'))
	with monkeypatch.context() as patched:
		if lost:
			read = textless_at(patched, made[0])
		rv.get_vault_info(r_job.job_vault)
		assert not lost or read, 'the scan never read the link'
	assert os.readlink(link) == text and os.path.lexists(made[0]) == (cut in ('symlink', 'link') and not lost)
	roll_forward(r_job)
	assert committed_versions(r_job) == [previous, tree]
	assert contents_of(tree) == contents_of(r_job.monitor) and rows_match_vault(r_job.job_vault) == []
	view = read_view(r_job.job_vault, os.path.basename(previous))
	assert {rel: entry for rel, entry in view.items() if rel in before} == before and {rel for rel in view if rel not in before} == {'d', 'd/x.txt', 'd/y.txt'}
	# the version has the tree's number now, so nothing kept there stays
	rv.get_vault_info(r_job.job_vault)
	assert os.listdir(staging) == []


def missed_once(patched, path, by=None):
	'''The next os.readlink() of path, made in or below the function by where one is named, finds nothing, as one look at a pool can, and every one after it finds the link: the list that gets path then, on patched.'''
	real, missed = os.readlink, []
	def asked():
		frame = sys._getframe(1)
		while frame is not None and frame.f_code.co_name != by:
			frame = frame.f_back
		return by is None or frame is not None
	def readlink(target, *args, **kwargs):
		if not missed and os.path.normpath(os.fspath(target)) == path and asked():
			missed.append(path)
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.fspath(target))
		return real(target, *args, **kwargs)
	patched.setattr(rv.os, 'readlink', readlink)
	return missed


@pytest.mark.unit
@pytest.mark.parametrize('step', ['given back', 'kept in staging', 'no skeleton'])
def test_a_link_that_one_look_misses_is_no_link_with_no_text(r_job, monkeypatch, step):
	# FAILS: the link in staging is passed over, and the version before lacks d for good with no word, or it is removed there, the entry's only record while its version's folder does not show; and a version
	# folder that holds a user's link alone is taken for one that holds nothing
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, 'lost')
	staging = rv.staging_path(r_job.job_vault)
	link, = (path for path in (os.path.join(staging, name) for name in os.listdir(staging)) if os.path.islink(path))
	if step == 'no skeleton':
		link = os.path.join(r_job.root, 'V7--2030-01-01_00-00-00_-0800', 'mine')
		os.mkdir(os.path.dirname(link))
		os.symlink('elsewhere', link)
	with monkeypatch.context() as patched:
		# a scan empties staging first, which reads the link too: at 'given back' the miss is the put-back's own read
		missed = missed_once(patched, os.path.normpath(link), 'put_back_staged_links' if step == 'given back' else None)
		if step == 'given back':
			rv.get_vault_info(r_job.job_vault)
			assert os.readlink(os.path.join(previous, 'd')) == text
		elif step == 'kept in staging':
			rv.empty_staging(r_job.job_vault, 0, False)
			assert os.listdir(staging) == [os.path.basename(link)]
		else:
			assert rv.is_skeleton(os.path.dirname(link)) is False
		assert missed


@pytest.mark.unit
def test_a_link_is_given_back_where_staging_was_removed_by_hand(r_job, monkeypatch):
	# pin: by the rows, which say where the link stood, though the one that the cut moved to staging went with it
	previous, _, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, 'kept')
	shutil.rmtree(rv.staging_path(r_job.job_vault))
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, 'd')) == text and os.listdir(rv.staging_path(r_job.job_vault)) == []


@pytest.mark.unit
def test_the_link_given_back_is_a_new_one_where_the_disk_of_the_one_in_staging_is_read_only(r_job, monkeypatch):
	# pin: a hard link of a name on a disk that is read-only by now answers EROFS, on a pool too, where a new link goes to another disk
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, 'lost')
	staging = rv.staging_path(r_job.job_vault)
	left = [path for path in (os.path.join(staging, name) for name in os.listdir(staging)) if os.path.islink(path)]
	assert [os.readlink(path) for path in left] == [text]
	real = os.link
	def link(source, dest, **kwargs):
		if os.fspath(source) in left:
			raise OSError(errno.EROFS, os.strerror(errno.EROFS), source, None, dest)
		return real(source, dest, **kwargs)
	monkeypatch.setattr(rv.os, 'link', link)
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, 'd')) == text


@pytest.mark.unit
@pytest.mark.parametrize('refused', ['the link', 'the copy made where no link can be'])
def test_a_link_that_cannot_be_given_back_leaves_no_name_in_staging(r_job, monkeypatch, refused):
	# FAILS: each attempt leaves one more name of the link there, until the job goes on
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, 'lost')
	staging = os.path.normpath(rv.staging_path(r_job.job_vault))
	def links():
		return sorted(name for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name)))
	before = links()
	real_link, real_command = os.link, rv.copy_command
	def link(source, dest, **kwargs):
		if os.path.dirname(os.fspath(source)) == staging and os.fspath(dest) == os.path.join(previous, 'd'):
			code = errno.EIO if refused == 'the link' else errno.EPERM
			raise OSError(code, os.strerror(code), source, None, dest)
		return real_link(source, dest, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv.os, 'link', link)
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if os.path.dirname(source) == staging else real_command(source, dest))
		for _ in range(2):
			with pytest.raises((rv.VaultScanError, rv.JobFailure)):
				rv.get_vault_info(r_job.job_vault)
			rv.VAULTS_WITH_VERSIONS.clear()
			assert links() == before
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, 'd')) == text


@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['kept', 'lost'])
def test_a_link_with_no_text_that_an_older_release_gave_back_is_named_and_its_removal_is_enough(r_job, monkeypatch, manifest):
	# a release before 0.56.7 wrote the link at its place, where a power cut on f2fs could keep it without its text (a stand-in: its readlink answers ENOENT). Each start names it, and changes nothing; with
	# that link removed by hand the next one gives it back and the job goes on (README line 51)
	previous, tree, text = a_cut_between_the_renames_at_d(r_job, monkeypatch, manifest)
	link = os.path.join(previous, 'd')
	os.symlink(text, link)
	with monkeypatch.context() as patched:
		textless_at(patched, link)
		for _ in range(2):
			with pytest.raises(rv.VaultScanError) as refused:
				rv.get_vault_info(r_job.job_vault)
			assert f"No such file or directory: '{link}'" in refused.value.reason
			rv.VAULTS_WITH_VERSIONS.clear()
		assert os.path.islink(link)
	os.unlink(link)
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(link) == text
	roll_forward(r_job)
	assert committed_versions(r_job) == [previous, tree] and read_view(r_job.job_vault, os.path.basename(previous))['d/x.txt'].kind == 'f'
	assert contents_of(tree) == contents_of(r_job.monitor) and rows_match_vault(r_job.job_vault) == []


def gone_at(patched, path):
	'''
	From here on os.readlink() and os.lstat() of path answer ENOENT, as for an entry of a disk gone out of its pool since a listing showed it,
	back by the time anything else looks: the stand-in for that path alone, on patched. Returns the list that gets path at each look answered so.
	'''
	answered = []
	def gone(real):
		def look(target, *args, **kwargs):
			if os.path.normpath(os.fspath(target)) == path:
				answered.append(path)
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.fspath(target))
			return real(target, *args, **kwargs)
		return look
	patched.setattr(rv.os, 'readlink', gone(os.readlink))
	patched.setattr(rv.os, 'lstat', gone(os.lstat))
	return answered


def a_users_link_beside(tmp_path, fake_pool, beside):
	'''
	A name of the version before, g, on two disks of a fake pool: on disk a a user's link with its text (y.txt), on disk b a real file (beside
	'real', holding "held") or a forward link (beside 'forward'). Returns (the version before through the pool, the link, the entry beside it,
	the tree's folder name).
	'''
	version, tree = 'V1--2026-01-01_00-00-00_-0800', 'V2--2026-01-02_00-00-00_-0800'
	previous = os.path.join(str(tmp_path), 'pool', 'job', version)
	os.makedirs(previous)
	disk_a, disk_b = fake_pool.add(os.path.join(str(tmp_path), 'pool'), ['a', 'b'])
	link, other = os.path.join(disk_a, 'job', version, 'g'), os.path.join(disk_b, 'job', version, 'g')
	os.makedirs(os.path.dirname(link))
	os.symlink('y.txt', link)
	if beside == 'real':
		put_text(os.path.dirname(other), 'g', 'held')
	else:
		os.makedirs(os.path.dirname(other))
		os.symlink(rv.forward_text('g', tree), other)
	return previous, link, other, tree


@pytest.mark.unit
def test_a_link_gone_since_the_listing_says_nothing_of_its_name(tmp_path, fake_pool, monkeypatch):
	# a disk out between remove_shadowed_links()'s listing and its readlink, back by its unlink: readlink and lstat answer ENOENT for its link
	# (gone_at()), here a user's link with its text. It is no link with no text (an lstat no longer finds it) and says nothing of its name:
	# beside a real entry on another disk it stays. Fails on 131d7c9: the user's link is removed, its ENOENT taken for no text
	previous, link, other, _ = a_users_link_beside(tmp_path, fake_pool, 'real')
	with monkeypatch.context() as patched:
		looked = gone_at(patched, link)
		rv.remove_shadowed_links(previous)
	assert looked
	assert os.path.islink(link) and os.readlink(link) == 'y.txt'
	assert read_bytes(other) == b'held'


@pytest.mark.unit
def test_a_link_gone_since_the_listing_beside_a_forward_link_removes_nothing(tmp_path, fake_pool, monkeypatch):
	# pin: the same link gone since the listing (gone_at()), beside a forward link on another disk: it says nothing of its name, so nothing goes,
	# the forward link included, as a disk gone makes remove_shadowed_links() do less. Passes on 131d7c9; fails with such a link counted real,
	# the forward link beside it removed
	previous, link, other, tree = a_users_link_beside(tmp_path, fake_pool, 'forward')
	with monkeypatch.context() as patched:
		looked = gone_at(patched, link)
		rv.remove_shadowed_links(previous)
	assert looked
	assert os.path.islink(link) and os.readlink(link) == 'y.txt'
	assert os.path.islink(other) and os.readlink(other) == rv.forward_text('g', tree)


@pytest.mark.unit
def test_a_readlink_that_fails_at_a_disks_link_beside_a_real_entry_removes_nothing(tmp_path, fake_pool, monkeypatch):
	# pin: remove_shadowed_links() takes a readlink's ENOENT alone for no text (or a link gone since the listing). One that fails otherwise
	# (EIO, looks_fail(): a failing disk, or a pool for about a second for an entry replaced directly on a disk) at a disk's link, here a user's
	# link with its text beside a real entry on another disk, is no answer: OSError, both entries kept (the scan fails, VaultScanError, and the
	# next one looks again). Passes on 451d4a3; fails with any OSError taken as no text (the user's link counted a forward link and unlinked
	# beside the real entry, nothing raised)
	previous, link, other, _ = a_users_link_beside(tmp_path, fake_pool, 'real')
	with monkeypatch.context() as patched:
		failed = looks_fail(patched, 'remove_shadowed_links', link, look='readlink')
		with pytest.raises(OSError) as refused:
			rv.remove_shadowed_links(previous)
	assert failed and refused.value.errno == errno.EIO, failed
	assert os.path.islink(link) and os.readlink(link) == 'y.txt'
	assert read_bytes(other) == b'held'


@pytest.mark.unit
@pytest.mark.parametrize('answer', ['EIO', 'a_disk_out', 'no_text'])
def test_empty_staging_keeps_a_link_it_cannot_read(r_job, monkeypatch, capsys, answer):
	# a link whose readlink fails with anything but "no link" (EINVAL) may be one that leads into a cut batch's tree, the entry's only record over a lost
	# manifest: it stays, with one "Cannot read" line, for the next scan. ENOENT too (fails before the fix wave's FW6, the final review's s10 (1): it was
	# removed) where its lstat answers the same: on a pool a disk that is out answers so for a name the listing showed, and the link kept there would go if the
	# disk is back before the removal. [no_text] a link whose lstat still says link, as f2fs keeps one whose text missed the checkpoint, records nothing and goes,
	# with no line. A link into a folder numbered above the newest version stays by its text (the control). Fails with the branch gone (`continue`): the
	# link is removed
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging)
	tree_name = 'V3--2021-01-01_00-00-00_-0800'
	os.symlink(rv.forward_text('d', tree_name), os.path.join(staging, 'own'))
	unreadable = os.path.join(staging, 'unreadable')
	os.symlink(rv.forward_text('e', tree_name), unreadable)
	error = errno.EIO if answer == 'EIO' else errno.ENOENT
	def failing(real):
		def look(path, *args, **kwargs):
			if os.fspath(path) == unreadable:
				raise OSError(error, os.strerror(error), unreadable)
			return real(path, *args, **kwargs)
		return look
	capsys.readouterr()
	with monkeypatch.context() as patched:
		patched.setattr(os, 'readlink', failing(os.readlink))
		if answer != 'no_text':
			patched.setattr(os, 'lstat', failing(os.lstat))
		rv.empty_staging(r_job.job_vault, 2)
	out = capsys.readouterr().out
	cannot = [line for line in out.splitlines() if f'Cannot read {unreadable} for now' in line]
	assert (sorted(os.listdir(staging)), len(cannot)) == ((['own'], 0) if answer == 'no_text' else (['own', 'unreadable'], 1)), out


@pytest.mark.unit
def test_staging_keeps_a_link_as_long_as_the_folder_it_names_is_no_version(r_job):
	# FAILS on the base: only links into the one folder its caller names stay. A link a cut left in staging, of the forward form to a version folder, stays while
	# no version has that folder's number: V3's and V4's after V2, whether such a folder shows or not. It goes once one has (V3's after V3), with a link of
	# that form to a version kept, one to a folder that is no version folder, one in another
	# form, and one with no version folder in its text; and with no newest version every one goes
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging)
	stamp = '2021-01-01_00-00-00_-0800'
	texts = {f'V{number}': rv.forward_text('d/e', f'V{number}--{stamp}') for number in (2, 3, 4)}
	texts |= {'no stamp': rv.forward_text('d', 'V9--x'), 'form': f'../V9--{stamp}/d/e', 'user': 'text.txt'}
	def left(newest):
		for name, text in texts.items():
			if not os.path.lexists(os.path.join(staging, name)):
				os.symlink(text, os.path.join(staging, name))
		rv.empty_staging(r_job.job_vault, newest, False)
		return sorted(os.listdir(staging))
	assert left(2) == ['V3', 'V4'] and left(3) == ['V4'] and left(4) == [] and left(None) == []


@pytest.mark.unit
def test_the_vault_oracle_takes_only_a_link_naming_the_newest_folder_in_staging(r_job):
	# check_vault()'s reject side (the crash runs take a link in staging that names the newest version's folder as the vault's own state): a link
	# naming an older version's folder, one naming the newest in a form no hand-over makes, a link to elsewhere and a folder are left in staging
	base(r_job)
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging, exist_ok=True)
	assert os.listdir(staging) == []
	newest = os.path.basename(committed_versions(r_job)[-1])
	def left():
		return [line for line in check_vault(r_job.job_vault, {0: snapshot_tree(r_job.monitor)}, set()) if line.startswith('left in staging')]
	os.symlink(rv.forward_text('d', newest), os.path.join(staging, 'a1b2c3'))
	assert left() == []
	for name, text in (('older', '../V0--2000-01-01_00-00-00_-0800/d'), ('badform', f'../../{newest}/d'), ('elsewhere', '/etc/passwd'), ('dotdot', f'../../{newest}/d/../e')):
		os.symlink(text, os.path.join(staging, name))
		assert left() == [f"left in staging: ['{name}']"], name
		os.unlink(os.path.join(staging, name))
	os.mkdir(os.path.join(staging, 'folder'))
	assert left() == ["left in staging: ['folder']"]
	os.rmdir(os.path.join(staging, 'folder'))
	# a name with a newline is a name (the oracle's pattern, which `.` does not match across)
	os.symlink(rv.forward_text('a\nb', newest), os.path.join(staging, 'newline'))
	assert left() == []


@pytest.mark.unit
@pytest.mark.parametrize('answer', [errno.EIO, errno.ENOENT], ids=['EIO', 'ENOENT'])
def test_the_vault_oracle_passes_over_a_link_in_staging_it_cannot_read(r_job, monkeypatch, answer):
	# fails before the residual round's O2 (the fix wave's re-review): check_vault() readlink()ed every link in staging with no try, and
	# the daemon keeps a link whose text it cannot read (empty_staging(): any readlink error but EINVAL), and one an f2fs checkpoint missed the text of (ENOENT)
	# is there until its next scan, so a power-loss run could raise there. It is passed over, as a link whose text
	# is the forward form is; one that reads and is not is still left in staging (the control; the test above has the folder)
	base(r_job)
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging, exist_ok=True)
	newest = os.path.basename(committed_versions(r_job)[-1])
	os.symlink(rv.forward_text('d', newest), os.path.join(staging, 'unreadable'))
	os.symlink('/elsewhere', os.path.join(staging, 'elsewhere'))
	real = os.readlink
	def readlink(path, *args, **kwargs):
		if os.path.basename(os.fspath(path)) == 'unreadable':
			raise OSError(answer, os.strerror(answer), os.fspath(path))
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'readlink', readlink)
	left = [line for line in check_vault(r_job.job_vault, {0: snapshot_tree(r_job.monitor)}, set()) if line.startswith('left in staging')]
	assert left == ["left in staging: ['elsewhere']"]


@pytest.mark.unit
@pytest.mark.parametrize('where', ['older', 'newest'])
def test_the_oracle_gives_a_verdict_for_a_textless_link(r_job, monkeypatch, where):
	# spec 11: a link of a version whose text cannot be read (an f2fs link whose text missed the checkpoint answers ENOENT; textless_at() stands
	# in for that path alone) is never what a test expects, so check_vault() returns a line naming its path, and raises nothing. [older] the
	# forward link of the version before for an entry the newest kept, which landing() reads, then entry_view(); [newest] a user's link in the
	# newest version of a design R vault, which daemon_links() reads first, then the same two, and which the row oracle (rows_match_vault())
	# names too. Fails on b5c4902: FileNotFoundError, the oracle reads the link's text with no guard
	put_text(r_job.monitor, 'small.txt', 's0')
	put_text(r_job.monitor, 'kept.txt', 'k0')
	os.symlink('small.txt', os.path.join(r_job.monitor, 'ln'))
	expected = {0: snapshot_tree(r_job.monitor)}
	run_backup(r_job, **KEPT)
	put_text(r_job.monitor, 'small.txt', 's1')
	expected[1] = snapshot_tree(r_job.monitor)
	run_backup(r_job, **KEPT)
	older, newest = committed_versions(r_job)
	# as uid 65534 the oracle names each version's root record, a trusted.* attribute this user cannot write; nothing else
	before = check_vault(r_job.job_vault, expected, set())
	assert [line for line in before if not line.startswith(("V0:'':", "V1:'':"))] == [] and rows_match_vault(r_job.job_vault) == []
	folder, rel = (older, 'kept.txt') if where == 'older' else (newest, 'ln')
	path = os.path.join(folder, rel)
	assert os.readlink(path) == (rv.forward_text(rel, os.path.basename(newest)) if where == 'older' else 'small.txt')
	lost = textless_at(monkeypatch, path)
	problems = check_vault(r_job.job_vault, expected, set())
	assert lost, 'the oracle never read the link'
	# the version's own line, and for [newest] the version before's too, whose forward link leads to it: each a link holding the error
	added = [line for line in problems if line not in before]
	assert any(line.startswith(f'V{version_number(os.path.basename(folder))}:{rel!r}:') for line in added), problems
	assert all(re.match(rf"V[01]:{re.escape(repr(rel))}: the vault holds EntryView\(kind='l', data=FileNotFoundError\(", line) for line in added), added
	if where == 'newest':
		rows = rows_match_vault(r_job.job_vault)
		assert any(line.startswith(f'{rel!r}:') for line in rows), rows


@pytest.mark.unit
def test_a_name_in_staging_that_is_taken_is_never_given_out_again(tmp_path, monkeypatch):
	# a link a cut left in staging stays there until the scan after the tree's commit (empty_staging()), the entry's only record over a lost
	# manifest, and the 6 hex characters TreeWriter.staged() draws at random can be its name: the rename that comes to that name replaces a link.
	# staged() draws again. Fails on eedbabd: it returns the kept link's path
	job_vault = str(tmp_path)
	staging = rv.staging_path(job_vault)
	os.makedirs(staging)
	os.symlink('../V1--x/d', os.path.join(staging, 'aaaaaa'))
	os.mkdir(os.path.join(staging, 'bbbbbb'))
	draws = iter(['aaaaaa', 'bbbbbb', 'cccccc'])
	monkeypatch.setattr(rv.uuid, 'uuid4', lambda: types.SimpleNamespace(hex=next(draws) + '0' * 26))
	writer = rv.TreeWriter(os.path.join(job_vault, 'V1--x'), previous=os.path.join(job_vault, 'V0--x'), job_vault=job_vault, pooled=False)
	assert writer.staged() == os.path.join(staging, 'cccccc')
	assert sorted(os.listdir(staging)) == ['aaaaaa', 'bbbbbb']


@pytest.mark.unit
@needs_unreadable
def test_a_cut_create_unreadable_at_the_retry_over_a_lost_manifest_is_left_out(r_job, monkeypatch, capsys):
	# case 2 of spec section 6: the design re-check's run N4 over a lost manifest off a pool. A file the cut batch made, its copy's middle lost (a
	# stand-in writes it damaged), its source mode 000 at the retry (uid 65534 only, as root reads it: needs_unreadable), the
	# manifest removed. The put-back's pass 2 runs off a pool whatever the manifest, so the scan removes what the batch made: the newest version
	# holds nothing there, with one UNREADABLE line, and once the file can be read the next full comparison copies it. Fails on 102cf04: the
	# newest version keeps the damaged copy (pass 2 stays off over a lost manifest, new_in_tree() lists the copy, and copying it again fails)
	base(r_job)
	path = os.path.join(r_job.monitor, 'new.bin')
	put_text(r_job.monitor, 'new.bin', big_text('n1'))
	put_text(r_job.monitor, 'small.txt', 's1')
	cut_before_the_commit(r_job, [(False, 'create', 'new.bin', None), (False, 'modify', 'small.txt', None)], monkeypatch)
	overwrite_middle(os.path.join(tree_of(r_job), 'new.bin'))
	lose_the_manifest(r_job)
	os.chmod(path, 0)
	try:
		capsys.readouterr()
		roll_forward(r_job)
		out = capsys.readouterr().out
	finally:
		os.chmod(path, 0o644)
	newest = committed_versions(r_job)[-1]
	assert not os.path.lexists(os.path.join(newest, 'new.bin')), 'the newest version keeps the cut copy'
	assert read_bytes(os.path.join(newest, 'small.txt')) == b's1'
	unreadable = [line for line in out.splitlines() if 'UNREADABLE' in line and path in line]
	assert len(unreadable) == 1 and unreadable[0].endswith('; left out of this version'), out
	run_backup(r_job, **KEPT)
	assert read_bytes(os.path.join(committed_versions(r_job)[-1], 'new.bin')) == read_bytes(path)


@pytest.mark.unit
def test_a_users_link_in_staging_naming_another_versions_folder_is_not_put_back(r_job, monkeypatch):
	# pin for what is put back: links in staging with the forward form at a rel where the version before holds nothing and the tree holds the
	# entry, but naming the folder of the version before that one, or of the version before itself, not the tree's: only the tree's name, which
	# the cut batch made, says a link is the batch's own. And one naming the tree's folder at a name the tree does not hold, which would lead
	# nowhere. The scan leaves every committed version reading what it read before (by the oracle, read here as the scan runs outside a batch,
	# which the ground truth does not watch). Its last line is the rule of what staging keeps, which it changed: the links naming other
	# versions' folders go, the one naming the tree's stays until a version has its number (empty_staging()); 46ae3f2 emptied staging
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	backup_events(r_job, [(False, 'modify', 'small.txt', None)], **KEPT)
	put_text(r_job.monitor, 'new.txt', 'n1')
	cut_before_the_commit(r_job, [(False, 'create', 'new.txt', None)], monkeypatch)
	older, previous = committed_versions(r_job)
	assert os.path.isfile(os.path.join(tree_of(r_job), 'new.txt')) and not os.path.lexists(os.path.join(previous, 'new.txt'))
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging, exist_ok=True)
	for name, version in (('a1b2c3', older), ('d4e5f6', previous)):
		os.symlink(rv.forward_text('new.txt', os.path.basename(version)), os.path.join(staging, name))
	os.symlink(rv.forward_text('gone.txt', os.path.basename(tree_of(r_job))), os.path.join(staging, '0a1b2c'))
	lose_the_manifest(r_job)
	before = {os.path.basename(version): read_view(r_job.job_vault, os.path.basename(version)) for version in (older, previous)}
	rv.get_vault_info(r_job.job_vault)
	assert not os.path.lexists(os.path.join(previous, 'new.txt')) and not os.path.lexists(os.path.join(previous, 'gone.txt'))
	assert {name: read_view(r_job.job_vault, name) for name in before} == before
	assert os.listdir(staging) == ['0a1b2c']


@pytest.mark.unit
@needs_unreadable
def test_on_a_pool_a_cut_copy_over_a_lost_manifest_is_kept(r_job, fake_pool, monkeypatch, capsys):
	# pin: the case above on a pool, where pass 2 stays off over a lost manifest, as on 102cf04: a cut can leave a folder's record on one disk and
	# not another, and with no rows the repair cannot tell a removed entry from a new one (the approved limitation "A manifest lost in the same
	# cut as a split on a pool", widened by Q2's answer). The newest version keeps the cut copy, damaged, with its UNREADABLE line. uid 65534
	# only, as root reads the source (needs_unreadable). Round 0.56.1 (spec 1.1 step 3) [Q106] (a): the empty file a lost database leaves names no
	# version, and current_version, read on each disk (on disk a, as a real pool keeps it: link_on_a_disk()), names the version before the
	# tree, so the tree is rolled forward, as off a pool; the version it becomes holds what the tree held, the cut copy among it
	branches = pool_vault(r_job, fake_pool)
	base(r_job)
	path = os.path.join(r_job.monitor, 'new.bin')
	put_text(r_job.monitor, 'new.bin', big_text('n1'))
	cut_before_the_commit(r_job, [(False, 'create', 'new.bin', None)], monkeypatch)
	tree = tree_of(r_job)
	overwrite_middle(os.path.join(tree, 'new.bin'))
	damaged = read_bytes(os.path.join(tree, 'new.bin'))
	assert damaged != read_bytes(path)
	lose_the_manifest_on_a_pool(r_job)
	link_on_a_disk(r_job, branches[0])
	held = contents_of(tree)
	os.chmod(path, 0)
	try:
		capsys.readouterr()
		roll_forward(r_job)
		out = capsys.readouterr().out
	finally:
		os.chmod(path, 0o644)
	assert committed_versions(r_job)[-1] == tree and contents_of(tree) == held
	assert read_bytes(os.path.join(tree, 'new.bin')) == damaged
	unreadable = [line for line in out.splitlines() if 'UNREADABLE' in line and path in line]
	# the copy there is the cut backup's own, which the line says may be damaged (not "its last backed-up copy": the version before holds none)
	assert len(unreadable) == 1 and unreadable[0].endswith('; keeping the copy a cut backup made of it, which may be damaged'), out


def rows_of_the_newest(job):
	'''The rows of the newest version's change list, as (event, rel), a folder's rel ending with /.'''
	return {(row.event, row.path.removeprefix(job.monitor + '/')) for row in rv.iter_change_list(rv.list_versions(job.job_vault)[-1].change_list)}


@pytest.mark.unit
@pytest.mark.parametrize('manifest', ['standing', 'lost'])
@pytest.mark.parametrize('vault', ['off_a_pool', 'on_a_pool'])
def test_the_list_of_a_rolled_forward_tree_names_what_the_cut_batch_made(r_job, root_records, fake_pool, monkeypatch, vault, manifest):
	# FAILS [on_a_pool-lost]: the put-back leaves what the cut batch made in the tree there, as with no rows it cannot tell it from an entry whose record is on another disk, and the
	# comparison finds each equal to the monitored one: no row names the folders, the link and the FIFO, and the files' say modify. The others pin the rows
	job, m = r_job, r_job.monitor
	branches = pool_vault(job, fake_pool) if vault == 'on_a_pool' else None
	for rel in ('p/keep.txt', 'z/keep.txt'):
		put_text(m, rel, 'k0')
	base(job)
	before = snapshot_tree(m)
	put_text(m, 'new/a.txt', 'na')
	put_text(m, 'new/sub/b.txt', 'nb')
	put_text(m, 'p/new.txt', 'nn')
	os.symlink('keep.txt', os.path.join(m, 'p/link'))
	os.mkfifo(os.path.join(m, 'p/fifo'))
	os.mkdir(os.path.join(m, 'z/bare'))
	os.rename(os.path.join(m, 'd'), os.path.join(m, 'moved'))
	put_text(m, 'small.txt', 's1')
	after = snapshot_tree(m)
	cut_before_the_commit(job, [(True, 'create', 'new', None), (False, 'create', 'p/new.txt', None), (False, 'create', 'p/link', None), (False, 'create', 'p/fifo', None),
		(True, 'create', 'z/bare', None), (True, 'move', 'moved', 'd'), (False, 'modify', 'small.txt', None)], monkeypatch)
	if manifest == 'lost':
		(lose_the_manifest_on_a_pool if branches else lose_the_manifest)(job)
		if branches:
			link_on_a_disk(job, branches[0])
	roll_forward(job)
	made = ('new/', 'new/a.txt', 'new/sub/', 'new/sub/b.txt', 'p/new.txt', 'p/link', 'p/fifo', 'z/bare/', 'moved/', 'moved/inner.txt')
	assert rows_of_the_newest(job) == {('create', rel) for rel in made} | {('delete', 'd/'), ('delete', 'd/inner.txt'), ('modify', 'small.txt'), ('attrib', ''), ('attrib', 'p/'), ('attrib', 'z/')}
	assert check_vault(job.job_vault, {0: before, 1: after}, set(), folder_times=False) + unlisted_changes(job.job_vault, m, {0: before, 1: after}) == []


def goes(m):
	shutil.rmtree(os.path.join(m, 'n'))
	os.remove(os.path.join(m, 'p/link'))


def changes_kind(m):
	shutil.rmtree(os.path.join(m, 'n'))
	put_text(m, 'n', 'a file')
	for rel in ('p/new.txt', 'p/link'):
		os.remove(os.path.join(m, rel))
		put_text(m, rel + '/in', 'in')


def becomes_a_link(m):
	os.rename(os.path.join(m, 'n'), m + '-away')
	os.symlink(m + '-away', os.path.join(m, 'n'))


def gains_and_loses_a_file(m):
	put_text(m, 'n/sub/later.txt', 'later')
	os.remove(os.path.join(m, 'n/a.txt'))


N_ROWS = {('create', rel) for rel in ('n/', 'n/a.txt', 'n/sub/', 'n/sub/b.txt')}
N_GONE = {('delete', rel) for _, rel in N_ROWS}
P_ROWS = {('create', 'p/link'), ('create', 'p/new.txt')}
# what the cut batch made (n, n/a.txt, n/sub/b.txt, p/link and p/new.txt) meets before the retry, the rows its list then holds beside p's own, and what the version holds otherwise than the
# monitored tree
MADE_BY_A_CUT_BATCH = {
	'goes': (goes, N_GONE | {('delete', 'p/link'), ('create', 'p/new.txt')}, []),
	'changes_kind': (changes_kind, N_GONE | {('create', 'n')} | {row for rel in ('p/link', 'p/new.txt') for row in (('delete', rel), ('create', rel + '/'), ('create', rel + '/in'))}, []),
	'becomes_a_link': (becomes_a_link, N_GONE | {('create', 'n')} | P_ROWS, []),
	'gains_and_loses_a_file': (gains_and_loses_a_file, N_ROWS - {('create', 'n/a.txt')} | {('delete', 'n/a.txt'), ('create', 'n/sub/later.txt')} | P_ROWS, []),
	'is_skipped': (None, {('create', 'n/'), ('create', 'n/a.txt'), ('create', 'p/new.txt'), ('delete', 'n/sub/'), ('delete', 'n/sub/b.txt'), ('delete', 'p/link')}, ['n/sub', 'n/sub/b.txt', 'p/link']),
	'is_on_a_disk_that_is_out': (None, N_ROWS | P_ROWS, ['disk/held.txt', 'disk/more/c.txt']),
}


@pytest.mark.unit
@pytest.mark.parametrize('what', MADE_BY_A_CUT_BATCH)
def test_what_a_cut_batch_made_on_a_pool_is_listed_as_it_is_at_the_retry(r_job, root_records, fake_pool, monkeypatch, tmp_path, what):
	# over a lost manifest on a pool each entry the cut batch made is replayed as a create, but for one the monitored tree lost since, whose delete stays, and for what the retry's
	# comparison leaves alone. FAILS where every one is. [is_on_a_disk_that_is_out] a file of a made name is written into the folder the disk left once the start found the disk unmounted, as by a
	# program that goes on writing there: it is no entry of the monitored tree, and the version keeps the disk's
	job, m = r_job, r_job.monitor
	change, rows, differs = MADE_BY_A_CUT_BATCH[what]
	branches = pool_vault(job, fake_pool)
	disk = InnerDisk(job, monkeypatch, os.path.join(str(tmp_path), 'aside')) if what == 'is_on_a_disk_that_is_out' else None
	put_text(m, 'p/keep.txt', 'k0')
	if disk:
		put_text(m, 'disk/held.txt', 'h0')
	base(job)
	put_text(m, 'n/a.txt', 'na')
	put_text(m, 'n/sub/b.txt', 'nb')
	put_text(m, 'p/new.txt', 'nn')
	os.symlink('keep.txt', os.path.join(m, 'p/link'))
	events = [(True, 'create', 'n', None), (False, 'create', 'p/link', None), (False, 'create', 'p/new.txt', None)]
	if disk:
		put_text(m, 'disk/more/c.txt', 'c1')
		events.append((True, 'create', 'disk/more', None))
	cut_before_the_commit(job, events, monkeypatch)
	lose_the_manifest_on_a_pool(job)
	link_on_a_disk(job, branches[0])
	if change:
		change(m)
	if disk:
		disk.unmount()
		listed = rv.new_in_tree
		monkeypatch.setattr(rv, 'new_in_tree', lambda *args: put_text(m, 'disk/more/c.txt', 'stray') or listed(*args))
	run_backup(job, only_sync_attributes=False, skip_list=rv.SkipList(m, ['n/sub/', 'p/link']) if what == 'is_skipped' else None, **KEPT)
	assert rows_of_the_newest(job) - {('attrib', 'p/'), ('attrib', '')} == rows
	held, live = contents_of(committed_versions(job)[-1]), contents_of(m)
	assert sorted(rel for rel in set(held) | set(live) if held.get(rel) != live.get(rel)) == differs
	assert not disk or held['disk/more/c.txt'] == ('f', b'c1')


def hide(path, into):
	'''
	path moved to into, as a pool shows it while the disk holding it is out (FakePool shows every branch's files, so a test hides what the disk
	holds itself). Returns the function that brings it back, the times of the entry and of the folder above kept as a disk that comes back does:
	the moved entry keeps what its two renames did to it otherwise (f2fs bumps the mtime of a folder renamed into another parent).
	'''
	parent = os.path.dirname(path)
	st_parent, st_entry = os.lstat(parent), os.lstat(path)
	os.rename(path, into)
	def bring_back():
		os.rename(into, path)
		os.utime(path, ns=(st_entry.st_atime_ns, st_entry.st_mtime_ns), follow_symlinks=False)
		os.utime(parent, ns=(st_parent.st_atime_ns, st_parent.st_mtime_ns))
	return bring_back


@pytest.mark.unit
@pytest.mark.parametrize('hidden', ['nothing', 'the tree entry', 'a folder above in the version before', 'all of the tree, which reads as a skeleton'])
def test_on_a_pool_the_staged_links_wait_for_every_disk(r_job, fake_pool, monkeypatch, tmp_path, hidden):
	# on a pool "the version before holds nothing at d" and "the tree holds d" are looks through the pool, which a disk gone answers as if the
	# entry were not there. The link in staging, the entry's only record over a lost manifest, stays there while its tree does, however a disk
	# gone made the scan judge it (empty_staging() keeps a link of the forward form to the orphan's folder), and one of the scan's checks fails
	# it. A branch dropped once the orphan was judged: PoolNotReady, nothing written, and the link still in staging, with the disk out holding
	# (as FakePool shows every branch's files, the test moves it out of the vault meanwhile): nothing (a control: the link is due, and the check
	# before the first is written fails the scan), the tree's d (not due: the tree holds nothing there; the put-back's first check of the tree
	# fails it, put_back_recorded()), a folder above rel in the version before, p (not due: its parent is no real folder; the same check), or
	# all of the tree, whose only top-level entry is d, the disk going once the scan's whole read is done, before the orphan is judged (the tree
	# is empty, so it reads as a skeleton: nothing is put back, and the check after the orphan rule's per-disk read of current_version, from
	# round 0.56.1 [Q106] (a), fails the scan before the folder is judged; the check before the skeleton's removal would fail it later). Once the disk is
	# back the next scan gives the link back. Fails, the link gone with staging (a later check of the scan raises PoolNotReady): on 102cf04 in
	# every case, on 70c1661 in all but the control, on 228d584 in the skeleton case
	skeleton = hidden.startswith('all of the tree')
	rel = 'p/d' if hidden.startswith('a folder') else 'd'
	branches = pool_vault(r_job, fake_pool, ['a', 'b', 'c'])
	before = folder_backed_up(r_job, rel, top=not skeleton)
	os.remove(os.path.join(r_job.monitor, rel, 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, rel, [(False, 'delete', f'{rel}/x.txt', None)])
	tree = tree_of(r_job)
	staged = [rv.forward_text(rel, os.path.basename(tree))]
	assert staged_link_texts(r_job) == staged
	assert (sorted(os.listdir(tree)) == ['d']) == skeleton
	lose_the_manifest_on_a_pool(r_job)
	# round 0.56.1 (spec 1.1 step 3) [Q106] (a): over the empty file a lost database leaves, current_version, read on each disk (on disk a, which
	# stays listed: link_on_a_disk()), names the version before the tree, which it vouches for as a cut batch's, as off a pool
	link_on_a_disk(r_job, branches[0])
	held = {'nothing': None, 'the tree entry': os.path.join(tree, rel), 'a folder above in the version before': os.path.join(previous, 'p'),
		'all of the tree, which reads as a skeleton': os.path.join(tree, rel)}[hidden]
	# the disk goes after the orphan was judged, or, for the skeleton, before it is: the whole read's return is the last step before
	step = 'read_vault_whole' if skeleton else 'remove_unfinished_change_lists'
	real, dropped, bring_back = getattr(rv, step), [], []
	def goes(*args, **kwargs):
		result = real(*args, **kwargs)
		if not dropped:
			dropped.append(True)
			fake_pool.drop(branches[1])
			if held is not None:
				bring_back.append(hide(held, os.path.join(str(tmp_path), 'out_with_the_disk')))
		return result
	with monkeypatch.context() as patched:
		patched.setattr(rv, step, goes)
		with pytest.raises(rv.PoolNotReady):
			rv.get_vault_info(r_job.job_vault)
	assert dropped
	assert not os.path.lexists(os.path.join(previous, rel))
	assert staged_link_texts(r_job) == staged, 'the link the cut left in staging is gone'
	for back in bring_back:
		back()
	fake_pool.mount(branches[1])
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, rel)) == staged[0]
	roll_forward(r_job)
	assert timeless_at(read_view(r_job.job_vault, os.path.basename(previous)), folders_above(rel)) == timeless_at(before, folders_above(rel))
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
@pytest.mark.parametrize('above', ['nothing', 'a link to elsewhere'])
def test_a_staged_link_is_not_written_through_a_parent_that_is_no_real_folder(r_job, monkeypatch, tmp_path, above):
	# pin: a link in staging with the forward form to the tree's folder at p/d, which the tree holds, where the version before holds nothing at
	# p/d, but its parent p in the version before is no real folder: missing, or a link of the user's leading out of it. exchange_in() makes
	# the folders above real first, so a cut cannot leave this, and the link would be written through p (a link leading out of the version
	# takes the entry to where it points, a missing p fails the scan): it is not due, and nothing is written
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	cut_before_the_commit(r_job, [(False, 'modify', 'small.txt', None)], monkeypatch)
	tree, previous = tree_of(r_job), committed_versions(r_job)[-1]
	put_text(tree, 'p/d', 'd1')
	outside = os.path.join(str(tmp_path), 'outside')
	os.mkdir(outside)
	if above == 'a link to elsewhere':
		os.symlink(outside, os.path.join(previous, 'p'))
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging, exist_ok=True)
	os.symlink(rv.forward_text('p/d', os.path.basename(tree)), os.path.join(staging, 'a1b2c3'))
	before = os.listdir(previous)
	with vault_unit(r_job.job_vault):
		rv.put_back_staged_links(previous, tree, r_job.job_vault, rv.PoolGuard([r_job.job_vault]))
	assert os.listdir(outside) == []
	assert sorted(os.listdir(previous)) == sorted(before) and not os.path.lexists(os.path.join(previous, 'p', 'd'))


@pytest.mark.unit
def test_a_file_above_the_entry_in_the_tree_is_an_absence_to_a_staged_link(r_job, monkeypatch):
	# pin: the put-back's look at the tree's entry (kind_at()) takes ENOTDIR, a file where a folder above the rel is, as "nothing there", as it
	# takes ENOENT, and nothing else (test_a_look_that_fails_is_no_absence_to_a_staged_link): a link in staging with the forward form to the
	# tree's folder at p/d, where the version before holds a real folder p with nothing at d, and the tree a file p. The link is not due:
	# nothing is written, and no error. Fails with kind_at() taking ENOENT alone (NotADirectoryError)
	base(r_job)
	put_text(r_job.monitor, 'small.txt', 's1')
	cut_before_the_commit(r_job, [(False, 'modify', 'small.txt', None)], monkeypatch)
	tree, previous = tree_of(r_job), committed_versions(r_job)[-1]
	put_text(tree, 'p', 'a file')
	os.mkdir(os.path.join(previous, 'p'))
	staging = rv.staging_path(r_job.job_vault)
	os.makedirs(staging, exist_ok=True)
	os.symlink(rv.forward_text('p/d', os.path.basename(tree)), os.path.join(staging, 'a1b2c3'))
	with vault_unit(r_job.job_vault):
		rv.put_back_staged_links(previous, tree, r_job.job_vault, rv.PoolGuard([r_job.job_vault]))
	assert os.listdir(os.path.join(previous, 'p')) == []


def looks_fail(patched, name, path, look='lstat'):
	'''
	rv.<name> set on patched so that every os.<look> (os.lstat, or os.readlink) of path made while it runs fails with EIO (what a failing disk
	answers, and what a pool answers for about a second for an entry replaced directly on a disk by one of another kind, forget_pool_cache()),
	and no other look does. Returns the list that gets path once a look failed.
	'''
	function, real_look, failed = getattr(rv, name), getattr(os, look), []
	def failing(target, *args, **kwargs):
		if os.path.normpath(os.fspath(target)) == path:
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), os.fspath(target))
		return real_look(target, *args, **kwargs)
	def looking(*args, **kwargs):
		with patched.context() as only_here:
			only_here.setattr(rv.os, look, failing)
			return function(*args, **kwargs)
	patched.setattr(rv, name, looking)
	return failed


@pytest.mark.unit
@pytest.mark.parametrize('failing', ['the entry in the tree', 'the entry in the version before', 'a folder above it in the version before'])
def test_a_look_that_fails_is_no_absence_to_a_staged_link(r_job, monkeypatch, failing):
	# the put-back's judgement of a staged link (put_back_staged_links()) looks at the tree's entry, at the version before's entry and at the
	# folders above it: a look that fails with EIO (looks_fail()) is no "nothing there". At the tree's entry, or at a folder above rel in the
	# version before, it would judge the link not due: the link stays in staging while the tree does, but the scan rolls the tree forward and
	# commits it with the version before holding nothing at rel, and the scan after the commit removes the link, the entry's only record
	# over a lost manifest. At the version before's entry it would judge the link due, which writes it only where nothing is (os.symlink()
	# fails, EEXIST, on an entry there), as here: that case pins the rule alone. The scan fails instead, the link kept (VaultScanError), and
	# the next scan, whose looks work, gives it back. Fails on 228d584: the scan does not fail (the link gone with staging, or written where
	# the look failed)
	rel = 'p/d' if failing.startswith('a folder') else 'd'
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	before = folder_backed_up(r_job, rel)
	os.remove(os.path.join(r_job.monitor, rel, 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, rel, [(False, 'delete', f'{rel}/x.txt', None)])
	tree = tree_of(r_job)
	staged = [rv.forward_text(rel, os.path.basename(tree))]
	lose_the_manifest(r_job)
	path = {'the entry in the tree': os.path.join(tree, rel), 'the entry in the version before': os.path.join(previous, rel),
		'a folder above it in the version before': os.path.join(previous, 'p')}[failing]
	with monkeypatch.context() as patched:
		failed = looks_fail(patched, 'put_back_staged_links', path)
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(r_job.job_vault)
	assert failed and 'Input/output error' in refused.value.reason, failed
	assert not os.path.lexists(os.path.join(previous, rel))
	assert staged_link_texts(r_job) == staged, 'the link the cut left in staging is gone'
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, rel)) == staged[0]
	roll_forward(r_job)
	assert timeless_at(read_view(r_job.job_vault, os.path.basename(previous)), folders_above(rel)) == timeless_at(before, folders_above(rel))
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
@pytest.mark.parametrize('failing', ['the entry in the tree', 'the entry in the version before'])
def test_a_look_that_fails_is_no_absence_to_a_forward_link_a_row_gives_back(r_job, monkeypatch, failing):
	# the same look in put_back_forward_links() (the rows' put-back over a manifest that stands, pre-existing): an EIO at the tree's entry judged
	# the row not due, and the version before kept holding nothing at d, the batch's delete of d/x.txt in no version; at the version before's
	# entry it judged it due, which writes the link only where nothing is (os.symlink() fails, EEXIST, on an entry there), as here: that case
	# pins the rule alone. The scan fails instead (VaultScanError) and the next scan, whose looks work, gives the link back. Fails on 228d584:
	# the scan does not fail. The tree's entry is asked of the listing of the folder holding it, the version before's by an lstat
	monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	before = folder_backed_up(r_job)
	os.remove(os.path.join(r_job.monitor, 'd', 'x.txt'))
	previous = cut_between_the_renames(r_job, monkeypatch, 'd', [(False, 'delete', 'd/x.txt', None)])
	tree = tree_of(r_job)
	path, look = (tree, 'listdir') if failing == 'the entry in the tree' else (os.path.join(previous, 'd'), 'lstat')
	with monkeypatch.context() as patched:
		failed = looks_fail(patched, 'put_back_forward_links', path, look=look)
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(r_job.job_vault)
	assert failed and 'Input/output error' in refused.value.reason, failed
	assert not os.path.lexists(os.path.join(previous, 'd'))
	rv.get_vault_info(r_job.job_vault)
	assert os.readlink(os.path.join(previous, 'd')) == rv.forward_text('d', os.path.basename(tree))
	roll_forward(r_job)
	assert timeless_at(read_view(r_job.job_vault, os.path.basename(previous)), []) == before
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


@pytest.mark.unit
def test_a_recorded_folders_failed_metadata_copy_fails_the_attempt(r_job, monkeypatch):
	# the put-back gives each recorded folder of the tree its metadata in version n; a copy of it that fails fails the scan, and
	# with it the attempt, and the next attempt puts back again and commits right. Fails on 82732dd: no put-back, nothing fails
	base(r_job)
	put_text(r_job.monitor, 'd/inner.txt', 'i1')
	cut_before_the_commit(r_job, [(False, 'modify', 'd/inner.txt', None)], monkeypatch)
	tree = tree_of(r_job)
	def fails(source, dest, failed=None):
		if failed is not None:
			failed.append(source)
		return False
	with monkeypatch.context() as failing:
		failing.setattr(rv, 'copy_file_meta', fails)
		with pytest.raises(rv.JobFailure):
			rv.get_vault_info(r_job.job_vault)
	assert tree_of(r_job) == tree
	roll_forward(r_job)
	assert contents_of(committed_versions(r_job)[-1]) == contents_of(r_job.monitor)


# ---- 9. no markers

@pytest.mark.unit
def test_neither_the_daemon_nor_a_restore_writes_a_marker(r_job, errseq, monkeypatch, capsys, tmp_path):
	base(r_job)
	write_rule(r_job)
	# a restore whose sync fails on the vault's disk: no marker, and no word of the daemon
	def failing(fd, path=None):
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	out = tmp_path / 'out'
	out.mkdir()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'syncfs_fd', failing)
		capsys.readouterr()
		code = rv.run_command(['restore', os.path.join(r_job.monitor, 'd'), str(out), '--version', '0', '--rule', r_job.rule_path])
		said = capsys.readouterr()
	assert code == rv.EXIT_COMMAND_FAILED
	assert markers() == [] and 'for the daemon' not in said.out + said.err and 'record the write error' not in said.out + said.err
	assert not [line for line in said.out.splitlines() if line.startswith('WARNING')]
	# the daemon's failed flush: one alert line, and no marker
	at_the_commit_flush(monkeypatch, lambda: errseq.fail(r_job.job_vault))
	capsys.readouterr()
	with pytest.raises(rv.JobFailure):
		backup_events(r_job, modify_big(r_job), **KEPT)
	out = capsys.readouterr().out
	alerts = vault_write_errors(out)
	assert len(alerts) == 1 and 'nothing is committed past it, and the next attempt copies again what this one changed' in alerts[0]
	assert markers() == []


# ---- L2: no folder fsyncs off a pool after the commit point ----------------------------------------------------------

def after_the_commit_point(monkeypatch):
	'''
	The fsync_vault_folder() calls (their paths) and the read_mount_table() calls made once VaultManifest.commit() was called
	with a version, the commit point, until the test disarms it.
	'''
	seen = {'armed': False, 'fsyncs': [], 'reads': 0}
	real_commit, real_fsync, real_read = rv.VaultManifest.commit, rv.fsync_vault_folder, rv.read_mount_table
	def commit(self, version_path=None):
		if version_path is not None:
			seen['armed'] = True
		return real_commit(self, version_path)
	def fsync(path, *args, **kwargs):
		if seen['armed']:
			seen['fsyncs'].append(path)
		return real_fsync(path, *args, **kwargs)
	def read():
		if seen['armed']:
			seen['reads'] += 1
		return real_read()
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	monkeypatch.setattr(rv, 'fsync_vault_folder', fsync)
	monkeypatch.setattr(rv, 'read_mount_table', read)
	return seen


def first_version_and_a_one_file_batch(job, seen):
	'''After the commit point of V0, then of a one-file batch: (fsyncs, reads) of each.'''
	put_text(job.monitor, 'a.txt', 'a')
	put_text(job.monitor, 'k.txt', 'k')
	found = []
	for entries in (None, OrderedDict([(os.path.join(job.monitor, 'a.txt'), rv.BackupEntryValues(datetime.datetime.now().isoformat(), 'modify', None))])):
		if entries is not None:
			put_text(job.monitor, 'a.txt', 'changed')
		seen.update(armed=False, fsyncs=[], reads=0)
		run_backup(job, entries)
		found.append((seen['fsyncs'], seen['reads']))
	return found


@pytest.mark.unit
def test_an_off_pool_batch_makes_no_folder_fsync_after_its_commit(r_job, monkeypatch):
	# fails on main: both the first version and a one-file batch fsync the job vault twice after the commit, after
	# swap_current_version() and in place_change_list(), each reading the mount table
	seen = after_the_commit_point(monkeypatch)
	assert first_version_and_a_one_file_batch(r_job, seen) == [([], 0), ([], 0)]


@pytest.mark.unit
def test_a_pool_batch_fsyncs_both_after_its_commit(r_job, fake_pool, monkeypatch):
	# pin: on a pool each disk keeps its own order, so both fsyncs stay, a first version's included
	pool_vault(r_job, fake_pool)
	seen = after_the_commit_point(monkeypatch)
	assert [fsyncs for fsyncs, _ in first_version_and_a_one_file_batch(r_job, seen)] == [[r_job.job_vault] * 2] * 2


@pytest.mark.unit
@pytest.mark.parametrize('pooled', [False, True], ids=['off_pool', 'pool'])
def test_finishing_a_cut_commit_fsyncs_both_off_a_pool_too(r_job, fake_pool, monkeypatch, pooled):
	# pin: the scan's finish of a commit cut before its list was placed, which runs once after a crash, fsyncs the job vault
	# after the swap and after the placement, on every filesystem
	if pooled:
		pool_vault(r_job, fake_pool)
	put_text(r_job.monitor, 'a.txt', 'a')
	run_backup(r_job)
	put_text(r_job.monitor, 'a.txt', 'changed')
	real_place = rv.place_change_list
	def cut(*args, **kwargs):
		raise Cut()
	monkeypatch.setattr(rv, 'place_change_list', cut)
	with pytest.raises(Cut):
		run_backup(r_job, OrderedDict([(os.path.join(r_job.monitor, 'a.txt'), rv.BackupEntryValues(datetime.datetime.now().isoformat(), 'modify', None))]))
	monkeypatch.setattr(rv, 'place_change_list', real_place)
	assert len(committed_versions(r_job)) == 1
	fsyncs = []
	real_fsync = rv.fsync_vault_folder
	def fsync(path, *args, **kwargs):
		frame = sys._getframe(1)
		while frame is not None and frame.f_code.co_name != 'finish_r_commit':
			frame = frame.f_back
		if frame is not None:
			fsyncs.append(path)
		return real_fsync(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'fsync_vault_folder', fsync)
	assert list(rv.get_vault_info(r_job.job_vault).vault_info_dict) == [0, 1]
	assert fsyncs == [r_job.job_vault] * 2 and len(committed_versions(r_job)) == 2


# ---- round 0.56.4: every line that names the folder of a stopped backup says not to remove it by hand

def standing_in(patched, owner, name, answer):
	'''owner.name answered by answer(the real call, *its arguments) from now on: the arguments of each call.'''
	real, calls = getattr(owner, name), []
	def stand_in(*args, **kwargs):
		calls.append(args)
		return answer(lambda: real(*args, **kwargs), *args)
	patched.setattr(owner, name, stand_in)
	return calls


def disk_error(*args):
	raise OSError(errno.EIO, os.strerror(errno.EIO))


def read_only_rename(tree):
	'''os.rename()'s error where the part of the version before on a disk that takes no change is renamed to tree.'''
	raise OSError(errno.EROFS, os.strerror(errno.EROFS), os.path.join(os.path.dirname(tree), 'V0'), None, tree)


def no_sync(patched):
	'''Every sync of the vault's disks fails from now on.'''
	patched.setattr(rv, 'flush_vault_disks', lambda *args: ['/dev/fake'])


def unlistable(patched, folder, after=0):
	'''The folder cannot be listed from now on, or once it was listed after times: the listings tried.'''
	tried = []
	on_folder_open(patched, folder, lambda: tried.append(folder) or len(tried) > after and disk_error())
	return tried


# each line: what is there when it is said (a batch cut before its commit, whose next attempt says it; nothing, for a fresh batch; a change of
# the monitored folder's own mode alone), and what is stood in for to force it, which gives the calls that reached it
LINES_OF_A_CUT_FOLDER = {
	'the_folders_own_metadata': ('cut', lambda patched, job: standing_in(patched, rv, 'copy_file_meta', lambda real, source, dest, failed, *rest: failed.append(dest))),
	'the_links_given_back': ('cut', lambda patched, job: standing_in(patched, rv, 'put_back_forward_links', lambda real, *args: no_sync(patched) or True)),
	'the_put_back': ('cut', lambda patched, job: standing_in(patched, rv, 'put_back_recorded', lambda real, *args: no_sync(patched) or True)),
	'not_made_ready': ('cut', lambda patched, job: standing_in(patched, rv, 'give_back_folder_times', disk_error)),
	'the_look_at_the_folder': ('cut', lambda patched, job: standing_in(patched, rv, 'is_skeleton', disk_error)),
	'what_the_batch_made': ('cut, the rows being listed anew', lambda patched, job: unlistable(patched, os.path.join(tree_of(job), 'made'), after=1)),
	'the_list_not_placed': ('cut, its list whole', lambda patched, job: standing_in(patched, rv, 'place_change_list', disk_error)),
	'the_listing_anew': ('cut, the rows being listed anew', lambda patched, job: unlistable(patched, os.path.join(tree_of(job), 'd'))),
	'the_copies_flush': ('fresh', lambda patched, job: standing_in(patched, rv, 'flush_copies', lambda real, *args: no_sync(patched) or real())),
	# the flush after the tree's rename, the first with the folder there
	'the_records_flush': ('fresh', lambda patched, job: standing_in(patched, rv.TreeWriter, 'flush', lambda real, writer: os.path.isdir(writer.tree) and no_sync(patched) or real())),
	'the_records': ('fresh', lambda patched, job: standing_in(patched, rv.TreeWriter, 'hl_record', disk_error)),
	'a_part_left_behind': ('fresh', lambda patched, job: standing_in(patched, rv, 'part_left', lambda real, path: True)),
	'a_cut_rename_not_finished': ('cut', lambda patched, job: standing_in(patched, rv, 'repair_pool_vault', lambda real, *args: read_only_rename(tree_of(job)))),
	'the_roots_record': ('root', lambda patched, job: standing_in(patched, rv, 'record_root_meta', lambda real, *args: False)),
}
# the look at an old name after a rename and a rename finished disk by disk are a pool's, and off one the scan has removed what the batch made
ON_A_POOL_ALONE = ('a_part_left_behind', 'a_cut_rename_not_finished', 'what_the_batch_made')


@pytest.mark.unit
@pytest.mark.parametrize('line, vault', [(line, vault) for line in LINES_OF_A_CUT_FOLDER for vault in ('off_a_pool', 'on_a_pool') if vault == 'on_a_pool' or line not in ON_A_POOL_ALONE])
def test_every_line_that_names_a_cut_backups_folder_says_to_keep_it(r_job, root_records, fake_pool, monkeypatch, line, vault):
	# FAILS: each line ends without it. A backup that stops part way leaves its folder with no change list, which looks like a leftover, while the files
	# of the versions before were moved into it: whichever line names that folder ends by saying so. The two lines of a stop, "Backup incomplete for ..."
	# and "The comparison of ...", are tests/test_pool_guards.py's
	state, stand_in = LINES_OF_A_CUT_FOLDER[line]
	if vault == 'on_a_pool':
		pool_vault(r_job, fake_pool)
	base(r_job)
	if state.startswith('cut'):
		put_text(r_job.monitor, 'd/inner.txt', 'i1')
		put_text(r_job.monitor, 'made/f', 'f')
		events = [(False, 'modify', 'd/inner.txt', None), (True, 'create', 'made', None), (False, 'create', 'made/f', None)]
		if state == 'cut, its list whole':
			cut_as_prepare_change_list_returns(r_job, lambda: backup_events(r_job, events, **KEPT))
		else:
			cut_before_the_commit(r_job, events, monkeypatch)
	if state == 'cut, the rows being listed anew':
		# as a kill between the emptying of the vault database and its listing leaves it: it names V0, and describes no version
		with contextlib.closing(sqlite3.connect(os.path.join(r_job.job_vault, rv.MANIFEST_FILE_NAME))) as connection, connection:
			connection.execute('DELETE FROM entries')
			connection.execute("UPDATE meta SET value = value || ? WHERE key = 'version'", (rv.MANIFEST_LISTING_MARK,))
	if state == 'root':
		os.chmod(r_job.monitor, 0o700)
	with monkeypatch.context() as patched:
		if vault == 'off_a_pool' and line in ('the_records_flush', 'the_records'):
			# two renames, as on a pool
			no_exchange(patched)
		reached = stand_in(patched, r_job)
		with pytest.raises((rv.JobFailure, OSError)) as failed:
			if state == 'fresh':
				backup_events(r_job, modify_big(r_job), **KEPT)
			else:
				roll_forward(r_job)
	said = str(failed.value)
	assert reached and os.path.basename(tree_of(r_job)) in said and said.endswith(KEEP_THE_FOLDER), said
