'''
Round 9, Task 3: a disk of the vault pool or the monitored pool that drops (or drops and is mounted again) while a step
runs fails that step before it deletes or commits anything, and a batch's copies stop within POOL_CHECK_SECONDS (0
here), so nothing more is written into the version. The folders are real, so "nothing lands on the root disk" is shown
by nothing being copied, linked or committed after the drop.
'''
import errno
import json
import os
import re
import shutil
import stat
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import (flag_up, jobs_take, committed_versions, event_entry, latest_version, seed_monitor, wait_for_committed_count,
	wait_until, write_committed_version, write_incomplete_version, write_rule)
from tests.test_pool_record import daemon_start, read_record
from tests.test_r_scan import root_records
from tests.test_restore_sync import (a_final_failure, at_the_copy, backed_up, copies, destination, killed_at_its_sync, marker_of, pooled,
	restore, syncing_once_then, unlisted_line, whole)
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit

OPTIONS = dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')

# what every line that names the folder of a stopped backup ends with
KEEP_THE_FOLDER = '; do not remove that folder by hand: it can hold the only copy of files that older versions show'


def backup(job, entries=None, **options):
	'''do_backup() of entries (a whole comparison, or a complete V0, without), its manifest closed: whether it committed.'''
	_, manifest, committed = rv.do_backup(OrderedDict() if entries is None else entries, job_name=job.job_name,
		monitor_path=job.monitor, vault_path=job.vault, **{**OPTIONS, **options})
	manifest.close()
	return committed


def counting_copies(monkeypatch, fake_pool, disk, at=3):
	'''rv.copy_entry counted, with disk dropped once the at-th copy is queued: the calls, and how many came before the drop.'''
	real = rv.copy_entry
	calls = []
	dropped = []
	def copying(*args, **kwargs):
		calls.append(args[0] if args else kwargs.get('source_path'))
		result = real(*args, **kwargs)
		if len(calls) == at and not dropped:
			fake_pool.drop(disk)
			dropped.append(len(calls))
		return result
	monkeypatch.setattr(rv, 'copy_entry', copying)
	return calls, dropped


def version_folder(job, number):
	found = [name for name in os.listdir(job.job_vault) if name.startswith(f'V{number}--') and rv.CONTENT_FILE_EXTENSION_NAME not in name]
	assert len(found) == 1, found
	return os.path.join(job.job_vault, found[0])


def staged(job):
	# what a backup's copies are made in, which a failed attempt leaves empty
	path = os.path.join(job.job_vault, rv.STAGING_NAME)
	return os.listdir(path) if os.path.isdir(path) else []


def files(count):
	return {f'f{i:02}.txt': f'file {i}' for i in range(count)}


def test_the_scan_removes_nothing_when_a_disk_drops_during_it(job, fake_pool, monkeypatch, capsys):
	# pin: passes on 4acb790. The vault has the database and the staging folder every vault of design R has: on a pool the check refuses
	# a vault of versions with no database (round 0.56, spec 1.1 step 6) before the scan this test is about. V1 is the oldest committed
	# version, so a list named for a V0 is a stale one, which off a pool the scan would delete (on one it keeps it, Q79 (a)). The drop comes in
	# the first read, before any removal: the listing keeps such a list on a pool, and the refusal after the read stops its removal here, so this
	# is a pin of the drop alone (nothing is removed), not of the keep, which test_r_scan.py's
	# test_on_a_pool_the_scan_keeps_a_list_below_the_oldest_whose_folder_does_not_show covers
	write_committed_version(job, 1, {'a.txt': 'a'})
	rv.VaultManifest(job.job_vault).close()
	os.makedirs(rv.staging_path(job.job_vault))
	stale = rv.change_list_path(os.path.join(job.job_vault, 'V0--2020-01-01_00-00-00_-0800'), 4096, 1)
	open(stale, 'w').close()
	orphan = write_incomplete_version(job, 2, {'a.txt': 'partial'})
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	real = rv.read_job_vault
	def reading(*args, **kwargs):
		listing = real(*args, **kwargs)
		fake_pool.drop(a)
		return listing
	monkeypatch.setattr(rv, 'read_job_vault', reading)
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.get_vault_info(job.job_vault)
	reason = f'disk {a} of pool {job.vault} is not mounted'
	assert failure.value.reason == reason
	assert os.path.isdir(orphan) and os.path.isfile(stale)
	out = capsys.readouterr()
	assert f'Cannot scan the vault, nothing in it is removed: {reason}' in out.out + out.err


def test_the_commit_is_refused_when_a_disk_drops_after_the_list_is_written(job, fake_pool, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'b.txt': 'b'})
	real = rv.prepare_change_list
	def preparing(*args, **kwargs):
		prepared = real(*args, **kwargs)
		fake_pool.drop(a)
		return prepared
	monkeypatch.setattr(rv, 'prepare_change_list', preparing)
	with pytest.raises(rv.PoolNotReady):
		backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	assert committed_versions(job) == [v0]
	assert os.readlink(os.path.join(job.job_vault, 'current_version')) == os.path.basename(v0)
	assert not [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	# the manifest's open flushes the job vault's folder through the pool's own check, which a disk still out fails: it is back
	fake_pool.mount(a)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.describes(v0)
	finally:
		manifest.close()


def commits_after_the_drop(monkeypatch, fake_pool, disk, function):
	'''rv.<function> wrapped to drop disk once it returns: the manifest commits made after that.'''
	real = getattr(rv, function)
	dropped = []
	def dropping(*args, **kwargs):
		result = real(*args, **kwargs)
		fake_pool.drop(disk)
		dropped.append(True)
		return result
	monkeypatch.setattr(rv, function, dropping)
	commits = []
	real_commit = rv.VaultManifest.commit
	def commit(self, *args, **kwargs):
		if dropped:
			commits.append(args)
		return real_commit(self, *args, **kwargs)
	monkeypatch.setattr(rv.VaultManifest, 'commit', commit)
	return commits


@pytest.mark.parametrize('function', ['compare_scopes', 'delta_generate_backup_entries'])
def test_a_comparison_records_nothing_when_a_disk_drops_during_it(job, fake_pool, monkeypatch, function):
	# what the comparison read of the vault (compare_scopes), or that the tree matches it (no differences), is not kept
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	commits = commits_after_the_drop(monkeypatch, fake_pool, a, function)
	with pytest.raises(rv.PoolNotReady):
		backup(job)
	assert commits == []


def test_copies_stop_while_the_replay_is_still_queuing(job, fake_pool, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, files(50))
	calls, dropped = counting_copies(monkeypatch, fake_pool, a)
	with pytest.raises(rv.PoolNotReady):
		backup(job, OrderedDict(event_entry(job, name, 'create') for name in files(50)))
	assert dropped and len(calls) - dropped[0] <= 1, f'{len(calls)} copies, the disk dropped at {dropped}'
	assert committed_versions(job) == [v0]
	assert staged(job) == []


def test_copies_stop_inside_a_folder_create(job, fake_pool, monkeypatch):
	# one entry, a folder create, copies every file below it
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {f'D/{name}': text for name, text in files(50).items()})
	calls, dropped = counting_copies(monkeypatch, fake_pool, a)
	with pytest.raises(rv.PoolNotReady):
		backup(job, OrderedDict([event_entry(job, 'D/', 'create')]))
	assert dropped and len(calls) - dropped[0] <= 1, f'{len(calls)} copies, the disk dropped at {dropped}'
	assert committed_versions(job) == [v0]
	assert staged(job) == []


def test_a_first_backup_stops_its_copies_when_a_vault_disk_drops(job, fake_pool, monkeypatch):
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, files(50))
	calls, dropped = counting_copies(monkeypatch, fake_pool, a)
	with pytest.raises(rv.PoolNotReady):
		backup(job)
	assert dropped and len(calls) - dropped[0] <= 1, f'{len(calls)} copies, the disk dropped at {dropped}'
	assert committed_versions(job) == []
	assert not os.path.lexists(os.path.join(job.job_vault, 'current_version'))


def test_a_monitored_disk_lost_mid_batch_commits_nothing(job, fake_pool, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	m, _ = fake_pool.add(job.monitor, ['m1', 'm2'])
	seed_monitor(job, files(5))
	calls, dropped = counting_copies(monkeypatch, fake_pool, m, at=1)
	with pytest.raises(rv.PoolNotReady) as failure:
		backup(job, OrderedDict(event_entry(job, name, 'create') for name in files(5)))
	assert failure.value.reason == f'disk {m} of pool {job.monitor} is not mounted'
	assert dropped and len(calls) - dropped[0] <= 1, f'{len(calls)} copies, the disk dropped at {dropped}'
	assert committed_versions(job) == [v0]


def test_a_failed_attempt_waits_then_compares_the_whole_tree(job, fake_pool, monkeypatch, poll_fast, capsys):
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	monkeypatch.setattr(rv, 'DISK_WAIT_GRACE_SECONDS', 0.1)
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'b.txt': 'b'})
	calls, dropped = counting_copies(monkeypatch, fake_pool, a, at=1)
	to_process = rv.ChangeEventQueue(job.monitor)
	to_process.append(rv.ChangeEvent(time.monotonic(), False, 'create', os.path.join(job.monitor, 'b.txt'), None))
	lock, flag = threading.Lock(), threading.Event()
	def start_attempt(control, attempt):
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, to_process, lock, job.monitor, job.vault, 'N/A', flag, flag_up()),
			kwargs=dict(keep_n_versions=0, job=control), name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	control = rv.JobControl(job.job_name)
	supervisor = threading.Thread(target=lambda: rv.run_job(control, start_attempt), daemon=True)
	supervisor.start()
	text = ''
	def logged(line):
		nonlocal text
		out = capsys.readouterr()
		text += out.out + out.err
		return line in text
	reason = f'disk {a} of pool {job.vault} is not mounted'
	retrying = f'reverberator job job FAILED: {reason}; retrying in 0s'
	waiting = f'reverberator job job FAILED: waiting 0 min for {job.vault}: {reason}'
	try:
		wait_until(lambda: logged(waiting), timeout=10, message='no waiting marker')
		assert logged(retrying) and text.index(retrying) < text.index(waiting)
		assert len(committed_versions(job)) == 1
		fake_pool.mount(a)
		wait_for_committed_count(job, 2)
		assert open(os.path.join(latest_version(job).path, 'b.txt')).read() == 'b'
	finally:
		rv.GREEN_LIGHT.clear()
		supervisor.join(timeout=10)
		rv.GREEN_LIGHT.set()
	assert not supervisor.is_alive()


@pytest.mark.parametrize('vault', ['on_a_pool', 'off_a_pool'])
def test_a_stopped_backup_says_to_leave_its_folder_in_place(job, capsys, monkeypatch, fake_pool, vault):
	# FAILS: on_a_pool the line gives another reason (the next versions would leave out files that have not changed), off_a_pool it ends at "finishes
	# it". A folder a stopped backup leaves has no change list and looks like a leftover, while the files of the versions before were moved into it:
	# removed by hand they are gone from those versions, on a pool and off it (reference line 91)
	if vault == 'on_a_pool':
		fake_pool.add(job.vault, ['a', 'b'])
	two_versions(job)
	seed_monitor(job, {'b.txt': 'changed'})
	real_copy = rv.TreeWriter.copy
	def stopping(self, *args, **kwargs):
		rv.GREEN_LIGHT.clear()
		return real_copy(self, *args, **kwargs)
	capsys.readouterr()
	try:
		with monkeypatch.context() as patched:
			patched.setattr(rv.TreeWriter, 'copy', stopping)
			assert not backup(job, OrderedDict([event_entry(job, 'b.txt', 'modify')]))
	finally:
		rv.GREEN_LIGHT.set()
	[left] = [name for name in os.listdir(job.job_vault) if name.startswith('V2--')]
	[said] = [each for each in capsys.readouterr().out.splitlines() if 'Backup incomplete for' in each]
	assert said.endswith(f'Backup incomplete for {os.path.join(job.job_vault, left)}: the next attempt finishes it{KEEP_THE_FOLDER}')


@pytest.mark.parametrize('vault', ['on_a_pool', 'off_a_pool'])
def test_a_stopped_roll_forward_says_it_too(job, capsys, monkeypatch, fake_pool, vault):
	# FAILS, as the test above: "The comparison of <tree> was interrupted: the next attempt finishes it" names the folder a stopped backup left too. A backup
	# is stopped as above, then the roll-forward of it is stopped once it has compared
	if vault == 'on_a_pool':
		fake_pool.add(job.vault, ['a', 'b'])
	two_versions(job)
	seed_monitor(job, {'b.txt': 'changed'})
	real_copy, roll = rv.TreeWriter.copy, rv.roll_forward_entries
	def stopping(self, *args, **kwargs):
		rv.GREEN_LIGHT.clear()
		return real_copy(self, *args, **kwargs)
	def stopped_after_comparing(*args, **kwargs):
		rolled = roll(*args, **kwargs)
		rv.GREEN_LIGHT.clear()
		return rolled
	try:
		with monkeypatch.context() as patched:
			patched.setattr(rv.TreeWriter, 'copy', stopping)
			assert not backup(job, OrderedDict([event_entry(job, 'b.txt', 'modify')]))
		rv.GREEN_LIGHT.set()
		capsys.readouterr()
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'roll_forward_entries', stopped_after_comparing)
			assert not backup(job)
	finally:
		rv.GREEN_LIGHT.set()
	[left] = [name for name in os.listdir(job.job_vault) if name.startswith('V2--')]
	[said] = [each for each in capsys.readouterr().out.splitlines() if 'was interrupted' in each]
	assert said.endswith(f'The comparison of {os.path.join(job.job_vault, left)} was interrupted: the next attempt finishes it{KEEP_THE_FOLDER}')


# --- fix round 1 ---

def two_versions(job):
	'''V0 holding a.txt and D/x.txt, then V1 creating b.txt, V0 forwarding them to it: their folders.'''
	seed_monitor(job, {'a.txt': 'a', 'D/x.txt': 'x'})
	assert backup(job)
	seed_monitor(job, {'b.txt': 'b'})
	assert backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	v0, v1 = version_folder(job, 0), version_folder(job, 1)
	assert read_view(job.job_vault, os.path.basename(v0))['a.txt'].kind == 'f' and os.path.islink(os.path.join(v0, 'a.txt'))
	return v0, v1


def lists_of(job, folder):
	name = os.path.basename(folder)
	return [entry for entry in os.listdir(job.job_vault) if entry.startswith(name + '--') and entry.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]


def test_the_scan_names_the_disk_when_a_drop_hid_a_change_list(job, fake_pool, tmp_path, monkeypatch, capsys):
	two_versions(job)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	v0_list = lists_of(job, version_folder(job, 0))[0]
	real = rv.read_job_vault
	def reading(*args, **kwargs):
		fake_pool.drop(a)
		os.rename(os.path.join(job.job_vault, v0_list), str(tmp_path / 'hidden_list'))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'read_job_vault', reading)
	reason = f'disk {a} of pool {job.vault} is not mounted'
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.get_vault_info(job.job_vault)
	assert failure.value.reason == reason
	out = capsys.readouterr()
	assert f'Cannot scan the vault, nothing in it is removed: {reason}' in out.out + out.err


@pytest.mark.parametrize('first', [True, False], ids=['complete_v0', 'replay'])
def test_copies_stop_while_they_are_waited_for(job, fake_pool, monkeypatch, poll_fast, tmp_path, first):
	# slow copies, one at a time: the drop comes at the first wait for them, with every copy queued
	if not first:
		seed_monitor(job, {'a.txt': 'a'})
		assert backup(job)
	log = str(tmp_path / 'started.log')
	real_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, target: ['sh', '-c', 'echo x >> "$0"; sleep 0.3; exec "$@"', log]
		+ real_command(source, target))
	jobs_take(monkeypatch, threading.Semaphore(1))
	# a cp for each file, so that 19 of them are queued behind the one permit
	monkeypatch.setattr(rv, 'COPY_FILES', 1)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, files(20))
	real_wait = rv.multiCMD.AsyncExecutor.wait
	started_at_drop = []
	def waiting(self, *args, **kwargs):
		if not started_at_drop:
			fake_pool.drop(a)
			started_at_drop.append(len(open(log).read().split()) if os.path.exists(log) else 0)
		return real_wait(self, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'wait', waiting)
	with pytest.raises(rv.PoolNotReady):
		backup(job) if first else backup(job, OrderedDict(event_entry(job, name, 'create') for name in files(20)))
	started = len(open(log).read().split()) if os.path.exists(log) else 0
	assert started_at_drop and started - started_at_drop[0] <= 2, f'{started} of 20 copies started, {started_at_drop} at the drop'
	assert len(committed_versions(job)) == (0 if first else 1)


def test_the_change_list_is_not_placed_when_a_disk_drops_after_the_commit_check(job, fake_pool, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'b.txt': 'b'})
	real = rv.swap_current_version
	def swapping(*args, **kwargs):
		result = real(*args, **kwargs)
		fake_pool.drop(a)
		return result
	monkeypatch.setattr(rv, 'swap_current_version', swapping)
	with pytest.raises(rv.PoolNotReady):
		backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	monkeypatch.setattr(rv, 'swap_current_version', real)
	v1 = version_folder(job, 1)
	assert committed_versions(job) == [v0] and lists_of(job, v1) == []
	# nothing is written while the disk is out: the link stays on V1, and its list in its private folder
	private = lambda: [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	assert os.readlink(os.path.join(job.job_vault, 'current_version')) == os.path.basename(v1) and private()
	# with the disk back, the scan finishes the commit, as the manifest names V1
	fake_pool.mount(a)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1]
	assert os.readlink(os.path.join(job.job_vault, 'current_version')) == os.path.basename(v1)
	assert lists_of(job, v1) and private() == []
	assert committed_versions(job) == [v0, v1]


def test_a_disk_dropped_from_the_pools_list_during_a_batch_fails_it(job, fake_pool, monkeypatch):
	# fails on main (commits): a disk taken out of the pool's branch list (mergerfs's control file), still mounted, after the batch's
	# copies and before its flush: the flush syncs only the disks the pool lists by then, so what the batch wrote there is not known
	# to be on disk. The guard's check before the commit names it, with the record's text from round 0.55.7 (spec 3.1); the next
	# attempt fails at its start while the pool lists it no more, and goes on with the pool as it is once the disk is listed again
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'b.txt': 'b'})
	real, left = rv.flush_copies, []
	def flushing(*args, **kwargs):
		if not left:
			fake_pool.leave(job.vault, b)
			left.append(True)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'flush_copies', flushing)
	with pytest.raises(rv.PoolNotReady) as failure:
		backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	assert left and failure.value.reason == record_text(job.vault, b)
	assert committed_versions(job) == [v0]
	assert os.readlink(os.path.join(job.job_vault, 'current_version')) == os.path.basename(v0)
	with pytest.raises(rv.PoolNotReady) as failure:
		backup(job)
	assert failure.value.reason == record_text(job.vault, b)
	assert committed_versions(job) == [v0]
	fake_pool.come_back(job.vault, b)
	assert backup(job)
	with open(os.path.join(committed_versions(job)[-1], 'b.txt')) as f:
		assert f.read() == 'b'


# ---- spec 3.1 (round 0.55.7): one record of the disks each pool mount has listed, in the daemon (POOL_BRANCHES), fed and asked by
# pool_state(): a step's guard asks it at its start and at each check

def record_text(pool, *branches, restart=False):
	'''The pool's problem while branches, which its mount listed, are out of its list (PoolBranches.left_text()).'''
	many = len(branches) > 1
	way_out = 'restart reverberator' if restart else 'mount the pool again'
	return (f'{"disks" if many else "disk"} {", ".join(branches)} left pool {os.path.realpath(pool)}: waiting for {"them" if many else "it"} '
		f'to be listed again ({way_out} if {"they were" if many else "it was"} taken out for good)')


def test_a_branch_taken_out_during_a_step_fails_it_with_the_records_text(job, fake_pool, monkeypatch, poll_fast):
	# fails on 6cab34b (the 0.55.6 text, "disk <b> left pool <pool> during this step"): a disk taken out of the vault pool's list through
	# mergerfs's control file as a batch's copies are flushed, still mounted. The guard's start fed the record with the pool's list, so
	# its check before the commit fails the step with the pool's own problem, the record's text; the next wait for the vault, every
	# job's, waits with the same text until the pool lists the disk again
	seed_monitor(job, {'a.txt': 'a'})
	assert backup(job)
	v0 = version_folder(job, 0)
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'b.txt': 'b'})
	real, left = rv.flush_copies, []
	def flushing(*args, **kwargs):
		if not left:
			fake_pool.leave(job.vault, b)
			left.append(True)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'flush_copies', flushing)
	with pytest.raises(rv.PoolNotReady) as failure:
		backup(job, OrderedDict([event_entry(job, 'b.txt', 'create')]))
	reason = record_text(job.vault, b)
	assert left and failure.value.reason == reason
	assert committed_versions(job) == [v0]
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	flag = threading.Event()
	flag.set()
	results = []
	thread = threading.Thread(target=lambda: results.append(rv.wait_for_path(control, flag, job.vault, 'vault filesystem not ready')), daemon=True)
	thread.start()
	try:
		wait_until(lambda: results or (control._waits and control._waits[0][2] == reason), timeout=5, message='the next wait neither waited nor ended')
		assert not results and control._waits[0][2] == reason, f'the next wait does not wait with the record\'s text: {results}'
		fake_pool.come_back(job.vault, b)
		thread.join(timeout=5)
		assert results == [True]
	finally:
		control.fail('test done')
		thread.join(timeout=5)


def test_with_no_record_a_look_feeds_nothing_and_the_step_comparison_stays(job, fake_pool, monkeypatch):
	# fails on 6cab34b (no POOL_BRANCHES): a look given no record (POOL_BRANCHES None, as in a command's process, where only run_daemon()
	# sets it, and no record of its own handed to it) neither feeds nor asks one, so a disk taken out of the list between two such looks
	# is no problem there, and a step's guard keeps 0.55.6's comparison of the pool's list with its start's, the "during this step" text.
	# (A command hands its pool check a read-only record of the daemon's file instead: the tests of spec 4 below)
	fresh = rv.POOL_BRANCHES
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	assert rv.pool_state(job.vault).recorded is False
	guard = rv.PoolGuard([job.job_vault])
	fake_pool.leave(job.vault, b)
	state = rv.pool_state(job.vault)
	assert state.problem is None and state.recorded is False
	assert rv.pool_problem(job.vault) is None
	assert guard.problem() == f'disk {b} left pool {pool} during this step'
	assert fresh.pools == {} and not fresh.changed.is_set()


def test_a_pool_whose_id_cannot_be_read_is_neither_fed_nor_asked(job, fake_pool):
	# fails on 6cab34b (PoolState has no recorded): a look whose statx of the pool fails while its list can still be read has no mount id
	# to key the record by: it neither feeds nor asks it and returns the list as 0.55.6 did; the record keeps the disk, and the next
	# look with an id asks it. A step's guard check with no id keeps 0.55.6's comparison with its start's list, so a disk gone during
	# the step still fails it (a step whose statx fails at its commit's check would otherwise commit without that disk's files)
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	pool = os.path.realpath(job.vault)
	guard = rv.PoolGuard([job.job_vault])
	assert guard.state_of(job.job_vault).recorded
	fake_pool.fail_disk(job.vault)
	fake_pool.leave(job.vault, b)
	state = rv.pool_state(job.vault)
	assert state.pool_id is None and state.recorded is False and state.problem is None
	assert rv.POOL_BRANCHES.pools[pool][1] == {a, b}
	assert guard.problem() == f'disk {b} left pool {pool} during this step'
	fake_pool.recover(job.vault)
	assert rv.pool_problem(job.vault) == record_text(pool, b)
	# asked, the record names it, and the step's own comparison stays out: one text for the disk
	assert guard.problem() == record_text(pool, b)


def test_without_unique_ids_the_text_says_restart(job, fake_pool, monkeypatch):
	# fails on 6cab34b (no PoolBranches): on a kernel before 6.8 statx gives no unique mount id, and mountinfo reuses a freed one, so a
	# pool mounted again can come back with its old id and the record would go on waiting: the text names a restart, which empties the
	# record, as the way out
	monkeypatch.setattr(rv, 'POOL_BRANCHES', rv.PoolBranches(unique_ids=False))
	a, b, c = fake_pool.add(job.vault, ['a', 'b', 'c'])
	assert rv.pool_problem(job.vault) is None
	fake_pool.leave(job.vault, b)
	assert rv.pool_problem(job.vault) == record_text(job.vault, b, restart=True)
	fake_pool.leave(job.vault, a)
	assert rv.pool_problem(job.vault) == record_text(job.vault, a, b, restart=True)


@pytest.mark.parametrize('spelled', ['through_a_link', 'with_a_trailing_slash'])
def test_a_branch_listed_again_through_a_link_or_with_a_trailing_slash_is_the_same_disk(job, fake_pool, tmp_path, spelled):
	# pin: mergerfs lists a branch as it was given (expanded, absolute), so a disk taken out and listed again can come back spelled
	# otherwise: through a link to its folder, or with a trailing slash. The pool's looks compare resolved paths (a step's guard on
	# 0.55.6, the record from round 0.55.7), so it is the same disk: no step fails and nothing waits
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	guard = rv.PoolGuard([job.job_vault])
	fake_pool.leave(job.vault, b)
	if spelled == 'through_a_link':
		again = str(tmp_path / 'link_to_b')
		os.symlink(b, again)
	else:
		again = b + '/'
	fake_pool.come_back(job.vault, again)
	assert guard.problem() is None
	assert rv.pool_problem(job.vault) is None
	assert [branch for branch, _ in rv.pool_state(job.vault).ids] == [os.path.realpath(fake_pool.named('a')), b]


# ---- spec 4 (round 0.55.9): history and restore read the daemon's pool-disks.json read-only (a PoolBranches of their own, never
# POOL_BRANCHES, which only the daemon sets), and warn of a disk the pool's mount listed in this boot and lists no more

def pooled_versions(job, fake_pool):
	'''A vault on a pool of disks a and b holding two versions of keep (V1 modified it), and the job's rule file: (a, b), real paths.'''
	write_rule(job)
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'keep': 'k0'})
	assert backup(job)
	with open(os.path.join(job.monitor, 'keep'), 'w', encoding='utf-8') as f:
		f.write('k1')
	assert backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]))
	return a, b


def the_daemons_file(job, monkeypatch, disks):
	'''
	pool-disks.json in the state folder ($REVERB_STATE_DIR) as the daemon writes it: the record as its start sets it, a look at the
	pool at job.vault listing disks, the writer thread's write awaited; then POOL_BRANCHES None, as a command's process has it.
	The file's path.
	'''
	daemon_start()
	assert rv.vault_disk_problem(job.vault) is None
	pool = os.path.realpath(job.vault)
	wait_until(lambda: (read_record() or {}).get('pools', {}).get(pool, {}).get('disks') == sorted(disks), timeout=5,
		message='the daemon did not write its record of the pool')
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	return os.path.join(rv.state_dir_path(), rv.POOL_DISKS_FILE_NAME)


def command_left_text(pool, branch):
	'''A command's problem for branch, which the pool's mount listed and lists no more (PoolBranches.left_text(), read-only).'''
	return f'disk {branch} left pool {os.path.realpath(pool)}, which no longer lists it (list it again, or mount the pool again if it left for good)'


def file_state(path):
	'''(bytes, mtime) of the file at path, None while there is none.'''
	try:
		found = os.stat(path)
	except FileNotFoundError:
		return None
	with open(path, 'rb') as f:
		return f.read(), found.st_mtime_ns


def command(capsys, *argv):
	'''run_command(argv) as a command's process runs it: (exit code, stdout, stderr); what came before is not its output.'''
	capsys.readouterr()
	code = rv.run_command(list(argv))
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def writer_threads():
	return {thread for thread in threading.enumerate() if thread.name == 'pool-disks writer'}


@pytest.mark.parametrize('shape', ['left', 'listed', 'other_boot', 'mounted_again', 'garbled', 'no_file'])
def test_history_reads_the_daemons_record_of_the_pools_disks(job, fake_pool, monkeypatch, capsys, shape):
	# FAILS: for 'left' and 'garbled'. 0.55.8's history has no record (POOL_BRANCHES is None in a command) and reads no file, so a disk
	# out of the pool's list (FakePool.leave(): still mounted, which only the daemon's file tells), and a file it cannot read, are no
	# problem: exit 0, no warning. Now 'left' warns with the command's text and exits 1, and 'garbled' warns that the file cannot be
	# read, exit 1, no other stderr line. Pins: the pool listing the disk; a file of another boot, or for the pool's earlier mount
	# (another mount id), holds nothing for this pool's mount; with no file nothing is told either. Each with no --state_dir (the
	# state folder is $REVERB_STATE_DIR's): the file's bytes and mtime unchanged, no writer thread started, stdout only the rows,
	# POOL_BRANCHES None after, as the command holds its record in a parameter, never the global
	a, b = pooled_versions(job, fake_pool)
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	history = lambda: command(capsys, 'history', os.path.join(job.monitor, 'keep'), '--rule', job.rule_path)
	code, rows, err = history()
	assert (code, err) == (0, '') and 'V1' in rows and 'modified' in rows
	path = os.path.join(rv.state_dir_path(), rv.POOL_DISKS_FILE_NAME)
	if shape != 'no_file':
		assert the_daemons_file(job, monkeypatch, [a, b]) == path
	if shape == 'other_boot':
		with open(path, encoding='utf-8') as f:
			written = json.load(f)
		with open(path, 'w', encoding='utf-8') as f:
			json.dump({**written, 'boot_id': 'another boot'}, f)
	elif shape == 'garbled':
		with open(path, 'wb') as f:
			f.write(b'not json')
	elif shape == 'mounted_again':
		fake_pool.mount(job.vault)
	if shape != 'listed':
		fake_pool.leave(job.vault, b)
	before, writers = file_state(path), writer_threads()
	code, out, err = history()
	assert rv.POOL_BRANCHES is None
	assert file_state(path) == before and writer_threads() == writers
	assert out == rows
	problem = {'left': command_left_text(job.vault, b),
		'garbled': f"{path} cannot be read: Expecting value: line 1 column 1 (char 0), so a disk taken out of a pool's list cannot be told"}.get(shape)
	if problem is None:
		assert (code, err) == (0, '')
	else:
		assert (code, err) == (rv.EXIT_COMMAND_FAILED, f'Warning: {problem}: {job.job_vault} may be incomplete\n')


def test_a_file_restore_with_a_disk_out_of_the_list_warns_once(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS: 0.55.8's restore reads no record, so a disk out of the vault pool's list is no problem: exit 0, no warning. Now the warning
	# once, exit 1, and the file restored as the version holds it (a file restore has no marker: what it met is copied). The state
	# folder is the command's --state_dir, $REVERB_STATE_DIR naming another, so restore passes its own on
	a, b = pooled_versions(job, fake_pool)
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	state = rv.state_dir_path()
	the_daemons_file(job, monkeypatch, [a, b])
	fake_pool.leave(job.vault, b)
	monkeypatch.setenv('REVERB_STATE_DIR', str(tmp_path / 'elsewhere'))
	out = tmp_path / 'out'
	out.mkdir()
	code, stdout, err = command(capsys, 'restore', '--version', '1', os.path.join(job.monitor, 'keep'), str(out), '--rule', job.rule_path,
		'--state_dir', state)
	warning = f'Warning: {command_left_text(job.vault, b)}: {job.job_vault} may be incomplete'
	assert code == rv.EXIT_COMMAND_FAILED and err.count(warning) == 1 and err.startswith(warning), (stdout, err)
	held = os.path.join(rv.list_versions(job.job_vault)[1].path, 'keep')
	with open(out / 'keep', 'rb') as f:
		assert f.read() == b'k1'
	assert os.stat(out / 'keep').st_mtime_ns == os.stat(held).st_mtime_ns
	assert rv.POOL_BRANCHES is None


def test_a_held_recopy_with_a_disk_out_names_the_left_text(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS: 0.55.8 says nothing of b. A run again of a restore killed before its sync copies everything again; with a disk out of the
	# vault pool's list (the daemon's file its only witness) the walk may not meet what that disk holds, so the recopy is held, the
	# target private, and its line names the problem, the command's text for the disk, in place of a missing disk or an fstab.
	# 0.55.8 reads no file: it finishes the recopy, exit 0. Once the pool lists b again, the run again finishes
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	target = killed_at_its_sync(job, tmp_path, capsys, monkeypatch)
	the_daemons_file(job, monkeypatch, [a, b])
	fake_pool.leave(job.vault, b)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	problem = command_left_text(job.vault, b)
	assert code == rv.EXIT_COMMAND_FAILED and err.count(f'Warning: {problem}: {job.job_vault} may be incomplete') == 1, (stdout, err)
	assert stdout.splitlines()[-1] == (f'What {target} holds is not known to be on disk, and the vault may be incomplete: {problem}. So '
		f'entries this run did not meet may be missing: run the same restore again once that is fixed, which copies everything again. '
		f'{rv.unfinished_note(target)}. If V0 is pruned before then, no run can finish it: move {target} aside and restore it fresh.')
	assert marker_of(target).get('recopy') == 'cut' and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert rv.POOL_BRANCHES is None
	fake_pool.come_back(job.vault, b)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', os.path.dirname(target), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def test_a_garbled_record_off_a_pool_says_nothing(job, fake_pool, tmp_path, capsys):
	# pin: the record is asked only of a vault on a pool, so off any pool (the fake mount table holds none) a file that cannot be read
	# is no problem of the vault's: history and a file restore exit 0 with nothing on stderr, on 0.55.8 (which reads no file) and now
	write_rule(job)
	seed_monitor(job, {'keep': 'k0'})
	assert backup(job)
	os.makedirs(rv.state_dir_path(), exist_ok=True)
	path = os.path.join(rv.state_dir_path(), rv.POOL_DISKS_FILE_NAME)
	with open(path, 'wb') as f:
		f.write(b'not json')
	code, out, err = command(capsys, 'history', os.path.join(job.monitor, 'keep'), '--rule', job.rule_path)
	assert (code, err) == (0, '') and 'V0' in out
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(capsys, 'restore', '--version', '0', os.path.join(job.monitor, 'keep'), str(dest), '--rule', job.rule_path)
	assert (code, err) == (0, ''), out
	with open(dest / 'keep', 'rb') as f:
		assert f.read() == b'k0'


def test_history_reads_the_daemons_record_in_its_own_state_dir(job, fake_pool, monkeypatch, tmp_path, capsys):
	# pin: (Task 17's review) history passes its own --state_dir on to vault_pool_warning(), as restore does: with $REVERB_STATE_DIR naming
	# another folder, the disk out of the list that the daemon's file in --state_dir tells is warned of, exit 1. Passes on c23c9c6, which
	# built it; a history that dropped its --state_dir would read no file there and say nothing
	a, b = pooled_versions(job, fake_pool)
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	state = rv.state_dir_path()
	the_daemons_file(job, monkeypatch, [a, b])
	fake_pool.leave(job.vault, b)
	monkeypatch.setenv('REVERB_STATE_DIR', str(tmp_path / 'elsewhere'))
	code, out, err = command(capsys, 'history', os.path.join(job.monitor, 'keep'), '--rule', job.rule_path, '--state_dir', state)
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, f'Warning: {command_left_text(job.vault, b)}: {job.job_vault} may be incomplete\n'), out
	assert 'V1' in out and 'modified' in out
	assert rv.POOL_BRANCHES is None


# ---- spec 4 (round 0.55.9, Task 18): a folder restore run while the vault may be incomplete keeps its marker, its copies synced, and its
# target private, and finishes when run again once that is fixed

def held_line(problem, target, failed=0, accept=True, made=True):
	'''The last line of a folder restore held as the vault may be incomplete (RestoreReport.summary()), of V0, its target made by the restore or not.'''
	line = (f'The vault may be incomplete: {problem}. So entries this run did not meet may be missing: run the same restore again once that '
		'is fixed, which goes on from here')
	if accept:
		line += ', or again with --accept to keep the result as it is'
	# the way out as a literal, so a change of its words fails these tests (held_way_out()'s doctests pin it too)
	fresh = f'move {target} aside and restore it fresh' if made else 'restore into a new folder instead'
	return (f'{failed} failed. ' if failed else '') + f'{line}. {rv.unfinished_note(target)}. If V0 is pruned before then, no run can finish it: {fresh}.'


def b_out_of_the_list(job, fake_pool, monkeypatch):
	'''proj backed up (tests/test_restore_sync.py's backed_up()) into a vault on a pool of disks a and b, the daemon's file listing both, then b out of the list (FakePool.leave(): still mounted, which only that file tells): the problem a command warns of.'''
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	backed_up(job)
	the_daemons_file(job, monkeypatch, [a, b])
	fake_pool.leave(job.vault, b)
	return b, command_left_text(job.vault, b)


def walking_without(monkeypatch, *missing):
	'''
	The walk of a version standing in for a disk out of the vault pool's list (FakePool routes no files): it never meets the entries
	at missing (rels below the monitored path), as the pool no longer shows what that disk holds. The rels it passed over, in the list
	returned.
	'''
	passed = []
	iter_version_entries = rv.iter_version_entries

	def walking(*args, **kwargs):
		for entry_rel, walked in iter_version_entries(*args, **kwargs):
			if entry_rel in missing:
				passed.append(entry_rel)
				continue
			yield entry_rel, walked
	monkeypatch.setattr(rv, 'iter_version_entries', walking)
	return passed


def marker_synced(target):
	'''Whether target holds a restore's marker that says its copies are on disk: a run again keeps what is there, and --accept is not refused.'''
	marker = marker_of(target)
	return 'unsynced' not in marker and 'recopy' not in marker


def test_a_first_folder_restore_with_a_disk_out_of_the_list_is_held(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS: c23c9c6 warns and exits 1, but hands the target over and removes its marker (0.55.8 says nothing, exit 0), so sub/b.txt, whose
	# only copy is on b, stays missing and a run again is refused, as the target exists. The walk stands in for b's entries missing, as
	# tests/test_restore_sync.py's without_a_txt does. Now nothing is handed over: the marker, saying its copies are synced, the target
	# private, exit 1, the held line last. b listed again, the run again keeps a.txt, copies b.txt, exits 0 and removes the marker
	b, problem = b_out_of_the_list(job, fake_pool, monkeypatch)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	handed = []
	hand_over_folders = rv.hand_over_folders
	with monkeypatch.context() as out_of_the_list:
		passed = walking_without(out_of_the_list, 'proj/sub/b.txt')
		out_of_the_list.setattr(rv, 'hand_over_folders', lambda *args, **kwargs: handed.append(args) or hand_over_folders(*args, **kwargs))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert passed == ['proj/sub/b.txt']
	assert code == rv.EXIT_COMMAND_FAILED and err == f'Warning: {problem}: {job.job_vault} may be incomplete\n', (stdout, err)
	assert handed == [] and 'FAILED' not in stdout
	assert stdout.splitlines()[-1] == held_line(problem, target)
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and marker_synced(target)
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert whole(target) and not os.path.lexists(os.path.join(target, 'sub', 'b.txt'))
	fake_pool.come_back(job.vault, b)
	made = copies(monkeypatch)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert [os.path.basename(source) for source in made] == ['b.txt'] and 'keeping 1 already there' in stdout.splitlines()[0]
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	with open(os.path.join(target, 'sub', 'b.txt')) as f:
		assert f.read() == 'b'
	assert rv.POOL_BRANCHES is None


def test_an_accepted_restore_with_a_disk_out_of_the_list_says_the_vault_may_be_incomplete(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS on cefbb25, at the held run's last line (its held line had no way-out sentence there, held_line() has it), before the --accept
	# run: that run, with b still out of the list, handed the target over and its summary said "Kept <target> as it is ... copied nothing"
	# and nothing of the vault (the warning stood once at the top of stderr, the exit 1 with nothing to read it by), though sub/b.txt,
	# whose only copy is on b, is missing and no run again will walk for it. Now its last line says the vault may be incomplete and where
	# the entries can come from once that is fixed (another folder)
	b, problem = b_out_of_the_list(job, fake_pool, monkeypatch)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as out_of_the_list:
		walking_without(out_of_the_list, 'proj/sub/b.txt')
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		assert stdout.splitlines()[-1] == held_line(problem, target)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert code == rv.EXIT_COMMAND_FAILED and err == f'Warning: {problem}: {job.job_vault} may be incomplete\n', (stdout, err)
	lines = stdout.splitlines()
	assert lines[0].startswith(f'Kept {target} as it is, restored from V0') and 'FAILED' not in stdout
	assert lines[-1] == (f'The vault may be incomplete: {problem}. So entries no run of this restore met may be missing from {target}, and a folder of the version that '
		"this run did not see keeps the restore's own owner and mode: once that is fixed, restore into another folder to get them")
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and not os.path.lexists(os.path.join(target, 'sub', 'b.txt'))


def test_a_held_folder_restore_with_failed_entries_leads_with_their_count(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS: c23c9c6's last line is the failed count's ("1 failed: run the same restore again to retry them, ..."), with no word of the
	# vault. Two failures beside b out: a.txt's copy fails (cp exits 1), which a run again may fix, and sub/b.txt's path is refused as too
	# long (tests/test_restore_sync.py's a_final_failure('too_long')), which no run again fixes. The held line leads with the count of
	# the first kind alone, as the failed line it stands in for would
	b, problem = b_out_of_the_list(job, fake_pool, monkeypatch)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	rel, reason, _ = a_final_failure('too_long', job, monkeypatch)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('a.txt') else copy_command(source, dest))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED, (stdout, err)
	failed = [line for line in stdout.splitlines() if line.startswith('FAILED')]
	assert len(failed) == 2 and 'FAILED proj/a.txt: cp exited with 1' in failed, failed
	assert any(re.fullmatch(f'FAILED {rel}: ' + reason, line) for line in failed), failed
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	assert stdout.splitlines()[-1] == held_line(problem, target, failed=1)


def test_a_held_folder_restore_whose_walk_stopped_offers_no_accept(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS: c23c9c6 says the stopped walk's line ("The restore stopped before it finished: run the same restore again to go on"), with no
	# word of the vault. The restore's folder is on a pool (tests/test_restore_sync.py's pooled()) whose list cannot be read at the look
	# after the first copy and can again by the sync, as that file's walk_stopped tests make it, beside b out of the vault pool's list: the
	# held line, led by the look's failure, without its --accept clause, as --accept would keep what the walk did not reach as the whole.
	# b listed again, the run again goes on and finishes
	b, problem = b_out_of_the_list(job, fake_pool, monkeypatch)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	pool = os.path.realpath(str(tmp_path / 'pool'))
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	made = at_the_copy(monkeypatch, 1, lambda: fake_pool.unreadable(pool, errno.EIO))
	ran = syncing_once_then(monkeypatch, lambda: fake_pool.unreadable_pools.pop(pool))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert ran and len(made) == 1 and code == rv.EXIT_COMMAND_FAILED, (stdout, err)
	error = OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(pool, '.mergerfs'))
	assert [line for line in stdout.splitlines() if line.startswith('FAILED')] == [unlisted_line(pool, error)]
	assert stdout.splitlines()[-1] == held_line(problem, target, failed=1, accept=False)
	assert '--accept' not in stdout
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and marker_synced(target)
	fake_pool.come_back(job.vault, b)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert whole(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.usefixtures('root_records')
def test_a_whole_job_restored_in_place_with_a_disk_out_of_the_list_is_held(job, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS: c23c9c6 warns and exits 1, but hands the monitored folder over and removes the marker (0.55.8: exit 0, no warning). The whole
	# job restored into its emptied monitored folder (a replaced disk), as tests/test_restore_in_place.py restores a whole job in place,
	# b out, the walk standing in for sub/b.txt missing: exit 1, the monitored folder at mode 0700 holding the marker, nothing handed
	# over. b listed again, the run again copies sub/b.txt, exits 0, removes the marker and gives the folder its own mode back: the
	# monitored root's as the version keeps it (root), or the version folder's own (any other user, who cannot read that record)
	os.chmod(job.monitor, 0o750)
	b, problem = b_out_of_the_list(job, fake_pool, monkeypatch)
	version = rv.list_versions(job.job_vault)[0]
	try:
		record = os.getxattr(version.path, rv.ROOT_META_XATTR, follow_symlinks=False)
	except OSError:
		own = stat.S_IMODE(os.lstat(version.path).st_mode)
	else:
		own = rv.decode_root_meta(record).mode
		# the release gate's red on 9a8071e (the code was right, the stand-in was not): FakePool has no union, so V0 is in the pool's view alone and
		# its disks hold nothing, where a real pool shows only what some disk holds. A whole-job restore reads the record from the version folder's
		# place on each mounted disk of the list, on a pool whose disks are known, not through the pool's view (version_root_record(), round 0.56.1 spec 4; a fallback to the
		# view after the disks' "no" is a second route no real pool needs), so disk a, the list's first, holds V0's part with its record
		part = os.path.join(fake_pool.branch_path('a'), os.path.relpath(os.path.realpath(version.path), os.path.realpath(job.vault)))
		os.makedirs(part)
		os.setxattr(part, rv.ROOT_META_XATTR, record)
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor, 0o755)
	root = job.monitor
	with monkeypatch.context() as out_of_the_list:
		passed = walking_without(out_of_the_list, 'proj/sub/b.txt')
		code, stdout, err = restore(tmp_path, capsys, root, '--in-place', '--version', '0', '--yes')
	warning = f'Warning: {problem}: {job.job_vault} may be incomplete'
	assert passed == ['proj/sub/b.txt']
	assert code == rv.EXIT_COMMAND_FAILED and err.count(warning) == 1 and 'Restoring the whole job into ' in err, (stdout, err)
	assert 'FAILED' not in stdout and stdout.splitlines()[-1] == held_line(problem, root, made=False)
	assert os.path.isfile(os.path.join(root, rv.RESTORE_MARKER_NAME)) and marker_synced(root)
	assert stat.S_IMODE(os.lstat(root).st_mode) == 0o700
	assert not os.path.lexists(os.path.join(root, 'proj', 'sub', 'b.txt'))
	fake_pool.come_back(job.vault, b)
	code, stdout, err = restore(tmp_path, capsys, root, '--in-place', '--version', '0', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ') and warning not in err, (stdout, err)
	assert not os.path.lexists(os.path.join(root, rv.RESTORE_MARKER_NAME))
	assert whole(os.path.join(root, 'proj')) and os.path.isfile(os.path.join(root, 'proj', 'sub', 'b.txt'))
	assert stat.S_IMODE(os.lstat(root).st_mode) == own != 0o700


# ---- round 0.56, spec §13 (Task 8): a batch's guard holds the inner pools too, and each check reads the mount table once for all its pools

def counted_mount_table_reads(monkeypatch, fail=None) -> list:
	'''rv.read_mount_table() stood in, each call listed in the list returned; with fail, an errno each call raises instead.'''
	calls = []
	real = rv.read_mount_table
	def read():
		calls.append(1)
		if fail is not None:
			raise OSError(fail, os.strerror(fail), rv.MOUNTINFO_PATH)
		return real()
	monkeypatch.setattr(rv, 'read_mount_table', read)
	return calls


def a_batchs_guard_with_an_inner_pool(job, fake_pool):
	'''The vault and a pool mounted at <m>/inner, each on a fake pool, and a guard as a batch's from round 0.56: (the guard, the inner pool).'''
	fake_pool.add(job.vault, ['v1', 'v2'])
	inner = os.path.realpath(os.path.join(job.monitor, 'inner'))
	fake_pool.add(inner, ['a', 'b'])
	guard = rv.PoolGuard([job.job_vault, job.monitor, inner], vault=job.job_vault)
	assert [path for path, _ in guard.states] == [job.job_vault, inner]
	return guard, inner


def test_the_guard_reads_the_mount_table_once_a_check(job, fake_pool, monkeypatch):
	# FAILS: a guard holding two pool states (the job vault's and an inner pool's, as a batch's guard holds them from round 0.56): each check
	# reads the mount table once and judges both pools on that one table; 6ce61e5 reads it once for each state, from pool_state() (2 here;
	# with one state both read it once, so the test holds two)
	guard, _ = a_batchs_guard_with_an_inner_pool(job, fake_pool)
	calls = counted_mount_table_reads(monkeypatch)
	assert guard.problem() is None
	assert len(calls) == 1
	guard.require()
	assert len(calls) == 2


def test_a_guard_with_no_state_reads_no_table(job, fake_pool, monkeypatch):
	# pin: a guard whose paths are on no pool holds no state, and its checks read no mount table (a job off any pool pays nothing for them);
	# 6ce61e5 the same. The stand-in answers where it is asked
	guard = rv.PoolGuard([job.job_vault, job.monitor], vault=job.job_vault)
	assert guard.states == []
	calls = counted_mount_table_reads(monkeypatch)
	assert guard.problem() is None
	guard.require()
	guard.poll()
	assert calls == []
	rv.read_mount_table()
	assert calls == [1]


def test_a_failing_table_read_is_pool_not_ready(job, fake_pool, monkeypatch):
	# pin: the check's one read of the mount table fails (EIO): require() raises PoolNotReady with the wait's text for it, no traceback, and
	# so does poll(). 6ce61e5's pool_state() caught the OSError of its own read and gave the same problem
	guard, _ = a_batchs_guard_with_an_inner_pool(job, fake_pool)
	calls = counted_mount_table_reads(monkeypatch, fail=errno.EIO)
	with pytest.raises(rv.PoolNotReady) as failure:
		guard.require()
	assert failure.value.reason == f'the mount table cannot be read: {os.strerror(errno.EIO)}'
	with pytest.raises(rv.PoolNotReady):
		guard.poll()
	assert calls


# ---- round 0.56.2, spec section 9 (Q118 (a)): a pool's folder branch counts as its disk while it carries mergerfs's branch marker (the file
# .mergerfs.branch in it, or the attribute user.mergerfs.branch on it, read on the folder at every look), where the mount holding it is off
# the root filesystem's device. 0.56.1 (e4b2801) takes a branch for mounted only where something is mounted at it, so a pool over folders
# of mounted disks waits for good, with disks <folder>, <folder> of pool <pool> are not mounted (one disk: disk <folder> ... is not mounted)

def marked_pool(fake_pool, at, kinds, fstype='xfs', folder='media'):
	'''
	A pool mounted at the path at, over the folder named folder of each of len(kinds) disks of fstype that add_mount() mounts at <tmp_path>/mnt/disk<n>,
	the folders its branches (not the disks' mount points), each given mergerfs's branch marker of its kind (FakePool.mark(): 'file',
	'attribute_with_a_value', 'attribute_empty'; None leaves it unmarked). (the pool's real path, [the disks' mount points], [the branches]).
	'''
	disks = [fake_pool.add_mount(os.path.join(fake_pool.tmp_path, 'mnt', f'disk{n}'), fstype) for n in range(1, len(kinds) + 1)]
	branches = fake_pool.add(at, [os.path.join(disk, folder) for disk in disks], fstype=None)
	for branch, kind in zip(branches, kinds):
		if kind is not None:
			fake_pool.mark(branch, kind)
	return os.path.realpath(at), disks, branches


def not_mounted(pool, *branches):
	'''pool_state()'s text for branches of pool that are not mounted.'''
	if len(branches) == 1:
		return f'disk {branches[0]} of pool {pool} is not mounted'
	return f'disks {", ".join(branches)} of pool {pool} are not mounted'


@pytest.mark.parametrize('marker', ['file', 'attribute_with_a_value', 'attribute_empty'])
def test_a_marked_folder_branch_counts_as_its_disk(tmp_path, fake_pool, marker):
	# FAILS: 0.56.1 waits for good: disks <folder 1>, <folder 2> of pool <pool> are not mounted, each id None. A pool over the folder media of
	# each of two mounted disks, each folder carrying the marker (the file, or the attribute with a value or none, as mergerfs's docs set it
	# with none): the pool is whole, each branch's mount id the unique id of its disk's mount, which holds the folder
	pool, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), (marker, marker))
	ids = tuple((branch, fake_pool.unique_id(disk)) for branch, disk in zip(branches, disks))
	assert rv.pool_state(pool) == rv.PoolState(pool, ids, None, fake_pool.unique_id(pool), True, (), ())


def test_an_unmarked_folder_branch_still_waits(tmp_path, fake_pool):
	# pin: 0.56.1's line, on 0.56.1 and here: a folder of a mounted disk, off the root filesystem, with no marker is no disk of the pool, as it may
	# be the bare mount point a disk mounted there left (on another disk's filesystem: the corner an /etc/fstab rule would lose)
	pool, _, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), (None, None))
	assert rv.pool_problem(pool) == not_mounted(pool, *branches)


@pytest.mark.parametrize('where', ['the_root_filesystem', 'a_bind_of_a_root_filesystem_folder'])
def test_a_marked_folder_of_the_root_filesystem_waits(tmp_path, fake_pool, where):
	# pin: 0.56.1 waits too, as it does for any folder. [the_root_filesystem] the folders are on the table's root row; [a_bind_of_a_root_
	# filesystem_folder] each is a folder below a bind mount of a root-filesystem folder (add_mount(..., device=ROOT_DEVICE): the root's
	# major:minor): both marked by the file and the attribute, both still not mounted, as a bare mount point is most often such a folder
	if where == 'the_root_filesystem':
		folders = [str(tmp_path / 'bare1' / 'media'), str(tmp_path / 'bare2' / 'media')]
	else:
		folders = [os.path.join(fake_pool.add_mount(str(tmp_path / f'bind{n}'), device=fake_pool.ROOT_DEVICE), 'media') for n in (1, 2)]
	pool = os.path.realpath(str(tmp_path / 'pool'))
	branches = fake_pool.add(pool, folders, fstype=None)
	fake_pool.mark(branches[0], 'file')
	fake_pool.mark(branches[1], 'attribute_with_a_value')
	assert rv.pool_problem(pool) == not_mounted(pool, *branches)


def test_a_marked_folder_whose_disk_goes_and_comes_back_waits_then_goes_on(tmp_path, fake_pool):
	# FAILS: 0.56.1 waits for good (the guard's first look already says disks <folder 1>, <folder 2> ... are not mounted). Two marked folders
	# (the file, the attribute): whole; the first disk out (its line gone: its folder is then held by the table's root row, the bare mount
	# point's, which no marker makes a disk) waits for it, by its folder's name; mounted again, whole; a step begun before the drop fails
	# once, its guard saying the disk was mounted again, and the next step's guard is whole
	pool, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), ('file', 'attribute_empty'))
	guard = rv.PoolGuard([pool])
	assert guard.problem() is None
	fake_pool.drop(disks[0])
	assert rv.pool_problem(pool) == not_mounted(pool, branches[0])
	fake_pool.mount(disks[0])
	assert rv.pool_problem(pool) is None
	assert guard.problem() == f'disk {branches[0]} of pool {pool} was mounted again during this step'
	with pytest.raises(rv.PoolNotReady):
		guard.require()
	assert rv.PoolGuard([pool]).problem() is None


def test_a_failed_f2fs_disk_under_a_marked_folder_is_named(tmp_path, fake_pool):
	# FAILS: 0.56.1 never reaches the f2fs check of a folder branch, which has no mount id there: disks <folder 1>, <folder 2> ... are not
	# mounted. Two f2fs disks (add_mount(..., 'f2fs')), the pool over a marked folder of each: the first disk's checkpoint failed (fail_disk(),
	# as set_f2fs_flags() sets CP_ERROR_FLAG) is named by its folder, the branch the pool lists, its id None; recovered, the pool is whole
	pool, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), ('file', 'attribute_with_a_value'), fstype='f2fs')
	fake_pool.fail_disk(disks[0])
	state = rv.pool_state(pool)
	assert state.problem == f'disk {branches[0]} of pool {pool} has failed: its f2fs checkpoint reports an error'
	assert state.ids == ((branches[0], None), (branches[1], fake_pool.unique_id(disks[1])))
	fake_pool.recover(disks[0])
	assert rv.pool_problem(pool) is None


def test_a_marked_folder_with_no_unique_mount_ids_takes_mountinfos(tmp_path, fake_pool, monkeypatch):
	# FAILS: 0.56.1 waits for good: with no statx answer it reads mountinfo's id of a mount at the branch alone, and none is at a folder. With no
	# unique mount ids (a kernel before 6.8: statx_mount() gives None, a stand-in asserted reached), the pool of two marked folders is whole,
	# each branch's id mountinfo's id of its disk's mount, the pool's its own row's
	pool, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), ('file', 'attribute_empty'))
	asked = []
	monkeypatch.setattr(rv, 'statx_mount', lambda path: asked.append(path))
	state = rv.pool_state(pool)
	assert state.problem is None
	assert state.ids == tuple((branch, fake_pool.mountinfo_id(disk)) for branch, disk in zip(branches, disks))
	assert state.pool_id == fake_pool.mountinfo_id(pool)
	assert set(branches) <= set(asked)


def test_a_marker_look_that_fails_is_the_pools_cannot_be_read(tmp_path, fake_pool, monkeypatch):
	# FAILS: 0.56.1 waits for good, never looking for a marker: disks <folder 1>, <folder 2> ... are not mounted. The first folder has no marker
	# file, and its attribute's read fails with EIO (a stand-in of os.getxattr, wrapping the fake pool's, asserted reached): the disk cannot be
	# read, as a failed statx is worded, never "not mounted" (the marker may be there); the second, marked by the file, is whole
	pool, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), (None, 'file'))
	real_getxattr, reached = os.getxattr, []
	def getxattr(path, name, *args, **kwargs):
		if os.fsdecode(name) == 'user.mergerfs.branch' and os.path.realpath(os.fsdecode(path)) == branches[0]:
			reached.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_getxattr(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'getxattr', getxattr)
	state = rv.pool_state(pool)
	assert state.problem == f'disk {branches[0]} of pool {pool} cannot be read: {os.strerror(errno.EIO)}'
	assert state.ids == ((branches[0], None), (branches[1], fake_pool.unique_id(disks[1])))
	assert reached


def test_a_removed_branch_folder_is_not_mounted(tmp_path, fake_pool):
	# pin: 0.56.1's line, on 0.56.1 and here: a branch folder that is gone (removed with its marker) is not mounted, as statx finds nothing
	# there (ENOENT), whatever held it; the other branch, a disk's mount point, is whole on both
	disk1 = fake_pool.add_mount(str(tmp_path / 'mnt' / 'disk1'))
	disk2 = fake_pool.add_mount(str(tmp_path / 'mnt' / 'disk2'))
	pool = os.path.realpath(str(tmp_path / 'pool'))
	gone, kept = fake_pool.add(pool, [os.path.join(disk1, 'media'), disk2], fstype=None)
	fake_pool.mark(gone, 'file')
	shutil.rmtree(gone)
	assert rv.pool_problem(pool) == not_mounted(pool, gone)
	assert kept == disk2


def test_an_unmarked_folder_of_the_root_filesystem_still_waits(tmp_path, fake_pool):
	# pin: 0.56.1's line, on 0.56.1 and here: a pool of disks mounted at its branches (add()'s), one of them out (drop()): what is left at that
	# branch is the bare mount point, a folder of the root filesystem with no marker, not mounted, as 0.56.1 has it
	pool = os.path.realpath(str(tmp_path / 'pool'))
	a, _ = fake_pool.add(pool, ['a', 'b'])
	assert rv.pool_problem(pool) is None
	fake_pool.drop(a)
	assert rv.pool_problem(pool) == not_mounted(pool, a)


def test_a_whole_backup_onto_a_pool_of_marked_folders(job, fake_pool, root_records, monkeypatch):
	# FAILS: on 0.56.1 the backup waits for good: PoolNotReady, disks <folder 1>, <folder 2> ... are not mounted. A job vault on a pool of two
	# marked folders (the file, the attribute), each holding the job's folder: V0 backed up whole, its folder flush reaching the job's folder
	# on each branch (fsync_vault_folder(), every listed branch with a mount id), the version holding the tree
	from tests.test_vault_units import recording_folder_fsyncs
	pool, _, branches = marked_pool(fake_pool, job.vault, ('file', 'attribute_with_a_value'))
	on = [os.path.join(branch, job.job_name) for branch in branches]
	for folder in on:
		os.makedirs(folder)
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	folders = recording_folder_fsyncs(monkeypatch)
	assert backup(job)
	[v0] = committed_versions(job)
	assert sorted(os.listdir(v0)) == ['a.txt', 'd'] and os.listdir(os.path.join(v0, 'd')) == ['b.txt']
	assert set(on) <= set(folders), folders


@pytest.mark.parametrize('record', ['the_daemons_file', 'no_file'])
def test_history_and_restore_of_a_pool_of_marked_folders_warn_no_more(job, tmp_path, capsys, fake_pool, root_records, monkeypatch, record):
	# FAILS: on 0.56.1 the first backup waits for good (PoolNotReady: disks <folder 1>, <folder 2> ... are not mounted), and history and restore
	# on such a vault warn of them and exit 1. A job vault on a pool of two marked folders: V0 and V1 (keep modified) backed up; then history of
	# keep and a restore of it from V0 into a new folder, as commands run them (POOL_BRANCHES None), with the daemon's pool-disks.json listing
	# both folders, or with no such file (a daemon not started this boot: the command decides as the daemon does, from the table, statx and the
	# marker): no warning, exit 0, both
	write_rule(job)
	pool, _, branches = marked_pool(fake_pool, job.vault, ('file', 'attribute_empty'))
	seed_monitor(job, {'keep': 'k0'})
	assert backup(job)
	with open(os.path.join(job.monitor, 'keep'), 'w', encoding='utf-8') as f:
		f.write('k1')
	assert backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]))
	if record == 'the_daemons_file':
		the_daemons_file(job, monkeypatch, branches)
	else:
		monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
		assert not os.path.lexists(os.path.join(rv.state_dir_path(), rv.POOL_DISKS_FILE_NAME))
	code, rows, err = command(capsys, 'history', os.path.join(job.monitor, 'keep'), '--rule', job.rule_path)
	assert (code, err) == (0, '') and 'V1' in rows and 'modified' in rows, (code, rows, err)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'keep'), out, '--version', '0')
	assert (code, err) == (0, ''), stdout
	with open(os.path.join(out, 'keep'), encoding='utf-8') as f:
		assert f.read() == 'k0'


def test_a_whole_job_restore_says_when_a_disk_of_its_pool_is_not_read(job, tmp_path, capsys, fake_pool, root_records, monkeypatch):
	# FAILS: on 0.56.1 the backup waits for good (PoolNotReady: disks <folder 1>, <folder 2> ... are not mounted); and its whole-job restore,
	# reading the record only on a branch with a mount id, gives the top folder the version folder's own with no line, exit 1. A job vault on a
	# pool of two marked folders, the monitored root 0750 with times of its own; V0 backed up, its record of the root put on the first disk's
	# place of V0 (FakePool has no union: the version is in the pool's view alone, and a real pool holds the record on one disk, which a
	# whole-job restore reads, version_root_record()). Restored whole into a new folder: exit 0, no warning, the top folder as recorded. The
	# first disk out, the same restore into another folder holds it, the vault may be incomplete (exit 1); then --accept keeps it as it is:
	# exit 1, the top folder the version folder's own, and one line saying a disk of the pool is not read (version_root_record(): no place
	# gave a record, none failed, and a listed disk was passed over)
	write_rule(job)
	pool, disks, branches = marked_pool(fake_pool, job.vault, ('file', 'attribute_with_a_value'))
	seed_monitor(job, {'proj/a.txt': 'a'})
	os.chmod(job.monitor, 0o750)
	os.utime(job.monitor, ns=(5 * 10 ** 9, 6 * 10 ** 9))
	assert backup(job)
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	version = rv.list_versions(job.job_vault)[0]
	record = os.getxattr(version.path, rv.ROOT_META_XATTR, follow_symlinks=False)
	recorded = rv.decode_root_meta(record)
	part = os.path.join(branches[0], os.path.relpath(os.path.realpath(version.path), pool))
	os.makedirs(part)
	os.setxattr(part, rv.ROOT_META_XATTR, record)
	st = os.lstat(version.path)
	own = (stat.S_IMODE(st.st_mode), st.st_mtime_ns)
	assert (recorded.mode, recorded.mtime_ns) == (0o750, 6 * 10 ** 9) != own
	def given(top):
		st = os.lstat(top)
		return stat.S_IMODE(st.st_mode), st.st_mtime_ns
	first = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, first, '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert given(os.path.join(first, 'monitor')) == (0o750, 6 * 10 ** 9)
	fake_pool.drop(disks[0])
	line = "WARNING .: a disk of its pool is not read, and the record of the monitored root may be on it; it gets the version folder's own owner and times, and is closed to other users (mode 0700), which chown and chmod change"
	second = str(tmp_path / 'second')
	os.mkdir(second)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, second, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and not_mounted(pool, branches[0]) in err and line not in err.splitlines(), (stdout, err)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, second, '--version', '0', '--accept')
	assert code == rv.EXIT_COMMAND_FAILED and err.splitlines().count(line) == 1, (stdout, err)
	assert given(os.path.join(second, 'monitor')) == (0o700, own[1])


def test_an_inner_pool_of_marked_folders_is_judged_alike(job, fake_pool, root_records):
	# FAILS: on 0.56.1 an inner pool (spec §13 of round 0.56, Q72 (a): a pool mounted inside the monitored tree joins the batch's waits and
	# guard) of folders holds the batch for good: disks <folder 1>, <folder 2> of pool <inner> are not mounted. Here a pool of two marked folders
	# mounted at <monitored>/inner: the batch's inner pools name it, its wait's look (vault_disk_problem()) and the batch's guard find nothing
	# wrong, and a whole backup through that guard commits V0 holding what the pool shows; the second disk out, the guard says so
	inner = os.path.join(job.monitor, 'inner')
	seed_monitor(job, {'top.txt': 'top'})
	pool, disks, branches = marked_pool(fake_pool, inner, ('file', 'attribute_with_a_value'))
	with open(os.path.join(inner, 'a.txt'), 'w', encoding='utf-8') as f:
		f.write('a')
	assert rv.batch_inner_pools(rv.read_mount_table(), job.monitor) == [pool]
	assert rv.vault_disk_problem(pool) is None
	guard = rv.PoolGuard([job.job_vault, job.monitor, pool], vault=job.job_vault)
	assert guard.problem() is None
	assert backup(job, pool_guard=guard)
	[v0] = committed_versions(job)
	assert sorted(os.listdir(os.path.join(v0, 'inner'))) == ['a.txt']
	fake_pool.drop(disks[1])
	assert guard.problem() == not_mounted(pool, branches[1])


def test_a_marked_folder_out_of_the_list_is_still_flushed(job, fake_pool, monkeypatch):
	# FAILS: 0.56.1 waits for good before any flush: disks <folders a, b, c> ... are not mounted (the pool's first look). A job vault on a pool of
	# three marked folders a, b and c, each holding the job's folder; b taken out of the list (FakePool.leave(): its disk still mounted, its
	# folder still marked), the daemon's record knowing it: the folder flush (fsync_vault_folder()) syncs a's and c's job folders, then b's, as
	# a disk out of the list still mounted at its branch (its look by branch_mount(), as the pool's), then fails with the pool's text for b
	from tests.test_vault_units import recording_folder_fsyncs
	pool, _, (a, b, c) = marked_pool(fake_pool, job.vault, ('file', 'attribute_with_a_value', 'attribute_empty'))
	on = {branch: os.path.join(branch, job.job_name) for branch in (a, b, c)}
	for folder in on.values():
		os.makedirs(folder)
	os.makedirs(job.job_vault)
	assert rv.pool_problem(job.job_vault) is None
	fake_pool.leave(job.vault, b)
	folders = recording_folder_fsyncs(monkeypatch)
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.fsync_vault_folder(job.job_vault)
	assert failure.value.reason == record_text(job.vault, b)
	assert folders == [on[a], on[c], on[b]]


# ---- round 0.56.2, spec section 9, Task 15's fix round 1: a read-only disk under a marked folder is named by its folder in the wait's reason,
# its remount by its mount point (a folder is no mount root: mount -o remount,rw <folder> answers EINVAL), and the stand-in pool answers a
# folder as statx does

@pytest.mark.parametrize('how', ['mount', 'mode'])
def test_a_read_only_disk_under_a_marked_folder_is_remounted_at_its_mount_point(tmp_path, fake_pool, how):
	# FAILS: 6c49e2c's reason names the folder in the remount too (mount -o remount,rw <a>/media, which the kernel refuses with EINVAL: not a
	# mount root) where its disk's mount point is what a remount takes, and its mode clause says "its mode" of the folder; 0.56.1 waits at the
	# pool's not mounted text. A pool over the marked folder media of two disks, the job's folder on both: disk a read-only, by its mount
	# (ST_RDONLY of its mount point, which holds the folder) or by the folder's mode RO in the pool's list. Both give the reason that names the
	# folder and its way out: the remount of a's mount point, or the folder's mode set back to RW. The restore in place prints the same reason in
	# its frame (refuse_pool_split()). A mount-root branch's reason is unchanged (the pins of tests/test_pool_pause.py,
	# _read_only_reason(), and of tests/test_restore_pool.py, read_only_refusal())
	from tests.test_restore_pool import refusal
	pool, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), ('file', 'attribute_empty'))
	path = os.path.join(pool, 'job')
	for branch in branches:
		os.makedirs(os.path.join(branch, 'job'))
	if how == 'mount':
		fake_pool.set_read_only(disks[0])
	else:
		fake_pool.set_mode(pool, branches[0], 'RO')
	state = rv.pool_state(path, vault=True)
	way_out = (f'mount -o remount,rw {disks[0]}, or the mode of {branches[0]} set back to RW in user.mergerfs.branches; an NTFS disk that '
		f"Windows left hibernated is mounted read-only: end the hibernation, or take {branches[0]} out of the pool's list and mount the pool again")
	reason = f'disk {branches[0]} of pool {pool} is read-only and holds part of {path}: waiting for it to be writable ({way_out})'
	assert state.problem == reason and state.read_only == (branches[0],)
	os.mkdir(path)
	with pytest.raises(rv.CommandError) as refused:
		rv.refuse_pool_split(path)
	assert refused.value.message + '\n' == refusal(path, pool, reason)
	# the stand-ins were reached: the branch's statvfs, or the branch list's modes
	assert branches[0] in fake_pool.statvfs_reads if how == 'mount' else fake_pool.mode_reads


def test_the_stand_in_pool_gives_a_folder_the_unique_id_of_the_mount_holding_it(tmp_path, fake_pool):
	# FAILS: 6c49e2c's FakePool.unique_id() answers the root filesystem's id (ROOT_UNIQUE_ID) for any path that is no mount point, where
	# statx_mount() answers a folder with the id of the mount holding it. A marked folder of each of two disks: unique_id() gives it its disk's
	# id, as statx_mount() does
	_, disks, branches = marked_pool(fake_pool, str(tmp_path / 'pool'), ('file', 'attribute_empty'))
	assert fake_pool.unique_id(disks[0]) != fake_pool.unique_id(disks[1])
	for branch, disk in zip(branches, disks):
		assert fake_pool.unique_id(branch) == fake_pool.unique_id(disk) == fake_pool.statx_mount(branch)[0] != fake_pool.ROOT_UNIQUE_ID


@pytest.mark.parametrize('device', [None, '259:7'], ids=['its_own_device', 'a_given_device'])
def test_the_stand_in_pool_finds_an_f2fs_disks_sysfs_link_by_the_device_its_table_shows(tmp_path, fake_pool, device):
	# FAILS: [a_given_device] at the first look: 6c49e2c's line() shows the device add_mount() was given (and keeps it at every mount()), but
	# its f2fs_source() keys the sysfs block link by 0:<id>, so disk_failed() finds no link and raises ENODEV; [its_own_device] after mount(),
	# which gave the disk's new line a new 0:<id>, the link keyed by the first, where the kernel keeps a disk's major:minor across a remount.
	# An f2fs disk, whole, then failed (fail_disk()), then mounted again: the checkpoint is read at every look, and the table shows the same
	# major:minor throughout, the one given where one was (so a stand-in that ignored it fails here)
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'disk'), 'f2fs', device=device)
	shown = lambda: [fields[1] for point, fields in rv.read_mount_table() if point == disk]
	first = shown()
	assert len(first) == 1 and (device is None or first == [device.encode()]), first
	assert rv.disk_failed(rv.read_mount_table(), disk) is False
	fake_pool.fail_disk(disk)
	assert rv.disk_failed(rv.read_mount_table(), disk) is True
	fake_pool.mount(disk)
	assert rv.disk_failed(rv.read_mount_table(), disk) is True
	assert shown() == first
