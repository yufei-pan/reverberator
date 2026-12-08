'''
Round 9, Task 3: a disk of the vault pool or the monitored pool that drops (or drops and is mounted again) while a step
runs fails that step before it deletes or commits anything, and a batch's copies stop within POOL_CHECK_SECONDS (0
here), so nothing more is written into the version. The folders are real, so "nothing lands on the root disk" is shown
by nothing being copied, linked or committed after the drop.
'''
import os
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import (committed_versions, event_entry, latest_version, seed_monitor, wait_for_committed_count,
	wait_until, write_committed_version, write_incomplete_version)
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit

OPTIONS = dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')


def backup(job, entries=None, **options):
	'''do_backup() of entries (a whole comparison, or a complete V0, without), its manifest closed: whether it committed.'''
	_, manifest, committed = rv.do_backup(OrderedDict() if entries is None else entries, job_name=job.job_name,
		monitor_path=job.monitor, vault_path=job.vault, **{**OPTIONS, **options})
	manifest.close()
	return committed


def counting_copies(monkeypatch, fake_pool, disk, at=3):
	'''rv.cp_af_copy_path counted, with disk dropped once the at-th copy is queued: the calls, and how many came before the drop.'''
	real = rv.cp_af_copy_path
	calls = []
	dropped = []
	def copying(*args, **kwargs):
		calls.append(args[0] if args else kwargs.get('source_path'))
		result = real(*args, **kwargs)
		if len(calls) == at and not dropped:
			fake_pool.drop(disk)
			dropped.append(len(calls))
		return result
	monkeypatch.setattr(rv, 'cp_af_copy_path', copying)
	return calls, dropped


def version_folder(job, number):
	found = [name for name in os.listdir(job.job_vault) if name.startswith(f'V{number}--') and rv.CONTENT_FILE_EXTENSION_NAME not in name]
	assert len(found) == 1, found
	return os.path.join(job.job_vault, found[0])


def partials(folder):
	return [os.path.join(top, name) for top, _, names in os.walk(folder) for name in names if rv.PARTIAL_COPY_NAME.fullmatch(name)]


def files(count):
	return {f'f{i:02}.txt': f'file {i}' for i in range(count)}


def test_the_scan_removes_nothing_when_a_disk_drops_during_it(job, fake_pool, monkeypatch, capsys):
	# V1 is the oldest committed version, so a list named for a V0 is a stale one the scan would delete
	write_committed_version(job, 1, {'a.txt': 'a'})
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


def test_a_disk_mounted_again_during_a_prune_walk_keeps_the_oldest_version(job, fake_pool, monkeypatch, capsys, v054):
	v0, _ = two_versions_054(job, v054)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	real = rv.vault_chain_hop
	hops = []
	def hop(*args, **kwargs):
		if not hops:
			fake_pool.drop(a)
			fake_pool.mount(a)
		hops.append(args[1])
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'vault_chain_hop', hop)
	with pytest.raises(rv.PoolNotReady):
		rv.decrement_stepper(info, 'job', job.monitor)
	assert hops
	# its change list renamed for the copies the walk hard linked into V1, as an aborted removal leaves it
	assert os.path.isdir(v0) and [name for name in os.listdir(job.job_vault)
		if name.startswith(os.path.basename(v0) + '--') and name.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]
	assert open(os.path.join(v0, 'a.txt')).read() == 'a'
	assert list(info) == [0, 1]
	out = capsys.readouterr()
	assert (f'reverberator job job FAILED: cannot remove {v0}, as disk {a} of pool {job.vault} was mounted again during '
		'this step') in out.out + out.err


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
	assert partials(version_folder(job, 1)) == []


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
	assert partials(version_folder(job, 1)) == []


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
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, to_process, lock, job.monitor, job.vault, 'N/A', flag),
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


def two_versions_054(job, v054):
	'''The vault two_versions() leaves as 0.54 had it, for the prune of a 0.54 vault: V1's a.txt and D/x.txt link into V0. Their folders.'''
	def create(monitor):
		seed_monitor(job, {'b.txt': 'b'})
		return [(False, 'create', 'b.txt', None)]
	v054.build(job, [lambda monitor: seed_monitor(job, {'a.txt': 'a', 'D/x.txt': 'x'}), create])
	v0, v1 = version_folder(job, 0), version_folder(job, 1)
	assert os.path.islink(os.path.join(v1, 'a.txt'))
	return v0, v1


def lists_of(job, folder):
	name = os.path.basename(folder)
	return [entry for entry in os.listdir(job.job_vault) if entry.startswith(name + '--') and entry.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]


def prune_finishes(job, v0, v1):
	'''A prune with every disk there removes V0 whole, its copies now V1's.'''
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1]
	rv.decrement_stepper(rv.get_vault_info(job.job_vault).vault_info_dict, 'job', job.monitor)
	assert not os.path.lexists(v0) and lists_of(job, v0) == []
	assert open(os.path.join(v1, 'a.txt')).read() == 'a' and not os.path.islink(os.path.join(v1, 'a.txt'))
	assert open(os.path.join(v1, 'D/x.txt')).read() == 'x'


def test_a_prune_never_finishes_an_oldest_version_a_missing_disk_hides(job, fake_pool, tmp_path, v054):
	# V0's folder lived on disk a alone: with it out, V0 reads as a removal cut short, though V1's links were never
	# materialised
	v0, v1 = two_versions_054(job, v054)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	fake_pool.drop(a)
	hidden = str(tmp_path / 'hidden_v0')
	os.rename(v0, hidden)
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.decrement_stepper(info, 'job', job.monitor)
	assert failure.value.reason == f'disk {a} of pool {job.vault} is not mounted'
	assert lists_of(job, v0) and list(info) == [0, 1]
	os.rename(hidden, v0)
	fake_pool.mount(a)
	prune_finishes(job, v0, v1)


def test_a_disk_dropping_during_the_removal_keeps_the_oldest_versions_lists(job, fake_pool, tmp_path, monkeypatch, v054):
	# the part of V0 on disk a goes out of sight while rm -rf runs, and is back with the disk
	v0, v1 = two_versions_054(job, v054)
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	real = rv.multiCMD.run_command
	hidden = str(tmp_path / 'hidden_part')
	def running(command, *args, **kwargs):
		if command[:2] == ['rm', '-rf']:
			fake_pool.drop(a)
			os.makedirs(hidden)
			os.rename(os.path.join(v0, 'D'), os.path.join(hidden, 'D'))
		return real(command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD, 'run_command', running)
	with pytest.raises(rv.PoolNotReady):
		rv.decrement_stepper(info, 'job', job.monitor)
	monkeypatch.setattr(rv.multiCMD, 'run_command', real)
	assert lists_of(job, v0) and list(info) == [0, 1]
	os.makedirs(v0)
	os.rename(os.path.join(hidden, 'D'), os.path.join(v0, 'D'))
	fake_pool.mount(a)
	prune_finishes(job, v0, v1)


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
	monkeypatch.setattr(rv, 'BACKUP_SEMAPHORE', threading.Semaphore(1))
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
	# fails on 6cab34b (no POOL_BRANCHES): a command's process (history, restore) has no record, POOL_BRANCHES None, as only run_daemon()
	# sets it: its looks at a pool neither feed nor ask one, so a disk taken out of the list between two looks is no problem there, and a
	# step's guard keeps 0.55.6's comparison of the pool's list with its start's, the "during this step" text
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
