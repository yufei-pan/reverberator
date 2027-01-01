'''
What a stop of the daemon leaves, by when it comes: before the tree is handed over the vault as it was, after it a cut backup that the next start finishes (round 0.56.7).
'''
import errno
import os
import re
import threading
import time
import types
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import flag_up, backups_of, met_a_full_disk, committed_versions, event_entry, run_backup, seed_monitor, wait_until
from tests.test_jobs import IdleFlag
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def stopped_backup(job, entries, **options):
	'''A backup that a stop comes to: whether it committed. The daemon that starts next runs again from here.'''
	_, manifest, committed = rv.do_backup(OrderedDict(entries), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **{**dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0'), **options})
	manifest.close()
	assert not rv.GREEN_LIGHT.is_set()
	rv.GREEN_LIGHT.set()
	return committed


def folders(job):
	return sorted(name for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name))


def views(job):
	return [read_view(job.job_vault, os.path.basename(version)) for version in committed_versions(job)]


@pytest.mark.parametrize('when', ['before_the_copy', 'the_copy_is_ended', 'the_copy_ends_well'])
def test_a_stop_begins_no_copy_in_place_of_a_hard_link_and_one_that_it_ended_is_no_failure(monkeypatch, when):
	# FAILS on a draft of round 0.56.12: the roll-forward went on copying each entry after a stop, and a cp that the stop ended was a failure of the job
	def refuse(*args, **kwargs):
		raise OSError(errno.EPERM, os.strerror(errno.EPERM))
	ran = []
	def run_command(command, **kwargs):
		ran.append(command)
		rv.GREEN_LIGHT.clear()
		return types.SimpleNamespace(returncode=-15 if when == 'the_copy_is_ended' else 0, stderr=[])
	monkeypatch.setattr(rv.os, 'link', refuse)
	monkeypatch.setattr(rv.multiCMD, 'run_command', run_command)
	if when == 'before_the_copy':
		rv.GREEN_LIGHT.clear()
	if when == 'the_copy_ends_well':
		assert rv.link_or_copy('/a', '/b') is False
	else:
		with pytest.raises(rv.StepStopped):
			rv.link_or_copy('/a', '/b')
	assert len(ran) == (0 if when == 'before_the_copy' else 1)


@pytest.mark.parametrize('options', [dict(keep_n_versions=1), dict(backup_size_limit='1'), dict(backup_size_limit='i1')], ids=['keep_n', 'size', 'inodes'])
def test_a_stop_before_the_prunes_costs_no_version(job, monkeypatch, options):
	# FAILS on 0.56.6: the older versions went, and the tree was handed over, for a backup that was not made
	seed_monitor(job, {'a.txt': '0'})
	run_backup(job)
	for n in (1, 2):
		seed_monitor(job, {'a.txt': str(n) * n})
		run_backup(job)
	before = folders(job), views(job)
	# they come before the batch in a job that has met a full disk
	backups_of(met_a_full_disk(job), monkeypatch)
	seed_monitor(job, {'a.txt': 'last'})
	real = rv.get_path_fs_info
	def stop(path):
		rv.GREEN_LIGHT.clear()
		return real(path)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'get_path_fs_info', stop)
		assert not stopped_backup(job, [event_entry(job, 'a.txt', 'modify')], **options)
	assert (folders(job), views(job)) == before
	run_backup(job, **options)
	assert len(folders(job)) == 2 and views(job)[-1] != before[1][-1]


def stop_at_the_tenth_link(patched):
	'''A stop as the tenth entry of a folder is recorded; the list that gets one for each entry recorded.'''
	real, made = rv.TreeWriter.keep_entry, []
	def keep_entry(self, *args):
		made.append(args[-1])
		if len(made) == 10:
			rv.GREEN_LIGHT.clear()
		return real(self, *args)
	patched.setattr(rv.TreeWriter, 'keep_entry', keep_entry)
	return made


def one_batch_of_a_backuper(job, arm, event):
	'''A backuper that has made its start's comparison takes one batch of the one event, with arm() called right before it comes. The job's control, once the backuper has ended.'''
	queue, lock, flag, control = rv.ChangeEventQueue(job.monitor), threading.Lock(), IdleFlag(), rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, flag_up()), kwargs=dict(job=control, backup_size_limit='0'), daemon=True)
	thread.start()
	wait_until(flag.idle.is_set, message='the backuper never waited for a batch')
	arm()
	with lock:
		queue.append(event)
	flag.set()
	thread.join(30)
	rv.GREEN_LIGHT.set()
	assert not thread.is_alive()
	return control


@pytest.mark.parametrize('renames', ['one_exchange', 'two_renames'])
def test_a_stop_in_the_middle_of_a_folders_record_is_no_failure_of_the_job(job, monkeypatch, capsys, renames):
	# FAILS before: [one_exchange] a clean stop was logged as "Job failed: stopped as d was recorded ..." at error level, by a record made as the tree changed. pin: [two_renames], where the records are a phase's
	if renames == 'two_renames':
		def refused(a, b, flag=None):
			raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
		monkeypatch.setattr(rv, 'rename_exchange', refused)
	seed_monitor(job, {f'd/{n}.txt': str(n) for n in range(20)})
	run_backup(job)
	d, e = os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e')
	made = []
	def arm():
		nonlocal made
		os.rename(d, e)
		made = stop_at_the_tenth_link(monkeypatch)
		capsys.readouterr()
	control = one_batch_of_a_backuper(job, arm, rv.ChangeEvent(time.monotonic(), True, 'move', e, d))
	assert len(made) == 10 and control.failure is None
	assert 'Job failed' not in capsys.readouterr().out


def test_a_failure_that_comes_with_a_stop_is_said_as_any_is(job, monkeypatch, capsys):
	# FAILS before: a disk that failed a sync as the daemon was told to stop was said at the info level alone, and with --no_log nowhere
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	path = os.path.join(job.monitor, 'a.txt')
	def failing(*args):
		rv.GREEN_LIGHT.clear()
		raise rv.JobFailure('/dev/sdz failed a sync')
	def arm():
		with open(path, 'w') as f:
			f.write('changed')
		monkeypatch.setattr(rv, 'flush_copies', failing)
		capsys.readouterr()
	one_batch_of_a_backuper(job, arm, rv.ChangeEvent(time.monotonic(), False, 'modify', path, None))
	assert [line for line in capsys.readouterr().out.splitlines() if line.startswith('[ERROR] ') and 'Job failed: /dev/sdz failed a sync' in line]


@pytest.mark.parametrize('event', ['delete', 'move'])
def test_a_stop_is_heard_while_a_folder_is_recorded_link_by_link(job, monkeypatch, event):
	# FAILS on 0.56.6: all 200 links were made after the stop, so `rm -r` of a large folder on a pool or a share held a stop up past the 90 seconds after which systemd kills
	def refused(a, b, flag=None):
		raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
	monkeypatch.setattr(rv, 'rename_exchange', refused)
	seed_monitor(job, {**{f'd/{n:03}.txt': str(n) for n in range(200)}, 'kept.txt': 'kept'})
	run_backup(job)
	before = views(job)
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e') if event == 'move' else os.path.join(job.root, 'away'))
	with monkeypatch.context() as patched:
		made = stop_at_the_tenth_link(patched)
		with pytest.raises(rv.JobFailure, match='stopped as d was recorded'):
			stopped_backup(job, [event_entry(job, 'd/', 'delete') if event == 'delete' else event_entry(job, 'e/', 'move', 'd/')])
	rv.GREEN_LIGHT.set()
	assert len(made) == 10
	# no version is harmed, and the next start finishes it
	assert views(job) == before
	run_backup(job)
	old, new = views(job)
	assert old == before[0] and set(new) == {'', 'kept.txt', *(() if event == 'delete' else ('e', *(f'e/{n:03}.txt' for n in range(200))))}


def test_a_stop_in_the_middle_of_a_record_made_as_the_tree_changes_ends_the_attempt(job, monkeypatch):
	# FAILS on 0.56.6, where no stop was heard there. A record that no phase made before it: as any other failure of one it must not go on to take the entry away from the tree
	seed_monitor(job, {f'd/{n}.txt': str(n) for n in range(5)})
	v0 = run_backup(job)[0]
	manifest = rv.VaultManifest(job.job_vault)
	new = os.path.join(job.job_vault, 'V1--2030-01-01_00-00-00_-0800')
	writer = rv.hand_over(job.job_vault, v0, new, manifest)
	rv.GREEN_LIGHT.clear()
	# the folder that the line says to keep is the new one, not yet a version
	with pytest.raises(rv.JobFailure, match=re.escape(f'stopped as d was recorded in {os.path.basename(v0)}, for {new}{rv.KEEP_CUT_FOLDER}')):
		writer.record('d', keep=True)
	manifest.close()
	assert os.path.islink(os.path.join(v0, 'd')) and len(os.listdir(os.path.join(new, 'd'))) == 5
