'''
What a stop of the daemon leaves, by when it comes: before the tree is handed over the vault as it was, after it a cut backup that the next start finishes (round 0.56.7).
'''
import errno
import os
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import committed_versions, event_entry, run_backup, seed_monitor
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


def test_a_stop_while_the_attributes_are_read_leaves_the_vault_as_it_is(job, monkeypatch):
	# FAILS on 0.56.6: every file was read to the last, and then the tree handed over: a cut backup, with the line that says not to remove its folder
	seed_monitor(job, {f'{n}.txt': str(n) for n in range(10)})
	run_backup(job)
	before = folders(job), views(job)
	entries = [event_entry(job, f'{n}.txt', 'attrib') for n in range(10)]
	real, asked = rv.record_vouches, []
	def stop_at_the_third(record, path, **kwargs):
		asked.append(path)
		if len(asked) == 3:
			rv.GREEN_LIGHT.clear()
		return real(record, path, **kwargs)
	monkeypatch.setattr(rv, 'entries_all_drop_out', lambda *args, **kwargs: False)
	monkeypatch.setattr(rv, 'record_vouches', stop_at_the_third)
	assert not stopped_backup(job, entries)
	assert len(asked) == 3 and (folders(job), views(job)) == before


@pytest.mark.parametrize('options', [dict(keep_n_versions=1), dict(backup_size_limit='1'), dict(backup_size_limit='i1')], ids=['keep_n', 'size', 'inodes'])
def test_a_stop_before_the_prunes_costs_no_version(job, monkeypatch, options):
	# FAILS on 0.56.6: the older versions went, and the tree was handed over, for a backup that was not made
	seed_monitor(job, {'a.txt': '0'})
	run_backup(job)
	for n in (1, 2):
		seed_monitor(job, {'a.txt': str(n) * n})
		run_backup(job)
	before = folders(job), views(job)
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
	real, made = rv.TreeWriter.keep_entry, []
	def stop_at_the_tenth(self, *args):
		made.append(args[-1])
		if len(made) == 10:
			rv.GREEN_LIGHT.clear()
		return real(self, *args)
	with monkeypatch.context() as patched:
		patched.setattr(rv.TreeWriter, 'keep_entry', stop_at_the_tenth)
		assert not stopped_backup(job, [event_entry(job, 'd/', 'delete') if event == 'delete' else event_entry(job, 'e/', 'move', 'd/')])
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
	with pytest.raises(rv.JobFailure, match='stopped as d was recorded'):
		writer.record('d', keep=True)
	manifest.close()
	assert os.path.islink(os.path.join(v0, 'd')) and len(os.listdir(os.path.join(new, 'd'))) == 5
