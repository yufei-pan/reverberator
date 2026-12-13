import os
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import run_backup, seed_monitor, committed_versions
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def _modify(job, text):
	'''The batch of a.txt written with text.'''
	open(os.path.join(job.monitor, 'a.txt'), 'w').write(text)
	return OrderedDict([(os.path.join(job.monitor, 'a.txt'), rv.BackupEntryValues('t', 'modify', None))])


def _two_versions(job):
	'''V0 and V1, a real tree that V0 forwards to, both committed, with b.txt in both and a.txt new in V1.'''
	seed_monitor(job, {'a.txt': 'data', 'b.txt': 'b'})
	run_backup(job)
	return run_backup(job, _modify(job, 'data1'))


def test_keep_n_versions_2_steps_before_v2(job):
	v0, v1 = _two_versions(job)
	entries = _modify(job, 'data2')
	info = rv.get_vault_info(job.job_vault)
	rv.do_backup(
		entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True,
		keep_n_versions=2, backup_size_limit='0',
		vaultInfo=info,
	)[1].close()
	assert not os.path.isdir(v0)
	# nothing of V0 was needed by a later version: V1 reads as it did
	view = read_view(job.job_vault, os.path.basename(v1))
	assert view['a.txt'].kind == 'f' and open(os.path.join(v1, 'a.txt')).read() == 'data1' and view['b.txt'].kind == 'f'
	names = [os.path.basename(p) for p in committed_versions(job)]
	assert [n.partition('--')[0] for n in names] == ['V1', 'V2']


def test_tiny_size_limit_still_creates_version_if_stepper_cannot_free(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	monkeypatch.setattr(rv, 'prune_tree_version', lambda d, *args, **kwargs: (0, 0))
	entries = _modify(job, 'hello2')
	info = rv.get_vault_info(job.job_vault)
	rv.do_backup(
		entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True,
		keep_n_versions=0, backup_size_limit='1',
		vaultInfo=info,
	)[1].close()
	assert len(committed_versions(job)) >= 2


def test_inode_limit_i1_attempts_stepper(job, monkeypatch):
	called = []
	seed_monitor(job, {'a.txt': 'hello'})
	run_backup(job)
	run_backup(job, _modify(job, 'hello1'))
	real = rv.prune_tree_version

	def wrap(d, *args, **kwargs):
		called.append(True)
		return real(d, *args, **kwargs)

	monkeypatch.setattr(rv, 'prune_tree_version', wrap)
	entries = _modify(job, 'hello2')
	rv.do_backup(
		entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True,
		keep_n_versions=0, backup_size_limit='i1',
		vaultInfo=rv.get_vault_info(job.job_vault),
	)[1].close()
	assert called
