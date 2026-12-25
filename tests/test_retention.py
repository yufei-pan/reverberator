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


# a vault filesystem of 1,000 bytes and 200 inodes, and a cell's (bytes, inodes), 0 for no limit
CELLS = [
	# read as 0.56.4 reads them
	('', (0, 0)), ('0', (0, 0)), ('5%', (50, 0)), ('i5%', (0, 10)), ('5%,i5%', (50, 10)), ('2.5%', (25, 0)), ('.5%', (5, 0)), ('0.01%', (1, 0)), ('i0.01%', (0, 1)), ('5%,', (50, 0)),
	('500', (500, 0)), ('1G,500M', (500_000_000, 0)), ('i1000,i500', (0, 500)), ('1.5 GiB', (1_610_612_736, 0)), ('1B,i1', (1, 1)), ('2KB', (2000, 0)), ('0,i5%', (0, 10)), ('i2K,5T', (5 * 10 ** 12, 2000)),
	# FAIL on 0.56.4: a space after the comma lost the second limit; a share of 0 was one byte
	('5%, i5%', (50, 10)), (' 5% , i500 ', (50, 500)), ('0%', (0, 0)), ('.5G', (500_000_000, 0)),
	# FAIL on 0.56.4: what a comma or a space left of the number was a limit of a few bytes. Now the cell is none
	('1,500GB', None), ('1,5T', None), ('2,5%', None), ('1,500', None), ('1,500,000', None), ('5%,500', None), ('i1,500', None), ('100 000 MB', None), ('1.500.000', None),
	# pins but for the last: a part that was passed over takes the others with it now, as the cell says something else than what is left of it
	('5 apples', None), ('-5%', None), ('ten', None), ('5%,10X', None),
	# FAIL on 0.56.4 and, but for i1,000,000 and 5.,5%, on 8e90573: a bare count of up to three digits with a digit right after its comma is a number cut there
	('i1,5%', None), ('i1,500K', None), ('0,5T', None), ('0,5%', None), ('i0,5%', None), ('i1,000,000', None), ('i500,5%', None), ('5.,5%', None), ('0,0', None),
	# pins: a longer count, one after the others, and one with a space after its comma stay two limits
	('i100000,5%', (50, 100000)), ('i1000,5%', (50, 1000)), ('5%,0', (50, 0)), ('i500, 5%', (50, 500)), ('5%,i500', (50, 500)),
	# a number may end in its point, as 0.56.4 took 5.% (on 8e90573 none of these limits); 0.56.4 read 5.G as 5 bytes
	('5.%', (50, 0)), ('i5.%', (0, 10)), ('5.G', (5_000_000_000, 0)),
]


@pytest.mark.parametrize('cell, limits', CELLS, ids=[repr(cell) for cell, _ in CELLS])
def test_a_size_limit_cell_is_read_whole_or_limits_nothing(cell, limits):
	assert rv.get_backup_limits_from_str(cell, 1000, 200) == (limits or (0, 0))
	assert (rv.read_size_limits(cell) is None) == (limits is None)


def test_a_keep_n_below_0_is_no_limit():
	# FAILS on 0.56.4, which kept one version for it
	rule = rv.ReverbRule('j', '/m', '/v', *[''] * 5, '-1', *[''] * 3)
	assert rv.rule_keep_n(rule) == 0
