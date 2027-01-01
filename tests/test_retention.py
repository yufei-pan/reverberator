import os
import types
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import SeenControl, run_backup, seed_monitor, committed_versions
from tests.test_jobs import _run_backuper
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
	monkeypatch.setattr(rv, 'prune_tree_version', lambda d, *args, **kwargs: False)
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
	# pins: a size with a unit beside a share, and a bare one
	('1.5T', (1_500_000_000_000, 0)), ('500G,i5%', (500_000_000_000, 10)), ('7', (7, 0)),
]


@pytest.mark.parametrize('cell, limits', CELLS, ids=[repr(cell) for cell, _ in CELLS])
def test_a_size_limit_cell_is_read_whole_or_limits_nothing(cell, limits):
	assert rv.get_backup_limits_from_str(cell, 1000, 200) == (limits or (0, 0))
	assert (rv.read_size_limits(cell) is None) == (limits is None)


def test_a_keep_n_below_0_is_no_limit():
	# FAILS on 0.56.4, which kept one version for it
	rule = rv.ReverbRule('j', '/m', '/v', *[''] * 5, '-1', *[''] * 3)
	assert rv.rule_keep_n(rule) == 0


def _warnings(monkeypatch) -> list:
	'''The message of each WARNING line of the backuper from now on.'''
	seen, real = [], rv.backuperTeeLogToTl
	def tee(path, message, **kwargs):
		if kwargs.get('warning'):
			seen.append(message)
		return real(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', tee)
	return seen


HALF_MIB = 1 << 19


@pytest.mark.parametrize('limit,taken', [
	('600Ki', '1.00 MiB (limit 600.00 KiB)'),
	('i2', '6 inodes (limit 2)'),
	('600Ki,i2', '1.00 MiB (limit 600.00 KiB), 6 inodes (limit 2)'),
], ids=['size', 'inodes', 'both'])
def test_a_job_that_outgrew_its_limit_warns_once_a_backup(job, monkeypatch, limit, taken):
	# FAILS: no warning: a job whose newest version and new backup pass the limit alone loses every older version at each backup with lines
	# at the default level alone. V0 to V2, three files and the newest's half MiB written anew by each batch: at each backup every version but
	# the newest two goes, and one WARNING names these, what they take, the limit, and what helps
	seed_monitor(job, {'a.txt': '0' * HALF_MIB, 'b.txt': 'b', 'c.txt': 'c'})
	run_backup(job)
	for n in (1, 2):
		run_backup(job, _modify(job, str(n) * HALF_MIB))
	said = _warnings(monkeypatch)
	for n in (3, 4):
		run_backup(job, _modify(job, str(n) * HALF_MIB), backup_size_limit=limit)
		left = [os.path.basename(path) for path in committed_versions(job)]
		assert [name.partition('--')[0] for name in left] == [f'V{n - 1}', f'V{n}']
		assert said == [f'No older version is left within the Backup Size Limit: {" and ".join(left)} alone take {taken}. '
			'To keep older versions, raise the limit or leave folders out (Skip List File)'], n
		said.clear()


@pytest.mark.parametrize('case', ['one_old_version_goes_for_size', 'keep_n', 'postponed', 'one_version_within_its_limit'])
def test_a_job_that_keeps_older_versions_within_its_limit_warns_of_nothing(job, monkeypatch, case):
	# pin: an ordinary prune, of the oldest of three versions, for size or by Keep N; and a prune put off while history or a restore reads the
	# vault, which leaves every version over the limit: older versions are there, so nothing is said of them; and a second backup within the limit,
	# where one version is left only because no other was made
	seed_monitor(job, {'a.txt': '0' * HALF_MIB, 'b.txt': 'b'})
	run_backup(job)
	for n in () if case == 'one_version_within_its_limit' else (1, 2):
		run_backup(job, _modify(job, str(n) * HALF_MIB))
	options, left = {'one_old_version_goes_for_size': (dict(backup_size_limit='1700Ki'), 3), 'keep_n': (dict(keep_n_versions=3), 3),
		'postponed': (dict(backup_size_limit='1'), 4), 'one_version_within_its_limit': (dict(backup_size_limit='1700Ki'), 2)}[case]
	if case == 'postponed':
		monkeypatch.setattr(rv, 'prune_oldest', lambda *args, **kwargs: False)
	said = _warnings(monkeypatch)
	run_backup(job, _modify(job, '3' * HALF_MIB), **options)
	assert len(committed_versions(job)) == left and said == []


def _disk_of_its_own(job, tmp_path, monkeypatch, own, beside):
	'''The job's own folder a link to a folder on a disk of own bytes, every other path on one of beside bytes.'''
	disk = tmp_path / 'disk' / 'job'
	disk.mkdir(parents=True)
	os.symlink(disk, job.job_vault)
	real = os.statvfs
	def statvfs(path):
		st = real(path)
		size = own if os.path.realpath(path).startswith(str(disk)) else beside
		return types.SimpleNamespace(**{name: getattr(st, name) for name in dir(st) if name.startswith('f_')} | {'f_blocks': size // st.f_frsize})
	monkeypatch.setattr(os, 'statvfs', statvfs)


@pytest.mark.parametrize('own, beside, left', [(1 << 40, 1 << 20, 4), (1 << 20, 1 << 40, 2)], ids=['a_large_disk_of_its_own', 'a_small_disk_of_its_own'])
def test_a_percentage_is_of_the_disk_that_holds_the_jobs_own_folder(job, tmp_path, monkeypatch, own, beside, left):
	# FAILS on 0.56.6, which took it of the disk that holds the Vault Path: with the job's folder on a large disk of its own every older version went (2 left), and on a small one nothing did (4)
	seed_monitor(job, {'a.txt': '0' * HALF_MIB})
	_disk_of_its_own(job, tmp_path, monkeypatch, own, beside)
	for n in range(4):
		run_backup(job, _modify(job, str(n) * HALF_MIB) if n else None, backup_size_limit='5%')
	assert len(committed_versions(job)) == left


@pytest.mark.parametrize('own, beside, warns', [(4 << 20, 1 << 40, True), (1 << 40, 4 << 20, False)], ids=['a_small_disk_of_its_own', 'a_large_disk_of_its_own'])
def test_a_starts_warning_takes_a_percentage_of_the_disk_that_holds_the_jobs_own_folder(job, tmp_path, monkeypatch, own, beside, warns):
	seed_monitor(job, {'a.txt': '0' * HALF_MIB})
	_disk_of_its_own(job, tmp_path, monkeypatch, own, beside)
	run_backup(job)
	for n in range(1, 4):
		run_backup(job, _modify(job, str(n) * HALF_MIB))
	warned = _warnings(monkeypatch)
	control = SeenControl(job.job_name)
	control.vault_looked_at = True
	control.start_attempt()
	thread, _ = _run_backuper(job, control, backup_size_limit='25%')
	assert control.committed.wait(10)
	control.fail('the test is over')
	thread.join(10)
	assert not thread.is_alive() and [line.startswith('The vault holds ') for line in warned] == [True] * warns, warned


@pytest.mark.parametrize('versions, options, said', [
	(4, dict(backup_size_limit='1200Ki'), '2.00 MiB (limit 1.17 MiB)'),
	(4, dict(backup_size_limit='i6'), '8 inodes (limit 6)'),
	(4, dict(keep_n_versions=3), '4 versions (limit 3)'),
	(4, dict(keep_n_versions=1, backup_size_limit='1200Ki'), '2.00 MiB (limit 1.17 MiB), 4 versions (limit 1)'),
	(4, dict(keep_n_versions=4, backup_size_limit='1G,i5000'), None), (2, dict(keep_n_versions=1), None), (1, dict(backup_size_limit='1'), None),
], ids=['size', 'inodes', 'keep_n', 'both', 'within', 'keep_n_1_keeps_two', 'the_only_version'])
def test_a_start_over_a_limit_says_that_the_next_backup_removes_the_oldest(job, monkeypatch, versions, options, said):
	# FAILS on 0.56.6: nothing is said until they are gone, and then in the log file alone
	seed_monitor(job, {'a.txt': '0' * HALF_MIB, 'b.txt': 'b'})
	run_backup(job)
	for n in range(1, versions):
		run_backup(job, _modify(job, str(n) * HALF_MIB))
	warned = _warnings(monkeypatch)
	control = SeenControl(job.job_name)
	# the vault of a test can be entered by others; and once a start, over all its attempts
	control.vault_looked_at = True
	for _ in range(2):
		control.start_attempt()
		thread, _ = _run_backuper(job, control, **options)
		assert control.committed.wait(10)
		control.fail('the test is over')
		thread.join(10)
		assert not thread.is_alive()
	assert warned == ([] if said is None else [f'The vault holds {said}: the next backup counts it again and, if it is still over, removes the oldest versions until they fit. To keep them, raise the limit in the row of {job.job_name} and restart reverberator before it'])
	assert len(committed_versions(job)) == versions
	if said is not None:
		# and the oldest does go
		run_backup(job, _modify(job, 'last' * (HALF_MIB // 4)), **options)
		assert not os.path.basename(committed_versions(job)[0]).startswith('V0--')
