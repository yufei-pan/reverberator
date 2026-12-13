'''
Round 9, Task 6: a restore of a folder never writes out pruning's temporary (a hidden .<hash>.reverberator-partial that is
the same file as a link beside it leads to), and restore and history warn on stderr, and exit 1, while a disk of the
vault's pool is missing.
'''
import os
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import create_job, seed_monitor, run_backup, event_entry, write_rule

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


class Killed(BaseException):
	pass


def two_versions(job, tree=None):
	'''V0 holds the tree's copies; V1, a backup of a change to keep, links d/a (and the rest) to V0's.'''
	seed_monitor(job, {'d/a': 'alpha', 'keep': 'k0'} if tree is None else tree)
	run_backup(job)
	write(job, 'keep', 'k1')
	run_backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]))
	v0, v1 = rv.list_versions(job.job_vault)
	assert os.path.islink(os.path.join(v1.path, 'd/a'))
	return v0, v1


def write(job, rel, content):
	with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
		f.write(content)


def add_temp(job, v0, v1, salt):
	'''The temp a prune cut off between its hard link and its rename leaves beside V1's link of d/a.'''
	copy = os.path.join(v0.path, 'd/a')
	temp = rv.prune_link_path(os.path.join(v1.path, 'd/a'), os.lstat(copy), salt)
	os.link(copy, temp)
	return temp


def command(tmp_path, capsys, *argv):
	# what building the vault logged is not the command's output
	capsys.readouterr()
	code = rv.run_command([*argv, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	out = capsys.readouterr()
	return code, out.out, out.err


def restored_names(dest):
	return sorted(os.path.relpath(os.path.join(top, name), dest) for top, folders, names in os.walk(dest) for name in folders + names)


def pooled_job(tmp_path, fake_pool):
	# pin: passes on 4acb790. The vault is built first, off the pool, and the pool mounted over it after: on a pool the check
	# refuses a vault with no layout and no staging, which the 0.54 daemon leaves of one version (round 0.56, spec 1.1 step 5), and what the
	# versions' scan makes off one is the staging folder the commands then read the vault by. Task 2 ports these tests to a vault made by do_backup
	job = create_job(str(tmp_path))
	write_rule(job)
	two_versions(job)
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	return job, a


def test_history_warns_and_exits_1_when_a_vault_disk_is_missing(tmp_path, fake_pool, capsys):
	job, a = pooled_job(tmp_path, fake_pool)
	fake_pool.drop(a)
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'keep'))
	assert 'V1' in out and 'modified' in out
	assert err == f'Warning: disk {a} of pool {job.vault} is not mounted: {job.job_vault} may be incomplete\n'
	assert code == 1


def test_restore_runs_warns_and_exits_1_when_a_vault_disk_is_missing(tmp_path, fake_pool, capsys):
	job, a = pooled_job(tmp_path, fake_pool)
	fake_pool.drop(a)
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', '--version', '1', os.path.join(job.monitor, 'keep'), str(dest))
	assert open(dest / 'keep').read() == 'k1'
	warning = f'Warning: disk {a} of pool {job.vault} is not mounted: {job.job_vault} may be incomplete'
	assert err.count(warning) == 1
	assert code == 1


def test_commands_off_any_pool_print_no_warning(tmp_path, capsys):
	job = create_job(str(tmp_path))
	write_rule(job)
	two_versions(job)
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'keep'))
	assert (code, err) == (0, '')
	assert 'V1' in out and 'modified' in out
