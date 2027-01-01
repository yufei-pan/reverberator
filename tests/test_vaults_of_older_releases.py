'''
A vault that an older release made and backed up into, read, carried on and restored from by this one, and by that release again once this one has written into it.
'''
import importlib.util
import os
import subprocess
import sys

import pytest
import reverberator as rv
from tests import harness
from tests.conftest import syncfs_stand_in
from tests.crash_batches import put_text
from tests.harness import committed_versions, run_backup, write_rule
from tests.test_r_scan import OLD_PRIVATE, cut_in_its_lists_write, cut_third_batch, empty_manifest, folder_of, left_by_an_older_release, privates, root_records
from tests.vault_oracle import check_vault, rows_match_vault, snapshot_tree

pytestmark = pytest.mark.unit

COMMITS = {'0.56.4': 'ce526b2', '0.56.8': 'f2f451dd', '0.56.11': '510adc80'}


@pytest.fixture(scope='module')
def releases(tmp_path_factory):
	'''releases(version): reverberator.py as that release has it, out of the repository, loaded once.'''
	loaded = {}
	def release(version):
		if version in loaded:
			return loaded[version]
		name = f'reverberator_{version.replace(".", "_")}'
		path = tmp_path_factory.mktemp('release') / f'{name}.py'
		with open(path, 'wb') as f:
			if subprocess.run(['git', 'show', f'{COMMITS[version]}:reverberator.py'], stdout=f, stderr=subprocess.DEVNULL, cwd=os.path.dirname(rv.__file__)).returncode:
				pytest.skip(f'a copy of the repository without the commit of {version}')
		spec = importlib.util.spec_from_file_location(name, path)
		module = importlib.util.module_from_spec(spec)
		sys.modules[name] = module
		spec.loader.exec_module(module)
		# a test never syncs the filesystem under the basetemp
		module.LIBC_SYNCFS = syncfs_stand_in
		module.sync_vault_filesystems = lambda job_vault, job_name: {}
		assert module.__version__ == version
		loaded[version] = module
		return module
	yield release
	for module in loaded.values():
		del sys.modules[module.__name__]


def by(module, job, monkeypatch):
	'''One backup of the whole tree by that release, as after its start: the versions there then.'''
	with monkeypatch.context() as patched:
		patched.setattr(harness, 'rv', module)
		patched.setattr(module, 'FSTAB_PATH', rv.FSTAB_PATH)
		module.VAULTS_WITH_VERSIONS.clear()
		os.makedirs(job.job_vault, 0o700, exist_ok=True)
		return run_backup(job)


def next_change(job, expected):
	'''The monitored tree changed: a file written, one made, one moved with its folder, a mode. What the next version is to hold goes into expected.'''
	number = max(expected, default=-1) + 1
	put_text(job.monitor, 'a/x.txt', f'x{number}')
	put_text(job.monitor, f'a/made{number}.txt', f'made in {number}')
	put_text(job.monitor, 'big.bin', 'b' * 200_000 + str(number))
	if number:
		os.rename(os.path.join(job.monitor, f'moved{number - 1}'), os.path.join(job.monitor, f'moved{number}'))
	else:
		put_text(job.monitor, 'moved0/y.txt', 'y')
	os.chmod(os.path.join(job.monitor, 'a'), 0o700 if number % 2 else 0o755)
	expected[number] = snapshot_tree(job.monitor)
	return number


def restored(job, tmp_path, capsys, number):
	'''The view of the whole job restored from version number into a new folder.'''
	write_rule(job)
	into = tmp_path / f'out{number}'
	into.mkdir()
	assert rv.run_command(['restore', job.monitor, str(into), '--version', str(number), '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')]) == 0, capsys.readouterr()
	return snapshot_tree(str(into / os.path.basename(job.monitor)))


def contents(view):
	return {rel: seen for rel, seen in view.items() if rel}


@pytest.mark.parametrize('version', COMMITS)
def test_a_vault_of_an_older_release_is_read_backed_up_into_and_restored(job, root_records, releases, monkeypatch, tmp_path, capsys, version):
	old = releases(version)
	expected = {}
	for _ in range(3):
		next_change(job, expected)
		by(old, job, monkeypatch)
	assert len(committed_versions(job)) == 3
	# nothing changed: the first comparison finds nothing, and no version is made
	assert len(run_backup(job)) == 3
	assert check_vault(job.job_vault, expected, set()) == [] and rows_match_vault(job.job_vault) == []
	next_change(job, expected)
	assert len(run_backup(job)) == 4
	assert check_vault(job.job_vault, expected, set()) == [] and rows_match_vault(job.job_vault) == []
	for number in (0, 2, 3):
		assert contents(restored(job, tmp_path, capsys, number)) == contents(expected[number])


@pytest.mark.parametrize('version', ['0.56.11'])
def test_the_way_back_to_the_release_before_and_forward_again(job, root_records, releases, monkeypatch, version):
	old = releases(version)
	expected = {}
	next_change(job, expected)
	by(old, job, monkeypatch)
	for module in (rv, old, rv, old):
		next_change(job, expected)
		by(module, job, monkeypatch)
		# and once more with nothing changed: no version, and none of the other's copies read back
		reads, real = [], module.read_vault_record
		with monkeypatch.context() as patched:
			patched.setattr(module, 'read_vault_record', lambda *args, **kwargs: reads.append(args[1]) or real(*args, **kwargs))
			assert len(by(module, job, monkeypatch)) == len(expected)
		assert reads == []
		assert check_vault(job.job_vault, expected, set()) == [] and rows_match_vault(job.job_vault) == []


@pytest.mark.parametrize('state', ['the_database_names_it', 'the_link_names_it', 'a_part_of_a_list'])
def test_0_56_11_ends_what_a_cut_of_an_older_release_left(job, root_records, releases, monkeypatch, state):
	# what the refusal says to do, done: 0.56.11 finishes the commit, says where the list goes, or rolls the tree forward, and this release goes on after it
	old = releases('0.56.11')
	expected = cut_in_its_lists_write(job) if state == 'a_part_of_a_list' else cut_third_batch(job)[0]
	cut = os.path.basename(folder_of(job, 3))
	[private] = privates(job)
	waiting = os.path.join(job.job_vault, OLD_PRIVATE)
	os.rename(os.path.join(job.job_vault, private), waiting)
	if state == 'a_part_of_a_list':
		os.rename(os.path.join(waiting, rv.CHANGE_LIST_TEMP_NAME), os.path.join(waiting, os.path.basename(rv.change_list_path(cut, 0, 0))))
	elif state == 'the_link_names_it':
		empty_manifest(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	with pytest.raises(rv.VaultScanError) as refused:
		run_backup(job)
	assert refused.value.reason == left_by_an_older_release(job.job_vault, cut, OLD_PRIVATE)
	if state == 'the_link_names_it':
		with pytest.raises(old.VaultScanError) as said:
			by(old, job, monkeypatch)
		[name] = os.listdir(waiting)
		assert f'move {os.path.join(waiting, name)} to {os.path.join(job.job_vault, name)}' in said.value.reason
		os.rename(os.path.join(waiting, name), os.path.join(job.job_vault, name))
	put_text(job.monitor, 'c.txt', 'changed after')
	expected[4 if state != 'a_part_of_a_list' else 3] = snapshot_tree(job.monitor)
	by(old, job, monkeypatch)
	assert privates(job) == [] and check_vault(job.job_vault, expected, set()) == []
	put_text(job.monitor, 'c.txt', 'changed again')
	expected[max(expected) + 1] = snapshot_tree(job.monitor)
	run_backup(job)
	assert check_vault(job.job_vault, expected, set()) == [] and rows_match_vault(job.job_vault) == []
