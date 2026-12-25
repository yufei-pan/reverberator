'''
Round 0.56.5: one odd entry of the monitored folder is backed up as far as the vault can hold it, and is no reason for a job's backups to fail:
a time past what a row holds, lengths that sum past 1 EiB, a link that leads above the vault.
'''
import os
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import committed_versions, event_entry, run_backup, seed_monitor, write_rule
from tests.test_restore import destination, restore
from tests.test_restore_in_place import root_meta_store

pytestmark = pytest.mark.unit

# 2300-01-01, in ns: past the 64 bits a row's column takes, which end in 2262
FAR = 10_413_792_000 * 10 ** 9


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def write(job, rel, text):
	with open(os.path.join(job.monitor, rel), 'w') as f:
		f.write(text)


def date(job, *rels, ns=FAR):
	for rel in rels:
		os.utime(os.path.join(job.monitor, rel), ns=(ns, ns))


def cut(monkeypatch, job):
	'''A backup that ends at the flush before its commit, as a full disk or a stop ends it.'''
	def fails(*args, **kwargs):
		raise rv.JobFailure('a disk was full')
	with monkeypatch.context() as patch:
		patch.setattr(rv, 'flush_copies', fails)
		with pytest.raises(rv.JobFailure):
			run_backup(job)


# ---- a time past 2262

@pytest.mark.parametrize('when', ['the first version', 'a later one'])
def test_a_file_a_folder_and_the_monitored_folder_dated_past_2262_are_backed_up_and_restored_with_their_time(job, tmp_path, monkeypatch, capsys, when):
	# FAILS on 0.56.4: OverflowError, Python int too large to convert to SQLite INTEGER, at every attempt
	root_meta_store(monkeypatch)
	seed_monitor(job, {'d/x': 'a', 'keep': '0'})
	if when == 'a later one':
		run_backup(job)
	date(job, 'd/x', 'd', '')
	first = run_backup(job)
	write(job, 'keep', '1')
	versions = run_backup(job)
	assert len(versions) == len(first) + 1
	# two full comparisons with nothing changed since: no version more
	assert run_backup(job) == versions and run_backup(job) == versions
	assert [os.lstat(os.path.join(versions[-1], rel)).st_mtime_ns for rel in ('d/x', 'd')] == [FAR, FAR]
	write_rule(job)
	out = destination(tmp_path)
	code, _, err = restore(tmp_path, capsys, job.monitor + '/', out)
	assert (code, err) == (0, '')
	assert [os.lstat(os.path.join(out, rel)).st_mtime_ns for rel in ('d/x', 'd', '')] == [FAR, FAR, FAR]


@pytest.mark.parametrize('rel', ['d/x', 'd/'])
def test_an_attribute_event_that_changes_nothing_of_an_entry_dated_past_2262_makes_no_version(job, rel):
	# FAILS on 0.56.4 at the first version
	seed_monitor(job, {'d/x': 'a'})
	date(job, 'd/x', 'd')
	versions = run_backup(job)
	assert run_backup(job, OrderedDict([event_entry(job, rel, 'attrib')])) == versions


def test_a_folder_dated_past_2262_keeps_its_time_in_the_vault_over_a_cut_backup(job, monkeypatch):
	# FAILS on 0.56.4 at the first version. The roll-forward gives each folder the time its row records only where the folder's is another
	seed_monitor(job, {'d/x': 'a', 'keep': '0'})
	date(job, 'd')
	run_backup(job)
	write(job, 'keep', '1')
	cut(monkeypatch, job)
	versions = run_backup(job)
	assert [os.lstat(os.path.join(os.path.realpath(version), 'd')).st_mtime_ns for version in versions] == [FAR, FAR]


def test_a_large_file_dated_past_2262_counts_what_its_copy_takes_at_a_size_limit(job):
	# FAILS on 0.56.4 at the first version
	seed_monitor(job, {'keep': '0', 'image': ''})
	os.truncate(os.path.join(job.monitor, 'image'), 64 << 20)
	date(job, 'image')
	run_backup(job)
	write(job, 'keep', '1')
	# the copy is all hole, so both versions fit
	assert len(run_backup(job, backup_size_limit='1Mi')) == 2 == len(committed_versions(job))


# ---- lengths that sum past 1 EiB, or past what 64 bits hold: sparse files take no room, and a version counts each by its length until a look at a size limit

def sparse(job, rel, length):
	with open(os.path.join(job.monitor, rel), 'wb') as f:
		os.truncate(f.fileno(), length)


EIB = 1 << 60


@pytest.mark.parametrize('size, inodes', [(1023 << 50, 12), (EIB, 999 * 10 ** 15), (EIB + (EIB >> 1), 10 ** 18), (16 * EIB, 25 * 10 ** 20), (3 << 90, 10 ** 30)])
def test_the_name_of_a_version_reads_back_whatever_it_counts(tmp_path, size, inodes):
	# FAILS on 0.56.4 but for the first: KeyError: 6. The name's last unit is Pi (P for inodes), as every release reads it
	folder = 'V1--2021-01-01_00-00-00_-0800'
	name = os.path.basename(rv.change_list_path(f'/v/job/{folder}', size, inodes))
	assert name.startswith(f'{folder}--{size / 2 ** 50:.2f}_PiB-')
	assert rv.change_list_names(name, folder)
	read = rv.change_list_record(name.partition('--')[2].partition('--')[2])
	assert read == rv.parse_change_list_name(name)[3:] == (pytest.approx(size, rel=0.001), pytest.approx(inodes, rel=0.001))
	# as the scan and list_versions() read it
	(tmp_path / 'job' / folder).mkdir(parents=True)
	(tmp_path / 'job' / name).touch()
	assert [(version.size, version.inodes) for version in rv.list_versions(str(tmp_path / 'job'))] == [read]
	assert rv.format_bytes(read[0], use_1024_bytes=True, to_str=True) == f'{size / 2 ** 50:.2f} Pi'


@pytest.mark.parametrize('lengths', [[EIB], [2 ** 63 - 1] * 2], ids=['1 EiB', '16 EiB in two files'])
@pytest.mark.parametrize('when', ['the first version', 'a later one'])
def test_files_whose_lengths_sum_past_an_eib_are_backed_up_listed_pruned_and_restored(job, tmp_path, capsys, when, lengths):
	# FAILS on 0.56.4: KeyError: 6, and for the two files sqlite3.OperationalError: integer overflow, at every attempt
	seed_monitor(job, {'keep': '0', 'd/': None})
	if when == 'a later one':
		run_backup(job)
	for i, length in enumerate(lengths):
		sparse(job, f'd/{i}', length)
	versions = run_backup(job)
	assert run_backup(job) == versions and run_backup(job) == versions
	assert os.lstat(os.path.join(versions[-1], 'd/0')).st_size == lengths[0]
	numbers = rv.list_versions(job.job_vault)
	assert numbers[-1].size == pytest.approx(sum(lengths), rel=0.001)

	write_rule(job)
	capsys.readouterr()
	shown = f'{sum(lengths) / 2 ** 50:.2f} PiB'
	assert rv.run_command(['status', '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')]) == 0
	assert shown in capsys.readouterr().out
	path = os.path.join(job.monitor, 'd', '0')
	assert rv.run_command(['history', path, '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')]) == 0
	assert f'{lengths[0] / 2 ** 50:.2f} PiB' in capsys.readouterr().out
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, path, out)
	assert (code, err) == (0, '') and f'{lengths[0] / 2 ** 50:.2f} PiB' in stdout
	assert os.lstat(os.path.join(out, '0')).st_size == lengths[0]

	# a limit of bytes looks at what the copies take, nothing here, so it prunes for the others' room alone
	write(job, 'keep', '1')
	assert len(run_backup(job, backup_size_limit='1Mi')) == len(versions) + 1
	assert rv.list_versions(job.job_vault)[-1].size < 1 << 20
	with open(os.path.join(job.monitor, 'keep'), 'wb') as f:
		f.write(os.urandom(2 << 20))
	assert len(run_backup(job, backup_size_limit='1Mi')) == 1


@pytest.mark.parametrize('length', [EIB, (1 << 62) + 100], ids=['1 EiB', 'a length no float holds'])
def test_a_folder_of_long_sparse_files_leaves_with_a_name_that_reads_back(job, length):
	# FAILS on 0.56.4 at the first version. The folder is taken whole into the version before, whose name then counts it, less the holes
	seed_monitor(job, {'keep': '0', 'd/': None})
	sparse(job, 'd/x', length)
	run_backup(job)
	os.remove(os.path.join(job.monitor, 'd/x'))
	os.rmdir(os.path.join(job.monitor, 'd'))
	assert len(run_backup(job)) == 2
	assert [version.size < 1 << 20 for version in rv.list_versions(job.job_vault)] == [True, True]
	assert len(run_backup(job)) == 2


# ---- a link in a file's place that leads to a folder holding the vault

@pytest.mark.parametrize('how', ['a comparison', 'its events'])
@pytest.mark.parametrize('leads_to', ['/', 'the folder above the vault'])
def test_a_link_to_a_folder_above_the_vault_takes_a_files_place(job, how, leads_to):
	# FAILS on 0.56.4: the version keeps the file (Cannot copy ... as it is a subpath of the source), and each comparison makes a version that changes nothing
	seed_monitor(job, {'x': 'old', 'keep': '0'})
	run_backup(job)
	path, text = os.path.join(job.monitor, 'x'), '/' if leads_to == '/' else job.root
	os.remove(path)
	os.symlink(text, path)
	versions = run_backup(job, None if how == 'a comparison' else OrderedDict([event_entry(job, 'x', 'create')]))
	assert len(versions) == 2 and os.readlink(os.path.join(versions[-1], 'x')) == text
	assert run_backup(job) == versions
