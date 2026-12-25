'''
Round 0.56.5: one odd entry of the monitored folder is backed up as far as the vault can hold it, and is no reason for a job's backups to fail:
a time past what a row holds.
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
