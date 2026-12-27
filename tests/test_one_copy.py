'''
One copy of a file, a backup's and a restore's: what the change list calls it, what it reads, what its failure means, and when it is on the disk.
'''
import os

import pytest

import reverberator as rv
from tests.crash_batches import attempt_events, backup_events
from tests.harness import run_backup, seed_monitor, write_tree

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def versions(job):
	return rv.list_versions(job.job_vault)


def held(job, rel, number=-1):
	'''What the kept version at number (the newest) holds at rel, as a restore reads it: its text, None for nothing.'''
	walked = rv.walk_version(job.job_vault, versions(job)[number].number, rel)
	if walked.kind == 'missing':
		return None
	with open(walked.path) as f:
		return f.read()


def rows(job):
	'''The newest version's change list: {path below the monitored folder: event}.'''
	return {os.path.relpath(row.path, job.monitor) + ('/' if row.path.endswith('/') else ''): row.event for row in rv.iter_change_list(versions(job)[-1].change_list)}


def move(job, source, target):
	os.rename(os.path.join(job.monitor, source), os.path.join(job.monitor, target))


# what a batch does, its raw events as the watcher reads them, and what its version's list calls each file
NAMED = {
	'new, written under another name first': (lambda job: write_tree(job.monitor, {'new': 'n'}), [(False, 'create', '.new.tmp', None), (False, 'modify', '.new.tmp', None), (False, 'move', 'new', '.new.tmp')],
		{'new': 'create'}),
	'the same in a new folder, and a chmod after it': (lambda job: write_tree(job.monitor, {'d/new': 'n'}),
		[(True, 'create', 'd', None), (False, 'create', 'd/.new.tmp', None), (False, 'modify', 'd/.new.tmp', None), (False, 'move', 'd/new', 'd/.new.tmp'), (False, 'attrib', 'd/new', None)],
		{'d/': 'create', 'd/new': 'create'}),
	'saved over an old file by a rename': (lambda job: write_tree(job.monitor, {'old': 'saved'}), [(False, 'create', '.old.tmp', None), (False, 'modify', '.old.tmp', None), (False, 'move', 'old', '.old.tmp')],
		{'old': 'modify'}),
	'an old file written, then renamed': (lambda job: (write_tree(job.monitor, {'old': 'saved'}), move(job, 'old', 'renamed')), [(False, 'modify', 'old', None), (False, 'move', 'renamed', 'old')],
		{'renamed': 'modify', 'old': 'delete'}),
	'removed and made again': (lambda job: write_tree(job.monitor, {'old': 'again'}), [(False, 'delete', 'old', None), (False, 'create', 'old', None), (False, 'modify', 'old', None)],
		{'old': 'modify'}),

	'new': (lambda job: write_tree(job.monitor, {'new': 'n'}), [(False, 'create', 'new', None), (False, 'modify', 'new', None)], {'new': 'create'}),
}


@pytest.mark.parametrize('case', NAMED)
def test_the_list_calls_a_file_new_only_where_the_version_before_held_none(job, case):
	change, events, named = NAMED[case]
	seed_monitor(job, {'old': 'old', 'stays': 's'})
	run_backup(job)
	change(job)
	backup_events(job, events, only_sync_attributes=True)
	assert rows(job) == named
	counts = rv.folder_history(job.job_vault, versions(job), job.monitor, '')[0].counts
	assert (counts['create'], counts['modify']) == (sum(event == 'create' for event in named.values()), sum(event == 'modify' for event in named.values()))


@pytest.mark.parametrize('only_sync_attributes', [True, False])
@pytest.mark.parametrize('change, event', [('write', 'modify'), ('chmod', 'attrib'), ('touch', 'attrib'), ('link', 'modify')])
def test_an_attribute_change_whose_copy_holds_other_contents_is_listed_as_modified(job, change, event, only_sync_attributes):
	# the batch was taken with a chmod's event, and a write whose own event only the next batch has is in the copy
	seed_monitor(job, {'a': 'a' * 3000, 'b': 'b'})
	path = os.path.join(job.monitor, 'a')
	if change == 'link':
		os.symlink('b', os.path.join(job.monitor, 'l'))
	run_backup(job)
	if change == 'write':
		write_tree(job.monitor, {'a': 'c' * 3000})
	if change == 'touch':
		os.utime(path, (1, 1))
	if change == 'link':
		os.remove(os.path.join(job.monitor, 'l'))
		os.symlink('a', os.path.join(job.monitor, 'l'))
	else:
		os.chmod(path, 0o640)
	named = 'l' if change == 'link' else 'a'
	backup_events(job, [(False, 'attrib', named, None)], only_sync_attributes=only_sync_attributes)
	assert rows(job) == {named: event}
	if change == 'write':
		assert held(job, 'a') == 'c' * 3000
