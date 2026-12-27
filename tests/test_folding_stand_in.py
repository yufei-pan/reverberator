'''The stand-in for a vault whose filesystem takes two names for one (tests/folding.py) over a filesystem of its own ways: a mergerfs pool.'''
import os
from collections import OrderedDict

import pytest
import reverberator as rv
from tests.folding import MODES, Folding
from tests.harness import event_entry, run_backup, seed_monitor
from tests.version_view_ground_truth import wrong_lists

pytestmark = pytest.mark.unit


@pytest.fixture
def stale(monkeypatch):
	'''An lstat of a name goes on giving the link count it gave first, as over a mergerfs pool, where the kernel keeps the attributes of each name for a second.'''
	real, kept = os.lstat, {}
	def lstat(path, *args, **kwargs):
		made, (fields, more) = real(path, *args, **kwargs).__reduce__()
		return made((*fields[:3], kept.setdefault(os.fsdecode(path), fields[3]), *fields[4:]), more)
	monkeypatch.setattr(os, 'lstat', lstat)


@pytest.mark.parametrize('mode', MODES)
def test_the_links_of_a_file_are_counted_as_the_filesystem_has_them_now(tmp_path, monkeypatch, stale, mode):
	# fails where the stand-in has links_now() ask by os.lstat(): 1. By whatever name it is asked for, and a name that is not there raises as an lstat does
	root = os.path.realpath(tmp_path)
	with open(os.path.join(root, 'File'), 'w', encoding='utf-8'):
		pass
	Folding(monkeypatch, root, mode)
	assert [os.lstat(os.path.join(root, name)).st_nlink for name in ('File', 'file')] == [1, 1]
	os.link(os.path.join(root, 'File'), os.path.join(root, 'other'))
	assert os.lstat(os.path.join(root, 'File')).st_nlink == 1
	assert [rv.links_now(os.path.join(root, name)) for name in ('File', 'file')] == [2, 2]
	with pytest.raises(FileNotFoundError):
		rv.links_now(os.path.join(root, 'absent'))


@pytest.mark.parametrize('mode', ['share', 'serverino'])
def test_a_version_is_counted_as_it_is_on_a_filesystem_whose_link_counts_are_a_second_old(job, monkeypatch, stale, mode):
	# fails so too (V0's list is named by another size than V0 has: what the batch let go of a file it had recorded is not seen; the check around each batch says it at the end of every test): a filesystem with no
	# exchange, as a pool, so a moved folder's files are recorded by second links, whose counts tell at the end which of them the new version lost again
	seed_monitor(job, {'Docs/one': '1' * 100, 'Docs/two': '2' * 2000, 'other': 'o'})
	Folding(monkeypatch, os.path.realpath(job.vault), mode)
	run_backup(job)
	os.rename(os.path.join(job.monitor, 'Docs'), os.path.join(job.monitor, 'Moved'))
	os.unlink(os.path.join(job.monitor, 'Moved', 'two'))
	run_backup(job, OrderedDict([event_entry(job, 'Moved/', 'move', 'Docs/'), event_entry(job, 'Moved/two', 'delete')]))
	assert wrong_lists(job.job_vault) == []
