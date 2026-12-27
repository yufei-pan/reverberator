'''
A batch that leaves out, or cannot read, thousands of entries of one cause gives the first 20 a marker of their own and one more for the rest (round 0.56.7).
'''
import errno
import os
import threading
import time
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.folding import Folding
from tests.harness import committed_versions, event_entry, on_folder_open, run_backup, seed_monitor, wait_until
from tests.test_history import needs_unreadable
from tests.test_jobs import IdleFlag

pytestmark = pytest.mark.unit

MARK = 'reverberator job job '
TOO_LONG, UNSTORED = 'its name is too long', "the vault's filesystem cannot store a name in its path (Invalid argument)"


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture
def in_the_log_file(monkeypatch):
	'''The lines that go to the log file alone.'''
	seen, real = [], rv.backuperTeeLogToTl
	def tee(path, message, **kwargs):
		if not any(kwargs.values()):
			seen.append(message)
		return real(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', tee)
	# the tests' logger writes no log file, which the count line says: here one is taken to be written
	monkeypatch.setattr(rv.tl.wrapped, 'noLog', False)
	return seen


@pytest.fixture
def refusing(monkeypatch):
	'''A vault that refuses the names long-* and odd-*, each for a cause of its own.'''
	real = rv.VaultNames.refused
	def refused(self, rel, held=None):
		name = os.path.basename(rel.rstrip('/'))
		return TOO_LONG if name.startswith('long-') else UNSTORED if name.startswith('odd-') else real(self, rel, held)
	monkeypatch.setattr(rv.VaultNames, 'refused', refused)


def markers(capsys, kind):
	return [line.partition(MARK + kind + ': ')[2] for line in capsys.readouterr().out.splitlines() if MARK + kind in line]


@pytest.mark.parametrize('which', ['first', 'later', 'failed'])
def test_a_batch_names_the_first_entries_of_each_cause_and_counts_the_rest(which, job, capsys, in_the_log_file, refusing, monkeypatch):
	# FAILS on 0.56.6: a marker, which log alerts act on, for each of 3,000 entries, at each backup that meets them
	tree = {**{f'x/long-{n:02}': 'x' for n in range(28)}, **{f'y/long-{n:02}': 'y' for n in range(5)}, 'z/odd-one': 'z', 'kept': 'kept'}
	if which == 'later':
		seed_monitor(job, {'before': 'before'})
		run_backup(job)
	seed_monitor(job, tree)
	capsys.readouterr()
	in_the_log_file.clear()
	if which == 'failed':
		# what was left out is told of an attempt that fails, too
		monkeypatch.setattr(rv, 'prepare_change_list', lambda *args, **kwargs: (_ for _ in ()).throw(rv.JobFailure('full')))
		with pytest.raises(rv.JobFailure, match='full'):
			run_backup(job)
	else:
		run_backup(job)
	said = markers(capsys, 'NOT BACKED UP')
	each = [line for line in said if f'long-' in line]
	assert len(each) == 20 and all(f': {TOO_LONG}; ' in line for line in each)
	# one of another cause is not hidden by them
	assert [line for line in said if 'odd-one' in line] and len(said) == 22, said
	rest = [line for line in in_the_log_file if line.startswith('NOT BACKED UP: ')]
	assert len(rest) == 13 and {line.split(': ')[1] for line in rest} | {line.split(': ')[0] for line in each} == {f'{job.monitor}/{rel}' for rel in tree if 'long-' in rel}
	in_x = sum(f'{job.monitor}/x/' in line for line in rest)
	folder, most = max((('x', in_x), ('y', 13 - in_x)), key=lambda pair: pair[1])
	assert said[-1] == f'13 more entries, {most} of them in {job.monitor}/{folder}: {TOO_LONG}; each is named in the log file'


def test_what_cannot_be_read_is_told_by_its_error(job, capsys, in_the_log_file):
	# FAILS on 0.56.6: 26 markers
	reported = rv.Reported()
	errors = [(f'd/{n}/', OSError(errno.EACCES, 'Permission denied', f'/m/d/{n}')) for n in range(21)] + [('e/', OSError(errno.EIO, 'on /mnt/disk1/e: Input/output error', '/m/e'))]
	rv.log_unreadable('job', '/m', errors, reported)
	assert len(markers(capsys, 'UNREADABLE')) == 21 and len(in_the_log_file) == 1
	rv.say_the_rest('job', reported)
	assert markers(capsys, 'UNREADABLE') == ['1 more entry, 1 of them in /m/d: Permission denied; each is named in the log file']
	# each is looked at again before the next batch all the same, and it is said once
	assert len(rv.unread_paths(reported)) == 22
	rv.say_the_rest('job', reported)
	assert markers(capsys, 'UNREADABLE') == []


def test_one_cause_is_counted_as_one_however_it_was_met(capsys, in_the_log_file, monkeypatch):
	# FAILS before: each path that a pool did not show was a cause of its own, as the error's text names it, and cp's own words before an error made a second kind of it
	reported = rv.Reported()
	rv.log_unreadable('job', '/m', [(f'd/{n}/', OSError(f'the pool did not show /disk/d/{n}')) for n in range(21)], reported)
	rv.log_unreadable('job', '/m', [(f'e/{n}/', OSError(errno.EACCES, 'Permission denied', f'/m/e/{n}')) for n in range(20)], reported)
	assert len(markers(capsys, 'UNREADABLE')) == 40
	refused = "cp: cannot open '/m/f' for reading: Permission denied"
	rv.say_entry('job', 'UNREADABLE', '/m/f', refused, 'kept', reported, rv.unreadable_kind(refused))
	assert markers(capsys, 'UNREADABLE') == [] and len(in_the_log_file) == 2
	# and where no log file is written (--no_log), the count line says that the rest are named nowhere
	monkeypatch.setattr(rv.tl.wrapped, 'noLog', True)
	rv.say_the_rest('job', reported)
	assert markers(capsys, 'UNREADABLE') == [f'1 more entry, 1 of them in {folder}: {cause}; each is named nowhere, as no log file is written'
		for folder, cause in (('/m/d', 'the pool did not show'), ('/m', 'Permission denied'))]


def test_the_count_of_names_left_out_beside_another_says_their_cause_whole(job, capsys, in_the_log_file, monkeypatch):
	# FAILS: the line ended "takes two names for one: another; each is named ...", as cut off
	seed_monitor(job, {f'{n:02}': 'x' for n in range(25)})
	os.makedirs(job.job_vault)
	monkeypatch.setattr(rv.VaultNames, 'second_name', lambda self, name: f'{rv.NAME_TAKEN}{name} beside x')
	names = rv.VaultNames(job.job_vault, False, job_name='job', reported=rv.Reported(), monitor_path=job.monitor)
	names.second.update(f'{n:02}' for n in range(25))
	names.say_second()
	rv.say_the_rest('job', names.reported)
	assert markers(capsys, 'NOT BACKED UP')[-1] == f"5 more entries, 5 of them in {job.monitor}: the vault's filesystem takes two names for one; each is named in the log file"


@needs_unreadable
@pytest.mark.parametrize('met_by', ['the_copies', 'the_look_that_drops_them_all'])
def test_files_that_do_not_open_are_counted_too(job, capsys, in_the_log_file, met_by):
	seed_monitor(job, {f'd/{n:02}': 'x' for n in range(25)})
	if met_by != 'the_copies':
		run_backup(job)
	for n in range(25):
		os.chmod(os.path.join(job.monitor, f'd/{n:02}'), 0)
	capsys.readouterr()
	in_the_log_file.clear()
	run_backup(job, None if met_by == 'the_copies' else OrderedDict(event_entry(job, f'd/{n:02}', 'modify') for n in range(25)))
	said = markers(capsys, 'UNREADABLE')
	assert len(said) == 21 and said[-1] == f'5 more entries, 5 of them in {job.monitor}/d: Permission denied; each is named in the log file', said
	assert sum(line.startswith('UNREADABLE: ') for line in in_the_log_file) == 5
	assert len(committed_versions(job)) == 1


def test_second_names_of_a_vault_that_takes_two_for_one_are_counted_too(job, capsys, monkeypatch, in_the_log_file):
	seed_monitor(job, {f'f{n:02}': 'x' for n in range(25)})
	Folding(monkeypatch, os.path.realpath(job.vault), 'casefold')
	run_backup(job)
	seed_monitor(job, {f'F{n:02}': 'y' for n in range(25)})
	capsys.readouterr()
	run_backup(job, OrderedDict(event_entry(job, f'F{n:02}', 'create') for n in range(25)))
	said = markers(capsys, 'NOT BACKED UP')
	assert len(said) == 21 and said[-1].startswith(f'5 more entries, 5 of them in {job.monitor}: '), said


def test_a_comparison_of_folders_with_nothing_to_back_up_counts_the_rest_too(job, capsys, monkeypatch):
	# FAILS on 0.56.6: 25 markers
	seed_monitor(job, {f'd/{n}/f': 'f' for n in range(25)})
	queue, lock, flag, control = rv.ChangeEventQueue(job.monitor), threading.Lock(), IdleFlag(), rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag), kwargs=dict(job=control), daemon=True)
	thread.start()
	try:
		wait_until(flag.idle.is_set, message='the backuper never waited for a batch')
		def failing():
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		for n in range(25):
			on_folder_open(monkeypatch, os.path.join(job.monitor, 'd', str(n)), failing)
		capsys.readouterr()
		# before the batch comes: the thread can have said it all by the next line here
		monkeypatch.setattr(rv.tl.wrapped, 'noLog', False)
		with lock:
			queue.append(rv.ChangeEvent(time.monotonic(), True, 'scan', os.path.join(job.monitor, 'd'), None))
		flag.set()
		said = []
		def told():
			said.extend(markers(capsys, 'UNREADABLE'))
			return any('more entries' in line for line in said)
		wait_until(told, message='the rest was not told')
	finally:
		control.fail('the test is over')
		thread.join(10)
	assert not thread.is_alive() and len(said) == 21 and said[-1] == f'5 more entries, 5 of them in {job.monitor}/d: Input/output error; each is named in the log file'
