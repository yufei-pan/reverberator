'''
What an attempt that SQLite ends leaves the next one, and what it says (round 0.56.7).
'''
import errno
import os
import sqlite3
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import committed_versions, event_entry, latest_version, run_backup, seed_monitor
from tests.test_jobs import _run_backuper
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def attempt(job, control):
	'''One attempt of the job's backuper until its first batch has ended: why it failed, None where it committed.'''
	control.start_attempt()
	thread, _ = _run_backuper(job, control)
	while thread.is_alive() and not control.committed.is_set():
		thread.join(0.02)
	failure = control.failure
	control.fail('the test is over')
	thread.join(30)
	assert not thread.is_alive()
	return failure and failure.reason


def damage_the_page_of(job, name):
	'''The page of the job's database that holds the row of name, zeros now, as a bad sector or a power cut leaves one; the first pages, which its open reads, stay.'''
	path = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	with open(path, 'r+b') as f:
		data = f.read()
		size = int.from_bytes(data[16:18], 'big')
		page = data.index(name.encode()) // size
		assert page > 2, page
		f.seek(page * size)
		f.write(bytes(size))


NAMES = [f'{number:03}-{"n" * 200}' for number in range(120)]


@pytest.mark.parametrize('state', ['between_two_backups', 'after_a_cut_backup'])
def test_a_damaged_page_of_the_database_ends_one_attempt(job, state, capsys, monkeypatch):
	# FAILS on 0.56.6: every attempt after it met the page again ("database disk image is malformed"), and nothing was backed up until a person thought of removing the file
	seed_monitor(job, {name: 'x' for name in NAMES})
	run_backup(job)
	if state == 'after_a_cut_backup':
		def cut(*args, **kwargs):
			raise rv.JobFailure('cut')
		with monkeypatch.context() as patched, pytest.raises(rv.JobFailure, match='cut'):
			patched.setattr(rv, 'do_reverb_backup', cut)
			run_backup(job, OrderedDict([event_entry(job, NAMES[3], 'delete')]))
	damage_the_page_of(job, NAMES[70])
	os.remove(os.path.join(job.monitor, NAMES[3]))
	control = rv.JobControl(job.job_name)
	why = attempt(job, control)
	assert why.startswith({'between_two_backups': f'the vault database {job.job_vault}/{rv.MANIFEST_FILE_NAME} was damaged (database disk image is malformed) and is started over: ', 'after_a_cut_backup': 'cannot make the tree '}[state]), why
	assert 'Traceback' not in capsys.readouterr().out
	assert attempt(job, control) is None
	old, new = (read_view(job.job_vault, os.path.basename(version)) for version in committed_versions(job))
	assert set(old) == {'', *NAMES} and set(new) == set(old) - {NAMES[3]}


def test_a_database_that_another_process_writes_is_said_in_one_line(job, capsys, monkeypatch):
	# FAILS on 0.56.6 with a traceback
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	connect = sqlite3.connect
	holder = connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), isolation_level=None)
	holder.execute('BEGIN IMMEDIATE')
	monkeypatch.setattr(rv.sqlite3, 'connect', lambda *args, **kwargs: connect(*args, **{**kwargs, 'timeout': 0}))
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('changed')
	control = rv.JobControl(job.job_name)
	assert attempt(job, control) == 'another process writes the vault database, as another reverberator that backs up into this vault does: the next attempt tries again'
	assert 'Traceback' not in capsys.readouterr().out
	holder.execute('ROLLBACK')
	holder.close()
	assert attempt(job, control) is None and len(committed_versions(job)) == 2


@pytest.mark.parametrize('fails', ['every_look', 'the_first_look', 'the_second_look', 'none'])
@pytest.mark.parametrize('way', ['batch', 'step'])
def test_a_failed_look_at_the_journal_keeps_it(tmp_path, monkeypatch, fails, way):
	# FAILS on 0.56.6 with a tsvz older than 5.0 [every_look, the_first_look]: it takes a look that failed (EIO, ESTALE) for a file that is not there, and began one anew over all its rows
	path = str(tmp_path / 'journal.tsv')
	def add(name):
		if way == 'batch':
			rv.log_events_to_journal({name: rv.BackupEntryValues('t', 'create', None)}, path)
		else:
			rv.log_to_journal(path, name, 'create', '')
	add('/m/first')
	before = open(path, 'rb').read()
	asked = [0]
	def failing(real):
		def look(target, *args, **kwargs):
			if target == path:
				asked[0] += 1
				if fails == 'every_look' or asked[0] == {'the_first_look': 1, 'the_second_look': 2}.get(fails):
					raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(target, *args, **kwargs)
		return look
	with monkeypatch.context() as patched:
		patched.setattr(os, 'stat', failing(os.stat))
		patched.setattr(os, 'lstat', failing(os.lstat))
		# os.path.isfile() is C in 3.13, which asks the kernel itself: by os.stat() here
		def isfile(target):
			try:
				return rv.stat.S_ISREG(os.stat(target).st_mode)
			except (OSError, ValueError):
				return False
		patched.setattr(os.path, 'isfile', isfile)
		add('/m/second')
	after = open(path, 'rb').read()
	assert before.count(b'\n') == 2 and after.startswith(before)
	assert fails != 'none' or after.count(b'\n') == 3
