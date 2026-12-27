'''
Two daemons that back up into one vault (round 0.56.7): on two rule files that name one Vault Path and job, or each with a state folder of its own.
'''
import os
import sqlite3
import time
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import committed_versions, event_entry, run_backup, seed_monitor
from tests.vault_oracle import landing, read_view

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def change(job, text):
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write(text)
	return OrderedDict([event_entry(job, 'a.txt', 'modify')])


class Daemon:
	'''A daemon as its job's backuper keeps it from batch to batch: the vault in memory as it last knew it, and its open database.'''
	def __init__(self, job):
		self.job = job
		self.info, self.manifest = rv.get_vault_info(job.job_vault), rv.VaultManifest(job.job_vault)

	def back_up(self, entries, keep_n_versions=0):
		# a second later, as a folder of the same second is told by its name
		time.sleep(1.1)
		self.info, self.manifest, committed = rv.do_backup(entries, job_name=self.job.job_name, monitor_path=self.job.monitor, vault_path=self.job.vault, only_sync_attributes=True,
			keep_n_versions=keep_n_versions, backup_size_limit='0', vaultInfo=self.info, manifest=self.manifest)
		assert committed


def numbers(job):
	return sorted(name.partition('--')[0] for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name))


def test_a_version_another_daemon_made_stops_the_next_backup_of_this_one(job):
	# FAILS on 0.56.6: it made a second V1 out of V0's folder, which holds links by then, so V0 and all before it read short, and from the next start on the vault was refused for two folders of one number
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept'})
	run_backup(job)
	one, other = Daemon(job), Daemon(job)
	one.back_up(change(job, 'second'))
	entries = change(job, 'third')
	with pytest.raises(rv.JobFailure, match='V1--.*another one backs up into it. Stop one of the two'):
		other.back_up(entries)
	other.manifest.close()
	assert numbers(job) == ['V0', 'V1']
	# the attempt after it scans, and goes on from there
	Daemon(job).back_up(change(job, 'third'))
	one.manifest.close()
	texts = [open(os.path.join(job.job_vault, *landing(job.job_vault, version, 'a.txt'))).read() for version in map(os.path.basename, committed_versions(job))]
	assert numbers(job) == ['V0', 'V1', 'V2'] and texts == ['first', 'second', 'third'] and all('b.txt' in read_view(job.job_vault, os.path.basename(version)) for version in committed_versions(job))


@pytest.mark.parametrize('kind', ['whole', 'folder', 'cut'])
def test_a_second_daemons_comparison_takes_no_version_it_did_not_make(job, monkeypatch, kind):
	# FAILS on 0.56.6: its comparison of the whole tree, or of a folder, found that the database does not describe the version it knew, listed that one and named it in the database again, so the look before the
	# hand-over saw nothing new: the tree was handed over out of V0's folder, and the vault was refused for two folders of one number. A cut backup that both finished had a committed version changed
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept', 'd/x.txt': 'x'})
	run_backup(job)
	if kind == 'cut':
		def cut(*args, **kwargs):
			raise rv.JobFailure('cut')
		with monkeypatch.context() as patched, pytest.raises(rv.JobFailure, match='cut'):
			patched.setattr(rv, 'do_reverb_backup', cut)
			run_backup(job, change(job, 'cut'))
	one, other = Daemon(job), Daemon(job)
	# it finishes the cut backup where there is one, which the other has read as cut too
	one.back_up(OrderedDict() if kind == 'cut' else change(job, 'second'))
	def views():
		return {name: read_view(job.job_vault, name) for name in map(os.path.basename, committed_versions(job))}
	made = views()
	change(job, 'third')
	with open(os.path.join(job.monitor, 'd/x.txt'), 'w') as f:
		f.write('changed')
	with pytest.raises(rv.JobFailure, match='V1--.*another one backs up into it. Stop one of the two'):
		if kind == 'folder':
			entries = OrderedDict()
			other.info, other.manifest, _ = rv.compare_scanned_folders(entries, [os.path.join(job.monitor, 'd')], job.job_name, job.monitor, job.vault, vaultInfo=other.info, manifest=other.manifest)
			other.back_up(entries)
		else:
			other.back_up(OrderedDict())
	one.manifest.close()
	other.manifest.close()
	assert numbers(job) == ['V0', 'V1'] and views() == made and len(rv.get_vault_info(job.job_vault).vault_info_dict) == 2


@pytest.mark.parametrize('kind', ['events', 'whole'])
def test_a_second_daemon_takes_no_version_for_a_limit_before_it_is_stopped(job, kind):
	# FAILS on 0.56.6, the batch of events: under its Keep N it removed the oldest versions first and met the version that it did not know after that, so who then stopped the other daemon had lost them.
	# A comparison is asked as it begins (pin)
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept'})
	run_backup(job)
	for text in ('one', 'two'):
		# a second later, as a folder of the same second is told by its name
		time.sleep(1.1)
		run_backup(job, change(job, text))
	one, other = Daemon(job), Daemon(job)
	one.back_up(change(job, 'three'))
	entries = change(job, 'four')
	with pytest.raises(rv.JobFailure, match='V3--.*another one backs up into it. Stop one of the two'):
		other.back_up(entries if kind == 'events' else OrderedDict(), keep_n_versions=2)
	one.manifest.close()
	other.manifest.close()
	assert numbers(job) == ['V0', 'V1', 'V2', 'V3']


def test_no_other_daemon_commits_a_version_while_a_batchs_prunes_run(job, monkeypatch):
	# the question before the prunes leaves its transaction open: the other daemon, with a state folder of its own, cannot commit between the answer and the hand-over
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept'})
	run_backup(job)
	time.sleep(1.1)
	run_backup(job, change(job, 'second'))
	connect = sqlite3.connect
	monkeypatch.setattr(rv.sqlite3, 'connect', lambda *args, **kwargs: connect(*args, **{**kwargs, 'timeout': 0.1}))
	one, other = Daemon(job), Daemon(job)
	entries = change(job, 'third')
	real, met = rv.prune_oldest, []
	def in_the_prune(*args, **kwargs):
		monkeypatch.setattr(rv, 'prune_oldest', real)
		with monkeypatch.context() as patched, pytest.raises(sqlite3.OperationalError, match='database is locked'):
			patched.setattr(rv, 'job_lock_path', lambda *lock: str(job.root) + '/other-' + lock[1])
			other.back_up(change(job, 'third'))
		met.append(True)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'prune_oldest', in_the_prune)
	one.back_up(entries, keep_n_versions=2)
	one.manifest.close()
	other.manifest.close()
	assert met and numbers(job) == ['V1', 'V2']


@pytest.mark.parametrize('meanwhile', ['in_the_middle', 'done'])
def test_a_first_backup_beside_another_daemons_makes_no_second_folder(job, monkeypatch, meanwhile):
	# FAILS on 0.56.6: two daemons that start on a new job at one moment each find no version. One made its V0 folder before it asked for the write lock, and asked nothing of the database: a second V0, whole or
	# empty, and from the next start on the vault was refused
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept'})
	connect = sqlite3.connect
	monkeypatch.setattr(rv.sqlite3, 'connect', lambda *args, **kwargs: connect(*args, **{**kwargs, 'timeout': 0.1}))
	real, other = rv.backuperTeeLogToTl, []
	def after_the_scan(path, message, *args, **kwargs):
		if 'treating the vault as new' in message:
			monkeypatch.setattr(rv, 'backuperTeeLogToTl', real)
			if meanwhile == 'done':
				with monkeypatch.context() as patched:
					patched.setattr(rv, 'job_lock_path', lambda *lock: str(job.root) + '/other-' + lock[1])
					run_backup(job)
				# a second later, as a folder of the same second is told by its name
				time.sleep(1.1)
			else:
				other.append(connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), isolation_level=None))
				other[0].execute('BEGIN IMMEDIATE')
		return real(path, message, *args, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', after_the_scan)
	with pytest.raises(rv.JobFailure if meanwhile == 'done' else sqlite3.OperationalError, match='V0--.*another one backs up into it' if meanwhile == 'done' else 'database is locked'):
		run_backup(job)
	for conn in other:
		conn.close()
	assert numbers(job) == (['V0'] if meanwhile == 'done' else [])


@pytest.mark.parametrize('which', ['first', 'later'])
def test_a_start_beside_another_daemons_backup_leaves_its_folder_alone(job, monkeypatch, which):
	# FAILS on 0.56.6: the start took the folder for a cut backup's: a first backup's was removed under its copies, a later one's changes taken back while it went on
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept'})
	entries = {}
	if which == 'later':
		run_backup(job)
		entries = change(job, 'second')
	connect = sqlite3.connect
	monkeypatch.setattr(rv.sqlite3, 'connect', lambda *args, **kwargs: connect(*args, **{**kwargs, 'timeout': 0.1}))
	real, met = rv.finish_copies, []
	def in_the_middle(*args, **kwargs):
		done = real(*args, **kwargs)
		monkeypatch.setattr(rv, 'finish_copies', real)
		with pytest.raises(sqlite3.OperationalError, match='database is locked'):
			met.append(rv.get_vault_info(job.job_vault))
		return done
	monkeypatch.setattr(rv, 'finish_copies', in_the_middle)
	run_backup(job, entries)
	versions = list(map(os.path.basename, committed_versions(job)))
	assert met == [] and [open(os.path.join(job.job_vault, *landing(job.job_vault, version, 'a.txt'))).read() for version in versions] == ['first', 'second'][:len(versions)]
	assert len(rv.get_vault_info(job.job_vault).vault_info_dict) == len(versions) == (1 if which == 'first' else 2)


def test_a_backup_that_meets_another_daemons_in_the_middle_changes_nothing(job, monkeypatch):
	# FAILS on 0.56.6: each with a state folder of its own holds the job's locks at once, and the second hands over the folder that the first has just made one of links
	seed_monitor(job, {'a.txt': 'first', 'b.txt': 'kept'})
	run_backup(job)
	one, other = Daemon(job), Daemon(job)
	other.manifest.conn.execute('PRAGMA busy_timeout = 100')
	real, met = rv.do_reverb_backup, []
	def in_the_middle(*args, **kwargs):
		monkeypatch.setattr(rv, 'do_reverb_backup', real)
		monkeypatch.setattr(rv, 'job_lock_path', lambda *lock: str(job.root) + '/other-' + lock[1])
		before = {name: sorted(os.listdir(os.path.join(job.job_vault, name))) for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)}
		with pytest.raises(sqlite3.OperationalError, match='database is locked'):
			other.back_up(OrderedDict([event_entry(job, 'b.txt', 'modify')]))
		met.append({name: sorted(os.listdir(os.path.join(job.job_vault, name))) for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)} == before)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'do_reverb_backup', in_the_middle)
	one.back_up(change(job, 'second'))
	one.manifest.close()
	other.manifest.close()
	assert met == [True] and numbers(job) == ['V0', 'V1'] and len(rv.get_vault_info(job.job_vault).vault_info_dict) == 2
