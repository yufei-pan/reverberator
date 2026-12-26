'''
A look by name into a vault on a mergerfs pool never takes "nothing there" from the pool alone: mergerfs answers so for what a disk that cannot read the folder holds. The sweep: a batch, or the start
after a cut before its i-th change of the vault, in which the k-th look by name (lstat, stat, readlink) at what v1 alone holds answers "nothing there": once, or with v1 failing that folder until the
attempt ends. Every version must read as it was made, and the job must finish a backup. A new look along these paths fails it, where tests/test_vault_reads.py names functions and not looks.

A part of the sweep runs by default. REVERB_LOOK_SWEEP=<n> runs the full one: every look of each batch and of the start after one cut in n changes (1: after every cut, about a million starts), with the
monitored folder left or put back and the database there or lost, in each set of names that v1 alone holds. At 7 it is some 150,000 starts.
'''
import errno
import os
import shutil
import subprocess
import sys
from collections import OrderedDict

import pytest

import reverberator as rv
from tests import test_vault_on_a_pool as base
from tests import version_view_ground_truth as view_truth
from tests.harness import committed_versions, event_entry, run_backup, seed_monitor, write_rule
from tests.test_pool_short_listing import A, B, FOLDER
from tests.test_r_scan import root_records
from tests.vault_oracle import check_vault, rows_match_vault, snapshot_tree, version_number

pytestmark = pytest.mark.unit

FULL = int(os.environ.get('REVERB_LOOK_SWEEP') or 0)
STATES = ('made_real', 'deleted', 'deleted_once_made_real', 'handed_over')
# the names that v1 holds alone, of the files and folders of photos and other: every one, a folder's one side, two names, and the links of photos
ALONE = {'every': lambda: Every(), 'a': lambda: set(A) | {'photos'}, 'names': lambda: {'a2', 'other'}, 'links': lambda: set(A) | set(B) | {'x', 'y'}}
# a batch looks few times and is cheap, a start after a cut is one of many: by default one cut in CUT_STEP changes and one look in every LOOK_STEP are taken, which still find each kind of the faults this
# sweep was written for, in about a minute on four workers
CUT_STEP = FULL or 37
LOOK_STEP, CUT_LOOK_STEP = (1, 1) if FULL else (3, 9)


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


class Every(set):
	'''v1 holds everything alone: v2 holds nothing.'''
	def __contains__(self, name):
		return True

	def intersection(self, other):
		return set(other)


class Looking(base.Mirrored):
	'''Mirrored, whose renames and times on a disk's place are of the view, which counts the changes of a batch for a cut before the i-th, and answers the k-th look at what v1 alone holds with "nothing there".'''
	def __init__(self, fake_pool, job, monkeypatch, alone):
		self.changes, self.cut_at, self.changing, self.dead = 0, 0, False, False
		self.looks, self.look_at, self.disk_too, self.found = 0, 0, False, None
		super().__init__(fake_pool, job, monkeypatch)
		self.alone = alone
		for name, paths in (('listdir', 1), ('statvfs', 1), ('rename', 2), ('utime', 1)):
			monkeypatch.setattr(os, name, self.on_view(getattr(os, name), paths))
		for name in ('rename', 'symlink', 'link', 'unlink', 'remove', 'rmdir', 'mkdir', 'utime'):
			monkeypatch.setattr(os, name, self.change(getattr(os, name)))
		monkeypatch.setattr(rv, 'flush_or_fail', self.change(rv.flush_or_fail))
		monkeypatch.setattr(rv.VaultManifest, 'commit', self.change(rv.VaultManifest.commit))
		for name in ('lstat', 'stat', 'readlink'):
			monkeypatch.setattr(os, name, self.short_look(getattr(os, name)))

	def asking(self, name=None):
		'As Mirrored.asking(), with the wrappers of this file passed over as the daemon\'s calls through them go.'
		frame, daemons = sys._getframe(1), False
		while frame is not None:
			file = frame.f_code.co_filename
			if file == rv.__file__:
				daemons = True
				if name is None or frame.f_code.co_name == name:
					return True
			elif os.path.dirname(file) == os.path.dirname(__file__) and file not in (base.__file__, __file__) and not daemons:
				return False
			frame = frame.f_back
		return False

	def on_view(self, real, paths):
		def call(*args, **kwargs):
			if args and not isinstance(args[0], int) and kwargs.get('dir_fd') is None and not self.mirroring and self.asking():
				args = list(args)
				for i in range(min(paths, len(args))):
					disk = self.disk_of(args[i])
					if disk is not None and self.place(args[i]) != self.disks[disk]:
						rel = os.path.relpath(self.place(args[i]), self.disks[disk])
						if disk == 'v2' and self.alone.intersection(rel.split('/')):
							raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), args[i])
						args[i] = os.path.join(self.top, rel)
						if disk == 'v1' and paths == 1 and self.bad and self.below_bad(args[i]):
							raise OSError(errno.EIO, os.strerror(errno.EIO), args[i])
			return real(*args, **kwargs)
		return call

	def below_bad(self, path):
		while len(path := os.path.dirname(path)) >= len(self.top):
			if self.number(path) in self.bad:
				return True
		return False

	def change(self, real):
		def call(*args, **kwargs):
			if self.changing and self.asking():
				if self.dead:
					raise base.Cut()
				self.changes += 1
				if self.changes == self.cut_at:
					self.dead = True
					raise base.Cut()
			return real(*args, **kwargs)
		return call

	def short_look(self, real):
		def call(path, *args, **kwargs):
			if self.look_at and not isinstance(path, int) and kwargs.get('dir_fd') is None and not self.mirroring:
				place = os.path.abspath(os.fsdecode(path))
				if place.startswith(self.top + '/') and self.asking():
					parts = place[len(self.top) + 1:].split('/')
					# below the version's folder, or the job's own: the job's folder lies on both disks
					alone = next((i for i in range(1, len(parts)) if parts[i] in self.alone), None)
					if alone is not None and self.number(place) is not None:
						self.looks += 1
						if self.looks == self.look_at:
							self.found = (real.__name__, '/'.join(parts[1:]))
							if self.disk_too:
								self.bad = {self.number(os.path.join(self.top, *parts[:alone]))}
							raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			return real(path, *args, **kwargs)
		return call


def cp(source, to):
	if os.path.lexists(to):
		shutil.rmtree(to)
	subprocess.run(['cp', '-a', source, to], check=True)


def wrong_of(job, made, before):
	'''What the committed versions read otherwise than they were made, as lines: V2 and later read as the monitored folder did when the batch began, the newest as it is now.'''
	numbers = [version_number(os.path.basename(path)) for path in committed_versions(job)]
	now = snapshot_tree(job.monitor)
	expected = {number: made[number] if number < 2 else now if number == numbers[-1] else before for number in numbers}
	lines = check_vault(job.job_vault, expected, set(), folder_times=False) + [str(line) for line in rows_match_vault(job.job_vault)]
	if numbers[0] != 0:
		lines.append(f'versions {numbers}')
	# a size short by what a disk would not tell, and what a later start takes out of staging or a private folder, are no version's
	return [line for line in lines if not any(words in line for words in ('its list should be', 'left in staging', 'left over in the job vault'))]


@pytest.mark.parametrize('at', ['batch', 'same', 'lost'] if not FULL else ['batch', 'same', 'back', 'lost'])
@pytest.mark.parametrize('alone', ALONE if FULL else ['every'])
@pytest.mark.parametrize('state', STATES)
def test_one_look_that_finds_nothing_loses_nothing(job, root_records, fake_pool, monkeypatch, state, alone, at):
	monkeypatch.setattr(view_truth, 'views_of', lambda job_vault: None)
	# thousands of starts in one test: neither their lines, which pytest would keep, nor the stand-in's record of listings
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda *args, **kwargs: None)
	pool = Looking(fake_pool, job, monkeypatch, ALONE[alone]())
	vault = base.Vault.__new__(base.Vault)
	vault.job, vault.state, vault.monkeypatch, vault.pool = job, state, monkeypatch, pool
	write_rule(job)
	seed_monitor(job, {**{f'{FOLDER}/{name}': f'the only copy of {name}' for name in A}, **{f'{FOLDER}/{name}': name for name in B}, 'other/x': 'x'})
	run_backup(job)
	made = {0: snapshot_tree(job.monitor)}
	seed_monitor(job, {'other/y': 'y'})
	run_backup(job)
	made[1] = snapshot_tree(job.monitor)
	kept = os.path.join(os.path.dirname(job.root.rstrip('/')), os.path.basename(job.root) + '-kept')
	os.makedirs(kept, exist_ok=True)
	cp(job.vault, f'{kept}/vault')
	cp(job.monitor, f'{kept}/monitor-before')
	entries = base.changes(job, state)
	if state == 'made_real':
		seed_monitor(job, {f'{FOLDER}/n1': 'new'})
		entries.update([event_entry(job, f'{FOLDER}/n1', 'create')])
	cp(job.monitor, f'{kept}/monitor')
	before = snapshot_tree(job.monitor)
	wrong, starts = [], 0

	def one(look_at, disk_too, batch):
		nonlocal starts
		cp(f'{kept}/cut', job.vault)
		rv.VAULTS_WITH_VERSIONS.clear()
		pool.asked.clear()
		pool.listed.clear()
		pool.look_at, pool.looks, pool.disk_too, pool.found, pool.bad = look_at or 10 ** 9, 0, disk_too, None, set()
		failures = []
		for _ in range(4):
			try:
				run_backup(job, None if batch is None else OrderedDict(batch))
				break
			except Exception as e:
				failures.append(str(e)[-200:])
			batch = None
			if pool.found:
				pool.bad = set()
		looks, pool.look_at, pool.bad = pool.looks, 0, set()
		starts += 1
		lines = wrong_of(job, made, before) if len(failures) < 4 else ['no backup in four attempts']
		view_truth.WRONG.clear()
		if lines:
			wrong.append((cut, look_at, disk_too, pool.found, lines[:2], failures[:1]))
		return looks, bool(lines)

	cut = 0
	while True:
		cp(f'{kept}/vault', job.vault)
		cp(f'{kept}/monitor', job.monitor)
		if at != 'batch':
			cut += CUT_STEP if cut else 1
			pool.look_at = 0
			pool.changes, pool.cut_at, pool.dead, pool.changing = 0, cut, False, True
			try:
				run_backup(job, OrderedDict(entries))
				ended = True
			except base.Cut:
				ended = False
			pool.changing = pool.dead = False
			view_truth.WRONG.clear()
			if ended:
				break
			if at == 'back':
				cp(f'{kept}/monitor-before', job.monitor)
			if at == 'lost':
				if not os.path.exists(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)):
					continue
				base.lose_the_manifest(job)
				open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()
		cp(job.vault, f'{kept}/cut')
		first = entries if at == 'batch' else None
		# with no look short, to count them; where that is wrong already there is nothing to learn from the others
		looks, broken = one(0, False, first)
		for look_at in () if broken else range(1, looks + 1, LOOK_STEP if at == 'batch' else CUT_LOOK_STEP):
			for disk_too in (False, True):
				one(look_at, disk_too, first)
		if at == 'batch':
			break
	# v1 holding all alone, every case has looks to fault; with fewer names alone a batch can have none
	assert (starts > 1 or alone != 'every') and not wrong, f'{len(wrong)} of {starts} starts went wrong, as {wrong[:3]}'
