'''
The limits of a job's row: old versions go after a backup, by what it really took, and never below two; before one only in a job that has met a full disk, or where a batch that moves something wants more than is free, with what it wants counted in.
'''
import errno
import os
import shutil
import sqlite3
import stat
import subprocess
import types
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, run_do_backup
from tests.harness import SeenControl, committed_versions, counted, event_entry, met_a_full_disk, run_backup, seed_monitor, wanted, wants_of_the_batches
from tests.test_full_disk import MIB, attempt, clock, free, full_disk, image, job as small_job, small  # noqa: F401 (fixtures)
from tests.test_names_in_case import Vault
from tests.test_r_scan import held_history_lock

pytestmark = pytest.mark.unit

HALF_MIB = 1 << 19


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def numbers(job) -> list:
	return [rv.vault_version_number(os.path.basename(path)) for path in committed_versions(job)]


def change(job, text, name='a.txt') -> OrderedDict:
	'''The batch of name written with text.'''
	seed_monitor(job, {name: text})
	return OrderedDict([event_entry(job, name, 'modify')])


def seeded(job, count, text='0'):
	'''count versions of a.txt, each of another text of the same length, beside a file that stays.'''
	seed_monitor(job, {'a.txt': text, 'b.txt': 'b'})
	run_backup(job)
	for n in range(1, count):
		run_backup(job, change(job, chr(ord('0') + n) * len(text)))
	assert numbers(job) == list(range(count))


def lines_of(monkeypatch) -> list:
	'''(message, whether it is a WARNING) of each line from now on.'''
	seen, real = [], rv.backuperTeeLogToTl
	def tee(path, message, **kwargs):
		seen.append((message, bool(kwargs.get('warning'))))
		return real(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', tee)
	return seen


def sparse(job, name='disk.img'):
	'''A file of 100 MiB of which 1 MiB is written.'''
	with open(os.path.join(job.monitor, name), 'wb') as f:
		f.write(os.urandom(MIB))
		f.truncate(100 * MIB)


class Cut(BaseException):
	'''A backup cut where a test raises it.'''


def cut(*args, **kwargs):
	raise Cut()


def next_backup(place, info, entries, **options) -> tuple:
	'''One backup given info, what the one before handed on: (what it hands on, whether it committed).'''
	info, manifest, committed = rv.do_backup(entries, job_name=place.job_name, monitor_path=place.monitor, vault_path=place.vault, vaultInfo=info,
		**{**dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0'), **options})
	manifest.close()
	return info, committed


# ---- after the commit

def test_keep_n_holds_that_many_after_each_backup_and_one_more_while_it_runs(job, monkeypatch):
	# FAILS on 0.56.11: the oldest went before the batch, so [2, 3, 3] while they ran
	seeded(job, 1)
	during, place = [], rv.place_change_list
	monkeypatch.setattr(rv, 'place_change_list', lambda *args, **kwargs: during.append(len([name for name in os.listdir(job.job_vault) if rv.is_version_folder_name(name)])) or place(*args, **kwargs))
	after = []
	for n in range(1, 6):
		run_backup(job, change(job, f'text {n}'), keep_n_versions=3)
		after.append(numbers(job))
	assert during == [2, 3, 4, 4, 4]
	assert after == [[0, 1], [0, 1, 2], [1, 2, 3], [2, 3, 4], [3, 4, 5]]


@pytest.mark.parametrize('options', [dict(keep_n_versions=2), dict(backup_size_limit='600Ki'), dict(backup_size_limit='i1')], ids=['keep_n', 'size', 'inodes'])
@pytest.mark.parametrize('how', ['fails', 'is_stopped', 'changes_nothing'])
def test_a_batch_that_makes_no_version_removes_none(job, monkeypatch, how, options):
	# FAILS on 0.56.11 for one that fails: the older versions went for it
	seeded(job, 4, '0' * HALF_MIB)
	entries = OrderedDict() if how == 'changes_nothing' else change(job, 'z' * HALF_MIB)
	finish = rv.finish_copies
	def failing(*args, **kwargs):
		if how == 'fails':
			raise rv.JobFailure('a copy failed')
		rv.GREEN_LIGHT.clear()
		return finish(*args, **kwargs)
	monkeypatch.setattr(rv, 'finish_copies', failing)
	if how == 'fails':
		with pytest.raises(rv.JobFailure, match='a copy failed'):
			next_backup(job, None, entries, **options)
	else:
		assert next_backup(job, None, entries, **options)[1] is (how == 'changes_nothing')
	rv.GREEN_LIGHT.set()
	assert numbers(job) == [0, 1, 2, 3]
	if how != 'changes_nothing':
		# and the next one, which commits, lets them go
		monkeypatch.setattr(rv, 'finish_copies', finish)
		run_backup(job, **options)
		assert numbers(job) == [3, 4]


def test_a_stop_between_the_commit_and_the_prune_leaves_it_to_the_next_backup(job, monkeypatch):
	seeded(job, 3)
	place = rv.place_change_list
	def placing(*args, **kwargs):
		place(*args, **kwargs)
		rv.GREEN_LIGHT.clear()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'place_change_list', placing)
		info, committed = next_backup(job, None, change(job, 'last'), keep_n_versions=2)
	rv.GREEN_LIGHT.set()
	assert committed is True and numbers(job) == [0, 1, 2, 3] == list(info.vault_info_dict)
	next_backup(job, info, change(job, 'more'), keep_n_versions=2)
	assert numbers(job) == [3, 4]


def test_a_stop_while_a_prune_looks_at_the_vault_removes_nothing(job, monkeypatch):
	# FAILS where the rename goes on: between the limits' own look and the removal the prune lists staging and waits for the database, and a stop begins no removal, nor says one
	seeded(job, 3)
	lines = lines_of(monkeypatch)
	look, place, placed = rv.VaultManifest.begin, rv.place_change_list, []
	def placing(*args, **kwargs):
		place(*args, **kwargs)
		placed.append(1)
	def looking(*args, **kwargs):
		if placed:
			rv.GREEN_LIGHT.clear()
		return look(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'place_change_list', placing)
		patched.setattr(rv.VaultManifest, 'begin', looking)
		committed = next_backup(job, None, change(job, 'last'), keep_n_versions=2)[1]
	rv.GREEN_LIGHT.set()
	assert committed is True and numbers(job) == [0, 1, 2, 3] and not [line for line, _ in lines if 'removing the oldest version' in line]


def test_a_kill_at_any_step_of_the_prunes_after_a_commit_costs_no_version_that_is_kept(job, tmp_path, monkeypatch):
	# from the commit on: the new version stands, the two newest read whole, and the next start's scan and backup end with these limits kept
	seeded(job, 4)
	seed_monitor(job, {'a.txt': 'last'})
	kept, killed = str(tmp_path / 'kept'), 0
	subprocess.run(['cp', '-a', job.vault, kept], check=True)
	for point in range(1, 400):
		if not in_child(job, point, lambda: run_do_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]), dict(keep_n_versions=2)), kind='kill_run', deadline=CHILD_ANSWER_SECONDS).killed:
			break
		if os.path.basename(os.readlink(os.path.join(job.job_vault, 'current_version'))).startswith('V4--'):
			killed += 1
			info = rv.get_vault_info(job.job_vault)
			assert list(info.vault_info_dict)[-2:] == [3, 4] and info.tree is None, point
			read = [open(os.path.join(entry.path, 'a.txt')).read() for entry in list(info.vault_info_dict.values())[-2:]]
			assert read == ['3', 'last'], point
			seed_monitor(job, {'a.txt': 'after'})
			run_backup(job, keep_n_versions=2)
			assert numbers(job) == [4, 5] and os.listdir(rv.staging_path(job.job_vault)) == [], point
			seed_monitor(job, {'a.txt': 'last'})
		subprocess.run(['rm', '-rf', job.vault], check=True)
		subprocess.run(['cp', '-a', kept, job.vault], check=True)
	assert killed >= 6 and numbers(job) == [3, 4]


def test_a_history_that_reads_the_vault_puts_the_prunes_off_to_the_next_backup(job, monkeypatch):
	seeded(job, 3)
	lines, fd = lines_of(monkeypatch), held_history_lock(job)
	try:
		info, _ = next_backup(job, None, change(job, 'one more'), keep_n_versions=2)
	finally:
		os.close(fd)
	assert numbers(job) == [0, 1, 2, 3]
	assert [line for line, _ in lines if line.startswith('Postponing')] == ['Postponing removal of the oldest version: history or a restore is reading the vault']
	next_backup(job, info, change(job, 'and one more'), keep_n_versions=2)
	assert numbers(job) == [3, 4] and not [line for line, warned in lines if warned]
	assert len([line for line, _ in lines if 'removing the oldest version' in line]) == 4


@pytest.mark.parametrize('met', ['after_the_commit', 'before_the_batch'])
def test_a_version_removed_by_hand_ends_the_look_and_the_next_backup_scans(job, monkeypatch, met):
	# FAILS where the prune that cannot remove it is one line: the version stayed the oldest in memory, and no version went any more until a restart
	seeded(job, 3)
	info, _ = next_backup(job, None, change(job, 'x'), keep_n_versions=3)
	assert numbers(job) == [1, 2, 3]
	shutil.rmtree(committed_versions(job)[0])
	lines = lines_of(monkeypatch)
	if met == 'before_the_batch':
		# the attempt fails once, with one line, and the next one scans
		with pytest.raises(rv.JobFailure, match='is not there to remove'):
			next_backup(job, info, change(job, 'y'), keep_n_versions=2, job=met_a_full_disk(job))
		info = None
	else:
		info, committed = next_backup(job, info, change(job, 'y'), keep_n_versions=3)
		assert committed is True and len([line for line, warned in lines if warned and line.startswith('The backup is made, but ')]) == 1
	lines.clear()
	next_backup(job, info, change(job, 'z'), keep_n_versions=3)
	assert numbers(job) == ([3, 4, 5] if met == 'after_the_commit' else [2, 3, 4]) and not [line for line, warned in lines if warned]


def test_a_removal_that_a_kill_cuts_short_is_in_the_log(job, monkeypatch):
	# FAILS where the line comes once the version went: V0 is gone, its change list left, and the next start says that its folder does not exist, with nothing before it that says why
	seeded(job, 3)
	lines = lines_of(monkeypatch)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'remove_staged', cut)
		with pytest.raises(Cut):
			next_backup(job, None, change(job, 'x'), keep_n_versions=3)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2, 3]
	assert 'The vault holds 4 versions (limit 3): removing the oldest version' in [line for line, _ in lines]


@pytest.mark.parametrize('error', [errno.EIO, errno.EUCLEAN])
def test_an_oldest_version_that_no_look_reaches_fails_no_backup(job, monkeypatch, error):
	# FAILS where a look that fails is taken for a folder that is not there: each backup of a job that has met a full disk then failed, with a damaged folder of an old version in its vault
	seeded(job, 3)
	info, _ = next_backup(job, None, change(job, 'x'))
	oldest, lines = committed_versions(job)[0], lines_of(monkeypatch)
	def refusing(call):
		def refused(path, *args, **kwargs):
			if path == oldest:
				raise OSError(error, os.strerror(error), path)
			return call(path, *args, **kwargs)
		return refused
	for name in ('lstat', 'rename'):
		monkeypatch.setattr(os, name, refusing(getattr(os, name)))
	control = met_a_full_disk(job)
	for text in ('yy', 'zzz'):
		info, committed = next_backup(job, info, change(job, text), keep_n_versions=3, job=control)
		assert committed is True
	assert numbers(job) == [0, 1, 2, 3, 4, 5] and [line for line, _ in lines if line.startswith(f'Cannot remove the oldest version {oldest}: ')]


@pytest.mark.parametrize('what', ['a_disk_out', 'a_failed_flush', 'a_look', 'a_locked_database', 'anything_else'])
def test_a_prune_after_the_commit_that_fails_is_one_warning_and_the_next_backup_makes_it(job, fake_pool, monkeypatch, what):
	# FAILS where what the vault holds is handed on as it was: a prune whose flush failed has taken the version's folder, and each later one failed on it
	seeded(job, 3)
	disk, _ = branches = fake_pool.add(job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	lines, place = lines_of(monkeypatch), rv.place_change_list
	with monkeypatch.context() as patched:
		def placed(*args, **kwargs):
			place(*args, **kwargs)
			if what == 'a_disk_out':
				fake_pool.drop(disk)
			elif what == 'a_failed_flush':
				patched.setattr(rv, 'flush_vault_disks', lambda *args: ['/dev/sdz'])
			elif what == 'a_look':
				def failing(*args):
					raise rv.VersionLookError('the vault', OSError(errno.EIO, 'Input/output error'))
				patched.setattr(rv, 'prune_version', failing)
			elif what == 'a_locked_database':
				def locked(*args):
					raise sqlite3.OperationalError('database is locked')
				patched.setattr(rv.VaultManifest, 'begin', locked)
			else:
				patched.setattr(rv, 'prune_oldest', lambda *args, **kwargs: {}['nothing'])
		patched.setattr(rv, 'place_change_list', placed)
		control = rv.JobControl(job.job_name)
		control.start_attempt()
		info, committed = next_backup(job, None, change(job, 'last'), keep_n_versions=2, job=control)
	if what == 'a_disk_out':
		fake_pool.mount(disk)
	warned = [line for line, warning in lines if warning and line.startswith('The backup is made, but ')]
	assert committed is True and len(warned) == 1 and numbers(job)[-1] == 3 and control.no_room is False, lines
	assert open(os.path.join(committed_versions(job)[-1], 'a.txt')).read() == 'last'
	lines.clear()
	next_backup(job, info, change(job, 'more'), keep_n_versions=2)
	assert numbers(job) == [3, 4] and not [line for line, warning in lines if warning or 'Cannot remove' in line], lines


def test_a_first_version_over_its_limit_is_named_as_that(job, monkeypatch):
	lines = lines_of(monkeypatch)
	seed_monitor(job, {'a.txt': 'x' * HALF_MIB})
	version, = run_backup(job, backup_size_limit='100Ki')
	assert [line for line, warned in lines if warned] == [f'No older version is left within the Backup Size Limit: {os.path.basename(version)} alone takes 512.00 KiB (limit 100.00 KiB). '
		'To keep older versions, raise the limit or leave folders out (Skip List File)']


@pytest.mark.parametrize('limit', ['1200Ki', 'i5'])
def test_a_lowered_limit_lets_the_oldest_go_after_the_next_backup(job, limit):
	seeded(job, 5, '0' * HALF_MIB)
	run_backup(job, change(job, 'z' * HALF_MIB), backup_size_limit=limit)
	assert numbers(job) == [4, 5]


# ---- a job that has met a full disk, on a filesystem of 64 MiB

@pytest.mark.parametrize('restarted', [False, True])
def test_a_disk_with_no_room_for_one_version_more_fails_one_backup_and_not_each(small_job, restarted):
	# five versions of 12 MiB: the first try fails, the second lets the oldest go, and no later day fails
	job = small_job
	control = SeenControl(job.job_name)
	for day in range(5):
		image(job, 'x.img', 12 * MIB)
		assert attempt(job, control, keep_n_versions=5) is None
	assert numbers(job) == [0, 1, 2, 3, 4]
	image(job, 'x.img', 12 * MIB)
	why = attempt(job, control, keep_n_versions=5)
	assert full_disk(why) and control.no_room and numbers(job) == [0, 1, 2, 3, 4]
	# as any other failure: a minute, which is what its line and the row's documents promise
	assert control.least_delay == 0
	if restarted:
		# nothing is remembered: one try more fails, and the one after it goes on
		control = SeenControl(job.job_name)
		assert full_disk(attempt(job, control, keep_n_versions=5)) and control.least_delay == 0
	for day in range(5, 9):
		assert attempt(job, control, keep_n_versions=5) is None
		assert numbers(job) == list(range(day - 4, day + 1))
		image(job, 'x.img', 12 * MIB)


def filled(job, left):
	'''The small disk with all but left bytes of its free room taken by a file that no version holds.'''
	with open(os.path.join(job.vault, 'filler'), 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, free(job) - left)


def test_thousands_of_small_files_fail_one_backup_and_then_go_on(small_job):
	# FAILS where a file is counted by its length: 2,500 files of 100 bytes are 250 KB by their lengths and 10 MiB on the disk, so nothing went for them, at any attempt
	job, control = small_job, SeenControl(small_job.job_name)
	for _ in range(3):
		image(job, 'x.img', 8 * MIB)
		assert attempt(job, control, backup_size_limit='30Mi') is None
	filled(job, 8 * MIB)
	seed_monitor(job, {f'mail/{n}': 'm' * 100 for n in range(2500)})
	assert full_disk(attempt(job, control, backup_size_limit='30Mi')) and numbers(job) == [0, 1, 2]
	assert attempt(job, control, backup_size_limit='30Mi') is None and numbers(job)[-1] == 3 and len(numbers(job)) < 4


def test_a_large_file_after_versions_of_many_small_ones_gets_its_room(small_job):
	# FAILS where a batch that would not fit with every older version gone lets none go: these count their small files by length, far less than the blocks that they give back
	job, control = small_job, SeenControl(small_job.job_name)
	for day in range(4):
		# each version holds its 500 copies, 2 MiB on the disk and 50 KB by their lengths
		seed_monitor(job, {f'mail/{n}': f'{day} {n}'.ljust(100) for n in range(500)})
		assert attempt(job, control, backup_size_limit='20Mi') is None
	filled(job, 20 * MIB)
	image(job, 'large.img', 22 * MIB)
	assert full_disk(attempt(job, control, backup_size_limit='20Mi')) and numbers(job) == [0, 1, 2, 3]
	assert attempt(job, control, backup_size_limit='20Mi') is None and numbers(job) == [3, 4]


def test_a_batch_that_wants_more_than_it_takes_gets_its_room_at_the_second_try(small_job, monkeypatch):
	# a vault that compresses, stood in for by a count three times what the copies take. FAILS where such a count is held against what the older versions give back, and then counts for nothing
	job, control = small_job, SeenControl(small_job.job_name)
	for _ in range(3):
		image(job, 'x.img', 17 * MIB)
		assert attempt(job, control, backup_size_limit='60Mi') is None
	wants = rv.batch_wants
	def too_much(*args):
		size, inodes = wants(*args)
		return 3 * size, inodes
	monkeypatch.setattr(rv, 'batch_wants', too_much)
	image(job, 'x.img', 17 * MIB)
	assert full_disk(attempt(job, control, backup_size_limit='60Mi')) and numbers(job) == [0, 1, 2]
	assert attempt(job, control, backup_size_limit='60Mi') is None and numbers(job) == [2, 3]


@pytest.mark.parametrize('limit', [dict(keep_n_versions=4), dict(backup_size_limit='58Mi')], ids=['keep_n', 'size'])
def test_a_new_folder_of_large_files_in_place_of_yesterdays_fails_one_backup_and_not_each(small_job, limit):
	# FAILS where a batch counts what its events name: the watcher's names the new folder alone, so nothing went before the batch, and each filled the disk
	job, control = small_job, SeenControl(small_job.job_name)
	control.start_attempt()
	seed_monitor(job, {'k': 'k'})
	info, failed = None, 0
	for day in range(9):
		events = [event_entry(job, f'day{day}/', 'create')]
		os.mkdir(os.path.join(job.monitor, f'day{day}'))
		for part in 'ab':
			image(job, f'day{day}/{part}.img', 7 * MIB)
		if day:
			subprocess.run(['rm', '-rf', os.path.join(job.monitor, f'day{day - 1}')], check=True)
			events.insert(0, event_entry(job, f'day{day - 1}/', 'delete'))
		try:
			info, committed = next_backup(job, info, OrderedDict(events) if day else OrderedDict(), job=control, **limit)
		except rv.JobFailure:
			failed += 1
			info, committed = next_backup(job, None, OrderedDict(), job=control, **limit)
		assert committed is True
	assert failed == 1 and numbers(job)[-1] == 8 and len(numbers(job)) >= 3, numbers(job)


def test_two_versions_on_a_disk_with_no_room_for_a_third_go_down_to_one_before_the_backup(small_job):
	# 22 MiB each, of 64: the third finds no room with two there, within the limit
	job, control = small_job, SeenControl(small_job.job_name)
	for _ in range(2):
		image(job, 'x.img', 22 * MIB)
		assert attempt(job, control, backup_size_limit='80%') is None
	image(job, 'x.img', 22 * MIB)
	assert full_disk(attempt(job, control, backup_size_limit='80%')) and control.least_delay == 0 and numbers(job) == [0, 1]
	for n in (2, 3):
		assert attempt(job, control, backup_size_limit='80%') is None and numbers(job) == [n - 1, n]
		image(job, 'x.img', 22 * MIB)


@pytest.mark.parametrize('limit', [dict(backup_size_limit='90%'), dict(backup_size_limit='40Mi'), dict(keep_n_versions=4), dict(keep_n_versions=2)], ids=['90_percent', '40_MiB', 'keep_4', 'keep_2'])
def test_a_file_larger_than_the_whole_disk_costs_no_version(small_job, limit):
	# FAILS up to 0.56.11: all versions but the newest went for it, or the oldest by Keep N Versions, and the backup failed all the same
	job, control = small_job, SeenControl(small_job.job_name)
	for day in range(4):
		seed_monitor(job, {'a.txt': f'day {day}'})
		assert attempt(job, control, **limit) is None
	kept = numbers(job)
	image(job, 'huge.img', 100 * MIB)
	versions = lambda: [os.path.basename(path) for path in committed_versions(job)]
	before = versions()
	for _ in range(3):
		assert full_disk(attempt(job, control, **limit)) and versions() == before
	# once it is out the job goes on, and the limits are kept after that backup
	os.remove(os.path.join(job.monitor, 'huge.img'))
	seed_monitor(job, {'a.txt': 'the day after'})
	assert attempt(job, control, **limit) is None and len(versions()) == min(len(kept) + 1, limit.get('keep_n_versions', 99))


def test_a_vault_that_names_its_transfer_size_as_its_block_loses_no_version_for_small_files(job, monkeypatch):
	# FAILED before: an NFS mount names its write size, mostly 1 MiB, as its block, and each small file counted that much, so a batch that moves something let versions go that the limit keeps
	seeded(job, 4)
	os.rename(os.path.join(job.monitor, 'b.txt'), os.path.join(job.monitor, 'c.txt'))
	seed_monitor(job, {f'small/{number:02}': 'small' for number in range(60)})
	real = os.statvfs
	monkeypatch.setattr(os, 'statvfs', lambda path: types.SimpleNamespace(f_bsize=MIB, f_frsize=MIB, f_blocks=1000, f_bfree=40, f_bavail=40, f_files=0, f_ffree=0, f_favail=0, f_namemax=255) if path == job.job_vault else real(path))
	run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'move', 'b.txt'), event_entry(job, 'small/', 'create')]), backup_size_limit='30Mi')
	assert numbers(job) == [0, 1, 2, 3, 4]


def test_a_file_too_large_for_the_disk_lets_go_what_the_limit_says_and_one_that_is_gone_is_not_asked_for(small_job):
	job, control = small_job, SeenControl(small_job.job_name)
	for _ in range(3):
		image(job, 'x.img', 5 * MIB)
		assert attempt(job, control, backup_size_limit='90%') is None
	# less than the whole disk, and more than there is room for beside the newest version and the database
	for part in 'ab':
		image(job, f'large.{part}', 30 * MIB)
	# the first try lets none go. The next ones count it, so the limit that it would pass lets all but the newest go, as in 0.56.11, though there would be no room with them all gone either
	assert full_disk(attempt(job, control, backup_size_limit='90%')) and numbers(job) == [0, 1, 2]
	for _ in range(2):
		assert full_disk(attempt(job, control, backup_size_limit='90%')) and numbers(job) == [2]
	for part in 'ab':
		os.remove(os.path.join(job.monitor, f'large.{part}'))
	image(job, 'x.img', 5 * MIB)
	assert attempt(job, control, backup_size_limit='90%') is None and numbers(job) == [2, 3]


def test_a_second_full_disk_in_a_row_waits_by_what_the_copies_took(small_job, clock):
	job, control = small_job, SeenControl(small_job.job_name)
	for _ in range(2):
		image(job, 'x.img', 5 * MIB)
		assert attempt(job, control) is None
	for part in 'ab':
		image(job, f'large.{part}', 40 * MIB)
	clock[0] = 600
	assert full_disk(attempt(job, control)) and control.least_delay == 0
	clock[0] = 600
	assert full_disk(attempt(job, control)) and 4 * 3600 <= control.least_delay < 5 * 3600


def test_a_limit_lowered_on_a_disk_with_no_byte_left_makes_the_room(small_job):
	# FAILS where what a look found of rooms is stored before a version goes: that write failed at each attempt, and nothing went
	job, control = small_job, SeenControl(small_job.job_name)
	for _ in range(4):
		image(job, 'x.img', 6 * MIB)
		assert attempt(job, control) is None
	image(job, 'x.img', 6 * MIB)
	# full to the last byte
	filler = os.open(os.path.join(job.vault, 'filler'), os.O_WRONLY | os.O_CREAT)
	os.posix_fallocate(filler, 0, free(job))
	os.close(filler)
	assert free(job) == 0
	why = attempt(job, control, backup_size_limit='16Mi')
	assert full_disk(why) and control.least_delay == 0 and numbers(job) == [0, 1, 2, 3], why
	assert attempt(job, control, backup_size_limit='16Mi') is None
	assert numbers(job)[-1] == 4 and len(numbers(job)) == 2


@pytest.mark.parametrize('limit, left', [(dict(keep_n_versions=3), [1, 2, 3]), (dict(backup_size_limit='1200Ki'), [2, 3]), (dict(), [0, 1, 2, 3])], ids=['keep_n', 'size', 'none'])
def test_a_version_whole_but_for_its_commit_on_a_full_disk_is_kept_and_so_are_the_limits(job, monkeypatch, limit, left):
	# FAILS where only a commit of the batch's own lets old versions go: the next attempt lists the vault in the database anew, on a disk with no room for it, at every attempt before anything went
	seeded(job, 3, '0' * HALF_MIB)
	def full(*args, **kwargs):
		error = sqlite3.OperationalError('database or disk is full')
		error.sqlite_errorcode = sqlite3.SQLITE_FULL
		raise error
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'set_layout', full)
		with pytest.raises(sqlite3.OperationalError):
			next_backup(job, None, change(job, 'z' * HALF_MIB), job=control, **limit)
	assert numbers(job) == left and control.no_room and control.least_delay == 0
	assert open(os.path.join(committed_versions(job)[-1], 'a.txt')).read() == 'z' * HALF_MIB
	next_backup(job, None, change(job, 'y' * HALF_MIB), job=control, **limit)
	assert numbers(job)[-1] == 4 and len(numbers(job)) == {3: 3, 2: 2, 4: 5}[len(left)]


@pytest.mark.parametrize('limit, much, at_the_batch, after', [(dict(), (8 << 20, 1 << 50), 4, 5), (dict(keep_n_versions=4), (8 << 20, 1), 3, 4), (dict(keep_n_versions=2), (8 << 20, 1), 1, 2),
	(dict(backup_size_limit='4Mi'), (8 << 20, 1), 1, 2), (dict(backup_size_limit='i1000'), (1, 1 << 50), 1, 2), (dict(backup_size_limit='4Mi'), (1, 1 << 50), 4, 5)],
	ids=['none', 'keep_4', 'keep_2', 'bytes', 'inodes', 'inodes_under_a_size_limit'])
def test_what_may_not_fit_goes_by_the_limits_down_to_one(job, monkeypatch, limit, much, at_the_batch, after):
	# what a batch wants is not exact, and neither is what the older versions would give back, so no sum of the two keeps what a limit lets go: down to one, as in 0.56.11
	seeded(job, 4, '0' * HALF_MIB)
	monkeypatch.setattr(rv, 'batch_wants', lambda *args: much)
	met, hand_over = [], rv.hand_over
	monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: met.append(len(numbers(job))) or hand_over(*args, **kwargs))
	info, committed = next_backup(job, None, change(job, 'z' * HALF_MIB), job=met_a_full_disk(job), **limit)
	assert committed is True and met == [at_the_batch] and numbers(job) == list(range(5 - after, 5))


@pytest.mark.parametrize('much, limit, met_with', [(('the disk', 1), dict(backup_size_limit='4Mi'), 1), (('more', 1), dict(backup_size_limit='4Mi'), 4), (('more', 1), dict(keep_n_versions=2), 4),
	((1, 1 << 50), dict(backup_size_limit='i1000'), 1), ((1, 1), dict(backup_size_limit='4Mi'), 4)], ids=['more_bytes', 'more_than_the_disk', 'more_than_the_disk_and_keep_2', 'more_inodes', 'it_fits'])
def test_a_batch_that_moves_something_and_wants_more_than_is_free_has_the_limits_kept_first(job, monkeypatch, much, limit, met_with):
	# in a job that met no full disk: the limits are asked before the batch only where it wants more than is free, in bytes or in inodes. No version goes before one that is larger than the whole disk
	seeded(job, 4, '0' * HALF_MIB)
	disk = os.statvfs(job.vault)
	much = ({'the disk': disk.f_blocks * disk.f_frsize, 'more': disk.f_blocks * disk.f_frsize + 1}.get(much[0], much[0]), much[1])
	if much[1] > much[0] and not os.statvfs(job.vault).f_files:
		pytest.skip('a filesystem with no count of its inodes')
	monkeypatch.setattr(rv, 'batch_wants', lambda *args: much)
	os.rename(os.path.join(job.monitor, 'b.txt'), os.path.join(job.monitor, 'c.txt'))
	met, hand_over = [], rv.hand_over
	monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: met.append(len(numbers(job))) or hand_over(*args, **kwargs))
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	info, committed = next_backup(job, rv.get_vault_info(job.job_vault), OrderedDict([event_entry(job, 'c.txt', 'move', 'b.txt')]), job=control, **limit)
	assert committed is True and met == [met_with]


def test_a_disk_that_gives_no_size_of_its_own_has_the_limits_kept_before_a_batch(job, monkeypatch):
	# as a FUSE filesystem without one: nothing can be larger than it, and a full one has to let versions go all the same
	seeded(job, 4, '0' * HALF_MIB)
	real, met, hand_over = os.statvfs, [], rv.hand_over
	monkeypatch.setattr(os, 'statvfs', lambda path: types.SimpleNamespace(f_bsize=4096, f_frsize=4096, f_blocks=0, f_bfree=0, f_bavail=0, f_files=0, f_ffree=0, f_favail=0, f_namemax=255) if path == job.job_vault else real(path))
	monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: met.append(len(numbers(job))) or hand_over(*args, **kwargs))
	_, committed = next_backup(job, None, change(job, 'z' * HALF_MIB), job=met_a_full_disk(job), keep_n_versions=2)
	assert committed is True and met == [1]


def no_statfs(path):
	raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS), path)


@pytest.mark.parametrize('answer', [no_statfs, lambda path: os.statvfs_result((0,) * 10)], ids=['no statfs', 'all zeros'])
def test_a_vault_that_does_not_say_how_full_it_is_takes_a_batch_that_moves_something(job, monkeypatch, answer):
	# some FUSE filesystems answer no statfs(2), and some answer zeros, the size of a block among them
	seeded(job, 4, '0' * HALF_MIB)
	real, met, hand_over = os.statvfs, [], rv.hand_over
	monkeypatch.setattr(os, 'statvfs', lambda path: answer(path) if path == job.job_vault else real(path))
	monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: met.append(len(numbers(job))) or hand_over(*args, **kwargs))
	os.rename(os.path.join(job.monitor, 'b.txt'), os.path.join(job.monitor, 'c.txt'))
	seed_monitor(job, {'new.txt': 'new'})
	entries = OrderedDict([event_entry(job, 'c.txt', 'move', 'b.txt'), event_entry(job, 'new.txt', 'create')])
	# nobody says that the disk is full, so the limits are kept after the batch alone: one that failed would have cost its versions else
	_, committed = next_backup(job, None, entries, keep_n_versions=2)
	assert committed is True and met == [4] and len(numbers(job)) == 2


def test_a_vault_that_fails_to_say_how_full_it_is_fails_the_attempt_and_loses_no_version(job, monkeypatch):
	# only "no statfs(2)" reads as no size: after any other error nothing is known of the room
	seeded(job, 4)
	def dying(path):
		if path == job.job_vault:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	real = os.statvfs
	monkeypatch.setattr(os, 'statvfs', dying)
	os.rename(os.path.join(job.monitor, 'b.txt'), os.path.join(job.monitor, 'c.txt'))
	with pytest.raises(OSError):
		next_backup(job, None, OrderedDict([event_entry(job, 'c.txt', 'move', 'b.txt')]), keep_n_versions=2)
	assert numbers(job) == [0, 1, 2, 3]


def test_a_list_named_before_a_look_pushes_no_version_out_before_a_batch(job):
	# the newest list counts a sparse image's length, its row what its copy takes once a look came: five versions within 40 MiB stay
	info = None
	for n in range(4):
		seed_monitor(job, {'a.txt': f'text {n}'})
		if n == 3:
			sparse(job)
		info, _ = next_backup(job, info, OrderedDict(), backup_size_limit='40Mi')
	assert rv.get_vault_info(job.job_vault).vault_info_dict[3].size > 99 * MIB
	seed_monitor(job, {'a.txt': 'more'})
	_, committed = next_backup(job, None, OrderedDict(), job=met_a_full_disk(job), backup_size_limit='40Mi')
	assert committed and numbers(job) == [0, 1, 2, 3, 4]


def rows(job):
	with sqlite3.connect(f'file:{os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)}?mode=ro', uri=True) as conn:
		found = conn.execute('SELECT * FROM entries ORDER BY path').fetchall(), sorted(conn.execute('SELECT * FROM meta'))
	conn.close()
	return found


@pytest.mark.parametrize('limit', ['3Mi', '40Mi'])
def test_a_roll_forward_cut_after_its_prune_leaves_the_rows_as_it_found_them(job, monkeypatch, limit):
	# the transaction of a roll-forward is its caller's: the prune before the batch neither ends it nor commits what it holds, whether a version goes (3 MiB) or not
	info = None
	for n in range(4):
		seed_monitor(job, {'a.txt': f'text {n}', 'b.txt': f'b {n}', 'c.txt': 'c'})
		image(job, 'x.img', MIB)
		info, _ = next_backup(job, info, OrderedDict())
	seed_monitor(job, {'a.txt': 'changed'})
	os.chmod(os.path.join(job.monitor, 'c.txt'), 0o600)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_copies', cut)
		with pytest.raises(Cut):
			next_backup(job, None, OrderedDict())
	found, seen = rows(job), []
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'do_reverb_backup', lambda entries, folder, only, manifest, *args, **kwargs: seen.append(manifest.in_transaction) or cut())
		with pytest.raises(Cut):
			next_backup(job, None, OrderedDict(), backup_size_limit=limit, job=met_a_full_disk(job))
	assert seen == [True] and rows(job) == found
	assert (len(numbers(job)) < 4) is (limit == '3Mi')
	_, committed = next_backup(job, None, OrderedDict())
	assert committed


@pytest.mark.parametrize('how', ['it_goes', 'an_error'])
def test_no_transaction_is_left_open_once_a_backup_is_made(job, monkeypatch, how):
	# one left open makes another daemon, or the next statement, wait on this one for as long as the job is idle
	info = None
	for n in range(4):
		seed_monitor(job, {'a.txt': f'text {n}'})
		if n == 3 and how == 'an_error':
			def failing(*args, **kwargs):
				raise rv.JobFailure('no')
			monkeypatch.setattr(rv, 'prune_version', failing)
		info, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info, only_sync_attributes=True, keep_n_versions=2, backup_size_limit='0')
		assert committed and not manifest.in_transaction, n
		manifest.close()


def test_over_a_lost_database_the_newest_version_counts_what_its_files_take(job, monkeypatch, fake_pool):
	# pin: a roll-forward lists the rows again before the limits are asked, so the newest version counts what its files take there too, not the length of a sparse image that its list's name holds where no look
	# had come. On a pool, where the tree keeps what the cut batch made
	branches = fake_pool.add(job.vault, ['a', 'b'])
	for branch in branches:
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	seeded(job, 3)
	sparse(job)
	run_backup(job)
	assert rv.get_vault_info(job.job_vault).vault_info_dict[3].size > 99 * MIB
	seed_monitor(job, {'a.txt': 'four'})
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_copies', cut)
		with pytest.raises(Cut):
			next_backup(job, None, OrderedDict())
	os.truncate(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 0)
	# the pool's disks are asked for the link, which vouches for the cut
	os.symlink(os.readlink(os.path.join(job.job_vault, 'current_version')), os.path.join(branches[0], job.job_name, 'current_version'))
	_, committed = next_backup(job, None, OrderedDict(), job=met_a_full_disk(job), backup_size_limit='40Mi')
	assert committed and numbers(job) == [0, 1, 2, 3, 4]


@pytest.mark.parametrize('room', ['too_little', 'enough'])
@pytest.mark.parametrize('how', ['events', 'a_comparison_after_a_stop'])
def test_a_folder_moved_in_a_batch_that_the_disk_has_no_room_for_is_not_copied(small_job, monkeypatch, how, room):
	# three versions, 19 MiB free, or 27; the batch moves a folder of 20, writes 8 anew and adds 16. A comparison's, which knows no moves, fails once where there is too little
	job, control = small_job, SeenControl(small_job.job_name)
	control.start_attempt()
	os.makedirs(os.path.join(job.monitor, 'big'))
	image(job, 'big/a.img', 20 * MIB)
	info = None
	for size in (0 if room == 'enough' else 8, 8, 8):
		image(job, 'x.img', size * MIB)
		info, committed = next_backup(job, info, OrderedDict(), job=control, keep_n_versions=4)
		assert committed is True
	inode = os.lstat(os.path.join(committed_versions(job)[-1], 'big', 'a.img')).st_ino
	os.rename(os.path.join(job.monitor, 'big'), os.path.join(job.monitor, 'moved'))
	image(job, 'x.img', 8 * MIB)
	image(job, 'new.img', 16 * MIB)
	met, hand_over = [], rv.hand_over
	monkeypatch.setattr(rv, 'hand_over', lambda *args, **kwargs: met.append(numbers(job)) or hand_over(*args, **kwargs))
	entries = [event_entry(job, 'moved/', 'move', 'big/'), event_entry(job, 'x.img', 'modify'), event_entry(job, 'new.img', 'create')] if how == 'events' else []
	fails = room == 'too_little' and not entries
	if fails:
		with pytest.raises(rv.JobFailure, match='No space left on device'):
			next_backup(job, None, OrderedDict(), job=control, keep_n_versions=3)
		assert numbers(job) == [0, 1, 2]
	next_backup(job, info if entries else None, OrderedDict(entries), job=control, keep_n_versions=3)
	# a roll-forward has no hand-over
	assert control.no_room is fails and met == [[1, 2] if room == 'too_little' and entries else [0, 1, 2]] and numbers(job) == [1, 2, 3]
	assert os.lstat(os.path.join(committed_versions(job)[-1], 'moved', 'a.img')).st_ino == inode


@pytest.mark.parametrize('how', ['a_folder', 'one_that_keeps_its_name', 'two_folders'])
def test_what_was_moved_in_a_batch_that_met_a_full_disk_is_linked_by_a_later_attempt(small_job, monkeypatch, how):
	# FAILS where a roll-forward copies whole what the cut batch moved, on a disk whose free room says too much (a pool of nearly full disks, a quota): 23 or 29 MiB wanted, 13 free with every version gone that
	# Keep N lets go, at every attempt. The batch wants 11: after one failure all of it is there, and no copy of a moved file
	job, control = small_job, SeenControl(small_job.job_name)
	control.start_attempt()
	def at(*parts):
		return os.path.join(job.monitor, *parts)
	for name in ('big', 'foo'):
		os.makedirs(at(name))
	image(job, 'big/a.img', 12 * MIB)
	image(job, 'foo/b.img', 6 * MIB)
	image(job, 'old.img', MIB)
	info = None
	for _ in range(3):
		image(job, 'x.img', 4 * MIB)
		info, _ = next_backup(job, info, OrderedDict(), job=control, keep_n_versions=3)
	inodes = {name: os.lstat(os.path.join(committed_versions(job)[-1], *name.split('/'))).st_ino for name in ('big/a.img', 'foo/b.img')}
	with open(os.path.join(job.vault, 'filler'), 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, free(job) - 9 * MIB)
	new = {'a_folder': 'big2', 'one_that_keeps_its_name': 'n/big', 'two_folders': 'big2'}[how]
	os.makedirs(os.path.dirname(at(new)), exist_ok=True)
	os.rename(at('big'), at(new))
	events = [event_entry(job, new + '/', 'move', 'big/')]
	if how != 'a_folder':
		os.remove(at('old.img'))
		events.append(event_entry(job, 'old.img', 'delete'))
	if how == 'one_that_keeps_its_name':
		events.insert(0, event_entry(job, 'n/', 'create'))
	if how == 'two_folders':
		os.rename(at('foo'), at('foo2'))
		events.append(event_entry(job, 'foo2/', 'move', 'foo/'))
	image(job, 'new.img', 7 * MIB)
	image(job, 'x.img', 4 * MIB)
	events += [event_entry(job, 'new.img', 'create'), event_entry(job, 'x.img', 'modify')]
	wants = rv.batch_wants
	monkeypatch.setattr(rv, 'batch_wants', lambda *args: wants(*args) if control.no_room else (0, 0))
	with pytest.raises(rv.JobFailure, match='No space left on device'):
		next_backup(job, info, OrderedDict(events), job=control, keep_n_versions=3)
	_, committed = next_backup(job, None, OrderedDict(), job=control, keep_n_versions=3)
	assert committed is True and numbers(job) == [1, 2, 3]
	newest = committed_versions(job)[-1]
	assert os.lstat(os.path.join(newest, new, 'a.img')).st_ino == inodes['big/a.img']
	assert os.lstat(os.path.join(newest, 'foo2' if how == 'two_folders' else 'foo', 'b.img')).st_ino == inodes['foo/b.img']


@pytest.mark.parametrize('events, asks', [([('a.txt', 'modify')], False), ([('a.txt', 'modify'), ('new/', 'create')], False), ([('a.txt', 'attrib')], False), ([('a.txt', 'modify'), ('b.txt', 'delete')], False), ([('c.txt', 'move', 'b.txt')], True)],
	ids=['a_change', 'a_new_folder', 'attributes', 'a_delete', 'a_move'])
def test_only_a_batch_that_moves_something_is_asked_what_it_wants(job, monkeypatch, events, asks):
	seeded(job, 2)
	seed_monitor(job, {'a.txt': 'changed', 'new/f': 'f'})
	if any(event[1] == 'delete' for event in events):
		os.remove(os.path.join(job.monitor, 'b.txt'))
	elif any(event[1] == 'move' for event in events):
		os.rename(os.path.join(job.monitor, 'b.txt'), os.path.join(job.monitor, 'c.txt'))
	asked, wants = [], rv.batch_wants
	monkeypatch.setattr(rv, 'batch_wants', lambda *args: asked.append(1) or wants(*args))
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	next_backup(job, rv.get_vault_info(job.job_vault), OrderedDict(event_entry(job, *event) for event in events), job=control)
	assert bool(asked) is asks and numbers(job) == [0, 1, 2]


# ---- what a batch wants

def test_a_batch_wants_nothing_for_what_the_vault_never_gets(job, monkeypatch):
	# a file that the daemon may not read, one too long for the vault, one that the skip list leaves out, one gone, a delete; a folder and a link take their own
	seed_monitor(job, {'secret': 's' * 6000, 'long': 'l' * 5000, 'd/in': 'i' * 3000, 'd/skipped.tmp': 't' * 5000, 'd/s/deep': 'd' * 100})
	os.symlink('nowhere', os.path.join(job.monitor, 'link'))
	os.makedirs(job.job_vault)
	os.chmod(os.path.join(job.monitor, 'secret'), 0)
	if os.access(os.path.join(job.monitor, 'secret'), os.R_OK):
		pytest.skip('root reads every file')
	monkeypatch.setattr(rv, 'LONG_FILE_FROM', 5000)
	monkeypatch.setattr(rv, 'refused_by_vault', lambda st, vault: errno.EFBIG if st.st_size == 5000 else None)
	entries = OrderedDict(event_entry(job, rel, event) for rel, event in (('secret', 'create'), ('long', 'modify'), ('d/', 'create'), ('gone', 'create'), ('old', 'delete'), ('link', 'create')))
	at = lambda *rels: [os.path.join(job.monitor, rel) for rel in rels]
	assert wanted(job, entries, skip_list=rv.SkipList(job.monitor, ['*.tmp'])) == counted(*at('d', 'd/in', 'd/s', 'd/s/deep', 'link'))


def test_a_batch_counts_a_folder_that_is_a_file_by_now_once(job):
	# the walk of the folder above meets what the event still names as a folder
	os.makedirs(job.job_vault)
	seed_monitor(job, {'d/x': 'x' * 5000})
	entries = OrderedDict([event_entry(job, 'd/', 'create'), event_entry(job, 'd/x/', 'create')])
	at = lambda *rels: [os.path.join(job.monitor, rel) for rel in rels]
	assert wanted(job, entries) == counted(*at('d', 'd/x'))


class ShowsOneBlock:
	'''The lstat of a file that shows 512 bytes of blocks: a source that keeps a small file's data in its inode, or a network mount, shows it so.'''
	def __init__(self, st):
		self.st = st

	def __getattr__(self, name):
		return 1 if name == 'st_blocks' else getattr(self.st, name)


def test_a_batch_wants_a_block_for_a_file_that_shows_less_than_a_copy_takes(job, monkeypatch):
	# FAILS where a file counts its own blocks: 100 bytes that show 512 are a whole block in the vault
	seed_monitor(job, {'small': 's' * 100})
	os.makedirs(job.job_vault)
	path, lstat = os.path.join(job.monitor, 'small'), os.lstat
	monkeypatch.setattr(os, 'lstat', lambda at, *args, **kwargs: ShowsOneBlock(lstat(at, *args, **kwargs)) if at == path else lstat(at, *args, **kwargs))
	assert wanted(job, OrderedDict([event_entry(job, 'small', 'create')])) == (os.statvfs(job.job_vault).f_frsize, 1)


def test_a_batch_wants_a_sparse_file_by_its_blocks(job):
	path = os.path.join(job.monitor, 'disk.img')
	os.makedirs(job.job_vault)
	with open(path, 'wb') as f:
		f.truncate(1 << 30)
		f.write(os.urandom(MIB))
	size, inodes = wanted(job, OrderedDict([event_entry(job, 'disk.img', 'create')]))
	assert inodes == 1 and MIB <= size < 4 * MIB and stat.S_ISREG(os.lstat(path).st_mode)


def test_a_batch_wants_nothing_for_a_name_that_the_vault_takes_for_one_that_stays(job, monkeypatch):
	# big.iso beside Big.iso, on a vault that takes the two for one, is never stored; counted, it would let old versions go at each backup of it
	vault = Vault(job, monkeypatch, 'casefold', {'Big.iso': 'x' * 5000, 'k': 'k'})
	seen = wants_of_the_batches(job, monkeypatch)
	vault.write({'big.iso': 'y' * 9000, 'k': 'more'})
	assert vault.attempt(('create', 'big.iso'), ('modify', 'k')) is True
	assert seen == [(4096, 1)]
