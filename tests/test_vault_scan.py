'''
The vault scan (get_vault_info(), which the job runs before any write) deletes nothing unless it is certain (Task 2b):
any error fails the scan as a whole, no partial or empty view reaches a backup, change lists are matched to their
folders by name before any parse, and duplicate version numbers fail the scan. haiku9 p1's inputs.
'''
import errno
import shutil
import subprocess
import sys
import os
import re
import threading
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import OPTIONS, put_text
from tests.harness import create_job, daemon, listed_folder, seed_monitor, run_backup, event_entry, write_committed_version, write_incomplete_version
from tests.test_log_text import alerting_lines
from tests.test_r_scan import (KEPT, Listed, a_change_backed_up, cut_batch, cut_first_backup_after_its_commit, cut_in_its_lists_write, done_as_printed, empty_manifest,
	folder_not_shown, folder_of, kept_versions_wrong, list_of, new_folder, no_change_list, no_version_folder_on_a_pool, not_at_its_name, not_vouched,
	opened_manifest, privates, refused_at_both_doors, refused_once_over_its_open, root_records, scanned, told, two_versions, v4_cut_beside_v3_removed, zero_list)
from tests.vault_oracle import check_vault, snapshot_tree

pytestmark = pytest.mark.unit


def three_versions(tmp_path):
	'''V0 holding D/secret and keep, then V1 and V2, each modifying keep: V0 and V1 forward D/secret to V2's.'''
	job = create_job(str(tmp_path))
	def seed(monitor):
		seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	def save(text):
		def change(monitor):
			with open(os.path.join(monitor, 'keep'), 'w') as f:
				f.write(text)
			return [(False, 'modify', 'keep', None)]
		return change
	seed(job.monitor)
	run_backup(job)
	for text in ('v1', 'v2'):
		save(text)(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]))
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0, 1, 2]
	return job


def version(job, number):
	return [kept for kept in rv.list_versions(job.job_vault) if kept.number == number][0]


def vault_names(job):
	'''What the job vault holds of versions and change lists: each by name, and every entry of each folder, a link by its text.'''
	held = []
	for name in sorted(name for name in os.listdir(job.job_vault) if name.startswith('V')):
		path = os.path.join(job.job_vault, name)
		held.append(name)
		if os.path.isdir(path) and not os.path.islink(path):
			for entry, rel, is_dir in rv.iter_tree_entries(path):
				held.append((name, rel, 'folder' if is_dir else os.readlink(entry) if os.path.islink(entry) else open(entry, 'rb').read()))
	return held


def every_folder_reads_right(job):
	for name in os.listdir(job.job_vault):
		path = os.path.join(job.job_vault, name)
		if name.startswith('V') and os.path.isdir(path):
			assert open(os.path.join(path, 'D/secret')).read() == 'secret', name


class Entry:
	'''A DirEntry of the job vault whose is_dir() and is_file() raise code, as a stat error other than ENOENT does.'''
	def __init__(self, entry, code=None):
		self._entry, self._code = entry, code
		self.name, self.path = entry.name, entry.path

	def _check(self):
		if self._code is not None:
			raise OSError(self._code, os.strerror(self._code), self.path)

	def is_dir(self, *, follow_symlinks=True):
		self._check()
		return self._entry.is_dir(follow_symlinks=follow_symlinks)

	def is_file(self, *, follow_symlinks=True):
		self._check()
		return self._entry.is_file(follow_symlinks=follow_symlinks)

	def is_symlink(self):
		return self._entry.is_symlink()

	def stat(self, *, follow_symlinks=True):
		self._check()
		return self._entry.stat(follow_symlinks=follow_symlinks)


def listing(monkeypatch, job, fail=None, first=None, scandir_code=None):
	'''
	os.scandir() of the job vault with is_dir()/is_file() of the entries named in fail ({name: errno}) raising, the
	entries for which first(name) is true listed first, and with scandir_code, the listing itself failing.
	'''
	real_scandir = os.scandir
	def scandir(path='.'):
		if listed_folder(path) != os.path.realpath(job.job_vault):
			return real_scandir(path)
		if scandir_code is not None:
			raise OSError(scandir_code, os.strerror(scandir_code), path)
		entries = list(real_scandir(path))
		if first is not None:
			entries.sort(key=lambda entry: 0 if first(entry.name) else 1)
		return Listed([Entry(entry, (fail or {}).get(entry.name)) for entry in entries])
	monkeypatch.setattr(rv.os, 'scandir', scandir)


def backup_keeping_two(job):
	'''A backup that would remove V0 (keep 2): what do_backup() gives, or the JobFailure it raises.'''
	with open(os.path.join(job.monitor, 'keep'), 'w') as f:
		f.write('v3')
	try:
		info, manifest, committed = rv.do_backup(OrderedDict([event_entry(job, 'keep', 'modify')]), job_name=job.job_name,
			monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True,
			keep_n_versions=2, backup_size_limit='0')
	except rv.JobFailure as e:
		return e
	manifest.close()
	return info, committed


def assert_nothing_done(job, before, outcome):
	'''The scan failed: no version, change list or entry of a version went or changed, and none was written.'''
	assert isinstance(outcome, rv.JobFailure), outcome
	assert vault_names(job) == before


def change_list_name(job, number):
	return os.path.basename(version(job, number).change_list)


@pytest.mark.parametrize('code', [errno.EIO, errno.EACCES, errno.ENOTCONN], ids=['EIO', 'EACCES', 'ENOTCONN'])
@pytest.mark.parametrize('what', ['change_list', 'folder'])
def test_an_entry_that_cannot_be_looked_at_fails_the_scan(tmp_path, monkeypatch, code, what):
	# haiku9 p1: the stat error came out of DirEntry.is_file() (is_dir()) outside the scan's inner try, so the scan
	# returned what it had: with V2 listed first, V0 and V2, and a backup keeping 2 removed V0 with V2 as the next version
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	before = vault_names(job)
	name = change_list_name(job, 1) if what == 'change_list' else v1.name
	listing(monkeypatch, job, fail={name: code}, first=lambda listed: not listed.startswith('V1--'))
	with pytest.raises(rv.JobFailure) as failure:
		rv.get_vault_info(job.job_vault)
	assert os.strerror(code) in failure.value.reason
	assert vault_names(job) == before
	assert_nothing_done(job, before, backup_keeping_two(job))
	monkeypatch.undo()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]


@pytest.mark.parametrize('code', [errno.EIO, errno.EACCES], ids=['EIO', 'EACCES'])
def test_an_entry_that_cannot_be_looked_at_first_never_makes_a_new_vault(tmp_path, monkeypatch, code):
	# haiku9 p1: reached first, the error left the scan empty, and the backup wrote a whole V0 beside the old one
	job = three_versions(tmp_path)
	before = vault_names(job)
	name = change_list_name(job, 1)
	listing(monkeypatch, job, fail={name: code}, first=lambda listed: listed == name)
	assert_nothing_done(job, before, backup_keeping_two(job))


@pytest.mark.parametrize('code', [errno.EIO, errno.EACCES, errno.ENOTCONN], ids=['EIO', 'EACCES', 'ENOTCONN'])
def test_a_job_vault_that_cannot_be_listed_never_makes_a_new_vault(tmp_path, monkeypatch, code):
	job = three_versions(tmp_path)
	before = vault_names(job)
	listing(monkeypatch, job, scandir_code=code)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_a_job_vault_that_cannot_be_looked_at_never_makes_a_new_vault(tmp_path, monkeypatch):
	# only "not there" means there is no vault yet: an EIO looking at it made the scan empty, and a backup a new V0
	job = three_versions(tmp_path)
	before = vault_names(job)
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if os.path.abspath(os.fspath(path)) == job.job_vault:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_a_job_vault_that_is_not_there_is_a_new_vault(tmp_path):
	job = create_job(str(tmp_path))
	info = rv.get_vault_info(job.job_vault)
	assert dict(info.vault_info_dict) == {} and (info.vault_size, info.vault_inodes) == (0, 0)


def renamed(job, number, change):
	'''V<number>'s folder and change list renamed by change(name), each.'''
	kept = version(job, number)
	folder, change_list = os.path.join(job.job_vault, change(kept.name)), os.path.join(job.job_vault, change(os.path.basename(kept.change_list)))
	os.rename(kept.path, folder)
	os.rename(kept.change_list, change_list)
	return folder, change_list


def test_a_version_number_that_is_not_ascii_digits_fails_the_scan(tmp_path, monkeypatch):
	# haiku9 p1: isdigit() takes V², int() then raised outside the inner try: the scan returned V0 and V2, and a backup
	# keeping 2 removed V0, whose copy V²'s and V2's D/secret named
	job = three_versions(tmp_path)
	folder, change_list = renamed(job, 1, lambda name: name.replace('V1--', 'V²--', 1))
	before = vault_names(job)
	listing(monkeypatch, job, first=lambda listed: not listed.startswith('V²'))
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.isdir(folder) and os.path.isfile(change_list)


def test_a_folder_whose_number_is_not_ascii_digits_and_has_no_change_list_is_left_alone(tmp_path):
	job = three_versions(tmp_path)
	odd = os.path.join(job.job_vault, version(job, 1).name.replace('V1--', 'V٣--', 1))
	os.makedirs(odd)
	info = rv.get_vault_info(job.job_vault)
	assert list(info.vault_info_dict) == [0, 1, 2] and os.path.isdir(odd)


@pytest.mark.parametrize('first', ['change_list', 'folder'])
@pytest.mark.parametrize('bad', ['non_utf8', 'unparsable'])
def test_a_timestamp_that_does_not_parse_fails_the_scan_in_either_order(tmp_path, monkeypatch, first, bad):
	# haiku9 p1: the list's parse error was logged and the folder became an orphan, rm -rf'd when listed after the list
	job = three_versions(tmp_path)
	def change(name):
		folder_part, sep, rest = name.partition('--')[2].partition('--')
		stamp = folder_part[:-5] + ('\udcff' if bad == 'non_utf8' else 'X') + folder_part[-4:]
		return name.partition('--')[0] + '--' + stamp + sep + rest
	folder, change_list = renamed(job, 1, change)
	before = vault_names(job)
	wanted = os.path.basename(change_list if first == 'change_list' else folder)
	listing(monkeypatch, job, first=lambda listed: listed == wanted)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.isdir(folder) and os.path.isfile(change_list)


def list_renames(cl):
	'''Hand renamed change list names that name no folder, as haiku9 p1 made them.'''
	body = rv.strip_suffix(cl, rv.CONTENT_FILE_EXTENSION_NAME)
	prefix, _, size_inodes = body.rpartition('--')
	size, _, inodes = size_inodes.rpartition('-')
	zone = prefix[-6:]
	assert zone[0] == '_' and zone[1] in '+-', prefix
	return {
		# a -- in the size: the name's last -- moves into its folder part
		'dashed_size': prefix + '--' + size.replace('.', '--') + '-' + inodes + rv.CONTENT_FILE_EXTENSION_NAME,
		# the timestamp's zone cut: the folder part names no folder there is
		'cut_zone': prefix[:-6] + '--' + size_inodes + rv.CONTENT_FILE_EXTENSION_NAME,
		# the extension cut
		'cut_extension': body,
		'cut_short': cl[:len(prefix) + 6] + rv.CONTENT_FILE_EXTENSION_NAME,
	}


@pytest.mark.parametrize('kind', ['dashed_size', 'cut_zone', 'cut_extension', 'cut_short'])
@pytest.mark.parametrize('first', ['change_list', 'folder'])
def test_a_change_list_whose_name_names_no_folder_keeps_its_version(tmp_path, monkeypatch, kind, first):
	# haiku9 p1: the list was deleted, and its folder removed as an orphan, with every copy V2's links name
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	new_name = list_renames(os.path.basename(v1.change_list))[kind]
	os.rename(v1.change_list, os.path.join(job.job_vault, new_name))
	before = vault_names(job)
	wanted = new_name if first == 'change_list' else v1.name
	listing(monkeypatch, job, first=lambda listed: listed == wanted)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert vault_names(job) == before
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.isdir(v1.path) and os.path.isfile(os.path.join(job.job_vault, new_name))


def test_a_change_list_that_names_no_folder_and_can_be_no_versions_is_kept(tmp_path, capsys):
	# with every version folder's own list found, a list whose name does not parse can be none of theirs: it is kept and
	# said, and the scan goes on
	job = three_versions(tmp_path)
	stray = os.path.join(job.job_vault, 'V7--notes' + rv.CONTENT_FILE_EXTENSION_NAME)
	open(stray, 'w').close()
	capsys.readouterr()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	assert os.path.isfile(stray) and 'V7--notes' in capsys.readouterr().out


@pytest.mark.parametrize('first', ['copy', 'original'])
def test_two_version_folders_with_one_number_fail_the_scan(tmp_path, monkeypatch, first):
	# haiku9 p1: the second folder's entry overwrote the first's, which could then be rm -rf'd as an orphan
	job = three_versions(tmp_path)
	v0 = version(job, 0)
	stamp = v0.name.partition('--')[2]
	other = 'V0--' + ('2020' if not stamp.startswith('2020') else '2019') + stamp[4:]
	os.rename(v0.path, os.path.join(job.job_vault, other))
	os.rename(v0.change_list, os.path.join(job.job_vault, os.path.basename(v0.change_list).replace(v0.name, other, 1)))
	write_committed_version(job, 0, {'D/secret': 'secret'}, timestamp=stamp)
	before = vault_names(job)
	listing(monkeypatch, job, first=lambda listed: listed.startswith(other if first == 'copy' else v0.name))
	with pytest.raises(rv.JobFailure) as failure:
		rv.get_vault_info(job.job_vault)
	assert 'V0' in failure.value.reason
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_two_change_lists_for_one_folder_fail_the_scan(tmp_path):
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	second = rv.change_list_path(v1.path, 1, 1)
	assert second != v1.change_list
	open(second, 'w').close()
	before = vault_names(job)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_a_change_list_whose_folder_is_gone_is_deleted(tmp_path):
	# Task 2b fix round 2: only below the oldest committed version, as a removal cut short leaves it
	job = three_versions(tmp_path)
	gone = prune_keeping_v0_stale_list(job)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2]
	assert not os.path.exists(gone)


@pytest.mark.parametrize('code', [errno.EIO, errno.EACCES], ids=['EIO', 'EACCES'])
def test_a_change_list_whose_folder_cannot_be_looked_at_fails_the_scan(tmp_path, monkeypatch, code):
	job = three_versions(tmp_path)
	gone = prune_keeping_v0_stale_list(job)
	folder = gone.rpartition('--')[0]
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if os.path.abspath(os.fspath(path)) == folder:
			raise OSError(code, os.strerror(code), path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	with pytest.raises(rv.JobFailure) as failure:
		rv.get_vault_info(job.job_vault)
	assert os.strerror(code) in failure.value.reason
	assert os.path.isfile(gone)


def stale_list_below_the_oldest(job):
	'''V0 taken into staging by a prune cut before its list went: a list whose folder is gone, below the oldest. The list's path.'''
	v0 = version(job, 0)
	os.rename(v0.path, os.path.join(rv.staging_path(job.job_vault), v0.name))
	return v0.change_list


def test_the_skeleton_and_the_leftover_list_go_only_on_a_clean_listing(tmp_path, monkeypatch):
	# pin: passes on 984b831 and on 3321280 (design R's port of 0.54's test_the_orphan_and_the_leftover_list_go_only_on_a_clean_listing: the
	# orphan that R removes is the empty folder after the newest, not one holding entries, which it keeps as a cut batch's tree). a skeleton,
	# a list whose folder is gone, and an entry that cannot be looked at: nothing goes until the listing is whole
	job = three_versions(tmp_path)
	gone = stale_list_below_the_oldest(job)
	skeleton = write_incomplete_version(job, 3, {})
	hidden_from = change_list_name(job, 2)
	listing(monkeypatch, job, fail={hidden_from: errno.EIO}, first=lambda listed: not listed.startswith('V2--'))
	with pytest.raises(rv.JobFailure) as failure:
		rv.get_vault_info(job.job_vault)
	# for the listing's EIO (final review, t37-3: any other refusal passed this half)
	assert os.strerror(errno.EIO) in failure.value.reason, failure.value.reason
	assert os.path.isdir(skeleton) and os.path.isfile(gone)
	monkeypatch.undo()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2]
	assert not os.path.exists(skeleton) and not os.path.exists(gone)


def test_a_skeleton_that_cannot_be_removed_fails_the_scan_and_a_clean_scan_removes_it(tmp_path, monkeypatch):
	# pin: passes on 984b831 and on 3321280 (design R's port of 0.54's test_an_orphan_that_cannot_be_removed_fails_the_scan: the empty folder
	# after the newest is what R removes). a backup made beside it would take its number, and every scan after that would fail on the two
	# folders of that number
	job = three_versions(tmp_path)
	skeleton = write_incomplete_version(job, 3, {})
	real_run = rv.multiCMD.run_command
	monkeypatch.setattr(rv.multiCMD, 'run_command', lambda command, *args, **kwargs: real_run(['false'] if command[0] == 'rm' else command, *args, **kwargs))
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert os.path.isdir(skeleton)
	monkeypatch.undo()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2] and not os.path.exists(skeleton)


def test_a_skeleton_that_rm_cannot_remove_names_rms_message_on_every_attempt(tmp_path, monkeypatch, capsys):
	# pin: passes on 984b831 and on 3321280 (design R's port of 0.54's test_an_orphan_that_rm_cannot_remove_names_rms_message_on_every_attempt).
	# a stuck entry (the stand-in fails as rm does on an immutable one): each scan's reason and its log line carry rm's own first line, not
	# only the first attempt's log
	job = three_versions(tmp_path)
	skeleton = write_incomplete_version(job, 3, {})
	real_run = rv.multiCMD.run_command
	script = 'echo "rm: cannot remove \'$1/x\': Operation not permitted" >&2; echo "rm: second line" >&2; exit 1'
	def run(command, *args, **kwargs):
		if command[:2] == ['rm', '-rf']:
			command = ['sh', '-c', script, 'sh', command[-1]]
		return real_run(command, *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD, 'run_command', run)
	for attempt in range(2):
		capsys.readouterr()
		with pytest.raises(rv.VaultScanError) as failure:
			rv.get_vault_info(job.job_vault)
		assert skeleton in failure.value.reason and 'Operation not permitted' in failure.value.reason, attempt
		assert 'second line' not in failure.value.reason
		logged = [line for line in capsys.readouterr().out.splitlines() if f'Failed to remove the orphan {skeleton}' in line]
		assert len(logged) == 1 and 'Operation not permitted' in logged[0], attempt
	monkeypatch.undo()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2] and not os.path.exists(skeleton)


def test_a_failed_scan_logs_a_failed_marker_and_the_next_attempt_backs_up(tmp_path, monkeypatch, poll_fast, capsys):
	# the job's backup does not run on a scan that failed: its attempt fails with the job's FAILED marker, the daemon
	# goes on, and the next attempt scans again
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	job = three_versions(tmp_path)
	before = vault_names(job)
	failing = [True]
	real_scandir = os.scandir
	def scandir(path='.'):
		if failing[0] and listed_folder(path) == os.path.realpath(job.job_vault):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_scandir(path)
	monkeypatch.setattr(rv.os, 'scandir', scandir)
	with open(os.path.join(job.monitor, 'keep'), 'w') as f:
		f.write('v3')
	to_process = rv.ChangeEventQueue(job.monitor)
	to_process.append(rv.ChangeEvent(time.monotonic(), False, 'modify', os.path.join(job.monitor, 'keep'), None))
	lock, flag = threading.Lock(), threading.Event()
	attempts = []
	def start_attempt(control, attempt):
		attempts.append(attempt)
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, to_process, lock, job.monitor, job.vault, 'N/A', flag),
			kwargs=dict(keep_n_versions=0, job=control), name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	control = rv.JobControl(job.job_name)
	result = []
	supervisor = threading.Thread(target=lambda: result.append(rv.run_job(control, start_attempt)), daemon=True)
	supervisor.start()
	try:
		deadline = time.monotonic() + 10
		while not attempts and time.monotonic() < deadline:
			time.sleep(0.01)
		while control.failure is None and time.monotonic() < deadline:
			time.sleep(0.01)
		assert vault_names(job) == before
		while not control.committed.is_set() and time.monotonic() < deadline:
			failing[0] = False
			time.sleep(0.01)
		assert control.committed.is_set()
	finally:
		failing[0] = False
		rv.GREEN_LIGHT.clear()
		supervisor.join(timeout=10)
		rv.GREEN_LIGHT.set()
	out = capsys.readouterr()
	markers = alerting_lines(out.out + out.err)
	assert markers and f'reverberator job {job.job_name} FAILED: ' in markers[0] and os.strerror(errno.EIO) in markers[0]
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0, 1, 2, 3]
	every_folder_reads_right(job)


# --- Task 2b fix round 1 ---

def other_stamp(name):
	'''name (a version folder's) with another year in its timestamp.'''
	number, _, stamp = name.partition('--')
	return f'{number}--' + ('2020' if not stamp.startswith('2020') else '2019') + stamp[4:]


def test_a_list_renamed_for_another_timestamp_keeps_its_version(tmp_path):
	# review10 P1: the renamed list parsed, so it was taken for stale and deleted, and V1, left without a list, was rm -rf'd
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	moved = os.path.join(job.job_vault, os.path.basename(v1.change_list).replace(v1.name, other_stamp(v1.name), 1))
	os.rename(v1.change_list, moved)
	before = vault_names(job)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.isdir(v1.path) and os.path.isfile(moved)


def test_a_listing_that_leaves_out_a_middle_versions_list_removes_nothing(tmp_path, monkeypatch):
	# review10 P3: a listing that skips V1's list without an error made V1 an orphan, rm -rf'd though V0 and V2 are
	# committed around it
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	before = vault_names(job)
	real_scandir = os.scandir
	def scandir(path='.'):
		if listed_folder(path) != os.path.realpath(job.job_vault):
			return real_scandir(path)
		return Listed([entry for entry in real_scandir(path) if entry.name != os.path.basename(v1.change_list)])
	monkeypatch.setattr(rv.os, 'scandir', scandir)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


class Killed(BaseException):
	pass


def test_a_removal_cut_short_between_folder_and_list_leaves_a_list_the_scan_deletes(tmp_path, monkeypatch):
	# the prune removes the folder first: killed before its change list goes, it leaves a stale list below the oldest. On design R since
	# round 0.56: the prune renames the folder into staging and removes it there (prune_version())
	job = three_versions(tmp_path)
	v0 = version(job, 0)
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	real_remove = os.remove
	def remove(path, *args, **kwargs):
		if os.fspath(path).endswith(rv.CONTENT_FILE_EXTENSION_NAME) and os.path.basename(os.fspath(path)).startswith(v0.name + '--'):
			raise Killed()
		return real_remove(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'remove', remove)
	with pytest.raises(Killed):
		rv.prune_oldest(info, job.job_name)
	monkeypatch.undo()
	assert not os.path.exists(v0.path) and len(lists_of(job, v0)) == 1
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2] and lists_of(job, v0) == []
	every_folder_reads_right(job)


def test_an_orphan_between_the_oldest_and_newest_versions_fails_the_scan(tmp_path):
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	os.remove(v1.change_list)
	before = vault_names(job)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_a_committed_version_and_an_orphan_of_its_number_fail_the_scan(tmp_path):
	# an attempt that did not commit, then one of the same number that did, with the first one's folder still there
	job = three_versions(tmp_path)
	orphan = os.path.join(job.job_vault, other_stamp(version(job, 2).name))
	os.makedirs(os.path.join(orphan, 'D'))
	before = vault_names(job)
	with pytest.raises(rv.JobFailure) as failure:
		rv.get_vault_info(job.job_vault)
	assert 'numbered 2' in failure.value.reason
	assert_nothing_done(job, before, backup_keeping_two(job))


@pytest.mark.parametrize('stray', ['V7--notes.txt', 'V7--notes' + rv.CONTENT_FILE_EXTENSION_NAME])
def test_a_stray_name_of_another_number_does_not_hold_back_a_crash_leftover(tmp_path, stray):
	# review10 P2: any name that could not be read held back every orphan, so a stray file and any crash wedged the job. On design R since
	# round 0.56 (a vault of 0.54 is refused): the crash leftover is a hand-over's empty skeleton at the number after the newest, which goes
	job = three_versions(tmp_path)
	open(os.path.join(job.job_vault, stray), 'w').close()
	leftover = write_incomplete_version(job, 3, {})
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	assert not os.path.exists(leftover) and os.path.isfile(os.path.join(job.job_vault, stray))


# why the scan keeps an entry that names no folder there, as its 'Keeping <entry>: ...' line ends (read_job_vault_r())
KEPT_ODD = 'it names no folder there, and its name does not say it is the change list of a version gone'
KEPT_BESIDE = 'it names no folder there, and another folder carries its number'


def keeping_lines(capsys):
	'''The 'Keeping <entry>: ...' texts printed since capsys was last read, in their order.'''
	out = capsys.readouterr()
	return [line[line.index('Keeping '):] for line in (out.out + out.err).split('\n') if 'Keeping ' in line]


def versions_to(job, newest):
	'''V0 to the version numbered newest committed (two_versions(), then c.txt changed in each), a fresh daemon's: {number: what it must hold}.'''
	expected = two_versions(job)
	for number in range(2, newest + 1):
		a_change_backed_up(job, expected, number)
	rv.VAULTS_WITH_VERSIONS.clear()
	return expected


def first_batch(job, info):
	'''The daemon's first batch after a start: a whole-tree comparison over info, the start's scan's VaultInfo, the vault database opened beside it.'''
	manifest = opened_manifest(job)
	try:
		_, _, done = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, vaultInfo=info,
			manifest=manifest, matched_since=time.time_ns(), **{**OPTIONS, **KEPT})
	finally:
		manifest.close()
	assert done is True


def names_no_folder_there(job, listed):
	'''The scan's refusal, off a pool, of listed, a change list's name, whose folder is not there and whose number is not below the oldest version.'''
	folder = '--'.join(listed.split('--')[:2])
	return (f'{listed} in {job.job_vault} names no folder there, and is not below the oldest committed version. Put {folder} back if it was moved '
		'away; if it is gone for good, move that list out of the job vault, keeping it')


@pytest.mark.parametrize('stray', ['V3--notes.txt', 'Vx--notes.txt'], ids=['same_number', 'no_number'])
def test_a_stray_name_of_a_cuts_number_or_of_none_is_kept_and_the_cut_goes_on(tmp_path, root_records, capsys, stray):
	# FAILS: before round 0.56.3 the scan refused the cut's folder for the stray beside it ('V3--... has no change list, and V3--notes.txt,
	# which name no folder there, may be its'), at every attempt and with no step. V0 to V2, a batch cut with its tree handed over (V3), a
	# user's file beside it named with V3's number, or with none: the scan keeps the file, with its line, and returns the tree, which the
	# vault database vouches for (it names V2); the next backup commits V3, the monitored tree, and every version reads exact. The file, as
	# it was, is all the oracle finds beside them
	job = create_job(str(tmp_path))
	expected = versions_to(job, 2)
	tree = cut_batch(job)
	path = os.path.join(job.job_vault, stray)
	with open(path, 'x') as f:
		f.write('my notes')
	put_text(job.monitor, 'b/y.txt', 'changed in 3')
	expected[3] = snapshot_tree(job.monitor)
	capsys.readouterr()
	info = rv.get_vault_info(job.job_vault)
	assert keeping_lines(capsys) == [f'Keeping {stray}: {KEPT_ODD}']
	assert info.tree == tree and list(info.vault_info_dict) == [0, 1, 2]
	first_batch(job, info)
	assert folder_of(job, 3) == tree and kept_versions_wrong(job, expected) == []
	assert check_vault(job.job_vault, expected, set()) == [f'left over in the job vault: {stray}']
	assert open(path).read() == 'my notes'


@pytest.mark.parametrize('pooled', [False, True], ids=['off a pool', 'on a pool'])
def test_a_committed_version_whose_list_was_renamed_meets_t_a_with_the_list_named(tmp_path, root_records, fake_pool, capsys, pooled):
	# FAILS: the old text ('... has no change list, and <the renamed list>, which name no folder there, may be its'), with no step. V0 to V3
	# committed, V3's list renamed by hand for another timestamp: the database names V3, so T-A, in the pool's words on the stand-in pool,
	# and the renamed list's 'Keeping' line comes before it, at each scan. Its step followed on the pool: the empty file made at the name T-A
	# gives, V3 is read again and the next backup commits V4. Off a pool, with the database then emptied, T-C, as current_version names V3,
	# after that line too; its step followed alike. The renamed list stays
	job = create_job(str(tmp_path))
	vault = job.job_vault
	if pooled:
		fake_pool.add(job.vault, ['a', 'b'])
	expected = versions_to(job, 3)
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	named, name = os.path.basename(folder_of(job, 3)), list_of(job, 3)
	renamed_list = other_stamp(name)
	os.rename(os.path.join(vault, name), os.path.join(vault, renamed_list))
	kept = f'Keeping {renamed_list}: {KEPT_BESIDE}'
	capsys.readouterr()
	refused_at_both_doors(job, not_at_its_name(vault, named, name, pooled))
	assert keeping_lines(capsys) == [kept] * 4
	made = name
	if not pooled:
		empty_manifest(job)
		refused_once_over_its_open(job, not_vouched(vault, named, False, link_names_it=True))
		assert keeping_lines(capsys) == [kept] * 5
		made = zero_list(named)
	open(os.path.join(vault, made), 'x').close()
	info = rv.get_vault_info(vault)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and info.tree is None
	assert keeping_lines(capsys) == [kept]
	put_text(job.monitor, 'b/y.txt', 'changed in 4')
	expected[4] = snapshot_tree(job.monitor)
	first_batch(job, info)
	assert kept_versions_wrong(job, expected) == [] and os.path.isfile(os.path.join(vault, renamed_list))


@pytest.mark.parametrize('since_v2', ['a_change', 'nothing'])
def test_an_empty_folder_beside_a_list_of_its_number_goes_and_the_first_batch_settles_the_list(tmp_path, root_records, capsys, since_v2):
	# FAILS: refused, 'V3--2030-... has no change list, and V3--2021-...nsv, which name no folder there, may be its', with no step. V0 to V2,
	# an empty V3 (a hand-over cut before its exchange leaves one) beside a V3 list of another timestamp, in the daemon's order: the start's
	# scan keeps the list, with its line, and removes the folder, then the first batch goes on from that scan, with no scan of its own (which
	# would refuse the list). [a_change] V3 is made, the monitored tree, so the number is there again and the next scan reads V0 to V3 and
	# keeps the list. [nothing] no version is made, and the next scan refuses the list, with its step: followed, the job goes on
	job = create_job(str(tmp_path))
	vault = job.job_vault
	expected = versions_to(job, 2)
	empty = new_folder(job)
	os.mkdir(empty)
	listed = os.path.basename(rv.change_list_path(os.path.join(vault, 'V3--2021-01-01_00-00-00_-0800'), 1, 1))
	open(os.path.join(vault, listed), 'x').close()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	assert keeping_lines(capsys) == [f'Keeping {listed}: {KEPT_BESIDE}']
	assert info.tree is None and list(info.vault_info_dict) == [0, 1, 2] and not os.path.lexists(empty)
	if since_v2 == 'a_change':
		put_text(job.monitor, 'b/y.txt', 'changed in 3')
		expected[3] = snapshot_tree(job.monitor)
	first_batch(job, info)
	assert keeping_lines(capsys) == []
	assert check_vault(vault, expected, set()) == [f'a list with no version folder: {[listed]}']
	rv.VAULTS_WITH_VERSIONS.clear()
	if since_v2 == 'a_change':
		assert list(rv.get_vault_info(vault).vault_info_dict) == [0, 1, 2, 3]
		assert keeping_lines(capsys) == [f'Keeping {listed}: {KEPT_BESIDE}'] and os.path.isfile(os.path.join(vault, listed))
		return
	refused_at_both_doors(job, names_no_folder_there(job, listed))
	shutil.move(os.path.join(vault, listed), str(tmp_path))
	a_change_backed_up(job, expected, 3)
	assert check_vault(vault, expected, set()) == []


def test_a_first_backups_cut_beside_another_v0_list_goes_and_the_batch_meets_that_lists_own_refusal(tmp_path, root_records, capsys):
	# FAILS: refused, 'V0--... has no change list, and V0--2021-...nsv, which name no folder there, may be its', with no step. A first backup
	# cut in its list's write, beside a V0 list of another timestamp, in the daemon's order: the start's scan keeps the list, with its line,
	# and removes V0 (no current_version: a first backup's cut); the first batch, with no version to go on from, scans again and refuses the
	# list with its own text, whose step, followed, lets the job start at V0
	job = create_job(str(tmp_path))
	vault = job.job_vault
	expected = cut_in_its_lists_write(job, first=True)
	v0 = folder_of(job, 0)
	listed = os.path.basename(rv.change_list_path(os.path.join(vault, 'V0--2021-01-01_00-00-00_-0800'), 1, 1))
	open(os.path.join(vault, listed), 'x').close()
	capsys.readouterr()
	info = rv.get_vault_info(vault)
	assert keeping_lines(capsys) == [f'Keeping {listed}: {KEPT_BESIDE}']
	assert info.tree is None and info.vault_info_dict == {} and not os.path.lexists(v0)
	with pytest.raises(rv.VaultScanError) as refused:
		first_batch(job, info)
	assert refused.value.reason == names_no_folder_there(job, listed) and not refused.value.permanent
	shutil.move(os.path.join(vault, listed), str(tmp_path))
	first_batch(job, rv.get_vault_info(vault))
	assert check_vault(vault, expected, set()) == []


def test_on_a_pool_a_hidden_version_beside_another_folder_of_its_number_meets_t_b(tmp_path, root_records, fake_pool, capsys):
	# FAILS: 'V3--2030-... has no change list, and <V3's list>, which name no folder there, may be its', with no step. The stand-in pool: V0 to
	# V3 committed, V3's folder on a disk out of the pool's list (moved away), its list on a listed one, and another folder of its number, a
	# copy of V2, beside it: the database names V3, so T-B, which asks for every disk first, after the 'Keeping' line of V3's list. Nothing
	# is changed, the other folder not rolled forward
	job = create_job(str(tmp_path))
	vault = job.job_vault
	fake_pool.add(job.vault, ['a', 'b'])
	versions_to(job, 3)
	assert rv.PoolGuard([vault]).covers(vault)
	v3, listed = folder_of(job, 3), list_of(job, 3)
	shutil.move(v3, str(tmp_path / 'on the disk out'))
	shutil.copytree(folder_of(job, 2), new_folder(job), symlinks=True)
	capsys.readouterr()
	refused_at_both_doors(job, folder_not_shown(vault, os.path.basename(v3), True))
	assert keeping_lines(capsys) == [f'Keeping {listed}: {KEPT_BESIDE}'] * 4


@pytest.mark.parametrize('pooled', [False, True], ids=['off a pool', 'on a pool'])
def test_a_refusal_where_no_version_folder_shows_comes_with_the_kept_entry_named(tmp_path, root_records, fake_pool, capsys, monkeypatch, pooled):
	# FAILS: refused with no 'Keeping' line, as both texts were raised above the loop that prints it. A first backup cut after its commit point:
	# the database names V0, whose list waits in a private folder. V0's folder then moved away (on the stand-in pool, as a disk out of the
	# pool's list), with a copy of the list under a name that reads as none (an editor's '~') at the top: off a pool T-B, on one the "no version
	# folder" text, each after that entry's line at each attempt
	job = create_job(str(tmp_path))
	vault = job.job_vault
	if pooled:
		fake_pool.add(job.vault, ['a', 'b'])
	cut_first_backup_after_its_commit(job, monkeypatch, 'place_change_list')
	rv.VAULTS_WITH_VERSIONS.clear()
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	[private] = privates(job)
	[name] = os.listdir(os.path.join(vault, private))
	open(os.path.join(vault, name + '~'), 'x').close()
	v0 = folder_of(job, 0)
	named = os.path.basename(v0)
	shutil.move(v0, str(tmp_path / 'moved away'))
	capsys.readouterr()
	refused_at_both_doors(job, no_version_folder_on_a_pool(vault, named, of_named=[private]) if pooled
		else folder_not_shown(vault, named, False, private=[private], listless=[]))
	assert keeping_lines(capsys) == [f'Keeping {name}~: {KEPT_ODD}'] * 4


# how every step of a refusal of the scan ends
GOES_ON = ', and the next attempt goes on, or names what is next'
# what the refusal of a link with a version folder's name tells the person to do
LINKED_STEP = ("if it leads to that version's folder, moved elsewhere, put the folder back in its place; "
	'if not, move it out of the job vault, keeping it')
REFUSED_STATES = ['a_list_renamed', 'the_oldest_list_renamed', 'notes_and_no_list_after_the_newest', 'a_folder_in_a_lists_place',
	'a_folder_and_its_list_renamed', 'a_link', 'a_folder_with_a_lists_name', 'two_lists', 'three_lists', 'a_list_over_a_file']


@pytest.mark.parametrize('state', REFUSED_STATES)
def test_a_refusals_step_leads_on_with_every_version(tmp_path, root_records, state):
	# FAILS (each): the refusal ended without a step (a_link: at "but is a link", and so on) [a_link, two_lists, three_lists: the step's words
	# changed in round 0.56.4's fix round]. V0 to V3, then one state made by hand that the
	# scan's listing refuses: the reason word for word, twice at both doors with nothing changed; its step done as printed (done_as_printed();
	# [a_folder_and_its_list_renamed] both given back their names); the next backup, a whole comparison as a start's is, commits with no second
	# refusal, and every version reads as before ([a_list_over_a_file] V0's folder is gone before the refusal, so V1 on). [a_list_renamed,
	# the_oldest_list_renamed] moved out in place of its name given back, that list would have the next refusals take V2, V1 and V0 out too.
	# [notes_...] V4 is a backup cut after its hand-over, with a user's file named after it: the file out, the cut is finished as V4
	job = create_job(str(tmp_path))
	vault = job.job_vault
	expected = versions_to(job, 3)
	folders = {number: os.path.basename(folder_of(job, number)) for number in expected}
	lists = {number: list_of(job, number) for number in expected}
	def in_vault(name):
		return os.path.join(vault, name)
	def unread(entry, folder):
		return f'{entry} in {vault} is named after the folder {folder}, but cannot be read as its change list (a regular file named after it and its record); '
	names_back = {}
	if state in ('a_list_renamed', 'the_oldest_list_renamed'):
		number, end = (2, '~') if state == 'a_list_renamed' else (0, '.bak')
		entry = lists[number] + end
		os.rename(in_vault(lists[number]), in_vault(entry))
		text = f'{entry} in {vault} is named after {folders[number]}, which has no change list, but is not read as one; give it its name back, {lists[number]}'
	elif state == 'notes_and_no_list_after_the_newest':
		manifest = opened_manifest(job)
		tree = os.path.basename(rv.hand_over(vault, folder_of(job, 3), new_folder(job, 4), manifest).tree)
		manifest.close()
		entry = f'{tree}--notes.txt'
		open(in_vault(entry), 'x').close()
		text = unread(entry, tree) + "if it is that version's change list under another name, give it its name back; if not, move it out of the job vault, keeping it"
	elif state == 'a_folder_in_a_lists_place':
		shutil.move(in_vault(lists[1]), str(tmp_path))
		os.mkdir(in_vault(lists[1]))
		text = unread(lists[1], folders[1]) + (f'move it out of the job vault, keeping it, and make an empty file of that name (history then shows of {folders[1]} '
			'only what the version folders tell)')
	elif state == 'a_folder_and_its_list_renamed':
		odd, entry = folders[0] + 'x', lists[0].replace(folders[0], folders[0] + 'x')
		names_back = {odd: folders[0], entry: lists[0]}
		for now, before in names_back.items():
			os.rename(in_vault(before), in_vault(now))
		text = unread(entry, odd) + (f"if that folder is a version's under another name, give it and {entry} their names back; if not, move {entry} out of the "
			'job vault, keeping it')
	elif state == 'a_link':
		link = os.path.basename(new_folder(job, 9))
		os.symlink(folders[3], in_vault(link))
		text = f"{link} in {vault} has a version folder's name but is a link; {LINKED_STEP}"
	elif state == 'a_folder_with_a_lists_name':
		entry = os.path.basename(rv.change_list_path(new_folder(job, 7), 1, 1))
		os.mkdir(in_vault(entry))
		text = f"{entry} in {vault} has a change list's name but is no regular file; move it out of the job vault, keeping it"
	elif state in ('two_lists', 'three_lists'):
		# V1's own list holds its rows and stays [two_lists, three_lists]: the others, made empty by hand, go, one of them sorting before it in [three_lists]
		others = [os.path.basename(rv.change_list_path(folder_of(job, 1), size, 0)) for size in ((9 << 40,) if state == 'two_lists' else (0, 9 << 40))]
		for name in others:
			open(in_vault(name), 'x').close()
		named = sorted([lists[1], *others])
		assert named.index(lists[1]) == len(others) - 1 and os.path.getsize(in_vault(lists[1]))
		text = f'the version folder {folders[1]} in {vault} has {len(named)} change lists: {", ".join(named)}; ' + (
			"leave the one that holds the version's rows and move " + ('the other out of the job vault, keeping it' if state == 'two_lists'
			else 'the others out of the job vault, keeping them'))
	else:
		shutil.move(folder_of(job, 0), str(tmp_path))
		open(in_vault(folders[0]), 'x').close()
		del expected[0]
		text = f'{lists[0]} records {folders[0]}, which is in {vault} but was not listed as a folder; move both out of the job vault, keeping them'
	refused_at_both_doors(job, text + GOES_ON)
	for now, before in names_back.items():
		os.rename(in_vault(now), in_vault(before))
	if not names_back:
		done_as_printed(job, text + GOES_ON)
	put_text(job.monitor, 'b/y.txt', 'changed after')
	expected[4] = snapshot_tree(job.monitor)
	rv.VAULTS_WITH_VERSIONS.clear()
	run_backup(job)
	assert [entry.number for entry in rv.list_versions(vault)] == sorted(expected)
	assert kept_versions_wrong(job, expected) == []


@pytest.mark.parametrize('entry', ['a_copy', 'notes', 'a_folder'])
def test_an_editors_copy_of_a_list_stops_nothing(tmp_path, root_records, capsys, entry):
	# FAILS (each): refused, '<entry> in <vault> is named after the folder <V2>, but cannot be read as its change list'. V0 to V3, and beside V2's
	# own list an editor's copy of it (its name and ~), a user's notes named after V2, or a folder of a list's name of V2: the scan lists every
	# version, with one WARNING that names the entry and V2 and no ERROR; the next backup commits, every version is exact and the entry stays
	job = create_job(str(tmp_path))
	expected = versions_to(job, 3)
	v2 = os.path.basename(folder_of(job, 2))
	name = {'a_copy': list_of(job, 2) + '~', 'notes': f'{v2}--notes.txt', 'a_folder': os.path.basename(rv.change_list_path(folder_of(job, 2), 0, 0))}[entry]
	path = os.path.join(job.job_vault, name)
	os.mkdir(path) if entry == 'a_folder' else open(path, 'x').close()
	info, said = scanned(job, capsys)
	assert list(info.vault_info_dict) == [0, 1, 2, 3] and said == [f'Keeping {name}: it is not read, as {v2} has its own change list']
	put_text(job.monitor, 'b/y.txt', 'changed in 4')
	expected[4] = snapshot_tree(job.monitor)
	run_backup(job)
	out = capsys.readouterr().out
	assert not [line for line in out.splitlines() if line.startswith('[ERROR] ')], out
	assert kept_versions_wrong(job, expected) == [] and os.path.lexists(path)


def test_an_editors_copy_outlives_its_version(tmp_path, root_records, capsys):
	# FAILS: the first backup is refused, '... cannot be read as its change list' (on round 0.56.4's first commit of this work, the last scan's line
	# about the copy is an ERROR). V0 to V3 and an editor's copy of V3's list, the newest's, then three backups that keep two versions: each commits
	# (the first renames V3's own list to the size it then measures), the second prunes V3, its own list with it, and the copy stays, stopping
	# neither that prune nor the backup and the scan after it, which says once, at WARNING, that it keeps it
	job = create_job(str(tmp_path))
	expected = versions_to(job, 3)
	v3, own = os.path.basename(folder_of(job, 3)), list_of(job, 3)
	shutil.copyfile(os.path.join(job.job_vault, own), os.path.join(job.job_vault, own + '~'))
	renamed_lists = []
	for number in (4, 5, 6):
		put_text(job.monitor, 'c.txt', f'changed in {number}')
		expected[number] = snapshot_tree(job.monitor)
		run_backup(job, OrderedDict([event_entry(job, 'c.txt', 'modify')]), keep_n_versions=2)
		renamed_lists.append(sorted(name for name in os.listdir(job.job_vault) if rv.change_list_names(name, v3)))
	assert own not in renamed_lists[0] and [len(names) for names in renamed_lists] == [1, 0, 0]
	rv.VAULTS_WITH_VERSIONS.clear()
	capsys.readouterr()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [5, 6]
	lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith(('[WARNING] ', '[ERROR] '))]
	assert len(lines) == 1 and lines[0].startswith('[WARNING] ') and lines[0].endswith(f'Keeping {own}~: {KEPT_ODD}'), lines
	assert kept_versions_wrong(job, {number: expected[number] for number in (5, 6)}) == []
	assert [name for name in os.listdir(job.job_vault) if name.startswith(v3)] == [own + '~']


@pytest.mark.parametrize('way', ['both_moved_out', 'given_its_name_back'])
def test_the_count_rules_step_names_the_list_too(tmp_path, root_records, capsys, way):
	# FAILS (each): the step does not say to give the list its name back (round 0.56.4's first commit of this work), and before that it named no
	# list at all, which, followed, had the next attempt remove V0's list as one a cut prune leaves. V0 to V3, V0's list renamed by hand for another
	# timestamp: refused by the count rule, the kept list named at ERROR. [both_moved_out] the list, named before the folder as a retry between the
	# two moves would remove it with the folder gone, and V0's folder moved out: the next backup commits V4 with no refusal and removes nothing,
	# and V1 to V4 read right. [given_its_name_back] the way said first: the next backup commits, and V0 to V4 read right
	job = create_job(str(tmp_path))
	vault = job.job_vault
	expected = versions_to(job, 3)
	v0, name = os.path.basename(folder_of(job, 0)), list_of(job, 0)
	other = other_stamp(name)
	os.rename(os.path.join(vault, name), os.path.join(vault, other))
	capsys.readouterr()
	refused_at_both_doors(job, f'{v0} in {vault} has no change list, and only one, at the number after the newest version, can be a backup cut off (if '
		f"{other} is {v0}'s change list under another name, give it its name back; if it is still refused once every disk of the vault is there, move "
		f'{other}, named as a change list of its number, and {v0} out of the job vault, keeping them{GOES_ON})')
	kept = [line for line in capsys.readouterr().out.splitlines() if f'Keeping {other}: {KEPT_BESIDE}' in line]
	assert kept and all(line.startswith('[ERROR] ') for line in kept), kept
	if way == 'given_its_name_back':
		os.rename(os.path.join(vault, other), os.path.join(vault, name))
	else:
		for moved in (other, v0):
			shutil.move(os.path.join(vault, moved), str(tmp_path))
		del expected[0]
	put_text(job.monitor, 'b/y.txt', 'changed in 4')
	expected[4] = snapshot_tree(job.monitor)
	folders = {entry for entry in os.listdir(vault) if rv.is_version_folder_name(entry)}
	capsys.readouterr()
	run_backup(job)
	assert told(capsys.readouterr().out) == []
	assert folders < set(os.listdir(vault)) and os.path.isfile(tmp_path / other if way == 'both_moved_out' else os.path.join(vault, list_of(job, 0)))
	assert check_vault(vault, expected, set()) == []


@pytest.mark.parametrize('way', ['all_moved_out', 'given_their_names_back'])
def test_the_count_rules_step_names_each_of_two_lists(tmp_path, root_records, capsys, way):
	# pin: V0 to V3, V0's list and V1's renamed by hand for another timestamp: the count rule's step names both lists and whose each would be; with one of
	# them named alone, the next attempt would remove the other once its folder is out. [all_moved_out] what the step moves out, all of it: the next
	# backup commits V4 with no refusal and removes nothing, and V2 to V4 read right. [given_their_names_back] so do V0 to V4
	job = create_job(str(tmp_path))
	vault = job.job_vault
	expected = versions_to(job, 3)
	folders, names = [os.path.basename(folder_of(job, number)) for number in (0, 1)], [list_of(job, number) for number in (0, 1)]
	others = [other_stamp(name) for name in names]
	for name, other in zip(names, others):
		os.rename(os.path.join(vault, name), os.path.join(vault, other))
	refused_at_both_doors(job, f'{", ".join(folders)} in {vault} have no change list, and only one, at the number after the newest version, can be a backup cut off (if '
		f"{others[0]} is {folders[0]}'s change list, or {others[1]} is {folders[1]}'s change list under another name, give it its name back; if it is still refused "
		f'once every disk of the vault is there, move {", ".join(others)}, named as change lists of their numbers, and {", ".join(folders)} out of the job vault, keeping them{GOES_ON})')
	if way == 'given_their_names_back':
		for name, other in zip(names, others):
			os.rename(os.path.join(vault, other), os.path.join(vault, name))
	else:
		for moved in (*others, *folders):
			shutil.move(os.path.join(vault, moved), str(tmp_path))
		del expected[0], expected[1]
	put_text(job.monitor, 'b/y.txt', 'changed in 4')
	expected[4] = snapshot_tree(job.monitor)
	capsys.readouterr()
	run_backup(job)
	assert told(capsys.readouterr().out) == []
	assert all(os.path.isfile(tmp_path / other) for other in others) == (way == 'all_moved_out')
	assert check_vault(vault, expected, set()) == []


def test_a_moved_version_linked_back_is_put_back(tmp_path, root_records):
	# FAILS: the step only says to move the link out. V0 to V3, V0's and V1's folders moved elsewhere and linked back under their names: each attempt
	# names one of the two links, nothing changed; the first way done as printed, the folder put back in its place, and once both are the next
	# backup commits and every version reads as before (moved out instead, V0's list would be removed by the next attempt, as one a cut prune leaves)
	job = create_job(str(tmp_path))
	vault = job.job_vault
	expected = versions_to(job, 3)
	elsewhere = tmp_path / 'elsewhere'
	elsewhere.mkdir()
	names = [os.path.basename(folder_of(job, number)) for number in (0, 1)]
	for name in names:
		shutil.move(os.path.join(vault, name), elsewhere / name)
		os.symlink(elsewhere / name, os.path.join(vault, name))
	texts = {name: f"{name} in {vault} has a version folder's name but is a link; {LINKED_STEP}{GOES_ON}" for name in names}
	while texts:
		rv.VAULTS_WITH_VERSIONS.clear()
		with pytest.raises(rv.VaultScanError) as refused:
			rv.get_vault_info(vault)
		name = refused.value.reason.partition(' ')[0]
		assert refused.value.reason == texts.pop(name)
		os.remove(os.path.join(vault, name))
		shutil.move(elsewhere / name, os.path.join(vault, name))
	put_text(job.monitor, 'b/y.txt', 'changed after')
	expected[4] = snapshot_tree(job.monitor)
	rv.VAULTS_WITH_VERSIONS.clear()
	run_backup(job)
	assert [entry.number for entry in rv.list_versions(vault)] == [0, 1, 2, 3, 4]
	assert kept_versions_wrong(job, expected) == []


@pytest.mark.parametrize('kind', ['folder', 'link_to_a_file', 'link_to_a_folder', 'dangling_link'])
def test_an_entry_with_a_change_lists_name_that_is_no_file_claims_its_version(tmp_path, kind):
	# haiku10 O2, O5: a folder (or a link to one) with V1's list's name was never taken for its list, so V1 was an orphan
	# and rm -rf'd
	job = three_versions(tmp_path)
	v1 = version(job, 1)
	os.remove(v1.change_list)
	if kind == 'folder':
		os.mkdir(v1.change_list)
	else:
		target = {'link_to_a_file': version(job, 0).change_list, 'link_to_a_folder': version(job, 0).path, 'dangling_link': '/nonexistent'}[kind]
		os.symlink(target, v1.change_list)
	before = vault_names(job)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.isdir(v1.path) and os.path.lexists(v1.change_list)


def test_a_version_folder_that_is_a_link_to_another_fails_the_scan(tmp_path):
	# haiku10 O7: V3, a link to V2 with a list of its own, was taken for a version; once V2 was pruned it dangled
	job = three_versions(tmp_path)
	v2 = version(job, 2)
	v3 = v2.path.replace('/V2--', '/V3--')
	os.symlink(os.path.basename(v2.path), v3)
	open(rv.change_list_path(v3, 4096, 1), 'w').close()
	before = vault_names(job)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.islink(v3)


def test_an_orphan_that_is_a_link_fails_the_scan(tmp_path):
	# haiku10 extra10b: V5, a link to V2 with no list
	job = three_versions(tmp_path)
	v2 = version(job, 2)
	v5 = v2.path.replace('/V2--', '/V5--')
	os.symlink(v2.path, v5)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert os.path.islink(v5) and open(os.path.join(v2.path, 'D/secret')).read() == 'secret'


def lists_of(job, kept):
	'''The change lists of kept's folder there now, by name: its folder's name, --, and a record.'''
	return [name for name in os.listdir(job.job_vault) if name.startswith(kept.name + '--') and name.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]


def strays_beside(job, kept):
	'''Files and folders a user put beside kept's folder, named like it but neither its folder nor its change list.'''
	made = [kept.path + '.stray', kept.path + '-extra', kept.path + '_' + rv.CONTENT_FILE_EXTENSION_NAME]
	open(made[0], 'w').close()
	os.makedirs(os.path.join(made[1], 'inside'))
	open(made[2], 'w').close()
	return made


def test_the_prune_removes_only_the_versions_own_folder_and_list(tmp_path):
	# haiku10 O9, O10: the prune's glob of V0's path and * took V0--<ts>.stray and V0--<ts>-extra/ with it. On design R since round 0.56
	# (prune_version(): the folder renamed into staging, from its own path, to a name drawn once (once_only_name()); its list found by change_list_names()); 0.54's cut-short case went with its prune
	job = three_versions(tmp_path)
	v0 = version(job, 0)
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	made = strays_beside(job, v0)
	rv.prune_oldest(info, job.job_name)
	assert list(info) == [1, 2] and not os.path.exists(v0.path) and lists_of(job, v0) == []
	assert all(os.path.lexists(path) for path in made), made
	assert os.path.isdir(os.path.join(made[1], 'inside'))
	for kept in rv.list_versions(job.job_vault):
		assert open(os.path.join(kept.path, 'D/secret')).read() == 'secret', kept.name


def test_a_vault_that_vanishes_after_its_versions_were_seen_fails_the_scan(tmp_path, monkeypatch):
	# haiku10 extra10 2: one lstat of the job vault giving ENOENT (a mergerfs branch dropping out) made the backup start
	# a whole V0 beside V0 to V2, and every scan after it fail on the two
	job = three_versions(tmp_path)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	before = vault_names(job)
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if os.path.abspath(os.fspath(path)) == job.job_vault:
			raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_a_new_vault_still_starts_at_v0(tmp_path):
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	assert dict(rv.get_vault_info(job.job_vault).vault_info_dict) == {}
	run_backup(job)
	assert [kept.number for kept in rv.list_versions(job.job_vault)] == [0]


# --- Task 2b fix round 1b ---

def test_a_gap_in_the_committed_versions_fails_the_scan(tmp_path):
	# a version deleted by hand, or a listing that left one out without an error: pruning past the gap would take the
	# version after it for the next one, and the missing version's links into the oldest would be broken when it is back
	job = three_versions(tmp_path)
	with open(os.path.join(job.monitor, 'keep'), 'w') as f:
		f.write('v3')
	run_backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]))
	v0, v2 = version(job, 0), version(job, 2)
	shutil.rmtree(v2.path)
	os.remove(v2.change_list)
	before = vault_names(job)
	with pytest.raises(rv.JobFailure) as failure:
		rv.get_vault_info(job.job_vault)
	# off a pool the text gives the way out at once (final review, Task 26's item 2): the versions below the gap, folders and lists, out of the
	# job vault, keeping them. It is run here: the scan then reads the one version left
	assert failure.value.reason == (f'versions are missing in {job.job_vault} between the committed versions 0 and 3, of which 3 are there. Move the '
		'versions numbered below 2 (their folders and change lists) out of the job vault, keeping them, and the next attempt goes on, or names what is next')
	assert_nothing_done(job, before, backup_keeping_two(job))
	assert os.path.isdir(v0.path) and os.path.isfile(v0.change_list)
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	for number in (0, 1):
		for path in (version(job, number).path, version(job, number).change_list):
			shutil.move(path, kept)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [3]


def test_a_kept_entry_says_why_it_is_kept(tmp_path, capsys):
	# FAILS (final review, c11-3): the line for a list named for a folder that is gone, which another folder (V0--junk, no version's) carries
	# the number of, said that its name does not say it is the change list of a version gone, though it does; now it says another folder
	# carries its number. An entry whose name does not read as such a list says the old words
	job = three_versions(tmp_path)
	v0 = version(job, 0)
	shutil.rmtree(v0.path)
	os.mkdir(os.path.join(job.job_vault, 'V0--junk'))
	odd = 'V5--2020-01-01_00-00-00_-0800--junk'
	open(os.path.join(job.job_vault, odd), 'w').close()
	capsys.readouterr()
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2]
	out = capsys.readouterr()
	lines = [line for line in (out.out + out.err).split('\n') if 'Keeping ' in line]
	assert any(line.endswith(f'Keeping {os.path.basename(v0.change_list)}: it names no folder there, and another folder carries its number') for line in lines), lines
	assert any(line.endswith(f'Keeping {odd}: it names no folder there, and its name does not say it is the change list of a version gone') for line in lines), lines
	assert len(lines) == 2


def test_versions_made_and_pruned_stay_contiguous(tmp_path, monkeypatch):
	# a failed attempt's number is taken again once its folder goes, and a prune takes only the oldest. On design R since round 0.56: the
	# failed attempt's folder is a hand-over's empty skeleton (a tree holding entries is rolled forward instead)
	job = three_versions(tmp_path)
	leftover = write_incomplete_version(job, 3, {})
	with open(os.path.join(job.monitor, 'keep'), 'w') as f:
		f.write('v3')
	run_backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]), keep_n_versions=3)
	assert not os.path.exists(leftover)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2, 3]


@pytest.mark.parametrize('how', ['emptied', 'listed_empty'])
def test_a_vault_that_shows_no_version_after_its_versions_were_seen_fails_the_scan(tmp_path, monkeypatch, how):
	# a mergerfs branch dropping out can show the job vault there but empty: a backup would start a whole V0
	job = three_versions(tmp_path)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	if how == 'emptied':
		aside = os.path.join(str(tmp_path), 'aside')
		os.makedirs(aside)
		for name in os.listdir(job.job_vault):
			if name.startswith('V'):
				os.rename(os.path.join(job.job_vault, name), os.path.join(aside, name))
	else:
		real_scandir = os.scandir
		def scandir(path='.'):
			if listed_folder(path) != os.path.realpath(job.job_vault):
				return real_scandir(path)
			return Listed([entry for entry in real_scandir(path) if not entry.name.startswith('V')])
		monkeypatch.setattr(rv.os, 'scandir', scandir)
	before = vault_names(job)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


def test_a_fresh_daemon_starts_an_empty_vault_at_v0(tmp_path):
	job = three_versions(tmp_path)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	for name in os.listdir(job.job_vault):
		path = os.path.join(job.job_vault, name)
		if name.startswith('V'):
			shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
	# a restart: nothing kept in memory
	rv.VAULTS_WITH_VERSIONS.clear()
	assert dict(rv.get_vault_info(job.job_vault).vault_info_dict) == {}
	run_backup(job)
	assert [kept.number for kept in rv.list_versions(job.job_vault)] == [0]


def test_a_vault_gone_after_the_daemon_listed_its_versions_is_refused_with_its_way_out(tmp_path):
	# FAILS on the head before the wording pass (b3a4 d9 F2): the refusal said 'not starting it again' and gave no way out, where its sibling for a
	# vault shown empty gives a restart. Both ways out are run: the disk mounted again (the vault is back where it was, and the next scan reads
	# it), and a restart after a removal on purpose (nothing kept in memory: the job starts anew)
	job = three_versions(tmp_path)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	aside = job.job_vault + '.aside'
	os.rename(job.job_vault, aside)
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(job.job_vault)
	assert refused.value.reason == (f'the vault {job.job_vault} is not there, though this daemon found versions in it: not starting it again. '
		'Mount its disk again, or, if it was removed on purpose with its disk mounted, restart reverberator')
	os.rename(aside, job.job_vault)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	shutil.rmtree(job.job_vault)
	with pytest.raises(rv.VaultScanError):
		rv.get_vault_info(job.job_vault)
	rv.VAULTS_WITH_VERSIONS.clear()
	assert dict(rv.get_vault_info(job.job_vault).vault_info_dict) == {}


# --- Task 2b fix round 2: an orphan goes only on positive evidence ---

def hide(monkeypatch, job, hidden):
	'''os.scandir() of the job vault leaving out, with no error, the entries for which hidden(name) is true: as a mergerfs
	branch dropping out shows it, each change list on one branch while each version folder spans several.'''
	real_scandir = os.scandir
	def scandir(path='.'):
		if listed_folder(path) != os.path.realpath(job.job_vault):
			return real_scandir(path)
		# an iterator and a context manager, as os.scandir() gives: the layout check lists the job vault in a with (round 0.56)
		with real_scandir(path) as entries:
			return Listed([entry for entry in entries if not hidden(entry.name)])
	monkeypatch.setattr(rv.os, 'scandir', scandir)


def assert_refused_everywhere(job, before):
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	assert_nothing_done(job, before, backup_keeping_two(job))


@pytest.mark.parametrize('memory', ['at_a_start', 'in_process'])
def test_every_list_hidden_removes_nothing(tmp_path, monkeypatch, memory):
	# review11: with no committed version showing, every folder was an orphan, rm -rf'd by the scan of a daemon that had not seen
	# the vault
	job = three_versions(tmp_path)
	if memory == 'in_process':
		rv.get_vault_info(job.job_vault)
	else:
		rv.VAULTS_WITH_VERSIONS.clear()
	before = vault_names(job)
	hide(monkeypatch, job, lambda name: name.endswith(rv.CONTENT_FILE_EXTENSION_NAME))
	assert_refused_everywhere(job, before)


@pytest.mark.parametrize('number', [0, 2], ids=['oldest', 'newest'])
def test_the_oldest_or_newest_list_hidden_removes_nothing(tmp_path, monkeypatch, number):
	# review11: the version whose list was hidden was rm -rf'd as an orphan below the oldest or above the newest
	job = three_versions(tmp_path)
	rv.VAULTS_WITH_VERSIONS.clear()
	hidden = os.path.basename(version(job, number).change_list)
	before = vault_names(job)
	hide(monkeypatch, job, lambda name: name == hidden)
	assert_refused_everywhere(job, before)


@pytest.mark.parametrize('number', [4, 5])
def test_a_leftover_past_the_recorded_latest_plus_one_fails_the_scan(tmp_path, number):
	job = three_versions(tmp_path)
	write_incomplete_version(job, number, {'x': 'y'})
	before = vault_names(job)
	assert_refused_everywhere(job, before)


def first_backup_leftover(tmp_path, manifest, staging=False):
	job = create_job(str(tmp_path))
	timestamp = '2021-01-02_00-00-00_-0800'
	if staging:
		# a first backup makes it, and flushes it, before V0's folder: a real cut leaves it
		os.makedirs(rv.staging_path(job.job_vault))
	if manifest != 'no_manifest':
		os.makedirs(job.job_vault, exist_ok=True)
		recorded = rv.VaultManifest(job.job_vault)
		if manifest != 'manifest_without_a_version':
			recorded.begin()
			recorded.commit(os.path.join(job.job_vault, f'V0--{timestamp}' if manifest == 'manifest_naming_it' else 'V0--2021-01-01_00-00-00_-0800'))
		recorded.close()
	return job, timestamp


def test_a_first_backups_crash_is_removed(tmp_path):
	# pin: passes on 984b831 and on 3321280. The vault has staging, as every first backup's cut has (made before V0's folder; the helper made
	# none before 0.56 refused a vault with versions and no staging). no current_version, no change list, and the manifest the backup opened
	# before making V0, recording no version
	job, timestamp = first_backup_leftover(tmp_path, 'manifest_without_a_version', staging=True)
	leftover = write_incomplete_version(job, 0, {'x': 'y'}, timestamp=timestamp)
	assert dict(rv.get_vault_info(job.job_vault).vault_info_dict) == {} and not os.path.exists(leftover)


@pytest.mark.parametrize('manifest', ['no_manifest', 'manifest_naming_it', 'manifest_naming_an_earlier_v0'])
def test_a_lone_v0_without_a_manifest_that_records_nothing_is_kept(tmp_path, manifest):
	# FAILS: (no_manifest) on 3321280 the vault reads as design R by its links (none), staging is made again and the scan removes the lone V0 as
	# a first backup's cut: no refusal ('DID NOT RAISE'), the leftover gone; the two with a manifest are refused there too, by the scan and
	# not by the check (another text, staging made). review12: a lone committed V0 whose list and link are out of the listing looks like this,
	# the manifest shown (naming V0) or not; a first backup whose manifest names V0 had its commit under way, and has staging, which a real cut
	# always leaves. With no staging and no list showing, the daemon's check refuses with the fourth text and writes nothing (no staging, no
	# database made or changed): on two attempts in a row, at both doors
	job, timestamp = first_backup_leftover(tmp_path, manifest)
	leftover = write_incomplete_version(job, 0, {'x': 'y'}, timestamp=timestamp)
	database = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	def kept_as_is():
		content = None
		if os.path.exists(database):
			with open(database, 'rb') as f:
				content = f.read()
		return sorted(os.listdir(job.job_vault)), content
	before = kept_as_is()
	for attempt in range(2):
		with pytest.raises(rv.VaultScanError) as scanned:
			rv.get_vault_info(job.job_vault)
		assert scanned.value.reason == no_change_list(job.job_vault) and not scanned.value.permanent
		with pytest.raises(rv.VaultScanError) as backed_up:
			run_backup(job)
		assert backed_up.value.reason == no_change_list(job.job_vault)
		assert os.path.isdir(leftover) and kept_as_is() == before
	assert not os.path.lexists(rv.staging_path(job.job_vault))
	assert os.path.exists(database) == (manifest != 'no_manifest')


def test_an_orphan_below_the_oldest_fails_the_scan(tmp_path):
	# a list hidden or moved, or a removal cut short by an older daemon (which removed the list first): no evidence
	job = three_versions(tmp_path)
	os.remove(version(job, 0).change_list)
	before = vault_names(job)
	assert_refused_everywhere(job, before)


@pytest.mark.parametrize('rename', ['renumbered', 'renamed_away'])
def test_a_version_folder_renamed_by_hand_keeps_its_list(tmp_path, rename):
	# haiku11: V2--ts renamed V5--ts or old-V2--ts: V2's list was deleted as stale, and V5 removed as an orphan
	job = three_versions(tmp_path)
	v2 = version(job, 2)
	new = os.path.join(job.job_vault, v2.name.replace('V2--', 'V5--', 1) if rename == 'renumbered' else 'old-' + v2.name)
	os.rename(v2.path, new)
	before = vault_names(job)
	assert_refused_everywhere(job, before)
	assert os.path.isdir(new) and os.path.isfile(v2.change_list)


def test_the_newest_list_renamed_by_hand_keeps_its_version(tmp_path):
	# haiku11: the newest list renamed x-V2--…: V2 was removed as an orphan above the newest
	job = three_versions(tmp_path)
	v2 = version(job, 2)
	os.rename(v2.change_list, os.path.join(job.job_vault, 'x-' + os.path.basename(v2.change_list)))
	before = vault_names(job)
	assert_refused_everywhere(job, before)
	assert os.path.isdir(v2.path)


def prune_keeping_v0_stale_list(job):
	'''V0 removed by a prune, then a change list named for it put back: a stale list below the oldest.'''
	v0 = version(job, 0)
	rv.prune_oldest(rv.get_vault_info(job.job_vault).vault_info_dict, job.job_name)
	assert not os.path.exists(v0.path)
	stale = rv.change_list_path(v0.path, 4096, 1)
	open(stale, 'w').close()
	return stale


def test_a_stale_list_below_the_oldest_is_deleted(tmp_path):
	job = three_versions(tmp_path)
	stale = prune_keeping_v0_stale_list(job)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [1, 2] and not os.path.exists(stale)


@pytest.mark.parametrize('number', [3, 9])
def test_a_stale_list_not_below_the_oldest_fails_the_scan(tmp_path, number):
	job = three_versions(tmp_path)
	stale = rv.change_list_path(os.path.join(job.job_vault, f'V{number}--2021-01-09_00-00-00_-0800'), 4096, 1)
	open(stale, 'w').close()
	before = vault_names(job)
	assert_refused_everywhere(job, before)
	assert os.path.isfile(stale)


@pytest.mark.parametrize('folder', ['Vacation--2020', 'V--notes', 'V7--old'])
def test_a_users_folder_that_claims_nothing_holds_nothing_back(tmp_path, folder):
	# review11 p5: a user's folder named V…--… held back every orphan, so any crash stopped the job. On design R since round 0.56 (a vault
	# of 0.54 is refused): the crash leftover is a hand-over's empty skeleton at the number after the newest, which goes
	job = three_versions(tmp_path)
	os.makedirs(os.path.join(job.job_vault, folder, 'inside'))
	leftover = write_incomplete_version(job, 3, {})
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	assert not os.path.exists(leftover) and os.path.isdir(os.path.join(job.job_vault, folder, 'inside'))


def test_the_daemons_own_commits_remember_the_vault(tmp_path, monkeypatch):
	# review11 p1: a vault this process started was never remembered, so a listing that showed it empty got a second V0
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	run_backup(job)
	assert os.path.abspath(job.job_vault) in rv.VAULTS_WITH_VERSIONS
	before = vault_names(job)
	hide(monkeypatch, job, lambda name: name.startswith('V'))
	assert isinstance(backup_keeping_two(job), rv.JobFailure)
	monkeypatch.undo()
	assert vault_names(job) == before


def test_the_prune_keeps_an_entry_named_like_a_list_that_is_no_file(tmp_path, capsys):
	# review11 p3: a folder named V0--<ts>--<record>.nsv went with V0. On design R since round 0.56 (prune_version()). The folder sorts before
	# V0's real list (its record begins with 0, and a real one with a larger digit). FAILS (the wave's re-review, t19 F1): version_change_list()
	# returned the folder, the removal of it failed (a folder), and the prune logged "Cannot remove the change list of ..., which is gone" for it,
	# leaving V0's real list stale, which the test had pinned as the quirk. Now version_change_list() takes regular files only, as read_job_vault()
	# does: V0's real list is removed with V0, the folder is kept, and nothing is logged. The scan refuses such a folder (it has a change list's
	# name and is no regular file) until a person moves it
	job = three_versions(tmp_path)
	v0 = version(job, 0)
	info = rv.get_vault_info(job.job_vault).vault_info_dict
	odd = os.path.join(job.job_vault, v0.name + '--0_B-0_ino' + rv.CONTENT_FILE_EXTENSION_NAME)
	os.makedirs(os.path.join(odd, 'inside'))
	real = [name for name in os.listdir(job.job_vault) if name.startswith(v0.name + '--') and os.path.isfile(os.path.join(job.job_vault, name))]
	assert len(real) == 1 and real[0] > os.path.basename(odd), 'the folder must sort before the real list for this pin'
	assert rv.version_change_list(job.job_vault, info[0]) == os.path.join(job.job_vault, real[0])
	capsys.readouterr()
	rv.prune_oldest(info, job.job_name)
	out = capsys.readouterr()
	assert list(info) == [1, 2] and not os.path.exists(v0.path) and os.path.isdir(os.path.join(odd, 'inside'))
	assert 'Cannot remove the change list' not in out.out + out.err
	assert not os.path.lexists(os.path.join(job.job_vault, real[0]))
	with pytest.raises(rv.VaultScanError, match='has a change list.s name but is no regular file'):
		rv.read_job_vault(job.job_vault, False)


# --- Task 2b fix round 3: the records never lag a committed change list ---

def keep_modified(job, text):
	with open(os.path.join(job.monitor, 'keep'), 'w') as f:
		f.write(text)
	return OrderedDict([event_entry(job, 'keep', 'modify')])


def link_number(job):
	return rv.vault_version_number(os.readlink(os.path.join(job.job_vault, 'current_version')))


def committed_folders(job):
	return {kept.number: kept.path for kept in rv.list_versions(job.job_vault)}


@pytest.mark.parametrize('manifest', ['shown', 'hidden'])
def test_a_lone_committed_v0_whose_list_and_link_are_hidden_is_kept(tmp_path, monkeypatch, manifest):
	# review12, haiku12 lone_v0: a lone committed V0 was taken for a first backup's leftover
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	run_backup(job)
	v0 = version(job, 0)
	rv.VAULTS_WITH_VERSIONS.clear()
	hidden = {os.path.basename(v0.change_list), 'current_version'} | ({rv.MANIFEST_FILE_NAME} if manifest == 'hidden' else set())
	hide(monkeypatch, job, lambda name: name in hidden)
	real_lstat, real_readlink = os.lstat, os.readlink
	def gone(path):
		path = os.path.abspath(os.fspath(path))
		return os.path.dirname(path) == job.job_vault and os.path.basename(path) in hidden
	def lstat(path, *args, **kwargs):
		if gone(path):
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_lstat(path, *args, **kwargs)
	def readlink(path, *args, **kwargs):
		if gone(path):
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real_readlink(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	monkeypatch.setattr(rv.os, 'readlink', readlink)
	with pytest.raises(rv.JobFailure):
		rv.get_vault_info(job.job_vault)
	monkeypatch.undo()
	assert os.path.isdir(v0.path) and os.path.isfile(v0.change_list)


def restart_and_scan(job):
	'''A restart: nothing in memory, then the job's scan: (the version folders it removed, the versions or the refusal).'''
	rv.VAULTS_WITH_VERSIONS.clear()
	folders = {os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith('V')} if os.path.isdir(job.job_vault) else set()
	try:
		scanned = list(rv.get_vault_info(job.job_vault).vault_info_dict)
	except rv.VaultScanError as e:
		scanned = e
	return sorted(path for path in folders if not os.path.lexists(path)), scanned


def commit_hooks(monkeypatch, kill_at=None, fail_place=False):
	'''
	The commit's steps, as the syscalls and calls that make them, recorded in order in the list returned, with a kill
	(Killed) at kill_at: 'writing' (half way through the change list's rows, in its private folder), 'manifest' (just
	after the manifest's commit), 'swap' (just after current_version is swapped in), 'placed' (just after the list's
	rename into place); with fail_place, that rename fails with ENOSPC instead.
	'''
	steps = []
	real_append, real_commit, real_replace = rv.TSVZ.appendLinesTabularFile, daemon().VaultManifest.commit, os.replace
	def append(path, rows, *args, **kwargs):
		if rv.CHANGE_LIST_FOLDER_PREFIX not in os.fspath(path):
			return real_append(path, rows, *args, **kwargs)
		if kill_at == 'writing':
			real_append(path, list(rows)[:1], *args, **kwargs)
			raise Killed()
		result = real_append(path, rows, *args, **kwargs)
		steps.append('list written')
		return result
	def commit(self, version_path=None):
		real_commit(self, version_path)
		if version_path is not None:
			steps.append('manifest')
			if kill_at == 'manifest':
				raise Killed()
	def replace(source, dest, *args, **kwargs):
		name = os.path.basename(os.fspath(dest))
		if name.endswith(rv.CONTENT_FILE_EXTENSION_NAME) and fail_place:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), dest)
		result = real_replace(source, dest, *args, **kwargs)
		if name == 'current_version':
			steps.append('link')
			if kill_at == 'swap':
				raise Killed()
		elif name.endswith(rv.CONTENT_FILE_EXTENSION_NAME):
			steps.append('list placed')
			if kill_at == 'placed':
				raise Killed()
		return result
	monkeypatch.setattr(rv.TSVZ, 'appendLinesTabularFile', append)
	monkeypatch.setattr(daemon().VaultManifest, 'commit', commit)
	monkeypatch.setattr(rv.os, 'replace', replace)
	return steps


def test_the_commit_writes_the_list_first_and_places_it_last(tmp_path, monkeypatch):
	# Task 2b fix round 4: the slow part, the list's rows written and synced in its private folder, comes before either
	# record names the version; the rename into place, the commit point, comes last
	job = three_versions(tmp_path)
	steps = commit_hooks(monkeypatch)
	run_backup(job, keep_modified(job, 'ordered'))
	monkeypatch.undo()
	assert steps == ['list written', 'manifest', 'link', 'list placed']


def private_folders(job):
	return [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]


# --- final fix a: the commit's undo decides only on what it can tell ---

def eio(path):
	return OSError(errno.EIO, os.strerror(errno.EIO), path)


def rename_done_then_eio(monkeypatch, name_is, lstat_fails):
	'''
	os.replace() onto a name name_is(name) takes is made, then reports EIO; and os.lstat() of that name raises EIO from
	then on when lstat_fails: whether it went cannot be told.
	'''
	real_replace, real_lstat = os.replace, os.lstat
	done = []
	def replace(source, dest, *args, **kwargs):
		result = real_replace(source, dest, *args, **kwargs)
		if name_is(os.path.basename(os.fspath(dest))):
			done.append(os.fspath(dest))
			raise eio(dest)
		return result
	def lstat(path, *args, **kwargs):
		if lstat_fails and os.fspath(path) in done:
			raise eio(path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'replace', replace)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	return done


def is_change_list(name):
	return name.endswith(rv.CONTENT_FILE_EXTENSION_NAME)


@pytest.mark.parametrize('first', [False, True])
def test_a_change_list_placed_that_cannot_be_looked_at_keeps_the_records_on_it(tmp_path, monkeypatch, capsys, first):
	# the rename was made and reported EIO, and the lstat after it failed with EIO too: lexists() said not there, so the
	# undo put the link back on V2 while V3 was committed (for a first backup, removed the link and V0's version row).
	# the records now stay as they are after any failure from the manifest's commit on
	if first:
		job = create_job(str(tmp_path))
		seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	else:
		job = three_versions(tmp_path)
	number = 0 if first else 3
	done = rename_done_then_eio(monkeypatch, is_change_list, lstat_fails=True)
	capsys.readouterr()
	with pytest.raises(OSError):
		run_backup(job, None if first else keep_modified(job, 'placed'))
	monkeypatch.undo()
	assert len(done) == 1 and os.path.isfile(done[0])
	assert link_number(job) == number
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.describes(version(job, number).path)
	finally:
		manifest.close()
	assert restart_and_scan(job)[1] == list(range(number + 1))


def test_a_first_backups_link_that_cannot_be_looked_at_keeps_the_manifests_version(tmp_path, monkeypatch, capsys):
	# the swap was made and reported EIO, and the link cannot be looked at: the manifest's version row was dropped on
	# lexists() alone, though the link may be there
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	done = rename_done_then_eio(monkeypatch, lambda name: name == 'current_version', lstat_fails=True)
	capsys.readouterr()
	with pytest.raises(OSError):
		run_backup(job)
	monkeypatch.undo()
	assert len(done) == 1
	assert link_number(job) == 0
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert rv.vault_version_number(manifest.conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()[0]) == 0
	finally:
		manifest.close()


@pytest.mark.parametrize('first', [False, True])
@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_current_version_that_is_no_link_fails_the_scan_and_is_left_as_it_is(tmp_path, monkeypatch, kind, first):
	# pin: passes on 984b831 and on 3321280 (a first backup's cut has its database, made by the backup's open, and the staging folder, both
	# made before V0's folder, which a vault of a version folder with no list and no layout needs to be read at all: from round 0.56 both).
	# something there that is no link, which the swap would have replaced (a file) or failed on (a folder)
	if first:
		job = create_job(str(tmp_path))
		seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
		os.makedirs(job.job_vault)
		rv.VaultManifest(job.job_vault).close()
		os.makedirs(rv.staging_path(job.job_vault))
	else:
		job = three_versions(tmp_path)
	link = os.path.join(job.job_vault, 'current_version')
	if os.path.lexists(link):
		os.remove(link)
	if kind == 'file':
		with open(link, 'w') as f:
			f.write('mine')
	else:
		os.mkdir(link)
		open(os.path.join(link, 'inside'), 'w').close()
	def left_as_it_is():
		if kind == 'file':
			assert open(link).read() == 'mine'
		else:
			assert os.listdir(link) == ['inside']
	# an orphan folder, which the scan can judge only by the record: a current_version that is no link is none, so the
	# attempt fails at the scan, before any copy, naming the entry, and removes nothing
	write_incomplete_version(job, 0 if first else 3, {'a.txt': 'partial'})
	before = vault_names(job)
	with pytest.raises(rv.VaultScanError, match='current_version is no link'):
		rv.get_vault_info(job.job_vault)
	steps = commit_hooks(monkeypatch)
	with pytest.raises(rv.JobFailure, match='current_version is no link'):
		run_backup(job, None if first else keep_modified(job, 'nolink'))
	monkeypatch.undo()
	assert steps == [] and vault_names(job) == before
	left_as_it_is()


# --- final fix h: a clean scan moves a lagging current_version forward ---

def lag_link(job, number):
	'''current_version put back on V<number>, as a daemon before 0.44 left it: the list placed, the swap killed.'''
	link = os.path.join(job.job_vault, 'current_version')
	os.remove(link)
	os.symlink(version(job, number).name, link, target_is_directory=True)


def test_the_link_is_moved_forward_atomically_by_the_commits_own_swap(tmp_path, monkeypatch):
	job = three_versions(tmp_path)
	lag_link(job, 0)
	swaps = []
	real_swap = rv.swap_current_version
	def swap(job_vault, text):
		swaps.append(text)
		return real_swap(job_vault, text)
	monkeypatch.setattr(rv, 'swap_current_version', swap)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	assert swaps == [version(job, 2).name] and os.readlink(os.path.join(job.job_vault, 'current_version')) == version(job, 2).name


def test_a_scan_never_moves_the_link_back(tmp_path):
	# pin: passes on 984b831 and on 3321280 (design R's port of the first half of 0.54's test_a_scan_never_moves_the_link_back_nor_after_a_failure:
	# the second half, a failed scan keeping a link behind it, is 0.54's, as an orphan after the newest holding entries is R's cut tree, not a
	# failure). a link naming a version above the newest listed (its list may be out of the listing), or the newest, stays
	job = three_versions(tmp_path)
	link = os.path.join(job.job_vault, 'current_version')
	for text in ('V7--2021-01-01_00-00-00_-0800', version(job, 2).name):
		os.remove(link)
		os.symlink(text, link)
		assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
		assert os.readlink(link) == text
	# the second half of 0.54's test (final review, t38-2: dropped as 0.54's, though design R keeps the rule): a scan that is refused leaves a
	# lagging link where it was. The link on V1, an orphan holding entries two numbers past the newest (a cut batch's tree is the next number
	# alone), which the scan refuses before anything moves
	lag_link(job, 1)
	write_incomplete_version(job, 4, {'x': 'y'})
	with pytest.raises(rv.VaultScanError, match='has no change list'):
		rv.get_vault_info(job.job_vault)
	assert os.readlink(link) == version(job, 1).name


@pytest.mark.parametrize('refused', ['one_folder', 'two_folders'])
def test_the_count_rules_refusal_names_the_private_folders_holding_lists_of_the_refused_folders(job, root_records, refused):
	# FAILS: 0.56.1's text names no private folder (as on 4e40d92, this task's parent: the assertion on the exact text), so its step followed
	# (V4 moved out) leaves V4's whole list to the next scan's removal of the private folders, by their name, and V4 could then come back
	# only with no rows; and on 0c5003c it names them after the folders ("keeping it, and with it <folder>, which holds a change list of
	# them"), so a retry between the step's two moves, with the folder gone and the private folder there, would remove that folder by its
	# name and the list with it (Astra's third point; fix round 1: the private folders first). Spec 2, the count rule's refusal:
	# v4_cut_beside_v3_removed() (V0 to V3, V4 cut once its list had its name, V3 removed by hand, the database emptied): the scan refuses V4
	# by the count rule, naming V4's private folder to move out with it, nothing removed; the step followed in the text's order (the private
	# folder, then V4, kept): the next scan reads V0 to V2, and the next backup (a whole-tree comparison, as the first batch after a start is)
	# commits V3. [two_folders] V0's list moved into a private folder of the write's mark in place of V0's own (V0 is a folder with no list
	# too, so of two or more every one is refused): both folders and both private folders named, the plural forms ("hold change lists", "of them", "keeping them")
	# pinned literally ([one_folder]: "holds a change list of it"), the private folders in the order of the folders, and the next scan reads V1
	# and V2, the next backup committing V3. The
	# lists the private folders hold are read before the two refused scans and compared, byte for byte, with the kept copies after the step:
	# this pins that the refusals and the step leave each list as it was (Task 4's leftovers, Q3)
	vault = job.job_vault
	_, path = v4_cut_beside_v3_removed(job)
	v4 = next(name for name in os.listdir(vault) if rv.is_version_folder_name(name) and rv.vault_version_number(name) == 4)
	held = [os.path.basename(os.path.dirname(path))]
	folders = [v4]
	if refused == 'two_folders':
		v0 = os.path.basename(folder_of(job, 0))
		first = rv.WHOLE_LIST_FOLDER_PREFIX + 'v0'
		os.mkdir(os.path.join(vault, first))
		v0_list = list_of(job, 0)
		os.rename(os.path.join(vault, v0_list), os.path.join(vault, first, v0_list))
		held, folders = [first] + held, [v0] + folders
	assert sorted(privates(job)) == sorted(held)
	def lists_in(top):
		found = {}
		for folder in held:
			for name in os.listdir(os.path.join(top, folder)):
				with open(os.path.join(top, folder, name), 'rb') as f:
					found[os.path.join(folder, name)] = f.read()
		return found
	before = lists_in(vault)
	assert len(before) == len(held) and all(before.values())
	rv.VAULTS_WITH_VERSIONS.clear()
	text = (f'{", ".join(folders)} in {vault} {"has" if len(folders) == 1 else "have"} no change list, and only one, at the number after the newest version, can be a backup cut off (if it '
		f'is still refused once every disk of the vault is there, move {", ".join(held)}, which {"holds a change list" if len(held) == 1 else "hold change lists"} '
		f'of {"it" if len(folders) == 1 else "them"}, and {", ".join(folders)} out of the job vault, keeping them, and the next attempt goes on, or names what is next)')
	if refused == 'one_folder':
		assert f'move {held[0]}, which holds a change list of it, and {v4} out of the job vault, keeping them, and the next attempt goes on, or names what is next)' in text
	if refused == 'two_folders':
		assert f'move {held[0]}, {held[1]}, which hold change lists of them, and {v0}, {v4} out of the job vault, keeping them, and the next attempt goes on, or names what is next)' in text
	# nothing removed: every entry of the job vault but the vault database's own files (the version folders and lists that show, V4's folder, current_version, staging,
	# the private folders) as before each refusal
	def entries():
		return sorted(name for name in os.listdir(vault) if not name.startswith(rv.MANIFEST_FILE_NAME))
	listed = entries()
	for attempt in range(2):
		with pytest.raises(rv.VaultScanError) as raised:
			rv.get_vault_info(vault)
		assert raised.value.reason == text
		assert sorted(privates(job)) == sorted(held) and all(os.path.isdir(os.path.join(vault, folder)) for folder in folders)
		assert entries() == listed
	kept = os.path.join(job.root, 'kept')
	os.makedirs(kept)
	for entry in held + folders:
		shutil.move(os.path.join(vault, entry), os.path.join(kept, entry))
	assert list(rv.get_vault_info(vault).vault_info_dict) == ([1, 2] if refused == 'two_folders' else [0, 1, 2])
	assert lists_in(kept) == before
	with open(os.path.join(job.monitor, 'c.txt'), 'w') as f:
		f.write('changed after')
	# a whole-tree comparison, as the daemon's first batch after a start is: the emptied database describes no version
	run_backup(job)
	assert [entry.number for entry in rv.list_versions(vault)] == ([1, 2, 3] if refused == 'two_folders' else [0, 1, 2, 3])


@pytest.mark.parametrize('refused', ['one_folder', 'two_folders'])
def test_the_count_rules_refusal_with_no_private_folder_to_move_has_no_held_clause_and_keeps_it_or_them(tmp_path, refused):
	# pin (the count rule's grammar, round 0.56.2): with no private folder holding a change list of a refused folder the text has no held
	# clause ("which holds a change list of it"), and "has"/"have" and "keeping it"/"keeping them" follow the number of folders refused
	# (the test above pins the texts that name private folders: its "keeping them" holds for one folder too, as a private folder moves with it).
	# V0 to V2 committed, then one folder with no change list two numbers past the newest (V4), or two (V4 and V5): the scan is refused at
	# the count rule, nothing removed
	job = three_versions(tmp_path)
	folders = [os.path.basename(write_incomplete_version(job, number, {'x': 'y'})) for number in ((4,) if refused == 'one_folder' else (4, 5))]
	before = vault_names(job)
	with pytest.raises(rv.VaultScanError) as raised:
		rv.get_vault_info(job.job_vault)
	assert raised.value.reason == (f'{", ".join(folders)} in {job.job_vault} {"has" if len(folders) == 1 else "have"} no change list, and only one, '
		'at the number after the newest version, can be a backup cut off (if it is still refused once every disk of the vault is there, move '
		f'{", ".join(folders)} out of the job vault, keeping {"it" if len(folders) == 1 else "them"}, and the next attempt goes on, or names what is next)')
	assert vault_names(job) == before


@pytest.mark.parametrize('step', ['manifest', 'swap'])
def test_a_first_backup_cut_after_its_manifest_commit_or_its_link_swap_is_finished_and_v0_is_kept(tmp_path, monkeypatch, step):
	# pin: passes on 984b831 and on 3321280 (design R's port of 0.54's test_a_crash_at_each_step_of_a_first_backups_commit, whose V0 went:
	# 0.54 removed a V0 a kill left with no list, where R finishes the commit the manifest names, places its list and keeps it). a first
	# backup's manifest names V0 from its commit on: killed just after it, or just after the link swap, the restart's scan finishes the commit
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	commit_hooks(monkeypatch, kill_at=step)
	with pytest.raises(Killed):
		run_backup(job)
	monkeypatch.undo()
	attempt = [name for name in os.listdir(job.job_vault) if name.startswith('V0--')]
	assert len(attempt) == 1
	removed, scanned = restart_and_scan(job)
	assert removed == [] and scanned == [0] and private_folders(job) == []
	assert link_number(job) == 0 and sorted(committed_folders(job)) == [0]
	assert open(os.path.join(job.job_vault, attempt[0], 'keep')).read() == 'k'


# --- final fix i: the job's own scan removes the private folders of change lists a crash cut off ---

def hot_journal(job):
	'''A write transaction on the manifest killed in its middle, by a process of its own: a hot journal beside it.'''
	path = os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME)
	code = ('import os, sqlite3, sys\n'
		'conn = sqlite3.connect(sys.argv[1], isolation_level=None)\n'
		'conn.execute("PRAGMA cache_size = 1")\n'
		'conn.execute("BEGIN IMMEDIATE")\n'
		'for i in range(2000):\n'
		'    conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (f"junk{i}", "x" * 500))\n'
		'os._exit(9)\n')
	subprocess.run([sys.executable, '-c', code, path], check=False)
	assert os.path.exists(path + '-journal')


def test_a_first_backup_killed_while_its_list_is_written_with_a_hot_journal_is_cleaned_by_the_jobs_scan(tmp_path, monkeypatch):
	# a manifest with a hot journal cannot be read read-only; the job opens it, which rolls the journal back, and its scan
	# removed the orphan V0 but left the private folder
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	commit_hooks(monkeypatch, kill_at='writing')
	# a SIGKILL runs no clean up
	monkeypatch.setattr(rv, 'discard_change_list', lambda temp_path: None)
	with pytest.raises(Killed):
		run_backup(job)
	monkeypatch.undo()
	assert len(private_folders(job)) == 1
	hot_journal(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	assert len(private_folders(job)) == 1
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert dict(rv.get_vault_info(job.job_vault).vault_info_dict) == {}
	finally:
		manifest.close()
	assert private_folders(job) == [] and not [name for name in os.listdir(job.job_vault) if name.startswith('V0--')]
	run_backup(job)
	assert sorted(committed_folders(job)) == [0] and link_number(job) == 0 and private_folders(job) == []


def test_a_hot_journal_is_rolled_back_by_a_scan_that_comes_before_any_open_of_the_manifest(tmp_path, monkeypatch):
	# the backuper scans its vault before it opens the manifest (review18): a read only open cannot roll a hot journal
	# back ("attempt to write a readonly database"), which failed every attempt of a new job whose first backup was killed. On design R
	# since round 0.56: the scan's read of the layout (recorded_layout(), read-write) rolls it back, and the open after it keeps the
	# journal's name, empty
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	commit_hooks(monkeypatch, kill_at='writing')
	monkeypatch.setattr(daemon(), 'discard_change_list', lambda temp_path: None)
	with pytest.raises(Killed):
		run_backup(job)
	monkeypatch.undo()
	hot_journal(job)
	rv.VAULTS_WITH_VERSIONS.clear()
	assert dict(rv.get_vault_info(job.job_vault).vault_info_dict) == {}
	assert os.path.getsize(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME) + '-journal') == 0
	assert private_folders(job) == [] and not [name for name in os.listdir(job.job_vault) if name.startswith('V0--')]
	run_backup(job)
	assert sorted(committed_folders(job)) == [0] and link_number(job) == 0


@pytest.mark.parametrize('killed', ['after_the_rename', 'after_the_folders_flush', 'after_the_pool_check', 'at_the_commit'])
@pytest.mark.parametrize('journal', ['rolled_back', 'hot'])
def test_a_first_backup_killed_from_its_lists_rename_to_its_commit_keeps_v0_and_goes_on(tmp_path, root_records, monkeypatch, killed, journal):
	# FAILS on the base (Task 4): V0 removed and backed up again (with no current_version and a database naming no version, the scan takes V0
	# for a first backup's cut), where this expects it placed. Spec Q105 (a), §1 test 11 (pin 5 of the write's design check): a first backup
	# killed (Killed; no clean up: discard_change_list() a no-op, as a SIGKILL runs none) at four of the calls from its list's rename to its
	# commit point (the setters between the pool check and the commit, record_matched(), set_previous_list(), set_rule_count() and
	# set_layout(), only fill the manifest's open transaction, which a kill there leaves uncommitted as one inside the commit does, and are
	# not killed apart): right after the rename to the list's name in its private folder, right after that folder's flush, right after the pool check
	# that follows the list, and inside VaultManifest.commit before the real commit; its journal then left hot (hot_journal()) or rolled back
	# (the handler's close). Then a restart's scan and two backups: V0 placed (its folder kept, its list at its name holding the rows the
	# write was given, current_version naming it, no private folder left), both backups commit (V1, V2), and no line says the vault database
	# lost the inner mount points. With the file of inner mount points written after the list (0.56's order) the kills before it fail every
	# next attempt (the write's design check, probe P3: "is not there and the vault database lost the inner mount points it held"): this is
	# that order's pin
	job = create_job(str(tmp_path))
	vault = job.job_vault
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
	def named():
		# a list at its name in a private folder: anything there but the temporary name
		return any(entry != rv.CHANGE_LIST_TEMP_NAME for folder in private_folders(job) for entry in os.listdir(os.path.join(vault, folder)))
	def killing_after(function, when):
		def call(*args, **kwargs):
			result = function(*args, **kwargs)
			if when(*args, **kwargs):
				raise Killed()
			return result
		return call
	given = []
	real_prepare = rv.prepare_change_list
	def prepare(content_file_name, rows, *args, **kwargs):
		# the rows come as an iterable read once
		rows = list(rows)
		given.append([(rv.stored_name(row[0]), row[1], row[2], None if row[3] in (None, '', 'None') else rv.stored_name(row[3])) for row in rows])
		return real_prepare(content_file_name, rows, *args, **kwargs)
	real_commit = daemon().VaultManifest.commit
	def commit(self, version_path=None):
		if version_path is not None:
			raise Killed()
		return real_commit(self, version_path)
	# the root_records fixture's own patches stay: only these go at the context's end
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', prepare)
		# a SIGKILL runs no clean up
		patched.setattr(rv, 'discard_change_list', lambda list_path: None)
		if killed == 'after_the_rename':
			patched.setattr(rv.os, 'rename', killing_after(os.rename, lambda source, dest, *args, **kwargs: os.path.basename(os.fspath(source)) == rv.CHANGE_LIST_TEMP_NAME))
		elif killed == 'after_the_folders_flush':
			patched.setattr(rv, 'fsync_path', killing_after(rv.fsync_path, lambda path, folder=False: folder and os.path.basename(path).startswith(rv.WHOLE_LIST_FOLDER_PREFIX)))
		elif killed == 'after_the_pool_check':
			patched.setattr(rv.PoolGuard, 'require', killing_after(rv.PoolGuard.require, lambda guard: named()))
		else:
			patched.setattr(daemon().VaultManifest, 'commit', commit)
		with pytest.raises(Killed):
			run_backup(job)
	[rows] = given
	[private] = private_folders(job)
	[name] = [entry for entry in os.listdir(os.path.join(vault, private)) if entry != rv.CHANGE_LIST_TEMP_NAME]
	[attempt] = [entry for entry in os.listdir(vault) if entry.startswith('V0--')]
	assert rv.change_list_names(name, attempt) and not os.path.lexists(os.path.join(vault, 'current_version'))
	if journal == 'hot':
		hot_journal(job)
	lines = []
	real_log = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (lines.append(message), real_log(path, message, **kwargs))[1])
	removed, scanned = restart_and_scan(job)
	assert removed == [] and scanned == [0], (removed, scanned)
	assert os.path.isdir(os.path.join(vault, attempt)) and private_folders(job) == [] and link_number(job) == 0
	assert [tuple(row) for row in rv.iter_change_list(os.path.join(vault, name))] == rows
	# the first a whole comparison, as the daemon's start makes over a database that does not describe the newest version
	keep_modified(job, 'one')
	run_backup(job)
	run_backup(job, keep_modified(job, 'two'))
	assert sorted(committed_folders(job)) == [0, 1, 2] and link_number(job) == 2
	# that text is raised as a JobFailure, which would have failed a backup above, not logged; the capture is asserted live (the backups'
	# own lines passed through it) so a bypassed capture shows
	assert [line for line in lines if line.startswith('Created new backup at')]
	assert not [line for line in lines if 'lost the inner mount points' in line]


def test_the_jobs_scan_removes_only_real_folders_of_the_private_prefix(tmp_path):
	job = three_versions(tmp_path)
	private = os.path.join(job.job_vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'cut')
	os.mkdir(private)
	open(os.path.join(private, 'V3--2021-01-01_00-00-00_-0800--1.00_KiB-1.00_ino' + rv.CONTENT_FILE_EXTENSION_NAME), 'w').close()
	elsewhere = os.path.join(str(tmp_path), 'elsewhere')
	os.mkdir(elsewhere)
	open(os.path.join(elsewhere, 'kept'), 'w').close()
	link = os.path.join(job.job_vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'link')
	os.symlink(elsewhere, link)
	near = os.path.join(job.job_vault, 'x' + rv.CHANGE_LIST_FOLDER_PREFIX + 'near')
	os.mkdir(near)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	assert not os.path.exists(private) and os.path.islink(link) and os.listdir(elsewhere) == ['kept'] and os.path.isdir(near)


# --- the rules telling a version's change list agree (final wave; 0.54's read_version_moves(), the fourth, went in round 0.56) ---

def test_the_three_rules_telling_a_versions_change_list_agree(tmp_path):
	# read_job_vault() (CHANGE_LIST_RECORD), the prune's change_list_names() (version_change_list()) and change_list_of() /
	# parse_change_list_name() each tell whether an entry is the change list of a version folder: on every name the daemon
	# writes, and on the odd names of the scan's tests, they say the same
	from tests.harness import write_change_list
	folder = 'V3--2021-01-01_00-00-00_-0800'
	extension = rv.CONTENT_FILE_EXTENSION_NAME
	written = [os.path.basename(rv.change_list_path(folder, size, inodes)) for size in (0, 1, 1023, 1024, 12288, 1610612736, 10 ** 15)
		for inodes in (0, 1, 999, 1000, 1500, 10 ** 7)]
	records = ['1.00_KB-1.00_ino', '1.00_KiB-1.00K_ino', '1.00KiB-1.00_ino', '١_B-1_ino', '1_B-1_ino', '12--00_KiB-4.00_ino',
		'1.00_KiB-1.00_inoX', '1.00_KiB-1.00', 'junk', '1e3_B-1_ino', '1.00_kiB-1.00_ino', '1.00_KiB-1.00_Ki_ino', '+1_B-1_ino',
		'1_B--1_ino', '1.5.0_B-1_ino', ' 1_B-1_ino', '1_B-1_ino ', 'inf_B-1_ino', 'nan_B-1_ino', '1_iB-1_ino', '1_EiB-1_ino',
		'0x1_B-1_ino', '1_B-1_ino.x']
	odd = [f'{folder}--{record}{extension}' for record in records] + [
		f'{folder}--1_B-1_ino', f'{folder}--1_B-1_ino{extension}~', f'{folder}.stray', f'{folder}-extra', f'{folder}_{extension}',
		f'{folder}--1_B-1_ino{extension.upper()}', f'{folder[:-6]}--1_B-1_ino{extension}', f'{folder}--{folder}--1_B-1_ino{extension}',
		f'V3--notes{extension}', f'V3--2021-01-01_00-00-00_-0800x--1_B-1_ino{extension}']
	told = {}
	for at, name in enumerate(written + odd):
		vault = os.path.join(str(tmp_path), f'v{at}')
		version_path = os.path.join(vault, folder)
		os.makedirs(version_path)
		path = os.path.join(vault, name)
		write_change_list(path, '/m', [('x', 'modify', None)])
		try:
			by_scan = rv.read_job_vault(vault, False).change_lists.get(3) == path
		except rv.VaultScanError:
			by_scan = False
		by_prune = rv.change_list_names(name, folder)
		by_name = (rv.parse_change_list_name(name) or (None, None))[1] == folder
		told[name] = (by_scan, by_prune, by_name)
	assert [name for name, verdicts in told.items() if len(set(verdicts)) != 1] == []
	assert all(told[name][0] for name in written)
	# of the odd ones, only these are change lists: forms format_bytes() writes too
	assert [name for name in odd if told[name][0]] == [f'{folder}--{record}{extension}' for record in ('1.00_KiB-1.00K_ino', '1.00KiB-1.00_ino', '1_B-1_ino')]


# --- round 9, Task 3 fix round 2: a commit cut off between its link swap and its list's placement ---


def cut_off_at_the_swap(job, step='swap', **backup_options):
	'''A backup of three_versions' job killed at step of its commit, run with backup_options: the folder it left.'''
	# a monkeypatch of its own: undoing the test's would undo a fake pool's too
	with pytest.MonkeyPatch.context() as hooks:
		commit_hooks(hooks, kill_at=step)
		with pytest.raises(Killed):
			run_backup(job, keep_modified(job, 'cut'), **backup_options)
	attempt = [name for name in os.listdir(job.job_vault) if name.startswith('V3--') and os.path.isdir(os.path.join(job.job_vault, name))]
	assert len(attempt) == 1
	return os.path.join(job.job_vault, attempt[0])


def test_a_cut_off_commit_is_still_refused_while_a_disk_is_missing(tmp_path, monkeypatch, fake_pool):
	job = three_versions(tmp_path)
	attempt = cut_off_at_the_swap(job)
	_, b = fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.drop(b)
	rv.VAULTS_WITH_VERSIONS.clear()
	with pytest.raises(rv.PoolNotReady) as failure:
		rv.get_vault_info(job.job_vault)
	assert failure.value.reason == f'disk {b} of pool {job.vault} is not mounted'
	assert os.path.isdir(attempt) and link_number(job) == 3


# --- round 9, Task 3 fix round 3: a failed commit leaves its records and its unplaced list to the scan ---




@pytest.mark.parametrize('lost', [(1,), (1, 2), (0,), (0, 2)], ids=['one_in_between', 'two_in_between', 'the_oldest', 'the_oldest_and_one_in_between'])
@pytest.mark.parametrize('beside', [False, True], ids=['alone', 'beside_a_cut_backup'])
@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'on_a_pool'])
def test_a_version_whose_change_list_is_lost_is_kept_by_an_empty_one(tmp_path, root_records, fake_pool, lost, beside, pooled, monkeypatch):
	# FAILS on 0.56.6: [one_in_between] "versions are missing", with the step to move every version before it out, and once they were out this one too; [the_oldest], [two_in_between] to move them out. The step
	# printed is done, once: every version that stays reads as before, and the next backup commits. A cut backup's folder at the number after the newest stays: the step names each folder that moves, and never
	# that one. On a pool a folder below the oldest listed version, V0 here, moves out: it can be what a prune left whose disk was out, which an empty list would keep as a version with versions missing above it
	job = create_job(str(tmp_path))
	vault = job.job_vault
	if pooled:
		fake_pool.add(job.vault, ['a', 'b'])
	expected = versions_to(job, 3)
	assert rv.PoolGuard([vault]).covers(vault) == pooled
	if beside:
		put_text(job.monitor, 'b/y.txt', 'changed in 4')
		def cut(*args, **kwargs):
			raise rv.JobFailure('cut')
		with monkeypatch.context() as patched, pytest.raises(rv.JobFailure, match='cut'):
			patched.setattr(rv, 'prepare_change_list', cut)
			run_backup(job)
		rv.VAULTS_WITH_VERSIONS.clear()
	paths = {number: folder_of(job, number) for number in lost}
	folders = [os.path.basename(path) for path in paths.values()]
	for number in lost:
		os.remove(os.path.join(vault, list_of(job, number)))
	named = folders + ([os.path.basename(folder_of(job, 4))] if beside else [])
	out = 0 in lost and pooled
	empty = [os.path.join(vault, zero_list(os.path.basename(paths[number]))) for number in lost if number or not pooled]
	steps = []
	if empty:
		it, them = ('that version', 'it') if len(empty) == 1 else ('those versions, one each', 'them')
		steps.append(f'make an empty file {", ".join(empty)}, which keeps {it} (history then shows of {them} only what the version folders tell)')
	if out:
		steps.append(f'move {folders[0]} out of the job vault, keeping it')
	refused_at_both_doors(job, f'{", ".join(named)} in {vault} {"has" if len(named) == 1 else "have"} no change list, and only one, at the number after the newest version, can be a backup cut off (if it is still '
		f'refused once every disk of the vault is there, {", and ".join(steps)}{GOES_ON})')
	for path in empty:
		open(path, 'x').close()
	if out:
		shutil.move(paths[0], str(tmp_path / 'moved out'))
		del expected[0]
	assert sorted(rv.get_vault_info(vault).vault_info_dict) == sorted(expected)
	put_text(job.monitor, 'b/y.txt', 'changed in 4')
	expected[4] = snapshot_tree(job.monitor)
	run_backup(job)
	assert kept_versions_wrong(job, expected) == []
	# each empty list says 0 bytes of its version
	view_truth.WRONG.clear()


def test_a_lost_change_list_and_a_folder_that_is_no_versions_get_a_step_each(tmp_path, root_records):
	# FAILS on 0.56.6: both are moved out. V1's list lost, and a folder with none two numbers past the newest
	job = create_job(str(tmp_path))
	vault = job.job_vault
	versions_to(job, 3)
	os.remove(os.path.join(vault, list_of(job, 1)))
	v1, v5 = os.path.basename(folder_of(job, 1)), os.path.basename(write_incomplete_version(job, 5, {'x': 'y'}))
	refused_at_both_doors(job, f'{v1}, {v5} in {vault} have no change list, and only one, at the number after the newest version, can be a backup cut off (if it is still refused once every disk of the vault is '
		f'there, make an empty file {os.path.join(vault, zero_list(v1))}, which keeps that version (history then shows of it only what the version folders tell), and move {v5} out of the job vault, keeping it{GOES_ON})')


def steps_followed(job):
	"""
	Each refusal of the scan's followed as printed until a scan takes the vault, by a person who does not know whether a folder was committed:
	the numbers of the version folders moved out of the job vault, to a folder beside it.
	"""
	vault, out = job.job_vault, os.path.join(job.root, 'moved out')
	os.makedirs(out, exist_ok=True)
	for _ in range(5):
		rv.VAULTS_WITH_VERSIONS.clear()
		try:
			rv.get_vault_info(vault)
			return sorted(int(name[1:].partition('--')[0]) for name in os.listdir(out) if os.path.isdir(os.path.join(out, name)) and name.startswith('V'))
		except rv.VaultScanError as e:
			reason = e.reason
		if 'Unless you know' in reason:
			moved = [reason.partition(f' in {vault} ')[0]]
		else:
			moved = [name for part in re.findall(r'\bmove ([^;]+?) out of the job vault', reason) for name in os.listdir(vault) if name in part]
			for path in re.findall(r'/[^ ,;]+?\.nsv', reason.partition('make an empty file ')[2]):
				open(path, 'x').close()
		for name in dict.fromkeys(moved):
			shutil.move(os.path.join(vault, name), os.path.join(out, name))
	raise AssertionError(f'still refused: {reason}')


# V0 to V3, then: the versions whose lists are lost, how V4 was cut beside them ('' for no V4, 'cut' before its list is written, 'listed' with its
# list whole in its private folder), the number of a folder made by hand, whether the database is emptied, and the folders the steps move out
STEPS_KEEP = {
	# the cut one lies two past the newest version listed
	'the_newest_list_lost_beside_a_cut_backup': ((3,), 'cut', None, True, []),
	'every_list_lost': ((0, 1, 2, 3), '', None, False, []),
	'every_list_lost_beside_a_cut_backup_with_no_database': ((0, 1, 2, 3), 'cut', None, True, []),
	'two_lists_lost_and_a_folder_past_a_gap': ((0, 2), '', 7, False, [7]),
	# the private folder says which is the cut one
	'a_cut_backup_whose_list_waits_and_a_folder_after_it': ((), 'listed', 5, False, [5]),
	'the_newest_list_lost_a_cut_backup_and_a_folder_after_it': ((3,), 'cut', 5, False, [5]),
}


@pytest.mark.parametrize('state', STEPS_KEEP)
def test_the_steps_followed_keep_every_version_and_move_no_cut_backup(tmp_path, monkeypatch, root_records, state):
	# FAILS on 0.56.6 (each): a step moved out versions that an empty list keeps, or the cut backup. Followed to the end, only what was made by hand
	# goes; every version reads as before, and after the next backup too
	lost, beside, stray, emptied, moved = STEPS_KEEP[state]
	job = create_job(str(tmp_path))
	expected = versions_to(job, 3)
	if beside:
		put_text(job.monitor, 'b/y.txt', 'changed in 4')
		def cut(*args, **kwargs):
			raise rv.JobFailure('cut')
		with monkeypatch.context() as patched, pytest.raises(rv.JobFailure, match='cut'):
			patched.setattr(rv, 'prepare_change_list', cut) if beside == 'cut' else patched.setattr(rv.VaultManifest, 'set_rule_count', cut)
			run_backup(job)
	for number in lost:
		os.remove(os.path.join(job.job_vault, list_of(job, number)))
	if stray:
		write_incomplete_version(job, stray, {'x': 'y'})
	if emptied:
		empty_manifest(job)
	assert steps_followed(job) == moved
	assert set(range(4)) <= set(rv.get_vault_info(job.job_vault).vault_info_dict)
	assert kept_versions_wrong(job, expected) == []
	run_backup(job)
	assert kept_versions_wrong(job, expected) == []
	# an empty list says 0 bytes of its version
	view_truth.WRONG.clear()


def test_with_no_version_listed_the_step_keeps_each_folder_but_the_last(tmp_path, root_records):
	# FAILS on 0.56.6, which moved all four out: every list lost and the database emptied, so no version is listed and the folders follow on from V0
	job = create_job(str(tmp_path))
	vault = job.job_vault
	versions_to(job, 3)
	folders = [os.path.basename(folder_of(job, number)) for number in range(4)]
	for number in range(4):
		os.remove(os.path.join(vault, list_of(job, number)))
	empty_manifest(job)
	with pytest.raises(rv.VaultScanError) as refused:
		rv.get_vault_info(vault)
	assert refused.value.reason == (f'{", ".join(folders)} in {vault} have no change list, and only one, at the number after the newest version, can be a backup cut off (if it is still refused once every disk of the vault is '
		f'there, make an empty file {", ".join(os.path.join(vault, zero_list(folder)) for folder in folders[:3])}, which keeps those versions, one each (history then shows of them only what the version folders tell){GOES_ON})'), refused.value.reason


@pytest.mark.parametrize('pooled', [False, True], ids=['off_a_pool', 'stand_in_pool'])
def test_the_one_version_left_is_kept_by_an_empty_list_where_nothing_names_it(tmp_path, root_records, fake_pool, pooled):
	# FAILS on 0.56.6, which moved it out: V3 alone, V0 to V2 removed as a prune does, its list lost and the database emptied. A lone folder is named,
	# as with no version before it there is no backup it could be the cut of
	job = create_job(str(tmp_path))
	if pooled:
		fake_pool.add(job.vault, ['a', 'b'])
	versions_to(job, 3)
	for number in range(3):
		folder = folder_of(job, number)
		os.remove(os.path.join(job.job_vault, list_of(job, number)))
		shutil.rmtree(folder)
	os.remove(os.path.join(job.job_vault, list_of(job, 3)))
	empty_manifest(job)
	assert steps_followed(job) == []
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [3]
	view_truth.WRONG.clear()


def test_the_step_names_nothing_of_the_folder_a_cut_backup_can_be_and_counts_what_it_moves(tmp_path):
	# V0 to V2; a folder with no list at V3, which can be a backup cut off, and one at V7, each with a list of its number under another name beside
	# it, V7 with a list in a private folder too. The step moves V7 and what is kept of its list, "it" and "its number" by what goes, and names
	# nothing of V3
	job = three_versions(tmp_path)
	vault = job.job_vault
	v3, v7 = (os.path.basename(write_incomplete_version(job, number, {'x': 'y'})) for number in (3, 7))
	other3, other7 = (other_stamp(zero_list(folder)) for folder in (v3, v7))
	for name in (other3, other7):
		open(os.path.join(vault, name), 'x').close()
	private = rv.WHOLE_LIST_FOLDER_PREFIX + 'v7'
	os.mkdir(os.path.join(vault, private))
	open(os.path.join(vault, private, zero_list(v7)), 'x').close()
	refused_at_both_doors(job, f"{v3}, {v7} in {vault} have no change list, and only one, at the number after the newest version, can be a backup cut off (if {other7} is {v7}'s change list under another name, give it its name back; "
		f'if it is still refused once every disk of the vault is there, move {private}, which holds a change list of it, and {other7}, named as a change list of its number, and {v7} out of the job vault, keeping them{GOES_ON})')


def test_a_gap_below_a_version_whose_list_is_lost_is_still_one(tmp_path, root_records):
	# V1 is gone, V2's list lost: what lies below V1 goes out, and V2 is kept by the next step. FAILS on 0.56.6, which took V2 for the gap
	job = create_job(str(tmp_path))
	vault = job.job_vault
	versions_to(job, 3)
	os.remove(os.path.join(vault, list_of(job, 1)))
	shutil.rmtree(folder_of(job, 1))
	os.remove(os.path.join(vault, list_of(job, 2)))
	with pytest.raises(rv.VaultScanError, match='versions are missing .* of which 2 are there. Move the versions numbered below 1 '):
		rv.get_vault_info(vault)
