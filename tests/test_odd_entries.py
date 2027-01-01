'''
Round 0.56.5: one odd entry of the monitored folder is backed up as far as the vault can hold it, and is no reason for a job's backups to fail:
a time past what a row holds, lengths that sum past 1 EiB, a link that leads above the vault, a file longer than the vault's filesystem takes,
a tree deeper than Python's own limit of calls. And the mode of a folder's copy while a backup works.
'''
import errno
import os
import random
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict
import pytest
import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.harness import deep_tree, event_entry, reverberator_script, run_backup, seed_monitor, shm_held, wait_for_committed_count, write_rule
from tests.scratch_images import SCRATCH, LoopImage, ScratchTmpfs, needs_ext4, needs_mount
from tests.test_manifest import FOLDER_BYTES, FOLDER_ROW, file_row, manifest_of_rows
from tests.test_restore import destination, restore
from tests.test_restore_in_place import root_meta_store
from tests.test_verify_replay import manifest_rows

# 2300-01-01, in ns: past the 64 bits a row's column takes, which end in 2262
FAR = 10_413_792_000 * 10 ** 9
# 1800-01-01, before the earliest time ext4 and XFS keep, 1901-12-13
OLD = -5_364_662_400 * 10 ** 9


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture
def not_read_whole(monkeypatch):
	'''The suite's own check, which reads each version's files whole around every backup (tests/version_view_ground_truth.py), off: it would not come to the end of a hole of 1 EiB.'''
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)


def write(job, rel, text):
	with open(os.path.join(job.monitor, rel), 'w') as f:
		f.write(text)


def date(job, *rels, ns=FAR):
	for rel in rels:
		os.utime(os.path.join(job.monitor, rel), ns=(ns, ns))


def sparse(job, rel, length):
	with open(os.path.join(job.monitor, rel), 'wb') as f:
		try:
			os.truncate(f.fileno(), length)
		except OSError as e:
			if e.errno != errno.EFBIG:
				raise
			# ext4 takes 16 TiB, f2fs 3.94 TiB
			pytest.skip(f'the filesystem of the test folder takes no file of {length:,} bytes')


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
@pytest.mark.unit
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
	code, _, err = restore(tmp_path, capsys, job.monitor + '/', out, '--version', str(len(versions) - 1))
	assert (code, err) == (0, '')
	assert [os.lstat(os.path.join(out, os.path.basename(job.monitor), rel)).st_mtime_ns for rel in ('d/x', 'd', '')] == [FAR, FAR, FAR]


@pytest.mark.parametrize('rel', ['d/x', 'd/'])
@pytest.mark.unit
def test_an_attribute_event_that_changes_nothing_of_an_entry_dated_past_2262_makes_no_version(job, rel):
	# FAILS on 0.56.4 at the first version
	seed_monitor(job, {'d/x': 'a'})
	date(job, 'd/x', 'd')
	versions = run_backup(job)
	assert run_backup(job, OrderedDict([event_entry(job, rel, 'attrib')])) == versions
	# two times past a row's end are one there: from the one to the other the attribute event alone makes no version
	date(job, 'd/x', 'd', ns=FAR + 10 ** 9)
	assert run_backup(job, OrderedDict([event_entry(job, rel, 'attrib')])) == versions


@pytest.mark.parametrize('at', ['the flush', "the folder's time"])
@pytest.mark.unit
def test_the_version_before_a_cut_backup_keeps_a_folders_time_past_2262_or_the_nearest_a_row_holds(job, monkeypatch, at):
	# FAILS on 0.56.4 at the first version, and on 169b915 for a cut between a record in the folder and its time given back: the version before kept the time of the cut.
	# the cut batch changes an entry of d, so the version before records it there, and the roll-forward gives that folder its row's time where the folder's differs
	seed_monitor(job, {'d/x': 'a', 'keep': '0'})
	date(job, 'd')
	run_backup(job)
	write(job, 'd/x', 'b')
	date(job, 'd')
	if at == 'the flush':
		cut(monkeypatch, job)
	else:
		# the version before then has for d the row's time, 2262-04-11, the nearest to its own: the suite's own view check, which would say it differs, is off here
		monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
		def fails(self, folder, give=rv.TreeWriter.give_back_times):
			if folder == 'd':
				raise rv.JobFailure('a disk was full')
			give(self, folder)
		with monkeypatch.context() as patch:
			patch.setattr(rv.TreeWriter, 'give_back_times', fails)
			with pytest.raises(rv.JobFailure):
				run_backup(job)
	before, newest = [os.stat(os.path.join(version, 'd')).st_mtime_ns for version in run_backup(job)]
	assert newest == FAR
	assert before == (FAR if at == 'the flush' else 2 ** 63 - 1)


@pytest.fixture
def on_tmpfs(job):
	'''job with its monitored folder on the tmpfs at /dev/shm, which holds a time before 1901-12-13, as the vault's XFS or ext4 does not.'''
	with shm_held():
		try:
			top = tempfile.mkdtemp(prefix='reverb-old-', dir='/dev/shm')
		except OSError as e:
			pytest.skip(f'no folder can be made in /dev/shm: {e}')
		try:
			os.utime(top, ns=(OLD, OLD))
			if os.stat(top).st_mtime_ns != OLD:
				pytest.skip('/dev/shm does not hold a time before 1901')
			yield job._replace(monitor=top)
		finally:
			shutil.rmtree(top)


@pytest.mark.unit
def test_a_file_and_a_folder_dated_before_1901_make_no_version_of_nothing(on_tmpfs):
	# FAILS on 8e90573: each full comparison found them changed, as the row held the time and the vault's copy the earliest its filesystem keeps
	seed_monitor(on_tmpfs, {'d/x': 'a'})
	date(on_tmpfs, 'd/x', 'd', ns=OLD)
	versions = run_backup(on_tmpfs)
	assert run_backup(on_tmpfs) == versions and run_backup(on_tmpfs) == versions
	for sync in (True, False):
		for entry in (('d/x', 'attrib'), ('d/', 'attrib')):
			assert run_backup(on_tmpfs, OrderedDict([event_entry(on_tmpfs, *entry)]), only_sync_attributes=sync) == versions, (entry, sync)


@pytest.mark.parametrize('how', ['a comparison', 'its event'])
@pytest.mark.unit
def test_a_change_from_one_time_before_1901_to_another_is_backed_up_where_the_vault_keeps_it(on_tmpfs, how):
	# FAILS on 169b915: both were one time in the row, so no version came and a restore gave the earlier one
	seed_monitor(on_tmpfs, {'photo': 'a'})
	# 1895 and 1896
	first, then = -2_366_841_600 * 10 ** 9, -2_335_305_600 * 10 ** 9
	date(on_tmpfs, 'photo', ns=first)
	vault = tempfile.mkdtemp(prefix='reverb-old-vault-', dir='/dev/shm')
	try:
		job = on_tmpfs._replace(vault=vault, job_vault=os.path.join(vault, on_tmpfs.job_name))
		run_backup(job)
		date(job, 'photo', ns=then)
		versions = batch(job, *([('photo', 'attrib')] if how == 'its event' else []))
		assert [os.lstat(os.path.join(version, 'photo')).st_mtime_ns for version in versions] == [first, then]
		assert run_backup(job) == versions
	finally:
		shutil.rmtree(vault)


@pytest.mark.unit
@pytest.mark.parametrize('dated', ['today', '2300-01-01'])
def test_a_large_sparse_file_prunes_no_version_at_a_size_limit_whatever_its_time(job, not_read_whole, dated):
	# FAILS on 0.56.4 for 2300 (OverflowError), and without row_time() in VaultManifest.look_at_rooms(): the copy, all hole, then counts its length, 1 GiB, and the older versions go
	seed_monitor(job, {'keep': '0'})
	run_backup(job, backup_size_limit='30M')
	for i in range(1, 9):
		write(job, 'keep', str(i))
		if i == 5:
			sparse(job, 'x', 1 << 30)
			if dated != 'today':
				date(job, 'x')
		assert len(run_backup(job, backup_size_limit='30M')) == i + 1


# ---- lengths that sum past 1 EiB, or past what 64 bits hold: sparse files take no room, and a version counts each by its length until a look at a size limit

EIB = 1 << 60


@pytest.mark.parametrize('size, inodes', [(1023 << 50, 12), (EIB, 999 * 10 ** 15), (EIB + (EIB >> 1), 10 ** 18), (16 * EIB, 25 * 10 ** 20), (3 << 90, 10 ** 30)])
@pytest.mark.unit
def test_the_name_of_a_version_reads_back_whatever_it_counts(tmp_path, size, inodes):
	# FAILS on 0.56.4 but for the first: KeyError: 6, and 9 for the last. The name's last unit is Pi (P for inodes), as every release reads it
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
@pytest.mark.unit
def test_files_whose_lengths_sum_past_an_eib_are_backed_up_listed_pruned_and_restored(job, not_read_whole, tmp_path, capsys, when, lengths):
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
	code, stdout, err = restore(tmp_path, capsys, path, out, '--version', str(len(versions) - 1))
	assert (code, err) == (0, '') and f'{lengths[0] / 2 ** 50:.2f} PiB' in stdout
	assert os.lstat(os.path.join(out, '0')).st_size == lengths[0]

	# a limit of bytes looks at what the copies take, nothing here, so it prunes for the others' room alone; the version made after that look is named by it
	for text in '12':
		write(job, 'keep', text)
		versions = run_backup(job, backup_size_limit='1Mi')
	assert os.path.basename(versions[0]).startswith('V0--') and rv.list_versions(job.job_vault)[-1].size < 1 << 20
	with open(os.path.join(job.monitor, 'keep'), 'wb') as f:
		f.write(os.urandom(2 << 20))
	# a change past the limit by itself: every version goes but the newest before it, which is never removed
	run_backup(job, backup_size_limit='1Mi')
	assert [version.number for version in rv.list_versions(job.job_vault)] == [len(versions) - 1, len(versions)]


@pytest.mark.unit
def test_the_sums_of_the_rows_are_exact_past_what_64_bits_hold(job):
	# FAILS on 8e90573: rounded as a float's sum is. On 0.56.4: sqlite3.OperationalError, integer overflow
	longest = (1 << 63) - 1
	manifest = manifest_of_rows(job, {'a': file_row(longest), 'd/': FOLDER_ROW, 'd/b': file_row(longest), 'd/c': file_row(3)})
	total = 2 * longest + 3 + FOLDER_BYTES
	assert manifest.totals() == (total, 4, 0)
	assert manifest.size_under('d/') == (longest + 3, 2)
	manifest.close()


@pytest.mark.parametrize('length', [EIB, (1 << 62) + 100], ids=['1 EiB', 'a length no float holds'])
@pytest.mark.unit
def test_a_folder_of_long_sparse_files_leaves_with_a_name_that_reads_back(job, not_read_whole, length):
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
@pytest.mark.unit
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


# ---- a file longer than the vault's filesystem takes

@pytest.fixture
def takes_1_gib(monkeypatch):
	'''
	The vault's filesystem takes no file past 1 GiB: a file size limit of this process stands in for one of a filesystem (ext4's 16 TiB), as the
	kernel answers both with EFBIG, to cp and to the program's own probe. Python ignores the signal that comes with it, cp has to be told to.
	'''
	command, limits = rv.copy_command, resource.getrlimit(resource.RLIMIT_FSIZE)
	monkeypatch.setattr(rv, 'copy_command', lambda *args: ['sh', '-c', 'trap "" XFSZ; exec "$@"', 'sh', *command(*args)])
	resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 30, limits[1]))
	yield lambda: resource.setrlimit(resource.RLIMIT_FSIZE, limits)
	resource.setrlimit(resource.RLIMIT_FSIZE, limits)


def long_file(path, data_at, data=4):
	'''A sparse file of 5 GiB with data bytes at data_at, made by a process with no size limit.'''
	subprocess.run([sys.executable, '-c', 'import os, resource, sys; resource.setrlimit(resource.RLIMIT_FSIZE, (resource.getrlimit(resource.RLIMIT_FSIZE)[1],) * 2); '
		'f = open(sys.argv[1], "r+b" if os.path.exists(sys.argv[1]) else "wb"); f.seek(int(sys.argv[2])); f.write(b"d" * int(sys.argv[3])); f.truncate(5 << 30)',
		path, str(data_at), str(data)], check=True)


def not_backed_up(capsys):
	out = capsys.readouterr()
	return [line.partition('NOT BACKED UP: ')[2] for line in (out.out + out.err).splitlines() if 'NOT BACKED UP: ' in line]


# the end of the line of a file left out for its length, after its path
TOO_LONG = "a file longer than the vault's filesystem takes; the vault keeps what it holds of it, and this version adds nothing of it"


def batch(job, *entries):
	'''A batch of events, (rel, event) each, or with none a full comparison: the versions there then.'''
	return run_backup(job, OrderedDict([event_entry(job, rel, event) for rel, event in entries]) if entries else None)


def read(version, rel):
	with open(os.path.join(version, rel)) as f:
		return f.read()


@pytest.mark.parametrize('data_at', [0, 3 << 30], ids=['a hole at the limit', 'data past it'])
@pytest.mark.parametrize('when', ['the first version', 'a later one', 'a file the version holds grown'])
@pytest.mark.unit
def test_a_file_longer_than_the_vaults_filesystem_takes_is_left_out_with_its_line(job, not_read_whole, capsys, takes_1_gib, when, data_at):
	# FAILS on 0.56.4: JobFailure, copying ... into the vault failed: cp: failed to extend (or error writing) ...: File too large, at every attempt
	held = when.endswith('grown')
	seed_monitor(job, {'keep': '0', **({'d/x': 'old'} if held else {'d/': None})})
	path = os.path.join(job.monitor, 'd', 'x')
	if when != 'the first version':
		run_backup(job)
	long_file(path, data_at)
	write(job, 'keep', '1')
	capsys.readouterr()
	line = f'{path}: {TOO_LONG}'
	versions = run_backup(job)
	assert not_backed_up(capsys) == [line]
	# a version that held the file keeps its last copy
	assert [os.path.lexists(os.path.join(version, 'd', 'x')) for version in versions] == [held] * len(versions)
	assert not held or read(versions[-1], 'd/x') == 'old'
	assert read(versions[-1], 'keep') == '1'
	# with nothing else changed no version comes, and the line is said again
	assert batch(job) == versions and not_backed_up(capsys) == [line]
	assert batch(job, ('d/x', 'modify')) == versions and not_backed_up(capsys) == [line]
	assert os.listdir(rv.staging_path(job.job_vault)) == []
	# a vault that takes it, from the next comparison on
	takes_1_gib()
	versions = run_backup(job)
	assert os.lstat(os.path.join(versions[-1], 'd', 'x')).st_size == 5 << 30 and not_backed_up(capsys) == []


@pytest.mark.parametrize('how', ['a comparison', 'its events'])
@pytest.mark.unit
def test_a_file_the_version_holds_that_grows_too_long_keeps_its_last_copy(job, not_read_whole, capsys, takes_1_gib, how):
	# FAILS on 8e90573: a batch of that file alone made a version, without it
	seed_monitor(job, {'keep': '0', 'x': 'old'})
	versions = run_backup(job)
	path = os.path.join(job.monitor, 'x')
	long_file(path, 0)
	events = lambda *rels: batch(job, *((rel, 'modify') for rel in rels if how == 'its events'))
	capsys.readouterr()
	assert events('x') == versions and not_backed_up(capsys) == [f'{path}: {TOO_LONG}']
	write(job, 'keep', '1')
	versions = events('keep', 'x')
	assert not_backed_up(capsys) == [f'{path}: {TOO_LONG}']
	assert [read(version, 'x') for version in versions] == ['old', 'old']


@pytest.mark.parametrize('held', [True, False], ids=['a held file', 'a new one'])
@pytest.mark.unit
def test_a_file_that_grows_too_long_as_it_is_copied_is_left_out_as_one_that_was_so_before(job, not_read_whole, capsys, monkeypatch, takes_1_gib, held):
	# FAILS on 169b915: a held file left the newest version, so its last copy went with the older ones; the line of a new one had other words
	seed_monitor(job, {'keep': '0', **({'x': 'old'} if held else {})})
	run_backup(job)
	path = os.path.join(job.monitor, 'x')
	write(job, 'x', 'new')
	write(job, 'keep', '1')
	command = rv.copy_command
	def grows(source, *args):
		# the batch has looked at the file by now
		if source == path:
			long_file(path, 0)
		return command(source, *args)
	capsys.readouterr()
	with monkeypatch.context() as patch:
		patch.setattr(rv, 'copy_command', grows)
		versions = batch(job, ('keep', 'modify'), ('x', 'modify'))
	assert read(versions[-1], 'keep') == '1' and [os.path.lexists(os.path.join(version, 'x')) for version in versions] == [held, held]
	assert not held or read(versions[-1], 'x') == 'old'
	# a row for what the version holds, and none for what it does not
	assert manifest_rows(job) == {'keep', *(['x'] if held else [])}
	assert not_backed_up(capsys) == [f'{path}: {TOO_LONG}']
	assert batch(job) == versions and not_backed_up(capsys) == [f'{path}: {TOO_LONG}']
	assert os.listdir(rv.staging_path(job.job_vault)) == []


@pytest.mark.parametrize('rel, entry', [('x', ('x', 'create')), ('d/x', ('d/', 'create')), ('d/x', None)], ids=['its event', 'its folder\'s event', 'a comparison'])
@pytest.mark.unit
def test_a_file_too_long_prunes_no_version_at_a_size_limit_and_nothing_of_it_is_written(job, not_read_whole, monkeypatch, takes_1_gib, rel, entry):
	# FAILS on 8e90573: the estimate counts the file's data, so the older versions go, and cp writes all of it before it is refused
	seed_monitor(job, {'keep': '0'})
	for i in range(1, 4):
		write(job, 'keep', str(i))
		assert len(run_backup(job, backup_size_limit='1Mi')) == i
	os.makedirs(os.path.dirname(os.path.join(job.monitor, rel)), exist_ok=True)
	long_file(os.path.join(job.monitor, rel), 0, data=2 << 20)
	command, copied = rv.copy_command, []
	monkeypatch.setattr(rv, 'copy_command', lambda source, *args: copied.append(source) or command(source, *args))
	write(job, 'keep', '4')
	entries = None if entry is None else OrderedDict([event_entry(job, *event) for event in (('keep', 'modify'), entry)])
	assert len(run_backup(job, entries, backup_size_limit='1Mi')) == 4
	assert os.path.join(job.monitor, rel) not in copied and os.path.join(job.monitor, 'keep') in copied


@pytest.mark.unit
def test_a_file_too_long_makes_no_version_of_nothing_on_a_pool(job, fake_pool, not_read_whole, capsys, takes_1_gib):
	# FAILS on 8e90573: a pool's batch of that file alone made a version that changed nothing, which Keep N Versions counts
	for branch in fake_pool.add(job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	seed_monitor(job, {'keep': '0'})
	versions = run_backup(job)
	path = os.path.join(job.monitor, 'x')
	long_file(path, 0)
	capsys.readouterr()
	for event in ('create', 'modify', 'modify'):
		assert batch(job, ('x', event)) == versions
	assert not_backed_up(capsys) == [f'{path}: {TOO_LONG}'] * 3


@pytest.mark.parametrize('data_at', [0, 3 << 30], ids=['a hole at the limit', 'data past it'])
@pytest.mark.unit
def test_a_restore_onto_a_filesystem_that_takes_less_than_the_file_says_so_once(job, not_read_whole, tmp_path, capsys, takes_1_gib, data_at):
	# FAILS on 8e90573: a failure to try again, so every run of that restore said to run it again
	limits = resource.getrlimit(resource.RLIMIT_FSIZE)
	takes_1_gib()
	seed_monitor(job, {'d/keep': '0'})
	long_file(os.path.join(job.monitor, 'd', 'x'), data_at)
	run_backup(job)
	resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 30, limits[1]))
	write_rule(job)
	out = destination(tmp_path)
	code, said, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'd') + '/', out, '--version', '0')
	assert code == 1 and 'File too large' in err and 'run the same restore again' not in said + err, said + err
	assert os.listdir(os.path.join(out, 'd')) == ['keep']


@pytest.mark.unit
def test_the_vault_is_asked_about_a_length_once_a_batch(job, not_read_whole, monkeypatch, takes_1_gib):
	# pin: the size estimate, the drop-out look and each copy share one answer, so a batch writes one probe for each length
	seed_monitor(job, {'keep': '0'})
	run_backup(job, backup_size_limit='1Gi')
	for name in ('x', 'y'):
		long_file(os.path.join(job.monitor, name), 0)
	real, asked = rv.refused_by_vault, []
	monkeypatch.setattr(rv, 'refused_by_vault', lambda st, job_vault: asked.append(st.st_size) or real(st, job_vault))
	write(job, 'keep', '1')
	entries = OrderedDict(event_entry(job, rel, 'create') for rel in ('keep', 'x', 'y'))
	run_backup(job, entries, backup_size_limit='1Gi')
	assert asked == [5 << 30]


@pytest.mark.unit
def test_a_file_under_4_gib_is_not_asked_about(job, not_read_whole, monkeypatch):
	# pin: the probe is for a file that could be too long alone, so no other batch pays for it
	seed_monitor(job, {'keep': '0'})
	run_backup(job)
	sparse(job, 'x', rv.LONG_FILE_FROM - 1)
	asked, real = [], os.unlink
	monkeypatch.setattr(os, 'unlink', lambda path, *args, **kwargs: asked.append(str(path)) or real(path, *args, **kwargs))
	run_backup(job)
	assert [path for path in asked if '.kind-probe-' in path] == []


@pytest.mark.privileged
@needs_ext4
@needs_mount
@pytest.mark.parametrize('data_at', [None, 0, 17 << 40], ids=['all hole', 'data at its start', 'data past 16 TiB'])
def test_a_file_of_18_tib_is_left_out_of_a_vault_on_ext4(job, capsys, data_at):
	# FAILS on 0.56.4: JobFailure at every attempt. A real filesystem's own refusal of a length, which the probe asks before any copy
	seed_monitor(job, {})
	with ScratchTmpfs(job.monitor), LoopImage(os.path.join(SCRATCH, 'odd-entries'), 64, mount_point=job.vault, filesystem='ext4'):
		seed_monitor(job, {'keep': '0'})
		run_backup(job)
		path = os.path.join(job.monitor, 'x')
		with open(path, 'wb') as f:
			if data_at is not None:
				f.seek(data_at)
				f.write(b'data')
			f.truncate(18 << 40)
		write(job, 'keep', '1')
		capsys.readouterr()
		versions = run_backup(job)
		line = f'{path}: {TOO_LONG}'
		assert len(versions) == 2 and not_backed_up(capsys) == [line]
		assert not os.path.lexists(os.path.join(versions[-1], 'x'))
		assert run_backup(job) == versions and not_backed_up(capsys) == [line]


# ---- a tree deeper than Python's own limit of 1,000 calls

@pytest.mark.unit
def test_the_program_may_call_itself_once_a_folder_of_the_longest_path(tmp_path, process_env):
	# FAILS on 0.56.4: RecursionError. os.makedirs() calls itself once a folder on every Python, as shutil.rmtree() does on 3.11 and 3.12.3. In a process of its own, which starts with Python's limit
	code = ('import os, shutil, sys; sys.path.insert(0, sys.argv[1]); import reverberator as rv\n'
		'try:\n\trv.main(["status", "--state_dir", sys.argv[2]])\nexcept SystemExit:\n\tpass\n'
		'os.chdir(sys.argv[2]); os.makedirs("d/" * 2000); shutil.rmtree("d"); print("done")')
	(tmp_path / 'state').mkdir()
	root = os.path.dirname(os.path.dirname(reverberator_script()))
	ran = subprocess.run([sys.executable, '-c', code, root, str(tmp_path / 'state')], env=process_env, capture_output=True, text=True, timeout=120)
	assert ran.stdout.endswith('done\n'), ran.stderr[-600:]


@pytest.mark.process
def test_a_deep_tree_a_cut_backup_left_in_the_vault_is_cleared_by_the_next_start(job, monkeypatch, run_reverberator):
	# FAILS on 0.56.4 under Python 3.11 and 3.12.3 alone: the scan's shutil.rmtree() ends in a RecursionError at every attempt, and no version comes
	seed_monitor(job, {'keep': '0'})
	run_backup(job)
	deep_tree(os.path.join(job.monitor, 'deep'), 1200)
	cut(monkeypatch, job)
	# such a shutil.rmtree() in this process has Python's own limit
	subprocess.run(['rm', '-rf', os.path.join(job.monitor, 'deep')], check=True)
	write(job, 'keep', '1')
	write_rule(job)
	run_reverberator(job.rule_path)
	versions = wait_for_committed_count(job, 2, timeout=60)
	assert sorted(os.listdir(versions[-1])) == ['keep']


# ---- the mode of a folder's copy while a backup works

@pytest.mark.unit
@pytest.mark.parametrize('made', ['by the first version', 'by a later one', 'in the version before', 'again after a cut'])
def test_a_folder_of_a_version_is_the_daemons_alone_until_it_gets_its_mode(job, monkeypatch, made):
	# FAILS on 0.56.4: each folder has the umask's mode here.
	old, seen = os.umask(0o022), {}
	def looked(real):
		def gives(source, dest, *args, **kwargs):
			path = dest.rstrip('/')
			if not os.path.islink(path) and os.path.isdir(path):
				seen.setdefault(path, (stat.S_IMODE(os.lstat(path).st_mode), sorted(os.listdir(path))))
			return real(source, dest, *args, **kwargs)
		return gives
	try:
		seed_monitor(job, {'keep': '0'} if made == 'by a later one' else {'keep': '0', 'd/e/f': 'f'})
		if made != 'by the first version':
			run_backup(job)
			write(job, 'keep', '1')
		if made == 'by a later one':
			seed_monitor(job, {'d/e/f': 'f'})
		elif made == 'in the version before':
			write(job, 'd/e/f', 'g')
		elif made == 'again after a cut':
			shutil.rmtree(os.path.join(job.monitor, 'd'))
			cut(monkeypatch, job)
			seed_monitor(job, {'d/e/f': 'f'})
		with monkeypatch.context() as patch:
			for name in ('copy_file_meta', 'copy_new_folder_meta'):
				patch.setattr(rv, name, looked(getattr(rv, name)))
			versions = run_backup(job)
	finally:
		os.umask(old)
	# the first look at each is at a folder just made: d by what it holds, and d/e, as a folder on its way through staging has another name
	assert [[mode for mode, held in seen.values() if held == name][:1] for name in (['e'], ['f'])] == [[0o700], [0o700]]
	for version in versions:
		for rel in ('d', 'd/e'):
			if os.path.isdir(os.path.join(version, rel)):
				assert stat.S_IMODE(os.stat(os.path.join(version, rel)).st_mode) == 0o755


@pytest.mark.unit
def test_the_folders_a_caller_asks_about_are_made_for_the_daemon_alone(tmp_path):
	# FAILS on 0.56.4: as the umask leaves them. The replay asks which folders it made on the way to an entry, and gives each its monitored folder's mode at its end; a
	# caller that does not ask gets the umask's mode
	old = os.umask(0o022)
	try:
		made = []
		assert rv.real_folders_to(str(tmp_path), 'd/e/f', make=True, made=made) and made == ['d', 'd/e']
		assert rv.real_folders_to(str(tmp_path), 'g/h/f', make=True)
	finally:
		os.umask(old)
	assert [stat.S_IMODE(os.stat(tmp_path / rel).st_mode) for rel in ('d', 'd/e', 'g', 'g/h')] == [0o700, 0o700, 0o755, 0o755]


# ---- a path through very many links

def chain_of_links(top, links, text=''):
	'''top/link1 to top, each link<n> to link<n-1> behind text, up to link<links>: the last of them.'''
	os.symlink(top, f'{top}/link1')
	for n in range(2, links + 1):
		os.symlink(f'{text}link{n - 1}', f'{top}/link{n}')
	return f'{top}/link{links}'


@pytest.mark.unit
def test_a_path_is_resolved_through_40_links_and_no_more(tmp_path):
	# FAILS on 8e90573, which takes it further
	top = os.path.realpath(tmp_path)
	last = chain_of_links(top, 41)
	assert rv.real_path(f'{top}/link40/x') == f'{top}/x'
	assert rv.real_path(f'{last}/x') == f'{last}/x'


@pytest.mark.unit
def test_a_path_through_very_many_links_of_long_texts_is_taken_as_written_at_once(tmp_path):
	# FAILS on 8e90573
	top = os.path.realpath(tmp_path)
	os.mkdir(f'{top}/d')
	path = f'{chain_of_links(top, 300, "d/../" * 200)}/x'
	began = time.monotonic()
	assert rv.real_path(path) == path
	assert time.monotonic() - began < 1
	# past 4,096 names with fewer than 40 links, as well, where nothing is at its end (XFS takes a link text of 1,023 bytes)
	os.mkdir(f'{top}/e')
	path = f'{chain_of_links(f"{top}/e", 12, "../e/" * 200)}/x'
	assert rv.real_path(path) == path


@pytest.mark.unit
def test_a_path_of_very_many_names_that_the_kernel_follows_is_told_where_it_leads(job, tmp_path):
	# FAILS where the end of the names is the path as written: the kernel counts links alone, and a job whose path leads into its own vault waits, however the way there is written. The look ends at once
	os.makedirs(os.path.join(job.job_vault, 'V0--x'))
	path = job.job_vault
	for n in range(12):
		# XFS takes a link text of 1,023 bytes
		os.symlink('/' * (1000 - len(path)) + path, tmp_path / f'way{n}')
		path = str(tmp_path / f'way{n}')
	began = time.monotonic()
	assert rv.real_path(f'{path}/V0--x') == os.path.realpath(os.path.join(job.job_vault, 'V0--x'))
	assert rv.own_vault_problem(path, job.job_vault) is not None and rv.root_meta_now(path).mode == stat.S_IMODE(os.stat(job.job_vault).st_mode) != 0o777
	assert rv.real_path(f'{path}/gone') == f'{path}/gone'
	assert time.monotonic() - began < 1
	# FAILS where what is no folder is asked too: the kernel's text of it is no path
	path = '/proc/self/ns/net'
	for n in range(12):
		os.symlink('/' * (1000 - len(path)) + path, tmp_path / f'aside{n}')
		path = str(tmp_path / f'aside{n}')
	assert rv.real_path(path) == path and rv.own_vault_problem(path, job.job_vault) is None


@pytest.mark.unit
def test_a_path_is_resolved_as_the_kernel_reads_it(tmp_path, monkeypatch):
	# pin: a loop, `..` after a link, an end that is missing, a relative path
	top = os.path.realpath(tmp_path)
	os.makedirs(f'{top}/a/b')
	os.symlink('two', f'{top}/one')
	os.symlink(f'{top}/one', f'{top}/two')
	os.symlink('a/b', f'{top}/l')
	assert rv.real_path(f'{top}/one/x') == f'{top}/one/x'
	assert rv.real_path(f'{top}/l/..') == f'{top}/a'
	assert rv.real_path(f'{top}/l/gone/er/../f') == f'{top}/a/b/gone/f'
	monkeypatch.chdir(f'{top}/a')
	assert rv.real_path('../l/.//f') == f'{top}/a/b/f'
	assert rv.real_path('') == f'{top}/a'


@pytest.mark.unit
def test_a_path_is_resolved_as_os_path_realpath_resolves_it(tmp_path, monkeypatch):
	# pin, on small random trees with no loop: each link leads through what was there before it, or through names nothing ever gets
	for tree in range(100):
		draw = random.Random(tree)
		top = os.path.join(os.path.realpath(tmp_path), str(tree))
		os.mkdir(top)
		folders, names = [top], ['.', '..', 'gone']
		def walk():
			return '/'.join(draw.choice(names) for _ in range(draw.randint(1, 5)))
		for n in range(12):
			path, kind = os.path.join(draw.choice(folders), f'n{n}'), draw.choice(['folder', 'file', 'link', 'link'])
			if kind == 'folder':
				os.mkdir(path)
				folders.append(path)
			elif kind == 'file':
				open(path, 'w').close()
			else:
				os.symlink(walk() if draw.random() < 0.7 else os.path.join(draw.choice(folders), walk()), path)
			names.append(f'n{n}')
		monkeypatch.chdir(draw.choice(folders))
		for _ in range(40):
			asked = walk() if draw.random() < 0.3 else os.path.join(draw.choice(folders), walk())
			assert rv.real_path(asked) == os.path.realpath(asked), (tree, asked)
