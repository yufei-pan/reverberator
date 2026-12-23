'''
What a large batch holds in memory (round 0.56.4, spec E1): one record for each kind of change a comparison finds, the change list given to
tsvz a part at a time, and the replay noting only the entries it did not apply. A part is MANIFEST_BATCH_SIZE, 10,000 rows, lowered to PART here.
'''
import errno
import itertools
import os
import shutil
from collections import OrderedDict
import pytest
import TSVZ
import reverberator as rv
from tests.harness import change_list_of, committed_versions, event_entry, latest_version, long_rel, put_long, run_backup, seed_monitor
from tests.test_r_scan import root_records

pytestmark = pytest.mark.unit

PART = 50


@pytest.fixture(autouse=True)
def parts_of_fifty(poll_fast, monkeypatch):
	monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', PART)


def test_a_comparison_makes_one_record_a_kind(job):
	# FAILS on the base: 2,000 records, one an entry, each with a time of its own.
	# V0 of 3,000 files, then 500 rewritten, 500 of another mode, 500 deleted and 500 new; the whole tree compared
	names = [f'd{i // 100:02d}/f{i:04d}' for i in range(3000)]
	seed_monitor(job, {name: name for name in names})
	run_backup(job)
	rewritten, chmodded, deleted = names[:500], names[500:1000], names[1000:1500]
	new = [f'd{i // 100:02d}/n{i:04d}' for i in range(500)]
	seed_monitor(job, {name: 'another text of this file' for name in rewritten} | {name: name for name in new})
	for name in chmodded:
		os.chmod(os.path.join(job.monitor, name), 0o600)
	for name in deleted:
		os.remove(os.path.join(job.monitor, name))
	entries = OrderedDict()
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		rv.compare_scopes(entries, manifest, latest_version(job).path, job.monitor, rv.TouchedScopes([''], []))
	finally:
		manifest.rollback()
		manifest.close()
	assert {os.path.relpath(path, job.monitor): values.event for path, values in entries.items()} == {
		**dict.fromkeys(rewritten, 'modify'), **dict.fromkeys(chmodded, 'attrib'), **dict.fromkeys(deleted, 'delete'), **dict.fromkeys(new, 'create')}
	assert len({id(values) for values in entries.values()}) <= 4
	assert len({values.iso_time for values in entries.values()}) == 1


def test_tsvz_gets_a_change_list_a_part_at_a_time(job, root_records, monkeypatch):
	# FAILS on the base: tsvz gets the 121 rows in one call.
	# V0, then a batch of 120 new files in an order of its own, and the monitored folder's own mode: a stand-in on TSVZ.appendLinesTabularFile
	# counts the rows of each call for a private folder; the list holds the files in the batch's order, then the monitored folder's own row
	seed_monitor(job, {'d/first': 'f'})
	run_backup(job)
	names = [f'd/f{i * 37 % 120:03d}' for i in range(120)]
	seed_monitor(job, {name: name for name in names})
	os.chmod(job.monitor, 0o750)
	counts = []
	real_append = TSVZ.appendLinesTabularFile
	def append(path, rows, *args, **kwargs):
		if rv.CHANGE_LIST_FOLDER_PREFIX in os.fspath(path):
			rows = list(rows)
			counts.append(len(rows))
		return real_append(path, rows, *args, **kwargs)
	monkeypatch.setattr(TSVZ, 'appendLinesTabularFile', append)
	versions = run_backup(job, OrderedDict(event_entry(job, name, 'create') for name in names))
	assert sum(counts) == 121 and max(counts) <= PART
	assert [(row.path, row.event) for row in rv.iter_change_list(change_list_of(versions[-1]))] == [
		*((os.path.join(job.monitor, name), 'create') for name in names), (os.path.join(job.monitor, ''), 'attrib')]


@pytest.mark.parametrize('count', [0, 1, PART - 1, PART, PART + 1, 2 * PART])
def test_a_change_list_in_parts_is_the_one_written_whole(tmp_path, count):
	# pin: given a generator of no row, of up to a part, of one more and of two parts, the list is byte for byte the file one call of tsvz writes,
	# its header there with no row too
	values = [rv.BackupEntryValues('t', 'create', None), rv.BackupEntryValues('t', 'move', '/m/old \udcff'), rv.BackupEntryValues('t', 'delete', None)]
	rows = [rv.entry_row(f'/m/{i} a\nb\udcfe ', kind) for i, kind in zip(range(count), itertools.cycle(values))]
	name = f'V1--2021-01-01_00-00-00_-0800--1.00_KiB-1_ino{rv.CONTENT_FILE_EXTENSION_NAME}'
	whole = tmp_path / f'whole{rv.CONTENT_FILE_EXTENSION_NAME}'
	TSVZ.appendLinesTabularFile(str(whole), rows, header=['path'] + rv.BACKUP_ENTRY_VALUES_HEADER, createIfNotExist=True, verifyHeader=True, strict=True)
	written = rv.prepare_change_list(str(tmp_path / name), (row for row in rows), pool=False)
	assert os.path.basename(written) == name
	with open(written, 'rb') as f:
		data = f.read()
	assert data == whole.read_bytes()
	assert data.count(b'\n') == count + 1


def test_a_look_at_the_list_that_fails_between_two_parts_fails_the_attempt(job, root_records, monkeypatch):
	# FAILS: tsvz takes a failed look for "not there" and, told it may, makes the list anew, so the version commits the last 70 of the 120 rows.
	# The look before the second part fails once (EIO): nothing is committed, the private folder goes, and the next attempt lists every file
	seed_monitor(job, {'d/first': 'f'})
	run_backup(job)
	names = [f'd/f{i:03d}' for i in range(120)]
	seed_monitor(job, {name: name for name in names})
	real_stat, failed = os.stat, []
	def stat(path, *args, **kwargs):
		if not failed and os.path.basename(str(path)) == rv.CHANGE_LIST_TEMP_NAME and os.path.lexists(path):
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_stat(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'stat', stat)
		with pytest.raises(FileNotFoundError):
			run_backup(job, OrderedDict(event_entry(job, name, 'create') for name in names))
	assert failed and len(committed_versions(job)) == 1
	assert not [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	listed = {os.path.relpath(row.path, job.monitor) for row in rv.iter_change_list(change_list_of(run_backup(job)[-1]))}
	assert listed >= set(names)


@pytest.mark.parametrize('place', ['attrib_past_the_limit', 'attrib_with_no_room_for_its_copy', 'move_into_itself_gone', 'move_of_a_source_not_held',
	'move_the_vault_refuses'])
def test_an_entry_the_replay_did_not_apply_has_no_row_of_its_own(job, root_records, monkeypatch, place):
	# pin: five places of replay() that answer an entry as not applied, each case failing with its refused.add() taken out. The list names y,
	# changed beside the entry, and of the entry only the delete of a move's source that the version held
	seed_monitor(job, {'y': 'y', 'x': 'one', 'D/x': 'x'})
	if place == 'attrib_past_the_limit':
		# the longest path the monitored folder takes, which no version does
		rel = long_rel(4095 - len(os.path.join(job.monitor, '')))
		put_long(job.monitor, rel, 'x')
	elif place == 'attrib_with_no_room_for_its_copy':
		# its own path fits in a version, its copy's temporary path does not
		rel = long_rel(4095 - 8 - len(os.path.join(job.job_vault, 'V0--2026-12-23_18-26-44_+0000', ''))) + '/f'
		put_long(job.monitor, os.path.dirname(rel) + '/k', 'k')
	run_backup(job)
	expected = []
	if place == 'attrib_past_the_limit':
		os.chmod(os.path.join(job.monitor, rel), 0o600)
		event = (rel, 'attrib')
	elif place == 'attrib_with_no_room_for_its_copy':
		# renamed there, which writes no temporary name; then other contents, under Only Sync Attributes
		os.rename(os.path.join(job.monitor, 'x'), os.path.join(job.monitor, rel))
		run_backup(job, OrderedDict([event_entry(job, rel, 'move', 'x')]))
		with open(os.path.join(job.monitor, rel), 'w') as f:
			f.write('two and more')
		os.chmod(os.path.join(job.monitor, rel), 0o600)
		event = (rel, 'attrib')
	elif place == 'move_into_itself_gone':
		shutil.rmtree(os.path.join(job.monitor, 'D'))
		event, expected = ('D/D/', 'move', 'D/'), [('D', 'delete')]
	elif place == 'move_of_a_source_not_held':
		event = ('b', 'move', 'a')
	else:
		os.remove(os.path.join(job.monitor, 'x'))
		def rename(self, source, target):
			raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
		monkeypatch.setattr(rv.TreeWriter, 'rename', rename)
		event, expected = ('b', 'move', 'x'), [('x', 'delete')]
	with open(os.path.join(job.monitor, 'y'), 'a') as f:
		f.write('more')
	versions = run_backup(job, OrderedDict([event_entry(job, *event), event_entry(job, 'y', 'modify')]))
	assert [(os.path.relpath(row.path, job.monitor), row.event) for row in rv.iter_change_list(change_list_of(versions[-1]))] == [*expected, ('y', 'modify')]
