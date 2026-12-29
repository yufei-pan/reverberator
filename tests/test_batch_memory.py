'''
What a large batch holds in memory (round 0.56.4, spec E1): one record for each kind of change a comparison finds, the change list given to
tsvz a part at a time, the replay noting only the entries it did not apply, the copies and removals put in place a part at a time, which a stop
ends, and nothing of the batch held once the job idles. A part is MANIFEST_BATCH_SIZE, 10,000, lowered to PART here (to COPY_PART for the copies).
'''
import contextlib
import errno
import gc
import itertools
import os
import shutil
import threading
import time
import types
from collections import OrderedDict
import pytest
import TSVZ
import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import attempt_events, OPTIONS
from tests.harness import change_list_of, committed_versions, event_entry, latest_version, long_rel, put_long, run_backup, seed_monitor, wait_until, write_tree
from tests.test_jobs import IdleFlag, a_changed_file
from tests.test_r_scan import Cut, root_records
from tests.test_vault_units import pool_vault
from tests.vault_oracle import check_vault, rows_match_vault, snapshot_tree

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
	# taken before the transaction: its scan asks for the write lock that the transaction holds
	path = latest_version(job).path
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		rv.compare_scopes(entries, manifest, path, job.monitor, rv.TouchedScopes([''], []))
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
	TSVZ.appendLinesTabularFile(str(whole), rows, header=['path under "/m"'] + rv.BACKUP_ENTRY_VALUES_HEADER, createIfNotExist=True, verifyHeader=True, strict=True)
	written = rv.prepare_change_list(str(tmp_path / name), (row for row in rows), pool=False, monitor_path='/m')
	assert os.path.basename(written) == name
	with open(written, 'rb') as f:
		data = f.read()
	assert data == whole.read_bytes()
	assert data.count(b'\n') == count + 1


def test_a_look_at_the_list_that_fails_between_two_parts_fails_the_attempt(job, root_records, monkeypatch):
	# The look before the second part fails once (EIO): either nothing is committed, the private folder goes and the next attempt lists every file
	# (tsvz 3.39, which takes such a look for "not there" and may not make the file for a later part), or the version commits with every row
	# (tsvz 5.34, which takes the file for there). Never a list without the parts before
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
		try:
			versions = run_backup(job, OrderedDict(event_entry(job, name, 'create') for name in names))
		except FileNotFoundError:
			versions = None
	assert failed
	assert not [name for name in os.listdir(job.job_vault) if name.startswith(rv.CHANGE_LIST_FOLDER_PREFIX)]
	if versions is None:
		assert len(committed_versions(job)) == 1
		versions = run_backup(job)
	listed = {os.path.relpath(row.path, job.monitor) for row in rv.iter_change_list(change_list_of(versions[-1]))}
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


@contextlib.contextmanager
def a_running_backuper(job):
	'''
	The job's backuper on a thread, past its first batch (a full comparison) and waiting for the next. Yields hand_over(events): a batch of the
	ChangeEvents in the list events, which it empties, given to the backuper; it returns once the backuper waits again.
	'''
	queue, lock, flag, control = rv.ChangeEventQueue(job.monitor), threading.Lock(), IdleFlag(), rv.JobControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag), kwargs=dict(job=control), daemon=True)
	def waits():
		wait_until(lambda: flag.idle.is_set() or control.failure is not None, timeout=30, message='the backuper never waited for a batch')
		assert control.failure is None, control.failure
	def hand_over(events):
		with lock:
			queue.read_wall_ns = time.time_ns()
			while events:
				# never by a name of this frame, which would hold the last one
				queue.append(events.pop(0))
		flag.set()
		# the flag goes with the take, and the backuper waits on it again only once the batch is over
		wait_until(lambda: not flag.is_set(), message='the backuper never took the batch')
		flag.idle.clear()
		waits()
	thread.start()
	try:
		waits()
		yield hand_over
	finally:
		control.fail('test done')
		thread.join(timeout=5)
		assert not thread.is_alive()


def left_of_a_batch(path):
	'''
	The type of each object Python still holds of a batch's file or folder at path: events, scopes and the values of a move that name it, and
	dicts of entries, whose keys are paths under the monitored folder.
	'''
	name = os.path.basename(path)
	return [type(found).__name__ for found in gc.get_objects()
		if isinstance(found, (rv.ChangeEvent, rv.TouchedScopes, rv.BackupEntryValues)) and name in repr(found)
			or isinstance(found, dict) and any(isinstance(key, str) and key.startswith(path) for key in list(found))]


@pytest.mark.parametrize('batch', ['events', 'a_scanned_folder'])
def test_at_the_trim_nothing_of_the_batch_is_alive(job, root_records, monkeypatch, batch):
	# FAILS on the base: the trim runs while backuper() holds the batch's events, and, of a batch of events, the scopes they touched.
	# What a full collection leaves at each call of release_idle_memory() is looked through for the batch's file. One call for V0, one for the batch
	seed_monitor(job, {'d/a': 'a'})
	name = f'only-in-this-batch-{batch}'
	path = os.path.join(job.monitor, 'd', name)
	held = []
	def release(manifest):
		gc.collect()
		held.append(left_of_a_batch(path))
	monkeypatch.setattr(rv, 'release_idle_memory', release)
	with a_running_backuper(job) as hand_over:
		if batch == 'events':
			os.rename(os.path.join(job.monitor, 'd', 'a'), path)
			hand_over([rv.ChangeEvent(time.monotonic(), False, 'move', path, os.path.join(job.monitor, 'd', 'a')),
				rv.ChangeEvent(time.monotonic(), False, 'attrib', path, None)])
		else:
			# the folder's name is what its event holds
			os.mkdir(path)
			seed_monitor(job, {f'd/{name}/{i}': 'x' for i in range(5)})
			hand_over([rv.ChangeEvent(time.monotonic(), True, 'scan', path, None)])
	assert len(committed_versions(job)) == 2
	assert held == [[], []]


def test_the_starts_scan_is_let_go_with_the_first_batch(job, root_records, monkeypatch):
	# FAILS on a draft of round 0.56.4: backuper() held the start's scan, with the paths a cut batch had recorded, until the daemon ended. V0, then a batch killed as its
	# change list is written, so the start's scan finds a tree to finish. At the release after the first batch, which finished it, no VaultInfo with a tree is alive
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	seed_monitor(job, {'b': 'b'})
	def cut(*args, **kwargs):
		raise Cut
	with monkeypatch.context() as patched, pytest.raises(Cut):
		patched.setattr(rv, 'prepare_change_list', cut)
		run_backup(job)
	found_trees, held = [], []
	scan = rv.get_vault_info
	def scanning(*args, **kwargs):
		info = scan(*args, **kwargs)
		found_trees.append(info.tree)
		return info
	def release(manifest):
		gc.collect()
		held.append([found.tree for found in gc.get_objects() if isinstance(found, rv.VaultInfo) and found.tree])
	monkeypatch.setattr(rv, 'get_vault_info', scanning)
	monkeypatch.setattr(rv, 'release_idle_memory', release)
	with a_running_backuper(job):
		pass
	assert found_trees and found_trees[0]
	assert held == [[]]


@pytest.mark.parametrize('batch, collections', [('a_first_version', [1]), ('one_folder_moved_in', [0, 1]), ('a_roll_forward', [1]), ('a_small_batch', [1, 0]),
	('a_small_batch_after_a_comparison', [1, 0])])
def test_a_collection_follows_what_a_batch_wrote(job, root_records, monkeypatch, batch, collections):
	# FAILS on the base: none runs, after any batch.
	# The collections after each batch of the backuper, its first included: one where the vault database took a part of rows (PART) since the last,
	# however few entries the backuper held: none for a first version or a roll-forward, one for a folder moved in. None after one file, also after
	# a comparison of the whole tree (the start's, over a version), whose table of paths is
	# emptied as it ends: emptied by the next comparison, those rows count for the batch of one file, which then collects
	collected = []
	monkeypatch.setattr(rv, 'gc', types.SimpleNamespace(collect=lambda: collected.append(True)), raising=False)
	files = {f'd/f{i:03d}': 'x' for i in range(3 * PART)}
	seed_monitor(job, {'first': 'f'} if batch == 'one_folder_moved_in' else files)
	if batch == 'a_roll_forward':
		run_backup(job)
		for name in files:
			os.chmod(os.path.join(job.monitor, name), 0o600)
		def cut(*args, **kwargs):
			raise Cut
		with monkeypatch.context() as patched:
			# killed as its change list is written: the version's tree is done, its commit is not
			patched.setattr(rv, 'prepare_change_list', cut)
			with pytest.raises(Cut):
				run_backup(job)
		assert len(committed_versions(job)) == 1
	elif batch == 'a_small_batch_after_a_comparison':
		run_backup(job)
	counts = []
	with a_running_backuper(job) as hand_over:
		counts.append(len(collected))
		if batch == 'one_folder_moved_in':
			write_tree(os.path.join(job.root, 'away'), files)
			os.rename(os.path.join(job.root, 'away'), os.path.join(job.monitor, 'in'))
			hand_over([rv.ChangeEvent(time.monotonic(), True, 'create', os.path.join(job.monitor, 'in'), None)])
			counts.append(len(collected) - counts[0])
		elif batch.startswith('a_small_batch'):
			hand_over([a_changed_file(job, 'd/f000')])
			counts.append(len(collected) - counts[0])
	assert counts == collections
	assert len(committed_versions(job)) == (1 if batch == 'a_first_version' else 2)


def test_a_row_count_past_its_highest_still_collects(monkeypatch):
	# FAILS on the base: no collection runs. And on the difference alone: the count is a C int, which went from 2,147,000,000 to -2,145,967,296
	# (run, SQLite 3.46.1), and none would run for another 2**32 rows. A full comparison of 800,000 entries each hour gets there in two months
	collected = []
	monkeypatch.setattr(rv, 'gc', types.SimpleNamespace(collect=lambda: collected.append(True)), raising=False)
	conn = types.SimpleNamespace(total_changes=-2145967296, execute=lambda statement: None)
	manifest = types.SimpleNamespace(conn=conn, collected_at=2147000000, in_transaction=False)
	rv.release_idle_memory(manifest)
	assert collected == [True] and manifest.collected_at == conn.total_changes


@pytest.mark.parametrize('second_attempt', ['stops_the_job', 'ends_well'])
def test_a_failed_attempt_gives_back_what_it_held(job, root_records, monkeypatch, second_attempt):
	# FAILS on the base: run_job() gives nothing back while it waits up to an hour for the next attempt, or for good once the job is stopped.
	# V0, then a new file: each attempt's first batch copies it. The first attempt raises as its change list is written and is retried; the
	# second raises there too, for good, or commits and the daemon stops. After each failed one, its thread joined, one collection and one trim,
	# with nothing of the batch alive. After the batch that commits, the release after a batch alone: none of run_job()'s on the way out
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	seed_monitor(job, {'only-in-this-batch': 'x'})
	path = os.path.join(job.monitor, 'only-in-this-batch')
	monkeypatch.setattr(rv, 'JOB_RETRY_FIRST_SECONDS', 0.01)
	failures = [lambda: OSError(errno.ENOSPC, 'No space left on device')]
	if second_attempt == 'stops_the_job':
		failures.append(lambda: rv.JobFailure('made to stop', permanent=True))
	real = rv.prepare_change_list
	def prepare_change_list(*args, **kwargs):
		if failures:
			raise failures.pop(0)()
		return real(*args, **kwargs)
	threads, calls, result = [], [], []
	monkeypatch.setattr(rv, 'prepare_change_list', prepare_change_list)
	monkeypatch.setattr(rv, 'release_idle_memory', lambda manifest: calls.append('batch'))
	monkeypatch.setattr(rv, 'gc', types.SimpleNamespace(collect=lambda: (gc.collect(), calls.append('collect'))))
	monkeypatch.setattr(rv, 'trim_heap', lambda: calls.append(('trim', [thread.is_alive() for thread in threads], left_of_a_batch(path))))
	def start_attempt(control, attempt):
		threads.append(threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, job.vault,
			'N/A', threading.Event()), kwargs=dict(job=control), daemon=True))
		threads[-1].start()
		# an attempt's other thread, which ends a while after the attempt was given up: the release waits for it too
		threads.append(threading.Thread(target=lambda: (wait_until(lambda: not control.running.is_set(), timeout=30), time.sleep(0.3)), daemon=True))
		threads[-1].start()
		return threads[-2:]
	runner = threading.Thread(target=lambda: result.append(rv.run_job(rv.JobControl(job.job_name), start_attempt)), daemon=True)
	runner.start()
	after_the_first = ['collect', ('trim', [False, False], [])]
	if second_attempt == 'stops_the_job':
		expected, ended = [*after_the_first, 'collect', ('trim', [False] * 4, [])], ['stopped']
	else:
		expected, ended = [*after_the_first, 'batch'], ['exit']
		wait_until(lambda: 'batch' in calls or not runner.is_alive(), timeout=30, message='the second attempt never committed')
		rv.GREEN_LIGHT.clear()
	runner.join(timeout=30)
	assert result == ended
	assert calls == expected
	assert len(committed_versions(job)) == (1 if second_attempt == 'stops_the_job' else 2)


# the copies and removals a part of the tests below holds, and the files of a batch there: four parts and a half
COPY_PART, COPIED = 20, 90
COPIED_FILES = [f'd/{i // 9}/f{i:02d}' for i in range(COPIED)]
COPIED_FOLDERS = {f'd/{i}/': None for i in range(COPIED // 9)}


class Queue:
	'''
	What backups queue from now on, with a part of COPY_PART and a cp for each file: waits, how many copies and removals each wait put an end to; held, the most
	tasks an executor had at once; commands, all the executors were given; executors, each of them.
	'''
	def __init__(self, monkeypatch):
		self.waits, self.held, self.commands, self.executors = [], 0, [], []
		queue, removed = self, []
		class Recording(rv.multiCMD.AsyncExecutor):
			def __init__(self, *args, **kwargs):
				super().__init__(*args, **kwargs)
				queue.executors.append(self)
			def run_commands(self, commands, *args, **kwargs):
				queue.commands += commands
				tasks = super().run_commands(commands, *args, **kwargs)
				queue.held = max(queue.held, len(self.tasks))
				return tasks
		real_failed, real_finish = rv.failed_removal, rv.finish_copies
		def failed_removal(removals):
			removed.append(len(removals))
			return real_failed(removals)
		def finish_copies(pending, *args, **kwargs):
			# a first version's wait has no removals, a replay's looks at them first
			queue.waits.append(len(pending) + (removed.pop() if removed else 0))
			return real_finish(pending, *args, **kwargs)
		monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', COPY_PART)
		monkeypatch.setattr(rv, 'COPY_FILES', 1)
		monkeypatch.setattr(rv.multiCMD, 'AsyncExecutor', Recording)
		monkeypatch.setattr(rv, 'failed_removal', failed_removal)
		monkeypatch.setattr(rv, 'finish_copies', finish_copies)


def before_the_batch(job, batch, fake_pool=None) -> dict:
	'''The backup before batch, if any, then the change of the monitored tree that a full comparison finds: {version: what it must hold}.'''
	if batch == 'a_first_version':
		seed_monitor(job, dict.fromkeys(COPIED_FILES, 'x'))
		return {0: snapshot_tree(job.monitor)}
	seed_monitor(job, {'first': 'f', **({} if batch == 'a_created_folder' else COPIED_FOLDERS), **(dict.fromkeys(COPIED_FILES, 'x') if fake_pool else {})})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job, **OPTIONS)
	if fake_pool:
		# off a pool no rm runs for a deleted file: its record takes it out of the tree
		pool_vault(job, fake_pool)
		for name in COPIED_FILES:
			os.remove(os.path.join(job.monitor, name))
	else:
		seed_monitor(job, {name: name for name in COPIED_FILES})
	expected[1] = snapshot_tree(job.monitor)
	return expected


def the_batch(job) -> bool:
	'''
	A first version, or the batch of a full comparison, as the backuper runs either: whether it committed. No verification follows such a batch, as
	one follows a batch of events, so nothing puts right what its replay got wrong.
	'''
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **OPTIONS)
	manifest.close()
	return committed


def unreadable_from(monkeypatch, number) -> list:
	'''The file whose copy is the number-th from now on cannot be read, however often it is tried, root or not: the list holds its path once it was met.'''
	real, seen, unread = rv.copy_command, itertools.count(1), []
	def command(source, dest):
		if next(seen) == number:
			unread.append(source)
		if source in unread:
			return ['sh', '-c', 'echo "$0" >&2; exit 1', f"cp: cannot open '{source}' for reading: Permission denied"]
		return real(source, dest)
	monkeypatch.setattr(rv, 'copy_command', command)
	return unread


@pytest.mark.parametrize('batch', ['a_created_folder', 'a_batch_of_files', 'a_first_version', 'deletes_on_the_stand_in_pool'])
def test_no_more_than_a_part_waits(request, job, root_records, monkeypatch, capsys, batch):
	# FAILS on the base: 90 wait at once, and the executor holds as many tasks, to the batch's end.
	# Neither the copies and removals at a wait nor the executor's tasks pass a part, and every version reads as the tree did. But for the deletes,
	# the copy that fills the first part is of a file that cannot be read and was never copied: its UNREADABLE line, and no row for it. A wait
	# right where a copy is queued would leave that row, as it takes a failed copy's row out before the row is made
	deletes = batch == 'deletes_on_the_stand_in_pool'
	expected = before_the_batch(job, batch, request.getfixturevalue('fake_pool') if deletes else None)
	queue = Queue(monkeypatch)
	unread = [] if deletes else unreadable_from(monkeypatch, COPY_PART)
	capsys.readouterr()
	assert the_batch(job) is True
	assert max(queue.waits) == COPY_PART == queue.held, (queue.waits, queue.held)
	assert sum(queue.waits) >= COPIED
	out = ''.join(capsys.readouterr())
	assert len(unread) == (0 if deletes else 1)
	for path in unread:
		rel = os.path.relpath(path, job.monitor)
		del expected[max(expected)][rel]
		assert out.count(f'UNREADABLE: {path}: ') == 1
		manifest = rv.VaultManifest(job.job_vault)
		try:
			assert manifest.lookup(rel) is None and manifest.lookup('d/0/') is not None
		finally:
			manifest.close()
	assert check_vault(job.job_vault, expected, set()) + rows_match_vault(job.job_vault) + view_truth.wrong_lists(job.job_vault) == []


def stopped_and_run_again(job, monkeypatch, batch, stand_in) -> Queue:
	'''The batch, stopped where stand_in(patched) clears GREEN_LIGHT: it commits nothing and leaves no copy running; the next attempt's version is the tree.'''
	expected = before_the_batch(job, batch)
	versions = committed_versions(job)
	with monkeypatch.context() as patched:
		queue = Queue(patched)
		stand_in(patched)
		try:
			assert the_batch(job) is False
			assert not rv.GREEN_LIGHT.is_set()
		finally:
			rv.GREEN_LIGHT.set()
	assert [executor.runningThreads for executor in queue.executors] == [[]]
	assert committed_versions(job) == versions
	run_backup(job, **OPTIONS)
	assert check_vault(job.job_vault, expected, set()) + rows_match_vault(job.job_vault) + view_truth.wrong_lists(job.job_vault) == []
	return queue


STOPPED = pytest.mark.parametrize('batch', ['a_created_folder', 'a_batch_of_files', 'a_first_version'])


@STOPPED
def test_a_stop_while_a_part_waits_queues_no_more(job, root_records, monkeypatch, batch):
	# FAILS on the base: all 90 are queued before the first wait, which is the batch's end.
	# The daemon stops in the first wait, its copies still running (each a sleep, which the stop kills): the part queued then is all that ever is
	def stand_in(patched):
		patched.setattr(rv, 'copy_command', lambda source, dest: ['sleep', '30'])
		real_wait = rv.multiCMD.AsyncExecutor.wait
		def wait(self, *args, **kwargs):
			rv.GREEN_LIGHT.clear()
			return real_wait(self, *args, **kwargs)
		patched.setattr(rv.multiCMD.AsyncExecutor, 'wait', wait)
	assert len(stopped_and_run_again(job, monkeypatch, batch, stand_in).commands) == COPY_PART


@STOPPED
def test_a_stop_between_two_waits_ends_the_queue_at_the_next_entry(job, root_records, monkeypatch, batch):
	# FAILS on the base: the other 85 copies are queued after the stop, which comes with the fifth
	def stand_in(patched):
		real, seen = rv.copy_command, itertools.count(1)
		def command(source, dest):
			if next(seen) == 5:
				rv.GREEN_LIGHT.clear()
			return real(source, dest)
		patched.setattr(rv, 'copy_command', command)
	assert len(stopped_and_run_again(job, monkeypatch, batch, stand_in).commands) == 5


@pytest.mark.parametrize('stop', [False, True], ids=['to_its_end', 'stopped'])
def test_a_moved_folder_looked_at_again_waits_in_parts_and_ends_at_a_stop(job, root_records, monkeypatch, stop):
	# FAILS on the base: 90 wait at once, or the other 85 are queued after the stop, which comes with the fifth.
	# A rule by place leaves out d/*.log; d becomes e, so the look at the moved folder copies each of the 90 files, one by one
	skip_list = rv.SkipList(job.monitor, ['d/*.log'])
	names = [f'd/{i:02d}.log' for i in range(COPIED)]
	seed_monitor(job, {'d/kept': 'k', **{name: name for name in names}})
	run_backup(job, skip_list=skip_list, **OPTIONS)
	assert os.listdir(os.path.join(committed_versions(job)[0], 'd')) == ['kept']
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'e'))
	with monkeypatch.context() as patched:
		queue = Queue(patched)
		if stop:
			real, seen = rv.copy_command, itertools.count(1)
			def command(source, dest):
				if next(seen) == 5:
					rv.GREEN_LIGHT.clear()
				return real(source, dest)
			patched.setattr(rv, 'copy_command', command)
		try:
			assert attempt_events(job, [(True, 'move', 'e', 'd')], skip_list=skip_list) is not stop
		finally:
			rv.GREEN_LIGHT.set()
	if stop:
		assert len(queue.commands) == 5
		run_backup(job, skip_list=skip_list, **OPTIONS)
	else:
		assert max(queue.waits) == COPY_PART == queue.held
	assert sorted(os.listdir(os.path.join(committed_versions(job)[-1], 'e'))) == sorted(['kept', *(os.path.basename(name) for name in names)])
	assert rows_match_vault(job.job_vault) + view_truth.wrong_lists(job.job_vault) == []


def test_a_moved_folder_of_more_files_than_a_part_is_linked_whole(job, root_records, monkeypatch):
	# pin, but for its last line, which FAILS on the base (90 wait at once).
	# mkdir n; mv d n/d, 90 files: each is a hard link of its old copy, which no command makes, so a part of links has nothing to wait for
	seed_monitor(job, {name: name for name in COPIED_FILES})
	expected = {0: snapshot_tree(job.monitor)}
	run_backup(job, **OPTIONS)
	os.mkdir(os.path.join(job.monitor, 'n'))
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'n', 'd'))
	expected[1] = snapshot_tree(job.monitor)
	queue, lines, real_log = Queue(monkeypatch), [], rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (lines.append(message), real_log(path, message, **kwargs))[1])
	assert attempt_events(job, [(True, 'delete', 'd', None), (True, 'create', 'n', None)]) is True
	assert [line.split(',')[0] for line in lines if line.startswith('Reused')] == [f'Reused {COPIED} files']
	assert not [command for command in queue.commands if 'cp' in command]
	old, new = committed_versions(job)
	inode = lambda path: (os.stat(path).st_dev, os.stat(path).st_ino)
	assert [name for name in COPIED_FILES if inode(os.path.join(old, name)) != inode(os.path.join(new, 'n', name))] == []
	assert check_vault(job.job_vault, expected, set()) + rows_match_vault(job.job_vault) + view_truth.wrong_lists(job.job_vault) == []
	assert max(queue.waits) == COPY_PART


def test_a_stop_as_the_verification_copies_says_nothing_of_copies(job, root_records, monkeypatch):
	# pin: the daemon stops as the verification found c.txt (a stand-in on its sweep) missing from the version: its replay ends at once, so no
	# line says 'Copying 1 tracked entries missing', which counts what that replay did not refuse
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, **OPTIONS)
	seed_monitor(job, {'a.txt': 'a2', 'c.txt': 'c'})
	real_sweep, real_log, lines = rv.sweep_version_folder, rv.backuperTeeLogToTl, []
	def sweep(*args, **kwargs):
		removed, missing = real_sweep(*args, **kwargs)
		rv.GREEN_LIGHT.clear()
		return removed, [*missing, 'c.txt']
	monkeypatch.setattr(rv, 'sweep_version_folder', sweep)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (lines.append(message), real_log(path, message, **kwargs))[1])
	try:
		assert attempt_events(job, [(False, 'modify', 'a.txt', None)]) is False
		assert not rv.GREEN_LIGHT.is_set()
	finally:
		rv.GREEN_LIGHT.set()
	assert [line for line in lines if 'tracked entries missing' in line] == []
