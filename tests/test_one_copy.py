'''
One copy of a file, a backup's and a restore's: what the change list calls it, what it reads, what its failure means, and when it is on the disk.
'''
import errno
import os
import shutil
import sqlite3
import stat
import time
import tracemalloc
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.crash_batches import attempt_events, backup_events
from tests.harness import event_entry, run_backup, seed_monitor, write_rule, write_tree
from tests.test_restore import destination, restore, tree
from tests.test_restore_in_place import root_meta_store

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def versions(job):
	return rv.list_versions(job.job_vault)


def held(job, rel, number=-1):
	'''What the kept version at number (the newest) holds at rel, as a restore reads it: its text, None for nothing.'''
	walked = rv.walk_version(job.job_vault, versions(job)[number].number, rel)
	if walked.kind == 'missing':
		return None
	with open(walked.path) as f:
		return f.read()


def rows(job):
	'''The newest version's change list: {path below the monitored folder: event}.'''
	return {os.path.relpath(row.path, job.monitor) + ('/' if row.path.endswith('/') else ''): row.event for row in rv.iter_change_list(versions(job)[-1].change_list)}


def move(job, source, target):
	os.rename(os.path.join(job.monitor, source), os.path.join(job.monitor, target))


# what a batch does, its raw events as the watcher reads them, and what its version's list calls each file
NAMED = {
	'new, written under another name first': (lambda job: write_tree(job.monitor, {'new': 'n'}), [(False, 'create', '.new.tmp', None), (False, 'modify', '.new.tmp', None), (False, 'move', 'new', '.new.tmp')],
		{'new': 'create'}),
	'the same in a new folder, and a chmod after it': (lambda job: write_tree(job.monitor, {'d/new': 'n'}),
		[(True, 'create', 'd', None), (False, 'create', 'd/.new.tmp', None), (False, 'modify', 'd/.new.tmp', None), (False, 'move', 'd/new', 'd/.new.tmp'), (False, 'attrib', 'd/new', None)],
		{'d/': 'create', 'd/new': 'create'}),
	'saved over an old file by a rename': (lambda job: write_tree(job.monitor, {'old': 'saved'}), [(False, 'create', '.old.tmp', None), (False, 'modify', '.old.tmp', None), (False, 'move', 'old', '.old.tmp')],
		{'old': 'modify'}),
	'an old file written, then renamed': (lambda job: (write_tree(job.monitor, {'old': 'saved'}), move(job, 'old', 'renamed')), [(False, 'modify', 'old', None), (False, 'move', 'renamed', 'old')],
		{'renamed': 'modify', 'old': 'delete'}),
	'removed and made again': (lambda job: write_tree(job.monitor, {'old': 'again'}), [(False, 'delete', 'old', None), (False, 'create', 'old', None), (False, 'modify', 'old', None)],
		{'old': 'modify'}),

	'new': (lambda job: write_tree(job.monitor, {'new': 'n'}), [(False, 'create', 'new', None), (False, 'modify', 'new', None)], {'new': 'create'}),
	'a folder in its place': (lambda job: (os.remove(os.path.join(job.monitor, 'old')), write_tree(job.monitor, {'old/f': 'f'})),
		[(False, 'delete', 'old', None), (True, 'create', 'old', None), (False, 'create', 'old/f', None)], {'old': 'delete', 'old/': 'create', 'old/f': 'create'}),
}


@pytest.mark.parametrize('case', NAMED)
def test_the_list_calls_a_file_new_only_where_the_version_before_held_none(job, case):
	change, events, named = NAMED[case]
	seed_monitor(job, {'old': 'old', 'stays': 's'})
	run_backup(job)
	change(job)
	backup_events(job, events, only_sync_attributes=True)
	assert rows(job) == named
	counts = rv.folder_history(job.job_vault, versions(job), job.monitor, '')[0].counts
	assert (counts['create'], counts['modify']) == (sum(event == 'create' for event in named.values()), sum(event == 'modify' for event in named.values()))


@pytest.mark.parametrize('only_sync_attributes', [True, False])
@pytest.mark.parametrize('change, event', [('write', 'modify'), ('chmod', 'attrib'), ('touch', 'attrib'), ('link', 'modify')])
def test_an_attribute_change_whose_copy_holds_other_contents_is_listed_as_modified(job, change, event, only_sync_attributes):
	# the batch was taken with a chmod's event, and a write whose own event only the next batch has is in the copy
	seed_monitor(job, {'a': 'a' * 3000, 'b': 'b'})
	path = os.path.join(job.monitor, 'a')
	if change == 'link':
		os.symlink('b', os.path.join(job.monitor, 'l'))
	run_backup(job)
	if change == 'write':
		write_tree(job.monitor, {'a': 'c' * 3000})
	if change == 'touch':
		os.utime(path, (1, 1))
	if change == 'link':
		os.remove(os.path.join(job.monitor, 'l'))
		os.symlink('a', os.path.join(job.monitor, 'l'))
	else:
		os.chmod(path, 0o640)
	named = 'l' if change == 'link' else 'a'
	backup_events(job, [(False, 'attrib', named, None)], only_sync_attributes=only_sync_attributes)
	assert rows(job) == {named: event}
	if change == 'write':
		assert held(job, 'a') == 'c' * 3000


@pytest.mark.parametrize('open_already', [False, True], ids=['none open', 'one open already'])
def test_a_batchs_entries_are_fitted_to_the_rows_in_one_transaction(job, monkeypatch, open_already):
	# each lookup of its own read the database anew; a comparison's transaction is not committed by it
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	manifest = rv.VaultManifest(job.job_vault)
	inside, tracks, lookup = [], rv.VaultManifest.tracks, rv.VaultManifest.lookup
	monkeypatch.setattr(rv.VaultManifest, 'tracks', lambda self, rel: inside.append(self.in_transaction) or tracks(self, rel))
	monkeypatch.setattr(rv.VaultManifest, 'lookup', lambda self, rel: inside.append(self.in_transaction) or lookup(self, rel))
	said = []
	try:
		if open_already:
			manifest.begin()
		manifest.conn.set_trace_callback(said.append)
		rv.fit_to_rows(OrderedDict([event_entry(job, 'new', 'create'), event_entry(job, 'gone', 'delete')]), manifest, job.monitor)
		assert inside == [True, True] and manifest.in_transaction is open_already
		# one begin and one commit for all the lookups, and neither where one is open already
		assert [word for word in (statement.split()[0] for statement in said) if word in ('BEGIN', 'COMMIT', 'ROLLBACK')] == ([] if open_already else ['BEGIN', 'COMMIT'])
	finally:
		manifest.close()


def to_a_folder(path, name='kept'):
	'''The file at path is a folder of that name by now, with a file in it.'''
	os.remove(path)
	os.mkdir(path)
	with open(os.path.join(path, name), 'w') as f:
		f.write('in the folder')



@pytest.mark.parametrize('first', [True, False], ids=['a first version', 'a later one'])
def test_a_folder_that_took_a_files_place_is_no_source_of_a_copy(job, monkeypatch, first):
	# cp would copy all of it, by none of the batch's rules, only for the copy to be thrown away
	path = os.path.join(job.monitor, 'x')
	seed_monitor(job, {'x': 'x', 'y': 'y'})
	if not first:
		run_backup(job)
		write_tree(job.monitor, {'x': 'x2', 'y': 'y2'})
	given, copy_command = [], rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: given.append(os.path.relpath(source, job.monitor)) or copy_command(source, dest))
	real, turned = rv.monitored_stat, []
	def looking(source):
		if rv.sys._getframe(1).f_code.co_name == 'cp_af_copy_path' and source == path and not turned:
			turned.append(source)
			to_a_folder(path)
		return real(source)
	monkeypatch.setattr(rv, 'monitored_stat', looking)
	run_backup(job)
	assert turned and given == ['y']
	assert (held(job, 'x'), held(job, 'y')) == ((None, 'y') if first else ('x', 'y2'))
	# and the next backup takes the folder as one
	run_backup(job)
	assert held(job, 'x/kept') == 'in the folder'


@pytest.mark.parametrize('first', [True, False], ids=['a first version', 'a later one'])
@pytest.mark.parametrize('said', ["cp: cannot create directory '{temp}/deep': File name too long", "cp: cannot open '{source}/kept' for reading: Input/output error"])
def test_a_copy_that_failed_of_a_folder_in_the_files_place_fails_no_backup(job, monkeypatch, first, said, capsys):
	# it took the place between the look and cp: what cp met in it is no failure of this file's
	path = os.path.join(job.monitor, 'x')
	seed_monitor(job, {'x': 'x', 'y': 'y'})
	if not first:
		run_backup(job)
		write_tree(job.monitor, {'x': 'x2', 'y': 'y2'})
	copy_command = rv.copy_command
	def failing(source, temp):
		if source != path or os.path.isdir(path):
			return copy_command(source, temp)
		to_a_folder(path)
		return ['sh', '-c', 'mkdir "$1"; echo "$2" >&2; exit 1', 'sh', temp, said.format(temp=temp, source=source)]
	monkeypatch.setattr(rv, 'copy_command', failing)
	capsys.readouterr()
	run_backup(job)
	assert 'UNREADABLE' not in ''.join(capsys.readouterr())
	assert (held(job, 'x'), held(job, 'y')) == ((None, 'y') if first else ('x', 'y2'))
	assert not [name for _, folders, names in os.walk(job.vault) for name in folders + names if name.endswith(rv.PARTIAL_COPY_SUFFIX)]
	run_backup(job)
	assert held(job, 'x/kept') == 'in the folder'


def looks_at(monkeypatch, path):
	'''The names of the calls, of those that look at a path, made for path from here on.'''
	made = []
	for name in ('lstat', 'stat', 'readlink'):
		real = getattr(os, name)
		def looking(given, *args, _name=name, _real=real, **kwargs):
			if not isinstance(given, int) and os.path.normpath(os.fsdecode(given)) == path:
				made.append(_name)
			return _real(given, *args, **kwargs)
		monkeypatch.setattr(os, name, looking)
	return made


def queued(source, dest, **kwargs):
	'''A copy of source to dest queued and waited for, its partial copy removed: what cp_af_copy_path() answered, and its PendingCopy.'''
	mcae, pending = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True), []
	answer = rv.cp_af_copy_path(source, dest, mcae, pending, **kwargs)
	while mcae.runningThreads:
		mcae.wait(timeout=0.1)
	copies = list(pending)
	rv.discard_copies(pending)
	return answer, copies


@pytest.mark.parametrize('folds', [False, True])
def test_what_a_copy_replaces_is_looked_at_only_where_two_names_can_be_one(job, monkeypatch, folds):
	write_tree(job.monitor, {'x': 'x2'})
	version = os.path.join(job.job_vault, 'V0--2021-01-01_00-00-00_-0800')
	write_tree(version, {'x': 'x'})
	names = rv.VaultNames(job.job_vault, False)
	names.folds = folds
	made = looks_at(monkeypatch, os.path.join(version, 'x'))
	_, copies = queued(os.path.join(job.monitor, 'x'), os.path.join(version, 'x'), names=names)
	assert made == ['lstat'] * folds
	assert copies[0].new is not folds


def failing_reads(monkeypatch, path, *said):
	'''cp of path fails as many times as said has words for, each with its own, and works after them; the list returned grows by one a try.'''
	tries, copy_command = [], rv.copy_command
	def command(source, temp):
		if source != path:
			return copy_command(source, temp)
		tries.append(source)
		if len(tries) > len(said):
			return copy_command(source, temp)
		return ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', f"cp: error reading '{source}': {said[len(tries) - 1]}"]
	monkeypatch.setattr(rv, 'copy_command', command)
	return tries


def test_a_file_whose_read_failed_keeps_its_last_copy_and_gets_its_line(job, monkeypatch, capsys):
	# cp is started once for it: it waits for its next change ( docs/limitations.md )
	path = os.path.join(job.monitor, 'f')
	seed_monitor(job, {'f': 'f'})
	run_backup(job)
	tries = failing_reads(monkeypatch, path, 'Input/output error')
	write_tree(job.monitor, {'f': 'f2'})
	capsys.readouterr()
	backup_events(job, [(False, 'modify', 'f', None)])
	assert (len(tries), held(job, 'f')) == (1, 'f')
	assert ''.join(capsys.readouterr()).count(f'UNREADABLE: {path}: ') == 1


@pytest.mark.parametrize('error, taken', [(errno.EPERM, False), (errno.EOPNOTSUPP, False), (errno.EINVAL, False), (errno.ENOSYS, False), (errno.ENOSPC, None), (errno.EIO, None)])
@pytest.mark.parametrize('kind', ['a FIFO', 'a socket'])
def test_a_fifo_or_a_socket_that_the_vault_refuses_is_left_out_and_the_rest_goes_on(job, monkeypatch, capsys, kind, error, taken):
	# a share, or sshfs: it refuses the kind, whatever its name. a full disk, or a failing one, refuses nothing for what it is
	mknod, made, copy_command = os.mknod, [], rv.copy_command
	seed_monitor(job, {'a': 'a', 'd/': None})
	paths = [os.path.join(job.monitor, rel) for rel in ('d/one', 'two')]
	for path in paths:
		mknod(path, 0o640 | (stat.S_IFIFO if kind == 'a FIFO' else stat.S_IFSOCK))
	def refusing(path, *args, **kwargs):
		made.append(path)
		raise OSError(error, os.strerror(error), path)
	monkeypatch.setattr(os, 'mknod', refusing)
	def cp(source, temp):
		return ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', f"cp: cannot create special file '{temp}': {os.strerror(error)}"] if source in paths else copy_command(source, temp)
	monkeypatch.setattr(rv, 'copy_command', cp)
	if taken is None:
		with pytest.raises(rv.JobFailure, match=os.strerror(error)):
			run_backup(job)
		return
	line = f"NOT BACKED UP: {{}}: {kind}, which the vault's filesystem refuses ({os.strerror(error)}); the vault keeps what it holds of it, and this version adds nothing of it"
	capsys.readouterr()
	run_backup(job)
	said = ''.join(capsys.readouterr())
	assert [said.count(line.format(path)) for path in paths] == [1, 1]
	assert held(job, 'a') == 'a' and not any(os.path.lexists(os.path.join(versions(job)[0].path, rel)) for rel in ('d/one', 'two'))
	# asked once a batch for its kind, and a comparison of the whole tree finds nothing to make a version of
	assert len(made) == 1
	run_backup(job)
	assert len(versions(job)) == 1 and len(made) == 2
	write_tree(job.monitor, {'a': 'a2'})
	backup_events(job, [(False, 'modify', 'a', None), (False, 'create', 'two', None)])
	assert held(job, 'a') == 'a2'
	assert not [name for name in os.listdir(rv.staging_path(job.job_vault)) if 'probe' in name]


# what cp says, and ends with 0 all the same, where the filesystem written into has no room for an attribute (4 KiB on ext4, say)
REFUSED_ATTRIBUTE = "cp: setting attribute 'user.finder' for '{temp}': No space left on device"


def refusing_an_attribute(monkeypatch, path):
	'''cp of path copies all but an extended attribute, which it names; the list returned grows by one a copy.'''
	copies, copy_command = [], rv.copy_command
	def command(source, temp):
		command = copy_command(source, temp)
		if not source.endswith(path):
			return command
		copies.append(source)
		return ['sh', '-c', 'line=$1; shift; "$@" && echo "$line" >&2', 'sh', REFUSED_ATTRIBUTE.format(temp=temp), *command]
	monkeypatch.setattr(rv, 'copy_command', command)
	return copies


def test_an_attribute_that_the_vault_refuses_is_said_once_and_not_tried_again(job, monkeypatch, capsys):
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'a': 'a', 'b': 'b'})
	copies = refusing_an_attribute(monkeypatch, '/a')
	capsys.readouterr()
	run_backup(job, matched_since=time.time_ns())
	said = ''.join(capsys.readouterr())
	assert said.count(f'Copied {job.monitor}/a to ') == 1 and "without all of its metadata: cp: setting attribute 'user.finder'" in said and f'Copied {job.monitor}/b ' not in said
	assert (held(job, 'a'), held(job, 'b')) == ('a', 'b')
	run_backup(job, matched_since=time.time_ns())
	assert len(versions(job)) == 1 and len(copies) == 1


def test_a_restore_names_an_attribute_that_its_target_refuses(job, tmp_path, monkeypatch, capsys):
	seed_monitor(job, {'d/a': 'a', 'd/b': 'b'})
	run_backup(job)
	write_rule(job)
	refusing_an_attribute(monkeypatch, '/a')
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d', out, '--version', '0')
	assert code == 0 and tree(out) == {'d/': None, 'd/a': 'a', 'd/b': 'b'}
	assert err.count('WARNING d/a: copied without all of its metadata: cp: setting attribute') == 1 and 'WARNING d/b' not in err


@pytest.mark.parametrize('line, warned', [("ERROR: ld.so: object '/gone.so' from LD_PRELOAD cannot be preloaded: ignored.", 0), ("cp: getting attribute 'user.a' of '{source}': Input/output error", 1),
	("ERROR: ld.so: object '/gone.so' from LD_PRELOAD cannot be preloaded: ignored.\ncp: getting attribute 'user.a' of '{source}': Input/output error", 1)],
	ids=['the loader', 'an attribute of the source', 'both'])
def test_a_copy_that_ended_well_is_warned_of_for_cps_word_on_an_attribute_alone(job, tmp_path, monkeypatch, capsys, line, warned):
	# a library that LD_PRELOAD names and that is gone has the loader say so on each program's stderr
	seed_monitor(job, {'a': 'a'})
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, temp: ['sh', '-c', 'line=$1; shift; echo "$line" >&2; exec "$@"', 'sh', line.format(source=source), *copy_command(source, temp)])
	capsys.readouterr()
	run_backup(job)
	assert ''.join(capsys.readouterr()).count(' without all of its metadata: ') == warned
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a', out, '--version', '0')
	assert (code, err.count(' without all of its metadata: ')) == (0, warned), err


BATCHES = {
	'a mode': (lambda monitor: os.chmod(os.path.join(monitor, 'f'), 0o600), [(False, 'attrib', 'f', None)]),
	'a delete': (lambda monitor: os.remove(os.path.join(monitor, 'f')), [(False, 'delete', 'f', None)]),
	'a folder renamed': (lambda monitor: os.rename(os.path.join(monitor, 'd'), os.path.join(monitor, 'e')), [(True, 'move', 'e', 'd')]),
	'a copy': (lambda monitor: write_tree(monitor, {'f': 'f2'}), [(False, 'modify', 'f', None)]),
	'nothing new': (lambda monitor: None, [(False, 'attrib', 'f', None)]),
}


@pytest.mark.parametrize('case', BATCHES)
def test_every_commit_of_a_version_flushes_the_vault_first(job, monkeypatch, case):
	# a rename, a removal and a mode were left to the order in which the vault's filesystem writes things out
	change, events = BATCHES[case]
	steps = []
	flush, prepare, commit = rv.flush_copies, rv.prepare_change_list, rv.VaultManifest.commit
	monkeypatch.setattr(rv, 'flush_copies', lambda *args: steps.append('flush') or flush(*args))
	monkeypatch.setattr(rv, 'prepare_change_list', lambda *args, **kwargs: steps.append('list') or prepare(*args, **kwargs))
	monkeypatch.setattr(rv.VaultManifest, 'commit', lambda self, version=None: (version and steps.append('commit')) or commit(self, version))
	os.makedirs(os.path.join(job.monitor, 'empty'))
	run_backup(job)
	assert steps == ['flush', 'list', 'commit']
	write_tree(job.monitor, {'f': 'f', 'd/a': 'a'})
	run_backup(job)
	steps.clear()
	change(job.monitor)
	backup_events(job, events, only_sync_attributes=True)
	if case == 'nothing new':
		assert 'flush' not in steps and 'list' not in steps
	else:
		assert steps == ['flush', 'list', 'commit']


def test_a_copy_looks_at_nothing_in_the_version_but_its_own_finished_copy(job, monkeypatch):
	# the folder it goes into was looked at just before, and its hidden name is new: each look more is one for every file backed up, a round trip on a share or a pool
	seed_monitor(job, {'d/x': 'x'})
	run_backup(job)
	writer = rv.TreeWriter(versions(job)[0].path, previous=versions(job)[0].path)
	source, inside, looked = os.path.join(job.monitor, 'd', 'x'), [False], []
	real_copy = rv.cp_af_copy_path
	def copying(*args, **kwargs):
		inside[0] = True
		try:
			return real_copy(*args, **kwargs)
		finally:
			inside[0] = False
	monkeypatch.setattr(rv, 'cp_af_copy_path', copying)
	for name in ('lstat', 'stat'):
		def looking(path, *args, _real=getattr(os, name), **kwargs):
			# not the ones of the program that cp is, which its executor looks for
			if inside[0] and str(path).startswith(job.root):
				looked.append(path)
			return _real(path, *args, **kwargs)
		monkeypatch.setattr(os, name, looking)
	mcae, pending = rv.multiCMD.AsyncExecutor(semaphore=rv.BACKUP_SEMAPHORE, quiet=True), []
	copying(source, os.path.join(writer.tree, 'd', 'x'), mcae, pending)
	while mcae.runningThreads:
		mcae.wait(timeout=0.1)
	rv.discard_copies(pending)
	assert looked == [source]


@pytest.mark.parametrize('what', ['a file', 'a folder'])
def test_a_move_whose_rows_cannot_be_written_copies_nothing_in_its_place(job, monkeypatch, what):
	# the vault's disk is full: the rename is made, and the database takes no more. the next attempt finishes it
	seed_monitor(job, {'d/a': 'a', 'd/b': 'b', 'f': 'f'})
	run_backup(job)
	source, target, is_dir = ('d', 'e', True) if what == 'a folder' else ('f', 'g', False)
	move(job, source, target)
	def full(self, *args):
		raise sqlite3.OperationalError('database or disk is full')
	given, copy_command = [], rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: given.append(source) or copy_command(source, dest))
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'move_tree' if is_dir else 'move_file', full)
		with pytest.raises(sqlite3.OperationalError):
			attempt_events(job, [(is_dir, 'move', target, source)], only_sync_attributes=True)
	assert given == []
	run_backup(job)
	assert held(job, 'e/a' if is_dir else 'g') == ('a' if is_dir else 'f') and held(job, 'd/a' if is_dir else 'f') is None


def test_what_cp_said_is_told_where_a_version_cannot_keep_an_old_file(job, monkeypatch):
	# a vault that refuses the hard link keeps the old file by a copy: where that fails too, its words say why
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write_tree(job.monitor, {'a': 'a2'})
	def refused(source, dest, **kwargs):
		raise OSError(errno.EMLINK, os.strerror(errno.EMLINK), source, None, dest)
	monkeypatch.setattr(os, 'link', refused)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: copy_command(source, dest) if source.startswith(job.monitor)
		else ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', f"cp: error writing '{dest}': No space left on device"])
	with pytest.raises(rv.JobFailure, match='by a copy, as it cannot be hard linked .*No space left on device'):
		attempt_events(job, [(False, 'modify', 'a', None)], only_sync_attributes=True)





def on_a_disk_of_a_pool(job, fake_pool, monkeypatch, top, rel):
	'''
	The folder top is on a pool of two disks, the second of which holds the file at rel there, as mergerfs answers when it is asked for the file: its path there, and the disk's own folder.
	The list holds what was asked.
	'''
	_, disk = fake_pool.add(top, ['a', 'b'])
	top = os.path.realpath(top)
	place = os.path.join(disk, rel)
	os.makedirs(os.path.dirname(place), exist_ok=True)
	os.link(os.path.join(top, rel), place)
	asked, getxattr = [], os.getxattr
	def answering(path, name, *args, **kwargs):
		if name == 'user.mergerfs.fullpath':
			asked.append(os.path.relpath(path, top))
			return os.fsencode(os.path.join(disk, os.path.relpath(path, top)))
		return getxattr(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'getxattr', answering)
	return place, asked


def with_holes(path, length, text='some data'):
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)
	os.truncate(path, length)
	st = os.lstat(path)
	if st.st_blocks * 512 >= st.st_size:
		pytest.skip('the filesystem of the test folder keeps no holes')


def sources_of(monkeypatch):
	'''The path that cp is given to read, of each copy from here on.'''
	given, copy_command = [], rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: given.append(source) or copy_command(source, dest))
	return given


def test_a_file_with_holes_on_a_pool_is_read_on_its_disk(job, fake_pool, monkeypatch):
	# mergerfs answers no question for holes, so cp read 20 GiB of nothing through the pool
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	path, small = (os.path.join(job.monitor, 'd', name) for name in ('image', 'small'))
	with_holes(path, 1 << 24)
	with_holes(small, rv.COMPARE_BLOCK_BYTES)
	place, asked = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.monitor, 'd/image')
	given = sources_of(monkeypatch)
	write_tree(job.monitor, {'a': 'a2'})
	backup_events(job, [(True, 'create', 'd', None), (False, 'modify', 'a', None)], only_sync_attributes=True)
	assert sorted(given) == sorted([place, small, os.path.join(job.monitor, 'a')]) and asked == ['d/image']
	copy = os.lstat(os.path.join(versions(job)[-1].path, 'd', 'image'))
	assert (copy.st_size, copy.st_blocks * 512 < 1 << 20) == (1 << 24, True) and held(job, 'd/image').startswith('some data\0')


@pytest.mark.parametrize('where', ['off a pool', 'on another filesystem in the pool', 'another path than its own'])
def test_what_a_file_says_of_another_place_is_not_read(job, tmp_path, fake_pool, monkeypatch, where):
	# only mergerfs's own answer, for a file of the pool, tells where the file is
	path = os.path.join(job.monitor, 'd', 'image')
	seed_monitor(job, {'a': 'a', 'd/x': 'x'})
	run_backup(job)
	with_holes(path, 1 << 24)
	other = tmp_path / 'other'
	other.write_text('of another place')
	if where != 'off a pool':
		fake_pool.add(job.monitor, ['a', 'b'])
	if where == 'on another filesystem in the pool':
		fake_pool.add_mount(os.path.join(job.monitor, 'd'))
	getxattr = os.getxattr
	monkeypatch.setattr(os, 'getxattr', lambda path, name, *args, **kwargs: os.fsencode(str(other)) if name == 'user.mergerfs.fullpath' else getxattr(path, name, *args, **kwargs))
	given = sources_of(monkeypatch)
	backup_events(job, [(False, 'create', 'd/image', None)], only_sync_attributes=True)
	assert given == [path] and held(job, 'd/image').startswith('some data\0')


@pytest.mark.parametrize('what', ['closed to this process', 'other bytes than the pool shows', 'another size at the same time'])
def test_a_place_on_a_disk_that_does_not_show_what_the_pool_shows_is_not_read(job, fake_pool, monkeypatch, what):
	# a disk whose folder is closed to the user, a write that is in the pool's cache alone, another disk's file of the name
	if what == 'closed to this process' and os.geteuid() == 0:
		pytest.skip('root reads a closed folder')
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	path = os.path.join(job.monitor, 'd', 'image')
	with_holes(path, 1 << 24)
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.monitor, 'd/image')
	if what == 'closed to this process':
		os.chmod(os.path.dirname(place), 0)
	else:
		os.unlink(place)
		if what == 'another size at the same time':
			with_holes(place, 1 << 23)
			os.utime(place, ns=(os.lstat(path).st_atime_ns, os.lstat(path).st_mtime_ns))
		else:
			with_holes(place, 1 << 24, 'old data')
			os.utime(place, (1, 1))
	given = sources_of(monkeypatch)
	try:
		run_backup(job)
	finally:
		os.chmod(os.path.dirname(place), 0o755)
	assert given == [path] and held(job, 'd/image').startswith('some data\0')


def moved_as_cp_starts(monkeypatch, path, place, then):
	'''
	The paths, 'disk' or 'pool', that cp is given from here on for the file that the pool shows at path and holds at place. Before the first of them starts, the file becomes what then says, or once that cp has read it.
	'''
	given, copy_command = [], rv.copy_command
	def failing(line):
		return ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', line]
	def command(source, temp):
		if source not in (path, place):
			return copy_command(source, temp)
		given.append('disk' if source == place else 'pool')
		if len(given) == 1:
			if then == 'taken to another disk once cp has read it':
				return ['sh', '-c', 'at=$1; shift; "$@" && rm "$at"', 'sh', place, *copy_command(source, temp)]
			if then.startswith('saved anew'):
				return failing(f"cp: skipping file '{source}', as it was replaced while being copied")
			if then.startswith('still there'):
				return failing(f"cp: error reading '{source}': Input/output error")
			os.unlink(place)
			if then.startswith('removed'):
				os.unlink(path)
			if then.endswith('a folder made in its place'):
				os.mkdir(path)
		elif then.endswith("not read by the pool's path"):
			return failing(f"cp: error reading '{source}': Input/output error")
		return copy_command(source, temp)
	monkeypatch.setattr(rv, 'copy_command', command)
	return given


# what has become of a file that cp was given at its place on a disk of a pool, as cp starts: the paths cp is given, what the newest version holds of it, and the lines that say it was not read
MOVED = {
	'taken to another disk': (['disk', 'pool'], 'new', 0),
	'taken to another disk once cp has read it': (['disk'], 'new', 0),
	"taken to another disk, and not read by the pool's path": (['disk', 'pool'], 'old', 1),
	'removed': (['disk', 'pool'], 'old', 0),
	'removed, and a folder made in its place': (['disk', 'pool'], 'old', 0),
	'saved anew by a rename on its disk': (['disk'], 'old', 0),
	'still there and not read': (['disk'], 'old', 1),
}


@pytest.mark.parametrize('then', MOVED)
def test_a_copy_whose_file_is_gone_from_its_disk_is_made_once_more_by_the_pool(job, fake_pool, monkeypatch, capsys, then):
	seed_monitor(job, {'a': 'a'})
	path = os.path.join(job.monitor, 'image')
	with_holes(path, 1 << 24, 'old')
	run_backup(job)
	with_holes(path, 1 << 24, 'new')
	write_tree(job.monitor, {'a': 'a2'})
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.monitor, 'image')
	given = moved_as_cp_starts(monkeypatch, path, place, then)
	capsys.readouterr()
	run_backup(job)
	assert (given, held(job, 'image')[:3], held(job, 'a')) == (MOVED[then][0], MOVED[then][1], 'a2')
	assert ''.join(capsys.readouterr()).count('UNREADABLE') == MOVED[then][2]


def test_a_read_that_failed_keeps_no_moved_file_of_the_batch_from_being_copied(job, fake_pool, monkeypatch):
	bad, path = (os.path.join(job.monitor, name) for name in ('bad', 'image'))
	seed_monitor(job, {'bad': 'old'})
	with_holes(path, 1 << 24, 'old')
	run_backup(job)
	write_tree(job.monitor, {'bad': 'new'})
	with_holes(path, 1 << 24, 'new')
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.monitor, 'image')
	moved_as_cp_starts(monkeypatch, path, place, 'taken to another disk')
	failing_reads(monkeypatch, bad, *['Input/output error'] * 9)
	backup_events(job, [(False, 'modify', 'bad', None), (False, 'modify', 'image', None)], only_sync_attributes=True)
	assert (held(job, 'bad'), held(job, 'image')[:3]) == ('old', 'new')


def test_no_copy_is_made_once_more_through_a_link_in_a_folders_place(job, tmp_path, fake_pool, monkeypatch):
	# a folder above the copy's place in the version is a link by the time its failed copy is dealt with
	path = os.path.join(job.monitor, 'd', 'image')
	with_holes(path, 1 << 24)
	elsewhere = tmp_path / 'elsewhere'
	elsewhere.mkdir()
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.monitor, 'd/image')
	given, copy_command = [], rv.copy_command
	def command(source, temp):
		if source not in (path, place):
			return copy_command(source, temp)
		given.append(source)
		if len(given) > 1:
			return copy_command(source, temp)
		os.unlink(place)
		return ['sh', '-c', 'mv "$1" "$1.gone"; ln -s "$2" "$1"; echo "$3" >&2; exit 1', 'sh', os.path.dirname(temp), str(elsewhere), f"cp: cannot stat '{source}': No such file or directory"]
	monkeypatch.setattr(rv, 'copy_command', command)
	run_backup(job)
	assert given == [place] and os.listdir(elsewhere) == []


@pytest.mark.parametrize('then, given_to_cp, code', [('taken to another disk', ['disk', 'pool'], 0), ("taken to another disk, and not read by the pool's path", ['disk', 'pool'], 1), ('still there and not read', ['disk'], 1)])
def test_a_restore_whose_file_is_gone_from_its_disk_copies_it_once_more_by_the_pool(job, tmp_path, fake_pool, monkeypatch, capsys, then, given_to_cp, code):
	with_holes(os.path.join(job.monitor, 'image'), 1 << 24)
	run_backup(job)
	write_rule(job)
	rel = os.path.relpath(os.path.join(versions(job)[0].path, 'image'), job.vault)
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.vault, rel)
	given = moved_as_cp_starts(monkeypatch, os.path.join(job.vault, rel), place, then)
	out = destination(tmp_path)
	ended, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/image', out, '--version', '0')
	assert (ended, given, os.listdir(out), 'FAILED' in err) == (code, given_to_cp, ['image'] if not code else [], bool(code)), err


@pytest.mark.parametrize('moved, given_to_cp', [(False, ['disk', 'disk']), (True, ['disk', 'disk', 'pool'])], ids=['there', 'taken_to_another_disk'])
def test_a_restore_copies_a_file_that_found_no_room_once_more_from_where_it_read_it(job, tmp_path, fake_pool, monkeypatch, capsys, moved, given_to_cp):
	# through the pool the second copy read all of the file's holes. the file beside it: one that was copied alone had all the room, and is not copied again
	with_holes(os.path.join(job.monitor, 'd', 'image'), 1 << 24)
	write_tree(job.monitor, {'d/a': 'a'})
	run_backup(job)
	write_rule(job)
	rel = os.path.relpath(os.path.join(versions(job)[0].path, 'd', 'image'), job.vault)
	path = os.path.join(job.vault, rel)
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.vault, rel)
	given, copy_command = [], rv.copy_command
	def command(source, temp):
		if source not in (path, place):
			return copy_command(source, temp)
		given.append('disk' if source == place else 'pool')
		if len(given) == 1:
			return ['sh', '-c', 'echo "cp: error writing \'$1\': No space left on device" >&2; exit 1', 'sh', temp]
		if moved and len(given) == 2:
			os.unlink(place)
		return copy_command(source, temp)
	monkeypatch.setattr(rv, 'copy_command', command)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d', out, '--version', '0')
	assert (code, given, 'FAILED' in err) == (0, given_to_cp, False), err
	assert sorted(set(os.listdir(os.path.join(out, 'd'))) - {rv.RESTORE_MARKER_NAME}) == ['a', 'image']


@pytest.mark.parametrize('closed', [False, True])
def test_a_restore_reads_a_file_with_holes_of_a_vault_on_a_pool_on_its_disk(job, tmp_path, fake_pool, monkeypatch, capsys, closed):
	# a disk closed to the user who restores is read through the pool
	if closed and os.geteuid() == 0:
		pytest.skip('root reads a closed folder')
	with_holes(os.path.join(job.monitor, 'image'), 1 << 24)
	run_backup(job)
	write_rule(job)
	rel = os.path.relpath(os.path.join(versions(job)[0].path, 'image'), job.vault)
	place, asked = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.vault, rel)
	given = sources_of(monkeypatch)
	out = destination(tmp_path)
	if closed:
		os.chmod(os.path.dirname(place), 0)
	try:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/image', out, '--version', '0')
	finally:
		os.chmod(os.path.dirname(place), 0o755)
	assert (code, given, asked) == (0, [os.path.join(job.vault, rel) if closed else place], [rel]), err
	assert os.lstat(os.path.join(out, 'image')).st_size == 1 << 24


@pytest.mark.parametrize('side', ['the monitored folder', 'the vault'])
def test_a_moved_file_with_holes_is_compared_on_its_disk(job, tmp_path, fake_pool, monkeypatch, side):
	# through the pool the compare read all of its holes too
	source, kept = str(tmp_path / 'source' / 'image'), str(tmp_path / 'kept' / 'image')
	for path in (source, kept):
		with_holes(path, 1 << 24)
		os.utime(path, (1, 1))
	top = os.path.dirname(source if side == 'the monitored folder' else kept)
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, top, 'image')
	# the pool gives the file a number of its own
	os.unlink(place)
	with_holes(place, 1 << 24)
	os.utime(place, (1, 1))
	tell = rv.PoolGuard([top]).tell
	opened, no_follow_opener = [], rv.no_follow_opener
	monkeypatch.setattr(rv, 'no_follow_opener', lambda path, flags: opened.append(path) or no_follow_opener(path, flags))
	blocks = (bytearray(rv.COMPARE_BLOCK_BYTES), bytearray(rv.COMPARE_BLOCK_BYTES))
	st = os.lstat(kept)
	tells = (tell, None) if side == 'the monitored folder' else (None, tell)
	assert rv.same_file(source, kept, blocks, tells=tells) == (st.st_dev, st.st_ino)
	assert opened == ([place, kept] if side == 'the monitored folder' else [source, place])


@pytest.mark.parametrize('how', ['into a folder', 'in place'])
@pytest.mark.parametrize('error, kind, again', [(errno.EPERM, 'a link', False), (errno.EPERM, 'a FIFO', False), (errno.EOPNOTSUPP, 'a link', False), (errno.EPERM, 'a file', True), (errno.EIO, 'a link', True)])
def test_a_restore_onto_a_disk_that_has_no_entries_of_a_kind_ends(job, tmp_path, monkeypatch, capsys, how, error, kind, again):
	# exFAT and FAT take no link and no FIFO, and a share neither: a run again meets the same
	seed_monitor(job, {'d/a': 'a', 'd/s/b': 'b'})
	path = os.path.join(job.monitor, 'd', 'x')
	if kind == 'a link':
		os.symlink('a', path)
	elif kind == 'a FIFO':
		os.mkfifo(path)
	else:
		write_tree(job.monitor, {'d/x': 'x'})
	run_backup(job)
	write_rule(job)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', f"cp: cannot create it '{dest}': {os.strerror(error)}"]
		if source.endswith('/d/x') else copy_command(source, dest))
	if how == 'in place':
		target, asked = os.path.join(job.monitor, 'd'), ['--in-place']
	else:
		out = destination(tmp_path)
		target, asked = os.path.join(out, 'd'), [out]
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/d', *asked, '--version', '0')
	assert code == 1 and [line for line in err.splitlines() if line.startswith('FAILED ')] == [line for line in err.splitlines() if line.startswith('FAILED d/x: cp: cannot create it ')] != []
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) is again
	assert ('run the same restore again' in stdout + err) is again, stdout + err
	assert {rel for rel in tree(target) if rel != rv.RESTORE_MARKER_NAME} == {'a', 's/', 's/b'}


def test_a_finished_copy_is_looked_at_once(job, monkeypatch):
	# its kind says all that is asked of it: a folder, a link, or neither. a file's copy has no text to read
	seed_monitor(job, {'x': 'x', 'y': 'y'})
	run_backup(job)
	write_tree(job.monitor, {'x': 'x2'})
	looked = []
	for name in ('lstat', 'stat', 'readlink'):
		def looking(path, *args, _name=name, _real=getattr(os, name), **kwargs):
			if not isinstance(path, int) and os.fsdecode(path).endswith(rv.PARTIAL_COPY_SUFFIX):
				looked.append(_name)
			return _real(path, *args, **kwargs)
		monkeypatch.setattr(os, name, looking)
	backup_events(job, [(False, 'modify', 'x', None)], only_sync_attributes=True)
	assert looked == ['lstat'] and held(job, 'x') == 'x2'


def test_a_file_dated_past_what_the_vaults_filesystem_keeps_makes_one_version(job, monkeypatch):
	# XFS without bigtime and ext4 with small inodes end in 2038, and the copy of a later file reads so: each comparison took it for changed
	seed_monitor(job, {'d/a': 'a', 'b': 'b'})
	late = 4102444800
	os.utime(os.path.join(job.monitor, 'd', 'a'), (late, late))
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', '"$@" && touch -d @2147483647 "$0"', dest, *copy_command(source, dest)] if source.endswith('/a') else copy_command(source, dest))
	run_backup(job)
	assert os.lstat(os.path.join(versions(job)[0].path, 'd', 'a')).st_mtime_ns == ((1 << 31) - 1) * 10 ** 9
	run_backup(job)
	assert len(versions(job)) == 1
	write_tree(job.monitor, {'d/a': 'a2'})
	os.utime(os.path.join(job.monitor, 'd', 'a'), (late, late))
	run_backup(job)
	assert len(versions(job)) == 2 and held(job, 'd/a') == 'a2'


@pytest.mark.parametrize('how', ['a loop', 'a path too long'])
def test_a_link_whose_folder_changed_after_its_copy_fails_no_backup(job, monkeypatch, how):
	# the folder above it is a link by then: one that leads to itself, or on to a path that is too long
	seed_monitor(job, {'d/x': 'x', 'b': 'b'})
	folder, link = os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'd', 'l')
	os.symlink('x', link)
	finish_copies = rv.finish_copies
	def turned(*args, **kwargs):
		if not os.path.islink(folder):
			shutil.rmtree(folder)
			os.symlink('d' if how == 'a loop' else '/' + 'a' * 300, folder)
		return finish_copies(*args, **kwargs)
	monkeypatch.setattr(rv, 'finish_copies', turned)
	run_backup(job)
	with pytest.raises(OSError) as failed:
		os.readlink(link)
	assert failed.value.errno == (errno.ELOOP if how == 'a loop' else errno.ENAMETOOLONG)
	assert held(job, 'b') == 'b' and os.readlink(os.path.join(versions(job)[0].path, 'd', 'l')) == 'x'


def holding_attributes(monkeypatch, *paths, count=200, size=1 << 16, differs=None):
	'''Each of paths has count extended attributes of size bytes, more than most filesystems take, the last one another at differs.'''
	listxattr, getxattr = os.listxattr, os.getxattr
	names = [f'user.{number}' for number in range(count)]
	def among(path):
		return not isinstance(path, int) and os.path.realpath(path) in paths
	monkeypatch.setattr(os, 'listxattr', lambda path=None, **kwargs: list(names) if among(path) else listxattr(path, **kwargs))
	def read(path, name, **kwargs):
		if not among(path) or name not in names:
			return getxattr(path, name, **kwargs)
		return (b'b' if path == differs and name == names[-1] else b'a') * size
	monkeypatch.setattr(os, 'getxattr', read)


def peak_of(work):
	tracemalloc.start()
	try:
		return work(), tracemalloc.get_traced_memory()[1]
	finally:
		tracemalloc.stop()


@pytest.mark.parametrize('same', [True, False])
def test_two_entries_with_large_attributes_are_compared_in_little_memory(job, monkeypatch, same):
	# an XFS entry can hold thousands of 64 KiB each, and 32 entries are compared at once
	write_tree(job.monitor, {'a': 'a', 'b': 'a'})
	a, b = (os.path.realpath(os.path.join(job.monitor, name)) for name in 'ab')
	for path in (a, b):
		os.utime(path, (1, 1))
	holding_attributes(monkeypatch, a, b, differs=None if same else b)
	differ, taken = peak_of(lambda: rv.xattrs_differ(a, b))
	assert differ is not same and taken < 1 << 20
	matches, taken = peak_of(lambda: rv.metadata_matches(rv.entry_metadata(a), rv.entry_metadata(b), 1))
	assert matches is same and taken < 1 << 20


@pytest.mark.parametrize('how', ['their values', 'their names', 'one value too long to read'])
def test_attributes_that_the_monitored_folder_gets_past_what_a_record_holds_make_a_version_that_says_so(job, monkeypatch, how):
	# the record is one attribute: 64 KiB at most. more than that is not read whole, and a list of names past 64 KiB cannot be read at all
	root_meta_store(monkeypatch, limit=1 << 16)
	seed_monitor(job, {'a': 'a'})
	os.makedirs(job.vault, exist_ok=True)
	run_backup(job)
	top = os.path.realpath(job.monitor)
	if how != 'their names':
		holding_attributes(monkeypatch, top, count=200 if how == 'their values' else 1)
	if how != 'their values':
		call = 'listxattr' if how == 'their names' else 'getxattr'
		real = getattr(os, call)
		def refusing(path=None, *args, **kwargs):
			if not isinstance(path, int) and os.path.realpath(path) == top and (how == 'their names' or args[0] == 'user.0'):
				raise OSError(errno.E2BIG, os.strerror(errno.E2BIG), path)
			return real(path, *args, **kwargs)
		monkeypatch.setattr(os, call, refusing)
	meta, taken = peak_of(lambda: rv.root_meta_now(job.monitor))
	assert (meta.xattrs, meta.xattrs_left_out) == ({}, True) and taken < 1 << 20
	run_backup(job)
	assert rv.ROOT_META_TROUBLE[job.monitor, job.job_vault] == 'trimmed' and rv.load_root_meta(versions(job)[-1].path).xattrs_left_out is True
	run_backup(job)
	assert len(versions(job)) == 2


def test_a_list_of_names_of_the_monitored_folders_attributes_that_fails_otherwise_fails_the_reading(job, monkeypatch):
	# a disk's error is not a list past what can be listed: read as one, it would make a version whose record lacks the attributes
	seed_monitor(job, {'a': 'a'})
	top, listxattr = os.path.realpath(job.monitor), os.listxattr
	def failing(path=None, **kwargs):
		if not isinstance(path, int) and os.path.realpath(path) == top:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return listxattr(path, **kwargs)
	monkeypatch.setattr(os, 'listxattr', failing)
	with pytest.raises(OSError) as raised:
		rv.root_meta_now(job.monitor)
	assert raised.value.errno == errno.EIO


# a default access list, as setfacl -d -m u:1234:rwx gives a folder: version 2, then (tag, rights, id) an entry; each file made in the folder gets a list with that user in it
DEFAULT_LIST = (2).to_bytes(4, 'little') + b''.join(tag.to_bytes(2, 'little') + rights.to_bytes(2, 'little') + number.to_bytes(4, 'little')
	for tag, rights, number in ((1, 7, 0xffffffff), (2, 7, 1234), (4, 5, 0xffffffff), (16, 7, 0xffffffff), (32, 0, 0xffffffff)))


@pytest.mark.parametrize('listed', [False, True], ids=['a file with no list', 'a file with the list it got'])
@pytest.mark.parametrize('folder', ['new', 'held'])
def test_a_copy_has_the_access_list_of_its_file_and_none_of_its_folders(job, folder, listed):
	# the version's folder has the monitored one's default list, and gives it to each copy made in it
	seed_monitor(job, {'d/a': 'a', 'b': 'b'})
	at = os.path.join(job.monitor, 'd')
	try:
		os.setxattr(at, 'system.posix_acl_default', DEFAULT_LIST)
	except OSError as e:
		pytest.skip(f'the filesystem of the test folder keeps no access lists: {e}')
	if folder == 'held':
		run_backup(job)
	path = os.path.join(at, 'new')
	write_tree(job.monitor, {'d/new': 'n'})
	assert 'system.posix_acl_access' in os.listxattr(path)
	if not listed:
		os.removexattr(path, 'system.posix_acl_access')
		os.chmod(path, 0o640)
	if folder == 'held':
		backup_events(job, [(False, 'create', 'd/new', None), (False, 'modify', 'd/new', None)], only_sync_attributes=False)
	else:
		run_backup(job)
	copy = os.path.join(versions(job)[-1].path, 'd', 'new')
	assert os.listxattr(copy) == os.listxattr(path) and os.lstat(copy).st_mode == os.lstat(path).st_mode
	assert held(job, 'd/new') == 'n'


@pytest.mark.parametrize('meanwhile, listed', [('another file without one takes its path', True), ('its list is taken off', True), ('another of its attributes goes', False)])
def test_a_copy_keeps_the_access_list_of_the_file_it_was_made_of(job, monkeypatch, meanwhile, listed):
	# between cp and the copy's placing: the copy is of what cp read, and nothing but the folder's gift is ever taken off it
	seed_monitor(job, {'d/a': 'a'})
	at = os.path.join(job.monitor, 'd')
	try:
		os.setxattr(at, 'system.posix_acl_default', DEFAULT_LIST)
	except OSError as e:
		pytest.skip(f'the filesystem of the test folder keeps no access lists: {e}')
	# the version holds d, with its default list, before the file is made
	run_backup(job)
	path = os.path.join(at, 'new')
	write_tree(job.monitor, {'d/new': 'n'})
	os.setxattr(path, 'user.kept', b'1')
	if not listed:
		os.removexattr(path, 'system.posix_acl_access')
		os.chmod(path, 0o640)
	mode, drop = os.lstat(path).st_mode, rv.TreeWriter.drop_given_list
	def changing(writer, source, *args):
		if source == path and meanwhile == 'another file without one takes its path':
			other = os.path.join(job.monitor, 'other')
			write_tree(job.monitor, {'other': 'o'})
			os.chmod(other, stat.S_IMODE(mode))
			os.rename(other, path)
		elif source == path and meanwhile == 'its list is taken off':
			os.removexattr(path, 'system.posix_acl_access')
			os.chmod(path, 0o600)
		elif source == path:
			os.removexattr(path, 'user.kept')
		return drop(writer, source, *args)
	monkeypatch.setattr(rv.TreeWriter, 'drop_given_list', changing)
	backup_events(job, [(False, 'create', 'd/new', None)], only_sync_attributes=False)
	copy = os.path.join(versions(job)[-1].path, 'd', 'new')
	assert ('system.posix_acl_access' in os.listxattr(copy), os.getxattr(copy, 'user.kept'), os.lstat(copy).st_mode) == (listed, b'1', mode)
	assert held(job, 'd/new') == 'n'


def test_the_folders_that_were_asked_for_a_default_list_are_not_all_kept(tmp_path):
	# a first version of a million folders would hold some 285 MB of them
	writer = rv.TreeWriter(str(tmp_path))
	tracemalloc.start()
	try:
		for number in range(2000):
			writer.drop_given_list('/nowhere', f'{tmp_path}/{number}/.temp', None)
		kept, _ = tracemalloc.get_traced_memory()
	finally:
		tracemalloc.stop()
	assert kept < 1 << 16


def test_a_folder_with_no_default_list_is_asked_once_for_the_copies_that_follow_one_another(tmp_path, monkeypatch):
	# one getxattr for them all, not one a copy
	asked, getxattr = [], os.getxattr
	def asking(path, name, *args, **kwargs):
		if name == 'system.posix_acl_default':
			asked.append(path)
		return getxattr(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'getxattr', asking)
	writer = rv.TreeWriter(str(tmp_path))
	for rel in ('d', 'e'):
		os.mkdir(tmp_path / rel)
	for rel in ('d/.1', 'd/.2', 'd/.3', 'e/.1'):
		writer.drop_given_list('/nowhere', f'{tmp_path}/{rel}', None)
	assert asked == [f'{tmp_path}/d', f'{tmp_path}/e']


@pytest.mark.parametrize('error', [errno.ENOTSUP, errno.ENOSYS])
def test_a_copy_of_a_file_whose_filesystem_keeps_no_access_lists_has_none_of_its_folders(job, monkeypatch, error):
	# the job's folder in the vault has a default list, the file's filesystem answers that it keeps none
	seed_monitor(job, {'a': 'a'})
	os.makedirs(job.job_vault, exist_ok=True)
	try:
		os.setxattr(job.job_vault, 'system.posix_acl_default', DEFAULT_LIST)
	except OSError as e:
		pytest.skip(f'the filesystem of the test folder keeps no access lists: {e}')
	path, getxattr = os.path.realpath(os.path.join(job.monitor, 'a')), os.getxattr
	def unsupported(where, name, *args, **kwargs):
		if name == 'system.posix_acl_access' and not isinstance(where, int) and os.path.realpath(where) == path:
			raise OSError(error, os.strerror(error), where)
		return getxattr(where, name, *args, **kwargs)
	monkeypatch.setattr(os, 'getxattr', unsupported)
	run_backup(job)
	assert 'system.posix_acl_access' not in os.listxattr(os.path.join(versions(job)[0].path, 'a'))


def test_a_copy_of_a_first_version_keeps_the_access_list_of_its_file_alone(job):
	# the job's folder in the vault has a default list, and each folder and copy made in it gets one
	seed_monitor(job, {'d/a': 'a', 'b': 'b'})
	os.makedirs(job.job_vault, exist_ok=True)
	try:
		os.setxattr(job.job_vault, 'system.posix_acl_default', DEFAULT_LIST)
	except OSError as e:
		pytest.skip(f'the filesystem of the test folder keeps no access lists: {e}')
	run_backup(job)
	version = versions(job)[0].path
	assert [rel for rel in ('b', 'd/a') if 'system.posix_acl_access' in os.listxattr(os.path.join(version, rel))] == []
	run_backup(job)
	assert len(versions(job)) == 1


def test_a_backup_compares_a_moved_file_with_holes_of_a_pool_on_its_disk(job, fake_pool, monkeypatch):
	# moved into a new folder, its old copy is linked once it compares equal: read through the pool that would be the whole length of its holes
	with_holes(os.path.join(job.monitor, 'image'), 1 << 24)
	run_backup(job)
	os.mkdir(os.path.join(job.monitor, 'n'))
	move(job, 'image', 'n/image')
	place, _ = on_a_disk_of_a_pool(job, fake_pool, monkeypatch, job.monitor, 'n/image')
	opened, no_follow_opener = [], rv.no_follow_opener
	monkeypatch.setattr(rv, 'no_follow_opener', lambda path, flags: opened.append(path) or no_follow_opener(path, flags))
	given = sources_of(monkeypatch)
	# as the watcher sees such a move: a delete of the old place, a create of the new folder
	backup_events(job, [(False, 'delete', 'image', None), (True, 'create', 'n', None)])
	assert place in opened and os.path.join(job.monitor, 'n', 'image') not in opened and given == []


@pytest.mark.parametrize('change', ['grown', 'another kind'])
def test_an_attribute_change_of_a_file_that_grew_or_changed_its_kind_is_listed_as_modified(job, change):
	# the last bytes are all zeros before and after: only the size tells them apart. an empty file and a FIFO differ in that one has bytes to hash
	path = os.path.join(job.monitor, 'a')
	with open(path, 'wb') as f:
		f.truncate(1 << 17 if change == 'grown' else 0)
	run_backup(job)
	if change == 'grown':
		os.truncate(path, 1 << 18)
	else:
		os.remove(path)
		os.mkfifo(path, 0o644)
	os.chmod(path, 0o640)
	backup_events(job, [(False, 'attrib', 'a', None)], only_sync_attributes=True)
	assert rows(job) == {'a': 'modify'}


def test_an_attribute_that_the_verification_syncs_with_other_contents_is_listed_as_modified(job, monkeypatch):
	# the batch lost the chmod's event, and a write whose own event only the next batch has came before the copy that the verification makes
	seed_monitor(job, {'D/a': 'a' * 100})
	run_backup(job)
	move(job, 'D', 'E')
	os.chmod(os.path.join(job.monitor, 'E', 'a'), 0o600)
	copy_command = rv.copy_command
	def command(source, temp):
		write_tree(job.monitor, {'E/a': 'c' * 100})
		return copy_command(source, temp)
	monkeypatch.setattr(rv, 'copy_command', command)
	backup_events(job, [(True, 'move', 'E', 'D')], only_sync_attributes=False)
	assert rows(job) == {'E/': 'move', 'E/a': 'modify'}


def test_each_kind_of_entry_is_asked_of_the_vault_for_itself(job, monkeypatch):
	# a share may take FIFOs and refuse sockets and device nodes: one answer for a kind, none for all of them
	os.makedirs(job.job_vault, exist_ok=True)
	asked = []
	def mknod(path, mode=0o600, device=0):
		asked.append(stat.filemode(mode)[0])
		if not stat.S_ISFIFO(mode):
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
	monkeypatch.setattr(os, 'mknod', mknod)
	names = rv.VaultNames(job.job_vault, False)
	entries = [os.stat_result((kind | 0o600, 1, 1, 1, 0, 0, 0, 1, 1, 1), {'st_rdev': 0}) for kind in (stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK)]
	assert [names.refusal(entry) for entry in entries * 2] == [None, errno.EPERM, errno.EPERM, errno.EPERM] * 2
	assert asked == ['p', 's', 'c', 'b']


@pytest.mark.parametrize('call, error', [('getxattr', errno.EIO), ('removexattr', errno.EIO), ('removexattr', errno.EPERM)],
	ids=['not looked at', 'not taken off, a disk error', 'not taken off, not permitted'])
def test_a_copy_whose_access_list_could_not_be_looked_at_or_taken_off_is_made_once_more(job, monkeypatch, call, error):
	monkeypatch.setattr(rv, 'VERIFY_CTIME_MARGIN_SECONDS', 0)
	seed_monitor(job, {'d/a': 'a'})
	at = os.path.join(job.monitor, 'd')
	try:
		os.setxattr(at, 'system.posix_acl_default', DEFAULT_LIST)
	except OSError as e:
		pytest.skip(f'the filesystem of the test folder keeps no access lists: {e}')
	run_backup(job)
	path = os.path.join(at, 'new')
	write_tree(job.monitor, {'d/new': 'n'})
	os.removexattr(path, 'system.posix_acl_access')
	os.chmod(path, 0o640)
	real = getattr(os, call)
	def failing(where, name, *args, **kwargs):
		# the look is at the file, the removal at its finished copy
		if name == 'system.posix_acl_access' and (where == path if call == 'getxattr' else str(where).endswith(rv.PARTIAL_COPY_SUFFIX)):
			raise OSError(error, os.strerror(error), where)
		return real(where, name, *args, **kwargs)
	with monkeypatch.context() as patch:
		patch.setattr(os, call, failing)
		backup_events(job, [(False, 'create', 'd/new', None)], only_sync_attributes=False)
	assert 'system.posix_acl_access' in os.listxattr(os.path.join(versions(job)[-1].path, 'd', 'new'))
	run_backup(job, matched_since=time.time_ns())
	assert len(versions(job)) == 3 and 'system.posix_acl_access' not in os.listxattr(os.path.join(versions(job)[-1].path, 'd', 'new'))
