'''
What an event names that is not as its folder lists it: a file written by another spelling, where the folder takes the two for one.
And the WARNING of a start on a monitored share, of which some changes are told by no event.
'''
import os
from collections import OrderedDict

import pytest

import reverberator as rv
from tests import test_more_than_one_name
from tests.folding import MODES, SHARES
from tests.harness import run_backup, seed_monitor
from tests.test_inner_mounts import _real_table
from tests.test_log_text import alerting_lines
from tests.test_names_in_case import Vault


# ---- another spelling than the folder lists

def written(vault, rel, text):
	vault.write({rel: text})
	return [('modify', rel)]


def moved_onto(vault, source):
	vault.write({'d/new': 'new'})
	vault.move(source, 'd/README')
	return [('create', 'd/new'), ('move', 'd/README', source)]


def chmodded(vault, rel):
	vault.chmod(rel, 0o600)
	return [('attrib', rel)]


def listed_otherwise(vault, step, event):
	step()
	return [event]


# {what a program does to d/readme by the name d/README, or to a name that the folder lists otherwise than it was given (d/X~ for d/x~): the events, which tell the name that the program gave}
BY_ANOTHER_SPELLING = {
	'written in place': lambda vault: written(vault, 'd/README', 'new'),
	'its mode': lambda vault: chmodded(vault, 'd/README'),
	'a new file moved onto it': lambda vault: moved_onto(vault, 'd/new'),
	'a file of the version moved onto it': lambda vault: moved_onto(vault, 'd/x'),
	'moved to a name listed otherwise': lambda vault: listed_otherwise(vault, lambda: vault.move('d/x', 'd/x~'), ('move', 'd/X~', 'd/x')),
	'a new file listed otherwise': lambda vault: listed_otherwise(vault, lambda: vault.write({'d/made': 'm'}), ('create', 'd/MADE')),
	'a new file listed otherwise beside one that is not': lambda vault: listed_otherwise(vault, lambda: vault.write({'d/another': 'a', 'd/made': 'm'}), ('create', 'd/MADE')) + [('create', 'd/another')],
}


@pytest.mark.unit
@pytest.mark.parametrize('both', [False, True], ids=['the vault tells them apart', 'the vault takes them for one too'])
@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('happens', BY_ANOTHER_SPELLING)
def test_a_file_written_by_another_spelling_is_in_the_version_by_the_name_listed(job, monkeypatch, mode, happens, both):
	# FAILS on 0.56.10 where the vault tells the two apart: the version held d/readme with its old contents beside d/README, until the next start; and on each vault where a name is listed otherwise. A start finds nothing to do now
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'old', 'd/x': 'x', 'k': 'k'}, whole=both or 'monitored')
	vault.backup(*BY_ANOTHER_SPELLING[happens](vault))
	made = vault.versions()
	vault.folding.later()
	vault.backup()
	assert vault.versions() == made


@pytest.mark.unit
@pytest.mark.parametrize('top', ['', '\u00e9/'], ids=['ASCII above', 'a letter outside ASCII above'])
def test_a_folder_that_tells_the_cases_apart_is_asked_once_for_its_new_files(job, monkeypatch, top):
	# one look at another spelling in a folder, however many files came into it, and none for a file that the version has. One whose name has no letter, or none but é, says nothing of the others; one whose like stands beside it is itself
	vault = Vault(job, monkeypatch, 'casefold', {f'{top}d/a': 'a', f'{top}e/Makefile': 'M', 'k': 'k'}, one_name=lambda name: name)
	asked, exists = [], os.path.lexists
	monkeypatch.setattr(os.path, 'lexists', lambda path: (path.startswith(job.monitor) and asked.append(os.path.relpath(path, job.monitor)), exists(path))[1])
	new = {f'{top}d/{name}': name for name in ('1', 'b', 'c', 'd', '\u00e9')}
	vault.write({f'{top}d/a': 'a2', **new, f'{top}d/sub/': None, f'{top}e/makefile': 'm'})
	asked.clear()
	vault.attempt(('modify', f'{top}d/a'), *(('create', rel) for rel in new), ('create', f'{top}d/sub/'), ('create', f'{top}e/makefile'))
	assert {rel for rel in asked if os.path.basename(rel) != os.path.basename(rel).lower()} == {f'{top}d/B', f'{top}d/\u00c9', f'{top}e/Makefile'}
	assert {f'{top}e/Makefile': 'M', f'{top}e/makefile': 'm', f'{top}d/a': 'a2', **new}.items() <= vault.newest().items()


@pytest.mark.unit
@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('happens', ['written in place', 'a new file moved onto it'])
def test_a_file_written_by_another_spelling_is_copied_once_and_told_by_the_name_listed(job, monkeypatch, mode, happens):
	# FAILS where the name typed is replayed first: the file was copied whole under it, then taken out by the check after the replay and copied under the listed one, and the change list told a delete of a name that was never there
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'old', 'k': 'k'}, whole='monitored')
	copied, copy_entry = [], rv.copy_entry
	monkeypatch.setattr(rv, 'copy_entry', lambda source, rel, *args: copied.append(rel) or copy_entry(source, rel, *args))
	vault.backup(*BY_ANOTHER_SPELLING[happens](vault))
	assert copied == ['d/readme'] and vault.rows() == [('modify', 'd/readme', None)]
	assert vault.newest() == {'d/readme': 'new', 'k': 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('mode', MODES)
def test_a_name_removed_and_made_anew_by_another_case_says_nothing_of_the_rest_of_its_folder(job, monkeypatch, mode):
	# FAILS on a share: its client goes on saying that nothing is at the other case of a name that it removed, which took the folder for one that tells the cases apart, so no other name in it was looked for by another spelling
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'old', 'd/abc': 'a', 'k': 'k'}, whole='monitored')
	vault.remove('d/abc')
	vault.write({'d/Abc': 'n', 'd/README': 'new'})
	# somebody lists the folder, so that the client holds its listing
	os.listdir(os.path.join(job.monitor, 'd'))
	vault.backup(('delete', 'd/abc'), ('create', 'd/Abc'), ('modify', 'd/README'))
	assert vault.newest() == {'d/Abc': 'n', 'd/readme': 'new', 'k': 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('mode', MODES)
def test_a_name_removed_before_says_nothing_of_a_folder_that_the_batch_has_listed(job, monkeypatch, mode):
	# FAILS on a share: once the batch has listed the folder for one name, its client says that nothing is at the other case of a name it removed earlier, which took the folder for one that tells the cases apart
	# (the names are asked in the order of their paths, so the one removed earlier comes before README)
	vault = Vault(job, monkeypatch, mode, {'d/n': 'n', 'd/made': 'm', 'd/readme': 'old', 'k': 'k'}, whole='monitored')
	vault.remove('d/n')
	vault.backup(('delete', 'd/n'))
	vault.write({'d/made': 'made', 'd/N': 'new', 'd/readme': 'new'})
	vault.backup(('modify', 'd/MADE'), ('create', 'd/N'), ('modify', 'd/README'))
	assert vault.newest() == {'d/made': 'made', 'd/N': 'new', 'd/readme': 'new', 'k': 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('beside', [False, True], ids=['alone', 'beside another change'])
@pytest.mark.parametrize('mode', SHARES)
def test_a_file_that_keeps_its_size_time_and_ends_is_copied_where_another_spelling_wrote_it(job, monkeypatch, mode, beside):
	# FAILS where the write is left to a comparison, which takes such a file for unchanged: a container that puts its time back after each use, say. No later start finds it either
	size = 300000
	vault = Vault(job, monkeypatch, mode, {'d/box': 'o' * size, 'k': 'k'}, whole='monitored')
	path = os.path.join(job.monitor, 'd/box')
	st = os.stat(path)
	with open(path, 'r+b') as file:
		file.seek(size // 2)
		file.write(b'N')
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
	if beside:
		vault.write({'k': 'k2'})
	vault.backup(('modify', 'd/BOX'), *([('modify', 'k')] if beside else []))
	place = vault.place(vault.versions()[-1], 'd/box')
	assert set(vault.newest()) == {'d/box', 'k'} and os.path.basename(place) == 'box'
	with open(place) as file:
		file.seek(size // 2)
		assert file.read(1) == 'N'


@pytest.mark.unit
@pytest.mark.parametrize('mode', SHARES)
def test_a_name_that_the_skip_list_leaves_out_is_not_backed_up_by_another_spelling(job, monkeypatch, mode):
	# pin: the write is told of the listed name, so what the list says of that one counts
	skips = rv.SkipList(job.monitor, ['/d/readme'])
	seed_monitor(job, {'d/readme': 'old', 'd/k': 'k'})
	vault = Vault(job, monkeypatch, mode, {}, whole='monitored', skip_list=skips, skipped=('d/readme',))
	vault.write({'d/readme': 'new', 'd/k': 'k2'})
	assert vault.attempt(('modify', 'd/README'), ('modify', 'd/k')) is True
	assert vault.newest() == {'d/k': 'k2'}


@pytest.mark.unit
@pytest.mark.parametrize('mode', SHARES)
def test_a_move_onto_a_name_by_another_spelling_still_takes_its_source_out(job, monkeypatch, mode):
	# FAILS where the move goes whole, with what it takes away: its client answers for a second for a name that has gone, so the comparison after the replay found x there and kept it
	vault = Vault(job, monkeypatch, mode, {'d/x': 'x', 'e/y': 'y', 'k': 'k'}, whole='monitored')
	vault.move('d/x', 'd/X')
	vault.write({'e/b1': 'b'})
	vault.move('d/X', 'e/B1')
	vault.backup(('move', 'd/X', 'd/x'), ('create', 'e/b1'), ('modify', 'e/b1'), ('move', 'e/B1', 'd/X'))
	assert vault.newest() == {'e/b1': 'x', 'e/y': 'y', 'k': 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('then', ['left as it is', 'written'])
def test_a_rename_that_leaves_the_name_listed_as_it_was_is_no_move(job, monkeypatch, then):
	# FAT mounted shortname=lower tells a rename of readme to README and goes on listing readme: nothing moved for the version. FAILS where the move is replayed: a version is made for nothing, or its change list names a README that was never there
	vault = Vault(job, monkeypatch, 'casefold', {'d/readme': 'old', 'k': 'k'}, whole='monitored')
	made = vault.versions()
	events = [('move', 'd/README', 'd/readme')]
	if then == 'written':
		vault.write({'d/readme': 'new'})
		events.append(('modify', 'd/README'))
	assert vault.attempt(*events) is True
	assert vault.newest() == {'d/readme': 'new' if then == 'written' else 'old', 'k': 'k'}
	assert (vault.versions() == made) == (then != 'written')
	assert then != 'written' or {row[1] for row in vault.rows()} == {'d/readme'}


def middle_written(job, rel, letter):
	'''Write into the middle of the file at rel and put its time back, as a container does: its size, time and ends say nothing of it.'''
	path = os.path.join(job.monitor, rel)
	st = os.stat(path)
	with open(path, 'r+b') as file:
		file.seek(st.st_size // 2)
		file.write(letter)
	os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def middle(vault, rel):
	'''The byte in the middle of the file at rel of the newest version.'''
	with open(vault.place(vault.versions()[-1], rel)) as file:
		file.seek(os.fstat(file.fileno()).st_size // 2)
		return file.read(1)


@pytest.mark.unit
@pytest.mark.parametrize('order', ['the chmod first', 'the write first'])
@pytest.mark.parametrize('mode', SHARES)
def test_a_write_by_another_spelling_is_kept_beside_a_chmod_by_the_name_listed(job, monkeypatch, mode, order):
	# FAILS where the chmod's entry stays at the name listed: under Only Sync Attributes it copies the attributes alone, and the write, which keeps the file's size, time and ends, is in no version
	vault = Vault(job, monkeypatch, mode, {'d/box': 'o' * 300000, 'k': 'k'}, whole='monitored', only_sync_attributes=True)
	middle_written(job, 'd/box', b'N')
	vault.chmod('d/box', 0o600)
	events = [('attrib', 'd/box'), ('modify', 'd/BOX')]
	assert vault.attempt(*(events if order == 'the chmod first' else events[::-1])) is True
	assert middle(vault, 'd/box') == 'N'


@pytest.mark.unit
@pytest.mark.parametrize('kept', ['create', 'modify', 'move'])
def test_a_create_a_modify_or_a_move_at_the_listed_name_stays_beside_a_write_by_another_spelling(job, monkeypatch, kept):
	# FAILS where every entry at the name listed gives way to the write, as a change of the attributes alone and a delete do: the move is then gone from the batch, and the change list tells a write and a delete in its place
	vault = Vault(job, monkeypatch, 'casefold', {'d/readme': 'old', 'd/x': 'x', 'k': 'k'}, whole='monitored')
	name, typed = ('d/made', 'd/MADE') if kept == 'create' else ('d/readme', 'd/README')
	if kept == 'move':
		vault.move('d/x', name)
	else:
		vault.write({name: 'new'})
	listed = rv.BackupEntryValues('listed', kept, os.path.join(job.monitor, 'd/x') if kept == 'move' else None)
	entries = OrderedDict({os.path.join(job.monitor, name): listed, os.path.join(job.monitor, typed): rv.BackupEntryValues('typed', 'modify', None)})
	touched = rv.TouchedScopes([], [], left=set())
	manifest = rv.VaultManifest(job.job_vault)
	try:
		rv.fit_to_rows(entries, manifest, job.monitor, touched)
	finally:
		manifest.close()
	assert entries == {os.path.join(job.monitor, name): listed} and touched.left == {typed}


@pytest.mark.unit
@pytest.mark.skipif(os.geteuid() == 0, reason='root reads a file of mode 0')
@pytest.mark.parametrize('mode', MODES)
def test_a_rename_that_leaves_the_name_listed_beside_a_write_that_cannot_be_read_keeps_the_file(job, monkeypatch, mode):
	# FAILS where the move's delete stays at the name listed: the write by the other spelling is the file's entry, and the file that cannot be read leaves the version
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'old', 'k': 'k'}, whole='monitored')
	vault.write({'d/readme': 'newer'})
	os.chmod(os.path.join(job.monitor, 'd/readme'), 0)
	assert vault.attempt(('move', 'd/README', 'd/readme'), ('modify', 'd/README')) is True
	assert vault.newest() == {'d/readme': 'old', 'k': 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('mode', MODES)
def test_a_file_moved_onto_another_spelling_has_an_entry_of_its_own_at_the_name_listed(job, monkeypatch, mode):
	# pin: the two are alike in size, time and ends, so a comparison alone would keep the old contents
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'r' * 300000, 'd/x': 'r' * 300000, 'k': 'k'}, whole='monitored')
	for name in ('d/readme', 'd/x'):
		os.utime(os.path.join(job.monitor, name), ns=(10 ** 18, 10 ** 18))
	vault.backup()
	middle_written(job, 'd/x', b'N')
	vault.move('d/x', 'd/README')
	vault.backup(('move', 'd/README', 'd/x'))
	assert middle(vault, 'd/readme') == 'N' and set(vault.newest()) == {'d/readme', 'k'}


@pytest.mark.unit
@pytest.mark.parametrize('mode', MODES)
def test_a_new_file_by_another_spelling_is_a_create_of_the_name_listed_and_a_chmod_is_no_write(job, monkeypatch, mode):
	# pin: a file that the version has not is told as a create of its listed name, and a chmod by another spelling is left to the comparison after the replay, which tells it as the chmod it is
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'old', 'k': 'k'}, whole='monitored')
	vault.write({'d/made': 'm'})
	vault.backup(('create', 'd/MADE'))
	assert vault.rows() == [('create', 'd/made', None)]
	vault.chmod('d/readme', 0o600)
	vault.backup(('attrib', 'd/README'))
	assert vault.rows() == [('attrib', 'd/readme', None)]


@pytest.mark.unit
@pytest.mark.parametrize('mode', SHARES)
def test_the_new_files_of_a_folder_that_the_batch_has_listed_are_looked_for_no_more(job, monkeypatch, mode):
	# FAILS where each new file costs two looks, one after the other, though the folder has been listed and holds its name: 20,000 new files on a share some milliseconds away take minutes
	vault = Vault(job, monkeypatch, mode, {'d/a': 'a', 'k': 'k'}, whole='monitored')
	new = [f'd/file{number}' for number in range(100)]
	vault.write({rel: 'x' for rel in new})
	looks, fit = [], rv.fit_to_rows
	def counted(*args, **kwargs):
		with monkeypatch.context() as patched:
			for name in ('lstat', 'listdir'):
				def look(path, *more, real=getattr(os, name), name=name, **options):
					if str(os.fsdecode(path)).startswith(job.monitor):
						looks.append(name)
					return real(path, *more, **options)
				patched.setattr(os, name, look)
			return fit(*args, **kwargs)
	monkeypatch.setattr(rv, 'fit_to_rows', counted)
	vault.backup(*(('create', rel) for rel in new))
	assert looks.count('lstat') <= 2 and looks.count('listdir') <= 1 and set(vault.newest()) == {'d/a', 'k', *new}


# ---- the WARNING of a start on a share

@pytest.mark.unit
@pytest.mark.parametrize('kind, where, interval, skip, told', [
	(b'cifs', '', 0, None, True), (b'nfs4', '', 0, None, True), (b'fuse.sshfs', 'd/in', 0, None, True), (b'smb3', 'd/in', 0, None, True),
	(b'cifs', '', 3600, None, False), (b'nfs', 'd/in', 3600, None, False), (b'nfs', 'd/in', 0, ['in/'], False), (b'xfs', '', 0, None, False), (b'xfs', 'd/in', 0, None, False),
])
def test_a_start_warns_of_a_monitored_share_with_no_full_comparison_interval(job, monkeypatch, capsys, poll_fast, kind, where, interval, skip, told):
	# FAILS on 0.56.10: nothing said that what another machine changes there waits for the next start
	seed_monitor(job, {'a': 'a', 'd/in/b': 'b'})
	place = os.path.join(job.monitor, where).rstrip('/')
	table = _real_table() + [(place, (b'90', b'0:90', b'/', b'nas:/share', kind))]
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(table))
	run_backup(job)
	monkeypatch.setattr(test_more_than_one_name, 'SAID', 'On a network share')
	lines = test_more_than_one_name.said_by_a_start(job, monkeypatch, capsys, interval, skip, then=('events lost', 'attempt failed'))
	# once a start, whatever it does after that
	assert len(lines) == told
	if told:
		assert '[WARNING]' in lines[0] and alerting_lines(lines[0]) == []
		assert lines[0].endswith(f'| {job.job_name} | On a network share: {place}. What another machine changes there is backed up only at the next start or full comparison, and on a Windows or Samba share now and then what this one '
			'changes too. This job has no Full Comparison Interval: with one (column 13 of its rule, 1d say) it compares that often')
