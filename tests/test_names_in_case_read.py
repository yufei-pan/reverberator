'''
history and restore on a vault whose filesystem takes names that differ in case alone for one (tests/folding.py): whatever the spelling typed, a history shows each version that changed the
path and a restore offers each and hands it out, as each version is read by the name that it lists. One line says so where that is not the name typed.
'''
import errno
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, OrderedDict

import pytest

import reverberator as rv
from tests import crash_batches, crash_child
from tests.crash_batches import attempt_events
from tests.crash_child import run_do_backup
from tests.folding import SHARES, by_case_and_accents, by_lower_case, Folding
from tests.harness import write_rule
from tests.test_history import history
from tests.test_job_path_changed import release_0564, told
from tests.test_names_in_case import mode, Vault
from tests.test_restore import destination, restore, Terminal, tree
from tests.vault_oracle import forward_text
from tests.vaults import FORWARD, Link, version_name, write_version

pytestmark = pytest.mark.unit


def whose(number: int, held: str, typed: str) -> str:
	'''The line of a command given typed, of a version that lists held there.'''
	return f"V{number} holds {held} there, not {typed}: the vault's filesystem takes both names for one\n"


def notes(err: str) -> list:
	'''Every such line in what a command wrote on stderr, where the question of the picker, which ends without a line's end, can stand before it.'''
	return re.findall(r'V\d+ holds .*\n', err)


def others(rel: str) -> list:
	'''rel in other letters.'''
	return sorted({rel.lower(), rel.upper(), rel.swapcase()} - {rel})


@pytest.fixture
def asked(job, tmp_path, capsys):
	'''A history of the path at rel of the monitored folder, which must exit 0: (what it printed, its lines on stderr).'''
	def ask(rel, *extra):
		code, out, err = history(tmp_path, capsys, os.path.join(job.monitor, rel), *extra)
		assert code == 0, err
		return out, err
	return ask


@pytest.fixture
def restored(job, tmp_path, capsys):
	'''A restore of the path at rel of the monitored folder into a folder of its own, which must exit 0: ({rel: a file's text} of what it left there, its lines on stderr).'''
	made = []
	def ask(rel, *extra):
		made.append(destination(tmp_path, f'out{len(made)}'))
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, rel), made[-1], *extra)
		assert code == 0, err
		return {name: text for name, text in tree(made[-1]).items() if text is not None}, err
	return ask


def changed(job, monkeypatch, mode) -> Vault:
	'''Five versions: Photos/a changed in V1 and V2, readme in V3, and k alone in V4, so every older one leads to V4 for the rest.'''
	vault = Vault(job, monkeypatch, mode, {'Photos/a': '1', 'Photos/s/B': 'b', 'readme': 'r', 'k': 'k'})
	for rel, text in (('Photos/a', '22'), ('Photos/a', '333'), ('readme', 'r2'), ('k', 'k2')):
		vault.write({rel: text})
		vault.backup(('modify', rel))
	write_rule(job)
	return vault


# {a path as its versions list it: what a history says of it, by version}
CHANGED = {'Photos': {2: ('0 created, 1 modified, 0 deleted', ['modify a']), 1: ('0 created, 1 modified, 0 deleted', ['modify a']), 0: ('oldest kept copy', [])},
	'Photos/a': {2: ('modified  3 B', []), 1: ('modified  2 B', []), 0: ('oldest kept copy  1 B', [])}, 'Photos/s': {0: ('oldest kept copy', [])}, 'Photos/s/B': {0: ('oldest kept copy  1 B', [])},
	'readme': {3: ('modified  2 B', []), 0: ('oldest kept copy  1 B', [])}}


@pytest.mark.parametrize('rel', CHANGED)
def test_a_history_shows_every_version_that_changed_the_path_whatever_the_case_typed(job, monkeypatch, asked, mode, rel):
	# FAILS: V0 alone, or for a file `changed` in place of what its change list says: the lists were read by the spelling typed
	changed(job, monkeypatch, mode)
	out, err = asked(rel, '--files')
	assert (told(out), err) == (CHANGED[rel], '')
	for typed in others(rel):
		assert asked(typed, '--files') == (out, whose(4, rel, typed))


@pytest.mark.parametrize('renamed', [False, True], ids=['as_made', 'renamed_in_case'])
def test_a_version_that_did_not_change_a_file_is_no_version_of_it_whatever_the_case_typed(job, monkeypatch, tmp_path, asked, restored, mode, renamed):
	# FAILS on a share, whose client gives an entry another inode number under each name: V1, which changed k alone, was asked for under two names, so it read as "changed" and was one more to pick
	vault = Vault(job, monkeypatch, mode, {'Makefile': 'M', 'k': 'k'})
	vault.write({'k': 'k1'})
	vault.backup(('modify', 'k'))
	if renamed:
		vault.move('Makefile', 'makefile')
		vault.backup(('move', 'makefile', 'Makefile'))
	write_rule(job)
	today, numbers = ('makefile', [2, 0]) if renamed else ('Makefile', [0])
	out = asked(today)[0]
	assert list(told(out)) == numbers
	for typed in ('Makefile', 'makefile', 'MAKEFILE'):
		# the line is of the newest version that lists another name than the one typed, whether it has a row or not
		number, held = (2, 'makefile') if renamed and typed != 'makefile' else (1, 'Makefile')
		assert asked(typed) == (out, '' if typed == held else whose(number, held, typed)), typed
	for typed in ('Makefile', 'makefile', 'MAKEFILE'):
		monkeypatch.setattr(sys, 'stdin', Terminal(f'{numbers[0]}\n'))
		files, err = restored(typed)
		assert files == {typed: 'M'}
		if renamed:
			assert re.findall(r'^  V(\d)  ', err, re.M) == ['2', '0']
		else:
			assert err.startswith('The one version that differs: V0  ')


@pytest.mark.parametrize('typed', ['Photos', 'photos', 'PHOTOS'])
def test_a_restore_with_no_version_named_offers_every_version_whatever_the_case_typed(job, monkeypatch, tmp_path, capsys, restored, mode, typed):
	# FAILS: V0, the oldest contents, was taken for the one version that differs, and restored without asking. With no terminal it is an error all the same
	changed(job, monkeypatch, mode)
	for number, text in ((2, '333'), (1, '22'), (0, '1')):
		monkeypatch.setattr(sys, 'stdin', Terminal(f'{number}\n'))
		files, err = restored(typed)
		assert files == {f'{typed}/a': text, f'{typed}/s/B': 'b'}
		assert re.findall(r'^  V(\d)  ', err, re.M) == ['2', '1', '0']
		# of the version picked, once
		assert notes(err) == ([] if typed == 'Photos' else [whose(number, 'Photos', typed)])
	monkeypatch.setattr(sys, 'stdin', Terminal(''))
	files, err = restored(f'{typed}/s')
	assert files == {'s/B': 'b'} and err.startswith('The one version that differs: V0  ')
	monkeypatch.setattr(sys, 'stdin', None)
	code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, typed), destination(tmp_path))
	assert (code, os.listdir(tmp_path / 'out')) == (rv.EXIT_USAGE, []) and 'there is no terminal to ask on' in err


def renamed(job, monkeypatch, mode) -> Vault:
	'''Six versions: a folder and a file changed in V1, renamed in case alone in V2, changed in V3 with a file one folder deeper, renamed again in V4, and k alone in V5.'''
	vault = Vault(job, monkeypatch, mode, {'Photos/a': '1', 'Photos/s/b': 'b', 'readme': '1', 'k': 'k'})
	for number, (folder, file) in enumerate((('Photos', 'readme'), ('photos', 'README'), ('photos', 'README'), ('PHOTOS', 'ReadMe')), 1):
		if number in (2, 4):
			was = {2: ('Photos', 'readme'), 4: ('photos', 'README')}[number]
			for source, target in zip(was, (folder, file)):
				vault.move(source, target)
			vault.backup(('move', f'{folder}/', f'{was[0]}/'), ('move', file, was[1]))
		else:
			deeper = [f'{folder}/s/b'] if number == 3 else []
			vault.write({f'{folder}/a': '1' * (number + 1), file: '1' * (number + 1), **{rel: 'bbb' for rel in deeper}})
			vault.backup(('modify', f'{folder}/a'), ('modify', file), *(('modify', rel) for rel in deeper))
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	write_rule(job)
	return vault


@pytest.mark.parametrize('spelled, below, versions', [(('Photos', 'photos', 'PHOTOS'), '', [4, 3, 2, 1, 0]), (('Photos', 'photos', 'PHOTOS'), '/a', [3, 1, 0]),
	(('Photos', 'photos', 'PHOTOS'), '/s/b', [3, 0]), (('readme', 'README', 'ReadMe'), '', [4, 3, 2, 1, 0])], ids=['a_folder', 'a_file_in_it', 'one_deeper', 'a_file'])
def test_a_history_goes_on_through_every_rename_in_case_alone(job, monkeypatch, asked, restored, mode, spelled, below, versions):
	# FAILS: the versions before the rename dropped out for the name of today, and those after it for the one of then. Three spellings among the versions kept, and a fourth typed
	# The folder's rename alone changes no file below it: the version lists the very entry that the one below holds, and only the folder itself has a row in V2 and V4
	renamed(job, monkeypatch, mode)
	first, second, third = (name + below for name in spelled)
	# a spelling that no version has: swapcase() of PHOTOS is photos, which one has
	fourth = third[0].lower() + third[1:].upper()
	out, err = asked(third, '--files')
	assert list(told(out)) == versions and told(out)[0][0].startswith('oldest kept copy')
	# the newest version that lists it otherwise is the one named: V5 but for the name it has there, V3 for that
	assert err == whose(3, second, third)
	for typed in (first, second, fourth):
		assert asked(typed, '--files') == (out, whose(5, third, typed))
	if not below.endswith('b'):
		# each is offered, and the one picked is the one restored
		for number in versions:
			monkeypatch.setattr(sys, 'stdin', Terminal(f'{number}\n'))
			files, err = restored(first)
			assert [int(listed) for listed in re.findall(r'^  V(\d+)  ', err, re.M)] == versions
			text = '1' * {4: 4, 3: 4, 2: 2, 1: 2, 0: 1}[number]
			assert files[os.path.basename(first) + ('' if below or spelled[0] == 'readme' else '/a')] == text
			held = {4: third, 3: second, 2: second}.get(number, first)
			assert notes(err) == ([] if held == first else [whose(number, held, first)])


def test_a_folder_below_one_renamed_in_case_alone_has_no_row_for_it(job, monkeypatch, asked, mode):
	# pins that such a rename is no swap of the folder above: V3 alone changed something below s
	renamed(job, monkeypatch, mode)
	for typed in ('photos/s', 'PHOTOS/S'):
		assert list(told(asked(typed)[0])) == [3, 0]


def test_a_folder_below_a_swapped_one_has_its_row_on_a_vault_that_folds(job, monkeypatch, asked, mode):
	# FAILS: V0 alone under any spelling; and no row for the folder that nothing touched
	vault = Vault(job, monkeypatch, mode, {'p/sub/x': 'A', 'p.new/sub/x': 'B', 'q/sub/y': 'y', 'k': 'k'})
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	vault.move('p', 'p.old')
	vault.move('p.new', 'p')
	vault.backup(('move', 'p.old/', 'p/'), ('move', 'p/', 'p.new/'))
	write_rule(job)
	for typed in ('p/sub', 'P/Sub'):
		assert list(told(asked(typed)[0])) == [2, 0], typed
	for typed in ('q/sub', 'Q/SUB'):
		assert list(told(asked(typed)[0])) == [0], typed


def test_a_folder_below_the_twin_that_takes_the_held_ones_place_has_its_row(job, monkeypatch, asked, restored, mode):
	# FAILS: any move from a name that differs in case alone was read as the folder written another way. Photos was held and photos left out: as photos took its place, no version below the folder it came
	# from was told, and a restore at a terminal took the older copy without asking
	vault = Vault(job, monkeypatch, mode, {'Photos/sub/f': 'held', 'k': 'k'})
	vault.write({'photos/sub/f': 'the other'})
	out = {'photos': 'Photos'}
	vault.backup(('create', 'photos/'), out=out, told=out)
	vault.move('Photos', 'Photos.old')
	vault.move('photos', 'Photos')
	vault.backup(('move', 'Photos.old/', 'Photos/'), ('move', 'Photos/', 'photos/'), out={})
	write_rule(job)
	for typed in ('Photos/sub', 'photos/SUB'):
		assert list(told(asked(typed)[0])) == [1, 0], typed
	# the picker offers both, so none is taken without asking
	monkeypatch.setattr(sys, 'stdin', Terminal('1\n'))
	files, err = restored('Photos/sub')
	assert files == {'sub/f': 'the other'} and re.findall(r'^  V(\d)  ', err, re.M) == ['1', '0']


@pytest.mark.parametrize('way', ['into_the_other', 'as_a_file_of_it_changes'])
def test_a_folder_below_the_twin_that_comes_in_as_the_held_one_goes_has_its_row(job, monkeypatch, asked, restored, mode, way):
	# FAILS: Sub was held and sub left out. As Sub goes, the version holds sub, and no row of its list says so: no version below it was told, and a restore at a terminal took the older copy without asking
	vault = Vault(job, monkeypatch, mode, {'Sub/d/x': 'held', 'k': 'k'})
	vault.write({'sub/d/x': 'the other', 'sub/f': 'f'})
	out = {'sub': 'Sub'}
	vault.backup(('create', 'sub/'), out=out, told=out)
	if way == 'into_the_other':
		vault.move('Sub', 'sub/in')
		events = ('move', 'sub/in/', 'Sub/'),
	else:
		shutil.move(os.path.join(job.monitor, 'Sub'), os.path.join(job.root, 'away'))
		vault.write({'sub/f': 'f2'})
		events = ('delete', 'Sub/'), ('modify', 'sub/f')
	vault.backup(*events, out={})
	write_rule(job)
	for typed in ('Sub/d', 'sub/D'):
		assert list(told(asked(typed)[0])) == [rv.vault_version_number(vault.versions()[-1]), 0], typed
	monkeypatch.setattr(sys, 'stdin', Terminal('1\n'))
	assert restored('Sub/d')[0] == {'d/x': 'the other'}


@pytest.mark.parametrize('new', ['a\u2764', 'A\u2764\ufe0f'], ids=['no_letters_tell', 'letters_tell'])
def test_a_folder_below_one_renamed_to_what_the_vault_takes_for_the_same_has_no_row(job, monkeypatch, asked, new):
	# FAILS, no_letters_tell: a character that shows nothing (U+FE0F) is none of letters(), so the rename read as another folder in its place
	old = 'a\u2764\ufe0f'
	vault = Vault(job, monkeypatch, 'casefold', {f'{old}/d/x': 'x', 'k': 'k'}, one_name=by_case_and_accents)
	vault.move(old, new)
	vault.backup(('move', f'{new}/', f'{old}/'))
	write_rule(job)
	for typed in (f'{old}/d', f'{new}/d'):
		assert list(told(asked(typed)[0])) == [0], typed


def test_what_else_a_batch_did_beside_the_rename_is_told_under_either_name(job, monkeypatch, asked, mode):
	# FAILS: a file removed before the folder's rename stands in the list under the folder's old name, one written after it under the new one.
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'Photos/gone': 'g', 'Photos/left': 'l', 'Photos/z': 'z', 'k': 'k'})
	vault.remove('Photos/gone')
	vault.move('Photos/left', 'out')
	vault.move('Photos', 'photos')
	vault.write({'photos/new': 'n'})
	vault.backup(('delete', 'Photos/gone'), ('move', 'out', 'Photos/left'), ('move', 'photos/', 'Photos/'), ('create', 'photos/new'))
	write_rule(job)
	for typed in ('Photos', 'photos'):
		out, _ = asked(typed, '--files')
		assert list(told(out)) == [1, 0] and {'delete gone', 'create new'} < set(told(out)[1][1])
		assert {'delete left', 'moved_away left'} & set(told(out)[1][1])


def changes_of(tmp_path, rows, path, **options):
	'''path_changes() of path, a folder below /M, in a list of rows, each (event, rel, the rel it came from where it is a move).'''
	change_list = tmp_path / 'list'
	change_list.write_bytes(b'path under "/M"\0iso_time\0event\0source_path\n' + b''.join(
		b'\0'.join(os.fsencode(cell) for cell in (os.path.join('/M', rel), 'then', event, os.path.join('/M', *source))) + b'\n' for event, rel, *source in rows))
	return rv.path_changes(str(change_list), f'/M/{path}', True, True, '/M', **options)


def test_the_rows_below_a_folder_are_matched_by_its_name_in_any_case_and_no_others(tmp_path):
	# FAILS: only those under the spelling asked for. One spelling a level, as a list can hold them; what follows the folder's own name is kept as it stands, also where the two differ in length
	rows = [('delete', 'D/Photos/Gone'), ('move', 'D/Photos/In', 'k'), ('move', 'out', 'd/Photos/Left'), ('move', 'D/photos/', 'D/Photos/'), ('modify', 'D/photos/s/A'), ('create', 'd/PHOTOS/n'),
		# the folder itself, a file of its name, and names that begin like it
		('delete', 'D/Photos/'), ('delete', 'D/Photos'), ('create', 'D/photos2/x'), ('create', 'D/photo/x'), ('move', 'away', 'D/photos2/y')]
	below = changes_of(tmp_path, rows, 'D/photos', older='/M/D/Photos')
	assert below.files == [('delete', 'Gone'), ('move', 'In'), ('moved_away', 'Left'), ('modify', 's/A'), ('create', 'n')]
	assert below.counts == {'create': 1, 'modify': 1, 'attrib': 0, 'move': 1, 'delete': 2}
	assert (below.row.event, below.moved_from) == ('move', '/M/D/Photos')
	# a vault that tells them apart holds two folders there
	assert changes_of(tmp_path, rows, 'D/photos').files == [('modify', 's/A')]
	# İ is two characters in lower case, and the letters of the job's own path are the monitored folder's, which can tell /M from /m
	assert changes_of(tmp_path, [('create', '\u0130/New')], 'i\u0307', older='/M/i\u0307').files == [('create', 'New')]
	other = changes_of(tmp_path, [('modify', '/m/D/photos/a')], 'D/photos', older='/M/D/photos')
	assert (other.files, other.counts['elsewhere']) == (None, 1)


def test_the_rows_of_a_folder_renamed_in_how_an_accent_is_written_are_told(job, monkeypatch, asked):
	# FAILS: the rows were matched by the name that this version holds alone, in lower case, and those of before the rename stand under the other way of writing it
	vault = Vault(job, monkeypatch, 'casefold', {'caf\u00e9/gone': 'g', 'caf\u00e9/left': 'l', 'caf\u00e9/z': 'z', 'k': 'k'}, one_name=by_case_and_accents)
	vault.remove('caf\u00e9/gone')
	vault.move('caf\u00e9/left', 'out')
	vault.move('caf\u00e9', 'cafe\u0301')
	vault.backup(('delete', 'caf\u00e9/gone'), ('move', 'out', 'caf\u00e9/left'), ('move', 'cafe\u0301/', 'caf\u00e9/'))
	write_rule(job)
	for typed in ('caf\u00e9', 'cafe\u0301'):
		out, _ = asked(typed, '--files')
		assert list(told(out)) == [1, 0] and 'delete gone' in told(out)[1][1]
		assert {'delete left', 'moved_away left'} & set(told(out)[1][1])


def test_the_rows_that_name_a_folder_by_a_third_spelling_are_told(job, monkeypatch, asked, mode):
	# pins the match in lower case: the row of the move out names D/photos, as no version did
	vault = Vault(job, monkeypatch, mode, {'D/Photos/left': 'l', 'D/Photos/z': 'z', 'k': 'k'})
	vault.move('D/Photos', 'D/photos')
	vault.move('D/photos/left', 'out')
	vault.move('D', 'd')
	vault.backup(('move', 'D/photos/', 'D/Photos/'), ('move', 'out', 'D/photos/left'), ('move', 'd/', 'D/'))
	write_rule(job)
	for typed in ('D/Photos', 'd/photos'):
		out, _ = asked(typed, '--files')
		assert {'delete left', 'moved_away left'} & set(told(out)[1][1])


@pytest.mark.parametrize('share', SHARES)
def test_of_two_folders_that_a_server_tells_apart_neither_has_the_others_rows(job, monkeypatch, asked, share):
	# pins the rows' match: in lower case, as a server lowers letters one to one, and not by casefold(), by which Stra\u00dfe and Strasse are one name
	vault = Vault(job, monkeypatch, share, {'D/Stra\u00dfe/a': 'a', 'D/Strasse/b': 'b', 'k': 'k'}, one_name=by_lower_case)
	vault.write({'D/Stra\u00dfe/a': 'aa', 'D/Strasse/b': 'bb'})
	vault.backup(('modify', 'D/Stra\u00dfe/a'), ('modify', 'D/Strasse/b'))
	write_rule(job)
	for typed, below in (('d/stra\u00dfe', 'a'), ('d/strasse', 'b')):
		assert told(asked(typed, '--files')[0])[1][1] == [f'modify {below}']


@pytest.mark.parametrize('mode, folder, renamed', [('share', 'Photos', 'photos'), ('serverino', 'Photos', 'photos'), ('casefold', 'Photos', 'photos'), ('casefold', 'caf\u00e9', 'cafe\u0301'), ('casefold', 'stra\u00dfe', 'STRASSE')],
	ids=['share', 'serverino', 'casefold', 'accent', 'sharp_s'])
def test_a_file_deleted_in_the_batch_that_renamed_its_folder_reads_as_deleted(job, monkeypatch, asked, mode, folder, renamed):
	# FAILS: "moved to" the very path written another way, where the folder's move took it before it went
	vault = Vault(job, monkeypatch, mode, {f'{folder}/x': 'x', f'{folder}/z': 'z', 'k': 'k'}, one_name=by_case_and_accents)
	vault.move(folder, renamed)
	vault.remove(f'{renamed}/x')
	vault.backup(('move', f'{renamed}/', f'{folder}/'), ('delete', f'{renamed}/x'))
	write_rule(job)
	for typed in (f'{folder}/x', f'{renamed}/x'):
		assert told(asked(typed)[0])[1][0] == 'deleted'


@pytest.mark.parametrize('share', SHARES)
def test_a_move_to_a_name_that_the_server_tells_apart_stays_a_move(job, monkeypatch, asked, share):
	# pins that the version is asked for the new name: by letters() alone Stra\u00dfe and Strasse are one name, and a server that lowers letters one to one holds them apart
	vault = Vault(job, monkeypatch, share, {'Stra\u00dfe/x': 'x', 'k': 'k'}, one_name=by_lower_case)
	vault.move('Stra\u00dfe', 'Strasse')
	vault.backup(('move', 'Strasse/', 'Stra\u00dfe/'))
	write_rule(job)
	assert told(asked('Stra\u00dfe/x')[0])[1][0] == f'moved to {job.monitor}/Strasse/x'


def test_a_file_deleted_in_the_batch_that_moved_its_folder_elsewhere_stays_moved(job, monkeypatch, asked, mode):
	# pins that a delete is read only of the path written another way: here the new name is another one, and the line is the one that an ordinary vault gives
	vault = Vault(job, monkeypatch, mode, {'Photos/x': 'x', 'Photos/z': 'z', 'k': 'k'})
	vault.move('Photos', 'other')
	vault.remove('other/x')
	vault.backup(('move', 'other/', 'Photos/'), ('delete', 'other/x'))
	write_rule(job)
	assert told(asked('Photos/x')[0])[1][0] == f'moved to {job.monitor}/other/x'


def test_a_vault_that_tells_the_cases_apart_says_moved_to_of_such_a_delete(job, asked):
	# pins that a delete is read so only where the vault takes the two for one: here photos is another path than Photos, and the line is the one of 0.56.4
	os.makedirs(os.path.join(job.monitor, 'Photos'))
	for rel in ('Photos/x', 'Photos/z'):
		with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
			f.write(rel)
	assert run_do_backup(job, OrderedDict(), {'keep_n_versions': 0}, matched_since=time.time_ns()) is True
	os.rename(os.path.join(job.monitor, 'Photos'), os.path.join(job.monitor, 'photos'))
	os.remove(os.path.join(job.monitor, 'photos', 'x'))
	assert attempt_events(job, [(True, 'move', 'photos', 'Photos'), (False, 'delete', 'photos/x', None)], keep_n_versions=0) is True
	write_rule(job)
	assert told(asked('Photos/x')[0])[1][0] == f'moved to {job.monitor}/photos/x'


def test_two_folders_of_a_vault_that_tells_the_cases_apart_have_their_own_rows_and_files(job, asked, restored):
	# pins what the reading of a vault that folds must not reach: Photos and photos are two folders there
	def backed_up(files: dict) -> None:
		for rel, text in files.items():
			os.makedirs(os.path.dirname(os.path.join(job.monitor, rel)), exist_ok=True)
			with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
				f.write(text)
		assert run_do_backup(job, OrderedDict(), {'keep_n_versions': 0}, matched_since=time.time_ns()) is True
	backed_up({'Photos/a': 'A', 'photos/a': 'a'})
	backed_up({'photos/a': 'aa', 'photos/b': 'b'})
	backed_up({'Photos/a': 'AAA'})
	write_rule(job)
	for typed, rows, files in (('Photos', {2: ['modify a'], 0: []}, {'a': 'A'}), ('photos', {1: ['create b', 'modify a'], 0: []}, {'a': 'a'})):
		out, err = asked(typed, '--files')
		assert ({number: sorted(changed) for number, (_, changed) in told(out).items()}, err) == (rows, '')
		assert restored(typed, '--version', '0') == ({f'{typed}/{rel}': text for rel, text in files.items()}, '')


def test_a_change_of_attributes_alone_is_told_whatever_the_case_typed(job, monkeypatch, asked, mode):
	# FAILS: the version was left out. Under Only Sync Attributes both versions lead to one file, and its change list alone says that anything changed
	vault = Vault(job, monkeypatch, mode, {'d/readme': 'r', 'k': 'k'}, only_sync_attributes=True)
	os.chmod(os.path.join(job.monitor, 'd', 'readme'), 0o600)
	vault.backup(('attrib', 'd/readme'))
	write_rule(job)
	for rel, line in (('d/readme', 'attributes changed  1 B'), ('d', '0 created, 0 modified, 0 deleted, 1 attributes changed')):
		out, err = asked(rel)
		assert (told(out)[1][0], err) == (line, '')
		assert asked(rel.upper()) == (out, whose(1, rel, rel.upper()))


@pytest.mark.parametrize('goes', ['deleted', 'moved'])
def test_a_version_that_holds_neither_name_stands_between_two_that_do(job, monkeypatch, tmp_path, capsys, asked, restored, mode, goes):
	# FAILS: only the versions of the spelling typed. Gone in V1 as Photos, k alone in V2, made anew in V3 as photos
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'k': 'k'})
	if goes == 'moved':
		vault.move('Photos', 'album')
		vault.backup(('move', 'album/', 'Photos/'))
	else:
		vault.remove('Photos/')
		vault.backup(('delete', 'Photos/a'), ('delete', 'Photos/'))
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	vault.write({'photos/a': 'new'})
	vault.backup(('create', 'photos/'), ('create', 'photos/a'))
	write_rule(job)
	for name, below in (('photos', ''), ('photos', '/a')):
		typed = name.upper() + below
		out, err = asked(name + below)
		shown = {number: line.partition(';')[0].partition('  ')[0] for number, (line, _) in told(out).items()}
		# of the version that lacks it the list is read by the name that the one below holds
		gone = f'moved to {job.monitor}/album{below}' if goes == 'moved' else 'deleted'
		assert (shown, err) == ({3: 'created', 1: gone, 0: 'oldest kept copy'}, whose(0, 'Photos' + below, name + below))
		assert asked(typed) == (out, whose(3, name + below, typed))
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, typed), destination(tmp_path, 'none' + below[1:]), '--version', '2')
		assert (code, err) == (rv.EXIT_USAGE, 'V2 does not hold that path; the kept versions holding it are V0, V3\n')
	assert restored('PHOTOS', '--version', '0') == ({'PHOTOS/a': 'a'}, whose(0, 'Photos', 'PHOTOS'))


def test_the_time_asked_for_picks_the_newest_version_that_holds_the_path_under_any_name(job, monkeypatch, restored, mode):
	# pins --at, which walks each version by the name typed
	renamed(job, monkeypatch, mode)
	# a day between two versions
	real = rv.list_versions
	monkeypatch.setattr(rv, 'list_versions', lambda job_vault: [kept._replace(timestamp=86400.0 * (kept.number + 1)) for kept in real(job_vault)])
	for number, typed, held, text in ((1, 'photos', 'Photos', '11'), (3, 'Photos', 'photos', '1111'), (3, 'PHOTOS', 'photos', '1111')):
		assert restored(f'{typed}/a', '--at', f'1970-01-0{number + 2}_12-00-00_+0000') == ({'a': text}, whose(number, f'{held}/a', f'{typed}/a'))


def test_a_history_through_a_change_of_the_jobs_path_goes_by_both(job, monkeypatch, tmp_path, capsys, asked, mode):
	# FAILS: the versions made by the old path were read by the spelling typed too, and left out. The name in brackets is the one that the version lists, below the path of then
	vault = Vault(job, monkeypatch, mode, {'Sub/a': '1', 'data/Sub/a': 'n'})
	vault.write({'Sub/a': '22'})
	vault.backup(('modify', 'Sub/a'))
	new = job._replace(monitor=os.path.join(job.monitor, 'data'))
	assert run_do_backup(new, OrderedDict(), {'keep_n_versions': 0}, matched_since=time.time_ns()) is True
	vault.write({'data/Sub/a': 'nnn'})
	assert attempt_events(new, [(False, 'modify', 'Sub/a', None)], keep_n_versions=0) is True
	write_rule(new)
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/Sub/a')
	assert (code, err) == (0, '')
	lines = told(out)
	assert list(lines) == [3, 2, 1, 0]
	assert [lines[number][0] for number in (3, 1, 0)] == ['modified  3 B', f'modified  2 B  (as {job.monitor}/Sub/a)', f'oldest kept copy  1 B  (as {job.monitor}/Sub/a)']
	assert history(tmp_path, capsys, f'{new.monitor}/sub/A') == (0, out, whose(3, 'Sub/a', 'sub/A'))


def test_a_restore_whose_job_went_by_another_path_says_both(job, monkeypatch, tmp_path, capsys, mode):
	# neither line stands for the other: whose folder it was, and whose name the version holds. And the command for the path typed is there where the version leads on to a later one for it
	vault = Vault(job, monkeypatch, mode, {'Sub/a': 'of the old', 'data/Sub/a': 'of the new', 'data/k': 'k'})
	vault.write({'data/k': 'k2'})
	vault.backup(('modify', 'data/k'))
	new = job._replace(monitor=os.path.join(job.monitor, 'data'))
	assert run_do_backup(new, OrderedDict(), {'keep_n_versions': 0}, matched_since=time.time_ns()) is True
	write_rule(new)
	for number in (0, 1):
		code, _, err = restore(tmp_path, capsys, f'{new.monitor}/sub/a', destination(tmp_path, f'out{number}'), '--version', str(number))
		assert (code, err.splitlines(True)) == (0, [f'V{number} was made while the job went by {job.monitor}: restoring its {job.monitor}/sub/a; its {new.monitor}/sub/a is --job {job.job_name} data/sub/a\n',
			whose(number, 'Sub/a', 'sub/a')])
		assert (tmp_path / f'out{number}' / 'a').read_text() == 'of the old'


def renamed_and_left_out(job, monkeypatch, mode) -> Vault:
	'''Four versions: V0 as it began, V1 with k changed alone, so V0 leads to V1 for the rest, V2 with readme renamed README, Photos renamed photos and Makefile made, and V3, beside whose Makefile makefile is left out.'''
	vault = Vault(job, monkeypatch, mode, {'readme': 'r', 'Photos/a': 'a', 'Photos/s/b': 'b', 'k': 'k'})
	vault.write({'k': 'k1'})
	vault.backup(('modify', 'k'))
	vault.write({'Makefile': 'M', 'k': 'k2'})
	vault.move('readme', 'README')
	vault.move('Photos', 'photos')
	vault.backup(('move', 'README', 'readme'), ('move', 'photos/', 'Photos/'), ('create', 'Makefile'), ('modify', 'k'))
	vault.write({'makefile': 'mm', 'k': 'k3'})
	vault.backup(('create', 'makefile'), ('modify', 'k'), out={'makefile': 'Makefile'}, told=['makefile'])
	write_rule(job)
	return vault


@pytest.mark.parametrize('typed, number, held', [('README', 0, 'readme'), ('README', 1, 'readme'), ('README', 2, None), ('readme', 0, None), ('readme', 2, 'README'), ('photos', 0, 'Photos'), ('photos', 1, 'Photos'),
	('Photos', 0, None), ('Photos', 2, 'photos'), ('photos/s', 0, 'Photos/s'), ('photos/S/b', 0, 'Photos/s/b'), ('Photos/s/b', 2, 'photos/s/b'), ('makefile', 2, 'Makefile'), ('makefile', 3, 'Makefile'), ('Makefile', 3, None)])
def test_a_restore_of_a_name_that_the_version_holds_otherwise_gives_the_entry_itself_and_says_so(job, monkeypatch, restored, mode, typed, number, held):
	# FAILS on 0.56.4: a link into the vault, broken where it was put, exit 0 and no line, wherever the version leads to a later one for the entry; else the other name's entry with no line
	vault = renamed_and_left_out(job, monkeypatch, mode)
	found, err = restored(typed, '--version', str(number))
	assert notes(err) == ([whose(number, held, typed)] if held else [])
	files = {'readme': 'r', 'photos/a': 'a', 'photos/s/b': 'b', 'makefile': 'M'}
	name = os.path.basename(typed)
	assert found == {name + rel[len(typed):]: text for rel, text in files.items() if (rel + '/').startswith(typed.lower() + '/')}
	assert vault.folding.reached


def test_a_history_of_a_name_that_a_version_holds_otherwise_says_so_once(job, monkeypatch, asked, mode):
	# FAILS on 0.56.4: V0's row was a link of its own size, and nothing told whose entry it was. The newest version that lists the path under another name is the one named
	renamed_and_left_out(job, monkeypatch, mode)
	for typed, said in (('README', whose(1, 'readme', 'README')), ('readme', whose(3, 'README', 'readme')), ('makefile', whose(3, 'Makefile', 'makefile')), ('photos/s', whose(1, 'Photos/s', 'photos/s')),
			('Makefile', ''), ('k', ''), ('', ''), ('nothing', '')):
		assert asked(typed)[1] == said, typed
	assert re.search(r'^V0 .* oldest kept copy  1 B$', asked('README')[0], re.M)


def test_accept_says_nothing_of_the_name_as_it_copies_nothing(job, monkeypatch, tmp_path, capsys):
	renamed_and_left_out(job, monkeypatch, 'casefold')
	mine = destination(tmp_path)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'photos'), mine, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and whose(0, 'Photos', 'photos') in err
	code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'photos'), mine, '--version', '0', '--accept')
	assert (code, err) == (0, '')


def test_a_restore_in_place_goes_to_the_name_typed(job, monkeypatch, tmp_path, capsys, mode):
	# FAILS on 0.56.4: V3 leads on to a later one for Photos, and that link was put, broken, in the place of the folder typed, moved aside. The name typed is where it goes, the version's is what is read
	vault = changed(job, monkeypatch, mode)
	vault.move('Photos', 'photos')
	vault.backup(('move', 'photos/', 'Photos/'))
	filled, refuse = [], rv.refuse_hidden_restore
	# whether the version puts something in the folder at the target is asked for a mount below it
	monkeypatch.setattr(rv, 'refuse_hidden_restore', lambda *args, fills=None, **kwargs: filled.append(fills and fills('')) or refuse(*args, fills=fills, **kwargs))
	for typed, number, held, files in (('photos', 3, 'Photos', {'a': '333', 's/B': 'b'}), ('photos/s', 1, 'Photos/s', {'B': 'b'}), ('photos/a', 3, 'Photos/a', '333'), ('photos', 5, 'photos', {'a': '333', 's/B': 'b'})):
		place, folder = os.path.join(job.monitor, typed), isinstance(files, dict)
		vault.write({f'{typed}/later' if folder else typed: 'later'})
		code, _, err = restore(tmp_path, capsys, place, '--in-place', '--version', str(number))
		assert (code, notes(err), filled.pop()) == (0, [] if held == typed else [whose(number, held, typed)], folder), err
		assert ({rel: text for rel, text in tree(place).items() if text is not None} if folder else vault.entry(place)[1]) == files
	assert os.lstat(place).st_mtime_ns == os.lstat(os.path.join(job.job_vault, vault.versions()[5], 'photos')).st_mtime_ns


# ---- a client of a share that goes on saying that nothing is at a name (tests/folding.py)


@pytest.mark.parametrize('share', SHARES)
@pytest.mark.parametrize('rel', ['Photos', 'photos', 'PHOTOS', 'photos/a', 'PHOTOS/a', 'photos/s/b', 'PHOTOS/s/b', 'readme', 'README', 'ReadMe'])
def test_the_commands_ask_the_listing_where_a_client_says_that_nothing_is_there(job, monkeypatch, asked, restored, rel, share):
	# FAILS: `deleted`, too few versions or `V2 does not hold that path`, for as long as the client holds the folders' listings. Here it says so at each spelling that a version does not list
	vault = renamed(job, monkeypatch, share)
	if vault.folding.answers is None:
		pytest.skip('a real share answers as it does')
	def all_of_it():
		answers = [asked(rel, '--files')]
		for number in range(6):
			files, err = restored(rel, '--version', str(number))
			answers.append((files, notes(err)))
		return answers
	before, denied = all_of_it(), []
	def unseen(path):
		if re.search(r'/V\d+--[^/]*/', path) and path != vault.folding.spelled(path):
			denied.append(path)
			return True
		return False
	monkeypatch.setattr(vault.folding, 'unseen', unseen)
	assert all_of_it() == before and denied


@pytest.mark.parametrize('share', SHARES)
def test_right_after_a_rename_in_case_either_name_is_found(job, monkeypatch, asked, restored, share):
	# FAILS: `deleted` for the old name, and `V1 does not hold that path`, as a real share answered in half the runs, for longer than a minute: its client knew of nothing by the old name, held the listing
	# of the folder, and asked the server no more
	vault = Vault(job, monkeypatch, share, {'d/readme': 'r', 'k': 'k'})
	vault.move('d/readme', 'd/README')
	vault.backup(('move', 'd/README', 'd/readme'))
	write_rule(job)
	folder = os.path.join(job.job_vault, vault.versions()[-1], 'd')
	if vault.folding.answers is not None:
		vault.folding.gone.add(os.path.join(folder, 'readme'))
	assert os.listdir(folder) == ['README'] and (vault.folding.answers is None or not os.path.lexists(os.path.join(folder, 'readme')))
	out, err = asked('d/README')
	assert (list(told(out)), err) == ([1, 0], whose(0, 'd/readme', 'd/README'))
	assert asked('d/readme') == (out, whose(1, 'd/README', 'd/readme'))
	assert restored('d/readme', '--version', '1') == ({'readme': 'r'}, whose(1, 'd/README', 'd/readme'))


# ---- what is no other name's


def test_a_link_of_ones_own_that_says_what_the_vaults_link_of_another_name_says_stays_a_link(tmp_path, monkeypatch):
	# pins that a link is another name's only where no folder lists it under its own: on a vault that tells the cases apart both are there
	vault, text = os.path.realpath(tmp_path), forward_text('d/readme', version_name(1))
	def read(*rels, **options):
		return [(walked.kind, walked.detail) for walked in (rv.walk_version(vault, 0, rel, **options) for rel in rels)]
	write_version(vault, 0, {'d/readme': FORWARD, 'd/README': Link(text)})
	write_version(vault, 1, {'d/readme': 'r', 'd/README': Link(text)})
	assert read('d/README', 'd/readme') == [('symlink', text), ('file', '')]
	# and on one that takes them for one, a link whose text is that of an entry of other letters
	other = forward_text('other', version_name(1))
	write_version(vault, 0, {'other': FORWARD, 'mine': Link(other), 'Two': Link(forward_text('two', version_name(1)))})
	write_version(vault, 1, {'other': 'o', 'mine': Link(other), 'Two': 'not this one'})
	Folding(monkeypatch, vault, 'casefold')
	assert read('MINE', 'OTHER', 'Two', listed={}) == [('symlink', other), ('file', ''), ('symlink', forward_text('two', version_name(1)))]


@pytest.mark.parametrize('share', SHARES)
def test_of_two_names_that_a_server_tells_apart_each_is_read_by_its_own_letters(job, monkeypatch, asked, restored, share):
	# FAILS: by casefold() alone Strasse and Straße are one name, and a third spelling was given to whichever the folder listed last. The vault of a server that lowers letters one to one holds both
	vault = Vault(job, monkeypatch, share, {'k': 'k'}, one_name=by_lower_case)
	for name in ('Strasse', 'Stra\u00dfe', 'STRASSE2', 'Stra\u00dfe2'):
		with open(os.path.join(job.job_vault, vault.versions()[0], name), 'w', encoding='utf-8') as f:
			f.write(name)
	write_rule(job)
	for typed, held in (('strasse', 'Strasse'), ('stra\u00dfe', 'Stra\u00dfe'), ('strasse2', 'STRASSE2'), ('STRA\u00dfE2', 'Stra\u00dfe2'), ('Strasse', 'Strasse'), ('Stra\u00dfe', 'Stra\u00dfe')):
		assert asked(typed)[1] == ('' if typed == held else whose(0, held, typed))
		assert restored(typed, '--version', '0')[0] == {typed: held}


@pytest.mark.parametrize('held, typed', [('caf\u00e9', 'cafe\u0301'), ('caf\u00e9', 'CAFE\u0301'), ('stra\u00dfe', 'STRASSE')])
def test_a_name_that_unicode_takes_for_the_same_is_followed_too(job, monkeypatch, asked, restored, held, typed):
	# FAILS on 0.56.4: a broken link was restored, exit 0. ext4 and f2fs with casefold take an accent as one character and as two for one name, and \u00df and ss
	vault = Vault(job, monkeypatch, 'casefold', {f'{held}/a': '1', '\u2764\ufe0f': 'g', 'k': 'k'}, one_name=by_case_and_accents)
	vault.write({f'{held}/a': '22'})
	vault.backup(('modify', f'{held}/a'))
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	write_rule(job)
	out, err = asked(f'{held}/a')
	assert list(told(out)) == [1, 0] and err == ''
	assert asked(f'{typed}/a') == (out, whose(2, f'{held}/a', f'{typed}/a'))
	assert restored(f'{typed}/a', '--version', '1') == ({'a': '22'}, whose(1, f'{held}/a', f'{typed}/a'))
	# and a heart, typed without the character that asks for its picture, which no letters of ours tell: the entry found tells the name
	assert restored('\u2764', '--version', '2') == ({'\u2764': 'g'}, whose(2, '\u2764\ufe0f', '\u2764'))


def test_a_name_that_no_letters_tell_is_told_by_the_entry_found(job, monkeypatch, asked, restored):
	# FAILS: ext4 and f2fs with casefold take no note of U+FE0F, which asks for a character's picture. Typed without it the entry was found and everything else went by the letters typed: a version
	# that leads on to a later one gave a broken link, exit 0, and a history told of a version created and one deleted that both held the path
	vault = Vault(job, monkeypatch, 'casefold', {'\u2764\ufe0f/a': '1', '\u2764\ufe0f.txt': 't', 'k': 'k'}, one_name=by_case_and_accents)
	vault.write({'\u2764\ufe0f/a': '22'})
	vault.backup(('modify', '\u2764\ufe0f/a'))
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	write_rule(job)
	out, err = asked('\u2764\ufe0f/a')
	assert list(told(out)) == [1, 0] and err == ''
	assert asked('\u2764/A') == (out, whose(2, '\u2764\ufe0f/a', '\u2764/A'))
	assert restored('\u2764/A', '--version', '1') == ({'A': '22'}, whose(1, '\u2764\ufe0f/a', '\u2764/A'))
	assert restored('\u2764', '--version', '1') == ({'\u2764/a': '22'}, whose(1, '\u2764\ufe0f', '\u2764'))
	assert restored('\u2764.txt', '--version', '0') == ({'\u2764.txt': 't'}, whose(0, '\u2764\ufe0f.txt', '\u2764.txt'))


def test_of_two_hard_links_in_a_folder_of_a_version_each_is_told_by_its_own_name(job, monkeypatch, restored, mode):
	# pins that among names of one inode number the letters tell which was found, as whoever links equal files in a vault leaves them: by the number alone one of the two was told for both
	vault = Vault(job, monkeypatch, mode, {'a.txt': 'x', 'b.txt': 'x', 'k': 'k'})
	version = os.path.join(job.job_vault, vault.versions()[0])
	os.remove(os.path.join(version, 'b.txt'))
	os.link(os.path.join(version, 'a.txt'), os.path.join(version, 'b.txt'))
	write_rule(job)
	for typed, held in (('A.TXT', 'a.txt'), ('B.TXT', 'b.txt')):
		assert restored(typed, '--version', '0') == ({typed: 'x'}, whose(0, held, typed))


def test_each_part_of_a_name_is_as_the_first_link_that_names_it_has_it(job, monkeypatch, restored, mode):
	# FAILS: below the first link the name was taken from the folder where the walk ended. V0 leads on for Photos to V1, whose a.txt leads on to V2, where the file stands as A.TXT, as a
	# vault that 0.56.4 wrote can have it, and V0 was said to hold A.TXT
	vault = Vault(job, monkeypatch, mode, {'Photos/a.txt': 'x', 'Photos/z': 'z', 'k': 'k'})
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	vault.write({'Photos/z': 'zz'})
	vault.backup(('modify', 'Photos/z'))
	first, second, newest = (os.path.join(job.job_vault, version) for version in vault.versions())
	def renamed_by_hand(path: str, name: str) -> None:
		# by way of another name: a rename onto the same one does nothing there
		os.rename(path, path + ' on its way')
		os.rename(path + ' on its way', os.path.join(os.path.dirname(path), name))
	renamed_by_hand(os.path.join(newest, 'Photos', 'a.txt'), 'A.TXT')
	write_rule(job)
	assert restored('photos/A.TXT', '--version', '0') == ({'A.TXT': 'x'}, whose(0, 'Photos/a.txt', 'photos/A.TXT'))
	# and a later link that names the folder otherwise has no say over what the first one names: V1 and V2 list photos, V1's link says so
	for version in (second, newest):
		renamed_by_hand(os.path.join(version, 'Photos'), 'photos')
	os.remove(os.path.join(second, 'photos', 'a.txt'))
	os.symlink(forward_text('photos/a.txt', os.path.basename(newest)), os.path.join(second, 'photos', 'a.txt'))
	assert restored('photos/A.TXT', '--version', '0') == ({'A.TXT': 'x'}, whose(0, 'Photos/a.txt', 'photos/A.TXT'))


# ---- a vault that 0.56.4 wrote


def test_a_vault_of_0_56_4_whose_links_change_their_letters_on_the_way_reads_right(job, monkeypatch, asked, restored, mode, release_0564):
	# pins the look at what a folder lists at each version on the way, for what is below a folder restored too: V0 leads on for d/Sub, V1 lists what that finds as d/sub, a link again, and read by the
	# letters of the first that one is a link of the monitored folder, restored broken, exit 0. What d/Sub held went from V0 with that release
	vault = Vault(job, monkeypatch, mode, {'d/Sub': 'a file', 'd/z': 'z', 'k': 'k'})
	vault.two = True
	with monkeypatch.context() as patched:
		patched.setattr(release_0564, 'rename_exchange', rv.rename_exchange)
		patched.setattr(release_0564, 'LIBC_STATX', None)
		for module in (crash_batches, crash_child):
			patched.setattr(module, 'rv', release_0564)
		vault.write({'d/sub/f': 'f'})
		assert vault.attempt(('create', 'd/sub/'), ('create', 'd/sub/f'))
		vault.write({'d/z': 'z2'})
		assert vault.attempt(('modify', 'd/z'))
	write_rule(job)
	first, second, third = vault.versions()
	assert [(name, os.readlink(os.path.join(job.job_vault, version, 'd', name))) for version in (first, second) for name in os.listdir(os.path.join(job.job_vault, version, 'd')) if name != 'z'] == [
		('Sub', forward_text('d/Sub', second)), ('sub', forward_text('d/sub', third))]
	vault.first.clear()
	vault.look()
	assert restored('d', '--version', '0') == ({'d/Sub/f': 'f', 'd/z': 'z'}, '')
	# the name that a version lists is what its own link says, whatever the later ones list
	for typed, number, held in (('d/Sub', 0, 'd/Sub'), ('d/sub', 0, 'd/Sub'), ('d/SUB/F', 0, 'd/Sub/f'), ('d/Sub', 1, 'd/sub'), ('d/sub', 1, 'd/sub'), ('d/Sub', 2, 'd/sub')):
		found, err = restored(typed, '--version', str(number))
		assert (list(found.values()), notes(err)) == (['f'], [] if held == typed else [whose(number, held, typed)])
	out, err = asked('d/sub')
	assert (list(told(out)), err) == ([1, 0], whose(0, 'd/Sub', 'd/sub'))
	assert asked('d/Sub') == (out, whose(2, 'd/sub', 'd/Sub'))


# ---- what it costs


@pytest.fixture
def listings(job, monkeypatch):
	'''Counting from the call on: how often each folder of a version is listed, by its path below the job's vault, and under None how many lstats ask whether the vault takes two names for one.'''
	def count():
		found, listdir, scandir, lstat = Counter(), os.listdir, os.scandir, os.lstat
		def counted(call):
			def listed(path='.'):
				rel = os.path.relpath(os.fspath(path), job.job_vault)
				if rv.is_version_folder_name(rel.partition('/')[0]):
					found[rel] += 1
				return call(path)
			return listed
		def looked(path, *args, **kwargs):
			if os.path.basename(os.fspath(path)) in (rv.MANIFEST_FILE_NAME.upper(), rv.STAGING_NAME.upper()):
				found[None] += 1
			return lstat(path, *args, **kwargs)
		monkeypatch.setattr(os, 'listdir', counted(listdir))
		monkeypatch.setattr(os, 'scandir', counted(scandir))
		monkeypatch.setattr(os, 'lstat', looked)
		return found
	return count


@pytest.mark.parametrize('share', SHARES)
@pytest.mark.parametrize('typed, held', [('d/steady', 'd/steady'), ('D/Steady', 'd/steady'), ('k', 'k'), ('K', 'k'), ('', '')])
def test_a_history_lists_each_folder_it_lands_in_once_whatever_the_versions_and_the_case_typed(job, monkeypatch, asked, listings, typed, held, share):
	# FAILS: every folder on the way was listed again for every version. All versions lead on to the newest for a file that never changed, so its folders are listed there alone, whatever was typed. Of a file
	# that each version changed each holds one, so each top folder is listed; for the whole job none is.
	# And the listings of one version are let go as the walk lands in another, or a history held every version's to its end
	vault = Vault(job, monkeypatch, share, {'k': '0', 'd/steady': 's', **{f'd/f{number}': 'x' for number in range(20)}})
	for number in range(1, 9):
		vault.write({'k': str(number)})
		vault.backup(('modify', 'k'))
	write_rule(job)
	kept, name_held = [], rv.name_held
	def spy(job_vault, walked, rel, reading):
		name = name_held(job_vault, walked, rel, reading)
		# the folders listed that are still kept, by their paths: what else is kept there is names asked for
		kept.append(sum(isinstance(key, str) for key in reading.listed))
		return name
	monkeypatch.setattr(rv, 'name_held', spy)
	names, found = vault.versions(), listings()
	out, err = asked(typed)
	assert (list(told(out)), err) == ([0] if held == 'd/steady' else list(range(8, -1, -1)), '' if typed == held else whose(8, held, typed))
	expected = {'d/steady': {names[-1]: 1, f'{names[-1]}/d': 1}, 'k': dict.fromkeys(names, 1), '': {}}[held]
	assert found == {None: 1, **expected}
	# one folder on the way to k, two on the way to d/steady, after nine versions as after one
	assert max(kept, default=0) == (0 if not held else held.count('/') + 1)


@pytest.mark.parametrize('share', SHARES)
def test_a_history_of_a_path_that_most_versions_lack_keeps_the_listings_of_one(job, monkeypatch, asked, listings, share):
	# pins the cost: that a version lacks a path is told by the listing of the folder that would hold it, once in each version that has that folder of its own, and one version's are kept at a time
	vault = Vault(job, monkeypatch, share, {**{f'd/f{number}': 'x' for number in range(20)}, 'k': 'k'})
	for number in range(6):
		vault.write({'d/f0': str(number)})
		vault.backup(('modify', 'd/f0'))
	vault.write({'d/new': 'n'})
	vault.backup(('create', 'd/new'))
	write_rule(job)
	kept, as_listed = [], rv.as_listed
	monkeypatch.setattr(rv, 'as_listed', lambda version_path, rel, listed: [as_listed(version_path, rel, listed), kept.append(sorted(listed))][0])
	names, found = vault.versions(), listings()
	out, err = asked('d/new')
	assert (list(told(out)), err) == ([7], '')
	assert found == {None: 1, **{path: 1 for name in names for path in (name, f'{name}/d')}}
	assert all(len(folders) == 2 for folders in kept)


@pytest.mark.parametrize('mode, folder, other, looked_for', [('share', 'Photos', 'photos', []), ('serverino', 'Photos', 'photos', []), ('casefold', 'caf\u00e9', 'cafe\u0301', ['cafe\u0301'])], ids=['in_case', 'in_case_serverino', 'in_an_accent'])
def test_a_restore_under_another_spelling_lists_no_more_for_each_entry(job, monkeypatch, restored, listings, mode, folder, other, looked_for):
	# FAILS: the folder above was listed again for each entry that leads on to a later version: 303 listings for the 300 files here
	held = f'Top/{folder}'
	files = {f'{held}/f{number}': 'x' for number in range(300)}
	vault = Vault(job, monkeypatch, mode, {**files, f'{held}/x': 'x', 'k': 'k'}, one_name=by_case_and_accents)
	vault.write({f'{held}/x': 'xx'})
	vault.backup(('modify', f'{held}/x'))
	write_rule(job)
	asks, name_in = [], rv.name_in
	monkeypatch.setattr(rv, 'name_in', lambda names, name, number: asks.append(name) or name_in(names, name, number))
	found = listings()
	counts, sought = [], []
	for typed in (held, f'top/{other}'):
		found.clear()
		asks.clear()
		got, err = restored(typed, '--version', '0')
		assert len(got) == 301 and set(got.values()) == {'x'} and notes(err) == ([] if typed == held else [whose(0, held, typed)])
		assert found.pop(None) == 1
		counts.append(sum(found.values()))
		sought.append(list(asks))
	# the two folders above it for the name that the version lists, and the folder by the walk; under another spelling the folder once more, for the names of its entries
	assert counts == [3, 4]
	# and a name above it that the version lists otherwise is told by its lower case, or, where that does not tell it, sought among the folder's names once, not for each of the 301 entries that lead on
	assert sought == [[], looked_for]


@pytest.mark.parametrize('share', SHARES)
def test_the_walks_of_a_command_share_what_was_listed(job, monkeypatch, restored, listings, share):
	# pins the cost: V0 leads on for Top to V1, and under another spelling each walk of the command through there asks what V0 lists
	vault = Vault(job, monkeypatch, share, {'Top/Photos/a': 'a', 'k': 'k'})
	vault.write({'k': 'k2'})
	vault.backup(('modify', 'k'))
	write_rule(job)
	first, second = vault.versions()
	found = listings()
	assert restored('top/photos', '--version', '0') == ({'photos/a': 'a'}, whose(0, 'Top/Photos', 'top/photos'))
	# what each version lists on the way, and the folder itself by the walk. V0's root once before the name is asked and once after, as the listings are let go where it lands, in V1
	assert found == {None: 1, first: 2, second: 1, f'{second}/Top': 1, f'{second}/Top/photos': 1}


def test_a_vault_whose_database_is_gone_is_still_known_to_take_two_names_for_one(job, monkeypatch, restored, mode):
	# FAILS: asked of the database's name alone, so such a vault was read by the letters typed: of a folder that leads on to a later version a broken link was restored, exit 0
	changed(job, monkeypatch, mode)
	for name in os.listdir(job.job_vault):
		if name.startswith(rv.MANIFEST_FILE_NAME):
			os.remove(os.path.join(job.job_vault, name))
	assert restored('photos', '--version', '3') == ({'photos/a': '333', 'photos/s/B': 'b'}, whose(3, 'Photos', 'photos'))


@pytest.mark.parametrize('rel', ['photos', 'PHOTOS/a', 'readme', 'README'])
def test_a_copy_of_the_vault_without_its_dot_files_reads_as_the_vault(job, monkeypatch, asked, restored, mode, rel):
	# FAILS: neither the database nor the staging folder is there to be asked for in upper case, so the copy was read by the letters typed: versions missing from the history, a broken link restored, exit 0,
	# and no line. Each version's change list is there
	vault = renamed(job, monkeypatch, mode)
	def all_of_it():
		return asked(rel, '--files'), [restored(rel, '--version', str(number)) for number in range(6)]
	before = all_of_it()
	for name in os.listdir(job.job_vault):
		if name.startswith('.'):
			subprocess.run(['rm', '-rf', os.path.join(job.job_vault, name)], check=True)
	assert not [name for name in os.listdir(job.job_vault) if name.startswith('.')]
	# (a client of a share still answers for what went a moment ago)
	vault.folding.later()
	assert all_of_it() == before


@pytest.mark.parametrize('share', SHARES)
@pytest.mark.parametrize('command', ['history', 'restore'])
def test_a_look_that_fails_is_no_answer_that_the_vault_tells_the_two_apart(job, monkeypatch, tmp_path, capsys, command, share):
	# FAILS: a share away for that very moment was read as a vault that tells the cases apart: V0 alone in the history, a link into the vault restored, broken where it was put, exit 0
	changed(job, monkeypatch, share)
	lstat, failed = os.lstat, []
	def failing(path, *args, **kwargs):
		if os.path.basename(os.fspath(path)) == rv.MANIFEST_FILE_NAME.upper():
			failed.append(path)
			raise OSError(errno.EHOSTDOWN, os.strerror(errno.EHOSTDOWN), path)
		return lstat(path, *args, **kwargs)
	path = os.path.join(job.monitor, 'photos')
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', failing)
		code, out, err = history(tmp_path, capsys, path) if command == 'history' else restore(tmp_path, capsys, path, destination(tmp_path), '--version', '3')
	assert failed and (code, out) == (rv.EXIT_COMMAND_FAILED, '') and f'The vault {job.job_vault} cannot be read: ' in err and os.strerror(errno.EHOSTDOWN) in err
	assert command == 'history' or os.listdir(tmp_path / 'out') == []


def planted_links(job, monkeypatch) -> None:
	'''Three versions of links of the monitored folder, on the vault's filesystem as it is: d holds 30 that say what a forward link of V2, where they are read, for the name in other letters would, e some of anyone's.'''
	for name in ('d', 'e'):
		os.makedirs(os.path.join(job.monitor, name))
	for number in range(30):
		os.symlink(forward_text(f'd/link{number}', version_name(3)), os.path.join(job.monitor, 'd', f'Link{number}'))
		os.symlink(('elsewhere', '../k', '../../../lib/x')[number % 3], os.path.join(job.monitor, 'e', f'any{number}'))
	# the versions hold each with no ./, as a release before 0.56.7 kept it
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'stored_link_text', lambda text: text)
		for number in range(3):
			with open(os.path.join(job.monitor, 'k'), 'w', encoding='utf-8') as f:
				f.write('k' * number)
			assert run_do_backup(job, OrderedDict(), {'keep_n_versions': 0}, matched_since=time.time_ns()) is True
	write_rule(job)


def test_a_vault_that_tells_the_cases_apart_is_asked_by_one_lstat_a_command_and_no_version_is_listed(job, monkeypatch, asked, restored, listings):
	# FAILS: a link of the monitored folder that says what the vault's own for another name would had the folders above it listed, each time it was met
	planted_links(job, monkeypatch)
	# and a restore walks no version once more for the name that it lists
	monkeypatch.setattr(rv, 'as_listed', lambda *args: pytest.fail('asked'))
	walks, real = [], rv.read_walked
	monkeypatch.setattr(rv, 'read_walked', lambda job_vault, name, *args: walks.append(rv.vault_version_number(name)) or real(job_vault, name, *args))
	found = listings()
	for rel, extra in (('d', ()), ('d/Link1', ()), ('k', ()), ('k', ('--files',))):
		assert asked(rel, *extra)[1] == '' and found == {None: 1}, rel
		found.clear()
	walks.clear()
	got, _ = restored('d/Link1', '--version', '0')
	assert got == {'Link1': ('->', forward_text('d/link1', version_name(3)))} and found == {None: 1}
	# what the path is, asked of the newest version, and whether V0 holds it
	assert walks == [2, 0]
	found.clear()
	got, _ = restored('d', '--version', '0')
	# the folder is listed by the walk alone
	assert len(got) == 30 and all(text[0] == '->' for text in got.values())
	assert found == {None: 1, os.path.join(rv.list_versions(job.job_vault)[-1].name, 'd'): 1}




def test_the_links_of_the_monitored_folder_cost_a_vault_that_folds_one_listing_a_folder(job, monkeypatch, restored, listings):
	# FAILS: one listing a level for each link of that form. Each is restored as the link it is
	planted_links(job, monkeypatch)
	Folding(monkeypatch, os.path.realpath(job.vault), 'casefold')
	found = listings()
	restored('e', '--version', '0')
	# the top folder for the name the version lists, and the folder by the walk: none of these links has the form of the vault's own
	assert found.pop(None) == 1 and list(found.values()) == [1, 1]
	found.clear()
	got, err = restored('d', '--version', '0')
	assert got == {f'd/{name}': ('->', os.readlink(os.path.join(job.monitor, 'd', name))) for name in os.listdir(os.path.join(job.monitor, 'd'))} and notes(err) == []
	# the folder by the walk too
	assert found.pop(None) == 1 and sorted(found.values()) == [1, 2]


# ---- a listing that fails


@pytest.mark.parametrize('share', SHARES)
def test_a_listing_that_fails_leaves_a_command_with_the_name_typed(job, monkeypatch, tmp_path, capsys, share):
	# what is found by the name typed is shown and restored by it, with no line; a history says of each version whose folder it could not list that it could not be read
	renamed_and_left_out(job, monkeypatch, share)
	failed, real = [], os.scandir
	def scandir(path='.'):
		if not rv.is_version_folder_name(os.path.basename(path)):
			return real(path)
		failed.append(path)
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', scandir)
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'makefile'), destination(tmp_path), '--version', '3')
		assert failed and code == 0 and notes(err) == [] and (tmp_path / 'out' / 'makefile').read_text() == 'M'
		code, out, err = history(tmp_path, capsys, os.path.join(job.monitor, 'makefile'))
		# V2 made it, V3 did not change it, and V1 and V0 lack it, which a listing that fails cannot tell: what a client says of a name is no answer by itself. V3 holds it well, above one that cannot be read
		assert (code, {number: line.partition(':')[0] for number, (line, _) in told(out).items()}) == (1, {3: 'held; what the version before it holds cannot be read  1 B'} | {number: 'cannot be read in the vault' for number in (2, 1, 0)}) and 'cannot be read: [Errno 5]' in err
		# but where the entry found is a link of the vault's for another name, no more than that is known: it is told, and no link is restored for it
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'README'), destination(tmp_path, 'link'), '--version', '0')
		assert code == rv.EXIT_COMMAND_FAILED and os.strerror(errno.EIO) in err and os.listdir(tmp_path / 'link') == []
