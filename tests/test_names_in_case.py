'''
A vault whose filesystem takes names that differ in case alone for one (tests/folding.py): what a version held when it was the newest it holds for good, whatever the
monitored folder does with such names. After each backup every version is read twice, as a person reads it who lists its folders, and as the commands do, and held against
what it read as it was committed. Of two such names the newest version keeps one file (docs/limitations.md, "On a vault that does not tell upper case from lower, the newest
version keeps one file for two names that differ in case alone"); of any other it holds what the monitored folder holds.
'''
import errno
import os
import shutil
import stat
import subprocess
import time
from collections import OrderedDict
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_batches import attempt_events
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, run_do_backup
from tests.folding import MODES, by_case, by_case_and_accents, by_lower_case, Folding

pytestmark = pytest.mark.unit


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


class Vault:
	'''The vault of job on such a filesystem, with the monitored folder too where whole says so, and what every version read as it was committed.'''

	def __init__(self, job, monkeypatch, mode: str, tree: dict, one_name=by_case, whole: bool = False, **options):
		self.job, self.first, self.folder_times, self.two = job, {}, True, False
		self.options = {'keep_n_versions': 0, 'only_sync_attributes': False, **options}
		self.folding = Folding(monkeypatch, os.path.realpath(job.root if whole else job.vault), mode, one_name)
		self.write(tree)
		self.backup()

	def write(self, tree: dict) -> None:
		'''Each file of tree in the monitored folder; a rel ending with / is a folder.'''
		for rel, text in tree.items():
			path = os.path.join(self.job.monitor, rel)
			os.makedirs(os.path.dirname(path), exist_ok=True)
			if not rel.endswith('/'):
				file = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
				os.write(file, text.encode())
				os.close(file)

	def move(self, source: str, target: str) -> None:
		os.replace(os.path.join(self.job.monitor, source), os.path.join(self.job.monitor, target))

	def remove(self, rel: str) -> None:
		path = os.path.join(self.job.monitor, rel)
		shutil.rmtree(path) if rel.endswith('/') else os.remove(path)

	def attempt(self, *events) -> bool:
		'''A batch of events, each (event, rel, the rel moved from where it is a move), a folder's rel ending with /; with none, the full comparison of a start.'''
		if not events:
			return run_do_backup(self.job, OrderedDict(), self.options, matched_since=time.time_ns())
		return attempt_events(self.job, [(rel.endswith('/'), event, rel.rstrip('/'), source[0].rstrip('/') if source else None) for event, rel, *source in events], **self.options)

	def backup(self, *events) -> None:
		assert self.attempt(*events) is True
		self.look()

	def versions(self) -> list:
		return sorted(filter(rv.is_version_folder_name, os.listdir(self.job.job_vault)), key=rv.vault_version_number)

	def look(self) -> None:
		'''Every version reads the same both ways, and as it was committed.'''
		for name in self.versions():
			held = self.read(name)
			assert self.listed(name) == held, name
			assert held == self.first.setdefault(name, held), f'{name} is not what it was'
		# two names over one file are two rows, so a change list can be named for more than its version holds, which tests/version_view_ground_truth.py tells
		monitored = self.monitored()
		self.two = self.two or len({self.folding.one_name(rel) for rel in monitored}) < len(monitored)
		if self.two:
			view_truth.WRONG[:] = [line for line in view_truth.WRONG if ': its list should be ' not in line]

	def entry(self, path: str) -> tuple:
		'''What stands at path: its kind, contents, mode and mtime; under Only Sync Attributes a file's mode and mtime, which every version sharing it takes, are left out.'''
		st = os.lstat(path)
		if stat.S_ISDIR(st.st_mode):
			return 'folder', None, st.st_mode, st.st_mtime_ns if self.folder_times else None
		if stat.S_ISLNK(st.st_mode):
			return 'link', os.readlink(path)
		file = os.open(path, os.O_RDONLY)
		text = os.read(file, 1 << 16).decode()
		os.close(file)
		return ('file', text) if self.options['only_sync_attributes'] else ('file', text, st.st_mode, st.st_mtime_ns)

	def read(self, name: str) -> dict:
		'''{rel: entry()} of the version in the folder name, as a person finds it who goes on by what each folder lists.'''
		found, pending = {}, ['']
		while pending:
			folder = pending.pop()
			for part in os.listdir(self.folding.followed(os.path.join(self.job.job_vault, name, folder))):
				rel = os.path.join(folder, part)
				place = self.folding.followed(os.path.join(self.job.job_vault, name, rel))
				found[rel] = ('nothing',) if place is None else self.entry(place)
				if found[rel][0] == 'folder':
					pending.append(rel)
		return found

	def listed(self, name: str) -> dict:
		'''The same as the commands read it, which follow a link of the vault by its exact text alone.'''
		return {rel: ('nothing',) if walked.kind == 'missing' else self.entry(walked.path)
			for rel, walked in rv.iter_version_entries(self.job.job_vault, rv.vault_version_number(name), '') if rel}

	def monitored(self) -> dict:
		'''{rel: entry()} of the monitored folder.'''
		return {os.path.relpath(path, self.job.monitor): self.entry(path)
			for top, folders, files in os.walk(self.job.monitor) for path in (os.path.join(top, name) for name in folders + files)}

	def right(self) -> None:
		'''The newest version holds what the monitored folder holds.'''
		assert self.read(self.versions()[-1]) == self.monitored()

	def newest(self) -> dict:
		'''{rel: text} of the files of the newest version.'''
		return {rel: held[1] for rel, held in self.read(self.versions()[-1]).items() if held[0] == 'file'}


STATES = {}


def state(**options):
	'''The function below gets a Vault made with options.'''
	def add(steps):
		STATES[steps.__name__] = steps, options
		return steps
	return add


@state(tree={'Photos/a': 'a', 'Photos/s/b': 'b', 'readme': 'r', 'notes': 'n'})
def renamed_in_case(vault):
	vault.move('Photos', 'photos')
	vault.backup(('move', 'photos/', 'Photos/'))
	vault.right()
	vault.move('readme', 'README')
	vault.backup(('move', 'README', 'readme'))
	vault.right()
	vault.move('photos/s', 'photos/S')
	vault.move('photos', 'PHOTOS')
	vault.backup(('move', 'photos/S/', 'photos/s/'), ('move', 'PHOTOS/', 'photos/'))
	vault.right()
	vault.remove('notes')
	vault.write({'NOTES': 'new'})
	vault.backup(('delete', 'notes'), ('create', 'NOTES'))
	vault.right()
	# while the daemon is down
	vault.move('PHOTOS', 'Photos')
	vault.move('README', 'readme')
	vault.backup()
	vault.right()


@state(tree={'caf\u00e9/f': 'f', '\u2764\ufe0f': 'g', '\u00c5': 'a'}, one_name=by_case_and_accents)
def renamed_in_how_it_is_written(vault):
	# an accent as one character and as two, and with the case changed too; a heart that asks for its picture, and one that does not
	vault.move('caf\u00e9', 'cafe\u0301')
	vault.backup(('move', 'cafe\u0301/', 'caf\u00e9/'))
	vault.right()
	vault.move('\u2764\ufe0f', '\u2764')
	vault.backup(('move', '\u2764', '\u2764\ufe0f'))
	vault.right()
	vault.move('\u00c5', 'a\u030a')
	vault.backup(('move', 'a\u030a', '\u00c5'))
	vault.right()


@state(tree={'caf\u00e9': 'composed', 'k': 'k'}, one_name=by_case_and_accents)
def two_files_that_differ_in_an_accent(vault):
	vault.write({'cafe\u0301': 'decomposed'})
	vault.backup(('create', 'cafe\u0301'))
	vault.write({'cafe\u0301': 'later'})
	vault.backup(('modify', 'cafe\u0301'))
	vault.remove('cafe\u0301')
	vault.backup(('delete', 'cafe\u0301'))
	vault.backup()
	vault.right()


@state(tree={'Makefile': 'M', 'k': 'k'})
def two_files(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'))
	# the one written last, under the name that was there
	assert vault.newest() == {'Makefile': 'mm', 'k': 'k'}
	vault.write({'makefile': 'mmm'})
	vault.backup(('modify', 'makefile'))
	vault.backup()
	assert vault.newest() == {'Makefile': 'mmm', 'k': 'k'}
	vault.write({'Makefile': 'MMMM'})
	vault.backup(('modify', 'Makefile'))
	assert vault.newest() == {'Makefile': 'MMMM', 'k': 'k'}
	vault.remove('makefile')
	vault.backup(('delete', 'makefile'))
	# the one that is left comes back at the next start
	assert vault.newest() == {'k': 'k'}
	vault.backup()
	vault.right()


@state(tree={'Makefile': 'M', 'k': 'k'})
def two_files_and_the_first_goes(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'))
	vault.remove('Makefile')
	vault.write({'makefile': 'mmm'})
	vault.backup(('delete', 'Makefile'), ('modify', 'makefile'))
	vault.right()
	vault.write({'MAKEFILE': 'm'})
	vault.backup(('create', 'MAKEFILE'))
	vault.move('MAKEFILE', 'makefile')
	vault.backup(('move', 'makefile', 'MAKEFILE'))
	vault.right()
	vault.move('k', 'Makefile')
	vault.backup(('move', 'Makefile', 'k'))
	vault.remove('makefile')
	vault.backup(('delete', 'makefile'))
	vault.write({'k': '2'})
	vault.backup(('create', 'k'))
	vault.backup()
	vault.right()


@state(tree={'Makefile': 'M', 'k': 'k'})
def the_way_out_of_two_files(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'))
	vault.move('Makefile', 'other')
	vault.backup(('move', 'other', 'Makefile'))
	# renamed alone, it takes the other's contents along, and the other is in no version until a start
	assert vault.newest() == {'other': 'mm', 'k': 'k'}
	for name in ('other', 'makefile'):
		os.utime(os.path.join(vault.job.monitor, name))
	vault.backup(('attrib', 'other'), ('attrib', 'makefile'))
	vault.right()


@state(tree={'Makefile': 'M', 'k': 'k'})
def two_names_of_one_file(vault):
	os.link(os.path.join(vault.job.monitor, 'Makefile'), os.path.join(vault.job.monitor, 'makefile'))
	vault.backup(('create', 'makefile'))
	vault.write({'makefile': 'MM'})
	vault.backup(('modify', 'makefile'))
	vault.backup()
	vault.remove('Makefile')
	vault.backup(('delete', 'Makefile'))
	vault.backup()
	vault.right()


@state(tree={'Makefile': 'M', 'Sub/k': 'k', 'k': 'k'})
def attributes_of_the_second(vault):
	def sub_at(seconds):
		os.utime(os.path.join(vault.job.monitor, 'sub'), (seconds, seconds))
	vault.write({'makefile': 'mm', 'sub/z': 'z'})
	os.chmod(os.path.join(vault.job.monitor, 'makefile'), 0o600)
	sub_at(1000)
	vault.backup(('create', 'makefile'), ('attrib', 'makefile'), ('create', 'sub/'))
	os.chmod(os.path.join(vault.job.monitor, 'makefile'), 0o640)
	sub_at(2000)
	vault.backup(('attrib', 'makefile'), ('attrib', 'sub/'))
	vault.write({'sub/z2': 'z'})
	sub_at(3000)
	vault.backup(('create', 'sub/z2'))
	vault.backup()


@state(tree={'abc': '1', 'ABC': '2', 'Abc': '3', 'k': 'k'})
def three_names(vault):
	vault.write({'aBC': '4', 'Abc': '33'})
	vault.backup(('create', 'aBC'), ('modify', 'Abc'))
	vault.remove('ABC')
	vault.write({'abc': '11'})
	vault.backup(('delete', 'ABC'), ('modify', 'abc'))
	vault.backup()
	vault.remove('abc')
	vault.backup(('delete', 'abc'))
	vault.backup()


@state(tree={'Sub/k': 'k', 'k': 'k'})
def an_empty_second_folder(vault):
	vault.write({'sub/': None})
	vault.backup(('create', 'sub/'))
	assert vault.newest() == {'Sub/k': 'k', 'k': 'k'}
	vault.backup()
	assert vault.newest() == {'Sub/k': 'k', 'k': 'k'}


@state(tree={'Sub/k': 'k', 'Sub/in': 'i', 'Sub/d/l': 'l', 'k': 'k'})
def two_folders(vault):
	vault.write({'sub/In': 'I', 'sub/in': 'other', 'sub/k': 'kk', 'sub/d/k': 'dk', 'sub/D/m': 'm'})
	vault.backup(('create', 'sub/'))
	vault.write({'sub/In': 'II', 'k': '2', 'sub/d/k': 'dkk'})
	vault.backup(('modify', 'sub/In'), ('modify', 'k'), ('modify', 'sub/d/k'))
	vault.move('sub/In', 'Sub/new')
	vault.move('Sub/k', 'sub/K')
	vault.move('sub/d', 'sub/e')
	vault.backup(('move', 'Sub/new', 'sub/In'), ('move', 'sub/K', 'Sub/k'), ('move', 'sub/e/', 'sub/d/'))
	vault.move('Sub', 'sub/x')
	vault.backup(('move', 'sub/x/', 'Sub/'))
	vault.backup()
	vault.remove('sub/')
	vault.backup(('delete', 'sub/'))
	vault.backup()
	vault.right()


@state(tree={'Sub/x': 'x', 'sub': 'file', 'Dir/x': 'x', 'doc': 'file', 'Old/x': 'x', 'k': 'k'})
def a_folder_and_a_file(vault):
	vault.backup()
	vault.remove('sub')
	vault.write({'dir': 'file', 'Doc/x': 'x'})
	vault.remove('Old/')
	vault.write({'old': 'file'})
	vault.backup(('delete', 'sub'), ('create', 'dir'), ('create', 'Doc/'), ('delete', 'Old/x'), ('delete', 'Old/'), ('create', 'old'))
	vault.write({'dir': 'file2'})
	vault.backup(('modify', 'dir'))
	vault.remove('dir')
	vault.remove('doc')
	vault.backup(('delete', 'dir'), ('delete', 'doc'))
	vault.backup()
	vault.right()


@state(tree={'readme': 'r', 'Photos/a': 'a', 'k': 'k'})
def another_in_the_place_of_one_moved_away(vault):
	vault.two = True
	vault.move('readme', 'old')
	vault.write({'README': 'new'})
	vault.backup(('move', 'old', 'readme'), ('create', 'README'))
	vault.move('Photos', 'album')
	vault.write({'photos/a': 'other'})
	vault.backup(('move', 'album/', 'Photos/'), ('create', 'photos/'))
	vault.move('README', 'Readme')
	vault.backup(('move', 'Readme', 'README'))
	vault.backup()
	# what moved away has the contents of what came in its place, as the copies of a batch come before its moves (docs/limitations.md)
	assert vault.newest() == {'old': 'new', 'Readme': 'new', 'album/a': 'other', 'photos/a': 'other', 'k': 'k'}
	vault.write({'ALBUM/': None})
	vault.backup(('create', 'ALBUM/'))
	assert vault.newest() == {'old': 'new', 'Readme': 'new', 'album/a': 'other', 'photos/a': 'other', 'k': 'k'}


@state(tree={'Makefile': 'M', 'makefile': 'mm', 'k': 'k'}, skip=['/Makefile'])
def one_of_two_skipped(vault):
	vault.options['skip_list'] = rv.SkipList(vault.job.monitor, ['/makefile'])
	vault.backup()
	del vault.options['skip_list']
	vault.backup()
	vault.write({'makefile': 'mmm'})
	vault.backup(('modify', 'makefile'))


@state(tree={'Makefile': 'M0', 'k': 'k'}, keep_n_versions=2)
def two_versions_kept(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'))
	for number in range(1, 4):
		vault.write({'Makefile': f'M{number}', 'makefile': f'm{number}'})
		vault.backup(('modify', 'Makefile'), ('modify', 'makefile'))
	vault.move('Makefile', 'MAKEFILE')
	vault.backup(('move', 'MAKEFILE', 'Makefile'))
	vault.backup()


@state(tree={'readme': 'r', 'Dir/f': 'f', 'k': 'k'}, whole=True)
def the_monitored_folder_folds_too(vault):
	# a program writes a file under another spelling than the folder lists it, and the watcher names it so: two rows, until a start
	vault.two = True
	vault.write({'README': 'later'})
	vault.backup(('modify', 'README'))
	vault.right()
	vault.write({'dir/F': 'ff'})
	vault.backup(('modify', 'dir/F'))
	vault.backup()
	vault.right()
	vault.remove('README')
	vault.backup(('delete', 'README'))
	vault.backup()
	vault.right()


@state(tree={'Photos/a': 'a', 'readme': 'r', 'stra\u00dfe/k': 'k', 'strasse/k': 'other', 'k': 'k'}, one_name=by_lower_case)
def renamed_in_case_on_a_vault_with_a_narrower_rule(vault):
	# a server's table is narrower than casefold(): straße and strasse are two names there, each kept, and a change of case in one takes nothing from the other
	vault.move('Photos', 'photos')
	vault.backup(('move', 'photos/', 'Photos/'))
	vault.right()
	vault.move('readme', 'README')
	vault.backup(('move', 'README', 'readme'))
	vault.right()
	vault.move('stra\u00dfe', 'STRA\u00dfE')
	vault.backup(('move', 'STRA\u00dfE/', 'stra\u00dfe/'))
	vault.right()
	vault.move('strasse', 'STRASSE')
	vault.backup(('move', 'STRASSE/', 'strasse/'))
	vault.right()
	vault.backup()
	vault.right()


@pytest.mark.parametrize('only_sync_attributes', [False, True], ids=['attributes_copied', 'only_sync_attributes'])
@pytest.mark.parametrize('name', STATES)
def test_a_version_holds_what_it_held_whatever_becomes_of_names_that_differ_in_case_alone(job, monkeypatch, mode, name, only_sync_attributes):
	steps, options = STATES[name]
	options = {**options, 'only_sync_attributes': only_sync_attributes}
	if 'skip' in options:
		options['skip_list'] = rv.SkipList(job.monitor, options.pop('skip'))
	vault = Vault(job, monkeypatch, mode, **options)
	steps(vault)
	assert vault.folding.reached


# ---- the looks this rests on


def a_writer(tmp_path, entries: dict) -> tuple:
	'''(the writer, the version before, the tree) of a batch: entries holds {name: text} of the files of the tree, None in place of a text a folder, and the version before a forward link to each.'''
	job_vault = tmp_path / 'vault' / 'job'
	previous, tree = job_vault / 'V1--old', job_vault / 'V2--new'
	previous.mkdir(parents=True)
	tree.mkdir()
	for name, text in entries.items():
		tree.joinpath(name).mkdir() if text is None else tree.joinpath(name).write_text(text)
		previous.joinpath(name).symlink_to(rv.forward_text(name, 'V2--new'))
	return rv.TreeWriter(str(tree), previous=str(previous), job_vault=str(job_vault), pooled=False), previous, tree


def test_a_link_found_under_another_name_is_that_names_by_its_letters_or_its_inode(tmp_path, monkeypatch):
	# FAILS: a link found under another spelling than its own was no forward link, so the change at that spelling was recorded nowhere. By its letters, as a client of a share
	# can give an entry another inode number under each name it is asked for (stood in for: a look gives a number that no listing has); else by its inode, as ext4 takes names for
	# one that the letters tell apart (a heart with and without the character that asks for its picture)
	writer, previous, _ = a_writer(tmp_path, {'Sub': None, 'caf\u00e9': 'c', '\u2764\ufe0f': 'h'})
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold', by_case_and_accents)
	assert [writer.forwards(name) for name in ('Sub', '\u2764', 'gone')] == ['Sub', '\u2764\ufe0f', None]
	monkeypatch.setattr(rv, 'lstat_in_version', lambda path: os.lstat('/'))
	assert [writer.forwards(name) for name in ('sub', 'CAFE\u0301', '\u2764')] == ['Sub', 'caf\u00e9', None]


def test_a_users_link_with_a_forward_links_text_takes_no_other_entry_with_it(tmp_path, monkeypatch):
	# pins what forwards() must not believe, beside a link it must (FAILS there, as above): a link of the user's, which an earlier record put in the version before, can hold any text. Each of these names
	# an entry that did not change, or none, and a record made by it would take that entry out of the newest version
	writer, previous, tree = a_writer(tmp_path, {'Sub': None, 'other': 'o', 'makefile': 'm'})
	texts = {'Makefile': rv.forward_text('makefile', 'V2--new'), 'mine': rv.forward_text('other', 'V2--new'), 'lost': rv.forward_text('gone', 'V2--new'),
		'up': '../' + rv.forward_text('UP', 'V2--new'), 'older': rv.forward_text('OLDER', 'V1--old')}
	for name, text in texts.items():
		previous.joinpath(name).symlink_to(text)
	# on a vault that tells the cases apart
	writer.record('Makefile', False)
	assert sorted(os.listdir(tree)) == ['Sub', 'makefile', 'other']
	previous.joinpath('Makefile').unlink()
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold')
	assert writer.forwards('SUB') == 'Sub'
	for name in ('MINE', 'LOST', 'UP', 'OLDER'):
		writer.record(name, False)
	assert sorted(os.listdir(tree)) == ['Sub', 'makefile', 'other'] and all(os.readlink(previous / name) == texts[name] for name in ('mine', 'lost', 'up', 'older'))


@pytest.mark.parametrize('one_name', [by_case, by_case_and_accents])
def test_a_link_is_taken_for_the_entry_its_folder_lists_and_not_for_any_its_text_names(tmp_path, monkeypatch, one_name):
	writer, previous, tree = a_writer(tmp_path, {'caf\u00e9': 'c'})
	previous.joinpath('round').symlink_to('round')
	texts = {'long': 'n' * 300, 'through': 'round/x', 'below': 'below/x', 'one\u00e9': 'ONEE\u0301'}
	if one_name is by_case:
		texts.update({'cafe\u0301': 'caf\u00e9', 'onee\u0301': 'ONE\u00c9'})
	for name, named in texts.items():
		previous.joinpath(name).symlink_to(rv.forward_text(named, 'V2--new'))
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold', one_name)
	assert writer.forwards('CAF\u00c9') == 'caf\u00e9'
	for name in texts:
		assert writer.forwards(name) is writer.forwards(name.upper()) is None
		writer.record(name.upper(), False)
		assert writer.ensure_real(name.upper()) is False
	assert os.listdir(tree) == ['caf\u00e9']
	# where a share's client numbers an entry anew under each name only the letters are left, among the names the folder lists: it ends there too
	monkeypatch.setattr(rv, 'lstat_in_version', lambda path: os.lstat('/'))
	for name in texts:
		assert writer.forwards(name) is None and writer.forwards(name.upper()) in (None, 'caf\u00e9')


def test_two_links_that_name_each_other_lead_nowhere_on_a_vault_with_a_narrower_rule(tmp_path, monkeypatch):
	# pins that another name is believed only where the folder lists it: straße7 and strasse7, one name to casefold(), are two to this server, whose folder lists neither,
	# only the two links that name them
	writer, previous, _ = a_writer(tmp_path, {})
	previous.joinpath('STRASSE7').symlink_to(rv.forward_text('stra\u00dfe7', 'V2--new'))
	previous.joinpath('STRA\u00dfE7').symlink_to(rv.forward_text('strasse7', 'V2--new'))
	Folding(monkeypatch, str(tmp_path / 'vault'), 'share', by_lower_case)
	assert writer.forwards('strasse7') is writer.forwards('stra\u00dfe7') is None
	# where a share's client numbers an entry anew under each name
	monkeypatch.setattr(rv, 'lstat_in_version', lambda path: os.lstat('/'))
	assert writer.forwards('strasse7') is writer.forwards('stra\u00dfe7') is None


def test_the_sweep_forgets_only_what_it_found_in_another_names_folder(tmp_path, monkeypatch):
	# pins that what one touched folder found in another name's folder is all that is kept: what no row tracks in another touched folder of the batch still goes
	version = tmp_path / 'vault' / 'job' / 'V1--new'
	for rel in ('Dir/left', 'Sub/k'):
		version.joinpath(rel).parent.mkdir(parents=True, exist_ok=True)
		version.joinpath(rel).write_text(rel)
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold')
	rows = ['Dir/', 'Sub/', 'Sub/k']
	manifest = SimpleNamespace(lookup=lambda rel: True if rel in rows else None, iter_under=lambda folder: (rel for rel in rows if rel != folder and rel.startswith(folder)))
	assert rv.sweep_version_folder(manifest, str(version), rv.TouchedScopes(['Dir/', 'sub/'], [])) == (['Dir/left'], [])
	assert os.listdir(version / 'Dir') == [] and os.listdir(version / 'Sub') == ['k']


def test_the_links_given_back_list_each_folder_of_the_tree_once(tmp_path, monkeypatch):
	# FAILS: each link due listed its folders anew, so a folder of many entries was listed once for every link due in it
	previous, tree = tmp_path / 'V1--old', tmp_path / 'V2--new'
	previous.joinpath('d').mkdir(parents=True)
	tree.joinpath('d').mkdir(parents=True)
	rows = ['d/a', 'd/b', 'd/c']
	for rel in rows:
		tree.joinpath(rel).write_text(rel)
	listed, real = [], os.listdir
	monkeypatch.setattr(os, 'listdir', lambda path='.': listed.append(os.fspath(path)) or real(path))
	manifest = SimpleNamespace(iter_folders=lambda: ['d/'], iter_files=lambda: rows)
	assert rv.put_back_forward_links(str(previous), str(tree), manifest, SimpleNamespace(require=lambda: None))
	assert listed == [str(tree), str(tree / 'd')]
	assert [os.readlink(previous / rel) for rel in rows] == [rv.forward_text(rel, 'V2--new') for rel in rows]


@pytest.mark.parametrize('listing', ['of_the_version_before', 'of_the_newest'])
def test_a_listing_that_fails_fails_the_attempt_and_every_version_stays(job, monkeypatch, listing):
	# FAILS: nothing was listed, and what was found under another name went from every version. A listing that fails (EIO) says nothing of the name, so the attempt fails, and the
	# next one goes on: whether a link is another name's (the version before), whether what no row names there is another name's (the newest)
	vault = Vault(job, monkeypatch, 'casefold', {'Sub/k': 'k', 'readme': 'r'})
	if listing == 'of_the_version_before':
		vault.move('readme', 'README')
		events = ('move', 'README', 'readme'),
	else:
		vault.write({'sub/': None})
		events = ('create', 'sub/'),
	failing, folded = [], os.listdir
	def listdir(path='.'):
		# once, and not before the batch has made its version
		number = rv.vault_version_number(os.path.basename(os.fspath(path)))
		if not failing and number == (0 if listing == 'of_the_version_before' else 1) and 1 in map(rv.vault_version_number, folded(job.job_vault)):
			failing.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return folded(path)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'listdir', listdir)
		with pytest.raises(rv.VersionLookError):
			vault.attempt(*events)
	assert failing
	vault.backup()
	assert vault.newest() == ({'Sub/k': 'k', 'README': 'r'} if listing == 'of_the_version_before' else {'Sub/k': 'k', 'readme': 'r'})


# ---- a batch cut at each of its steps, as tests/test_crash_harness.py cuts one


def in_case(vault):
	# a version more, as a hand-over cut over the only one is refused once the database is lost
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	vault.move('Photos', 'photos')
	vault.move('readme', 'README')
	return ('move', 'photos/', 'Photos/'), ('move', 'README', 'readme')


def first_of_two(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'))
	vault.remove('Makefile')
	vault.write({'makefile': 'mmm'})
	return ('delete', 'Makefile'), ('modify', 'makefile')


def in_two_folders(vault):
	vault.write({'Sub/k': 'kk', 'Sub/d/l': 'l'})
	vault.backup(('create', 'Sub/'))
	vault.write({'sub/k': '2', 'Sub/d/l': 'll', 'Sub/K': 'K'})
	return ('modify', 'sub/k'), ('modify', 'Sub/d/l'), ('create', 'Sub/K')


def a_folder_goes(vault):
	vault.write({'d/makefile': 'mm'})
	vault.backup(('create', 'd/makefile'))
	vault.remove('d/Makefile')
	# the newest version lacks d/makefile now, which has a row
	vault.backup(('delete', 'd/Makefile'))
	vault.remove('d/')
	# moved out of the monitored folder, so it goes in one event, and into the version before in one exchange
	return ('delete', 'd/'),


# {name: (the tree, what makes the batch, whether the newest version then holds what the monitored folder holds)}
CUTS = {'renamed_in_case': ({'Photos/a': 'a', 'Photos/s/b': 'b', 'readme': 'r', 'k': 'k'}, in_case, True),
	'first_of_two_goes': ({'Makefile': 'M', 'k': 'k'}, first_of_two, True),
	# the names the other way round than the rows' order: the folder is listed as sub
	'two_folders': ({'sub/k': 'k', 'sub/d/m': 'm', 'k': 'k'}, in_two_folders, False),
	'a_folder_goes': ({'d/Makefile': 'M', 'd/k': 'k', 'k': 'k'}, a_folder_goes, True)}


@pytest.mark.parametrize('database', ['kept', 'lost'])
@pytest.mark.parametrize('name', CUTS)
def test_a_cut_at_any_step_of_a_batch_with_such_names_leaves_each_version_as_it_was(job, tmp_path, monkeypatch, mode, name, database):
	# FAILS: a version made before lacks what the batch reached under another spelling; and with that mended the start after the cut fails (cannot make the tree ... ready for its
	# roll-forward), or gives that version a name it did not have: what it holds under another spelling was removed from the tree as the batch's own; a link moved to staging was put back
	# for each of two rows, the first under its row's spelling; and a row with no file was looked for behind the link that a cut exchange leaves in the tree, which leads to itself
	tree, change, right = CUTS[name]
	vault = Vault(job, monkeypatch, mode, tree)
	events = change(vault)
	# a folder's time is given back by its row: a lost database has none, and one folder with two rows takes the time of the one it is listed as
	vault.folder_times = right and database == 'kept'
	first = {version: vault.read(version) for version in vault.versions()}
	kept = str(tmp_path / 'kept')
	subprocess.run(['cp', '-a', job.vault, kept], check=True)
	def cut(point):
		return in_child(job, point, lambda: vault.attempt(*events), kind='kill_run', deadline=CHILD_ANSWER_SECONDS)
	uncut, wrong = cut(None), []
	assert uncut.committed is True, uncut.error
	for point in range(1, uncut.steps + 1):
		subprocess.run(['rm', '-rf', job.vault], check=True)
		subprocess.run(['cp', '-a', kept, job.vault], check=True)
		assert cut(point).killed
		if database == 'lost':
			for file in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
				if os.path.lexists(os.path.join(job.job_vault, file)):
					os.remove(os.path.join(job.job_vault, file))
		vault.first = dict(first)
		start = in_child(job, None, vault.attempt, kind='retry', deadline=CHILD_ANSWER_SECONDS)
		try:
			assert start.committed is True, start.error
			vault.look()
			if right:
				vault.right()
		except AssertionError as e:
			wrong.append((point, str(e)))
	assert wrong == [], f'{len(wrong)} of {uncut.steps} cuts wrong, the first: {wrong[0]}'
