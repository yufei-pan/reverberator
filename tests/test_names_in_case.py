'''
A vault whose filesystem takes names that differ in case alone for one (tests/folding.py): what a version held when it was the newest it holds for good, whatever the
monitored folder does with such names, and the newest holds what the monitored folder holds, but for each name left out beside another, which a line of the log names. After each
backup every version is read twice, as a person reads it who lists its folders, and as the commands do, and held against what it read as it was committed.
'''
import contextlib
import errno
import os
import re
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
from tests.harness import write_rule
from tests.test_history import history
from tests.test_restore import destination, restore, tree
from tests.vaults import FORWARD, Link, version_name, write_version

pytestmark = pytest.mark.unit

# the line of a name left out: the first entry met at or under it, the name, and the one the vault holds in its place
LEFT_OUT = re.compile("NOT BACKED UP: (.*): the vault's filesystem takes two names that differ in case alone for one: (.*) beside (.*); the vault keeps what it holds of it, and this "
	"version adds nothing of it; renamed, or on a vault whose filesystem tells upper case from lower, it is backed up at its next change or the next full comparison")


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


class Vault:
	'''
	The vault of job on such a filesystem, with the monitored folder too where whole says so, and what every version read as it was committed. out is {a name of the monitored folder left out: the
	one the vault holds in its place}, as the test says it.
	'''

	def __init__(self, job, monkeypatch, mode: str, tree: dict, one_name=by_case, whole: bool = False, out: dict = {}, skipped=(), **options):
		self.job, self.monkeypatch, self.first, self.folder_times, self.two, self.older = job, monkeypatch, {}, True, False, set()
		self.options = {'keep_n_versions': 0, 'only_sync_attributes': False, **options}
		self.folding = Folding(monkeypatch, os.path.realpath(job.root if whole else job.vault), mode, one_name)
		self.out, self.skipped, self.said, self.lines, log, tee = out, skipped, [], [], rv.job_log, rv.backuperTeeLogToTl
		monkeypatch.setattr(rv, 'job_log', lambda name, text: self.said.append(text) or log(name, text))
		def told(path, message, **kwargs):
			self.lines.append(message)
			tee(path, message, **kwargs)
		monkeypatch.setattr(rv, 'backuperTeeLogToTl', told)
		self.write(tree)
		self.backup()

	def write(self, tree: dict) -> None:
		'''Each file of tree in the monitored folder; a rel ending with / is a folder, and a text of (text,) a link's.'''
		for rel, text in tree.items():
			path = os.path.join(self.job.monitor, rel)
			os.makedirs(os.path.dirname(path), exist_ok=True)
			if isinstance(text, tuple):
				os.symlink(*text, path)
			elif not rel.endswith('/'):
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

	def backup(self, *events, out: dict = None, told=None) -> None:
		'''attempt(), which must commit, and what it leaves. Given out, that is what is left out from then on; told, the names of it that the batch has a line for: at a start each, else as said.'''
		self.said.clear()
		self.out = self.out if out is None else out
		assert self.attempt(*events) is True
		self.look()
		if not self.two:
			self.right()
			assert self.told() == {name: self.out[name] for name in (self.out if told is None and not events else told or ())}

	def told(self) -> dict:
		'''{a name left out: the one held in its place} of the last batch's lines, each once.'''
		found = {}
		for line in self.said:
			path, name, held = LEFT_OUT.fullmatch(line).groups()
			assert name not in found and (path + '/').startswith(os.path.join(self.job.monitor, name) + '/')
			found[name] = held
		return found

	@contextlib.contextmanager
	def older_release(self):
		'''As a release before the names were told apart: two names over one entry, each with a row.'''
		opened, was = rv.VaultManifest._open, self.two
		def blind(manifest):
			opened(manifest)
			manifest.folds = False
		with self.monkeypatch.context() as patched:
			patched.setattr(rv.VaultManifest, '_open', blind)
			self.two = True
			yield
			self.older.update(self.versions())
		self.two = was

	def versions(self) -> list:
		return sorted(filter(rv.is_version_folder_name, os.listdir(self.job.job_vault)), key=rv.vault_version_number)

	def look(self) -> None:
		'''Every version reads the same both ways, and as it was committed.'''
		for name in self.versions():
			held = self.read(name)
			assert self.listed(name) == held, name
			assert held == self.first.setdefault(name, held), f'{name} is not what it was'
		# two names over one file are two rows, so a change list can be named for more than its version holds, which tests/version_view_ground_truth.py tells
		view_truth.WRONG[:] = [line for line in view_truth.WRONG if ': its list should be ' not in line or not (self.two or line.partition(':')[0] in self.older)]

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

	def place(self, name: str, rel: str) -> 'str | None':
		'''Where the version in the folder name holds rel: each link of the vault's own on the way followed, and one of the monitored folder's at its end not.'''
		path = os.path.join(self.job.job_vault, name, rel)
		while True:
			folder = self.folding.followed(os.path.dirname(path))
			path = folder and os.path.join(folder, os.path.basename(path))
			if not path or not os.path.lexists(path):
				return None
			if not os.path.islink(path) or not rv.is_version_folder_name(re.sub('^([.][.]/)*', '', os.readlink(path)).partition('/')[0]):
				return path
			path = os.path.join(folder, os.readlink(path))

	def read(self, name: str) -> dict:
		'''{rel: entry()} of the version in the folder name, as a person finds it who goes on by what each folder lists.'''
		found, pending = {}, ['']
		while pending:
			folder = pending.pop()
			for part in os.listdir(self.folding.followed(os.path.join(self.job.job_vault, name, folder))):
				rel = os.path.join(folder, part)
				place = self.place(name, rel)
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
		'''The newest version holds what the monitored folder holds, but for what is left out or skipped. A folder with a name left out can have the time it had before that name came, as no version is made for it alone.'''
		late = {os.path.dirname(name) for name in self.out}
		def held(entries):
			return {rel: entry[:3] if rel in late else entry for rel, entry in entries.items() if not any((rel + '/').startswith(name + '/') for name in (*self.out, *self.skipped))}
		newest = self.read(self.versions()[-1])
		assert held(newest) == held(self.monitored())
		assert not set(newest) & {*self.out, *self.skipped}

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
	vault.move('readme', 'README')
	vault.backup(('move', 'README', 'readme'))
	vault.move('photos/s', 'photos/S')
	vault.move('photos', 'PHOTOS')
	vault.backup(('move', 'photos/S/', 'photos/s/'), ('move', 'PHOTOS/', 'photos/'))
	vault.remove('notes')
	vault.write({'NOTES': 'new'})
	vault.backup(('delete', 'notes'), ('create', 'NOTES'))
	# while the daemon is down
	vault.move('PHOTOS', 'Photos')
	vault.move('README', 'readme')
	vault.backup()


@state(tree={'caf\u00e9/f': 'f', '\u2764\ufe0f': 'g', '\u00c5': 'a'}, one_name=by_case_and_accents)
def renamed_in_how_it_is_written(vault):
	# an accent as one character and as two, and with the case changed too; a heart that asks for its picture, and one that does not
	vault.move('caf\u00e9', 'cafe\u0301')
	vault.backup(('move', 'cafe\u0301/', 'caf\u00e9/'))
	vault.move('\u2764\ufe0f', '\u2764')
	vault.backup(('move', '\u2764', '\u2764\ufe0f'))
	vault.move('\u00c5', 'a\u030a')
	vault.backup(('move', 'a\u030a', '\u00c5'))


@state(tree={'caf\u00e9': 'composed', 'k': 'k'}, one_name=by_case_and_accents)
def two_files_that_differ_in_an_accent(vault):
	# casefold() tells them apart and the vault does not: the newest version holds one file for both, with no line, and no start makes it anew more than once
	vault.two = True
	vault.write({'cafe\u0301': 'decomposed'})
	vault.backup(('create', 'cafe\u0301'))
	vault.write({'cafe\u0301': 'later'})
	vault.backup(('modify', 'cafe\u0301'))
	vault.backup()
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made and vault.said == []
	vault.remove('cafe\u0301')
	vault.backup(('delete', 'cafe\u0301'))
	vault.backup()
	vault.right()


@state(tree={'Makefile': 'M', 'k': 'k'})
def two_files(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.write({'makefile': 'mmm'})
	vault.backup(('modify', 'makefile'), told=['makefile'])
	# nothing but the one left out changed: no version
	assert len(vault.versions()) == 1
	vault.backup()
	vault.write({'Makefile': 'MMMM'})
	vault.backup(('modify', 'Makefile'))
	vault.write({'Makefile': 'M5', 'makefile': 'm5'})
	vault.backup(('modify', 'makefile'), ('modify', 'Makefile'), told=['makefile'])
	vault.remove('makefile')
	vault.backup(('delete', 'makefile'), out={})
	vault.write({'makefile': 'm6'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.remove('Makefile')
	vault.backup(('delete', 'Makefile'), out={})


@state(tree={'makefile': 'mm', 'Makefile': 'M', 'k': 'k', 'd/sub/k': 'k', 'd/SUB/l': 'l'}, out={'makefile': 'Makefile', 'd/sub': 'd/SUB'})
def both_there_from_the_first_version_on(vault):
	vault.backup()
	vault.remove('Makefile')
	vault.remove('d/SUB/')
	vault.backup(('delete', 'Makefile'), ('delete', 'd/SUB/l'), ('delete', 'd/SUB/'), out={})


@state(tree={'Makefile': 'M', 'k': 'k'})
def two_files_and_the_first_goes(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.remove('Makefile')
	vault.write({'makefile': 'mmm'})
	vault.backup(('delete', 'Makefile'), ('modify', 'makefile'), out={})
	vault.write({'MAKEFILE': 'm'})
	vault.backup(('create', 'MAKEFILE'), out={'MAKEFILE': 'makefile'}, told=['MAKEFILE'])
	# the one left out over the one held, and the one held over the one left out
	vault.move('MAKEFILE', 'makefile')
	vault.backup(('move', 'makefile', 'MAKEFILE'), out={})
	vault.write({'MAKEFILE': 'm4'})
	vault.backup(('create', 'MAKEFILE'), out={'MAKEFILE': 'makefile'}, told=['MAKEFILE'])
	vault.move('makefile', 'MAKEFILE')
	vault.backup(('move', 'MAKEFILE', 'makefile'), out={})
	vault.move('k', 'Makefile')
	vault.backup(('move', 'Makefile', 'k'), out={'Makefile': 'MAKEFILE'}, told=['Makefile'])
	vault.remove('MAKEFILE')
	vault.backup(('delete', 'MAKEFILE'), out={})
	vault.write({'k': '2'})
	vault.backup(('create', 'k'))
	vault.backup()


@state(tree={'makefile': 'm', 'k': 'k', 'l': 'l'})
def one_of_two_moved(vault):
	vault.write({'Makefile': 'M'})
	vault.backup(('create', 'Makefile'), out={'Makefile': 'makefile'}, told=['Makefile'])
	# another file over the one held, and the one left out to another name: what the vault holds stays
	vault.move('k', 'makefile')
	vault.backup(('move', 'makefile', 'k'))
	vault.move('Makefile', 'other')
	vault.backup(('move', 'other', 'Makefile'), out={})
	vault.write({'Makefile': 'M2'})
	vault.backup(('create', 'Makefile'), out={'Makefile': 'makefile'}, told=['Makefile'])
	# the one held to another name, and one of its name made again: both are new then, and the first by name is held
	vault.move('makefile', 'away')
	vault.write({'makefile': 'again'})
	vault.backup(('move', 'away', 'makefile'), ('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.move('Makefile', 'away2')
	vault.backup(('move', 'away2', 'Makefile'), out={})
	vault.backup()


@state(tree={'Makefile': 'M', 'k': 'k'})
def renamed_in_case_beside_a_third(vault):
	vault.write({'MAKEFILE': 'mm'})
	vault.backup(('create', 'MAKEFILE'), out={'MAKEFILE': 'Makefile'}, told=['MAKEFILE'])
	vault.move('Makefile', 'makefile')
	vault.backup(('move', 'makefile', 'Makefile'), out={'makefile': 'MAKEFILE'}, told=['makefile'])
	vault.backup()


@state(tree={'Makefile': 'M', 'k': 'k'})
def two_names_of_one_file(vault):
	os.link(os.path.join(vault.job.monitor, 'Makefile'), os.path.join(vault.job.monitor, 'makefile'))
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.write({'makefile': 'MM'})
	vault.backup(('modify', 'makefile'), ('modify', 'Makefile'), told=['makefile'])
	vault.remove('Makefile')
	vault.backup(('delete', 'Makefile'), out={})
	vault.backup()


@state(tree={'Makefile': 'M', 'Sub/k': 'k', 'k': 'k'})
def attributes_of_the_second(vault):
	# the one held keeps its own mode and times, a folder's too, in each batch that makes a version
	def sub_at(seconds):
		os.utime(os.path.join(vault.job.monitor, 'sub'), (seconds, seconds))
	vault.write({'makefile': 'mm', 'sub/z': 'z', 'k': '2'})
	os.chmod(os.path.join(vault.job.monitor, 'makefile'), 0o600)
	os.chmod(os.path.join(vault.job.monitor, 'sub'), 0o700)
	sub_at(1000)
	vault.backup(('create', 'makefile'), ('attrib', 'makefile'), ('create', 'sub/'), ('modify', 'k'), out={'makefile': 'Makefile', 'sub': 'Sub'}, told=['makefile', 'sub'])
	os.chmod(os.path.join(vault.job.monitor, 'makefile'), 0o640)
	sub_at(2000)
	vault.write({'k': '3'})
	vault.backup(('attrib', 'makefile'), ('attrib', 'sub/'), ('modify', 'k'), told=['makefile', 'sub'])
	vault.write({'sub/z2': 'z', 'k': '4'})
	sub_at(3000)
	vault.backup(('create', 'sub/z2'), ('modify', 'k'), told=['sub'])
	vault.backup()


@state(tree={'abc': '1', 'ABC': '2', 'Abc': '3', 'k': 'k'}, out={'Abc': 'ABC', 'abc': 'ABC'})
def three_names(vault):
	vault.write({'aBC': '4', 'Abc': '33'})
	vault.backup(('create', 'aBC'), ('modify', 'Abc'), out={'Abc': 'ABC', 'abc': 'ABC', 'aBC': 'ABC'}, told=['aBC', 'Abc'])
	vault.remove('ABC')
	vault.write({'abc': '11'})
	vault.backup(('delete', 'ABC'), ('modify', 'abc'), out={'aBC': 'Abc', 'abc': 'Abc'}, told=['aBC', 'abc'])
	vault.backup()
	vault.remove('Abc')
	vault.backup(('delete', 'Abc'), out={'abc': 'aBC'}, told=['abc'])
	vault.backup()


@state(tree={'Sub/k': 'k', 'k': 'k'})
def an_empty_second_folder(vault):
	vault.write({'sub/': None})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.backup()
	vault.move('Sub/k', 'sub/k')
	vault.backup(('move', 'sub/k', 'Sub/k'), told=['sub'])
	vault.remove('Sub/')
	vault.backup(('delete', 'Sub/'), out={})


@state(tree={'Sub/k': 'k', 'Sub/in': 'i', 'Sub/d/l': 'l', 'k': 'k'})
def two_folders(vault):
	vault.write({'sub/In': 'I', 'sub/in': 'other', 'sub/k': 'kk', 'sub/d/k': 'dk', 'sub/D/m': 'm'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	# what changes in it makes no version
	made = vault.versions()
	vault.write({'sub/in': 'other2'})
	vault.backup(('modify', 'sub/in'), told=['sub'])
	os.chmod(os.path.join(vault.job.monitor, 'sub/D'), 0o700)
	vault.backup(('attrib', 'sub/D/'), told=['sub'])
	assert vault.versions() == made
	# one line for the folder, whatever is met in it
	vault.write({'sub/In': 'II', 'k': '2', 'sub/d/k': 'dkk'})
	vault.backup(('modify', 'sub/In'), ('modify', 'k'), ('modify', 'sub/d/k'), told=['sub'])
	vault.move('sub/In', 'Sub/new')
	vault.move('Sub/k', 'sub/K')
	vault.move('sub/d', 'sub/e')
	vault.backup(('move', 'Sub/new', 'sub/In'), ('move', 'sub/K', 'Sub/k'), ('move', 'sub/e/', 'sub/d/'), told=['sub'])
	# the one held goes into the other, where two names more differ in case alone
	vault.move('Sub', 'sub/x')
	vault.backup(('move', 'sub/x/', 'Sub/'), out={'sub/k': 'sub/K'}, told=['sub/k'])
	vault.backup()
	vault.remove('sub/')
	vault.backup(('delete', 'sub/'), out={})


@state(tree={'Sub/a': 'a', 'Sub/k': 'k', 'Sub/l': 'l', 'k': 'k'})
def the_first_of_two_folders_goes_while_the_second_changes(vault):
	# what changes in the second one is no change of the first one's files, which move away in the same batch
	vault.write({'sub/k': 'kk', 'sub/m': 'm'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.move('Sub', 'other')
	vault.write({'sub/k': 'k3'})
	vault.backup(('move', 'other/', 'Sub/'), ('modify', 'sub/k'), out={})
	# one folder merged into the other by hand
	vault.write({'Sub/a': 'a2', 'Sub/k': 'k4', 'Sub/m': 'm2'})
	vault.backup(('create', 'Sub/'), out={'Sub': 'sub'}, told=['Sub'])
	vault.move('sub/k', 'Sub/k')
	vault.move('sub/m', 'Sub/n')
	vault.remove('sub/')
	vault.backup(('move', 'Sub/k', 'sub/k'), ('move', 'Sub/n', 'sub/m'), ('delete', 'sub/'), out={})


@state(tree={'top/Sub/k': 'k', 'top/x': 'x'})
def a_folder_above_two_moved(vault):
	vault.write({'top/sub/l': 'l'})
	vault.backup(('create', 'top/sub/'), out={'top/sub': 'top/Sub'}, told=['top/sub'])
	vault.move('top', 'new')
	vault.backup(('move', 'new/', 'top/'), out={'new/sub': 'new/Sub'}, told=['new/sub'])
	vault.remove('new/Sub/')
	vault.backup(('delete', 'new/Sub/'), out={})


@state(tree={'d/a': 'a', 'd/s/a': 'b', 'k': 'k'})
def a_second_name_in_a_folder_that_moves(vault):
	# which of the two the vault holds is told by the rows as the move brought them, not as they were when the batch began
	vault.move('d', 'e')
	vault.write({'e/A/x': 'x', 'e/s/A': 'B'})
	vault.backup(('move', 'e/', 'd/'), ('create', 'e/A/'), ('create', 'e/s/A'), out={'e/A': 'e/a', 'e/s/A': 'e/s/a'}, told=['e/A', 'e/s/A'])
	vault.backup()


@state(tree={'SUB/x': 'x', 'd/Sub/k': 'k', 'd/k': 'k'})
def a_folder_recorded_under_a_name_left_out_elsewhere(vault):
	# the version before takes d/Sub in whole, and the name rule is asked of its last name alone, which at the top is left out
	vault.write({'Sub/y': 'y'})
	vault.backup(('create', 'Sub/'), out={'Sub': 'SUB'}, told=['Sub'])
	vault.remove('d/Sub/')
	vault.backup(('delete', 'd/Sub/'))


@state(tree={'Sub/x': 'x', 'sub': 'file', 'Dir/x': 'x', 'doc': 'file', 'Old/x': 'x', 'k': 'k'}, out={'sub': 'Sub'})
def a_folder_and_a_file(vault):
	vault.backup()
	vault.remove('sub')
	vault.write({'dir': 'file', 'Doc/x': 'x'})
	vault.remove('Old/')
	vault.write({'old': 'file'})
	vault.backup(('delete', 'sub'), ('create', 'dir'), ('create', 'Doc/'), ('delete', 'Old/x'), ('delete', 'Old/'), ('create', 'old'), out={'dir': 'Dir', 'Doc': 'doc'}, told=['dir', 'Doc'])
	vault.write({'dir': 'file2'})
	vault.backup(('modify', 'dir'), told=['dir'])
	vault.remove('dir')
	vault.remove('doc')
	vault.backup(('delete', 'dir'), ('delete', 'doc'), out={})
	vault.backup()


@state(tree={'readme': 'r', 'Photos/a': 'a', 'Photos/s/b': 'b', 'k': 'k', 'l': 'l'})
def another_in_the_place_of_one_moved_away(vault):
	# what moved away keeps its own contents, and every other move of the batch stays one
	vault.move('readme', 'old')
	vault.write({'README': 'new'})
	vault.move('k', 'kept')
	vault.backup(('move', 'old', 'readme'), ('create', 'README'), ('move', 'kept', 'k'))
	newest = os.path.join(vault.job.job_vault, vault.versions()[-1])
	assert f'Moved {newest}/k to {newest}/kept' in vault.lines
	vault.move('Photos', 'album')
	vault.write({'photos/a': 'other'})
	vault.backup(('move', 'album/', 'Photos/'), ('create', 'photos/'))
	vault.move('README', 'Readme')
	vault.backup(('move', 'Readme', 'README'))
	# the place of one that left for another folder of the batch
	vault.move('photos/a', 'l')
	vault.move('photos', 'album/new')
	vault.write({'Photos/a': 'third'})
	vault.backup(('move', 'l', 'photos/a'), ('move', 'album/new/', 'photos/'), ('create', 'Photos/'))
	vault.backup()


@state(tree={'Makefile': 'M', 'makefile': 'mm', 'k': 'k'}, skip=['/Makefile'], skipped=['Makefile'])
def one_of_two_skipped(vault):
	# one that the skip list leaves out takes no name's place
	vault.write({'makefile': 'm2'})
	vault.backup(('modify', 'makefile'))
	vault.options['skip_list'], vault.skipped = rv.SkipList(vault.job.monitor, ['/makefile']), ['makefile']
	vault.backup()
	del vault.options['skip_list']
	vault.skipped = []
	vault.backup(out={'makefile': 'Makefile'})
	vault.write({'makefile': 'mmm'})
	vault.backup(('modify', 'makefile'), told=['makefile'])


@state(tree={'Makefile': 'M', 'k': 'k'}, skip=['/makefile/'])
def one_that_a_pattern_skips_as_a_folder_alone(vault):
	# the pattern says nothing of the file makefile, so it is left out beside Makefile, and compared once that one goes
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.remove('Makefile')
	vault.backup(('delete', 'Makefile'), out={})


@state(tree={'k': 'k'})
def the_first_by_name_in_no_version(vault):
	# a file that is gone before it is copied has no row, and its delete frees the other all the same
	vault.write({'makefile': 'mm', 'Makefile': 'M', 'k': '2'})
	copied, vault.two = rv.TreeWriter.copy, True
	def copy(writer, source, rel, *args):
		if rel == 'Makefile' and os.path.lexists(source):
			os.remove(source)
		return copied(writer, source, rel, *args)
	with vault.monkeypatch.context() as patched:
		patched.setattr(rv.TreeWriter, 'copy', copy)
		vault.backup(('create', 'makefile'), ('create', 'Makefile'), ('modify', 'k'))
	assert vault.newest() == {'k': '2'} and vault.told() == {'makefile': 'Makefile'}
	vault.two = False
	vault.backup(('delete', 'Makefile'))


@state(tree={'Makefile': 'M0', 'k': 'k'}, keep_n_versions=2)
def two_versions_kept(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	for number in range(1, 4):
		vault.write({'Makefile': f'M{number}', 'makefile': f'm{number}'})
		vault.backup(('modify', 'Makefile'), ('modify', 'makefile'), told=['makefile'])
	vault.move('Makefile', 'MAKEFILE')
	vault.backup(('move', 'MAKEFILE', 'Makefile'), out={'makefile': 'MAKEFILE'}, told=['makefile'])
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
	assert vault.said == []


@state(tree={'Photos/a': 'a', 'readme': 'r', 'stra\u00dfe/k': 'k', 'strasse/k': 'other', 'k': 'k'}, one_name=by_lower_case, out={'stra\u00dfe': 'strasse'})
def renamed_in_case_on_a_vault_with_a_narrower_rule(vault):
	# a server's table is narrower than casefold(): straße and strasse are two names there, and the second is left out all the same (docs/limitations.md)
	vault.move('Photos', 'photos')
	vault.backup(('move', 'photos/', 'Photos/'))
	vault.move('readme', 'README')
	vault.backup(('move', 'README', 'readme'))
	vault.move('stra\u00dfe', 'STRA\u00dfE')
	vault.backup(('move', 'STRA\u00dfE/', 'stra\u00dfe/'), out={'STRA\u00dfE': 'strasse'}, told=['STRA\u00dfE'])
	vault.move('strasse', 'STRASSE')
	vault.backup(('move', 'STRASSE/', 'strasse/'), out={'STRA\u00dfE': 'STRASSE'}, told=['STRA\u00dfE'])
	vault.backup()


@pytest.mark.parametrize('only_sync_attributes', [False, True], ids=['attributes_copied', 'only_sync_attributes'])
@pytest.mark.parametrize('name', STATES)
def test_a_version_holds_what_it_held_whatever_becomes_of_names_that_differ_in_case_alone(job, monkeypatch, mode, name, only_sync_attributes):
	# FAILS: of two such names the newest version keeps one file, one of the two, with no line
	steps, options = STATES[name]
	options = {**options, 'only_sync_attributes': only_sync_attributes}
	if 'skip' in options:
		options['skip_list'] = rv.SkipList(job.monitor, options.pop('skip'))
	vault = Vault(job, monkeypatch, mode, **options)
	steps(vault)
	assert vault.folding.reached
	# a rename in case alone is no failed one; one of an accent's writing still is
	assert vault.two or vault.folding.one_name is by_case_and_accents or not [line for line in vault.lines if re.match('Traceback|Not renaming|Failed to move', line)]


# {two kinds: (what the first name is, what the second is), as Vault.write() takes them}
PAIRS = {'two_files': ('M', 'mm'), 'two_folders': ({'k': 'K', 'own': 'o'}, {'k': 'kk', 'z': 'z'}), 'a_folder_and_a_file': ({'k': 'K'}, 'file'), 'a_file_and_a_folder': ('file', {'k': 'K'}),
	'a_folder_and_a_link_to_it': ({'k': 'K'}, ('Name',)), 'a_link_and_a_folder': (('name',), {'k': 'K'}), 'two_links': (('there',), ('elsewhere',)), 'a_file_and_a_link': ('M', ('elsewhere',)),
	'a_link_and_a_file': (('there',), 'mm')}


def planted(name: str, what) -> tuple:
	'''The files of what at name as Vault.write() takes them, and its rel, a folder's ending with /.'''
	return ({f'{name}/{rel}': text for rel, text in what.items()}, name + '/') if isinstance(what, dict) else ({name: what}, name)


@pytest.mark.parametrize('renamed', ['the_one_held', 'the_one_left_out'])
@pytest.mark.parametrize('pair', PAIRS)
def test_once_one_of_two_names_is_renamed_the_next_backup_holds_both(job, monkeypatch, mode, pair, renamed):
	# FAILS: the one renamed took the other's contents along for good, or the other was in no version until a start. It is the way out that docs/limitations.md gives
	(first, held), (second, left) = planted('Name', PAIRS[pair][0]), planted('name', PAIRS[pair][1])
	vault = Vault(job, monkeypatch, mode, {**first, 'k': 'k'})
	vault.write(second)
	vault.backup(('create', left), out={'name': 'Name'}, told=['name'])
	source = held if renamed == 'the_one_held' else left
	target = 'other' + source[len('name'):]
	vault.move(source.rstrip('/'), 'other')
	vault.backup(('move', target, source), out={})


@pytest.mark.parametrize('pair', PAIRS)
def test_a_start_with_nothing_changed_makes_no_version_beside_a_name_left_out(job, monkeypatch, mode, pair):
	# FAILS: a folder beside a file or a link of its name, or its own link in lower case (ln -s Photos photos), made a version at each start, and Keep N Versions dropped a real one for each
	vault = Vault(job, monkeypatch, mode, {**planted('Name', PAIRS[pair][0])[0], **planted('name', PAIRS[pair][1])[0], 'k': '1'}, out={'name': 'Name'}, keep_n_versions=3)
	for text in ('2', '3'):
		vault.write({'k': text})
		vault.backup(('modify', 'k'))
	made = vault.versions()
	for _ in range(3):
		vault.backup()
	assert vault.versions() == made and len(made) == 3


@pytest.mark.parametrize('text', ['itself', 'a_name_past_the_limit'])
@pytest.mark.parametrize('order', ['the_folder_first', 'the_link_first'])
@pytest.mark.parametrize('at', ['a_start', 'a_batch'])
def test_a_folder_and_a_link_of_its_name_that_leads_nowhere_do_not_fail_the_attempt(job, monkeypatch, mode, at, order, text):
	# FAILS: OSError: [Errno 40] Too many levels of symbolic links, or [Errno 36] File name too long, at every attempt: the folder's rows were looked at through the link
	folder, link = ('Name', 'name') if order == 'the_folder_first' else ('name', 'Name')
	both = {folder + '/in': 'i', link: (link if text == 'itself' else 'n' * 300,)}
	events, out = [('create', folder + '/'), ('create', link)], {'name': 'Name'}
	vault = Vault(job, monkeypatch, mode, {'k': 'k'})
	vault.write(both)
	if at == 'a_start':
		vault.backup(out=out)
	else:
		vault.backup(*(events if order == 'the_folder_first' else reversed(events)), out=out, told=['name'])
	vault.backup()
	vault.remove('Name' if link == 'Name' else 'Name/')
	vault.backup(('delete', 'Name' if link == 'Name' else 'Name/'), out={})


@pytest.mark.parametrize('comes', ['before_the_replay', 'before_the_verification'])
def test_a_second_name_that_comes_while_the_batch_runs_is_left_out_of_it(job, monkeypatch, mode, comes):
	# FAILS where the monitored folder is not listed anew for each: the walk that copies the new folder, or compares it after, meets a name that no listing had
	vault = Vault(job, monkeypatch, mode, {'k': 'k'})
	vault.write({'new/Makefile': 'M'})
	call = 'get_backup_size_inode' if comes == 'before_the_replay' else 'compare_scopes'
	real = getattr(rv, call)
	def unpacked(*args, **kwargs):
		answer = real(*args, **kwargs) if comes == 'before_the_replay' else None
		vault.write({'new/makefile': 'mm'})
		return answer or real(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, call, unpacked)
		vault.backup(('create', 'new/'), out={'new/makefile': 'new/Makefile'}, told=['new/makefile'])
	vault.write({'new/makefile': 'mm2'})
	vault.backup(('create', 'new/makefile'), told=['new/makefile'])


def test_a_name_that_goes_while_the_batch_runs_keeps_its_place_until_its_own_batch(job, monkeypatch, mode):
	# FAILS where a name counts as alone once the other left the monitored folder: the version still held that one, which the next batch then renames with the new one's contents in it
	vault = Vault(job, monkeypatch, mode, {'Makefile': 'M', 'k': 'k'})
	vault.write({'makefile': 'mm', 'k': '2'})
	estimated = rv.get_backup_size_inode
	def goes(*args, **kwargs):
		answer = estimated(*args, **kwargs)
		vault.move('Makefile', 'other')
		return answer
	vault.two = True
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'get_backup_size_inode', goes)
		vault.backup(('create', 'makefile'), ('modify', 'k'))
	assert vault.newest() == {'Makefile': 'M', 'k': '2'} and vault.told() == {'makefile': 'Makefile'}
	vault.two = False
	vault.backup(('move', 'other', 'Makefile'))


def test_a_name_gone_by_a_comparison_of_scanned_folders_frees_the_other(job, monkeypatch, mode):
	# FAILS where the names beside one that goes are looked for in a batch of events alone: a batch of scans, whose entries are a comparison's, has no scopes
	vault = Vault(job, monkeypatch, mode, {'Sub/k': 'k', 'k': 'k', 'd/In/l': 'l'})
	vault.write({'sub/l': 'l'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.remove('Sub/')
	entries = OrderedDict()
	info, manifest, whole = rv.compare_scanned_folders(entries, [os.path.join(job.monitor, 'Sub')], job.job_name, job.monitor, job.vault)
	assert [values.event for values in entries.values()] == ['delete', 'delete'] and not whole
	vault.out = {}
	assert run_do_backup(job, entries, vault.options, vaultInfo=info, manifest=manifest) is True
	# a folder renamed in case alone, found by a scan of the one it is in
	vault.move('d/In', 'd/in')
	entries = OrderedDict()
	info, manifest, _ = rv.compare_scanned_folders(entries, [os.path.join(job.monitor, 'd')], job.job_name, job.monitor, job.vault)
	assert run_do_backup(job, entries, vault.options, vaultInfo=info, manifest=manifest) is True
	vault.look()
	vault.right()


GONE = {
	# by way of two places, and removed: the entries of the batch say nothing of it, what the batch touched does
	'in_no_entry': [('one/', 'Sub/'), ('two/', 'one/')],
	# into a folder of the other name, and removed there: the batch has no entry left at all
	'and_no_entry_left': [('one/', 'Sub/'), ('sub/x/', 'one/')]}


@pytest.mark.parametrize('way', GONE)
def test_one_that_goes_by_way_of_other_places_frees_the_other_name(job, monkeypatch, mode, way):
	# FAILS where the names that went are taken from the entries alone: the one left out stays out of every new version, with no line, until it changes or the daemon starts
	vault = Vault(job, monkeypatch, mode, {'Sub/k': 'k', 'k': 'k'})
	vault.write({'sub/k': 'kk'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	collapsed, real = [], rv.do_backup
	for target, source in GONE[way]:
		vault.move(source.rstrip('/'), target.rstrip('/'))
	vault.remove(target)
	more = ()
	if way == 'in_no_entry':
		vault.write({'k': '2'})
		more = ('modify', 'k'),
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'do_backup', lambda entries, *args, **kwargs: collapsed.append(sorted(entries)) or real(entries, *args, **kwargs))
		vault.backup(*(('move', target, source) for target, source in GONE[way]), ('delete', target), *more, out={})
	assert not any(path.startswith(os.path.join(job.monitor, 'Sub')) for path in collapsed[0]) and (collapsed == [[]]) == (way == 'and_no_entry_left')


@pytest.mark.parametrize('kind', ['a_file', 'a_folder'])
def test_a_second_name_moved_into_a_folder_that_moves_on_is_left_out_there(job, monkeypatch, mode, kind):
	# FAILS where a place that an entry left again is replayed as a move: the monitored folder no longer says that another name is there, and the one held loses its contents to the other, with no line
	slash = '' if kind == 'a_file' else '/'
	vault = Vault(job, monkeypatch, mode, {'d/a': 'a', **({'other': 'o'} if kind == 'a_file' else {'other/x': 'x'})})
	vault.move('other', 'd/A')
	vault.move('d', 'e')
	vault.backup(('move', 'd/A' + slash, 'other' + slash), ('move', 'e/', 'd/'), out={'e/A': 'e/a'}, told=['e/A'])
	vault.backup()


def test_a_monitored_folder_that_cannot_be_listed_costs_no_older_version(job, monkeypatch, mode):
	# pins what is left where nothing tells that a name is the second of two: it goes over the other in the newest version, no older one changes, and the next start puts it right
	vault = Vault(job, monkeypatch, mode, {'d/Makefile': 'M', 'k': 'k'})
	vault.write({'d/makefile': 'mm'})
	failed, real = [], os.scandir
	def scandir(path='.'):
		if path == os.path.join(job.monitor, 'd/'):
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	vault.two = True
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', scandir)
		vault.backup(('create', 'd/makefile'))
	assert failed and vault.newest() == {'d/Makefile': 'mm', 'k': 'k'}
	vault.two = False
	vault.backup(out={'d/makefile': 'd/Makefile'})


@pytest.mark.parametrize('beside', ['nothing', 'a_loss'])
@pytest.mark.parametrize('pair', PAIRS)
def test_the_first_start_on_a_vault_of_an_older_release_puts_the_newest_version_right(job, monkeypatch, mode, pair, beside):
	# FAILS: both names had a row, so neither was ever left out, and the entry they shared kept the contents of the one written last. No line counts the second one's rows as gone; a file that is gone is counted alone
	first, second = planted('Name', PAIRS[pair][0])[0], planted('name', PAIRS[pair][1])
	vault = Vault(job, monkeypatch, mode, {**first, 'k': 'k', 'l': 'l'})
	vault.write(second[0])
	with vault.older_release():
		vault.backup(('create', second[1]))
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.tracks('Name') and manifest.tracks('name')
	manifest.close()
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	# of a folder and a file or a link the one that came last is there, under its own name
	held, = {'Name', 'name'} & set(os.listdir(newest))
	lost = f'1 entry of {vault.versions()[-1]}, k the first, is gone from {job.job_vault}: '
	if beside == 'a_loss':
		os.unlink(os.path.join(newest, 'k'))
		vault.first.clear()
	vault.lines.clear()
	vault.two = True
	vault.backup()
	assert [line[:len(lost)] for line in vault.lines if ' gone from ' in line] == ([lost] if beside == 'a_loss' else [])
	vault.out, vault.two = {({'Name', 'name'} - {held}).pop(): held}, False
	assert vault.told() == vault.out
	vault.right()
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made
	held += '/' if stat.S_ISDIR(os.lstat(os.path.join(job.monitor, held)).st_mode) else ''
	vault.remove(held)
	vault.backup(('delete', held), out={})


def test_two_names_an_older_release_told_apart_stay_on_a_vault_that_tells_them_apart(job, monkeypatch, mode):
	# pins that a name with a row asks nothing: straße and strasse are two names to this server, and both were held before the second of two such names was left out
	vault = Vault(job, monkeypatch, mode, {'stra\u00dfe/k': 'k', 'k': 'k'}, one_name=by_lower_case)
	vault.write({'strasse/k': 'other'})
	with vault.older_release():
		vault.backup(('create', 'strasse/'))
	vault.backup()
	vault.write({'stra\u00dfe/k': 'k2', 'strasse/l': 'l'})
	vault.backup(('modify', 'stra\u00dfe/k'), ('create', 'strasse/l'))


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
	# next one goes on: whether a link is another name's (the version before), whether what no row names there is another name's (the newest). Two spellings of an accent, which are
	# two names to the name rule
	vault = Vault(job, monkeypatch, 'casefold', {'caf\u00e9/k': 'k', 'r\u00e9sum\u00e9': 'r'}, one_name=by_case_and_accents)
	if listing == 'of_the_version_before':
		vault.move('r\u00e9sum\u00e9', 're\u0301sume\u0301')
		events = ('move', 're\u0301sume\u0301', 'r\u00e9sum\u00e9'),
	else:
		vault.two = True
		vault.write({'cafe\u0301/': None})
		events = ('create', 'cafe\u0301/'),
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
	assert vault.newest() == {'caf\u00e9/k': 'k', 're\u0301sume\u0301' if listing == 'of_the_version_before' else 'r\u00e9sum\u00e9': 'r'}


# ---- the commands, which are given a name as it is typed


def whose(number: int, held: str, typed: str) -> str:
	'''The line of a command given typed, of a version that lists held there.'''
	return f"V{number} holds {held} there, not {typed}: the vault's filesystem takes both names for one\n"


def renamed_and_left_out(job, monkeypatch, mode):
	'''Three versions: V0 as it began, V1 with k changed alone, so V0 leads to V1 for the rest, and V2 with readme renamed README and Photos renamed photos, and makefile left out beside Makefile.'''
	vault = Vault(job, monkeypatch, mode, {'readme': 'r', 'Photos/a': 'a', 'Photos/s/b': 'b', 'k': 'k'})
	vault.write({'k': 'k1'})
	vault.backup(('modify', 'k'))
	vault.write({'Makefile': 'M', 'makefile': 'mm', 'k': 'k2'})
	vault.move('readme', 'README')
	vault.move('Photos', 'photos')
	vault.backup(('move', 'README', 'readme'), ('move', 'photos/', 'Photos/'), ('create', 'Makefile'), ('create', 'makefile'), ('modify', 'k'), out={'makefile': 'Makefile'}, told=['makefile'])
	write_rule(job)
	return vault


@pytest.mark.parametrize('typed, number, held', [('README', 0, 'readme'), ('README', 1, 'readme'), ('README', 2, None), ('readme', 0, None), ('readme', 2, 'README'), ('photos', 0, 'Photos'), ('photos', 1, 'Photos'),
	('Photos', 0, None), ('Photos', 2, 'photos'), ('photos/s', 0, 'Photos/s'), ('photos/S/b', 0, 'Photos/s/b'), ('Photos/s/b', 2, 'photos/s/b'), ('makefile', 2, 'Makefile'), ('Makefile', 2, None)])
def test_a_restore_of_a_name_that_the_version_holds_otherwise_gives_the_entry_itself_and_says_so(job, monkeypatch, tmp_path, capsys, mode, typed, number, held):
	# FAILS: a link into the vault, broken where it was put, exit 0 and no line, wherever the version leads to a later one for the entry; else the other name's entry with no line
	vault = renamed_and_left_out(job, monkeypatch, mode)
	code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, typed), destination(tmp_path), '--version', str(number))
	assert (code, [line for line in err.splitlines(True) if ' holds ' in line]) == (0, [whose(number, held, typed)] if held else [])
	files = {'readme': 'r', 'photos/a': 'a', 'photos/s/b': 'b', 'makefile': 'M'}
	name = os.path.basename(typed)
	place = os.path.dirname(typed).lower()
	assert {rel: text for rel, text in tree(tmp_path / 'out').items() if text is not None and not rel.startswith('.')} == {
		name + rel[len(typed):]: text for rel, text in files.items() if (rel + '/').startswith(os.path.join(place, name.lower()) + '/')}
	assert vault.folding.reached


def test_a_history_of_a_name_that_a_version_holds_otherwise_says_so_once(job, monkeypatch, tmp_path, capsys, mode):
	# FAILS: V0's row was a link of its own size, and nothing told whose entry it was. The newest version that lists the path under another name is the one named
	renamed_and_left_out(job, monkeypatch, mode)
	for typed, said in (('README', whose(1, 'readme', 'README')), ('readme', whose(2, 'README', 'readme')), ('makefile', whose(2, 'Makefile', 'makefile')), ('photos/s', whose(1, 'Photos/s', 'photos/s')),
			('Makefile', ''), ('k', ''), ('', ''), ('nothing', '')):
		code, out, err = history(tmp_path, capsys, os.path.join(job.monitor, typed))
		assert (code, err) == (0, said), typed
	assert re.search(r'^V0 .* oldest kept copy  1 B$', history(tmp_path, capsys, os.path.join(job.monitor, 'README'))[1], re.M)


def test_a_restore_whose_job_went_by_another_path_says_both(job, monkeypatch, tmp_path, capsys, mode):
	# neither line stands for the other: whose folder it was, and whose name the version holds
	Vault(job, monkeypatch, mode, {'Sub/a': 'of the old', 'data/Sub/a': 'of the new'})
	new = job._replace(monitor=os.path.join(job.monitor, 'data'))
	assert run_do_backup(new, OrderedDict(), {}, matched_since=time.time_ns()) is True
	write_rule(new)
	code, _, err = restore(tmp_path, capsys, f'{new.monitor}/sub/a', destination(tmp_path), '--version', '0')
	assert (code, err.splitlines(True)) == (0, [
		f'V0 was made while the job went by {job.monitor}: restoring its {job.monitor}/sub/a; its {new.monitor}/sub/a is --job {job.job_name} data/sub/a\n', whose(0, 'Sub/a', 'sub/a')])
	assert (tmp_path / 'out' / 'a').read_text() == 'of the old'


def test_a_listing_that_fails_costs_the_command_its_line_alone(job, monkeypatch, tmp_path, capsys):
	renamed_and_left_out(job, monkeypatch, 'share')
	failed, real = [], os.listdir
	def listdir(path='.'):
		if not rv.is_version_folder_name(os.path.basename(path)):
			return real(path)
		failed.append(path)
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'listdir', listdir)
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'makefile'), destination(tmp_path), '--version', '2')
	assert failed and code == 0 and ' holds ' not in err and (tmp_path / 'out' / 'makefile').read_text() == 'M'


def test_a_link_of_ones_own_that_says_what_the_vaults_link_of_another_name_says_stays_a_link(tmp_path, monkeypatch):
	# pins that a link is another name's only where no folder lists it under its own: on a vault that tells the cases apart both are there
	text = rv.forward_text('d/readme', version_name(1))
	write_version(str(tmp_path), 0, {'d/readme': FORWARD, 'd/README': Link(text)})
	write_version(str(tmp_path), 1, {'d/readme': 'r', 'd/README': Link(text)})
	assert [(walked.kind, walked.detail) for walked in (rv.walk_version(str(tmp_path), 0, rel) for rel in ('d/README', 'd/readme'))] == [('symlink', text), ('file', '')]
	# and on one that takes them for one, a link whose text is that of an entry of other letters
	text = rv.forward_text('other', version_name(1))
	write_version(str(tmp_path), 0, {'other': FORWARD, 'mine': Link(text)})
	write_version(str(tmp_path), 1, {'other': 'o', 'mine': Link(text)})
	Folding(monkeypatch, os.path.realpath(tmp_path), 'casefold')
	assert [(walked.kind, walked.detail) for walked in (rv.walk_version(os.path.realpath(tmp_path), 0, rel) for rel in ('MINE', 'OTHER'))] == [('symlink', text), ('file', '')]


def test_accept_says_nothing_of_the_name_as_it_copies_nothing(job, monkeypatch, tmp_path, capsys):
	renamed_and_left_out(job, monkeypatch, 'casefold')
	mine = destination(tmp_path)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'photos'), mine, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and whose(0, 'Photos', 'photos') in err
	code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'photos'), mine, '--version', '0', '--accept')
	assert (code, err) == (0, '')


def test_a_vault_that_tells_the_cases_apart_is_asked_nothing_but_once_an_open(job, monkeypatch, tmp_path, capsys):
	# pins the cost: one lstat for each open of the database, for the name that only a vault that takes the two for one finds; no listing of the monitored folder for a name, in no batch, and in
	# the commands none of a version's
	def unasked(*args, **kwargs):
		raise AssertionError('asked')
	for owner, name in ((rv.VaultNames, 'second_name'), (rv.VaultNames, 'alike'), (rv, 'drop_names_alike'), (rv, 'forward_of_another_name')):
		monkeypatch.setattr(owner, name, unasked)
	asked, looked, opened, really_opened = [], os.lstat, [], rv.VaultManifest._open
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: (asked.append(path) if os.path.basename(os.fspath(path)) == rv.MANIFEST_FILE_NAME.upper() else None) or looked(path, *args, **kwargs))
	monkeypatch.setattr(rv.VaultManifest, '_open', lambda manifest: opened.append(manifest) or really_opened(manifest))
	def put(rel, text):
		with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
			f.write(text)
	put('Makefile', 'M')
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	put('makefile', 'mm')
	os.rename(os.path.join(job.monitor, 'Makefile'), os.path.join(job.monitor, 'MAKEFILE'))
	assert attempt_events(job, [(False, 'create', 'makefile', None), (False, 'move', 'MAKEFILE', 'Makefile')]) is True
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	assert len(asked) == len(opened) == 3
	write_rule(job)
	listed, lists = [], os.listdir
	monkeypatch.setattr(os, 'listdir', lambda path='.': listed.append(os.fspath(path)) or lists(path))
	assert restore(tmp_path, capsys, os.path.join(job.monitor, 'MAKEFILE'), destination(tmp_path), '--version', '1')[0] == 0
	assert history(tmp_path, capsys, os.path.join(job.monitor, 'makefile'))[0] == 0
	assert [path for path in listed if rv.is_version_folder_name(os.path.basename(path))] == []
	newest = max(filter(rv.is_version_folder_name, lists(job.job_vault)), key=rv.vault_version_number)
	assert sorted(lists(os.path.join(job.job_vault, newest))) == ['MAKEFILE', 'makefile']


# ---- a batch cut at each of its steps, as tests/test_crash_harness.py cuts one


def in_case(vault):
	vault.move('Photos', 'photos')
	vault.move('readme', 'README')
	return ('move', 'photos/', 'Photos/'), ('move', 'README', 'readme')


def first_of_two(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	vault.remove('Makefile')
	vault.write({'makefile': 'mmm'})
	vault.out = {}
	return ('delete', 'Makefile'), ('modify', 'makefile')


def in_two_folders(vault):
	vault.write({'Sub/k': 'kk', 'Sub/d/l': 'l'})
	vault.backup(('create', 'Sub/'), out={'Sub': 'sub'}, told=['Sub'])
	vault.write({'sub/k': '2', 'Sub/d/l': 'll', 'Sub/K': 'K'})
	os.chmod(os.path.join(vault.job.monitor, 'Sub'), 0o700)
	return ('modify', 'sub/k'), ('modify', 'Sub/d/l'), ('create', 'Sub/K'), ('attrib', 'Sub/')


def the_first_of_two_folders(vault):
	vault.write({'Sub/k': 'kk', 'Sub/d/l': 'l'})
	vault.backup(('create', 'Sub/'), out={'Sub': 'sub'}, told=['Sub'])
	vault.remove('sub/')
	vault.out = {}
	return ('delete', 'sub/k'), ('delete', 'sub/d/m'), ('delete', 'sub/d/'), ('delete', 'sub/')


def a_folder_goes(vault):
	# to the name rule the two spellings of an accent are two names, so the vault holds one file for two rows
	vault.two = True
	vault.write({'d/e\u0301': 'mm'})
	vault.backup(('create', 'd/e\u0301'))
	vault.remove('d/\u00e9')
	# the newest version lacks the other now, which has a row
	vault.backup(('delete', 'd/\u00e9'))
	vault.remove('d/')
	# moved out of the monitored folder, so it goes in one event, and into the version before in one exchange
	return ('delete', 'd/'),


# {name: (the tree, what makes the batch)}
CUTS = {'renamed_in_case': ({'Photos/a': 'a', 'Photos/s/b': 'b', 'readme': 'r', 'k': 'k'}, in_case),
	'first_of_two_goes': ({'Makefile': 'M', 'k': 'k'}, first_of_two),
	# the names the other way round than the rows' order: the folder is listed as sub
	'two_folders': ({'sub/k': 'k', 'sub/d/m': 'm', 'k': 'k'}, in_two_folders),
	'first_of_two_folders_goes': ({'sub/k': 'k', 'sub/d/m': 'm', 'k': 'k'}, the_first_of_two_folders),
	'a_folder_goes': ({'d/\u00e9': 'M', 'd/k': 'k', 'k': 'k'}, a_folder_goes)}


@pytest.mark.parametrize('database', ['kept', 'lost'])
@pytest.mark.parametrize('name', CUTS)
def test_a_cut_at_any_step_of_a_batch_with_such_names_leaves_each_version_as_it_was(job, tmp_path, monkeypatch, mode, name, database):
	# FAILS: a version made before lacks what the batch reached under another spelling; and with that mended the start after the cut fails (cannot make the tree ... ready for its
	# roll-forward), or gives that version a name it did not have: what it holds under another spelling was removed from the tree as the batch's own; a link moved to staging was put back
	# for each of two rows, the first under its row's spelling; and a row with no file was looked for behind the link that a cut exchange leaves in the tree, which leads to itself
	tree, change = CUTS[name]
	vault = Vault(job, monkeypatch, mode, tree, one_name=by_case_and_accents if name == 'a_folder_goes' else by_case)
	# a version more, as a hand-over cut over the only one is refused once the database is lost
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	events = change(vault)
	# a folder's time is given back by its row, and a lost database has none
	vault.folder_times = database == 'kept'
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
			vault.right()
		except AssertionError as e:
			wrong.append((point, str(e)))
	assert wrong == [], f'{len(wrong)} of {uncut.steps} cuts wrong, the first: {wrong[0]}'
